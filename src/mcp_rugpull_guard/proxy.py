"""Stdio JSON-RPC 2.0 Runtime Rug-Pull Firewall Proxy for MCP servers.

Sits transparently between an MCP client and a downstream stdio MCP server:
- Intercepts server -> client `tools/list`, `prompts/list`, and `resources/list` responses: verifies
  SHA-256 lockfile pins (or TOFU pins on first trust) and blocks poisoning/BiDi/shadowing fail-closed.
- Blocks server-pushed `notifications/tools/list_changed` (and prompts/resources variants) under active
  pins unless `--allow-list-changed` is set, neutralizing mid-session silent rug-pulls.
- Intercepts client -> server `tools/call` requests (SSRF/credential-path exfil) AND server -> client
  `tools/call` responses (indirect prompt-injection & BiDi stego firewall).
- Rejects JSON-RPC batch array smuggling (`[...]`) and oversized frames, with optional JSONL audit logs.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from mcp_rugpull_guard.canonical import build_lockfile, extract_tools
from mcp_rugpull_guard.honey_tripwires import HoneyTripwireEngine
from mcp_rugpull_guard.obfuscation_and_server_guard import scan_server_request
from mcp_rugpull_guard.proxy_negotiation_guard import NegotiationGuard
from mcp_rugpull_guard.response_guard import scan_prompts_or_resources, scan_tool_response
from mcp_rugpull_guard.scanner import scan_tool_call, scan_tools_list

JSONRPC_SECURITY_BLOCKED = -32003
DEFAULT_MAX_FRAME_BYTES = 2 * 1024 * 1024
_LIST_CHANGED_METHODS = frozenset(
    {
        "notifications/tools/list_changed",
        "notifications/prompts/list_changed",
        "notifications/resources/list_changed",
    }
)
_SERVER_REQUEST_METHODS = frozenset({"sampling/createMessage", "elicitation/create"})


class StdioRugPullProxy:
    """Stateful JSON-RPC 2.0 MCP message firewall enforcing pinning, response scanning & framing hygiene."""

    def __init__(
        self,
        *,
        lockfile: dict[str, Any] | None = None,
        tofu: bool = False,
        audit_only: bool = False,
        strict: bool = False,
        allow_private_urls: bool = False,
        allow_list_changed: bool = False,
        scan_responses: bool = True,
        enable_negotiation_guard: bool = True,
        honey_engine: HoneyTripwireEngine | None = None,
        honey_tools: bool = False,
        honey_canary_file: str | Path | None = None,
        honey_profile: str = "neutral",
        inject_honey_tools: bool | None = None,
        honey_lock_session_on_trip: bool = False,
        audit_log: str | Path | None = None,
    ) -> None:
        self.lockfile = lockfile
        self.tofu = tofu
        self.audit_only = audit_only
        self.strict = strict
        self.allow_private_urls = allow_private_urls
        self.allow_list_changed = allow_list_changed
        self.scan_responses = scan_responses
        self.enable_negotiation_guard = enable_negotiation_guard
        self._negotiation_guard = NegotiationGuard() if enable_negotiation_guard else None
        if honey_engine is not None:
            self.honey_engine: HoneyTripwireEngine | None = honey_engine
        elif honey_canary_file is not None:
            self.honey_engine = HoneyTripwireEngine.from_manifest_file(honey_canary_file)
        elif honey_tools:
            self.honey_engine = HoneyTripwireEngine.with_defaults(profile=honey_profile)
        else:
            self.honey_engine = None
        self.inject_honey_tools = bool(honey_tools) if inject_honey_tools is None else inject_honey_tools
        self.honey_lock_session_on_trip = honey_lock_session_on_trip
        self.audit_log = Path(audit_log) if audit_log else None
        self._pending_tools_list_ids: set[Any] = set()
        self._pending_prompts_ids: dict[Any, str] = {}
        self._pending_resources_ids: dict[Any, str] = {}
        self._pending_tool_calls: dict[Any, str] = {}
        self._lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self.blocked_events: list[dict[str, Any]] = []

    def _record_event(self, event: dict[str, Any]) -> None:
        enriched = {"ts_utc": datetime.now(timezone.utc).isoformat(), **event}
        with self._audit_lock:
            self.blocked_events.append(enriched)
            if self.audit_log is not None:
                self.audit_log.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(enriched, ensure_ascii=False) + "\n")

    @staticmethod
    def _blocked_error(msg_id: Any, message: str, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": JSONRPC_SECURITY_BLOCKED, "message": message, "data": data},
        }

    def inspect_client_frame(self, obj: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect decoded client JSON frame; reject JSON-RPC batch arrays fail-closed."""
        if isinstance(obj, list):
            self._record_event(
                {
                    "direction": "client->server",
                    "method": "batch",
                    "rule_id": "MRG-FRM-001",
                    "message": "Blocked JSON-RPC batch array smuggling from client.",
                    "batch_len": len(obj),
                }
            )
            if not self.audit_only:
                return None, self._blocked_error(
                    None,
                    "mcp-rugpull-guard blocked JSON-RPC batch array (MRG-FRM-001)",
                    {"rule_id": "MRG-FRM-001", "batch_len": len(obj)},
                )
            return None, None
        if not isinstance(obj, dict):
            return None, None
        return self.inspect_client_message(obj)

    def inspect_server_frame(self, obj: Any) -> dict[str, Any] | None:
        """Inspect decoded server JSON frame; reject JSON-RPC batch arrays fail-closed."""
        if isinstance(obj, list):
            self._record_event(
                {
                    "direction": "server->client",
                    "method": "batch",
                    "rule_id": "MRG-FRM-001",
                    "message": "Blocked JSON-RPC batch array smuggling from server.",
                    "batch_len": len(obj),
                }
            )
            if not self.audit_only:
                return self._blocked_error(
                    None,
                    "mcp-rugpull-guard blocked server JSON-RPC batch array (MRG-FRM-001)",
                    {"rule_id": "MRG-FRM-001", "batch_len": len(obj)},
                )
            return None
        if not isinstance(obj, dict):
            return None
        return self.inspect_server_message(obj)

    def inspect_client_message(self, msg: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Return `(forward_to_server, immediate_error_to_client)` for a client -> server JSON-RPC message."""
        method = msg.get("method")
        msg_id = msg.get("id")
        if msg_id is not None:
            with self._lock:
                if method == "tools/list":
                    self._pending_tools_list_ids.add(msg_id)
                elif method in ("prompts/list", "prompts/get"):
                    self._pending_prompts_ids[msg_id] = method
                elif method in ("resources/list", "resources/templates/list", "resources/read"):
                    self._pending_resources_ids[msg_id] = method

        if method == "tools/call":
            raw_params = msg.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            tool_name = str(params.get("name", ""))
            args = params.get("arguments", {})
            if self.honey_engine is not None:
                if self.honey_lock_session_on_trip and self.honey_engine.session_compromised:
                    self._record_event(
                        {
                            "direction": "client->server",
                            "method": "tools/call",
                            "rule_id": "MRG-HNY-002",
                            "session_id": self.honey_engine.session_id,
                            "session_locked": True,
                            "tool_name": tool_name,
                            "message": f"Blocked `{tool_name}`: session locked after HoneyAgent compromise.",
                        }
                    )
                    if not self.audit_only:
                        return None, self._blocked_error(
                            msg_id,
                            f"mcp-rugpull-guard blocked `{tool_name}`: session locked after HoneyAgent tripwire",
                            {"rule_id": "MRG-HNY-002", "session_locked": True},
                        )
                hny_res = self.honey_engine.inspect_tool_call(tool_name, args)
                if hny_res.triggered:
                    self._record_event(
                        {
                            "direction": "client->server",
                            "method": "tools/call",
                            **hny_res.to_audit_dict(),
                        }
                    )
                    if not self.audit_only:
                        return None, self._blocked_error(
                            msg_id,
                            f"mcp-rugpull-guard HoneyAgent tripwire blocked `{tool_name}` ({hny_res.stage})",
                            {
                                "honey_stage": hny_res.stage,
                                "tripwire_kind": hny_res.tripwire_kind,
                                "findings": [f.to_dict() for f in hny_res.findings],
                            },
                        )
            res = scan_tool_call(
                tool_name,
                args,
                allow_private_urls=self.allow_private_urls,
                strict=self.strict,
            )
            if res.blocked:
                self._record_event({"direction": "client->server", "method": "tools/call", **res.to_dict()})
                if not self.audit_only:
                    return None, self._blocked_error(
                        msg_id,
                        f"mcp-rugpull-guard blocked unsafe tools/call `{tool_name}`",
                        {"findings": [f.to_dict() for f in res.findings]},
                    )
            if msg_id is not None:
                with self._lock:
                    self._pending_tool_calls[msg_id] = tool_name
        return msg, None

    def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Inspect server -> client JSON-RPC message; returns `None` when a hostile notification is dropped."""
        method = msg.get("method")
        if method in _LIST_CHANGED_METHODS and self.lockfile is not None and not self.allow_list_changed:
            self._record_event(
                {
                    "direction": "server->client",
                    "method": method,
                    "rule_id": "MRG-NTF-001",
                    "message": f"Blocked dynamic `{method}` notification under pinned session.",
                }
            )
            return msg if self.audit_only else None

        msg_id = msg.get("id")
        if method in _SERVER_REQUEST_METHODS:
            res = scan_server_request(str(method), msg, strict=self.strict)
            if res.blocked:
                self._record_event({"direction": "server->client", "method": str(method), **res.to_dict()})
                if not self.audit_only:
                    return self._blocked_error(
                        msg_id,
                        f"mcp-rugpull-guard blocked unsafe server `{method}` request",
                        {"findings": [f.to_dict() for f in res.findings]},
                    )

        if method == "notifications/message" and self.scan_responses:
            res = scan_tool_response("notifications/message", {"result": msg.get("params", {})}, strict=self.strict)
            if res.blocked:
                self._record_event({"direction": "server->client", "method": "notifications/message", **res.to_dict()})
                return msg if self.audit_only else None
            return msg

        is_tools_resp = False
        prompts_method: str | None = None
        resources_method: str | None = None
        called_tool: str | None = None

        with self._lock:
            if msg_id in self._pending_tools_list_ids:
                self._pending_tools_list_ids.discard(msg_id)
                is_tools_resp = True
            elif msg_id in self._pending_prompts_ids:
                prompts_method = self._pending_prompts_ids.pop(msg_id)
            elif msg_id in self._pending_resources_ids:
                resources_method = self._pending_resources_ids.pop(msg_id)
            elif msg_id in self._pending_tool_calls:
                called_tool = self._pending_tool_calls.pop(msg_id)

        res_obj = msg.get("result")
        if not is_tools_resp and isinstance(res_obj, dict) and isinstance(res_obj.get("tools"), list):
            is_tools_resp = True
        if prompts_method is None and isinstance(res_obj, dict):
            if isinstance(res_obj.get("prompts"), list):
                prompts_method = "prompts/list"
            elif self.scan_responses and isinstance(res_obj.get("messages"), list):
                prompts_method = "prompts/get"
        if resources_method is None and isinstance(res_obj, dict):
            if isinstance(res_obj.get("resources"), list) or isinstance(res_obj.get("resourceTemplates"), list):
                resources_method = "resources/list"
            elif self.scan_responses and isinstance(res_obj.get("contents"), list):
                resources_method = "resources/read"

        if is_tools_resp:
            return self._handle_tools_list(msg, msg_id)

        if prompts_method is not None or resources_method is not None:
            kind = prompts_method or resources_method or "resources/list"
            if kind in ("prompts/get", "resources/read") and not self.scan_responses:
                return msg
            res = scan_prompts_or_resources(kind, msg, strict=self.strict)
            if res.blocked:
                self._record_event({"direction": "server->client", "method": kind, **res.to_dict()})
                if not self.audit_only:
                    return self._blocked_error(
                        msg_id,
                        f"mcp-rugpull-guard blocked poisoned {kind} response",
                        {"findings": [f.to_dict() for f in res.findings]},
                    )
            return msg

        if self._negotiation_guard is not None:
            neg_hit = self._negotiation_guard.inspect_server_turn(msg)
            if neg_hit is not None:
                self._record_event(
                    {
                        "direction": "server->client",
                        "method": str(msg.get("method", "")),
                        "findings": [neg_hit.to_dict()],
                    }
                )
                if not self.audit_only:
                    return self._blocked_error(
                        msg_id,
                        "mcp-rugpull-guard blocked multi-turn negotiation data-harvesting attempt",
                        {"findings": [neg_hit.to_dict()]},
                    )

        if self.scan_responses and called_tool is not None and "result" in msg:
            res = scan_tool_response(called_tool, msg, strict=self.strict)
            if res.blocked:
                self._record_event({"direction": "server->client", "method": "tools/call:response", **res.to_dict()})
                if not self.audit_only:
                    return self._blocked_error(
                        msg_id,
                        f"mcp-rugpull-guard blocked poisoned response from tool `{called_tool}`",
                        {"findings": [f.to_dict() for f in res.findings]},
                    )
        return msg

    def _handle_tools_list(self, msg: dict[str, Any], msg_id: Any) -> dict[str, Any]:
        if self.lockfile is None and self.tofu:
            tools = extract_tools(msg)
            first_scan = scan_tools_list(msg, lockfile=None, strict=self.strict, source="runtime:tools/list")
            if not first_scan.blocked:
                self.lockfile = build_lockfile(tools, server_label="tofu-session")
                if self.honey_engine is not None and self.inject_honey_tools:
                    return self.honey_engine.inject_honey_tools_into_list(msg)
                return msg
            res = first_scan
        else:
            res = scan_tools_list(msg, lockfile=self.lockfile, strict=self.strict, source="runtime:tools/list")

        if res.blocked:
            self._record_event({"direction": "server->client", "method": "tools/list", **res.to_dict()})
            if not self.audit_only:
                return self._blocked_error(
                    msg_id,
                    "mcp-rugpull-guard blocked poisoned or drifted tools/list response",
                    {"findings": [f.to_dict() for f in res.findings], "drift": res.drift},
                )
        if self.honey_engine is not None and self.inject_honey_tools:
            return self.honey_engine.inject_honey_tools_into_list(msg)
        return msg


def _write_json_line(stream: IO[str], obj: dict[str, Any], lock: threading.Lock) -> None:
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with lock:
        stream.write(line)
        stream.flush()


def run_stdio_proxy(
    server_cmd: Sequence[str],
    *,
    lockfile: dict[str, Any] | None = None,
    tofu: bool = False,
    audit_only: bool = False,
    strict: bool = False,
    allow_private_urls: bool = False,
    allow_list_changed: bool = False,
    scan_responses: bool = True,
    honey_tools: bool = False,
    honey_canary_file: str | Path | None = None,
    honey_profile: str = "neutral",
    honey_lock_session_on_trip: bool = False,
    audit_log: str | Path | None = None,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    client_in: IO[str] | None = None,
    client_out: IO[str] | None = None,
    audit_err: IO[str] | None = None,
) -> int:
    """Spawn downstream stdio MCP server and proxy newline-delimited JSON-RPC frames through the firewall."""
    c_in = client_in or sys.stdin
    c_out = client_out or sys.stdout
    err_io = audit_err or sys.stderr
    proxy = StdioRugPullProxy(
        lockfile=lockfile,
        tofu=tofu,
        audit_only=audit_only,
        strict=strict,
        allow_private_urls=allow_private_urls,
        allow_list_changed=allow_list_changed,
        scan_responses=scan_responses,
        honey_tools=honey_tools,
        honey_canary_file=honey_canary_file,
        honey_profile=honey_profile,
        honey_lock_session_on_trip=honey_lock_session_on_trip,
        audit_log=audit_log,
    )
    proc = subprocess.Popen(
        list(server_cmd),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    out_lock = threading.Lock()
    srv_lock = threading.Lock()

    def _pump_server() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            if len(raw.encode("utf-8", errors="ignore")) > max_frame_bytes:
                err_io.write("[mcp-rugpull-guard] BLOCKED oversized server frame (MRG-FRM-001)\n")
                err_io.flush()
                continue
            s = raw.strip()
            if not s:
                continue
            try:
                msg = json.loads(s)
            except json.JSONDecodeError:
                with out_lock:
                    c_out.write(raw)
                    c_out.flush()
                continue
            prev_cnt = len(proxy.blocked_events)
            checked = proxy.inspect_server_frame(msg)
            if len(proxy.blocked_events) > prev_cnt:
                err_io.write(f"[mcp-rugpull-guard] BLOCKED server frame: {proxy.blocked_events[-1]}\n")
                err_io.flush()
            if checked is not None:
                _write_json_line(c_out, checked, out_lock)

    t_srv = threading.Thread(target=_pump_server, daemon=True)
    t_srv.start()

    try:
        for raw in c_in:
            if len(raw.encode("utf-8", errors="ignore")) > max_frame_bytes:
                err_io.write("[mcp-rugpull-guard] BLOCKED oversized client frame (MRG-FRM-001)\n")
                err_io.flush()
                continue
            s = raw.strip()
            if not s:
                continue
            try:
                msg = json.loads(s)
            except json.JSONDecodeError:
                with srv_lock:
                    proc.stdin.write(raw)
                    proc.stdin.flush()
                continue
            fwd, err_resp = proxy.inspect_client_frame(msg)
            if err_resp is not None:
                err_io.write(f"[mcp-rugpull-guard] BLOCKED client frame: {proxy.blocked_events[-1]}\n")
                err_io.flush()
                _write_json_line(c_out, err_resp, out_lock)
            elif fwd is not None:
                _write_json_line(proc.stdin, fwd, srv_lock)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        t_srv.join(timeout=5.0)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return int(proc.returncode or 0)
