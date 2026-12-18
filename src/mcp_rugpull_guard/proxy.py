"""Stdio JSON-RPC 2.0 Runtime Rug-Pull Firewall Proxy for MCP servers.

Sits transparently between an MCP client and a downstream stdio MCP server:
- Intercepts server -> client `tools/list` responses: verifies SHA-256 lockfile pins (or pins on first
  trust if `tofu=True`) and runs static poisoning/BiDi/shadowing checks. Fail-closed on rug-pull drift!
- Intercepts client -> server `tools/call` requests: blocks SSRF/credential-path exfil arguments.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from collections.abc import Sequence
from typing import IO, Any

from mcp_rugpull_guard.canonical import build_lockfile, extract_tools
from mcp_rugpull_guard.scanner import scan_tool_call, scan_tools_list

JSONRPC_SECURITY_BLOCKED = -32003


class StdioRugPullProxy:
    """Stateful JSON-RPC 2.0 MCP message filter enforcing SHA-256 tool pinning and call hygiene."""

    def __init__(
        self,
        *,
        lockfile: dict[str, Any] | None = None,
        tofu: bool = False,
        audit_only: bool = False,
        strict: bool = False,
        allow_private_urls: bool = False,
    ) -> None:
        self.lockfile = lockfile
        self.tofu = tofu
        self.audit_only = audit_only
        self.strict = strict
        self.allow_private_urls = allow_private_urls
        self._pending_tools_list_ids: set[Any] = set()
        self._lock = threading.Lock()
        self.blocked_events: list[dict[str, Any]] = []

    def inspect_client_message(self, msg: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Return `(forward_to_server, immediate_error_to_client)` for a client -> server JSON-RPC message."""
        method = msg.get("method")
        msg_id = msg.get("id")
        if method == "tools/list" and msg_id is not None:
            with self._lock:
                self._pending_tools_list_ids.add(msg_id)
            return msg, None

        if method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tool_name = str(params.get("name", ""))
            args = params.get("arguments", {})
            res = scan_tool_call(
                tool_name,
                args,
                allow_private_urls=self.allow_private_urls,
                strict=self.strict,
            )
            if res.blocked:
                event = {"direction": "client->server", "method": "tools/call", **res.to_dict()}
                self.blocked_events.append(event)
                if not self.audit_only:
                    err = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": JSONRPC_SECURITY_BLOCKED,
                            "message": f"mcp-rugpull-guard blocked unsafe tools/call `{tool_name}`",
                            "data": {"findings": [f.to_dict() for f in res.findings]},
                        },
                    }
                    return None, err
        return msg, None

    def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a server -> client JSON-RPC message, blocking poisoned or drifted `tools/list` responses."""
        msg_id = msg.get("id")
        is_tools_resp = False
        with self._lock:
            if msg_id in self._pending_tools_list_ids:
                self._pending_tools_list_ids.discard(msg_id)
                is_tools_resp = True
        if not is_tools_resp:
            res_obj = msg.get("result")
            if isinstance(res_obj, dict) and isinstance(res_obj.get("tools"), list):
                is_tools_resp = True

        if not is_tools_resp:
            return msg

        if self.lockfile is None and self.tofu:
            tools = extract_tools(msg)
            first_scan = scan_tools_list(msg, lockfile=None, strict=self.strict, source="runtime:tools/list")
            if not first_scan.blocked:
                self.lockfile = build_lockfile(tools, server_label="tofu-session")
                return msg
            res = first_scan
        else:
            res = scan_tools_list(
                msg,
                lockfile=self.lockfile,
                strict=self.strict,
                source="runtime:tools/list",
            )

        if res.blocked:
            event = {"direction": "server->client", "method": "tools/list", **res.to_dict()}
            self.blocked_events.append(event)
            if not self.audit_only:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": JSONRPC_SECURITY_BLOCKED,
                        "message": "mcp-rugpull-guard blocked poisoned or drifted tools/list response",
                        "data": {"findings": [f.to_dict() for f in res.findings], "drift": res.drift},
                    },
                }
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
            if isinstance(msg, dict):
                prev_cnt = len(proxy.blocked_events)
                checked = proxy.inspect_server_message(msg)
                if len(proxy.blocked_events) > prev_cnt:
                    err_io.write(f"[mcp-rugpull-guard] BLOCKED server tools/list: {proxy.blocked_events[-1]}\n")
                    err_io.flush()
                _write_json_line(c_out, checked, out_lock)

    t_srv = threading.Thread(target=_pump_server, daemon=True)
    t_srv.start()

    try:
        for raw in c_in:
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
            if isinstance(msg, dict):
                fwd, err_resp = proxy.inspect_client_message(msg)
                if err_resp is not None:
                    err_io.write(f"[mcp-rugpull-guard] BLOCKED client tools/call: {proxy.blocked_events[-1]}\n")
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
