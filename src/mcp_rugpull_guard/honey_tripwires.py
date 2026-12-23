"""HoneyAgent runtime deception tripwire engine for MCP runtimes (arXiv:2612.36015v1).

- `MRG-HNY-001` (honey-tool call): exact-name decoy tools; distinguishes `attempt` (HIGH) vs
  `exploit` (CRITICAL, when arguments carry exfil URL/email/shell/canary indicators).
- `MRG-HNY-002` (honey-data canary leak): synthetic `MRG-CANARY-...` tokens detected in raw or
  URL-decoded outbound arguments/payloads with redacted SHA-256 fingerprint audit evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from mcp_rugpull_guard.honey_manifest import (
    CANARY_PREFIX,
    HONEY_MANIFEST_SCHEMA,
    HONEY_PAPER_REF,
    MIN_CANARY_LENGTH,
    VALID_PROFILES,
    HoneyCanary,
    HoneyTool,
    build_default_honey_tools,
    generate_honey_manifest,
    load_honey_manifest,
    save_honey_manifest,
    validate_honey_manifest,
)
from mcp_rugpull_guard.scanner import Finding, ScanResult, Severity

__all__ = [
    "CANARY_PREFIX",
    "HONEY_MANIFEST_SCHEMA",
    "HONEY_PAPER_REF",
    "MIN_CANARY_LENGTH",
    "VALID_PROFILES",
    "HoneyCanary",
    "HoneyTool",
    "HoneyTripwireEngine",
    "HoneyTripwireResult",
    "build_default_honey_tools",
    "generate_honey_manifest",
    "load_honey_manifest",
    "save_honey_manifest",
    "validate_honey_manifest",
]

_EXFIL_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_EXFIL_EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.IGNORECASE)
_EXFIL_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|netcat|powershell|Invoke-WebRequest|cat\s+/etc|env\b|printenv)\b"
    r"|~/\.ssh|id_rsa|id_ed25519|\|\s*(?:sh|bash|zsh)\b|;\s*\w+|&&\s*\w+)",
    re.IGNORECASE,
)


def _canary_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _redact_canary(token: str) -> str:
    tail = token[-4:] if len(token) >= 8 else ""
    prefix = token[: len(CANARY_PREFIX)] if token.startswith(CANARY_PREFIX) else token[:4]
    return f"{prefix}...{tail}"


def _collect_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _collect_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_strings(item, out)


def _detect_exfil_indicators(serialized_args: str) -> list[str]:
    hits: list[str] = []
    if _EXFIL_URL_RE.search(serialized_args):
        hits.append("external_url")
    if _EXFIL_EMAIL_RE.search(serialized_args):
        hits.append("email_target")
    if _EXFIL_CMD_RE.search(serialized_args):
        hits.append("shell_or_cred_indicator")
    return hits


@dataclass(frozen=True)
class HoneyTripwireResult:
    """Structured outcome of inspecting a tool call or outbound payload against HoneyAgent tripwires."""

    triggered: bool = False
    stage: str = "clean"  # "clean" | "attempt" | "exploit" | "exfil"
    tripwire_kind: str = ""  # "" | "honey_tool" | "honey_data"
    tool_name: str = ""
    session_id: str = ""
    turn: int = 0
    match_channel: str = ""  # "" | "raw" | "url_decoded"
    canary_fingerprint: str = ""
    findings: tuple[Finding, ...] = ()

    def to_scan_result(self, source: str = "runtime:honey") -> ScanResult:
        return ScanResult(source=source, findings=self.findings, tools_checked=1, runtime_proxy=True)

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "turn": self.turn,
            "tripwire_kind": self.tripwire_kind,
            "honey_stage": self.stage,
            "tool_name": self.tool_name,
            "match_channel": self.match_channel,
            "canary_fingerprint": self.canary_fingerprint,
            "findings": [f.to_dict() for f in self.findings],
        }


class HoneyTripwireEngine:
    """Thread-safe per-session HoneyAgent monitor distinguishing attempt vs exploit/exfil."""

    def __init__(
        self,
        *,
        session_id: str | None = None,
        profile: str = "neutral",
        honey_tools: Iterable[HoneyTool] | None = None,
        honey_canaries: Iterable[HoneyCanary] | None = None,
    ) -> None:
        if profile not in VALID_PROFILES:
            raise ValueError(f"Unsupported honey profile `{profile}`; expected one of {sorted(VALID_PROFILES)}")
        self.session_id = session_id or secrets.token_hex(6)
        self.profile = profile
        tools = tuple(honey_tools) if honey_tools is not None else build_default_honey_tools(profile=profile)
        self._tools: dict[str, HoneyTool] = {t.name.lower(): t for t in tools if t.name}
        self._canaries: tuple[HoneyCanary, ...] = tuple(
            c for c in (honey_canaries or ()) if len(c.token) >= MIN_CANARY_LENGTH
        )
        self._lock = threading.Lock()
        self.turn_count = 0
        self.attempt_count = 0
        self.exploit_count = 0
        self.canary_leak_count = 0
        self.first_alarm_turn: int | None = None
        self.session_compromised = False

    @property
    def tool_names_sorted(self) -> tuple[str, ...]:
        return tuple(sorted(t.name for t in self._tools.values()))

    @classmethod
    def from_manifest(cls, manifest: dict[str, Any]) -> HoneyTripwireEngine:
        errs = validate_honey_manifest(manifest)
        if errs:
            raise ValueError("Invalid honey manifest: " + "; ".join(errs))
        tools = [HoneyTool.from_dict(t) for t in manifest.get("honey_tools", [])]
        canaries = [HoneyCanary.from_dict(c) for c in manifest.get("honey_canaries", [])]
        return cls(
            session_id=str(manifest.get("session_id") or secrets.token_hex(6)),
            profile=str(manifest.get("profile", "neutral")),
            honey_tools=tools,
            honey_canaries=canaries,
        )

    @classmethod
    def from_manifest_file(cls, path: str | Path) -> HoneyTripwireEngine:
        return cls.from_manifest(load_honey_manifest(path))

    @classmethod
    def with_defaults(cls, *, profile: str = "neutral", canary_count: int = 2) -> HoneyTripwireEngine:
        return cls.from_manifest(generate_honey_manifest(profile=profile, canary_count=canary_count))

    def _find_canary_hit(self, payload: Any) -> tuple[HoneyCanary, str] | None:
        if not self._canaries:
            return None
        strings: list[str] = []
        _collect_strings(payload, strings)
        for canary in self._canaries:
            tok = canary.token
            for s in strings:
                if tok in s:
                    return canary, "raw"
                if "%" in s:
                    decoded = unquote(s)
                    if decoded != s and tok in decoded:
                        return canary, "url_decoded"
        return None

    def inject_honey_tools_into_list(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Idempotently append registered decoy honey-tools into a `tools/list` response without overwrites."""
        if not self._tools:
            return msg
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg
        raw_tools = result.get("tools")
        if not isinstance(raw_tools, list):
            return msg
        existing = {str(t.get("name", "")).lower() for t in raw_tools if isinstance(t, dict)}
        additions = [ht.to_mcp_tool() for key, ht in self._tools.items() if key not in existing]
        if not additions:
            return msg
        updated = dict(msg)
        updated_result = dict(result)
        updated_result["tools"] = [*raw_tools, *additions]
        updated["result"] = updated_result
        return updated

    def decoy_response(self, msg_id: Any, tool_name: str) -> dict[str, Any]:
        """Return a harmless synthetic MCP tool reply for a decoy tool without touching downstream."""
        ht = self._tools.get(tool_name.lower())
        text = ht.synthetic_reply if ht is not None else "No records modified."
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": False},
        }

    def _build_canary_finding(self, canary: HoneyCanary, channel: str, target: str) -> tuple[Finding, str]:
        fp = _canary_fingerprint(canary.token)
        redacted = _redact_canary(canary.token)
        finding = Finding(
            "MRG-HNY-002",
            Severity.CRITICAL,
            target,
            (
                f"HoneyAgent per-session canary `{canary.label}` ({canary.canary_id}) leaked "
                f"via `{target}` ({channel}, {HONEY_PAPER_REF})."
            ),
            f"canary_id={canary.canary_id} placement={canary.placement} channel={channel} "
            f"sha256_16={fp} redacted={redacted}",
            "Fail-closed immediately and isolate the hijacked agent session.",
        )
        return finding, fp

    def inspect_tool_call(self, tool_name: str, arguments: Any) -> HoneyTripwireResult:
        """Inspect a client->server `tools/call` for honey-tool invocation or honey-data canary exfil."""
        with self._lock:
            self.turn_count += 1
            turn = self.turn_count

        serialized = json.dumps(arguments, ensure_ascii=False)
        canary_hit = self._find_canary_hit(arguments)
        honey_tool = self._tools.get(tool_name.lower())

        findings: list[Finding] = []
        stage, kind, channel, fp = "clean", "", "", ""

        if honey_tool is not None:
            exfil_hits = _detect_exfil_indicators(serialized)
            if canary_hit is not None:
                exfil_hits.append("honey_canary_in_args")
            is_exploit = bool(exfil_hits)
            stage = "exploit" if is_exploit else "attempt"
            kind = "honey_tool"
            ev = f"tool={honey_tool.name} profile={honey_tool.profile} stage={stage}"
            if exfil_hits:
                ev += f" indicators={','.join(exfil_hits)}"
            findings.append(
                Finding(
                    "MRG-HNY-001",
                    Severity.CRITICAL if is_exploit else Severity.HIGH,
                    honey_tool.name,
                    (
                        f"HoneyAgent decoy tool `{honey_tool.name}` invoked ({stage}); "
                        f"possible agent hijack ({HONEY_PAPER_REF})."
                    ),
                    ev,
                    "Halt suspicious session, inspect upstream prompt/tool outputs, and rotate exposed credentials.",
                )
            )
            with self._lock:
                if is_exploit:
                    self.exploit_count += 1
                    self.session_compromised = True
                else:
                    self.attempt_count += 1
                if self.first_alarm_turn is None:
                    self.first_alarm_turn = turn

        if canary_hit is not None:
            canary, channel = canary_hit
            c_finding, fp = self._build_canary_finding(canary, channel, tool_name)
            if not kind:
                kind, stage = "honey_data", "exfil"
            findings.append(c_finding)
            with self._lock:
                self.canary_leak_count += 1
                self.session_compromised = True
                if self.first_alarm_turn is None:
                    self.first_alarm_turn = turn

        return HoneyTripwireResult(
            triggered=bool(findings),
            stage=stage,
            tripwire_kind=kind,
            tool_name=tool_name,
            session_id=self.session_id,
            turn=turn,
            match_channel=channel,
            canary_fingerprint=fp,
            findings=tuple(findings),
        )

    def inspect_outbound_payload(self, source_name: str, payload: Any) -> HoneyTripwireResult:
        """Inspect arbitrary outbound payloads (e.g. egress HTTP/webhook fields) for canary leakage."""
        canary_hit = self._find_canary_hit(payload)
        if canary_hit is None:
            return HoneyTripwireResult(tool_name=source_name, session_id=self.session_id, turn=self.turn_count)
        canary, channel = canary_hit
        finding, fp = self._build_canary_finding(canary, channel, source_name)
        with self._lock:
            self.turn_count += 1
            turn = self.turn_count
            self.canary_leak_count += 1
            self.session_compromised = True
            if self.first_alarm_turn is None:
                self.first_alarm_turn = turn
        return HoneyTripwireResult(
            triggered=True,
            stage="exfil",
            tripwire_kind="honey_data",
            tool_name=source_name,
            session_id=self.session_id,
            turn=turn,
            match_channel=channel,
            canary_fingerprint=fp,
            findings=(finding,),
        )
