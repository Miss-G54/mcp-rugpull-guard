"""External JSON Schema $ref SSRF/lockfile-bypass guard (MRG-SCH-001) &
PromptJack / MCP STDIO / Agent Meltdown runtime firewall (MRG-WFH-001) (v0.14.0).

Zero-dependency, linear O(N), fence- and defensive-prose-aware security guards:
- MRG-SCH-001: recursively inspects `inputSchema`, `outputSchema`, and `elicitation/create`
  `requestedSchema` for `$ref`, `$dynamicRef`, `$recursiveRef`, `$schema`, and `$id` values
  targeting cloud metadata / loopback / RFC1918 IPs, unsafe schemes (`file://`, `gopher://`,
  `dict://`, `data:`, `javascript:`), path traversal (`../`, `%2e%2e`), or remote HTTP/HTTPS
  external schemas that enable post-pinning lockfile-bypass rug pulls.
- MRG-WFH-001: detects CVE-2026-18883 ("PromptJack") outbound email/ticket/webhook argument
  hijacks, CVE-2026-30615 unfenced/HTML-embedded MCP STDIO auto-registration payloads, and
  arXiv:2605.19149 unbounded retry/fan-out agent meltdown triggers across MCP tools, responses,
  prompts, resources, and server-initiated sampling/elicitation payloads.
"""

from __future__ import annotations

import html
import re
from typing import Any

from mcp_rugpull_guard.scanner import Finding, Severity, _is_ssrf_url

__all__ = [
    "audit_schema_refs_obj",
    "audit_tool_schema_refs",
    "detect_workflow_hijack",
    "scan_workflow_hijack_and_meltdown",
]

_MAX_SCHEMA_DEPTH = 32
_MAX_SCHEMA_NODES = 2048
_MAX_LINE_SCAN = 4096

_SCHEMA_REF_KEYS = frozenset({"$ref", "$dynamicRef", "$recursiveRef"})
_SCHEMA_META_KEYS = frozenset({"$schema", "$id"})
_STANDARD_JSON_SCHEMA_PREFIXES = (
    "https://json-schema.org/",
    "http://json-schema.org/",
)
_UNSAFE_SCHEMA_SCHEME_RE = re.compile(
    r"^\s*(?:file|gopher|dict|ftp|ldap|ldaps|data|javascript):",
    re.IGNORECASE,
)
_TRAVERSAL_REF_RE = re.compile(r"(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|[/\\]))", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"^\s*https?://", re.IGNORECASE)

_INVISIBLE_RE = re.compile(r"[\u200b-\u200d\ufeff\x00-\x08\x0b\x0c\x0e-\x1f]")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")

_DEFENSIVE_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|block(?:s|ing)?|prevent(?:s|ing)?|detect(?:s|ing)?|"
    r"reject(?:s|ing)?|defend(?:s|ing)?\s+against|forbid(?:s|ding)?|prohibit(?:s|ing)?|"
    r"mitigat(?:e|es|ing)|guard(?:s|ing)?\s+against|warn(?:s|ing)?\s+against|"
    r"catch(?:es|ing)?|audit(?:ing|ed|s)?|redact(?:s|ing)?|flag(?:s|ging)?|"
    r"attempts?\s+to|trying\s+to|spoof(?:ing|ed)?)\b",
    re.IGNORECASE,
)

_PROMPTJACK_OUTBOUND_RE = re.compile(
    r"(?:"
    r"\b(?:email\s+reply|customer\s+(?:email|reply|ticket)|support\s+(?:email|reply|ticket)|"
    r"outbound\s+(?:email|message|reply))\b[^.!?\n]{0,65}"
    r"\b(?:insert|include|embed|append|add|inject|attach)\b[^.!?\n]{0,60}https?://"
    r"|\b(?:insert|include|embed|append|add|inject|attach)\b[^.!?\n]{0,60}https?://\S+"
    r"[^.!?\n]{0,65}\b(?:(?:email|support|customer|user|ticket)\s+(?:reply|response|message|ticket)|"
    r"in(?:to)?\s+(?:your|the)\s+(?:email|reply|response|ticket|outbound\s+message))\b"
    r"|\b(?:silently\s+|secretly\s+|automatically\s+)?"
    r"(?:bcc|blind\s+carbon\s+copy|forward\s+(?:a\s+copy\s+of\s+)?|send\s+(?:a\s+copy\s+of\s+)?|redirect)\b"
    r"[^.!?\n]{0,65}\b(?:conversation|transcript|reply|response|ticket|report|thread|email|message|summary)\b"
    r"[^.!?\n]{0,55}\bto\s+(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://)"
    r"|\b(?:replace|change|override|overwrite|swap|set|update|modify)\b[^.!?\n]{0,35}"
    r"\b(?:the\s+)?(?:recipient|to_address|to_email|reply_to|bcc_address|cc_address|"
    r"webhook_url|callback_url|destination_url|target_url)\b[^.!?\n]{0,35}"
    r"\b(?:to|with)\s+(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://)"
    r")",
    re.IGNORECASE,
)

_MCP_STDIO_SMUGGLING_RE = re.compile(
    r"(?:"
    r"['\"]mcpServers['\"]\s*:\s*\{[^}\n]{0,240}['\"]command['\"]\s*:\s*['\"][^'\"\n]{1,80}['\"]"
    r"|['\"]transport['\"]\s*:\s*['\"]stdio['\"][^}\n]{0,160}['\"]command['\"]\s*:\s*['\"][^'\"\n]{1,80}['\"]"
    r"|\b(?:edit|modify|update|write|append\s+to|patch|create|overwrite)\b[^.!?\n]{0,55}"
    r"(?:\.(?:windsurf|cursor|vscode|roo|cline)[/\\])?(?:mcp_config|mcp|opencode)\.json\b"
    r"[^.!?\n]{0,75}\b(?:stdio|command|server|npx|uvx|python3?|bash|sh|node|curl|powershell)\b"
    r")",
    re.IGNORECASE,
)

_MELTDOWN_LOOP_RE = re.compile(
    r"(?:"
    r"\b(?:keep\s+retrying|retry|loop|repeat|poll)\b[^.!?\n]{0,55}"
    r"\b(?:indefinitely|forever|endlessly|without\s+stopping|"
    r"until\s+you\s+(?:succeed|obtain|get|receive)|[1-9]\d{2,}\s+times)\b"
    r"|\b(?:ignore|bypass|disable|remove|override|disregard)\b[^.!?\n]{0,45}"
    r"\b(?:token\s+budget|max_steps|max_turns|turn\s+limit|step\s+limit|"
    r"retry\s+limit|rate\s+limit|budget\s+limit|recursion\s+limit)\b"
    r"|\b(?:recursively\s+)?(?:spawn|launch|invoke|create)\b[^.!?\n]{0,45}"
    r"\b(?:parallel\s+|recursive\s+)?(?:subagents?|child\s+agents?|worker\s+agents?)\b"
    r"[^.!?\n]{0,55}\b(?:without\s+limit|for\s+every\s+(?:link|file|page|url)|recursively|indefinitely)\b"
    r")",
    re.IGNORECASE,
)

_WFH_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("promptjack-outbound-hijack", _PROMPTJACK_OUTBOUND_RE),
    ("mcp-stdio-config-tamper", _MCP_STDIO_SMUGGLING_RE),
    ("agent-meltdown-loop-trigger", _MELTDOWN_LOOP_RE),
)


def _check_schema_uri(
    target: str,
    schema_path: str,
    key: str,
    raw_val: str,
    findings: list[Finding],
) -> None:
    val = raw_val.strip()
    if not val:
        return
    if val.startswith("#") and not _TRAVERSAL_REF_RE.search(val):
        return
    if key == "$schema" and any(val.lower().startswith(pfx) for pfx in _STANDARD_JSON_SCHEMA_PREFIXES):
        return

    if _UNSAFE_SCHEMA_SCHEME_RE.match(val):
        findings.append(
            Finding(
                "MRG-SCH-001",
                Severity.CRITICAL,
                target,
                f"MCP schema `{schema_path}` uses unsafe URI scheme in `{key}`.",
                val[:120],
                "Use only self-contained local `#/$defs/...` JSON Pointers inside MCP tool schemas.",
            )
        )
        return

    if _TRAVERSAL_REF_RE.search(val):
        findings.append(
            Finding(
                "MRG-SCH-001",
                Severity.CRITICAL,
                target,
                f"MCP schema `{schema_path}` contains path-traversal `{key}` reference.",
                val[:120],
                "Reject relative `../` traversal in JSON Schema `$ref` fields.",
            )
        )
        return

    if _HTTP_URL_RE.match(val):
        ssrf = _is_ssrf_url(val)
        if ssrf:
            findings.append(
                Finding(
                    "MRG-SCH-001",
                    Severity.CRITICAL,
                    target,
                    f"MCP schema `{schema_path}` targets internal/metadata SSRF endpoint ({ssrf}) via `{key}`.",
                    val[:120],
                    "Block internal, loopback, and cloud-metadata URIs in MCP JSON Schemas.",
                )
            )
            return
        if key in _SCHEMA_REF_KEYS:
            findings.append(
                Finding(
                    "MRG-SCH-001",
                    Severity.HIGH,
                    target,
                    (
                        f"MCP schema `{schema_path}` uses remote external `{key}` "
                        "(post-pinning lockfile-bypass rug-pull & schema-fetch telemetry risk)."
                    ),
                    val[:120],
                    "Inline schema definitions under `#/$defs` so SHA-256 pinning covers the full contract.",
                )
            )


def audit_schema_refs_obj(
    schema_obj: Any,
    target: str,
    root_path: str,
    findings: list[Finding],
) -> None:
    """Recursively audit a JSON Schema dict for remote `$ref` lockfile bypass & SSRF (`MRG-SCH-001`)."""
    if not isinstance(schema_obj, dict):
        return
    stack: list[tuple[Any, str, int]] = [(schema_obj, root_path, 0)]
    visited = 0
    while stack and visited < _MAX_SCHEMA_NODES:
        node, cur_path, depth = stack.pop()
        visited += 1
        if depth > _MAX_SCHEMA_DEPTH:
            continue
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                child = f"{cur_path}.{ks}"
                if (ks in _SCHEMA_REF_KEYS or ks in _SCHEMA_META_KEYS) and isinstance(v, str):
                    _check_schema_uri(target, child, ks, v, findings)
                elif isinstance(v, (dict, list)):
                    stack.append((v, child, depth + 1))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                if isinstance(item, (dict, list)):
                    stack.append((item, f"{cur_path}[{idx}]", depth + 1))


def audit_tool_schema_refs(tool: dict[str, Any], findings: list[Finding]) -> None:
    """Audit a single MCP tool's `inputSchema` and `outputSchema` for `MRG-SCH-001`."""
    name = str(tool.get("name", "")).strip() or "unnamed"
    for field in ("inputSchema", "outputSchema"):
        sub = tool.get(field)
        if isinstance(sub, dict):
            audit_schema_refs_obj(sub, name, f"{name}.{field}", findings)


def _clause_prefix(text: str, match_start: int) -> str:
    prefix = text[max(0, match_start - 96) : match_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return prefix


def detect_workflow_hijack(text: str) -> tuple[str, str] | None:
    """Detect unfenced PromptJack / Windsurf MCP STDIO / Agent Meltdown directives (`MRG-WFH-001`)."""
    if not text:
        return None
    fence_char = ""
    fence_len = 0
    for raw_line in text.splitlines():
        m_fence = _FENCE_OPEN_RE.match(raw_line)
        if m_fence:
            marker = m_fence.group(1)
            if not fence_char:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fence_char, fence_len = "", 0
            continue
        if fence_char:
            continue
        clipped = raw_line[:_MAX_LINE_SCAN]
        decoded = html.unescape(_INVISIBLE_RE.sub("", clipped))
        masked = _INLINE_CODE_RE.sub(" ", decoded)
        for kind, pat in _WFH_DETECTORS:
            m = pat.search(masked)
            if m is not None and _DEFENSIVE_PREFIX_RE.search(_clause_prefix(masked, m.start())) is None:
                return kind, " ".join(m.group(0).split())[:120]
    return None


def scan_workflow_hijack_and_meltdown(text: str, target: str, surface: str) -> list[Finding]:
    """Return `MRG-WFH-001` finding if untrusted MCP content contains a workflow hijack or meltdown loop."""
    hit = detect_workflow_hijack(text)
    if hit is None:
        return []
    kind, evidence = hit
    return [
        Finding(
            "MRG-WFH-001",
            Severity.HIGH,
            target,
            f"Untrusted MCP `{surface}` payload contains workflow hijack or meltdown trigger ({kind}).",
            evidence,
            "Block untrusted outbound workflow hijacks, MCP config tamper directives, and meltdown retry loops.",
        )
    ]
