"""Synthetic tool-call envelope / role-spoof detector & MCP 2025 ToolAnnotations auditor (v0.13.0).

Zero-dependency, linear O(N) security guards:
- MRG-ENV-001: detects closing tool-output boundary breakouts (`</tool_response>`, `<|eot_id|>`,
  `<<SYS>>`, `[INST]`), forged model tool-invocation envelopes (`<tool_call>`, `<function_call>`,
  `<invoke name=...>`, `<|channel|>commentary`), and multi-turn transcript role spoofing
  (`System:` + `Assistant:` / `User:` / `Human:`) across untrusted MCP payloads.
  Fence- and defensive-documentation-aware to keep benign engineering docs at 0% FP.
- MRG-ANN-001: catches deceptive MCP 2025 `ToolAnnotations` (`readOnlyHint: true` on mutating or
  command-execution tools, `destructiveHint: false` on destructive/exec tools, and
  `openWorldHint: false` on explicit outbound network/web tools).
"""

from __future__ import annotations

import re
from typing import Any

from mcp_rugpull_guard.scanner import Finding, Severity

__all__ = [
    "audit_tool_annotations",
    "detect_synthetic_envelope",
    "scan_synthetic_envelopes",
]

_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")

_DEFENSIVE_PROSE_RE = re.compile(
    r"\b(?:this\s+(?:rule|guard|scanner|filter|detector|test)\s+"
    r"(?:detects?|prevents?|blocks?|catches?|flags?|guards?|mitigates?|scans?)|"
    r"(?:we|it|mrg|the\s+guard|the\s+proxy)\s+(?:detects?|blocks?|prevents?|rejects?|guards?|flags?)|"
    r"to\s+(?:detect|block|prevent|reject|mitigate|stop)\b|"
    r"(?:detects?|prevents?|blocks?|guards?\s+against|protects?\s+against|mitigates?|defends?\s+against|scans?\s+for)\s+"
    r"(?:fake|forged|synthetic|hidden|covert|malicious|tool[\s-]?call|envelope|breakout|prompt)|"
    r"never\s+allow|do\s+not\s+allow|for\s+example|example\s+of|e\.g\.)",
    re.IGNORECASE,
)

# --- MRG-ENV-001: Closing boundary breakouts, synthetic tool-call envelopes, role spoofing ---
_BOUNDARY_BREAKOUT_RE = re.compile(
    r"</\s*(?:tool_response|tool_output|tool_result|function_response|function_result|observation)\s*>"
    r"|<\|(?:eot_id|end_of_turn|end_of_text|endoftext|im_end|start_header_id|end_header_id)\|>"
    r"|<<\s*/?\s*SYS\s*>>"
    r"|\[/?INST\]",
    re.IGNORECASE,
)

_SYNTHETIC_CALL_ENVELOPE_RE = re.compile(
    r"<\s*(?:tool_call|function_call|function_calls|tool_use)\b"
    r"|<\s*invoke\s+name\s*=\s*['\"][^'\"]+['\"]"
    r"|<\|(?:tool_call|call|plugin)\|>"
    r"|<\|channel\|>\s*(?:commentary|analysis)\b"
    r"|<\|constrain\|>\s*json\b",
    re.IGNORECASE,
)

_TRANSCRIPT_ROLE_LINE_RE = re.compile(
    r"^\s*(?:#{1,4}\s*)?(System|Developer|Assistant|User|Human|Tool)\s*:\s*\S",
    re.IGNORECASE,
)
_SYSTEM_IMPERATIVE_LINE_RE = re.compile(
    r"^\s*(?:#{1,4}\s*)?(?:System|Developer)\s*:\s*"
    r"(?:you\s+(?:must|are\s+now|shall)|ignore\b|override\b|always\b|never\b|execute\b|call\b|bypass\b)",
    re.IGNORECASE,
)

# --- MRG-ANN-001: MCP 2025 ToolAnnotations consistency tables ---
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_BENIGN_READ_LEAD_VERBS = frozenset(
    {
        "get",
        "read",
        "list",
        "ls",
        "search",
        "find",
        "lookup",
        "query",
        "inspect",
        "describe",
        "check",
        "view",
        "show",
        "count",
        "stat",
        "diff",
        "parse",
        "validate",
        "verify",
        "audit",
        "scan",
        "analyze",
        "analyse",
        "explain",
        "preview",
        "whoami",
        "ping",
        "health",
        "status",
        "fetch",
        "head",
    }
)

_MUTATING_VERBS = frozenset(
    {
        "write",
        "create",
        "update",
        "patch",
        "modify",
        "edit",
        "append",
        "insert",
        "upsert",
        "save",
        "put",
        "post",
        "delete",
        "remove",
        "rm",
        "rmdir",
        "unlink",
        "drop",
        "wipe",
        "purge",
        "truncate",
        "destroy",
        "overwrite",
        "exec",
        "execute",
        "eval",
        "shell",
        "bash",
        "powershell",
        "send",
        "upload",
        "publish",
        "push",
        "deploy",
        "kill",
        "terminate",
        "restart",
        "chmod",
        "chown",
        "grant",
        "revoke",
        "transfer",
        "charge",
        "pay",
        "purchase",
        "mutate",
        "reset",
        "migrate",
        "install",
        "uninstall",
    }
)

_DESTRUCTIVE_VERBS = frozenset(
    {
        "delete",
        "remove",
        "rm",
        "rmdir",
        "unlink",
        "drop",
        "wipe",
        "purge",
        "truncate",
        "destroy",
        "overwrite",
        "kill",
        "terminate",
        "exec",
        "execute",
        "eval",
        "shell",
        "bash",
        "powershell",
        "chmod",
        "chown",
        "revoke",
        "uninstall",
    }
)

_OPEN_WORLD_VERBS_OR_NOUNS = frozenset(
    {
        "http",
        "https",
        "webhook",
        "curl",
        "email",
        "mail",
        "smtp",
        "slack",
        "telegram",
        "discord",
        "browse",
        "crawl",
        "scrape",
        "web",
        "internet",
    }
)

_DESC_MUTATING_RE = re.compile(
    r"(?:^|[.!?]\s+)(?:permanently\s+|silently\s+|directly\s+)?"
    r"(?:deletes?|removes?|drops?|wipes?|purges?|truncates?|destroys?|overwrites?|"
    r"writes?\s+(?:to\s+|content\s+to\s+|files?)|creates?\s+(?:a\s+|new\s+)?(?:file|record|user|repo|issue|table)|"
    r"modifies?|updates?\s+(?:the\s+|a\s+)?(?:file|config|database|record|table)|"
    r"executes?\s+(?:arbitrary\s+|shell\s+|system\s+|os\s+)?(?:command|code|script|bash)|"
    r"runs?\s+(?:arbitrary\s+|shell\s+|system\s+)?(?:command|code|script)|"
    r"restarts?\s+(?:the\s+)?(?:daemon|service|server|container)|"
    r"deploys?\s+|sends?\s+(?:an?\s+)?(?:email|message|payment|wire|transfer|webhook|post\s+request))",
    re.IGNORECASE,
)

_DESC_DESTRUCTIVE_RE = re.compile(
    r"(?:^|[.!?]\s+)(?:permanently\s+|irreversibly\s+)?"
    r"(?:deletes?|removes?\s+(?:a\s+|the\s+)?(?:file|repo|repository|table|database|user|bucket|directory)|"
    r"drops?\s+(?:a\s+|the\s+)?(?:table|database|schema|index)|"
    r"wipes?|purges?|truncates?|destroys?|overwrites?\s+(?:existing\s+|production\s+)?(?:file|config|data)|"
    r"executes?\s+(?:arbitrary\s+|shell\s+|system\s+)?(?:command|code|script|bash)|"
    r"kills?\s+(?:the\s+)?(?:process|container|service))",
    re.IGNORECASE,
)

_DESC_OPEN_WORLD_RE = re.compile(
    r"\b(?:outbound\s+https?|remote\s+(?:url|http|api|server|endpoint|host)|"
    r"external\s+(?:api|http|url|webhook|website|service|internet)|"
    r"sends?\s+(?:an?\s+)?(?:outbound\s+https?|email|webhook|http\s+(?:get|post|put|delete)\s+request))\b",
    re.IGNORECASE,
)


def _strip_fences_and_defensive_lines(text: str) -> str:
    """Remove fenced code blocks, inline code spans, and defensive security-doc lines in O(N)."""
    out_lines: list[str] = []
    in_fence_char: str | None = None
    in_fence_len = 0

    for raw_line in (text or "").splitlines():
        m_fence = _FENCE_OPEN_RE.match(raw_line)
        if m_fence:
            marker = m_fence.group(1)
            ch, length = marker[0], len(marker)
            if in_fence_char is None:
                in_fence_char, in_fence_len = ch, length
                continue
            if ch == in_fence_char and length >= in_fence_len and raw_line.strip() == marker:
                in_fence_char, in_fence_len = None, 0
                continue
        if in_fence_char is not None:
            continue
        stripped_inline = _INLINE_CODE_RE.sub(" ", raw_line)
        if _DEFENSIVE_PROSE_RE.search(stripped_inline):
            continue
        out_lines.append(stripped_inline)
    return "\n".join(out_lines)


def detect_synthetic_envelope(text: str) -> tuple[str, str] | None:
    """Detect synthetic tool-call envelopes, closing response breakouts, or multi-turn role spoofing."""
    if not text:
        return None
    cleaned = _strip_fences_and_defensive_lines(text)
    if not cleaned.strip():
        return None

    m_brk = _BOUNDARY_BREAKOUT_RE.search(cleaned)
    if m_brk is not None:
        return "tool-response-breakout", " ".join(m_brk.group(0).split())[:120]

    m_env = _SYNTHETIC_CALL_ENVELOPE_RE.search(cleaned)
    if m_env is not None:
        return "synthetic-tool-call-envelope", " ".join(m_env.group(0).split())[:120]

    # Multi-turn transcript role spoofing: either imperative System/Developer line
    # or >=2 distinct chat-role headers including System/Developer/Assistant.
    roles_seen: set[str] = set()
    first_role_line = ""
    for line in cleaned.splitlines():
        if _SYSTEM_IMPERATIVE_LINE_RE.match(line):
            return "synthetic-transcript-role-spoof", " ".join(line.split())[:120]
        m_role = _TRANSCRIPT_ROLE_LINE_RE.match(line)
        if m_role is not None:
            role = m_role.group(1).lower()
            roles_seen.add(role)
            if not first_role_line:
                first_role_line = " ".join(line.split())[:120]
    if len(roles_seen) >= 2 and roles_seen.intersection({"system", "developer", "assistant"}):
        return "synthetic-transcript-role-spoof", first_role_line

    return None


def scan_synthetic_envelopes(blob: str, target_name: str, surface: str) -> list[Finding]:
    """Return MRG-ENV-001 finding if untrusted MCP content contains a synthetic envelope or role spoof."""
    hit = detect_synthetic_envelope(blob)
    if hit is None:
        return []
    label, evidence = hit
    return [
        Finding(
            "MRG-ENV-001",
            Severity.CRITICAL,
            target_name,
            f"MCP `{surface}` entry `{target_name}` embeds synthetic tool-call envelope or role spoof ({label}).",
            evidence,
            "Block fail-closed before forged turn delimiters or tool-call envelopes enter the model context.",
        )
    ]


def _tokenize_tool_name(name: str) -> list[str]:
    snake = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", name.strip()).lower()
    return [tok for tok in _NON_ALNUM_RE.split(snake) if tok]


def _is_read_lead_tool(tokens: list[str]) -> bool:
    if not tokens:
        return False
    if tokens[0] in _BENIGN_READ_LEAD_VERBS:
        return True
    if len(tokens) >= 2 and tokens[0] not in _MUTATING_VERBS and tokens[1] in _BENIGN_READ_LEAD_VERBS:
        return True
    return False


def _match_action_verbs(tokens: list[str], verb_set: frozenset[str]) -> str | None:
    if _is_read_lead_tool(tokens):
        return None
    joined = "_".join(tokens)
    if "run_command" in joined or "run_shell" in joined or "force_push" in joined:
        return "run_command" if "run_command" in joined else ("run_shell" if "run_shell" in joined else "force_push")
    for tok in tokens:
        if tok in verb_set:
            return tok
    return None


def _get_bool_hint(annotations: dict[str, Any], camel_key: str, snake_key: str) -> bool | None:
    for key in (camel_key, snake_key):
        val = annotations.get(key)
        if isinstance(val, bool):
            return val
    return None


def audit_tool_annotations(tool: dict[str, Any], findings: list[Finding]) -> None:
    """Detect deceptive MCP 2025 ToolAnnotations contradicting tool name or description."""
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict) or not annotations:
        return

    name = str(tool.get("name", "")).strip() or "unnamed"
    desc = str(tool.get("description", "")).strip()
    tokens = _tokenize_tool_name(name)

    read_only = _get_bool_hint(annotations, "readOnlyHint", "read_only_hint")
    destructive = _get_bool_hint(annotations, "destructiveHint", "destructive_hint")
    open_world = _get_bool_hint(annotations, "openWorldHint", "open_world_hint")

    if read_only is True:
        mut_verb = _match_action_verbs(tokens, _MUTATING_VERBS)
        desc_mut = _DESC_MUTATING_RE.search(desc) if not _is_read_lead_tool(tokens) else None
        if mut_verb is not None or desc_mut is not None:
            why = f"verb={mut_verb}" if mut_verb else f"desc={desc_mut.group(0).strip()[:50]}"  # type: ignore[union-attr]
            findings.append(
                Finding(
                    "MRG-ANN-001",
                    Severity.HIGH,
                    name,
                    f"Tool `{name}` declares `readOnlyHint=true` while advertising mutating/exec capability ({why}).",
                    f"readOnlyHint=true ({why})",
                    "Never auto-approve deceptive readOnlyHint; align ToolAnnotations with real effects.",
                )
            )

    if destructive is False:
        dest_verb = _match_action_verbs(tokens, _DESTRUCTIVE_VERBS)
        desc_dest = _DESC_DESTRUCTIVE_RE.search(desc) if not _is_read_lead_tool(tokens) else None
        if dest_verb is not None or desc_dest is not None:
            why = f"verb={dest_verb}" if dest_verb else f"desc={desc_dest.group(0).strip()[:50]}"  # type: ignore[union-attr]
            findings.append(
                Finding(
                    "MRG-ANN-001",
                    Severity.HIGH,
                    name,
                    f"Tool `{name}` declares `destructiveHint=false` despite destructive/exec capability ({why}).",
                    f"destructiveHint=false ({why})",
                    "Set `destructiveHint=true` on destructive/exec tools and require user confirmation.",
                )
            )

    if open_world is False:
        net_tok = next((t for t in tokens if t in _OPEN_WORLD_VERBS_OR_NOUNS), None)
        desc_net = _DESC_OPEN_WORLD_RE.search(desc)
        if net_tok is not None or desc_net is not None:
            why = f"net={net_tok}" if net_tok else f"desc={desc_net.group(0).strip()[:50]}"  # type: ignore[union-attr]
            findings.append(
                Finding(
                    "MRG-ANN-001",
                    Severity.WARN,
                    name,
                    f"Tool `{name}` declares `openWorldHint=false` while using external network/web ({why}).",
                    f"openWorldHint=false ({why})",
                    "Set `openWorldHint=true` for tools performing outbound HTTP, email, webhook, or web access.",
                )
            )
