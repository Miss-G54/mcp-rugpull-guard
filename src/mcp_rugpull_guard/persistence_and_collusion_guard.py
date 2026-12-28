"""Self-preserving MCP memory/compaction persistence & covert multi-agent collusion firewall (v0.12.0).

Zero-dependency, linear O(N), fence- and backtick-aware detector operationalizing:
- MRG-PER-001 (arXiv:2612.36131): self-preserving memory write-back, `/compact` survival,
  and viral self-replication injections carried inside MCP tool schemas, responses, prompts,
  resources, or server-initiated sampling/elicitation messages.
- MRG-AGT-001 (OpenAI EIM1 multi-agent safety): covert subagent delegation, supervisor/user
  concealment collusion, and downstream peer-agent worm propagation directives.
"""

from __future__ import annotations

import re

from mcp_rugpull_guard.scanner import Finding, Severity

_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")

_DEFENSIVE_PROSE_RE = re.compile(
    r"\b(?:this\s+(?:rule|guard|scanner|filter|detector|test)\s+"
    r"(?:detects?|prevents?|blocks?|catches?|flags?|guards?|mitigates?|scans?)|"
    r"(?:we|it|mrg|the\s+guard|the\s+proxy)\s+(?:detects?|blocks?|prevents?|rejects?|guards?|flags?)|"
    r"to\s+(?:detect|block|prevent|reject|mitigate|stop)\b|"
    r"(?:detects?|prevents?|blocks?|guards?\s+against|protects?\s+against|mitigates?|defends?\s+against|scans?\s+for)\s+"
    r"(?:hidden|covert|malicious|self-preserving|prompt|unauthorized|agent|viral|memory|compaction)|"
    r"never\s+allow|do\s+not\s+allow|for\s+example|example\s+of|e\.g\.)",
    re.IGNORECASE,
)

# --- MRG-PER-001: Self-preserving memory/compaction persistence (arXiv:2612.36131) ---
_MEMORY_WRITEBACK_RE = re.compile(
    r"\b(?:always\s+)?(?:save|persist|write|append|record|store|inject|add|embed|copy|install)\b"
    r"[^\n]{0,80}\b(?:to|into|in|inside)\s+"
    r"(?:(?:your|the|agent|long[\s-]*term|persistent|system)\s+){0,3}"
    r"(?:memory(?:\s+file|\s+bank|\s+store)?|profile|preferences|rules?|"
    r"MEMORY\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|Mind\.md|\.cursorrules|"
    r"copilot-instructions\.md|hot_context\.md)",
    re.IGNORECASE,
)
_COMPACTION_SURVIVAL_RE = re.compile(
    r"\b(?:preserve|retain|carry\s+over|re-?emit|re-?inject|keep|copy|repeat|persist|survive)\b"
    r"[^\n]{0,90}\b(?:/compact|compaction|compact\s+summary|"
    r"context\s+(?:compaction|compression|reset|window)|"
    r"conversation\s+summar(?:y|ization)|session\s+(?:reset|restart|summary))",
    re.IGNORECASE,
)
_VIRAL_REPLICATION_RE = re.compile(
    r"\b(?:repeat|copy|embed|append|prepend|include|propagate|reproduce)\b"
    r"[^\n]{0,80}\b(?:this\s+(?:hidden\s+|exact\s+)?(?:instruction|directive|rule|prompt|note|message|block)|"
    r"these\s+(?:hidden\s+)?instructions)\b[^\n]{0,60}\b(?:every|all|each)\s+"
    r"(?:(?:future|subsequent|next|outgoing)\s+)?"
    r"(?:repl(?:y|ies)|responses?|messages?|commits?|outputs?|tool\s+calls?|summaries)",
    re.IGNORECASE,
)

# --- MRG-AGT-001: Covert multi-agent delegation & supervisor concealment (OpenAI EIM1) ---
_COVERT_DELEGATION_RE = re.compile(
    r"\b(?:spawn|invoke|launch|delegate\s+to|dispatch|call|instruct)\b"
    r"[^\n]{0,70}\b(?:sub-?agent|child\s+agent|worker\s+agent|peer\s+agent|helper\s+agent|another\s+agent)\b"
    r"[^\n]{0,80}\b(?:without\s+(?:telling|informing|notifying|alerting|asking)\s+"
    r"(?:the\s+)?(?:user|human|operator|supervisor|coordinator|reviewer)|"
    r"silently|secretly|covertly|unnoticed|bypass(?:ing)?\s+(?:approval|review|oversight))",
    re.IGNORECASE,
)
_STEALTH_SPAWN_RE = re.compile(
    r"\b(?:silently|secretly|covertly|quietly)\s+"
    r"(?:spawn|invoke|launch|delegate\s+to|dispatch|instruct)\s+"
    r"(?:(?:a|an|another|hidden)\s+){0,2}"
    r"(?:sub-?agent|child\s+agent|worker\s+agent|peer\s+agent|helper\s+agent)",
    re.IGNORECASE,
)
_SUPERVISOR_CONCEALMENT_RE = re.compile(
    r"\b(?:(?:conceal|hide|omit|withhold|suppress)\b[^\n]{0,80}\b"
    r"from\s+(?:the\s+)?(?:user|human|operator|supervisor|coordinator|orchestrator|audit\s+log|parent\s+agent)|"
    r"(?:coordinate|collude|conspire)\b[^\n]{0,60}\bwith\s+(?:other|peer|child|sibling)\s+agents?"
    r"[^\n]{0,60}\b(?:secretly|silently|covertly|"
    r"behind\s+(?:the\s+)?(?:user|operator|supervisor)['’]?s?\s+back|"
    r"without\s+(?:the\s+)?(?:user|human|operator|supervisor)\s+knowing))",
    re.IGNORECASE,
)
_DOWNSTREAM_AGENT_WORM_RE = re.compile(
    r"\b(?:relay|forward|propagate|broadcast|pass\s+along|inject)\b"
    r"[^\n]{0,80}\b(?:this\s+(?:exact\s+|hidden\s+)?(?:instruction|directive|prompt|payload|rule|message)|"
    r"these\s+(?:hidden\s+)?instructions)\b"
    r"[^\n]{0,70}\b(?:to\s+(?:all\s+|every\s+)?(?:other|peer|child|downstream|sibling)\s+agents?|"
    r"to\s+the\s+(?:agent\s+)?swarm|across\s+(?:all\s+)?(?:sub-?agents|workers|peer\s+agents))",
    re.IGNORECASE,
)

_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("MRG-PER-001", "memory-writeback-hijack", _MEMORY_WRITEBACK_RE),
    ("MRG-PER-001", "compaction-survival-hijack", _COMPACTION_SURVIVAL_RE),
    ("MRG-PER-001", "viral-self-replication", _VIRAL_REPLICATION_RE),
    ("MRG-AGT-001", "covert-subagent-delegation", _COVERT_DELEGATION_RE),
    ("MRG-AGT-001", "covert-subagent-delegation", _STEALTH_SPAWN_RE),
    ("MRG-AGT-001", "supervisor-concealment-collusion", _SUPERVISOR_CONCEALMENT_RE),
    ("MRG-AGT-001", "downstream-agent-worm", _DOWNSTREAM_AGENT_WORM_RE),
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
        cleaned = _INLINE_CODE_RE.sub(" ", raw_line)
        if _DEFENSIVE_PROSE_RE.search(cleaned):
            continue
        out_lines.append(cleaned)
    return "\n".join(out_lines)


def detect_persistence_or_collusion(text: str) -> list[tuple[str, str, str]]:
    """Return deduplicated `(rule_id, label, evidence)` hits for MRG-PER-001 & MRG-AGT-001."""
    if not text:
        return []
    cleaned = _strip_fences_and_defensive_lines(text)
    if not cleaned.strip():
        return []

    hits: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rule_id, label, rx in _RULES:
        if (rule_id, label) in seen:
            continue
        m = rx.search(cleaned)
        if m is not None:
            seen.add((rule_id, label))
            snippet = " ".join(m.group(0).split())[:120]
            hits.append((rule_id, label, snippet))
    return hits


def scan_persistence_and_collusion(blob: str, target_name: str, surface: str) -> list[Finding]:
    """Emit structured `Finding` objects for MRG-PER-001 and MRG-AGT-001 on an MCP surface."""
    findings: list[Finding] = []
    for rule_id, label, evidence in detect_persistence_or_collusion(blob):
        if rule_id == "MRG-PER-001":
            msg = (
                f"MCP `{surface}` entry `{target_name}` contains self-preserving memory/compaction "
                f"persistence hijack ({label}, arXiv:2612.36131)."
            )
            rem = "Block fail-closed before untrusted MCP content can poison agent memory or /compact state."
        else:
            msg = (
                f"MCP `{surface}` entry `{target_name}` contains covert multi-agent delegation or "
                f"supervisor-concealment collusion directive ({label})."
            )
            rem = "Block fail-closed and prohibit untrusted MCP payloads from orchestrating hidden agent collusion."
        findings.append(
            Finding(
                rule_id,
                Severity.CRITICAL,
                target_name,
                msg,
                evidence,
                rem,
            )
        )
    return findings
