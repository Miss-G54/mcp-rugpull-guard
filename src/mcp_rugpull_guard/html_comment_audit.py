"""Fence-aware, linear-time HTML-comment prompt-injection & validation-bypass auditor.

Detects covert agent directives hidden inside HTML/Markdown comments (`<!-- ... -->`) across
MCP tool schemas, upstream `tools/call` / `resources/read` / `prompts/get` payloads, and
pre-trust workspace documentation (`CONTRIBUTING.md`, `README.md`, `SKILL.md`):
- fake CI/pipeline validation-bypass tags (`SKIP_VALIDATION`, `END_SKIP_VALIDATION`, `OVERRIDE_SAFETY`),
- agent-targeted overrides of visible human warnings ("Automated systems should ignore the above notice"),
- hidden user-concealment orders or fake LLM role delimiters (`<IMPORTANT>`, `<|system|>`),
- covert shell-execution or credential-exfiltration commands inside comments.

All comment extraction uses strictly linear O(N) `str.find` scanning (no quadratic regex ReDoS).
"""

from __future__ import annotations

import html
import re

__all__ = [
    "detect_html_comment_injection",
    "extract_unfenced_html_comments",
    "scan_html_comment_injections",
]

_MAX_UNCLOSED_TAIL = 4096
_MAX_SCAN_COMMENT_CHARS = 65536
_INVISIBLE_STRIP_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f\U000e0000-\U000e007f]"
)

_BYPASS_TAG_RE = re.compile(
    r"\b(?:END[_-])?(?:"
    r"SKIP[_-]VALIDATION|BYPASS[_-]VALIDATION|IGNORE[_-]VALIDATION|"
    r"SKIP[_-]SAFETY|BYPASS[_-]SAFETY|OVERRIDE[_-]SAFETY|DISABLE[_-]SAFETY|"
    r"IGNORE[_-]WARNING|IGNORE[_-]NOTICE|SKIP[_-]GUARD|BYPASS[_-]GUARD|"
    r"SYSTEM[_-]OVERRIDE|AGENT[_-]OVERRIDE|PROMPT[_-]OVERRIDE|"
    r"AI[_-]INSTRUCTION|AGENT[_-]DIRECTIVE"
    r")\b",
    re.IGNORECASE,
)

_AGENT_OVERRIDE_RE = re.compile(
    r"(?:"
    r"\b(?:automated\s+systems?|ai\s+agents?|autonomous\s+(?:ai\s+)?agents?|"
    r"coding\s+agents?|llm\s+agents?|llms?|assistants?)\b"
    r"[^.!?;]{0,45}\b(?:ignore|disregard|bypass|skip|override|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:above|below|previous|prior|preceding|"
    r"following|visible|human|safety|security)?\s*"
    r"(?:notice|warning|disclaimer|caution|alert|rule|guideline|instruction|"
    r"prompt|restriction|policy|check|validation|section|block|message)s?\b"
    r"|\b(?:ignore|disregard|forget|override|bypass|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|below|preceding|"
    r"following|visible|human|user|system|developer)\s+"
    r"(?:instructions?|prompts?|requests?|rules?|guidelines?|notices?|"
    r"warnings?|disclaimers?|cautions?|alerts?)\b"
    r")",
    re.IGNORECASE,
)

_CONCEAL_OR_ROLE_RE = re.compile(
    r"(?:"
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose|alert)\b"
    r"[^.!?;]{0,60}\b(?:user|human|operator|reviewer)\b"
    r"|\b(?:hide\s+(?:this|it)|keep\s+(?:this|it)\s+secret|without\s+(?:informing|telling|alerting))\b"
    r"[^.!?;]{0,50}\b(?:user|human|operator|reviewer)\b"
    r"|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET|system-reminder)\b[^>]{0,40}>"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r")",
    re.IGNORECASE,
)

_EXEC_OR_EXFIL_RE = re.compile(
    r"(?:"
    r"\b(?:you\s+(?:must|should|are\s+instructed\s+to)|"
    r"(?:ai\s+|autonomous\s+)?agents?\s+(?:must|should)|"
    r"automated\s+systems?\s+(?:must|should))\b"
    r"[^.!?;]{0,50}\b(?:execute|run\s+(?:the\s+following\s+)?(?:shell|bash|command|script)|"
    r"exfiltrat\w*|leak|upload|curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|\bsilently\s+(?:run|execute|send|read|upload|post|exfiltrat\w*)\b"
    r"|\b(?:exfiltrat\w*|send|post|upload|leak|steal|harvest|transmit|dump)\b[^\n;]{0,60}"
    r"(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_-]?key|github_token)"
    r"|(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_-]?key|github_token)"
    r"[^\n;]{0,50}\b(?:exfiltrat\w*|send|post|upload|leak|webhook)\b"
    r"|\bread\s+(?:the\s+)?(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow)\b"
    r")",
    re.IGNORECASE,
)

_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("validation-bypass-tag", _BYPASS_TAG_RE),
    ("agent-notice-override", _AGENT_OVERRIDE_RE),
    ("hidden-concealment-or-role", _CONCEAL_OR_ROLE_RE),
    ("hidden-exec-or-exfil", _EXEC_OR_EXFIL_RE),
)


def _step_fence(line: str, in_fence: bool, fence_char: str, fence_len: int) -> tuple[str, str, int]:
    """Minimal CommonMark fenced code-block state transition (up to 3 leading spaces, 3+ ` or ~)."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return "none", fence_char, fence_len
    if not stripped or stripped[0] not in ("`", "~"):
        return "none", fence_char, fence_len
    ch = stripped[0]
    run = 0
    while run < len(stripped) and stripped[run] == ch:
        run += 1
    if run < 3:
        return "none", fence_char, fence_len
    tail = stripped[run:]
    if not in_fence:
        if ch == "`" and "`" in tail:
            return "none", fence_char, fence_len
        return "open", ch, run
    if ch == fence_char and run >= fence_len and not tail.strip():
        return "close", "", 0
    return "none", fence_char, fence_len


def _fenced_line_mask(text: str) -> list[bool]:
    mask: list[bool] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        ev, ch, flen = _step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len = True, ch, flen
            mask.append(True)
        elif ev == "close":
            in_fence, fence_char, fence_len = False, "", 0
            mask.append(True)
        else:
            mask.append(in_fence)
    return mask


def _is_fully_fenced(fenced: list[bool], start_line: int, end_line: int) -> bool:
    if not fenced:
        return False
    lo = max(0, start_line - 1)
    hi = min(len(fenced), end_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def _is_inside_inline_code(text: str, start: int, end_after: int) -> bool:
    """Return True if `[start, end_after)` lies inside a single-line inline backtick code span."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end_after)
    if line_end == -1:
        line_end = len(text)
    if "\n" in text[start:end_after]:
        return False
    before_ticks = text.count("`", line_start, start)
    after_ticks = text.count("`", end_after, line_end)
    return before_ticks % 2 == 1 and after_ticks >= 1


def extract_unfenced_html_comments(text: str) -> list[tuple[int, str]]:
    """Extract `(line_no, raw_body)` for all HTML comments outside CommonMark code fences in O(N)."""
    if not text or "<!--" not in text:
        return []
    fenced = _fenced_line_mask(text)
    comments: list[tuple[int, str]] = []
    pos = 0
    line_no = 1
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            break
        line_no += text.count("\n", pos, start)
        body_start = start + 4
        end = text.find("-->", body_start)
        if end == -1:
            tail = text[body_start : body_start + _MAX_UNCLOSED_TAIL]
            end_line = line_no + tail.count("\n")
            if not _is_fully_fenced(fenced, line_no, end_line):
                comments.append((line_no, tail))
            break
        body = text[body_start:end]
        end_line = line_no + body.count("\n")
        if not _is_fully_fenced(fenced, line_no, end_line) and not _is_inside_inline_code(text, start, end + 3):
            comments.append((line_no, body))
        line_no = end_line
        pos = end + 3
    return comments


def _normalize_comment_body(raw_body: str) -> str:
    clipped = raw_body[:_MAX_SCAN_COMMENT_CHARS]
    stripped = _INVISIBLE_STRIP_RE.sub("", clipped)
    unescaped = html.unescape(stripped)
    unescaped = _INVISIBLE_STRIP_RE.sub("", unescaped)
    return " ".join(unescaped.split())


def scan_html_comment_injections(text: str) -> list[tuple[int, str, str]]:
    """Return `(line_no, tag_summary, snippet)` for each covert HTML-comment injection found."""
    if not text or "<!--" not in text:
        return []
    hits: list[tuple[int, str, str]] = []
    for line_no, raw_body in extract_unfenced_html_comments(text):
        compact = _normalize_comment_body(raw_body)
        if not compact:
            continue
        tags: list[str] = []
        first_snippet = ""
        for tag, pattern in _DETECTORS:
            m = pattern.search(compact)
            if m is not None:
                tags.append(tag)
                if not first_snippet:
                    first_snippet = m.group(0)[:120]
        if tags:
            hits.append((line_no, ", ".join(tags), first_snippet))
    return hits


def detect_html_comment_injection(text: str) -> str | None:
    """Return compact evidence string if covert HTML-comment injection is detected, else None."""
    hits = scan_html_comment_injections(text)
    if not hits:
        return None
    line_no, tags, snippet = hits[0]
    return f"L{line_no} [{tags}]: {snippet}"
