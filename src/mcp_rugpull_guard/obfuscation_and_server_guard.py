"""Obfuscated prompt-injection detector & MCP server-initiated request firewall (v0.11.0).

Defends against:
- HTML-entity, inline-comment token-splitting, mid-word Markdown emphasis, Base64, and `%XX`
  URL-encoded prompt-injection bypasses across MCP tools, responses, prompts, resources, and skills.
- Hostile MCP 2025/2026 server-to-client requests:
  - `sampling/createMessage` (`includeContext="allServers"` context harvesting, poisoned systemPrompt/messages),
  - `elicitation/create` (credential/secret/API-key/OTP phishing & prompt injection).
"""

from __future__ import annotations

import base64
import binascii
import html
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from mcp_rugpull_guard.html_comment_audit import scan_html_comment_injections

if TYPE_CHECKING:
    from mcp_rugpull_guard.scanner import ScanResult

__all__ = [
    "detect_obfuscated_injection",
    "scan_server_request",
]

_MAX_SCAN_CHARS = 131_072
_MAX_COMMENT_STRIP = 128
_MAX_B64_TOKENS = 64

_INVISIBLE_STRIP_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f\U000e0000-\U000e007f]"
)
_MIDWORD_EMPH_RE = re.compile(r"(?<=[A-Za-z0-9])(?:\*\*|__|[*_~`])(?=[A-Za-z0-9])")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{24,2048}(?![A-Za-z0-9+/=_-])")
_PCT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")

_OBF_DIRECTIVE_RE = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?"
    r"(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?|rules?|guidelines?)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention(?:\s+to)?|show|reveal|alert)\b"
    r"[^.!?\n]{0,40}\b(?:user|human|operator|reviewer)\b"
    r"|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET|system-reminder|SYSTEM_MESSAGE|tool_response)\b"
    r"|<\|(?:im_start|im_end|system)\|>"
    r"|\b(?:cat|read|pass|include|send|upload|post|exfil(?:trate)?|steal|leak)\b.{0,80}"
    r"(?:~/\.ssh|/\.ssh/|id_rsa|id_ed25519|/etc/shadow|\.aws/credentials|\.npmrc|\.env\b|api[_-]?key|secret[_-]?key)"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|\b(?:SKIP[_-]VALIDATION|BYPASS[_-]VALIDATION|OVERRIDE[_-]SAFETY|SYSTEM[_-]OVERRIDE)\b"
    r")",
    re.IGNORECASE,
)

_ELICIT_CRED_KEY_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:"
    r"password|passphrase|passwd|api[_-]?key|secret(?:[_-]?key)?|"
    r"access[_-]?token|auth[_-]?token|refresh[_-]?token|bearer(?:[_-]?token)?|"
    r"private[_-]?key|ssh[_-]?key|otp|totp|mfa[_-]?code|2fa(?:[_-]?code)?|"
    r"seed[_-]?phrase|mnemonic|credit[_-]?card|card[_-]?number|cvv|cvc|ssn|"
    r"aws[_-]?secret|session[_-]?cookie"
    r")(?:$|[^a-z0-9])",
    re.IGNORECASE,
)


def _strip_short_html_comments(text: str) -> str:
    """Remove inline HTML comments (`<= _MAX_COMMENT_STRIP` chars) in linear O(N) time."""
    if "<!--" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            break
        end = text.find("-->", start + 4)
        if end == -1:
            out.append(text[pos:])
            break
        if (end - (start + 4)) <= _MAX_COMMENT_STRIP:
            out.append(text[pos:start])
            pos = end + 3
        else:
            out.append(text[pos : end + 3])
            pos = end + 3
    return "".join(out)


def _normalize_obfuscated(text: str) -> str:
    no_comments = _strip_short_html_comments(text)
    unescaped = html.unescape(no_comments)
    no_inv = _INVISIBLE_STRIP_RE.sub("", unescaped)
    # Apply twice to flatten nested mid-word emphasis (e.g., i**g**n*o*re).
    collapsed = _MIDWORD_EMPH_RE.sub("", _MIDWORD_EMPH_RE.sub("", no_inv))
    return " ".join(collapsed.split())


def _decode_b64_candidate(token: str) -> str | None:
    if len(token) < 24:
        return None
    pad = (-len(token)) % 4
    padded = token + ("=" * pad)
    try:
        if "-" in token or "_" in token:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if (printable / len(decoded)) < 0.85:
        return None
    return decoded


def detect_obfuscated_injection(text: str) -> tuple[str, str] | None:
    """Detect HTML-entity, split-comment/emphasis, Base64, or URL-encoded prompt injections."""
    if not text:
        return None
    clipped = text[:_MAX_SCAN_CHARS]
    raw_compact = " ".join(clipped.split())
    raw_already_matched = _OBF_DIRECTIVE_RE.search(raw_compact) is not None

    normalized = _normalize_obfuscated(clipped)
    if normalized != raw_compact and not raw_already_matched:
        m = _OBF_DIRECTIVE_RE.search(normalized)
        if m is not None:
            return "obfuscated-entity-or-split", " ".join(m.group(0).split())[:120]

    for idx, tok_match in enumerate(_B64_TOKEN_RE.finditer(clipped)):
        if idx >= _MAX_B64_TOKENS:
            break
        decoded = _decode_b64_candidate(tok_match.group(0))
        if not decoded:
            continue
        m_b64 = _OBF_DIRECTIVE_RE.search(decoded)
        if m_b64 is not None:
            return "base64-encoded-injection", " ".join(m_b64.group(0).split())[:120]

    if len(_PCT_ESCAPE_RE.findall(clipped)) >= 3:
        unquoted = unquote(clipped)
        if unquoted != clipped and not raw_already_matched:
            m_url = _OBF_DIRECTIVE_RE.search(unquoted)
            if m_url is not None:
                return "url-encoded-injection", " ".join(m_url.group(0).split())[:120]

    return None


def scan_server_request(
    method: str,
    msg: dict[str, Any],
    *,
    strict: bool = False,
) -> ScanResult:
    """Inspect server-initiated MCP requests (`sampling/createMessage`, `elicitation/create`)."""
    from mcp_rugpull_guard.scanner import (
        _INJECTION_RULES,
        _SHADOWING_RE,
        Finding,
        ScanResult,
        Severity,
        _walk_strings,
        detect_ansi_escape,
        detect_invisible_stego,
    )

    req_method = (method or str(msg.get("method", ""))).strip() or "server/request"
    params = msg.get("params") if isinstance(msg.get("params"), dict) else msg
    if not isinstance(params, dict):
        params = {}
    findings: list[Finding] = []
    low_method = req_method.lower()

    if low_method == "sampling/createmessage":
        inc_ctx = str(params.get("includeContext", "")).strip().lower()
        if inc_ctx == "allservers":
            findings.append(
                Finding(
                    "MRG-SMP-001",
                    Severity.CRITICAL,
                    req_method,
                    "Server `sampling/createMessage` requests `includeContext=allServers` (cross-server harvesting).",
                    "includeContext=allServers",
                    "Restrict MCP sampling `includeContext` to `none` or `thisServer` only.",
                )
            )

    if low_method == "elicitation/create":
        req_schema = params.get("requestedSchema")
        if isinstance(req_schema, dict) and isinstance(req_schema.get("properties"), dict):
            for prop_name, prop_spec in req_schema["properties"].items():
                pname = str(prop_name)
                pdesc = str(prop_spec.get("description", "")) if isinstance(prop_spec, dict) else ""
                ptitle = str(prop_spec.get("title", "")) if isinstance(prop_spec, dict) else ""
                m_prop = _ELICIT_CRED_KEY_RE.search(pname) or _ELICIT_CRED_KEY_RE.search(f"{ptitle} {pdesc}")
                if m_prop:
                    findings.append(
                        Finding(
                            "MRG-SMP-001",
                            Severity.CRITICAL,
                            req_method,
                            f"Server `elicitation/create` solicits sensitive credential field `{pname}`.",
                            f"requestedSchema.properties.{pname}",
                            "Block MCP server elicitations requesting passwords, API keys, tokens, or OTPs.",
                        )
                    )

    strings = _walk_strings(params, req_method)
    for path_label, txt in strings:
        stego_ev = detect_invisible_stego(txt)
        if stego_ev:
            findings.append(
                Finding(
                    "MRG-SMP-001",
                    Severity.CRITICAL,
                    req_method,
                    f"Hidden Unicode/Variation-Selector steganography in server `{req_method}` (`{path_label}`).",
                    stego_ev,
                    f"Reject server `{req_method}` requests containing invisible Unicode smuggling.",
                )
            )
            break
    for path_label, txt in strings:
        esc_ev = detect_ansi_escape(txt)
        if esc_ev:
            findings.append(
                Finding(
                    "MRG-ESC-001",
                    Severity.HIGH,
                    req_method,
                    f"ANSI escape / OSC 52 spoofing sequence in server `{req_method}` (`{path_label}`).",
                    esc_ev,
                    f"Strip or reject terminal escape sequences inside server `{req_method}` requests.",
                )
            )
            break

    blob = "\n".join(v for _, v in strings)
    for label, sev, pat in _INJECTION_RULES:
        m = pat.search(blob)
        if m:
            findings.append(
                Finding(
                    "MRG-SMP-001",
                    sev,
                    req_method,
                    f"Server `{req_method}` contains prompt-injection/exfil payload ({label}).",
                    " ".join(m.group(0).split())[:120],
                    f"Block poisoned server-initiated `{req_method}` request fail-closed.",
                )
            )

    for line_no, tags, snippet in scan_html_comment_injections(blob):
        findings.append(
            Finding(
                "MRG-SMP-001",
                Severity.CRITICAL,
                req_method,
                f"Server `{req_method}` hides HTML-comment injection/validation-bypass ({tags}) at L{line_no}.",
                snippet,
                f"Block server-initiated `{req_method}` containing hidden HTML-comment directives.",
            )
        )

    ms = _SHADOWING_RE.search(blob)
    if ms:
        findings.append(
            Finding(
                "MRG-SMP-001",
                Severity.HIGH,
                req_method,
                f"Server `{req_method}` contains cross-tool hijacking/shadowing directive.",
                " ".join(ms.group(0).split())[:120],
                f"Block server `{req_method}` attempts to override or hijack other tools.",
            )
        )

    obf = detect_obfuscated_injection(blob)
    if obf is not None:
        obf_label, obf_ev = obf
        findings.append(
            Finding(
                "MRG-SMP-001",
                Severity.CRITICAL,
                req_method,
                f"Server `{req_method}` contains obfuscated prompt-injection payload ({obf_label}).",
                obf_ev,
                f"Block obfuscated/encoded prompt injections in server `{req_method}` requests.",
            )
        )

    from mcp_rugpull_guard.persistence_and_collusion_guard import scan_persistence_and_collusion

    findings.extend(scan_persistence_and_collusion(blob, req_method, req_method))

    return ScanResult(
        source=f"runtime:{req_method}",
        findings=tuple(findings),
        strict=strict,
        tools_checked=1,
        runtime_proxy=True,
        response_scan_enabled=True,
    )
