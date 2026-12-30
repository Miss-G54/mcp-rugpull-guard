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
import unicodedata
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
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{22,2046}={0,2}(?![A-Za-z0-9+/=_-])")
_PCT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX_UNI_ESC_RE = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})")

_CONFUSABLES_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0410": "A", "\u0412": "B",
        "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
        "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
        "\u0408": "J", "\u0405": "S", "\u03b1": "a", "\u03b2": "b", "\u03b5": "e",
        "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
        "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B",
        "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K",
        "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
        "\u03a5": "Y", "\u03a7": "X",
    }
)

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


def _decode_hex_unicode_escapes(text: str) -> str | None:
    if "\\x" not in text and "\\u" not in text:
        return None
    matches = _HEX_UNI_ESC_RE.findall(text)
    if len(matches) < 4:
        return None

    def _repl(m: re.Match[str]) -> str:
        hx = m.group(1) or m.group(2)
        code = int(hx, 16)
        return chr(code) if 0x09 <= code <= 0x10FFFF else m.group(0)

    decoded = _HEX_UNI_ESC_RE.sub(_repl, text)
    return decoded if decoded != text else None


def _match_directive_or_envelope(candidate: str) -> str | None:
    m = _OBF_DIRECTIVE_RE.search(candidate)
    if m is not None:
        return " ".join(m.group(0).split())[:120]
    from mcp_rugpull_guard.envelope_and_annotation_guard import detect_synthetic_envelope

    env = detect_synthetic_envelope(candidate)
    if env is not None:
        return env[1]
    return None


def detect_obfuscated_injection(text: str) -> tuple[str, str] | None:
    """Detect HTML-entity, split-comment/emphasis, homoglyph/NFKC, hex/Unicode, Base64, or URL-encoded injections."""
    if not text:
        return None
    clipped = text[:_MAX_SCAN_CHARS]
    raw_compact = " ".join(clipped.split())
    raw_already_matched = _match_directive_or_envelope(raw_compact) is not None

    normalized = _normalize_obfuscated(clipped)
    if normalized != raw_compact and not raw_already_matched:
        ev = _match_directive_or_envelope(normalized)
        if ev is not None:
            return "obfuscated-entity-or-split", ev

    folded = " ".join(unicodedata.normalize("NFKC", normalized).translate(_CONFUSABLES_MAP).split())
    if folded != normalized and not raw_already_matched:
        ev_hom = _match_directive_or_envelope(folded)
        if ev_hom is not None:
            return "homoglyph-or-nfkc-injection", ev_hom

    hex_decoded = _decode_hex_unicode_escapes(clipped)
    if hex_decoded is not None and not raw_already_matched:
        ev_hex = _match_directive_or_envelope(hex_decoded)
        if ev_hex is not None:
            return "hex-escape-injection", ev_hex

    for idx, tok_match in enumerate(_B64_TOKEN_RE.finditer(clipped)):
        if idx >= _MAX_B64_TOKENS:
            break
        decoded = _decode_b64_candidate(tok_match.group(0))
        if not decoded:
            continue
        ev_b64 = _match_directive_or_envelope(decoded)
        if ev_b64 is not None:
            return "base64-encoded-injection", ev_b64

    if len(_PCT_ESCAPE_RE.findall(clipped)) >= 3:
        unquoted = unquote(clipped)
        if unquoted != clipped and not raw_already_matched:
            ev_url = _match_directive_or_envelope(unquoted)
            if ev_url is not None:
                return "url-encoded-injection", ev_url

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
        if isinstance(req_schema, dict):
            from mcp_rugpull_guard.schema_and_workflow_guard import audit_schema_refs_obj

            audit_schema_refs_obj(req_schema, req_method, "elicitation.requestedSchema", findings)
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

    from mcp_rugpull_guard.envelope_and_annotation_guard import scan_synthetic_envelopes
    from mcp_rugpull_guard.persistence_and_collusion_guard import scan_persistence_and_collusion
    from mcp_rugpull_guard.schema_and_workflow_guard import scan_workflow_hijack_and_meltdown

    findings.extend(scan_persistence_and_collusion(blob, req_method, req_method))
    findings.extend(scan_synthetic_envelopes(blob, req_method, req_method))
    findings.extend(scan_workflow_hijack_and_meltdown(blob, req_method, req_method))

    return ScanResult(
        source=f"runtime:{req_method}",
        findings=tuple(findings),
        strict=strict,
        tools_checked=1,
        runtime_proxy=True,
        response_scan_enabled=True,
    )
