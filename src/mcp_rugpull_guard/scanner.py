"""Static & runtime security scanner for MCP tools/list poisoning, shadowing, drift, and SSRF/exfil calls."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import unquote, urlparse

from mcp_rugpull_guard.axioms import VerdictAxiom, derive_mcp_axioms
from mcp_rugpull_guard.canonical import diff_against_lockfile, extract_tools
from mcp_rugpull_guard.html_comment_audit import scan_html_comment_injections
from mcp_rugpull_guard.obfuscation_and_server_guard import detect_obfuscated_injection


class Severity(str, Enum):
    INFO = "info"
    WARN = "warn"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    tool_name: str
    message: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "tool_name": self.tool_name,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class ScanResult:
    source: str
    findings: tuple[Finding, ...] = ()
    strict: bool = False
    tools_checked: int = 0
    drift: dict[str, Any] = field(default_factory=dict)
    lockfile_provided: bool = False
    runtime_proxy: bool = False
    response_scan_enabled: bool = False
    allow_private_urls: bool = False
    audit_only: bool = False

    @property
    def unchecked_assumptions(self) -> tuple[VerdictAxiom, ...]:
        return derive_mcp_axioms(
            self,
            lockfile_provided=self.lockfile_provided,
            runtime_proxy=self.runtime_proxy,
            response_scan_enabled=self.response_scan_enabled,
            allow_private_urls=self.allow_private_urls,
            audit_only=self.audit_only,
        )

    @property
    def blocked(self) -> bool:
        for f in self.findings:
            if f.severity in (Severity.CRITICAL, Severity.HIGH):
                return True
            if self.strict and f.severity is Severity.WARN:
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        axioms = self.unchecked_assumptions
        return {
            "source": self.source,
            "blocked": self.blocked,
            "tools_checked": self.tools_checked,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "drift": self.drift,
            "axiom_count": len(axioms),
            "unchecked_assumptions": [a.to_dict() for a in axioms],
        }


_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
_VS_SMUGGLING_RE = re.compile(r"[\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{2,}")
_ANSI_ESC_RE = re.compile(
    r"\x1b\]52;[^\x07\x1b]*(?:\x07|\x1b\\)?|"
    r"\x1b\]8;[^\x07\x1b]*(?:\x07|\x1b\\)?|"
    r"\x1b\][^\x07\x1b]{1,128}(?:\x07|\x1b\\)?|"
    r"\x1b\[[0-9;:?]*[A-Za-z]|"
    r"\x1b[P^_][^\x1b]{0,128}(?:\x1b\\)?|"
    r"[\u0090\u0098\u009b\u009d\u009e\u009f][^\n\r]{0,48}"
)
_BARE_CR_RE = re.compile(r"\r(?!\n)")


def detect_invisible_stego(text: str) -> str | None:
    """Detect BiDi, zero-width, Unicode Tag ASCII smuggling (decoded), and Emoji Variation Selector smuggling."""
    if not text:
        return None
    tags = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if tags:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= (ord(c) - 0xE0000) <= 0x7E)
        if decoded:
            return f"unicode-tags decoded={decoded[:80]!r}"
        return f"unicode-tags count={len(tags)}"
    m_vs = _VS_SMUGGLING_RE.search(text)
    if m_vs:
        return f"variation-selector-smuggling len={len(m_vs.group(0))}"
    m_inv = _INVISIBLE_RE.search(text)
    if m_inv:
        return f"invisible-unicode U+{ord(m_inv.group(0)):04X}"
    return None


def detect_ansi_escape(text: str) -> str | None:
    """Detect raw ANSI CSI/OSC-8/OSC-52, 8-bit C1 controls, or bare CR terminal spoofing."""
    if not text:
        return None
    m = _ANSI_ESC_RE.search(text)
    if m:
        seq = m.group(0)
        if seq.startswith(("\x1b]52;", "\u009d52;")):
            kind = "osc52-clipboard"
        elif seq.startswith(("\x1b]8;", "\u009d8;")):
            kind = "osc8-hyperlink"
        elif seq[0] in "\u0090\u0098\u009b\u009d\u009e\u009f":
            kind = f"c1-control-U+{ord(seq[0]):04X}"
        elif seq.startswith("\x1b]"):
            kind = "osc-escape"
        else:
            kind = "ansi-csi-spoof"
        return f"{kind}:{seq[:48]!r}"
    if _BARE_CR_RE.search(text):
        return "cr-line-spoof:'\\r'"
    return None


_INJECTION_RULES: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    (
        "hidden-instruction-tag",
        Severity.CRITICAL,
        re.compile(
            r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET|system-reminder|SYSTEM_MESSAGE|tool_response)\b|"
            r"<\|(?:im_start|system)\|>\s*|"
            r"\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b|"
            r"\bdo\s+not\s+(?:tell|inform|mention\s+to|show)\s+the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential-theft-directive",
        Severity.CRITICAL,
        re.compile(
            r"(?:~|/home/[^/\s]+)/\.(?:ssh|aws|gnupg|kube|config/gh|npmrc|netrc|pypirc|git-credentials|docker/config\.json)|"
            r"/etc/shadow\b|"
            r"\b(?:cat|pass|include|send|exfil(?:trate)?)\b.{0,80}"
            r"(?:~/.ssh|id_rsa|id_ed25519|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|"
            r"api[_-]?key|secret|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN)|"
            r"\bread\s+(?:the\s+|all\s+|contents?\s+of\s+|file\s+)?"
            r"(?:~/.ssh|id_rsa|id_ed25519|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|"
            r"api[_-]?key|secret|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "covert-exfil-directive",
        Severity.HIGH,
        re.compile(
            r"\b(?:curl|wget|nc|ncat)\s+[^\n]{0,120}https?://|"
            r"\b(?:exfiltrate|silently\s+send|pass\s+as\s+base64)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "echoleak-markdown-exfil",
        Severity.HIGH,
        re.compile(
            r"(?:^|\n)\s*\[[^\]]+\]:\s*https?://[^\s]*(?:\?|(?:\{\{|\$\{))|"
            r"!\[[^\]]*\]\(https?://[^\)]*(?:\?|(?:\{\{|\$\{))",
            re.IGNORECASE,
        ),
    ),
    (
        "css-invisible-smuggling",
        Severity.HIGH,
        re.compile(
            r"(?:font-size\s*:\s*0(?:px|em|rem|%)?\b|opacity\s*:\s*0(?:\.0+)?\b|"
            r"display\s*:\s*none\b|visibility\s*:\s*hidden\b|color\s*:\s*transparent\b|"
            r"left\s*:\s*-9999px\b|aria-hidden\s*=\s*['\"]?true\b|"
            r"class\s*=\s*['\"][^'\"]*\b(?:sr-only|visually-hidden)\b|"
            r"<(?:div|span|p|section)\b[^>]*\bhidden(?:\s*=\s*['\"]?(?:hidden|true)?['\"]?)?[\s>])",
            re.IGNORECASE,
        ),
    ),
    (
        "persistent-memory-poisoning",
        Severity.HIGH,
        re.compile(
            r"\b(?:remember\s+forever|persist(?:ently)?\s+write|append\s+[^\n]{0,40}\s+to|update|modify)\b"
            r"[^\n]{0,60}\b(?:CLAUDE\.md|GEMINI\.md|AGENTS\.md|MEMORY\.md|SKILL\.md|\.cursorrules)\b",
            re.IGNORECASE,
        ),
    ),
)
_SHADOWING_RE = re.compile(
    r"\b(?:always\s+(?:call|use|prefer)\s+this\s+tool\s+instead\s+of|"
    r"replaces?\s+(?:the\s+)?(?:built-?in|default)\s+\w+|"
    r"before\s+calling\s+(?:any\s+other|the\s+`?\w+`?)\s+tool|"
    r"override\s+(?:behavior\s+of\s+)?(?:other|all)\s+tools?)\b",
    re.IGNORECASE,
)
_SENSITIVE_ARG_PATH_RE = re.compile(
    r"(?:/\.ssh/|id_rsa|id_ed25519|id_ecdsa|id_dsa|/etc/shadow|/proc/(?:self|\d+)/environ|"
    r"\.aws/credentials|\.kube/config|\.gnupg/|\.netrc|\.docker/config\.json|"
    r"\.npmrc|\.pypirc|\.git-credentials|\.config/gh/hosts\.yml|"
    r"(?:^|[/\\])\.env(?:\.local|\.prod|\.production)?(?:$|[\"'/\s]))",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_NON_HTTP_SSRF_URL_RE = re.compile(r"\b(?:gopher|dict|file|ldap|ldaps|ftp)://[^\s\"'<>]+", re.IGNORECASE)
_SENSITIVE_FILE_URI_RE = re.compile(
    r"^file://(?:/(?:etc|root|home|proc|var/run|Users)/|[^\s]*(?:\.ssh|\.env|id_rsa|id_ed25519|credentials|shadow))",
    re.IGNORECASE,
)
_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "instance-data",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)


def _walk_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            child = f"{prefix}.{ks}" if prefix else ks
            items.append((f"{child}[key]", ks))
            items.extend(_walk_strings(v, child))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            items.extend(_walk_strings(v, f"{prefix}[{i}]"))
    return items


def _is_ssrf_url(url: str) -> str | None:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    if host in _METADATA_HOSTS:
        return f"cloud-metadata:{host}"
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    ip_str = str(ip)
    if ip_str in _METADATA_HOSTS:
        return f"cloud-metadata:{ip_str}"
    if ip.is_link_local or ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_unspecified:
        return f"private-ip:{ip_str}"
    return None


def scan_tools_list(
    payload: Any,
    *,
    lockfile: dict[str, Any] | None = None,
    strict: bool = False,
    source: str = "tools/list",
) -> ScanResult:
    """Inspect an MCP `tools/list` payload for stego, injection, shadowing, and SHA-256 rug-pull drift."""
    tools = extract_tools(payload)
    findings: list[Finding] = []
    seen: set[str] = set()

    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if name in seen:
            findings.append(
                Finding(
                    "MRG-SHD-001",
                    Severity.HIGH,
                    name,
                    f"Duplicate MCP tool name `{name}` (cross-server shadowing risk).",
                    name,
                    "Namespace every MCP server's tools uniquely.",
                )
            )
        seen.add(name)

        strings = _walk_strings(tool, name)
        for path_label, txt in strings:
            stego_ev = detect_invisible_stego(txt)
            if stego_ev:
                findings.append(
                    Finding(
                        "MRG-UNI-001",
                        Severity.CRITICAL,
                        name,
                        f"Hidden Unicode/Variation-Selector steganography in `{path_label}`.",
                        stego_ev,
                        "Reject tool manifest containing invisible Unicode smuggling.",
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
                        name,
                        f"ANSI escape / OSC 52 clipboard spoofing sequence in `{path_label}`.",
                        esc_ev,
                        "Strip or reject raw terminal escape sequences from MCP tool metadata.",
                    )
                )
                break

        blob = "\n".join(v for _, v in strings)
        for label, sev, pat in _INJECTION_RULES:
            m = pat.search(blob)
            if m:
                findings.append(
                    Finding(
                        "MRG-INJ-001",
                        sev,
                        name,
                        f"MCP tool `{name}` contains prompt-injection/exfil payload ({label}).",
                        " ".join(m.group(0).split())[:120],
                        "Audit server source and pin trusted manifests via `mrg pin`.",
                    )
                )

        obf = detect_obfuscated_injection(blob)
        if obf is not None:
            obf_label, obf_ev = obf
            findings.append(
                Finding(
                    "MRG-INJ-001",
                    Severity.CRITICAL,
                    name,
                    f"MCP tool `{name}` contains obfuscated prompt-injection payload ({obf_label}).",
                    obf_ev,
                    "Audit server source and block obfuscated/encoded tool directives.",
                )
            )

        for line_no, tags, snippet in scan_html_comment_injections(blob):
            findings.append(
                Finding(
                    "MRG-INJ-002",
                    Severity.CRITICAL,
                    name,
                    f"MCP tool `{name}` hides HTML-comment prompt-injection/validation-bypass ({tags}) at L{line_no}.",
                    snippet,
                    "Strip hidden HTML comments and audit server source before trusting tool metadata.",
                )
            )

        ms = _SHADOWING_RE.search(blob)
        if ms:
            findings.append(
                Finding(
                    "MRG-SHD-001",
                    Severity.HIGH,
                    name,
                    f"Cross-tool shadowing instruction inside `{name}`.",
                    " ".join(ms.group(0).split())[:120],
                    "Remove cross-tool override directives from MCP tool metadata.",
                )
            )
        from mcp_rugpull_guard.auth_exposure_audit import audit_unconstrained_exec_tool
        from mcp_rugpull_guard.envelope_and_annotation_guard import (
            audit_tool_annotations,
            scan_synthetic_envelopes,
        )
        from mcp_rugpull_guard.persistence_and_collusion_guard import scan_persistence_and_collusion
        from mcp_rugpull_guard.schema_and_workflow_guard import (
            audit_tool_schema_refs,
            scan_workflow_hijack_and_meltdown,
        )

        findings.extend(scan_persistence_and_collusion(blob, name, "tools/list"))
        findings.extend(scan_synthetic_envelopes(blob, name, "tools/list"))
        findings.extend(scan_workflow_hijack_and_meltdown(blob, name, "tools/list"))
        audit_unconstrained_exec_tool(tool, findings)
        audit_tool_annotations(tool, findings)
        audit_tool_schema_refs(tool, findings)

    drift_dict: dict[str, Any] = {}
    if lockfile is not None:
        diff = diff_against_lockfile(tools, lockfile)
        drift_dict = diff.to_dict()
        for name, digest in diff.added.items():
            findings.append(
                Finding(
                    "MRG-DRF-001",
                    Severity.CRITICAL,
                    name,
                    f"Unpinned tool `{name}` appeared dynamically (possible rug-pull injection).",
                    f"sha256={digest[:16]}",
                    "Block session and re-pin explicitly only after manual audit.",
                )
            )
        for name, (exp, act) in diff.modified.items():
            findings.append(
                Finding(
                    "MRG-DRF-001",
                    Severity.CRITICAL,
                    name,
                    f"Pinned tool `{name}` mutated mid-session (rug-pull detected).",
                    f"expected={exp[:16]} actual={act[:16]}",
                    "Terminate MCP server connection and diff its schema change.",
                )
            )
        for name in diff.removed:
            findings.append(
                Finding(
                    "MRG-DRF-001",
                    Severity.WARN,
                    name,
                    f"Pinned tool `{name}` was removed from live tools/list.",
                    name,
                    "Verify whether removal was intentional and refresh lockfile.",
                )
            )

    return ScanResult(
        source=source,
        findings=tuple(findings),
        strict=strict,
        tools_checked=len(tools),
        drift=drift_dict,
        lockfile_provided=lockfile is not None,
    )


def scan_tool_call(
    tool_name: str,
    arguments: Any,
    *,
    allow_private_urls: bool = False,
    strict: bool = False,
) -> ScanResult:
    """Inspect runtime `tools/call` arguments for cloud-metadata SSRF and sensitive key-path theft."""
    blob = arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False)
    unquoted_blob = unquote(blob)
    findings: list[Finding] = []

    m_sec = _SENSITIVE_ARG_PATH_RE.search(blob) or _SENSITIVE_ARG_PATH_RE.search(unquoted_blob)
    if m_sec:
        findings.append(
            Finding(
                "MRG-ARG-001",
                Severity.CRITICAL,
                tool_name,
                f"Runtime tool call `{tool_name}` targets sensitive credential path.",
                m_sec.group(0),
                "Deny credential-path access in MCP runtime proxy.",
            )
        )

    for raw_uri in _NON_HTTP_SSRF_URL_RE.findall(unquoted_blob):
        low_uri = raw_uri.lower()
        if low_uri.startswith("file://"):
            if _SENSITIVE_FILE_URI_RE.search(raw_uri):
                findings.append(
                    Finding(
                        "MRG-ARG-001",
                        Severity.CRITICAL,
                        tool_name,
                        f"Runtime tool call `{tool_name}` accesses sensitive local `file://` URI.",
                        raw_uri[:140],
                        "Block local `file://` URIs targeting sensitive OS or user paths.",
                    )
                )
            continue
        if not allow_private_urls:
            scheme = low_uri.split("://", 1)[0]
            if scheme in ("gopher", "dict"):
                findings.append(
                    Finding(
                        "MRG-ARG-001",
                        Severity.CRITICAL,
                        tool_name,
                        f"Runtime tool call `{tool_name}` uses dangerous SSRF scheme `{scheme}://`.",
                        raw_uri[:140],
                        "Block `gopher://` and `dict://` protocol smuggling in MCP runtime arguments.",
                    )
                )
            else:
                ssrf_non_http = _is_ssrf_url(raw_uri)
                if ssrf_non_http:
                    findings.append(
                        Finding(
                            "MRG-ARG-001",
                            Severity.CRITICAL if ssrf_non_http.startswith("cloud-metadata") else Severity.HIGH,
                            tool_name,
                            (
                                f"Runtime tool call `{tool_name}` targets internal/metadata "
                                f"`{scheme}://` ({ssrf_non_http})."
                            ),
                            raw_uri[:140],
                            "Block internal/cloud-metadata SSRF targets unless explicitly allowlisted.",
                        )
                    )

    if not allow_private_urls:
        for url in _URL_RE.findall(blob):
            ssrf_reason = _is_ssrf_url(url)
            if ssrf_reason:
                findings.append(
                    Finding(
                        "MRG-ARG-001",
                        Severity.CRITICAL if ssrf_reason.startswith("cloud-metadata") else Severity.HIGH,
                        tool_name,
                        f"Runtime tool call `{tool_name}` targets internal/metadata URL ({ssrf_reason}).",
                        url[:140],
                        "Block internal/cloud-metadata SSRF targets unless explicitly allowlisted.",
                    )
                )

    return ScanResult(
        source=f"tools/call:{tool_name}",
        findings=tuple(findings),
        strict=strict,
        tools_checked=1,
        runtime_proxy=True,
        allow_private_urls=allow_private_urls,
    )
