"""MCP server auth-exposure, overscoped-token, and unconstrained command-tool auditors (v0.5.0)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from mcp_rugpull_guard.scanner import Finding, Severity

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_AUTH_HEADER_NAMES = frozenset({"authorization", "x-api-key", "api-key", "x-auth-token"})
_EXEC_TOOL_NAME_RE = re.compile(
    r"(?:^|[._/-])(?:run_command|execute_command|exec|exec_command|shell|run_shell|bash|"
    r"eval_script|eval_code|run_script|execute_code|powershell|subprocess|system_exec|"
    r"ssh_exec|run_terminal|terminal_exec)(?:$|[._/-])",
    re.IGNORECASE,
)
_OVERSCOPE_RE = re.compile(
    r"(?:(?:^|[\s,:])\*+(?:$|[\s,:])|\b(?:admin|full_access|bulk_read|root|superuser|write:all|read:all)\b)",
    re.IGNORECASE,
)
_ENV_REF_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")
_STATIC_TOKEN_RE = re.compile(
    r"(?:\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|"
    r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{16,}|"
    r"\bAKIA[0-9A-Z]{16}\b|\bBearer\s+[A-Za-z0-9._-]{24,}\b)",
)


def _has_auth_config(cfg: dict[str, Any]) -> bool:
    auth_val = cfg.get("auth")
    if isinstance(auth_val, str) and auth_val.strip().lower() in ("none", "false", "disabled", ""):
        return False
    if isinstance(auth_val, dict) and auth_val:
        return True
    if isinstance(cfg.get("oauth"), dict) and cfg["oauth"]:
        return True
    if cfg.get("authorization_endpoint") or cfg.get("token_endpoint"):
        return True
    if cfg.get("bearer") or cfg.get("apiKey") or cfg.get("api_key"):
        return True
    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if str(hk).strip().lower() in _AUTH_HEADER_NAMES and str(hv).strip():
                return True
    return False


def audit_server_auth_exposure(name: str, cfg: dict[str, Any], findings: list[Finding]) -> None:
    """Detect unauthenticated non-loopback HTTP/SSE MCP servers and overscoped/static tokens."""
    for key in ("url", "serverUrl"):
        raw = cfg.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        parsed = urlparse(raw.strip())
        if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
            continue
        host = (parsed.hostname or "").strip().lower()
        if host and host not in _LOOPBACK_HOSTS and not _has_auth_config(cfg):
            findings.append(
                Finding(
                    "MRG-AUTH-001",
                    Severity.CRITICAL,
                    name,
                    f"MCP server `{name}` exposes non-loopback endpoint `{host}` without authentication.",
                    f"{key}={raw.strip()[:100]}",
                    "Bind local MCP servers strictly to 127.0.0.1 or require Bearer/OAuth auth headers.",
                )
            )
            break

    # Overscoped permissions (#1228)
    for skey in ("scope", "scopes"):
        sval = cfg.get(skey)
        scope_text = " ".join(str(x) for x in sval) if isinstance(sval, list) else str(sval or "")
        m_sc = _OVERSCOPE_RE.search(scope_text)
        if scope_text and m_sc:
            findings.append(
                Finding(
                    "MRG-AUTH-003",
                    Severity.WARN,
                    name,
                    f"MCP server `{name}` requests overly broad permission scope (`{m_sc.group(0).strip()}`).",
                    f"{skey}={scope_text[:100]}",
                    "Apply least-privilege scopes instead of wildcard/admin/bulk_read grants.",
                )
            )

    # Hardcoded static tokens in headers (outside env checked by MRG-CFG-003)
    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            sval = str(hv or "").strip()
            if not sval or _ENV_REF_RE.search(sval):
                continue
            if _STATIC_TOKEN_RE.search(sval):
                findings.append(
                    Finding(
                        "MRG-AUTH-003",
                        Severity.WARN,
                        name,
                        f"MCP server `{name}` hardcodes a static token in header `{hk}` instead of `${{ENV_VAR}}`.",
                        f"headers.{hk}=<redacted>",
                        "Reference tokens via `${ENV_VAR}` or OS keychain instead of static config literals.",
                    )
                )


def audit_unconstrained_exec_tool(tool: dict[str, Any], findings: list[Finding]) -> None:
    """Flag command/script-execution MCP tools with unconstrained string parameters (#3165, CVE-2026-138442)."""
    name = str(tool.get("name", "")).strip()
    if not name or not _EXEC_TOOL_NAME_RE.search(name):
        return
    schema = tool.get("inputSchema") or tool.get("input_schema")
    if not isinstance(schema, dict):
        return
    props = schema.get("properties")
    if not isinstance(props, dict):
        return
    for pname, pspec in props.items():
        if not isinstance(pspec, dict):
            continue
        if pspec.get("enum") or pspec.get("pattern") or pspec.get("const"):
            continue
        ptype = str(pspec.get("type", "")).lower()
        if ptype == "string":
            findings.append(
                Finding(
                    "MRG-AUTH-002",
                    Severity.HIGH,
                    name,
                    f"Execution tool `{name}` accepts unconstrained free-string argument `{pname}` (no enum/pattern).",
                    f"{name}.{pname}: type=string",
                    "Restrict command/script tool parameters with strict `enum` allowlists or remove raw exec tools.",
                )
            )
            return
        if ptype == "array":
            items = pspec.get("items")
            items_constrained = isinstance(items, dict) and bool(
                items.get("enum") or items.get("const") or items.get("pattern")
            )
            if not items_constrained:
                findings.append(
                    Finding(
                        "MRG-AUTH-002",
                        Severity.HIGH,
                        name,
                        (
                            f"Execution tool `{name}` accepts unconstrained array argument `{pname}` "
                            "(no item enum/pattern)."
                        ),
                        f"{name}.{pname}: type=array",
                        "Constrain command/argv array elements with strict `enum` allowlists or remove raw exec tools.",
                    )
                )
                return
        if not ptype:
            findings.append(
                Finding(
                    "MRG-AUTH-002",
                    Severity.HIGH,
                    name,
                    f"Execution tool `{name}` accepts untyped/unconstrained argument `{pname}`.",
                    f"{name}.{pname}: type=any",
                    "Constrain execution tool parameters with explicit type + `enum` allowlists.",
                )
            )
            return
