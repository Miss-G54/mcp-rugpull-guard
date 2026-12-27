"""CIS MCP Server Benchmark v1.0.1 & Remote HTTP/SSE Perimeter Auditor (v0.10.0)."""

from __future__ import annotations

import re
from typing import Any

from mcp_rugpull_guard.canonical import extract_tools
from mcp_rugpull_guard.cis_http_probe import (
    _MAX_BODY_BYTES,
    LEGACY_MCP_PROTOCOL_VERSION,
    MIN_MCP_PROTOCOL_VERSION,
    NOOP_PROBE_TOOL,
    UNAPPROVED_ORIGIN,
    _resp_json,
    probe_http_endpoint,
)
from mcp_rugpull_guard.scanner import Finding, ScanResult, Severity, scan_tools_list

__all__ = [
    "LEGACY_MCP_PROTOCOL_VERSION",
    "MIN_MCP_PROTOCOL_VERSION",
    "NOOP_PROBE_TOOL",
    "UNAPPROVED_ORIGIN",
    "_MAX_BODY_BYTES",
    "audit_http_endpoint",
    "audit_http_endpoint_snapshot",
    "evaluate_cis_http_posture",
    "probe_http_endpoint",
]

_DATE_VER_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MUTATING_TOOL_RE = re.compile(
    r"(?:^|[._/-])(?:create|delete|remove|update|edit|write|send|post|put|patch|"
    r"exec|run|shell|webhook|order|pay|transfer|grant)(?:$|[._/-]|[A-Z0-9])",
    re.IGNORECASE,
)
_RISKY_PARAM_NAMES = frozenset(
    {"url", "webhook_url", "callback_url", "endpoint", "sql", "query", "cmd", "command", "script"}
)
_WAF_HTML_RE = re.compile(r"just a moment|captcha|cf-browser-verification|attention required|bot fight", re.I)
_RATELIMIT_HEADERS = frozenset({"ratelimit-limit", "x-ratelimit-limit", "ratelimit", "retry-after"})


def _normalize_headers(headers: Any) -> dict[str, str]:
    return {str(k).strip().lower(): str(v).strip() for k, v in headers.items()} if isinstance(headers, dict) else {}


def _as_dict(val: Any) -> dict[str, Any] | None:
    return val if isinstance(val, dict) else None


def _is_waf_html_block(resp: dict[str, Any] | None) -> bool:
    if not isinstance(resp, dict):
        return False
    hdrs = _normalize_headers(resp.get("headers"))
    if "text/html" not in hdrs.get("content-type", "").lower():
        return False
    status = int(resp.get("status") or 0)
    body = str(resp.get("body") or "")
    return bool(hdrs.get("cf-mitigated") or status in (403, 429, 503) or _WAF_HTML_RE.search(body))


def _is_write_or_risky_tool(tool: dict[str, Any]) -> tuple[bool, bool, str]:
    """Return `(is_mutating_or_risky, missing_behavioral_hints, reason)`."""
    name = str(tool.get("name", "")).strip()
    ann = _as_dict(tool.get("annotations")) or {}
    has_ro, has_destr = isinstance(ann.get("readOnlyHint"), bool), isinstance(ann.get("destructiveHint"), bool)
    missing_hints = not (has_ro or has_destr)

    reasons: list[str] = []
    if ann.get("destructiveHint") is True:
        reasons.append("destructiveHint=true")
    if name and _MUTATING_TOOL_RE.search(name):
        reasons.append(f"mutating-name:{name}")

    schema = tool.get("inputSchema") or tool.get("input_schema")
    risky_params: list[str] = []
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        risky_params = sorted(str(p) for p in schema["properties"] if str(p).strip().lower() in _RISKY_PARAM_NAMES)
    if risky_params:
        reasons.append(f"risky-params:{','.join(risky_params)}")

    explicit_ro = has_ro and ann.get("readOnlyHint") is True and ann.get("destructiveHint") is not True
    return bool(reasons) and not (explicit_ro and not risky_params), missing_hints, "; ".join(reasons)


def _noop_reached_router(resp: dict[str, Any] | None) -> bool:
    if not isinstance(resp, dict):
        return False
    status = int(resp.get("status") or 0)
    if status in (0, 401, 403):
        return False
    payload = _resp_json(resp)
    if isinstance(payload, dict):
        if "result" in payload:
            return True
        err = _as_dict(payload.get("error"))
        if err:
            msg = str(err.get("message") or "").lower()
            if err.get("code") in (-32601, -32602) or "tool not found" in msg or "unknown tool" in msg:
                return True
    body_l = str(resp.get("body") or "").lower()
    return status == 200 and ("tool not found" in body_l or "unknown tool" in body_l)


def _score_findings(findings: list[Finding]) -> tuple[int, str]:
    score, cis4 = 100, 0
    for f in findings:
        if f.rule_id == "MRG-CIS-001":
            score -= 45 if f.severity is Severity.CRITICAL else 20
        elif f.rule_id == "MRG-CIS-002":
            score -= 25 if f.severity is Severity.CRITICAL else 4
        elif f.rule_id == "MRG-CIS-003":
            score -= 4
        elif f.rule_id == "MRG-CIS-004":
            if cis4 < 6:
                score -= 2
                cis4 += 2
        elif f.rule_id == "MRG-CIS-005":
            score -= 5
        elif f.rule_id == "MRG-CIS-006":
            score -= 10 if "WAF" in f.message else 4
        elif f.severity is Severity.CRITICAL:
            score -= 20
        elif f.severity is Severity.HIGH:
            score -= 10
    score = max(0, min(100, score))
    for cutoff, grade in ((98, "A+"), (90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= cutoff:
            return score, grade
    return score, "F"


def _check_headers_and_oauth(
    endpoint_url: str,
    label: str,
    gate_type: str,
    init_resp: dict[str, Any] | None,
    noop_resp: dict[str, Any] | None,
    pr_resp: dict[str, Any] | None,
    as_resp: dict[str, Any] | None,
    checks: dict[str, str],
    findings: list[Finding],
) -> None:
    base_resp = init_resp if (init_resp and int(init_resp.get("status") or 0) > 0) else noop_resp
    if base_resp and int(base_resp.get("status") or 0) > 0:
        bhdrs = _normalize_headers(base_resp.get("headers"))
        cc = bhdrs.get("cache-control", "").lower()
        if "no-store" not in cc and "private" not in cc:
            checks["cis_10_1_cache_control"] = "fail"
            findings.append(Finding(
                "MRG-CIS-004", Severity.WARN, label,
                "Missing `Cache-Control: no-store` or `private` header on MCP response (CIS-10.1).",
                f"cache-control={cc or '<missing>'}",
                "Set `Cache-Control: no-store` on all MCP JSON-RPC and auth responses.",
            ))
        else:
            checks["cis_10_1_cache_control"] = "pass"

        if endpoint_url.lower().startswith("https://"):
            if not bhdrs.get("strict-transport-security"):
                checks["cis_2_2_hsts"] = "fail"
                findings.append(Finding(
                    "MRG-CIS-004", Severity.WARN, label,
                    "HTTPS MCP endpoint omits `Strict-Transport-Security` (HSTS) header (CIS-2.2).",
                    "strict-transport-security=<missing>",
                    "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on the MCP ingress.",
                ))
            else:
                checks["cis_2_2_hsts"] = "pass"

        if gate_type in ("open_read_only", "open_write"):
            if not any(h in bhdrs for h in _RATELIMIT_HEADERS):
                checks["rate_limit_headers"] = "fail"
                findings.append(Finding(
                    "MRG-CIS-004", Severity.WARN, label,
                    "Public unauthenticated MCP endpoint omits `RateLimit-*`/`Retry-After` headers.",
                    f"gate={gate_type}",
                    "Enforce per-client POST rate limiting and emit standard `RateLimit-*`/`Retry-After` headers.",
                ))
            else:
                checks["rate_limit_headers"] = "pass"

    init_st, noop_st = int((init_resp or {}).get("status") or 0), int((noop_resp or {}).get("status") or 0)
    if init_st in (401, 403) or noop_st in (401, 403):
        auth_hdr = (
            _normalize_headers((init_resp or {}).get("headers")).get("www-authenticate", "")
            or _normalize_headers((noop_resp or {}).get("headers")).get("www-authenticate", "")
        )
        pr_json = _resp_json(pr_resp)
        has_pr = (
            isinstance(pr_resp, dict)
            and int(pr_resp.get("status") or 0) == 200
            and isinstance(pr_json, dict)
            and bool(pr_json.get("authorization_servers"))
        )
        if "resource_metadata=" not in auth_hdr.lower() and not has_pr:
            checks["rfc_9728_discovery"] = "fail"
            findings.append(Finding(
                "MRG-CIS-005", Severity.WARN, label,
                "Auth-gated MCP endpoint omits RFC 9728 `/.well-known/oauth-protected-resource` discovery.",
                f"www-authenticate={auth_hdr[:80] or '<missing>'}",
                "Publish `/.well-known/oauth-protected-resource` and `resource_metadata` in `WWW-Authenticate`.",
            ))
        else:
            checks["rfc_9728_discovery"] = "pass"

    is_wrapped = isinstance(as_resp, dict) and ("status" in as_resp or "body" in as_resp)
    as_json = _resp_json(as_resp) if is_wrapped else as_resp
    if isinstance(as_json, dict) and as_json:
        if as_json.get("registration_endpoint"):
            checks["oauth_dcr"] = "fail"
            findings.append(Finding(
                "MRG-CIS-005", Severity.WARN, label,
                "OAuth AS exposes deprecated open DCR (`registration_endpoint`, RFC 7591 / arXiv:2605.22333).",
                str(as_json.get("registration_endpoint"))[:100],
                "Disable public Dynamic Client Registration and use Client ID Metadata Documents or allowlists.",
            ))
        else:
            checks["oauth_dcr"] = "pass"
        pkce = as_json.get("code_challenge_methods_supported")
        if not isinstance(pkce, list) or "S256" not in [str(x) for x in pkce]:
            checks["oauth_pkce_s256"] = "fail"
            findings.append(Finding(
                "MRG-CIS-005", Severity.WARN, label,
                "OAuth Authorization Server metadata omits PKCE `S256` in `code_challenge_methods_supported`.",
                f"code_challenge_methods_supported={pkce!r}",
                "Require OAuth 2.1 PKCE `S256` in authorization server metadata.",
            ))
        else:
            checks["oauth_pkce_s256"] = "pass"


def _evaluate_snapshot(
    snapshot: dict[str, Any],
    *,
    strict: bool = False,
    source: str = "endpoint-snapshot.json",
) -> tuple[ScanResult, dict[str, Any]]:
    endpoint_url = str(snapshot.get("endpoint_url") or source).strip()
    label = endpoint_url or source
    findings: list[Finding] = []
    checks: dict[str, str] = {}

    init_resp = _as_dict(snapshot.get("initialize_response"))
    origin_resp = _as_dict(snapshot.get("origin_probe_response"))
    legacy_resp = _as_dict(snapshot.get("legacy_initialize_response"))
    tools_resp = _as_dict(snapshot.get("tools_list_response"))
    noop_resp = _as_dict(snapshot.get("noop_call_response"))
    pr_resp = _as_dict(snapshot.get("oauth_protected_resource"))
    as_resp = _as_dict(snapshot.get("oauth_auth_server"))
    init_status, noop_status = int((init_resp or {}).get("status") or 0), int((noop_resp or {}).get("status") or 0)

    waf_blocked = _is_waf_html_block(init_resp) or _is_waf_html_block(noop_resp)
    if waf_blocked:
        checks["waf_captcha"] = "fail"
        findings.append(Finding(
            "MRG-CIS-006", Severity.WARN, label,
            "WAF returned an HTML captcha/challenge page on `POST /mcp`, breaking headless MCP JSON-RPC clients.",
            "content-type=text/html",
            "Exempt JSON-RPC MCP routes from browser JS/captcha challenges and enforce OAuth/API auth instead.",
        ))

    tools_payload = _resp_json(tools_resp)
    tools = extract_tools(tools_payload) if tools_payload is not None else []
    risky_tools, missing_hint_tools = [], []
    if tools:
        findings.extend(scan_tools_list(tools, strict=strict, source=f"{source}#tools/list").findings)
        for tool in tools:
            is_risky, missing_hints, reason = _is_write_or_risky_tool(tool)
            tname = str(tool.get("name") or "<unnamed>")
            if is_risky:
                risky_tools.append(f"{tname} ({reason})")
                if missing_hints:
                    missing_hint_tools.append(tname)
        checks["behavioral_hints"] = "fail" if missing_hint_tools else "pass"
        if missing_hint_tools:
            findings.append(Finding(
                "MRG-CIS-006", Severity.WARN, label,
                f"{len(missing_hint_tools)} mutating/risky MCP tool(s) omit `readOnlyHint`/`destructiveHint`.",
                ", ".join(missing_hint_tools[:8]),
                "Annotate every exposed MCP tool with explicit `annotations.readOnlyHint` and `destructiveHint`.",
            ))

    if waf_blocked:
        gate_type = "waf_blocked"
    elif _noop_reached_router(noop_resp):
        if risky_tools:
            gate_type, checks["auth_gate"] = "open_write", "fail_open_write"
            findings.append(Finding(
                "MRG-CIS-001", Severity.CRITICAL, label,
                "Unauthenticated `tools/call` reached the MCP tool router with write/risky tools exposed.",
                "; ".join(risky_tools[:5]),
                "Enforce HTTP 401/403 authentication middleware strictly before JSON-RPC tool routing.",
            ))
        else:
            gate_type, checks["auth_gate"] = "open_read_only", "fail_open_read_only"
            findings.append(Finding(
                "MRG-CIS-001", Severity.HIGH, label,
                "Unauthenticated `tools/call` bypassed perimeter auth and reached the MCP tool dispatcher.",
                f"noop_status={noop_status}",
                "Require HTTP 401/403 auth before `tools/call` routing or isolate public read-only gateways.",
            ))
    elif init_status in (401, 403):
        gate_type, checks["auth_gate"] = "full_gate", "pass_full_gate"
    elif noop_status in (401, 403):
        gate_type, checks["auth_gate"] = "split_gate", "pass_split_gate"
    else:
        gate_type, checks["auth_gate"] = "unknown", "unknown"

    cors_target = origin_resp or init_resp
    if cors_target is not None:
        chdrs = _normalize_headers(cors_target.get("headers"))
        acao = chdrs.get("access-control-allow-origin", "")
        acac = chdrs.get("access-control-allow-credentials", "").lower()
        if acac == "true" and acao.lower() in (UNAPPROVED_ORIGIN.lower(), "*"):
            checks["cis_2_5_origin"] = "fail_reflective_cors"
            findings.append(Finding(
                "MRG-CIS-002", Severity.CRITICAL, label,
                "Dangerous reflective CORS: server reflects untrusted `Origin` with `Allow-Credentials: true`.",
                f"ACAO={acao} ACAC=true",
                "Use a strict Origin allowlist and never combine reflected/wildcard Origin with Allow-Credentials.",
            ))
        elif origin_resp is not None and int(origin_resp.get("status") or 0) == 200:
            checks["cis_2_5_origin"] = "fail"
            findings.append(Finding(
                "MRG-CIS-002", Severity.HIGH, label,
                f"Endpoint accepted unapproved browser `Origin: {UNAPPROVED_ORIGIN}` with HTTP 200 (CIS-2.5).",
                "origin_probe_status=200",
                "Validate the `Origin` header against an explicit allowlist and reject foreign Origins with 403.",
            ))
        else:
            checks["cis_2_5_origin"] = "pass"

    if legacy_resp is not None:
        l_json = _resp_json(legacy_resp)
        negotiated = ""
        if isinstance(l_json, dict):
            res_obj = _as_dict(l_json.get("result")) or {}
            negotiated = str(res_obj.get("protocolVersion") or l_json.get("protocolVersion") or "").strip()
        l_ok = int(legacy_resp.get("status") or 0) == 200
        if l_ok and _DATE_VER_RE.match(negotiated) and negotiated < MIN_MCP_PROTOCOL_VERSION:
            checks["cis_1_1_protocol"] = "fail"
            findings.append(Finding(
                "MRG-CIS-003", Severity.HIGH, label,
                f"Endpoint accepted legacy MCP protocol `{negotiated}` (< `{MIN_MCP_PROTOCOL_VERSION}`, CIS-1.1).",
                f"protocolVersion={negotiated}",
                f"Reject `initialize` handshakes older than `{MIN_MCP_PROTOCOL_VERSION}` (RFC 8707 binding).",
            ))
        else:
            checks["cis_1_1_protocol"] = "pass"

    _check_headers_and_oauth(endpoint_url, label, gate_type, init_resp, noop_resp, pr_resp, as_resp, checks, findings)
    score, grade = _score_findings(findings)
    scan_res = ScanResult(
        source=source, findings=tuple(findings), strict=strict,
        tools_checked=max(1, len(tools)), lockfile_provided=False,
    )
    posture = {
        "endpoint_url": endpoint_url, "gate_type": gate_type, "score": score, "grade": grade,
        "cis_checks": checks, "scan_result": scan_res.to_dict(),
    }
    return scan_res, posture


def audit_http_endpoint_snapshot(
    snapshot: dict[str, Any], *, strict: bool = False, source: str = "endpoint-snapshot.json"
) -> ScanResult:
    """Audit an offline HTTP/SSE MCP probe snapshot against CIS Benchmark v1.0.1 controls."""
    return _evaluate_snapshot(snapshot, strict=strict, source=source)[0]


def evaluate_cis_http_posture(
    snapshot: dict[str, Any], *, strict: bool = False, source: str = "endpoint-snapshot.json"
) -> dict[str, Any]:
    """Return full CIS MCP Benchmark posture summary (`gate_type`, `score`, `grade`, `scan_result`)."""
    return _evaluate_snapshot(snapshot, strict=strict, source=source)[1]


def audit_http_endpoint(
    url: str,
    *,
    strict: bool = False,
    timeout_sec: float = 5.5,
    proxy: str | None = None,
    allow_private: bool = False,
    verify_tls: bool = True,
) -> tuple[ScanResult, dict[str, Any]]:
    """Probe a live HTTP/SSE MCP endpoint (read-only) and return `(ScanResult, posture_report)`."""
    snap = probe_http_endpoint(
        url, timeout_sec=timeout_sec, proxy=proxy, allow_private=allow_private, verify_tls=verify_tls
    )
    return _evaluate_snapshot(snap, strict=strict, source=url)
