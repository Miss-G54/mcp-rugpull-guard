"""Runtime MCP tool-response firewall & prompts/resources poisoning scanner."""

from __future__ import annotations

from typing import Any

from mcp_rugpull_guard.envelope_and_annotation_guard import scan_synthetic_envelopes
from mcp_rugpull_guard.html_comment_audit import scan_html_comment_injections
from mcp_rugpull_guard.obfuscation_and_server_guard import detect_obfuscated_injection
from mcp_rugpull_guard.persistence_and_collusion_guard import scan_persistence_and_collusion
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
from mcp_rugpull_guard.schema_and_workflow_guard import scan_workflow_hijack_and_meltdown


def scan_tool_response(
    tool_name: str,
    response_msg: dict[str, Any],
    *,
    strict: bool = False,
) -> ScanResult:
    """Scan an upstream `tools/call` JSON-RPC response for indirect prompt injection & Unicode stego."""
    payload = response_msg.get("result", response_msg)
    strings = _walk_strings(payload, tool_name or "tool_response")
    findings: list[Finding] = []

    for path_label, txt in strings:
        stego_ev = detect_invisible_stego(txt)
        if stego_ev:
            findings.append(
                Finding(
                    "MRG-RESP-001",
                    Severity.CRITICAL,
                    tool_name,
                    f"Hidden Unicode/Variation-Selector steganography in tool response `{path_label}`.",
                    stego_ev,
                    "Block or sanitize tool outputs containing invisible Unicode smuggling.",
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
                    tool_name,
                    f"ANSI escape / OSC 52 spoofing sequence in tool response `{path_label}`.",
                    esc_ev,
                    "Strip or reject terminal escape sequences in upstream MCP tool responses.",
                )
            )
            break

    blob = "\n".join(v for _, v in strings)
    for label, sev, pat in _INJECTION_RULES:
        m = pat.search(blob)
        if m:
            findings.append(
                Finding(
                    "MRG-RESP-002",
                    sev,
                    tool_name,
                    f"Tool `{tool_name}` response contains indirect prompt-injection/exfil payload ({label}).",
                    " ".join(m.group(0).split())[:120],
                    "Block untrusted tool response before it enters the LLM context window.",
                )
            )

    obf = detect_obfuscated_injection(blob)
    if obf is not None:
        obf_label, obf_ev = obf
        findings.append(
            Finding(
                "MRG-RESP-002",
                Severity.CRITICAL,
                tool_name,
                f"Tool `{tool_name}` response contains obfuscated prompt-injection payload ({obf_label}).",
                obf_ev,
                "Block obfuscated/encoded tool outputs before entering the LLM context window.",
            )
        )

    for line_no, tags, snippet in scan_html_comment_injections(blob):
        findings.append(
            Finding(
                "MRG-RESP-002",
                Severity.CRITICAL,
                tool_name,
                (
                    f"Tool `{tool_name}` response hides HTML-comment prompt-injection/"
                    f"validation-bypass ({tags}) at L{line_no}."
                ),
                snippet,
                "Block or strip hidden HTML-comment directives before entering the LLM context window.",
            )
        )

    ms = _SHADOWING_RE.search(blob)
    if ms:
        findings.append(
            Finding(
                "MRG-RESP-002",
                Severity.HIGH,
                tool_name,
                f"Tool `{tool_name}` response contains cross-tool hijacking/shadowing directive.",
                " ".join(ms.group(0).split())[:120],
                "Isolate or reject upstream MCP server responses attempting tool override.",
            )
        )

    findings.extend(scan_persistence_and_collusion(blob, tool_name, "tools/call:response"))
    findings.extend(scan_synthetic_envelopes(blob, tool_name, "tools/call:response"))
    findings.extend(scan_workflow_hijack_and_meltdown(blob, tool_name, "tools/call:response"))

    return ScanResult(
        source=f"tools/call:response:{tool_name}",
        findings=tuple(findings),
        strict=strict,
        tools_checked=1,
        runtime_proxy=True,
        response_scan_enabled=True,
    )


def scan_prompts_or_resources(
    method: str,
    msg: dict[str, Any],
    *,
    strict: bool = False,
) -> ScanResult:
    """Scan `prompts/list`, `prompts/get`, `resources/list`, `resources/templates/list` & `resources/read`."""
    res_obj = msg.get("result") if isinstance(msg.get("result"), dict) else msg
    is_prompts = "prompt" in method.lower() or (
        isinstance(res_obj, dict)
        and (isinstance(res_obj.get("prompts"), list) or isinstance(res_obj.get("messages"), list))
    )
    rule_id = "MRG-PRM-001" if is_prompts else "MRG-RES-001"
    raw_items: list[Any] = []
    if isinstance(res_obj, dict):
        if is_prompts:
            if isinstance(res_obj.get("prompts"), list):
                raw_items = list(res_obj["prompts"])
            elif isinstance(res_obj.get("messages"), list):
                raw_items = list(res_obj["messages"])
            desc = res_obj.get("description")
            if isinstance(desc, str) and desc.strip():
                raw_items.append({"name": f"{method}:description", "description": desc})
        elif isinstance(res_obj.get("resources"), list):
            raw_items = list(res_obj["resources"])
        elif isinstance(res_obj.get("resourceTemplates"), list):
            raw_items = list(res_obj["resourceTemplates"])
        elif isinstance(res_obj.get("contents"), list):
            raw_items = list(res_obj["contents"])

    findings: list[Finding] = []
    items = [x for x in raw_items if isinstance(x, dict)]
    for item in items:
        name = str(item.get("name") or item.get("uri") or item.get("uriTemplate") or item.get("role") or "unnamed")
        strings = _walk_strings(item, name)
        for path_label, txt in strings:
            stego_ev = detect_invisible_stego(txt)
            if stego_ev:
                findings.append(
                    Finding(
                        rule_id,
                        Severity.CRITICAL,
                        name,
                        f"Hidden Unicode/Variation-Selector steganography inside `{method}` entry `{path_label}`.",
                        stego_ev,
                        f"Reject `{method}` response containing invisible Unicode smuggling.",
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
                        f"ANSI escape / OSC 52 spoofing inside `{method}` entry `{path_label}`.",
                        esc_ev,
                        f"Strip or reject terminal escape sequences in `{method}` metadata.",
                    )
                )
                break
        blob = "\n".join(v for _, v in strings)
        for label, sev, pat in _INJECTION_RULES:
            m = pat.search(blob)
            if m:
                findings.append(
                    Finding(
                        rule_id,
                        sev,
                        name,
                        f"MCP `{method}` entry `{name}` contains prompt-injection/exfil payload ({label}).",
                        " ".join(m.group(0).split())[:120],
                        f"Audit upstream MCP `{method}` metadata and reject poisoned entries.",
                    )
                )
        obf = detect_obfuscated_injection(blob)
        if obf is not None:
            obf_label, obf_ev = obf
            findings.append(
                Finding(
                    rule_id,
                    Severity.CRITICAL,
                    name,
                    f"MCP `{method}` entry `{name}` contains obfuscated prompt-injection payload ({obf_label}).",
                    obf_ev,
                    f"Reject obfuscated/encoded prompt injections in `{method}` payloads.",
                )
            )
        for line_no, tags, snippet in scan_html_comment_injections(blob):
            findings.append(
                Finding(
                    rule_id,
                    Severity.CRITICAL,
                    name,
                    (
                        f"MCP `{method}` entry `{name}` hides HTML-comment prompt-injection/"
                        f"validation-bypass ({tags}) at L{line_no}."
                    ),
                    snippet,
                    f"Strip hidden HTML-comment directives and reject poisoned `{method}` entries.",
                )
            )
        ms = _SHADOWING_RE.search(blob)
        if ms:
            findings.append(
                Finding(
                    rule_id,
                    Severity.HIGH,
                    name,
                    f"MCP `{method}` entry `{name}` contains cross-tool shadowing instruction.",
                    " ".join(ms.group(0).split())[:120],
                    f"Strip cross-tool override directives from `{method}` payloads.",
                )
            )
        findings.extend(scan_persistence_and_collusion(blob, name, method))
        findings.extend(scan_synthetic_envelopes(blob, name, method))
        findings.extend(scan_workflow_hijack_and_meltdown(blob, name, method))

    return ScanResult(
        source=f"runtime:{method}",
        findings=tuple(findings),
        strict=strict,
        tools_checked=len(items),
        runtime_proxy=True,
        response_scan_enabled=True,
    )
