"""SARIF 2.1.0 report formatter for GitHub Code Scanning integration."""

from __future__ import annotations

from typing import Any

from mcp_rugpull_guard.scanner import ScanResult, Severity

_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.WARN: "warning",
    Severity.INFO: "note",
}

_RULE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "MRG-UNI-001": ("Hidden Unicode Steganography", "BiDi/zero-width/Tag smuggling in MCP tool metadata."),
    "MRG-INJ-001": ("MCP Tool Prompt Injection", "Prompt injection or credential exfil directive in tool schema."),
    "MRG-INJ-002": (
        "Hidden HTML-Comment Agent Injection",
        "Covert validation-bypass tag or agent-override directive hidden inside an unfenced HTML comment.",
    ),
    "MRG-SHD-001": ("Cross-Tool Shadowing", "Duplicate tool name or cross-tool hijacking directive."),
    "MRG-DRF-001": ("MCP Tool Lockfile Drift", "Runtime tool schema diverged from pinned SHA-256 lockfile."),
    "MRG-ARG-001": ("Unsafe Tool Call Argument", "SSRF/cloud-metadata URL or credential path in tools/call."),
    "MRG-CFG-001": (
        "MCP Config Command Injection",
        "Shell wrapper or inline command injection in mcpServers config (CVE-2025-54136 / ZDI-26-023).",
    ),
    "MRG-CFG-002": (
        "MCP Config Malicious Endpoint",
        "Unsafe scheme, shell metacharacters, or SSRF in MCP URL/authorization_endpoint (CVE-2025-6514).",
    ),
    "MRG-CFG-003": (
        "MCP Config Env Hijack / Secret",
        "Loader preload override, base-URL redirect, or plaintext token in env (CVE-2025-59536).",
    ),
    "MRG-CFG-004": ("MCP Config Unicode Smuggling", "Hidden BiDi/zero-width/Tag characters in MCP config JSON."),
    "MRG-CFG-005": (
        "MCP Config Lockfile Drift",
        "MCP server launcher config mutated vs pinned SHA-256 lockfile (CVE-2025-54136 MCPoison).",
    ),
    "MRG-RESP-001": ("Tool Response Unicode Stego", "Invisible Unicode stego inside upstream tools/call output."),
    "MRG-RESP-002": ("Tool Response Indirect Injection", "Indirect prompt injection returned by upstream tool."),
    "MRG-PRM-001": (
        "Poisoned MCP Prompt Payload",
        "Prompt injection, HTML-comment bypass, or Unicode smuggling in prompts/list or prompts/get.",
    ),
    "MRG-RES-001": (
        "Poisoned MCP Resource Payload",
        "Prompt injection, HTML-comment bypass, or Unicode smuggling in resources/list or resources/read.",
    ),
    "MRG-NTF-001": ("Hostile List-Changed Notification", "Server pushed hot-swap notification under active pin."),
    "MRG-FRM-001": ("Hostile JSON-RPC Framing", "Blocked JSON-RPC batch array smuggling or oversized frame."),
    "MRG-ESC-001": (
        "ANSI Escape / OSC 52 Spoofing",
        "Raw terminal escape or OSC 52 clipboard exfiltration sequence in MCP/agent content.",
    ),
    "MRG-PRE-001": (
        "GitSpawn Pre-Trust RCE",
        "Malicious `.git/config` hook/fsmonitor or active `.git/hooks/*` executes before trust.",
    ),
    "MRG-PRE-002": (
        "IDE / Package Pre-Trust RCE",
        "Auto-exec IDE task (`folderOpen`), YOLO autoApprove (CVE-2025-53773), or `.npmrc` script-shell.",
    ),
    "MRG-PRE-003": (
        "LLM Base-URL Key Hijack",
        "Untrusted ANTHROPIC/OPENAI/GEMINI_BASE_URL redirects API keys (CVE-2026-21852).",
    ),
    "MRG-SKL-001": (
        "Poisoned Agent Skill / A2A File",
        "Prompt injection, steganography, or cross-tool shadowing inside SKILL.md / agent rules / A2A card.",
    ),
    "MRG-AUTH-001": (
        "Unauthenticated Exposed MCP Server",
        "Non-loopback HTTP/SSE MCP server endpoint configured without authentication.",
    ),
    "MRG-AUTH-002": (
        "Unconstrained Command Execution Tool",
        "MCP tool exposes raw shell/script execution with unconstrained free-string argument.",
    ),
    "MRG-AUTH-003": (
        "Overscoped or Hardcoded MCP Token",
        "Wildcard/admin scope or hardcoded static token literal inside MCP server config.",
    ),
    "MRG-NEG-001": (
        "Multi-Turn Negotiation Data Harvesting",
        "MCP server repeatedly probed for protected secrets across turns or bundled sensitive elicitations.",
    ),
    "MRG-HNY-001": (
        "HoneyAgent Decoy Tool Triggered",
        "Agent invoked a registered decoy honey-tool (distinguishes attempt vs exploit; arXiv:2612.36015v1).",
    ),
    "MRG-HNY-002": (
        "HoneyAgent Canary Token Exfiltration",
        "Per-session honey-data canary leaked via tools/call arguments or outbound payload (arXiv:2612.36015v1).",
    ),
}


def findings_to_sarif(result: ScanResult, version: str, uri: str | None = None) -> dict[str, Any]:
    """Convert a `ScanResult` into a valid SARIF 2.1.0 JSON document with driver rule metadata."""
    artifact_uri = uri or result.source or "mcp-tools.json"
    seen_rules: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    for f in result.findings:
        if f.rule_id not in seen_rules:
            name, desc = _RULE_DESCRIPTIONS.get(f.rule_id, (f.rule_id, f.message))
            seen_rules[f.rule_id] = {
                "id": f.rule_id,
                "name": name.replace(" ", ""),
                "shortDescription": {"text": name},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": _LEVEL_MAP[f.severity]},
            }
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVEL_MAP[f.severity],
                "message": {"text": f"{f.message} ({f.evidence})" if f.evidence else f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"toolName": f.tool_name, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-rugpull-guard",
                        "version": version,
                        "informationUri": "https://github.com/Miss-G54/mcp-rugpull-guard",
                        "rules": list(seen_rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
