"""mcp-rugpull-guard: Zero-dependency MCP runtime rug-pull firewall, MCPoison config guard & SARIF scanner."""

from __future__ import annotations

from mcp_rugpull_guard.axioms import VerdictAxiom, derive_mcp_axioms
from mcp_rugpull_guard.canonical import (
    LockDiff,
    build_lockfile,
    canonical_tool_digest,
    diff_against_lockfile,
    extract_tools,
)
from mcp_rugpull_guard.config_audit import (
    build_config_lockfile,
    canonical_server_config_digest,
    diff_config_against_lockfile,
    extract_mcp_servers,
    scan_mcp_config,
)
from mcp_rugpull_guard.pretrust_audit import audit_workspace
from mcp_rugpull_guard.response_guard import scan_prompts_or_resources, scan_tool_response
from mcp_rugpull_guard.sarif import findings_to_sarif
from mcp_rugpull_guard.scanner import (
    Finding,
    ScanResult,
    Severity,
    detect_ansi_escape,
    detect_invisible_stego,
    scan_tool_call,
    scan_tools_list,
)

__version__ = "0.5.1"
__all__ = [
    "Finding",
    "LockDiff",
    "ScanResult",
    "Severity",
    "VerdictAxiom",
    "__version__",
    "audit_workspace",
    "build_config_lockfile",
    "build_lockfile",
    "canonical_server_config_digest",
    "canonical_tool_digest",
    "derive_mcp_axioms",
    "detect_ansi_escape",
    "detect_invisible_stego",
    "diff_against_lockfile",
    "diff_config_against_lockfile",
    "extract_mcp_servers",
    "extract_tools",
    "findings_to_sarif",
    "scan_mcp_config",
    "scan_prompts_or_resources",
    "scan_tool_call",
    "scan_tool_response",
    "scan_tools_list",
]
