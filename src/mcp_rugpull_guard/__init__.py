"""mcp-rugpull-guard: Zero-dependency MCP runtime rug-pull firewall & SHA-256 tool lockfile pinner."""

from __future__ import annotations

from mcp_rugpull_guard.canonical import (
    LockDiff,
    build_lockfile,
    canonical_tool_digest,
    diff_against_lockfile,
    extract_tools,
)
from mcp_rugpull_guard.sarif import findings_to_sarif
from mcp_rugpull_guard.scanner import (
    Finding,
    ScanResult,
    Severity,
    scan_tool_call,
    scan_tools_list,
)

__version__ = "0.1.0"
__all__ = [
    "Finding",
    "LockDiff",
    "ScanResult",
    "Severity",
    "__version__",
    "build_lockfile",
    "canonical_tool_digest",
    "diff_against_lockfile",
    "extract_tools",
    "findings_to_sarif",
    "scan_tool_call",
    "scan_tools_list",
]
