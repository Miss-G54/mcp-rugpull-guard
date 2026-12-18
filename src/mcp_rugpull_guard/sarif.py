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


def findings_to_sarif(result: ScanResult, version: str, uri: str | None = None) -> dict[str, Any]:
    """Convert a `ScanResult` into a valid SARIF 2.1.0 JSON document."""
    artifact_uri = uri or result.source or "mcp-tools.json"
    sarif_results = [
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
        for f in result.findings
    ]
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
                    }
                },
                "results": sarif_results,
            }
        ],
    }
