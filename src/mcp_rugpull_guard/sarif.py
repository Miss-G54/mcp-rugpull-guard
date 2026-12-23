"""SARIF 2.1.0 report formatter for GitHub Code Scanning integration."""

from __future__ import annotations

from typing import Any

from mcp_rugpull_guard.rule_catalog import SARIF_RULE_DESCRIPTIONS
from mcp_rugpull_guard.scanner import ScanResult, Severity

_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.WARN: "warning",
    Severity.INFO: "note",
}

_RULE_DESCRIPTIONS: dict[str, tuple[str, str]] = SARIF_RULE_DESCRIPTIONS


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
