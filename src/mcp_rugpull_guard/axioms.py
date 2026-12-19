"""Explicit unchecked assumptions (`verdict.axioms`) for MCP Rug-Pull Guard verdicts.

Inspired by `anthropics/rattle` axiom accounting: surfaces what a PASS verdict did NOT verify
(e.g. vacuous empty tool list, absent SHA-256 lockfile, static-only scan, waived WARNs).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class VerdictAxiom:
    """Single unchecked assumption underlying a scan verdict."""

    axiom_id: str
    scope: str  # "coverage", "integrity", "runtime", "policy"
    summary: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "axiom_id": self.axiom_id,
            "scope": self.scope,
            "summary": self.summary,
            "remediation": self.remediation,
        }


def derive_mcp_axioms(
    result: Any,
    *,
    lockfile_provided: bool = False,
    runtime_proxy: bool = False,
    response_scan_enabled: bool = False,
    allow_private_urls: bool = False,
    audit_only: bool = False,
) -> tuple[VerdictAxiom, ...]:
    """Derive explicit unchecked assumptions for a `ScanResult`."""
    axioms: list[VerdictAxiom] = []

    if getattr(result, "tools_checked", 0) == 0:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-VACUOUS-EMPTY",
                scope="coverage",
                summary="Zero tools/servers were inspected; PASS is vacuous.",
                remediation="Verify input JSON schema (`tools` / `mcpServers` / `servers`).",
            )
        )

    if not lockfile_provided:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-NO-LOCKFILE",
                scope="integrity",
                summary="No SHA-256 lockfile provided; dynamic rug-pull drift cannot be detected.",
                remediation="Pin clean baseline via `mrg pin` and verify with `--lock`.",
            )
        )

    if not runtime_proxy:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-STATIC-ONLY",
                scope="runtime",
                summary="Static manifest check only; live `tools/call` arguments and outputs unmonitored.",
                remediation="Wrap stdio MCP server with `mrg proxy --lock ...`.",
            )
        )
    elif not response_scan_enabled:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-RESPONSE-UNSCANNED",
                scope="runtime",
                summary="Tool response injection firewall is disabled (`--no-response-scan`).",
                remediation="Remove `--no-response-scan` to inspect downstream tool outputs.",
            )
        )

    if allow_private_urls:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-PRIVATE-SSRF-WAIVED",
                scope="policy",
                summary="Loopback/private network SSRF checks were waived (`--allow-private-urls`).",
                remediation="Disable `--allow-private-urls` unless restricted to trusted ports.",
            )
        )

    if audit_only:
        axioms.append(
            VerdictAxiom(
                axiom_id="AXIOM-MCP-AUDIT-ONLY",
                scope="policy",
                summary="Proxy runs in `--audit-only` mode; malicious calls are logged, not blocked.",
                remediation="Remove `--audit-only` to enforce fail-closed blocking.",
            )
        )

    if not getattr(result, "strict", False):
        warn_count = sum(
            1 for f in getattr(result, "findings", ()) if getattr(f.severity, "value", "") == "warn"
        )
        if warn_count > 0:
            axioms.append(
                VerdictAxiom(
                    axiom_id="AXIOM-MCP-WARNS-WAIVED",
                    scope="policy",
                    summary=f"Non-strict mode allowed {warn_count} WARN finding(s) under PASS verdict.",
                    remediation="Pass `--strict` to block on WARN findings.",
                )
            )

    return tuple(axioms)
