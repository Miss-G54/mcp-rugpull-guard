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
from mcp_rugpull_guard.cis_http_audit import (
    audit_http_endpoint,
    audit_http_endpoint_snapshot,
    evaluate_cis_http_posture,
    probe_http_endpoint,
)
from mcp_rugpull_guard.config_audit import (
    build_config_lockfile,
    canonical_server_config_digest,
    diff_config_against_lockfile,
    extract_mcp_servers,
    scan_mcp_config,
)
from mcp_rugpull_guard.envelope_and_annotation_guard import (
    audit_tool_annotations,
    detect_synthetic_envelope,
    scan_synthetic_envelopes,
)
from mcp_rugpull_guard.honey_tripwires import (
    HoneyCanary,
    HoneyTool,
    HoneyTripwireEngine,
    HoneyTripwireResult,
    build_default_honey_tools,
    generate_honey_manifest,
    load_honey_manifest,
    save_honey_manifest,
    validate_honey_manifest,
)
from mcp_rugpull_guard.html_comment_audit import (
    detect_html_comment_injection,
    extract_unfenced_html_comments,
    scan_html_comment_injections,
)
from mcp_rugpull_guard.obfuscation_and_server_guard import (
    detect_obfuscated_injection,
    scan_server_request,
)
from mcp_rugpull_guard.persistence_and_collusion_guard import (
    detect_persistence_or_collusion,
    scan_persistence_and_collusion,
)
from mcp_rugpull_guard.pretrust_audit import audit_workspace
from mcp_rugpull_guard.response_guard import scan_prompts_or_resources, scan_tool_response
from mcp_rugpull_guard.rule_catalog import (
    AXIOM_CATALOG,
    CATEGORIES,
    RULE_CATALOG,
    SARIF_RULE_DESCRIPTIONS,
    AxiomSpec,
    RuleSpec,
    format_rules_text,
    get_rule,
    list_rules,
)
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
from mcp_rugpull_guard.schema_and_workflow_guard import (
    audit_schema_refs_obj,
    audit_tool_schema_refs,
    detect_workflow_hijack,
    scan_workflow_hijack_and_meltdown,
)

__version__ = "0.14.2"
__all__ = [
    "AXIOM_CATALOG",
    "AxiomSpec",
    "CATEGORIES",
    "Finding",
    "HoneyCanary",
    "HoneyTool",
    "HoneyTripwireEngine",
    "HoneyTripwireResult",
    "LockDiff",
    "RULE_CATALOG",
    "RuleSpec",
    "SARIF_RULE_DESCRIPTIONS",
    "ScanResult",
    "Severity",
    "VerdictAxiom",
    "__version__",
    "audit_http_endpoint",
    "audit_http_endpoint_snapshot",
    "audit_schema_refs_obj",
    "audit_tool_annotations",
    "audit_tool_schema_refs",
    "audit_workspace",
    "build_config_lockfile",
    "build_default_honey_tools",
    "build_lockfile",
    "canonical_server_config_digest",
    "canonical_tool_digest",
    "derive_mcp_axioms",
    "detect_ansi_escape",
    "detect_html_comment_injection",
    "detect_invisible_stego",
    "detect_obfuscated_injection",
    "detect_persistence_or_collusion",
    "detect_synthetic_envelope",
    "detect_workflow_hijack",
    "diff_against_lockfile",
    "diff_config_against_lockfile",
    "evaluate_cis_http_posture",
    "extract_mcp_servers",
    "extract_tools",
    "extract_unfenced_html_comments",
    "findings_to_sarif",
    "format_rules_text",
    "generate_honey_manifest",
    "get_rule",
    "list_rules",
    "load_honey_manifest",
    "probe_http_endpoint",
    "save_honey_manifest",
    "scan_html_comment_injections",
    "scan_mcp_config",
    "scan_persistence_and_collusion",
    "scan_prompts_or_resources",
    "scan_server_request",
    "scan_synthetic_envelopes",
    "scan_tool_call",
    "scan_tool_response",
    "scan_tools_list",
    "scan_workflow_hijack_and_meltdown",
    "validate_honey_manifest",
]
