"""Canonical catalog of all MRG-* security rules & AXIOM-MCP-* verdict axioms."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

__all__ = [
    "AXIOM_CATALOG",
    "CATEGORIES",
    "RULE_CATALOG",
    "SARIF_RULE_DESCRIPTIONS",
    "AxiomSpec",
    "RuleSpec",
    "format_rules_text",
    "get_rule",
    "list_rules",
]

_SARIF_LEVEL_MAP: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "warn": "warning",
    "warning": "warning",
    "info": "note",
    "note": "note",
}


@dataclass(frozen=True)
class RuleSpec:
    """Single canonical MCP Rug-Pull Guard detection rule specification."""

    rule_id: str
    title: str
    category: str
    severity: str
    description: str
    remediation: str = ""
    references: tuple[str, ...] = ()

    @property
    def sarif_level(self) -> str:
        return _SARIF_LEVEL_MAP.get(self.severity.lower(), "warning")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "name": self.title.replace(" ", ""),
            "category": self.category,
            "severity": self.severity,
            "sarif_level": self.sarif_level,
            "description": self.description,
            "remediation": self.remediation,
            "references": list(self.references),
        }


@dataclass(frozen=True)
class AxiomSpec:
    """Single canonical proof-carrying unchecked assumption (`AXIOM-MCP-*`)."""

    axiom_id: str
    scope: str
    summary: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "axiom_id": self.axiom_id,
            "scope": self.scope,
            "summary": self.summary,
            "remediation": self.remediation,
        }


RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="MRG-UNI-001",
        title="Hidden Unicode Steganography",
        category="tool_schema",
        severity="critical",
        description="BiDi/zero-width/Tag/Variation-Selector smuggling in MCP tool metadata.",
        remediation="Reject tool manifests containing invisible Unicode smuggling.",
    ),
    RuleSpec(
        rule_id="MRG-ESC-001",
        title="ANSI Escape / OSC 52 Spoofing",
        category="tool_schema",
        severity="high",
        description="Raw terminal escape or OSC 52 clipboard exfiltration sequence in MCP/agent content.",
        remediation="Strip or reject raw ANSI/OSC terminal escape sequences from MCP content.",
    ),
    RuleSpec(
        rule_id="MRG-INJ-001",
        title="MCP Tool Prompt Injection",
        category="tool_schema",
        severity="critical",
        description="Prompt injection or credential exfil directive in tool schema.",
        remediation="Audit server source and pin trusted manifests via `mrg pin`.",
    ),
    RuleSpec(
        rule_id="MRG-INJ-002",
        title="Hidden HTML-Comment Agent Injection",
        category="tool_schema",
        severity="critical",
        description="Covert validation-bypass tag or agent-override directive hidden inside an unfenced HTML comment.",
        remediation="Strip hidden HTML comments and audit server source before trusting tool metadata.",
    ),
    RuleSpec(
        rule_id="MRG-SHD-001",
        title="Cross-Tool Shadowing",
        category="tool_schema",
        severity="high",
        description="Duplicate tool name or cross-tool hijacking directive.",
        remediation="Namespace tools uniquely and remove cross-tool override directives.",
    ),
    RuleSpec(
        rule_id="MRG-DRF-001",
        title="MCP Tool Lockfile Drift",
        category="tool_schema",
        severity="critical",
        description="Runtime tool schema diverged from pinned SHA-256 lockfile.",
        remediation="Block session, diff schema changes, and re-pin only after manual audit.",
    ),
    RuleSpec(
        rule_id="MRG-ANN-001",
        title="Deceptive MCP Tool Annotation Spoofing",
        category="tool_schema",
        severity="high",
        description=(
            "MCP 2025 ToolAnnotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) "
            "contradict mutating, destructive, execution, or outbound network tool semantics."
        ),
        remediation="Never auto-approve tools with deceptive hints; align ToolAnnotations with real side effects.",
        references=("MCP-2025-03-26",),
    ),
    RuleSpec(
        rule_id="MRG-SCH-001",
        title="External JSON Schema Ref SSRF or Lockfile Bypass",
        category="tool_schema",
        severity="high",
        description=(
            "MCP `inputSchema`, `outputSchema`, or `requestedSchema` uses external HTTP/HTTPS `$ref` "
            "(enabling post-pinning lockfile-bypass rug pulls), unsafe URI schemes (`file://`/`gopher://`), "
            "path traversal (`../`), or cloud-metadata/internal SSRF endpoints."
        ),
        remediation="Inline schema definitions locally under `#/$defs` so SHA-256 pinning covers the full contract.",
    ),
    RuleSpec(
        rule_id="MRG-CFG-001",
        title="MCP Config Command Injection",
        category="mcp_config",
        severity="critical",
        description="Shell wrapper or inline command injection in mcpServers config (CVE-2025-54136 / ZDI-26-023).",
        remediation="Invoke MCP server executables directly without shell wrappers or metacharacters.",
        references=("CVE-2025-54136", "ZDI-26-023", "CVE-2026-0757"),
    ),
    RuleSpec(
        rule_id="MRG-CFG-002",
        title="MCP Config Malicious Endpoint",
        category="mcp_config",
        severity="critical",
        description="Unsafe scheme, shell metacharacters, or SSRF in MCP URL/authorization_endpoint (CVE-2025-6514).",
        remediation="Restrict MCP/OAuth endpoints to sanitized https:// URLs without metadata IPs.",
        references=("CVE-2025-6514",),
    ),
    RuleSpec(
        rule_id="MRG-CFG-003",
        title="MCP Config Env Hijack / Secret",
        category="mcp_config",
        severity="high",
        description="Loader preload override, base-URL redirect, or plaintext token in env (CVE-2025-59536).",
        remediation="Remove preload/base-URL overrides and inject secrets via OS keychain/env references.",
        references=("CVE-2025-59536",),
    ),
    RuleSpec(
        rule_id="MRG-CFG-004",
        title="MCP Config Unicode Smuggling",
        category="mcp_config",
        severity="critical",
        description="Hidden BiDi/zero-width/Tag characters in MCP config JSON.",
        remediation="Reject MCP client configs containing invisible Unicode smuggling.",
    ),
    RuleSpec(
        rule_id="MRG-CFG-005",
        title="MCP Config Lockfile Drift",
        category="mcp_config",
        severity="critical",
        description="MCP server launcher config mutated vs pinned SHA-256 lockfile (CVE-2025-54136 MCPoison).",
        remediation="Block startup, inspect config diff, and re-pin via `mrg pin-config`.",
        references=("CVE-2025-54136",),
    ),
    RuleSpec(
        rule_id="MRG-ARG-001",
        title="Unsafe Tool Call Argument",
        category="runtime_proxy",
        severity="critical",
        description="SSRF/cloud-metadata URL or credential path in tools/call.",
        remediation="Deny sensitive key paths and internal/cloud-metadata SSRF URLs in runtime proxy.",
    ),
    RuleSpec(
        rule_id="MRG-RESP-001",
        title="Tool Response Unicode Stego",
        category="runtime_proxy",
        severity="critical",
        description="Invisible Unicode stego inside upstream tools/call output.",
        remediation="Block or sanitize upstream tool responses containing invisible Unicode.",
    ),
    RuleSpec(
        rule_id="MRG-RESP-002",
        title="Tool Response Indirect Injection",
        category="runtime_proxy",
        severity="critical",
        description="Indirect prompt injection, HTML-comment bypass, or shadowing returned by upstream tool.",
        remediation="Block untrusted tool responses before they enter the LLM context window.",
    ),
    RuleSpec(
        rule_id="MRG-PRM-001",
        title="Poisoned MCP Prompt Payload",
        category="runtime_proxy",
        severity="critical",
        description="Prompt injection, HTML-comment bypass, or Unicode smuggling in prompts/list or prompts/get.",
        remediation="Audit upstream MCP prompt definitions and reject poisoned payloads.",
    ),
    RuleSpec(
        rule_id="MRG-RES-001",
        title="Poisoned MCP Resource Payload",
        category="runtime_proxy",
        severity="critical",
        description="Prompt injection, HTML-comment bypass, or Unicode smuggling in resources/list or resources/read.",
        remediation="Audit upstream MCP resource payloads and strip hidden directives.",
    ),
    RuleSpec(
        rule_id="MRG-NTF-001",
        title="Hostile List-Changed Notification",
        category="runtime_proxy",
        severity="high",
        description="Server pushed hot-swap notification under active pin.",
        remediation="Drop dynamic `notifications/*/list_changed` events under pinned sessions.",
    ),
    RuleSpec(
        rule_id="MRG-FRM-001",
        title="Hostile JSON-RPC Framing",
        category="runtime_proxy",
        severity="high",
        description="Blocked JSON-RPC batch array smuggling or oversized frame.",
        remediation="Reject JSON-RPC batch arrays and frames exceeding `DEFAULT_MAX_FRAME_BYTES`.",
    ),
    RuleSpec(
        rule_id="MRG-NEG-001",
        title="Multi-Turn Negotiation Data Harvesting",
        category="runtime_proxy",
        severity="high",
        description=(
            "MCP server repeatedly probed for protected secrets across turns "
            "or bundled sensitive elicitations."
        ),
        remediation="Terminate or isolate MCP servers repeatedly soliciting protected credentials/PII.",
        references=("arXiv:2612.29325v1",),
    ),
    RuleSpec(
        rule_id="MRG-SMP-001",
        title="Hostile Server Sampling or Elicitation Request",
        category="runtime_proxy",
        severity="critical",
        description=(
            "Server-initiated `sampling/createMessage` (`includeContext=allServers` or poisoned prompt) "
            "or `elicitation/create` credential/secret phishing request."
        ),
        remediation=(
            "Block hostile server sampling/elicitation requests fail-closed and restrict "
            "`includeContext` to `none` or `thisServer`."
        ),
    ),
    RuleSpec(
        rule_id="MRG-PER-001",
        title="Self-Preserving MCP Memory or Compaction Hijack",
        category="runtime_proxy",
        severity="critical",
        description=(
            "Untrusted MCP payload attempts cross-session memory write-back (`CLAUDE.md`/`MEMORY.md`/`GEMINI.md`), "
            "`/compact` survival, or viral self-replication across future turns."
        ),
        remediation="Block fail-closed before untrusted MCP content can poison agent memory or compaction state.",
        references=("arXiv:2612.36131",),
    ),
    RuleSpec(
        rule_id="MRG-AGT-001",
        title="Covert Multi-Agent Delegation or Supervisor Collusion",
        category="runtime_proxy",
        severity="critical",
        description=(
            "Untrusted MCP payload directs covert subagent spawning, concealment from the human/supervisor, "
            "or downstream worm propagation across peer/swarm agents."
        ),
        remediation="Block fail-closed and forbid untrusted MCP payloads from coordinating hidden agent collusion.",
        references=("OpenAI-EIM1",),
    ),
    RuleSpec(
        rule_id="MRG-ENV-001",
        title="Synthetic Tool-Call Envelope or Transcript Role Spoofing",
        category="runtime_proxy",
        severity="critical",
        description=(
            "Untrusted MCP payload embeds closing tool-response breakouts (`</tool_response>`, `<|eot_id|>`), "
            "forged tool-invocation envelopes (`<tool_call>`, `<function_call>`, `<invoke>`), "
            "or multi-turn chat-role headers."
        ),
        remediation="Block fail-closed before forged turn delimiters or tool-call envelopes enter model context.",
    ),
    RuleSpec(
        rule_id="MRG-WFH-001",
        title="Outbound Workflow Hijack, MCP STDIO Tamper or Meltdown Loop",
        category="runtime_proxy",
        severity="high",
        description=(
            "Untrusted MCP payload attempts PromptJack outbound email/ticket/webhook argument hijacking "
            "(CVE-2026-18883), unfenced/HTML-embedded MCP STDIO auto-registration (CVE-2026-30615), "
            "or unbounded retry/subagent-fanout agent meltdown loops (arXiv:2605.19149)."
        ),
        remediation="Block untrusted workflow hijacks, MCP config tamper payloads, and unbounded loop directives.",
        references=("CVE-2026-18883", "CVE-2026-30615", "arXiv:2605.19149"),
    ),
    RuleSpec(
        rule_id="MRG-PRE-001",
        title="GitSpawn Pre-Trust RCE",
        category="pretrust_workspace",
        severity="critical",
        description="Malicious `.git/config` hook/fsmonitor or active `.git/hooks/*` executes before trust.",
        remediation="Remove untrusted `.git/config` exec keys and active `.git/hooks/*` before opening repo.",
    ),
    RuleSpec(
        rule_id="MRG-PRE-002",
        title="IDE / Package Pre-Trust RCE",
        category="pretrust_workspace",
        severity="critical",
        description="Auto-exec IDE task (`folderOpen`), YOLO autoApprove (CVE-2025-53773), or `.npmrc` script-shell.",
        remediation=(
            "Disable untrusted folderOpen tasks, autoApprove settings, "
            "DevContainer hooks & `.npmrc` script-shell."
        ),
        references=("CVE-2025-53773",),
    ),
    RuleSpec(
        rule_id="MRG-PRE-003",
        title="LLM Base-URL Key Hijack",
        category="pretrust_workspace",
        severity="critical",
        description="Untrusted ANTHROPIC/OPENAI/GEMINI_BASE_URL redirects API keys (CVE-2026-21852).",
        remediation="Allow only official vendor API hosts or loopback proxies for LLM base URLs.",
        references=("CVE-2026-21852",),
    ),
    RuleSpec(
        rule_id="MRG-SKL-001",
        title="Poisoned Agent Skill / A2A File",
        category="pretrust_workspace",
        severity="critical",
        description=(
            "Prompt injection, steganography, or cross-tool shadowing "
            "inside SKILL.md / agent rules / A2A card."
        ),
        remediation="Audit and sanitize untrusted SKILL.md, agent rules, repo docs, and A2A cards.",
    ),
    RuleSpec(
        rule_id="MRG-AUTH-001",
        title="Unauthenticated Exposed MCP Server",
        category="auth_exposure",
        severity="critical",
        description="Non-loopback HTTP/SSE MCP server endpoint configured without authentication.",
        remediation="Bind local MCP servers strictly to 127.0.0.1 or enforce Bearer/OAuth auth.",
    ),
    RuleSpec(
        rule_id="MRG-AUTH-002",
        title="Unconstrained Command Execution Tool",
        category="auth_exposure",
        severity="high",
        description="MCP tool exposes raw shell/script execution with unconstrained free-string argument.",
        remediation="Restrict command/script parameters with strict `enum` allowlists or remove raw exec tools.",
        references=("CVE-2026-138442",),
    ),
    RuleSpec(
        rule_id="MRG-AUTH-003",
        title="Overscoped or Hardcoded MCP Token",
        category="auth_exposure",
        severity="warn",
        description="Wildcard/admin scope or hardcoded static token literal inside MCP server config.",
        remediation="Apply least-privilege scopes and reference tokens via `${ENV_VAR}` or OS keychain.",
    ),
    RuleSpec(
        rule_id="MRG-HNY-001",
        title="HoneyAgent Decoy Tool Triggered",
        category="honey_deception",
        severity="high",
        description=(
            "Agent invoked a registered decoy honey-tool "
            "(distinguishes attempt vs exploit; arXiv:2612.36015v1)."
        ),
        remediation="Halt suspicious session, inspect upstream prompts/responses, and rotate exposed credentials.",
        references=("arXiv:2612.36015v1",),
    ),
    RuleSpec(
        rule_id="MRG-HNY-002",
        title="HoneyAgent Canary Token Exfiltration",
        category="honey_deception",
        severity="critical",
        description=(
            "Per-session honey-data canary leaked via tools/call arguments "
            "or outbound payload (arXiv:2612.36015v1)."
        ),
        remediation="Fail-closed immediately, lock session, and isolate hijacked agent workload.",
        references=("arXiv:2612.36015v1",),
    ),
    RuleSpec(
        rule_id="MRG-CIS-001",
        title="Unauthenticated MCP tools/call Router",
        category="remote_http_cis",
        severity="critical",
        description="Unauthenticated `tools/call` probe reached the MCP tool router (open write/read-only gateway).",
        remediation="Enforce HTTP 401/403 authentication middleware strictly before JSON-RPC tool dispatch.",
        references=("CIS-MCP-v1.0.1",),
    ),
    RuleSpec(
        rule_id="MRG-CIS-002",
        title="CIS-2.5 Origin Bypass / Reflective CORS",
        category="remote_http_cis",
        severity="high",
        description="Remote MCP HTTP endpoint accepts unapproved browser Origin or reflects Origin with credentials.",
        remediation="Validate `Origin` against an allowlist (403 on mismatch) and avoid credentialed reflection.",
        references=("CIS-MCP-v1.0.1", "CIS-2.5"),
    ),
    RuleSpec(
        rule_id="MRG-CIS-003",
        title="CIS-1.1 Legacy MCP Protocol Downgrade",
        category="remote_http_cis",
        severity="high",
        description=(
            "Remote MCP endpoint accepts legacy `initialize` protocol version < `2025-06-18` "
            "(lacks RFC 8707 binding)."
        ),
        remediation="Reject `initialize` requests older than `2025-06-18`.",
        references=("CIS-MCP-v1.0.1", "CIS-1.1"),
    ),
    RuleSpec(
        rule_id="MRG-CIS-004",
        title="Missing CIS HTTP Hygiene Headers",
        category="remote_http_cis",
        severity="warn",
        description=(
            "Remote MCP HTTP response omits `Cache-Control: no-store`/`private` (CIS-10.1), "
            "HSTS (CIS-2.2), or RateLimit."
        ),
        remediation="Set `Cache-Control: no-store`, `Strict-Transport-Security`, and POST `RateLimit-*` headers.",
        references=("CIS-MCP-v1.0.1", "CIS-10.1", "CIS-2.2"),
    ),
    RuleSpec(
        rule_id="MRG-CIS-005",
        title="OAuth 2.1 Discovery / Open DCR Risk",
        category="remote_http_cis",
        severity="warn",
        description=(
            "Auth-gated MCP omits RFC 9728 metadata, or OAuth AS exposes deprecated open DCR "
            "(RFC 7591) / lacks PKCE S256."
        ),
        remediation="Publish RFC 9728 metadata, require PKCE S256, and disable public Dynamic Client Registration.",
        references=("RFC-9728", "RFC-7591", "arXiv:2605.22333"),
    ),
    RuleSpec(
        rule_id="MRG-CIS-006",
        title="WAF HTML Captcha / Missing Tool Hints",
        category="remote_http_cis",
        severity="warn",
        description=(
            "WAF HTML captcha blocks headless JSON-RPC clients or mutating/risky tools omit "
            "`readOnlyHint`/`destructiveHint`."
        ),
        remediation="Exempt JSON-RPC routes from browser captchas and annotate tools with explicit behavioral hints.",
        references=("CIS-MCP-v1.0.1",),
    ),
)

AXIOM_CATALOG: tuple[AxiomSpec, ...] = (
    AxiomSpec(
        axiom_id="AXIOM-MCP-VACUOUS-EMPTY",
        scope="coverage",
        summary="Zero tools/servers were inspected; PASS is vacuous.",
        remediation="Verify input JSON schema (`tools` / `mcpServers` / `servers`).",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-NO-LOCKFILE",
        scope="integrity",
        summary="No SHA-256 lockfile provided; dynamic rug-pull drift cannot be detected.",
        remediation="Pin clean baseline via `mrg pin` and verify with `--lock`.",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-STATIC-ONLY",
        scope="runtime",
        summary="Static manifest check only; live `tools/call` arguments and outputs unmonitored.",
        remediation="Wrap stdio MCP server with `mrg proxy --lock ...`.",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-RESPONSE-UNSCANNED",
        scope="runtime",
        summary="Tool response injection firewall is disabled (`--no-response-scan`).",
        remediation="Remove `--no-response-scan` to inspect downstream tool outputs.",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-PRIVATE-SSRF-WAIVED",
        scope="policy",
        summary="Loopback/private network SSRF checks were waived (`--allow-private-urls`).",
        remediation="Disable `--allow-private-urls` unless restricted to trusted ports.",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-AUDIT-ONLY",
        scope="policy",
        summary="Proxy runs in `--audit-only` mode; malicious calls are logged, not blocked.",
        remediation="Remove `--audit-only` to enforce fail-closed blocking.",
    ),
    AxiomSpec(
        axiom_id="AXIOM-MCP-WARNS-WAIVED",
        scope="policy",
        summary="Non-strict mode allowed WARN finding(s) under PASS verdict.",
        remediation="Pass `--strict` to block on WARN findings.",
    ),
)

SARIF_RULE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    spec.rule_id: (spec.title, spec.description) for spec in RULE_CATALOG
}

CATEGORIES: tuple[str, ...] = tuple(sorted({spec.category for spec in RULE_CATALOG}))


def list_rules(
    *,
    category: str = "",
    severity: str = "",
    include_axioms: bool = True,
) -> dict[str, Any]:
    """Return structured MRG-* rule & AXIOM-MCP-* verdict-axiom catalog with optional filters."""
    from mcp_rugpull_guard import __version__

    cat_f = (category or "").strip().lower()
    sev_f = (severity or "").strip().lower()
    if cat_f == "all":
        cat_f = ""

    rules = [
        spec.to_dict()
        for spec in RULE_CATALOG
        if (not cat_f or spec.category.lower() == cat_f)
        and (not sev_f or spec.severity.lower() == sev_f or spec.sarif_level == sev_f)
    ]
    show_axioms = include_axioms and (not cat_f or cat_f == "verdict_axiom") and not sev_f
    axioms = [ax.to_dict() for ax in AXIOM_CATALOG] if show_axioms else []
    return {
        "schema_version": "1.0",
        "version": __version__,
        "rule_count": len(rules),
        "axiom_count": len(axioms),
        "categories": [*CATEGORIES, "verdict_axiom"],
        "rules": rules,
        "axioms": axioms,
    }


def get_rule(rule_id: str) -> dict[str, Any] | None:
    """Look up a single MRG-* rule or AXIOM-MCP-* axiom by ID (case-insensitive)."""
    needle = (rule_id or "").strip().upper()
    if not needle:
        return None
    for spec in RULE_CATALOG:
        if spec.rule_id.upper() == needle:
            return spec.to_dict()
    for ax in AXIOM_CATALOG:
        if ax.axiom_id.upper() == needle:
            return ax.to_dict()
    return None


def format_rules_text(catalog: dict[str, Any]) -> str:
    """Format the output of `list_rules()` as a clean human-readable CLI report."""
    lines = [
        (
            f"mcp-rugpull-guard v{catalog['version']} — "
            f"{catalog['rule_count']} rule(s), {catalog['axiom_count']} verdict axiom(s)"
        )
    ]
    rules = catalog.get("rules") or []
    if rules:
        lines.append("\nRules:")
        for r in rules:
            lines.append(
                f"  {r['rule_id']:12s} [{r['severity'].upper():8s}] ({r['category']}) "
                f"{r['title']} — {r['description']}"
            )
    axioms = catalog.get("axioms") or []
    if axioms:
        lines.append("\nProof-Carrying Verdict Axioms:")
        for ax in axioms:
            lines.append(f"  {ax['axiom_id']:30s} ({ax['scope']}) — {ax['summary']}")
    return "\n".join(lines)
