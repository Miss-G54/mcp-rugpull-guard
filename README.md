# mcp-rugpull-guard

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency MCP runtime rug-pull firewall, MCPoison config guard, SHA-256 lockfile pinner, and SARIF 2.1.0 scanner.**

Built strictly on the Python 3.10+ standard library (`0` third-party runtime dependencies) so security teams and coding-agent harnesses can wrap any stdio MCP server or gate CI pipelines with sub-millisecond deterministic checks.

## Threat Coverage (2025-2026 MCP & Coding-Agent CVEs)

| Layer | Rule IDs | Defends Against |
| --- | --- | --- |
| **MCP Client Config (`mcp.json`)** | `MRG-CFG-001`, `MRG-CFG-002`, `MRG-CFG-003`, `MRG-CFG-004`, `MRG-CFG-005` | **CVE-2025-54136 (MCPoison)** config command swap (`env`/inline interpreter wrappers & shell chaining), **CVE-2025-6514** malicious `authorization_endpoint` / URL RCE & encoded/IPv6 cloud-metadata SSRF (`2852039166`, `0xa9fea9fe`, `[::ffff:169.254.169.254]`, `[fd00:ec2::254]`), **CVE-2025-59536** `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` & runtime env hijacks + plaintext tokens, embedded `mcpServers[*].tools` poisoning, **ZDI-26-023 / CVE-2026-0757** shell wrappers, BiDi & Variation-Selector Unicode smuggling, SHA-256 config drift (including `headers`/`oauth`/`tools`) |
| **Tool / Prompt / Resource Schemas & Content** | `MRG-UNI-001`, `MRG-ESC-001`, `MRG-INJ-001`, `MRG-INJ-002`, `MRG-SHD-001`, `MRG-DRF-001`, `MRG-ANN-001`, `MRG-SCH-001`, `MRG-PRM-001`, `MRG-RES-001` | Mid-session `tools/list` rug-pulls (including MCP 2025/2026 `title`/`outputSchema`/`_meta`/`execution` pinning), **deceptive MCP 2025 ToolAnnotations (`MRG-ANN-001`, `v0.13.0` — lying `readOnlyHint`/`destructiveHint`/`openWorldHint`)**, **external JSON Schema `$ref`/`$dynamicRef`/`$schema` SSRF, `file://`/`gopher://`, traversal & post-pinning lockfile-bypass rug pulls (`MRG-SCH-001`, `v0.14.0`)**, Unicode BiDi/Tag/Variation-Selector steganography, ANSI/OSC 52 clipboard spoofing, **covert HTML-comment, HTML-entity, mid-word split, homoglyph/NFKC, hex/Unicode escape, Base64, URL-encoded & JSON property-key prompt injections** (`v0.11.0`/`v0.13.0`), cross-tool shadowing, poisoned `prompts/list`, `prompts/get`, `resources/list` & `resources/read` payloads |
| **Runtime Stdio Proxy** | `MRG-ARG-001`, `MRG-RESP-001`, `MRG-RESP-002`, `MRG-NTF-001`, `MRG-FRM-001`, `MRG-NEG-001`, `MRG-SMP-001`, `MRG-PER-001`, `MRG-AGT-001`, `MRG-ENV-001`, `MRG-WFH-001` | Cloud-metadata & `gopher://`/`dict://`/`file://` SSRF + URL-encoded `~/.ssh`/`/proc/self/environ` exfil in `tools/call`, **indirect & obfuscated prompt injection inside `tools/call`, `resources/read`, `prompts/get` & `notifications/message`**, **hostile server-initiated `sampling/createMessage` (`includeContext=allServers`/poisoned prompts) & `elicitation/create` credential phishing (`MRG-SMP-001`, `v0.11.0`)**, **self-preserving memory/compaction persistence hijacks (`MRG-PER-001`, `arXiv:2612.36131`, `v0.12.0`) & covert multi-agent delegation/supervisor-concealment collusion (`MRG-AGT-001`, `v0.12.0`)**, **synthetic tool-call envelopes (`<tool_call>`, `</tool_response>`, `<|eot_id|>`) & multi-turn transcript role spoofing (`MRG-ENV-001`, `v0.13.0`)**, **PromptJack outbound email/ticket/webhook argument hijacks (`CVE-2026-18883`), Windsurf MCP STDIO auto-registration smuggling (`CVE-2026-30615`), and Agent Meltdown retry/fan-out loops (`MRG-WFH-001`, `arXiv:2605.19149`, `v0.14.0`)**, hostile `notifications/*/list_changed` hot-swaps, JSON-RPC batch array smuggling (`[...]`), oversized frames, multi-turn negotiation data-harvesting |
| **Pre-Trust Workspace & Agent Skills** | `MRG-PRE-001`, `MRG-PRE-002`, `MRG-PRE-003`, `MRG-SKL-001` | GitSpawn `.git/config` & active `.git/hooks/*` RCE, VS Code `folderOpen` / `chat.tools.autoApprove` (**CVE-2025-53773**) / `.claude/settings.json` workspace command hooks / `.npmrc` `script-shell`, LLM Base-URL key hijack (**CVE-2026-21852**), poisoned `SKILL.md` / `AGENTS.md` / `.github/copilot-instructions.md` / `.cursor/rules/*.mdc` / `.claude/commands/*.md` / A2A cards & repo docs |
| **Auth Exposure & Execution Bounds** | `MRG-AUTH-001`, `MRG-AUTH-002`, `MRG-AUTH-003` | Unauthenticated non-loopback HTTP/SSE MCP endpoints, unconstrained raw shell/script execution tools (**CVE-2026-138442**), overscoped wildcard/admin grants & hardcoded static tokens |
| **HoneyAgent Deception Tripwires** | `MRG-HNY-001`, `MRG-HNY-002` | **arXiv:2612.36015v1** per-session honey-tools (`attempt` vs `exploit` classification; `neutral` low-FP vs `lure` profiles) and synthetic honey-data canary exfil detection (raw & URL-decoded, redacted SHA-256 fingerprint audit logs, fail-closed `-32003`) |
| **Remote HTTP/SSE CIS Benchmark (`v0.10.0`)** | `MRG-CIS-001`, `MRG-CIS-002`, `MRG-CIS-003`, `MRG-CIS-004`, `MRG-CIS-005`, `MRG-CIS-006` | **CIS MCP Server Benchmark v1.0.1**: unauthenticated `tools/call` routers (open write vs read-only), `CIS-2.5` foreign `Origin` bypass & credentialed reflective CORS, `CIS-1.1` legacy `2024-11-05` downgrade, `CIS-10.1` `Cache-Control` / `CIS-2.2` HSTS / `RateLimit-*`, OAuth 2.1 `RFC 9728` discovery & deprecated open DCR (`RFC 7591`, `arXiv:2605.22333`), WAF HTML-captcha self-blocks & missing `readOnlyHint`/`destructiveHint` |
| **Proof-Carrying Verdict Axioms (`v0.8.0`)** | `AXIOM-MCP-VACUOUS-EMPTY`, `AXIOM-MCP-NO-LOCKFILE`, `AXIOM-MCP-STATIC-ONLY`, `AXIOM-MCP-RESPONSE-UNSCANNED`, `AXIOM-MCP-PRIVATE-SSRF-WAIVED`, `AXIOM-MCP-AUDIT-ONLY`, `AXIOM-MCP-WARNS-WAIVED` | Explicit accounting of unchecked assumptions underlying any PASS verdict (vacuous empty scan, missing SHA-256 lockfile, static-only check, disabled response firewall, waived SSRF/WARNs, audit-only mode) |

## Quickstart

```bash
pip install -e .
```

### 1. Pin & Audit MCP Client Configs (Stops CVE-2025-54136 MCPoison)
```bash
mrg pin-config .mcp.json -o mcp-config-lock.json
mrg scan-config .mcp.json --lock mcp-config-lock.json --sarif
```

### 2. Pin, Diff & Scan MCP `tools/list` Manifests
```bash
mrg pin tools-snapshot.json -o mcp-lock.json
mrg diff mcp-lock.json live-tools.json
mrg scan live-tools.json --lock mcp-lock.json --sarif
```

### 3. Live Stdio JSON-RPC 2.0 Rug-Pull & Response Firewall Proxy
```bash
# Enforce pinned SHA-256 lockfile + drop hostile list_changed + scan tool responses + JSONL audit log:
mrg proxy --lock mcp-lock.json --audit-log /var/log/mrg-audit.jsonl -- python3 my_mcp_server.py

# Trust-On-First-Use (TOFU) pinning in memory:
mrg proxy --tofu -- npx -y @modelcontextprotocol/server-filesystem /workspace

# HoneyAgent deception tripwires (neutral low-FP profile, optional session lock on trip):
mrg honey-init -o honey-manifest.json --profile neutral --canaries 2
mrg honey-check honey-manifest.json
mrg proxy --lock mcp-lock.json --honey-tools --honey-canary-file honey-manifest.json --honey-lock-session -- python3 my_mcp_server.py
```

### 4. Inspect Canonical Rule & Axiom Catalog (`v0.8.0`)
```bash
mrg rules
mrg rules --category mcp_config --json
mrg rules --severity critical --no-axioms
```

### 5. Audit Remote HTTP/SSE MCP Endpoints (CIS Benchmark v1.0.1, `v0.10.0`)
```bash
# Live read-only 4-probe CIS audit (never calls real tools; SSRF-safe by default):
mrg audit-endpoint https://mcp.example.com/mcp --json --save-snapshot ep-snapshot.json

# Deterministic offline audit from saved probe snapshot (CI / SARIF 2.1.0):
mrg audit-endpoint ep-snapshot.json --strict --sarif
```

Note on HoneyAgent reads: planted honey-data is meant to be read by an agent in inbound emails/files, so `mrg proxy` scans outbound `tools/call` arguments (and library callers can call `HoneyTripwireEngine.inspect_outbound_payload()` for egress channels) without false-positiving on legitimate reads.

Blocked requests and poisoned upstream responses fail closed with JSON-RPC error code `-32003`.

## Security & Privacy
- 100% offline, deterministic, zero telemetry, zero remote API calls.
- See [SECURITY.md](SECURITY.md) for responsible disclosure.
