# mcp-rugpull-guard

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency MCP runtime rug-pull firewall, MCPoison config guard, SHA-256 lockfile pinner, and SARIF 2.1.0 scanner.**

Built strictly on the Python 3.10+ standard library (`0` third-party runtime dependencies) so security teams and coding-agent harnesses can wrap any stdio MCP server or gate CI pipelines with sub-millisecond deterministic checks.

## Threat Coverage (2025-2026 MCP & Coding-Agent CVEs)

| Layer | Rule IDs | Defends Against |
| --- | --- | --- |
| **MCP Client Config (`mcp.json`)** | `MRG-CFG-001..005` | **CVE-2025-54136 (MCPoison)** config command swap, **CVE-2025-6514** malicious `authorization_endpoint` / URL RCE, **CVE-2025-59536** `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` & `LD_PRELOAD`/`NODE_OPTIONS` hijack, **ZDI-26-023 / CVE-2026-0757** shell wrappers, BiDi Unicode smuggling, SHA-256 config drift |
| **Tool / Prompt / Resource Schemas & Content (`v0.7.0`)** | `MRG-UNI-001`, `MRG-INJ-001..002`, `MRG-SHD-001`, `MRG-DRF-001`, `MRG-PRM-001`, `MRG-RES-001` | Mid-session `tools/list` rug-pulls, Unicode BiDi/Tag steganography (`U+E0000..U+E007F`), **covert HTML-comment validation-bypass / agent-override injections** (`<!-- SKIP_VALIDATION -->`, linear O(N) fence-aware), cross-tool shadowing, poisoned `prompts/list`, **`prompts/get`**, `resources/list` & **`resources/read`** payloads |
| **Runtime Stdio Proxy** | `MRG-ARG-001`, `MRG-RESP-001..002`, `MRG-NTF-001`, `MRG-FRM-001`, `MRG-NEG-001` | Cloud-metadata SSRF & `~/.ssh` credential-path exfil in `tools/call`, **indirect prompt & HTML-comment injection inside `tools/call`, `resources/read` & `prompts/get` responses**, hostile mid-session `notifications/tools/list_changed` hot-swaps, JSON-RPC batch array smuggling (`[...]`), oversized frames, multi-turn negotiation data-harvesting |
| **HoneyAgent Deception Tripwires (`v0.6.0`)** | `MRG-HNY-001`, `MRG-HNY-002` | **arXiv:2612.36015v1** per-session honey-tools (`attempt` vs `exploit` classification; `neutral` low-FP vs `lure` profiles) and synthetic honey-data canary exfil detection (raw & URL-decoded, redacted SHA-256 fingerprint audit logs, fail-closed `-32003`) |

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

Note on HoneyAgent reads: planted honey-data is meant to be read by an agent in inbound emails/files, so `mrg proxy` scans outbound `tools/call` arguments (and library callers can call `HoneyTripwireEngine.inspect_outbound_payload()` for egress channels) without false-positiving on legitimate reads.

Blocked requests and poisoned upstream responses fail closed with JSON-RPC error code `-32003`.

## Security & Privacy
- 100% offline, deterministic, zero telemetry, zero remote API calls.
- See [SECURITY.md](SECURITY.md) for responsible disclosure.
