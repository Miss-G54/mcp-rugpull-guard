# mcp-rugpull-guard

Zero-dependency **MCP Runtime Rug-Pull Firewall Proxy**, **SHA-256 Tool Lockfile Pinner**, and **SARIF 2.1.0 Scanner** for Model Context Protocol (`tools/list` & `tools/call`) servers.

## Why?
Remote and third-party MCP servers can change tool descriptions or schemas *after* initial approval (**MCP Rug Pull**), embed invisible Unicode BiDi/Tag prompt injections (`U+E0000..U+E007F`), shadow built-in tools across servers, or coerce agents into SSRF/credential theft (`169.254.169.254`, `~/.ssh/id_rsa`).

`mcp-rugpull-guard` stops all four deterministically in pure Python stdlib (`0` external runtime dependencies, `<1 ms` per frame):

| Rule ID | Severity | Protection |
|---|---|---|
| `MRG-DRF-001` | `CRITICAL` | Mid-session SHA-256 `tools/list` rug-pull drift (`modified` / `added` / `removed`) |
| `MRG-UNI-001` | `CRITICAL` | Invisible Unicode Tag (`U+E0000..U+E007F`), BiDi overrides, zero-width smuggling |
| `MRG-INJ-001` | `CRITICAL` | Prompt-injection & credential-theft directives inside tool descriptions / schemas |
| `MRG-SHD-001` | `HIGH` | Duplicate tool names and cross-server tool shadowing directives |
| `MRG-ARG-001` | `CRITICAL` | Runtime `tools/call` cloud-metadata SSRF (`169.254.169.254`, private IPs) & SSH/AWS key-path blocking |

## Quick Start

```bash
pip install -e .

# 1. Pin a trusted tools/list snapshot into a canonical SHA-256 lockfile
mrg pin tools.json -o mcp-lock.json

# 2. Scan or verify against the lockfile in CI (SARIF 2.1.0 for GitHub Code Scanning)
mrg scan tools.json --lock mcp-lock.json --sarif > mrg.sarif

# 3. Wrap any stdio MCP server in a live fail-closed runtime firewall (TOFU or pinned lockfile)
mrg proxy --lock mcp-lock.json -- python3 my_mcp_server.py
mrg proxy --tofu -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

## License
MIT
