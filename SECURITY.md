# Security Policy

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `Miss-G54/mcp-rugpull-guard`.

## Threat Model & Guarantees
- Zero external runtime dependencies (Python standard library only).
- Fail-closed runtime stdio JSON-RPC 2.0 proxy (`JSONRPC_SECURITY_BLOCKED = -32003`) on SHA-256 lockfile drift, tool poisoning, cloud-metadata SSRF, or sensitive credential-path access.
- Deterministic canonical JSON hashing (`sort_keys=True`, `ensure_ascii=True`, compact separators).
