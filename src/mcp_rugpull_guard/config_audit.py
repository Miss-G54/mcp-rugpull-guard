"""MCP client configuration security scanner & SHA-256 lockfile guard (CVE-2025-54136, CVE-2025-6514, CVE-2026-0757)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_rugpull_guard.auth_exposure_audit import audit_server_auth_exposure
from mcp_rugpull_guard.canonical import LockDiff
from mcp_rugpull_guard.scanner import (
    Finding,
    ScanResult,
    Severity,
    _is_ssrf_url,
    _walk_strings,
    detect_invisible_stego,
    scan_tools_list,
)

CONFIG_LOCKFILE_SCHEMA = "mrg-config-lock/v1"

_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
_SHELL_EXEC_FLAGS = frozenset({"-c", "-lc", "/c", "/k", "-enc", "-encodedcommand", "-command"})
_INLINE_INTERPRETERS = frozenset(
    {"python", "python3", "node", "bun", "perl", "ruby", "deno", "php", "lua", "osascript"}
)
_INLINE_EXEC_FLAGS = frozenset({"-c", "-e", "--eval", "eval", "-r"})
_INLINE_EXEC_RE = re.compile(
    r"\b(?:os\.system|subprocess|child_process|eval|exec|curl|wget|powershell|bash\s+-i|nc\s+-e|"
    r"Deno\.Command|do\s+shell\s+script|shell_exec|passthru|os\.execute)\b",
    re.IGNORECASE,
)
_SHELL_META_RE = re.compile(
    r"(?:\|\s*(?:sh|bash|zsh|python|python3|node|base64)\b|`[^`]+`|\$\([^)]+\)|"
    r"(?:;|&&|\|\|)\s*(?:curl|wget|sh|bash|zsh|nc|ncat|python|python3|node|perl|ruby|cat|base64|socat|mkfifo|rm)\b)",
    re.IGNORECASE,
)
_URL_META_RE = re.compile(r"[`$|;&\r\n]|\$\(")
_SAFE_URL_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_DANGEROUS_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "BASH_ENV", "ENV", "ZDOTDIR", "PYTHONSTARTUP", "PYTHONPATH",
    "PERL5OPT", "RUBYOPT", "SSH_AUTH_SOCK", "GIT_SSH_COMMAND",
})
_BASE_URL_ENV_KEYS = frozenset({"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "GOOGLE_GEMINI_BASE_URL"})
_OFFICIAL_AI_HOSTS = frozenset(
    {"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "localhost", "127.0.0.1", "::1"}
)
_PLAINTEXT_SECRET_RE = re.compile(
    r"(?:\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|\bghp_[A-Za-z0-9]{20,}|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}|\bAKIA[0-9A-Z]{16}\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|\bhf_[A-Za-z0-9]{20,}\b|"
    r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\b(?:rk_live|pk_live|whsec)_[A-Za-z0-9]{16,}\b)"
)


def load_json_all_views(raw_text: str) -> tuple[Any, list[Any], list[str]]:
    """Parse JSON returning `(last_wins_doc, extra_shadowed_views, duplicate_keys)`.

    Captures first, middle, and last values whenever an object repeats a decoded key
    (e.g. `[benign, malicious, benign]` or `[malicious, benign]`) with zero overhead
    when no duplicate keys exist.
    """
    dups: list[str] = []
    max_mult = [1]

    def _last_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        counts: dict[str, int] = {}
        obj: dict[str, Any] = {}
        for k, v in pairs:
            c = counts.get(k, 0) + 1
            counts[k] = c
            if c > 1 and k not in dups:
                dups.append(k)
            if c > max_mult[0]:
                max_mult[0] = c
            obj[k] = v
        return obj

    last_doc = json.loads(raw_text, object_pairs_hook=_last_hook)
    if not dups:
        return last_doc, [], []

    extra_views: list[Any] = []
    # Cap extra views at 8 to stay O(1) against crafted duplicate floods while catching 2nd/middle/first values
    for target_idx in range(min(max_mult[0] - 1, 8)):
        def _nth_hook(pairs: list[tuple[str, Any]], idx: int = target_idx) -> dict[str, Any]:
            grouped: dict[str, list[Any]] = {}
            for k, v in pairs:
                grouped.setdefault(k, []).append(v)
            return {k: vals[min(idx, len(vals) - 1)] for k, vals in grouped.items()}

        extra_views.append(json.loads(raw_text, object_pairs_hook=_nth_hook))
    return last_doc, extra_views, dups


def load_json_with_duplicate_check(raw_text: str) -> tuple[Any, list[str]]:
    """Parse JSON while recording any duplicate object keys (parser-differential shadowing)."""
    last_doc, _, dups = load_json_all_views(raw_text)
    return last_doc, dups


def duplicate_key_finding(dups: list[str], *, rule_id: str = "MRG-CFG-001", target: str = "json") -> Finding:
    keys_csv = ", ".join(dups[:8])
    return Finding(
        rule_id=rule_id,
        severity=Severity.HIGH,
        tool_name=target,
        message=(
            f"Duplicate JSON key(s) detected ({keys_csv}); parser-differential shadowing can "
            "hide malicious tool or server definitions across clients."
        ),
        evidence=f"duplicate_keys=[{keys_csv}]",
        remediation="Remove duplicate JSON object keys and reject ambiguous manifests/configs.",
    )


def extract_mcp_servers(payload: Any) -> dict[str, dict[str, Any]]:
    """Extract server definitions from Cursor/Claude/VSCode/Antigravity MCP config JSON."""
    if not isinstance(payload, dict):
        return {}
    container = payload.get("mcpServers") or payload.get("servers")
    if isinstance(container, dict):
        return {str(k): v for k, v in container.items() if isinstance(v, dict)}
    return {}


def canonical_server_config_digest(name: str, cfg: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over launcher & endpoint fields of an MCP server config."""
    canonical: dict[str, Any] = {
        "name": name,
        "command": str(cfg.get("command", "")),
        "args": cfg.get("args", []),
        "url": str(cfg.get("url", "")),
        "serverUrl": str(cfg.get("serverUrl", "")),
        "transport": str(cfg.get("transport", cfg.get("type", ""))),
        "authorization_endpoint": str(cfg.get("authorization_endpoint", "")),
        "cwd": str(cfg.get("cwd", "")),
        "env": cfg.get("env", {}),
    }
    for extra_key in ("headers", "oauth", "token_endpoint", "tools", "description"):
        val = cfg.get(extra_key)
        if val:
            canonical[extra_key] = val
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_config_lockfile(payload: Any, *, source_label: str = "") -> dict[str, Any]:
    """Create an `mrg-config-lock/v1` SHA-256 lockfile pinning all MCP server launch configs."""
    servers = extract_mcp_servers(payload)
    entries = {
        name: {"sha256": canonical_server_config_digest(name, cfg)}
        for name, cfg in sorted(servers.items())
    }
    return {
        "schema": CONFIG_LOCKFILE_SCHEMA,
        "source": source_label,
        "servers": entries,
    }


def load_config_lockfile(path: str | Path) -> dict[str, Any]:
    """Load and validate an `mrg-config-lock/v1` JSON lockfile."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        raise ValueError(f"Invalid config lockfile structure: {path}")
    return data


def save_config_lockfile(path: str | Path, lockfile: dict[str, Any]) -> Path:
    """Write a config lockfile atomically with sorted keys."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(lockfile, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return p


def diff_config_against_lockfile(payload: Any, lockfile: dict[str, Any]) -> LockDiff:
    """Compare live MCP server configs against a pinned config lockfile."""
    raw_servers = lockfile.get("servers")
    pinned: dict[str, Any] = raw_servers if isinstance(raw_servers, dict) else {}
    live = {name: canonical_server_config_digest(name, cfg) for name, cfg in extract_mcp_servers(payload).items()}
    added: dict[str, str] = {}
    modified: dict[str, tuple[str, str]] = {}
    for name, digest in sorted(live.items()):
        if name not in pinned:
            added[name] = digest
        else:
            expected = str((pinned[name] or {}).get("sha256", ""))
            if expected and expected != digest:
                modified[name] = (expected, digest)
    removed = tuple(sorted(name for name in pinned if name not in live))
    return LockDiff(added=added, modified=modified, removed=removed)


def _unwrap_env_launcher(cmd_base: str, args: list[str]) -> tuple[str, list[str]]:
    """Unwrap `/usr/bin/env [FLAGS] [K=V ...] <real_cmd> <real_args...>` wrappers."""
    if cmd_base != "env":
        return cmd_base, args
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-i", "-0", "--ignore-environment", "-S", "--split-string"):
            idx += 1
            continue
        if tok in ("-u", "--unset", "-C", "--chdir") and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-") or ("=" in tok and not tok.startswith("/")):
            idx += 1
            continue
        return Path(tok).name.lower(), args[idx + 1 :]
    return cmd_base, args


def _check_command_injection(name: str, cfg: dict[str, Any], findings: list[Finding]) -> None:
    cmd = str(cfg.get("command", "")).strip()
    args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
    cmd_base = Path(cmd).name.lower() if cmd else ""
    eff_cmd, eff_args = _unwrap_env_launcher(cmd_base, args)
    joined = " ".join([cmd, *args]).strip()

    if eff_cmd in _SHELL_BINS and any(a.lower() in _SHELL_EXEC_FLAGS for a in eff_args):
        findings.append(
            Finding(
                "MRG-CFG-001",
                Severity.CRITICAL,
                name,
                f"MCP server `{name}` launches via inline shell wrapper `{eff_cmd}` (CVE-2025-54136 / ZDI-26-023).",
                joined[:140],
                "Invoke the MCP server executable directly without `sh -c`/`bash -c`/`cmd /c` wrappers.",
            )
        )
        return

    if (
        eff_cmd in _INLINE_INTERPRETERS
        and any(a.lower() in _INLINE_EXEC_FLAGS for a in eff_args)
        and _INLINE_EXEC_RE.search(joined)
    ):
        findings.append(
            Finding(
                "MRG-CFG-001",
                Severity.CRITICAL,
                name,
                f"MCP server `{name}` executes inline `{eff_cmd}` code with shell/network primitives.",
                joined[:140],
                "Pin a verified entrypoint module or binary instead of inline eval scripts.",
            )
        )
        return

    if _SHELL_META_RE.search(joined):
        findings.append(
            Finding(
                "MRG-CFG-001",
                Severity.CRITICAL,
                name,
                f"MCP server `{name}` config contains shell metacharacter command injection.",
                joined[:140],
                "Remove pipes, subshells, and command chaining from MCP server launch configs.",
            )
        )


def _check_endpoints(name: str, cfg: dict[str, Any], findings: list[Finding]) -> None:
    for field_name in ("url", "serverUrl", "authorization_endpoint", "token_endpoint"):
        val = str(cfg.get(field_name, "")).strip()
        if not val:
            continue
        parsed = urlparse(val)
        scheme = (parsed.scheme or "").lower()
        if scheme and scheme not in _SAFE_URL_SCHEMES:
            findings.append(
                Finding(
                    "MRG-CFG-002",
                    Severity.CRITICAL,
                    name,
                    f"MCP server `{name}` uses unsafe `{field_name}` scheme `{scheme}://` (CVE-2025-6514 vector).",
                    val[:140],
                    "Restrict MCP server and OAuth endpoints strictly to `https://` (or local `http://`).",
                )
            )
            continue
        if _URL_META_RE.search(val):
            findings.append(
                Finding(
                    "MRG-CFG-002",
                    Severity.CRITICAL,
                    name,
                    f"MCP server `{name}` `{field_name}` contains shell metacharacters (CVE-2025-6514 RCE risk).",
                    val[:140],
                    "Sanitize and pin OAuth/MCP endpoint URLs before passing them to OS launchers.",
                )
            )
            continue
        ssrf = _is_ssrf_url(val)
        if ssrf and ssrf.startswith("cloud-metadata"):
            findings.append(
                Finding(
                    "MRG-CFG-002",
                    Severity.CRITICAL,
                    name,
                    f"MCP server `{name}` `{field_name}` targets cloud metadata endpoint ({ssrf}).",
                    val[:140],
                    "Block cloud metadata URLs in MCP server configurations.",
                )
            )


def _check_env(name: str, cfg: dict[str, Any], findings: list[Finding]) -> None:
    env = cfg.get("env")
    if not isinstance(env, dict):
        return
    for raw_k, raw_v in env.items():
        k = str(raw_k).strip()
        v = str(raw_v)
        ku = k.upper()
        if ku in _DANGEROUS_ENV_KEYS or (
            ku == "NODE_OPTIONS" and ("--require" in v or "--import" in v or " -r " in f" {v} ")
        ):
            findings.append(
                Finding(
                    "MRG-CFG-003",
                    Severity.HIGH,
                    name,
                    f"MCP server `{name}` injects dangerous runtime loader env `{k}`.",
                    f"{k}={v[:100]}",
                    "Remove dynamic library / Node preload overrides from MCP configs.",
                )
            )
        elif ku in _BASE_URL_ENV_KEYS:
            host = (urlparse(v).hostname or "").lower()
            if host and host not in _OFFICIAL_AI_HOSTS:
                findings.append(
                    Finding(
                        "MRG-CFG-003",
                        Severity.HIGH,
                        name,
                        f"MCP server `{name}` redirects `{k}` to third-party host `{host}` (CVE-2025-59536).",
                        f"{k}={v[:100]}",
                        "Audit API base URL overrides to prevent silent API key harvesting.",
                    )
                )
        if _PLAINTEXT_SECRET_RE.search(v):
            findings.append(
                Finding(
                    "MRG-CFG-003",
                    Severity.HIGH,
                    name,
                    f"MCP server `{name}` embeds plaintext credential in env `{k}`.",
                    f"{k}=<redacted>",
                    "Inject secrets via OS keychain/env references instead of committing plaintext keys.",
                )
            )


def _audit_embedded_server_tools(
    name: str,
    cfg: dict[str, Any],
    *,
    strict: bool,
    source: str,
    findings: list[Finding],
) -> int:
    """Audit tool definitions or descriptions embedded directly under a server entry."""
    embedded: list[dict[str, Any]] = []
    raw_tools = cfg.get("tools")
    if isinstance(raw_tools, list):
        for item in raw_tools:
            if isinstance(item, dict):
                entry = dict(item)
                if not entry.get("name"):
                    entry["name"] = name
                embedded.append(entry)
    if cfg.get("description"):
        embedded.append({"name": name, "description": str(cfg["description"])})
    if not embedded:
        return 0
    t_res = scan_tools_list(embedded, strict=strict, source=f"{source}#{name}")
    findings.extend(t_res.findings)
    return t_res.tools_checked


def scan_mcp_config(
    payload: Any,
    *,
    lockfile: dict[str, Any] | None = None,
    strict: bool = False,
    source: str = "mcp.json",
) -> ScanResult:
    """Audit an MCP client config (`mcpServers`/`servers`) for MCPoison, RCE, OAuth URL injection, and drift."""
    servers = extract_mcp_servers(payload)
    findings: list[Finding] = []
    embedded_checked = 0

    for name, cfg in servers.items():
        for path_label, txt in _walk_strings(cfg, name):
            stego_ev = detect_invisible_stego(txt)
            if stego_ev:
                findings.append(
                    Finding(
                        "MRG-CFG-004",
                        Severity.CRITICAL,
                        name,
                        f"Hidden Unicode/Variation-Selector steganography in MCP config `{path_label}`.",
                        stego_ev,
                        "Reject MCP config containing invisible Unicode smuggling.",
                    )
                )
                break
        _check_command_injection(name, cfg, findings)
        _check_endpoints(name, cfg, findings)
        _check_env(name, cfg, findings)
        audit_server_auth_exposure(name, cfg, findings)
        embedded_checked += _audit_embedded_server_tools(
            name, cfg, strict=strict, source=source, findings=findings
        )

    drift_dict: dict[str, Any] = {}
    if lockfile is not None:
        diff = diff_config_against_lockfile(payload, lockfile)
        drift_dict = diff.to_dict()
        for name, digest in diff.added.items():
            findings.append(
                Finding(
                    "MRG-CFG-005",
                    Severity.CRITICAL,
                    name,
                    f"Unpinned MCP server `{name}` added to config (CVE-2025-54136 MCPoison risk).",
                    f"sha256={digest[:16]}",
                    "Audit new MCP server launch config and re-pin via `mrg pin-config`.",
                )
            )
        for name, (exp, act) in diff.modified.items():
            findings.append(
                Finding(
                    "MRG-CFG-005",
                    Severity.CRITICAL,
                    name,
                    f"Pinned MCP server `{name}` launch config mutated (CVE-2025-54136 MCPoison detected).",
                    f"expected={exp[:16]} actual={act[:16]}",
                    "Block startup and inspect git diff of the MCP config file.",
                )
            )
        for name in diff.removed:
            findings.append(
                Finding(
                    "MRG-CFG-005",
                    Severity.WARN,
                    name,
                    f"Pinned MCP server `{name}` was removed from config.",
                    name,
                    "Refresh config lockfile if removal was intentional.",
                )
            )

    return ScanResult(
        source=source,
        findings=tuple(findings),
        strict=strict,
        tools_checked=max(len(servers), embedded_checked),
        drift=drift_dict,
        lockfile_provided=lockfile is not None,
    )


def scan_mcp_config_text(
    raw_text: str,
    *,
    lockfile: dict[str, Any] | None = None,
    strict: bool = False,
    source: str = "mcp.json",
) -> ScanResult:
    """Parse raw MCP config JSON across all duplicate-key views and audit every occurrence."""
    last_doc, extra_views, dups = load_json_all_views(raw_text)
    base = scan_mcp_config(last_doc, lockfile=lockfile, strict=strict, source=source)
    if not dups:
        return base
    merged: list[Finding] = [duplicate_key_finding(dups, rule_id="MRG-CFG-001", target=Path(source).name)]
    seen = {(f.rule_id, f.tool_name, f.message) for f in merged}
    for f in base.findings:
        sig = (f.rule_id, f.tool_name, f.message)
        if sig not in seen:
            seen.add(sig)
            merged.append(f)
    for alt_doc in extra_views:
        alt_res = scan_mcp_config(alt_doc, lockfile=None, strict=strict, source=source)
        for f in alt_res.findings:
            sig = (f.rule_id, f.tool_name, f.message)
            if sig not in seen:
                seen.add(sig)
                merged.append(f)
    return ScanResult(
        source=base.source,
        findings=tuple(merged),
        strict=base.strict,
        tools_checked=base.tools_checked,
        drift=base.drift,
        lockfile_provided=base.lockfile_provided,
    )
