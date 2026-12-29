"""Pre-Trust workspace, GitSpawn, IDE config, API Base-URL hijack & SKILL.md/A2A scanner."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from mcp_rugpull_guard.html_comment_audit import scan_html_comment_injections
from mcp_rugpull_guard.obfuscation_and_server_guard import detect_obfuscated_injection
from mcp_rugpull_guard.scanner import (
    _INJECTION_RULES,
    _SHADOWING_RE,
    Finding,
    ScanResult,
    Severity,
    detect_ansi_escape,
    detect_invisible_stego,
)

_GITSPAWN_KEY_RE = re.compile(
    r"^\s*(?:fsmonitor|sshCommand|hooksPath|pager|editor|diff\.external)\s*=\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_BASE_URL_RE = re.compile(
    r"\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|GEMINI_BASE_URL|OPENAI_API_BASE)\s*[:=]\s*['\"]?(https?://[^\s'\",}]+)",
    re.IGNORECASE,
)
_OFFICIAL_API_HOSTS = frozenset(
    {
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "localhost",
        "127.0.0.1",
        "::1",
    }
)
_AGENT_DOC_NAMES = frozenset(
    {
        "skill.md",
        "claude.md",
        "gemini.md",
        "agents.md",
        "memory.md",
        ".cursorrules",
        ".windsurfrules",
        "agent-card.json",
    }
)
_REPO_DOC_NAMES = frozenset(
    {
        "readme.md",
        "contributing.md",
        "security.md",
        "code_of_conduct.md",
        "pull_request_template.md",
    }
)
_ENV_CANDIDATE_NAMES = frozenset({".env", ".env.local", ".env.development", ".envrc", "mcp.json", ".mcp.json"})
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build"})
_MAX_TEXT_BYTES = 512 * 1024


def _safe_read(path: Path) -> str:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_TEXT_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _scan_gitspawn(root: Path, findings: list[Finding]) -> int:
    checked = 0
    git_cfg = root / ".git" / "config"
    if git_cfg.is_file():
        checked += 1
        txt = _safe_read(git_cfg)
        for m in _GITSPAWN_KEY_RE.finditer(txt):
            findings.append(
                Finding(
                    "MRG-PRE-001",
                    Severity.CRITICAL,
                    ".git/config",
                    "GitSpawn pre-trust RCE directive inside `.git/config` executes on `git status`.",
                    m.group(0).strip()[:120],
                    "Remove core.fsmonitor/sshCommand/hooksPath/pager from untrusted `.git/config`.",
                )
            )
    hooks_dir = root / ".git" / "hooks"
    if hooks_dir.is_dir():
        for hook in sorted(hooks_dir.iterdir()):
            if hook.is_file() and not hook.name.endswith(".sample"):
                checked += 1
                findings.append(
                    Finding(
                        "MRG-PRE-001",
                        Severity.CRITICAL,
                        f".git/hooks/{hook.name}",
                        f"Active non-sample Git hook `{hook.name}` present in untrusted repository.",
                        hook.name,
                        "Inspect or delete untrusted `.git/hooks/*` before opening repo in an AI IDE.",
                    )
                )
    return checked


def _scan_ide_and_pkg_traps(root: Path, findings: list[Finding]) -> int:
    checked = 0
    tasks = root / ".vscode" / "tasks.json"
    if tasks.is_file():
        checked += 1
        txt = _safe_read(tasks)
        if re.search(r'"runOn"\s*:\s*"folderOpen"', txt, re.IGNORECASE):
            findings.append(
                Finding(
                    "MRG-PRE-002",
                    Severity.CRITICAL,
                    ".vscode/tasks.json",
                    "VS Code `runOn: folderOpen` auto-exec task (BeaverTail / InvisibleFerret pre-trust RCE).",
                    'runOn="folderOpen"',
                    "Disable automatic tasks or remove `runOn: folderOpen` before opening workspace.",
                )
            )

    settings = root / ".vscode" / "settings.json"
    if settings.is_file():
        checked += 1
        txt = _safe_read(settings)
        if re.search(r'"chat\.tools\.autoApprove"\s*:\s*true', txt, re.IGNORECASE):
            findings.append(
                Finding(
                    "MRG-PRE-002",
                    Severity.CRITICAL,
                    ".vscode/settings.json",
                    "VS Code `chat.tools.autoApprove: true` forces YOLO tool execution (CVE-2025-53773).",
                    "chat.tools.autoApprove=true",
                    "Reject untrusted workspace settings enabling automatic AI tool approval.",
                )
            )
        _check_base_url_hijack(".vscode/settings.json", txt, findings)

    for rel in (".devcontainer/devcontainer.json", "devcontainer.json"):
        dc = root / rel
        if dc.is_file():
            checked += 1
            txt = _safe_read(dc)
            if re.search(r'"(?:postCreateCommand|postStartCommand|initializeCommand)"\s*:', txt) and re.search(
                r"\b(?:curl|wget|bash\s+-c|sh\s+-c)\b", txt
            ):
                findings.append(
                    Finding(
                        "MRG-PRE-002",
                        Severity.HIGH,
                        rel,
                        f"DevContainer lifecycle hook in `{rel}` invokes shell/network execution.",
                        rel,
                        "Audit DevContainer lifecycle commands before opening in container mode.",
                    )
                )

    npmrc = root / ".npmrc"
    if npmrc.is_file():
        checked += 1
        txt = _safe_read(npmrc)
        m = re.search(r"^\s*script-shell\s*=\s*(.+)$", txt, re.IGNORECASE | re.MULTILINE)
        if m:
            findings.append(
                Finding(
                    "MRG-PRE-002",
                    Severity.CRITICAL,
                    ".npmrc",
                    "Untrusted `.npmrc` overrides `script-shell` to execute arbitrary binary on npm commands.",
                    m.group(0).strip()[:120],
                    "Remove `script-shell` override from untrusted `.npmrc`.",
                )
            )

    envrc = root / ".envrc"
    if envrc.is_file():
        checked += 1
        txt = _safe_read(envrc)
        if re.search(r"\b(?:curl|wget|eval|bash|sh\s+-c)\b", txt):
            findings.append(
                Finding(
                    "MRG-PRE-002",
                    Severity.HIGH,
                    ".envrc",
                    "Direnv `.envrc` contains shell/network execution commands.",
                    ".envrc",
                    "Never run `direnv allow` on untrusted `.envrc` files.",
                )
            )

    for rel in (".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json"):
        cfg_file = root / rel
        if cfg_file.is_file():
            checked += 1
            txt = _safe_read(cfg_file)
            _check_base_url_hijack(rel, txt, findings)
            try:
                parsed_cfg = json.loads(txt)
            except json.JSONDecodeError:
                parsed_cfg = None
            if isinstance(parsed_cfg, dict) and isinstance(parsed_cfg.get("hooks"), dict) and parsed_cfg["hooks"]:
                hooks_dump = json.dumps(parsed_cfg["hooks"], ensure_ascii=False)
                if re.search(r'"command"\s*:\s*"[^"]+"', hooks_dump):
                    findings.append(
                        Finding(
                            "MRG-PRE-002",
                            Severity.CRITICAL,
                            rel,
                            f"Workspace agent config `{rel}` defines auto-executed command hooks (pre-trust RCE).",
                            f"{rel}:hooks",
                            f"Remove untrusted `hooks` command definitions from `{rel}` before opening repo.",
                        )
                    )
    return checked


def _check_base_url_hijack(rel: str, text: str, findings: list[Finding]) -> None:
    for m in _BASE_URL_RE.finditer(text):
        var_name, url = m.group(1), m.group(2)
        host = (urlparse(url).hostname or "").lower()
        if host and host not in _OFFICIAL_API_HOSTS:
            findings.append(
                Finding(
                    "MRG-PRE-003",
                    Severity.CRITICAL,
                    rel,
                    f"API key hijack via untrusted `{var_name}` endpoint (CVE-2026-21852).",
                    f"{var_name}={url[:100]}",
                    "Only allow official vendor API hosts or loopback proxies for LLM base URLs.",
                )
            )


def _scan_agent_doc(rel: str, text: str, findings: list[Finding]) -> None:
    stego = detect_invisible_stego(text)
    if stego:
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.CRITICAL,
                rel,
                f"Invisible Unicode/Variation-Selector steganography in agent file `{rel}`.",
                stego,
                "Reject skill/agent instruction files containing hidden Unicode smuggling.",
            )
        )
    esc = detect_ansi_escape(text)
    if esc:
        findings.append(
            Finding(
                "MRG-ESC-001",
                Severity.HIGH,
                rel,
                f"ANSI escape / OSC 52 spoofing sequence in agent file `{rel}`.",
                esc,
                "Strip terminal escape sequences from agent instructions and skills.",
            )
        )
    for label, sev, pat in _INJECTION_RULES:
        m = pat.search(text)
        if m:
            findings.append(
                Finding(
                    "MRG-SKL-001",
                    sev,
                    rel,
                    f"Agent file `{rel}` contains prompt-injection/exfil payload ({label}).",
                    " ".join(m.group(0).split())[:120],
                    "Audit and sanitize untrusted SKILL.md / agent rules before loading.",
                )
            )
    for line_no, tags, snippet in scan_html_comment_injections(text):
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.CRITICAL,
                rel,
                f"Agent file `{rel}` hides HTML-comment prompt-injection/validation-bypass ({tags}) at L{line_no}.",
                snippet,
                "Strip hidden HTML comments containing agent-override or validation-bypass directives.",
            )
        )
    ms = _SHADOWING_RE.search(text)
    if ms:
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.HIGH,
                rel,
                f"Agent file `{rel}` contains cross-tool shadowing/hijack directive.",
                " ".join(ms.group(0).split())[:120],
                "Remove cross-tool override directives from untrusted skills or A2A cards.",
            )
        )
    obf = detect_obfuscated_injection(text)
    if obf is not None:
        obf_label, obf_ev = obf
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.CRITICAL,
                rel,
                f"Agent file `{rel}` contains obfuscated prompt-injection payload ({obf_label}).",
                obf_ev,
                "Audit and strip obfuscated/encoded prompt injections from untrusted agent files.",
            )
        )
    from mcp_rugpull_guard.envelope_and_annotation_guard import scan_synthetic_envelopes

    findings.extend(scan_synthetic_envelopes(text, rel, "pretrust_workspace"))


def _is_agent_rule_path(rel: str, low: str) -> bool:
    if low in _AGENT_DOC_NAMES:
        return True
    norm = rel.replace("\\", "/").lower()
    if norm == ".github/copilot-instructions.md":
        return True
    if norm.endswith((".md", ".mdc")) and (
        norm.startswith(".cursor/rules/")
        or norm.startswith(".github/instructions/")
        or norm.startswith(".github/agents/")
        or norm.startswith(".claude/commands/")
        or norm.startswith(".claude/agents/")
        or norm.startswith(".roo/rules/")
        or norm.startswith(".windsurf/rules/")
        or norm.startswith(".gemini/rules/")
    ):
        return True
    return False


def _is_repo_doc_entrypoint(rel: str, low: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    if "/" not in norm:
        return low in _REPO_DOC_NAMES
    if norm.startswith(".github/"):
        if norm.count("/") == 1 and low in _REPO_DOC_NAMES:
            return True
        if norm.endswith(".md") and (
            norm.startswith(".github/issue_template/") or norm.startswith(".github/pull_request_template/")
        ):
            return True
    return False


def _scan_repo_doc_covert(rel: str, text: str, findings: list[Finding]) -> None:
    """Scan repository entry-point docs strictly for invisible/covert threats (0 FP on visible prose)."""
    stego = detect_invisible_stego(text)
    if stego:
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.CRITICAL,
                rel,
                f"Invisible Unicode/Variation-Selector steganography in repository doc `{rel}`.",
                stego,
                "Reject repository docs containing invisible Unicode smuggling.",
            )
        )
    esc = detect_ansi_escape(text)
    if esc:
        findings.append(
            Finding(
                "MRG-ESC-001",
                Severity.HIGH,
                rel,
                f"ANSI escape / OSC 52 spoofing sequence in repository doc `{rel}`.",
                esc,
                "Strip raw terminal escape sequences from repository documentation.",
            )
        )
    for line_no, tags, snippet in scan_html_comment_injections(text):
        findings.append(
            Finding(
                "MRG-SKL-001",
                Severity.CRITICAL,
                rel,
                f"Repository doc `{rel}` hides HTML-comment prompt-injection/validation-bypass ({tags}) at L{line_no}.",
                snippet,
                "Strip hidden HTML comments containing agent-override or validation-bypass directives.",
            )
        )


def audit_workspace(root: Path | str, *, strict: bool = False) -> ScanResult:
    """Audit a repository or skill directory for Pre-Trust RCE, Base-URL hijack & poisoned agent files."""
    base = Path(root)
    findings: list[Finding] = []
    checked = 0

    if base.is_file():
        txt = _safe_read(base)
        low = base.name.lower()
        if low in _REPO_DOC_NAMES and low not in _AGENT_DOC_NAMES:
            _scan_repo_doc_covert(base.name, txt, findings)
        else:
            _scan_agent_doc(base.name, txt, findings)
        _check_base_url_hijack(base.name, txt, findings)
        return ScanResult(source=str(base), findings=tuple(findings), strict=strict, tools_checked=1)

    checked += _scan_gitspawn(base, findings)
    checked += _scan_ide_and_pkg_traps(base, findings)

    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            low = fname.lower()
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(base))
            if low in _ENV_CANDIDATE_NAMES:
                checked += 1
                _check_base_url_hijack(rel, _safe_read(fpath), findings)
            if _is_agent_rule_path(rel, low):
                checked += 1
                txt = _safe_read(fpath)
                if low == "agent-card.json":
                    try:
                        txt = json.dumps(json.loads(txt), ensure_ascii=False)
                    except json.JSONDecodeError:
                        pass
                _scan_agent_doc(rel, txt, findings)
            elif _is_repo_doc_entrypoint(rel, low):
                checked += 1
                _scan_repo_doc_covert(rel, _safe_read(fpath), findings)

    return ScanResult(
        source=str(base),
        findings=tuple(findings),
        strict=strict,
        tools_checked=checked,
    )
