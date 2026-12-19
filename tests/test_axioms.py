"""Tests for verdict.axioms (unchecked assumptions & vacuous empty manifest guard)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_rugpull_guard import VerdictAxiom, derive_mcp_axioms
from mcp_rugpull_guard.canonical import build_lockfile
from mcp_rugpull_guard.cli import main as cli_main
from mcp_rugpull_guard.config_audit import build_config_lockfile, scan_mcp_config
from mcp_rugpull_guard.response_guard import scan_tool_response
from mcp_rugpull_guard.scanner import scan_tool_call, scan_tools_list


def test_empty_manifest_surfaces_vacuous_pass_axiom() -> None:
    res = scan_tools_list({"tools": []}, source="empty.json")
    assert res.blocked is False
    d = res.to_dict()
    ids = {a["axiom_id"] for a in d["unchecked_assumptions"]}
    assert "AXIOM-MCP-VACUOUS-EMPTY" in ids
    assert "AXIOM-MCP-NO-LOCKFILE" in ids
    assert d["axiom_count"] == len(d["unchecked_assumptions"])


def test_pinned_non_empty_manifest_drops_empty_and_nolock_axioms() -> None:
    payload = {"tools": [{"name": "ping", "description": "Health check", "inputSchema": {"type": "object"}}]}
    lock = build_lockfile(payload["tools"])
    res = scan_tools_list(payload, source="ok.json", lockfile=lock)
    ids = {a.axiom_id for a in res.unchecked_assumptions}
    assert "AXIOM-MCP-VACUOUS-EMPTY" not in ids
    assert "AXIOM-MCP-NO-LOCKFILE" not in ids
    assert "AXIOM-MCP-STATIC-ONLY" in ids
    assert isinstance(derive_mcp_axioms(res)[0], VerdictAxiom)


def test_config_audit_propagates_lockfile_provided() -> None:
    cfg = {"mcpServers": {"fs": {"command": "python3", "args": ["-m", "my_mcp"]}}}
    unpinned = scan_mcp_config(cfg, source="mcp.json")
    assert "AXIOM-MCP-NO-LOCKFILE" in {a.axiom_id for a in unpinned.unchecked_assumptions}

    lock = build_config_lockfile(cfg)
    pinned = scan_mcp_config(cfg, lockfile=lock, source="mcp.json")
    assert pinned.lockfile_provided is True
    assert "AXIOM-MCP-NO-LOCKFILE" not in {a.axiom_id for a in pinned.unchecked_assumptions}


def test_runtime_tool_call_and_response_axioms() -> None:
    call_res = scan_tool_call("fetch", {"url": "http://127.0.0.1:8080/health"}, allow_private_urls=True)
    call_ids = {a.axiom_id for a in call_res.unchecked_assumptions}
    assert "AXIOM-MCP-STATIC-ONLY" not in call_ids
    assert "AXIOM-MCP-PRIVATE-SSRF-WAIVED" in call_ids

    resp_res = scan_tool_response("fetch", {"content": [{"type": "text", "text": "ok"}]})
    resp_ids = {a.axiom_id for a in resp_res.unchecked_assumptions}
    assert "AXIOM-MCP-STATIC-ONLY" not in resp_ids
    assert "AXIOM-MCP-RESPONSE-UNSCANNED" not in resp_ids


def test_cli_text_output_prints_unchecked_assumptions(tmp_path: Path, capsys: Any) -> None:
    mpath = tmp_path / "tools.json"
    mpath.write_text(json.dumps({"tools": []}), encoding="utf-8")
    rc = cli_main(["scan", str(mpath)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Unchecked assumptions (axioms):" in out
    assert "AXIOM-MCP-VACUOUS-EMPTY" in out
