"""TDD & AST rule-completeness contract tests for mcp-rugpull-guard v0.8.0."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import mcp_rugpull_guard as mrg
from mcp_rugpull_guard.cli import main
from mcp_rugpull_guard.rule_catalog import (
    AXIOM_CATALOG,
    CATEGORIES,
    RULE_CATALOG,
    SARIF_RULE_DESCRIPTIONS,
    format_rules_text,
    get_rule,
    list_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "mcp_rugpull_guard"
README_PATH = REPO_ROOT / "README.md"

_RULE_ID_RE = re.compile(r"^MRG-[A-Z]{2,5}-\d{3}$")
_AXIOM_ID_RE = re.compile(r"^AXIOM-MCP-[A-Z0-9-]+$")


def _collect_ast_literals(pattern: re.Pattern[str]) -> set[str]:
    found: set[str] = set()
    for py_file in sorted(SRC_DIR.glob("*.py")):
        if py_file.name == "rule_catalog.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and pattern.match(node.value):
                found.add(node.value)
    return found


def test_version_and_catalog_exports() -> None:
    semver = tuple(int(p) for p in mrg.__version__.split(".")[:3])
    assert semver >= (0, 8, 0)
    assert len(RULE_CATALOG) == 39
    assert len(AXIOM_CATALOG) == 7
    assert len(SARIF_RULE_DESCRIPTIONS) == len(RULE_CATALOG)
    assert len(CATEGORIES) == 7


def test_ast_rule_and_axiom_completeness_contract() -> None:
    """Every MRG-* rule and AXIOM-MCP-* axiom emitted in src/ must match RULE_CATALOG, SARIF, and README.md."""
    src_rules = _collect_ast_literals(_RULE_ID_RE)
    src_axioms = _collect_ast_literals(_AXIOM_ID_RE)
    catalog_rules = {spec.rule_id for spec in RULE_CATALOG}
    catalog_axioms = {ax.axiom_id for ax in AXIOM_CATALOG}

    assert len(catalog_rules) == len(RULE_CATALOG), "Duplicate rule_id in RULE_CATALOG"
    assert len(catalog_axioms) == len(AXIOM_CATALOG), "Duplicate axiom_id in AXIOM_CATALOG"
    assert src_rules == catalog_rules, f"Mismatch src vs catalog rules: {src_rules ^ catalog_rules}"
    assert src_axioms == catalog_axioms, f"Mismatch src vs catalog axioms: {src_axioms ^ catalog_axioms}"
    assert set(SARIF_RULE_DESCRIPTIONS.keys()) == catalog_rules

    readme_text = README_PATH.read_text(encoding="utf-8")
    missing_rules_readme = sorted(rid for rid in catalog_rules if rid not in readme_text)
    missing_axioms_readme = sorted(aid for aid in catalog_axioms if aid not in readme_text)
    assert missing_rules_readme == [], f"Rules missing from README.md: {missing_rules_readme}"
    assert missing_axioms_readme == [], f"Axioms missing from README.md: {missing_axioms_readme}"


def test_list_rules_filters_and_get_rule() -> None:
    full = list_rules()
    assert full["version"] == mrg.__version__
    assert full["rule_count"] == 39
    assert full["axiom_count"] == 7
    assert "verdict_axiom" in full["categories"]

    cfg = list_rules(category="mcp_config")
    assert cfg["rule_count"] == 5
    assert cfg["axiom_count"] == 0
    assert {r["rule_id"] for r in cfg["rules"]} == {f"MRG-CFG-00{i}" for i in range(1, 6)}

    warn = list_rules(severity="warn")
    assert warn["rule_count"] == 4
    warn_ids = {r["rule_id"] for r in warn["rules"]}
    assert "MRG-AUTH-003" in warn_ids
    assert "MRG-CIS-004" in warn_ids
    assert warn["axiom_count"] == 0

    no_ax = list_rules(include_axioms=False)
    assert no_ax["rule_count"] == 39
    assert no_ax["axiom_count"] == 0

    ax_only = list_rules(category="verdict_axiom")
    assert ax_only["rule_count"] == 0
    assert ax_only["axiom_count"] == 7

    hit_rule = get_rule("mrg-hny-002")
    assert hit_rule is not None and hit_rule["rule_id"] == "MRG-HNY-002" and hit_rule["severity"] == "critical"
    hit_ax = get_rule("axiom-mcp-no-lockfile")
    assert hit_ax is not None and hit_ax["axiom_id"] == "AXIOM-MCP-NO-LOCKFILE"
    assert get_rule("MRG-NOPE-999") is None

    txt = format_rules_text(full)
    assert "39 rule(s), 7 verdict axiom(s)" in txt
    assert "MRG-HNY-002" in txt
    assert "AXIOM-MCP-NO-LOCKFILE" in txt


def test_cli_rules_subcommand_text_and_json(capsys) -> None:
    rc_json = main(["rules", "--category", "honey_deception", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule_count"] == 2
    assert {r["rule_id"] for r in payload["rules"]} == {"MRG-HNY-001", "MRG-HNY-002"}

    rc_text = main(["rules", "--severity", "critical", "--no-axioms"])
    assert rc_text == 0
    out = capsys.readouterr().out
    assert "MRG-CFG-001" in out
    assert "AXIOM-MCP-" not in out
