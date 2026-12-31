"""CLI entrypoint for mcp-rugpull-guard (`mcp-rugpull-guard` / `mrg`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from mcp_rugpull_guard import __version__
from mcp_rugpull_guard.canonical import (
    build_lockfile,
    diff_against_lockfile,
    extract_tools,
    load_lockfile,
    save_lockfile,
)
from mcp_rugpull_guard.cis_http_audit import (
    audit_http_endpoint_snapshot,
    evaluate_cis_http_posture,
    probe_http_endpoint,
)
from mcp_rugpull_guard.config_audit import (
    build_config_lockfile,
    duplicate_key_finding,
    load_config_lockfile,
    load_json_with_duplicate_check,
    save_config_lockfile,
    scan_mcp_config,
)
from mcp_rugpull_guard.honey_tripwires import (
    HoneyTripwireEngine,
    generate_honey_manifest,
    load_honey_manifest,
    save_honey_manifest,
    validate_honey_manifest,
)
from mcp_rugpull_guard.pretrust_audit import audit_workspace
from mcp_rugpull_guard.proxy import run_stdio_proxy
from mcp_rugpull_guard.rule_catalog import format_rules_text, list_rules
from mcp_rugpull_guard.sarif import findings_to_sarif
from mcp_rugpull_guard.scanner import ScanResult, scan_tools_list


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-rugpull-guard",
        description=(
            "Zero-dependency MCP runtime rug-pull firewall, MCPoison config guard, "
            "SHA-256 pinner & SARIF scanner."
        ),
    )
    p.add_argument("-V", "--version", action="version", version=f"mcp-rugpull-guard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    p_pin = sub.add_parser("pin", help="Generate a canonical SHA-256 lockfile from a clean MCP tools/list JSON.")
    p_pin.add_argument("manifest", help="Path to MCP tools/list JSON file.")
    p_pin.add_argument("-o", "--out", default="mcp-lock.json", help="Lockfile output path (default: mcp-lock.json).")
    p_pin.add_argument("--server", default="", help="Optional MCP server label.")
    p_pin.add_argument("--allow-unsafe", action="store_true", help="Write lockfile even if static findings exist.")

    p_scan = sub.add_parser("scan", help="Scan an MCP tools/list JSON for stego, injection, shadowing & drift.")
    p_scan.add_argument("manifest", help="Path to MCP tools/list JSON file.")
    p_scan.add_argument("--lock", default=None, help="Optional SHA-256 lockfile to verify against.")
    p_scan.add_argument("--strict", action="store_true", help="Fail on WARN findings.")
    p_scan.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    p_scan.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")

    p_diff = sub.add_parser("diff", help="Diff a live MCP tools/list manifest against a pinned SHA-256 lockfile.")
    p_diff.add_argument("lockfile", help="Path to pinned SHA-256 lockfile JSON.")
    p_diff.add_argument("manifest", help="Path to MCP tools/list JSON file.")
    p_diff.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON diff report.")

    p_pincfg = sub.add_parser("pin-config", help="Pin an MCP client config (mcp.json) against CVE-2025-54136 MCPoison.")
    p_pincfg.add_argument("config", help="Path to MCP client config JSON (mcpServers/servers).")
    p_pincfg.add_argument("-o", "--out", default="mcp-config-lock.json", help="Config lockfile output path.")
    p_pincfg.add_argument("--allow-unsafe", action="store_true", help="Write lockfile even if static findings exist.")

    p_scancfg = sub.add_parser("scan-config", help="Audit mcp.json/claude_desktop_config.json for MCPoison & RCE.")
    p_scancfg.add_argument("config", help="Path to MCP client config JSON.")
    p_scancfg.add_argument("--lock", default=None, help="Optional SHA-256 config lockfile to verify against.")
    p_scancfg.add_argument("--strict", action="store_true", help="Fail on WARN findings.")
    p_scancfg.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    p_scancfg.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")

    p_repo = sub.add_parser(
        "audit-repo",
        help="Audit an untrusted repository or skill folder for Pre-Trust RCE, GitSpawn, Base-URL hijack & SKILL.md.",
    )
    p_repo.add_argument("path", help="Directory or file path to audit.")
    p_repo.add_argument("--strict", action="store_true", help="Fail on WARN findings.")
    p_repo.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    p_repo.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")

    p_proxy = sub.add_parser("proxy", help="Wrap a stdio MCP server in a live JSON-RPC 2.0 rug-pull firewall.")
    p_proxy.add_argument("--lock", default=None, help="Pinned SHA-256 lockfile JSON path.")
    p_proxy.add_argument(
        "--tofu", action="store_true", help="Trust-On-First-Use: pin first clean tools/list in memory."
    )
    p_proxy.add_argument("--audit-only", action="store_true", help="Log alerts without blocking.")
    p_proxy.add_argument("--strict", action="store_true", help="Treat WARN findings as blocking.")
    p_proxy.add_argument("--allow-private-urls", action="store_true", help="Allow loopback/private URLs in tool calls.")
    p_proxy.add_argument(
        "--allow-list-changed", action="store_true", help="Forward dynamic list_changed notifications."
    )
    p_proxy.add_argument("--no-response-scan", action="store_true", help="Disable tool-response injection firewall.")
    p_proxy.add_argument(
        "--honey-tools", action="store_true", help="Enable HoneyAgent decoy tools & per-session canaries."
    )
    p_proxy.add_argument("--honey-canary-file", default=None, help="Path to HoneyAgent manifest JSON.")
    p_proxy.add_argument(
        "--honey-profile",
        choices=("neutral", "lure"),
        default="neutral",
        help="Honey-tool profile (neutral=low FP, lure=higher coverage).",
    )
    p_proxy.add_argument(
        "--honey-lock-session",
        action="store_true",
        help="Block all subsequent tools/call after session compromise.",
    )
    p_proxy.add_argument("--audit-log", default=None, help="Append blocked/audited security events to JSONL file.")
    p_proxy.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Downstream MCP server command after `--`.")

    p_hinit = sub.add_parser(
        "honey-init", help="Generate a per-session HoneyAgent decoy-tools & canary manifest JSON."
    )
    p_hinit.add_argument("-o", "--out", default="honey-manifest.json", help="Manifest output path.")
    p_hinit.add_argument("--session", default=None, help="Optional session ID.")
    p_hinit.add_argument("--seed", default=None, help="Optional deterministic HMAC seed.")
    p_hinit.add_argument("--profile", choices=("neutral", "lure"), default="neutral", help="Decoy profile.")
    p_hinit.add_argument("--canaries", type=int, default=2, help="Number of synthetic canary tokens to generate.")
    p_hinit.add_argument("--json", action="store_true", dest="as_json", help="Print manifest JSON to stdout.")

    p_hchk = sub.add_parser(
        "honey-check", help="Validate a HoneyAgent manifest JSON and optionally check a tools/call payload."
    )
    p_hchk.add_argument("manifest", help="Path to HoneyAgent manifest JSON file.")
    p_hchk.add_argument("--call", default=None, help="Optional JSON file with {name, arguments} tools/call.")
    p_hchk.add_argument("--strict", action="store_true", help="Fail on WARN findings.")
    p_hchk.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    p_hchk.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")

    p_rules = sub.add_parser("rules", help="List all canonical MRG-* rules & AXIOM-MCP-* verdict axioms.")
    p_rules.add_argument(
        "--category",
        default="",
        help="Filter by category (e.g. tool_schema, mcp_config, runtime_proxy).",
    )
    p_rules.add_argument(
        "--severity",
        default="",
        help="Filter by severity (critical, high, warn, info) or SARIF level.",
    )
    p_rules.add_argument("--no-axioms", action="store_true", help="Omit proof-carrying AXIOM-MCP-* verdict axioms.")
    p_rules.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON catalog.")

    p_ep = sub.add_parser(
        "audit-endpoint",
        help="Audit a remote HTTP/SSE MCP endpoint (live read-only 4-probe) or offline JSON snapshot (CIS v1.0.1).",
    )
    p_ep.add_argument("target", help="Remote http(s):// MCP endpoint URL or local JSON probe snapshot file.")
    p_ep.add_argument("--strict", action="store_true", help="Fail on WARN findings.")
    p_ep.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON posture + scan report.")
    p_ep.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 report.")
    p_ep.add_argument("--timeout", type=float, default=5.5, help="HTTP probe timeout in seconds (default: 5.5).")
    p_ep.add_argument("--proxy", default=None, help="Optional HTTP/HTTPS proxy URL for live probing.")
    p_ep.add_argument("--allow-private-urls", action="store_true", help="Allow probing loopback/private endpoints.")
    p_ep.add_argument("--save-snapshot", default=None, help="Save live HTTP probe snapshot JSON to path.")
    return p


def _emit_scan(res: ScanResult, *, uri: str, sarif: bool, as_json: bool) -> int:
    if sarif:
        print(json.dumps(findings_to_sarif(res, __version__, uri=uri), indent=2))
    elif as_json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        status = "BLOCKED" if res.blocked else "PASS"
        print(f"[{status}] {res.source}: {res.tools_checked} items, {len(res.findings)} findings")
        for f in res.findings:
            print(f"  - {f.rule_id} [{f.severity.value.upper()}] ({f.tool_name}): {f.message}")
        axioms = res.unchecked_assumptions
        if axioms:
            print(f"Unchecked assumptions (axioms): {len(axioms)}")
            for ax in axioms:
                print(f"  ~ [{ax.scope}] {ax.axiom_id}: {ax.summary}")
    return 1 if res.blocked else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "pin":
        raw, dups = load_json_with_duplicate_check(Path(args.manifest).read_text(encoding="utf-8"))
        res = scan_tools_list(raw, source=str(args.manifest))
        if dups:
            dup = duplicate_key_finding(
                dups, rule_id="MRG-SCH-001", target=Path(args.manifest).name
            )
            res = replace(res, findings=(dup, *res.findings))
        if res.blocked and not args.allow_unsafe:
            sys.stderr.write(f"Refusing to pin poisoned manifest ({len(res.findings)} findings). Use --allow-unsafe.\n")
            return 1
        lock = build_lockfile(extract_tools(raw), server_label=args.server or Path(args.manifest).name)
        dest = save_lockfile(args.out, lock)
        print(f"Pinned {len(lock['tools'])} tools -> {dest}")
        return 0

    if args.command == "scan":
        raw, dups = load_json_with_duplicate_check(Path(args.manifest).read_text(encoding="utf-8"))
        lock = load_lockfile(args.lock) if args.lock else None
        res = scan_tools_list(raw, lockfile=lock, strict=args.strict, source=str(args.manifest))
        if dups:
            dup = duplicate_key_finding(
                dups, rule_id="MRG-SCH-001", target=Path(args.manifest).name
            )
            res = replace(res, findings=(dup, *res.findings))
        return _emit_scan(res, uri=str(args.manifest), sarif=args.sarif, as_json=args.as_json)

    if args.command == "diff":
        lock = load_lockfile(args.lockfile)
        raw = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        diff = diff_against_lockfile(extract_tools(raw), lock)
        if args.as_json:
            print(json.dumps(diff.to_dict(), indent=2))
        elif diff.clean:
            print(f"[CLEAN] {args.manifest} matches {args.lockfile}")
        else:
            print(f"[DRIFT] added={len(diff.added)} modified={len(diff.modified)} removed={len(diff.removed)}")
            for name, digest in diff.added.items():
                print(f"  + {name} ({digest[:16]})")
            for name, (exp, act) in diff.modified.items():
                print(f"  ~ {name} ({exp[:16]} -> {act[:16]})")
            for name in diff.removed:
                print(f"  - {name}")
        return 0 if diff.clean else 1

    if args.command == "pin-config":
        raw, dups = load_json_with_duplicate_check(Path(args.config).read_text(encoding="utf-8"))
        res = scan_mcp_config(raw, source=str(args.config))
        if dups:
            dup = duplicate_key_finding(
                dups, rule_id="MRG-CFG-001", target=Path(args.config).name
            )
            res = replace(res, findings=(dup, *res.findings))
        if res.blocked and not args.allow_unsafe:
            sys.stderr.write(f"Refusing to pin unsafe MCP config ({len(res.findings)} findings). Use --allow-unsafe.\n")
            return 1
        lock = build_config_lockfile(raw, source_label=Path(args.config).name)
        dest = save_config_lockfile(args.out, lock)
        print(f"Pinned {len(lock['servers'])} MCP servers -> {dest}")
        return 0

    if args.command == "scan-config":
        raw, dups = load_json_with_duplicate_check(Path(args.config).read_text(encoding="utf-8"))
        lock = load_config_lockfile(args.lock) if args.lock else None
        res = scan_mcp_config(raw, lockfile=lock, strict=args.strict, source=str(args.config))
        if dups:
            dup = duplicate_key_finding(
                dups, rule_id="MRG-CFG-001", target=Path(args.config).name
            )
            res = replace(res, findings=(dup, *res.findings))
        return _emit_scan(res, uri=str(args.config), sarif=args.sarif, as_json=args.as_json)

    if args.command == "audit-repo":
        res = audit_workspace(args.path, strict=args.strict)
        return _emit_scan(res, uri=str(args.path), sarif=args.sarif, as_json=args.as_json)

    if args.command == "proxy":
        cmd = list(args.server_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            sys.stderr.write("mcp-rugpull-guard proxy: missing downstream server command after `--`\n")
            return 2
        lock = load_lockfile(args.lock) if args.lock else None
        return run_stdio_proxy(
            cmd,
            lockfile=lock,
            tofu=args.tofu,
            audit_only=args.audit_only,
            strict=args.strict,
            allow_private_urls=args.allow_private_urls,
            allow_list_changed=args.allow_list_changed,
            scan_responses=not args.no_response_scan,
            honey_tools=args.honey_tools,
            honey_canary_file=args.honey_canary_file,
            honey_profile=args.honey_profile,
            honey_lock_session_on_trip=args.honey_lock_session,
            audit_log=args.audit_log,
        )

    if args.command == "honey-init":
        manifest = generate_honey_manifest(
            session_id=args.session,
            seed=args.seed,
            profile=args.profile,
            canary_count=args.canaries,
        )
        dest = save_honey_manifest(args.out, manifest)
        if args.as_json:
            print(json.dumps(manifest, indent=2))
        else:
            print(
                f"Generated HoneyAgent manifest ({manifest['profile']}): "
                f"{len(manifest['honey_tools'])} tools, {len(manifest['honey_canaries'])} canaries -> {dest}"
            )
        return 0

    if args.command == "honey-check":
        raw = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        errs = validate_honey_manifest(raw)
        if errs:
            if args.as_json:
                print(json.dumps({"valid": False, "errors": errs}, indent=2))
            else:
                print(f"[INVALID] {args.manifest}: {len(errs)} error(s)")
                for e in errs:
                    print(f"  - {e}")
            return 1
        if args.call:
            manifest = load_honey_manifest(args.manifest)
            engine = HoneyTripwireEngine.from_manifest(manifest)
            call_obj = json.loads(Path(args.call).read_text(encoding="utf-8"))
            res = engine.inspect_tool_call(str(call_obj.get("name", "")), call_obj.get("arguments", {}))
            scan_res = res.to_scan_result(source=str(args.call))
            return _emit_scan(scan_res, uri=str(args.call), sarif=args.sarif, as_json=args.as_json)
        if args.as_json:
            print(json.dumps({"valid": True, "profile": raw.get("profile", "neutral")}, indent=2))
        else:
            print(
                f"[VALID] {args.manifest}: profile={raw.get('profile', 'neutral')} "
                f"tools={len(raw.get('honey_tools', []))} canaries={len(raw.get('honey_canaries', []))}"
            )
        return 0

    if args.command == "rules":
        cat = list_rules(
            category=args.category,
            severity=args.severity,
            include_axioms=not args.no_axioms,
        )
        if args.as_json:
            print(json.dumps(cat, indent=2))
        else:
            print(format_rules_text(cat))
        return 0

    if args.command == "audit-endpoint":
        target = str(args.target)
        if target.startswith(("http://", "https://")):
            snapshot = probe_http_endpoint(
                target,
                timeout_sec=args.timeout,
                proxy=args.proxy,
                allow_private=args.allow_private_urls,
            )
            if args.save_snapshot:
                out_p = Path(args.save_snapshot)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        else:
            snapshot = json.loads(Path(target).read_text(encoding="utf-8"))
        res = audit_http_endpoint_snapshot(snapshot, strict=args.strict, source=target)
        posture = evaluate_cis_http_posture(snapshot, strict=args.strict, source=target)
        if args.sarif:
            print(json.dumps(findings_to_sarif(res, __version__, uri=target), indent=2))
        elif args.as_json:
            payload = {
                **posture,
                "blocked": res.blocked,
                "findings": [f.to_dict() for f in res.findings],
                "unchecked_assumptions": [a.to_dict() for a in res.unchecked_assumptions],
            }
            print(json.dumps(payload, indent=2))
        else:
            status = "BLOCKED" if res.blocked else "PASS"
            print(
                f"[{status}] {posture['endpoint_url']}: gate={posture['gate_type']} "
                f"score={posture['score']}/100 (Grade {posture['grade']}), {len(res.findings)} findings"
            )
            for f in res.findings:
                print(f"  - {f.rule_id} [{f.severity.value.upper()}] ({f.tool_name}): {f.message}")
            axioms = res.unchecked_assumptions
            if axioms:
                print(f"Unchecked assumptions (axioms): {len(axioms)}")
                for ax in axioms:
                    print(f"  ~ [{ax.scope}] {ax.axiom_id}: {ax.summary}")
        return 1 if res.blocked else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
