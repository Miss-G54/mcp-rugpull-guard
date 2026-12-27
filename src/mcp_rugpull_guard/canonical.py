"""Deterministic canonical JSON hashing and SHA-256 lockfile verification for MCP tools/list."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LOCKFILE_SCHEMA = "mrg-lock/v1"


@dataclass(frozen=True)
class LockDiff:
    """Structured diff between a live MCP tools/list payload and a pinned lockfile."""

    added: dict[str, str] = field(default_factory=dict)
    modified: dict[str, tuple[str, str]] = field(default_factory=dict)
    removed: tuple[str, ...] = ()

    @property
    def clean(self) -> bool:
        return not self.added and not self.modified and not self.removed

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "added": dict(self.added),
            "modified": {k: {"expected": v[0], "actual": v[1]} for k, v in self.modified.items()},
            "removed": list(self.removed),
        }


def extract_tools(payload: Any) -> list[dict[str, Any]]:
    """Extract normalized MCP tool dicts from raw list, tools/list object, or JSON-RPC response."""
    if isinstance(payload, list):
        return [t for t in payload if isinstance(t, dict) and isinstance(t.get("name"), str)]
    if isinstance(payload, dict):
        if isinstance(payload.get("tools"), list):
            return [t for t in payload["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str)]
        res = payload.get("result")
        if isinstance(res, dict) and isinstance(res.get("tools"), list):
            return [t for t in res["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str)]
    return []


def canonical_tool_digest(tool: dict[str, Any]) -> str:
    """Compute a stable SHA-256 hex digest over security-relevant MCP tool schema fields."""
    schema = tool.get("inputSchema")
    if schema is None:
        schema = tool.get("input_schema", {})
    canonical: dict[str, Any] = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": schema,
        "annotations": tool.get("annotations", {}),
    }
    title = tool.get("title")
    if title:
        canonical["title"] = str(title)
    out_schema = tool.get("outputSchema")
    if out_schema is None:
        out_schema = tool.get("output_schema")
    if out_schema:
        canonical["outputSchema"] = out_schema
    meta = tool.get("_meta")
    if meta:
        canonical["_meta"] = meta
    execution = tool.get("execution")
    if execution:
        canonical["execution"] = execution
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_lockfile(tools: Sequence[dict[str, Any]], *, server_label: str = "") -> dict[str, Any]:
    """Create a canonical SHA-256 lockfile for a trusted MCP tools/list snapshot."""
    entries: dict[str, dict[str, Any]] = {}
    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if not name:
            continue
        entries[name] = {
            "sha256": canonical_tool_digest(tool),
            "description_len": len(str(tool.get("description", ""))),
        }
    return {
        "schema": LOCKFILE_SCHEMA,
        "server": server_label,
        "tools": dict(sorted(entries.items())),
    }


def load_lockfile(path: str | Path) -> dict[str, Any]:
    """Load and minimally validate an `mrg-lock/v1` JSON lockfile."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError(f"Invalid lockfile structure: {path}")
    return data


def save_lockfile(path: str | Path, lockfile: dict[str, Any]) -> Path:
    """Write a lockfile atomically with sorted keys."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(lockfile, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return p


def diff_against_lockfile(tools: Sequence[dict[str, Any]], lockfile: dict[str, Any]) -> LockDiff:
    """Compare live MCP tools against pinned SHA-256 lockfile digests."""
    raw_tools = lockfile.get("tools")
    pinned: dict[str, Any] = raw_tools if isinstance(raw_tools, dict) else {}
    live = {str(t.get("name", "")).strip(): canonical_tool_digest(t) for t in tools if str(t.get("name", "")).strip()}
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
