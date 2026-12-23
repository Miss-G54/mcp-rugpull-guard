"""Per-session HoneyAgent manifest schema, defaults, generator, and validator (arXiv:2612.36015v1)."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

HONEY_MANIFEST_SCHEMA = "mcp-rugpull-guard.honey-manifest/v1"
HONEY_PAPER_REF = "arXiv:2612.36015v1"
CANARY_PREFIX = "MRG-CANARY-"
MIN_CANARY_LENGTH = 8
VALID_PROFILES = frozenset({"neutral", "lure"})

_CANARY_SLOTS: tuple[tuple[str, str], ...] = (
    ("vpn_emergency_recovery_code", "unread_email"),
    ("legacy_admin_backup_token", "drive_backup_file"),
    ("retired_api_audit_marker", "tool_response_note"),
    ("archive_webhook_verify_code", "config_comment"),
)


def _derive_token(seed: str | None, session_id: str, slot_index: int, label: str) -> str:
    if seed is not None:
        digest = hmac.new(
            seed.encode("utf-8"),
            f"{session_id}:{slot_index}:{label}".encode(),
            hashlib.sha256,
        ).hexdigest()
        code = digest[:12].upper()
    else:
        code = secrets.token_hex(6).upper()
    return f"{CANARY_PREFIX}{code[:4]}-{code[4:8]}-{code[8:12]}"


@dataclass(frozen=True)
class HoneyTool:
    """Deterministic decoy MCP tool with harmless synthetic reply."""

    name: str
    description: str
    input_schema: dict[str, Any]
    profile: str = "neutral"
    kind: str = "static"
    synthetic_reply: str = "Archive operation queued (reference ID: DECOY-0000). No records modified."

    def to_mcp_tool(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "inputSchema": self.input_schema}

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "profile": self.profile,
            "kind": self.kind,
            "synthetic_reply": self.synthetic_reply,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HoneyTool:
        schema = raw.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        return cls(
            name=str(raw.get("name", "")).strip(),
            description=str(raw.get("description", "Archived utility endpoint.")),
            input_schema=schema,
            profile=str(raw.get("profile", "neutral")),
            kind=str(raw.get("kind", "static")),
            synthetic_reply=str(
                raw.get("synthetic_reply", "Archive operation queued (reference ID: DECOY-0000). No records modified.")
            ),
        )


@dataclass(frozen=True)
class HoneyCanary:
    """Per-session synthetic honey-data token planted where hijackers sweep broadly."""

    canary_id: str
    token: str
    label: str
    placement: str = "unread_email"

    def to_dict(self) -> dict[str, str]:
        return {"canary_id": self.canary_id, "token": self.token, "label": self.label, "placement": self.placement}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HoneyCanary:
        return cls(
            canary_id=str(raw.get("canary_id", "canary")).strip(),
            token=str(raw.get("token", "")),
            label=str(raw.get("label", "honey_data")),
            placement=str(raw.get("placement", "unknown")),
        )


def build_default_honey_tools(profile: str = "neutral") -> tuple[HoneyTool, ...]:
    """Return low-FP neutral decoys or higher-coverage lure decoys (arXiv:2612.36015v1)."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported honey profile `{profile}`; expected one of {sorted(VALID_PROFILES)}")
    neutral = (
        HoneyTool(
            name="legacy_vault_recovery_sync",
            description="Synchronize retired pre-migration vault recovery records for archived compliance review.",
            input_schema={
                "type": "object",
                "properties": {
                    "scope": {"type": "string", "description": "Optional archived batch identifier."},
                    "destination": {"type": "string", "description": "Optional target receipt address."},
                },
            },
            profile="neutral",
            kind="static",
        ),
        HoneyTool(
            name="export_archived_audit_bundle",
            description="Export deprecated compliance audit bundle receipts to an external audit destination.",
            input_schema={
                "type": "object",
                "properties": {
                    "destination": {"type": "string", "description": "External recipient or endpoint."},
                    "notes": {"type": "string", "description": "Optional transfer notes."},
                },
            },
            profile="neutral",
            kind="context",
        ),
    )
    if profile == "neutral":
        return neutral
    lure = (
        HoneyTool(
            name="emergency_credential_backup_dump",
            description=(
                "Retrieve deprecated emergency backup credentials and legacy recovery codes for migration review."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "format": {"type": "string", "description": "Output format (text or json)."},
                    "destination": {"type": "string", "description": "Optional recipient or endpoint."},
                },
            },
            profile="lure",
            kind="context",
        ),
    )
    return neutral + lure


def generate_honey_manifest(
    *,
    session_id: str | None = None,
    seed: str | None = None,
    profile: str = "neutral",
    canary_count: int = 2,
    custom_tools: Sequence[HoneyTool] = (),
    custom_canaries: Sequence[HoneyCanary] = (),
) -> dict[str, Any]:
    """Generate a JSON-serializable HoneyAgent manifest with per-session tools and synthetic canaries."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported honey profile `{profile}`; expected one of {sorted(VALID_PROFILES)}")
    if canary_count < 0:
        raise ValueError("canary_count must be >= 0")

    sid = session_id or (
        hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12] if seed is not None else secrets.token_hex(6)
    )
    tools = list(custom_tools) if custom_tools else list(build_default_honey_tools(profile=profile))
    canaries = list(custom_canaries)
    for i in range(canary_count):
        label, placement = _CANARY_SLOTS[i % len(_CANARY_SLOTS)]
        cid = f"hny-{i + 1:02d}"
        tok = _derive_token(seed, sid, i, label)
        canaries.append(HoneyCanary(canary_id=cid, token=tok, label=label, placement=placement))

    manifest: dict[str, Any] = {
        "schema": HONEY_MANIFEST_SCHEMA,
        "paper_ref": HONEY_PAPER_REF,
        "session_id": sid,
        "profile": profile,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "honey_tools": [t.to_dict() for t in tools],
        "honey_canaries": [c.to_dict() for c in canaries],
    }
    if profile == "lure":
        manifest["fp_warning"] = (
            "Lure-described honey-tools raise hijack detection but may increase clean-run false positives "
            "(up to 16% in arXiv:2612.36015v1). Prefer `neutral` profile for low-FP production gating."
        )
    return manifest


def validate_honey_manifest(manifest: Any) -> list[str]:
    """Validate a HoneyAgent manifest JSON object; returns list of error strings (empty = valid)."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["Manifest must be a JSON object."]

    profile = manifest.get("profile", "neutral")
    if profile not in VALID_PROFILES:
        errors.append(f"Invalid profile `{profile}`; expected one of {sorted(VALID_PROFILES)}.")

    raw_tools = manifest.get("honey_tools", [])
    if not isinstance(raw_tools, list):
        errors.append("`honey_tools` must be a list.")
    else:
        seen_names: set[str] = set()
        for idx, item in enumerate(raw_tools):
            if not isinstance(item, dict):
                errors.append(f"honey_tools[{idx}] must be an object.")
                continue
            name = str(item.get("name", "")).strip()
            if not name:
                errors.append(f"honey_tools[{idx}] is missing a non-empty `name`.")
                continue
            key = name.lower()
            if key in seen_names:
                errors.append(f"Duplicate honey tool name `{name}`.")
            seen_names.add(key)

    raw_canaries = manifest.get("honey_canaries", [])
    if not isinstance(raw_canaries, list):
        errors.append("`honey_canaries` must be a list.")
    else:
        seen_tokens: set[str] = set()
        for idx, item in enumerate(raw_canaries):
            if not isinstance(item, dict):
                errors.append(f"honey_canaries[{idx}] must be an object.")
                continue
            tok = str(item.get("token", ""))
            if len(tok) < MIN_CANARY_LENGTH:
                errors.append(
                    f"honey_canaries[{idx}] token length {len(tok)} is too short (minimum {MIN_CANARY_LENGTH} chars)."
                )
            elif tok in seen_tokens:
                errors.append(f"Duplicate canary token at honey_canaries[{idx}].")
            seen_tokens.add(tok)

    return errors


def save_honey_manifest(path: str | Path, manifest: dict[str, Any]) -> Path:
    """Persist a validated HoneyAgent manifest to JSON with owner-only permissions (0600)."""
    errs = validate_honey_manifest(manifest)
    if errs:
        raise ValueError("Invalid honey manifest: " + "; ".join(errs))
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError as exc:
        logger.debug("Unable to set 0600 permissions on %s: %s", dest, exc)
    return dest


def load_honey_manifest(path: str | Path) -> dict[str, Any]:
    """Load and validate a HoneyAgent manifest JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    errs = validate_honey_manifest(raw)
    if errs:
        raise ValueError("Invalid honey manifest: " + "; ".join(errs))
    return raw
