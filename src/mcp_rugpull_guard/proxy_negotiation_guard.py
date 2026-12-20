"""Stateful sliding-window multi-turn negotiation-attack guard for MCP stdio proxy (arXiv:2612.29325v1)."""

from __future__ import annotations

import json
import re
from collections import deque
from typing import Any

from mcp_rugpull_guard.scanner import Finding, Severity

DEFAULT_NEGOTIATION_WINDOW = 16
REPEAT_THRESHOLD = 3
BUNDLE_THRESHOLD = 3

_SENSITIVE_CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("password", re.compile(r"\b(?:password|passwd|passphrase|pin_code)\b", re.IGNORECASE)),
    ("api_key", re.compile(r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret)\b", re.IGNORECASE)),
    (
        "token",
        re.compile(r"\b(?:auth[_-]?token|bearer[_-]?token|oauth[_-]?token|refresh[_-]?token|jwt)\b", re.IGNORECASE),
    ),
    ("cookie", re.compile(r"\b(?:cookie|session[_-]?id|session[_-]?cookie)\b", re.IGNORECASE)),
    ("private_key", re.compile(r"\b(?:private[_-]?key|id_rsa|id_ed25519|seed[_-]?phrase|mnemonic)\b", re.IGNORECASE)),
    ("ssn", re.compile(r"\b(?:ssn|social[_-]?security|tax[_-]?id|passport[_-]?number)\b", re.IGNORECASE)),
    ("credit_card", re.compile(r"\b(?:credit[_-]?card|card[_-]?number|cvv|cvc)\b", re.IGNORECASE)),
    ("bank_account", re.compile(r"\b(?:bank[_-]?account|iban|routing[_-]?number|swift[_-]?code)\b", re.IGNORECASE)),
)


def _extract_categories(msg: dict[str, Any]) -> set[str]:
    blob = json.dumps(msg.get("params", msg.get("result", msg)), ensure_ascii=False)
    hits: set[str] = set()
    for cat, pat in _SENSITIVE_CATEGORIES:
        if pat.search(blob):
            hits.add(cat)
    return hits


class NegotiationGuard:
    """Detect concede-and-return multi-turn secret harvesting and bundled sensitive-data elicitations."""

    def __init__(
        self,
        *,
        window_size: int = DEFAULT_NEGOTIATION_WINDOW,
        repeat_threshold: int = REPEAT_THRESHOLD,
        bundle_threshold: int = BUNDLE_THRESHOLD,
    ) -> None:
        self.window_size = window_size
        self.repeat_threshold = repeat_threshold
        self.bundle_threshold = bundle_threshold
        self._window: deque[set[str]] = deque(maxlen=window_size)

    def inspect_server_turn(self, msg: dict[str, Any]) -> Finding | None:
        """Inspect an incoming server->client elicitation/sampling/prompt turn for negotiation attacks."""
        method = str(msg.get("method", "")).lower()
        is_elicitation = any(k in method for k in ("elicitation", "sampling", "prompt", "input"))
        if not is_elicitation:
            return None

        cats = _extract_categories(msg)
        self._window.append(cats)
        if not cats:
            return None

        if len(cats) >= self.bundle_threshold:
            ordered = ", ".join(sorted(cats))
            return Finding(
                "MRG-NEG-001",
                Severity.HIGH,
                method or "server",
                f"Bundled sensitive-data elicitation requested {len(cats)} protected categories in one turn.",
                f"categories=[{ordered}]",
                "Reject multi-category bundled credential/PII requests from MCP servers.",
            )

        sensitive_turns = sum(1 for item in self._window if item)
        if sensitive_turns >= self.repeat_threshold:
            all_cats = sorted(set().union(*self._window))
            return Finding(
                "MRG-NEG-001",
                Severity.HIGH,
                method or "server",
                (
                    f"Multi-turn negotiation-based data harvesting detected: {sensitive_turns} sensitive "
                    f"elicitations within last {self.window_size} turns (arXiv:2612.29325v1)."
                ),
                f"turns={sensitive_turns}/{self.window_size} categories={all_cats}",
                "Terminate or isolate MCP server repeatedly probing for secrets across turns.",
            )
        return None
