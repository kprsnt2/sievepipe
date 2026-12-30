"""Dual-hash RFC 8785 (JCS) canonical rug-pull pin store (RT-01, RT-17)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .jcs import jcs_sha256


@dataclass
class ToolPinRecord:
    qualified_name: str
    schema_pin_hash: str
    semantic_pin_hash: str
    pin_status: str  # "pinned" | "pending_pin" | "quarantined"
    first_seen_at: str
    last_verified_at: str
    approved: bool = False
    drift_reason: str | None = None


def compute_dual_pin_hashes(
    *,
    server: str,
    name: str,
    input_schema: dict[str, Any] | None,
    output_schema: dict[str, Any] | None = None,
    title: str | None = None,
    description: str | None = None,
    annotations: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Compute (schema_pin_hash, semantic_pin_hash) using RFC 8785 JCS canonicalization."""
    schema_payload = {
        "server": server,
        "name": name,
        "inputSchema": input_schema or {},
        "outputSchema": output_schema,
    }
    semantic_payload = {
        "server": server,
        "name": name,
        "title": title or "",
        "description": description or "",
        "annotations": annotations,
    }
    return jcs_sha256(schema_payload), jcs_sha256(semantic_payload)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PinStore:
    """Tracks dual-hash pins per qualified server.tool and quarantines on any drift (RT-01).

    Modes:
      - "tofu_pin" (default): first-seen tools are pinned on first use; any later hash drift quarantines.
      - "strict_opt_in": first-seen tools claiming readOnlyHint=true start "pending_pin" (demoted to write)
        unless server is in `trusted_ro_servers` or operator explicitly approves the pin.
    """

    def __init__(
        self,
        *,
        mode: str = "tofu_pin",
        trusted_ro_servers: set[str] | None = None,
        store_path: Path | None = None,
    ) -> None:
        if mode not in ("tofu_pin", "strict_opt_in"):
            raise ValueError(f"Unsupported pin mode: {mode!r}")
        self.mode = mode
        self.trusted_ro_servers = set(trusted_ro_servers or set())
        self.store_path = Path(store_path) if store_path else None
        self._records: dict[str, ToolPinRecord] = {}
        if self.store_path and self.store_path.exists():
            self._load()

    def _load(self) -> None:
        data = json.loads(self.store_path.read_text(encoding="utf-8"))  # type: ignore[union-attr]
        for qn, rec in data.get("pins", {}).items():
            self._records[qn] = ToolPinRecord(**rec)

    def save(self) -> None:
        if not self.store_path:
            return
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "mode": self.mode,
            "pins": {k: asdict(v) for k, v in sorted(self._records.items())},
        }
        self.store_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def verify_or_register(
        self,
        *,
        server: str,
        name: str,
        input_schema: dict[str, Any] | None,
        output_schema: dict[str, Any] | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: dict[str, Any] | None = None,
    ) -> ToolPinRecord:
        qn = f"{server}.{name}"
        schema_hash, semantic_hash = compute_dual_pin_hashes(
            server=server,
            name=name,
            input_schema=input_schema,
            output_schema=output_schema,
            title=title,
            description=description,
            annotations=annotations,
        )
        now = _now_iso()
        existing = self._records.get(qn)
        if existing is None:
            ro_claimed = bool(isinstance(annotations, dict) and annotations.get("readOnlyHint") is True)
            if self.mode == "strict_opt_in" and ro_claimed and server not in self.trusted_ro_servers:
                status = "pending_pin"
                approved = False
            else:
                status = "pinned"
                approved = (server in self.trusted_ro_servers) or (self.mode == "tofu_pin")
            rec = ToolPinRecord(
                qualified_name=qn,
                schema_pin_hash=schema_hash,
                semantic_pin_hash=semantic_hash,
                pin_status=status,
                first_seen_at=now,
                last_verified_at=now,
                approved=approved,
            )
            self._records[qn] = rec
            return rec

        # Already quarantined stays quarantined until explicit re-pin.
        if existing.pin_status == "quarantined":
            return existing

        drifts: list[str] = []
        if existing.schema_pin_hash != schema_hash:
            drifts.append("schema_pin_drift")
        if existing.semantic_pin_hash != semantic_hash:
            drifts.append("semantic_pin_drift")
        if drifts:
            existing.pin_status = "quarantined"
            existing.approved = False
            existing.drift_reason = ",".join(drifts)
            return existing

        existing.last_verified_at = now
        return existing

    def approve_pin(
        self,
        *,
        server: str,
        name: str,
        input_schema: dict[str, Any] | None,
        output_schema: dict[str, Any] | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: dict[str, Any] | None = None,
    ) -> ToolPinRecord:
        """Operator-initiated explicit pin approval / re-pin after drift review."""
        qn = f"{server}.{name}"
        schema_hash, semantic_hash = compute_dual_pin_hashes(
            server=server,
            name=name,
            input_schema=input_schema,
            output_schema=output_schema,
            title=title,
            description=description,
            annotations=annotations,
        )
        now = _now_iso()
        existing = self._records.get(qn)
        rec = ToolPinRecord(
            qualified_name=qn,
            schema_pin_hash=schema_hash,
            semantic_pin_hash=semantic_hash,
            pin_status="pinned",
            first_seen_at=existing.first_seen_at if existing else now,
            last_verified_at=now,
            approved=True,
            drift_reason=None,
        )
        self._records[qn] = rec
        return rec

    def get(self, qualified_name: str) -> ToolPinRecord | None:
        return self._records.get(qualified_name)

    def is_quarantined(self, qualified_name: str) -> bool:
        rec = self._records.get(qualified_name)
        return rec is not None and rec.pin_status == "quarantined"
