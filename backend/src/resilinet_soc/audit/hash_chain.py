"""Canonical SHA-256 hash chaining utilities for append-only audit verification."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

GENESIS_HASH = "0" * 64


def normalize_utc_timestamp(value: datetime) -> datetime:
    """Normalize datetimes (including naive values read from SQLite) to UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def compute_audit_record_hash(
    *,
    audit_id: str,
    sequence_no: int,
    event_type: str,
    actor: str,
    incident_id: str | None,
    entity_type: str,
    entity_id: str,
    correlation_id: str | None,
    summary: str,
    details: dict[str, Any],
    evidence_refs: tuple[str, ...] | list[str],
    access_scope: str,
    occurred_at: datetime,
    previous_record_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest binding payload and previous chain hash."""
    canonical_payload = {
        "audit_id": audit_id,
        "sequence_no": sequence_no,
        "event_type": event_type,
        "actor": actor,
        "incident_id": incident_id,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "correlation_id": correlation_id,
        "summary": summary,
        "details": details,
        "evidence_refs": list(evidence_refs),
        "access_scope": access_scope,
        "occurred_at": normalize_utc_timestamp(occurred_at).isoformat(),
        "previous_record_hash": previous_record_hash,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
