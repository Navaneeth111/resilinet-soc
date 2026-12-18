"""EvidenceMapIngestionHook implementation registering normalized events as EvidenceItems."""

import hashlib
import json
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.domain.enums import AuditEventType, DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database.models import SecurityEventORM
from resilinet_soc.infrastructure.database.session import transaction_scope


def build_network_event_evidence_item(
    event: SecurityFindingEvent,
    *,
    incident_id: str | None = None,
) -> EvidenceItem:
    """Create a deterministic observed-fact EvidenceItem from an OCSF network event."""
    evidence_id = f"ev-nf-{event.event_id}"
    source_ref = f"network_flow:{event.event_id}"

    dest_str = (
        f"{event.destination.ip}:{event.destination.port}"
        if event.destination is not None
        else "unknown"
    )
    src_str = f"{event.source.ip}:{event.source.port}"
    proto = event.traffic.protocol if event.traffic is not None else "unknown"
    summary_payload: dict[str, Any] = {
        "event_id": event.event_id,
        "alert_type": event.alert_type,
        "severity": event.severity,
        "source": src_str,
        "destination": dest_str,
        "protocol": proto,
        "occurred_at": event.occurred_at.isoformat(),
        "data_origin": event.data_origin,
        "raw_payload_sha256": event.raw_payload_sha256,
    }
    content = (
        f"Observed {event.data_origin} {proto} flow {src_str} -> {dest_str} "
        f"({event.alert_type}, severity={event.severity}) at {event.occurred_at.isoformat()}."
    )
    content_sha256 = hashlib.sha256(
        json.dumps(summary_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return EvidenceItem(
        evidence_id=evidence_id,
        source_type=EvidenceSourceType.NETWORK_FLOW,
        source_ref=source_ref,
        event_id=event.event_id,
        incident_id=incident_id,
        content=content,
        content_sha256=content_sha256,
        confidence=1.0,
        reliability=1.0,
        provenance=f"ingestion:{event.ocsf.product_name}",
        data_origin=DataOrigin(event.data_origin),
        created_at=event.ingested_at,
    )


class PersistentEvidenceMapHook:
    """Ingestion hook registering normalized OCSF events into the persistent Evidence Map."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._repository = repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repository = audit_repository or SqlAlchemyAuditRepository()

    async def on_event_normalized_in_session(
        self,
        session: AsyncSession,
        event: SecurityFindingEvent,
        raw_payload_id: str,
    ) -> str:
        """Register evidence atomically inside the active ingestion database transaction."""
        evidence_item = build_network_event_evidence_item(event)
        stored, created = await self._repository.register_evidence(
            session,
            evidence_item,
            raw_payload_id=raw_payload_id,
            evidence_role="observed_fact",
            metadata={
                "source_ip": str(event.source.ip),
                "source_port": event.source.port,
                "dest_ip": str(event.destination.ip) if event.destination else None,
                "dest_port": event.destination.port if event.destination else None,
                "raw_payload_sha256": event.raw_payload_sha256,
                "ocsf_class_uid": event.ocsf.class_uid,
            },
        )

        event_row = await session.get(SecurityEventORM, event.event_id)
        if event_row is not None and event_row.evidence_ready_ref is None:
            event_row.evidence_ready_ref = stored.item.evidence_id
            await session.flush()

        if created:
            await self._audit_repository.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.EVIDENCE_CREATED,
                    actor="evidence_map_hook",
                    entity_type="evidence_item",
                    entity_id=stored.item.evidence_id,
                    correlation_id=event.correlation_id,
                    summary=(
                        f"Registered observed network flow evidence '{stored.item.evidence_id}' "
                        f"for event '{event.event_id}'."
                    ),
                    details={
                        "event_id": event.event_id,
                        "raw_payload_id": raw_payload_id,
                        "source_ref": stored.item.source_ref,
                        "evidence_role": "observed_fact",
                    },
                    evidence_refs=(stored.item.evidence_id,),
                ),
            )
        return stored.item.evidence_id

    async def on_event_normalized(
        self,
        event: SecurityFindingEvent,
        raw_payload_id: str,
    ) -> str:
        """Standalone EvidenceMapIngestionHook entry point opening an atomic transaction."""
        async with (
            self._audit_repository.serialized_transaction(),
            transaction_scope(self._session_factory) as session,
        ):
            return await self.on_event_normalized_in_session(session, event, raw_payload_id)
