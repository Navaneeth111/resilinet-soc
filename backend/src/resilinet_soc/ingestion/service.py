"""Source-independent ingestion service coordinating normalization, DB, and audit."""

from dataclasses import dataclass
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import AuditEventType, DataOrigin
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.infrastructure.database.repositories import (
    SqlAlchemyEventSourceRepository,
    SqlAlchemySecurityEventRepository,
)
from resilinet_soc.infrastructure.database.session import transaction_scope
from resilinet_soc.ingestion.adapters import AdapterRegistry
from resilinet_soc.ingestion.exceptions import IngestionParseError
from resilinet_soc.ingestion.interfaces import (
    EvidenceMapIngestionHook,
    NoOpEvidenceHook,
    RawEventInput,
)
from resilinet_soc.ingestion.ocsf_normalizer import (
    OCSFNormalizer,
    compute_raw_payload_snapshot,
)

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class IngestionOutcome:
    """Result of ingesting a single raw security event."""

    status: Literal["normalized", "duplicate", "failed", "dead_lettered"]
    raw_payload_id: str
    ingestion_record_id: str
    event_id: str | None = None
    event: SecurityFindingEvent | None = None
    processing_error_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    evidence_hook_ref: str | None = None


class IngestionService:
    """Transactional coordinator for raw payload storage, OCSF mapping, and audit."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        registry: AdapterRegistry | None = None,
        normalizer: OCSFNormalizer | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        evidence_hook: EvidenceMapIngestionHook | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._registry = registry or AdapterRegistry()
        self._normalizer = normalizer or OCSFNormalizer()
        self._audit_repository = audit_repository or SqlAlchemyAuditRepository()
        self._evidence_hook: EvidenceMapIngestionHook = evidence_hook or NoOpEvidenceHook()

    async def ingest_event(
        self,
        raw_input: RawEventInput,
        *,
        dead_letter_on_parse_error: bool = False,
        attempt_count: int = 1,
    ) -> IngestionOutcome:
        """Ingest one event atomically, preserving raw payload even on failure."""
        payload_sha256, raw_dict, raw_text = compute_raw_payload_snapshot(raw_input)

        async with (
            self._audit_repository.serialized_transaction(),
            transaction_scope(self._session_factory) as session,
        ):
            source_repo = SqlAlchemyEventSourceRepository(session)
            event_repo = SqlAlchemySecurityEventRepository(session)

            try:
                adapter = self._registry.resolve(raw_input.data_origin)
                adapter_name = adapter.adapter_name
            except IngestionParseError:
                adapter_name = "unsupported_origin"

            origin_value = (
                raw_input.data_origin.value
                if isinstance(raw_input.data_origin, DataOrigin)
                else str(raw_input.data_origin)
            )
            await source_repo.get_or_create(
                source_id=raw_input.source_id,
                name=raw_input.source_name,
                origin_type=origin_value,
                adapter_name=adapter_name,
            )

            raw_row = await event_repo.save_raw_payload(
                source_id=raw_input.source_id,
                source_record_id=raw_input.source_record_id,
                payload_sha256=payload_sha256,
                raw_format=raw_input.raw_format,
                raw_payload=raw_dict,
                raw_text=raw_text,
                received_at=raw_input.received_at,
            )

            try:
                adapter = self._registry.resolve(raw_input.data_origin)
                parsed = adapter.parse(raw_input)
                normalized_event = self._normalizer.normalize(
                    raw_input=raw_input,
                    parsed=parsed,
                    payload_sha256=payload_sha256,
                    adapter_name=adapter.adapter_name,
                )
            except IngestionParseError as exc:
                ingestion_row, err_row = await event_repo.record_processing_failure(
                    source_id=raw_input.source_id,
                    raw_payload_id=raw_row.id,
                    error_category=exc.error_category,
                    error_code=exc.error_code,
                    error_message=exc.message,
                    details=exc.details,
                    dead_lettered=dead_letter_on_parse_error,
                    attempt_count=attempt_count,
                    kafka_topic=raw_input.kafka_topic,
                    kafka_partition=raw_input.kafka_partition,
                    kafka_offset=raw_input.kafka_offset,
                )
                await self._audit_repository.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.EVENT_INGESTED,
                        actor="ingestion_service",
                        entity_type="ingestion_record",
                        entity_id=ingestion_row.id,
                        correlation_id=raw_input.correlation_id,
                        summary=(
                            f"Rejected event from source '{raw_input.source_id}' "
                            f"({exc.error_code}): raw payload preserved."
                        ),
                        details={
                            "raw_payload_id": raw_row.id,
                            "error_id": err_row.id,
                            "error_category": exc.error_category,
                            "dead_lettered": dead_letter_on_parse_error,
                        },
                    ),
                )
                logger.warning(
                    "ingestion_event_rejected",
                    source_id=raw_input.source_id,
                    raw_payload_id=raw_row.id,
                    error_code=exc.error_code,
                    dead_lettered=dead_letter_on_parse_error,
                )
                return IngestionOutcome(
                    status="dead_lettered" if dead_letter_on_parse_error else "failed",
                    raw_payload_id=raw_row.id,
                    ingestion_record_id=ingestion_row.id,
                    processing_error_id=err_row.id,
                    error_code=exc.error_code,
                    error_message=exc.message,
                )

            persist_res = await event_repo.persist_normalized_event(
                event=normalized_event,
                source_id=raw_input.source_id,
                source_record_id=parsed.source_record_id,
                raw_payload_id=raw_row.id,
                kafka_topic=raw_input.kafka_topic,
                kafka_partition=raw_input.kafka_partition,
                kafka_offset=raw_input.kafka_offset,
            )

            hook_ref: str | None = None
            if not persist_res.is_duplicate:
                in_session_hook = getattr(
                    self._evidence_hook, "on_event_normalized_in_session", None
                )
                if callable(in_session_hook):
                    hook_ref = await in_session_hook(session, normalized_event, raw_row.id)
                else:
                    hook_ref = await self._evidence_hook.on_event_normalized(
                        normalized_event, raw_row.id
                    )

            status: Literal["normalized", "duplicate"] = (
                "duplicate" if persist_res.is_duplicate else "normalized"
            )
            await self._audit_repository.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.EVENT_INGESTED,
                    actor="ingestion_service",
                    entity_type="security_event",
                    entity_id=persist_res.event_id,
                    correlation_id=normalized_event.correlation_id,
                    summary=(
                        f"Ingested {normalized_event.data_origin} event "
                        f"({status}) from '{raw_input.source_id}'."
                    ),
                    details={
                        "raw_payload_id": raw_row.id,
                        "ingestion_record_id": persist_res.ingestion_record_id,
                        "duplicate": persist_res.is_duplicate,
                        "severity": normalized_event.severity,
                    },
                ),
            )
            return IngestionOutcome(
                status=status,
                raw_payload_id=raw_row.id,
                ingestion_record_id=persist_res.ingestion_record_id,
                event_id=persist_res.event_id,
                event=normalized_event,
                evidence_hook_ref=hook_ref,
            )
