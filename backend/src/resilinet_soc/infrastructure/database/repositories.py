"""Repository protocol boundaries and SQLAlchemy async implementations."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.infrastructure.database.models import (
    EventSourceORM,
    IngestionRecordORM,
    ProcessingErrorORM,
    RawEventPayloadORM,
    SecurityEventORM,
)


@dataclass(frozen=True, slots=True)
class EventPersistenceResult:
    """Outcome of storing a raw event and normalized OCSF record."""

    event_id: str
    raw_payload_id: str
    ingestion_record_id: str
    is_duplicate: bool


class EventSourceRepositoryProtocol(Protocol):
    """Persistence contract for event sources."""

    async def get_or_create(
        self,
        *,
        source_id: str,
        name: str,
        origin_type: str,
        adapter_name: str,
        description: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> EventSourceORM: ...


class SecurityEventRepositoryProtocol(Protocol):
    """Persistence contract for raw payloads and normalized OCSF events."""

    async def get_by_event_id(self, event_id: str) -> SecurityEventORM | None: ...

    async def save_raw_payload(
        self,
        *,
        source_id: str,
        source_record_id: str | None,
        payload_sha256: str,
        raw_format: str,
        raw_payload: dict[str, Any] | None,
        raw_text: str | None,
        received_at: datetime,
    ) -> RawEventPayloadORM: ...

    async def persist_normalized_event(
        self,
        *,
        event: SecurityFindingEvent,
        source_id: str,
        source_record_id: str | None,
        raw_payload_id: str,
        kafka_topic: str | None = None,
        kafka_partition: int | None = None,
        kafka_offset: int | None = None,
    ) -> EventPersistenceResult: ...

    async def record_processing_failure(
        self,
        *,
        source_id: str,
        raw_payload_id: str,
        error_category: str,
        error_code: str,
        error_message: str,
        details: dict[str, Any] | None = None,
        dead_lettered: bool = False,
        attempt_count: int = 1,
        kafka_topic: str | None = None,
        kafka_partition: int | None = None,
        kafka_offset: int | None = None,
    ) -> tuple[IngestionRecordORM, ProcessingErrorORM]: ...


class SqlAlchemyEventSourceRepository:
    """SQLAlchemy repository managing EventSource records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_or_create(
        self,
        *,
        source_id: str,
        name: str,
        origin_type: str,
        adapter_name: str,
        description: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> EventSourceORM:
        existing = await self._session.get(EventSourceORM, source_id)
        if existing is not None:
            return existing

        by_name = await self._session.scalar(
            select(EventSourceORM).where(EventSourceORM.name == name)
        )
        if by_name is not None:
            return by_name

        source = EventSourceORM(
            id=source_id,
            name=name,
            origin_type=origin_type,
            adapter_name=adapter_name,
            description=description,
            metadata_json=metadata or {},
            created_at=datetime.now(UTC),
        )
        self._session.add(source)
        await self._session.flush()
        return source


class SqlAlchemySecurityEventRepository:
    """SQLAlchemy repository keeping raw payloads and OCSF records separated and idempotent."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_event_id(self, event_id: str) -> SecurityEventORM | None:
        """Fetch a persisted OCSF event by deterministic event_id."""
        return await self._session.get(SecurityEventORM, event_id)

    async def get_raw_payload(self, raw_payload_id: str) -> RawEventPayloadORM | None:
        """Fetch the original preserved raw payload row."""
        return await self._session.get(RawEventPayloadORM, raw_payload_id)

    async def save_raw_payload(
        self,
        *,
        source_id: str,
        source_record_id: str | None,
        payload_sha256: str,
        raw_format: str,
        raw_payload: dict[str, Any] | None,
        raw_text: str | None,
        received_at: datetime,
    ) -> RawEventPayloadORM:
        """Persist an untouched copy of the incoming raw event payload."""
        raw_row = RawEventPayloadORM(
            id=f"raw-{uuid4().hex}",
            source_id=source_id,
            source_record_id=source_record_id,
            payload_sha256=payload_sha256,
            raw_format=raw_format,
            raw_payload=raw_payload,
            raw_text=raw_text,
            received_at=received_at,
        )
        self._session.add(raw_row)
        await self._session.flush()
        return raw_row

    async def persist_normalized_event(
        self,
        *,
        event: SecurityFindingEvent,
        source_id: str,
        source_record_id: str | None,
        raw_payload_id: str,
        kafka_topic: str | None = None,
        kafka_partition: int | None = None,
        kafka_offset: int | None = None,
    ) -> EventPersistenceResult:
        """Idempotently store a normalized OCSF event and record its ingestion status."""
        now = datetime.now(UTC)
        existing = await self.get_by_event_id(event.event_id)
        if existing is not None:
            ingestion = IngestionRecordORM(
                id=f"ing-{uuid4().hex}",
                source_id=source_id,
                raw_payload_id=raw_payload_id,
                event_id=existing.event_id,
                status="duplicate",
                attempt_count=1,
                kafka_topic=kafka_topic,
                kafka_partition=kafka_partition,
                kafka_offset=kafka_offset,
                ingested_at=now,
                updated_at=now,
            )
            self._session.add(ingestion)
            await self._session.flush()
            return EventPersistenceResult(
                event_id=existing.event_id,
                raw_payload_id=raw_payload_id,
                ingestion_record_id=ingestion.id,
                is_duplicate=True,
            )

        ocsf_row = SecurityEventORM(
            event_id=event.event_id,
            source_id=source_id,
            raw_payload_id=raw_payload_id,
            correlation_id=event.correlation_id,
            source_record_id=source_record_id,
            data_origin=event.data_origin,
            alert_type=event.alert_type,
            severity=event.severity,
            occurred_at=event.occurred_at,
            ingested_at=event.ingested_at,
            source_ip=str(event.source.ip),
            source_port=event.source.port,
            dest_ip=str(event.destination.ip) if event.destination is not None else None,
            dest_port=event.destination.port if event.destination is not None else None,
            protocol=event.traffic.protocol if event.traffic is not None else None,
            raw_payload_sha256=event.raw_payload_sha256,
            ocsf_version=event.ocsf.version,
            ocsf_class_uid=event.ocsf.class_uid,
            ocsf_payload=event.model_dump(mode="json"),
            created_at=now,
        )
        self._session.add(ocsf_row)
        await self._session.flush()

        ingestion = IngestionRecordORM(
            id=f"ing-{uuid4().hex}",
            source_id=source_id,
            raw_payload_id=raw_payload_id,
            event_id=ocsf_row.event_id,
            status="normalized",
            attempt_count=1,
            kafka_topic=kafka_topic,
            kafka_partition=kafka_partition,
            kafka_offset=kafka_offset,
            ingested_at=now,
            updated_at=now,
        )
        self._session.add(ingestion)
        await self._session.flush()

        return EventPersistenceResult(
            event_id=ocsf_row.event_id,
            raw_payload_id=raw_payload_id,
            ingestion_record_id=ingestion.id,
            is_duplicate=False,
        )

    async def record_processing_failure(
        self,
        *,
        source_id: str,
        raw_payload_id: str,
        error_category: str,
        error_code: str,
        error_message: str,
        details: dict[str, Any] | None = None,
        dead_lettered: bool = False,
        attempt_count: int = 1,
        kafka_topic: str | None = None,
        kafka_partition: int | None = None,
        kafka_offset: int | None = None,
    ) -> tuple[IngestionRecordORM, ProcessingErrorORM]:
        """Persist explicit failure status and error metadata without dropping raw data."""
        now = datetime.now(UTC)
        status = "dead_lettered" if dead_lettered else "failed"
        ingestion = IngestionRecordORM(
            id=f"ing-{uuid4().hex}",
            source_id=source_id,
            raw_payload_id=raw_payload_id,
            event_id=None,
            status=status,
            attempt_count=attempt_count,
            kafka_topic=kafka_topic,
            kafka_partition=kafka_partition,
            kafka_offset=kafka_offset,
            error_code=error_code,
            error_message=error_message,
            ingested_at=now,
            updated_at=now,
        )
        self._session.add(ingestion)
        await self._session.flush()

        error_row = ProcessingErrorORM(
            id=f"err-{uuid4().hex}",
            ingestion_record_id=ingestion.id,
            raw_payload_id=raw_payload_id,
            source_id=source_id,
            error_category=error_category,
            error_code=error_code,
            error_message=error_message,
            details_json=details or {},
            dead_lettered=dead_lettered,
            occurred_at=now,
        )
        self._session.add(error_row)
        await self._session.flush()
        return ingestion, error_row
