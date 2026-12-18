"""Integration tests for event ingestion through SQLAlchemy persistence."""

from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Settings
from resilinet_soc.domain.enums import DataOrigin
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.infrastructure.database import (
    Base,
    IngestionRecordORM,
    ProcessingErrorORM,
    RawEventPayloadORM,
    SecurityEventORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput, iter_cic_ids2017_csv_rows


class _RecordingEvidenceHook:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def on_event_normalized(
        self,
        event: SecurityFindingEvent,
        raw_payload_id: str,
    ) -> str:
        self.calls.append((event.event_id, raw_payload_id))
        return f"ev-hook-{len(self.calls)}"


@pytest.mark.integration
async def test_ingestion_persists_raw_and_ocsf_separately_and_deduplicates(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "ingestion_test.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    hook = _RecordingEvidenceHook()
    audit_repo = SqlAlchemyAuditRepository()
    service = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )

    raw_payload = {
        "event_id": "sim-9001",
        "alert_type": "Credential\x00 Stuffing",
        "severity": "high",
        "occurred_at": "2026-12-03T12:30:00Z",
        "source_ip": "203.0.113.10",
        "dest_ip": "10.0.1.25",
        "dest_port": 443,
        "custom_tag": "original\x00value",
    }
    raw_input = RawEventInput(
        source_id="src-sim-test",
        source_name="Simulation Harness",
        data_origin=DataOrigin.SIMULATED,
        raw_payload=raw_payload,
    )

    try:
        first = await service.ingest_event(raw_input)
        assert first.status == "normalized"
        assert first.event is not None
        assert first.evidence_hook_ref == "ev-hook-1"

        second = await service.ingest_event(raw_input)
        assert second.status == "duplicate"
        assert second.event_id == first.event_id
        assert len(hook.calls) == 1

        async with session_factory() as session:
            event_count = await session.scalar(select(func.count(SecurityEventORM.event_id)))
            raw_count = await session.scalar(select(func.count(RawEventPayloadORM.id)))
            ing_statuses = (
                await session.scalars(
                    select(IngestionRecordORM.status).order_by(IngestionRecordORM.ingested_at.asc())
                )
            ).all()
            stored_event = await session.get(SecurityEventORM, first.event_id)
            assert stored_event is not None
            stored_raw = await session.get(RawEventPayloadORM, stored_event.raw_payload_id)

            assert event_count == 1
            assert raw_count == 2
            assert list(ing_statuses) == ["normalized", "duplicate"]
            assert stored_raw is not None
            assert stored_raw.raw_payload is not None
            assert stored_raw.raw_payload["custom_tag"] == "original\x00value"
            assert stored_event.ocsf_payload["sanitized_attributes"]["custom_tag"] == (
                "originalvalue"
            )

        audit_service = AuditService(session_factory, audit_repo)
        integrity = await audit_service.verify_integrity()
        assert integrity.valid is True
        assert integrity.checked_count == 2
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_cic_ids2017_and_malformed_events_preserve_raw_payloads_and_errors(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "cic_and_errors.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    service = IngestionService(session_factory)

    try:
        csv_text = (
            "Flow ID, Source IP, Destination IP, Destination Port, Protocol, Timestamp, Label\n"
            "flow-1, 192.168.10.9, 10.0.0.15, 80, 6, 07/07/2017 15:30:10, DoS Hulk\n"
        )
        cic_row = next(iter_cic_ids2017_csv_rows(csv_text))
        cic_outcome = await service.ingest_event(cic_row)
        assert cic_outcome.status == "normalized"
        assert cic_outcome.event is not None
        assert cic_outcome.event.data_origin == "cic_ids2017"

        malformed = await service.ingest_event(
            RawEventInput(
                source_id="src-sim-bad",
                source_name="Bad Feed",
                data_origin=DataOrigin.SIMULATED,
                raw_payload="{not-valid-json",
                raw_format="kafka_bytes",
            )
        )
        assert malformed.status == "failed"
        assert malformed.error_code == "MALFORMED_PAYLOAD"

        incomplete = await service.ingest_event(
            RawEventInput(
                source_id="src-cic-bad",
                source_name="Incomplete CIC",
                data_origin=DataOrigin.CIC_IDS2017,
                raw_payload={"Destination Port": "22"},
                raw_format="csv_row",
            )
        )
        assert incomplete.status == "failed"
        assert incomplete.error_code == "INCOMPLETE_EVENT"

        unsupported = await service.ingest_event(
            RawEventInput(
                source_id="src-unknown",
                source_name="Unknown",
                data_origin="custom_vendor",
                raw_payload={"foo": "bar"},
            )
        )
        assert unsupported.status == "failed"
        assert unsupported.error_code == "UNSUPPORTED_EVENT"

        async with session_factory() as session:
            malformed_raw = await session.get(RawEventPayloadORM, malformed.raw_payload_id)
            assert malformed_raw is not None
            assert malformed_raw.raw_text == "{not-valid-json"

            err_categories = (
                await session.scalars(select(ProcessingErrorORM.error_category))
            ).all()
            assert set(err_categories) == {
                "malformed_payload",
                "incomplete_fields",
                "unsupported_schema",
            }
            event_count = await session.scalar(select(func.count(SecurityEventORM.event_id)))
            assert event_count == 1
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_transaction_scope_rolls_back_on_exception(tmp_path: Path) -> None:
    db_file = tmp_path / "tx_rollback.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)

    try:
        from resilinet_soc.infrastructure.database import SqlAlchemyEventSourceRepository

        with pytest.raises(RuntimeError, match="boom"):
            async with transaction_scope(session_factory) as session:
                repo = SqlAlchemyEventSourceRepository(session)
                await repo.get_or_create(
                    source_id="src-rollback",
                    name="Rollback Test",
                    origin_type="simulated",
                    adapter_name="sim",
                )
                raise RuntimeError("boom")

        async with session_factory() as session:
            from resilinet_soc.infrastructure.database import EventSourceORM

            assert await session.get(EventSourceORM, "src-rollback") is None
    finally:
        await engine.dispose()
