"""Integration tests for append-only audit chain, concurrency, and tamper detection."""

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import text

from resilinet_soc.audit import (
    AuditAppendInput,
    AuditService,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.core.config import DatabaseSettings, Settings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.infrastructure.database import Base, create_db_engine, create_session_factory


@pytest.mark.integration
async def test_audit_chain_concurrent_appends_produce_contiguous_valid_chain(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "audit_concurrency.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)
    audit_service = AuditService(session_factory, SqlAlchemyAuditRepository())

    try:
        tasks = [
            audit_service.record(
                AuditAppendInput(
                    event_type=AuditEventType.EVENT_INGESTED,
                    actor=f"worker-{idx}",
                    entity_type="security_event",
                    entity_id=f"evt-{idx:03d}",
                    summary=f"Concurrent ingestion event {idx}",
                    details={"worker_index": idx},
                    evidence_refs=(f"ev-{idx:03d}",),
                )
            )
            for idx in range(12)
        ]
        results = await asyncio.gather(*tasks)
        sequences = sorted(rec.sequence_no or 0 for rec in results)
        assert sequences == list(range(1, 13))

        verification = await audit_service.verify_integrity()
        assert verification.valid is True
        assert verification.checked_count == 12
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_audit_chain_detects_tampering_and_deletion(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_tamper.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)
    audit_service = AuditService(session_factory)

    try:
        for i in range(1, 4):
            await audit_service.record(
                AuditAppendInput(
                    event_type=AuditEventType.EVENT_INGESTED,
                    actor="ingestor",
                    entity_type="security_event",
                    entity_id=f"evt-{i}",
                    summary=f"Legitimate record {i}",
                )
            )
        assert (await audit_service.verify_integrity()).valid is True

        # Out-of-band SQL mutation simulating DB tampering
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE audit_records SET summary = 'TAMPERED' WHERE sequence_no = 2")
            )

        tamper_check = await audit_service.verify_integrity()
        assert tamper_check.valid is False
        assert tamper_check.broken_sequence_no == 2

        # Out-of-band deletion simulating missing row gap
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM audit_records WHERE sequence_no = 2"))

        gap_check = await audit_service.verify_integrity()
        assert gap_check.valid is False
        assert gap_check.broken_sequence_no == 3
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_audit_repository_enforces_access_scope_and_has_no_mutating_api(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "audit_scope.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)
    repo = SqlAlchemyAuditRepository()
    service = AuditService(session_factory, repo)

    assert not hasattr(repo, "update")
    assert not hasattr(repo, "delete")

    try:
        analyst_rec = await service.record(
            AuditAppendInput(
                event_type=AuditEventType.EVENT_INGESTED,
                actor="ingestor",
                entity_type="security_event",
                entity_id="evt-1",
                summary="Analyst visible record",
                access_scope="soc_analyst",
            )
        )
        restricted_rec = await service.record(
            AuditAppendInput(
                event_type=AuditEventType.APPROVAL_DECIDED,
                actor="lead_analyst",
                entity_type="approval",
                entity_id="apr-1",
                summary="Restricted approval record",
                access_scope="restricted_audit",
            )
        )

        visible_to_analyst = await service.list_records(caller_scope="soc_analyst")
        assert [r.audit_id for r in visible_to_analyst] == [analyst_rec.audit_id]

        async with session_factory() as session:
            with pytest.raises(SafetyPolicyViolationError):
                await repo.get_by_id(
                    session, restricted_rec.audit_id, caller_scope="soc_analyst"
                )
            admin_view = await repo.get_by_id(
                session, restricted_rec.audit_id, caller_scope="admin"
            )
            assert admin_view is not None
    finally:
        await engine.dispose()
