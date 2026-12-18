"""Integration tests for Milestone 6A incident/report persistence, validation, and concurrency."""

import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from resilinet_soc.agents import WorkflowExecutionService
from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Neo4jSettings,
    RiskSettings,
    Settings,
)
from resilinet_soc.core.exceptions import EvidenceIntegrityError
from resilinet_soc.domain.enums import (
    AuditEventType,
    DataOrigin,
    EvidenceSourceType,
    ReportAudience,
    ReportLanguage,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import Incident
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence import PersistentEvidenceMapHook, SqlAlchemyEvidenceMapRepository
from resilinet_soc.incidents import IncidentPersistenceService, SqlAlchemyIncidentRepository
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    Base,
    EvidenceItemORM,
    IncidentEvidenceRefORM,
    IncidentORM,
    IncidentReportORM,
    IncidentWorkflowHistoryORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput
from resilinet_soc.llm import (
    DeterministicFakeLlmClient,
    LlmInvocationResult,
)
from resilinet_soc.reporting import (
    EvidenceBackedReportingService,
    SqlAlchemyIncidentReportRepository,
)


async def _init_env(
    tmp_path: Path, db_name: str, *, max_regen: int = 2
) -> tuple[Settings, Any, Any]:
    db_file = tmp_path / db_name
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4),
        agent=AgentSettings(
            min_hypotheses=1,
            max_hypotheses=3,
            hypothesis_min_support=0.40,
            max_hallucination_rate=0.05,
            max_regeneration_attempts=max_regen,
        ),
        risk=RiskSettings(),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return settings, engine, create_session_factory(engine)


async def _seed_ingested_event(
    session_factory: Any,
    *,
    audit_repo: SqlAlchemyAuditRepository,
    evidence_repo: SqlAlchemyEvidenceMapRepository,
    event_id: str,
    alert_type: str = "SSH Brute Force",
    severity: str = "high",
    src_ip: str = "198.51.100.44",
    dst_ip: str = "10.0.1.50",
) -> Any:
    now = datetime(2026, 12, 4, 2, 0, tzinfo=UTC)
    hook = PersistentEvidenceMapHook(
        session_factory,
        repository=evidence_repo,
        audit_repository=audit_repo,
    )
    ingest = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )
    out = await ingest.ingest_event(
        RawEventInput(
            source_id="src-sim-6a",
            source_name="Simulated SSH Feed",
            data_origin=DataOrigin.SIMULATED,
            source_record_id=f"rec-{event_id}",
            raw_payload={
                "event_id": event_id,
                "correlation_id": f"corr-{event_id}",
                "alert_type": alert_type,
                "severity": severity,
                "occurred_at": now.isoformat(),
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "source_port": 44210,
                "dest_port": 22,
                "protocol": "TCP",
                "service": "ssh",
            },
        )
    )
    return out.event


@pytest.mark.integration
async def test_incident_idempotent_upsert_epistemic_roles_and_workflow_history(
    tmp_path: Path,
) -> None:
    _settings, engine, session_factory = await _init_env(tmp_path, "m6a_inc_upsert.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    inc_service = IncidentPersistenceService(
        repository=SqlAlchemyIncidentRepository(),
        audit_repository=audit_repo,
    )
    try:
        event = await _seed_ingested_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-inc-1",
        )
        # Seed inferred correlation + contextual knowledge evidence referencing same DB table
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            ev_items = await evidence_repo.list_by_event(session, event.event_id)
            obs_id = ev_items[0].item.evidence_id
            inf_item = EvidenceItem(
                evidence_id=f"ev-inf-{hashlib.sha256(b'inf1').hexdigest()[:12]}",
                source_type=EvidenceSourceType.SIGMA,
                source_ref="sigma:ssh-bruteforce-01",
                content="Matched SSH brute force heuristic sigma rule.",
                confidence=0.82,
                reliability=0.75,
                provenance="sigma_matcher",
                data_origin=DataOrigin.SIMULATED,
                incident_id="inc-6a-1",
                event_id=event.event_id,
            )
            ctx_item = EvidenceItem(
                evidence_id=f"ev-ctx-{hashlib.sha256(b'ctx1').hexdigest()[:12]}",
                source_type=EvidenceSourceType.MITRE,
                source_ref="mitre:T1110",
                content="MITRE ATT&CK T1110 Brute Force technique context.",
                confidence=0.70,
                reliability=0.80,
                provenance="mitre_rag",
                data_origin=DataOrigin.SIMULATED,
                incident_id="inc-6a-1",
                event_id=event.event_id,
            )
            await evidence_repo.register_evidence(
                session, inf_item, evidence_role="inferred_correlation"
            )
            await evidence_repo.register_evidence(
                session, ctx_item, evidence_role="contextual_knowledge"
            )
            incident = Incident(
                incident_id="inc-6a-1",
                title="SSH Brute Force Against Bastion",
                severity=SeverityLevel.HIGH,
                status="open",
                data_origin=DataOrigin.SIMULATED,
                event_ids=[event.event_id],
                affected_asset_ids=["asset-bastion"],
                evidence_ids=[obs_id, inf_item.evidence_id, ctx_item.evidence_id],
                created_at=event.occurred_at,
                updated_at=event.occurred_at,
            )

            first = await inc_service.persist_incident(
                session,
                incident=incident,
                correlation_id=event.correlation_id,
                workflow_run_id="run-1",
                workflow_status="running",
            )
            assert first.created is True
            assert first.incident.version == 1
            assert len(first.incident.evidence_refs_by_role.observed_fact) == 1
            assert len(first.incident.evidence_refs_by_role.inferred_correlation) == 1
            assert len(first.incident.evidence_refs_by_role.contextual_knowledge) == 1
            assert len(first.incident.workflow_history) == 1

            # Idempotent repeated persistence for the same run does not bump version or history
            replay = await inc_service.persist_incident(
                session,
                incident=incident,
                correlation_id=event.correlation_id,
                workflow_run_id="run-1",
                workflow_status="running",
            )
            assert replay.created is False
            assert replay.updated is False
            assert replay.incident.version == 1
            assert len(replay.incident.workflow_history) == 1

            # Subsequent workflow state transition updates version and preserves history
            progressed = incident.model_copy(
                update={
                    "status": "investigating",
                    "severity": SeverityLevel.CRITICAL,
                    "updated_at": event.occurred_at + timedelta(minutes=2),
                }
            )
            second = await inc_service.persist_incident(
                session,
                incident=progressed,
                correlation_id=event.correlation_id,
                workflow_run_id="run-2",
                workflow_status="completed",
                last_seen_at=event.occurred_at + timedelta(minutes=2),
            )
            assert second.created is False
            assert second.updated is True
            assert second.incident.version == 2
            assert len(second.incident.workflow_history) == 2
            assert second.incident.workflow_history[0].workflow_status == "running"
            assert second.incident.workflow_history[1].workflow_status == "completed"

        async with session_factory() as check_session:
            total_ev_items = await check_session.scalar(
                select(func.count(EvidenceItemORM.evidence_id))
            )
            total_refs = await check_session.scalar(
                select(func.count(IncidentEvidenceRefORM.id))
            )
            total_hist = await check_session.scalar(
                select(func.count(IncidentWorkflowHistoryORM.history_id))
            )
            # No duplicated EvidenceItem payloads
            assert total_ev_items == 3
            assert total_refs == 3
            assert total_hist == 2
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_bilingual_report_versioning_historical_preservation_and_concurrency(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m6a_rep_ver.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    report_repo = SqlAlchemyIncidentReportRepository(evidence_repository=evidence_repo)
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    try:
        event = await _seed_ingested_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-rep-1",
        )
        inc_svc = IncidentPersistenceService(audit_repository=audit_repo)
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            obs_id = (
                await evidence_repo.list_by_event(session, event.event_id)
            )[0].item.evidence_id
            incident = Incident(
                incident_id="inc-rep-1",
                title="Incident With Versioned Bilingual Reports",
                severity=SeverityLevel.HIGH,
                status="open",
                data_origin=DataOrigin.SIMULATED,
                event_ids=[event.event_id],
                evidence_ids=[obs_id],
                created_at=event.occurred_at,
                updated_at=event.occurred_at,
            )
            await inc_svc.persist_incident(
                session,
                incident=incident,
                correlation_id=event.correlation_id,
                workflow_run_id="run-v0",
                workflow_status="running",
            )

        reporting_svc = EvidenceBackedReportingService(
            llm_client=fake_llm,
            agent_settings=settings.agent,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )

        # Generate two distinct workflow runs off-transaction and confirm v1 & v2 coexist
        _, persisted_v1 = await reporting_svc.generate_and_persist_bilingual_report(
            session_factory,
            report_repository=report_repo,
            incident=incident,
            event=event,
            audience=ReportAudience.TECHNICAL,
            correlation_id=event.correlation_id,
            workflow_run_id="run-v1",
        )
        assert persisted_v1.english_report.version == 1
        assert persisted_v1.malayalam_report.version == 1
        assert (
            persisted_v1.malayalam_report.source_english_report_id
            == persisted_v1.english_report.report_id
        )

        _, persisted_v2 = await reporting_svc.generate_and_persist_bilingual_report(
            session_factory,
            report_repository=report_repo,
            incident=incident,
            event=event,
            audience=ReportAudience.TECHNICAL,
            correlation_id=event.correlation_id,
            workflow_run_id="run-v2",
        )
        assert persisted_v2.english_report.version == 2
        assert persisted_v2.malayalam_report.version == 2

        # Concurrent version persistence retry: create two more validated pairs concurrently
        out_a, _, _ = await reporting_svc._generate_and_validate_reports(
            load_session=None,
            session_factory=session_factory,
            incident=incident,
            event=event,
            risk_assessment=None,
            mitre_ids=(),
            cve_ids=(),
            recommendations=(),
            audience=ReportAudience.TECHNICAL,
            correlation_id=event.correlation_id,
            workflow_run_id="run-conc-a",
            defer_ws_notifications=True,
        )
        out_b, _, _ = await reporting_svc._generate_and_validate_reports(
            load_session=None,
            session_factory=session_factory,
            incident=incident,
            event=event,
            risk_assessment=None,
            mitre_ids=(),
            cve_ids=(),
            recommendations=(),
            audience=ReportAudience.TECHNICAL,
            correlation_id=event.correlation_id,
            workflow_run_id="run-conc-b",
            defer_ws_notifications=True,
        )
        res_a, res_b = await asyncio.gather(
            report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=out_a.english_report,
                malayalam_report=out_a.malayalam_report,
                workflow_run_id="run-conc-a",
                parity=out_a.parity,
                audit_repository=audit_repo,
                correlation_id=event.correlation_id,
            ),
            report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=out_b.english_report,
                malayalam_report=out_b.malayalam_report,
                workflow_run_id="run-conc-b",
                parity=out_b.parity,
                audit_repository=audit_repo,
                correlation_id=event.correlation_id,
            ),
        )
        en_versions = sorted(
            [res_a.english_report.version, res_b.english_report.version]
        )
        assert en_versions == [3, 4]

        # Enforce unique constraint at DB level on duplicate version insert
        async with session_factory() as dup_session:
            dup_row = IncidentReportORM(
                report_id="rep-en-dup-v1",
                incident_id=incident.incident_id,
                language=ReportLanguage.EN.value,
                audience=ReportAudience.TECHNICAL.value,
                version=1,
                title="Duplicate v1",
                executive_summary="x",
                technical_report="x",
                full_narrative="x",
                word_count=1,
            )
            dup_session.add(dup_row)
            with pytest.raises(IntegrityError):
                await dup_session.flush()
            await dup_session.rollback()

        async with session_factory() as verify_session:
            listed = await report_repo.list_for_incident(verify_session, incident.incident_id)
            assert listed.latest_versions_by_language == {"en": 4, "ml": 4}
            assert len(listed.reports) == 8
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_pre_persistence_rejection_and_atomic_rollback(tmp_path: Path) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m6a_reject.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    report_repo = SqlAlchemyIncidentReportRepository(evidence_repository=evidence_repo)
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    try:
        event = await _seed_ingested_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-rej-1",
        )
        inc_svc = IncidentPersistenceService(audit_repository=audit_repo)
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            obs_id = (
                await evidence_repo.list_by_event(session, event.event_id)
            )[0].item.evidence_id
            incident = Incident(
                incident_id="inc-rej-1",
                title="Rejection Gate Verification",
                severity=SeverityLevel.HIGH,
                status="open",
                data_origin=DataOrigin.SIMULATED,
                event_ids=[event.event_id],
                evidence_ids=[obs_id],
                created_at=event.occurred_at,
                updated_at=event.occurred_at,
            )
            await inc_svc.persist_incident(
                session,
                incident=incident,
                correlation_id=event.correlation_id,
                workflow_run_id="run-rej-0",
                workflow_status="running",
            )

        reporting_svc = EvidenceBackedReportingService(
            llm_client=fake_llm,
            agent_settings=settings.agent,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        outcome, _, _ = await reporting_svc._generate_and_validate_reports(
            load_session=None,
            session_factory=session_factory,
            incident=incident,
            event=event,
            risk_assessment=None,
            mitre_ids=(),
            cve_ids=(),
            recommendations=(),
            audience=ReportAudience.TECHNICAL,
            correlation_id=event.correlation_id,
            workflow_run_id="run-rej-base",
            defer_ws_notifications=True,
        )

        # 1. Unsupported claim count > 0 must reject BEFORE any row inserts
        bad_unsupported = outcome.english_report.model_copy(
            update={"unsupported_claim_count": 1}
        )
        with pytest.raises(EvidenceIntegrityError, match="unsupported claims"):
            await report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=bad_unsupported,
                malayalam_report=outcome.malayalam_report,
                workflow_run_id="run-bad-1",
            )

        # 2. Validation requires_regeneration=True must reject
        bad_val = outcome.english_report.model_copy(
            update={
                "validation": outcome.english_report.validation.model_copy(
                    update={"requires_regeneration": True}
                )
            }
        )
        with pytest.raises(EvidenceIntegrityError, match="failing validation"):
            await report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=bad_val,
                malayalam_report=outcome.malayalam_report,
                workflow_run_id="run-bad-2",
            )

        # 3. Missing cited EvidenceItem in DB must reject
        bad_missing_ev = outcome.english_report.model_copy(
            update={"cited_evidence_ids": ["ev-does-not-exist"]}
        )
        with pytest.raises(EvidenceIntegrityError, match="unknown EvidenceItem"):
            await report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=bad_missing_ev,
                malayalam_report=outcome.malayalam_report,
                workflow_run_id="run-bad-3",
            )

        # 4. Broken Malayalam parity (missing citation tag) must reject atomically (no EN row left!)
        broken_ml = outcome.malayalam_report.model_copy(
            update={
                "narrative": "Summary without citation tags",
                "executive_summary": "Summary without tags",
                "technical_narrative": "Analysis without tags",
                "citation_tags": [],
            }
        )
        with pytest.raises(EvidenceIntegrityError, match="failed citation parity"):
            await report_repo.persist_validated_bilingual_pair_atomic(
                session_factory,
                english_report=outcome.english_report,
                malayalam_report=broken_ml,
                workflow_run_id="run-bad-4",
            )

        # 5. Simulated mid-transaction failure rolls back completely
        async with session_factory() as fail_session:
            try:
                await report_repo.persist_validated_bilingual_pair_in_session(
                    fail_session,
                    english_report=outcome.english_report,
                    malayalam_report=outcome.malayalam_report,
                    workflow_run_id="run-rollback",
                    parity=outcome.parity,
                )
                raise RuntimeError("Simulated mid-transaction crash")
            except RuntimeError:
                await fail_session.rollback()

        async with session_factory() as check_session:
            count = await check_session.scalar(
                select(func.count(IncidentReportORM.report_id)).where(
                    IncidentReportORM.incident_id == incident.incident_id
                )
            )
            assert count == 0
    finally:
        await engine.dispose()


class _TxSpyLlmClient(DeterministicFakeLlmClient):
    """Spies on active session_factory checkouts/tx state during LLM inference."""

    def __init__(self, settings: Any) -> None:
        super().__init__(settings)
        self.active_report_tx_flags: list[bool] = []
        self.db_tx_active_flag: bool = False

    async def generate_structured(
        self,
        *,
        role: Any,
        prompt: str,
        system_prompt: str,
        response_model: Any,
        context: dict[str, Any] | None = None,
    ) -> LlmInvocationResult[Any]:
        if response_model.__name__ in {"EnglishReportLlmDraft", "MalayalamReportLlmDraft"}:
            self.active_report_tx_flags.append(self.db_tx_active_flag)
        return await super().generate_structured(
            role=role,
            prompt=prompt,
            system_prompt=system_prompt,
            response_model=response_model,
            context=context,
        )


class _BrokenWebSocketBus(InMemoryEventBus):
    """Injects WebSocket failure on every publish to prove DB persistence independence."""

    async def publish(self, **kwargs: Any) -> Any:
        raise RuntimeError("Simulated WebSocket broker outage")


@pytest.mark.integration
async def test_off_transaction_llm_and_websocket_failure_resilience(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m6a_offtx_ws.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    spy_llm = _TxSpyLlmClient(settings.ollama)
    broken_ws = _BrokenWebSocketBus()

    # Wrap session_factory to track whether any DB session is open during LLM inference/ML
    open_sessions = 0

    class _TrackedSessionFactory:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            ctx_mgr = self._inner(*args, **kwargs)

            class _TrackedCM:
                async def __aenter__(self_inner) -> Any:
                    nonlocal open_sessions
                    open_sessions += 1
                    spy_llm.db_tx_active_flag = open_sessions > 0
                    return await ctx_mgr.__aenter__()

                async def __aexit__(self_inner, exc_type: Any, exc: Any, tb: Any) -> Any:
                    nonlocal open_sessions
                    try:
                        return await ctx_mgr.__aexit__(exc_type, exc, tb)
                    finally:
                        open_sessions -= 1
                        spy_llm.db_tx_active_flag = open_sessions > 0

            return _TrackedCM()

    tracked_factory: Any = _TrackedSessionFactory(session_factory)
    try:
        event = await _seed_ingested_event(
            session_factory,
            audit_repo=audit_repo,
            evidence_repo=evidence_repo,
            event_id="evt-ws-offtx",
        )
        runner = WorkflowExecutionService(
            session_factory=tracked_factory,
            settings=settings,
            llm_client=spy_llm,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            event_bus=broken_ws,
        )
        outcome = await runner.execute(
            workflow_run_id="run-ws-resilient",
            incident_id="inc-ws-resilient",
            event=event,
        )
        assert outcome.state.status == "completed"
        assert outcome.incident_outcome is not None
        assert outcome.reports_outcome is not None
        # Both EN report generation and ML translation executed with ZERO open DB sessions/tx!
        assert spy_llm.active_report_tx_flags == [False, False]

        async with session_factory() as session:
            inc_row = await session.get(IncidentORM, "inc-ws-resilient")
            assert inc_row is not None
            assert inc_row.latest_workflow_status == "completed"
            rep_count = await session.scalar(
                select(func.count(IncidentReportORM.report_id)).where(
                    IncidentReportORM.incident_id == "inc-ws-resilient"
                )
            )
            assert rep_count == 2
            audit_types = set(
                (
                    await session.scalars(
                        select(AuditRecordORM.event_type).where(
                            AuditRecordORM.incident_id == "inc-ws-resilient"
                        )
                    )
                ).all()
            )
            assert AuditEventType.INCIDENT_CREATED.value in audit_types
            assert AuditEventType.REPORT_PERSISTED.value in audit_types

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()
