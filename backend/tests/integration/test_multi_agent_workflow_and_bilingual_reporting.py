"""Integration tests for Milestone 5B conditional LangGraph workflow, RAG, reporting & ML parity."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from resilinet_soc.agents import (
    AgentExecutionContext,
    AgentWorkflowState,
    ConditionalWorkflowOrchestrator,
    CorrelationAgent,
    DetectionTriageAgent,
    InvestigationAgent,
    ReportingAgent,
    ThreatIntelligenceAgent,
    WorkflowExecutionService,
)
from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Neo4jSettings,
    RiskSettings,
    Settings,
)
from resilinet_soc.core.exceptions import EvidenceIntegrityError, ExternalDependencyError
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    CitationTier,
    DataOrigin,
    EvidenceSourceType,
    LangGraphRouteDecision,
    ReportLanguage,
    SeverityLevel,
    WebSocketEventType,
)
from resilinet_soc.domain.ocsf import NetworkEndpoint, NetworkTrafficMetrics, SecurityFindingEvent
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence import SqlAlchemyEvidenceMapRepository
from resilinet_soc.evidence.hook import PersistentEvidenceMapHook
from resilinet_soc.graph import (
    AssetNode,
    GraphEdge,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    ServiceNode,
)
from resilinet_soc.incidents import SqlAlchemyIncidentRepository
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    Base,
    EvidenceItemORM,
    IncidentEventLinkORM,
    IncidentEvidenceRefORM,
    IncidentORM,
    IncidentReportORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.ingestion import IngestionService, RawEventInput
from resilinet_soc.knowledge import KnowledgeDocument, KnowledgeRagService
from resilinet_soc.knowledge.store import VectorStoreProtocol
from resilinet_soc.llm import (
    DeterministicFakeLlmClient,
    EnglishReportLlmDraft,
    LlmProviderError,
    MalayalamReportLlmDraft,
    NarrativeClaimDraft,
    TriageHypothesisDraft,
    TriageLlmOutput,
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


@pytest.mark.integration
async def test_benign_event_takes_lightweight_path_skipping_downstream_agents(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m5b_benign.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    event_bus = InMemoryEventBus()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)

    benign_event = SecurityFindingEvent(
        event_id="evt-benign-5b",
        correlation_id="corr-benign-5b",
        data_origin=DataOrigin.CIC_IDS2017,
        alert_type="BENIGN",
        severity=SeverityLevel.INFO,
        occurred_at=datetime(2026, 12, 3, 18, 0, tzinfo=UTC),
        source=NetworkEndpoint(ip="192.168.10.20", port=53100),
        destination=NetworkEndpoint(ip="10.0.0.10", port=443),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="https", duration_seconds=0.2),
        raw_payload_sha256="b" * 64,
    )

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
                event_bus=event_bus,
            )
            init_state = AgentWorkflowState(
                workflow_run_id="run-benign-1",
                correlation_id=benign_event.correlation_id,
                incident_id="inc-benign-1",
                event=benign_event,
            )
            orchestrator = ConditionalWorkflowOrchestrator()
            final_state = await orchestrator.run(init_state, ctx)

            assert final_state.status == "completed_benign"
            assert final_state.benign_summary is not None
            assert final_state.executed_agents == [AgentRole.DETECTION_TRIAGE]
            assert final_state.route_history == [LangGraphRouteDecision.CLOSE_BENIGN]
            assert final_state.incident is None
            assert final_state.enrichment_result is None
            assert final_state.risk_assessment is None
            assert final_state.english_report is None
            assert len(fake_llm.call_history) == 1  # Only Triage called LLM

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_suspicious_full_conditional_workflow_evidence_bilingual_and_websocket(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m5b_full.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    event_bus = InMemoryEventBus()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    now = datetime(2026, 12, 3, 18, 25, tzinfo=UTC)

    # 1. Seed ingestion with Milestone 2/3 IngestionService + PersistentEvidenceMapHook
    hook = PersistentEvidenceMapHook(
        session_factory,
        repository=evidence_repo,
        audit_repository=audit_repo,
    )
    ingestion_svc = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )
    raw_in = RawEventInput(
        source_id="src-sim-5b",
        source_name="Simulated SSH Brute Force",
        data_origin=DataOrigin.SIMULATED,
        source_record_id="rec-ssh-5b-1",
        raw_payload={
            "event_id": "evt-ssh-5b-1",
            "correlation_id": "corr-ssh-5b-1",
            "alert_type": "SSH Brute Force",
            "severity": "high",
            "occurred_at": now.isoformat(),
            "source_ip": "198.51.100.44",
            "source_port": 54421,
            "dest_ip": "10.0.5.12",
            "dest_port": 22,
            "dest_hostname": "bastion.dmz",
            "protocol": "TCP",
            "service": "ssh",
        },
    )

    try:
        ingest_out = await ingestion_svc.ingest_event(raw_in)
        assert ingest_out.status == "normalized"
        assert ingest_out.event is not None

        # 2. Seed RAG Knowledge & Graph Topology (Milestones 3C & 4A)
        rag_svc = KnowledgeRagService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        await rag_svc.ingest_documents(
            [
                KnowledgeDocument(
                    doc_id="doc-ssh-pb",
                    title="SSH Brute Force Containment Playbook",
                    source_name="SOC-KB",
                    category="playbook",
                    mitre_technique="T1110",
                    content="SSH brute force attempts targeting TCP port 22 require key audit.",
                )
            ]
        )

        graph_repo = InMemoryNetworkGraphRepository()
        bastion = AssetNode(
            node_id="asset-bastion",
            hostname="bastion.dmz",
            importance=0.75,
            is_critical_asset=False,
            source_evidence_ids=("ev-cmdb-bastion",),
            provenance="cmdb",
            observed_at=now,
        )
        core_db = AssetNode(
            node_id="asset-core-db",
            hostname="core-db.internal",
            importance=0.95,
            is_critical_asset=True,
            source_evidence_ids=("ev-cmdb-coredb",),
            provenance="cmdb",
            observed_at=now,
        )
        svc_pg = ServiceNode(
            node_id="svc-pg-5432",
            service_name="postgres",
            port=5432,
            criticality=0.95,
            source_evidence_ids=("ev-svc-pg",),
            provenance="cmdb",
            observed_at=now,
        )
        for node in (bastion, core_db, svc_pg):
            await graph_repo.upsert_node(node)
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id="asset-bastion",
                target_node_id="asset-core-db",
                relationship_type=GraphRelationshipType.DEPENDS_ON,
                source_evidence_ids=("ev-netflow-lat",),
                provenance="netflow",
                first_seen_at=now - timedelta(minutes=5),
                last_seen_at=now,
            )
        )
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id="asset-core-db",
                target_node_id="svc-pg-5432",
                relationship_type=GraphRelationshipType.RUNS_SERVICE,
                source_evidence_ids=("ev-cmdb-run",),
                provenance="cmdb",
                first_seen_at=now - timedelta(minutes=5),
                last_seen_at=now,
            )
        )

        orchestrator = ConditionalWorkflowOrchestrator(
            triage_agent=DetectionTriageAgent(),
            correlation_agent=CorrelationAgent(),
            threat_intel_agent=ThreatIntelligenceAgent(rag_service=rag_svc),
            investigation_agent=InvestigationAgent(graph_repository=graph_repo),
            reporting_agent=ReportingAgent(),
        )

        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
                event_bus=event_bus,
            )
            init_state = AgentWorkflowState(
                workflow_run_id="run-ssh-5b-1",
                correlation_id=ingest_out.event.correlation_id,
                incident_id="inc-ssh-5b-1",
                event=ingest_out.event,
            )
            final_state = await orchestrator.run(init_state, ctx)

            assert final_state.status == "completed"
            assert final_state.executed_agents == [
                AgentRole.DETECTION_TRIAGE,
                AgentRole.CORRELATION,
                AgentRole.THREAT_INTELLIGENCE,
                AgentRole.INVESTIGATION,
                AgentRole.REPORTING,
            ]
            assert final_state.route_history == [
                LangGraphRouteDecision.CORRELATE,
                LangGraphRouteDecision.ENRICH,
                LangGraphRouteDecision.INVESTIGATE_GRAPH,
                LangGraphRouteDecision.ASSESS_RISK,
                LangGraphRouteDecision.REPORT,
            ]
            assert final_state.incident is not None
            assert final_state.incident.affected_asset_ids == [
                "asset-bastion",
                "asset-core-db",
            ]

            # Advisory recommendation only, never auto-executed above LOW risk
            assert final_state.advisory_recommendation is not None
            assert final_state.advisory_recommendation.advisory_only is True
            assert final_state.policy_decision is not None
            assert final_state.policy_decision.requires_human_approval is True
            assert final_state.policy_decision.auto_execution_permitted is False

            # Pre-ingested network_flow EvidenceItem was NOT duplicated
            nf_count = await session.scalar(
                select(func.count(EvidenceItemORM.evidence_id)).where(
                    EvidenceItemORM.event_id == ingest_out.event.event_id,
                    EvidenceItemORM.source_type == EvidenceSourceType.NETWORK_FLOW.value,
                )
            )
            assert nf_count == 1
            assert len(final_state.observed_fact_evidence_ids) >= 1
            assert len(final_state.inferred_correlation_evidence_ids) >= 1
            assert len(final_state.contextual_knowledge_evidence_ids) >= 1
            assert len(final_state.graph_evidence_ids) >= 2

            # English & Malayalam reports validated with strict citation parity
            en_rep = final_state.english_report
            ml_rep = final_state.malayalam_report
            assert en_rep is not None and ml_rep is not None
            assert en_rep.language == ReportLanguage.EN
            assert ml_rep.language == ReportLanguage.ML
            assert ml_rep.source_english_report_id == en_rep.report_id
            assert en_rep.validation.hallucination_rate == 0.0
            assert en_rep.validation.citation_coverage == 1.0
            assert set(en_rep.citation_tags) == set(ml_rep.citation_tags)
            assert "198.51.100.44" in ml_rep.narrative
            assert "10.0.5.12" in ml_rep.narrative
            assert "T1110" in ml_rep.narrative
            assert any(
                c.citations and c.citations[0].tier == CitationTier.PRIMARY
                for c in en_rep.claims
            )
            assert len(en_rep.executive_summary.split()) >= 150  # type: ignore[union-attr]
            assert len(en_rep.technical_narrative.split()) >= 350  # type: ignore[union-attr]

            # WebSocket events captured all workflow milestones cleanly
            ws_types = {e.event_type for e in event_bus.recent_events(limit=100)}
            assert WebSocketEventType.EVENT_INGESTED in ws_types
            assert WebSocketEventType.AGENT_STAGE_STARTED in ws_types
            assert WebSocketEventType.AGENT_STAGE_COMPLETED in ws_types
            assert WebSocketEventType.INVESTIGATION_UPDATED in ws_types
            assert WebSocketEventType.RISK_ASSESSED in ws_types
            assert WebSocketEventType.REPORT_GENERATED in ws_types

            # Skip-graph branch test (pure host-local route skips InvestigationAgent)
            host_state = AgentWorkflowState(
                workflow_run_id="run-skip-graph",
                correlation_id="corr-skip-graph",
                incident_id="inc-skip-graph",
                event=ingest_out.event.model_copy(update={"event_id": "evt-skip-graph"}),
                force_skip_graph_investigation=True,
            )
            host_done = await orchestrator.run(host_state, ctx)
            assert AgentRole.INVESTIGATION not in host_done.executed_agents
            assert LangGraphRouteDecision.ASSESS_RISK in host_done.route_history
            assert host_done.english_report is not None

            report_audits = await session.scalar(
                select(func.count(AuditRecordORM.audit_id)).where(
                    AuditRecordORM.event_type == AuditEventType.REPORT_GENERATED.value
                )
            )
            assert report_audits == 2

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_hallucination_regeneration_citation_integrity_and_error_recovery(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(
        tmp_path, "m5b_recovery.db", max_regen=1
    )
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    event_bus = InMemoryEventBus()

    event = SecurityFindingEvent(
        event_id="evt-regen-5b",
        correlation_id="corr-regen-5b",
        data_origin=DataOrigin.SIMULATED,
        alert_type="SSH Brute Force",
        severity=SeverityLevel.HIGH,
        occurred_at=datetime(2026, 12, 3, 18, 0, tzinfo=UTC),
        source=NetworkEndpoint(ip="203.0.113.88", port=41000),
        destination=NetworkEndpoint(ip="10.0.2.15", port=22, asset_id="srv-auth-02"),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", duration_seconds=2.0),
        raw_payload_sha256="c" * 64,
    )

    # Custom handler:
    # 1) Triage injects one fabricated ref ("mitre:T9999") -> agent strips fabricated ref!
    # 2) Reporting attempt 1 injects unsupported claim -> triggers REPORT_VALIDATION_FAILED!
    # 3) Reporting attempt 2 produces grounded draft -> ML drops tag once -> retries cleanly!
    default_fake = DeterministicFakeLlmClient(settings.ollama)
    en_calls = 0
    ml_calls = 0

    def _scripted_handler(
        role: AgentRole, response_model: Any, ctx: dict[str, Any], attempt: int
    ) -> str:
        nonlocal en_calls, ml_calls
        if response_model is TriageLlmOutput:
            return json.dumps(
                TriageLlmOutput(
                    severity=SeverityLevel.HIGH,
                    hypotheses=[
                        TriageHypothesisDraft(
                            hypothesis_id="h-valid",
                            statement="Observed SSH brute force [network_flow:evt-regen-5b].",
                            confidence=0.88,
                            support_score=0.88,
                            evidence_refs=["network_flow:evt-regen-5b"],
                        ),
                        TriageHypothesisDraft(
                            hypothesis_id="h-fabricated",
                            statement="Invented attribution [mitre:T9999].",
                            confidence=0.95,
                            support_score=0.95,
                            evidence_refs=["mitre:T9999"],
                        ),
                    ],
                    recommended_actions=["Review SSH auth logs."],
                    evidence_refs=["network_flow:evt-regen-5b", "mitre:T9999"],
                    confidence=0.88,
                    requires_correlation=True,
                    summary="High severity SSH alert.",
                ).model_dump(mode="json")
            )
        if response_model is EnglishReportLlmDraft:
            en_calls += 1
            if en_calls == 1:
                return json.dumps(
                    EnglishReportLlmDraft(
                        title="Incident inc-regen-1",
                        executive_summary="Unverified APT claim [fabricated:999].",
                        technical_narrative="Unverified technical claim without real citations.",
                        recommendations=["Isolate host."],
                        claims=[
                            NarrativeClaimDraft(
                                statement="Nation-state attribution occurred without evidence.",
                                claims_observed_event_fact=True,
                            )
                        ],
                    ).model_dump(mode="json")
                )
            return json.dumps(
                default_fake._build_default_payload(
                    role=role, response_model=response_model, context=ctx
                )
            )
        if response_model is MalayalamReportLlmDraft:
            ml_calls += 1
            valid_ml = default_fake._build_default_malayalam_translation(ctx)
            if ml_calls == 1:
                # Drop citation tags on first attempt -> parity check MUST reject & regenerate
                return json.dumps(
                    MalayalamReportLlmDraft(
                        title=valid_ml.title,
                        executive_summary=(
                            "തെളിവ് ടാഗ് നഷ്ടപ്പെട്ട സംഗ്രഹം inc-regen-1 high "
                            "203.0.113.88 10.0.2.15."
                        ),
                        technical_narrative="വിവരണം inc-regen-1 high 203.0.113.88 10.0.2.15.",
                        recommendations=valid_ml.recommendations,
                        translated_claims=[
                            NarrativeClaimDraft(
                                statement="ടാഗില്ലാത്ത വാദം.",
                                claims_observed_event_fact=True,
                            )
                            for _ in valid_ml.translated_claims
                        ],
                    ).model_dump(mode="json")
                )
            return json.dumps(valid_ml.model_dump(mode="json"))
        return json.dumps(
            default_fake._build_default_payload(
                role=role, response_model=response_model, context=ctx
            )
        )

    scripted_llm = DeterministicFakeLlmClient(
        settings.ollama, custom_handler=_scripted_handler
    )

    # Broken RAG store simulates degraded ChromaDB dependency recovery
    class _FailingVectorStore(VectorStoreProtocol):
        async def upsert_chunks(self, chunks: Any, embeddings: Any) -> int:
            return 0

        async def query_cosine(
            self,
            query_embedding: list[float],
            *,
            top_k: int = 5,
            metadata_filter: dict[str, str | int | float | bool] | None = None,
        ) -> list[Any]:
            raise ExternalDependencyError("Simulated ChromaDB offline.")

    rag_failing = KnowledgeRagService(
        vector_store=_FailingVectorStore(),
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    orchestrator = ConditionalWorkflowOrchestrator(
        threat_intel_agent=ThreatIntelligenceAgent(rag_service=rag_failing)
    )

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=scripted_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
                event_bus=event_bus,
            )
            init_state = AgentWorkflowState(
                workflow_run_id="run-regen-1",
                correlation_id="corr-regen-5b",
                incident_id="inc-regen-1",
                event=event,
            )
            res = await orchestrator.run(init_state, ctx)

            assert res.status == "completed"
            # Fabricated hypothesis h-fabricated was rejected
            assert res.triage_result is not None
            h_fab = next(
                h for h in res.triage_result.hypotheses if h.hypothesis_id == "h-fabricated"
            )
            assert h_fab.accepted is False
            assert h_fab.evidence_refs == []

            # Degraded RAG recovered gracefully with warning
            assert any("RAG contextual retrieval degraded" in w for w in res.warnings)

            # Regeneration occurred for BOTH unsupported EN draft and dropped-citation ML draft
            assert en_calls == 2
            assert ml_calls == 2
            assert res.english_report is not None
            assert res.english_report.regeneration_attempts == 1
            assert res.malayalam_report is not None
            assert res.malayalam_report.regeneration_attempts == 1

            failed_ws = [
                e
                for e in event_bus.recent_events(limit=50)
                if e.event_type == WebSocketEventType.REPORT_VALIDATION_FAILED
            ]
            assert len(failed_ws) == 2

            # Persistent hallucination exceeding retry limit -> run_with_recovery preserves state
            always_hallucinate = DeterministicFakeLlmClient(
                settings.ollama,
                custom_handler=lambda r, m, c, a: (
                    json.dumps(
                        EnglishReportLlmDraft(
                            title="Bad",
                            executive_summary="No citations [bad:1].",
                            technical_narrative="Fabricated report.",
                            recommendations=["None."],
                            claims=[NarrativeClaimDraft(statement="Fabricated.")],
                        ).model_dump(mode="json")
                    )
                    if m is EnglishReportLlmDraft
                    else json.dumps(
                        default_fake._build_default_payload(
                            role=r, response_model=m, context=c
                        )
                    )
                ),
            )
            bad_ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=always_hallucinate,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
                event_bus=event_bus,
            )
            with pytest.raises(EvidenceIntegrityError, match="hallucination threshold"):
                await orchestrator.run(
                    init_state.model_copy(
                        update={
                            "workflow_run_id": "run-fail-halluc",
                            "incident_id": "inc-fail-halluc",
                        }
                    ),
                    bad_ctx,
                )

            recovered = await orchestrator.run_with_recovery(
                init_state.model_copy(
                    update={
                        "workflow_run_id": "run-recov",
                        "incident_id": "inc-recov",
                    }
                ),
                AgentExecutionContext(
                    session=session,
                    settings=settings,
                    llm_client=DeterministicFakeLlmClient(settings.ollama, max_retries=0),
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                ),
            )
            # Trigger timeout failure recovery cleanly
            timeout_llm = DeterministicFakeLlmClient(settings.ollama, max_retries=0)
            timeout_llm.queue_timeouts(1)
            failed_state = await orchestrator.run_with_recovery(
                init_state.model_copy(update={"workflow_run_id": "run-to-recov"}),
                AgentExecutionContext(
                    session=session,
                    settings=settings,
                    llm_client=timeout_llm,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                ),
            )
            assert recovered.status == "completed"
            assert failed_state.status == "failed"
            assert any(LlmProviderError.__name__ in err for err in failed_state.errors)

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_separate_incidents_same_source_ip_remain_isolated_and_idempotent(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _init_env(tmp_path, "m7b_corr_iso.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    t0 = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)

    hook = PersistentEvidenceMapHook(
        session_factory,
        repository=evidence_repo,
        audit_repository=audit_repo,
    )
    ingestion_svc = IngestionService(
        session_factory,
        audit_repository=audit_repo,
        evidence_hook=hook,
    )

    try:
        ev1_out = await ingestion_svc.ingest_event(
            RawEventInput(
                source_id="src-iso-1",
                source_name="Simulated Feed",
                data_origin=DataOrigin.SIMULATED,
                source_record_id="rec-iso-1",
                raw_payload={
                    "event_id": "evt-iso-1",
                    "correlation_id": "corr-iso-1",
                    "alert_type": "SSH Brute Force",
                    "severity": "high",
                    "occurred_at": t0.isoformat(),
                    "source_ip": "198.51.100.88",
                    "source_port": 51111,
                    "dest_ip": "10.0.1.50",
                    "dest_port": 22,
                    "dest_hostname": "bastion.dmz",
                    "protocol": "TCP",
                    "service": "ssh",
                },
            )
        )
        assert ev1_out.event is not None

        graph_repo = InMemoryNetworkGraphRepository()
        await graph_repo.upsert_node(
            AssetNode(
                node_id="asset-bastion",
                hostname="bastion.dmz",
                importance=0.75,
                is_critical_asset=False,
                source_evidence_ids=("ev-cmdb-bastion",),
                provenance="cmdb",
                observed_at=t0,
            )
        )
        await graph_repo.upsert_node(
            AssetNode(
                node_id="asset-core-db",
                hostname="core-db.internal",
                importance=0.95,
                is_critical_asset=True,
                source_evidence_ids=("ev-cmdb-coredb",),
                provenance="cmdb",
                observed_at=t0,
            )
        )
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id="asset-bastion",
                target_node_id="asset-core-db",
                relationship_type=GraphRelationshipType.DEPENDS_ON,
                source_evidence_ids=("ev-netflow-lat",),
                provenance="netflow",
                first_seen_at=t0 - timedelta(minutes=5),
                last_seen_at=t0,
            )
        )

        rag_svc = KnowledgeRagService(
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        await rag_svc.ingest_documents(
            [
                KnowledgeDocument(
                    doc_id="doc-ssh-iso",
                    title="SSH Playbook",
                    source_name="SOC-KB",
                    category="playbook",
                    mitre_technique="T1110",
                    content="SSH brute force containment and bastion verification guide.",
                )
            ]
        )

        runner = WorkflowExecutionService(
            session_factory=session_factory,
            settings=settings,
            llm_client=fake_llm,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
            rag_service=rag_svc,
            graph_repository=graph_repo,
        )

        ev1_id = ev1_out.event.event_id
        outcome_1 = await runner.execute(
            workflow_run_id="run-iso-1",
            incident_id="inc-iso-1",
            event=ev1_out.event,
            requires_graph_investigation=True,
        )
        assert outcome_1.state.status == "completed"
        assert outcome_1.state.incident is not None
        assert outcome_1.state.incident.event_ids == [ev1_id]

        # Subsequent event shares same source_ip within 15 minutes + another CIC_IDS2017 event
        ev2_out = await ingestion_svc.ingest_event(
            RawEventInput(
                source_id="src-iso-1",
                source_name="Simulated Feed",
                data_origin=DataOrigin.SIMULATED,
                source_record_id="rec-iso-2",
                raw_payload={
                    "event_id": "evt-iso-2",
                    "correlation_id": "corr-iso-2",
                    "alert_type": "SSH Brute Force",
                    "severity": "high",
                    "occurred_at": (t0 + timedelta(minutes=15)).isoformat(),
                    "source_ip": "198.51.100.88",
                    "source_port": 51112,
                    "dest_ip": "10.0.1.50",
                    "dest_port": 22,
                    "dest_hostname": "bastion.dmz",
                    "protocol": "TCP",
                    "service": "ssh",
                },
            )
        )
        ev_diff_origin = await ingestion_svc.ingest_event(
            RawEventInput(
                source_id="src-iso-cic",
                source_name="CIC Feed",
                data_origin=DataOrigin.CIC_IDS2017,
                source_record_id="rec-iso-cic",
                raw_payload={
                    "Label": "SSH-Patator",
                    "Source IP": "198.51.100.88",
                    "Destination IP": "10.0.1.50",
                    "Source Port": 51113,
                    "Destination Port": 22,
                    "Protocol": "6",
                    "Timestamp": (t0 + timedelta(minutes=14)).isoformat(),
                },
            )
        )
        assert ev2_out.event is not None and ev_diff_origin.event is not None
        ev2_id = ev2_out.event.event_id

        outcome_2 = await runner.execute(
            workflow_run_id="run-iso-2",
            incident_id="inc-iso-2",
            event=ev2_out.event,
            requires_graph_investigation=True,
        )
        assert outcome_2.state.status == "completed"
        assert outcome_2.state.incident is not None
        assert outcome_2.state.incident.event_ids == [ev2_id]
        assert outcome_2.state.incident.affected_asset_ids == ["asset-bastion", "asset-core-db"]

        inc_repo = SqlAlchemyIncidentRepository()
        async with session_factory() as session:
            inc1_links = list(
                (
                    await session.scalars(
                        select(IncidentEventLinkORM.event_id).where(
                            IncidentEventLinkORM.incident_id == "inc-iso-1"
                        )
                    )
                ).all()
            )
            inc2_links = list(
                (
                    await session.scalars(
                        select(IncidentEventLinkORM.event_id).where(
                            IncidentEventLinkORM.incident_id == "inc-iso-2"
                        )
                    )
                ).all()
            )
            assert inc1_links == [ev1_id]
            assert inc2_links == [ev2_id]

            # Inspect persisted evidence references for inc-iso-2 -> zero inc-iso-1 leakage
            inc2_ev_rows = (
                await session.execute(
                    select(
                        EvidenceItemORM.evidence_id,
                        EvidenceItemORM.incident_id,
                        EvidenceItemORM.source_type,
                    )
                    .join(
                        IncidentEvidenceRefORM,
                        IncidentEvidenceRefORM.evidence_id == EvidenceItemORM.evidence_id,
                    )
                    .where(IncidentEvidenceRefORM.incident_id == "inc-iso-2")
                )
            ).all()
            inc2_ev_ids = {row[0] for row in inc2_ev_rows}
            assert not any(row[1] == "inc-iso-1" for row in inc2_ev_rows)
            inc2_risk_evs = [
                row for row in inc2_ev_rows if row[2] == EvidenceSourceType.RISK_SCORE.value
            ]
            inc2_graph_evs = [
                row for row in inc2_ev_rows if row[2] == EvidenceSourceType.NEO4J_GRAPH.value
            ]
            assert len(inc2_risk_evs) == 1 and inc2_risk_evs[0][1] == "inc-iso-2"
            assert len(inc2_graph_evs) >= 2 and all(r[1] == "inc-iso-2" for r in inc2_graph_evs)

            inc1_risk_evs = list(
                (
                    await session.scalars(
                        select(EvidenceItemORM.evidence_id).where(
                            EvidenceItemORM.incident_id == "inc-iso-1",
                            EvidenceItemORM.source_type.in_(
                                [
                                    EvidenceSourceType.RISK_SCORE.value,
                                    EvidenceSourceType.NEO4J_GRAPH.value,
                                    EvidenceSourceType.CORRELATION.value,
                                ]
                            ),
                        )
                    )
                ).all()
            )
            assert inc1_risk_evs
            assert inc2_ev_ids.isdisjoint(set(inc1_risk_evs))

            # Neither EN nor ML report for inc-iso-2 cites any inc-iso-1 evidence
            inc2_reports = list(
                (
                    await session.scalars(
                        select(IncidentReportORM).where(
                            IncidentReportORM.incident_id == "inc-iso-2"
                        )
                    )
                ).all()
            )
            assert len(inc2_reports) == 2
            inc1_ev_set = set(inc1_risk_evs)
            for rep in inc2_reports:
                rep_ev_ids = {
                    str(ref.get("evidence_id"))
                    for ref in rep.evidence_refs_json
                    if isinstance(ref, dict) and ref.get("evidence_id") is not None
                }
                assert rep_ev_ids.isdisjoint(inc1_ev_set)
                assert "inc-iso-1" not in rep.full_narrative
                for ev_id in inc1_risk_evs:
                    assert ev_id not in rep.full_narrative

            inc1_detail_before = await inc_repo.get_detail(session, "inc-iso-1")
            assert inc1_detail_before is not None

        # Same-incident re-run remains idempotent and does not import evt-iso-2 or foreign evidence
        rerun_1 = await runner.execute(
            workflow_run_id="run-iso-1-rerun",
            incident_id="inc-iso-1",
            event=ev1_out.event,
            requires_graph_investigation=True,
        )
        assert rerun_1.state.status == "completed"
        assert rerun_1.state.incident is not None
        assert rerun_1.state.incident.event_ids == [ev1_id]

        async with session_factory() as session:
            inc1_count = await session.scalar(
                select(func.count(IncidentORM.incident_id)).where(
                    IncidentORM.incident_id == "inc-iso-1"
                )
            )
            inc1_links_after = list(
                (
                    await session.scalars(
                        select(IncidentEventLinkORM.event_id).where(
                            IncidentEventLinkORM.incident_id == "inc-iso-1"
                        )
                    )
                ).all()
            )
            assert inc1_count == 1
            assert inc1_links_after == [ev1_id]

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()
