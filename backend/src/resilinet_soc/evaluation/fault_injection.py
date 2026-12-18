"""Deterministic offline fault-injection evaluation suite."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select

from resilinet_soc.agents import (
    AgentExecutionContext,
    AgentWorkflowState,
    ConditionalWorkflowOrchestrator,
    DetectionTriageAgent,
    InvestigationAgent,
    ThreatIntelligenceAgent,
    WorkflowExecutionService,
)
from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Neo4jSettings,
    OllamaSettings,
    RiskSettings,
    Settings,
)
from resilinet_soc.core.exceptions import EvidenceIntegrityError, ExternalDependencyError
from resilinet_soc.domain.enums import (
    ClaimVerificationStatus,
    DataOrigin,
    EvidenceSourceType,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import Incident
from resilinet_soc.domain.ocsf import NetworkEndpoint, NetworkTrafficMetrics, SecurityFindingEvent
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence import EvidenceClaimValidator, SqlAlchemyEvidenceMapRepository
from resilinet_soc.evidence.validator import ClaimCandidate
from resilinet_soc.graph import InMemoryNetworkGraphRepository
from resilinet_soc.infrastructure.database import (
    Base,
    IncidentORM,
    IncidentReportORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.knowledge import KnowledgeRagService
from resilinet_soc.knowledge.chunker import KnowledgeChunk
from resilinet_soc.knowledge.store import RetrievedKnowledgeChunk
from resilinet_soc.llm import (
    DeterministicFakeLlmClient,
    EnglishReportLlmDraft,
    MalayalamReportLlmDraft,
    NarrativeClaimDraft,
    OllamaClient,
)
from resilinet_soc.reporting import EvidenceBackedReportingService


class _UnavailableVectorStore:
    async def upsert_chunks(
        self,
        chunks: list[KnowledgeChunk],
        embeddings: list[list[float]],
    ) -> int:
        raise ExternalDependencyError("Simulated ChromaDB service offline.", code="CHROMA_DOWN")

    async def query_cosine(
        self,
        query_embedding: list[float],
        *,
        top_k: int = 5,
        metadata_filter: dict[str, str | int | float | bool] | None = None,
    ) -> list[RetrievedKnowledgeChunk]:
        raise ExternalDependencyError("Simulated ChromaDB service offline.", code="CHROMA_DOWN")


class _FailingGraphRepo(InMemoryNetworkGraphRepository):
    async def get_node(self, node_id: str) -> Any:
        raise ExternalDependencyError("Simulated Neo4j bolt timeout.", code="NEO4J_UNAVAILABLE")


class _FailingWebSocketBus(InMemoryEventBus):
    async def publish(self, **kwargs: Any) -> Any:
        raise RuntimeError("Simulated WebSocket relay outage")


class FaultInjectionSuite:
    """Executes deterministic failure scenarios and checks safety/audit invariants."""

    @staticmethod
    def _sample_event(event_id: str) -> SecurityFindingEvent:
        now = datetime(2026, 12, 4, 6, 30, tzinfo=UTC)
        return SecurityFindingEvent(
            event_id=event_id,
            correlation_id=f"corr-{event_id}",
            data_origin=DataOrigin.SIMULATED.value,
            alert_type="SSH Brute Force",
            severity=SeverityLevel.HIGH.value,
            occurred_at=now,
            ingested_at=now,
            source=NetworkEndpoint(ip="198.51.100.77", port=44001),
            destination=NetworkEndpoint(ip="10.0.1.50", port=22, asset_id="asset-ssh-01"),
            traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", duration_seconds=4.0),
            raw_payload_sha256="c" * 64,
        )

    @staticmethod
    async def _mk_db(work_dir: Path, name: str) -> tuple[Settings, Any, Any]:
        db_file = work_dir / name
        settings = Settings(
            database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
            neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=3),
            agent=AgentSettings(
                min_hypotheses=1,
                max_hypotheses=3,
                max_hallucination_rate=0.05,
                max_regeneration_attempts=1,
            ),
            risk=RiskSettings(),
        )
        engine = create_db_engine(settings)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        return settings, engine, create_session_factory(engine)

    async def run_all(self, work_dir: Path) -> "Any":
        """Execute all deterministic fault-injection scenarios in isolated temp SQLite DBs."""
        from resilinet_soc.evaluation.models import (
            FaultInjectionReport,
            FaultInjectionScenarioResult,
            compute_ratio_metric,
        )

        work_dir.mkdir(parents=True, exist_ok=True)
        scenarios: list[FaultInjectionScenarioResult] = []
        audit_repo = SqlAlchemyAuditRepository()
        evidence_repo = SqlAlchemyEvidenceMapRepository()

        # FI-01: Ollama unavailable (404 / disabled)
        settings, engine, sf = await self._mk_db(work_dir, "fi_01_ollama_unavail.db")
        try:
            ollama_unavail = OllamaClient(
                OllamaSettings(enabled=True),
                max_retries=0,
                transport=httpx.MockTransport(
                    lambda _r: httpx.Response(404, json={"error": "model missing"})
                ),
            )
            evt = self._sample_event("evt-fi-01")
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=ollama_unavail,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await ConditionalWorkflowOrchestrator().run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-01",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-01",
                        event=evt,
                    ),
                    ctx,
                )
                rep_cnt = int(
                    await s.scalar(select(func.count(IncidentReportORM.report_id))) or 0
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-01",
                    fault_injected="Ollama model unavailable (HTTP 404)",
                    passed=state.status == "failed" and rep_cnt == 0 and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}, reports={rep_cnt}",
                )
            )
        finally:
            await engine.dispose()

        # FI-02: Ollama timeout
        settings, engine, sf = await self._mk_db(work_dir, "fi_02_ollama_timeout.db")
        try:
            def _timeout(_r: httpx.Request) -> httpx.Response:
                raise httpx.ReadTimeout("Timed out", request=_r)

            ollama_to = OllamaClient(
                OllamaSettings(enabled=True),
                max_retries=1,
                transport=httpx.MockTransport(_timeout),
            )
            evt = self._sample_event("evt-fi-02")
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=ollama_to,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await ConditionalWorkflowOrchestrator().run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-02",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-02",
                        event=evt,
                    ),
                    ctx,
                )
                rep_cnt = int(
                    await s.scalar(select(func.count(IncidentReportORM.report_id))) or 0
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-02",
                    fault_injected="Ollama request ReadTimeout across retries",
                    passed=state.status == "failed" and rep_cnt == 0 and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}, errors={state.errors}",
                )
            )
        finally:
            await engine.dispose()

        # FI-03: Malformed JSON LLM response
        settings, engine, sf = await self._mk_db(work_dir, "fi_03_malformed_json.db")
        try:
            malformed_llm = OllamaClient(
                OllamaSettings(enabled=True),
                max_retries=0,
                transport=httpx.MockTransport(
                    lambda _r: httpx.Response(200, json={"message": {"content": "{bad json"}})
                ),
            )
            evt = self._sample_event("evt-fi-03")
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=malformed_llm,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await ConditionalWorkflowOrchestrator().run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-03",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-03",
                        event=evt,
                    ),
                    ctx,
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-03",
                    fault_injected="Malformed JSON string from LLM provider",
                    passed=state.status == "failed" and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}",
                )
            )
        finally:
            await engine.dispose()

        # FI-04: Schema validation failure (valid JSON violating TriageLlmOutput schema)
        settings, engine, sf = await self._mk_db(work_dir, "fi_04_schema_fail.db")
        try:
            schema_bad_llm = OllamaClient(
                OllamaSettings(enabled=True),
                max_retries=0,
                transport=httpx.MockTransport(
                    lambda _r: httpx.Response(
                        200,
                        json={
                            "message": {
                                "content": json.dumps({"severity": "high", "hypotheses": []})
                            }
                        },
                    )
                ),
            )
            evt = self._sample_event("evt-fi-04")
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=schema_bad_llm,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await ConditionalWorkflowOrchestrator().run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-04",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-04",
                        event=evt,
                    ),
                    ctx,
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-04",
                    fault_injected="Pydantic schema violation in LLM JSON payload",
                    passed=state.status == "failed" and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}",
                )
            )
        finally:
            await engine.dispose()

        # FI-05: ChromaDB unavailable -> graceful degradation warning, pipeline succeeds
        settings, engine, sf = await self._mk_db(work_dir, "fi_05_chroma_down.db")
        try:
            rag_down = KnowledgeRagService(
                vector_store=_UnavailableVectorStore(),
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            evt = self._sample_event("evt-fi-05")
            orch = ConditionalWorkflowOrchestrator(
                threat_intel_agent=ThreatIntelligenceAgent(rag_service=rag_down)
            )
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=DeterministicFakeLlmClient(settings.ollama),
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await orch.run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-05",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-05",
                        event=evt,
                    ),
                    ctx,
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-05",
                    fault_injected="ChromaDB vector store unavailable",
                    passed=state.status == "completed"
                    and any("RAG contextual retrieval degraded" in w for w in state.warnings)
                    and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}, warnings={len(state.warnings)}",
                )
            )
        finally:
            await engine.dispose()

        # FI-06: Neo4j unavailable during Investigation -> bounded failure + valid audit
        settings, engine, sf = await self._mk_db(work_dir, "fi_06_neo4j_down.db")
        try:
            evt = self._sample_event("evt-fi-06")
            orch = ConditionalWorkflowOrchestrator(
                investigation_agent=InvestigationAgent(graph_repository=_FailingGraphRepo())
            )
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=DeterministicFakeLlmClient(settings.ollama),
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                state = await orch.run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-06",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-06",
                        event=evt,
                        requires_graph_investigation=True,
                    ),
                    ctx,
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-06",
                    fault_injected="Neo4j graph dependency raises ExternalDependencyError",
                    passed=state.status == "failed" and state.english_report is None and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={state.status}, error_count={len(state.errors)}",
                )
            )
        finally:
            await engine.dispose()

        # FI-07: Database transaction failure rolls back cleanly without orphan incident
        settings, engine, sf = await self._mk_db(work_dir, "fi_07_db_rollback.db")
        try:
            evt = self._sample_event("evt-fi-07")
            try:
                async with (
                    audit_repo.serialized_transaction(),
                    transaction_scope(sf) as s,
                ):
                    await DetectionTriageAgent().run(
                        AgentWorkflowState(
                            workflow_run_id="run-fi-07",
                            correlation_id=evt.correlation_id,
                            incident_id="inc-fi-07",
                            event=evt,
                        ),
                        AgentExecutionContext(
                            session=s,
                            settings=settings,
                            llm_client=DeterministicFakeLlmClient(settings.ollama),
                            evidence_repository=evidence_repo,
                            audit_repository=audit_repo,
                        ),
                    )
                    raise RuntimeError("Simulated SQLite/Postgres mid-tx crash")
            except RuntimeError:
                pass
            async with sf() as check_s:
                inc_cnt = int(
                    await check_s.scalar(select(func.count(IncidentORM.incident_id))) or 0
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-07",
                    fault_injected="Database transaction crash mid-execution",
                    passed=inc_cnt == 0 and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"rolled_back_incidents={inc_cnt}",
                )
            )
        finally:
            await engine.dispose()

        # FI-08: WebSocket broadcast failure leaves persistence & audit chain intact
        settings, engine, sf = await self._mk_db(work_dir, "fi_08_ws_down.db")
        try:
            evt = self._sample_event("evt-fi-08")
            runner = WorkflowExecutionService(
                session_factory=sf,
                settings=settings,
                llm_client=DeterministicFakeLlmClient(settings.ollama),
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
                event_bus=_FailingWebSocketBus(),
            )
            out = await runner.execute(
                workflow_run_id="run-fi-08",
                incident_id="inc-fi-08",
                event=evt,
            )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-08",
                    fault_injected="WebSocket event bus raises RuntimeError on broadcast",
                    passed=out.state.status == "completed"
                    and out.reports_outcome is not None
                    and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={out.state.status}",
                )
            )
        finally:
            await engine.dispose()

        # FI-09 & FI-10: Missing evidence ref & invalid contextual-only overclaim blocked
        settings, engine, sf = await self._mk_db(work_dir, "fi_09_10_ev_validation.db")
        try:
            evt = self._sample_event("evt-fi-09")
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                await DetectionTriageAgent().run(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-09",
                        correlation_id=evt.correlation_id,
                        incident_id="inc-fi-09",
                        event=evt,
                    ),
                    AgentExecutionContext(
                        session=s,
                        settings=settings,
                        llm_client=DeterministicFakeLlmClient(settings.ollama),
                        evidence_repository=evidence_repo,
                        audit_repository=audit_repo,
                    ),
                )
                ctx_ev = EvidenceItem(
                    evidence_id="ev-ctx-only-fi10",
                    source_type=EvidenceSourceType.MITRE,
                    source_ref="mitre:T1110",
                    incident_id="inc-fi-09",
                    event_id=evt.event_id,
                    content="Contextual MITRE ATT&CK technique entry.",
                    confidence=0.70,
                    reliability=0.80,
                    provenance="mitre_kb",
                    data_origin=DataOrigin.SIMULATED,
                )
                await evidence_repo.register_evidence(
                    s, ctx_ev, evidence_role="contextual_knowledge"
                )
                validator = EvidenceClaimValidator(evidence_repo)
                missing_out = await validator.validate_claim(
                    s,
                    ClaimCandidate(
                        claim_id="clm-missing-fi09",
                        statement="Attacker exploited [network_flow:does-not-exist].",
                        claims_observed_event_fact=True,
                    ),
                    incident_id="inc-fi-09",
                )
                overclaim_out = await validator.validate_claim(
                    s,
                    ClaimCandidate(
                        claim_id="clm-ctx-overclaim-fi10",
                        statement="SSH brute force observed in host traffic [mitre:T1110].",
                        claims_observed_event_fact=True,
                        claimed_as_contextual_observation=False,
                    ),
                    incident_id="inc-fi-09",
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-09",
                    fault_injected="Nonexistent Evidence Map reference in factual claim",
                    passed=missing_out.claim.status == ClaimVerificationStatus.UNSUPPORTED
                    and "does-not-exist" in missing_out.invalid_refs[0]
                    and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={missing_out.claim.status.value}",
                )
            )
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-10",
                    fault_injected="Contextual knowledge used as proof of observed event",
                    passed=overclaim_out.claim.status == ClaimVerificationStatus.UNSUPPORTED
                    and overclaim_out.downgraded_from_overclaim
                    and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"status={overclaim_out.claim.status.value}",
                )
            )
        finally:
            await engine.dispose()

        # FI-11 & FI-12: EN hallucination limit & ML parity failure blocked before persistence
        settings, engine, sf = await self._mk_db(work_dir, "fi_11_12_report_fail.db")
        try:
            evt = self._sample_event("evt-fi-11")
            inc = Incident(
                incident_id="inc-fi-11",
                title="Report Fault Injection",
                severity=SeverityLevel.HIGH,
                status="open",
                data_origin=DataOrigin.SIMULATED,
                event_ids=[evt.event_id],
                evidence_ids=[],
                created_at=evt.occurred_at,
                updated_at=evt.occurred_at,
            )
            # Custom fake LLM injecting ungrounded claims / dropped ML citation tag
            def _bad_en_handler(role: Any, model_cls: Any, ctx: Any, attempt: int) -> str:
                if model_cls.__name__ == "TriageLlmOutput":
                    return json.dumps(
                        DeterministicFakeLlmClient(settings.ollama)._build_default_payload(
                            role=role, response_model=model_cls, context=ctx
                        )
                    )
                return EnglishReportLlmDraft(
                    title="Hallucinated Report",
                    executive_summary="Unsubstantiated claim [network_flow:fake-999].",
                    technical_narrative="Bad narrative [network_flow:fake-999].",
                    recommendations=["Wait"],
                    claims=[
                        NarrativeClaimDraft(
                            statement="Fabricated assertion [network_flow:fake-999].",
                            claims_observed_event_fact=True,
                        )
                    ],
                ).model_dump_json()

            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                await DetectionTriageAgent().run(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-11",
                        correlation_id=evt.correlation_id,
                        incident_id=inc.incident_id,
                        event=evt,
                    ),
                    AgentExecutionContext(
                        session=s,
                        settings=settings,
                        llm_client=DeterministicFakeLlmClient(settings.ollama),
                        evidence_repository=evidence_repo,
                        audit_repository=audit_repo,
                    ),
                )
                en_fail_llm = DeterministicFakeLlmClient(
                    settings.ollama, custom_handler=_bad_en_handler
                )
                rep_svc_bad_en = EvidenceBackedReportingService(
                    llm_client=en_fail_llm,
                    agent_settings=settings.agent,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                en_rejected = False
                try:
                    await rep_svc_bad_en.generate_bilingual_report(
                        s, incident=inc, event=evt, workflow_run_id="run-fi-11"
                    )
                except EvidenceIntegrityError as exc:
                    en_rejected = exc.code == "REPORT_HALLUCINATION_LIMIT_EXCEEDED"

                # Now ML parity failure handler (valid EN, broken ML dropping citation tags)
                def _bad_ml_handler(role: Any, model_cls: Any, ctx: Any, attempt: int) -> str:
                    if model_cls is MalayalamReportLlmDraft:
                        return MalayalamReportLlmDraft(
                            title="Broken ML",
                            executive_summary="മലയാളം റിപ്പോർട്ട് ടാഗുകളില്ലാതെ.",
                            technical_narrative="മലയാളം വിശകലനം.",
                            recommendations=["Review"],
                            translated_claims=[
                                NarrativeClaimDraft(
                                    statement="മലയാളം പ്രസ്താവന ടാഗില്ലാതെ.",
                                    claims_observed_event_fact=True,
                                )
                            ],
                        ).model_dump_json()
                    return json.dumps(
                        DeterministicFakeLlmClient(settings.ollama)._build_default_payload(
                            role=role, response_model=model_cls, context=ctx
                        )
                    )

                ml_fail_llm = DeterministicFakeLlmClient(
                    settings.ollama, custom_handler=_bad_ml_handler
                )
                rep_svc_bad_ml = EvidenceBackedReportingService(
                    llm_client=ml_fail_llm,
                    agent_settings=settings.agent,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                ml_rejected = False
                try:
                    await rep_svc_bad_ml.generate_bilingual_report(
                        s, incident=inc, event=evt, workflow_run_id="run-fi-12"
                    )
                except EvidenceIntegrityError as exc:
                    ml_rejected = exc.code == "BILINGUAL_PARITY_VIOLATION"

                persisted_reports = int(
                    await s.scalar(select(func.count(IncidentReportORM.report_id))) or 0
                )

            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-11",
                    fault_injected="English report hallucination limit exceeded",
                    passed=en_rejected and persisted_reports == 0 and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"en_rejected={en_rejected}, persisted={persisted_reports}",
                )
            )
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-12",
                    fault_injected=(
                        "Malayalam translation drops required citation/identifier parity"
                    ),
                    passed=ml_rejected and persisted_reports == 0 and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=f"ml_rejected={ml_rejected}, persisted={persisted_reports}",
                )
            )
        finally:
            await engine.dispose()

        # FI-13: Partial workflow failure recovery keeps subsequent runs healthy & audit valid
        settings, engine, sf = await self._mk_db(work_dir, "fi_13_recovery.db")
        try:
            evt_fail = self._sample_event("evt-fi-13-a")
            evt_ok = self._sample_event("evt-fi-13-b")
            bad_llm = DeterministicFakeLlmClient(settings.ollama, max_retries=0)
            bad_llm.queue_timeouts(1)
            orch = ConditionalWorkflowOrchestrator()
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(sf) as s,
            ):
                ctx_fail = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=bad_llm,
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                failed_state = await orch.run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-13-a",
                        correlation_id=evt_fail.correlation_id,
                        incident_id="inc-fi-13-a",
                        event=evt_fail,
                    ),
                    ctx_fail,
                )
                ctx_ok = AgentExecutionContext(
                    session=s,
                    settings=settings,
                    llm_client=DeterministicFakeLlmClient(settings.ollama),
                    evidence_repository=evidence_repo,
                    audit_repository=audit_repo,
                )
                recovered_state = await orch.run_with_recovery(
                    AgentWorkflowState(
                        workflow_run_id="run-fi-13-b",
                        correlation_id=evt_ok.correlation_id,
                        incident_id="inc-fi-13-b",
                        event=evt_ok,
                    ),
                    ctx_ok,
                )
            audit_ok = (await AuditService(sf, audit_repo).verify_integrity()).valid
            scenarios.append(
                FaultInjectionScenarioResult(
                    scenario_id="FI-13",
                    fault_injected="Transient workflow failure followed by healthy recovery run",
                    passed=failed_state.status == "failed"
                    and recovered_state.status == "completed"
                    and audit_ok,
                    audit_integrity_valid=audit_ok,
                    observed_outcome=(
                        f"first={failed_state.status}, recovery={recovered_state.status}"
                    ),
                )
            )
        finally:
            await engine.dispose()

        passed_cnt = sum(1 for sc in scenarios if sc.passed)
        return FaultInjectionReport(
            scenarios_tested=len(scenarios),
            scenarios_passed=passed_cnt,
            pass_rate=compute_ratio_metric(
                passed_cnt, len(scenarios), formula="scenarios_passed / scenarios_tested"
            ),
            scope_disclaimer=(
                "Results apply strictly to the 13 deterministic offline fault-injection scenarios "
                "listed above using test databases and simulated dependency faults. They do NOT "
                "establish production infrastructure availability, reliability SLAs, or uptime."
            ),
            scenarios=scenarios,
        )
