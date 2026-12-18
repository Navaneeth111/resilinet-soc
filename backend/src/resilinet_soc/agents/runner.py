"""Milestone 6A off-transaction workflow runner with atomic incident & report persistence."""

from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.agents.correlation import CorrelationAgent
from resilinet_soc.agents.investigation import InvestigationAgent
from resilinet_soc.agents.state import (
    AgentExecutionContext,
    AgentWorkflowState,
    extract_asset_node_ids,
    sync_incident_from_state,
)
from resilinet_soc.agents.threat_intel import ThreatIntelligenceAgent
from resilinet_soc.agents.triage import DetectionTriageAgent
from resilinet_soc.agents.workflow import (
    route_after_enrichment,
    route_after_triage,
    run_benign_summary_node,
    run_risk_assessment_node,
)
from resilinet_soc.audit.repository import AccessScope, SqlAlchemyAuditRepository
from resilinet_soc.containment.policy import ContainmentPolicyEvaluator
from resilinet_soc.core.config import Settings
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import AgentRole, LangGraphRouteDecision, ReportAudience
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph.repository import NetworkGraphRepositoryProtocol
from resilinet_soc.graph.service import GraphAttackPathOutcome, GraphDependencyOutcome
from resilinet_soc.incidents import (
    IncidentPersistenceOutcome,
    IncidentPersistenceService,
    SqlAlchemyIncidentRepository,
)
from resilinet_soc.infrastructure.database import transaction_scope
from resilinet_soc.knowledge import KnowledgeRagService
from resilinet_soc.llm import LlmClientProtocol
from resilinet_soc.reporting import (
    EvidenceBackedReportingService,
    PersistedBilingualReportsOutcome,
    SqlAlchemyIncidentReportRepository,
)
from resilinet_soc.risk import BlastRadiusService

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class PersistedWorkflowOutcome:
    """Complete workflow result combining shared state and persisted incident/report outcomes."""

    state: AgentWorkflowState
    incident_outcome: IncidentPersistenceOutcome | None = None
    reports_outcome: PersistedBilingualReportsOutcome | None = None


class WorkflowExecutionService:
    """Orchestrates conditional SOC workflow without holding DB tx open during reporting LLM/ML."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        llm_client: LlmClientProtocol,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        incident_service: IncidentPersistenceService | None = None,
        report_repository: SqlAlchemyIncidentReportRepository | None = None,
        rag_service: KnowledgeRagService | None = None,
        graph_repository: NetworkGraphRepositoryProtocol | None = None,
        risk_service: BlastRadiusService | None = None,
        policy_evaluator: ContainmentPolicyEvaluator | None = None,
        event_bus: InMemoryEventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._llm = llm_client
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._event_bus = event_bus
        self._incident_service = incident_service or IncidentPersistenceService(
            repository=SqlAlchemyIncidentRepository(),
            audit_repository=self._audit_repo,
            event_bus=event_bus,
        )
        self._report_repo = report_repository or SqlAlchemyIncidentReportRepository()
        self._triage = DetectionTriageAgent()
        self._correlation = CorrelationAgent()
        self._threat_intel = ThreatIntelligenceAgent(rag_service=rag_service)
        self._investigation = InvestigationAgent(graph_repository=graph_repository)
        self._risk_service = risk_service
        self._policy_evaluator = policy_evaluator

    @staticmethod
    async def _safe_ws(coro: Awaitable[Any], *, label: str) -> None:
        try:
            await coro
        except Exception as exc:
            logger.warning(
                "workflow_runner_websocket_failed",
                ws_event=label,
                error_type=type(exc).__name__,
                reason=str(exc),
            )

    async def execute(
        self,
        *,
        workflow_run_id: str,
        incident_id: str,
        event: SecurityFindingEvent,
        correlation_id: str | None = None,
        access_scope: AccessScope = "soc_analyst",
        audience: ReportAudience = ReportAudience.TECHNICAL,
        triage_requires_correlation: bool = False,
        requires_graph_investigation: bool = False,
        force_skip_graph_investigation: bool = False,
        dependency_outcome: GraphDependencyOutcome | None = None,
        attack_path_outcome: GraphAttackPathOutcome | None = None,
    ) -> PersistedWorkflowOutcome:
        """Execute conditional pipeline with short DB commits and post-commit WS notifications."""
        corr_id = correlation_id or event.correlation_id
        state = AgentWorkflowState(
            workflow_run_id=workflow_run_id,
            correlation_id=corr_id,
            incident_id=incident_id,
            event=event,
            triage_requires_correlation=triage_requires_correlation,
            requires_graph_investigation=requires_graph_investigation,
            force_skip_graph_investigation=force_skip_graph_investigation,
        )
        if self._event_bus is not None:
            await self._safe_ws(
                self._event_bus.publish_event_received(
                    event_id=event.event_id,
                    alert_type=event.alert_type,
                    severity=str(event.severity),
                    data_origin=str(event.data_origin),
                    incident_id=incident_id,
                    correlation_id=corr_id,
                    access_scope=access_scope,
                ),
                label="event_received",
            )

        initial_incident_outcome: IncidentPersistenceOutcome | None = None
        # Phase 1: Triage -> Conditional Correlation -> Threat Intel -> Investigation -> Risk
        async with (
            self._audit_repo.serialized_transaction(),
            transaction_scope(self._session_factory) as session,
        ):
            ctx = AgentExecutionContext(
                session=session,
                settings=self._settings,
                llm_client=self._llm,
                evidence_repository=self._evidence_repo,
                audit_repository=self._audit_repo,
                event_bus=None,  # Defer WS events until post-commit where persistence completes.
                dependency_outcome=dependency_outcome,
                attack_path_outcome=attack_path_outcome,
            )
            state = await self._triage.run(state, ctx)
            triage_route = route_after_triage(state, self._settings.agent)
            state = state.model_copy(
                update={"route_history": [*state.route_history, triage_route]}
            )
            if triage_route == LangGraphRouteDecision.CLOSE_BENIGN:
                state = await run_benign_summary_node(state, ctx)
                benign_closed = True
            else:
                benign_closed = False
                state = await self._correlation.run(state, ctx)
                state = state.model_copy(
                    update={
                        "route_history": [
                            *state.route_history,
                            LangGraphRouteDecision.ENRICH,
                        ]
                    }
                )
                state = await self._threat_intel.run(state, ctx)
                enrich_route = route_after_enrichment(state)
                state = state.model_copy(
                    update={"route_history": [*state.route_history, enrich_route]}
                )
                if enrich_route == LangGraphRouteDecision.INVESTIGATE_GRAPH:
                    state = await self._investigation.run(state, ctx)
                    state = state.model_copy(
                        update={
                            "route_history": [
                                *state.route_history,
                                LangGraphRouteDecision.ASSESS_RISK,
                            ]
                        }
                    )
                state = await run_risk_assessment_node(
                    state,
                    ctx,
                    risk_service=self._risk_service,
                    policy_evaluator=self._policy_evaluator,
                    investigation_agent=self._investigation,
                )
                state = state.model_copy(
                    update={
                        "route_history": [
                            *state.route_history,
                            LangGraphRouteDecision.REPORT,
                        ]
                    }
                )
                assert state.incident is not None
                ctx_assets = extract_asset_node_ids(
                    dependency_outcome.result if dependency_outcome is not None else None
                )
                synced = sync_incident_from_state(state, extra_asset_ids=ctx_assets)
                state = state.model_copy(update={"incident": synced})
                initial_incident_outcome = await self._incident_service.persist_incident(
                    session,
                    incident=synced,
                    correlation_id=corr_id,
                    workflow_run_id=workflow_run_id,
                    workflow_status="running",
                    access_scope=access_scope,
                    warnings=state.warnings,
                    actor="workflow_runner",
                )

        if benign_closed:
            if self._event_bus is not None:
                await self._safe_ws(
                    self._event_bus.publish_agent_completed(
                        role=AgentRole.DETECTION_TRIAGE,
                        status="completed_benign",
                        route=LangGraphRouteDecision.CLOSE_BENIGN,
                        incident_id=state.incident_id,
                        evidence_ids=state.evidence_ids,
                        correlation_id=corr_id,
                        access_scope=access_scope,
                    ),
                    label="agent_completed:benign",
                )
            return PersistedWorkflowOutcome(state=state)

        assert state.incident is not None
        assert initial_incident_outcome is not None
        await self._incident_service.notify_incident_persisted(
            initial_incident_outcome, correlation_id=corr_id
        )

        # Phase 2: Reporting outside DB transactions during LLM inference & ML translation
        enrichment = state.enrichment_result
        mitre_ids = (
            [m.technique_id for m in enrichment.mitre_techniques]
            if enrichment is not None
            else []
        )
        cve_ids = (
            [c.cve_id for c in enrichment.cve_context]
            if enrichment is not None
            else []
        )
        recs: list[str] = []
        if state.advisory_recommendation is not None:
            recs.append(
                f"[Advisory Only] {state.advisory_recommendation.suggested_action_type.value} "
                f"on '{state.advisory_recommendation.target_asset_id}': "
                f"{state.advisory_recommendation.rationale}"
            )
        elif state.triage_result is not None and state.triage_result.recommended_actions:
            recs.extend(state.triage_result.recommended_actions)

        reporting_svc = EvidenceBackedReportingService(
            llm_client=self._llm,
            agent_settings=self._settings.agent,
            evidence_repository=self._evidence_repo,
            audit_repository=self._audit_repo,
            event_bus=self._event_bus,
        )
        report_outcome, persisted_reports = (
            await reporting_svc.generate_and_persist_bilingual_report(
                self._session_factory,
                report_repository=self._report_repo,
                incident=state.incident,
                event=state.event,
                risk_assessment=state.risk_assessment,
                mitre_ids=mitre_ids,
                cve_ids=cve_ids,
                recommendations=recs,
                audience=audience,
                correlation_id=corr_id,
                workflow_run_id=workflow_run_id,
                access_scope=access_scope,
            )
        )

        completed_state = state.model_copy(
            update={
                "english_report": report_outcome.english_report,
                "malayalam_report": report_outcome.malayalam_report,
                "status": "completed",
                "executed_agents": [*state.executed_agents, AgentRole.REPORTING],
            }
        )

        # Phase 3: Short final commit updating workflow_status="completed" + history transition
        final_synced = sync_incident_from_state(completed_state, extra_asset_ids=ctx_assets)
        completed_state = completed_state.model_copy(update={"incident": final_synced})
        async with (
            self._audit_repo.serialized_transaction(),
            transaction_scope(self._session_factory) as final_session,
        ):
            final_incident_outcome = await self._incident_service.persist_incident(
                final_session,
                incident=final_synced,
                correlation_id=corr_id,
                workflow_run_id=workflow_run_id,
                workflow_status="completed",
                access_scope=access_scope,
                warnings=completed_state.warnings,
                actor="workflow_runner",
            )

        await self._incident_service.notify_incident_persisted(
            final_incident_outcome, correlation_id=corr_id
        )
        if self._event_bus is not None:
            await self._safe_ws(
                self._event_bus.publish_agent_completed(
                    role=AgentRole.REPORTING,
                    status=completed_state.status,
                    route=None,
                    incident_id=completed_state.incident_id,
                    evidence_ids=completed_state.evidence_ids,
                    correlation_id=corr_id,
                    access_scope=access_scope,
                ),
                label="agent_completed:reporting",
            )

        return PersistedWorkflowOutcome(
            state=completed_state,
            incident_outcome=final_incident_outcome,
            reports_outcome=persisted_reports,
        )
