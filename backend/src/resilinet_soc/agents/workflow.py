"""Conditional LangGraph multi-agent orchestration with native + offline fallback runtime."""

import importlib
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from resilinet_soc.agents.correlation import CorrelationAgent
from resilinet_soc.agents.investigation import InvestigationAgent
from resilinet_soc.agents.reporting_agent import ReportingAgent
from resilinet_soc.agents.state import (
    AgentExecutionContext,
    AgentWorkflowState,
    extract_asset_node_ids,
    sync_incident_from_state,
)
from resilinet_soc.agents.threat_intel import ThreatIntelligenceAgent
from resilinet_soc.agents.triage import DetectionTriageAgent
from resilinet_soc.audit.repository import AuditAppendInput
from resilinet_soc.containment.policy import ContainmentPolicyEvaluator
from resilinet_soc.core.config import AgentSettings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    ContainmentActionType,
    DataOrigin,
    LangGraphRouteDecision,
    SeverityLevel,
)
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput
from resilinet_soc.risk import BlastRadiusService

if TYPE_CHECKING:
    from resilinet_soc.incidents.service import IncidentPersistenceService
    from resilinet_soc.reporting.repository import SqlAlchemyIncidentReportRepository

logger = get_logger(__name__)

NodeFn = Callable[[AgentWorkflowState, AgentExecutionContext], Awaitable[AgentWorkflowState]]


def route_after_triage(
    state: AgentWorkflowState,
    agent_settings: AgentSettings | None = None,
) -> LangGraphRouteDecision:
    """Conditional edge router: benign/low-signal events take lightweight audit path."""
    settings = agent_settings or AgentSettings()
    triage = state.triage_result
    if triage is None:
        return LangGraphRouteDecision.CLOSE_BENIGN

    accepted_hypotheses = [
        h
        for h in triage.hypotheses
        if h.accepted and h.support_score >= settings.hypothesis_min_support
    ]
    if triage.severity == SeverityLevel.INFO:
        return LangGraphRouteDecision.CLOSE_BENIGN
    if (
        triage.severity == SeverityLevel.LOW
        and not accepted_hypotheses
        and not state.triage_requires_correlation
    ):
        return LangGraphRouteDecision.CLOSE_BENIGN
    return LangGraphRouteDecision.CORRELATE


def route_after_enrichment(state: AgentWorkflowState) -> LangGraphRouteDecision:
    """Conditional edge router: run InvestigationAgent only when graph context is required."""
    if state.requires_graph_investigation and not state.force_skip_graph_investigation:
        return LangGraphRouteDecision.INVESTIGATE_GRAPH
    return LangGraphRouteDecision.ASSESS_RISK


async def run_benign_summary_node(
    state: AgentWorkflowState,
    ctx: AgentExecutionContext,
) -> AgentWorkflowState:
    """Lightweight closure & audit for benign/low-signal alerts (skips downstream agents)."""
    summary = (
        f"Closed benign/low-signal event '{state.event.event_id}' "
        f"(alert='{state.event.alert_type}', route=close_benign); "
        "skipped heavy enrichment, graph traversal, and narrative translation."
    )
    await ctx.audit_repository.append_in_session(
        ctx.session,
        AuditAppendInput(
            event_type=AuditEventType.AGENT_EXECUTED,
            actor="benign_closure_router",
            incident_id=state.incident_id,
            entity_type="security_event",
            entity_id=state.event.event_id,
            correlation_id=state.correlation_id,
            summary=summary,
            details={"route": LangGraphRouteDecision.CLOSE_BENIGN.value},
            evidence_refs=tuple(state.evidence_ids),
        ),
    )
    return state.model_copy(
        update={
            "benign_summary": summary,
            "status": "completed_benign",
        }
    )


async def run_risk_assessment_node(
    state: AgentWorkflowState,
    ctx: AgentExecutionContext,
    *,
    risk_service: BlastRadiusService | None = None,
    policy_evaluator: ContainmentPolicyEvaluator | None = None,
    investigation_agent: InvestigationAgent | None = None,
) -> AgentWorkflowState:
    """Reuse Milestone 4B BlastRadiusService and read-only Milestone 5A PolicyEvaluator."""
    risk_svc = risk_service or BlastRadiusService(
        settings=ctx.settings.risk,
        evidence_repository=ctx.evidence_repository,
        audit_repository=ctx.audit_repository,
    )
    event = state.event
    target_id = (
        (event.destination.asset_id or str(event.destination.ip))
        if event.destination is not None
        else (event.source.asset_id or str(event.source.ip))
    )

    if ctx.dependency_outcome is not None or ctx.attack_path_outcome is not None:
        start_id = (
            ctx.dependency_outcome.result.start_node_id
            if ctx.dependency_outcome is not None
            else (
                ctx.attack_path_outcome.result.start_node_id
                if ctx.attack_path_outcome is not None
                else target_id
            )
        )
        start_node = (
            await investigation_agent.graph_repository.get_node(start_id)
            if investigation_agent is not None
            else None
        )
        all_edges = (
            await investigation_agent.graph_repository.list_edges()
            if investigation_agent is not None
            else []
        )
        known_graph_ids = {
            start_id,
            *(
                h.node.node_id
                for h in (
                    ctx.dependency_outcome.result.reachable_nodes
                    if ctx.dependency_outcome is not None
                    else ()
                )
            ),
            *(e.source_node_id for e in all_edges),
            *(e.target_node_id for e in all_edges),
        }
        total_assets = max(1, len(known_graph_ids))
        if start_node is None and (
            ctx.dependency_outcome is None
            or not ctx.dependency_outcome.result.reachable_nodes
        ):
            # Explicitly handle empty graph without falling back to silent zero risk
            risk_out = await risk_svc.assess_from_input(
                ctx.session,
                BlastRadiusInput(
                    incident_id=state.incident_id,
                    target_asset_id=start_id,
                    affected_assets=[
                        AssetImpactNode(
                            asset_id=start_id,
                            asset_importance=0.50,
                            service_criticality=0.50,
                            hop_distance=0,
                        )
                    ],
                    reachable_dependency_count=0,
                    total_graph_assets=total_assets,
                    operational_impact_factor=0.50,
                    severity_confidence_multiplier=(
                        state.triage_result.confidence if state.triage_result else 0.8
                    ),
                ),
                event_id=event.event_id,
                source_graph_evidence_ids=tuple(state.graph_evidence_ids),
                missing_data_warnings=(
                    "No graph AssetNodes discovered for target; applied conservative 0.50 "
                    "baseline.",
                ),
                data_origin=DataOrigin(event.data_origin),
                correlation_id=state.correlation_id,
            )
        else:
            risk_out = await risk_svc.assess_from_graph_outcomes(
                ctx.session,
                incident_id=state.incident_id,
                target_asset_id=start_id,
                dependency_outcome=ctx.dependency_outcome,
                attack_path_outcome=ctx.attack_path_outcome,
                start_node=start_node,
                total_graph_assets=total_assets,
                operational_impact_factor=0.60,
                severity_confidence_multiplier=(
                    max(0.5, state.triage_result.confidence) if state.triage_result else 0.85
                ),
                event_id=event.event_id,
                data_origin=DataOrigin(event.data_origin),
                correlation_id=state.correlation_id,
            )
    else:
        # Host-local/non-graph path: derive conservative deterministic assessment from event tier
        sev_map = {
            SeverityLevel.INFO: 0.10,
            SeverityLevel.LOW: 0.25,
            SeverityLevel.MEDIUM: 0.50,
            SeverityLevel.HIGH: 0.75,
            SeverityLevel.CRITICAL: 0.90,
        }
        sev = (
            state.triage_result.severity
            if state.triage_result is not None
            else SeverityLevel(event.severity)
        )
        base_factor = sev_map.get(sev, 0.50)
        risk_out = await risk_svc.assess_from_input(
            ctx.session,
            BlastRadiusInput(
                incident_id=state.incident_id,
                target_asset_id=target_id,
                affected_assets=[
                    AssetImpactNode(
                        asset_id=target_id,
                        asset_importance=base_factor,
                        service_criticality=base_factor,
                        hop_distance=0,
                    )
                ],
                reachable_dependency_count=0,
                total_graph_assets=1,
                operational_impact_factor=base_factor,
                severity_confidence_multiplier=max(
                    0.5, state.triage_result.confidence if state.triage_result else 0.80
                ),
            ),
            event_id=event.event_id,
            source_graph_evidence_ids=tuple(state.graph_evidence_ids),
            data_origin=DataOrigin(event.data_origin),
            correlation_id=state.correlation_id,
        )

    state.append_evidence(risk_out.evidence_id, role="inferred_correlation")

    # Read-only policy evaluation if advisory exists (NEVER executes containment)
    evaluator = policy_evaluator or ContainmentPolicyEvaluator(
        safety_settings=ctx.settings.safety,
        risk_settings=ctx.settings.risk,
    )
    policy_dec = evaluator.evaluate(
        risk_out.assessment,
        state.advisory_recommendation,
        action_type=(
            state.advisory_recommendation.suggested_action_type
            if state.advisory_recommendation is not None
            else ContainmentActionType.NOOP_OBSERVE
        ),
        target_asset_id=target_id,
    )

    if ctx.event_bus is not None:
        await ctx.event_bus.publish_risk_assessed(
            incident_id=state.incident_id,
            assessment_id=risk_out.assessment.assessment_id,
            score=risk_out.assessment.score,
            risk_tier=risk_out.assessment.risk_tier.value,
            evidence_id=risk_out.evidence_id,
            correlation_id=state.correlation_id,
        )

    return state.model_copy(
        update={
            "risk_assessment": risk_out.assessment,
            "policy_decision": policy_dec,
        }
    )


def build_native_langgraph(
    *,
    detection_triage: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    benign_summary: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    correlation: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    threat_intelligence: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    investigation: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    risk_assessment: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    reporting: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    triage_router: Callable[[dict[str, Any]], str],
    enrichment_router: Callable[[dict[str, Any]], str],
) -> Any:
    """Compile conditional workflow onto native `langgraph.graph.StateGraph` when installed."""
    try:
        lg_module = importlib.import_module("langgraph.graph")
    except ImportError as exc:
        raise ExternalDependencyError(
            "langgraph is not installed in the current environment; install optional extra "
            "'resilinet-soc[ai]' or use offline ConditionalWorkflowOrchestrator execution.",
            details={"package": "langgraph"},
        ) from exc

    state_graph_cls = lg_module.StateGraph
    end_marker = lg_module.END

    graph = state_graph_cls(dict)
    graph.add_node("detection_triage", detection_triage)
    graph.add_node("benign_summary", benign_summary)
    graph.add_node("correlation", correlation)
    graph.add_node("threat_intelligence", threat_intelligence)
    graph.add_node("investigation", investigation)
    graph.add_node("risk_assessment", risk_assessment)
    graph.add_node("reporting", reporting)

    graph.set_entry_point("detection_triage")
    graph.add_conditional_edges(
        "detection_triage",
        triage_router,
        {
            LangGraphRouteDecision.CLOSE_BENIGN.value: "benign_summary",
            LangGraphRouteDecision.CORRELATE.value: "correlation",
        },
    )
    graph.add_edge("benign_summary", end_marker)
    graph.add_edge("correlation", "threat_intelligence")
    graph.add_conditional_edges(
        "threat_intelligence",
        enrichment_router,
        {
            LangGraphRouteDecision.INVESTIGATE_GRAPH.value: "investigation",
            LangGraphRouteDecision.ASSESS_RISK.value: "risk_assessment",
        },
    )
    graph.add_edge("investigation", "risk_assessment")
    graph.add_edge("risk_assessment", "reporting")
    graph.add_edge("reporting", end_marker)
    return graph.compile()


class ConditionalWorkflowOrchestrator:
    """Executes the conditional multi-agent SOC pipeline via LangGraph or offline runner."""

    def __init__(
        self,
        *,
        triage_agent: DetectionTriageAgent | None = None,
        correlation_agent: CorrelationAgent | None = None,
        threat_intel_agent: ThreatIntelligenceAgent | None = None,
        investigation_agent: InvestigationAgent | None = None,
        reporting_agent: ReportingAgent | None = None,
        risk_service: BlastRadiusService | None = None,
        policy_evaluator: ContainmentPolicyEvaluator | None = None,
        incident_service: "IncidentPersistenceService | None" = None,
        report_repository: "SqlAlchemyIncidentReportRepository | None" = None,
    ) -> None:
        self._triage = triage_agent or DetectionTriageAgent()
        self._correlation = correlation_agent or CorrelationAgent()
        self._threat_intel = threat_intel_agent or ThreatIntelligenceAgent()
        self._investigation = investigation_agent or InvestigationAgent()
        self._reporting = reporting_agent or ReportingAgent()
        self._risk_service = risk_service
        self._policy_evaluator = policy_evaluator
        self._incident_service = incident_service
        self._report_repository = report_repository

    @staticmethod
    async def _safe_publish(coro: Awaitable[Any], *, label: str) -> None:
        try:
            await coro
        except Exception as exc:
            logger.warning(
                "workflow_websocket_delivery_failed",
                ws_event=label,
                error_type=type(exc).__name__,
                reason=str(exc),
            )

    async def _run_agent_with_events(
        self,
        role: AgentRole,
        fn: NodeFn,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_agent_started(
                    role=role,
                    incident_id=state.incident_id,
                    event_id=state.event.event_id,
                    correlation_id=state.correlation_id,
                ),
                label=f"agent_started:{role.value}",
            )
        next_state = await fn(state, ctx)
        return next_state

    async def run(
        self,
        initial_state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        """Execute conditional StateGraph workflow and publish WebSocket lifecycle events."""
        state = initial_state
        event = state.event
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_event_received(
                    event_id=event.event_id,
                    alert_type=event.alert_type,
                    severity=str(event.severity),
                    data_origin=str(event.data_origin),
                    correlation_id=state.correlation_id,
                ),
                label="event_received",
            )

        # Stage 1: Detection / Triage
        state = await self._run_agent_with_events(
            AgentRole.DETECTION_TRIAGE, self._triage.run, state, ctx
        )
        triage_route = route_after_triage(state, ctx.settings.agent)
        state = state.model_copy(
            update={"route_history": [*state.route_history, triage_route]}
        )
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_agent_completed(
                    role=AgentRole.DETECTION_TRIAGE,
                    status="completed",
                    route=triage_route,
                    incident_id=state.incident_id,
                    evidence_ids=state.evidence_ids,
                    correlation_id=state.correlation_id,
                ),
                label="agent_completed:detection_triage",
            )

        if triage_route == LangGraphRouteDecision.CLOSE_BENIGN:
            return await run_benign_summary_node(state, ctx)

        # Stage 2: Correlation
        state = await self._run_agent_with_events(
            AgentRole.CORRELATION, self._correlation.run, state, ctx
        )
        state = state.model_copy(
            update={
                "route_history": [*state.route_history, LangGraphRouteDecision.ENRICH]
            }
        )
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_agent_completed(
                    role=AgentRole.CORRELATION,
                    status="completed",
                    route=LangGraphRouteDecision.ENRICH,
                    incident_id=state.incident_id,
                    evidence_ids=state.evidence_ids,
                    correlation_id=state.correlation_id,
                ),
                label="agent_completed:correlation",
            )

        # Stage 3: Threat Intelligence Enrichment
        state = await self._run_agent_with_events(
            AgentRole.THREAT_INTELLIGENCE, self._threat_intel.run, state, ctx
        )
        enrich_route = route_after_enrichment(state)
        state = state.model_copy(
            update={"route_history": [*state.route_history, enrich_route]}
        )
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_agent_completed(
                    role=AgentRole.THREAT_INTELLIGENCE,
                    status="completed",
                    route=enrich_route,
                    incident_id=state.incident_id,
                    evidence_ids=state.evidence_ids,
                    correlation_id=state.correlation_id,
                ),
                label="agent_completed:threat_intelligence",
            )

        # Stage 4 (Conditional): Investigation Agent
        if enrich_route == LangGraphRouteDecision.INVESTIGATE_GRAPH:
            state = await self._run_agent_with_events(
                AgentRole.INVESTIGATION, self._investigation.run, state, ctx
            )
            state = state.model_copy(
                update={
                    "route_history": [
                        *state.route_history,
                        LangGraphRouteDecision.ASSESS_RISK,
                    ]
                }
            )
            if ctx.event_bus is not None:
                await self._safe_publish(
                    ctx.event_bus.publish_agent_completed(
                        role=AgentRole.INVESTIGATION,
                        status="completed",
                        route=LangGraphRouteDecision.ASSESS_RISK,
                        incident_id=state.incident_id,
                        evidence_ids=state.graph_evidence_ids,
                        correlation_id=state.correlation_id,
                    ),
                    label="agent_completed:investigation",
                )

        # Stage 5: Deterministic Mathematical Blast-Radius Risk Assessment
        state = await run_risk_assessment_node(
            state,
            ctx,
            risk_service=self._risk_service,
            policy_evaluator=self._policy_evaluator,
            investigation_agent=self._investigation,
        )
        state = state.model_copy(
            update={
                "route_history": [*state.route_history, LangGraphRouteDecision.REPORT]
            }
        )

        # Stage 6: Cognitive SOC Evidence-Backed Bilingual Reporting
        state = await self._run_agent_with_events(
            AgentRole.REPORTING, self._reporting.run, state, ctx
        )
        if ctx.event_bus is not None:
            await self._safe_publish(
                ctx.event_bus.publish_agent_completed(
                    role=AgentRole.REPORTING,
                    status=state.status,
                    route=None,
                    incident_id=state.incident_id,
                    evidence_ids=state.evidence_ids,
                    correlation_id=state.correlation_id,
                ),
                label="agent_completed:reporting",
            )

        if self._incident_service is not None and state.incident is not None:
            ctx_assets = extract_asset_node_ids(
                ctx.dependency_outcome.result if ctx.dependency_outcome is not None else None
            )
            synced_incident = sync_incident_from_state(state, extra_asset_ids=ctx_assets)
            state = state.model_copy(update={"incident": synced_incident})
            inc_outcome = await self._incident_service.persist_incident(
                ctx.session,
                incident=synced_incident,
                correlation_id=state.correlation_id,
                workflow_run_id=state.workflow_run_id,
                workflow_status=state.status,
                warnings=state.warnings,
                actor="workflow_orchestrator",
            )
            await self._incident_service.notify_incident_persisted(
                inc_outcome, correlation_id=state.correlation_id
            )

        if (
            self._report_repository is not None
            and state.english_report is not None
            and state.malayalam_report is not None
        ):
            await self._report_repository.persist_validated_bilingual_pair_in_session(
                ctx.session,
                english_report=state.english_report,
                malayalam_report=state.malayalam_report,
                workflow_run_id=state.workflow_run_id,
            )

        return state

    async def run_with_recovery(
        self,
        initial_state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        """Execute workflow capturing fatal errors into preserved failed state & audit."""
        try:
            return await self.run(initial_state, ctx)
        except Exception as exc:
            error_entry = f"{type(exc).__name__}: {exc}"
            return initial_state.model_copy(
                update={
                    "status": "failed",
                    "errors": [*initial_state.errors, error_entry],
                }
            )
