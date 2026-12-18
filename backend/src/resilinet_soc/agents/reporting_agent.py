"""Agent 5: Reporting Agent delegating to Cognitive SOC EN->ML ReportingService."""

from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.domain.enums import AgentRole, ReportAudience
from resilinet_soc.reporting import EvidenceBackedReportingService


class ReportingAgent:
    """Produces verified English and citation-parity Malayalam incident narratives."""

    role = AgentRole.REPORTING

    def __init__(
        self,
        *,
        reporting_service: EvidenceBackedReportingService | None = None,
    ) -> None:
        self._reporting_service = reporting_service

    async def run(
        self,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        if state.incident is None:
            raise ValueError("ReportingAgent requires state.incident to be populated.")

        svc = self._reporting_service or EvidenceBackedReportingService(
            llm_client=ctx.llm_client,
            agent_settings=ctx.settings.agent,
            evidence_repository=ctx.evidence_repository,
            audit_repository=ctx.audit_repository,
            event_bus=ctx.event_bus,
        )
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

        outcome = await svc.generate_bilingual_report(
            ctx.session,
            incident=state.incident,
            event=state.event,
            risk_assessment=state.risk_assessment,
            mitre_ids=mitre_ids,
            cve_ids=cve_ids,
            recommendations=recs,
            audience=ReportAudience.TECHNICAL,
            correlation_id=state.correlation_id,
            workflow_run_id=state.workflow_run_id,
        )

        return state.model_copy(
            update={
                "english_report": outcome.english_report,
                "malayalam_report": outcome.malayalam_report,
                "status": "completed",
                "executed_agents": [*state.executed_agents, self.role],
            }
        )
