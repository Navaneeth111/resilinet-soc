"""Agent 3: Threat Intelligence Agent reusing Milestone 3 Enrichment and ChromaDB RAG."""

from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.audit.repository import AuditAppendInput
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    DataOrigin,
    EvidenceSourceType,
    SeverityLevel,
)
from resilinet_soc.domain.incident import EnrichmentResult
from resilinet_soc.enrichment import ModularEnrichmentService
from resilinet_soc.knowledge import KnowledgeRagService
from resilinet_soc.llm import ThreatIntelSynthesisLlmOutput


class ThreatIntelligenceAgent:
    """Enriches incidents via Milestone 3 MITRE/Sigma/CVE & RAG and decides graph routing."""

    role = AgentRole.THREAT_INTELLIGENCE

    def __init__(
        self,
        *,
        enrichment_service: ModularEnrichmentService | None = None,
        rag_service: KnowledgeRagService | None = None,
    ) -> None:
        self._enrichment_service = enrichment_service
        self._rag_service = rag_service

    async def run(
        self,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        event = state.event
        enrichment_svc = self._enrichment_service or ModularEnrichmentService(
            evidence_repository=ctx.evidence_repository,
            audit_repository=ctx.audit_repository,
        )
        enrichment_out = await enrichment_svc.enrich_event(
            ctx.session,
            event,
            incident_id=state.incident_id,
        )

        # Register epistemic role per EvidenceItem created by ModularEnrichmentService
        for eid in enrichment_out.registered_evidence_ids:
            rec = await ctx.evidence_repository.get_by_id(ctx.session, eid)
            role = rec.evidence_role if rec is not None else "inferred_correlation"
            state.append_evidence(eid, role=role)

        # Query RAG if KnowledgeRagService configured (recover gracefully on dependency error)
        rag_ev_ids: list[str] = []
        warnings = list(state.warnings)
        if self._rag_service is not None:
            query_text = (
                f"{event.alert_type} "
                f"{event.traffic.service if event.traffic and event.traffic.service else ''} "
                f"{' '.join(m.technique_id for m in enrichment_out.mitre_techniques)}"
            ).strip()
            try:
                rag_out = await self._rag_service.retrieve_and_register_evidence(
                    ctx.session,
                    query_text,
                    event_id=event.event_id,
                    incident_id=state.incident_id,
                    data_origin=DataOrigin(event.data_origin),
                    correlation_id=state.correlation_id,
                )
                rag_ev_ids.extend(rag_out.evidence_ids)
                for eid in rag_out.evidence_ids:
                    state.append_evidence(eid, role="contextual_knowledge")
            except ExternalDependencyError as exc:
                warnings.append(
                    f"RAG contextual retrieval degraded cleanly ({exc.code}): {exc.message}"
                )

        # Heuristic uncalibrated signal summary (not calibrated probability)
        mitre_bonus = min(40.0, 20.0 * len(enrichment_out.mitre_techniques))
        sigma_bonus = min(35.0, 25.0 * len(enrichment_out.sigma_matches))
        cve_bonus = min(15.0, 7.5 * len(enrichment_out.cve_context))
        sev_base = {
            SeverityLevel.INFO: 5.0,
            SeverityLevel.LOW: 15.0,
            SeverityLevel.MEDIUM: 30.0,
            SeverityLevel.HIGH: 45.0,
            SeverityLevel.CRITICAL: 55.0,
        }.get(
            state.triage_result.severity
            if state.triage_result is not None
            else SeverityLevel(event.severity),
            20.0,
        )
        prelim_score = min(100.0, round(sev_base + mitre_bonus + sigma_bonus + cve_bonus, 2))

        enrichment_result = EnrichmentResult(
            incident_id=state.incident_id,
            mitre_techniques=list(enrichment_out.mitre_techniques),
            sigma_matches=list(enrichment_out.sigma_matches),
            cve_context=list(enrichment_out.cve_context),
            rag_evidence_ids=rag_ev_ids,
            preliminary_risk_score=prelim_score,
        )

        # Determine whether network/graph context exploration is required
        has_network_target = bool(
            (
                event.destination is not None
                and (event.destination.asset_id or str(event.destination.ip))
            )
            or event.source.asset_id
        )
        if state.force_skip_graph_investigation:
            needs_graph = False
        else:
            llm_ctx = {
                "incident_id": state.incident_id,
                "has_network_target": has_network_target,
                "evidence_refs": list(state.evidence_ids),
            }
            mitre_list = [m.technique_id for m in enrichment_out.mitre_techniques]
            sigma_list = [s.rule_id for s in enrichment_out.sigma_matches]
            synth = await ctx.llm_client.generate_structured(
                role=self.role,
                prompt=(
                    f"Assess whether incident {state.incident_id} requires network dependency "
                    f"graph traversal. MITRE={mitre_list}, Sigma={sigma_list}, "
                    f"CVE_count={len(enrichment_out.cve_context)}, "
                    f"has_network_target={has_network_target}."
                ),
                system_prompt=(
                    "You are ThreatIntelligenceAgent in RESILINET-SOC. Treat CVEs and RAG as "
                    "contextual intelligence only, never as observed event proof."
                ),
                response_model=ThreatIntelSynthesisLlmOutput,
                context=llm_ctx,
            )
            needs_graph = bool(has_network_target and synth.parsed.requires_graph_investigation)

        updated_incident = state.incident
        if updated_incident is not None:
            updated_incident = updated_incident.model_copy(
                update={
                    "mitre_techniques": list(enrichment_out.mitre_techniques),
                    "evidence_ids": list(state.evidence_ids),
                }
            )

        await ctx.audit_repository.append_in_session(
            ctx.session,
            AuditAppendInput(
                event_type=AuditEventType.AGENT_EXECUTED,
                actor="threat_intelligence_agent",
                incident_id=state.incident_id,
                entity_type="enrichment_result",
                entity_id=state.incident_id,
                correlation_id=state.correlation_id,
                summary=(
                    f"Completed modular enrichment for '{state.incident_id}': "
                    f"MITRE={len(enrichment_out.mitre_techniques)}, "
                    f"Sigma={len(enrichment_out.sigma_matches)}, "
                    f"CVE={len(enrichment_out.cve_context)}, RAG={len(rag_ev_ids)}, "
                    f"requires_graph={needs_graph}."
                ),
                details={
                    "mitre_count": len(enrichment_out.mitre_techniques),
                    "sigma_count": len(enrichment_out.sigma_matches),
                    "cve_count": len(enrichment_out.cve_context),
                    "rag_count": len(rag_ev_ids),
                    "requires_graph_investigation": needs_graph,
                },
                evidence_refs=tuple(
                    dict.fromkeys(
                        [
                            *enrichment_out.registered_evidence_ids,
                            *rag_ev_ids,
                            *(
                                [EvidenceSourceType.NETWORK_FLOW.value]
                                if not state.observed_fact_evidence_ids
                                else state.observed_fact_evidence_ids
                            ),
                        ]
                    )
                ),
            ),
        )

        return state.model_copy(
            update={
                "enrichment_result": enrichment_result,
                "incident": updated_incident,
                "requires_graph_investigation": needs_graph,
                "warnings": warnings,
                "executed_agents": [*state.executed_agents, self.role],
            }
        )
