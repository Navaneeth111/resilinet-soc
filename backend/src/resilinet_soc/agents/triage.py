"""Agent 1: Detection and Triage Agent using Evidence Map and Ollama/Fake LLM."""

import hashlib
import json

from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.audit.repository import AuditAppendInput
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    DataOrigin,
    EvidenceSourceType,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import TriageHypothesis, TriageResult
from resilinet_soc.evidence.hook import build_network_event_evidence_item
from resilinet_soc.infrastructure.database import (
    SecurityEventORM,
    SqlAlchemyEventSourceRepository,
    SqlAlchemySecurityEventRepository,
)
from resilinet_soc.llm import TriageLlmOutput


def _stable_triage_ev_id(event_id: str) -> str:
    digest = hashlib.sha256(f"triage:{event_id}".encode()).hexdigest()[:16]
    return f"ev-tri-{digest}"


class DetectionTriageAgent:
    """Evaluates OCSF event severity and generates evidence-filtered hypotheses."""

    role = AgentRole.DETECTION_TRIAGE

    async def run(
        self,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        event = state.event

        # Ensure SecurityEventORM exists before EvidenceItem FK registration when invoked directly
        existing_event = await ctx.session.get(SecurityEventORM, event.event_id)
        if existing_event is None:
            origin_val = DataOrigin(event.data_origin).value
            source_repo = SqlAlchemyEventSourceRepository(ctx.session)
            event_repo = SqlAlchemySecurityEventRepository(ctx.session)
            bootstrap_source_id = f"workflow-direct:{origin_val}"
            await source_repo.get_or_create(
                source_id=bootstrap_source_id,
                name=f"Workflow Direct Input ({origin_val})",
                origin_type=origin_val,
                adapter_name="workflow_direct_input",
            )
            raw_row = await event_repo.save_raw_payload(
                source_id=bootstrap_source_id,
                source_record_id=event.event_id,
                payload_sha256=event.raw_payload_sha256,
                raw_format="json",
                raw_payload=event.model_dump(mode="json"),
                raw_text=None,
                received_at=event.ingested_at,
            )
            await event_repo.persist_normalized_event(
                event=event,
                source_id=bootstrap_source_id,
                source_record_id=event.event_id,
                raw_payload_id=raw_row.id,
            )

        # Retrieve existing network_flow evidence or register safely if absent
        existing_records = await ctx.evidence_repository.list_by_event(
            ctx.session, event.event_id
        )
        nf_record = next(
            (r for r in existing_records if r.item.source_type == EvidenceSourceType.NETWORK_FLOW),
            None,
        )
        if nf_record is None:
            nf_item = build_network_event_evidence_item(event, incident_id=None)
            nf_record, _ = await ctx.evidence_repository.register_evidence(
                ctx.session,
                nf_item,
                evidence_role="observed_fact",
                metadata={"event_id": event.event_id, "source": "workflow_triage_bootstrap"},
            )

        state.append_evidence(nf_record.item.evidence_id, role=nf_record.evidence_role)
        for rec in existing_records:
            if rec.item.incident_id in (None, state.incident_id):
                state.append_evidence(rec.item.evidence_id, role=rec.evidence_role)

        # Call Ollama or deterministic fake adapter with strict schema validation
        llm_context = {
            "event_id": event.event_id,
            "incident_id": state.incident_id,
            "event_severity": event.severity,
            "alert_type": event.alert_type,
            "source_ip": str(event.source.ip),
            "dest_ip": str(event.destination.ip) if event.destination is not None else "",
            "network_evidence_ref": nf_record.item.source_ref,
        }
        prompt = (
            f"Analyze security event {event.event_id}: alert_type='{event.alert_type}', "
            f"severity='{event.severity}', src={event.source.ip}:{event.source.port}, "
            f"dst={event.destination.ip if event.destination else 'none'}. "
            f"Cite evidence [{nf_record.item.source_ref}]. Generate between "
            f"{ctx.settings.agent.min_hypotheses} and {ctx.settings.agent.max_hypotheses} "
            "testable hypotheses."
        )
        system_prompt = (
            "You are DetectionTriageAgent in RESILINET-SOC. Respond strictly in JSON matching "
            "TriageLlmOutput. Never invent evidence IDs; only cite provided evidence references."
        )
        llm_res = await ctx.llm_client.generate_structured(
            role=self.role,
            prompt=prompt,
            system_prompt=system_prompt,
            response_model=TriageLlmOutput,
            context=llm_context,
        )
        draft = llm_res.parsed

        # Validate cited refs against persisted Evidence Map (never accept hallucinated refs)
        min_support = ctx.settings.agent.hypothesis_min_support
        validated_hypotheses: list[TriageHypothesis] = []
        valid_ev_refs: list[str] = [nf_record.item.evidence_id]

        for ref in draft.evidence_refs:
            resolved = await ctx.evidence_repository.resolve_reference(ctx.session, ref)
            if resolved is not None and resolved.item.evidence_id not in valid_ev_refs:
                valid_ev_refs.append(resolved.item.evidence_id)

        for idx, hyp in enumerate(draft.hypotheses[: ctx.settings.agent.max_hypotheses], start=1):
            hyp_refs: list[str] = []
            for ref in hyp.evidence_refs:
                resolved = await ctx.evidence_repository.resolve_reference(ctx.session, ref)
                if resolved is not None:
                    hyp_refs.append(resolved.item.evidence_id)
            accepted = hyp.support_score >= min_support and len(hyp_refs) > 0
            validated_hypotheses.append(
                TriageHypothesis(
                    hypothesis_id=hyp.hypothesis_id or f"hyp-{event.event_id}-{idx}",
                    statement=hyp.statement,
                    confidence=hyp.confidence,
                    support_score=hyp.support_score,
                    evidence_refs=hyp_refs,
                    accepted=accepted,
                )
            )

        triage_result = TriageResult(
            event_id=event.event_id,
            severity=draft.severity,
            hypotheses=validated_hypotheses,
            recommended_actions=draft.recommended_actions,
            evidence_refs=valid_ev_refs,
            confidence=draft.confidence,
            model_name=llm_res.model_name,
        )

        # Register immutable TRIAGE EvidenceItem preserving observed_fact network provenance
        triage_ev_id = _stable_triage_ev_id(event.event_id)
        triage_content = (
            f"Detection triage classified '{event.event_id}' as {draft.severity.value} "
            f"(confidence={draft.confidence:.2f}, hypotheses_accepted="
            f"{sum(1 for h in validated_hypotheses if h.accepted)}/{len(validated_hypotheses)}): "
            f"{draft.summary}"
        )
        triage_item = EvidenceItem(
            evidence_id=triage_ev_id,
            source_type=EvidenceSourceType.TRIAGE,
            source_ref=f"triage:{event.event_id}",
            event_id=event.event_id,
            incident_id=state.incident_id,
            content=triage_content,
            content_sha256=hashlib.sha256(
                json.dumps(triage_result.model_dump(mode="json"), sort_keys=True).encode("utf-8")
            ).hexdigest(),
            confidence=draft.confidence,
            reliability=1.0,
            provenance=f"agent:detection_triage:{llm_res.model_name}",
            data_origin=DataOrigin(event.data_origin),
        )
        stored_tri, created = await ctx.evidence_repository.register_evidence(
            ctx.session,
            triage_item,
            evidence_role="inferred_correlation",
            metadata={
                "model_name": llm_res.model_name,
                "severity": draft.severity.value,
                "requires_correlation": draft.requires_correlation,
                "source_evidence_ids": valid_ev_refs,
            },
        )
        state.append_evidence(stored_tri.item.evidence_id, role="inferred_correlation")

        if created:
            await ctx.audit_repository.append_in_session(
                ctx.session,
                AuditAppendInput(
                    event_type=AuditEventType.AGENT_EXECUTED,
                    actor="detection_triage_agent",
                    incident_id=state.incident_id,
                    entity_type="triage_result",
                    entity_id=event.event_id,
                    correlation_id=state.correlation_id,
                    summary=triage_content,
                    details={
                        "model_name": llm_res.model_name,
                        "severity": draft.severity.value,
                        "accepted_hypotheses": sum(1 for h in validated_hypotheses if h.accepted),
                    },
                    evidence_refs=(stored_tri.item.evidence_id, *valid_ev_refs),
                ),
            )

        requires_corr = draft.requires_correlation or draft.severity in (
            SeverityLevel.MEDIUM,
            SeverityLevel.HIGH,
            SeverityLevel.CRITICAL,
        )
        return state.model_copy(
            update={
                "triage_result": triage_result,
                "triage_requires_correlation": requires_corr,
                "executed_agents": [*state.executed_agents, self.role],
            }
        )
