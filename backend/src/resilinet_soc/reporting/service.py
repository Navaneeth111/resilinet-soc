"""Cognitive SOC evidence-backed narrative generation and bilingual EN->ML reporting."""

import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.core.config import AgentSettings
from resilinet_soc.core.exceptions import EvidenceIntegrityError
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    ReportAudience,
    ReportLanguage,
)
from resilinet_soc.domain.incident import Incident, IncidentReport, TimelineEntry
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.domain.risk import BlastRadiusAssessment
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence.repository import (
    SqlAlchemyEvidenceMapRepository,
    StoredEvidenceRecord,
)
from resilinet_soc.evidence.validator import (
    ClaimCandidate,
    EvidenceClaimValidator,
    extract_citation_tags,
)
from resilinet_soc.infrastructure.database import transaction_scope
from resilinet_soc.llm import (
    EnglishReportLlmDraft,
    LlmClientProtocol,
    MalayalamReportLlmDraft,
)
from resilinet_soc.reporting.parity import (
    CitationParityResult,
    collect_report_citation_tags,
    extract_technical_identifiers,
    verify_bilingual_parity,
)

if TYPE_CHECKING:
    from resilinet_soc.reporting.repository import (
        PersistedBilingualReportsOutcome,
        SqlAlchemyIncidentReportRepository,
    )

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class BilingualReportOutcome:
    """Validated English report paired with its citation-parity Malayalam translation."""

    english_report: IncidentReport
    malayalam_report: IncidentReport
    parity: CitationParityResult
    regeneration_attempts: int
    translation_attempts: int


def _deterministic_report_id(prefix: str, payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(encoded).hexdigest()[:16]}"


def _render_english_narrative(
    *,
    title: str,
    executive_summary: str,
    technical_narrative: str,
    timeline: list[TimelineEntry],
    recommendations: list[str],
) -> str:
    timeline_lines = [
        f"- {entry.timestamp.isoformat()} [{entry.actor}] {entry.description}"
        for entry in timeline
    ]
    rec_lines = [f"- {rec}" for rec in recommendations]
    return "\n\n".join(
        [
            f"# {title}",
            f"## Executive Summary\n{executive_summary}",
            f"## Technical Analysis\n{technical_narrative}",
            "## Chronological Timeline\n" + "\n".join(timeline_lines),
            "## Actionable Recommendations (Advisory Only)\n" + "\n".join(rec_lines),
        ]
    )


def _render_malayalam_narrative(
    *,
    title: str,
    executive_summary: str,
    technical_narrative: str,
    timeline: list[TimelineEntry],
    recommendations: list[str],
) -> str:
    timeline_lines = [
        f"- {entry.timestamp.isoformat()} [{entry.actor}] {entry.description}"
        for entry in timeline
    ]
    rec_lines = [f"- {rec}" for rec in recommendations]
    return "\n\n".join(
        [
            f"# {title}",
            f"## എക്സിക്യൂട്ടീവ് സംഗ്രഹം\n{executive_summary}",
            f"## സാങ്കേതിക വിശകലനം\n{technical_narrative}",
            "## സമയക്രമം\n" + "\n".join(timeline_lines),
            "## ശുപാർശകൾ (Advisory Only)\n" + "\n".join(rec_lines),
        ]
    )


class EvidenceBackedReportingService:
    """Generates, validates (Algorithm 1), regenerates, and translates SOC incident reports."""

    def __init__(
        self,
        *,
        llm_client: LlmClientProtocol,
        agent_settings: AgentSettings | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        claim_validator: EvidenceClaimValidator | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        event_bus: InMemoryEventBus | None = None,
    ) -> None:
        self._llm = llm_client
        self._settings = agent_settings or AgentSettings()
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._validator = claim_validator or EvidenceClaimValidator(
            self._evidence_repo,
            max_hallucination_rate=self._settings.max_hallucination_rate,
        )
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._event_bus = event_bus

    async def _load_incident_evidence(
        self,
        session: AsyncSession,
        *,
        incident_id: str,
        event_id: str | None = None,
    ) -> list[StoredEvidenceRecord]:
        by_inc = await self._evidence_repo.list_by_incident(session, incident_id)
        by_evt = await self._evidence_repo.list_by_event(session, event_id) if event_id else []
        merged: dict[str, StoredEvidenceRecord] = {}
        for rec in by_inc:
            merged[rec.item.evidence_id] = rec
        for rec in by_evt:
            # Independent ownership barrier: never import foreign-incident evidence via event_id.
            if rec.item.incident_id in (None, incident_id):
                merged[rec.item.evidence_id] = rec
        return sorted(merged.values(), key=lambda r: (r.item.created_at, r.item.evidence_id))

    @staticmethod
    def _build_timeline(
        *,
        incident: Incident,
        evidence_records: list[StoredEvidenceRecord],
    ) -> list[TimelineEntry]:
        if incident.timeline:
            return sorted(incident.timeline, key=lambda e: e.timestamp)
        entries: list[TimelineEntry] = []
        for rec in evidence_records:
            entries.append(
                TimelineEntry(
                    timestamp=rec.item.created_at,
                    actor=rec.item.provenance,
                    description=f"{rec.item.content} [{rec.item.source_ref}]",
                    evidence_refs=[rec.item.evidence_id, rec.item.source_ref],
                )
            )
        return sorted(entries, key=lambda e: e.timestamp)

    async def _safe_publish_validation_failed(
        self,
        *,
        incident_id: str,
        attempt: int,
        unsupported_claims: int,
        hallucination_rate: float,
        reason: str,
        correlation_id: str | None,
        access_scope: AccessScope | None = None,
    ) -> None:
        if self._event_bus is None:
            return
        try:
            await self._event_bus.publish_report_validation_failed(
                incident_id=incident_id,
                attempt=attempt,
                unsupported_claims=unsupported_claims,
                hallucination_rate=hallucination_rate,
                reason=reason,
                correlation_id=correlation_id,
                access_scope=access_scope,
            )
        except Exception as exc:
            logger.warning(
                "report_validation_failed_ws_delivery_error",
                incident_id=incident_id,
                error_type=type(exc).__name__,
                reason=str(exc),
            )

    async def _safe_publish_report_generated(
        self,
        *,
        incident_id: str,
        report: IncidentReport,
        correlation_id: str | None,
        access_scope: AccessScope | None = None,
    ) -> None:
        if self._event_bus is None:
            return
        try:
            await self._event_bus.publish_report_generated(
                incident_id=incident_id,
                report_id=report.report_id,
                language=report.language.value,
                audience=report.audience.value,
                hallucination_rate=report.validation.hallucination_rate,
                citation_coverage=report.validation.citation_coverage,
                correlation_id=correlation_id,
                access_scope=access_scope,
            )
        except Exception as exc:
            logger.warning(
                "report_generated_ws_delivery_error",
                incident_id=incident_id,
                report_id=report.report_id,
                error_type=type(exc).__name__,
                reason=str(exc),
            )

    async def _generate_and_validate_reports(
        self,
        *,
        load_session: AsyncSession | None,
        session_factory: async_sessionmaker[AsyncSession] | None,
        incident: Incident,
        event: SecurityFindingEvent,
        risk_assessment: BlastRadiusAssessment | None,
        mitre_ids: tuple[str, ...] | list[str],
        cve_ids: tuple[str, ...] | list[str],
        recommendations: tuple[str, ...] | list[str],
        audience: ReportAudience,
        correlation_id: str | None,
        workflow_run_id: str | None,
        defer_ws_notifications: bool,
        access_scope: AccessScope | None = None,
    ) -> tuple[BilingualReportOutcome, list[ClaimCandidate], list[StoredEvidenceRecord]]:
        if load_session is not None:
            records = await self._load_incident_evidence(
                load_session,
                incident_id=incident.incident_id,
                event_id=event.event_id,
            )
        elif session_factory is not None:
            async with session_factory() as read_session:
                records = await self._load_incident_evidence(
                    read_session,
                    incident_id=incident.incident_id,
                    event_id=event.event_id,
                )
        else:
            raise ValueError("Either session or session_factory must be provided.")

        if not records:
            raise EvidenceIntegrityError(
                f"Cannot generate evidence-backed report for incident '{incident.incident_id}': "
                "no persisted EvidenceItems exist.",
                details={"incident_id": incident.incident_id},
            )

        primary_tags = [
            f"[{r.item.source_ref}]" for r in records if r.evidence_role == "observed_fact"
        ]
        secondary_tags = [
            f"[{r.item.source_ref}]"
            for r in records
            if r.evidence_role == "inferred_correlation"
        ]
        contextual_tags = [
            f"[{r.item.source_ref}]"
            for r in records
            if r.evidence_role == "contextual_knowledge"
        ]
        valid_ref_strings = {r.item.source_ref for r in records} | {
            r.item.evidence_id for r in records
        }

        source_ip = str(event.source.ip)
        dest_ip = str(event.destination.ip) if event.destination is not None else ""
        rec_list = list(recommendations) or [
            "Submit advisory containment proposal through deterministic policy and analyst review."
        ]

        en_context: dict[str, Any] = {
            "incident_id": incident.incident_id,
            "incident_title": incident.title,
            "severity": incident.severity.value,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "mitre_ids": list(mitre_ids),
            "cve_ids": list(cve_ids),
            "risk_score": risk_assessment.score if risk_assessment else None,
            "risk_tier": risk_assessment.risk_tier.value if risk_assessment else None,
            "primary_tags": primary_tags,
            "secondary_tags": secondary_tags,
            "contextual_tags": contextual_tags,
            "recommendations": rec_list,
        }
        evidence_listing = "\n".join(
            f"- [{r.item.source_ref}] ({r.evidence_role}, origin={r.item.data_origin.value}): "
            f"{r.item.content}"
            for r in records
        )
        timeline = self._build_timeline(incident=incident, evidence_records=records)

        system_prompt = (
            "You are StoryWeaverAgent for RESILINET-SOC. Generate an evidence-backed JSON "
            "report using ONLY the provided [source:id] citations. Target ~200 words for "
            "executive_summary and ~500 words for technical_narrative. Never invent CVEs, "
            "MITRE IDs, IPs, confidence scores, or execute containment."
        )
        feedback_clause = ""
        en_report: IncidentReport | None = None
        en_draft_claims: list[Any] = []
        en_final_candidates: list[ClaimCandidate] = []
        en_attempts_used = 0

        for attempt in range(1, 2 + self._settings.max_regeneration_attempts):
            en_attempts_used = attempt - 1
            prompt = (
                f"Incident: {incident.incident_id} | Severity: {incident.severity.value}\n"
                f"Primary Refs: {primary_tags}\n"
                f"Secondary Refs: {secondary_tags}\n"
                f"Contextual Refs: {contextual_tags}\n"
                f"Evidence Map:\n{evidence_listing}\n"
                f"{feedback_clause}"
            )
            # Executed outside any open write transaction when session_factory is used.
            llm_res = await self._llm.generate_structured(
                role=AgentRole.REPORTING,
                prompt=prompt,
                system_prompt=system_prompt,
                response_model=EnglishReportLlmDraft,
                context=en_context,
            )
            draft = llm_res.parsed

            candidates = [
                ClaimCandidate(
                    claim_id=f"clm-{incident.incident_id}-a{attempt}-{idx}",
                    statement=c.statement,
                    claims_observed_event_fact=c.claims_observed_event_fact,
                    claimed_as_contextual_observation=c.claimed_as_contextual_observation,
                )
                for idx, c in enumerate(draft.claims, start=1)
            ]
            if load_session is not None:
                batch_out = await self._validator.validate_claims(
                    load_session,
                    candidates,
                    incident_id=incident.incident_id,
                    event_id=event.event_id,
                    persist=False,
                )
            else:
                assert session_factory is not None
                async with session_factory() as val_session:
                    batch_out = await self._validator.validate_claims(
                        val_session,
                        candidates,
                        incident_id=incident.incident_id,
                        event_id=event.event_id,
                        persist=False,
                    )

            prose_tags = extract_citation_tags(
                f"{draft.executive_summary}\n{draft.technical_narrative}"
            )
            invalid_prose_tags = [t for t in prose_tags if t not in valid_ref_strings]

            if not batch_out.summary.requires_regeneration and not invalid_prose_tags:
                if load_session is not None:
                    final_out = await self._validator.validate_claims(
                        load_session,
                        candidates,
                        incident_id=incident.incident_id,
                        event_id=event.event_id,
                        persist=True,
                    )
                else:
                    final_out = batch_out

                full_en_narrative = _render_english_narrative(
                    title=draft.title,
                    executive_summary=draft.executive_summary,
                    technical_narrative=draft.technical_narrative,
                    timeline=timeline,
                    recommendations=draft.recommendations,
                )
                cited_ev_ids = list(
                    dict.fromkeys(
                        cite.evidence_id
                        for item in final_out.claims
                        for cite in item.claim.citations
                    )
                )
                id_payload: dict[str, Any] = {
                    "incident_id": incident.incident_id,
                    "attempt": attempt,
                    "title": draft.title,
                    "narrative": full_en_narrative,
                }
                if workflow_run_id is not None:
                    id_payload["workflow_run_id"] = workflow_run_id
                report_id = _deterministic_report_id("rep-en", id_payload)
                provisional = IncidentReport(
                    report_id=report_id,
                    incident_id=incident.incident_id,
                    language=ReportLanguage.EN,
                    audience=audience,
                    title=draft.title,
                    narrative=full_en_narrative,
                    word_count=len(full_en_narrative.split()),
                    claims=[item.claim for item in final_out.claims],
                    unsupported_claim_count=final_out.summary.unsupported_claims,
                    validation=final_out.summary,
                    executive_summary=draft.executive_summary,
                    technical_narrative=draft.technical_narrative,
                    timeline=timeline,
                    recommendations=draft.recommendations,
                    cited_evidence_ids=cited_ev_ids,
                    regeneration_attempts=en_attempts_used,
                )
                all_tags = list(collect_report_citation_tags(provisional))
                preserved = sorted(
                    extract_technical_identifiers(full_en_narrative)
                    | {incident.incident_id, incident.severity.value}
                )
                en_draft_claims = list(draft.claims)
                en_final_candidates = candidates
                en_report = provisional.model_copy(
                    update={
                        "citation_tags": all_tags,
                        "preserved_identifiers": preserved,
                    }
                )
                break

            unsupported_desc = [
                f"'{item.claim.statement}' ({item.validation_reason})"
                for item in batch_out.claims
                if item.claim.status.value == "unsupported"
            ]
            reason = (
                f"Hallucination rate {batch_out.summary.hallucination_rate:.2f} exceeded "
                f"threshold {self._settings.max_hallucination_rate:.2f}; "
                f"invalid prose refs={invalid_prose_tags}"
            )
            if not defer_ws_notifications:
                await self._safe_publish_validation_failed(
                    incident_id=incident.incident_id,
                    attempt=attempt,
                    unsupported_claims=batch_out.summary.unsupported_claims
                    + len(invalid_prose_tags),
                    hallucination_rate=batch_out.summary.hallucination_rate,
                    reason=reason,
                    correlation_id=correlation_id,
                )
            feedback_clause = (
                f"\n[REGENERATION FEEDBACK] Fix unsupported claims: {unsupported_desc}; "
                f"invalid tags: {invalid_prose_tags}. Use ONLY allowed refs: "
                f"{sorted(valid_ref_strings)}."
            )

        if en_report is None:
            raise EvidenceIntegrityError(
                f"English report for '{incident.incident_id}' exceeded hallucination threshold "
                f"after {self._settings.max_regeneration_attempts} regeneration attempt(s).",
                code="REPORT_HALLUCINATION_LIMIT_EXCEEDED",
                details={"incident_id": incident.incident_id},
            )

        if not defer_ws_notifications:
            await self._safe_publish_report_generated(
                incident_id=incident.incident_id,
                report=en_report,
                correlation_id=correlation_id,
                access_scope=access_scope,
            )

        report_mitre_ids = [m for m in mitre_ids if m in en_report.preserved_identifiers]
        report_cve_ids = [c for c in cve_ids if c in en_report.preserved_identifiers]
        expected_ids = tuple(
            dict.fromkeys(
                [
                    incident.incident_id,
                    incident.severity.value,
                    source_ip,
                    *([dest_ip] if dest_ip else []),
                    *report_mitre_ids,
                    *report_cve_ids,
                ]
            )
        )
        ml_context: dict[str, Any] = {
            "incident_id": incident.incident_id,
            "english_title": en_report.title,
            "severity": incident.severity.value,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "mitre_ids": report_mitre_ids,
            "cve_ids": report_cve_ids,
            "citation_tags": en_report.citation_tags,
            "recommendations": en_report.recommendations,
            "english_claims": [
                {
                    "statement": c.statement,
                    "claims_observed_event_fact": (
                        en_draft_claims[idx].claims_observed_event_fact
                        if idx < len(en_draft_claims)
                        else True
                    ),
                    "claimed_as_contextual_observation": (
                        en_draft_claims[idx].claimed_as_contextual_observation
                        if idx < len(en_draft_claims)
                        else False
                    ),
                }
                for idx, c in enumerate(en_report.claims)
            ],
        }

        ml_system_prompt = (
            "Translate the validated English SOC incident report into Malayalam faithfully. "
            "Preserve EVERY [source:id] citation tag, IP address, CVE ID, MITRE ID, severity "
            "token, and claim count verbatim. Do NOT introduce any new security claims."
        )
        ml_feedback = ""
        last_ml_failure = ""
        ml_report: IncidentReport | None = None
        parity_res: CitationParityResult | None = None
        ml_attempts = 0

        for ml_attempt in range(1, 2 + self._settings.max_regeneration_attempts):
            ml_attempts = ml_attempt
            ml_prompt = (
                f"Title: {en_report.title}\n"
                f"Executive Summary:\n{en_report.executive_summary}\n"
                f"Technical Narrative:\n{en_report.technical_narrative}\n"
                f"Preserved Tags: {en_report.citation_tags}\n"
                f"Preserved Technical Tokens: {list(expected_ids)}\n"
                f"English Claims:\n"
                + "\n".join(f"{i}. {c.statement}" for i, c in enumerate(en_report.claims, start=1))
                + ml_feedback
            )
            ml_llm_res = await self._llm.generate_structured(
                role=AgentRole.REPORTING,
                prompt=ml_prompt,
                system_prompt=ml_system_prompt,
                response_model=MalayalamReportLlmDraft,
                context=ml_context,
            )
            ml_draft = ml_llm_res.parsed

            ml_candidates = [
                ClaimCandidate(
                    claim_id=f"clm-ml-{incident.incident_id}-a{ml_attempt}-{idx}",
                    statement=c.statement,
                    claims_observed_event_fact=c.claims_observed_event_fact,
                    claimed_as_contextual_observation=c.claimed_as_contextual_observation,
                )
                for idx, c in enumerate(ml_draft.translated_claims, start=1)
            ]
            if load_session is not None:
                ml_val_out = await self._validator.validate_claims(
                    load_session,
                    ml_candidates,
                    incident_id=incident.incident_id,
                    event_id=event.event_id,
                    persist=False,
                )
            else:
                assert session_factory is not None
                async with session_factory() as ml_val_session:
                    ml_val_out = await self._validator.validate_claims(
                        ml_val_session,
                        ml_candidates,
                        incident_id=incident.incident_id,
                        event_id=event.event_id,
                        persist=False,
                    )

            ml_full_narrative = _render_malayalam_narrative(
                title=ml_draft.title,
                executive_summary=ml_draft.executive_summary,
                technical_narrative=ml_draft.technical_narrative,
                timeline=timeline,
                recommendations=ml_draft.recommendations,
            )
            ml_id_payload: dict[str, Any] = {
                "incident_id": incident.incident_id,
                "source_english_report_id": en_report.report_id,
                "attempt": ml_attempt,
                "narrative": ml_full_narrative,
            }
            if workflow_run_id is not None:
                ml_id_payload["workflow_run_id"] = workflow_run_id
            ml_report_id = _deterministic_report_id("rep-ml", ml_id_payload)
            candidate_ml_report = IncidentReport(
                report_id=ml_report_id,
                incident_id=incident.incident_id,
                language=ReportLanguage.ML,
                audience=audience,
                title=ml_draft.title,
                narrative=ml_full_narrative,
                word_count=len(ml_full_narrative.split()),
                claims=[item.claim for item in ml_val_out.claims],
                unsupported_claim_count=ml_val_out.summary.unsupported_claims,
                validation=ml_val_out.summary,
                executive_summary=ml_draft.executive_summary,
                technical_narrative=ml_draft.technical_narrative,
                timeline=timeline,
                recommendations=ml_draft.recommendations,
                cited_evidence_ids=list(
                    dict.fromkeys(
                        cite.evidence_id
                        for item in ml_val_out.claims
                        for cite in item.claim.citations
                    )
                ),
                source_english_report_id=en_report.report_id,
                regeneration_attempts=ml_attempt - 1,
            )

            parity = verify_bilingual_parity(
                en_report,
                candidate_ml_report,
                expected_identifiers=expected_ids,
            )
            if parity.valid and not ml_val_out.summary.requires_regeneration:
                parity_res = parity
                ml_report = candidate_ml_report.model_copy(
                    update={
                        "citation_tags": list(parity.malayalam_citation_tags),
                        "preserved_identifiers": list(expected_ids),
                    }
                )
                break

            parity_reason = "; ".join(parity.reasons) or "Malayalam validation failed."
            last_ml_failure = (
                f"{parity_reason} (ml_unsupported={ml_val_out.summary.unsupported_claims})"
            )
            if not defer_ws_notifications:
                await self._safe_publish_validation_failed(
                    incident_id=incident.incident_id,
                    attempt=ml_attempt,
                    unsupported_claims=ml_val_out.summary.unsupported_claims,
                    hallucination_rate=ml_val_out.summary.hallucination_rate,
                    reason=parity_reason,
                    correlation_id=correlation_id,
                    access_scope=access_scope,
                )
            ml_feedback = f"\n[TRANSLATION PARITY FEEDBACK] {parity_reason}"

        if ml_report is None or parity_res is None:
            raise EvidenceIntegrityError(
                f"Malayalam translation failed citation/identifier parity after "
                f"{ml_attempts} attempt(s): {last_ml_failure}",
                code="BILINGUAL_PARITY_VIOLATION",
                details={
                    "incident_id": incident.incident_id,
                    "reason": last_ml_failure,
                },
            )

        if not defer_ws_notifications:
            await self._safe_publish_report_generated(
                incident_id=incident.incident_id,
                report=ml_report,
                correlation_id=correlation_id,
                access_scope=access_scope,
            )

        return (
            BilingualReportOutcome(
                english_report=en_report,
                malayalam_report=ml_report,
                parity=parity_res,
                regeneration_attempts=en_attempts_used,
                translation_attempts=ml_attempts,
            ),
            en_final_candidates,
            records,
        )

    async def generate_bilingual_report(
        self,
        session: AsyncSession,
        *,
        incident: Incident,
        event: SecurityFindingEvent,
        risk_assessment: BlastRadiusAssessment | None = None,
        mitre_ids: tuple[str, ...] | list[str] = (),
        cve_ids: tuple[str, ...] | list[str] = (),
        recommendations: tuple[str, ...] | list[str] = (),
        audience: ReportAudience = ReportAudience.TECHNICAL,
        correlation_id: str | None = None,
        workflow_run_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> BilingualReportOutcome:
        """Generate & validate English report, regenerate if hallucinated, then translate to ML."""
        outcome, _, records = await self._generate_and_validate_reports(
            load_session=session,
            session_factory=None,
            incident=incident,
            event=event,
            risk_assessment=risk_assessment,
            mitre_ids=mitre_ids,
            cve_ids=cve_ids,
            recommendations=recommendations,
            audience=audience,
            correlation_id=correlation_id,
            workflow_run_id=workflow_run_id,
            defer_ws_notifications=False,
            access_scope=access_scope,
        )
        all_cited_ev_ids = tuple(
            dict.fromkeys(
                [*outcome.english_report.cited_evidence_ids, *(r.item.evidence_id for r in records)]
            )
        )
        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.REPORT_GENERATED,
                actor="reporting_agent",
                incident_id=incident.incident_id,
                entity_type="bilingual_incident_report",
                entity_id=outcome.english_report.report_id,
                correlation_id=correlation_id,
                summary=(
                    f"Generated validated EN ({outcome.english_report.report_id}) and "
                    f"citation-parity ML ({outcome.malayalam_report.report_id}) reports for "
                    f"incident '{incident.incident_id}'."
                ),
                details={
                    "english_report_id": outcome.english_report.report_id,
                    "malayalam_report_id": outcome.malayalam_report.report_id,
                    "hallucination_rate": outcome.english_report.validation.hallucination_rate,
                    "citation_coverage": outcome.english_report.validation.citation_coverage,
                    "regeneration_attempts": outcome.regeneration_attempts,
                    "translation_attempts": outcome.translation_attempts,
                    "parity_valid": outcome.parity.valid,
                },
                evidence_refs=all_cited_ev_ids,
            ),
        )
        return outcome

    async def generate_and_persist_bilingual_report(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        report_repository: "SqlAlchemyIncidentReportRepository",
        incident: Incident,
        event: SecurityFindingEvent,
        risk_assessment: BlastRadiusAssessment | None = None,
        mitre_ids: tuple[str, ...] | list[str] = (),
        cve_ids: tuple[str, ...] | list[str] = (),
        recommendations: tuple[str, ...] | list[str] = (),
        audience: ReportAudience = ReportAudience.TECHNICAL,
        correlation_id: str | None = None,
        workflow_run_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> tuple[BilingualReportOutcome, "PersistedBilingualReportsOutcome"]:
        """Generate EN/ML off-transaction, atomically persist, and emit best-effort WS."""
        outcome, en_candidates, records = await self._generate_and_validate_reports(
            load_session=None,
            session_factory=session_factory,
            incident=incident,
            event=event,
            risk_assessment=risk_assessment,
            mitre_ids=mitre_ids,
            cve_ids=cve_ids,
            recommendations=recommendations,
            audience=audience,
            correlation_id=correlation_id,
            workflow_run_id=workflow_run_id,
            defer_ws_notifications=True,
            access_scope=access_scope,
        )
        all_cited_ev_ids = tuple(
            dict.fromkeys(
                [*outcome.english_report.cited_evidence_ids, *(r.item.evidence_id for r in records)]
            )
        )
        async with (
            self._audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as write_session,
        ):
            await self._validator.validate_claims(
                write_session,
                en_candidates,
                incident_id=incident.incident_id,
                event_id=event.event_id,
                persist=True,
            )
            await self._audit_repo.append_in_session(
                write_session,
                AuditAppendInput(
                    event_type=AuditEventType.REPORT_GENERATED,
                    actor="reporting_agent",
                    incident_id=incident.incident_id,
                    entity_type="bilingual_incident_report",
                    entity_id=outcome.english_report.report_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"Generated validated EN ({outcome.english_report.report_id}) and "
                        f"citation-parity ML ({outcome.malayalam_report.report_id}) reports for "
                        f"incident '{incident.incident_id}'."
                    ),
                    details={
                        "english_report_id": outcome.english_report.report_id,
                        "malayalam_report_id": outcome.malayalam_report.report_id,
                        "hallucination_rate": outcome.english_report.validation.hallucination_rate,
                        "citation_coverage": outcome.english_report.validation.citation_coverage,
                        "regeneration_attempts": outcome.regeneration_attempts,
                        "translation_attempts": outcome.translation_attempts,
                        "parity_valid": outcome.parity.valid,
                    },
                    evidence_refs=all_cited_ev_ids,
                ),
            )

        persisted = await report_repository.persist_validated_bilingual_pair_atomic(
            session_factory,
            english_report=outcome.english_report,
            malayalam_report=outcome.malayalam_report,
            workflow_run_id=workflow_run_id,
            parity=outcome.parity,
            audit_repository=self._audit_repo,
            correlation_id=correlation_id,
        )

        # Best-effort WebSocket notifications after commit; never affect persisted state.
        await self._safe_publish_report_generated(
            incident_id=incident.incident_id,
            report=outcome.english_report,
            correlation_id=correlation_id,
            access_scope=access_scope,
        )
        await self._safe_publish_report_generated(
            incident_id=incident.incident_id,
            report=outcome.malayalam_report,
            correlation_id=correlation_id,
            access_scope=access_scope,
        )
        return outcome, persisted
