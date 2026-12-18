"""Evidence Map grounding, citation-tier, and provenance-separation evaluator."""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.domain.enums import CitationTier, ClaimVerificationStatus
from resilinet_soc.evaluation.models import EvidenceEvaluationReport, compute_ratio_metric
from resilinet_soc.evidence.validator import ClaimBatchValidationOutcome
from resilinet_soc.infrastructure.database.models import (
    EvidenceClaimLinkORM,
    EvidenceClaimORM,
    EvidenceItemORM,
)


class EvidenceEvaluator:
    """Computes Evidence Map grounding, fabricated-ref, and provenance metrics from DB truth."""

    async def evaluate_from_db(
        self,
        session: AsyncSession,
        *,
        incident_ids: list[str] | None = None,
        extra_validation_batches: Sequence[ClaimBatchValidationOutcome] = (),
    ) -> EvidenceEvaluationReport:
        """Measure claim linkage, coverage, fabricated refs, and epistemic provenance."""
        all_ev_rows = (await session.scalars(select(EvidenceItemORM))).all()
        all_ev_map = {row.evidence_id: row for row in all_ev_rows}
        valid_ev_ids = set(all_ev_map.keys())

        clm_stmt = select(EvidenceClaimORM)
        lnk_stmt = select(EvidenceClaimLinkORM)
        if incident_ids:
            clm_stmt = clm_stmt.where(EvidenceClaimORM.incident_id.in_(incident_ids))

        claim_rows = (await session.scalars(clm_stmt)).all()
        claim_id_set = {c.claim_id for c in claim_rows}
        link_rows = [
            lnk
            for lnk in (await session.scalars(lnk_stmt)).all()
            if (not incident_ids or lnk.claim_id in claim_id_set)
        ]

        cited_ev_ids = {lnk.evidence_id for lnk in link_rows}
        if incident_ids:
            inc_id_set = set(incident_ids)
            ev_rows = [
                row
                for row in all_ev_rows
                if row.incident_id in inc_id_set or row.evidence_id in cited_ev_ids
            ]
        else:
            ev_rows = list(all_ev_rows)

        provenance_counts = {
            "observed_fact": 0,
            "inferred_correlation": 0,
            "contextual_knowledge": 0,
        }
        for row in ev_rows:
            role = row.evidence_role
            if role in provenance_counts:
                provenance_counts[role] += 1
            else:
                provenance_counts[role] = provenance_counts.get(role, 0) + 1

        total_ev = len(ev_rows)
        prov_props = {
            role: compute_ratio_metric(
                cnt, total_ev, formula=f"evidence[{role}] / total_evidence_items"
            )
            for role, cnt in provenance_counts.items()
        }

        tier_counts = {
            CitationTier.PRIMARY.value: 0,
            CitationTier.SECONDARY.value: 0,
            CitationTier.CONTEXTUAL_OBSERVATION.value: 0,
        }
        fabricated_links = 0
        valid_links = 0
        links_by_claim: dict[str, list[EvidenceClaimLinkORM]] = {}
        for lnk in link_rows:
            links_by_claim.setdefault(lnk.claim_id, []).append(lnk)
            if lnk.evidence_id not in valid_ev_ids:
                fabricated_links += 1
            else:
                valid_links += 1
            if lnk.tier in tier_counts:
                tier_counts[lnk.tier] += 1

        # Include any rejected/fabricated refs surfaced cleanly during in-session validation batches
        batch_invalid_refs = 0
        for batch in extra_validation_batches:
            for item in batch.claims:
                batch_invalid_refs += len(item.invalid_refs)

        total_citations = valid_links + fabricated_links + batch_invalid_refs
        fabricated_total = fabricated_links + batch_invalid_refs

        total_claims = len(claim_rows)
        supported_claims = sum(
            1
            for c in claim_rows
            if c.verification_status == ClaimVerificationStatus.SUPPORTED.value
        )
        contextual_claims = sum(
            1
            for c in claim_rows
            if c.verification_status == ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED.value
        )
        unsupported_claims = sum(
            1
            for c in claim_rows
            if c.verification_status == ClaimVerificationStatus.UNSUPPORTED.value
        )

        # Verify epistemic boundary: contextual-only evidence must not be promoted to factual proof
        ev_role_by_id = {ev_id: row.evidence_role for ev_id, row in all_ev_map.items()}
        violations = 0
        for claim in claim_rows:
            if claim.verification_status != ClaimVerificationStatus.SUPPORTED.value:
                continue
            linked = links_by_claim.get(claim.claim_id, [])
            roles = {ev_role_by_id.get(lnk.evidence_id, "unknown") for lnk in linked}
            if roles and roles == {"contextual_knowledge"}:
                violations += 1

        linkage_rate = compute_ratio_metric(
            supported_claims,
            total_claims,
            formula="supported_claims / total_claims",
        )
        citation_coverage = compute_ratio_metric(
            supported_claims + contextual_claims,
            total_claims,
            formula="(supported_claims + contextual_unverified_claims) / total_claims",
        )
        unsupported_rate = compute_ratio_metric(
            unsupported_claims,
            total_claims,
            formula="unsupported_claims / total_claims",
        )
        fabricated_rate = compute_ratio_metric(
            fabricated_total,
            total_citations,
            formula="fabricated_or_missing_citations / total_citation_references",
        )

        inc_set = {
            *(r.incident_id for r in ev_rows if r.incident_id),
            *(c.incident_id for c in claim_rows if c.incident_id),
        }
        return EvidenceEvaluationReport(
            incidents_evaluated=len(inc_set),
            total_claims_evaluated=total_claims,
            total_citations_evaluated=total_citations,
            total_evidence_items=total_ev,
            evidence_linkage_rate=linkage_rate,
            citation_coverage=citation_coverage,
            unsupported_claim_rate=unsupported_rate,
            fabricated_reference_rate=fabricated_rate,
            provenance_counts=provenance_counts,
            provenance_proportions=prov_props,
            citation_tier_counts=tier_counts,
            contextual_proof_promotion_violations=violations,
            epistemic_note=(
                "Evaluated directly against persisted EvidenceItemORM, EvidenceClaimORM, and "
                "EvidenceClaimLinkORM truth. Contextual threat intelligence (mitre/cve/rag) is "
                "strictly tracked as contextual_knowledge / contextual_observation and never "
                "validated as proof of an observed network event."
            ),
        )
