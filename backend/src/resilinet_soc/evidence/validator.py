"""Evidence-reference validation and Cognitive SOC Algorithm 1 claim validator."""

import re
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.domain.enums import CitationTier, ClaimVerificationStatus
from resilinet_soc.domain.evidence import (
    CitationRef,
    CitationValidationResult,
    Claim,
    EvidenceClaimLink,
)
from resilinet_soc.evidence.repository import (
    SqlAlchemyEvidenceMapRepository,
    StoredEvidenceRecord,
)

_CITATION_TAG_RE = re.compile(r"\[([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:/#-]+)\]")


def extract_citation_tags(statement: str) -> list[str]:
    """Extract ordered unique [source:id] citation identifiers from claim text."""
    matches = _CITATION_TAG_RE.findall(statement)
    return list(dict.fromkeys(matches))


@dataclass(frozen=True, slots=True)
class ClaimCandidate:
    """Unverified claim submitted for Evidence Map citation validation."""

    claim_id: str
    statement: str
    explicit_refs: tuple[str, ...] = ()
    claims_observed_event_fact: bool = True
    claimed_as_contextual_observation: bool = False


@dataclass(frozen=True, slots=True)
class ValidatedClaimOutcome:
    """Detailed validation outcome for a single claim."""

    claim: Claim
    tier: CitationTier | None
    validation_reason: str
    invalid_refs: tuple[str, ...] = ()
    downgraded_from_overclaim: bool = False
    links: tuple[EvidenceClaimLink, ...] = ()


@dataclass(frozen=True, slots=True)
class ClaimBatchValidationOutcome:
    """Aggregate Algorithm 1 claim validation report and persisted links."""

    claims: tuple[ValidatedClaimOutcome, ...] = field(default=())
    summary: CitationValidationResult = field(
        default_factory=lambda: CitationValidationResult(
            total_claims=0,
            supported_claims=0,
            unsupported_claims=0,
            contextual_observations=0,
            evidence_linkage_rate=1.0,
            citation_coverage=1.0,
            hallucination_rate=0.0,
            requires_regeneration=False,
        )
    )


def _derive_evidence_tier(records: list[StoredEvidenceRecord]) -> CitationTier:
    roles = {rec.evidence_role for rec in records}
    if "observed_fact" in roles:
        return CitationTier.PRIMARY
    if "inferred_correlation" in roles:
        return CitationTier.SECONDARY
    return CitationTier.CONTEXTUAL_OBSERVATION


class EvidenceClaimValidator:
    """Validates claims against persisted Evidence Map entries using Algorithm 1 rules."""

    def __init__(
        self,
        repository: SqlAlchemyEvidenceMapRepository | None = None,
        *,
        max_hallucination_rate: float = 0.05,
    ) -> None:
        self._repository = repository or SqlAlchemyEvidenceMapRepository()
        self._max_hallucination_rate = max_hallucination_rate

    async def validate_claim(
        self,
        session: AsyncSession,
        candidate: ClaimCandidate,
        *,
        incident_id: str | None = None,
        event_id: str | None = None,
        persist: bool = True,
        strict_all_refs: bool = True,
    ) -> ValidatedClaimOutcome:
        """Resolve citations, detect unsupported/overclaimed assertions, and optionally persist."""
        inline_refs = extract_citation_tags(candidate.statement)
        ordered_refs = list(dict.fromkeys([*candidate.explicit_refs, *inline_refs]))

        resolved_records: list[StoredEvidenceRecord] = []
        invalid_refs: list[str] = []
        citation_refs: list[CitationRef] = []

        for raw_ref in ordered_refs:
            record = await self._repository.resolve_reference(session, raw_ref)
            if record is None:
                invalid_refs.append(raw_ref)
                continue
            resolved_records.append(record)
            record_tier = _derive_evidence_tier([record])
            tag = f"[{raw_ref}]" if not raw_ref.startswith("[") else raw_ref
            citation_refs.append(
                CitationRef(
                    evidence_id=record.item.evidence_id,
                    citation_tag=tag,
                    tier=record_tier,
                )
            )

        # Case 1: Strict mode rejects claims containing fabricated/nonexistent references
        if strict_all_refs and invalid_refs:
            claim = Claim(
                claim_id=candidate.claim_id,
                statement=candidate.statement,
                citations=[],
                status=ClaimVerificationStatus.UNSUPPORTED,
            )
            reason = f"Invalid or missing evidence references: {', '.join(invalid_refs)}."
            if persist:
                await self._repository.persist_claim_and_links(
                    session,
                    claim,
                    incident_id=incident_id,
                    event_id=event_id,
                    citation_tier=None,
                    validation_reason=reason,
                )
            return ValidatedClaimOutcome(
                claim=claim,
                tier=None,
                validation_reason=reason,
                invalid_refs=tuple(invalid_refs),
            )

        # Case 2: Zero valid citations
        if not resolved_records:
            if candidate.claimed_as_contextual_observation:
                claim = Claim(
                    claim_id=candidate.claim_id,
                    statement=candidate.statement,
                    citations=[],
                    status=ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED,
                )
                tier = CitationTier.CONTEXTUAL_OBSERVATION
                reason = "Explicitly marked contextual observation without direct evidence."
            else:
                claim = Claim(
                    claim_id=candidate.claim_id,
                    statement=candidate.statement,
                    citations=[],
                    status=ClaimVerificationStatus.UNSUPPORTED,
                )
                tier = None
                reason = "No supporting evidence references found in Evidence Map."

            if persist:
                await self._repository.persist_claim_and_links(
                    session,
                    claim,
                    incident_id=incident_id,
                    event_id=event_id,
                    citation_tier=tier,
                    validation_reason=reason,
                )
            return ValidatedClaimOutcome(
                claim=claim,
                tier=tier,
                validation_reason=reason,
                invalid_refs=tuple(invalid_refs),
            )

        # Case 3: Epistemic sufficiency — contextual knowledge alone cannot prove an observed event
        highest_tier = _derive_evidence_tier(resolved_records)
        if (
            candidate.claims_observed_event_fact
            and highest_tier == CitationTier.CONTEXTUAL_OBSERVATION
        ):
            status = (
                ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED
                if candidate.claimed_as_contextual_observation
                else ClaimVerificationStatus.UNSUPPORTED
            )
            claim = Claim(
                claim_id=candidate.claim_id,
                statement=candidate.statement,
                citations=citation_refs,
                status=status,
            )
            reason = (
                "Contextual knowledge or catalog vulnerability data alone does not prove "
                "that an observed network event or exploitation occurred."
            )
            links: list[EvidenceClaimLink] = []
            if persist:
                links = await self._repository.persist_claim_and_links(
                    session,
                    claim,
                    incident_id=incident_id,
                    event_id=event_id,
                    citation_tier=CitationTier.CONTEXTUAL_OBSERVATION,
                    validation_reason=reason,
                )
            return ValidatedClaimOutcome(
                claim=claim,
                tier=CitationTier.CONTEXTUAL_OBSERVATION,
                validation_reason=reason,
                invalid_refs=tuple(invalid_refs),
                downgraded_from_overclaim=True,
                links=tuple(links),
            )

        # Case 4: Valid evidence linkage (observed fact or correlation)
        if (
            candidate.claimed_as_contextual_observation
            and highest_tier == CitationTier.CONTEXTUAL_OBSERVATION
        ):
            status = ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED
            reason = "Supported contextual observation linked to knowledge evidence."
        else:
            status = ClaimVerificationStatus.SUPPORTED
            reason = f"Verified against Evidence Map ({highest_tier.value} tier)."

        claim = Claim(
            claim_id=candidate.claim_id,
            statement=candidate.statement,
            citations=citation_refs,
            status=status,
        )
        links = []
        if persist:
            links = await self._repository.persist_claim_and_links(
                session,
                claim,
                incident_id=incident_id,
                event_id=event_id,
                citation_tier=highest_tier,
                validation_reason=reason,
            )
        return ValidatedClaimOutcome(
            claim=claim,
            tier=highest_tier,
            validation_reason=reason,
            invalid_refs=tuple(invalid_refs),
            links=tuple(links),
        )

    async def validate_claims(
        self,
        session: AsyncSession,
        candidates: list[ClaimCandidate],
        *,
        incident_id: str | None = None,
        event_id: str | None = None,
        persist: bool = True,
        strict_all_refs: bool = True,
    ) -> ClaimBatchValidationOutcome:
        """Validate a sequence of claims and compute Cognitive SOC Algorithm 1 metrics."""
        outcomes: list[ValidatedClaimOutcome] = []
        for candidate in candidates:
            outcomes.append(
                await self.validate_claim(
                    session,
                    candidate,
                    incident_id=incident_id,
                    event_id=event_id,
                    persist=persist,
                    strict_all_refs=strict_all_refs,
                )
            )

        total = len(outcomes)
        supported = sum(
            1 for item in outcomes if item.claim.status == ClaimVerificationStatus.SUPPORTED
        )
        unsupported = sum(
            1 for item in outcomes if item.claim.status == ClaimVerificationStatus.UNSUPPORTED
        )
        contextual = sum(
            1
            for item in outcomes
            if item.claim.status == ClaimVerificationStatus.CONTEXTUAL_UNVERIFIED
        )

        if total == 0:
            linkage_rate = 1.0
            coverage = 1.0
            halluc_rate = 0.0
        else:
            linkage_rate = round(supported / total, 4)
            coverage = round((supported + contextual) / total, 4)
            halluc_rate = round(unsupported / total, 4)

        summary = CitationValidationResult(
            total_claims=total,
            supported_claims=supported,
            unsupported_claims=unsupported,
            contextual_observations=contextual,
            evidence_linkage_rate=linkage_rate,
            citation_coverage=coverage,
            hallucination_rate=halluc_rate,
            requires_regeneration=halluc_rate > self._max_hallucination_rate,
        )
        return ClaimBatchValidationOutcome(claims=tuple(outcomes), summary=summary)
