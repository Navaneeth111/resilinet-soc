"""Evidence Map, claim-to-evidence linking, and accountability metric models."""

from datetime import UTC, datetime

from pydantic import ConfigDict, Field, field_validator, model_validator

from resilinet_soc.domain.enums import (
    CitationTier,
    ClaimVerificationStatus,
    DataOrigin,
    EvidenceSourceType,
)
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


class EvidenceItem(DomainModel):
    """Immutable provenance-preserving artifact in the centralized Evidence Map M."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )

    evidence_id: str = Field(..., min_length=3, max_length=128)
    source_type: EvidenceSourceType
    source_ref: str = Field(..., min_length=1, max_length=256)
    event_id: str | None = Field(default=None, max_length=128)
    incident_id: str | None = Field(default=None, max_length=128)
    content: str = Field(..., min_length=1)
    content_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    confidence: float = Field(..., ge=0.0, le=1.0)
    reliability: float = Field(default=1.0, ge=0.0, le=1.0)
    provenance: str = Field(..., min_length=1, max_length=256)
    data_origin: DataOrigin
    associated_claim_ids: tuple[str, ...] = Field(default=())
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class EvidenceClaimLink(DomainModel):
    """Append-only bidirectional association between an EvidenceItem and a Claim."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )

    link_id: str = Field(..., min_length=3, max_length=128)
    evidence_id: str = Field(..., min_length=3, max_length=128)
    claim_id: str = Field(..., min_length=3, max_length=128)
    citation_tag: str = Field(..., min_length=3, max_length=160)
    tier: CitationTier = CitationTier.PRIMARY
    linked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("linked_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class CitationRef(DomainModel):
    """Explicit link from a narrative claim to an Evidence Map entry."""

    evidence_id: str = Field(..., min_length=3, max_length=128)
    citation_tag: str = Field(..., min_length=3, max_length=160)
    tier: CitationTier = CitationTier.PRIMARY


class Claim(DomainModel):
    """Atomic analytical claim extracted from an agent output or narrative."""

    claim_id: str = Field(..., min_length=3, max_length=128)
    statement: str = Field(..., min_length=1)
    citations: list[CitationRef] = Field(default_factory=list)
    status: ClaimVerificationStatus = ClaimVerificationStatus.UNSUPPORTED

    @model_validator(mode="after")
    def verify_supported_claim_has_citations(self) -> "Claim":
        if self.status == ClaimVerificationStatus.SUPPORTED and not self.citations:
            raise ValueError(
                "A claim marked 'supported' must reference at least one EvidenceItem."
            )
        return self


class CitationValidationResult(DomainModel):
    """Algorithm 1 claim verification summary for hallucination prevention."""

    total_claims: int = Field(..., ge=0)
    supported_claims: int = Field(..., ge=0)
    unsupported_claims: int = Field(..., ge=0)
    contextual_observations: int = Field(default=0, ge=0)
    evidence_linkage_rate: float = Field(..., ge=0.0, le=1.0)
    citation_coverage: float = Field(..., ge=0.0, le=1.0)
    hallucination_rate: float = Field(..., ge=0.0, le=1.0)
    requires_regeneration: bool = False

    @model_validator(mode="after")
    def verify_claim_counts(self) -> "CitationValidationResult":
        counted = self.supported_claims + self.unsupported_claims + self.contextual_observations
        if counted != self.total_claims:
            raise ValueError(
                "supported_claims + unsupported_claims + contextual_observations "
                "must equal total_claims."
            )
        return self


class AccountabilityMetrics(DomainModel):
    """Evaluation metrics aligned with Cognitive SOC Section IV-C and Table I."""

    ttr_seconds: float = Field(..., ge=0.0)
    total_processing_seconds: float = Field(..., ge=0.0)
    evidence_count: int = Field(..., ge=0)
    citation_count: int = Field(..., ge=0)
    evidence_linkage_rate: float = Field(..., ge=0.0, le=1.0)
    citation_coverage: float = Field(..., ge=0.0, le=1.0)
    hallucination_rate: float = Field(..., ge=0.0, le=1.0)
