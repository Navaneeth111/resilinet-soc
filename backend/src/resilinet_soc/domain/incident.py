"""Core security triage, threat intelligence, investigation, and reporting models."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import Field, field_validator, model_validator

from resilinet_soc.domain.enums import (
    DataOrigin,
    ReportAudience,
    ReportLanguage,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import CitationValidationResult, Claim
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


class TriageHypothesis(DomainModel):
    """Testable analytical hypothesis generated during Detection/Triage."""

    hypothesis_id: str = Field(..., min_length=3, max_length=128)
    statement: str = Field(..., min_length=1)
    confidence: float = Field(..., ge=0.0, le=1.0)
    support_score: float = Field(..., ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)
    accepted: bool = True


class TriageResult(DomainModel):
    """Structured output of Detection/Triage Agent."""

    event_id: str = Field(..., min_length=3, max_length=128)
    severity: SeverityLevel
    hypotheses: list[TriageHypothesis] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    model_name: str = Field(..., min_length=1, max_length=128)


class MitreTechniqueRef(DomainModel):
    """MITRE ATT&CK technique attribution."""

    technique_id: str = Field(..., pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str = Field(..., min_length=1, max_length=256)
    tactic: str = Field(..., min_length=1, max_length=128)
    confidence: float = Field(..., ge=0.0, le=1.0)


class SigmaMatchRef(DomainModel):
    """Matched Sigma detection rule reference."""

    rule_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=256)
    level: SeverityLevel
    matched_fields: list[str] = Field(default_factory=list)


class CveContextRef(DomainModel):
    """Deterministic port/service to CVE context from Enrichment phase."""

    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    port: int = Field(..., ge=0, le=65535)
    service: str = Field(..., min_length=1, max_length=64)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    summary: str = Field(..., min_length=1)


class EnrichmentResult(DomainModel):
    """Threat intelligence enrichment output combining MITRE, Sigma, CVE, and RAG."""

    incident_id: str = Field(..., min_length=3, max_length=128)
    mitre_techniques: list[MitreTechniqueRef] = Field(default_factory=list)
    sigma_matches: list[SigmaMatchRef] = Field(default_factory=list)
    cve_context: list[CveContextRef] = Field(default_factory=list)
    rag_evidence_ids: list[str] = Field(default_factory=list)
    preliminary_risk_score: float = Field(..., ge=0.0, le=100.0)


class AttackPath(DomainModel):
    """Potential lateral-movement or dependency path identified via Neo4j BFS/DFS."""

    path_id: str = Field(..., min_length=3, max_length=128)
    traversal_algorithm: Literal["bfs", "dfs"]
    node_ids: list[str] = Field(..., min_length=1)
    edge_types: list[str] = Field(default_factory=list)
    hop_count: int = Field(..., ge=0)
    reaches_critical_asset: bool = False


class TimelineEntry(DomainModel):
    """Chronological event or analytical action linked to supporting evidence."""

    timestamp: datetime
    actor: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class Incident(DomainModel):
    """Correlated security incident tracked end-to-end across RESILINET-SOC."""

    incident_id: str = Field(..., min_length=3, max_length=128)
    title: str = Field(..., min_length=1, max_length=256)
    severity: SeverityLevel
    status: Literal["open", "investigating", "contained", "resolved", "closed"] = "open"
    data_origin: DataOrigin
    event_ids: list[str] = Field(default_factory=list)
    affected_asset_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[MitreTechniqueRef] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at", "updated_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class IncidentReport(DomainModel):
    """Evidence-backed bilingual (English/Malayalam) incident report."""

    report_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    language: ReportLanguage
    audience: ReportAudience
    title: str = Field(..., min_length=1, max_length=256)
    narrative: str = Field(..., min_length=1)
    word_count: int = Field(..., ge=1)
    claims: list[Claim] = Field(default_factory=list)
    unsupported_claim_count: int = Field(default=0, ge=0)
    validation: CitationValidationResult
    executive_summary: str | None = None
    technical_narrative: str | None = None
    timeline: list[TimelineEntry] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    citation_tags: list[str] = Field(default_factory=list)
    preserved_identifiers: list[str] = Field(default_factory=list)
    regeneration_attempts: int = Field(default=0, ge=0)
    source_english_report_id: str | None = Field(default=None, max_length=128)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("generated_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @model_validator(mode="after")
    def verify_translation_lineage(self) -> "IncidentReport":
        if self.language == ReportLanguage.ML and not self.source_english_report_id:
            raise ValueError(
                "Malayalam report must reference source_english_report_id for citation parity."
            )
        return self
