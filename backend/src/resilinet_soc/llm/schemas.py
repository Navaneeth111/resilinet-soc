"""Strict Pydantic schemas validated for every LLM agent and reporting response."""

from typing import Literal

from pydantic import Field

from resilinet_soc.domain.enums import ContainmentActionType, SeverityLevel
from resilinet_soc.domain.ocsf import DomainModel


class TriageHypothesisDraft(DomainModel):
    """Schema-validated triage hypothesis returned by Ollama/Fake LLM."""

    hypothesis_id: str | None = Field(default=None, max_length=128)
    statement: str = Field(..., min_length=1)
    confidence: float = Field(..., ge=0.0, le=1.0)
    support_score: float = Field(..., ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)


class TriageLlmOutput(DomainModel):
    """Strict Detection/Triage Agent LLM response schema."""

    severity: SeverityLevel
    hypotheses: list[TriageHypothesisDraft] = Field(..., min_length=1, max_length=10)
    recommended_actions: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    requires_correlation: bool = True
    summary: str = Field(..., min_length=1)


class ThreatIntelSynthesisLlmOutput(DomainModel):
    """Strict Threat-Intelligence LLM synthesis output schema."""

    contextual_summary: str = Field(..., min_length=1)
    requires_graph_investigation: bool
    reasoning: str = Field(..., min_length=1)
    cited_refs: list[str] = Field(default_factory=list)


class InvestigationAdvisoryLlmOutput(DomainModel):
    """Strict advisory-only containment recommendation from Investigation Agent."""

    suggested_action_type: ContainmentActionType
    target_asset_id: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    advisory_only: Literal[True] = True


class NarrativeClaimDraft(DomainModel):
    """Atomic claim emitted alongside a generated or translated incident narrative."""

    statement: str = Field(..., min_length=1)
    claims_observed_event_fact: bool = True
    claimed_as_contextual_observation: bool = False


class EnglishReportLlmDraft(DomainModel):
    """Strict English Cognitive SOC narrative schema prior to Evidence validation."""

    title: str = Field(..., min_length=1, max_length=256)
    executive_summary: str = Field(..., min_length=1)
    technical_narrative: str = Field(..., min_length=1)
    recommendations: list[str] = Field(..., min_length=1)
    claims: list[NarrativeClaimDraft] = Field(..., min_length=1)


class MalayalamReportLlmDraft(DomainModel):
    """Strict Malayalam translation schema prior to citation-parity verification."""

    title: str = Field(..., min_length=1, max_length=256)
    executive_summary: str = Field(..., min_length=1)
    technical_narrative: str = Field(..., min_length=1)
    recommendations: list[str] = Field(..., min_length=1)
    translated_claims: list[NarrativeClaimDraft] = Field(..., min_length=1)
