"""Transparent mathematical blast-radius risk assessment domain models."""

from datetime import UTC, datetime

from pydantic import Field, field_validator

from resilinet_soc.domain.enums import RiskTier
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


class AssetImpactNode(DomainModel):
    """Graph-discovered asset contributing to containment or incident blast radius."""

    asset_id: str = Field(..., min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    asset_importance: float = Field(..., ge=0.0, le=1.0)
    service_criticality: float = Field(..., ge=0.0, le=1.0)
    hop_distance: int = Field(..., ge=0)


class BlastRadiusInput(DomainModel):
    """Explicit inputs supplied to the deterministic blast-radius scorer."""

    incident_id: str = Field(..., min_length=3, max_length=128)
    target_asset_id: str = Field(..., min_length=1, max_length=128)
    affected_assets: list[AssetImpactNode] = Field(..., min_length=1)
    reachable_dependency_count: int = Field(..., ge=0)
    total_graph_assets: int = Field(..., ge=1)
    operational_impact_factor: float = Field(..., ge=0.0, le=1.0)
    severity_confidence_multiplier: float = Field(default=1.0, ge=0.5, le=1.0)


class BlastRadiusBreakdown(DomainModel):
    """Auditable per-component calculation breakdown and weighted contributions."""

    asset_importance_score: float = Field(..., ge=0.0, le=1.0)
    network_dependency_score: float = Field(..., ge=0.0, le=1.0)
    service_criticality_score: float = Field(..., ge=0.0, le=1.0)
    operational_impact_score: float = Field(..., ge=0.0, le=1.0)
    unweighted_composite: float = Field(default=0.0, ge=0.0, le=1.0)
    severity_multiplier: float = Field(..., ge=0.5, le=1.0)
    weights_used: dict[str, float]
    weighted_contributions: dict[str, float] = Field(default_factory=dict)
    thresholds_used: dict[str, float] = Field(default_factory=dict)


class BlastRadiusAssessment(DomainModel):
    """Final mathematical blast-radius score and policy risk tier."""

    assessment_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    score: float = Field(..., ge=0.0, le=100.0)
    risk_tier: RiskTier
    breakdown: BlastRadiusBreakdown
    is_baseline_formula: bool = True
    formula_version: str = Field(default="resilinet-baseline-v1.0", min_length=1, max_length=64)
    source_graph_evidence_ids: tuple[str, ...] = Field(default=())
    missing_data_warnings: tuple[str, ...] = Field(default=())
    justification: str = Field(..., min_length=1)
    calculated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("calculated_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
