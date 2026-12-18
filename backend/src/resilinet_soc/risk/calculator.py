"""Deterministic engineering-baseline mathematical blast-radius calculator."""

import hashlib
import json

from resilinet_soc.core.config import RiskSettings
from resilinet_soc.core.exceptions import ValidationError
from resilinet_soc.domain.enums import RiskTier
from resilinet_soc.domain.risk import (
    AssetImpactNode,
    BlastRadiusAssessment,
    BlastRadiusBreakdown,
    BlastRadiusInput,
)

BASELINE_FORMULA_VERSION = "resilinet-baseline-v1.0"


def deduplicate_affected_assets(assets: list[AssetImpactNode]) -> list[AssetImpactNode]:
    """Deduplicate affected assets by asset_id using conservative max criticality/min hop."""
    by_id: dict[str, AssetImpactNode] = {}
    for node in assets:
        existing = by_id.get(node.asset_id)
        if existing is None:
            by_id[node.asset_id] = node
        else:
            by_id[node.asset_id] = AssetImpactNode(
                asset_id=node.asset_id,
                hostname=node.hostname or existing.hostname,
                asset_importance=max(existing.asset_importance, node.asset_importance),
                service_criticality=max(existing.service_criticality, node.service_criticality),
                hop_distance=min(existing.hop_distance, node.hop_distance),
            )
    return list(by_id.values())


def _compute_blended_component(
    values: list[float], hop_distances: list[int] | None = None
) -> float:
    if not values:
        return 0.0
    if hop_distances is not None:
        weighted_vals = [
            val / (1.0 + 0.25 * hop) for val, hop in zip(values, hop_distances, strict=True)
        ]
        peak = max(weighted_vals)
    else:
        peak = max(values)
    mean_val = sum(values) / len(values)
    return min(1.0, max(0.0, round(0.70 * peak + 0.30 * mean_val, 6)))


def build_deterministic_assessment_id(
    *,
    blast_input: BlastRadiusInput,
    unique_asset_ids: list[str],
    weights: dict[str, float],
    thresholds: dict[str, float],
    formula_version: str,
) -> str:
    """Derive a stable deterministic assessment_id for idempotent re-evaluation."""
    canonical = {
        "formula_version": formula_version,
        "incident_id": blast_input.incident_id,
        "target_asset_id": blast_input.target_asset_id,
        "affected_asset_ids": sorted(unique_asset_ids),
        "reachable_dependency_count": blast_input.reachable_dependency_count,
        "total_graph_assets": blast_input.total_graph_assets,
        "operational_impact_factor": round(blast_input.operational_impact_factor, 6),
        "severity_confidence_multiplier": round(blast_input.severity_confidence_multiplier, 6),
        "weights": weights,
        "thresholds": thresholds,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"risk-{hashlib.sha256(encoded).hexdigest()[:20]}"


class BlastRadiusCalculator:
    """Pure, deterministic blast-radius scorer implementing the configurable baseline.

    Note: Weights and risk thresholds are configurable engineering baselines in
    RiskSettings, not research-derived constants or calibrated probabilities.
    """

    formula_version = BASELINE_FORMULA_VERSION

    def __init__(self, settings: RiskSettings | None = None) -> None:
        self._settings = settings or RiskSettings()
        self._validate_settings(self._settings)

    @staticmethod
    def _validate_settings(settings: RiskSettings) -> None:
        weight_sum = (
            settings.weight_asset_importance
            + settings.weight_network_dependency
            + settings.weight_service_criticality
            + settings.weight_operational_impact
        )
        if abs(weight_sum - 1.0) > 1e-6:
            raise ValidationError(
                f"Risk weights must sum to 1.0 (got {weight_sum:.6f}).",
                details={"weight_sum": weight_sum},
            )
        if not (settings.low_threshold < settings.medium_threshold < settings.high_threshold):
            raise ValidationError(
                "Risk thresholds must strictly satisfy low < medium < high.",
                details={
                    "low": settings.low_threshold,
                    "medium": settings.medium_threshold,
                    "high": settings.high_threshold,
                },
            )

    @property
    def settings(self) -> RiskSettings:
        return self._settings

    def classify_tier(self, score: float) -> RiskTier:
        """Map numeric blast-radius score [0, 100] to RiskTier using configured thresholds."""
        if score < self._settings.low_threshold:
            return RiskTier.LOW
        if score < self._settings.medium_threshold:
            return RiskTier.MEDIUM
        if score < self._settings.high_threshold:
            return RiskTier.HIGH
        return RiskTier.CRITICAL

    def calculate(
        self,
        blast_input: BlastRadiusInput,
        *,
        source_graph_evidence_ids: tuple[str, ...] = (),
        missing_data_warnings: tuple[str, ...] = (),
        assessment_id: str | None = None,
    ) -> BlastRadiusAssessment:
        """Compute deterministic blast-radius breakdown, score, and risk tier."""
        if not blast_input.affected_assets:
            raise ValidationError(
                "BlastRadiusInput.affected_assets cannot be empty; missing graph assets "
                "cannot silently evaluate to zero risk."
            )
        if blast_input.total_graph_assets < 1:
            raise ValidationError("total_graph_assets must be >= 1.")

        unique_assets = deduplicate_affected_assets(blast_input.affected_assets)

        asset_importance_score = _compute_blended_component(
            [a.asset_importance for a in unique_assets],
            [a.hop_distance for a in unique_assets],
        )
        network_dependency_score = min(
            1.0,
            round(blast_input.reachable_dependency_count / blast_input.total_graph_assets, 6),
        )
        service_criticality_score = _compute_blended_component(
            [a.service_criticality for a in unique_assets]
        )
        operational_impact_score = round(blast_input.operational_impact_factor, 6)
        multiplier = round(blast_input.severity_confidence_multiplier, 6)

        w_a = self._settings.weight_asset_importance
        w_d = self._settings.weight_network_dependency
        w_s = self._settings.weight_service_criticality
        w_o = self._settings.weight_operational_impact

        composite = round(
            w_a * asset_importance_score
            + w_d * network_dependency_score
            + w_s * service_criticality_score
            + w_o * operational_impact_score,
            6,
        )
        raw_total = 100.0 * composite * multiplier
        total_score = min(100.0, max(0.0, round(raw_total, 4)))
        risk_tier = self.classify_tier(total_score)

        weights_used = {
            "asset_importance": w_a,
            "network_dependency": w_d,
            "service_criticality": w_s,
            "operational_impact": w_o,
        }
        weighted_contributions = {
            "asset_importance": round(100.0 * w_a * asset_importance_score * multiplier, 4),
            "network_dependency": round(100.0 * w_d * network_dependency_score * multiplier, 4),
            "service_criticality": round(100.0 * w_s * service_criticality_score * multiplier, 4),
            "operational_impact": round(100.0 * w_o * operational_impact_score * multiplier, 4),
        }
        thresholds_used = {
            "low_max": self._settings.low_threshold,
            "medium_max": self._settings.medium_threshold,
            "high_max": self._settings.high_threshold,
        }

        resolved_id = assessment_id or build_deterministic_assessment_id(
            blast_input=blast_input,
            unique_asset_ids=[a.asset_id for a in unique_assets],
            weights=weights_used,
            thresholds=thresholds_used,
            formula_version=self.formula_version,
        )

        justification = (
            f"Baseline formula ({self.formula_version}) assessed {len(unique_assets)} unique "
            f"affected asset(s) around '{blast_input.target_asset_id}' with "
            f"{blast_input.reachable_dependency_count}/{blast_input.total_graph_assets} "
            f"reachable dependencies: score={total_score:.2f} -> tier={risk_tier.value}."
        )
        if missing_data_warnings:
            justification += (
                f" Applied conservative uncertainty defaults ({len(missing_data_warnings)} "
                "warning(s))."
            )

        breakdown = BlastRadiusBreakdown(
            asset_importance_score=asset_importance_score,
            network_dependency_score=network_dependency_score,
            service_criticality_score=service_criticality_score,
            operational_impact_score=operational_impact_score,
            unweighted_composite=composite,
            severity_multiplier=multiplier,
            weights_used=weights_used,
            weighted_contributions=weighted_contributions,
            thresholds_used=thresholds_used,
        )

        return BlastRadiusAssessment(
            assessment_id=resolved_id,
            incident_id=blast_input.incident_id,
            score=total_score,
            risk_tier=risk_tier,
            breakdown=breakdown,
            is_baseline_formula=True,
            formula_version=self.formula_version,
            source_graph_evidence_ids=source_graph_evidence_ids,
            missing_data_warnings=missing_data_warnings,
            justification=justification,
        )
