"""Deterministic, non-LLM containment policy evaluation engine."""

import hashlib
import json
import re
from typing import Any

from resilinet_soc.core.config import RiskSettings, SafetySettings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError, ValidationError
from resilinet_soc.domain.containment import (
    AdvisoryActionRecommendation,
    ContainmentPolicyDecision,
)
from resilinet_soc.domain.enums import (
    ContainmentActionType,
    ContainmentExecutionMode,
    PolicyOutcome,
    RiskTier,
)
from resilinet_soc.domain.risk import BlastRadiusAssessment
from resilinet_soc.risk.calculator import BlastRadiusCalculator

POLICY_VERSION = "resilinet-containment-policy-v1.0"

DEFAULT_SIMULATION_ALLOWLIST: frozenset[ContainmentActionType] = frozenset(
    {
        ContainmentActionType.ISOLATE_HOST_SIM,
        ContainmentActionType.BLOCK_IP_SIM,
        ContainmentActionType.DISABLE_ACCOUNT_SIM,
        ContainmentActionType.THROTTLE_SERVICE_SIM,
        ContainmentActionType.QUARANTINE_SUBNET_SIM,
        ContainmentActionType.NOOP_OBSERVE,
    }
)

_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_DISALLOWED_TARGETS: frozenset[str] = frozenset(
    {
        "unspecified",
        "unknown",
        "none",
        "null",
        "all",
        "*",
        "any",
        "0.0.0.0",
        "0.0.0.0/0",
        "::/0",
    }
)


def _build_deterministic_policy_id(
    *,
    policy_version: str,
    incident_id: str,
    risk_assessment_id: str,
    action_type: ContainmentActionType,
    target_asset_id: str,
    execution_mode: ContainmentExecutionMode,
    risk_score: float,
    risk_tier: RiskTier,
    outcome: PolicyOutcome,
    reason_codes: tuple[str, ...],
    advisory_recommendation_id: str | None,
) -> str:
    canonical = {
        "policy_version": policy_version,
        "incident_id": incident_id,
        "risk_assessment_id": risk_assessment_id,
        "action_type": action_type.value,
        "target_asset_id": target_asset_id,
        "execution_mode": execution_mode.value,
        "risk_score": round(risk_score, 4),
        "risk_tier": risk_tier.value,
        "outcome": outcome.value,
        "reason_codes": list(reason_codes),
        "advisory_recommendation_id": advisory_recommendation_id,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"pol-{hashlib.sha256(encoded).hexdigest()[:20]}"


class ContainmentPolicyEvaluator:
    """Stateless, deterministic policy gate decoupled from LLM reasoning.

    Advisory recommendations from agents may propose a candidate action/target,
    but never authorize execution or weaken configured safety thresholds.
    """

    policy_version = POLICY_VERSION

    def __init__(
        self,
        *,
        safety_settings: SafetySettings | None = None,
        risk_settings: RiskSettings | None = None,
        allowed_actions: frozenset[ContainmentActionType] | None = None,
        production_execution_enabled: bool = False,
        require_approval_for_all_tiers: bool = False,
    ) -> None:
        self._safety_settings = safety_settings or SafetySettings()
        self._risk_settings = risk_settings or RiskSettings()
        self._calculator = BlastRadiusCalculator(self._risk_settings)
        self._allowed_actions = (
            allowed_actions if allowed_actions is not None else DEFAULT_SIMULATION_ALLOWLIST
        )
        # Milestone 5A strictly prohibits production containment execution.
        self._production_execution_enabled = production_execution_enabled
        self._require_approval_for_all_tiers = require_approval_for_all_tiers

    @property
    def safety_settings(self) -> SafetySettings:
        return self._safety_settings

    @property
    def risk_settings(self) -> RiskSettings:
        return self._risk_settings

    @property
    def allowed_actions(self) -> frozenset[ContainmentActionType]:
        return self._allowed_actions

    @staticmethod
    def _coerce_action(raw_action: ContainmentActionType | str) -> ContainmentActionType:
        if isinstance(raw_action, ContainmentActionType):
            return raw_action
        cleaned = raw_action.strip()
        try:
            return ContainmentActionType(cleaned)
        except ValueError as exc:
            raise SafetyPolicyViolationError(
                f"Arbitrary or unknown containment action '{raw_action}' is forbidden; "
                "only allowlisted ContainmentActionType values are permitted.",
                code="ARBITRARY_ACTION_REJECTED",
                details={"requested_action": raw_action},
            ) from exc

    @staticmethod
    def _is_valid_target(target_asset_id: str) -> bool:
        cleaned = target_asset_id.strip()
        if not cleaned or cleaned.lower() in _DISALLOWED_TARGETS:
            return False
        if "*" in cleaned:
            return False
        return bool(_TARGET_ID_RE.match(cleaned))

    def evaluate(
        self,
        assessment: BlastRadiusAssessment,
        recommendation: AdvisoryActionRecommendation | None = None,
        *,
        action_type: ContainmentActionType | str | None = None,
        target_asset_id: str | None = None,
        execution_mode: ContainmentExecutionMode | None = None,
        known_affected_asset_ids: tuple[str, ...] | list[str] | None = None,
        policy_decision_id: str | None = None,
    ) -> ContainmentPolicyDecision:
        """Deterministically evaluate policy outcome from risk, config, and safety rules."""
        if action_type is None:
            if recommendation is None:
                raise ValidationError(
                    "Either action_type or recommendation must be provided to evaluate policy."
                )
            resolved_action = recommendation.suggested_action_type
        else:
            resolved_action = self._coerce_action(action_type)

        raw_target = (
            target_asset_id
            if target_asset_id is not None
            else (recommendation.target_asset_id if recommendation is not None else "")
        ).strip()

        if execution_mode is not None:
            resolved_mode = execution_mode
        elif self._safety_settings.containment_mode == "production":
            resolved_mode = ContainmentExecutionMode.PRODUCTION
        else:
            resolved_mode = ContainmentExecutionMode.SIMULATION

        denial_codes: list[str] = []

        # 1. Non-negotiable safety settings and containment mode checks
        if self._safety_settings.allow_arbitrary_llm_commands:
            denial_codes.append("ARBITRARY_LLM_COMMANDS_FORBIDDEN")

        if self._safety_settings.containment_mode == "disabled":
            denial_codes.append("CONTAINMENT_DISABLED")

        if (
            resolved_mode == ContainmentExecutionMode.PRODUCTION
            or self._safety_settings.containment_mode == "production"
        ):
            if not (
                self._safety_settings.containment_mode == "production"
                and self._safety_settings.allow_production_execution
            ):
                denial_codes.append("PRODUCTION_NOT_AUTHORIZED")
            if not self._production_execution_enabled:
                denial_codes.append("PRODUCTION_UNAVAILABLE_IN_MILESTONE")

        # 2. Strict action allowlist validation
        is_allowlisted = resolved_action in self._allowed_actions
        if not is_allowlisted:
            denial_codes.append("ACTION_NOT_ALLOWLISTED")

        # 3. Target identity and assessment scope validation
        if not self._is_valid_target(raw_target):
            denial_codes.append("INVALID_TARGET_IDENTITY")
        elif (
            known_affected_asset_ids is not None
            and raw_target not in set(known_affected_asset_ids)
        ):
            denial_codes.append("TARGET_NOT_IN_ASSESSMENT_SCOPE")

        if (
            recommendation is not None
            and recommendation.incident_id != assessment.incident_id
        ):
            denial_codes.append("RECOMMENDATION_INCIDENT_MISMATCH")

        # 4. Risk tier and configured threshold consistency validation
        expected_tier = self._calculator.classify_tier(assessment.score)
        if assessment.risk_tier != expected_tier:
            denial_codes.append("RISK_TIER_THRESHOLD_MISMATCH")

        expected_thresholds = {
            "low_max": self._risk_settings.low_threshold,
            "medium_max": self._risk_settings.medium_threshold,
            "high_max": self._risk_settings.high_threshold,
        }
        if (
            assessment.breakdown.thresholds_used
            and assessment.breakdown.thresholds_used != expected_thresholds
        ):
            denial_codes.append("ASSESSMENT_THRESHOLD_CONFIG_MISMATCH")

        safe_target_for_record = raw_target if raw_target else "<missing>"
        reason_codes: tuple[str, ...]
        if denial_codes:
            outcome = PolicyOutcome.DENIED
            auto_execution_permitted = False
            requires_human_approval = True
            reason_codes = tuple(dict.fromkeys(denial_codes))
            policy_reason = (
                f"Containment denied by policy ({self.policy_version}): "
                + ", ".join(reason_codes)
                + "."
            )
        elif (
            assessment.risk_tier == RiskTier.LOW
            and not self._require_approval_for_all_tiers
        ):
            outcome = PolicyOutcome.ALLOWED
            auto_execution_permitted = True
            requires_human_approval = False
            reason_codes = (
                "LOW_RISK_WITHIN_AUTO_THRESHOLD",
                "SIMULATION_MODE_ALLOWLISTED",
            )
            policy_reason = (
                f"Low blast-radius score ({assessment.score:.2f} < "
                f"{self._risk_settings.low_threshold:.1f}) and allowlisted simulation action "
                f"'{resolved_action.value}' permitted by {self.policy_version}."
            )
        else:
            outcome = PolicyOutcome.REQUIRES_HUMAN_APPROVAL
            auto_execution_permitted = False
            requires_human_approval = True
            if assessment.risk_tier == RiskTier.CRITICAL:
                reason_codes = (
                    "CRITICAL_RISK_REQUIRES_HUMAN_APPROVAL",
                    "CRITICAL_BLAST_RADIUS_ESCALATION",
                )
            elif assessment.risk_tier == RiskTier.HIGH:
                reason_codes = ("HIGH_RISK_REQUIRES_HUMAN_APPROVAL",)
            elif assessment.risk_tier == RiskTier.MEDIUM:
                reason_codes = ("MEDIUM_RISK_REQUIRES_HUMAN_APPROVAL",)
            else:
                reason_codes = ("ALL_TIER_APPROVAL_POLICY_ACTIVE",)
            policy_reason = (
                f"Human-in-the-loop approval required for '{assessment.risk_tier.value}' "
                f"blast-radius risk ({assessment.score:.2f}) on target '{safe_target_for_record}'; "
                "advisory recommendations never grant execution authority."
            )

        evaluated_input_refs: dict[str, Any] = {
            "incident_id": assessment.incident_id,
            "risk_assessment_id": assessment.assessment_id,
            "risk_score": assessment.score,
            "risk_tier": assessment.risk_tier.value,
            "formula_version": assessment.formula_version,
            "risk_evidence_id": f"ev-risk-{assessment.assessment_id}",
            "target_asset_id": safe_target_for_record,
            "requested_action_type": resolved_action.value,
            "execution_mode": resolved_mode.value,
            "configured_containment_mode": self._safety_settings.containment_mode,
            "configured_thresholds": expected_thresholds,
            "advisory_recommendation_id": (
                recommendation.recommendation_id if recommendation is not None else None
            ),
            "advisory_authoritative": False,
            "source_graph_evidence_ids": list(assessment.source_graph_evidence_ids),
        }

        resolved_id = policy_decision_id or _build_deterministic_policy_id(
            policy_version=self.policy_version,
            incident_id=assessment.incident_id,
            risk_assessment_id=assessment.assessment_id,
            action_type=resolved_action,
            target_asset_id=safe_target_for_record,
            execution_mode=resolved_mode,
            risk_score=assessment.score,
            risk_tier=assessment.risk_tier,
            outcome=outcome,
            reason_codes=reason_codes,
            advisory_recommendation_id=(
                recommendation.recommendation_id if recommendation is not None else None
            ),
        )

        return ContainmentPolicyDecision(
            policy_decision_id=resolved_id,
            incident_id=assessment.incident_id,
            risk_assessment_id=assessment.assessment_id,
            action_type=resolved_action,
            target_asset_id=safe_target_for_record,
            execution_mode=resolved_mode,
            risk_score=assessment.score,
            risk_tier=assessment.risk_tier,
            allowlisted=is_allowlisted,
            auto_execution_permitted=auto_execution_permitted,
            requires_human_approval=requires_human_approval,
            outcome=outcome,
            policy_version=self.policy_version,
            policy_reason=policy_reason,
            reason_codes=reason_codes,
            evaluated_input_refs=evaluated_input_refs,
            source_graph_evidence_ids=assessment.source_graph_evidence_ids,
            advisory_recommendation_id=(
                recommendation.recommendation_id if recommendation is not None else None
            ),
        )
