"""Deterministic post-containment verification against expected simulated outcomes."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.containment.simulator import SIMULATION_ACTION_SPECS
from resilinet_soc.domain.containment import (
    ApprovalDecisionRecord,
    ContainmentActionRequest,
    ContainmentExecutionRecord,
    ContainmentPolicyDecision,
    ResponseVerificationRecord,
)
from resilinet_soc.domain.enums import (
    ApprovalDecision,
    ContainmentStatus,
    VerificationOutcome,
)


@dataclass(frozen=True, slots=True)
class ExpectedContainmentOutcome:
    """Expected post-action control state derived from allowlisted action specs."""

    expected_status: ContainmentStatus = ContainmentStatus.EXECUTED
    expected_post_state: str = ""
    require_effect_applied: bool = True


@dataclass(frozen=True, slots=True)
class ObservedContainmentTelemetry:
    """Simulated or observed post-action telemetry compared against expected state."""

    observed_status: ContainmentStatus
    observed_post_state: str | None = None
    effect_applied: bool | None = None
    telemetry_available: bool = True
    telemetry_source: str = "simulation_post_check"
    observed_error: str | None = None


def _build_verification_id(
    *,
    execution_id: str,
    verification_result: VerificationOutcome,
    expected_post_state: str,
    observed_post_state: str | None,
) -> str:
    canonical = {
        "execution_id": execution_id,
        "verification_result": verification_result.value,
        "expected_post_state": expected_post_state,
        "observed_post_state": observed_post_state,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"ver-{hashlib.sha256(encoded).hexdigest()[:20]}"


def _extract_telemetry_from_execution(
    execution: ContainmentExecutionRecord,
) -> ObservedContainmentTelemetry:
    sim = execution.simulated_outcome
    raw_observed = sim.get("observed_post_state")
    observed_state = str(raw_observed) if raw_observed is not None else None
    raw_effect = sim.get("effect_applied")
    effect_applied = bool(raw_effect) if raw_effect is not None else None
    raw_telemetry = sim.get("telemetry_available")
    telemetry_available = True if raw_telemetry is None else bool(raw_telemetry)

    return ObservedContainmentTelemetry(
        observed_status=execution.status,
        observed_post_state=observed_state,
        effect_applied=effect_applied,
        telemetry_available=telemetry_available,
        telemetry_source="simulation_adapter_outcome",
        observed_error=execution.error_message,
    )


class ContainmentOutcomeVerifier:
    """Pure deterministic verifier comparing execution outcomes to expected target state."""

    def verify(
        self,
        *,
        request: ContainmentActionRequest,
        execution: ContainmentExecutionRecord,
        policy_decision: ContainmentPolicyDecision | None = None,
        approval: ApprovalDecisionRecord | None = None,
        expected_outcome: ExpectedContainmentOutcome | None = None,
        observed_telemetry: ObservedContainmentTelemetry | None = None,
        related_evidence_ids: tuple[str, ...] | list[str] = (),
        verified_at: datetime | None = None,
    ) -> ResponseVerificationRecord:
        """Compare expected vs observed state, distinguishing verified/failed/inconclusive."""
        spec = SIMULATION_ACTION_SPECS.get(request.action_type)
        default_expected_state = spec.expected_state if spec is not None else "contained"
        expected = expected_outcome or ExpectedContainmentOutcome(
            expected_status=ContainmentStatus.EXECUTED,
            expected_post_state=default_expected_state,
            require_effect_applied=True,
        )
        expected_post_state = expected.expected_post_state or default_expected_state
        telemetry = observed_telemetry or _extract_telemetry_from_execution(execution)

        checks: list[dict[str, Any]] = []
        binding_ok = (
            execution.action_id == request.action_id
            and execution.incident_id == request.incident_id
            and (
                execution.target_asset_id is None
                or execution.target_asset_id == request.target_asset_id
            )
            and (
                policy_decision is None
                or policy_decision.policy_decision_id == request.policy_decision_id
            )
        )
        checks.append(
            {
                "check": "lineage_binding",
                "passed": binding_ok,
                "details": {
                    "action_id": request.action_id,
                    "execution_id": execution.execution_id,
                },
            }
        )

        status_matches = telemetry.observed_status == expected.expected_status
        checks.append(
            {
                "check": "execution_status",
                "passed": status_matches,
                "expected": expected.expected_status.value,
                "observed": telemetry.observed_status.value,
            }
        )

        checks.append(
            {
                "check": "telemetry_availability",
                "passed": telemetry.telemetry_available,
                "source": telemetry.telemetry_source,
            }
        )

        post_state_matches = (
            telemetry.observed_post_state is not None
            and telemetry.observed_post_state == expected_post_state
        )
        checks.append(
            {
                "check": "expected_post_state",
                "passed": post_state_matches,
                "expected": expected_post_state,
                "observed": telemetry.observed_post_state,
                "effect_applied": telemetry.effect_applied,
            }
        )

        # Deterministic tri-state (plus failure on binding mismatch) outcome logic
        outcome: VerificationOutcome
        if not binding_ok:
            outcome = VerificationOutcome.FAILED
            summary = (
                f"Verification FAILED for '{request.action_type.value}' on "
                f"'{request.target_asset_id}': lineage binding mismatch."
            )
        elif (
            telemetry.observed_status == ContainmentStatus.FAILED
            or telemetry.observed_error is not None
            or telemetry.effect_applied is False
            or (
                telemetry.observed_post_state is not None
                and telemetry.observed_post_state not in {expected_post_state, "unknown"}
            )
        ):
            outcome = VerificationOutcome.FAILED
            reason = telemetry.observed_error or (
                f"expected '{expected_post_state}' but observed "
                f"'{telemetry.observed_post_state}'"
            )
            summary = (
                f"Verification FAILED for '{request.action_type.value}' on "
                f"'{request.target_asset_id}': {reason}."
            )
        elif (
            not status_matches
            or not telemetry.telemetry_available
            or telemetry.observed_post_state is None
            or telemetry.observed_post_state == "unknown"
            or (expected.require_effect_applied and telemetry.effect_applied is not True)
        ):
            outcome = VerificationOutcome.INCONCLUSIVE
            summary = (
                f"Verification INCONCLUSIVE for '{request.action_type.value}' on "
                f"'{request.target_asset_id}': post-action telemetry incomplete or unavailable."
            )
        else:
            outcome = VerificationOutcome.VERIFIED
            summary = (
                f"Verification VERIFIED for '{request.action_type.value}' on "
                f"'{request.target_asset_id}': observed expected state '{expected_post_state}'."
            )

        approval_decision = (
            approval.decision
            if approval is not None
            else (
                ApprovalDecision.APPROVED
                if not request.requires_human_approval
                else ApprovalDecision.PENDING
            )
        )

        graph_refs = tuple(
            dict.fromkeys(
                [
                    *request.source_graph_evidence_ids,
                    *(policy_decision.source_graph_evidence_ids if policy_decision else ()),
                ]
            )
        )
        all_related = list(
            dict.fromkeys(
                [
                    f"ev-risk-{request.risk_assessment_id}",
                    f"ev-pol-{request.policy_decision_id}",
                    *(
                        [f"ev-apr-{approval.approval_id}"]
                        if approval is not None
                        else []
                    ),
                    f"ev-exec-{execution.execution_id}",
                    *related_evidence_ids,
                    *graph_refs,
                ]
            )
        )

        verification_id = _build_verification_id(
            execution_id=execution.execution_id,
            verification_result=outcome,
            expected_post_state=expected_post_state,
            observed_post_state=telemetry.observed_post_state,
        )
        ts = normalize_utc_timestamp(verified_at) if verified_at is not None else datetime.now(UTC)

        return ResponseVerificationRecord(
            verification_id=verification_id,
            incident_id=request.incident_id,
            action_id=request.action_id,
            approval_id=approval.approval_id if approval is not None else execution.approval_id,
            execution_id=execution.execution_id,
            requested_action=request.action_type,
            target_asset_id=request.target_asset_id,
            risk_assessment_id=request.risk_assessment_id,
            policy_decision_id=request.policy_decision_id,
            approval_decision=approval_decision,
            execution_result=execution.status,
            verification_result=outcome,
            summary=summary,
            checks=checks,
            related_evidence_ids=all_related,
            source_graph_evidence_ids=graph_refs,
            verified_at=ts,
        )
