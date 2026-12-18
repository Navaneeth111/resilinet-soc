"""Dry-run/simulation-only containment executor over an explicit action allowlist."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.domain.containment import (
    ContainmentActionRequest,
    ContainmentExecutionRecord,
)
from resilinet_soc.domain.enums import (
    ContainmentActionType,
    ContainmentExecutionMode,
    ContainmentStatus,
)


@dataclass(frozen=True, slots=True)
class SimulationActionSpec:
    """Dry-run specification for an allowlisted simulation containment action."""

    action_type: ContainmentActionType
    simulated_effect: str
    expected_state: str
    rollback_supported: bool = True
    rollback_action: str = "revert_simulated_control"


SIMULATION_ACTION_SPECS: dict[ContainmentActionType, SimulationActionSpec] = {
    ContainmentActionType.ISOLATE_HOST_SIM: SimulationActionSpec(
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        simulated_effect="Simulate host micro-segmentation isolation on virtual quarantine VLAN",
        expected_state="host_isolated_simulated",
        rollback_supported=True,
        rollback_action="restore_host_virtual_segment",
    ),
    ContainmentActionType.BLOCK_IP_SIM: SimulationActionSpec(
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        simulated_effect="Simulate perimeter firewall deny rule insertion for indicator IP",
        expected_state="ip_blocked_simulated",
        rollback_supported=True,
        rollback_action="remove_simulated_firewall_deny",
    ),
    ContainmentActionType.DISABLE_ACCOUNT_SIM: SimulationActionSpec(
        action_type=ContainmentActionType.DISABLE_ACCOUNT_SIM,
        simulated_effect="Simulate identity provider session revocation and account suspension",
        expected_state="account_disabled_simulated",
        rollback_supported=True,
        rollback_action="reenable_simulated_account",
    ),
    ContainmentActionType.THROTTLE_SERVICE_SIM: SimulationActionSpec(
        action_type=ContainmentActionType.THROTTLE_SERVICE_SIM,
        simulated_effect="Simulate rate-limiting policy on exposed application service",
        expected_state="service_throttled_simulated",
        rollback_supported=True,
        rollback_action="remove_simulated_rate_limit",
    ),
    ContainmentActionType.QUARANTINE_SUBNET_SIM: SimulationActionSpec(
        action_type=ContainmentActionType.QUARANTINE_SUBNET_SIM,
        simulated_effect="Simulate lateral-movement ACL quarantine on affected subnet",
        expected_state="subnet_quarantined_simulated",
        rollback_supported=True,
        rollback_action="restore_simulated_subnet_acl",
    ),
    ContainmentActionType.NOOP_OBSERVE: SimulationActionSpec(
        action_type=ContainmentActionType.NOOP_OBSERVE,
        simulated_effect="Record passive observation state without altering simulated controls",
        expected_state="observing_only",
        rollback_supported=False,
        rollback_action="none",
    ),
}


@dataclass(frozen=True, slots=True)
class SimulatedTargetProfile:
    """Configurable simulated target behavior for deterministic testing."""

    target_asset_id: str
    simulate_failure: bool = False
    failure_reason: str = "Simulated target control plane unreachable."
    telemetry_available: bool = True
    observed_post_state_override: str | None = None


class ContainmentExecutorProtocol(Protocol):
    """Abstract executor interface keeping production adapters strictly disabled in 5A."""

    async def execute_simulation(
        self,
        request: ContainmentActionRequest,
        *,
        approval_id: str | None = None,
        now: datetime | None = None,
    ) -> ContainmentExecutionRecord: ...


def _deterministic_execution_id(request: ContainmentActionRequest) -> str:
    canonical = {
        "action_id": request.action_id,
        "idempotency_key": request.idempotency_key,
        "binding_digest": request.binding_digest,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"exec-{hashlib.sha256(encoded).hexdigest()[:20]}"


class SimulationContainmentAdapter:
    """Dry-run containment simulator executing zero OS commands or real infra edits."""

    def __init__(
        self,
        *,
        allowed_actions: frozenset[ContainmentActionType] | None = None,
        target_profiles: dict[str, SimulatedTargetProfile] | None = None,
    ) -> None:
        self._allowed_actions = (
            allowed_actions
            if allowed_actions is not None
            else frozenset(SIMULATION_ACTION_SPECS.keys())
        )
        self._target_profiles: dict[str, SimulatedTargetProfile] = dict(target_profiles or {})

    def register_target_profile(self, profile: SimulatedTargetProfile) -> None:
        """Configure deterministic simulated behavior for a simulated target asset."""
        self._target_profiles[profile.target_asset_id] = profile

    @property
    def allowed_actions(self) -> frozenset[ContainmentActionType]:
        return self._allowed_actions

    async def execute_simulation(
        self,
        request: ContainmentActionRequest,
        *,
        approval_id: str | None = None,
        now: datetime | None = None,
    ) -> ContainmentExecutionRecord:
        """Execute a deterministic dry-run simulation over allowlisted actions only."""
        if request.execution_mode == ContainmentExecutionMode.PRODUCTION:
            raise SafetyPolicyViolationError(
                "Production containment execution is disabled in Milestone 5A; only dry-run "
                "simulation is permitted.",
                code="PRODUCTION_CONTAINMENT_UNAVAILABLE",
                details={"action_id": request.action_id},
            )
        if request.action_type not in self._allowed_actions:
            raise SafetyPolicyViolationError(
                f"Action '{request.action_type.value}' is not enabled in simulation allowlist.",
                code="ACTION_NOT_ALLOWLISTED",
                details={"action_type": request.action_type.value},
            )

        spec = SIMULATION_ACTION_SPECS[request.action_type]
        profile = self._target_profiles.get(request.target_asset_id)
        ts = normalize_utc_timestamp(now) if now is not None else datetime.now(UTC)
        execution_id = _deterministic_execution_id(request)

        if profile is not None and profile.simulate_failure:
            return ContainmentExecutionRecord(
                execution_id=execution_id,
                action_id=request.action_id,
                incident_id=request.incident_id,
                idempotency_key=request.idempotency_key,
                action_type=request.action_type,
                target_asset_id=request.target_asset_id,
                risk_assessment_id=request.risk_assessment_id,
                policy_decision_id=request.policy_decision_id,
                approval_id=approval_id,
                status=ContainmentStatus.FAILED,
                execution_mode=ContainmentExecutionMode.SIMULATION,
                is_simulated=True,
                rollback_supported=False,
                rollback_reference=None,
                simulated_outcome={
                    "simulation_only": True,
                    "os_command_executed": False,
                    "command_executed": None,
                    "action_type": request.action_type.value,
                    "target_asset_id": request.target_asset_id,
                    "simulated_effect": spec.simulated_effect,
                    "expected_post_state": spec.expected_state,
                    "observed_post_state": (
                        profile.observed_post_state_override
                        if profile.observed_post_state_override is not None
                        else "unchanged"
                    ),
                    "effect_applied": False,
                    "telemetry_available": profile.telemetry_available,
                    "failure_reason": profile.failure_reason,
                },
                started_at=ts,
                completed_at=ts,
                error_message=profile.failure_reason,
            )

        telemetry_ok = True if profile is None else profile.telemetry_available
        if not telemetry_ok:
            observed_state: str | None = (
                profile.observed_post_state_override if profile is not None else None
            )
        elif profile is not None and profile.observed_post_state_override is not None:
            observed_state = profile.observed_post_state_override
        else:
            observed_state = spec.expected_state

        rollback_ref = f"sim-rb-{request.action_id}" if spec.rollback_supported else None
        return ContainmentExecutionRecord(
            execution_id=execution_id,
            action_id=request.action_id,
            incident_id=request.incident_id,
            idempotency_key=request.idempotency_key,
            action_type=request.action_type,
            target_asset_id=request.target_asset_id,
            risk_assessment_id=request.risk_assessment_id,
            policy_decision_id=request.policy_decision_id,
            approval_id=approval_id,
            status=ContainmentStatus.EXECUTED,
            execution_mode=ContainmentExecutionMode.SIMULATION,
            is_simulated=True,
            rollback_supported=spec.rollback_supported,
            rollback_reference=rollback_ref,
            simulated_outcome={
                "simulation_only": True,
                "os_command_executed": False,
                "command_executed": None,
                "action_type": request.action_type.value,
                "target_asset_id": request.target_asset_id,
                "simulated_effect": spec.simulated_effect,
                "rollback_action": spec.rollback_action,
                "expected_post_state": spec.expected_state,
                "observed_post_state": observed_state,
                "effect_applied": True,
                "telemetry_available": telemetry_ok,
            },
            started_at=ts,
            completed_at=ts,
            error_message=None,
        )
