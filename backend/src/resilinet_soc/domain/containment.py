"""Controlled incident containment, HITL approval, and verification domain models."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from resilinet_soc.domain.enums import (
    AgentRole,
    ApprovalDecision,
    ContainmentActionType,
    ContainmentExecutionMode,
    ContainmentStatus,
    PolicyOutcome,
    RiskTier,
    VerificationOutcome,
)
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


def compute_action_binding_digest(
    *,
    incident_id: str,
    action_type: ContainmentActionType,
    target_asset_id: str,
    risk_assessment_id: str,
    policy_decision_id: str,
    execution_mode: ContainmentExecutionMode,
) -> str:
    """Compute canonical SHA-256 digest binding action, target, risk, and policy."""
    canonical = {
        "incident_id": incident_id,
        "action_type": action_type.value,
        "target_asset_id": target_asset_id,
        "risk_assessment_id": risk_assessment_id,
        "policy_decision_id": policy_decision_id,
        "execution_mode": execution_mode.value,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AdvisoryActionRecommendation(DomainModel):
    """Non-binding LLM containment recommendation (never executes or overrides policy)."""

    recommendation_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    suggested_action_type: ContainmentActionType
    target_asset_id: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    recommended_by: AgentRole
    advisory_only: Literal[True] = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("created_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class ContainmentPolicyDecision(DomainModel):
    """Deterministic policy-engine evaluation decoupled from LLM reasoning."""

    policy_decision_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    risk_assessment_id: str = Field(..., min_length=3, max_length=128)
    action_type: ContainmentActionType
    target_asset_id: str = Field(default="unspecified", min_length=1, max_length=128)
    execution_mode: ContainmentExecutionMode = ContainmentExecutionMode.SIMULATION
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_tier: RiskTier
    allowlisted: bool = True
    auto_execution_permitted: bool = False
    requires_human_approval: bool = True
    outcome: PolicyOutcome = PolicyOutcome.REQUIRES_HUMAN_APPROVAL
    policy_version: str = Field(
        default="resilinet-containment-policy-v1.0", min_length=1, max_length=64
    )
    policy_reason: str = Field(..., min_length=1)
    reason_codes: tuple[str, ...] = Field(default=())
    evaluated_input_refs: dict[str, Any] = Field(default_factory=dict)
    source_graph_evidence_ids: tuple[str, ...] = Field(default=())
    advisory_recommendation_id: str | None = Field(default=None, max_length=128)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("evaluated_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @model_validator(mode="after")
    def enforce_deterministic_policy_gate(self) -> "ContainmentPolicyDecision":
        if not self.allowlisted and self.auto_execution_permitted:
            raise ValueError("Non-allowlisted actions can never be auto-executed.")
        if self.outcome == PolicyOutcome.DENIED and self.auto_execution_permitted:
            raise ValueError("Denied policy decisions can never permit auto-execution.")
        if self.outcome == PolicyOutcome.ALLOWED and not self.allowlisted:
            raise ValueError("Non-allowlisted actions cannot have outcome 'allowed'.")
        if self.risk_tier != RiskTier.LOW:
            if self.auto_execution_permitted:
                raise ValueError(
                    "Deterministic policy forbids automatic containment above 'low' risk."
                )
            if not self.requires_human_approval:
                raise ValueError(
                    "Deterministic policy requires human approval above 'low' risk."
                )
            if self.outcome == PolicyOutcome.ALLOWED:
                raise ValueError(
                    "Policy outcome 'allowed' is forbidden above 'low' risk."
                )
        return self


class ContainmentActionRequest(DomainModel):
    """Allowlisted containment proposal bound to deterministic risk, policy, and idempotency."""

    action_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    idempotency_key: str = Field(..., min_length=8, max_length=128)
    action_type: ContainmentActionType
    target_asset_id: str = Field(..., min_length=1, max_length=128)
    execution_mode: ContainmentExecutionMode = ContainmentExecutionMode.SIMULATION
    risk_assessment_id: str = Field(..., min_length=3, max_length=128)
    policy_decision_id: str = Field(..., min_length=3, max_length=128)
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_tier: RiskTier
    requires_human_approval: bool = True
    status: ContainmentStatus = ContainmentStatus.PENDING_APPROVAL
    approval_state: ApprovalDecision = ApprovalDecision.PENDING
    binding_digest: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    requested_by: str = Field(..., min_length=1, max_length=128)
    advisory_recommendation_id: str | None = Field(default=None, max_length=128)
    source_graph_evidence_ids: tuple[str, ...] = Field(default=())
    expires_at: datetime | None = None
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("requested_at", "expires_at")
    @classmethod
    def normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value) if value is not None else None

    @model_validator(mode="after")
    def enforce_hitl_for_non_low_risk(self) -> "ContainmentActionRequest":
        if self.risk_tier != RiskTier.LOW and not self.requires_human_approval:
            raise ValueError(
                "Containment actions with risk_tier above 'low' must require human approval."
            )
        if self.binding_digest is None:
            self.binding_digest = compute_action_binding_digest(
                incident_id=self.incident_id,
                action_type=self.action_type,
                target_asset_id=self.target_asset_id,
                risk_assessment_id=self.risk_assessment_id,
                policy_decision_id=self.policy_decision_id,
                execution_mode=self.execution_mode,
            )
        return self


class ApprovalDecisionRecord(DomainModel):
    """Immutable analyst approval, rejection, or expiry decision record."""

    approval_id: str = Field(..., min_length=3, max_length=128)
    action_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    decision: ApprovalDecision
    approver_id: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1)
    action_type: ContainmentActionType | None = None
    target_asset_id: str | None = Field(default=None, min_length=1, max_length=128)
    risk_assessment_id: str | None = Field(default=None, min_length=3, max_length=128)
    policy_decision_id: str | None = Field(default=None, min_length=3, max_length=128)
    binding_digest: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("decided_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class ContainmentExecutionRecord(DomainModel):
    """Execution history and rollback metadata for a containment action."""

    execution_id: str = Field(..., min_length=3, max_length=128)
    action_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    idempotency_key: str = Field(..., min_length=8, max_length=128)
    action_type: ContainmentActionType | None = None
    target_asset_id: str | None = Field(default=None, max_length=128)
    risk_assessment_id: str | None = Field(default=None, max_length=128)
    policy_decision_id: str | None = Field(default=None, max_length=128)
    approval_id: str | None = Field(default=None, max_length=128)
    status: ContainmentStatus
    execution_mode: ContainmentExecutionMode
    is_simulated: bool = True
    rollback_supported: bool = True
    rollback_reference: str | None = Field(default=None, max_length=128)
    simulated_outcome: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    error_message: str | None = None

    @field_validator("started_at", "completed_at")
    @classmethod
    def normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value) if value is not None else None


class ResponseVerificationRecord(DomainModel):
    """Post-containment outcome verification linking action, approval, and evidence."""

    verification_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    action_id: str = Field(..., min_length=3, max_length=128)
    approval_id: str | None = Field(default=None, max_length=128)
    execution_id: str = Field(..., min_length=3, max_length=128)
    requested_action: ContainmentActionType
    target_asset_id: str | None = Field(default=None, max_length=128)
    risk_assessment_id: str | None = Field(default=None, max_length=128)
    policy_decision_id: str | None = Field(default=None, max_length=128)
    approval_decision: ApprovalDecision
    execution_result: ContainmentStatus
    verification_result: VerificationOutcome
    summary: str = Field(..., min_length=1)
    checks: list[dict[str, Any]] = Field(default_factory=list)
    related_evidence_ids: list[str] = Field(default_factory=list)
    source_graph_evidence_ids: tuple[str, ...] = Field(default=())
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("verified_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
