"""Human-in-the-loop (HITL) containment approval state machine and binding checks."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.exceptions import (
    ConflictError,
    ResourceNotFoundError,
    SafetyPolicyViolationError,
    ValidationError,
)
from resilinet_soc.domain.containment import (
    ApprovalDecisionRecord,
    ContainmentActionRequest,
    ContainmentPolicyDecision,
    compute_action_binding_digest,
)
from resilinet_soc.domain.enums import (
    ApprovalDecision,
    AuditEventType,
    ContainmentActionType,
    ContainmentExecutionMode,
    ContainmentStatus,
    DataOrigin,
    EvidenceSourceType,
    PolicyOutcome,
    RiskTier,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database.models import (
    ContainmentActionRequestORM,
    ContainmentApprovalDecisionORM,
    ContainmentPolicyDecisionORM,
)

_NON_HUMAN_ACTOR_PREFIXES = ("agent:", "llm:", "ollama:", "ai:")
_NON_HUMAN_ACTOR_NAMES = frozenset({"llm", "agent", "auto", "ai", "bot"})


@dataclass(frozen=True, slots=True)
class ActionRequestOutcome:
    """Result of registering or replaying a containment action request."""

    request: ContainmentActionRequest
    created: bool


@dataclass(frozen=True, slots=True)
class ApprovalOutcome:
    """Result of a terminal approval, rejection, or expiry state transition."""

    approval: ApprovalDecisionRecord
    request: ContainmentActionRequest
    evidence_id: str
    created: bool


def _deterministic_id(prefix: str, payload: dict[str, object]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(encoded).hexdigest()[:20]}"


def _orm_request_to_domain(row: ContainmentActionRequestORM) -> ContainmentActionRequest:
    return ContainmentActionRequest(
        action_id=row.action_id,
        incident_id=row.incident_id,
        idempotency_key=row.idempotency_key,
        action_type=ContainmentActionType(row.action_type),
        target_asset_id=row.target_asset_id,
        execution_mode=ContainmentExecutionMode(row.execution_mode),
        risk_assessment_id=row.risk_assessment_id,
        policy_decision_id=row.policy_decision_id,
        risk_score=row.risk_score,
        risk_tier=RiskTier(row.risk_tier),
        requires_human_approval=row.requires_human_approval,
        status=ContainmentStatus(row.status),
        approval_state=ApprovalDecision(row.approval_state),
        binding_digest=row.binding_digest,
        requested_by=row.requested_by,
        advisory_recommendation_id=row.advisory_recommendation_id,
        source_graph_evidence_ids=tuple(row.source_graph_evidence_ids_json),
        expires_at=(
            normalize_utc_timestamp(row.expires_at) if row.expires_at is not None else None
        ),
        requested_at=normalize_utc_timestamp(row.requested_at),
    )


def _orm_approval_to_domain(row: ContainmentApprovalDecisionORM) -> ApprovalDecisionRecord:
    return ApprovalDecisionRecord(
        approval_id=row.approval_id,
        action_id=row.action_id,
        incident_id=row.incident_id,
        decision=ApprovalDecision(row.decision),
        approver_id=row.approver_id,
        rationale=row.rationale,
        action_type=ContainmentActionType(row.action_type),
        target_asset_id=row.target_asset_id,
        risk_assessment_id=row.risk_assessment_id,
        policy_decision_id=row.policy_decision_id,
        binding_digest=row.binding_digest,
        decided_at=normalize_utc_timestamp(row.decided_at),
    )


def verify_request_binding(
    request: ContainmentActionRequest,
    policy_row: ContainmentPolicyDecisionORM | None = None,
) -> str:
    """Verify action request integrity against its canonical digest and policy decision."""
    expected_digest = compute_action_binding_digest(
        incident_id=request.incident_id,
        action_type=request.action_type,
        target_asset_id=request.target_asset_id,
        risk_assessment_id=request.risk_assessment_id,
        policy_decision_id=request.policy_decision_id,
        execution_mode=request.execution_mode,
    )
    if request.binding_digest != expected_digest:
        raise SafetyPolicyViolationError(
            "Containment action or target changed after request creation "
            "(binding digest mismatch).",
            code="APPROVAL_BINDING_MISMATCH",
            details={"action_id": request.action_id},
        )
    if policy_row is not None:
        mismatches: dict[str, tuple[object, object]] = {}
        if request.incident_id != policy_row.incident_id:
            mismatches["incident_id"] = (request.incident_id, policy_row.incident_id)
        if request.action_type.value != policy_row.action_type:
            mismatches["action_type"] = (request.action_type.value, policy_row.action_type)
        if request.target_asset_id != policy_row.target_asset_id:
            mismatches["target_asset_id"] = (
                request.target_asset_id,
                policy_row.target_asset_id,
            )
        if request.risk_assessment_id != policy_row.risk_assessment_id:
            mismatches["risk_assessment_id"] = (
                request.risk_assessment_id,
                policy_row.risk_assessment_id,
            )
        if request.execution_mode.value != policy_row.execution_mode:
            mismatches["execution_mode"] = (
                request.execution_mode.value,
                policy_row.execution_mode,
            )
        if mismatches:
            raise SafetyPolicyViolationError(
                "Containment request diverges from its originating policy decision.",
                code="APPROVAL_BINDING_MISMATCH",
                details={"action_id": request.action_id, "mismatches": mismatches},
            )
    return expected_digest


class HumanApprovalService:
    """Enforces HITL approval state transitions, strict binding, TTL, and auditability."""

    def __init__(
        self,
        *,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()

    @staticmethod
    def _validate_human_approver(approver_id: str) -> str:
        cleaned = approver_id.strip()
        lowered = cleaned.lower()
        if not cleaned:
            raise ValidationError("approver_id cannot be empty.")
        if lowered in _NON_HUMAN_ACTOR_NAMES or lowered.startswith(_NON_HUMAN_ACTOR_PREFIXES):
            raise SafetyPolicyViolationError(
                f"Automated or LLM actor '{approver_id}' cannot grant human approval.",
                code="NON_HUMAN_APPROVER_FORBIDDEN",
                details={"approver_id": approver_id},
            )
        return cleaned

    async def create_action_request(
        self,
        session: AsyncSession,
        policy_decision: ContainmentPolicyDecision,
        *,
        idempotency_key: str,
        requested_by: str = "containment_workflow",
        ttl_seconds: int = 900,
        action_id: str | None = None,
        correlation_id: str | None = None,
        now: datetime | None = None,
    ) -> ActionRequestOutcome:
        """Create an approval-bound containment request from an approved/pending policy."""
        if ttl_seconds < 1:
            raise ValidationError("ttl_seconds must be >= 1.")
        if policy_decision.outcome == PolicyOutcome.DENIED:
            raise SafetyPolicyViolationError(
                "Denied policy decision cannot create a containment action request.",
                code="POLICY_DENIED",
                details={
                    "policy_decision_id": policy_decision.policy_decision_id,
                    "reason_codes": list(policy_decision.reason_codes),
                },
            )
        if policy_decision.execution_mode == ContainmentExecutionMode.PRODUCTION:
            raise SafetyPolicyViolationError(
                "Production containment mode is unavailable in Milestone 5A.",
                code="PRODUCTION_CONTAINMENT_UNAVAILABLE",
            )
        if (
            policy_decision.risk_tier != RiskTier.LOW
            and not policy_decision.requires_human_approval
        ):
            raise SafetyPolicyViolationError(
                "Non-low risk containment must require human approval.",
                code="HITL_REQUIRED_ABOVE_LOW",
            )

        policy_row = await session.get(
            ContainmentPolicyDecisionORM, policy_decision.policy_decision_id
        )
        if policy_row is None:
            raise ResourceNotFoundError(
                f"Policy decision '{policy_decision.policy_decision_id}' must be persisted "
                "before requesting containment."
            )

        existing_by_key = await session.scalar(
            select(ContainmentActionRequestORM).where(
                ContainmentActionRequestORM.idempotency_key == idempotency_key
            )
        )
        expected_digest = compute_action_binding_digest(
            incident_id=policy_decision.incident_id,
            action_type=policy_decision.action_type,
            target_asset_id=policy_decision.target_asset_id,
            risk_assessment_id=policy_decision.risk_assessment_id,
            policy_decision_id=policy_decision.policy_decision_id,
            execution_mode=policy_decision.execution_mode,
        )
        if existing_by_key is not None:
            if existing_by_key.binding_digest != expected_digest:
                raise ConflictError(
                    f"Idempotency key '{idempotency_key}' already bound to a different "
                    "containment action or target.",
                    code="IDEMPOTENCY_KEY_CONFLICT",
                )
            return ActionRequestOutcome(
                request=_orm_request_to_domain(existing_by_key),
                created=False,
            )

        created_at = normalize_utc_timestamp(now) if now is not None else datetime.now(UTC)
        resolved_action_id = action_id or _deterministic_id(
            "act",
            {
                "idempotency_key": idempotency_key,
                "policy_decision_id": policy_decision.policy_decision_id,
                "binding_digest": expected_digest,
            },
        )
        requires_approval = policy_decision.requires_human_approval or (
            policy_decision.risk_tier != RiskTier.LOW
        )
        initial_status = (
            ContainmentStatus.PENDING_APPROVAL
            if requires_approval
            else ContainmentStatus.APPROVED
        )
        expires_at = (created_at + timedelta(seconds=ttl_seconds)) if requires_approval else None

        domain_req = ContainmentActionRequest(
            action_id=resolved_action_id,
            incident_id=policy_decision.incident_id,
            idempotency_key=idempotency_key,
            action_type=policy_decision.action_type,
            target_asset_id=policy_decision.target_asset_id,
            execution_mode=policy_decision.execution_mode,
            risk_assessment_id=policy_decision.risk_assessment_id,
            policy_decision_id=policy_decision.policy_decision_id,
            risk_score=policy_decision.risk_score,
            risk_tier=policy_decision.risk_tier,
            requires_human_approval=requires_approval,
            status=initial_status,
            approval_state=ApprovalDecision.PENDING,
            binding_digest=expected_digest,
            requested_by=requested_by,
            advisory_recommendation_id=policy_decision.advisory_recommendation_id,
            source_graph_evidence_ids=policy_decision.source_graph_evidence_ids,
            expires_at=expires_at,
            requested_at=created_at,
        )

        orm_row = ContainmentActionRequestORM(
            action_id=domain_req.action_id,
            incident_id=domain_req.incident_id,
            idempotency_key=domain_req.idempotency_key,
            action_type=domain_req.action_type.value,
            target_asset_id=domain_req.target_asset_id,
            execution_mode=domain_req.execution_mode.value,
            risk_assessment_id=domain_req.risk_assessment_id,
            policy_decision_id=domain_req.policy_decision_id,
            risk_score=domain_req.risk_score,
            risk_tier=domain_req.risk_tier.value,
            requires_human_approval=domain_req.requires_human_approval,
            status=domain_req.status.value,
            approval_state=domain_req.approval_state.value,
            binding_digest=expected_digest,
            requested_by=domain_req.requested_by,
            advisory_recommendation_id=domain_req.advisory_recommendation_id,
            source_graph_evidence_ids_json=list(domain_req.source_graph_evidence_ids),
            expires_at=domain_req.expires_at,
            requested_at=domain_req.requested_at,
            updated_at=domain_req.requested_at,
        )
        session.add(orm_row)
        await session.flush()

        if requires_approval:
            risk_ev = f"ev-risk-{domain_req.risk_assessment_id}"
            pol_ev = policy_row.evidence_id or f"ev-pol-{domain_req.policy_decision_id}"
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.APPROVAL_REQUESTED,
                    actor=requested_by,
                    incident_id=domain_req.incident_id,
                    entity_type="containment_action_request",
                    entity_id=domain_req.action_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"Human approval requested for '{domain_req.action_type.value}' on "
                        f"'{domain_req.target_asset_id}' ({domain_req.risk_tier.value} risk)."
                    ),
                    details={
                        "action_id": domain_req.action_id,
                        "action_type": domain_req.action_type.value,
                        "target_asset_id": domain_req.target_asset_id,
                        "risk_assessment_id": domain_req.risk_assessment_id,
                        "policy_decision_id": domain_req.policy_decision_id,
                        "binding_digest": expected_digest,
                        "expires_at": (
                            domain_req.expires_at.isoformat()
                            if domain_req.expires_at is not None
                            else None
                        ),
                    },
                    evidence_refs=(pol_ev, risk_ev, *domain_req.source_graph_evidence_ids),
                ),
            )

        return ActionRequestOutcome(request=domain_req, created=True)

    async def get_action_request(
        self, session: AsyncSession, action_id: str
    ) -> ContainmentActionRequest | None:
        row = await session.get(ContainmentActionRequestORM, action_id)
        return _orm_request_to_domain(row) if row is not None else None

    async def get_approval_decision(
        self, session: AsyncSession, action_id: str
    ) -> ApprovalDecisionRecord | None:
        row = await session.scalar(
            select(ContainmentApprovalDecisionORM).where(
                ContainmentApprovalDecisionORM.action_id == action_id
            )
        )
        return _orm_approval_to_domain(row) if row is not None else None

    async def decide(
        self,
        session: AsyncSession,
        *,
        action_id: str,
        decision: ApprovalDecision,
        approver_id: str,
        rationale: str,
        expected_action_type: ContainmentActionType | None = None,
        expected_target_asset_id: str | None = None,
        expected_risk_assessment_id: str | None = None,
        expected_policy_decision_id: str | None = None,
        expected_binding_digest: str | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalOutcome:
        """Record a terminal human approval or rejection bound strictly to request context."""
        if decision not in (ApprovalDecision.APPROVED, ApprovalDecision.REJECTED):
            raise ValidationError(
                f"Invalid human decision '{decision.value}'; expected 'approved' or 'rejected'."
            )
        cleaned_approver = self._validate_human_approver(approver_id)
        cleaned_rationale = rationale.strip()
        if not cleaned_rationale:
            raise ValidationError("Approval rationale cannot be empty.")

        req_row = await session.get(ContainmentActionRequestORM, action_id)
        if req_row is None:
            raise ResourceNotFoundError(f"Containment action request '{action_id}' not found.")

        policy_row = await session.get(
            ContainmentPolicyDecisionORM, req_row.policy_decision_id
        )
        if policy_row is None:
            raise ResourceNotFoundError(
                f"Originating policy decision '{req_row.policy_decision_id}' not found."
            )

        current_request = _orm_request_to_domain(req_row)
        expected_digest = verify_request_binding(current_request, policy_row)

        if policy_row.outcome == PolicyOutcome.DENIED.value:
            raise SafetyPolicyViolationError(
                "Cannot approve a containment request whose policy outcome is denied.",
                code="POLICY_DENIED",
            )

        # Reject approval if caller expectations diverge from persisted request binding
        if (
            (
                expected_action_type is not None
                and expected_action_type != current_request.action_type
            )
            or (
                expected_target_asset_id is not None
                and expected_target_asset_id.strip() != current_request.target_asset_id
            )
            or (
                expected_risk_assessment_id is not None
                and expected_risk_assessment_id.strip() != current_request.risk_assessment_id
            )
            or (
                expected_policy_decision_id is not None
                and expected_policy_decision_id.strip() != current_request.policy_decision_id
            )
            or (
                expected_binding_digest is not None
                and expected_binding_digest != expected_digest
            )
        ):
            raise SafetyPolicyViolationError(
                "Approval rejected: action, target, assessment, or policy binding changed.",
                code="APPROVAL_BINDING_MISMATCH",
                details={"action_id": action_id},
            )

        # Guard against replay / duplicate transitions
        existing_approval = await session.scalar(
            select(ContainmentApprovalDecisionORM).where(
                ContainmentApprovalDecisionORM.action_id == action_id
            )
        )
        if req_row.approval_state == ApprovalDecision.EXPIRED.value or (
            existing_approval is not None
            and existing_approval.decision == ApprovalDecision.EXPIRED.value
        ):
            raise SafetyPolicyViolationError(
                f"Approval request '{action_id}' has expired and cannot be replayed.",
                code="APPROVAL_EXPIRED",
            )
        if (
            req_row.approval_state != ApprovalDecision.PENDING.value
            or existing_approval is not None
        ):
            raise ConflictError(
                f"Duplicate or replayed approval rejected for '{action_id}' "
                f"(current state='{req_row.approval_state}').",
                code="APPROVAL_ALREADY_DECIDED",
            )

        decided_at = normalize_utc_timestamp(now) if now is not None else datetime.now(UTC)
        if req_row.expires_at is not None and decided_at >= normalize_utc_timestamp(
            req_row.expires_at
        ):
            raise SafetyPolicyViolationError(
                f"Approval request '{action_id}' expired at "
                f"{normalize_utc_timestamp(req_row.expires_at).isoformat()}.",
                code="APPROVAL_EXPIRED",
            )

        new_status = (
            ContainmentStatus.APPROVED
            if decision == ApprovalDecision.APPROVED
            else ContainmentStatus.REJECTED
        )
        update_stmt = (
            update(ContainmentActionRequestORM)
            .where(
                ContainmentActionRequestORM.action_id == action_id,
                ContainmentActionRequestORM.approval_state == ApprovalDecision.PENDING.value,
            )
            .values(
                approval_state=decision.value,
                status=new_status.value,
                updated_at=decided_at,
            )
        )
        res = await session.execute(update_stmt)
        if res.rowcount != 1:  # type: ignore[attr-defined]
            raise ConflictError(
                f"Concurrent approval conflict detected for '{action_id}'.",
                code="APPROVAL_ALREADY_DECIDED",
            )

        approval_id = _deterministic_id(
            "apr",
            {
                "action_id": action_id,
                "decision": decision.value,
                "binding_digest": expected_digest,
            },
        )
        approval_record = ApprovalDecisionRecord(
            approval_id=approval_id,
            action_id=action_id,
            incident_id=current_request.incident_id,
            decision=decision,
            approver_id=cleaned_approver,
            rationale=cleaned_rationale,
            action_type=current_request.action_type,
            target_asset_id=current_request.target_asset_id,
            risk_assessment_id=current_request.risk_assessment_id,
            policy_decision_id=current_request.policy_decision_id,
            binding_digest=expected_digest,
            decided_at=decided_at,
        )

        ev_id = f"ev-apr-{approval_id}"
        risk_ev = f"ev-risk-{current_request.risk_assessment_id}"
        pol_ev = policy_row.evidence_id or f"ev-pol-{current_request.policy_decision_id}"

        ev_item = EvidenceItem(
            evidence_id=ev_id,
            source_type=EvidenceSourceType.APPROVAL_DECISION,
            source_ref=f"approval_decision:{approval_id}",
            incident_id=current_request.incident_id,
            content=(
                f"Analyst '{cleaned_approver}' {decision.value} containment action "
                f"'{current_request.action_type.value}' on '{current_request.target_asset_id}': "
                f"{cleaned_rationale}"
            ),
            confidence=1.0,
            reliability=1.0,
            provenance=f"containment:hitl_approval:{cleaned_approver}",
            data_origin=data_origin,
        )
        stored_ev, _ = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="observed_fact",
            metadata={
                "approval_id": approval_id,
                "action_id": action_id,
                "decision": decision.value,
                "approver_id": cleaned_approver,
                "rationale": cleaned_rationale,
                "action_type": current_request.action_type.value,
                "target_asset_id": current_request.target_asset_id,
                "risk_assessment_id": current_request.risk_assessment_id,
                "policy_decision_id": current_request.policy_decision_id,
                "binding_digest": expected_digest,
                "risk_evidence_id": risk_ev,
                "policy_evidence_id": pol_ev,
                "source_graph_evidence_ids": list(current_request.source_graph_evidence_ids),
            },
        )

        approval_orm = ContainmentApprovalDecisionORM(
            approval_id=approval_id,
            action_id=action_id,
            incident_id=current_request.incident_id,
            decision=decision.value,
            approver_id=cleaned_approver,
            rationale=cleaned_rationale,
            action_type=current_request.action_type.value,
            target_asset_id=current_request.target_asset_id,
            risk_assessment_id=current_request.risk_assessment_id,
            policy_decision_id=current_request.policy_decision_id,
            binding_digest=expected_digest,
            evidence_id=stored_ev.item.evidence_id,
            decided_at=decided_at,
        )
        session.add(approval_orm)
        await session.flush()

        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.APPROVAL_DECIDED,
                actor=cleaned_approver,
                incident_id=current_request.incident_id,
                entity_type="containment_approval",
                entity_id=approval_id,
                correlation_id=correlation_id,
                summary=(
                    f"Human approver '{cleaned_approver}' marked '{action_id}' as "
                    f"'{decision.value}' for '{current_request.action_type.value}' on "
                    f"'{current_request.target_asset_id}'."
                ),
                details={
                    "approval_id": approval_id,
                    "action_id": action_id,
                    "decision": decision.value,
                    "action_type": current_request.action_type.value,
                    "target_asset_id": current_request.target_asset_id,
                    "risk_assessment_id": current_request.risk_assessment_id,
                    "policy_decision_id": current_request.policy_decision_id,
                    "binding_digest": expected_digest,
                    "rationale": cleaned_rationale,
                },
                evidence_refs=(
                    stored_ev.item.evidence_id,
                    pol_ev,
                    risk_ev,
                    *current_request.source_graph_evidence_ids,
                ),
            ),
        )

        updated_request = current_request.model_copy(
            update={"approval_state": decision, "status": new_status}
        )
        return ApprovalOutcome(
            approval=approval_record,
            request=updated_request,
            evidence_id=stored_ev.item.evidence_id,
            created=True,
        )

    async def expire_request(
        self,
        session: AsyncSession,
        action_id: str,
        *,
        now: datetime | None = None,
        reason: str = "Approval request TTL elapsed without analyst decision.",
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
    ) -> ApprovalOutcome:
        """Transition an elapsed pending approval request to EXPIRED safely and auditable."""
        req_row = await session.get(ContainmentActionRequestORM, action_id)
        if req_row is None:
            raise ResourceNotFoundError(f"Containment action request '{action_id}' not found.")

        existing_approval = await session.scalar(
            select(ContainmentApprovalDecisionORM).where(
                ContainmentApprovalDecisionORM.action_id == action_id
            )
        )
        current_request = _orm_request_to_domain(req_row)
        if existing_approval is not None:
            if existing_approval.decision == ApprovalDecision.EXPIRED.value:
                fallback_ev_id = f"ev-apr-{existing_approval.approval_id}"
                return ApprovalOutcome(
                    approval=_orm_approval_to_domain(existing_approval),
                    request=current_request,
                    evidence_id=existing_approval.evidence_id or fallback_ev_id,
                    created=False,
                )
            raise ConflictError(
                f"Cannot expire action '{action_id}'; already decided as "
                f"'{existing_approval.decision}'.",
                code="APPROVAL_ALREADY_DECIDED",
            )

        if req_row.approval_state != ApprovalDecision.PENDING.value:
            raise ConflictError(
                f"Cannot expire action '{action_id}'; current state is '{req_row.approval_state}'.",
                code="APPROVAL_ALREADY_DECIDED",
            )

        current_time = normalize_utc_timestamp(now) if now is not None else datetime.now(UTC)
        if req_row.expires_at is not None and current_time < normalize_utc_timestamp(
            req_row.expires_at
        ):
            raise ConflictError(
                f"Approval request '{action_id}' has not yet reached expires_at.",
                code="APPROVAL_NOT_YET_EXPIRED",
            )

        policy_row = await session.get(
            ContainmentPolicyDecisionORM, req_row.policy_decision_id
        )
        expected_digest = verify_request_binding(current_request, policy_row)

        update_stmt = (
            update(ContainmentActionRequestORM)
            .where(
                ContainmentActionRequestORM.action_id == action_id,
                ContainmentActionRequestORM.approval_state == ApprovalDecision.PENDING.value,
            )
            .values(
                approval_state=ApprovalDecision.EXPIRED.value,
                status=ContainmentStatus.REJECTED.value,
                updated_at=current_time,
            )
        )
        res = await session.execute(update_stmt)
        if res.rowcount != 1:  # type: ignore[attr-defined]
            raise ConflictError(
                f"Concurrent approval transition occurred for '{action_id}'.",
                code="APPROVAL_ALREADY_DECIDED",
            )

        approval_id = _deterministic_id(
            "apr",
            {
                "action_id": action_id,
                "decision": ApprovalDecision.EXPIRED.value,
                "binding_digest": expected_digest,
            },
        )
        approval_record = ApprovalDecisionRecord(
            approval_id=approval_id,
            action_id=action_id,
            incident_id=current_request.incident_id,
            decision=ApprovalDecision.EXPIRED,
            approver_id="system:approval_ttl",
            rationale=reason,
            action_type=current_request.action_type,
            target_asset_id=current_request.target_asset_id,
            risk_assessment_id=current_request.risk_assessment_id,
            policy_decision_id=current_request.policy_decision_id,
            binding_digest=expected_digest,
            decided_at=current_time,
        )

        ev_id = f"ev-apr-{approval_id}"
        risk_ev = f"ev-risk-{current_request.risk_assessment_id}"
        pol_ev = (
            policy_row.evidence_id
            if policy_row is not None and policy_row.evidence_id
            else f"ev-pol-{current_request.policy_decision_id}"
        )
        ev_item = EvidenceItem(
            evidence_id=ev_id,
            source_type=EvidenceSourceType.APPROVAL_DECISION,
            source_ref=f"approval_decision:{approval_id}",
            incident_id=current_request.incident_id,
            content=(
                f"Approval request '{action_id}' for '{current_request.action_type.value}' "
                f"on '{current_request.target_asset_id}' expired: {reason}"
            ),
            confidence=1.0,
            reliability=1.0,
            provenance="containment:hitl_approval_ttl",
            data_origin=data_origin,
        )
        stored_ev, _ = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="observed_fact",
            metadata={
                "approval_id": approval_id,
                "action_id": action_id,
                "decision": ApprovalDecision.EXPIRED.value,
                "approver_id": "system:approval_ttl",
                "rationale": reason,
                "binding_digest": expected_digest,
                "risk_assessment_id": current_request.risk_assessment_id,
                "policy_decision_id": current_request.policy_decision_id,
                "source_graph_evidence_ids": list(current_request.source_graph_evidence_ids),
            },
        )

        approval_orm = ContainmentApprovalDecisionORM(
            approval_id=approval_id,
            action_id=action_id,
            incident_id=current_request.incident_id,
            decision=ApprovalDecision.EXPIRED.value,
            approver_id="system:approval_ttl",
            rationale=reason,
            action_type=current_request.action_type.value,
            target_asset_id=current_request.target_asset_id,
            risk_assessment_id=current_request.risk_assessment_id,
            policy_decision_id=current_request.policy_decision_id,
            binding_digest=expected_digest,
            evidence_id=stored_ev.item.evidence_id,
            decided_at=current_time,
        )
        session.add(approval_orm)
        await session.flush()

        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.APPROVAL_DECIDED,
                actor="system:approval_ttl",
                incident_id=current_request.incident_id,
                entity_type="containment_approval",
                entity_id=approval_id,
                correlation_id=correlation_id,
                summary=f"Approval request '{action_id}' expired without decision.",
                details={
                    "approval_id": approval_id,
                    "action_id": action_id,
                    "decision": ApprovalDecision.EXPIRED.value,
                    "binding_digest": expected_digest,
                },
                evidence_refs=(
                    stored_ev.item.evidence_id,
                    pol_ev,
                    risk_ev,
                    *current_request.source_graph_evidence_ids,
                ),
            ),
        )

        updated_request = current_request.model_copy(
            update={
                "approval_state": ApprovalDecision.EXPIRED,
                "status": ContainmentStatus.REJECTED,
            }
        )
        return ApprovalOutcome(
            approval=approval_record,
            request=updated_request,
            evidence_id=stored_ev.item.evidence_id,
            created=True,
        )
