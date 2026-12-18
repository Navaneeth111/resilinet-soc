"""Application service orchestrating containment policy, HITL approvals, and simulation."""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.containment.approval import (
    ActionRequestOutcome,
    ApprovalOutcome,
    HumanApprovalService,
    verify_request_binding,
)
from resilinet_soc.containment.policy import ContainmentPolicyEvaluator
from resilinet_soc.containment.simulator import (
    ContainmentExecutorProtocol,
    SimulationContainmentAdapter,
)
from resilinet_soc.core.config import RiskSettings, SafetySettings
from resilinet_soc.core.exceptions import (
    ConflictError,
    ResourceNotFoundError,
    SafetyPolicyViolationError,
)
from resilinet_soc.domain.containment import (
    AdvisoryActionRecommendation,
    ContainmentActionRequest,
    ContainmentExecutionRecord,
    ContainmentPolicyDecision,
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
from resilinet_soc.domain.risk import BlastRadiusAssessment
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database.models import (
    ContainmentActionRequestORM,
    ContainmentApprovalDecisionORM,
    ContainmentExecutionORM,
    ContainmentPolicyDecisionORM,
)


@dataclass(frozen=True, slots=True)
class PolicyEvaluationOutcome:
    """Persisted deterministic policy evaluation paired with its Evidence ID."""

    decision: ContainmentPolicyDecision
    evidence_id: str
    created: bool


@dataclass(frozen=True, slots=True)
class ContainmentExecutionOutcome:
    """Result of executing or idempotently replaying a simulated containment action."""

    execution: ContainmentExecutionRecord
    evidence_id: str
    created: bool
    idempotent_replay: bool = False


def _orm_execution_to_domain(row: ContainmentExecutionORM) -> ContainmentExecutionRecord:
    return ContainmentExecutionRecord(
        execution_id=row.execution_id,
        action_id=row.action_id,
        incident_id=row.incident_id,
        idempotency_key=row.idempotency_key,
        action_type=ContainmentActionType(row.action_type),
        target_asset_id=row.target_asset_id,
        risk_assessment_id=row.risk_assessment_id,
        policy_decision_id=row.policy_decision_id,
        approval_id=row.approval_id,
        status=ContainmentStatus(row.status),
        execution_mode=ContainmentExecutionMode(row.execution_mode),
        is_simulated=row.is_simulated,
        rollback_supported=row.rollback_supported,
        rollback_reference=row.rollback_reference,
        simulated_outcome=dict(row.simulated_outcome_json),
        started_at=normalize_utc_timestamp(row.started_at),
        completed_at=(
            normalize_utc_timestamp(row.completed_at)
            if row.completed_at is not None
            else None
        ),
        error_message=row.error_message,
    )


class ContainmentWorkflowService:
    """Coordinates policy evaluation, HITL approval, dry-run simulation, Evidence, and audit."""

    def __init__(
        self,
        *,
        safety_settings: SafetySettings | None = None,
        risk_settings: RiskSettings | None = None,
        policy_evaluator: ContainmentPolicyEvaluator | None = None,
        approval_service: HumanApprovalService | None = None,
        executor: ContainmentExecutorProtocol | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._policy_evaluator = policy_evaluator or ContainmentPolicyEvaluator(
            safety_settings=safety_settings,
            risk_settings=risk_settings,
        )
        self._approval_service = approval_service or HumanApprovalService(
            evidence_repository=self._evidence_repo,
            audit_repository=self._audit_repo,
        )
        self._executor = executor or SimulationContainmentAdapter()

    @property
    def policy_evaluator(self) -> ContainmentPolicyEvaluator:
        return self._policy_evaluator

    @property
    def approval_service(self) -> HumanApprovalService:
        return self._approval_service

    @property
    def executor(self) -> ContainmentExecutorProtocol:
        return self._executor

    async def evaluate_policy(
        self,
        session: AsyncSession,
        assessment: BlastRadiusAssessment,
        recommendation: AdvisoryActionRecommendation | None = None,
        *,
        action_type: ContainmentActionType | str | None = None,
        target_asset_id: str | None = None,
        execution_mode: ContainmentExecutionMode | None = None,
        known_affected_asset_ids: tuple[str, ...] | list[str] | None = None,
        policy_decision_id: str | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
    ) -> PolicyEvaluationOutcome:
        """Evaluate containment policy deterministically and persist Evidence + Audit."""
        decision = self._policy_evaluator.evaluate(
            assessment,
            recommendation,
            action_type=action_type,
            target_asset_id=target_asset_id,
            execution_mode=execution_mode,
            known_affected_asset_ids=known_affected_asset_ids,
            policy_decision_id=policy_decision_id,
        )

        existing = await session.get(ContainmentPolicyDecisionORM, decision.policy_decision_id)
        if existing is not None:
            return PolicyEvaluationOutcome(
                decision=decision,
                evidence_id=existing.evidence_id or f"ev-pol-{decision.policy_decision_id}",
                created=False,
            )

        ev_id = f"ev-pol-{decision.policy_decision_id}"
        risk_ev = f"ev-risk-{assessment.assessment_id}"
        ev_item = EvidenceItem(
            evidence_id=ev_id,
            source_type=EvidenceSourceType.POLICY_DECISION,
            source_ref=f"policy_decision:{decision.policy_decision_id}",
            incident_id=decision.incident_id,
            content=decision.policy_reason,
            confidence=1.0,
            reliability=1.0,
            provenance=f"containment:policy:{decision.policy_version}",
            data_origin=data_origin,
        )
        stored_ev, _ = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="observed_fact",
            metadata={
                "policy_decision_id": decision.policy_decision_id,
                "policy_version": decision.policy_version,
                "outcome": decision.outcome.value,
                "action_type": decision.action_type.value,
                "target_asset_id": decision.target_asset_id,
                "execution_mode": decision.execution_mode.value,
                "risk_assessment_id": decision.risk_assessment_id,
                "risk_score": decision.risk_score,
                "risk_tier": decision.risk_tier.value,
                "allowlisted": decision.allowlisted,
                "auto_execution_permitted": decision.auto_execution_permitted,
                "requires_human_approval": decision.requires_human_approval,
                "reason_codes": list(decision.reason_codes),
                "evaluated_input_refs": decision.evaluated_input_refs,
                "risk_evidence_id": risk_ev,
                "source_graph_evidence_ids": list(assessment.source_graph_evidence_ids),
            },
        )

        orm_row = ContainmentPolicyDecisionORM(
            policy_decision_id=decision.policy_decision_id,
            incident_id=decision.incident_id,
            risk_assessment_id=decision.risk_assessment_id,
            action_type=decision.action_type.value,
            target_asset_id=decision.target_asset_id,
            execution_mode=decision.execution_mode.value,
            risk_score=decision.risk_score,
            risk_tier=decision.risk_tier.value,
            allowlisted=decision.allowlisted,
            auto_execution_permitted=decision.auto_execution_permitted,
            requires_human_approval=decision.requires_human_approval,
            outcome=decision.outcome.value,
            policy_version=decision.policy_version,
            policy_reason=decision.policy_reason,
            reason_codes_json=list(decision.reason_codes),
            evaluated_input_refs_json=decision.evaluated_input_refs,
            source_graph_evidence_ids_json=list(decision.source_graph_evidence_ids),
            advisory_recommendation_id=decision.advisory_recommendation_id,
            evidence_id=stored_ev.item.evidence_id,
            evaluated_at=normalize_utc_timestamp(decision.evaluated_at),
        )
        session.add(orm_row)
        await session.flush()

        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.POLICY_EVALUATED,
                actor="containment_policy_evaluator",
                incident_id=decision.incident_id,
                entity_type="containment_policy_decision",
                entity_id=decision.policy_decision_id,
                correlation_id=correlation_id,
                summary=(
                    f"Policy evaluated '{decision.action_type.value}' on "
                    f"'{decision.target_asset_id}' -> {decision.outcome.value}."
                ),
                details={
                    "policy_decision_id": decision.policy_decision_id,
                    "policy_version": decision.policy_version,
                    "outcome": decision.outcome.value,
                    "reason_codes": list(decision.reason_codes),
                    "risk_assessment_id": decision.risk_assessment_id,
                    "risk_tier": decision.risk_tier.value,
                },
                evidence_refs=(
                    stored_ev.item.evidence_id,
                    risk_ev,
                    *assessment.source_graph_evidence_ids,
                ),
            ),
        )

        return PolicyEvaluationOutcome(
            decision=decision,
            evidence_id=stored_ev.item.evidence_id,
            created=True,
        )

    async def request_containment(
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
        """Register an action request bound to its deterministic policy decision."""
        return await self._approval_service.create_action_request(
            session,
            policy_decision,
            idempotency_key=idempotency_key,
            requested_by=requested_by,
            ttl_seconds=ttl_seconds,
            action_id=action_id,
            correlation_id=correlation_id,
            now=now,
        )

    async def decide_approval(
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
        """Record a bound human approval or rejection decision."""
        return await self._approval_service.decide(
            session,
            action_id=action_id,
            decision=decision,
            approver_id=approver_id,
            rationale=rationale,
            expected_action_type=expected_action_type,
            expected_target_asset_id=expected_target_asset_id,
            expected_risk_assessment_id=expected_risk_assessment_id,
            expected_policy_decision_id=expected_policy_decision_id,
            expected_binding_digest=expected_binding_digest,
            data_origin=data_origin,
            correlation_id=correlation_id,
            now=now,
        )

    async def expire_approval(
        self,
        session: AsyncSession,
        action_id: str,
        *,
        now: datetime | None = None,
        reason: str = "Approval request TTL elapsed without analyst decision.",
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
    ) -> ApprovalOutcome:
        """Transition a timed-out pending request to EXPIRED."""
        return await self._approval_service.expire_request(
            session,
            action_id,
            now=now,
            reason=reason,
            data_origin=data_origin,
            correlation_id=correlation_id,
        )

    async def execute_containment(
        self,
        session: AsyncSession,
        request: ContainmentActionRequest,
        *,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        now: datetime | None = None,
    ) -> ContainmentExecutionOutcome:
        """Execute dry-run simulation only after deterministic policy, binding, and HITL gates."""
        if request.execution_mode == ContainmentExecutionMode.PRODUCTION:
            raise SafetyPolicyViolationError(
                "Production containment execution is disabled in Milestone 5A.",
                code="PRODUCTION_CONTAINMENT_UNAVAILABLE",
            )

        req_row = await session.get(ContainmentActionRequestORM, request.action_id)
        if req_row is None:
            raise ResourceNotFoundError(
                f"Containment action request '{request.action_id}' must be persisted "
                "before execution."
            )
        policy_row = await session.get(
            ContainmentPolicyDecisionORM, req_row.policy_decision_id
        )
        if policy_row is None:
            raise ResourceNotFoundError(
                f"Policy decision '{req_row.policy_decision_id}' not found."
            )

        # Verify incoming request matches persisted digest & policy without post-request mutation
        expected_digest = verify_request_binding(request, policy_row)
        if (
            req_row.binding_digest != expected_digest
            or req_row.action_type != request.action_type.value
            or req_row.target_asset_id != request.target_asset_id
        ):
            raise SafetyPolicyViolationError(
                "Containment execution blocked: action or target changed after request creation.",
                code="APPROVAL_BINDING_MISMATCH",
                details={"action_id": request.action_id},
            )

        # Idempotent execution lookup
        existing_exec = await session.scalar(
            select(ContainmentExecutionORM).where(
                ContainmentExecutionORM.idempotency_key == request.idempotency_key
            )
        )
        if existing_exec is not None:
            if (
                existing_exec.action_id != request.action_id
                or existing_exec.action_type != request.action_type.value
                or existing_exec.target_asset_id != request.target_asset_id
            ):
                raise ConflictError(
                    f"Idempotency key '{request.idempotency_key}' collides with another "
                    "containment execution.",
                    code="IDEMPOTENCY_KEY_CONFLICT",
                )
            return ContainmentExecutionOutcome(
                execution=_orm_execution_to_domain(existing_exec),
                evidence_id=existing_exec.evidence_id or f"ev-exec-{existing_exec.execution_id}",
                created=False,
                idempotent_replay=True,
            )

        if policy_row.outcome == PolicyOutcome.DENIED.value:
            raise SafetyPolicyViolationError(
                "Execution blocked: deterministic policy denied this containment action.",
                code="POLICY_DENIED",
            )

        approval_row = await session.scalar(
            select(ContainmentApprovalDecisionORM).where(
                ContainmentApprovalDecisionORM.action_id == request.action_id
            )
        )
        approval_id: str | None = None

        if req_row.requires_human_approval or req_row.risk_tier != RiskTier.LOW.value:
            if approval_row is None or req_row.approval_state == ApprovalDecision.PENDING.value:
                raise SafetyPolicyViolationError(
                    f"Execution blocked: '{req_row.risk_tier}' risk action '{request.action_id}' "
                    "requires approved human decision.",
                    code="HUMAN_APPROVAL_REQUIRED",
                )
            if req_row.approval_state == ApprovalDecision.EXPIRED.value:
                raise SafetyPolicyViolationError(
                    f"Execution blocked: approval for '{request.action_id}' has expired.",
                    code="APPROVAL_EXPIRED",
                )
            if req_row.approval_state != ApprovalDecision.APPROVED.value:
                raise SafetyPolicyViolationError(
                    f"Execution blocked: approval decision is '{req_row.approval_state}'.",
                    code="APPROVAL_REJECTED",
                )
            if (
                approval_row.binding_digest != expected_digest
                or approval_row.action_type != request.action_type.value
                or approval_row.target_asset_id != request.target_asset_id
                or approval_row.risk_assessment_id != request.risk_assessment_id
                or approval_row.policy_decision_id != request.policy_decision_id
            ):
                raise SafetyPolicyViolationError(
                    "Execution blocked: approved binding does not match requested action/target.",
                    code="APPROVAL_BINDING_MISMATCH",
                )
            approval_id = approval_row.approval_id
        else:
            if (
                not policy_row.auto_execution_permitted
                or policy_row.outcome != PolicyOutcome.ALLOWED.value
            ):
                raise SafetyPolicyViolationError(
                    "Execution blocked: auto-execution is not permitted by policy.",
                    code="AUTO_EXECUTION_NOT_PERMITTED",
                )

        execution = await self._executor.execute_simulation(
            request, approval_id=approval_id, now=now
        )

        ev_id = f"ev-exec-{execution.execution_id}"
        risk_ev = f"ev-risk-{request.risk_assessment_id}"
        pol_ev = policy_row.evidence_id or f"ev-pol-{request.policy_decision_id}"
        apr_ev = approval_row.evidence_id if approval_row is not None else None

        ev_item = EvidenceItem(
            evidence_id=ev_id,
            source_type=EvidenceSourceType.CONTAINMENT,
            source_ref=f"containment:{execution.execution_id}",
            incident_id=request.incident_id,
            content=(
                f"Dry-run simulation '{request.action_type.value}' on "
                f"'{request.target_asset_id}' completed with status '{execution.status.value}'."
            ),
            confidence=1.0 if execution.status == ContainmentStatus.EXECUTED else 0.5,
            reliability=1.0,
            provenance="containment:simulation_adapter",
            data_origin=data_origin,
        )
        stored_ev, _ = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="observed_fact",
            metadata={
                "execution_id": execution.execution_id,
                "action_id": request.action_id,
                "action_type": request.action_type.value,
                "target_asset_id": request.target_asset_id,
                "status": execution.status.value,
                "execution_mode": execution.execution_mode.value,
                "is_simulated": execution.is_simulated,
                "simulated_outcome": execution.simulated_outcome,
                "rollback_reference": execution.rollback_reference,
                "risk_assessment_id": request.risk_assessment_id,
                "policy_decision_id": request.policy_decision_id,
                "approval_id": approval_id,
                "risk_evidence_id": risk_ev,
                "policy_evidence_id": pol_ev,
                "approval_evidence_id": apr_ev,
                "source_graph_evidence_ids": list(request.source_graph_evidence_ids),
            },
        )

        exec_orm = ContainmentExecutionORM(
            execution_id=execution.execution_id,
            action_id=execution.action_id,
            incident_id=execution.incident_id,
            idempotency_key=execution.idempotency_key,
            action_type=request.action_type.value,
            target_asset_id=request.target_asset_id,
            risk_assessment_id=request.risk_assessment_id,
            policy_decision_id=request.policy_decision_id,
            approval_id=approval_id,
            status=execution.status.value,
            execution_mode=execution.execution_mode.value,
            is_simulated=True,
            rollback_supported=execution.rollback_supported,
            rollback_reference=execution.rollback_reference,
            simulated_outcome_json=execution.simulated_outcome,
            error_message=execution.error_message,
            evidence_id=stored_ev.item.evidence_id,
            started_at=normalize_utc_timestamp(execution.started_at),
            completed_at=(
                normalize_utc_timestamp(execution.completed_at)
                if execution.completed_at is not None
                else None
            ),
        )
        session.add(exec_orm)

        await session.execute(
            update(ContainmentActionRequestORM)
            .where(ContainmentActionRequestORM.action_id == request.action_id)
            .values(
                status=execution.status.value,
                updated_at=normalize_utc_timestamp(execution.completed_at or execution.started_at),
            )
        )
        await session.flush()

        ev_refs = [stored_ev.item.evidence_id, pol_ev, risk_ev, *request.source_graph_evidence_ids]
        if apr_ev is not None:
            ev_refs.insert(1, apr_ev)

        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.CONTAINMENT_EXECUTED,
                actor="simulation_containment_adapter",
                incident_id=request.incident_id,
                entity_type="containment_execution",
                entity_id=execution.execution_id,
                correlation_id=correlation_id,
                summary=(
                    f"Simulated containment '{request.action_type.value}' on "
                    f"'{request.target_asset_id}' finished with status '{execution.status.value}'."
                ),
                details={
                    "execution_id": execution.execution_id,
                    "action_id": request.action_id,
                    "idempotency_key": request.idempotency_key,
                    "status": execution.status.value,
                    "is_simulated": True,
                    "approval_id": approval_id,
                    "policy_decision_id": request.policy_decision_id,
                    "risk_assessment_id": request.risk_assessment_id,
                },
                evidence_refs=tuple(dict.fromkeys(ev_refs)),
            ),
        )

        return ContainmentExecutionOutcome(
            execution=execution,
            evidence_id=stored_ev.item.evidence_id,
            created=True,
            idempotent_replay=False,
        )
