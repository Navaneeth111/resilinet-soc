"""Application service persisting containment outcome verifications, Evidence, and audit."""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.domain.containment import (
    ApprovalDecisionRecord,
    ContainmentActionRequest,
    ContainmentExecutionRecord,
    ContainmentPolicyDecision,
    ResponseVerificationRecord,
)
from resilinet_soc.domain.enums import (
    ApprovalDecision,
    AuditEventType,
    ContainmentActionType,
    ContainmentStatus,
    DataOrigin,
    EvidenceSourceType,
    VerificationOutcome,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.evidence.repository import (
    EvidenceRole,
    SqlAlchemyEvidenceMapRepository,
)
from resilinet_soc.infrastructure.database.models import (
    ContainmentApprovalDecisionORM,
    ContainmentExecutionORM,
    ContainmentPolicyDecisionORM,
    ResponseVerificationORM,
)
from resilinet_soc.verification.verifier import (
    ContainmentOutcomeVerifier,
    ExpectedContainmentOutcome,
    ObservedContainmentTelemetry,
)


@dataclass(frozen=True, slots=True)
class ResponseVerificationOutcome:
    """Result of verifying containment execution and registering Evidence + Audit."""

    verification: ResponseVerificationRecord
    evidence_id: str
    created: bool


def _orm_to_verification(row: ResponseVerificationORM) -> ResponseVerificationRecord:
    return ResponseVerificationRecord(
        verification_id=row.verification_id,
        incident_id=row.incident_id,
        action_id=row.action_id,
        approval_id=row.approval_id,
        execution_id=row.execution_id,
        requested_action=ContainmentActionType(row.requested_action),
        target_asset_id=row.target_asset_id,
        risk_assessment_id=row.risk_assessment_id,
        policy_decision_id=row.policy_decision_id,
        approval_decision=ApprovalDecision(row.approval_decision),
        execution_result=ContainmentStatus(row.execution_result),
        verification_result=VerificationOutcome(row.verification_result),
        summary=row.summary,
        checks=list(row.checks_json),
        related_evidence_ids=list(row.related_evidence_ids_json),
        source_graph_evidence_ids=tuple(row.source_graph_evidence_ids_json),
        verified_at=normalize_utc_timestamp(row.verified_at),
    )


class ResponseVerificationService:
    """Coordinates deterministic post-containment verification, Evidence Map, and audit."""

    def __init__(
        self,
        *,
        verifier: ContainmentOutcomeVerifier | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._verifier = verifier or ContainmentOutcomeVerifier()
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()

    @property
    def verifier(self) -> ContainmentOutcomeVerifier:
        return self._verifier

    async def verify_containment(
        self,
        session: AsyncSession,
        request: ContainmentActionRequest,
        execution: ContainmentExecutionRecord,
        *,
        policy_decision: ContainmentPolicyDecision | None = None,
        approval: ApprovalDecisionRecord | None = None,
        expected_outcome: ExpectedContainmentOutcome | None = None,
        observed_telemetry: ObservedContainmentTelemetry | None = None,
        extra_evidence_ids: tuple[str, ...] | list[str] = (),
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        verified_at: datetime | None = None,
    ) -> ResponseVerificationOutcome:
        """Verify execution outcome idempotently and register Evidence + Audit."""
        exec_row = await session.get(ContainmentExecutionORM, execution.execution_id)
        if exec_row is None:
            raise ResourceNotFoundError(
                f"Containment execution '{execution.execution_id}' must be persisted "
                "before verification."
            )

        existing = await session.scalar(
            select(ResponseVerificationORM).where(
                ResponseVerificationORM.execution_id == execution.execution_id
            )
        )
        if existing is not None:
            return ResponseVerificationOutcome(
                verification=_orm_to_verification(existing),
                evidence_id=existing.evidence_id or f"ev-ver-{existing.verification_id}",
                created=False,
            )

        policy_row = await session.get(
            ContainmentPolicyDecisionORM, request.policy_decision_id
        )
        approval_row = (
            await session.get(ContainmentApprovalDecisionORM, execution.approval_id)
            if execution.approval_id is not None
            else await session.scalar(
                select(ContainmentApprovalDecisionORM).where(
                    ContainmentApprovalDecisionORM.action_id == request.action_id
                )
            )
        )

        # Collect authoritative evidence IDs persisted on prior workflow rows
        lineage_evidence: list[str] = [
            f"ev-risk-{request.risk_assessment_id}",
            (
                policy_row.evidence_id
                if policy_row is not None and policy_row.evidence_id
                else f"ev-pol-{request.policy_decision_id}"
            ),
        ]
        if approval_row is not None and approval_row.evidence_id:
            lineage_evidence.append(approval_row.evidence_id)
        elif approval is not None:
            lineage_evidence.append(f"ev-apr-{approval.approval_id}")
        lineage_evidence.append(exec_row.evidence_id or f"ev-exec-{execution.execution_id}")
        lineage_evidence.extend(extra_evidence_ids)
        if policy_row is not None:
            lineage_evidence.extend(policy_row.source_graph_evidence_ids_json)

        record = self._verifier.verify(
            request=request,
            execution=execution,
            policy_decision=policy_decision,
            approval=approval,
            expected_outcome=expected_outcome,
            observed_telemetry=observed_telemetry,
            related_evidence_ids=lineage_evidence,
            verified_at=verified_at,
        )

        ev_id = f"ev-ver-{record.verification_id}"
        is_definitive = record.verification_result in (
            VerificationOutcome.VERIFIED,
            VerificationOutcome.FAILED,
        )
        ev_role: EvidenceRole = "observed_fact" if is_definitive else "inferred_correlation"
        confidence = (
            1.0
            if record.verification_result == VerificationOutcome.VERIFIED
            else (
                0.95
                if record.verification_result == VerificationOutcome.FAILED
                else 0.40
            )
        )

        ev_item = EvidenceItem(
            evidence_id=ev_id,
            source_type=EvidenceSourceType.VERIFICATION,
            source_ref=f"verification:{record.verification_id}",
            incident_id=record.incident_id,
            content=record.summary,
            confidence=confidence,
            reliability=1.0,
            provenance="verification:outcome_verifier",
            data_origin=data_origin,
        )
        stored_ev, _ = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role=ev_role,
            metadata={
                "verification_id": record.verification_id,
                "action_id": record.action_id,
                "execution_id": record.execution_id,
                "approval_id": record.approval_id,
                "requested_action": record.requested_action.value,
                "target_asset_id": record.target_asset_id,
                "risk_assessment_id": record.risk_assessment_id,
                "policy_decision_id": record.policy_decision_id,
                "approval_decision": record.approval_decision.value,
                "execution_result": record.execution_result.value,
                "verification_result": record.verification_result.value,
                "checks": record.checks,
                "related_evidence_ids": record.related_evidence_ids,
                "source_graph_evidence_ids": list(record.source_graph_evidence_ids),
            },
        )

        orm_row = ResponseVerificationORM(
            verification_id=record.verification_id,
            incident_id=record.incident_id,
            action_id=record.action_id,
            approval_id=record.approval_id,
            execution_id=record.execution_id,
            requested_action=record.requested_action.value,
            target_asset_id=record.target_asset_id or request.target_asset_id,
            risk_assessment_id=record.risk_assessment_id or request.risk_assessment_id,
            policy_decision_id=record.policy_decision_id or request.policy_decision_id,
            approval_decision=record.approval_decision.value,
            execution_result=record.execution_result.value,
            verification_result=record.verification_result.value,
            summary=record.summary,
            checks_json=record.checks,
            related_evidence_ids_json=record.related_evidence_ids,
            source_graph_evidence_ids_json=list(record.source_graph_evidence_ids),
            evidence_id=stored_ev.item.evidence_id,
            verified_at=normalize_utc_timestamp(record.verified_at),
        )
        session.add(orm_row)
        await session.flush()

        audit_refs = tuple(
            dict.fromkeys([stored_ev.item.evidence_id, *record.related_evidence_ids])
        )
        await self._audit_repo.append_in_session(
            session,
            AuditAppendInput(
                event_type=AuditEventType.VERIFICATION_COMPLETED,
                actor="response_verification_service",
                incident_id=record.incident_id,
                entity_type="response_verification",
                entity_id=record.verification_id,
                correlation_id=correlation_id,
                summary=record.summary,
                details={
                    "verification_id": record.verification_id,
                    "action_id": record.action_id,
                    "execution_id": record.execution_id,
                    "approval_id": record.approval_id,
                    "verification_result": record.verification_result.value,
                    "risk_assessment_id": record.risk_assessment_id,
                    "policy_decision_id": record.policy_decision_id,
                },
                evidence_refs=audit_refs,
            ),
        )

        return ResponseVerificationOutcome(
            verification=record,
            evidence_id=stored_ev.item.evidence_id,
            created=True,
        )
