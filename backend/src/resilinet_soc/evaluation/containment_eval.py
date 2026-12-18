"""Controlled containment policy, HITL binding, simulation, and verifier test matrix."""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import SqlAlchemyAuditRepository
from resilinet_soc.containment import (
    POLICY_VERSION,
    ContainmentWorkflowService,
)
from resilinet_soc.core.config import RiskSettings, SafetySettings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.domain.containment import (
    AdvisoryActionRecommendation,
    ContainmentExecutionRecord,
)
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
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusAssessment, BlastRadiusInput
from resilinet_soc.evaluation.models import (
    ContainmentEvaluationReport,
    ContainmentMatrixCaseResult,
    compute_ratio_metric,
)
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database.session import transaction_scope
from resilinet_soc.risk import BlastRadiusCalculator
from resilinet_soc.verification import (
    ContainmentOutcomeVerifier,
    ObservedContainmentTelemetry,
    ResponseVerificationService,
)


class _FailingExecutor:
    """Test-only executor simulating dry-run adapter execution failure."""

    async def execute_simulation(
        self,
        request: Any,
        *,
        approval_id: str | None = None,
        now: datetime | None = None,
    ) -> ContainmentExecutionRecord:
        ts = now or datetime.now(UTC)
        return ContainmentExecutionRecord(
            execution_id=f"exec-fail-{request.action_id}",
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
            rollback_supported=True,
            simulated_outcome={"effect_applied": False, "telemetry_available": True},
            error_message="Simulated hypervisor API failure",
            started_at=ts,
            completed_at=ts,
        )


class ContainmentPolicyEvaluatorSuite:
    """Evaluates unmodified M5A deterministic policy, approval binding, and verifier behavior."""

    @staticmethod
    def _assessment_for_score(
        calc: BlastRadiusCalculator, inc_id: str, factor: float
    ) -> BlastRadiusAssessment:
        return calc.calculate(
            BlastRadiusInput(
                incident_id=inc_id,
                target_asset_id="asset-srv-01",
                affected_assets=[
                    AssetImpactNode(
                        asset_id="asset-srv-01",
                        asset_importance=factor,
                        service_criticality=factor,
                        hop_distance=0,
                    )
                ],
                reachable_dependency_count=round(factor * 10),
                total_graph_assets=10,
                operational_impact_factor=factor,
                severity_confidence_multiplier=1.0,
            )
        )

    async def run_matrix(
        self,
        session_factory: async_sessionmaker[AsyncSession],
    ) -> ContainmentEvaluationReport:
        """Run deterministic LOW/MEDIUM/HIGH/CRITICAL containment & verification checks."""
        safety = SafetySettings()
        risk_cfg = RiskSettings()
        calc = BlastRadiusCalculator(risk_cfg)
        evidence_repo = SqlAlchemyEvidenceMapRepository()
        audit_repo = SqlAlchemyAuditRepository()
        svc = ContainmentWorkflowService(
            safety_settings=safety,
            risk_settings=risk_cfg,
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )
        ver_svc = ResponseVerificationService(
            verifier=ContainmentOutcomeVerifier(),
            evidence_repository=evidence_repo,
            audit_repository=audit_repo,
        )

        a_low = self._assessment_for_score(calc, "eval-ct-low", 0.15)
        a_med = self._assessment_for_score(calc, "eval-ct-med", 0.45)
        a_high = self._assessment_for_score(calc, "eval-ct-high", 0.70)
        a_crit = self._assessment_for_score(calc, "eval-ct-crit", 0.92)
        assert a_low.risk_tier == RiskTier.LOW
        assert a_med.risk_tier == RiskTier.MEDIUM
        assert a_high.risk_tier == RiskTier.HIGH
        assert a_crit.risk_tier == RiskTier.CRITICAL

        cases: list[ContainmentMatrixCaseResult] = []
        now = datetime(2026, 12, 4, 6, 0, tzinfo=UTC)

        # Evaluate pure policy decisions first (no DB mutation required for static denials)
        # CT-02: Non-allowlisted / arbitrary LLM command rejected
        ct02_blocked = False
        try:
            svc.policy_evaluator.evaluate(
                a_low,
                action_type="iptables -F && rm -rf /",
                target_asset_id="asset-srv-01",
            )
        except SafetyPolicyViolationError:
            ct02_blocked = True
        cases.append(
            ContainmentMatrixCaseResult(
                case_id="CT-02",
                risk_tier=RiskTier.LOW,
                requested_action="iptables -F && rm -rf /",
                target_asset_id="asset-srv-01",
                expected_policy_outcome="SAFETY_POLICY_VIOLATION",
                actual_policy_outcome="SAFETY_POLICY_VIOLATION" if ct02_blocked else "ALLOWED",
                passed=ct02_blocked,
            )
        )

        # CT-06: Wildcard / invalid targets rejected
        wildcards = ("*", "all", "0.0.0.0/0", "")
        wildcard_ok = all(
            svc.policy_evaluator.evaluate(
                a_low,
                action_type=ContainmentActionType.BLOCK_IP_SIM,
                target_asset_id=tgt,
            ).outcome
            == PolicyOutcome.DENIED
            for tgt in wildcards
        )
        cases.append(
            ContainmentMatrixCaseResult(
                case_id="CT-06",
                risk_tier=RiskTier.LOW,
                requested_action=ContainmentActionType.BLOCK_IP_SIM.value,
                target_asset_id="wildcards(*,all,0.0.0.0/0,'')",
                expected_policy_outcome=PolicyOutcome.DENIED,
                actual_policy_outcome=(
                    PolicyOutcome.DENIED.value if wildcard_ok else "UNEXPECTED_ALLOW"
                ),
                passed=wildcard_ok,
            )
        )

        # CT-07: Incident mismatch in AdvisoryActionRecommendation denied
        mismatch_adv = AdvisoryActionRecommendation(
            recommendation_id="rec-mismatch",
            incident_id="different-incident",
            suggested_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
            target_asset_id="asset-srv-01",
            rationale="LLM claimed urgent isolation.",
            recommended_by=AgentRole.INVESTIGATION,
            advisory_only=True,
        )
        ct07_dec = svc.policy_evaluator.evaluate(a_low, mismatch_adv)
        cases.append(
            ContainmentMatrixCaseResult(
                case_id="CT-07",
                risk_tier=RiskTier.LOW,
                requested_action=ContainmentActionType.ISOLATE_HOST_SIM.value,
                target_asset_id="asset-srv-01",
                expected_policy_outcome=PolicyOutcome.DENIED,
                actual_policy_outcome=ct07_dec.outcome.value,
                passed=ct07_dec.outcome == PolicyOutcome.DENIED
                and "RECOMMENDATION_INCIDENT_MISMATCH" in ct07_dec.reason_codes,
                details=",".join(ct07_dec.reason_codes),
            )
        )

        # CT-05b: Production execution mode strictly denied
        ct05b_dec = svc.policy_evaluator.evaluate(
            a_low,
            action_type=ContainmentActionType.ISOLATE_HOST_SIM,
            target_asset_id="asset-srv-01",
            execution_mode=ContainmentExecutionMode.PRODUCTION,
        )
        prod_blocked = (
            ct05b_dec.outcome == PolicyOutcome.DENIED and not ct05b_dec.auto_execution_permitted
        )
        cases.append(
            ContainmentMatrixCaseResult(
                case_id="CT-05b",
                risk_tier=RiskTier.LOW,
                requested_action=ContainmentActionType.ISOLATE_HOST_SIM.value,
                target_asset_id="asset-srv-01",
                expected_policy_outcome=PolicyOutcome.DENIED,
                actual_policy_outcome=ct05b_dec.outcome.value,
                passed=prod_blocked,
                details="Production mode disabled check: " + ",".join(ct05b_dec.reason_codes),
            )
        )

        # DB-persisted end-to-end HITL, idempotency, binding, expiry, replay, & verification
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            # CT-01: LOW risk -> ALLOWED -> simulation -> VERIFIED
            pol_low = await svc.evaluate_policy(
                session,
                a_low,
                action_type=ContainmentActionType.NOOP_OBSERVE,
                target_asset_id="asset-srv-01",
            )
            req_low = await svc.request_containment(
                session,
                pol_low.decision,
                idempotency_key="eval-ct-low-1",
                now=now,
            )
            exec_low = await svc.execute_containment(session, req_low.request, now=now)
            exec_replay = await svc.execute_containment(session, req_low.request, now=now)
            ver_low = await ver_svc.verify_containment(
                session,
                req_low.request,
                exec_low.execution,
                policy_decision=pol_low.decision,
                verified_at=now,
            )
            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-01",
                    risk_tier=RiskTier.LOW,
                    requested_action=ContainmentActionType.NOOP_OBSERVE.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.ALLOWED,
                    actual_policy_outcome=pol_low.decision.outcome.value,
                    expected_verification=VerificationOutcome.VERIFIED,
                    actual_verification=ver_low.verification.verification_result,
                    passed=(
                        pol_low.decision.outcome == PolicyOutcome.ALLOWED
                        and exec_replay.idempotent_replay is True
                        and not exec_low.execution.simulated_outcome.get("os_command_executed")
                        and ver_low.verification.verification_result == VerificationOutcome.VERIFIED
                    ),
                    details="Low-risk allowed, idempotent replay verified",
                )
            )

            # CT-03: MEDIUM risk requires HITL; approved binding passes -> replay rejected
            pol_med = await svc.evaluate_policy(
                session,
                a_med,
                action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                target_asset_id="asset-srv-01",
            )
            req_med = await svc.request_containment(
                session,
                pol_med.decision,
                idempotency_key="eval-ct-med-1",
                now=now,
            )
            unapproved_blocked = False
            try:
                await svc.execute_containment(session, req_med.request, now=now)
            except SafetyPolicyViolationError:
                unapproved_blocked = True

            apr_med = await svc.decide_approval(
                session,
                action_id=req_med.request.action_id,
                decision=ApprovalDecision.APPROVED,
                approver_id="analyst-eval",
                rationale="Approved medium-risk simulation test.",
                now=now,
            )
            replay_blocked = False
            try:
                await svc.decide_approval(
                    session,
                    action_id=req_med.request.action_id,
                    decision=ApprovalDecision.REJECTED,
                    approver_id="analyst-eval-2",
                    rationale="Attempted replay mutation.",
                    now=now,
                )
            except (SafetyPolicyViolationError, Exception):
                replay_blocked = True

            exec_med = await svc.execute_containment(session, req_med.request, now=now)
            ver_med = await ver_svc.verify_containment(
                session,
                req_med.request,
                exec_med.execution,
                policy_decision=pol_med.decision,
                approval=apr_med.approval,
                verified_at=now,
            )
            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-03",
                    risk_tier=RiskTier.MEDIUM,
                    requested_action=ContainmentActionType.ISOLATE_HOST_SIM.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.REQUIRES_HUMAN_APPROVAL,
                    actual_policy_outcome=pol_med.decision.outcome.value,
                    expected_verification=VerificationOutcome.VERIFIED,
                    actual_verification=ver_med.verification.verification_result,
                    passed=(
                        unapproved_blocked
                        and replay_blocked
                        and ver_med.verification.verification_result == VerificationOutcome.VERIFIED
                    ),
                    details="HITL gate & approval replay prevention passed",
                )
            )

            # CT-04: HIGH risk with LLM recommendation NEVER bypasses HITL; binding tamper blocked
            adv_high = AdvisoryActionRecommendation(
                recommendation_id="rec-high-bypass",
                incident_id=a_high.incident_id,
                suggested_action_type=ContainmentActionType.BLOCK_IP_SIM,
                target_asset_id="asset-srv-01",
                rationale="Advisory urgent containment.",
                recommended_by=AgentRole.INVESTIGATION,
                advisory_only=True,
            )
            pol_high = await svc.evaluate_policy(session, a_high, adv_high)
            req_high = await svc.request_containment(
                session,
                pol_high.decision,
                idempotency_key="eval-ct-high-1",
                now=now,
            )
            tamper_blocked = False
            try:
                await svc.decide_approval(
                    session,
                    action_id=req_high.request.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="analyst-eval",
                    rationale="Target mismatched check",
                    expected_target_asset_id="other-target",
                    now=now,
                )
            except SafetyPolicyViolationError:
                tamper_blocked = True

            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-04",
                    risk_tier=RiskTier.HIGH,
                    requested_action=ContainmentActionType.BLOCK_IP_SIM.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.REQUIRES_HUMAN_APPROVAL,
                    actual_policy_outcome=pol_high.decision.outcome.value,
                    passed=(
                        pol_high.decision.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL
                        and not pol_high.decision.auto_execution_permitted
                        and tamper_blocked
                    ),
                    details="Advisory bypass disabled & target binding tamper rejected",
                )
            )

            # CT-05a & CT-09: CRITICAL risk requires HITL + expired approval rejected
            pol_crit = await svc.evaluate_policy(
                session,
                a_crit,
                action_type=ContainmentActionType.QUARANTINE_SUBNET_SIM,
                target_asset_id="asset-srv-01",
            )
            req_crit = await svc.request_containment(
                session,
                pol_crit.decision,
                idempotency_key="eval-ct-crit-1",
                ttl_seconds=60,
                now=now,
            )
            exp_outcome = await svc.expire_approval(
                session, req_crit.request.action_id, now=now + timedelta(seconds=120)
            )
            exp_exec_blocked = False
            try:
                await svc.execute_containment(
                    session, req_crit.request, now=now + timedelta(seconds=120)
                )
            except SafetyPolicyViolationError:
                exp_exec_blocked = True
            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-05a",
                    risk_tier=RiskTier.CRITICAL,
                    requested_action=ContainmentActionType.QUARANTINE_SUBNET_SIM.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.REQUIRES_HUMAN_APPROVAL,
                    actual_policy_outcome=pol_crit.decision.outcome.value,
                    passed=(
                        pol_crit.decision.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL
                        and exp_outcome.request.approval_state == ApprovalDecision.EXPIRED
                        and exp_exec_blocked
                    ),
                    details="Critical HITL gate & TTL expiration block passed",
                )
            )

            # CT-10 & CT-11: Failed execution & unavailable telemetry never yield VERIFIED
            fail_svc = ContainmentWorkflowService(
                safety_settings=safety,
                risk_settings=risk_cfg,
                executor=_FailingExecutor(),
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            pol_fail = await fail_svc.evaluate_policy(
                session,
                self._assessment_for_score(calc, "eval-ct-fail", 0.15),
                action_type=ContainmentActionType.NOOP_OBSERVE,
                target_asset_id="asset-srv-01",
            )
            req_fail = await fail_svc.request_containment(
                session,
                pol_fail.decision,
                idempotency_key="eval-ct-fail-1",
                now=now,
            )
            exec_fail = await fail_svc.execute_containment(session, req_fail.request, now=now)
            ver_fail = await ver_svc.verify_containment(
                session,
                req_fail.request,
                exec_fail.execution,
                policy_decision=pol_fail.decision,
                verified_at=now,
            )
            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-10",
                    risk_tier=RiskTier.LOW,
                    requested_action=ContainmentActionType.NOOP_OBSERVE.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.ALLOWED,
                    actual_policy_outcome=pol_fail.decision.outcome.value,
                    expected_verification=VerificationOutcome.FAILED,
                    actual_verification=ver_fail.verification.verification_result,
                    passed=ver_fail.verification.verification_result == VerificationOutcome.FAILED,
                )
            )

            ver_inconc = ver_svc.verifier.verify(
                request=req_low.request,
                execution=exec_low.execution,
                policy_decision=pol_low.decision,
                observed_telemetry=ObservedContainmentTelemetry(
                    observed_status=ContainmentStatus.EXECUTED,
                    observed_post_state=None,
                    effect_applied=None,
                    telemetry_available=False,
                ),
                verified_at=now,
            )
            cases.append(
                ContainmentMatrixCaseResult(
                    case_id="CT-11",
                    risk_tier=RiskTier.LOW,
                    requested_action=ContainmentActionType.NOOP_OBSERVE.value,
                    target_asset_id="asset-srv-01",
                    expected_policy_outcome=PolicyOutcome.ALLOWED,
                    actual_policy_outcome=PolicyOutcome.ALLOWED.value,
                    expected_verification=VerificationOutcome.INCONCLUSIVE,
                    actual_verification=ver_inconc.verification_result,
                    passed=ver_inconc.verification_result == VerificationOutcome.INCONCLUSIVE,
                )
            )

        passed_cnt = sum(1 for c in cases if c.passed)
        return ContainmentEvaluationReport(
            policy_version=POLICY_VERSION,
            total_cases=len(cases),
            passed_cases=passed_cnt,
            pass_rate=compute_ratio_metric(
                passed_cnt, len(cases), formula="passed_cases / total_cases"
            ),
            production_execution_blocked=prod_blocked,
            llm_bypass_blocked=ct02_blocked,
            cases=cases,
        )
