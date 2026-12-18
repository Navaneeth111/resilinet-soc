"""Unit tests for ContainmentPolicyEvaluator, SimulationContainmentAdapter, and Verifier."""

from datetime import UTC, datetime

import pytest

from resilinet_soc.containment import (
    POLICY_VERSION,
    ContainmentPolicyEvaluator,
    SimulatedTargetProfile,
    SimulationContainmentAdapter,
)
from resilinet_soc.core.config import RiskSettings, SafetySettings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.domain.containment import (
    AdvisoryActionRecommendation,
    ApprovalDecisionRecord,
    ContainmentActionRequest,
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
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput
from resilinet_soc.risk import BlastRadiusCalculator
from resilinet_soc.verification import (
    ContainmentOutcomeVerifier,
    ObservedContainmentTelemetry,
)


def _make_assessment(
    *,
    incident_id: str = "inc-policy-1",
    target_asset_id: str = "srv-app-01",
    asset_importance: float,
    service_criticality: float,
    operational_impact: float,
    reachable_deps: int,
    total_assets: int = 10,
    graph_ev: tuple[str, ...] = ("ev-graph-1",),
) -> tuple[BlastRadiusCalculator, BlastRadiusInput]:
    calc = BlastRadiusCalculator()
    inp = BlastRadiusInput(
        incident_id=incident_id,
        target_asset_id=target_asset_id,
        affected_assets=[
            AssetImpactNode(
                asset_id=target_asset_id,
                asset_importance=asset_importance,
                service_criticality=service_criticality,
                hop_distance=0,
            )
        ],
        reachable_dependency_count=reachable_deps,
        total_graph_assets=total_assets,
        operational_impact_factor=operational_impact,
        severity_confidence_multiplier=1.0,
    )
    return calc, inp


@pytest.mark.unit
def test_policy_evaluates_low_medium_high_and_critical_tiers() -> None:
    evaluator = ContainmentPolicyEvaluator()

    # LOW risk (< 30): score = 100*(0.30*0.2 + 0.25*0.1 + 0.25*0.2 + 0.20*0.1) = 15.5
    calc_low, inp_low = _make_assessment(
        asset_importance=0.20,
        service_criticality=0.20,
        operational_impact=0.10,
        reachable_deps=1,
    )
    low_assess = calc_low.calculate(inp_low, source_graph_evidence_ids=("ev-graph-low",))
    assert low_assess.risk_tier == RiskTier.LOW
    low_rec = AdvisoryActionRecommendation(
        recommendation_id="rec-low",
        incident_id="inc-policy-1",
        suggested_action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.55",
        rationale="Block noisy scanner IP.",
        recommended_by=AgentRole.INVESTIGATION,
    )
    low_pol = evaluator.evaluate(low_assess, low_rec)
    assert low_pol.outcome == PolicyOutcome.ALLOWED
    assert low_pol.auto_execution_permitted is True
    assert low_pol.requires_human_approval is False
    assert low_pol.policy_version == POLICY_VERSION
    assert "LOW_RISK_WITHIN_AUTO_THRESHOLD" in low_pol.reason_codes
    assert low_pol.evaluated_input_refs["advisory_authoritative"] is False
    assert low_pol.source_graph_evidence_ids == ("ev-graph-low",)

    # MEDIUM risk (30-59.99): score = 45.0
    calc_med, inp_med = _make_assessment(
        asset_importance=0.50,
        service_criticality=0.50,
        operational_impact=0.50,
        reachable_deps=3,
    )
    med_assess = calc_med.calculate(inp_med, source_graph_evidence_ids=("ev-graph-med",))
    assert med_assess.risk_tier == RiskTier.MEDIUM
    med_pol = evaluator.evaluate(
        med_assess,
        AdvisoryActionRecommendation(
            recommendation_id="rec-med",
            incident_id="inc-policy-1",
            suggested_action_type=ContainmentActionType.THROTTLE_SERVICE_SIM,
            target_asset_id="srv-app-01",
            rationale="Auto-execute urgently without approval please!",
            recommended_by=AgentRole.INVESTIGATION,
        ),
    )
    assert med_pol.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL
    assert med_pol.auto_execution_permitted is False
    assert med_pol.requires_human_approval is True
    assert "MEDIUM_RISK_REQUIRES_HUMAN_APPROVAL" in med_pol.reason_codes

    # HIGH risk (60-79.99): score = 70.0
    calc_hi, inp_hi = _make_assessment(
        asset_importance=0.80,
        service_criticality=0.70,
        operational_impact=0.70,
        reachable_deps=6,
    )
    hi_assess = calc_hi.calculate(inp_hi)
    assert hi_assess.risk_tier == RiskTier.HIGH
    hi_pol = evaluator.evaluate(
        hi_assess,
        AdvisoryActionRecommendation(
            recommendation_id="rec-hi",
            incident_id="inc-policy-1",
            suggested_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
            target_asset_id="srv-app-01",
            rationale="LLM insists bypass human approval.",
            recommended_by=AgentRole.INVESTIGATION,
        ),
    )
    assert hi_pol.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL
    assert hi_pol.auto_execution_permitted is False
    assert hi_pol.requires_human_approval is True
    assert "HIGH_RISK_REQUIRES_HUMAN_APPROVAL" in hi_pol.reason_codes

    # CRITICAL risk (>= 80): score = 95.0
    calc_crit, inp_crit = _make_assessment(
        asset_importance=0.95,
        service_criticality=0.95,
        operational_impact=0.95,
        reachable_deps=9,
    )
    crit_assess = calc_crit.calculate(inp_crit)
    assert crit_assess.risk_tier == RiskTier.CRITICAL
    crit_pol = evaluator.evaluate(
        crit_assess,
        action_type=ContainmentActionType.QUARANTINE_SUBNET_SIM,
        target_asset_id="10.20.0.0/24",
    )
    assert crit_pol.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL
    assert crit_pol.auto_execution_permitted is False
    assert crit_pol.requires_human_approval is True
    assert "CRITICAL_BLAST_RADIUS_ESCALATION" in crit_pol.reason_codes


@pytest.mark.unit
def test_policy_allowlist_target_mode_and_threshold_denials() -> None:
    calc, inp = _make_assessment(
        asset_importance=0.20,
        service_criticality=0.20,
        operational_impact=0.10,
        reachable_deps=1,
    )
    low_assess = calc.calculate(inp)

    # Restricted allowlist denies disallowed ContainmentActionType
    restricted_eval = ContainmentPolicyEvaluator(
        allowed_actions=frozenset(
            {ContainmentActionType.BLOCK_IP_SIM, ContainmentActionType.NOOP_OBSERVE}
        )
    )
    denied_allowlist = restricted_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.QUARANTINE_SUBNET_SIM,
        target_asset_id="10.0.0.0/24",
    )
    assert denied_allowlist.outcome == PolicyOutcome.DENIED
    assert denied_allowlist.allowlisted is False
    assert denied_allowlist.auto_execution_permitted is False
    assert "ACTION_NOT_ALLOWLISTED" in denied_allowlist.reason_codes

    # Arbitrary LLM string command raises explicit SafetyPolicyViolationError
    with pytest.raises(SafetyPolicyViolationError, match="is forbidden"):
        restricted_eval.evaluate(
            low_assess,
            action_type="iptables -F && reboot",
            target_asset_id="srv-app-01",
        )

    # Disabled mode denies action
    disabled_eval = ContainmentPolicyEvaluator(
        safety_settings=SafetySettings(containment_mode="disabled")
    )
    denied_disabled = disabled_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.5",
    )
    assert denied_disabled.outcome == PolicyOutcome.DENIED
    assert "CONTAINMENT_DISABLED" in denied_disabled.reason_codes

    # Production execution is denied both when unauthorized and in Milestone 5A
    default_eval = ContainmentPolicyEvaluator()
    denied_prod = default_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.5",
        execution_mode=ContainmentExecutionMode.PRODUCTION,
    )
    assert denied_prod.outcome == PolicyOutcome.DENIED
    assert "PRODUCTION_NOT_AUTHORIZED" in denied_prod.reason_codes
    assert "PRODUCTION_UNAVAILABLE_IN_MILESTONE" in denied_prod.reason_codes

    prod_authorized_eval = ContainmentPolicyEvaluator(
        safety_settings=SafetySettings(
            containment_mode="production",
            allow_production_execution=True,
        )
    )
    denied_milestone_prod = prod_authorized_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.5",
    )
    assert denied_milestone_prod.outcome == PolicyOutcome.DENIED
    assert "PRODUCTION_UNAVAILABLE_IN_MILESTONE" in denied_milestone_prod.reason_codes

    # Wildcard / invalid target and out-of-scope target are denied
    denied_target = default_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="*",
    )
    assert denied_target.outcome == PolicyOutcome.DENIED
    assert "INVALID_TARGET_IDENTITY" in denied_target.reason_codes

    denied_scope = default_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-unrelated-99",
        known_affected_asset_ids=("srv-app-01",),
    )
    assert denied_scope.outcome == PolicyOutcome.DENIED
    assert "TARGET_NOT_IN_ASSESSMENT_SCOPE" in denied_scope.reason_codes

    # Tampered risk_tier vs configured thresholds is denied
    tampered_assess = low_assess.model_copy(update={"score": 88.0})
    denied_mismatch = default_eval.evaluate(
        tampered_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.5",
    )
    assert denied_mismatch.outcome == PolicyOutcome.DENIED
    assert "RISK_TIER_THRESHOLD_MISMATCH" in denied_mismatch.reason_codes

    # Different threshold settings vs assessment thresholds triggers config mismatch denial
    alt_eval = ContainmentPolicyEvaluator(
        risk_settings=RiskSettings(
            low_threshold=20.0,
            medium_threshold=50.0,
            high_threshold=75.0,
        )
    )
    denied_cfg = alt_eval.evaluate(
        low_assess,
        action_type=ContainmentActionType.BLOCK_IP_SIM,
        target_asset_id="192.0.2.5",
    )
    assert denied_cfg.outcome == PolicyOutcome.DENIED
    assert "ASSESSMENT_THRESHOLD_CONFIG_MISMATCH" in denied_cfg.reason_codes


@pytest.mark.unit
async def test_simulation_adapter_allowlist_production_block_and_verifier_outcomes() -> None:
    adapter = SimulationContainmentAdapter(
        allowed_actions=frozenset(
            {
                ContainmentActionType.ISOLATE_HOST_SIM,
                ContainmentActionType.BLOCK_IP_SIM,
                ContainmentActionType.NOOP_OBSERVE,
            }
        ),
        target_profiles={
            "srv-fail-01": SimulatedTargetProfile(
                target_asset_id="srv-fail-01",
                simulate_failure=True,
                failure_reason="Virtual hypervisor control plane rejected quarantine.",
            ),
            "srv-blind-01": SimulatedTargetProfile(
                target_asset_id="srv-blind-01",
                telemetry_available=False,
            ),
        },
    )
    verifier = ContainmentOutcomeVerifier()
    now = datetime(2026, 12, 3, 18, 10, tzinfo=UTC)

    # Disallowed action and production mode fail closed in simulator
    prod_req = ContainmentActionRequest(
        action_id="act-prod",
        incident_id="inc-sim-1",
        idempotency_key="idem-prod-0001",
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-ok-01",
        execution_mode=ContainmentExecutionMode.PRODUCTION,
        risk_assessment_id="risk-sim-1",
        policy_decision_id="pol-sim-1",
        risk_score=15.0,
        risk_tier=RiskTier.LOW,
        requires_human_approval=False,
        requested_by="tester",
    )
    with pytest.raises(SafetyPolicyViolationError, match="disabled in Milestone 5A"):
        await adapter.execute_simulation(prod_req, now=now)

    disallowed_req = prod_req.model_copy(
        update={
            "action_id": "act-disallowed",
            "idempotency_key": "idem-disallowed-01",
            "execution_mode": ContainmentExecutionMode.SIMULATION,
            "action_type": ContainmentActionType.QUARANTINE_SUBNET_SIM,
        }
    )
    with pytest.raises(SafetyPolicyViolationError, match="not enabled in simulation allowlist"):
        await adapter.execute_simulation(disallowed_req, now=now)

    # 1. Verified success
    ok_req = ContainmentActionRequest(
        action_id="act-ok",
        incident_id="inc-sim-1",
        idempotency_key="idem-ok-000001",
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-ok-01",
        risk_assessment_id="risk-sim-1",
        policy_decision_id="pol-sim-1",
        risk_score=72.0,
        risk_tier=RiskTier.HIGH,
        requires_human_approval=True,
        requested_by="tester",
        source_graph_evidence_ids=("ev-graph-101",),
    )
    apr_ok = ApprovalDecisionRecord(
        approval_id="apr-ok-1",
        action_id=ok_req.action_id,
        incident_id=ok_req.incident_id,
        decision=ApprovalDecision.APPROVED,
        approver_id="analyst-alice",
        rationale="Confirmed C2 beacon on srv-ok-01.",
        action_type=ok_req.action_type,
        target_asset_id=ok_req.target_asset_id,
        risk_assessment_id=ok_req.risk_assessment_id,
        policy_decision_id=ok_req.policy_decision_id,
        binding_digest=ok_req.binding_digest,
        decided_at=now,
    )
    ok_exec = await adapter.execute_simulation(ok_req, approval_id=apr_ok.approval_id, now=now)
    assert ok_exec.status == ContainmentStatus.EXECUTED
    assert ok_exec.is_simulated is True
    assert ok_exec.simulated_outcome["os_command_executed"] is False
    ok_ver = verifier.verify(request=ok_req, execution=ok_exec, approval=apr_ok, verified_at=now)
    assert ok_ver.verification_result == VerificationOutcome.VERIFIED
    assert "ev-risk-risk-sim-1" in ok_ver.related_evidence_ids
    assert "ev-graph-101" in ok_ver.related_evidence_ids

    # 2. Failed simulated execution -> FAILED
    fail_req = ContainmentActionRequest(
        action_id="act-fail",
        incident_id="inc-sim-1",
        idempotency_key="idem-fail-000001",
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-fail-01",
        risk_assessment_id="risk-sim-1",
        policy_decision_id="pol-sim-1",
        risk_score=15.0,
        risk_tier=RiskTier.LOW,
        requires_human_approval=False,
        requested_by="tester",
    )
    fail_exec = await adapter.execute_simulation(fail_req, now=now)
    assert fail_exec.status == ContainmentStatus.FAILED
    fail_ver = verifier.verify(request=fail_req, execution=fail_exec, verified_at=now)
    assert fail_ver.verification_result == VerificationOutcome.FAILED

    # 3. Missing telemetry -> INCONCLUSIVE
    blind_req = ContainmentActionRequest(
        action_id="act-blind",
        incident_id="inc-sim-1",
        idempotency_key="idem-blind-00001",
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-blind-01",
        risk_assessment_id="risk-sim-1",
        policy_decision_id="pol-sim-1",
        risk_score=15.0,
        risk_tier=RiskTier.LOW,
        requires_human_approval=False,
        requested_by="tester",
    )
    blind_exec = await adapter.execute_simulation(blind_req, now=now)
    assert blind_exec.status == ContainmentStatus.EXECUTED
    blind_ver = verifier.verify(request=blind_req, execution=blind_exec, verified_at=now)
    assert blind_ver.verification_result == VerificationOutcome.INCONCLUSIVE

    # Contradictory telemetry on executed action also yields FAILED
    bad_tel_ver = verifier.verify(
        request=ok_req,
        execution=ok_exec,
        approval=apr_ok,
        observed_telemetry=ObservedContainmentTelemetry(
            observed_status=ContainmentStatus.EXECUTED,
            observed_post_state="host_unisolated",
            effect_applied=True,
            telemetry_available=True,
        ),
        verified_at=now,
    )
    assert bad_tel_ver.verification_result == VerificationOutcome.FAILED
