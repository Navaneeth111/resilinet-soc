"""Unit tests for core RESILINET-SOC domain models and invariants."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from resilinet_soc.domain import (
    AdvisoryActionRecommendation,
    AgentRole,
    ApprovalDecision,
    ApprovalDecisionRecord,
    AssetImpactNode,
    AuditEventType,
    AuditRecord,
    BlastRadiusAssessment,
    BlastRadiusBreakdown,
    BlastRadiusInput,
    CitationRef,
    CitationTier,
    CitationValidationResult,
    Claim,
    ClaimVerificationStatus,
    ContainmentActionRequest,
    ContainmentActionType,
    ContainmentPolicyDecision,
    ContainmentStatus,
    DataOrigin,
    EvidenceClaimLink,
    EvidenceItem,
    EvidenceSourceType,
    IncidentReport,
    NetworkEndpoint,
    NetworkTrafficMetrics,
    ReportAudience,
    ReportLanguage,
    ResponseVerificationRecord,
    RiskTier,
    SecurityFindingEvent,
    SeverityLevel,
    VerificationOutcome,
    WebSocketChannel,
    WebSocketEventEnvelope,
    WebSocketEventType,
)


@pytest.mark.unit
def test_ocsf_event_normalizes_naive_timestamps_to_utc() -> None:
    naive_dt = datetime(2026, 12, 3, 10, 0, 0)
    event = SecurityFindingEvent(
        event_id="evt-001",
        correlation_id="corr-001",
        data_origin=DataOrigin.CIC_IDS2017,
        alert_type="SSH Brute Force",
        severity=SeverityLevel.HIGH,
        occurred_at=naive_dt,
        source=NetworkEndpoint(ip="192.168.10.15", port=51234),
        destination=NetworkEndpoint(ip="10.0.0.5", port=22, asset_id="srv-auth-01"),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", duration_seconds=12.4),
        raw_payload_sha256="a" * 64,
    )
    assert event.occurred_at.tzinfo == UTC
    assert str(event.source.ip) == "192.168.10.15"


@pytest.mark.unit
def test_supported_claim_requires_citations() -> None:
    with pytest.raises(ValidationError, match="at least one EvidenceItem"):
        Claim(
            claim_id="clm-001",
            statement="Host 10.0.0.5 experienced SSH brute force.",
            citations=[],
            status=ClaimVerificationStatus.SUPPORTED,
        )

    valid_claim = Claim(
        claim_id="clm-002",
        statement="Host 10.0.0.5 experienced SSH brute force [network_flow:001].",
        citations=[
            CitationRef(
                evidence_id="ev-001",
                citation_tag="[network_flow:001]",
                tier=CitationTier.PRIMARY,
            )
        ],
        status=ClaimVerificationStatus.SUPPORTED,
    )
    assert len(valid_claim.citations) == 1


@pytest.mark.unit
def test_citation_validation_counts_must_match_total() -> None:
    with pytest.raises(ValidationError, match="must equal total_claims"):
        CitationValidationResult(
            total_claims=5,
            supported_claims=3,
            unsupported_claims=1,
            contextual_observations=0,
            evidence_linkage_rate=0.6,
            citation_coverage=0.8,
            hallucination_rate=0.2,
        )


@pytest.mark.unit
def test_malayalam_report_requires_english_source_id() -> None:
    validation = CitationValidationResult(
        total_claims=2,
        supported_claims=2,
        unsupported_claims=0,
        contextual_observations=0,
        evidence_linkage_rate=1.0,
        citation_coverage=1.0,
        hallucination_rate=0.0,
    )
    with pytest.raises(ValidationError, match="source_english_report_id"):
        IncidentReport(
            report_id="rep-ml-001",
            incident_id="inc-001",
            language=ReportLanguage.ML,
            audience=ReportAudience.EXECUTIVE,
            title="സുരക്ഷാ സംഭവ റിപ്പോർട്ട്",
            narrative="സംഭവ സംഗ്രഹം [network_flow:001].",
            word_count=3,
            validation=validation,
        )

    ml_report = IncidentReport(
        report_id="rep-ml-001",
        incident_id="inc-001",
        language=ReportLanguage.ML,
        audience=ReportAudience.EXECUTIVE,
        title="സുരക്ഷാ സംഭവ റിപ്പോർട്ട്",
        narrative="സംഭവ സംഗ്രഹം [network_flow:001].",
        word_count=3,
        validation=validation,
        source_english_report_id="rep-en-001",
    )
    assert ml_report.source_english_report_id == "rep-en-001"


@pytest.mark.unit
def test_containment_request_enforces_hitl_above_low_risk() -> None:
    with pytest.raises(ValidationError, match="must require human approval"):
        ContainmentActionRequest(
            action_id="act-001",
            incident_id="inc-001",
            idempotency_key="idem-key-0001",
            action_type=ContainmentActionType.ISOLATE_HOST_SIM,
            target_asset_id="srv-db-01",
            risk_assessment_id="risk-001",
            policy_decision_id="pol-001",
            risk_score=74.5,
            risk_tier=RiskTier.HIGH,
            requires_human_approval=False,
            requested_by="investigation_agent",
        )


@pytest.mark.unit
def test_containment_policy_decoupled_from_advisory_llm_recommendation() -> None:
    advisory = AdvisoryActionRecommendation(
        recommendation_id="rec-001",
        incident_id="inc-001",
        suggested_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        target_asset_id="srv-db-01",
        rationale="Observed lateral movement from compromised workstation.",
        evidence_refs=["ev-001"],
        recommended_by=AgentRole.INVESTIGATION,
    )
    assert advisory.advisory_only is True

    with pytest.raises(ValidationError, match="forbids automatic containment"):
        ContainmentPolicyDecision(
            policy_decision_id="pol-bad-001",
            incident_id="inc-001",
            risk_assessment_id="risk-001",
            action_type=ContainmentActionType.ISOLATE_HOST_SIM,
            risk_score=65.0,
            risk_tier=RiskTier.HIGH,
            allowlisted=True,
            auto_execution_permitted=True,
            requires_human_approval=True,
            policy_reason="Should fail invariant.",
        )

    policy = ContainmentPolicyDecision(
        policy_decision_id="pol-001",
        incident_id="inc-001",
        risk_assessment_id="risk-001",
        action_type=ContainmentActionType.ISOLATE_HOST_SIM,
        risk_score=65.0,
        risk_tier=RiskTier.HIGH,
        allowlisted=True,
        auto_execution_permitted=False,
        requires_human_approval=True,
        policy_reason="High blast-radius risk requires analyst approval.",
    )
    assert policy.requires_human_approval is True


@pytest.mark.unit
def test_evidence_and_audit_models_are_immutable_and_linked() -> None:
    ev = EvidenceItem(
        evidence_id="ev-001",
        source_type=EvidenceSourceType.MITRE,
        source_ref="mitre:T1110",
        incident_id="inc-001",
        content="Brute Force SSH activity detected.",
        confidence=0.92,
        provenance="mitre_cache",
        data_origin=DataOrigin.SIMULATED,
        associated_claim_ids=("clm-001",),
    )
    with pytest.raises(ValidationError):
        ev.content = "Tampered content"  # type: ignore[misc]

    link = EvidenceClaimLink(
        link_id="lnk-001",
        evidence_id=ev.evidence_id,
        claim_id="clm-001",
        citation_tag="[mitre:T1110]",
    )
    assert link.evidence_id == "ev-001"

    ws_event = WebSocketEventEnvelope(
        event_id="wse-001",
        event_type=WebSocketEventType.APPROVAL_REQUESTED,
        channel=WebSocketChannel.CONTAINMENT_APPROVALS,
        incident_id="inc-001",
        sequence_no=1,
        payload={"action_id": "act-001"},
    )
    assert ws_event.channel == WebSocketChannel.CONTAINMENT_APPROVALS

    audit = AuditRecord(
        audit_id="aud-001",
        sequence_no=1,
        event_type=AuditEventType.VERIFICATION_COMPLETED,
        actor="verification_service",
        incident_id="inc-001",
        entity_type="verification",
        entity_id="ver-001",
        summary="Containment verified successfully.",
        evidence_refs=(ev.evidence_id,),
        previous_record_hash="0" * 64,
        record_hash="b" * 64,
    )
    with pytest.raises(ValidationError):
        audit.summary = "Tampered audit"  # type: ignore[misc]


@pytest.mark.unit
def test_evidence_risk_verification_and_audit_models_construct_cleanly() -> None:
    ev = EvidenceItem(
        evidence_id="ev-001",
        source_type=EvidenceSourceType.MITRE,
        source_ref="mitre:T1110",
        incident_id="inc-001",
        content="Brute Force SSH activity detected.",
        confidence=0.92,
        provenance="mitre_cache",
        data_origin=DataOrigin.SIMULATED,
    )
    risk_input = BlastRadiusInput(
        incident_id="inc-001",
        target_asset_id="srv-01",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-01",
                asset_importance=0.8,
                service_criticality=0.9,
                hop_distance=0,
            )
        ],
        reachable_dependency_count=2,
        total_graph_assets=10,
        operational_impact_factor=0.6,
    )
    assessment = BlastRadiusAssessment(
        assessment_id="risk-001",
        incident_id="inc-001",
        score=64.0,
        risk_tier=RiskTier.HIGH,
        breakdown=BlastRadiusBreakdown(
            asset_importance_score=0.8,
            network_dependency_score=0.2,
            service_criticality_score=0.9,
            operational_impact_score=0.6,
            severity_multiplier=1.0,
            weights_used={
                "asset_importance": 0.30,
                "network_dependency": 0.25,
                "service_criticality": 0.25,
                "operational_impact": 0.20,
            },
        ),
        justification="High service criticality on core authentication node.",
    )
    approval = ApprovalDecisionRecord(
        approval_id="apr-001",
        action_id="act-001",
        incident_id="inc-001",
        decision=ApprovalDecision.APPROVED,
        approver_id="analyst-01",
        rationale="Verified malicious SSH brute force.",
    )
    verification = ResponseVerificationRecord(
        verification_id="ver-001",
        incident_id="inc-001",
        action_id="act-001",
        approval_id=approval.approval_id,
        execution_id="exec-001",
        requested_action=ContainmentActionType.BLOCK_IP_SIM,
        approval_decision=ApprovalDecision.APPROVED,
        execution_result=ContainmentStatus.EXECUTED,
        verification_result=VerificationOutcome.VERIFIED,
        summary="Simulated firewall block verified.",
        related_evidence_ids=[ev.evidence_id],
    )
    audit = AuditRecord(
        audit_id="aud-001",
        event_type=AuditEventType.VERIFICATION_COMPLETED,
        actor="verification_service",
        incident_id="inc-001",
        entity_type="verification",
        entity_id=verification.verification_id,
        summary="Containment verified successfully.",
        evidence_refs=[ev.evidence_id],
    )
    assert risk_input.target_asset_id == "srv-01"
    assert assessment.is_baseline_formula is True
    assert audit.event_type == AuditEventType.VERIFICATION_COMPLETED
