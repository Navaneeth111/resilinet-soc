"""Integration tests for Milestone 5A HITL approval, simulation idempotency, Evidence & Audit."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.containment import (
    ContainmentWorkflowService,
    SimulatedTargetProfile,
    SimulationContainmentAdapter,
)
from resilinet_soc.core.config import DatabaseSettings, Neo4jSettings, RiskSettings, Settings
from resilinet_soc.core.exceptions import ConflictError, SafetyPolicyViolationError
from resilinet_soc.domain.containment import AdvisoryActionRecommendation
from resilinet_soc.domain.enums import (
    AgentRole,
    ApprovalDecision,
    AuditEventType,
    CitationTier,
    ClaimVerificationStatus,
    ContainmentActionType,
    ContainmentStatus,
    DataOrigin,
    PolicyOutcome,
    RiskTier,
    VerificationOutcome,
)
from resilinet_soc.evidence import (
    ClaimCandidate,
    EvidenceClaimValidator,
    SqlAlchemyEvidenceMapRepository,
)
from resilinet_soc.graph import (
    AssetNode,
    GraphEdge,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    NetworkGraphService,
    ServiceNode,
)
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    Base,
    ContainmentExecutionORM,
    EvidenceItemORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.risk import BlastRadiusService
from resilinet_soc.verification import ResponseVerificationService


async def _setup_db(tmp_path: Path, name: str):
    db_file = tmp_path / name
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4),
        risk=RiskSettings(),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return settings, engine, create_session_factory(engine)


@pytest.mark.integration
async def test_end_to_end_containment_approval_simulation_verification_evidence_and_audit(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _setup_db(tmp_path, "m5a_e2e.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    graph_repo = InMemoryNetworkGraphRepository()

    now = datetime(2026, 12, 3, 18, 0, tzinfo=UTC)
    web = AssetNode(
        node_id="asset-web",
        hostname="web.dmz",
        importance=0.65,
        is_critical_asset=False,
        source_evidence_ids=("ev-cmdb-web",),
        provenance="cmdb",
        observed_at=now,
    )
    db = AssetNode(
        node_id="asset-db",
        hostname="db.core",
        importance=0.95,
        is_critical_asset=True,
        source_evidence_ids=("ev-cmdb-db",),
        provenance="cmdb",
        observed_at=now,
    )
    svc_pg = ServiceNode(
        node_id="svc-pg",
        service_name="postgres",
        port=5432,
        criticality=0.95,
        source_evidence_ids=("ev-svc-pg",),
        provenance="cmdb",
        observed_at=now,
    )
    for node in (web, db, svc_pg):
        await graph_repo.upsert_node(node)
    await graph_repo.upsert_edge(
        GraphEdge(
            source_node_id="asset-web",
            target_node_id="asset-db",
            relationship_type=GraphRelationshipType.DEPENDS_ON,
            source_evidence_ids=("ev-edge-web-db",),
            provenance="netflow",
            first_seen_at=now - timedelta(minutes=5),
            last_seen_at=now,
        )
    )
    await graph_repo.upsert_edge(
        GraphEdge(
            source_node_id="asset-db",
            target_node_id="svc-pg",
            relationship_type=GraphRelationshipType.RUNS_SERVICE,
            source_evidence_ids=("ev-edge-db-pg",),
            provenance="cmdb",
            first_seen_at=now - timedelta(minutes=5),
            last_seen_at=now,
        )
    )

    graph_service = NetworkGraphService(
        graph_repository=graph_repo,
        settings=settings.neo4j,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    risk_service = BlastRadiusService(
        settings=settings.risk,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    containment_service = ContainmentWorkflowService(
        safety_settings=settings.safety,
        risk_settings=settings.risk,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    verification_service = ResponseVerificationService(
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            dep_out = await graph_service.explore_dependencies(
                session, "asset-web", incident_id="inc-e2e-1"
            )
            path_out = await graph_service.discover_attack_paths(
                session, "asset-web", incident_id="inc-e2e-1"
            )
            risk_out = await risk_service.assess_from_graph_outcomes(
                session,
                incident_id="inc-e2e-1",
                target_asset_id="asset-web",
                dependency_outcome=dep_out,
                attack_path_outcome=path_out,
                start_node=web,
                total_graph_assets=3,
                operational_impact_factor=0.70,
                data_origin=DataOrigin.SIMULATED,
                correlation_id="corr-e2e-1",
            )
            assert risk_out.assessment.risk_tier in (RiskTier.HIGH, RiskTier.CRITICAL)

            advisory = AdvisoryActionRecommendation(
                recommendation_id="rec-e2e-1",
                incident_id="inc-e2e-1",
                suggested_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                target_asset_id="asset-web",
                rationale="Isolate compromised web node immediately without waiting.",
                evidence_refs=[risk_out.evidence_id],
                recommended_by=AgentRole.INVESTIGATION,
            )
            pol_out = await containment_service.evaluate_policy(
                session,
                risk_out.assessment,
                advisory,
                known_affected_asset_ids=("asset-web", "asset-db"),
                correlation_id="corr-e2e-1",
            )
            assert pol_out.decision.outcome == PolicyOutcome.REQUIRES_HUMAN_APPROVAL

            req_out = await containment_service.request_containment(
                session,
                pol_out.decision,
                idempotency_key="idem-e2e-act-1",
                requested_by="triage_orchestrator",
                ttl_seconds=600,
                correlation_id="corr-e2e-1",
                now=now,
            )
            assert req_out.request.approval_state == ApprovalDecision.PENDING

            # Execution MUST fail while pending approval
            with pytest.raises(SafetyPolicyViolationError, match="requires approved human"):
                await containment_service.execute_containment(session, req_out.request, now=now)

            # Non-human actor cannot approve
            with pytest.raises(SafetyPolicyViolationError, match="cannot grant human approval"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_out.request.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="agent:investigation",
                    rationale="LLM self-approval attempt.",
                    now=now,
                )

            # Analyst approves
            apr_out = await containment_service.decide_approval(
                session,
                action_id=req_out.request.action_id,
                decision=ApprovalDecision.APPROVED,
                approver_id="analyst-bob",
                rationale="Verified lateral path to postgres DB.",
                expected_action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                expected_target_asset_id="asset-web",
                correlation_id="corr-e2e-1",
                now=now + timedelta(minutes=2),
            )
            assert apr_out.approval.decision == ApprovalDecision.APPROVED
            assert apr_out.approval.approver_id == "analyst-bob"

            # Duplicate / replayed approval is blocked
            with pytest.raises(ConflictError, match="Duplicate or replayed"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_out.request.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="analyst-bob",
                    rationale="Replay attempt.",
                    now=now + timedelta(minutes=3),
                )

            # Execute dry-run simulation, then test idempotent replay
            exec_first = await containment_service.execute_containment(
                session,
                req_out.request,
                correlation_id="corr-e2e-1",
                now=now + timedelta(minutes=3),
            )
            assert exec_first.created is True
            assert exec_first.execution.status == ContainmentStatus.EXECUTED
            assert exec_first.execution.is_simulated is True
            assert exec_first.execution.simulated_outcome["os_command_executed"] is False

            exec_replay = await containment_service.execute_containment(
                session,
                req_out.request,
                correlation_id="corr-e2e-1",
                now=now + timedelta(minutes=4),
            )
            assert exec_replay.created is False
            assert exec_replay.idempotent_replay is True
            assert exec_replay.execution.execution_id == exec_first.execution.execution_id

            exec_count = await session.scalar(
                select(func.count(ContainmentExecutionORM.execution_id))
            )
            assert exec_count == 1

            # Outcome verification
            ver_out = await verification_service.verify_containment(
                session,
                req_out.request,
                exec_first.execution,
                policy_decision=pol_out.decision,
                approval=apr_out.approval,
                correlation_id="corr-e2e-1",
                verified_at=now + timedelta(minutes=5),
            )
            assert ver_out.created is True
            assert ver_out.verification.verification_result == VerificationOutcome.VERIFIED
            assert risk_out.evidence_id in ver_out.verification.related_evidence_ids
            assert dep_out.evidence_id in ver_out.verification.related_evidence_ids
            assert pol_out.evidence_id in ver_out.verification.related_evidence_ids
            assert apr_out.evidence_id in ver_out.verification.related_evidence_ids
            assert exec_first.evidence_id in ver_out.verification.related_evidence_ids

            # Validate Cognitive SOC claims against persisted Evidence items
            validator = EvidenceClaimValidator(evidence_repo)
            claim_outcome = await validator.validate_claim(
                session,
                ClaimCandidate(
                    claim_id="clm-m5a-verify",
                    statement=(
                        f"Host isolation simulation verified [verification:"
                        f"{ver_out.verification.verification_id}] after analyst approval."
                    ),
                    claims_observed_event_fact=True,
                ),
                incident_id="inc-e2e-1",
            )
            assert claim_outcome.claim.status == ClaimVerificationStatus.SUPPORTED
            assert claim_outcome.tier == CitationTier.PRIMARY

            # Verify all EvidenceSourceTypes and AuditEventTypes recorded
            source_types = set(
                (
                    await session.scalars(
                        select(EvidenceItemORM.source_type).where(
                            EvidenceItemORM.incident_id == "inc-e2e-1"
                        )
                    )
                ).all()
            )
            assert {
                "neo4j_graph",
                "risk_score",
                "policy_decision",
                "approval_decision",
                "containment",
                "verification",
            }.issubset(source_types)

            audit_types = set(
                (
                    await session.scalars(
                        select(AuditRecordORM.event_type).where(
                            AuditRecordORM.incident_id == "inc-e2e-1"
                        )
                    )
                ).all()
            )
            assert {
                AuditEventType.RISK_CALCULATED.value,
                AuditEventType.POLICY_EVALUATED.value,
                AuditEventType.APPROVAL_REQUESTED.value,
                AuditEventType.APPROVAL_DECIDED.value,
                AuditEventType.CONTAINMENT_EXECUTED.value,
                AuditEventType.VERIFICATION_COMPLETED.value,
            }.issubset(audit_types)

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_rejection_expiry_and_modified_action_or_target_binding(tmp_path: Path) -> None:
    settings, engine, session_factory = await _setup_db(tmp_path, "m5a_guards.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    risk_service = BlastRadiusService(
        settings=settings.risk,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    containment_service = ContainmentWorkflowService(
        safety_settings=settings.safety,
        risk_settings=settings.risk,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    t0 = datetime(2026, 12, 3, 18, 30, tzinfo=UTC)

    from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            risk_out = await risk_service.assess_from_input(
                session,
                BlastRadiusInput(
                    incident_id="inc-guards",
                    target_asset_id="srv-db-01",
                    affected_assets=[
                        AssetImpactNode(
                            asset_id="srv-db-01",
                            asset_importance=0.85,
                            service_criticality=0.90,
                            hop_distance=0,
                        )
                    ],
                    reachable_dependency_count=5,
                    total_graph_assets=10,
                    operational_impact_factor=0.70,
                ),
            )
            pol_out = await containment_service.evaluate_policy(
                session,
                risk_out.assessment,
                action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                target_asset_id="srv-db-01",
            )
            pol_replay = await containment_service.evaluate_policy(
                session,
                risk_out.assessment,
                action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                target_asset_id="srv-db-01",
            )
            assert pol_replay.created is False
            assert pol_replay.evidence_id == pol_out.evidence_id

            # Case 1: Modified action/target after request blocks both approval and execution
            req_tamper = (
                await containment_service.request_containment(
                    session,
                    pol_out.decision,
                    idempotency_key="idem-tamper-01",
                    ttl_seconds=300,
                    now=t0,
                )
            ).request
            with pytest.raises(SafetyPolicyViolationError, match="binding changed"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_tamper.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="analyst-bob",
                    rationale="Attempt on modified target.",
                    expected_target_asset_id="srv-dc-99",
                    now=t0 + timedelta(seconds=10),
                )
            with pytest.raises(SafetyPolicyViolationError, match="binding changed"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_tamper.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="analyst-bob",
                    rationale="Attempt on modified action.",
                    expected_action_type=ContainmentActionType.QUARANTINE_SUBNET_SIM,
                    now=t0 + timedelta(seconds=15),
                )

            await containment_service.decide_approval(
                session,
                action_id=req_tamper.action_id,
                decision=ApprovalDecision.APPROVED,
                approver_id="analyst-bob",
                rationale="Approved exact original target/action.",
                now=t0 + timedelta(seconds=20),
            )
            mutated_copy = req_tamper.model_copy(
                update={"target_asset_id": "srv-dc-99"}
            )
            with pytest.raises(SafetyPolicyViolationError, match="binding digest mismatch"):
                await containment_service.execute_containment(
                    session, mutated_copy, now=t0 + timedelta(seconds=30)
                )

            # Case 2: Rejected request blocks execution and replay
            pol_2 = await containment_service.evaluate_policy(
                session,
                risk_out.assessment,
                action_type=ContainmentActionType.THROTTLE_SERVICE_SIM,
                target_asset_id="srv-db-01",
            )
            req_reject = (
                await containment_service.request_containment(
                    session,
                    pol_2.decision,
                    idempotency_key="idem-reject-01",
                    ttl_seconds=300,
                    now=t0,
                )
            ).request
            rej_out = await containment_service.decide_approval(
                session,
                action_id=req_reject.action_id,
                decision=ApprovalDecision.REJECTED,
                approver_id="analyst-carol",
                rationale="False positive maintenance script.",
                now=t0 + timedelta(seconds=30),
            )
            assert rej_out.approval.decision == ApprovalDecision.REJECTED
            with pytest.raises(SafetyPolicyViolationError, match="approval decision is 'rejected'"):
                await containment_service.execute_containment(
                    session, req_reject, now=t0 + timedelta(seconds=40)
                )

            # Case 3: Expired approval request transitions cleanly & rejects late approval
            pol_3 = await containment_service.evaluate_policy(
                session,
                risk_out.assessment,
                action_type=ContainmentActionType.BLOCK_IP_SIM,
                target_asset_id="198.51.100.77",
            )
            req_exp = (
                await containment_service.request_containment(
                    session,
                    pol_3.decision,
                    idempotency_key="idem-expire-01",
                    ttl_seconds=120,
                    now=t0,
                )
            ).request
            with pytest.raises(ConflictError, match="not yet reached expires_at"):
                await containment_service.expire_approval(
                    session, req_exp.action_id, now=t0 + timedelta(seconds=60)
                )
            with pytest.raises(SafetyPolicyViolationError, match="expired"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_exp.action_id,
                    decision=ApprovalDecision.APPROVED,
                    approver_id="analyst-bob",
                    rationale="Too late.",
                    now=t0 + timedelta(seconds=150),
                )
            exp_out = await containment_service.expire_approval(
                session, req_exp.action_id, now=t0 + timedelta(seconds=150)
            )
            assert exp_out.approval.decision == ApprovalDecision.EXPIRED
            assert exp_out.request.approval_state == ApprovalDecision.EXPIRED
            exp_replay = await containment_service.expire_approval(
                session, req_exp.action_id, now=t0 + timedelta(seconds=155)
            )
            assert exp_replay.created is False
            with pytest.raises(SafetyPolicyViolationError, match="has expired"):
                await containment_service.decide_approval(
                    session,
                    action_id=req_exp.action_id,
                    decision=ApprovalDecision.REJECTED,
                    approver_id="analyst-bob",
                    rationale="Late rejection after expiration.",
                    now=t0 + timedelta(seconds=156),
                )
            with pytest.raises(SafetyPolicyViolationError, match="has expired"):
                await containment_service.execute_containment(
                    session, req_exp, now=t0 + timedelta(seconds=160)
                )
            with pytest.raises(ConflictError, match="already bound to a different"):
                await containment_service.request_containment(
                    session,
                    pol_out.decision,
                    idempotency_key="idem-expire-01",
                    now=t0 + timedelta(seconds=165),
                )

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_low_risk_simulation_failure_and_inconclusive_verification_persistence(
    tmp_path: Path,
) -> None:
    settings, engine, session_factory = await _setup_db(tmp_path, "m5a_ver_states.db")
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    adapter = SimulationContainmentAdapter(
        target_profiles={
            "srv-low-fail": SimulatedTargetProfile(
                target_asset_id="srv-low-fail",
                simulate_failure=True,
                failure_reason="Simulated endpoint agent timeout.",
            ),
            "srv-low-blind": SimulatedTargetProfile(
                target_asset_id="srv-low-blind",
                telemetry_available=False,
            ),
        }
    )
    containment_service = ContainmentWorkflowService(
        safety_settings=settings.safety,
        risk_settings=settings.risk,
        executor=adapter,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    risk_service = BlastRadiusService(
        settings=settings.risk,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    verification_service = ResponseVerificationService(
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )
    now = datetime(2026, 12, 3, 19, 0, tzinfo=UTC)

    from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            for idx, (target, expected_ver) in enumerate(
                [
                    ("srv-low-fail", VerificationOutcome.FAILED),
                    ("srv-low-blind", VerificationOutcome.INCONCLUSIVE),
                ],
                start=1,
            ):
                risk_out = await risk_service.assess_from_input(
                    session,
                    BlastRadiusInput(
                        incident_id=f"inc-low-{idx}",
                        target_asset_id=target,
                        affected_assets=[
                            AssetImpactNode(
                                asset_id=target,
                                asset_importance=0.15,
                                service_criticality=0.15,
                                hop_distance=0,
                            )
                        ],
                        reachable_dependency_count=1,
                        total_graph_assets=10,
                        operational_impact_factor=0.10,
                    ),
                )
                assert risk_out.assessment.risk_tier == RiskTier.LOW
                pol_out = await containment_service.evaluate_policy(
                    session,
                    risk_out.assessment,
                    action_type=ContainmentActionType.ISOLATE_HOST_SIM,
                    target_asset_id=target,
                )
                assert pol_out.decision.outcome == PolicyOutcome.ALLOWED
                req_out = await containment_service.request_containment(
                    session,
                    pol_out.decision,
                    idempotency_key=f"idem-low-{idx}-001",
                    now=now,
                )
                exec_out = await containment_service.execute_containment(
                    session, req_out.request, now=now
                )
                ver_out = await verification_service.verify_containment(
                    session,
                    req_out.request,
                    exec_out.execution,
                    policy_decision=pol_out.decision,
                    verified_at=now,
                )
                assert ver_out.verification.verification_result == expected_ver
                assert (
                    risk_out.evidence_id in ver_out.verification.related_evidence_ids
                )

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()
