"""Integration tests for BlastRadiusService Evidence Map and audit persistence."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Neo4jSettings, RiskSettings, Settings
from resilinet_soc.domain.enums import (
    AuditEventType,
    CitationTier,
    ClaimVerificationStatus,
    DataOrigin,
    RiskTier,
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
    EvidenceItemORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.risk import BlastRadiusService


@pytest.mark.integration
async def test_blast_radius_service_registers_evidence_and_is_idempotent(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "risk_service.db"
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4),
        risk=RiskSettings(),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    graph_repo = InMemoryNetworkGraphRepository()

    now = datetime(2026, 12, 3, 17, 0, tzinfo=UTC)
    web = AssetNode(
        node_id="asset-web",
        hostname="web.dmz",
        importance=0.6,
        is_critical_asset=False,
        source_evidence_ids=("ev-cmdb-web",),
        provenance="cmdb",
        observed_at=now,
    )
    app = AssetNode(
        node_id="asset-app",
        hostname="app.internal",
        importance=0.75,
        is_critical_asset=False,
        source_evidence_ids=("ev-cmdb-app",),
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
    svc_db = ServiceNode(
        node_id="svc-oracle",
        service_name="oracle",
        port=1521,
        criticality=0.95,
        source_evidence_ids=("ev-svc-db",),
        provenance="cmdb",
        observed_at=now,
    )
    for node in (web, app, db, svc_db):
        await graph_repo.upsert_node(node)

    for src, dst, rel in (
        ("asset-web", "asset-app", GraphRelationshipType.CONNECTED_TO),
        ("asset-app", "asset-db", GraphRelationshipType.DEPENDS_ON),
        ("asset-db", "svc-oracle", GraphRelationshipType.RUNS_SERVICE),
    ):
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id=src,
                target_node_id=dst,
                relationship_type=rel,
                source_evidence_ids=(f"ev-{src}-{dst}",),
                provenance="topology",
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

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            dep_outcome = await graph_service.explore_dependencies(
                session, "asset-web", incident_id="inc-br-1"
            )
            path_outcome = await graph_service.discover_attack_paths(
                session, "asset-web", incident_id="inc-br-1"
            )

            first = await risk_service.assess_from_graph_outcomes(
                session,
                incident_id="inc-br-1",
                target_asset_id="asset-web",
                dependency_outcome=dep_outcome,
                attack_path_outcome=path_outcome,
                start_node=web,
                total_graph_assets=4,
                operational_impact_factor=0.70,
                severity_confidence_multiplier=1.0,
                data_origin=DataOrigin.SIMULATED,
                correlation_id="corr-br-1",
            )
            assert first.created is True
            assert first.assessment.risk_tier in (RiskTier.HIGH, RiskTier.CRITICAL)
            assert first.assessment.score >= 60.0
            assert "oracle:1521" in first.impacted_services
            assert dep_outcome.evidence_id in first.assessment.source_graph_evidence_ids

            # Repeated processing with identical inputs is idempotent
            second = await risk_service.assess_from_graph_outcomes(
                session,
                incident_id="inc-br-1",
                target_asset_id="asset-web",
                dependency_outcome=dep_outcome,
                attack_path_outcome=path_outcome,
                start_node=web,
                total_graph_assets=4,
                operational_impact_factor=0.70,
                severity_confidence_multiplier=1.0,
                data_origin=DataOrigin.SIMULATED,
                correlation_id="corr-br-1",
            )
            assert second.created is False
            assert second.assessment.assessment_id == first.assessment.assessment_id
            assert second.evidence_id == first.evidence_id

            stored_risk_ev = await evidence_repo.get_by_id(session, first.evidence_id)
            assert stored_risk_ev is not None
            assert stored_risk_ev.metadata["formula_version"] == "resilinet-baseline-v1.0"
            assert stored_risk_ev.metadata["is_baseline_formula"] is True

            # Validate claim citing risk_score evidence
            validator = EvidenceClaimValidator(evidence_repo)
            claim_res = await validator.validate_claim(
                session,
                ClaimCandidate(
                    claim_id="clm-risk-1",
                    statement=(
                        f"Blast-radius score {first.assessment.score:.2f} places incident in "
                        f"{first.assessment.risk_tier.value} tier "
                        f"[{stored_risk_ev.item.source_ref}]."
                    ),
                    claims_observed_event_fact=False,
                ),
                incident_id="inc-br-1",
            )
            assert claim_res.claim.status == ClaimVerificationStatus.SUPPORTED
            assert claim_res.tier == CitationTier.SECONDARY

            risk_ev_count = await session.scalar(
                select(func.count(EvidenceItemORM.evidence_id)).where(
                    EvidenceItemORM.source_type == "risk_score"
                )
            )
            assert risk_ev_count == 1

            risk_audit_count = await session.scalar(
                select(func.count(AuditRecordORM.audit_id)).where(
                    AuditRecordORM.event_type == AuditEventType.RISK_CALCULATED.value
                )
            )
            assert risk_audit_count == 1

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
    finally:
        await engine.dispose()
