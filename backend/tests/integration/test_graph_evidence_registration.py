"""Integration tests for graph exploration registering findings in Evidence Map."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Neo4jSettings, Settings
from resilinet_soc.domain.enums import CitationTier, ClaimVerificationStatus, DataOrigin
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
    IPAddressNode,
    NetworkGraphService,
    ServiceNode,
)
from resilinet_soc.infrastructure.database import (
    Base,
    EvidenceItemORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)


@pytest.mark.integration
async def test_graph_service_registers_bfs_and_dfs_findings_with_provenance(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "graph_evidence.db"
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        neo4j=Neo4jSettings(max_bfs_depth=3, max_dfs_depth=4, max_path_results=10),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    graph_repo = InMemoryNetworkGraphRepository()

    now = datetime(2026, 12, 3, 16, 0, tzinfo=UTC)
    await graph_repo.upsert_node(
        IPAddressNode(
            node_id="ip-attacker",
            ip="198.51.100.44",
            is_internal=False,
            source_evidence_ids=("ev-nf-evt-1",),
            provenance="ingestion:ocsf",
            observed_at=now,
        )
    )
    await graph_repo.upsert_node(
        AssetNode(
            node_id="asset-web-01",
            hostname="web-01.dmz",
            asset_role="web_gateway",
            importance=0.6,
            is_critical_asset=False,
            source_evidence_ids=("ev-cmdb-web",),
            provenance="cmdb",
            observed_at=now,
        )
    )
    await graph_repo.upsert_node(
        ServiceNode(
            node_id="svc-ssh-web",
            service_name="ssh",
            port=22,
            criticality=0.5,
            source_evidence_ids=("ev-nmap-22",),
            provenance="service_inventory",
            observed_at=now,
        )
    )
    await graph_repo.upsert_node(
        AssetNode(
            node_id="asset-db-core",
            hostname="db-core.internal",
            asset_role="database",
            importance=0.95,
            is_critical_asset=True,
            source_evidence_ids=("ev-cmdb-db",),
            provenance="cmdb",
            observed_at=now,
        )
    )

    for src, dst, rel, ev_id in (
        ("ip-attacker", "asset-web-01", GraphRelationshipType.CONNECTED_TO, "ev-nf-evt-1"),
        ("asset-web-01", "svc-ssh-web", GraphRelationshipType.RUNS_SERVICE, "ev-cmdb-web"),
        ("asset-web-01", "asset-db-core", GraphRelationshipType.DEPENDS_ON, "ev-cmdb-dep"),
        ("asset-db-core", "asset-web-01", GraphRelationshipType.CONNECTED_TO, "ev-cycle"),
    ):
        await graph_repo.upsert_edge(
            GraphEdge(
                source_node_id=src,
                target_node_id=dst,
                relationship_type=rel,
                source_evidence_ids=(ev_id,),
                provenance="topology_sync",
                first_seen_at=now - timedelta(minutes=15),
                last_seen_at=now,
            )
        )

    graph_service = NetworkGraphService(
        graph_repository=graph_repo,
        settings=settings.neo4j,
        evidence_repository=evidence_repo,
        audit_repository=audit_repo,
    )

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            bfs_out = await graph_service.explore_dependencies(
                session,
                "ip-attacker",
                incident_id="inc-graph-1",
                data_origin=DataOrigin.SIMULATED,
                correlation_id="corr-g-1",
            )
            dfs_out = await graph_service.discover_attack_paths(
                session,
                "ip-attacker",
                incident_id="inc-graph-1",
                data_origin=DataOrigin.SIMULATED,
                correlation_id="corr-g-1",
            )

            assert len(bfs_out.result.reachable_nodes) == 3
            assert len(dfs_out.result.paths) == 1
            assert dfs_out.result.paths[0].path.node_ids == [
                "ip-attacker",
                "asset-web-01",
                "asset-db-core",
            ]
            assert len(dfs_out.path_evidence_ids) == 1

            stored_path_ev = await evidence_repo.get_by_id(session, dfs_out.path_evidence_ids[0])
            assert stored_path_ev is not None
            assert stored_path_ev.evidence_role == "inferred_correlation"
            assert "ev-nf-evt-1" in stored_path_ev.metadata["supporting_source_evidence_ids"]
            assert "ev-cmdb-dep" in stored_path_ev.metadata["supporting_source_evidence_ids"]

            # Validate claim citing the registered DFS path evidence
            validator = EvidenceClaimValidator(evidence_repo)
            claim_out = await validator.validate_claim(
                session,
                ClaimCandidate(
                    claim_id="clm-path-1",
                    statement=(
                        "Potential attack path reaches critical database asset-db-core "
                        f"[{stored_path_ev.item.source_ref}]."
                    ),
                    claims_observed_event_fact=False,
                ),
                incident_id="inc-graph-1",
            )
            assert claim_out.claim.status == ClaimVerificationStatus.SUPPORTED
            assert claim_out.tier == CitationTier.SECONDARY

            # Re-running identical traversal is idempotent in Evidence Map
            bfs_repeat = await graph_service.explore_dependencies(
                session, "ip-attacker", incident_id="inc-graph-1"
            )
            assert bfs_repeat.evidence_id == bfs_out.evidence_id
            ev_count = await session.scalar(select(func.count(EvidenceItemORM.evidence_id)))
            assert ev_count == 3  # 1 BFS + 1 DFS path + 1 DFS summary

        audit_check = await AuditService(session_factory, audit_repo).verify_integrity()
        assert audit_check.valid is True
        assert audit_check.checked_count == 3
    finally:
        await engine.dispose()
