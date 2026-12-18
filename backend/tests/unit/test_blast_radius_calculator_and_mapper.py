"""Unit tests for BlastRadiusCalculator and GraphToBlastRadiusMapper."""

from datetime import UTC, datetime, timedelta

import pytest

from resilinet_soc.core.config import RiskSettings
from resilinet_soc.core.exceptions import ValidationError
from resilinet_soc.domain.enums import DataOrigin, RiskTier
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput
from resilinet_soc.graph import (
    AssetNode,
    GraphEdge,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    IPAddressNode,
    ServiceNode,
    TraversalConstraints,
)
from resilinet_soc.risk import (
    BASELINE_FORMULA_VERSION,
    BlastRadiusCalculator,
    GraphToBlastRadiusMapper,
)


@pytest.mark.unit
def test_calculator_exact_formula_min_max_and_contributions() -> None:
    calc = BlastRadiusCalculator()
    assert calc.formula_version == BASELINE_FORMULA_VERSION

    # Minimum boundary: all zero inputs -> score 0.0 (LOW)
    min_input = BlastRadiusInput(
        incident_id="inc-min",
        target_asset_id="srv-0",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-0",
                asset_importance=0.0,
                service_criticality=0.0,
                hop_distance=0,
            )
        ],
        reachable_dependency_count=0,
        total_graph_assets=10,
        operational_impact_factor=0.0,
        severity_confidence_multiplier=1.0,
    )
    min_res = calc.calculate(min_input)
    assert min_res.score == 0.0
    assert min_res.risk_tier == RiskTier.LOW
    assert min_res.is_baseline_formula is True
    assert min_res.formula_version == BASELINE_FORMULA_VERSION
    assert sum(min_res.breakdown.weighted_contributions.values()) == 0.0

    # Maximum boundary: full criticality at hop 0 -> score 100.0 (CRITICAL)
    max_input = BlastRadiusInput(
        incident_id="inc-max",
        target_asset_id="srv-max",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-max",
                asset_importance=1.0,
                service_criticality=1.0,
                hop_distance=0,
            )
        ],
        reachable_dependency_count=10,
        total_graph_assets=10,
        operational_impact_factor=1.0,
        severity_confidence_multiplier=1.0,
    )
    max_res = calc.calculate(max_input)
    assert max_res.score == 100.0
    assert max_res.risk_tier == RiskTier.CRITICAL
    assert max_res.breakdown.weighted_contributions == {
        "asset_importance": 30.0,
        "network_dependency": 25.0,
        "service_criticality": 25.0,
        "operational_impact": 20.0,
    }


@pytest.mark.unit
def test_calculator_threshold_boundaries_and_custom_configuration() -> None:
    calc = BlastRadiusCalculator()
    assert calc.classify_tier(29.9999) == RiskTier.LOW
    assert calc.classify_tier(30.0) == RiskTier.MEDIUM
    assert calc.classify_tier(59.9999) == RiskTier.MEDIUM
    assert calc.classify_tier(60.0) == RiskTier.HIGH
    assert calc.classify_tier(79.9999) == RiskTier.HIGH
    assert calc.classify_tier(80.0) == RiskTier.CRITICAL

    custom_settings = RiskSettings(
        weight_asset_importance=0.50,
        weight_network_dependency=0.20,
        weight_service_criticality=0.20,
        weight_operational_impact=0.10,
        low_threshold=20.0,
        medium_threshold=50.0,
        high_threshold=75.0,
    )
    custom_calc = BlastRadiusCalculator(custom_settings)
    sample = BlastRadiusInput(
        incident_id="inc-custom",
        target_asset_id="srv-1",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-1",
                asset_importance=0.80,
                service_criticality=0.50,
                hop_distance=0,
            )
        ],
        reachable_dependency_count=5,
        total_graph_assets=10,
        operational_impact_factor=0.50,
        severity_confidence_multiplier=1.0,
    )
    # 100 * (0.50*0.80 + 0.20*0.50 + 0.20*0.50 + 0.10*0.50) = 65.0 -> HIGH under custom cutoffs
    res = custom_calc.calculate(sample)
    assert res.score == 65.0
    assert res.risk_tier == RiskTier.HIGH
    assert res.breakdown.thresholds_used["high_max"] == 75.0


@pytest.mark.unit
def test_calculator_deduplicates_duplicate_affected_assets() -> None:
    calc = BlastRadiusCalculator()
    duplicated = BlastRadiusInput(
        incident_id="inc-dup",
        target_asset_id="srv-db",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-db",
                asset_importance=0.9,
                service_criticality=0.8,
                hop_distance=2,
            ),
            AssetImpactNode(
                asset_id="srv-db",
                asset_importance=0.9,
                service_criticality=0.95,
                hop_distance=1,
            ),
        ],
        reachable_dependency_count=1,
        total_graph_assets=5,
        operational_impact_factor=0.4,
    )
    single = BlastRadiusInput(
        incident_id="inc-dup",
        target_asset_id="srv-db",
        affected_assets=[
            AssetImpactNode(
                asset_id="srv-db",
                asset_importance=0.9,
                service_criticality=0.95,
                hop_distance=1,
            )
        ],
        reachable_dependency_count=1,
        total_graph_assets=5,
        operational_impact_factor=0.4,
    )
    assert calc.calculate(duplicated).score == calc.calculate(single).score


@pytest.mark.unit
async def test_graph_mapper_deduplicates_multi_path_assets_and_handles_missing_data() -> None:
    repo = InMemoryNetworkGraphRepository()
    now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

    # Diamond topology: entry -> m1 -> db-crit and entry -> m2 -> db-crit
    for nid, imp, crit in (
        ("entry", 0.3, False),
        ("m1", 0.5, False),
        ("m2", 0.6, False),
        ("db-crit", 0.95, True),
    ):
        await repo.upsert_node(
            AssetNode(
                node_id=nid,
                hostname=f"{nid}.local",
                importance=imp,
                is_critical_asset=crit,
                source_evidence_ids=(f"ev-{nid}",),
                provenance="cmdb",
                data_origin=DataOrigin.SIMULATED,
                observed_at=now,
            )
        )
    await repo.upsert_node(
        ServiceNode(
            node_id="svc-pg",
            service_name="postgres",
            port=5432,
            criticality=0.9,
            source_evidence_ids=("ev-pg",),
            provenance="cmdb",
            observed_at=now,
        )
    )
    for src, dst, rel in (
        ("entry", "m1", GraphRelationshipType.CONNECTED_TO),
        ("entry", "m2", GraphRelationshipType.CONNECTED_TO),
        ("m1", "db-crit", GraphRelationshipType.DEPENDS_ON),
        ("m2", "db-crit", GraphRelationshipType.DEPENDS_ON),
        ("db-crit", "svc-pg", GraphRelationshipType.RUNS_SERVICE),
    ):
        await repo.upsert_edge(
            GraphEdge(
                source_node_id=src,
                target_node_id=dst,
                relationship_type=rel,
                source_evidence_ids=(f"ev-{src}-{dst}",),
                provenance="netflow",
                first_seen_at=now - timedelta(minutes=10),
                last_seen_at=now,
            )
        )

    bfs = await repo.bfs_dependencies("entry", TraversalConstraints(max_depth=4))
    dfs = await repo.dfs_attack_paths("entry", TraversalConstraints(max_depth=4, max_paths=10))
    assert len(dfs.paths) == 2  # db-crit appears in BOTH paths

    mapper = GraphToBlastRadiusMapper()
    start_node = await repo.get_node("entry")
    mapped = mapper.map(
        incident_id="inc-diamond",
        target_asset_id="entry",
        reachability=bfs,
        attack_paths=dfs,
        start_node=start_node,
        total_graph_assets=4,
        operational_impact_factor=0.6,
        severity_confidence_multiplier=0.95,
    )
    # db-crit is counted ONCE despite appearing in BFS + 2 DFS paths
    assert mapped.unique_asset_ids == ("db-crit", "entry", "m1", "m2")
    assert len(mapped.blast_input.affected_assets) == 4
    db_impact = next(a for a in mapped.blast_input.affected_assets if a.asset_id == "db-crit")
    assert db_impact.service_criticality == 0.9
    assert db_impact.hop_distance == 2
    assert "postgres:5432" in mapped.impacted_services
    assert "ev-m1-db-crit" in mapped.source_graph_evidence_ids
    # entry, m1, m2 have no ServiceNode -> conservative 0.50 warning logged (never silent 0.0)
    assert any(
        "conservative unknown-service criticality" in w for w in mapped.missing_data_warnings
    )

    # Missing/incomplete inputs raise explicit ValidationError instead of returning 0
    with pytest.raises(ValidationError, match="At least one"):
        mapper.map(
            incident_id="inc-bad",
            target_asset_id="entry",
            total_graph_assets=4,
            operational_impact_factor=0.5,
        )
    with pytest.raises(ValidationError, match="total_graph_assets"):
        mapper.map(
            incident_id="inc-bad",
            target_asset_id="entry",
            reachability=bfs,
            total_graph_assets=0,
            operational_impact_factor=0.5,
        )
    with pytest.raises(ValidationError, match="operational_impact_factor"):
        mapper.map(
            incident_id="inc-bad",
            target_asset_id="entry",
            reachability=bfs,
            total_graph_assets=4,
            operational_impact_factor=None,
        )

    # Non-AssetNode target (only IPAddressNode) applies conservative 0.50 rather than 0.0
    ip_only_repo = InMemoryNetworkGraphRepository()
    ip_node = IPAddressNode(node_id="ip-only", ip="10.0.0.99", provenance="alert")
    await ip_only_repo.upsert_node(ip_node)
    ip_bfs = await ip_only_repo.bfs_dependencies("ip-only", TraversalConstraints(max_depth=2))
    ip_mapped = mapper.map(
        incident_id="inc-ip-only",
        target_asset_id="ip-only",
        reachability=ip_bfs,
        start_node=ip_node,
        total_graph_assets=5,
        operational_impact_factor=0.5,
    )
    assert ip_mapped.blast_input.affected_assets[0].asset_importance == 0.50
    assert any("No AssetNode metadata available" in w for w in ip_mapped.missing_data_warnings)
