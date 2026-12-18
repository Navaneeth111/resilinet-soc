"""Controlled blast-radius formula evaluation for unmodified resilinet-baseline-v1.0."""

from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from resilinet_soc.core.config import RiskSettings
from resilinet_soc.core.exceptions import ValidationError
from resilinet_soc.domain.enums import RiskTier
from resilinet_soc.domain.incident import AttackPath
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput
from resilinet_soc.evaluation.models import (
    BlastRadiusEvaluationReport,
    BlastRadiusTestCaseResult,
    compute_ratio_metric,
)
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    DiscoveredAttackPath,
    GraphEdge,
    GraphNodeLabel,
    GraphRelationshipType,
    ReachableNodeHop,
    ServiceNode,
)
from resilinet_soc.risk import (
    BASELINE_FORMULA_VERSION,
    BlastRadiusCalculator,
    GraphToBlastRadiusMapper,
)


class BlastRadiusEvaluator:
    """Evaluates deterministic repeatability, bounds, monotonicity, and missing-data rules."""

    def run_suite(self, settings: RiskSettings | None = None) -> BlastRadiusEvaluationReport:
        """Execute synthetic controlled graph/input matrix without altering the baseline."""
        cfg = settings or RiskSettings()
        calc = BlastRadiusCalculator(cfg)
        mapper = GraphToBlastRadiusMapper()
        now = datetime(2026, 12, 4, 5, 0, tzinfo=UTC)

        cases: list[BlastRadiusTestCaseResult] = []
        scores: list[float] = []
        comp_totals: dict[str, list[float]] = {
            "asset_importance": [],
            "network_dependency": [],
            "service_criticality": [],
            "operational_impact": [],
        }

        def _record_assessment(
            cid: str, desc: str, passed: bool, score: float | None = None,
            tier: RiskTier | None = None, contribs: dict[str, float] | None = None,
            warnings: int = 0, details: str = "",
        ) -> None:
            c_sum: float | None = None
            if score is not None:
                scores.append(score)
            if contribs is not None:
                c_sum = round(sum(contribs.values()), 4)
                for key, val in contribs.items():
                    if key in comp_totals:
                        comp_totals[key].append(val)
            cases.append(
                BlastRadiusTestCaseResult(
                    case_id=cid,
                    description=desc,
                    passed=passed,
                    score=score,
                    risk_tier=tier,
                    weighted_contribution_sum=c_sum,
                    warnings_count=warnings,
                    details=details,
                )
            )

        # BR-01: Deterministic repeatability & exact weighted sum check
        base_input = BlastRadiusInput(
            incident_id="eval-br-1",
            target_asset_id="asset-app-1",
            affected_assets=[
                AssetImpactNode(
                    asset_id="asset-app-1",
                    asset_importance=0.80,
                    service_criticality=0.70,
                    hop_distance=0,
                ),
                AssetImpactNode(
                    asset_id="asset-db-1",
                    asset_importance=0.90,
                    service_criticality=0.95,
                    hop_distance=1,
                ),
            ],
            reachable_dependency_count=2,
            total_graph_assets=5,
            operational_impact_factor=0.65,
            severity_confidence_multiplier=0.90,
        )
        res_a = calc.calculate(base_input, source_graph_evidence_ids=("ev-g-1",))
        res_b = calc.calculate(base_input, source_graph_evidence_ids=("ev-g-1",))
        contrib_sum = sum(res_a.breakdown.weighted_contributions.values())
        br01_ok = (
            res_a.assessment_id == res_b.assessment_id
            and res_a.score == res_b.score
            and res_a.risk_tier == res_b.risk_tier
            and abs(contrib_sum - res_a.score) <= 0.01
        )
        _record_assessment(
            "BR-01",
            "Deterministic repeatability & weighted contribution summation",
            br01_ok,
            res_a.score,
            res_a.risk_tier,
            res_a.breakdown.weighted_contributions,
            details=f"id={res_a.assessment_id}, sum={contrib_sum:.4f}",
        )

        # BR-02: Score bounds [0.0, 100.0]
        min_in = BlastRadiusInput(
            incident_id="eval-br-min",
            target_asset_id="a0",
            affected_assets=[
                AssetImpactNode(
                    asset_id="a0",
                    asset_importance=0.0,
                    service_criticality=0.0,
                    hop_distance=0,
                )
            ],
            reachable_dependency_count=0,
            total_graph_assets=10,
            operational_impact_factor=0.0,
            severity_confidence_multiplier=0.5,
        )
        max_in = BlastRadiusInput(
            incident_id="eval-br-max",
            target_asset_id="a1",
            affected_assets=[
                AssetImpactNode(
                    asset_id="a1",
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
        r_min = calc.calculate(min_in)
        r_max = calc.calculate(max_in)
        _record_assessment(
            "BR-02",
            "Score bounds verification (0.0 min to 100.0 max)",
            r_min.score == 0.0
            and r_min.risk_tier == RiskTier.LOW
            and r_max.score == 100.0
            and r_max.risk_tier == RiskTier.CRITICAL,
            r_max.score,
            r_max.risk_tier,
            r_max.breakdown.weighted_contributions,
            details=f"min={r_min.score}, max={r_max.score}",
        )

        # BR-03: Weight sum & threshold ordering validation
        weight_rejected = False
        try:
            RiskSettings(
                weight_asset_importance=0.5,
                weight_network_dependency=0.5,
                weight_service_criticality=0.5,
                weight_operational_impact=0.0,
            )
        except (ValueError, PydanticValidationError):
            weight_rejected = True

        thresh_rejected = False
        try:
            RiskSettings(low_threshold=70.0, medium_threshold=50.0, high_threshold=80.0)
        except (ValueError, PydanticValidationError):
            thresh_rejected = True
        _record_assessment(
            "BR-03",
            "Weight sum (!= 1.0) & inverted threshold rejection",
            weight_rejected and thresh_rejected,
            details=f"weight_rejected={weight_rejected}, thresh_rejected={thresh_rejected}",
        )

        # BR-04: Threshold boundary classification (29.9999 / 30.0 / 60.0 / 80.0)
        tier_ok = (
            calc.classify_tier(29.9999) == RiskTier.LOW
            and calc.classify_tier(30.0) == RiskTier.MEDIUM
            and calc.classify_tier(59.9999) == RiskTier.MEDIUM
            and calc.classify_tier(60.0) == RiskTier.HIGH
            and calc.classify_tier(79.9999) == RiskTier.HIGH
            and calc.classify_tier(80.0) == RiskTier.CRITICAL
        )
        _record_assessment(
            "BR-04",
            "Threshold tier classification boundaries (30 / 60 / 80)",
            tier_ok,
        )

        # BR-05: Missing-data rejection & conservative service warning
        empty_rejected = False
        try:
            calc.calculate(
                BlastRadiusInput(
                    incident_id="eval-br-empty",
                    target_asset_id="asset-missing",
                    affected_assets=[],
                    reachable_dependency_count=0,
                    total_graph_assets=1,
                    operational_impact_factor=0.5,
                    severity_confidence_multiplier=0.8,
                )
            )
        except (ValidationError, PydanticValidationError):
            empty_rejected = True

        no_svc_node = AssetNode(
            node_id="asset-nosvc",
            hostname="nosvc.internal",
            importance=0.70,
            source_evidence_ids=("ev-asset-1",),
            provenance="cmdb",
            observed_at=now,
        )
        no_svc_reach = DependencyReachabilityResult(
            start_node_id="asset-nosvc",
            max_depth_applied=3,
            truncated=True,
            reachable_nodes=(),
            traversed_edges=(),
        )
        mapped_nosvc = mapper.map(
            incident_id="eval-br-nosvc",
            target_asset_id="asset-nosvc",
            reachability=no_svc_reach,
            start_node=no_svc_node,
            total_graph_assets=4,
            operational_impact_factor=0.5,
        )
        res_nosvc = calc.calculate(
            mapped_nosvc.blast_input,
            missing_data_warnings=mapped_nosvc.missing_data_warnings,
        )
        _record_assessment(
            "BR-05",
            "Missing graph asset rejection, conservative 0.50 service default & truncation warn",
            empty_rejected
            and len(mapped_nosvc.missing_data_warnings) >= 2
            and res_nosvc.score > 0.0,
            res_nosvc.score,
            res_nosvc.risk_tier,
            res_nosvc.breakdown.weighted_contributions,
            warnings=len(mapped_nosvc.missing_data_warnings),
            details="; ".join(mapped_nosvc.missing_data_warnings),
        )

        # BR-06: Hop attenuation (hop=0 yields strictly higher asset score than hop=3)
        r_hop0 = calc.calculate(
            BlastRadiusInput(
                incident_id="br-hop0",
                target_asset_id="a",
                affected_assets=[
                    AssetImpactNode(
                        asset_id="a",
                        asset_importance=0.8,
                        service_criticality=0.5,
                        hop_distance=0,
                    )
                ],
                reachable_dependency_count=1,
                total_graph_assets=5,
                operational_impact_factor=0.5,
                severity_confidence_multiplier=1.0,
            )
        )
        r_hop3 = calc.calculate(
            BlastRadiusInput(
                incident_id="br-hop3",
                target_asset_id="a",
                affected_assets=[
                    AssetImpactNode(
                        asset_id="a",
                        asset_importance=0.8,
                        service_criticality=0.5,
                        hop_distance=3,
                    )
                ],
                reachable_dependency_count=1,
                total_graph_assets=5,
                operational_impact_factor=0.5,
                severity_confidence_multiplier=1.0,
            )
        )
        _record_assessment(
            "BR-06",
            "Hop attenuation decreases impact score with distance",
            r_hop0.breakdown.asset_importance_score > r_hop3.breakdown.asset_importance_score
            and r_hop0.score > r_hop3.score,
            r_hop3.score,
            r_hop3.risk_tier,
            r_hop3.breakdown.weighted_contributions,
            details=f"hop0={r_hop0.score:.2f} vs hop3={r_hop3.score:.2f}",
        )

        # BR-07: Duplicate path node deduplication in GraphToBlastRadiusMapper
        n_start = AssetNode(
            node_id="asset-gw",
            hostname="gw.dmz",
            importance=0.60,
            source_evidence_ids=("ev-1",),
            provenance="cmdb",
            observed_at=now,
        )
        n_shared = AssetNode(
            node_id="asset-db-shared",
            hostname="db.internal",
            importance=0.90,
            source_evidence_ids=("ev-2",),
            provenance="cmdb",
            observed_at=now,
        )
        svc_shared = ServiceNode(
            node_id="svc-pg",
            service_name="postgres",
            port=5432,
            criticality=0.90,
            source_evidence_ids=("ev-3",),
            provenance="cmdb",
            observed_at=now,
        )
        dup_reach = DependencyReachabilityResult(
            start_node_id="asset-gw",
            max_depth_applied=3,
            reachable_nodes=(
                ReachableNodeHop(
                    node=n_shared,
                    hop_distance=2,
                    via_relationship=GraphRelationshipType.DEPENDS_ON,
                    parent_node_id="asset-gw",
                    edge_evidence_ids=("ev-e1",),
                ),
            ),
            traversed_edges=(
                GraphEdge(
                    source_node_id="asset-db-shared",
                    target_node_id="svc-pg",
                    relationship_type=GraphRelationshipType.RUNS_SERVICE,
                    source_evidence_ids=("ev-e2",),
                    provenance="cmdb",
                    first_seen_at=now,
                    last_seen_at=now,
                ),
            ),
        )
        dup_paths = AttackPathDiscoveryResult(
            start_node_id="asset-gw",
            max_depth_applied=4,
            max_paths_applied=10,
            truncated_by_max_paths=True,
            paths=(
                DiscoveredAttackPath(
                    path=AttackPath(
                        path_id="path-01",
                        traversal_algorithm="dfs",
                        node_ids=["asset-gw", "asset-db-shared"],
                        edge_types=["DEPENDS_ON"],
                        hop_count=1,
                    ),
                    node_labels=(GraphNodeLabel.ASSET, GraphNodeLabel.ASSET),
                    supporting_evidence_ids=("ev-p1",),
                ),
                DiscoveredAttackPath(
                    path=AttackPath(
                        path_id="path-02",
                        traversal_algorithm="dfs",
                        node_ids=["asset-gw", "asset-db-shared"],
                        edge_types=["DEPENDS_ON"],
                        hop_count=1,
                    ),
                    node_labels=(GraphNodeLabel.ASSET, GraphNodeLabel.ASSET),
                    supporting_evidence_ids=("ev-p2",),
                ),
            ),
        )
        mapped_dup = mapper.map(
            incident_id="eval-br-dup",
            target_asset_id="asset-gw",
            reachability=dup_reach,
            attack_paths=dup_paths,
            start_node=n_start,
            extra_nodes={"svc-pg": svc_shared},
            total_graph_assets=5,
            operational_impact_factor=0.6,
        )
        res_dup = calc.calculate(
            mapped_dup.blast_input,
            source_graph_evidence_ids=mapped_dup.source_graph_evidence_ids,
            missing_data_warnings=mapped_dup.missing_data_warnings,
        )
        _record_assessment(
            "BR-07",
            "Multi-path duplicate node deduplication & attack-path truncation warning",
            len(mapped_dup.blast_input.affected_assets) == 2
            and mapped_dup.blast_input.reachable_dependency_count == 1
            and any("truncated" in w.lower() for w in mapped_dup.missing_data_warnings),
            res_dup.score,
            res_dup.risk_tier,
            res_dup.breakdown.weighted_contributions,
            warnings=len(mapped_dup.missing_data_warnings),
            details=f"unique_assets={mapped_dup.unique_asset_ids}",
        )

        # BR-08..BR-11: Monotonic sensitivity sweeps across all 4 weighted dimensions
        def _sweep(field: str, values: list[Any], cid: str, desc: str) -> None:
            sweep_scores: list[float] = []
            for val in values:
                kwargs: dict[str, Any] = {
                    "incident_id": f"sweep-{cid}-{val}",
                    "target_asset_id": "a-sw",
                    "affected_assets": [
                        AssetImpactNode(
                            asset_id="a-sw",
                            asset_importance=val if field == "imp" else 0.5,
                            service_criticality=val if field == "svc" else 0.5,
                            hop_distance=0,
                        )
                    ],
                    "reachable_dependency_count": val if field == "dep" else 2,
                    "total_graph_assets": 10,
                    "operational_impact_factor": val if field == "op" else 0.5,
                    "severity_confidence_multiplier": 1.0,
                }
                out = calc.calculate(BlastRadiusInput(**kwargs))
                sweep_scores.append(out.score)
            monotonic = all(
                sweep_scores[i] < sweep_scores[i + 1] for i in range(len(sweep_scores) - 1)
            )
            _record_assessment(
                cid,
                desc,
                monotonic,
                sweep_scores[-1],
                details=f"scores={sweep_scores}",
            )

        _sweep("imp", [0.1, 0.4, 0.7, 1.0], "BR-08", "Monotonic sensitivity to asset_importance")
        _sweep("dep", [0, 3, 6, 10], "BR-09", "Monotonic sensitivity to dependency_count")
        _sweep("svc", [0.1, 0.4, 0.7, 1.0], "BR-10", "Monotonic sensitivity to service_criticality")
        _sweep("op", [0.1, 0.4, 0.7, 1.0], "BR-11", "Monotonic sensitivity to operational_impact")

        passed_cnt = sum(1 for c in cases if c.passed)
        score_mean = compute_ratio_metric(
            sum(scores),
            len(scores),
            formula="sum(case_scores) / scored_case_count",
        )
        contrib_means = {
            k: compute_ratio_metric(
                sum(vals),
                len(vals),
                formula=f"mean(weighted_contribution[{k}])",
            )
            for k, vals in comp_totals.items()
        }

        return BlastRadiusEvaluationReport(
            formula_version=BASELINE_FORMULA_VERSION,
            is_empirically_calibrated=False,
            is_probability_of_compromise=False,
            total_cases=len(cases),
            passed_cases=passed_cnt,
            pass_rate=compute_ratio_metric(
                passed_cnt, len(cases), formula="passed_cases / total_cases"
            ),
            score_min=min(scores) if scores else None,
            score_max=max(scores) if scores else None,
            score_mean=score_mean,
            component_contribution_means=contrib_means,
            cases=cases,
            note=(
                "Evaluated unmodified configurable engineering baseline resilinet-baseline-v1.0 "
                "(weights 0.30/0.25/0.25/0.20, thresholds 30/60/80). Scores are NOT calibrated "
                "probabilities of compromise or empirically validated constants."
            ),
        )
