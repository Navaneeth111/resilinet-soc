"""End-to-end integration tests for Milestone 6B reproducible evaluation harness."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from resilinet_soc.evaluation import (
    CicIds2017DatasetLoader,
    DatasetSplitConfig,
    EvaluationExperimentRunner,
)
from resilinet_soc.evaluation.dataset_loader import SYNTHETIC_CIC_SCHEMA_FILES


@pytest.mark.integration
async def test_full_evaluation_harness_pipeline_reproducibility_and_artifacts(
    tmp_path: Path,
) -> None:
    runner = EvaluationExperimentRunner()
    fixed_ts = datetime(2026, 12, 4, 8, 0, tzinfo=UTC)
    split_cfg = DatasetSplitConfig(
        strategy="capture_file_aware",
        train_ratio=0.25,
        tuning_ratio=0.25,
        eval_ratio=0.50,
        random_seed=42,
    )

    res_1, exported_1 = await runner.run_full_suite(
        experiment_id="m6b-e2e-run1",
        work_dir=tmp_path / "w1",
        output_dir=tmp_path / "out1",
        split_config=split_cfg,
        fixed_timestamp=fixed_ts,
    )
    res_2, _ = await runner.run_full_suite(
        experiment_id="m6b-e2e-run1",
        work_dir=tmp_path / "w2",
        output_dir=tmp_path / "out2",
        split_config=split_cfg,
        fixed_timestamp=fixed_ts,
    )

    # Dataset validation & strict leakage-free split checks
    assert res_1.dataset_validation.dataset_kind == "synthetic_cic_ids2017_schema_validation"
    assert res_1.dataset_validation.excluded_rows_count == 3  # 1 dup, 1 NaN, 1 missing label
    assert res_1.split_manifest.strategy_used == "capture_file_aware"
    assert res_1.split_manifest.group_overlap_count == 0

    # Blinded vs compatibility replay strictly separated
    assert res_1.triage_blinded is not None
    assert res_1.triage_ocsf_replay is not None
    assert res_1.triage_blinded.evaluation_mode == "blinded_telemetry_only"
    assert (
        res_1.triage_blinded.tp,
        res_1.triage_blinded.fp,
        res_1.triage_blinded.fn,
        res_1.triage_blinded.tn,
    ) == (4, 4, 0, 0)
    assert res_1.triage_blinded.f1_score.display_value == "0.6667"
    assert res_1.triage_blinded.benign_f1_score.display_value == "0.0000"
    assert res_1.triage_blinded.binary_macro_f1.display_value == "0.3333"
    assert res_1.triage_blinded.macro_f1.display_value == "0.3333"
    assert res_1.triage_blinded.multiclass_macro_f1.display_value == "0.0000"
    assert res_1.triage_blinded.multiclass_macro_f1_class_supports == {
        "Benign_Info": 4,
        "Critical_Severity_Attack": 2,
        "High_Severity_Attack": 2,
    }
    assert res_1.triage_ocsf_replay.evaluation_mode == "ocsf_replay_labelled"
    assert res_1.triage_ocsf_replay.recall.display_value == "1.0000"

    # Evidence Map DB grounding checks
    assert res_1.evidence is not None
    assert res_1.evidence.total_claims_evaluated > 0
    assert res_1.evidence.fabricated_reference_rate.display_value == "0.0000"
    assert res_1.evidence.contextual_proof_promotion_violations == 0

    # Reporting: structural parity verified, semantic equivalence explicitly NOT EVALUATED
    assert res_1.reporting is not None
    assert res_1.reporting.en_validation_pass_rate.display_value == "1.0000"
    assert res_1.reporting.ml_validation_pass_rate.display_value == "1.0000"
    assert res_1.reporting.semantic_equivalence_status == "NOT EVALUATED"
    assert res_1.reporting.human_semantic_equivalence_mean.display_value == "N/A"

    # Blast-radius & containment evaluation suites 100% pass without altering baseline
    assert res_1.blast_radius is not None
    assert res_1.blast_radius.passed_cases == res_1.blast_radius.total_cases
    assert res_1.containment is not None
    assert res_1.containment.passed_cases == res_1.containment.total_cases
    assert res_1.containment.production_execution_blocked is True
    assert res_1.containment.llm_bypass_blocked is True

    # Workflow performance latencies (cold vs warm) & fault injection
    assert res_1.workflow_performance_cold is not None
    assert res_1.workflow_performance_warm is not None
    assert res_1.workflow_performance_cold.warmth_mode == "cold_start"
    assert res_1.workflow_performance_warm.warmth_mode == "warm"
    assert res_1.fault_injection is not None
    assert res_1.fault_injection.scenarios_passed == res_1.fault_injection.scenarios_tested
    assert res_1.fault_injection.scenarios_tested == 13

    # Optional profiles honestly report NOT EXECUTED when deps/daemons absent
    assert res_1.langgraph_profile is not None
    assert res_1.langgraph_profile.status in {"NOT EXECUTED", "EXECUTED_PASSED"}
    assert res_1.ollama_profile is not None
    assert res_1.ollama_profile.status == "NOT EXECUTED"

    # Artifacts exported & deterministic reproducibility across identical seed
    for key in (
        "manifest_json",
        "metrics_json",
        "excluded_csv",
        "triage_csv",
        "blast_radius_csv",
        "containment_csv",
        "latencies_csv",
        "fault_injection_csv",
        "report_md",
    ):
        assert exported_1[key].exists()

    manifest_loaded = json.loads(exported_1["manifest_json"].read_text(encoding="utf-8"))
    assert manifest_loaded["random_seed"] == 42
    assert manifest_loaded["formula_version"] == "resilinet-baseline-v1.0"
    assert manifest_loaded["policy_version"] == "resilinet-containment-policy-v1.0"

    # Identical split IDs, triage metrics, blast radius, containment, and evidence rates
    assert res_1.split_manifest == res_2.split_manifest
    assert res_1.triage_blinded.tp == res_2.triage_blinded.tp
    assert res_1.triage_ocsf_replay.accuracy == res_2.triage_ocsf_replay.accuracy
    assert res_1.evidence == res_2.evidence
    assert res_1.blast_radius == res_2.blast_radius
    assert res_1.containment.passed_cases == res_2.containment.passed_cases

    # Also test CSV disk file loader against exported sample CSVs
    csv_dir = tmp_path / "csvs"
    csv_dir.mkdir()
    paths: list[Path] = []
    for fname, body in SYNTHETIC_CIC_SCHEMA_FILES.items():
        fp = csv_dir / fname
        fp.write_text(body, encoding="utf-8")
        paths.append(fp)
    disk_samples, disk_rep = CicIds2017DatasetLoader().load_from_csv_files(paths)
    assert len(disk_samples) == res_1.dataset_validation.valid_rows_count
    assert len(disk_rep.source_file_sha256s) == 4
