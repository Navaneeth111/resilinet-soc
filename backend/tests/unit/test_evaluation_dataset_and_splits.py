"""Unit tests for M6B CIC-IDS2017 loading, validation, splits, and label isolation."""

from pathlib import Path
from typing import Any

import pytest

from resilinet_soc.agents import AgentExecutionContext, AgentWorkflowState, DetectionTriageAgent
from resilinet_soc.audit import SqlAlchemyAuditRepository
from resilinet_soc.core.config import DatabaseSettings, Settings
from resilinet_soc.evaluation import (
    CicIds2017DatasetLoader,
    DatasetSplitConfig,
    DatasetValidator,
    GroundTruthAdapter,
)
from resilinet_soc.evidence import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database import Base, create_db_engine, create_session_factory
from resilinet_soc.llm import DeterministicFakeLlmClient, LlmInvocationResult


@pytest.mark.unit
def test_dataset_validator_preserves_labels_and_logs_all_exclusions() -> None:
    validator = DatasetValidator()
    rows = [
        (
            1,
            "cap1.csv",
            {
                "Flow ID": "f-1",
                "Source IP": "192.168.1.10",
                "Source Port": "51200",
                "Destination IP": "10.0.0.10",
                "Destination Port": "80",
                "Protocol": "6",
                "Timestamp": "07/07/2017 15:00:00",
                "Flow Duration": "120000",
                "Label": "DoS GoldenEye",
            },
        ),
        (
            2,
            "cap1.csv",
            {
                "Flow ID": "f-2",
                "Source IP": "192.168.1.11",
                "Source Port": "51201",
                "Destination IP": "10.0.0.10",
                "Destination Port": "443",
                "Protocol": "6",
                "Timestamp": "07/07/2017 15:01:00",
                "Flow Duration": "50000",
                "Label": "Web Attack \ufffd XSS",
            },
        ),
        # Excluded: missing label, NaN metric, invalid IP, unrecognized label, duplicate Flow ID
        (
            3,
            "cap1.csv",
            {
                "Flow ID": "f-3",
                "Source IP": "192.168.1.12",
                "Timestamp": "07/07/2017 15:02:00",
                "Label": "",
            },
        ),
        (
            4,
            "cap1.csv",
            {
                "Flow ID": "f-4",
                "Source IP": "192.168.1.12",
                "Timestamp": "07/07/2017 15:02:10",
                "Flow Bytes/s": "NaN",
                "Label": "BENIGN",
            },
        ),
        (
            5,
            "cap1.csv",
            {
                "Flow ID": "f-5",
                "Source IP": "not-an-ip",
                "Timestamp": "07/07/2017 15:02:20",
                "Label": "DDoS",
            },
        ),
        (
            6,
            "cap1.csv",
            {
                "Flow ID": "f-6",
                "Source IP": "192.168.1.15",
                "Timestamp": "07/07/2017 15:02:30",
                "Label": "ZeroDayMystery",
            },
        ),
        (
            7,
            "cap1.csv",
            {
                "Flow ID": "f-1",
                "Source IP": "192.168.1.10",
                "Timestamp": "07/07/2017 15:00:00",
                "Label": "DoS GoldenEye",
            },
        ),
    ]
    valid, report = validator.validate_rows(
        rows,
        dataset_name="unit-test-cic",
        dataset_version="1.0",
        dataset_kind="real_cic_ids2017",
        source_file_sha256s={"cap1.csv": "0" * 64},
    )
    assert len(valid) == 2
    assert valid[0].ground_truth.raw_label == "DoS GoldenEye"
    assert valid[0].ground_truth.normalized_attack_class == "DoS"
    assert valid[1].ground_truth.raw_label == "Web Attack \ufffd XSS"
    assert valid[1].ground_truth.normalized_attack_class == "WebAttack"

    assert report.excluded_rows_count == 5
    assert report.exclusion_reason_counts == {
        "DUPLICATE_ROW": 1,
        "INVALID_IP_ADDRESS": 1,
        "INVALID_NUMERIC_METRIC": 1,
        "MISSING_LABEL": 1,
        "UNSUPPORTED_LABEL": 1,
    }


@pytest.mark.unit
def test_deterministic_splits_prevent_flow_leakage_across_strategies() -> None:
    loader = CicIds2017DatasetLoader()
    samples, _ = loader.load_synthetic_validation_corpus()

    for strategy in ("capture_file_aware", "time_aware_grouped", "stratified_grouped"):
        cfg = DatasetSplitConfig(
            strategy=strategy,  # type: ignore[arg-type]
            train_ratio=0.25,
            tuning_ratio=0.25,
            eval_ratio=0.50,
            random_seed=99,
        )
        m1 = loader.split_dataset(samples, cfg)
        m2 = loader.split_dataset(samples, cfg)
        assert m1.train_ids == m2.train_ids
        assert m1.tuning_ids == m2.tuning_ids
        assert m1.eval_ids == m2.eval_ids
        assert m1.group_overlap_count == 0
        assert m1.model_training_performed is False
        assert not (set(m1.train_ids) & set(m1.eval_ids))
        assert not (set(m1.tuning_ids) & set(m1.eval_ids))


@pytest.mark.unit
async def test_label_isolation_changing_ground_truth_label_leaves_triage_inputs_identical(
    tmp_path: Path,
) -> None:
    """Mandatory proof: altering ONLY ground-truth Label never alters model-facing inputs."""
    validator = DatasetValidator()
    gt_adapter = GroundTruthAdapter()

    base_telemetry = {
        "Flow ID": "192.168.10.50-10.0.1.50-55555-80-6",
        "Source IP": "192.168.10.50",
        "Source Port": "55555",
        "Destination IP": "10.0.1.50",
        "Destination Port": "80",
        "Protocol": "6",
        "Timestamp": "07/07/2017 15:30:01",
        "Flow Duration": "2400000",
        "Total Fwd Packets": "14",
        "Total Backward Packets": "6",
        "Total Length of Fwd Packets": "3200",
        "Total Length of Bwd Packets": "900",
        "Flow Bytes/s": "1708.33",
        "Flow Packets/s": "8.33",
        "SYN Flag Count": "1",
        "ACK Flag Count": "1",
    }

    samples_a, _ = validator.validate_rows(
        [(1, "capA.csv", {**base_telemetry, "Label": "BENIGN"})],
        dataset_name="iso-test",
        dataset_version="1.0",
        dataset_kind="real_cic_ids2017",
        source_file_sha256s={"capA.csv": "a" * 64},
    )
    samples_b, _ = validator.validate_rows(
        [(1, "capA.csv", {**base_telemetry, "Label": "DDoS"})],
        dataset_name="iso-test",
        dataset_version="1.0",
        dataset_kind="real_cic_ids2017",
        source_file_sha256s={"capA.csv": "a" * 64},
    )
    assert samples_a[0].ground_truth.raw_label == "BENIGN"
    assert samples_b[0].ground_truth.raw_label == "DDoS"

    blind_a = gt_adapter.build_evaluation_item(samples_a[0], mode="blinded_telemetry_only")
    blind_b = gt_adapter.build_evaluation_item(samples_b[0], mode="blinded_telemetry_only")

    # Every event field and identifier seen by agents must be bit-for-bit identical
    assert blind_a.event.model_dump() == blind_b.event.model_dump()
    assert blind_a.event.alert_type == "Network Flow Observation"
    assert blind_a.event.severity == "medium"
    assert "DDoS" not in blind_b.event.model_dump_json()
    assert "BENIGN" not in blind_a.event.model_dump_json()

    # Contrast: ocsf_replay_labelled explicitly differs only for compatibility replay
    replay_a = gt_adapter.build_evaluation_item(samples_a[0], mode="ocsf_replay_labelled")
    replay_b = gt_adapter.build_evaluation_item(samples_b[0], mode="ocsf_replay_labelled")
    assert replay_a.event.severity != replay_b.event.severity
    assert replay_a.evaluation_mode == "ocsf_replay_labelled"

    # Run DetectionTriageAgent with a spy recording exact prompt/system_prompt/context sent to LLM
    db_file = tmp_path / "label_iso.db"
    settings = Settings(database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"))
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sf = create_session_factory(engine)

    class _RecordingFakeLlm(DeterministicFakeLlmClient):
        def __init__(self, ollama_cfg: Any) -> None:
            super().__init__(ollama_cfg)
            self.captured: list[dict[str, Any]] = []

        async def generate_structured(
            self,
            *,
            role: Any,
            prompt: str,
            system_prompt: str,
            response_model: Any,
            model_name: str | None = None,
            temperature: float | None = None,
            context: dict[str, Any] | None = None,
        ) -> LlmInvocationResult[Any]:
            self.captured.append(
                {
                    "prompt": prompt,
                    "system_prompt": system_prompt,
                    "context": dict(context or {}),
                }
            )
            return await super().generate_structured(
                role=role,
                prompt=prompt,
                system_prompt=system_prompt,
                response_model=response_model,
                model_name=model_name,
                temperature=temperature,
                context=context,
            )

    try:
        spy_llm = _RecordingFakeLlm(settings.ollama)
        triage = DetectionTriageAgent()
        ev_repo = SqlAlchemyEvidenceMapRepository()
        au_repo = SqlAlchemyAuditRepository()

        init_a = AgentWorkflowState(
            workflow_run_id="run-iso-shared",
            correlation_id=blind_a.event.correlation_id,
            incident_id="inc-iso-shared",
            event=blind_a.event,
        )
        init_b = AgentWorkflowState(
            workflow_run_id="run-iso-shared",
            correlation_id=blind_b.event.correlation_id,
            incident_id="inc-iso-shared",
            event=blind_b.event,
        )
        assert init_a.model_dump() == init_b.model_dump()

        async with sf() as s1:
            await triage.run(
                init_a,
                AgentExecutionContext(
                    session=s1,
                    settings=settings,
                    llm_client=spy_llm,
                    evidence_repository=ev_repo,
                    audit_repository=au_repo,
                ),
            )
            await s1.rollback()

        async with sf() as s2:
            await triage.run(
                init_b,
                AgentExecutionContext(
                    session=s2,
                    settings=settings,
                    llm_client=spy_llm,
                    evidence_repository=ev_repo,
                    audit_repository=au_repo,
                ),
            )
            await s2.rollback()

        assert len(spy_llm.captured) == 2
        assert spy_llm.captured[0] == spy_llm.captured[1]
    finally:
        await engine.dispose()
