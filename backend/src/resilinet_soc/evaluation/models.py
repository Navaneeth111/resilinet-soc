"""Typed domain models, ratio-metric primitives, and reproducibility schemas for M6B."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field

from resilinet_soc.domain.enums import (
    PolicyOutcome,
    RiskTier,
    SeverityLevel,
    VerificationOutcome,
)
from resilinet_soc.domain.ocsf import DomainModel, SecurityFindingEvent

EvaluationMode = Literal["blinded_telemetry_only", "ocsf_replay_labelled"]
SplitStrategy = Literal["capture_file_aware", "time_aware_grouped", "stratified_grouped"]
ExecutionProfileKind = Literal["offline_deterministic_fake", "live_ollama"]
ProfileRunStatus = Literal["EXECUTED_PASSED", "EXECUTED_FAILED", "NOT EXECUTED"]


class MetricValue(DomainModel):
    """Metric value preserving exact numerator, denominator, and explicit N/A handling."""

    value: float | None = None
    numerator: float | int = 0
    denominator: float | int = 0
    formula: str
    display_value: str


def compute_ratio_metric(
    numerator: float | int,
    denominator: float | int,
    *,
    formula: str,
    decimals: int = 4,
) -> MetricValue:
    """Compute numerator/denominator; zero denominator strictly yields value=None and 'N/A'."""
    if denominator == 0:
        return MetricValue(
            value=None,
            numerator=numerator,
            denominator=0,
            formula=formula,
            display_value="N/A",
        )
    ratio = float(numerator) / float(denominator)
    rounded = round(ratio, 6)
    return MetricValue(
        value=rounded,
        numerator=numerator,
        denominator=denominator,
        formula=formula,
        display_value=f"{ratio:.{decimals}f}",
    )


def compute_macro_metric(
    values: list[MetricValue],
    *,
    formula: str,
    decimals: int = 4,
) -> MetricValue:
    """Average defined component MetricValues; undefined if zero classes have support."""
    defined = [
        (float(m.numerator) / float(m.denominator)) if m.denominator != 0 else float(m.value)
        for m in values
        if m.value is not None
    ]
    if not defined:
        return MetricValue(
            value=None,
            numerator=0.0,
            denominator=0,
            formula=formula,
            display_value="N/A",
        )
    total = sum(defined)
    denom = len(defined)
    mean_val = total / denom
    return MetricValue(
        value=round(mean_val, 6),
        numerator=round(total, 6),
        denominator=denom,
        formula=formula,
        display_value=f"{mean_val:.{decimals}f}",
    )


class SampleGroundTruth(DomainModel):
    """Preserved label metadata kept strictly isolated from blinded model inputs."""

    sample_id: str
    source_record_id: str
    raw_label: str
    normalized_attack_class: str
    binary_is_attack: bool
    expected_severity_reference: SeverityLevel
    capture_file: str
    occurred_at: datetime
    flow_group_key: str
    source_row_hash: str


class DatasetSampleRecord(DomainModel):
    """Validated dataset row pairing telemetry payload with isolated ground truth."""

    sample_id: str
    telemetry_payload: dict[str, Any]
    raw_payload: dict[str, Any]
    ground_truth: SampleGroundTruth


class ExcludedRowRecord(DomainModel):
    """Auditable record for dataset rows dropped during validation."""

    row_index: int = Field(..., ge=1)
    capture_file: str
    raw_source_record_id: str | None = None
    reason_code: str
    reason_detail: str
    raw_label_if_present: str | None = None


class DatasetValidationReport(DomainModel):
    """Dataset inventory, hash provenance, validation counts, and exclusion breakdown."""

    dataset_name: str
    dataset_version: str
    dataset_kind: Literal["real_cic_ids2017", "synthetic_cic_ids2017_schema_validation"]
    source_file_sha256s: dict[str, str] = Field(default_factory=dict)
    total_rows_seen: int = Field(..., ge=0)
    valid_rows_count: int = Field(..., ge=0)
    excluded_rows_count: int = Field(..., ge=0)
    benign_count: int = Field(..., ge=0)
    attack_count: int = Field(..., ge=0)
    class_distribution: dict[str, int] = Field(default_factory=dict)
    capture_files_seen: list[str] = Field(default_factory=list)
    exclusion_reason_counts: dict[str, int] = Field(default_factory=dict)
    excluded_samples: list[ExcludedRowRecord] = Field(default_factory=list)
    label_normalization_rules: dict[str, str] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class DatasetSplitConfig(DomainModel):
    """Deterministic partition specification avoiding inter-flow leakage."""

    strategy: SplitStrategy
    train_ratio: float = Field(default=0.2, ge=0.0, lt=1.0)
    tuning_ratio: float = Field(default=0.2, ge=0.0, lt=1.0)
    eval_ratio: float = Field(default=0.6, gt=0.0, le=1.0)
    random_seed: int = 42
    group_by_flow_key: bool = True


class DatasetSplitManifest(DomainModel):
    """Partition membership ensuring zero shared flow groups and no test tuning leakage."""

    config: DatasetSplitConfig
    strategy_used: SplitStrategy
    train_ids: list[str] = Field(default_factory=list)
    tuning_ids: list[str] = Field(default_factory=list)
    eval_ids: list[str] = Field(default_factory=list)
    group_overlap_count: int = Field(default=0, ge=0)
    model_training_performed: bool = False
    limitations: list[str] = Field(default_factory=list)


class BlindedEvaluationItem(DomainModel):
    """Model-facing OCSF input paired externally with its isolated SampleGroundTruth."""

    sample_id: str
    evaluation_mode: EvaluationMode
    event: SecurityFindingEvent
    ground_truth: SampleGroundTruth


class TriageSampleOutcome(DomainModel):
    """Per-sample detection/triage evaluation observation."""

    sample_id: str
    evaluation_mode: EvaluationMode
    actual_is_attack: bool
    actual_class: str
    predicted_is_attack: bool | None
    predicted_class: str
    predicted_severity: SeverityLevel
    raw_confidence: float
    accepted_hypotheses: int
    total_hypotheses: int
    ambiguous_prediction: bool = False
    ambiguity_reason: str | None = None
    requires_correlation: bool = False
    model_name: str
    latency_ms: float = Field(..., ge=0.0)


class ClassMetricsSummary(DomainModel):
    """Per-class detection counts and defined/N/A metrics."""

    label: str
    support: int = Field(..., ge=0)
    tp: int = Field(..., ge=0)
    fp: int = Field(..., ge=0)
    fn: int = Field(..., ge=0)
    precision: MetricValue
    recall: MetricValue
    f1: MetricValue


class TriageEvaluationReport(DomainModel):
    """Binary and multiclass detection/triage evaluation metrics."""

    evaluation_mode: EvaluationMode
    dataset_kind: Literal["real_cic_ids2017", "synthetic_cic_ids2017_schema_validation"]
    evaluated_samples: int = Field(..., ge=0)
    evaluable_binary_samples: int = Field(..., ge=0)
    ambiguous_prediction_count: int = Field(..., ge=0)
    tp: int = Field(..., ge=0)
    tn: int = Field(..., ge=0)
    fp: int = Field(..., ge=0)
    fn: int = Field(..., ge=0)
    accuracy: MetricValue
    precision: MetricValue
    recall: MetricValue
    f1_score: MetricValue
    benign_f1_score: MetricValue
    binary_macro_f1: MetricValue
    macro_f1: MetricValue
    multiclass_macro_f1: MetricValue
    multiclass_macro_f1_class_supports: dict[str, int] = Field(default_factory=dict)
    class_imbalance_attack_ratio: MetricValue
    per_class_metrics: list[ClassMetricsSummary] = Field(default_factory=list)
    multiclass_confusion_matrix: dict[str, dict[str, int]] = Field(default_factory=dict)
    raw_confidence_summary: dict[str, float | None] = Field(default_factory=dict)
    confidence_calibration_note: str
    limitations: list[str] = Field(default_factory=list)
    outcomes: list[TriageSampleOutcome] = Field(default_factory=list)


class EvidenceEvaluationReport(DomainModel):
    """Evidence Map grounding, citation-tier, and provenance-separation metrics."""

    incidents_evaluated: int = Field(..., ge=0)
    total_claims_evaluated: int = Field(..., ge=0)
    total_citations_evaluated: int = Field(..., ge=0)
    total_evidence_items: int = Field(..., ge=0)
    evidence_linkage_rate: MetricValue
    citation_coverage: MetricValue
    unsupported_claim_rate: MetricValue
    fabricated_reference_rate: MetricValue
    provenance_counts: dict[str, int] = Field(default_factory=dict)
    provenance_proportions: dict[str, MetricValue] = Field(default_factory=dict)
    citation_tier_counts: dict[str, int] = Field(default_factory=dict)
    contextual_proof_promotion_violations: int = Field(default=0, ge=0)
    epistemic_note: str


class BilingualHumanAnnotation(DomainModel):
    """Structured human annotation format required to claim semantic equivalence."""

    incident_id: str
    english_report_id: str
    malayalam_report_id: str
    reviewer_id: str
    semantic_equivalence_score: int = Field(..., ge=1, le=5)
    factual_distortion_detected: bool = False
    omission_detected: bool = False
    notes: str = ""


class ReportingSampleOutcome(DomainModel):
    """Per-incident bilingual reporting verification record."""

    incident_id: str
    en_generated: bool
    ml_generated: bool
    en_validated: bool
    ml_validated: bool
    en_regeneration_attempts: int = 0
    ml_translation_attempts: int = 0
    en_unsupported_claims: int = 0
    ml_unsupported_claims: int = 0
    citation_tag_parity: bool | None = None
    incident_id_preserved: bool | None = None
    severity_preserved: bool | None = None
    ip_preserved: bool | None = None
    cve_preserved: bool | None = None
    mitre_preserved: bool | None = None
    claim_count_parity: bool | None = None
    ml_script_chars_present: bool | None = None


class ReportingEvaluationReport(DomainModel):
    """English/Malayalam reporting evaluation distinguishing structural parity from semantics."""

    incidents_evaluated: int = Field(..., ge=0)
    en_generation_success_rate: MetricValue
    ml_generation_success_rate: MetricValue
    en_validation_pass_rate: MetricValue
    ml_validation_pass_rate: MetricValue
    regeneration_frequency: MetricValue
    total_en_unsupported_claims: int = Field(..., ge=0)
    total_ml_unsupported_claims: int = Field(..., ge=0)
    citation_tag_preservation_rate: MetricValue
    incident_id_preservation_rate: MetricValue
    severity_preservation_rate: MetricValue
    ip_preservation_rate: MetricValue
    cve_preservation_rate: MetricValue
    mitre_preservation_rate: MetricValue
    claim_count_parity_rate: MetricValue
    ml_script_presence_rate: MetricValue
    semantic_equivalence_status: Literal["NOT EVALUATED", "HUMAN_REVIEWED"] = "NOT EVALUATED"
    human_annotation_count: int = Field(default=0, ge=0)
    human_semantic_equivalence_mean: MetricValue
    semantic_note: str
    samples: list[ReportingSampleOutcome] = Field(default_factory=list)


class BlastRadiusTestCaseResult(DomainModel):
    """Controlled blast-radius evaluation case outcome."""

    case_id: str
    description: str
    passed: bool
    score: float | None = None
    risk_tier: RiskTier | None = None
    weighted_contribution_sum: float | None = None
    warnings_count: int = 0
    details: str = ""


class BlastRadiusEvaluationReport(DomainModel):
    """Verification of unmodified resilinet-baseline-v1.0 formula properties."""

    formula_version: str
    is_empirically_calibrated: bool = False
    is_probability_of_compromise: bool = False
    total_cases: int = Field(..., ge=0)
    passed_cases: int = Field(..., ge=0)
    pass_rate: MetricValue
    score_min: float | None = None
    score_max: float | None = None
    score_mean: MetricValue
    component_contribution_means: dict[str, MetricValue] = Field(default_factory=dict)
    cases: list[BlastRadiusTestCaseResult] = Field(default_factory=list)
    note: str


class ContainmentMatrixCaseResult(DomainModel):
    """Single controlled containment policy / approval / verification matrix check."""

    case_id: str
    risk_tier: RiskTier
    requested_action: str
    target_asset_id: str
    expected_policy_outcome: PolicyOutcome | str
    actual_policy_outcome: str
    expected_verification: VerificationOutcome | None = None
    actual_verification: VerificationOutcome | None = None
    passed: bool
    details: str = ""


class ContainmentEvaluationReport(DomainModel):
    """Verification of unmodified deterministic M5A containment & simulation controls."""

    policy_version: str
    total_cases: int = Field(..., ge=0)
    passed_cases: int = Field(..., ge=0)
    pass_rate: MetricValue
    production_execution_blocked: bool = True
    llm_bypass_blocked: bool = True
    cases: list[ContainmentMatrixCaseResult] = Field(default_factory=list)


class StageLatencySummary(DomainModel):
    """Monotonic `time.perf_counter()` statistics for one workflow stage."""

    stage_name: str
    sample_count: int = Field(..., ge=0)
    mean_ms: MetricValue
    min_ms: float | None = None
    max_ms: float | None = None
    p95_ms: float | None = None


class WorkflowPerformanceReport(DomainModel):
    """Stage latency and workflow outcome metrics tagged cleanly by provider & warmth."""

    execution_profile: ExecutionProfileKind
    warmth_mode: Literal["cold_start", "warm", "mixed"]
    runs_attempted: int = Field(..., ge=0)
    workflow_completion_rate: MetricValue
    workflow_failure_rate: MetricValue
    benign_shortcut_frequency: MetricValue
    graph_investigation_frequency: MetricValue
    llm_timeout_frequency: MetricValue
    llm_retry_frequency: MetricValue
    rag_degradation_frequency: MetricValue
    report_regeneration_frequency: MetricValue
    stage_latencies: list[StageLatencySummary] = Field(default_factory=list)
    note: str


class FaultInjectionScenarioResult(DomainModel):
    """Result of one deterministic fault-injection failure/recovery scenario."""

    scenario_id: str
    fault_injected: str
    passed: bool
    unauthorized_containment_occurred: bool = False
    unvalidated_report_persisted: bool = False
    audit_integrity_valid: bool = False
    observed_outcome: str


class FaultInjectionReport(DomainModel):
    """Scoped report covering ONLY the deterministic fault scenarios tested."""

    scenarios_tested: int = Field(..., ge=0)
    scenarios_passed: int = Field(..., ge=0)
    pass_rate: MetricValue
    scope_disclaimer: str
    scenarios: list[FaultInjectionScenarioResult] = Field(default_factory=list)


class IntegrationProfileReport(DomainModel):
    """Honest status report for optional LangGraph and Live Ollama integration checks."""

    profile_name: str
    status: ProfileRunStatus
    reason: str
    checks_passed: int = Field(default=0, ge=0)
    checks_total: int = Field(default=0, ge=0)
    details: dict[str, Any] = Field(default_factory=dict)


class ExperimentManifest(DomainModel):
    """Full reproducibility manifest exported with every evaluation run (redacted)."""

    experiment_id: str
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dataset_name: str
    dataset_version: str
    dataset_kind: Literal["real_cic_ids2017", "synthetic_cic_ids2017_schema_validation"]
    dataset_file_hashes: dict[str, str] = Field(default_factory=dict)
    split_config: DatasetSplitConfig
    random_seed: int
    provider_config: dict[str, Any] = Field(default_factory=dict)
    model_names: dict[str, str] = Field(default_factory=dict)
    prompt_and_schema_version: str = "resilinet-m5b-prompts-v1.0"
    evaluation_config: dict[str, Any] = Field(default_factory=dict)
    formula_version: str
    policy_version: str
    software_version: str
    git_commit: str
    evaluated_samples_count: int = Field(..., ge=0)
    excluded_samples_count: int = Field(..., ge=0)
    warnings: list[str] = Field(default_factory=list)
    failed_or_excluded_cases: list[dict[str, Any]] = Field(default_factory=list)


class EvaluationSuiteResult(DomainModel):
    """Unified evaluation output consumed by JSON/CSV/Markdown exporters."""

    manifest: ExperimentManifest
    dataset_validation: DatasetValidationReport
    split_manifest: DatasetSplitManifest
    triage_blinded: TriageEvaluationReport | None = None
    triage_ocsf_replay: TriageEvaluationReport | None = None
    evidence: EvidenceEvaluationReport | None = None
    reporting: ReportingEvaluationReport | None = None
    blast_radius: BlastRadiusEvaluationReport | None = None
    containment: ContainmentEvaluationReport | None = None
    workflow_performance_cold: WorkflowPerformanceReport | None = None
    workflow_performance_warm: WorkflowPerformanceReport | None = None
    fault_injection: FaultInjectionReport | None = None
    langgraph_profile: IntegrationProfileReport | None = None
    ollama_profile: IntegrationProfileReport | None = None
