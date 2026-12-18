"""Unit tests for M6B metrics, N/A handling, reporting semantics, and sanitization."""

from resilinet_soc.domain.enums import ReportAudience, ReportLanguage, SeverityLevel
from resilinet_soc.domain.evidence import CitationValidationResult, Claim
from resilinet_soc.domain.incident import IncidentReport
from resilinet_soc.evaluation import (
    BilingualHumanAnnotation,
    BlastRadiusEvaluator,
    EvaluationReportGenerator,
    ReportingEvaluator,
    TriageEvaluator,
    compute_macro_metric,
    compute_ratio_metric,
    sanitize_artifact_payload,
)
from resilinet_soc.evaluation.models import ReportingSampleOutcome, TriageSampleOutcome


def test_ratio_metric_reports_na_on_zero_denominator_and_tracks_exact_terms() -> None:
    zero = compute_ratio_metric(0, 0, formula="TP / (TP + FP)")
    assert zero.value is None
    assert zero.display_value == "N/A"
    assert zero.numerator == 0
    assert zero.denominator == 0

    macro_empty = compute_macro_metric([zero], formula="mean(F1)")
    assert macro_empty.value is None
    assert macro_empty.display_value == "N/A"

    defined = compute_ratio_metric(3, 4, formula="TP / (TP + FN)")
    assert defined.value == 0.75
    assert defined.display_value == "0.7500"
    assert defined.numerator == 3
    assert defined.denominator == 4


def test_triage_confusion_matrix_precision_recall_f1_and_macro_f1() -> None:
    outcomes = [
        # TP (High)
        TriageSampleOutcome(
            sample_id="s1",
            evaluation_mode="ocsf_replay_labelled",
            actual_is_attack=True,
            actual_class="High_Severity_Attack",
            predicted_is_attack=True,
            predicted_class="High_Severity_Attack",
            predicted_severity=SeverityLevel.HIGH,
            raw_confidence=0.90,
            accepted_hypotheses=2,
            total_hypotheses=2,
            model_name="fake",
            latency_ms=1.0,
        ),
        # TN (Benign)
        TriageSampleOutcome(
            sample_id="s2",
            evaluation_mode="ocsf_replay_labelled",
            actual_is_attack=False,
            actual_class="Benign_Info",
            predicted_is_attack=False,
            predicted_class="Benign_Info",
            predicted_severity=SeverityLevel.INFO,
            raw_confidence=0.25,
            accepted_hypotheses=0,
            total_hypotheses=1,
            model_name="fake",
            latency_ms=1.0,
        ),
        # FP (Actual benign predicted high)
        TriageSampleOutcome(
            sample_id="s3",
            evaluation_mode="ocsf_replay_labelled",
            actual_is_attack=False,
            actual_class="Benign_Info",
            predicted_is_attack=True,
            predicted_class="High_Severity_Attack",
            predicted_severity=SeverityLevel.HIGH,
            raw_confidence=0.80,
            accepted_hypotheses=1,
            total_hypotheses=1,
            model_name="fake",
            latency_ms=1.0,
        ),
        # Ambiguous skipped from evaluable binary denominator
        TriageSampleOutcome(
            sample_id="s4",
            evaluation_mode="ocsf_replay_labelled",
            actual_is_attack=True,
            actual_class="High_Severity_Attack",
            predicted_is_attack=None,
            predicted_class="Error_Unmapped",
            predicted_severity=SeverityLevel.INFO,
            raw_confidence=0.0,
            accepted_hypotheses=0,
            total_hypotheses=0,
            ambiguous_prediction=True,
            model_name="unavailable",
            latency_ms=0.5,
        ),
    ]
    report = TriageEvaluator.aggregate_outcomes(
        outcomes,
        evaluation_mode="ocsf_replay_labelled",
        dataset_kind="synthetic_cic_ids2017_schema_validation",
    )
    assert report.evaluated_samples == 4
    assert report.evaluable_binary_samples == 3
    assert report.ambiguous_prediction_count == 1
    assert report.tp == 1
    assert report.tn == 1
    assert report.fp == 1
    assert report.fn == 0
    assert report.accuracy.display_value == "0.6667"
    assert report.precision.display_value == "0.5000"
    assert report.recall.display_value == "1.0000"
    assert report.f1_score.display_value == "0.6667"
    assert report.benign_f1_score.display_value == "0.6667"
    assert report.binary_macro_f1.display_value == "0.6667"
    assert report.macro_f1 == report.binary_macro_f1
    assert report.multiclass_macro_f1.value is not None


def test_binary_macro_f1_vs_multiclass_macro_f1_regression() -> None:
    """Regression test for TP=4, FP=4, FN=0, TN=0: binary Macro-F1=0.3333 vs 3-class=0.0000."""
    outcomes = [
        *[
            TriageSampleOutcome(
                sample_id=f"crit-{i}",
                evaluation_mode="blinded_telemetry_only",
                actual_is_attack=True,
                actual_class="Critical_Severity_Attack",
                predicted_is_attack=True,
                predicted_class="Medium_Severity_Attack",
                predicted_severity=SeverityLevel.MEDIUM,
                raw_confidence=0.86,
                accepted_hypotheses=2,
                total_hypotheses=2,
                model_name="fake",
                latency_ms=1.0,
            )
            for i in range(2)
        ],
        *[
            TriageSampleOutcome(
                sample_id=f"high-{i}",
                evaluation_mode="blinded_telemetry_only",
                actual_is_attack=True,
                actual_class="High_Severity_Attack",
                predicted_is_attack=True,
                predicted_class="Medium_Severity_Attack",
                predicted_severity=SeverityLevel.MEDIUM,
                raw_confidence=0.86,
                accepted_hypotheses=2,
                total_hypotheses=2,
                model_name="fake",
                latency_ms=1.0,
            )
            for i in range(2)
        ],
        *[
            TriageSampleOutcome(
                sample_id=f"ben-{i}",
                evaluation_mode="blinded_telemetry_only",
                actual_is_attack=False,
                actual_class="Benign_Info",
                predicted_is_attack=True,
                predicted_class="Medium_Severity_Attack",
                predicted_severity=SeverityLevel.MEDIUM,
                raw_confidence=0.86,
                accepted_hypotheses=2,
                total_hypotheses=2,
                model_name="fake",
                latency_ms=1.0,
            )
            for i in range(4)
        ],
    ]
    report = TriageEvaluator.aggregate_outcomes(
        outcomes,
        evaluation_mode="blinded_telemetry_only",
        dataset_kind="synthetic_cic_ids2017_schema_validation",
    )
    assert (report.tp, report.fp, report.fn, report.tn) == (4, 4, 0, 0)
    assert report.f1_score.display_value == "0.6667"
    assert (report.f1_score.numerator, report.f1_score.denominator) == (8, 12)
    assert report.benign_f1_score.display_value == "0.0000"
    assert (report.benign_f1_score.numerator, report.benign_f1_score.denominator) == (0, 4)

    assert report.binary_macro_f1.value is not None
    assert abs(report.binary_macro_f1.value - (1.0 / 3.0)) < 1e-5
    assert report.binary_macro_f1.display_value == "0.3333"
    assert report.binary_macro_f1.denominator == 2
    assert report.macro_f1 == report.binary_macro_f1

    assert report.multiclass_macro_f1.display_value == "0.0000"
    assert report.multiclass_macro_f1.denominator == 3
    assert report.multiclass_macro_f1_class_supports == {
        "Benign_Info": 4,
        "Critical_Severity_Attack": 2,
        "High_Severity_Attack": 2,
    }

    md = "\n".join(EvaluationReportGenerator._render_triage_section("Blinded Triage", report))
    assert "| Binary Macro-F1 | `0.3333` |" in md
    assert "| F1-score (Attack) | `0.6667` |" in md
    assert "| F1-score (Benign) | `0.0000` |" in md
    assert "Severity-Grouped Multiclass Macro-F1 (3 actual classes):** `0.0000`" in md
    assert "`Benign_Info` (support=4" in md
    assert "`Critical_Severity_Attack` (support=2" in md
    assert "`High_Severity_Attack` (support=2" in md


def test_reporting_evaluator_separates_structural_parity_and_semantic_status() -> None:
    val = CitationValidationResult(
        total_claims=1,
        supported_claims=1,
        unsupported_claims=0,
        contextual_observations=0,
        evidence_linkage_rate=1.0,
        citation_coverage=1.0,
        hallucination_rate=0.0,
    )
    en = IncidentReport(
        report_id="rep-en-u1",
        incident_id="inc-u1",
        language=ReportLanguage.EN,
        audience=ReportAudience.TECHNICAL,
        title="DDoS Incident",
        narrative="Incident inc-u1 severity critical from 198.51.100.5 [network_flow:evt-1] T1498.",
        word_count=10,
        claims=[
            Claim(
                claim_id="clm-u1",
                statement="Attack 198.51.100.5 [network_flow:evt-1].",
                citations=[],
                status="unsupported",
            )
        ],
        validation=val,
    )
    ml = IncidentReport(
        report_id="rep-ml-u1",
        incident_id="inc-u1",
        language=ReportLanguage.ML,
        audience=ReportAudience.TECHNICAL,
        title="DDoS സംഭവം",
        narrative="സംഭവം inc-u1 severity critical 198.51.100.5 [network_flow:evt-1] T1498.",
        word_count=9,
        claims=[
            Claim(
                claim_id="clm-u1-ml",
                statement="ആക്രമണം 198.51.100.5 [network_flow:evt-1].",
                citations=[],
                status="unsupported",
            )
        ],
        source_english_report_id="rep-en-u1",
        validation=val,
    )
    sample = ReportingEvaluator.evaluate_pair(
        incident_id="inc-u1",
        severity_value="critical",
        english_report=en,
        malayalam_report=ml,
        expected_ips=("198.51.100.5",),
        expected_mitre=("T1498",),
    )
    assert sample.citation_tag_parity is True
    assert sample.ip_preserved is True
    assert sample.mitre_preserved is True
    assert sample.ml_script_chars_present is True

    # Without human annotations -> semantic equivalence MUST be NOT EVALUATED + N/A
    unreviewed = ReportingEvaluator.aggregate([sample])
    assert unreviewed.semantic_equivalence_status == "NOT EVALUATED"
    assert unreviewed.human_semantic_equivalence_mean.display_value == "N/A"
    assert unreviewed.cve_preservation_rate.display_value == "N/A"  # 0 CVEs in pair

    # With human annotations -> HUMAN_REVIEWED mean computed cleanly
    reviewed = ReportingEvaluator.aggregate(
        [sample],
        human_annotations=[
            BilingualHumanAnnotation(
                incident_id="inc-u1",
                english_report_id="rep-en-u1",
                malayalam_report_id="rep-ml-u1",
                reviewer_id="bilingual-analyst-1",
                semantic_equivalence_score=5,
                factual_distortion_detected=False,
                omission_detected=False,
            )
        ],
    )
    assert reviewed.semantic_equivalence_status == "HUMAN_REVIEWED"
    assert reviewed.human_semantic_equivalence_mean.display_value == "5.0000"

    empty_agg = ReportingEvaluator.aggregate([] if False else [ReportingSampleOutcome(
        incident_id="inc-empty", en_generated=False, ml_generated=False,
        en_validated=False, ml_validated=False,
    )])
    assert empty_agg.en_validation_pass_rate.display_value == "N/A"


def test_blast_radius_evaluator_and_artifact_secret_redaction() -> None:
    br_rep = BlastRadiusEvaluator().run_suite()
    assert br_rep.total_cases == 11
    assert br_rep.passed_cases == 11
    assert br_rep.pass_rate.display_value == "1.0000"
    assert br_rep.is_empirically_calibrated is False
    assert br_rep.is_probability_of_compromise is False

    scrubbed = sanitize_artifact_payload(
        {
            "api_key": "secret-123",
            "nested": {"password": "pw", "authorization": "Bearer xyz"},
            "raw_payload": {"source": "do-not-store"},
            "safe_field": "ok",
        }
    )
    assert scrubbed["api_key"] == "***REDACTED***"
    assert scrubbed["nested"]["password"] == "***REDACTED***"
    assert scrubbed["nested"]["authorization"] == "***REDACTED***"
    assert scrubbed["raw_payload"] == "[REDACTED_RAW_PAYLOAD]"
    assert scrubbed["safe_field"] == "ok"
