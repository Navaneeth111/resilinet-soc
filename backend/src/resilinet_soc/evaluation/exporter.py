"""Sanitized JSON, CSV, and Markdown evaluation artifact exporter."""

import csv
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from resilinet_soc.core.logging import _redact_mapping
from resilinet_soc.evaluation.models import (
    EvaluationSuiteResult,
    StageLatencySummary,
    TriageEvaluationReport,
)

_RAW_SENSITIVE_KEYS = frozenset(
    {
        "raw_payload",
        "raw_text",
        "raw_event",
        "private_key",
        "credentials",
        "cookie",
        "cookies",
        "headers",
        "auth_header",
    }
)


def sanitize_artifact_payload(data: Any) -> Any:
    """Redact credentials and strip raw payloads before persisting artifacts."""
    if isinstance(data, Mapping):
        redacted = _redact_mapping(dict(data))
        cleaned: dict[str, Any] = {}
        for k, v in redacted.items():
            if str(k).strip().lower() in _RAW_SENSITIVE_KEYS:
                cleaned[str(k)] = "[REDACTED_RAW_PAYLOAD]"
            else:
                cleaned[str(k)] = sanitize_artifact_payload(v)
        return cleaned
    if isinstance(data, list):
        return [sanitize_artifact_payload(item) for item in data]
    return data


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: sanitize_artifact_payload(row.get(k)) for k in fieldnames})


class EvaluationReportGenerator:
    """Renders reproducible Markdown report cleanly separating verified vs NOT EVALUATED items."""

    @staticmethod
    def _render_triage_section(title: str, report: TriageEvaluationReport | None) -> list[str]:
        if report is None:
            return [f"### {title}", "", "Status: **NOT EXECUTED**.", ""]
        lines = [
            f"### {title}",
            "",
            f"- **Mode:** `{report.evaluation_mode}`",
            f"- **Dataset Kind:** `{report.dataset_kind}`",
            f"- **Evaluated Samples:** {report.evaluated_samples} "
            f"(evaluable binary: {report.evaluable_binary_samples}, "
            f"ambiguous: {report.ambiguous_prediction_count})",
            f"- **Attack Class Prevalence:** {report.class_imbalance_attack_ratio.display_value} "
            f"(`{report.class_imbalance_attack_ratio.numerator}/"
            f"{report.class_imbalance_attack_ratio.denominator}`)",
            "",
            "| Binary Metric | Value | Numerator / Denominator | Formula |",
            "| --- | --- | --- | --- |",
        ]
        for label, m in (
            ("Accuracy", report.accuracy),
            ("Precision (Attack)", report.precision),
            ("Recall (Attack)", report.recall),
            ("F1-score (Attack)", report.f1_score),
            ("F1-score (Benign)", report.benign_f1_score),
            ("Binary Macro-F1", report.binary_macro_f1),
        ):
            lines.append(
                f"| {label} | `{m.display_value}` | `{m.numerator} / {m.denominator}` | "
                f"`{m.formula}` |"
            )
        lines.extend(
            [
                "",
                "**Binary Confusion Matrix (Attack = Positive, Benign = Negative):**",
                "",
                f"- `TP={report.tp}`, `FP={report.fp}`, `FN={report.fn}`, `TN={report.tn}`",
                "",
                "**Per-Class Severity-Grouped Summary:**",
                "",
                "| Class Group | Support | Precision | Recall | F1 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for cls_m in report.per_class_metrics:
            lines.append(
                f"| {cls_m.label} | {cls_m.support} | `{cls_m.precision.display_value}` "
                f"(`{cls_m.precision.numerator}/{cls_m.precision.denominator}`) | "
                f"`{cls_m.recall.display_value}` "
                f"(`{cls_m.recall.numerator}/{cls_m.recall.denominator}`) | "
                f"`{cls_m.f1.display_value}` |"
            )
        included_desc = ", ".join(
            f"`{c.label}` (support={c.support}, F1=`{c.f1.display_value}`)"
            for c in report.per_class_metrics
            if c.support > 0
        )
        zero_support_desc = ", ".join(
            f"`{c.label}` (support=0, fp={c.fp})"
            for c in report.per_class_metrics
            if c.support == 0
        )
        mc = report.multiclass_macro_f1
        mc_line = (
            f"- **Severity-Grouped Multiclass Macro-F1 "
            f"({len(report.multiclass_macro_f1_class_supports)} actual classes):** "
            f"`{mc.display_value}` (`{mc.numerator} / {mc.denominator}`, `{mc.formula}`) — "
            f"classes included: {included_desc or 'none'}."
        )
        if zero_support_desc:
            mc_line += f" Zero-support predicted-only classes excluded: {zero_support_desc}."
        lines.extend(
            [
                "",
                mc_line,
                "",
                f"> **Confidence Note:** {report.confidence_calibration_note}",
                "",
            ]
        )
        for lim in report.limitations:
            lines.append(f"- Limitation: {lim}")
        lines.append("")
        return lines

    def render_markdown(self, result: EvaluationSuiteResult) -> str:
        """Render complete 12-section Markdown evaluation report."""
        m = result.manifest
        dv = result.dataset_validation
        sp = result.split_manifest

        lines: list[str] = [
            f"# RESILINET-SOC Milestone 6B Evaluation Report (`{m.experiment_id}`)",
            "",
            "## 1. Executive Summary",
            "",
            f"- **Experiment ID:** `{m.experiment_id}`",
            f"- **Timestamp (UTC):** `{m.timestamp_utc.isoformat()}`",
            f"- **Dataset:** `{m.dataset_name}` (`{m.dataset_kind}`, seed=`{m.random_seed}`)",
            f"- **Evaluated / Excluded Rows:** `{dv.valid_rows_count}` valid evaluated / "
            f"`{dv.excluded_rows_count}` excluded (total raw rows seen: `{dv.total_rows_seen}`)",
            f"- **Formula Version:** `{m.formula_version}` | "
            f"**Policy Version:** `{m.policy_version}`",
            f"- **Software Version / Git Commit:** `{m.software_version}` / `{m.git_commit}`",
            "",
            "## 2. Dataset Description & Validation",
            "",
            f"- **Kind:** `{dv.dataset_kind}`",
            f"- **Capture Files:** `{', '.join(dv.capture_files_seen)}`",
            f"- **Benign vs Attack:** `benign={dv.benign_count}`, `attack={dv.attack_count}`",
            f"- **Class Distribution (Raw Labels):** `{json.dumps(dv.class_distribution)}`",
            f"- **Exclusion Reasons:** `{json.dumps(dv.exclusion_reason_counts)}`",
            "",
            "**Source File SHA-256 Digests:**",
            "",
        ]
        for fname, sha in sorted(dv.source_file_sha256s.items()):
            lines.append(f"- `{fname}`: `{sha}`")
        lines.extend(
            [
                "",
                "## 3. Experimental Methodology & Leakage Controls",
                "",
                f"- **Split Strategy Requested / Applied:** `{sp.config.strategy}` -> "
                f"`{sp.strategy_used}` (`seed={sp.config.random_seed}`)",
                f"- **Partitions (train / tuning / eval):** "
                f"`{len(sp.train_ids)} / {len(sp.tuning_ids)} / {len(sp.eval_ids)}`",
                f"- **Cross-Partition Flow Group Overlap:** `{sp.group_overlap_count}`",
                f"- **Model Training Performed:** `{sp.model_training_performed}`",
                "- **Label Isolation Guarantee:** `blinded_telemetry_only` strips all `Label` "
                "keys before constructing `SecurityFindingEvent`, supplying neutral alert metadata "
                "only. `ocsf_replay_labelled` is kept separate for compatibility verification.",
                "",
                "## 4 & 5. Detection & Triage Results (Confusion Matrix & Per-Class Metrics)",
                "",
            ]
        )
        lines.extend(
            self._render_triage_section("Blinded Telemetry-Only Triage", result.triage_blinded)
        )
        lines.extend(
            self._render_triage_section(
                "OCSF Labelled Replay (Pipeline Compatibility Only — NOT Blinded Detection)",
                result.triage_ocsf_replay,
            )
        )

        lines.extend(["## 6. Evidence Map Grounding & Epistemic Provenance", ""])
        if result.evidence is None:
            lines.append("Status: **NOT EXECUTED**.\n")
        else:
            ev = result.evidence
            lines.extend(
                [
                    f"- **Incidents Evaluated:** {ev.incidents_evaluated} | **Evidence Items:** "
                    f"{ev.total_evidence_items} | **Claims:** {ev.total_claims_evaluated} | "
                    f"**Citations:** {ev.total_citations_evaluated}",
                    f"- **Evidence Linkage Rate:** `{ev.evidence_linkage_rate.display_value}` "
                    f"(`{ev.evidence_linkage_rate.numerator}/{ev.evidence_linkage_rate.denominator}`)",
                    f"- **Citation Coverage:** `{ev.citation_coverage.display_value}` "
                    f"(`{ev.citation_coverage.numerator}/{ev.citation_coverage.denominator}`)",
                    f"- **Unsupported Claim Rate:** `{ev.unsupported_claim_rate.display_value}` "
                    f"(`{ev.unsupported_claim_rate.numerator}/{ev.unsupported_claim_rate.denominator}`)",
                    f"- **Fabricated Reference Rate:** "
                    f"`{ev.fabricated_reference_rate.display_value}` "
                    f"(`{ev.fabricated_reference_rate.numerator}/"
                    f"{ev.fabricated_reference_rate.denominator}`)",
                    f"- **Provenance Counts:** `{json.dumps(ev.provenance_counts)}`",
                    f"- **Citation Tier Counts:** `{json.dumps(ev.citation_tier_counts)}`",
                    f"- **Contextual Proof Promotion Violations:** "
                    f"`{ev.contextual_proof_promotion_violations}`",
                    "",
                ]
            )

        lines.extend(["## 7. Bilingual EN/ML Reporting Evaluation", ""])
        if result.reporting is None:
            lines.append("Status: **NOT EXECUTED**.\n")
        else:
            rp = result.reporting
            lines.extend(
                [
                    f"- **Incidents Evaluated:** {rp.incidents_evaluated}",
                    f"- **EN Generation / Validation Pass Rate:** "
                    f"`{rp.en_generation_success_rate.display_value}` / "
                    f"`{rp.en_validation_pass_rate.display_value}`",
                    f"- **ML Generation / Validation Pass Rate:** "
                    f"`{rp.ml_generation_success_rate.display_value}` / "
                    f"`{rp.ml_validation_pass_rate.display_value}`",
                    f"- **Regeneration Frequency:** `{rp.regeneration_frequency.display_value}`",
                    f"- **Preservation Rates:** citation_tags=`"
                    f"{rp.citation_tag_preservation_rate.display_value}`, "
                    f"incident_id=`{rp.incident_id_preservation_rate.display_value}`, "
                    f"severity=`{rp.severity_preservation_rate.display_value}`, "
                    f"ip=`{rp.ip_preservation_rate.display_value}`, "
                    f"cve=`{rp.cve_preservation_rate.display_value}`, "
                    f"mitre=`{rp.mitre_preservation_rate.display_value}`, "
                    f"claim_count_parity=`{rp.claim_count_parity_rate.display_value}`",
                    f"- **Semantic Equivalence Status:** **{rp.semantic_equivalence_status}** "
                    f"(human annotations={rp.human_annotation_count}, "
                    f"mean=`{rp.human_semantic_equivalence_mean.display_value}`)",
                    f"- **Semantic Boundary Note:** {rp.semantic_note}",
                    "",
                ]
            )

        lines.extend(["## 8. Blast-Radius Baseline (`resilinet-baseline-v1.0`) Evaluation", ""])
        if result.blast_radius is None:
            lines.append("Status: **NOT EXECUTED**.\n")
        else:
            br = result.blast_radius
            lines.extend(
                [
                    f"- **Cases Passed:** `{br.passed_cases}/{br.total_cases}` "
                    f"(`{br.pass_rate.display_value}`)",
                    f"- **Score Range / Mean:** min=`{br.score_min}`, max=`{br.score_max}`, "
                    f"mean=`{br.score_mean.display_value}`",
                    f"- **Empirically Calibrated / Probability:** "
                    f"`{br.is_empirically_calibrated}` / `{br.is_probability_of_compromise}`",
                    "",
                ]
            )

        lines.extend(["## 9. Containment Policy & Verification Matrix", ""])
        if result.containment is None:
            lines.append("Status: **NOT EXECUTED**.\n")
        else:
            ct = result.containment
            lines.extend(
                [
                    f"- **Cases Passed:** `{ct.passed_cases}/{ct.total_cases}` "
                    f"(`{ct.pass_rate.display_value}`)",
                    f"- **Production Blocked / LLM Bypass Blocked:** "
                    f"`{ct.production_execution_blocked}` / `{ct.llm_bypass_blocked}`",
                    "",
                ]
            )

        lines.extend(["## 10. Workflow Latency Summary", ""])
        for label, wf in (
            ("Cold-Start Offline Profile", result.workflow_performance_cold),
            ("Warm Offline Profile", result.workflow_performance_warm),
        ):
            lines.append(f"### {label}")
            if wf is None:
                lines.append("Status: **NOT EXECUTED**.\n")
                continue
            lines.extend(
                [
                    f"- **Profile / Warmth / Runs:** `{wf.execution_profile}` / "
                    f"`{wf.warmth_mode}` / `{wf.runs_attempted}`",
                    f"- **Completion Rate:** `{wf.workflow_completion_rate.display_value}` | "
                    f"**Benign Shortcut:** `{wf.benign_shortcut_frequency.display_value}` | "
                    f"**Graph Inv:** `{wf.graph_investigation_frequency.display_value}`",
                    "",
                    "| Stage | Samples | Mean (ms) | Min (ms) | Max (ms) | P95 (ms) |",
                    "| --- | --- | --- | --- | --- | --- |",
                ]
            )
            st: StageLatencySummary
            for st in wf.stage_latencies:
                lines.append(
                    f"| {st.stage_name} | {st.sample_count} | `{st.mean_ms.display_value}` | "
                    f"`{st.min_ms if st.min_ms is not None else 'N/A'}` | "
                    f"`{st.max_ms if st.max_ms is not None else 'N/A'}` | "
                    f"`{st.p95_ms if st.p95_ms is not None else 'N/A'}` |"
                )
            lines.append("")

        lines.extend(["## 11. Reliability & Fault-Injection Results", ""])
        if result.fault_injection is None:
            lines.append("Status: **NOT EXECUTED**.\n")
        else:
            fi = result.fault_injection
            lines.extend(
                [
                    f"- **Deterministic Scenarios Passed:** "
                    f"`{fi.scenarios_passed}/{fi.scenarios_tested}` "
                    f"(`{fi.pass_rate.display_value}`)",
                    f"- **Scope Disclaimer:** {fi.scope_disclaimer}",
                    "",
                ]
            )

        lines.extend(["## 12. Optional Live Integration Profiles & Threats to Validity", ""])
        for prof in (result.langgraph_profile, result.ollama_profile):
            if prof is not None:
                lines.append(
                    f"- **{prof.profile_name}:** **{prof.status}** — {prof.reason}"
                )
        for w in m.warnings:
            lines.append(f"- Warning / Limitation: {w}")
        lines.append("")
        return "\n".join(lines)


class ResultExporter:
    """Exports sanitized JSON, CSV, and Markdown evaluation artifacts cleanly to disk."""

    def __init__(self, *, report_generator: EvaluationReportGenerator | None = None) -> None:
        self._reporter = report_generator or EvaluationReportGenerator()

    def export_suite(self, result: EvaluationSuiteResult, output_dir: Path) -> dict[str, Path]:
        """Persist redacted JSON, CSV, and Markdown outputs into `output_dir`."""
        output_dir.mkdir(parents=True, exist_ok=True)
        exported: dict[str, Path] = {}

        manifest_path = output_dir / "experiment_manifest.json"
        manifest_data = sanitize_artifact_payload(result.manifest.model_dump(mode="json"))
        manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
        exported["manifest_json"] = manifest_path

        metrics_path = output_dir / "metrics.json"
        metrics_data = sanitize_artifact_payload(result.model_dump(mode="json"))
        metrics_path.write_text(json.dumps(metrics_data, indent=2), encoding="utf-8")
        exported["metrics_json"] = metrics_path

        # Excluded dataset rows CSV
        excluded_path = output_dir / "excluded_samples.csv"
        _write_csv(
            excluded_path,
            [
                "row_index",
                "capture_file",
                "raw_source_record_id",
                "reason_code",
                "reason_detail",
                "raw_label_if_present",
            ],
            [row.model_dump(mode="json") for row in result.dataset_validation.excluded_samples],
        )
        exported["excluded_csv"] = excluded_path

        # Triage predictions CSV (both blinded and compatibility replay tagged explicitly)
        triage_rows: list[dict[str, Any]] = []
        for rep in (result.triage_blinded, result.triage_ocsf_replay):
            if rep is not None:
                triage_rows.extend(o.model_dump(mode="json") for o in rep.outcomes)
        triage_path = output_dir / "triage_predictions.csv"
        _write_csv(
            triage_path,
            [
                "sample_id",
                "evaluation_mode",
                "actual_is_attack",
                "actual_class",
                "predicted_is_attack",
                "predicted_class",
                "predicted_severity",
                "raw_confidence",
                "accepted_hypotheses",
                "total_hypotheses",
                "ambiguous_prediction",
                "model_name",
                "latency_ms",
            ],
            triage_rows,
        )
        exported["triage_csv"] = triage_path

        # Blast radius, containment, latency, fault-injection CSVs
        if result.blast_radius is not None:
            br_path = output_dir / "blast_radius_cases.csv"
            _write_csv(
                br_path,
                [
                    "case_id",
                    "description",
                    "passed",
                    "score",
                    "risk_tier",
                    "weighted_contribution_sum",
                    "warnings_count",
                    "details",
                ],
                [c.model_dump(mode="json") for c in result.blast_radius.cases],
            )
            exported["blast_radius_csv"] = br_path

        if result.containment is not None:
            ct_path = output_dir / "containment_matrix.csv"
            _write_csv(
                ct_path,
                [
                    "case_id",
                    "risk_tier",
                    "requested_action",
                    "target_asset_id",
                    "expected_policy_outcome",
                    "actual_policy_outcome",
                    "expected_verification",
                    "actual_verification",
                    "passed",
                    "details",
                ],
                [c.model_dump(mode="json") for c in result.containment.cases],
            )
            exported["containment_csv"] = ct_path

        latency_rows: list[dict[str, Any]] = []
        for wf in (result.workflow_performance_cold, result.workflow_performance_warm):
            if wf is not None:
                for st in wf.stage_latencies:
                    latency_rows.append(
                        {
                            "execution_profile": wf.execution_profile,
                            "warmth_mode": wf.warmth_mode,
                            "stage_name": st.stage_name,
                            "sample_count": st.sample_count,
                            "mean_ms": st.mean_ms.display_value,
                            "min_ms": st.min_ms,
                            "max_ms": st.max_ms,
                            "p95_ms": st.p95_ms,
                        }
                    )
        lat_path = output_dir / "workflow_latencies.csv"
        _write_csv(
            lat_path,
            [
                "execution_profile",
                "warmth_mode",
                "stage_name",
                "sample_count",
                "mean_ms",
                "min_ms",
                "max_ms",
                "p95_ms",
            ],
            latency_rows,
        )
        exported["latencies_csv"] = lat_path

        if result.fault_injection is not None:
            fi_path = output_dir / "fault_injection.csv"
            _write_csv(
                fi_path,
                [
                    "scenario_id",
                    "fault_injected",
                    "passed",
                    "unauthorized_containment_occurred",
                    "unvalidated_report_persisted",
                    "audit_integrity_valid",
                    "observed_outcome",
                ],
                [s.model_dump(mode="json") for s in result.fault_injection.scenarios],
            )
            exported["fault_injection_csv"] = fi_path

        md_path = output_dir / "evaluation_report.md"
        md_path.write_text(self._reporter.render_markdown(result), encoding="utf-8")
        exported["report_md"] = md_path
        return exported
