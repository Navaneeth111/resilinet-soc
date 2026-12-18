"""Detection/triage evaluator with confusion matrix, per-class F1, and leakage guards."""

import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.agents.triage import DetectionTriageAgent
from resilinet_soc.agents.workflow import route_after_triage
from resilinet_soc.domain.enums import LangGraphRouteDecision, SeverityLevel
from resilinet_soc.evaluation.models import (
    BlindedEvaluationItem,
    ClassMetricsSummary,
    EvaluationMode,
    TriageEvaluationReport,
    TriageSampleOutcome,
    compute_macro_metric,
    compute_ratio_metric,
)

# Severity-grouped reference mapping used for multiclass capability reporting when agent output
# exposes SeverityLevel rather than fine-grained CIC-IDS2017 attack taxonomy strings.
_SEVERITY_GROUP_LABELS: dict[SeverityLevel, str] = {
    SeverityLevel.INFO: "Benign_Info",
    SeverityLevel.LOW: "Low_Anomaly",
    SeverityLevel.MEDIUM: "Medium_Severity_Attack",
    SeverityLevel.HIGH: "High_Severity_Attack",
    SeverityLevel.CRITICAL: "Critical_Severity_Attack",
}


class TriageEvaluator:
    """Evaluates DetectionTriageAgent with zero silent zero-division coercion."""

    @staticmethod
    def interpret_binary_prediction(
        *,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> tuple[bool | None, bool, str | None]:
        """Map DetectionTriageAgent output + route_after_triage to binary attack/benign."""
        if state.triage_result is None or state.status == "failed":
            return None, True, "Triage result missing or workflow node failed."
        route = route_after_triage(state, ctx.settings.agent)
        if route == LangGraphRouteDecision.CLOSE_BENIGN:
            return False, False, None
        return True, False, None

    async def evaluate_samples(
        self,
        session: AsyncSession,
        items: list[BlindedEvaluationItem],
        *,
        ctx_template: AgentExecutionContext,
        agent: DetectionTriageAgent | None = None,
        evaluation_mode: EvaluationMode,
        dataset_kind: str,
    ) -> TriageEvaluationReport:
        """Run DetectionTriageAgent on prepared items and aggregate metrics."""
        triage_agent = agent or DetectionTriageAgent()
        outcomes: list[TriageSampleOutcome] = []

        for item in items:
            # Verify no raw ground-truth label was placed in blinded input alert_type
            if evaluation_mode == "blinded_telemetry_only":
                expected_neutral = "Network Flow Observation"
                if item.event.alert_type != expected_neutral:
                    raise ValueError(
                        "Blinded evaluation invariant violated: event.alert_type was not neutral."
                    )

            init_state = AgentWorkflowState(
                workflow_run_id=f"eval-tri-{evaluation_mode[:5]}-{item.sample_id}",
                correlation_id=item.event.correlation_id,
                incident_id=f"inc-eval-{item.sample_id}",
                event=item.event,
            )
            t0 = time.perf_counter()
            try:
                out_state = await triage_agent.run(init_state, ctx_template)
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            except Exception as exc:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                outcomes.append(
                    TriageSampleOutcome(
                        sample_id=item.sample_id,
                        evaluation_mode=evaluation_mode,
                        actual_is_attack=item.ground_truth.binary_is_attack,
                        actual_class=_SEVERITY_GROUP_LABELS[
                            item.ground_truth.expected_severity_reference
                        ],
                        predicted_is_attack=None,
                        predicted_class="Error_Unmapped",
                        predicted_severity=SeverityLevel.INFO,
                        raw_confidence=0.0,
                        accepted_hypotheses=0,
                        total_hypotheses=0,
                        ambiguous_prediction=True,
                        ambiguity_reason=f"{type(exc).__name__}: {exc}",
                        requires_correlation=False,
                        model_name="unavailable",
                        latency_ms=elapsed_ms,
                    )
                )
                continue

            pred_attack, is_ambig, ambig_reason = self.interpret_binary_prediction(
                state=out_state, ctx=ctx_template
            )
            tri = out_state.triage_result
            pred_sev = tri.severity if tri is not None else SeverityLevel.INFO
            pred_group = (
                "Error_Unmapped" if tri is None else _SEVERITY_GROUP_LABELS[pred_sev]
            )
            actual_group = _SEVERITY_GROUP_LABELS[item.ground_truth.expected_severity_reference]
            outcomes.append(
                TriageSampleOutcome(
                    sample_id=item.sample_id,
                    evaluation_mode=evaluation_mode,
                    actual_is_attack=item.ground_truth.binary_is_attack,
                    actual_class=actual_group,
                    predicted_is_attack=pred_attack,
                    predicted_class=pred_group,
                    predicted_severity=pred_sev,
                    raw_confidence=tri.confidence if tri is not None else 0.0,
                    accepted_hypotheses=(
                        sum(1 for h in tri.hypotheses if h.accepted) if tri is not None else 0
                    ),
                    total_hypotheses=len(tri.hypotheses) if tri is not None else 0,
                    ambiguous_prediction=is_ambig,
                    ambiguity_reason=ambig_reason,
                    requires_correlation=out_state.triage_requires_correlation,
                    model_name=tri.model_name if tri is not None else "unavailable",
                    latency_ms=elapsed_ms,
                )
            )
            _ = session

        return self.aggregate_outcomes(
            outcomes,
            evaluation_mode=evaluation_mode,
            dataset_kind=dataset_kind,
        )

    @staticmethod
    def aggregate_outcomes(
        outcomes: list[TriageSampleOutcome],
        *,
        evaluation_mode: EvaluationMode,
        dataset_kind: str,
    ) -> TriageEvaluationReport:
        """Compute binary & multiclass confusion matrices and metrics with strict N/A guards."""
        evaluable = [o for o in outcomes if o.predicted_is_attack is not None]
        ambiguous_count = len(outcomes) - len(evaluable)

        tp = sum(1 for o in evaluable if o.actual_is_attack and o.predicted_is_attack is True)
        tn = sum(
            1 for o in evaluable if (not o.actual_is_attack) and o.predicted_is_attack is False
        )
        fp = sum(
            1 for o in evaluable if (not o.actual_is_attack) and o.predicted_is_attack is True
        )
        fn = sum(1 for o in evaluable if o.actual_is_attack and o.predicted_is_attack is False)

        accuracy = compute_ratio_metric(tp + tn, len(evaluable), formula="(TP + TN) / evaluable")
        precision = compute_ratio_metric(tp, tp + fp, formula="TP / (TP + FP)")
        recall = compute_ratio_metric(tp, tp + fn, formula="TP / (TP + FN)")
        binary_attack_f1 = compute_ratio_metric(
            2 * tp,
            2 * tp + fp + fn,
            formula="2*TP / (2*TP + FP + FN)",
        )
        binary_benign_f1 = compute_ratio_metric(
            2 * tn,
            2 * tn + fn + fp,
            formula="2*TN / (2*TN + FN + FP)",
        )
        binary_class_f1s: list[Any] = []
        if tp + fn > 0:
            binary_class_f1s.append(binary_attack_f1)
        if tn + fp > 0:
            binary_class_f1s.append(binary_benign_f1)
        binary_macro_f1 = compute_macro_metric(
            binary_class_f1s,
            formula="mean(attack_F1, benign_F1)",
        )

        attack_actual = sum(1 for o in outcomes if o.actual_is_attack)
        attack_ratio = compute_ratio_metric(
            attack_actual, len(outcomes), formula="actual_attacks / evaluated_samples"
        )

        # Multiclass severity-tier matrix
        all_labels = sorted(
            {o.actual_class for o in evaluable} | {o.predicted_class for o in evaluable}
        )
        matrix: dict[str, dict[str, int]] = {
            actual_lbl: dict.fromkeys(all_labels, 0) for actual_lbl in all_labels
        }
        for o in evaluable:
            matrix[o.actual_class][o.predicted_class] += 1

        per_class: list[ClassMetricsSummary] = []
        class_f1s: list[Any] = []
        multiclass_supports: dict[str, int] = {}
        for lbl in all_labels:
            cls_tp = matrix[lbl][lbl]
            cls_fp = sum(matrix[other][lbl] for other in all_labels if other != lbl)
            cls_fn = sum(matrix[lbl][other] for other in all_labels if other != lbl)
            support = sum(matrix[lbl].values())
            cls_p = compute_ratio_metric(cls_tp, cls_tp + cls_fp, formula=f"TP[{lbl}]/(TP+FP)")
            cls_r = compute_ratio_metric(cls_tp, cls_tp + cls_fn, formula=f"TP[{lbl}]/(TP+FN)")
            cls_f1 = compute_ratio_metric(
                2 * cls_tp,
                2 * cls_tp + cls_fp + cls_fn,
                formula=f"2*TP[{lbl}]/(2*TP+FP+FN)",
            )
            per_class.append(
                ClassMetricsSummary(
                    label=lbl,
                    support=support,
                    tp=cls_tp,
                    fp=cls_fp,
                    fn=cls_fn,
                    precision=cls_p,
                    recall=cls_r,
                    f1=cls_f1,
                )
            )
            if support > 0:
                class_f1s.append(cls_f1)
                multiclass_supports[lbl] = support

        multiclass_macro_f1 = compute_macro_metric(
            class_f1s,
            formula="mean(F1 across actual severity classes with support > 0)",
        )

        confs = [o.raw_confidence for o in evaluable]
        raw_conf_summary: dict[str, float | None] = {
            "mean": round(sum(confs) / len(confs), 4) if confs else None,
            "min": round(min(confs), 4) if confs else None,
            "max": round(max(confs), 4) if confs else None,
        }

        limitations: list[str] = [
            "DetectionTriageAgent outputs SeverityLevel enum (info/low/medium/high/critical) "
            "rather than discrete CIC-IDS2017 attack strings; multiclass evaluation groups classes "
            "by expected severity tier.",
        ]
        if evaluation_mode == "blinded_telemetry_only":
            limitations.append(
                "Blinded telemetry mode isolates ground-truth labels and feeds neutral severity "
                "'medium' / alert_type 'Network Flow Observation'. DeterministicFakeLlmClient does "
                "not inspect raw packet statistics and therefore emits its non-benign default."
            )
        else:
            limitations.append(
                "PIPELINE COMPATIBILITY REPLAY ONLY: ocsf_replay_labelled retains severity/alert "
                "fields mapped from CicIds2017Adapter and MUST NOT be interpreted as blinded "
                "detection performance."
            )

        kind_val = (
            "real_cic_ids2017"
            if dataset_kind == "real_cic_ids2017"
            else "synthetic_cic_ids2017_schema_validation"
        )
        return TriageEvaluationReport(
            evaluation_mode=evaluation_mode,
            dataset_kind=kind_val,
            evaluated_samples=len(outcomes),
            evaluable_binary_samples=len(evaluable),
            ambiguous_prediction_count=ambiguous_count,
            tp=tp,
            tn=tn,
            fp=fp,
            fn=fn,
            accuracy=accuracy,
            precision=precision,
            recall=recall,
            f1_score=binary_attack_f1,
            benign_f1_score=binary_benign_f1,
            binary_macro_f1=binary_macro_f1,
            macro_f1=binary_macro_f1,
            multiclass_macro_f1=multiclass_macro_f1,
            multiclass_macro_f1_class_supports=multiclass_supports,
            class_imbalance_attack_ratio=attack_ratio,
            per_class_metrics=per_class,
            multiclass_confusion_matrix=matrix,
            raw_confidence_summary=raw_conf_summary,
            confidence_calibration_note=(
                "Raw LLM confidence values are self-reported ordinal scores in [0, 1] and MUST "
                "NOT be equated with statistically calibrated attack probabilities."
            ),
            limitations=limitations,
            outcomes=outcomes,
        )
