"""English & Malayalam reporting evaluation separating structural parity from semantics."""

import re
from collections.abc import Sequence
from typing import Literal

from resilinet_soc.domain.incident import IncidentReport
from resilinet_soc.evaluation.models import (
    BilingualHumanAnnotation,
    MetricValue,
    ReportingEvaluationReport,
    ReportingSampleOutcome,
    compute_ratio_metric,
)
from resilinet_soc.reporting.parity import (
    extract_technical_identifiers,
    verify_bilingual_parity,
)

_MALAYALAM_UNICODE_RE = re.compile(r"[\u0D00-\u0D7F]")


class ReportingEvaluator:
    """Evaluates EN/ML reports separately and as linked bilingual pairs."""

    @staticmethod
    def evaluate_pair(
        *,
        incident_id: str,
        severity_value: str,
        english_report: IncidentReport | None,
        malayalam_report: IncidentReport | None,
        en_generated: bool = True,
        ml_generated: bool = True,
        expected_ips: tuple[str, ...] = (),
        expected_cves: tuple[str, ...] = (),
        expected_mitre: tuple[str, ...] = (),
    ) -> ReportingSampleOutcome:
        """Inspect one incident's EN/ML pair without fabricating semantic equivalence."""
        if english_report is None:
            return ReportingSampleOutcome(
                incident_id=incident_id,
                en_generated=en_generated,
                ml_generated=False,
                en_validated=False,
                ml_validated=False,
            )

        en_valid = (
            not english_report.validation.requires_regeneration
            and english_report.unsupported_claim_count == 0
        )
        if malayalam_report is None:
            return ReportingSampleOutcome(
                incident_id=incident_id,
                en_generated=en_generated,
                ml_generated=False,
                en_validated=en_valid,
                ml_validated=False,
                en_regeneration_attempts=english_report.regeneration_attempts,
                en_unsupported_claims=english_report.unsupported_claim_count,
            )

        ml_valid = (
            not malayalam_report.validation.requires_regeneration
            and malayalam_report.unsupported_claim_count == 0
        )
        expected_all = tuple(
            dict.fromkeys(
                [incident_id, severity_value, *expected_ips, *expected_cves, *expected_mitre]
            )
        )
        parity = verify_bilingual_parity(
            english_report,
            malayalam_report,
            expected_identifiers=expected_all,
        )

        ml_text = "\n".join(
            [
                malayalam_report.title,
                malayalam_report.narrative,
                malayalam_report.executive_summary or "",
                malayalam_report.technical_narrative or "",
            ]
        )
        ml_tokens = extract_technical_identifiers(ml_text)

        tag_parity = not parity.missing_citation_tags and not parity.extra_citation_tags
        inc_preserved = incident_id in ml_text
        sev_preserved = severity_value.lower() in ml_text.lower()
        ip_preserved = (
            all(ip in ml_tokens or ip in ml_text for ip in expected_ips)
            if expected_ips
            else None
        )
        cve_preserved = (
            all(cve in ml_tokens or cve in ml_text for cve in expected_cves)
            if expected_cves
            else None
        )
        mitre_preserved = (
            all(tid in ml_tokens or tid in ml_text for tid in expected_mitre)
            if expected_mitre
            else None
        )
        claim_parity = not parity.claim_count_mismatch
        has_ml_script = bool(_MALAYALAM_UNICODE_RE.search(ml_text))

        return ReportingSampleOutcome(
            incident_id=incident_id,
            en_generated=en_generated,
            ml_generated=ml_generated,
            en_validated=en_valid,
            ml_validated=ml_valid,
            en_regeneration_attempts=english_report.regeneration_attempts,
            ml_translation_attempts=malayalam_report.regeneration_attempts,
            en_unsupported_claims=english_report.unsupported_claim_count,
            ml_unsupported_claims=malayalam_report.unsupported_claim_count,
            citation_tag_parity=tag_parity,
            incident_id_preserved=inc_preserved,
            severity_preserved=sev_preserved,
            ip_preserved=ip_preserved,
            cve_preserved=cve_preserved,
            mitre_preserved=mitre_preserved,
            claim_count_parity=claim_parity,
            ml_script_chars_present=has_ml_script,
        )

    @staticmethod
    def aggregate(
        samples: list[ReportingSampleOutcome],
        *,
        human_annotations: Sequence[BilingualHumanAnnotation] = (),
    ) -> ReportingEvaluationReport:
        """Aggregate bilingual structural parity separately from human semantic review."""
        def _bool_rate(
            attr: str,
            formula: str,
            *,
            subset: list[ReportingSampleOutcome] | None = None,
        ) -> MetricValue:
            items = subset if subset is not None else samples
            applicable = [s for s in items if getattr(s, attr) is not None]
            num = sum(1 for s in applicable if getattr(s, attr) is True)
            return compute_ratio_metric(num, len(applicable), formula=formula)

        linked_pairs = [s for s in samples if s.en_generated and s.ml_generated]
        regen_events = sum(1 for s in samples if s.en_regeneration_attempts > 0)

        sem_status: Literal["NOT EVALUATED", "HUMAN_REVIEWED"]
        if human_annotations:
            sem_status = "HUMAN_REVIEWED"
            score_sum = sum(a.semantic_equivalence_score for a in human_annotations)
            sem_mean = compute_ratio_metric(
                score_sum,
                len(human_annotations),
                formula="sum(human_semantic_equivalence_score) / annotation_count",
            )
            distortions = sum(1 for a in human_annotations if a.factual_distortion_detected)
            omissions = sum(1 for a in human_annotations if a.omission_detected)
            sem_note = (
                f"Human-reviewed semantic equivalence evaluated across {len(human_annotations)} "
                f"annotation(s): distortions={distortions}, omissions={omissions}."
            )
        else:
            sem_status = "NOT EVALUATED"
            sem_mean = compute_ratio_metric(
                0,
                0,
                formula="sum(human_semantic_equivalence_score) / annotation_count",
            )
            sem_note = (
                "NOT EVALUATED: No human bilingual annotations were supplied. Structural citation "
                "and identifier parity DO NOT establish full Malayalam semantic equivalence, and "
                "no LLM-as-judge approximation was substituted."
            )

        return ReportingEvaluationReport(
            incidents_evaluated=len(samples),
            en_generation_success_rate=_bool_rate(
                "en_generated", "en_generated / incidents_evaluated"
            ),
            ml_generation_success_rate=_bool_rate(
                "ml_generated", "ml_generated / incidents_evaluated"
            ),
            en_validation_pass_rate=compute_ratio_metric(
                sum(1 for s in samples if s.en_generated and s.en_validated),
                sum(1 for s in samples if s.en_generated),
                formula="en_validated / en_generated",
            ),
            ml_validation_pass_rate=compute_ratio_metric(
                sum(1 for s in samples if s.ml_generated and s.ml_validated),
                sum(1 for s in samples if s.ml_generated),
                formula="ml_validated / ml_generated",
            ),
            regeneration_frequency=compute_ratio_metric(
                regen_events,
                sum(1 for s in samples if s.en_generated),
                formula="en_reports_with_regeneration / en_generated",
            ),
            total_en_unsupported_claims=sum(s.en_unsupported_claims for s in samples),
            total_ml_unsupported_claims=sum(s.ml_unsupported_claims for s in samples),
            citation_tag_preservation_rate=_bool_rate(
                "citation_tag_parity",
                "pairs_preserving_citation_tags / linked_bilingual_pairs",
                subset=linked_pairs,
            ),
            incident_id_preservation_rate=_bool_rate(
                "incident_id_preserved",
                "pairs_preserving_incident_id / linked_bilingual_pairs",
                subset=linked_pairs,
            ),
            severity_preservation_rate=_bool_rate(
                "severity_preserved",
                "pairs_preserving_severity / linked_bilingual_pairs",
                subset=linked_pairs,
            ),
            ip_preservation_rate=_bool_rate(
                "ip_preserved",
                "pairs_preserving_expected_ips / pairs_with_expected_ips",
                subset=linked_pairs,
            ),
            cve_preservation_rate=_bool_rate(
                "cve_preserved",
                "pairs_preserving_expected_cves / pairs_with_expected_cves",
                subset=linked_pairs,
            ),
            mitre_preservation_rate=_bool_rate(
                "mitre_preserved",
                "pairs_preserving_expected_mitre / pairs_with_expected_mitre",
                subset=linked_pairs,
            ),
            claim_count_parity_rate=_bool_rate(
                "claim_count_parity",
                "pairs_with_matching_claim_count / linked_bilingual_pairs",
                subset=linked_pairs,
            ),
            ml_script_presence_rate=_bool_rate(
                "ml_script_chars_present",
                "ml_reports_containing_unicode_malayalam / linked_bilingual_pairs",
                subset=linked_pairs,
            ),
            semantic_equivalence_status=sem_status,
            human_annotation_count=len(human_annotations),
            human_semantic_equivalence_mean=sem_mean,
            semantic_note=sem_note,
            samples=samples,
        )
