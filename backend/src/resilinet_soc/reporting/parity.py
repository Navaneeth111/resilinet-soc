"""Bilingual English/Malayalam citation-parity and identifier preservation checks."""

import re
from dataclasses import dataclass

from resilinet_soc.domain.incident import IncidentReport
from resilinet_soc.evidence.validator import extract_citation_tags

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass(frozen=True, slots=True)
class CitationParityResult:
    """Verification result ensuring bilingual reports share exact evidence and technical IDs."""

    valid: bool
    english_citation_tags: tuple[str, ...]
    malayalam_citation_tags: tuple[str, ...]
    missing_citation_tags: tuple[str, ...] = ()
    extra_citation_tags: tuple[str, ...] = ()
    missing_identifiers: tuple[str, ...] = ()
    extra_identifiers: tuple[str, ...] = ()
    claim_count_mismatch: bool = False
    reasons: tuple[str, ...] = ()


def collect_report_citation_tags(report: IncidentReport) -> tuple[str, ...]:
    """Collect ordered unique [source:id] citation tags across all report sections."""
    segments = [
        report.narrative,
        report.executive_summary or "",
        report.technical_narrative or "",
        *report.recommendations,
        *(entry.description for entry in report.timeline),
        *(claim.statement for claim in report.claims),
    ]
    ordered: list[str] = []
    seen: set[str] = set()
    for seg in segments:
        for tag in extract_citation_tags(seg):
            if tag not in seen:
                seen.add(tag)
                ordered.append(tag)
    return tuple(ordered)


def extract_technical_identifiers(text: str) -> set[str]:
    """Extract technical security tokens (IPv4, CVE, MITRE ATT&CK IDs) from report text."""
    found: set[str] = set()
    found.update(_IPV4_RE.findall(text))
    found.update(_CVE_RE.findall(text))
    found.update(_MITRE_RE.findall(text))
    return found


def verify_bilingual_parity(
    english_report: IncidentReport,
    malayalam_report: IncidentReport,
    *,
    expected_identifiers: tuple[str, ...] | list[str] = (),
) -> CitationParityResult:
    """Verify exact citation-tag and technical-identifier parity between EN and ML reports."""
    en_tags = collect_report_citation_tags(english_report)
    ml_tags = collect_report_citation_tags(malayalam_report)
    en_set = set(en_tags)
    ml_set = set(ml_tags)

    missing_tags = tuple(tag for tag in en_tags if tag not in ml_set)
    extra_tags = tuple(tag for tag in ml_tags if tag not in en_set)

    en_text = "\n".join(
        [
            english_report.title,
            english_report.narrative,
            english_report.executive_summary or "",
            english_report.technical_narrative or "",
            *english_report.recommendations,
            *(c.statement for c in english_report.claims),
        ]
    )
    ml_text = "\n".join(
        [
            malayalam_report.title,
            malayalam_report.narrative,
            malayalam_report.executive_summary or "",
            malayalam_report.technical_narrative or "",
            *malayalam_report.recommendations,
            *(c.statement for c in malayalam_report.claims),
        ]
    )

    en_tokens = extract_technical_identifiers(en_text) | set(expected_identifiers)
    ml_tokens = extract_technical_identifiers(ml_text)

    # Check both extracted technical tokens and explicit expected tokens (incident ID, severity)
    missing_ids = tuple(
        sorted(tok for tok in en_tokens if tok not in ml_tokens and tok not in ml_text)
    )
    # Prevent translation from inventing brand-new IP, CVE, or MITRE tokens
    en_extracted_only = extract_technical_identifiers(en_text)
    ml_extracted_only = extract_technical_identifiers(ml_text)
    extra_ids = tuple(sorted(ml_extracted_only - en_extracted_only))

    claim_mismatch = len(english_report.claims) != len(malayalam_report.claims)

    reasons: list[str] = []
    if malayalam_report.source_english_report_id != english_report.report_id:
        reasons.append(
            "Malayalam report source_english_report_id does not match English report_id."
        )
    if missing_tags:
        reasons.append(f"Missing citation tag(s) in Malayalam report: {', '.join(missing_tags)}.")
    if extra_tags:
        reasons.append(
            f"Translation introduced unauthorized citation tag(s): {', '.join(extra_tags)}."
        )
    if missing_ids:
        reasons.append(
            f"Missing preserved technical identifier(s) in Malayalam report: "
            f"{', '.join(missing_ids)}."
        )
    if extra_ids:
        reasons.append(
            f"Translation introduced new security identifier(s): {', '.join(extra_ids)}."
        )
    if claim_mismatch:
        reasons.append(
            f"Claim count mismatch between English ({len(english_report.claims)}) and "
            f"Malayalam ({len(malayalam_report.claims)})."
        )

    valid = not reasons
    return CitationParityResult(
        valid=valid,
        english_citation_tags=en_tags,
        malayalam_citation_tags=ml_tags,
        missing_citation_tags=missing_tags,
        extra_citation_tags=extra_tags,
        missing_identifiers=missing_ids,
        extra_identifiers=extra_ids,
        claim_count_mismatch=claim_mismatch,
        reasons=tuple(reasons),
    )
