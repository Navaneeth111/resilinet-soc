"""CIC-IDS2017 schema validator, duplicate detector, and explicit label normalization."""

import hashlib
import ipaddress
import json
import math
from datetime import UTC, datetime
from typing import Any

from resilinet_soc.domain.enums import SeverityLevel
from resilinet_soc.evaluation.models import (
    DatasetSampleRecord,
    DatasetValidationReport,
    ExcludedRowRecord,
    SampleGroundTruth,
)

# Explicit, auditable label normalization preserving exact source labels in SampleGroundTruth.
LABEL_NORMALIZATION_RULES: dict[str, tuple[str, SeverityLevel]] = {
    "benign": ("Benign", SeverityLevel.INFO),
    "portscan": ("PortScan", SeverityLevel.MEDIUM),
    "ftp-patator": ("BruteForce", SeverityLevel.MEDIUM),
    "ssh-patator": ("BruteForce", SeverityLevel.MEDIUM),
    "dos slowloris": ("DoS", SeverityLevel.HIGH),
    "dos slowhttptest": ("DoS", SeverityLevel.HIGH),
    "dos hulk": ("DoS", SeverityLevel.HIGH),
    "dos goldeneye": ("DoS", SeverityLevel.HIGH),
    "ddos": ("DDoS", SeverityLevel.CRITICAL),
    "bot": ("Bot", SeverityLevel.HIGH),
    "infiltration": ("Infiltration", SeverityLevel.HIGH),
    "heartbleed": ("Heartbleed", SeverityLevel.CRITICAL),
    "web attack - brute force": ("WebAttack", SeverityLevel.MEDIUM),
    "web attack - xss": ("WebAttack", SeverityLevel.MEDIUM),
    "web attack - sql injection": ("WebAttack", SeverityLevel.HIGH),
}

# Known encoding variants observed in public CIC-IDS2017 CSV exports (mojibake dashes)
_LABEL_ALIAS_MAP: dict[str, str] = {
    "web attack \ufffd brute force": "web attack - brute force",
    "web attack \u2013 brute force": "web attack - brute force",
    "web attack \ufffd xss": "web attack - xss",
    "web attack \u2013 xss": "web attack - xss",
    "web attack \ufffd sql injection": "web attack - sql injection",
    "web attack \u2013 sql injection": "web attack - sql injection",
}

_PROTOCOL_MAP: dict[str, str] = {
    "6": "TCP",
    "17": "UDP",
    "1": "ICMP",
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
}

_NON_LABEL_METRIC_KEYS: tuple[str, ...] = (
    "flow duration",
    "total fwd packets",
    "total backward packets",
    "total length of fwd packets",
    "total length of bwd packets",
    "flow bytes/s",
    "flow packets/s",
    "syn flag count",
    "ack flag count",
)


def normalize_cic_label(raw_label: str) -> tuple[str, bool, SeverityLevel] | None:
    """Normalize CIC-IDS2017 label while preserving exact original string elsewhere."""
    cleaned = " ".join(raw_label.strip().lower().split())
    canonical = _LABEL_ALIAS_MAP.get(cleaned, cleaned)
    mapped = LABEL_NORMALIZATION_RULES.get(canonical)
    if mapped is None:
        return None
    norm_class, ref_severity = mapped
    return norm_class, (norm_class != "Benign"), ref_severity


def _parse_cic_timestamp(raw_val: Any) -> datetime | None:
    if isinstance(raw_val, datetime):
        return raw_val.replace(tzinfo=UTC) if raw_val.tzinfo is None else raw_val.astimezone(UTC)
    if raw_val is None:
        return None
    text = str(raw_val).strip()
    if not text:
        return None
    iso_candidate = f"{text[:-1]}+00:00" if text.endswith("Z") else text
    for fmt in (None, "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = (
                datetime.fromisoformat(iso_candidate)
                if fmt is None
                else datetime.strptime(text, fmt)
            )
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            continue
    return None


def _parse_finite_float(raw_val: Any) -> float | None:
    if raw_val is None or str(raw_val).strip() == "":
        return 0.0
    text = str(raw_val).strip()
    if text.lower() in {"nan", "inf", "+inf", "-inf", "infinity", "-infinity"}:
        return None
    try:
        num = float(text)
    except ValueError:
        return None
    if not math.isfinite(num):
        return None
    return num


def _parse_port(raw_val: Any) -> int | None:
    if raw_val is None or str(raw_val).strip() == "":
        return None
    num = _parse_finite_float(raw_val)
    if num is None or num < 0 or num > 65535 or int(num) != num:
        return None
    return int(num)


def _telemetry_only_dict(raw_row: dict[str, Any]) -> dict[str, Any]:
    """Copy normalized flow columns strictly omitting all label keys."""
    out: dict[str, Any] = {}
    for key, value in raw_row.items():
        if str(key).strip().lower() == "label":
            continue
        out[str(key).strip()] = value
    return out


class DatasetValidator:
    """Validates CIC-IDS2017 CSV rows and preserves explicit exclusion diagnostics."""

    def validate_rows(
        self,
        rows: list[tuple[int, str, dict[str, Any]]],
        *,
        dataset_name: str,
        dataset_version: str,
        dataset_kind: str,
        source_file_sha256s: dict[str, str],
        extra_limitations: list[str] | None = None,
    ) -> tuple[list[DatasetSampleRecord], DatasetValidationReport]:
        """Validate `(row_index, capture_file, raw_dict)` tuples cleanly without mutation."""
        valid_samples: list[DatasetSampleRecord] = []
        excluded: list[ExcludedRowRecord] = []
        seen_signatures: set[str] = set()
        seen_flow_ids: set[str] = set()
        class_dist: dict[str, int] = {}
        exclusion_counts: dict[str, int] = {}
        capture_files: set[str] = set()

        def _exclude(
            *,
            row_idx: int,
            cap_file: str,
            raw_rec_id: str | None,
            code: str,
            detail: str,
            raw_lbl: str | None,
        ) -> None:
            exclusion_counts[code] = exclusion_counts.get(code, 0) + 1
            excluded.append(
                ExcludedRowRecord(
                    row_index=row_idx,
                    capture_file=cap_file,
                    raw_source_record_id=raw_rec_id,
                    reason_code=code,
                    reason_detail=detail,
                    raw_label_if_present=raw_lbl,
                )
            )

        for row_idx, cap_file, raw_row in rows:
            capture_files.add(cap_file)
            norm = {str(k).strip().lower(): v for k, v in raw_row.items()}
            raw_flow_id = str(norm.get("flow id") or "").strip() or None
            raw_label = str(norm.get("label") or "").strip()
            src_ip_raw = str(norm.get("source ip") or "").strip()
            dst_ip_raw = str(norm.get("destination ip") or "").strip()
            raw_ts = norm.get("timestamp")

            if not raw_label:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="MISSING_LABEL",
                    detail="Required 'Label' column is missing or empty.",
                    raw_lbl=None,
                )
                continue

            norm_label_info = normalize_cic_label(raw_label)
            if norm_label_info is None:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="UNSUPPORTED_LABEL",
                    detail=f"Unrecognized CIC-IDS2017 label '{raw_label}'.",
                    raw_lbl=raw_label,
                )
                continue

            if not src_ip_raw:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="MISSING_SOURCE_IP",
                    detail="Required 'Source IP' column is missing or empty.",
                    raw_lbl=raw_label,
                )
                continue

            try:
                ipaddress.ip_address(src_ip_raw)
                if dst_ip_raw:
                    ipaddress.ip_address(dst_ip_raw)
            except ValueError as exc:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="INVALID_IP_ADDRESS",
                    detail=f"Malformed IP address: {exc}",
                    raw_lbl=raw_label,
                )
                continue

            occurred_at = _parse_cic_timestamp(raw_ts)
            if occurred_at is None:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="INVALID_OR_MISSING_TIMESTAMP",
                    detail=f"Missing or unparseable Timestamp '{raw_ts}'.",
                    raw_lbl=raw_label,
                )
                continue

            src_port_raw = norm.get("source port")
            dst_port_raw = norm.get("destination port")
            src_port = _parse_port(src_port_raw) if src_port_raw not in (None, "") else 0
            dst_port = _parse_port(dst_port_raw) if dst_port_raw not in (None, "") else 0
            if (src_port_raw not in (None, "") and src_port is None) or (
                dst_port_raw not in (None, "") and dst_port is None
            ):
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="INVALID_PORT",
                    detail="Source/Destination Port out of range or non-numeric.",
                    raw_lbl=raw_label,
                )
                continue

            # Validate numeric telemetry columns for NaN/Inf/negative values
            bad_numeric: str | None = None
            for metric_col in _NON_LABEL_METRIC_KEYS:
                if metric_col not in norm or norm[metric_col] in (None, ""):
                    continue
                parsed_num = _parse_finite_float(norm[metric_col])
                if parsed_num is None or parsed_num < 0.0:
                    bad_numeric = f"{metric_col}={norm[metric_col]}"
                    break
            if bad_numeric is not None:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="INVALID_NUMERIC_METRIC",
                    detail=f"Non-finite or negative metric '{bad_numeric}'.",
                    raw_lbl=raw_label,
                )
                continue

            telemetry_only = _telemetry_only_dict(raw_row)
            telemetry_sig_str = json.dumps(
                telemetry_only, sort_keys=True, separators=(",", ":"), default=str
            )
            telemetry_hash = hashlib.sha256(telemetry_sig_str.encode("utf-8")).hexdigest()
            full_row_hash = hashlib.sha256(
                json.dumps(raw_row, sort_keys=True, separators=(",", ":"), default=str).encode(
                    "utf-8"
                )
            ).hexdigest()

            if raw_flow_id and raw_flow_id in seen_flow_ids:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="DUPLICATE_ROW",
                    detail=f"Duplicate Flow ID '{raw_flow_id}'.",
                    raw_lbl=raw_label,
                )
                continue
            if telemetry_hash in seen_signatures:
                _exclude(
                    row_idx=row_idx,
                    cap_file=cap_file,
                    raw_rec_id=raw_flow_id,
                    code="DUPLICATE_ROW",
                    detail="Duplicate flow record payload detected.",
                    raw_lbl=raw_label,
                )
                continue

            if raw_flow_id:
                seen_flow_ids.add(raw_flow_id)
            seen_signatures.add(telemetry_hash)

            norm_class, is_attack, ref_severity = norm_label_info
            class_dist[raw_label] = class_dist.get(raw_label, 0) + 1

            proto_raw = str(norm.get("protocol") or "6").strip().lower()
            proto = _PROTOCOL_MAP.get(proto_raw, proto_raw.upper() or "TCP")
            # Group related concurrent flows sharing capture file, 5-minute window, and endpoint
            minute_bucket = occurred_at.strftime("%Y-%m-%dT%H") + f":{occurred_at.minute // 5:02d}"
            flow_group_key = (
                f"{cap_file}|{src_ip_raw}->{dst_ip_raw}:{dst_port}/{proto}|{minute_bucket}"
            )
            sample_id = f"cic-{telemetry_hash[:16]}"
            source_rec_id = raw_flow_id or sample_id

            gt = SampleGroundTruth(
                sample_id=sample_id,
                source_record_id=source_rec_id,
                raw_label=raw_label,
                normalized_attack_class=norm_class,
                binary_is_attack=is_attack,
                expected_severity_reference=ref_severity,
                capture_file=cap_file,
                occurred_at=occurred_at,
                flow_group_key=flow_group_key,
                source_row_hash=full_row_hash,
            )
            valid_samples.append(
                DatasetSampleRecord(
                    sample_id=sample_id,
                    telemetry_payload=telemetry_only,
                    raw_payload=dict(raw_row),
                    ground_truth=gt,
                )
            )

        benign_cnt = sum(1 for s in valid_samples if not s.ground_truth.binary_is_attack)
        attack_cnt = len(valid_samples) - benign_cnt

        norm_rule_docs = {
            k: f"normalized_class={v[0]}, reference_severity={v[1].value}"
            for k, v in LABEL_NORMALIZATION_RULES.items()
        }
        report = DatasetValidationReport(
            dataset_name=dataset_name,
            dataset_version=dataset_version,
            dataset_kind=(
                "real_cic_ids2017"
                if dataset_kind == "real_cic_ids2017"
                else "synthetic_cic_ids2017_schema_validation"
            ),
            source_file_sha256s=source_file_sha256s,
            total_rows_seen=len(rows),
            valid_rows_count=len(valid_samples),
            excluded_rows_count=len(excluded),
            benign_count=benign_cnt,
            attack_count=attack_cnt,
            class_distribution=dict(sorted(class_dist.items())),
            capture_files_seen=sorted(capture_files),
            exclusion_reason_counts=dict(sorted(exclusion_counts.items())),
            excluded_samples=excluded,
            label_normalization_rules=norm_rule_docs,
            limitations=list(extra_limitations or []),
        )
        return valid_samples, report
