"""Ground-truth isolation adapter preventing label leakage into detection inputs."""

import hashlib
import json

from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.domain.ocsf import (
    NetworkEndpoint,
    NetworkTrafficMetrics,
    OCSFMetadata,
    SecurityFindingEvent,
)
from resilinet_soc.evaluation.dataset_validator import _parse_finite_float, _parse_port
from resilinet_soc.evaluation.models import (
    BlindedEvaluationItem,
    DatasetSampleRecord,
    EvaluationMode,
)
from resilinet_soc.ingestion import (
    CicIds2017Adapter,
    OCSFNormalizer,
    RawEventInput,
    compute_raw_payload_snapshot,
)
from resilinet_soc.ingestion.ocsf_normalizer import build_deterministic_event_id

_PROTOCOL_MAP = {"6": "TCP", "17": "UDP", "1": "ICMP", "tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}
_SERVICE_BY_PORT = {21: "ftp", 22: "ssh", 53: "dns", 80: "http", 443: "https", 445: "smb"}


class GroundTruthAdapter:
    """Separates preserved ground-truth labels cleanly from model-facing OCSF inputs."""

    def __init__(self) -> None:
        self._cic_adapter = CicIds2017Adapter()
        self._normalizer = OCSFNormalizer()

    def build_evaluation_item(
        self,
        sample: DatasetSampleRecord,
        *,
        mode: EvaluationMode,
        source_id: str = "src-eval-cic-ids2017",
    ) -> BlindedEvaluationItem:
        """Build isolated BlindedEvaluationItem for either blinded or OCSF-replay modes."""
        if mode == "blinded_telemetry_only":
            event = self._build_blinded_event(sample, source_id=source_id)
        else:
            event = self._build_labelled_replay_event(sample, source_id=source_id)
        return BlindedEvaluationItem(
            sample_id=sample.sample_id,
            evaluation_mode=mode,
            event=event,
            ground_truth=sample.ground_truth,
        )

    @staticmethod
    def _build_blinded_event(
        sample: DatasetSampleRecord,
        *,
        source_id: str,
    ) -> SecurityFindingEvent:
        """Construct SecurityFindingEvent strictly from non-label telemetry fields."""
        # Double-scrub any accidental label keys regardless of case/whitespace
        scrubbed = {
            str(k).strip().lower(): v
            for k, v in sample.telemetry_payload.items()
            if str(k).strip().lower() != "label"
        }
        canonical_telemetry = json.dumps(
            scrubbed, sort_keys=True, separators=(",", ":"), default=str
        ).encode("utf-8")
        telemetry_sha256 = hashlib.sha256(canonical_telemetry).hexdigest()

        flow_id = str(scrubbed.get("flow id") or "").strip() or None
        source_ip = str(scrubbed.get("source ip") or "").strip()
        dest_ip = str(scrubbed.get("destination ip") or "").strip() or None
        src_port = _parse_port(scrubbed.get("source port"))
        dst_port = _parse_port(scrubbed.get("destination port"))
        raw_proto = str(scrubbed.get("protocol") or "6").strip().lower()
        protocol = _PROTOCOL_MAP.get(raw_proto, raw_proto.upper() or "TCP")

        raw_dur = _parse_finite_float(scrubbed.get("flow duration")) or 0.0
        duration_sec = max(0.0, raw_dur / 1_000_000.0)
        fwd_bytes = _parse_finite_float(scrubbed.get("total length of fwd packets")) or 0.0
        bwd_bytes = _parse_finite_float(scrubbed.get("total length of bwd packets")) or 0.0
        bytes_in = int(max(0.0, fwd_bytes))
        bytes_out = int(max(0.0, bwd_bytes))
        pkts_in = int(max(0.0, _parse_finite_float(scrubbed.get("total fwd packets")) or 0.0))
        pkts_out = int(max(0.0, _parse_finite_float(scrubbed.get("total backward packets")) or 0.0))

        extra: dict[str, object] = {}
        for metric_key in (
            "flow bytes/s",
            "flow packets/s",
            "syn flag count",
            "ack flag count",
        ):
            if metric_key in scrubbed and scrubbed[metric_key] not in (None, ""):
                extra[metric_key] = scrubbed[metric_key]

        occurred_at = sample.ground_truth.occurred_at
        event_id = build_deterministic_event_id(
            data_origin=DataOrigin.CIC_IDS2017,
            source_id=source_id,
            source_record_id=flow_id,
            payload_sha256=telemetry_sha256,
            occurred_at=occurred_at,
        )
        inferred_service = _SERVICE_BY_PORT.get(dst_port) if dst_port is not None else None

        return SecurityFindingEvent(
            event_id=event_id,
            correlation_id=f"corr-{telemetry_sha256[:16]}",
            data_origin=DataOrigin.CIC_IDS2017.value,
            # Strictly neutral telemetry descriptor: never embeds CIC Label or derived severity.
            alert_type="Network Flow Observation",
            severity=SeverityLevel.MEDIUM.value,
            occurred_at=occurred_at,
            ingested_at=occurred_at,
            source=NetworkEndpoint(ip=source_ip, port=src_port),
            destination=(NetworkEndpoint(ip=dest_ip, port=dst_port) if dest_ip else None),
            traffic=NetworkTrafficMetrics(
                protocol=protocol,
                service=inferred_service,
                duration_seconds=duration_sec,
                bytes_in=bytes_in,
                bytes_out=bytes_out,
                packets_in=pkts_in,
                packets_out=pkts_out,
            ),
            ocsf=OCSFMetadata(
                category_uid=4,
                category_name="Network Activity",
                class_uid=4001,
                class_name="Network Activity",
                product_name="RESILINET-SOC-BlindedTelemetryEval",
            ),
            sanitized_attributes=extra,
            raw_payload_sha256=telemetry_sha256,
        )

    def _build_labelled_replay_event(
        self,
        sample: DatasetSampleRecord,
        *,
        source_id: str,
    ) -> SecurityFindingEvent:
        """Run exact CicIds2017Adapter + OCSFNormalizer for pipeline compatibility replay."""
        raw_input = RawEventInput(
            source_id=f"{source_id}-replay",
            source_name="CIC-IDS2017 Labelled OCSF Replay",
            data_origin=DataOrigin.CIC_IDS2017,
            raw_payload=dict(sample.raw_payload),
            raw_format="csv_row",
            source_record_id=sample.ground_truth.source_record_id,
        )
        sha, _, _ = compute_raw_payload_snapshot(raw_input)
        parsed = self._cic_adapter.parse(raw_input)
        event = self._normalizer.normalize(
            raw_input=raw_input,
            parsed=parsed,
            payload_sha256=sha,
            adapter_name=self._cic_adapter.adapter_name,
        )
        return event.model_copy(update={"ingested_at": sample.ground_truth.occurred_at})
