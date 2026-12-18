"""Unit tests for ingestion adapters, sanitization, and OCSF normalization."""

from datetime import UTC, datetime

import pytest

from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.ingestion import (
    AdapterRegistry,
    CicIds2017Adapter,
    IncompleteEventError,
    MalformedPayloadError,
    OCSFNormalizer,
    RawEventInput,
    SimulatedEventAdapter,
    UnsupportedEventError,
    compute_raw_payload_snapshot,
    iter_cic_ids2017_csv_rows,
)


@pytest.mark.unit
def test_simulated_adapter_and_normalizer_sanitize_without_mutating_raw() -> None:
    raw_dict = {
        "event_id": "sim-1001",
        "alert_type": "SSH\x00 Brute Force\x07",
        "severity": "HIGH",
        "occurred_at": "2026-12-03T12:00:00Z",
        "source_ip": "192.168.1.50",
        "source_port": 54321,
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "protocol": "tcp",
        "service": "ssh",
        "bytes_in": 1200,
        "bytes_out": 340,
        "note": "raw\x00note",
    }
    raw_input = RawEventInput(
        source_id="src-sim-1",
        source_name="Simulated Attack Feed",
        data_origin=DataOrigin.SIMULATED,
        raw_payload=raw_dict,
    )
    sha, raw_snapshot, raw_text = compute_raw_payload_snapshot(raw_input)
    assert raw_text is None
    assert raw_snapshot is not None
    assert raw_snapshot["note"] == "raw\x00note"

    adapter = SimulatedEventAdapter()
    parsed = adapter.parse(raw_input)
    normalizer = OCSFNormalizer()
    ocsf_event = normalizer.normalize(
        raw_input=raw_input,
        parsed=parsed,
        payload_sha256=sha,
        adapter_name=adapter.adapter_name,
    )
    assert ocsf_event.event_id.startswith("evt-")
    assert ocsf_event.alert_type == "SSH Brute Force"
    assert ocsf_event.sanitized_attributes["note"] == "rawnote"
    assert ocsf_event.occurred_at == datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
    assert raw_dict["note"] == "raw\x00note"


@pytest.mark.unit
def test_deterministic_event_id_is_stable_across_replays() -> None:
    payload = {
        "alert_type": "Port Scan",
        "severity": "medium",
        "occurred_at": "2026-12-03T12:00:00Z",
        "source_ip": "172.16.0.4",
    }
    raw_a = RawEventInput(
        source_id="src-sim-1",
        source_name="Sim",
        data_origin=DataOrigin.SIMULATED,
        raw_payload=payload,
    )
    raw_b = RawEventInput(
        source_id="src-sim-1",
        source_name="Sim",
        data_origin=DataOrigin.SIMULATED,
        raw_payload=dict(payload),
    )
    adapter = SimulatedEventAdapter()
    normalizer = OCSFNormalizer()
    sha_a, _, _ = compute_raw_payload_snapshot(raw_a)
    sha_b, _, _ = compute_raw_payload_snapshot(raw_b)
    ev_a = normalizer.normalize(
        raw_input=raw_a,
        parsed=adapter.parse(raw_a),
        payload_sha256=sha_a,
        adapter_name=adapter.adapter_name,
    )
    ev_b = normalizer.normalize(
        raw_input=raw_b,
        parsed=adapter.parse(raw_b),
        payload_sha256=sha_b,
        adapter_name=adapter.adapter_name,
    )
    assert ev_a.event_id == ev_b.event_id


@pytest.mark.unit
def test_cic_ids2017_csv_adapter_maps_benign_and_ddos_rows() -> None:
    csv_sample = (
        "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, "
        "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, "
        "Total Length of Fwd Packets, Total Length of Bwd Packets, Label\n"
        "192.168.10.50-10.0.0.5-5555-80-6, 192.168.10.50, 5555, 10.0.0.5, 80, 6, "
        "07/07/2017 15:30:10, 2500000, 12, 8, 1800, 950, DDoS\n"
        "192.168.10.51-10.0.0.5-5556-443-6, 192.168.10.51, 5556, 10.0.0.5, 443, 6, "
        "07/07/2017 15:31:00, 100000, 4, 4, 240, 240, BENIGN\n"
    )
    rows = list(iter_cic_ids2017_csv_rows(csv_sample))
    assert len(rows) == 2

    adapter = CicIds2017Adapter()
    ddos_parsed = adapter.parse(rows[0])
    benign_parsed = adapter.parse(rows[1])

    assert ddos_parsed.severity == SeverityLevel.CRITICAL
    assert ddos_parsed.ocsf_class_uid == 2004
    assert ddos_parsed.duration_seconds == 2.5
    assert ddos_parsed.protocol == "TCP"

    assert benign_parsed.severity == SeverityLevel.INFO
    assert benign_parsed.ocsf_class_uid == 4001


@pytest.mark.unit
def test_adapters_explicitly_reject_malformed_incomplete_and_unsupported() -> None:
    sim_adapter = SimulatedEventAdapter()
    cic_adapter = CicIds2017Adapter()
    registry = AdapterRegistry()

    with pytest.raises(MalformedPayloadError):
        sim_adapter.parse(
            RawEventInput(
                source_id="s1",
                source_name="Sim",
                data_origin=DataOrigin.SIMULATED,
                raw_payload="{broken-json",
            )
        )

    with pytest.raises(IncompleteEventError):
        sim_adapter.parse(
            RawEventInput(
                source_id="s1",
                source_name="Sim",
                data_origin=DataOrigin.SIMULATED,
                raw_payload={"alert_type": "Recon"},
            )
        )

    with pytest.raises(UnsupportedEventError):
        cic_adapter.parse(
            RawEventInput(
                source_id="s2",
                source_name="CIC",
                data_origin=DataOrigin.CIC_IDS2017,
                raw_payload={
                    "Source IP": "1.2.3.4",
                    "Timestamp": "07/07/2017 15:30:10",
                    "Label": "UnknownCustomAttack",
                },
            )
        )

    with pytest.raises(UnsupportedEventError):
        registry.resolve("splunk_hec")
