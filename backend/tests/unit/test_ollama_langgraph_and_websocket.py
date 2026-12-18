"""Unit tests for OllamaClient, FakeLlmClient, native LangGraph adapter, Parity, and WebSocket."""

import builtins
import json
import sys
import types
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from resilinet_soc.agents import (
    AgentWorkflowState,
    build_native_langgraph,
    route_after_enrichment,
    route_after_triage,
)
from resilinet_soc.core.config import AgentSettings, DatabaseSettings, OllamaSettings, Settings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.domain.enums import (
    AgentRole,
    DataOrigin,
    LangGraphRouteDecision,
    ReportAudience,
    ReportLanguage,
    SeverityLevel,
    WebSocketChannel,
    WebSocketEventType,
)
from resilinet_soc.domain.evidence import CitationValidationResult, Claim
from resilinet_soc.domain.incident import (
    IncidentReport,
    TriageHypothesis,
    TriageResult,
)
from resilinet_soc.domain.ocsf import NetworkEndpoint, NetworkTrafficMetrics, SecurityFindingEvent
from resilinet_soc.events import InMemoryEventBus, sanitize_websocket_payload
from resilinet_soc.llm import (
    DeterministicFakeLlmClient,
    InvestigationAdvisoryLlmOutput,
    LlmProviderError,
    OllamaClient,
    TriageLlmOutput,
)
from resilinet_soc.main import create_app
from resilinet_soc.reporting import verify_bilingual_parity


def _sample_event(
    *, severity: SeverityLevel = SeverityLevel.HIGH, alert: str = "SSH Brute Force"
) -> SecurityFindingEvent:
    return SecurityFindingEvent(
        event_id="evt-unit-5b-1",
        correlation_id="corr-unit-5b-1",
        data_origin=DataOrigin.SIMULATED,
        alert_type=alert,
        severity=severity,
        occurred_at=datetime(2026, 12, 3, 18, 0, tzinfo=UTC),
        source=NetworkEndpoint(ip="203.0.113.10", port=50123),
        destination=NetworkEndpoint(ip="10.0.1.5", port=22, asset_id="srv-ssh-01"),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh", duration_seconds=5.0),
        raw_payload_sha256="a" * 64,
    )


@pytest.mark.unit
async def test_ollama_client_timeouts_unavailable_malformed_and_retries() -> None:
    # 1. Disabled config rejected before HTTP call
    disabled_client = OllamaClient(OllamaSettings(enabled=False))
    with pytest.raises(LlmProviderError, match="OLLAMA_ENABLED=False"):
        await disabled_client.generate_structured(
            role=AgentRole.DETECTION_TRIAGE,
            prompt="test",
            system_prompt="sys",
            response_model=TriageLlmOutput,
        )

    # 2. HTTP 404 -> model unavailable
    def _not_found_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": "model not found"})

    not_found_client = OllamaClient(
        OllamaSettings(enabled=True, triage_model="missing:model"),
        transport=httpx.MockTransport(_not_found_handler),
    )
    with pytest.raises(LlmProviderError, match="unavailable") as exc_nf:
        await not_found_client.generate_structured(
            role=AgentRole.DETECTION_TRIAGE,
            prompt="test",
            system_prompt="sys",
            response_model=TriageLlmOutput,
        )
    assert exc_nf.value.error_kind == "model_unavailable"

    # 3. Malformed JSON + Schema error -> retries once then succeeds with markdown JSON fence
    valid_triage = {
        "severity": "high",
        "hypotheses": [
            {
                "statement": "SSH brute force detected [network_flow:evt-1].",
                "confidence": 0.9,
                "support_score": 0.9,
                "evidence_refs": ["network_flow:evt-1"],
            }
        ],
        "recommended_actions": ["Review SSH logs."],
        "evidence_refs": ["network_flow:evt-1"],
        "confidence": 0.9,
        "requires_correlation": True,
        "summary": "Suspicious SSH attempt.",
    }
    responses = [
        "{not valid json",
        json.dumps({"severity": "high", "hypotheses": []}),  # violates min_length=1 schema
        f"```json\n{json.dumps(valid_triage)}\n```",
    ]
    call_count = 0

    def _retry_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        idx = call_count
        call_count += 1
        return httpx.Response(200, json={"message": {"content": responses[idx]}})

    retry_client = OllamaClient(
        OllamaSettings(enabled=True),
        max_retries=2,
        transport=httpx.MockTransport(_retry_handler),
    )
    ok_res = await retry_client.generate_structured(
        role=AgentRole.DETECTION_TRIAGE,
        prompt="triage",
        system_prompt="sys",
        response_model=TriageLlmOutput,
    )
    assert ok_res.attempts == 3
    assert ok_res.parsed.severity == SeverityLevel.HIGH

    # 4. Timeout exhaustion fails cleanly at retry limit
    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out", request=request)

    timeout_client = OllamaClient(
        OllamaSettings(enabled=True),
        max_retries=1,
        transport=httpx.MockTransport(_timeout_handler),
    )
    with pytest.raises(LlmProviderError, match="timed out") as exc_to:
        await timeout_client.generate_structured(
            role=AgentRole.DETECTION_TRIAGE,
            prompt="triage",
            system_prompt="sys",
            response_model=TriageLlmOutput,
        )
    assert exc_to.value.attempts == 2
    assert exc_to.value.error_kind == "timeout"


@pytest.mark.unit
async def test_fake_llm_fault_injection_and_routing_predicates() -> None:
    fake = DeterministicFakeLlmClient(max_retries=1)
    fake.queue_timeouts(1)
    fake.queue_raw_response('{"unexpected_extra": true}')  # triggers schema ValidationError

    # Both timeout and schema error exceed max_retries=1 (2 total attempts)
    with pytest.raises(LlmProviderError) as exc_info:
        await fake.generate_structured(
            role=AgentRole.DETECTION_TRIAGE,
            prompt="test",
            system_prompt="sys",
            response_model=TriageLlmOutput,
        )
    assert exc_info.value.attempts == 2

    # Benign routing vs Suspicious routing vs Graph skip
    benign_state = AgentWorkflowState(
        workflow_run_id="run-1",
        correlation_id="corr-1",
        incident_id="inc-1",
        event=_sample_event(severity=SeverityLevel.INFO, alert="BENIGN"),
        triage_result=TriageResult(
            event_id="evt-unit-5b-1",
            severity=SeverityLevel.INFO,
            hypotheses=[
                TriageHypothesis(
                    hypothesis_id="h-1",
                    statement="Benign ping",
                    confidence=0.2,
                    support_score=0.2,
                    accepted=False,
                )
            ],
            confidence=0.2,
            model_name="fake/mistral:7b",
        ),
    )
    assert route_after_triage(benign_state, AgentSettings()) == LangGraphRouteDecision.CLOSE_BENIGN

    suspicious_state = benign_state.model_copy(
        update={
            "triage_result": TriageResult(
                event_id="evt-unit-5b-1",
                severity=SeverityLevel.HIGH,
                hypotheses=[
                    TriageHypothesis(
                        hypothesis_id="h-2",
                        statement="SSH Brute Force",
                        confidence=0.9,
                        support_score=0.9,
                        evidence_refs=["ev-1"],
                        accepted=True,
                    )
                ],
                confidence=0.9,
                model_name="fake/mistral:7b",
            ),
            "requires_graph_investigation": True,
        }
    )
    assert route_after_triage(suspicious_state) == LangGraphRouteDecision.CORRELATE
    assert route_after_enrichment(suspicious_state) == LangGraphRouteDecision.INVESTIGATE_GRAPH
    skip_graph = suspicious_state.model_copy(update={"force_skip_graph_investigation": True})
    assert route_after_enrichment(skip_graph) == LangGraphRouteDecision.ASSESS_RISK


@pytest.mark.unit
def test_native_langgraph_compiler_missing_and_mocked_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop(state: dict[str, Any]) -> dict[str, Any]:
        return state

    real_import = builtins.__import__

    def _block_lg(name: str, *args: object, **kwargs: object) -> object:
        if name.startswith("langgraph"):
            raise ImportError("No module named 'langgraph'")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", _block_lg)
    with pytest.raises(ExternalDependencyError, match="langgraph is not installed"):
        build_native_langgraph(
            detection_triage=_noop,
            benign_summary=_noop,
            correlation=_noop,
            threat_intelligence=_noop,
            investigation=_noop,
            risk_assessment=_noop,
            reporting=_noop,
            triage_router=lambda _s: "close_benign",
            enrichment_router=lambda _s: "assess_risk",
        )

    # Restore import and verify LangGraph StateGraph wiring against mock langgraph.graph module
    monkeypatch.setattr(builtins, "__import__", real_import)
    recorded: dict[str, Any] = {"nodes": [], "edges": [], "cond_edges": [], "entry": None}

    class _FakeStateGraph:
        def __init__(self, state_schema: Any) -> None:
            recorded["schema"] = state_schema

        def add_node(self, name: str, fn: Any) -> None:
            recorded["nodes"].append(name)

        def set_entry_point(self, name: str) -> None:
            recorded["entry"] = name

        def add_edge(self, src: str, dst: str) -> None:
            recorded["edges"].append((src, dst))

        def add_conditional_edges(self, src: str, router: Any, mapping: dict[str, str]) -> None:
            recorded["cond_edges"].append((src, mapping))

        def compile(self) -> Any:
            return SimpleNamespace(compiled=True, recorded=recorded)

    fake_lg = types.ModuleType("langgraph")
    fake_lg_graph = types.ModuleType("langgraph.graph")
    fake_lg_graph.StateGraph = _FakeStateGraph  # type: ignore[attr-defined]
    fake_lg_graph.END = "__END__"  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "langgraph", fake_lg)
    monkeypatch.setitem(sys.modules, "langgraph.graph", fake_lg_graph)

    compiled = build_native_langgraph(
        detection_triage=_noop,
        benign_summary=_noop,
        correlation=_noop,
        threat_intelligence=_noop,
        investigation=_noop,
        risk_assessment=_noop,
        reporting=_noop,
        triage_router=lambda _s: "correlate",
        enrichment_router=lambda _s: "investigate_graph",
    )
    assert compiled.compiled is True
    assert recorded["entry"] == "detection_triage"
    assert set(recorded["nodes"]) == {
        "detection_triage",
        "benign_summary",
        "correlation",
        "threat_intelligence",
        "investigation",
        "risk_assessment",
        "reporting",
    }
    assert len(recorded["cond_edges"]) == 2


@pytest.mark.unit
def test_bilingual_parity_rejects_dropped_or_invented_citations_and_identifiers() -> None:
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
        report_id="rep-en-1",
        incident_id="inc-par-1",
        language=ReportLanguage.EN,
        audience=ReportAudience.TECHNICAL,
        title="SSH Brute Force",
        narrative=(
            "Incident inc-par-1 severity high from 203.0.113.10 to 10.0.1.5 "
            "matching T1110 and CVE-2024-6387 [network_flow:evt-1] [mitre:T1110]."
        ),
        word_count=16,
        claims=[
            Claim(
                claim_id="clm-1",
                statement="Attack from 203.0.113.10 [network_flow:evt-1].",
                citations=[],
                status="unsupported",
            )
        ],
        validation=val,
    )
    ml_good = IncidentReport(
        report_id="rep-ml-good",
        incident_id="inc-par-1",
        language=ReportLanguage.ML,
        audience=ReportAudience.TECHNICAL,
        title="SSH Brute Force (ML)",
        narrative=(
            "സംഭവം inc-par-1 high: 203.0.113.10 -> 10.0.1.5 T1110 "
            "CVE-2024-6387 [network_flow:evt-1] [mitre:T1110]."
        ),
        word_count=12,
        claims=[
            Claim(
                claim_id="clm-ml-1",
                statement="203.0.113.10 ആക്രമണം [network_flow:evt-1].",
                citations=[],
                status="unsupported",
            )
        ],
        validation=val,
        source_english_report_id="rep-en-1",
    )
    assert verify_bilingual_parity(
        en, ml_good, expected_identifiers=("inc-par-1", "high")
    ).valid is True

    # Missing citation + invented new CVE fails parity
    ml_bad = ml_good.model_copy(
        update={
            "narrative": (
                "സംഭവം inc-par-1 high: 203.0.113.10 -> 10.0.1.5 T1110 "
                "CVE-2099-9999 [network_flow:evt-1]."
            )
        }
    )
    res_bad = verify_bilingual_parity(en, ml_bad, expected_identifiers=("inc-par-1", "high"))
    assert res_bad.valid is False
    assert "mitre:T1110" in res_bad.missing_citation_tags
    assert "CVE-2099-9999" in res_bad.extra_identifiers

    # Strict schema validation forbids unknown fields and advisory_only=False
    from pydantic import ValidationError as PydanticValidationError

    with pytest.raises(PydanticValidationError):
        InvestigationAdvisoryLlmOutput(
            suggested_action_type="isolate_host_sim",  # type: ignore[arg-type]
            target_asset_id="srv-1",
            rationale="Attempt bypass",
            advisory_only=False,  # type: ignore[arg-type]
        )


@pytest.mark.unit
def test_websocket_payload_sanitization_and_streaming(tmp_path: Any) -> None:
    sanitized = sanitize_websocket_payload(
        {
            "incident_id": "inc-ws-1",
            "api_key": "super-secret-value",
            "raw_payload": {"payload": "secret traffic bytes"},
            "nested": {"authorization": "Bearer abc"},
        }
    )
    assert sanitized["api_key"] == "***REDACTED***"
    assert sanitized["raw_payload"] == "[STRIPPED]"
    assert sanitized["nested"]["authorization"] == "***REDACTED***"

    db_path = tmp_path / "ws_test.db"
    import asyncio

    from starlette.websockets import WebSocketDisconnect

    from resilinet_soc.auth import DatabaseSessionAuthProvider
    from resilinet_soc.core.config import AppSettings, AuthSettings
    from resilinet_soc.infrastructure.database import Base, create_db_engine, create_session_factory

    settings = Settings(
        app=AppSettings(cors_origins=["http://localhost:5173"]),
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_path.as_posix()}"),
        auth=AuthSettings(
            enabled=True,
            session_secret="unit-test-ws-session-secret-0123456789abcdef",
        ),
    )

    async def _seed_user() -> None:
        engine = create_db_engine(settings)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = create_session_factory(engine)
            await DatabaseSessionAuthProvider(settings).service.create_user(
                factory,
                username="ws-unit-auditor",
                password="UnitWsPassword!2026",
                access_scope="restricted_audit",
            )
        finally:
            await engine.dispose()

    asyncio.run(_seed_user())
    app = create_app(settings)
    bus: InMemoryEventBus = app.state.event_bus

    with TestClient(app) as client:
        # Anonymous connection rejected fail-closed
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                f"/ws/v1/events?channels={WebSocketChannel.INCIDENT_UPDATES.value}&replay_limit=10"
            ),
        ):
            pass

        login_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "ws-unit-auditor", "password": "UnitWsPassword!2026"},
        )
        assert login_resp.status_code == 200

        # Publish event into bus history before authenticated client connects with channel filter
        assert client.portal is not None
        client.portal.call(
            lambda: bus.publish_event_received(
                event_id="evt-ws-1",
                alert_type="SSH Brute Force",
                severity="high",
                data_origin="simulated",
                correlation_id="corr-ws-1",
            )
        )
        client.portal.call(
            lambda: bus.publish_report_validation_failed(
                incident_id="inc-ws-1",
                attempt=1,
                unsupported_claims=1,
                hallucination_rate=0.5,
                reason="Test unsupported claim",
                correlation_id="corr-ws-1",
            )
        )

        with client.websocket_connect(
            f"/ws/v1/events?channels={WebSocketChannel.INCIDENT_UPDATES.value}&replay_limit=10"
        ) as ws:
            msg = ws.receive_json()
            assert msg["channel"] == WebSocketChannel.INCIDENT_UPDATES.value
            assert msg["event_type"] == WebSocketEventType.REPORT_VALIDATION_FAILED.value
            assert msg["incident_id"] == "inc-ws-1"


@pytest.mark.unit
async def test_investigation_agent_propagates_canonical_asset_ids_and_excludes_non_assets() -> None:
    from ipaddress import ip_address

    from resilinet_soc.agents import (
        AgentExecutionContext,
        InvestigationAgent,
    )
    from resilinet_soc.agents.state import sync_incident_from_state
    from resilinet_soc.audit import SqlAlchemyAuditRepository
    from resilinet_soc.domain.incident import Incident
    from resilinet_soc.evidence import SqlAlchemyEvidenceMapRepository
    from resilinet_soc.graph import (
        AssetNode,
        DeviceNode,
        GraphEdge,
        GraphRelationshipType,
        InMemoryNetworkGraphRepository,
        IPAddressNode,
        ServiceNode,
    )
    from resilinet_soc.infrastructure.database import (
        Base,
        EventSourceORM,
        RawEventPayloadORM,
        SecurityEventORM,
        create_db_engine,
        create_session_factory,
        transaction_scope,
    )

    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    settings = Settings(database=DatabaseSettings(url="sqlite+aiosqlite:///:memory:"))
    engine = create_db_engine(settings)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = create_session_factory(engine)
        evidence_repo = SqlAlchemyEvidenceMapRepository()
        audit_repo = SqlAlchemyAuditRepository()
        fake_llm = DeterministicFakeLlmClient(settings.ollama)

        graph_repo = InMemoryNetworkGraphRepository()
        for node in (
            AssetNode(
                node_id="asset-bastion",
                hostname="bastion.dmz",
                importance=0.80,
                is_critical_asset=False,
                source_evidence_ids=("ev-cmdb-1",),
                provenance="cmdb",
                observed_at=now,
            ),
            AssetNode(
                node_id="asset-core-db",
                hostname="core-db.internal",
                importance=0.95,
                is_critical_asset=True,
                source_evidence_ids=("ev-cmdb-2",),
                provenance="cmdb",
                observed_at=now,
            ),
            ServiceNode(
                node_id="svc-pg",
                service_name="postgres",
                port=5432,
                criticality=0.95,
                source_evidence_ids=("ev-cmdb-3",),
                provenance="cmdb",
                observed_at=now,
            ),
            DeviceNode(
                node_id="dev-edge-fw",
                device_type="firewall",
                source_evidence_ids=("ev-cmdb-4",),
                provenance="cmdb",
                observed_at=now,
            ),
            IPAddressNode(
                node_id="ip-10-0-1-50",
                ip=ip_address("10.0.1.50"),
                source_evidence_ids=("ev-ipam-1",),
                provenance="ipam",
                observed_at=now,
            ),
        ):
            await graph_repo.upsert_node(node)

        for src_id, dst_id, rel in (
            ("asset-bastion", "asset-core-db", GraphRelationshipType.DEPENDS_ON),
            ("asset-core-db", "svc-pg", GraphRelationshipType.RUNS_SERVICE),
            ("asset-bastion", "dev-edge-fw", GraphRelationshipType.CONNECTED_TO),
            ("asset-bastion", "ip-10-0-1-50", GraphRelationshipType.HAS_IP),
        ):
            await graph_repo.upsert_edge(
                GraphEdge(
                    source_node_id=src_id,
                    target_node_id=dst_id,
                    relationship_type=rel,
                    source_evidence_ids=("ev-edge-1",),
                    provenance="cmdb",
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )

        event = SecurityFindingEvent(
            event_id="evt-inv-unit-1",
            correlation_id="corr-inv-unit-1",
            data_origin=DataOrigin.SIMULATED.value,
            alert_type="SSH Brute Force",
            severity="high",
            occurred_at=now,
            source=NetworkEndpoint(ip=ip_address("198.51.100.88"), port=51120),
            destination=NetworkEndpoint(
                ip=ip_address("10.0.1.50"),
                port=22,
                hostname="bastion.dmz",
            ),
            traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh"),
            raw_payload_sha256="a" * 64,
        )

        async with transaction_scope(session_factory) as session:
            session.add(
                EventSourceORM(
                    id="src-inv-unit-1",
                    name="Unit Investigation Feed",
                    origin_type=DataOrigin.SIMULATED.value,
                    adapter_name="simulated",
                )
            )
            await session.flush()
            session.add(
                RawEventPayloadORM(
                    id="raw-inv-unit-1",
                    source_id="src-inv-unit-1",
                    payload_sha256="a" * 64,
                    raw_format="json",
                    raw_payload={"event_id": event.event_id},
                )
            )
            await session.flush()
            session.add(
                SecurityEventORM(
                    event_id=event.event_id,
                    source_id="src-inv-unit-1",
                    raw_payload_id="raw-inv-unit-1",
                    correlation_id=event.correlation_id,
                    data_origin=DataOrigin.SIMULATED.value,
                    alert_type=event.alert_type,
                    severity=event.severity,
                    occurred_at=now,
                    ingested_at=now,
                    source_ip="198.51.100.88",
                    source_port=51120,
                    dest_ip="10.0.1.50",
                    dest_port=22,
                    protocol="TCP",
                    raw_payload_sha256="a" * 64,
                    ocsf_version="1.3.0",
                    ocsf_class_uid=2004,
                    ocsf_payload=event.model_dump(mode="json"),
                )
            )
            await session.flush()

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )

            # 1. Discovers canonical AssetNode IDs and excludes ServiceNode/DeviceNode/IPAddressNode
            agent = InvestigationAgent(graph_repository=graph_repo)
            base_incident = Incident(
                incident_id="inc-inv-u1",
                title="SSH Brute Force",
                severity=SeverityLevel.HIGH,
                data_origin=DataOrigin.SIMULATED,
                event_ids=[event.event_id],
                affected_asset_ids=[],
            )
            state_empty = AgentWorkflowState(
                workflow_run_id="run-inv-u1",
                correlation_id="corr-inv-unit-1",
                incident_id="inc-inv-u1",
                event=event,
                incident=base_incident,
            )
            out_1 = await agent.run(state_empty, ctx)
            assert out_1.incident is not None
            assert out_1.incident.affected_asset_ids == ["asset-bastion", "asset-core-db"]

            # 2. Merges and preserves pre-existing affected_asset_ids in deterministic order
            state_existing = state_empty.model_copy(
                update={
                    "workflow_run_id": "run-inv-u2",
                    "incident": base_incident.model_copy(
                        update={"affected_asset_ids": ["asset-existing-01", "asset-bastion"]}
                    ),
                }
            )
            out_2 = await agent.run(state_existing, ctx)
            assert out_2.incident is not None
            assert out_2.incident.affected_asset_ids == [
                "asset-existing-01",
                "asset-bastion",
                "asset-core-db",
            ]

            # 3. Missing graph node preserves [] (no IP fallback) & keeps existing assets
            empty_agent = InvestigationAgent(graph_repository=InMemoryNetworkGraphRepository())
            out_missing = await empty_agent.run(state_empty, ctx)
            assert out_missing.incident is not None
            assert out_missing.incident.affected_asset_ids == []

            state_preserve = state_empty.model_copy(
                update={
                    "workflow_run_id": "run-inv-u3",
                    "incident": base_incident.model_copy(
                        update={"affected_asset_ids": ["asset-existing-01"]}
                    ),
                }
            )
            out_preserve = await empty_agent.run(state_preserve, ctx)
            assert out_preserve.incident is not None
            assert out_preserve.incident.affected_asset_ids == ["asset-existing-01"]

            synced = sync_incident_from_state(out_preserve)
            assert synced.affected_asset_ids == ["asset-existing-01"]
    finally:
        await engine.dispose()
