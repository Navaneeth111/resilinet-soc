"""Unit tests for cross-incident correlation boundaries and evidence isolation."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

import pytest

from resilinet_soc.agents import (
    AgentExecutionContext,
    AgentWorkflowState,
    CorrelationAgent,
)
from resilinet_soc.audit import SqlAlchemyAuditRepository
from resilinet_soc.core.config import (
    AgentSettings,
    DatabaseSettings,
    Settings,
)
from resilinet_soc.domain.enums import (
    DataOrigin,
    EvidenceSourceType,
    ReportAudience,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.ocsf import (
    NetworkEndpoint,
    NetworkTrafficMetrics,
    SecurityFindingEvent,
)
from resilinet_soc.evidence import (
    SqlAlchemyEvidenceMapRepository,
    build_network_event_evidence_item,
)
from resilinet_soc.infrastructure.database import (
    Base,
    EventSourceORM,
    IncidentEventLinkORM,
    IncidentORM,
    RawEventPayloadORM,
    SecurityEventORM,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.llm import DeterministicFakeLlmClient
from resilinet_soc.reporting import EvidenceBackedReportingService


async def _init_unit_db(
    *,
    correlation_window_minutes: int = 60,
    max_correlated_events: int = 25,
) -> tuple[Settings, Any, Any]:
    settings = Settings(
        database=DatabaseSettings(url="sqlite+aiosqlite:///:memory:"),
        agent=AgentSettings(
            _env_file=None,
            min_hypotheses=1,
            max_hypotheses=3,
            correlation_window_minutes=correlation_window_minutes,
            max_correlated_events=max_correlated_events,
        ),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return settings, engine, create_session_factory(engine)


def _make_event(
    *,
    event_id: str,
    correlation_id: str,
    occurred_at: datetime,
    source_ip: str = "198.51.100.88",
    dest_ip: str = "10.0.1.50",
    data_origin: DataOrigin = DataOrigin.SIMULATED,
    alert_type: str = "SSH Brute Force",
    severity: SeverityLevel = SeverityLevel.HIGH,
) -> SecurityFindingEvent:
    return SecurityFindingEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        data_origin=data_origin.value,
        alert_type=alert_type,
        severity=severity.value,
        occurred_at=occurred_at,
        source=NetworkEndpoint(ip=ip_address(source_ip), port=51200),
        destination=NetworkEndpoint(ip=ip_address(dest_ip), port=22, hostname="bastion.dmz"),
        traffic=NetworkTrafficMetrics(protocol="TCP", service="ssh"),
        raw_payload_sha256="a" * 64,
    )


async def _persist_event(
    session: Any,
    *,
    evidence_repo: SqlAlchemyEvidenceMapRepository,
    event: SecurityFindingEvent,
    source_id: str = "src-cor-unit",
) -> str:
    if await session.get(EventSourceORM, source_id) is None:
        session.add(
            EventSourceORM(
                id=source_id,
                name=f"Correlation Unit Feed {source_id}",
                origin_type=event.data_origin,
                adapter_name="simulated",
            )
        )
        await session.flush()

    raw_id = f"raw-{event.event_id}"
    session.add(
        RawEventPayloadORM(
            id=raw_id,
            source_id=source_id,
            payload_sha256="a" * 64,
            raw_format="json",
            raw_payload=event.model_dump(mode="json"),
        )
    )
    await session.flush()
    session.add(
        SecurityEventORM(
            event_id=event.event_id,
            source_id=source_id,
            raw_payload_id=raw_id,
            correlation_id=event.correlation_id,
            data_origin=event.data_origin,
            alert_type=event.alert_type,
            severity=event.severity,
            occurred_at=event.occurred_at,
            ingested_at=event.occurred_at,
            source_ip=str(event.source.ip),
            source_port=event.source.port,
            dest_ip=str(event.destination.ip) if event.destination else None,
            dest_port=event.destination.port if event.destination else None,
            protocol=event.traffic.protocol if event.traffic else "TCP",
            raw_payload_sha256=event.raw_payload_sha256,
            ocsf_version="1.3.0",
            ocsf_class_uid=2004,
            ocsf_payload=event.model_dump(mode="json"),
        )
    )
    await session.flush()

    nf_item = build_network_event_evidence_item(event, incident_id=None)
    stored, _ = await evidence_repo.register_evidence(
        session,
        nf_item,
        raw_payload_id=raw_id,
        evidence_role="observed_fact",
    )
    return stored.item.evidence_id


async def _persist_incident_with_event_links(
    session: Any,
    *,
    incident_id: str,
    correlation_id: str,
    event_ids: list[str],
    occurred_at: datetime,
    data_origin: DataOrigin = DataOrigin.SIMULATED,
) -> None:
    session.add(
        IncidentORM(
            incident_id=incident_id,
            correlation_id=correlation_id,
            title=f"Incident {incident_id}",
            severity=SeverityLevel.HIGH.value,
            status="investigating",
            data_origin=data_origin.value,
            first_seen_at=occurred_at,
            last_seen_at=occurred_at,
            affected_asset_ids_json=[],
            latest_workflow_status="completed",
            version=1,
        )
    )
    await session.flush()
    for eid in event_ids:
        session.add(
            IncidentEventLinkORM(
                id=f"link-{incident_id}-{eid}",
                incident_id=incident_id,
                event_id=eid,
                linked_at=occurred_at,
            )
        )
    await session.flush()


@pytest.mark.unit
async def test_correlation_same_origin_symmetric_window_boundaries() -> None:
    settings, engine, session_factory = await _init_unit_db(correlation_window_minutes=60)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    anchor = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            evt_before_out = _make_event(
                event_id="evt-before-out",
                correlation_id="corr-a",
                occurred_at=anchor - timedelta(minutes=60, seconds=1),
            )
            evt_before_edge = _make_event(
                event_id="evt-before-edge",
                correlation_id="corr-b",
                occurred_at=anchor - timedelta(minutes=60),
            )
            evt_trigger = _make_event(
                event_id="evt-trigger",
                correlation_id="corr-trig",
                occurred_at=anchor,
            )
            evt_after_edge = _make_event(
                event_id="evt-after-edge",
                correlation_id="corr-c",
                occurred_at=anchor + timedelta(minutes=60),
            )
            evt_after_out = _make_event(
                event_id="evt-after-out",
                correlation_id="corr-d",
                occurred_at=anchor + timedelta(minutes=60, seconds=1),
            )

            for ev in (
                evt_before_out,
                evt_before_edge,
                evt_trigger,
                evt_after_edge,
                evt_after_out,
            ):
                await _persist_event(session, evidence_repo=evidence_repo, event=ev)

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            state = AgentWorkflowState(
                workflow_run_id="run-win-1",
                correlation_id=evt_trigger.correlation_id,
                incident_id="inc-win-1",
                event=evt_trigger,
            )
            out = await CorrelationAgent().run(state, ctx)
            assert out.incident is not None
            assert out.incident.event_ids == [
                "evt-before-edge",
                "evt-trigger",
                "evt-after-edge",
            ]
            telemetry_refs = [
                entry.evidence_refs[0]
                for entry in out.incident.timeline
                if entry.actor.startswith("telemetry:")
            ]
            assert telemetry_refs == [
                "network_flow:evt-before-edge",
                "network_flow:evt-trigger",
                "network_flow:evt-after-edge",
            ]
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_correlation_different_data_origins_never_correlate() -> None:
    settings, engine, session_factory = await _init_unit_db()
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            evt_sim = _make_event(
                event_id="evt-origin-sim",
                correlation_id="corr-same",
                occurred_at=now,
                data_origin=DataOrigin.SIMULATED,
            )
            evt_cic = _make_event(
                event_id="evt-origin-cic",
                correlation_id="corr-same",
                occurred_at=now - timedelta(minutes=2),
                data_origin=DataOrigin.CIC_IDS2017,
            )
            evt_live = _make_event(
                event_id="evt-origin-live",
                correlation_id="corr-other",
                occurred_at=now - timedelta(minutes=1),
                data_origin=DataOrigin.LIVE_TELEMETRY,
            )
            await _persist_event(session, evidence_repo=evidence_repo, event=evt_sim)
            await _persist_event(
                session, evidence_repo=evidence_repo, event=evt_cic, source_id="src-cic"
            )
            await _persist_event(
                session, evidence_repo=evidence_repo, event=evt_live, source_id="src-live"
            )

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            out = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-orig-1",
                    correlation_id=evt_sim.correlation_id,
                    incident_id="inc-orig-1",
                    event=evt_sim,
                ),
                ctx,
            )
            assert out.incident is not None
            assert out.incident.event_ids == ["evt-origin-sim"]
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_correlation_ownership_policy_and_same_incident_rerun_idempotency() -> None:
    settings, engine, session_factory = await _init_unit_db()
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            evt_foreign_ip = _make_event(
                event_id="evt-foreign-ip",
                correlation_id="corr-foreign-ip",
                occurred_at=now - timedelta(minutes=10),
            )
            evt_foreign_corr = _make_event(
                event_id="evt-foreign-corr",
                correlation_id="corr-shared-upstream",
                occurred_at=now - timedelta(minutes=8),
            )
            evt_unowned_exact = _make_event(
                event_id="evt-unowned-exact",
                correlation_id="corr-shared-upstream",
                occurred_at=now - timedelta(minutes=6),
                source_ip="203.0.113.55",
            )
            evt_unowned_ip = _make_event(
                event_id="evt-unowned-ip",
                correlation_id="corr-heuristic-ip",
                occurred_at=now - timedelta(minutes=4),
            )
            evt_same_inc = _make_event(
                event_id="evt-same-inc",
                correlation_id="corr-same-inc",
                occurred_at=now - timedelta(minutes=2),
            )
            evt_trig = _make_event(
                event_id="evt-trig-own",
                correlation_id="corr-shared-upstream",
                occurred_at=now,
            )

            for ev in (
                evt_foreign_ip,
                evt_foreign_corr,
                evt_unowned_exact,
                evt_unowned_ip,
                evt_same_inc,
                evt_trig,
            ):
                await _persist_event(session, evidence_repo=evidence_repo, event=ev)

            # Foreign incident owns both a heuristic-IP event and an exact-correlation_id event
            await _persist_incident_with_event_links(
                session,
                incident_id="inc-foreign",
                correlation_id="corr-shared-upstream",
                event_ids=["evt-foreign-ip", "evt-foreign-corr"],
                occurred_at=now - timedelta(minutes=8),
            )
            # Current incident already owns evt-same-inc (simulating re-run)
            await _persist_incident_with_event_links(
                session,
                incident_id="inc-current",
                correlation_id="corr-shared-upstream",
                event_ids=["evt-same-inc"],
                occurred_at=now - timedelta(minutes=2),
            )

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            state = AgentWorkflowState(
                workflow_run_id="run-own-1",
                correlation_id=evt_trig.correlation_id,
                incident_id="inc-current",
                event=evt_trig,
            )
            first = await CorrelationAgent().run(state, ctx)
            second = await CorrelationAgent().run(
                state.model_copy(update={"workflow_run_id": "run-own-2"}), ctx
            )

            assert first.incident is not None
            assert second.incident is not None
            expected = [
                "evt-unowned-exact",
                "evt-unowned-ip",
                "evt-same-inc",
                "evt-trig-own",
            ]
            assert first.incident.event_ids == expected
            assert second.incident.event_ids == expected
            assert first.incident.evidence_ids == second.incident.evidence_ids
            # Foreign-owned events excluded under both heuristic source_ip and exact correlation_id
            assert "evt-foreign-ip" not in first.incident.event_ids
            assert "evt-foreign-corr" not in first.incident.event_ids
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_correlation_recent_first_budget_and_exact_priority() -> None:
    settings, engine, session_factory = await _init_unit_db(
        correlation_window_minutes=60,
        max_correlated_events=4,
    )
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    anchor = datetime(2026, 12, 10, 10, 0, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            events = [
                _make_event(
                    event_id="evt-exact-old",
                    correlation_id="corr-prio",
                    occurred_at=anchor - timedelta(minutes=50),
                    source_ip="203.0.113.10",
                ),
                _make_event(
                    event_id="evt-ip-40m-old",
                    correlation_id="corr-ip-1",
                    occurred_at=anchor - timedelta(minutes=40),
                ),
                _make_event(
                    event_id="evt-ip-30m-old",
                    correlation_id="corr-ip-2",
                    occurred_at=anchor - timedelta(minutes=30),
                ),
                _make_event(
                    event_id="evt-ip-20m-recent",
                    correlation_id="corr-ip-3",
                    occurred_at=anchor - timedelta(minutes=20),
                ),
                _make_event(
                    event_id="evt-ip-10m-recent",
                    correlation_id="corr-ip-4",
                    occurred_at=anchor - timedelta(minutes=10),
                ),
                _make_event(
                    event_id="evt-trig-prio",
                    correlation_id="corr-prio",
                    occurred_at=anchor,
                ),
            ]
            for ev in events:
                await _persist_event(session, evidence_repo=evidence_repo, event=ev)

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            out = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-prio-1",
                    correlation_id="corr-prio",
                    incident_id="inc-prio-1",
                    event=events[-1],
                ),
                ctx,
            )
            assert out.incident is not None
            # Cap=4 -> trigger (1) + exact correlation_id match (1) + 2 most recent source_ip (2)
            assert out.incident.event_ids == [
                "evt-exact-old",
                "evt-ip-20m-recent",
                "evt-ip-10m-recent",
                "evt-trig-prio",
            ]

            # Even when newer events exist in symmetric window + cap=2, trigger is retained
            narrow_settings = settings.model_copy(
                update={
                    "agent": settings.agent.model_copy(update={"max_correlated_events": 2})
                }
            )
            narrow_ctx = AgentExecutionContext(
                session=session,
                settings=narrow_settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            mid_out = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-prio-mid",
                    correlation_id="corr-ip-2",
                    incident_id="inc-prio-mid",
                    event=events[2],  # evt-ip-30m-old while 20m, 10m, trig are newer
                ),
                narrow_ctx,
            )
            assert mid_out.incident is not None
            assert mid_out.incident.event_ids == ["evt-ip-30m-old", "evt-trig-prio"]
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_correlation_evidence_isolation_filters_foreign_and_incident_scoped_types() -> None:
    settings, engine, session_factory = await _init_unit_db()
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            evt = _make_event(
                event_id="evt-ev-iso",
                correlation_id="corr-ev-iso",
                occurred_at=now,
            )
            nf_id = await _persist_event(session, evidence_repo=evidence_repo, event=evt)

            allowed_items = [
                ("ev-cur-triage", EvidenceSourceType.TRIAGE, "inc-ev-cur", "observed_fact"),
                ("ev-unowned-mitre", EvidenceSourceType.MITRE, None, "contextual_knowledge"),
                ("ev-unowned-sigma", EvidenceSourceType.SIGMA, None, "inferred_correlation"),
                ("ev-unowned-cve", EvidenceSourceType.CVE, None, "contextual_knowledge"),
                ("ev-unowned-rag", EvidenceSourceType.RAG_KNOWLEDGE, None, "contextual_knowledge"),
            ]
            blocked_items = [
                ("ev-foreign-triage", EvidenceSourceType.TRIAGE, "inc-foreign", "observed_fact"),
                (
                    "ev-foreign-mitre",
                    EvidenceSourceType.MITRE,
                    "inc-foreign",
                    "contextual_knowledge",
                ),
                (
                    "ev-old-cor",
                    EvidenceSourceType.CORRELATION,
                    "inc-foreign",
                    "inferred_correlation",
                ),
                (
                    "ev-old-graph",
                    EvidenceSourceType.NEO4J_GRAPH,
                    "inc-foreign",
                    "inferred_correlation",
                ),
                (
                    "ev-old-risk",
                    EvidenceSourceType.RISK_SCORE,
                    "inc-foreign",
                    "inferred_correlation",
                ),
                (
                    "ev-old-policy",
                    EvidenceSourceType.POLICY_DECISION,
                    "inc-foreign",
                    "inferred_correlation",
                ),
                (
                    "ev-old-approval",
                    EvidenceSourceType.APPROVAL_DECISION,
                    "inc-foreign",
                    "inferred_correlation",
                ),
                (
                    "ev-old-contain",
                    EvidenceSourceType.CONTAINMENT,
                    "inc-foreign",
                    "observed_fact",
                ),
                ("ev-old-verify", EvidenceSourceType.VERIFICATION, "inc-foreign", "observed_fact"),
                # Even without incident_id, incident-scoped types must not be imported via event_id
                ("ev-unowned-risk", EvidenceSourceType.RISK_SCORE, None, "inferred_correlation"),
            ]

            for ev_id, s_type, inc_id, role in [*allowed_items, *blocked_items]:
                item = EvidenceItem(
                    evidence_id=ev_id,
                    source_type=s_type,
                    source_ref=f"{s_type.value}:{ev_id}",
                    event_id=evt.event_id,
                    incident_id=inc_id,
                    content=f"Evidence payload for {ev_id}",
                    content_sha256="b" * 64,
                    confidence=0.85,
                    reliability=0.90,
                    provenance="unit_test",
                    data_origin=DataOrigin.SIMULATED,
                )
                role_lit: Any = role
                await evidence_repo.register_evidence(session, item, evidence_role=role_lit)

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            out = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-ev-iso",
                    correlation_id=evt.correlation_id,
                    incident_id="inc-ev-cur",
                    event=evt,
                ),
                ctx,
            )
            assert out.incident is not None
            ev_set = set(out.incident.evidence_ids)
            assert nf_id in ev_set
            for ev_id, _, _, _ in allowed_items:
                assert ev_id in ev_set
            for ev_id, _, _, _ in blocked_items:
                assert ev_id not in ev_set

            # Independent ReportingService filter must also block foreign-incident risk/graph items
            reporting = EvidenceBackedReportingService(
                llm_client=fake_llm,
                agent_settings=settings.agent,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            # Register fresh current-incident risk evidence on the same event_id
            cur_risk = EvidenceItem(
                evidence_id="ev-cur-risk",
                source_type=EvidenceSourceType.RISK_SCORE,
                source_ref="risk_score:inc-ev-cur",
                event_id=evt.event_id,
                incident_id="inc-ev-cur",
                content="Fresh risk assessment for current incident.",
                content_sha256="c" * 64,
                confidence=0.90,
                reliability=1.0,
                provenance="blast_radius_engine",
                data_origin=DataOrigin.SIMULATED,
            )
            await evidence_repo.register_evidence(
                session, cur_risk, evidence_role="inferred_correlation"
            )
            loaded = await reporting._load_incident_evidence(
                session, incident_id="inc-ev-cur", event_id=evt.event_id
            )
            loaded_ids = {rec.item.evidence_id for rec in loaded}
            assert "ev-cur-risk" in loaded_ids
            assert nf_id in loaded_ids
            assert "ev-old-risk" not in loaded_ids
            assert "ev-old-graph" not in loaded_ids
            assert "ev-foreign-triage" not in loaded_ids
            assert "ev-old-cor" not in loaded_ids

            outcome = await reporting.generate_bilingual_report(
                session,
                incident=out.incident,
                event=evt,
                audience=ReportAudience.TECHNICAL,
                correlation_id=evt.correlation_id,
                workflow_run_id="run-ev-iso",
            )
            assert "ev-old-risk" not in outcome.english_report.cited_evidence_ids
            assert "ev-old-graph" not in outcome.english_report.cited_evidence_ids
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_correlation_historical_replay_is_deterministic() -> None:
    settings, engine, session_factory = await _init_unit_db(correlation_window_minutes=60)
    audit_repo = SqlAlchemyAuditRepository()
    evidence_repo = SqlAlchemyEvidenceMapRepository()
    fake_llm = DeterministicFakeLlmClient(settings.ollama)
    historical_ts = datetime(2017, 7, 7, 14, 30, tzinfo=UTC)

    try:
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            evt_hist_1 = _make_event(
                event_id="evt-cic-hist-1",
                correlation_id="corr-cic-1",
                occurred_at=historical_ts - timedelta(minutes=25),
                data_origin=DataOrigin.CIC_IDS2017,
            )
            evt_hist_2 = _make_event(
                event_id="evt-cic-hist-2",
                correlation_id="corr-cic-2",
                occurred_at=historical_ts,
                data_origin=DataOrigin.CIC_IDS2017,
            )
            evt_too_old = _make_event(
                event_id="evt-cic-too-old",
                correlation_id="corr-cic-0",
                occurred_at=historical_ts - timedelta(days=3),
                data_origin=DataOrigin.CIC_IDS2017,
            )
            for ev in (evt_hist_1, evt_hist_2, evt_too_old):
                await _persist_event(
                    session, evidence_repo=evidence_repo, event=ev, source_id="src-cic-replay"
                )

            ctx = AgentExecutionContext(
                session=session,
                settings=settings,
                llm_client=fake_llm,
                evidence_repository=evidence_repo,
                audit_repository=audit_repo,
            )
            out_a = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-hist-a",
                    correlation_id=evt_hist_2.correlation_id,
                    incident_id="inc-hist-replay",
                    event=evt_hist_2,
                ),
                ctx,
            )
            out_b = await CorrelationAgent().run(
                AgentWorkflowState(
                    workflow_run_id="run-hist-b",
                    correlation_id=evt_hist_2.correlation_id,
                    incident_id="inc-hist-replay",
                    event=evt_hist_2,
                ),
                ctx,
            )
            assert out_a.incident is not None and out_b.incident is not None
            assert out_a.incident.event_ids == ["evt-cic-hist-1", "evt-cic-hist-2"]
            assert out_b.incident.event_ids == out_a.incident.event_ids
            assert [t.model_dump(mode="json") for t in out_a.incident.timeline] == [
                t.model_dump(mode="json") for t in out_b.incident.timeline
            ]
    finally:
        await engine.dispose()
