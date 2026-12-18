"""Integration and security tests for WebSocket authentication and scope filtering."""

import asyncio
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.auth import DatabaseSessionAuthProvider
from resilinet_soc.core.config import (
    AppSettings,
    AuthSettings,
    DatabaseSettings,
    Settings,
)
from resilinet_soc.domain.enums import (
    AuditEventType,
    DataOrigin,
    SeverityLevel,
    WebSocketChannel,
    WebSocketEventType,
)
from resilinet_soc.domain.incident import Incident
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.incidents import IncidentPersistenceService
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    Base,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.main import create_app

_WS_TEST_SECRET = "m7b-be-websocket-auth-test-session-secret-0123456"


class _MutableWsClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current = self.current + delta


def _setup_ws_db_sync(db_path: Path) -> Settings:
    settings = Settings(
        app=AppSettings(
            environment="development",
            cors_origins=["http://localhost:5173"],
        ),
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_path.as_posix()}"),
        auth=AuthSettings(
            enabled=True,
            session_secret=_WS_TEST_SECRET,
            session_ttl_seconds=120,
            max_session_lifetime_seconds=300,
            sliding_refresh_interval_seconds=60,
            ws_revalidation_interval_seconds=0.25,
        ),
    )

    async def _seed() -> None:
        engine = create_db_engine(settings)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = create_session_factory(engine)
            audit_repo = SqlAlchemyAuditRepository()
            provider = DatabaseSessionAuthProvider(settings, audit_repository=audit_repo)
            await provider.service.create_user(
                factory,
                username="ws_analyst",
                display_name="WS Analyst",
                password="WsAnalystPassword!2026",
                access_scope="soc_analyst",
                user_id="usr-ws-analyst",
            )
            await provider.service.create_user(
                factory,
                username="ws_auditor",
                display_name="WS Auditor",
                password="WsAuditorPassword!2026",
                access_scope="restricted_audit",
                user_id="usr-ws-auditor",
            )
            await provider.service.create_user(
                factory,
                username="ws_idor",
                display_name="WS Scoped Auditor",
                password="WsIdorPassword!2026",
                access_scope="restricted_audit",
                authorized_incident_ids={"inc-ws-soc"},
                user_id="usr-ws-idor",
            )

            now = datetime(2026, 12, 9, 13, 0, tzinfo=UTC)
            inc_svc = IncidentPersistenceService(audit_repository=audit_repo)
            async with (
                audit_repo.serialized_transaction(),
                transaction_scope(factory) as session,
            ):
                await inc_svc.persist_incident(
                    session,
                    incident=Incident(
                        incident_id="inc-ws-soc",
                        title="WS SOC Analyst Incident",
                        severity=SeverityLevel.HIGH,
                        status="investigating",
                        data_origin=DataOrigin.SIMULATED,
                        created_at=now,
                        updated_at=now,
                    ),
                    correlation_id="corr-ws-soc",
                    workflow_run_id="run-ws-soc",
                    workflow_status="completed",
                    access_scope="soc_analyst",
                )
                await inc_svc.persist_incident(
                    session,
                    incident=Incident(
                        incident_id="inc-ws-restr",
                        title="WS Restricted Audit Incident",
                        severity=SeverityLevel.CRITICAL,
                        status="open",
                        data_origin=DataOrigin.SIMULATED,
                        created_at=now,
                        updated_at=now,
                    ),
                    correlation_id="corr-ws-restr",
                    workflow_run_id="run-ws-restr",
                    workflow_status="completed",
                    access_scope="restricted_audit",
                )
        finally:
            await engine.dispose()

    asyncio.run(_seed())
    return settings


def _login_session(client: TestClient, username: str, password: str) -> tuple[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert "csrf_token" not in data
    csrf_cookie = client.cookies.get("resilinet_csrf")
    assert csrf_cookie is not None
    assert csrf_cookie not in resp.text
    return str(data["session_id"]), csrf_cookie


@pytest.mark.integration
def test_websocket_rejects_unconfigured_anonymous_query_creds_origin_and_expired_revoked(
    tmp_path: Path,
) -> None:
    # 1. Fail closed when auth provider is not configured
    unconf_db = (tmp_path / "ws_unconf.db").as_posix()
    unconf_settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{unconf_db}"),
        auth=AuthSettings(enabled=False),
    )
    unconf_app = create_app(unconf_settings)
    with (
        TestClient(unconf_app) as client,
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/ws/v1/events"),
    ):
        pass

    # 2. Seed auth DB and app with mutable clock
    db_path = tmp_path / "ws_sec.db"
    settings = _setup_ws_db_sync(db_path)
    clock = _MutableWsClock(datetime(2026, 12, 9, 13, 0, tzinfo=UTC))
    app = create_app(settings)
    audit_repo = SqlAlchemyAuditRepository()
    provider = DatabaseSessionAuthProvider(
        settings, audit_repository=audit_repo, clock=clock
    )
    app.state.audit_repository = audit_repo
    app.state.auth_provider = provider

    with TestClient(app) as client:
        # Anonymous WS rejected
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws/v1/events"):
            pass

        # Forged headers WS rejected without cookie
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/ws/v1/events",
                headers={"X-User-Id": "admin", "X-Scope": "admin"},
            ),
        ):
            pass

        # Login validly, then test forbidden query params, bad Origin, revocation, and expiry
        _sid, csrf_tok = _login_session(client, "ws_analyst", "WsAnalystPassword!2026")

        for param_name in ("token", "session", "session_token", "auth"):
            with (
                pytest.raises(WebSocketDisconnect),
                client.websocket_connect(f"/ws/v1/events?{param_name}=secret-query-value-999"),
            ):
                pass

        # Untrusted Origin rejected (CSWSH mitigation)
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/ws/v1/events",
                headers={"Origin": "https://attacker.example"},
            ),
        ):
            pass

        # Explicit CORS Origin accepted on authenticated WS handshake
        with client.websocket_connect(
            "/ws/v1/events?replay_limit=0",
            headers={"Origin": "http://localhost:5173"},
        ):
            pass

        # Revoke via logout -> handshake with stale cookie (or cleared jar) rejected
        stale_cookie = client.cookies.get("resilinet_session")
        assert stale_cookie is not None
        logout_res = client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_tok},
        )
        assert logout_res.status_code == 200
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/ws/v1/events",
                headers={"Cookie": f"resilinet_session={stale_cookie}"},
            ),
        ):
            pass

        # Idle-timeout expiry closes idle WebSocket on next periodic revalidation (code 1008)
        _login_session(client, "ws_analyst", "WsAnalystPassword!2026")
        with client.websocket_connect("/ws/v1/events?replay_limit=0") as ws_expiring:
            clock.advance(timedelta(seconds=130))  # past 120s idle TTL
            with pytest.raises(WebSocketDisconnect) as exc_exp:
                ws_expiring.receive_json()
            assert exc_exp.value.code == 1008

        # Idle socket closed on next periodic revalidation when revoked server-side (code 1008)
        idle_sid, idle_csrf = _login_session(client, "ws_analyst", "WsAnalystPassword!2026")
        with client.websocket_connect("/ws/v1/events?replay_limit=0") as ws_idle_revoked:
            rev_res = client.post(
                f"/api/v1/auth/sessions/{idle_sid}/revoke",
                headers={"X-CSRF-Token": idle_csrf},
            )
            assert rev_res.status_code == 200
            with pytest.raises(WebSocketDisconnect) as exc_idle_rev:
                ws_idle_revoked.receive_json()
            assert exc_idle_rev.value.code == 1008

        # Expired session rejected at handshake
        _login_session(client, "ws_analyst", "WsAnalystPassword!2026")
        clock.advance(timedelta(seconds=130))  # past 120s idle TTL
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws/v1/events"):
            pass

    # Verify audit chain integrity and zero leaked query secrets
    async def _verify_audit() -> None:
        check_engine = create_db_engine(settings)
        try:
            factory = create_session_factory(check_engine)
            async with factory() as sess:
                rows = (await sess.scalars(select(AuditRecordORM))).all()
                assert any(
                    r.event_type == AuditEventType.AUTHORIZATION_FAILED.value for r in rows
                )
                serialized = " ".join(str(r.details_json) + r.summary for r in rows)
                assert "secret-query-value-999" not in serialized
                assert stale_cookie not in serialized
            check = await AuditService(factory, audit_repo).verify_integrity()
            assert check.valid is True
        finally:
            await check_engine.dispose()

    asyncio.run(_verify_audit())


@pytest.mark.integration
def test_websocket_enforces_scope_idor_subscription_and_midstream_revocation(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ws_scope.db"
    settings = _setup_ws_db_sync(db_path)
    app = create_app(settings)
    bus: InMemoryEventBus = app.state.event_bus

    # Publish mixed-scope replay events BEFORE clients connect:
    # 1. Global unscoped event (fails closed to restricted_audit)
    # 2. Restricted incident event (restricted_audit)
    # 3. Unknown incident with no bus_scope (fails closed to restricted_audit)
    # 4. SOC-analyst incident event (soc_analyst)
    async def _seed_replay() -> None:
        await bus.publish(
            event_type=WebSocketEventType.EVENT_INGESTED,
            channel=WebSocketChannel.EVENT_PROCESSING,
            incident_id=None,
            access_scope="soc_analyst",
            payload={"event_id": "evt-global-soc", "session_token": "should-strip"},
        )
        await bus.publish(
            event_type=WebSocketEventType.INCIDENT_CREATED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id="inc-ws-restr",
            access_scope="restricted_audit",
            payload={"incident_id": "inc-ws-restr"},
        )
        await bus.publish_report_validation_failed(
            incident_id="inc-ws-untagged",
            attempt=1,
            unsupported_claims=1,
            hallucination_rate=0.5,
            reason="Fail-closed check",
        )
        await bus.publish(
            event_type=WebSocketEventType.INCIDENT_CREATED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id="inc-ws-soc",
            access_scope="soc_analyst",
            payload={"incident_id": "inc-ws-soc"},
        )

    asyncio.run(_seed_replay())

    with TestClient(app) as client:
        # 1. Unauthorized incident subscriptions rejected at handshake
        _login_session(client, "ws_analyst", "WsAnalystPassword!2026")
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/ws/v1/events?incident_id=inc-ws-restr"),
        ):
            pass

        # Authorized soc_analyst replay filtering + secret stripping + live scope filtering
        with client.websocket_connect("/ws/v1/events?replay_limit=10") as ws_analyst:
            m1 = ws_analyst.receive_json()
            m2 = ws_analyst.receive_json()
            assert [m1["payload"].get("event_id"), m2["incident_id"]] == [
                "evt-global-soc",
                "inc-ws-soc",
            ]
            assert m1["payload"]["session_token"] == "[STRIPPED]"

            # Publish a restricted event followed by a marker soc_analyst event on live stream:
            # soc_analyst must skip the restricted event and receive ONLY the marker event.
            assert client.portal is not None
            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.INCIDENT_UPDATED,
                    channel=WebSocketChannel.INCIDENT_UPDATES,
                    incident_id="inc-ws-restr",
                    access_scope="restricted_audit",
                    payload={"incident_id": "inc-ws-restr", "marker": "secret-restr"},
                )
            )
            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.INCIDENT_UPDATED,
                    channel=WebSocketChannel.INCIDENT_UPDATES,
                    incident_id="inc-ws-soc",
                    access_scope="soc_analyst",
                    payload={"incident_id": "inc-ws-soc", "marker": "live-soc-marker"},
                )
            )
            live_msg = ws_analyst.receive_json()
            assert live_msg["incident_id"] == "inc-ws-soc"
            assert live_msg["payload"]["marker"] == "live-soc-marker"

        # 2. IDOR-scoped analyst checks: cannot subscribe to inc-ws-restr;
        # sees only inc-ws-soc (neither inc-ws-restr nor global incident_id=None!)
        _idor_sid, _ = _login_session(client, "ws_idor", "WsIdorPassword!2026")
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/ws/v1/events?incident_id=inc-ws-restr"),
        ):
            pass

        with client.websocket_connect("/ws/v1/events?replay_limit=10") as ws_idor:
            idor_m1 = ws_idor.receive_json()
            idor_m2 = ws_idor.receive_json()
            assert idor_m1["incident_id"] == "inc-ws-soc"
            assert idor_m2["incident_id"] == "inc-ws-soc"
            # Verify global None event & inc-ws-restr skipped before live soc event
            assert client.portal is not None
            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.EVENT_INGESTED,
                    channel=WebSocketChannel.EVENT_PROCESSING,
                    incident_id=None,
                    access_scope="soc_analyst",
                    payload={"event_id": "evt-global-skipped"},
                )
            )
            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.INCIDENT_UPDATED,
                    channel=WebSocketChannel.INCIDENT_UPDATES,
                    incident_id="inc-ws-soc",
                    access_scope="soc_analyst",
                    payload={"marker": "idor-live-check"},
                )
            )
            idor_live = ws_idor.receive_json()
            assert idor_live["incident_id"] == "inc-ws-soc"
            assert idor_live["payload"]["marker"] == "idor-live-check"

        # 3. Restricted auditor sees restricted_audit AND soc_analyst events
        auditor_sid, auditor_csrf = _login_session(client, "ws_auditor", "WsAuditorPassword!2026")
        with client.websocket_connect(
            "/ws/v1/events?channels=incident_updates&replay_limit=10"
        ) as ws_aud:
            aud_msgs = [ws_aud.receive_json() for _ in range(5)]
            aud_incidents = {m["incident_id"] for m in aud_msgs}
            assert {"inc-ws-restr", "inc-ws-untagged", "inc-ws-soc"}.issubset(aud_incidents)

        # 4. Mid-stream revocation terminates active open socket BEFORE delivering next event
        auditor_sid, auditor_csrf = _login_session(client, "ws_auditor", "WsAuditorPassword!2026")
        with client.websocket_connect(
            "/ws/v1/events?incident_id=inc-ws-soc&replay_limit=0"
        ) as ws_live:
            assert client.portal is not None
            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.INCIDENT_UPDATED,
                    channel=WebSocketChannel.INCIDENT_UPDATES,
                    incident_id="inc-ws-soc",
                    access_scope="soc_analyst",
                    payload={"marker": "before-revoke"},
                )
            )
            assert ws_live.receive_json()["payload"]["marker"] == "before-revoke"

            # Revoke the active session server-side while WS stays connected
            revoke_res = client.post(
                f"/api/v1/auth/sessions/{auditor_sid}/revoke",
                headers={"X-CSRF-Token": auditor_csrf},
            )
            assert revoke_res.status_code == 200

            client.portal.call(
                partial(
                    bus.publish,
                    event_type=WebSocketEventType.INCIDENT_UPDATED,
                    channel=WebSocketChannel.INCIDENT_UPDATES,
                    incident_id="inc-ws-soc",
                    access_scope="soc_analyst",
                    payload={"marker": "after-revoke-must-never-arrive"},
                )
            )
            with pytest.raises(WebSocketDisconnect) as exc_active_rev:
                ws_live.receive_json()
            assert exc_active_rev.value.code == 1008
