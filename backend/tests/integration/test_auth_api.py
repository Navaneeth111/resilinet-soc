"""Integration tests for Milestone 7B-BE HttpOnly session auth, CSRF, and revocation."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import status
from sqlalchemy import func, select

from resilinet_soc.audit import AuditService, SqlAlchemyAuditRepository
from resilinet_soc.auth import (
    SCRYPT_DEFAULT_N,
    DatabaseSessionAuthProvider,
    InMemoryLoginThrottler,
    verify_password,
)
from resilinet_soc.core.config import (
    AppSettings,
    AuthSettings,
    DatabaseSettings,
    Settings,
)
from resilinet_soc.domain.enums import AuditEventType, DataOrigin, SeverityLevel
from resilinet_soc.domain.incident import Incident
from resilinet_soc.incidents import IncidentPersistenceService
from resilinet_soc.infrastructure.database import (
    AuditRecordORM,
    AuthSessionORM,
    AuthUserORM,
    Base,
    create_db_engine,
    create_session_factory,
    transaction_scope,
)
from resilinet_soc.main import create_app

_TEST_SESSION_SECRET = "m7b-be-integration-test-session-secret-0123456789"


class _MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> datetime:
        self.current = self.current + delta
        return self.current


@pytest.mark.integration
async def test_auth_endpoints_and_resources_fail_closed_when_unconfigured(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "auth_disabled.db"
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        auth=AuthSettings(enabled=False),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    app = create_app(settings)
    try:
        forged = {
            "X-User-Id": "admin",
            "X-Role": "admin",
            "X-Scope": "admin",
            "X-Access-Scope": "admin",
            "X-Principal": "admin",
        }
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client,
        ):
            for method, path, body in (
                ("POST", "/api/v1/auth/login", {"username": "alice", "password": "secret"}),
                ("GET", "/api/v1/auth/me", None),
                ("POST", "/api/v1/auth/logout", None),
                ("POST", "/api/v1/auth/sessions/ses-123/revoke", None),
                ("GET", "/api/v1/incidents", None),
            ):
                resp = await client.request(method, path, json=body, headers=forged)
                assert resp.status_code == status.HTTP_401_UNAUTHORIZED
                err = resp.json()["error"]
                assert err["code"] == "AUTHENTICATION_REQUIRED"
                assert err["details"]["reason"] == "no_verified_auth_provider"
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_cookie_auth_lifecycle_csrf_scope_idor_expiry_and_revocation(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "auth_lifecycle.db"
    clock = _MutableClock(datetime(2026, 12, 9, 12, 0, tzinfo=UTC))
    settings = Settings(
        app=AppSettings(
            environment="development",
            cors_origins=["http://localhost:5173"],
        ),
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        auth=AuthSettings(
            enabled=True,
            session_secret=_TEST_SESSION_SECRET,
            session_ttl_seconds=120,
            max_session_lifetime_seconds=300,
            sliding_refresh_interval_seconds=60,
        ),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    provider = DatabaseSessionAuthProvider(
        settings,
        audit_repository=audit_repo,
        clock=clock,
    )

    try:
        # Seed users with distinct scopes & IDOR allowlists
        alice = await provider.service.create_user(
            session_factory,
            username="alice",
            display_name="Alice Analyst",
            password="AlicePassword!2026",
            access_scope="soc_analyst",
            user_id="usr-alice",
        )
        carol = await provider.service.create_user(
            session_factory,
            username="carol",
            display_name="Carol Auditor",
            password="CarolPassword!2026",
            access_scope="restricted_audit",
            authorized_incident_ids={"inc-auth-b"},
            user_id="usr-carol",
        )
        _dave = await provider.service.create_user(
            session_factory,
            username="dave",
            display_name="Dave Admin",
            password="DavePassword!2026",
            access_scope="admin",
            user_id="usr-dave",
        )
        await provider.service.create_user(
            session_factory,
            username="eve",
            display_name="Disabled Eve",
            password="EvePassword!2026",
            access_scope="soc_analyst",
            is_active=False,
            user_id="usr-eve",
        )

        # Seed two persistent incidents (soc_analyst vs restricted_audit)
        inc_svc = IncidentPersistenceService(audit_repository=audit_repo)
        base_time = clock.current
        async with (
            audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            await inc_svc.persist_incident(
                session,
                incident=Incident(
                    incident_id="inc-auth-a",
                    title="SOC Analyst Visible Incident",
                    severity=SeverityLevel.HIGH,
                    status="investigating",
                    data_origin=DataOrigin.SIMULATED,
                    created_at=base_time,
                    updated_at=base_time,
                ),
                correlation_id="corr-auth-a",
                workflow_run_id="run-auth-a",
                workflow_status="completed",
                access_scope="soc_analyst",
            )
            await inc_svc.persist_incident(
                session,
                incident=Incident(
                    incident_id="inc-auth-b",
                    title="Restricted Audit Incident",
                    severity=SeverityLevel.CRITICAL,
                    status="open",
                    data_origin=DataOrigin.SIMULATED,
                    created_at=base_time,
                    updated_at=base_time,
                ),
                correlation_id="corr-auth-b",
                workflow_run_id="run-auth-b",
                workflow_status="completed",
                access_scope="restricted_audit",
            )

        app = create_app(settings)
        app.state.db_engine = engine
        app.state.session_factory = session_factory
        app.state.audit_repository = audit_repo
        app.state.auth_provider = provider

        transport = httpx.ASGITransport(app=app)
        async with (
            httpx.AsyncClient(
                transport=transport, base_url="https://testserver"
            ) as https_client,
            httpx.AsyncClient(
                transport=transport, base_url="http://localhost:8000"
            ) as alice_client,
            httpx.AsyncClient(
                transport=transport, base_url="http://localhost:8000"
            ) as carol_client,
            httpx.AsyncClient(
                transport=transport, base_url="http://localhost:8000"
            ) as admin_client,
        ):
            # 1. Invalid credentials, unknown user, inactive user, untrusted Origin, forged headers
            bad_pw = await alice_client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "wrong-password"},
            )
            assert bad_pw.status_code == status.HTTP_401_UNAUTHORIZED

            unknown_user = await alice_client.post(
                "/api/v1/auth/login",
                json={"username": "nonexistent", "password": "any"},
            )
            assert unknown_user.status_code == status.HTTP_401_UNAUTHORIZED

            inactive = await alice_client.post(
                "/api/v1/auth/login",
                json={"username": "eve", "password": "EvePassword!2026"},
            )
            assert inactive.status_code == status.HTTP_401_UNAUTHORIZED

            evil_login = await alice_client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "AlicePassword!2026"},
                headers={"Origin": "https://evil.example"},
            )
            assert evil_login.status_code == status.HTTP_403_FORBIDDEN
            assert evil_login.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

            forged = await alice_client.get(
                "/api/v1/auth/me",
                headers={"X-User-Id": "usr-dave", "X-Scope": "admin"},
            )
            assert forged.status_code == status.HTTP_401_UNAUTHORIZED

            # 2. HTTPS login verifies Secure, HttpOnly, SameSite=lax flags & zero secret leakage
            https_res = await https_client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "AlicePassword!2026"},
            )
            assert https_res.status_code == status.HTTP_200_OK
            set_cookies = https_res.headers.get_list("set-cookie")
            session_set = next(c for c in set_cookies if c.startswith("resilinet_session="))
            csrf_set = next(c for c in set_cookies if c.startswith("resilinet_csrf="))
            assert "httponly" in session_set.lower()
            assert "secure" in session_set.lower()
            assert "samesite=lax" in session_set.lower()
            assert "httponly" not in csrf_set.lower()
            assert "secure" in csrf_set.lower()

            raw_https_cookie = https_client.cookies.get("resilinet_session")
            raw_https_csrf = https_client.cookies.get("resilinet_csrf")
            assert raw_https_cookie is not None
            assert raw_https_csrf is not None
            assert raw_https_cookie not in https_res.text
            assert raw_https_csrf not in https_res.text
            assert "csrf_token" not in https_res.json()["data"]

            # HTTPS /auth/me works cleanly and MUST NOT expose csrf_token or cookie values
            https_me = await https_client.get("/api/v1/auth/me")
            assert https_me.status_code == status.HTTP_200_OK
            https_me_data = https_me.json()["data"]
            assert https_me_data["principal_id"] == alice.user_id
            assert https_me_data["csrf_cookie_name"] == "resilinet_csrf"
            assert https_me_data["csrf_header_name"] == "X-CSRF-Token"
            assert "csrf_token" not in https_me_data
            assert raw_https_csrf not in https_me.text
            assert raw_https_cookie not in https_me.text

            # 3. Standard login for Alice, Carol, Admin + authorization checks on live endpoints
            alice_login = await alice_client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "AlicePassword!2026"},
                headers={"Origin": "http://localhost:5173"},
            )
            assert alice_login.status_code == status.HTTP_200_OK
            alice_data = alice_login.json()["data"]
            alice_sid = alice_data["session_id"]
            alice_csrf = alice_client.cookies.get("resilinet_csrf")
            assert alice_csrf is not None
            assert "csrf_token" not in alice_data
            assert alice_csrf not in alice_login.text

            # Verify DB stored HMAC digest, never plaintext cookie/CSRF token, & scrypt params
            raw_alice_token = alice_client.cookies.get("resilinet_session")
            assert raw_alice_token is not None
            assert raw_alice_token not in alice_login.text
            async with session_factory() as check_sess:
                db_sess = await check_sess.get(AuthSessionORM, alice_sid)
                assert db_sess is not None
                assert db_sess.token_hash != raw_alice_token
                assert db_sess.csrf_token_hash != alice_csrf
                assert len(db_sess.token_hash) == 64
                assert len(db_sess.csrf_token_hash) == 64

            # Alice sees only inc-auth-a (scope="soc_analyst") and gets 403 on inc-auth-b
            alice_list = await alice_client.get("/api/v1/incidents")
            assert [i["incident_id"] for i in alice_list.json()["data"]] == ["inc-auth-a"]
            alice_denied = await alice_client.get("/api/v1/incidents/inc-auth-b")
            assert alice_denied.status_code == status.HTTP_403_FORBIDDEN

            # Carol logs in (restricted_audit + IDOR allowlist {"inc-auth-b"})
            carol_login = await carol_client.post(
                "/api/v1/auth/login",
                json={"username": "carol", "password": "CarolPassword!2026"},
            )
            assert carol_login.status_code == status.HTTP_200_OK
            carol_sid = carol_login.json()["data"]["session_id"]

            carol_list = await carol_client.get("/api/v1/incidents")
            assert [i["incident_id"] for i in carol_list.json()["data"]] == ["inc-auth-b"]
            carol_idor = await carol_client.get("/api/v1/incidents/inc-auth-a")
            assert carol_idor.status_code == status.HTTP_403_FORBIDDEN
            assert carol_idor.json()["error"]["details"]["reason_code"] == "IDOR_DENIED"

            # 4. CSRF protections on state-changing auth requests
            no_csrf = await alice_client.post("/api/v1/auth/logout")
            assert no_csrf.status_code == status.HTTP_403_FORBIDDEN
            assert no_csrf.json()["error"]["details"]["reason_code"] == "missing_csrf_token"

            bad_csrf = await alice_client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": "forged-token"},
            )
            assert bad_csrf.status_code == status.HTTP_403_FORBIDDEN

            evil_csrf = await alice_client.post(
                "/api/v1/auth/logout",
                headers={
                    "X-CSRF-Token": alice_csrf,
                    "Origin": "https://evil.example",
                },
            )
            assert evil_csrf.status_code == status.HTTP_403_FORBIDDEN

            # Failed CSRF left Alice's session intact
            assert (await alice_client.get("/api/v1/auth/me")).status_code == status.HTTP_200_OK

            # Non-admin cannot revoke another user's session
            cross_revoke = await alice_client.post(
                f"/api/v1/auth/sessions/{carol_sid}/revoke",
                headers={"X-CSRF-Token": alice_csrf},
            )
            assert cross_revoke.status_code == status.HTTP_403_FORBIDDEN
            assert (await carol_client.get("/api/v1/auth/me")).status_code == status.HTTP_200_OK

            # 5. Admin revokes Carol's session server-side -> Carol is immediately rejected (401)
            admin_login = await admin_client.post(
                "/api/v1/auth/login",
                json={"username": "dave", "password": "DavePassword!2026"},
            )
            assert admin_login.status_code == status.HTTP_200_OK
            admin_csrf = admin_client.cookies.get("resilinet_csrf")
            assert admin_csrf is not None
            admin_revoke = await admin_client.post(
                f"/api/v1/auth/sessions/{carol_sid}/revoke",
                headers={"X-CSRF-Token": admin_csrf},
            )
            assert admin_revoke.status_code == status.HTTP_200_OK
            assert admin_revoke.json()["data"]["revoked"] is True

            carol_after_revoke = await carol_client.get("/api/v1/auth/me")
            assert carol_after_revoke.status_code == status.HTTP_401_UNAUTHORIZED
            assert (await carol_client.get("/api/v1/incidents")).status_code == 401

            # 6. Alice logs out cleanly -> cookies cleared & session invalidated
            alice_logout = await alice_client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": alice_csrf},
            )
            assert alice_logout.status_code == status.HTTP_200_OK
            assert alice_logout.json()["data"]["reason"] == "user_logout"
            assert (await alice_client.get("/api/v1/auth/me")).status_code == 401

            # 7. Sliding refresh & expiry checks using deterministic clock
            # Advance 70s (< 120s idle TTL, >= 60s refresh interval) -> HTTPS session slides forward
            clock.advance(timedelta(seconds=70))
            slid = await https_client.get("/api/v1/auth/me")
            assert slid.status_code == status.HTTP_200_OK

            # Advance 130s (> 120s idle TTL from latest last_seen_at) -> idle expired
            clock.advance(timedelta(seconds=130))
            assert (await https_client.get("/api/v1/auth/me")).status_code == 401

            # Advance beyond hard expires_at (300s from login) -> rejected even if active
            clock.advance(timedelta(seconds=150))
            assert (await admin_client.get("/api/v1/auth/me")).status_code == 401

            # 8. User deactivation immediately invalidates an otherwise non-expired session
            clock.advance(timedelta(seconds=10))
            carol_relogin = await carol_client.post(
                "/api/v1/auth/login",
                json={"username": "carol", "password": "CarolPassword!2026"},
            )
            assert carol_relogin.status_code == status.HTTP_200_OK
            async with transaction_scope(session_factory) as deactivate_sess:
                row = await deactivate_sess.get(AuthUserORM, carol.user_id)
                assert row is not None
                row.is_active = False
            assert (await carol_client.get("/api/v1/auth/me")).status_code == 401

        # 9. Audit integrity and absence of secrets/passwords in persisted audit logs
        async with session_factory() as check_session:
            audit_rows = (await check_session.scalars(select(AuditRecordORM))).all()
            event_types = {r.event_type for r in audit_rows}
            assert AuditEventType.AUTH_LOGIN_SUCCEEDED.value in event_types
            assert AuditEventType.AUTH_LOGIN_FAILED.value in event_types
            assert AuditEventType.AUTH_SESSION_REVOKED.value in event_types
            assert AuditEventType.AUTHORIZATION_FAILED.value in event_types
            serialized = " ".join(str(r.details_json) + r.summary for r in audit_rows)
            for forbidden_secret in (
                "AlicePassword!2026",
                "CarolPassword!2026",
                raw_alice_token,
                alice_csrf,
            ):
                assert forbidden_secret not in serialized

            revoke_count = await check_session.scalar(
                select(func.count(AuditRecordORM.audit_id)).where(
                    AuditRecordORM.event_type == AuditEventType.AUTH_SESSION_REVOKED.value
                )
            )
            assert revoke_count == 2

        integrity = await AuditService(session_factory, audit_repo).verify_integrity()
        assert integrity.valid is True
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_login_throttling_scrypt_persistence_and_recovery(tmp_path: Path) -> None:
    db_file = tmp_path / "auth_throttle.db"
    clock = _MutableClock(datetime(2026, 12, 9, 14, 0, tzinfo=UTC))
    settings = Settings(
        app=AppSettings(cors_origins=["http://localhost:5173"]),
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        auth=AuthSettings(
            enabled=True,
            session_secret=_TEST_SESSION_SECRET,
            scrypt_n=SCRYPT_DEFAULT_N,
            login_max_failed_attempts=3,
            login_ip_max_failed_attempts=10,
            login_attempt_window_seconds=120,
            login_base_cooldown_seconds=15,
            login_max_cooldown_seconds=60,
        ),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)
    audit_repo = SqlAlchemyAuditRepository()
    provider = DatabaseSessionAuthProvider(
        settings, audit_repository=audit_repo, clock=clock
    )
    throttler = InMemoryLoginThrottler(settings.auth, clock=clock)

    try:
        user = await provider.service.create_user(
            session_factory,
            username="analyst.bob",
            display_name="Bob Analyst",
            password="BobStrongPassword!2026",
            access_scope="soc_analyst",
            user_id="usr-bob",
        )
        # Confirm baseline N=16384, r=8, p=1 persisted in DB hash
        async with session_factory() as check_sess:
            user_row = await check_sess.get(AuthUserORM, user.user_id)
            assert user_row is not None
            assert user_row.password_hash.startswith("scrypt$16384$8$1$")
            assert verify_password("BobStrongPassword!2026", user_row.password_hash) is True

        app = create_app(settings)
        app.state.db_engine = engine
        app.state.session_factory = session_factory
        app.state.audit_repository = audit_repo
        app.state.auth_provider = provider
        app.state.login_throttler = throttler

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://localhost:8000"
        ) as client:
            # 1. Repeated invalid attempts trigger temporary cooldown (normalized username)
            for bad_name in ("Analyst.Bob", "  analyst.bob ", "ANALYST.BOB"):
                res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": bad_name, "password": "wrong-attempt-password"},
                )
                assert res.status_code == status.HTTP_401_UNAUTHORIZED

            # 4th attempt is throttled (429 + Retry-After) even if password is correct
            throttled = await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst.bob", "password": "BobStrongPassword!2026"},
            )
            assert throttled.status_code == status.HTTP_429_TOO_MANY_REQUESTS
            assert throttled.json()["error"]["code"] == "LOGIN_THROTTLED"
            assert int(throttled.headers["Retry-After"]) >= 1

            # 2. Recovery after cooldown allows legitimate login without permanent lockout
            clock.advance(timedelta(seconds=16))
            ok_res = await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst.bob", "password": "BobStrongPassword!2026"},
            )
            assert ok_res.status_code == status.HTTP_200_OK
            assert "csrf_token" not in ok_res.json()["data"]
            assert client.cookies.get("resilinet_csrf") is not None

            me_res = await client.get("/api/v1/auth/me")
            assert me_res.status_code == status.HTTP_200_OK
            assert "csrf_token" not in me_res.json()["data"]

        # 3. Verify AUTH_LOGIN_THROTTLED audit recorded without secrets & hash chain valid
        async with session_factory() as audit_sess:
            rows = (await audit_sess.scalars(select(AuditRecordORM))).all()
            assert any(
                r.event_type == AuditEventType.AUTH_LOGIN_THROTTLED.value for r in rows
            )
            serialized = " ".join(str(r.details_json) + r.summary for r in rows)
            assert "BobStrongPassword!2026" not in serialized
            assert "wrong-attempt-password" not in serialized

        integrity = await AuditService(session_factory, audit_repo).verify_integrity()
        assert integrity.valid is True
    finally:
        await engine.dispose()
