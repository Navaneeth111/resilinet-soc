"""Unit tests for scrypt hashing, session/CSRF secrets, throttling, CSRF, and log redaction."""

import base64
from datetime import UTC, datetime, timedelta

import pytest
from starlette.requests import HTTPConnection, Request

from resilinet_soc.api.dependencies import AuthProviderProtocol
from resilinet_soc.auth import (
    SCRYPT_DEFAULT_N,
    SCRYPT_DEFAULT_P,
    SCRYPT_DEFAULT_R,
    SCRYPT_DKLEN,
    SCRYPT_MIN_SALT_BYTES,
    DatabaseSessionAuthProvider,
    InMemoryLoginThrottler,
    generate_session_secrets,
    hash_password,
    hmac_digest,
    is_trusted_origin,
    normalize_username,
    verify_csrf_for_session,
    verify_password,
)
from resilinet_soc.auth.passwords import verify_dummy_password
from resilinet_soc.core.config import AppSettings, AuthSettings, Settings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.core.logging import redact_sensitive_fields


class _UnitClock:
    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current = self.current + delta


def _build_request(
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    scheme: str = "http",
    host: str = "127.0.0.1:8000",
    path: str = "/api/v1/auth/logout",
) -> Request:
    raw_headers = list(headers or [])
    raw_headers.append((b"host", host.encode("ascii")))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": scheme,
            "path": path,
            "headers": raw_headers,
            "query_string": b"",
            "client": ("127.0.0.1", 55000),
            "server": ("127.0.0.1", 8000),
        }
    )


@pytest.mark.unit
def test_scrypt_password_hashing_parameters_and_session_secret_generation() -> None:
    # Default baseline parameters: N=16384, r=8, p=1, >=16-byte random salt, dklen=32
    baseline_h1 = hash_password("StrongAnalystPass!2026")
    baseline_h2 = hash_password("StrongAnalystPass!2026")
    assert baseline_h1 != baseline_h2
    parts = baseline_h1.split("$")
    assert len(parts) == 6
    assert parts[0] == "scrypt"
    assert int(parts[1]) == SCRYPT_DEFAULT_N == 16384
    assert int(parts[2]) == SCRYPT_DEFAULT_R == 8
    assert int(parts[3]) == SCRYPT_DEFAULT_P == 1
    assert len(base64.urlsafe_b64decode(parts[4])) >= SCRYPT_MIN_SALT_BYTES
    assert len(base64.urlsafe_b64decode(parts[5])) == SCRYPT_DKLEN
    assert verify_password("StrongAnalystPass!2026", baseline_h1) is True

    # Recoverable per-user persisted parameters verify accurately when costs differ
    custom_h = hash_password("CustomCostPass!2026", n=2048, r=8, p=1)
    assert custom_h.startswith("scrypt$2048$8$1$")
    assert verify_password("CustomCostPass!2026", custom_h) is True
    assert verify_password("wrong-password", baseline_h1) is False
    assert verify_password("", baseline_h1) is False
    assert verify_password("StrongAnalystPass!2026", "malformed-hash") is False

    # Short salt (<16 bytes) or wrong DK length rejected
    short_salt = base64.urlsafe_b64encode(b"too-short").decode("ascii")
    valid_dk = parts[5]
    short_hash = f"scrypt$16384$8$1${short_salt}${valid_dk}"
    assert verify_password("StrongAnalystPass!2026", short_hash) is False

    # Dummy timing normalization executes cleanly without raising
    verify_dummy_password("unknown-user-password", n=SCRYPT_DEFAULT_N)

    secret = "unit-test-secret-with-at-least-32-chars-0123456789"
    sid1, raw_ses1, tok_hash1, raw_csrf1, csrf_hash1 = generate_session_secrets(secret)
    sid2, raw_ses2, tok_hash2, raw_csrf2, csrf_hash2 = generate_session_secrets(secret)
    assert sid1.startswith("ses-") and sid1 != sid2
    assert raw_ses1 != tok_hash1 and raw_ses1 != raw_ses2
    assert raw_csrf1 != csrf_hash1 and raw_csrf1 != raw_csrf2
    assert hmac_digest(secret, raw_ses1) == tok_hash1
    assert hmac_digest(secret, raw_csrf1) == csrf_hash1
    assert hmac_digest(secret, raw_ses2) == tok_hash2
    assert hmac_digest(secret, raw_csrf2) == csrf_hash2

    settings = Settings(auth=AuthSettings(enabled=True, session_secret=secret))
    provider = DatabaseSessionAuthProvider(settings)
    assert isinstance(provider, AuthProviderProtocol)


@pytest.mark.unit
def test_origin_and_csrf_validation_rejects_untrusted_requests() -> None:
    secret = "unit-test-csrf-secret-at-least-32-chars-0123456789"
    settings = Settings(
        app=AppSettings(cors_origins=["http://localhost:5173"]),
        auth=AuthSettings(enabled=True, session_secret=secret),
    )
    _sid, _raw_ses, _th, raw_csrf, csrf_hash = generate_session_secrets(secret)

    # Trusted CORS origin + matching token + matching cookie passes
    valid_req = _build_request(
        headers=[
            (b"origin", b"http://localhost:5173"),
            (b"x-csrf-token", raw_csrf.encode("ascii")),
            (b"cookie", f"resilinet_csrf={raw_csrf}".encode("ascii")),
        ]
    )
    verify_csrf_for_session(valid_req, settings=settings, session_csrf_token_hash=csrf_hash)

    # Untrusted Origin rejected fail-closed
    evil_origin_req = _build_request(
        headers=[
            (b"origin", b"https://evil.example"),
            (b"x-csrf-token", raw_csrf.encode("ascii")),
        ]
    )
    ok, reason = is_trusted_origin(evil_origin_req, settings)
    assert ok is False
    assert reason == "untrusted_origin"
    with pytest.raises(SafetyPolicyViolationError) as exc_origin:
        verify_csrf_for_session(
            evil_origin_req, settings=settings, session_csrf_token_hash=csrf_hash
        )
    assert exc_origin.value.code == "CSRF_VALIDATION_FAILED"

    # WebSocket ws/wss same-origin upgrade accepts corresponding http/https Origin
    ws_conn = HTTPConnection(
        {
            "type": "websocket",
            "scheme": "wss",
            "path": "/ws/v1/events",
            "headers": [
                (b"host", b"soc.internal"),
                (b"origin", b"https://soc.internal"),
            ],
            "query_string": b"",
            "client": ("127.0.0.1", 55001),
            "server": ("soc.internal", 443),
        }
    )
    assert is_trusted_origin(ws_conn, settings)[0] is True

    # Untrusted Referer rejected when Origin absent
    evil_ref_req = _build_request(
        headers=[
            (b"referer", b"https://attacker.example/form"),
            (b"x-csrf-token", raw_csrf.encode("ascii")),
        ]
    )
    assert is_trusted_origin(evil_ref_req, settings)[0] is False

    # Missing CSRF header rejected
    missing_csrf_req = _build_request(headers=[(b"origin", b"http://localhost:5173")])
    with pytest.raises(SafetyPolicyViolationError) as exc_missing:
        verify_csrf_for_session(
            missing_csrf_req, settings=settings, session_csrf_token_hash=csrf_hash
        )
    assert exc_missing.value.details == {"reason_code": "missing_csrf_token"}

    # Wrong CSRF token rejected
    bad_csrf_req = _build_request(
        headers=[
            (b"origin", b"http://localhost:5173"),
            (b"x-csrf-token", b"forged-csrf-token"),
        ]
    )
    with pytest.raises(SafetyPolicyViolationError) as exc_bad:
        verify_csrf_for_session(
            bad_csrf_req, settings=settings, session_csrf_token_hash=csrf_hash
        )
    assert exc_bad.value.details == {"reason_code": "invalid_csrf_token"}

    # Mismatched double-submit CSRF cookie rejected
    mismatch_req = _build_request(
        headers=[
            (b"origin", b"http://localhost:5173"),
            (b"x-csrf-token", raw_csrf.encode("ascii")),
            (b"cookie", b"resilinet_csrf=attacker-cookie-value"),
        ]
    )
    with pytest.raises(SafetyPolicyViolationError) as exc_mismatch:
        verify_csrf_for_session(
            mismatch_req, settings=settings, session_csrf_token_hash=csrf_hash
        )
    assert exc_mismatch.value.details == {"reason_code": "csrf_cookie_mismatch"}


@pytest.mark.unit
async def test_in_memory_login_throttler_backoff_recovery_isolation_and_bounds() -> None:
    clock = _UnitClock(datetime(2026, 12, 9, 15, 0, tzinfo=UTC))
    settings = AuthSettings(
        enabled=False,
        login_max_failed_attempts=3,
        login_ip_max_failed_attempts=6,
        login_attempt_window_seconds=120,
        login_base_cooldown_seconds=15,
        login_max_cooldown_seconds=45,
        login_tracker_max_entries=100,
    )
    throttler = InMemoryLoginThrottler(settings, clock=clock)
    assert normalize_username("  Alice ") == "alice"

    # First 2 failures keep allowed=True, 3rd activates 15s cooldown on normalized pair
    assert (await throttler.record_failure(username="Alice ", client_address="10.1.1.5")).allowed
    assert (await throttler.record_failure(username="alice", client_address="10.1.1.5")).allowed
    third = await throttler.record_failure(username=" ALICE ", client_address="10.1.1.5")
    assert third.allowed is False
    assert third.bucket_scope == "pair"
    assert third.retry_after_seconds == 15

    # Active cooldown denies matching normalized (ip, user) while leaving other IP unblocked
    blocked = await throttler.check(username="alice", client_address="10.1.1.5")
    assert blocked.allowed is False
    assert blocked.retry_after_seconds == 15
    assert (await throttler.check(username="alice", client_address="10.1.1.9")).allowed is True

    # Recover after cooldown expires, then fail once more -> exponential 30s backoff (capped at 45s)
    clock.advance(timedelta(seconds=16))
    assert (await throttler.check(username="alice", client_address="10.1.1.5")).allowed is True
    fourth = await throttler.record_failure(username="alice", client_address="10.1.1.5")
    assert fourth.allowed is False
    assert fourth.retry_after_seconds == 30

    # Window reset prevents permanent lockout, and success clears pair failures
    clock.advance(timedelta(seconds=160))
    assert (await throttler.check(username="alice", client_address="10.1.1.5")).allowed is True
    await throttler.record_failure(username="alice", client_address="10.1.1.5")
    await throttler.record_success(username="Alice", client_address="10.1.1.5")
    after_reset = await throttler.record_failure(username="alice", client_address="10.1.1.5")
    assert after_reset.failure_count == 1

    # Username spraying across distinct usernames trips per-IP bucket threshold=6
    for idx in range(5):
        await throttler.record_failure(username=f"spray-{idx}", client_address="192.0.2.50")
    sixth_ip = await throttler.record_failure(username="spray-5", client_address="192.0.2.50")
    assert sixth_ip.allowed is False
    assert sixth_ip.bucket_scope == "ip"
    ip_blocked = await throttler.check(username="fresh-target", client_address="192.0.2.50")
    assert ip_blocked.allowed is False

    # Bounded tracker memory never exceeds login_tracker_max_entries=100
    for idx in range(130):
        await throttler.record_failure(
            username=f"flood-{idx}",
            client_address=f"198.51.100.{idx % 200}",
        )
    assert len(throttler._buckets) <= 100


@pytest.mark.unit
def test_logging_redaction_masks_cookies_and_session_tokens() -> None:
    redacted = redact_sensitive_fields(
        None,
        "info",
        {
            "event": "auth_check",
            "cookie": "resilinet_session=secret-cookie",
            "csrf_token": "csrf-val",
            "nested": {"session_token": "raw-tok", "session_id": "ses-123"},
        },
    )
    assert redacted["cookie"] == "***REDACTED***"
    assert redacted["csrf_token"] == "***REDACTED***"
    assert redacted["nested"]["session_token"] == "***REDACTED***"
    assert redacted["nested"]["session_id"] == "ses-123"
