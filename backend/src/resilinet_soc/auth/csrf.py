"""Origin verification and session-bound CSRF validation guardrails."""

import hmac
from urllib.parse import urlparse

from fastapi import status
from starlette.requests import HTTPConnection

from resilinet_soc.auth.passwords import hmac_digest
from resilinet_soc.core.config import Settings
from resilinet_soc.core.exceptions import SafetyPolicyViolationError


def _extract_origin(raw_value: str) -> str | None:
    cleaned = raw_value.strip().rstrip("/")
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return None


def is_trusted_origin(connection: HTTPConnection, settings: Settings) -> tuple[bool, str | None]:
    """Validate Origin (or Referer when Origin absent) against explicit allowed origins."""
    allowed = {
        origin.rstrip("/").lower()
        for origin in settings.app.cors_origins
        if "*" not in origin
    }
    scheme_lower = connection.url.scheme.lower()
    origin_scheme = {"ws": "http", "wss": "https"}.get(scheme_lower, scheme_lower)
    self_origin = f"{origin_scheme}://{connection.url.netloc.lower()}"
    if connection.url.netloc:
        allowed.add(self_origin)

    raw_origin = connection.headers.get("origin")
    if raw_origin is not None:
        parsed_origin = _extract_origin(raw_origin)
        if parsed_origin is None or parsed_origin not in allowed:
            return False, "untrusted_origin"
        return True, None

    raw_referer = connection.headers.get("referer")
    if raw_referer is not None:
        parsed_referer = _extract_origin(raw_referer)
        if parsed_referer is None or parsed_referer not in allowed:
            return False, "untrusted_referer"
    return True, None


def verify_origin_or_raise(connection: HTTPConnection, settings: Settings) -> None:
    """Reject cross-site Origin/Referer on cookie-authenticated mutations fail-closed."""
    ok, reason = is_trusted_origin(connection, settings)
    if not ok:
        raise SafetyPolicyViolationError(
            "Forbidden: request origin is not permitted.",
            code="CSRF_VALIDATION_FAILED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"reason_code": reason or "untrusted_origin"},
        )


def verify_csrf_for_session(
    connection: HTTPConnection,
    *,
    settings: Settings,
    session_csrf_token_hash: str,
) -> None:
    """Enforce allowed Origin plus synchronizer + double-submit CSRF token validation."""
    verify_origin_or_raise(connection, settings)

    submitted_token = connection.headers.get(settings.auth.csrf_header_name, "").strip()
    if not submitted_token:
        raise SafetyPolicyViolationError(
            "Forbidden: missing CSRF protection token.",
            code="CSRF_VALIDATION_FAILED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"reason_code": "missing_csrf_token"},
        )

    expected_cookie = connection.cookies.get(settings.auth.csrf_cookie_name)
    if expected_cookie is not None and not hmac.compare_digest(
        submitted_token, expected_cookie.strip()
    ):
        raise SafetyPolicyViolationError(
            "Forbidden: CSRF cookie/header mismatch.",
            code="CSRF_VALIDATION_FAILED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"reason_code": "csrf_cookie_mismatch"},
        )

    submitted_hash = hmac_digest(settings.auth.session_secret.get_secret_value(), submitted_token)
    if not hmac.compare_digest(submitted_hash, session_csrf_token_hash):
        raise SafetyPolicyViolationError(
            "Forbidden: invalid CSRF token for active session.",
            code="CSRF_VALIDATION_FAILED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"reason_code": "invalid_csrf_token"},
        )
