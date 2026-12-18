"""Server-side authentication provider, session lifecycle, password hashing, and CSRF checks."""

from resilinet_soc.auth.csrf import (
    is_trusted_origin,
    verify_csrf_for_session,
    verify_origin_or_raise,
)
from resilinet_soc.auth.passwords import (
    SCRYPT_DEFAULT_N,
    SCRYPT_DEFAULT_P,
    SCRYPT_DEFAULT_R,
    SCRYPT_DKLEN,
    SCRYPT_MIN_SALT_BYTES,
    generate_session_secrets,
    hash_password,
    hmac_digest,
    verify_password,
)
from resilinet_soc.auth.provider import DatabaseSessionAuthProvider
from resilinet_soc.auth.repository import (
    SessionRecord,
    SqlAlchemyAuthRepository,
    UserAccount,
)
from resilinet_soc.auth.service import AuthService, LoginOutcome
from resilinet_soc.auth.throttling import (
    InMemoryLoginThrottler,
    ThrottleDecision,
    normalize_username,
    resolve_client_address,
)

__all__ = [
    "SCRYPT_DEFAULT_N",
    "SCRYPT_DEFAULT_P",
    "SCRYPT_DEFAULT_R",
    "SCRYPT_DKLEN",
    "SCRYPT_MIN_SALT_BYTES",
    "AuthService",
    "DatabaseSessionAuthProvider",
    "InMemoryLoginThrottler",
    "LoginOutcome",
    "SessionRecord",
    "SqlAlchemyAuthRepository",
    "ThrottleDecision",
    "UserAccount",
    "generate_session_secrets",
    "hash_password",
    "hmac_digest",
    "is_trusted_origin",
    "normalize_username",
    "resolve_client_address",
    "verify_csrf_for_session",
    "verify_origin_or_raise",
    "verify_password",
]
