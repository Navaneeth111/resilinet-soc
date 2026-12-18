"""Cryptographic password hashing and HMAC session/CSRF digest utilities."""

import base64
import hashlib
import hmac
import secrets
from uuid import uuid4

SCRYPT_DEFAULT_N = 16384
SCRYPT_DEFAULT_R = 8
SCRYPT_DEFAULT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MIN_SALT_BYTES = 16

_DUMMY_SCRYPT_SALT = b"resilinet-soc-dummy-salt-0001"
_DUMMY_SCRYPT_DK = hashlib.scrypt(
    b"dummy-timing-normalization-password",
    salt=_DUMMY_SCRYPT_SALT,
    n=SCRYPT_DEFAULT_N,
    r=SCRYPT_DEFAULT_R,
    p=SCRYPT_DEFAULT_P,
    dklen=SCRYPT_DKLEN,
)


def hash_password(
    password: str,
    *,
    n: int = SCRYPT_DEFAULT_N,
    r: int = SCRYPT_DEFAULT_R,
    p: int = SCRYPT_DEFAULT_P,
) -> str:
    """Hash a plaintext password using salted scrypt (baseline N=16384, r=8, p=1, dklen=32)."""
    if not password:
        raise ValueError("Password cannot be empty.")
    if n < 1024 or (n & (n - 1)) != 0:
        raise ValueError("scrypt cost factor n must be a power of 2 >= 1024.")
    if r < SCRYPT_DEFAULT_R or p < SCRYPT_DEFAULT_P:
        raise ValueError("scrypt parameters r and p must meet baseline minimums (r>=8, p>=1).")
    salt = secrets.token_bytes(SCRYPT_MIN_SALT_BYTES)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify plaintext password against persisted scrypt hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected_dk = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except Exception:
        return False
    if (
        n < 1024
        or (n & (n - 1)) != 0
        or r < 1
        or p < 1
        or len(salt) < SCRYPT_MIN_SALT_BYTES
        or len(expected_dk) != SCRYPT_DKLEN
    ):
        return False
    computed_dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected_dk),
    )
    return hmac.compare_digest(computed_dk, expected_dk)


def verify_dummy_password(password: str, *, n: int = SCRYPT_DEFAULT_N) -> None:
    """Normalize timing when rejecting unknown usernames during login."""
    computed = hashlib.scrypt(
        password.encode("utf-8"),
        salt=_DUMMY_SCRYPT_SALT,
        n=n,
        r=SCRYPT_DEFAULT_R,
        p=SCRYPT_DEFAULT_P,
        dklen=SCRYPT_DKLEN,
    )
    hmac.compare_digest(computed, _DUMMY_SCRYPT_DK)


def hmac_digest(secret: str, value: str) -> str:
    """Compute keyed HMAC-SHA256 hex digest for session and CSRF token storage."""
    return hmac.new(
        secret.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_session_secrets(secret: str) -> tuple[str, str, str, str, str]:
    """Generate (session_id, raw_session_token, token_hash, raw_csrf_token, csrf_token_hash).

    Session and CSRF tokens are independently sampled 256-bit secrets; only their HMAC digests
    are persisted server-side.
    """
    session_id = f"ses-{uuid4().hex}"
    raw_session_token = secrets.token_urlsafe(32)
    token_hash = hmac_digest(secret, raw_session_token)
    raw_csrf_token = secrets.token_urlsafe(32)
    csrf_token_hash = hmac_digest(secret, raw_csrf_token)
    return session_id, raw_session_token, token_hash, raw_csrf_token, csrf_token_hash
