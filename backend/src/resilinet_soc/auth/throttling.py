"""Bounded in-memory temporary login throttling (zero external dependencies)."""

import asyncio
import math
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from starlette.requests import Request

from resilinet_soc.core.config import AuthSettings


def normalize_username(raw_username: str) -> str:
    """Normalize username for throttle keying without altering persisted usernames."""
    return raw_username.strip().casefold()[:128]


def resolve_client_address(request: Request) -> str:
    """Extract socket peer host (does not trust spoofable forwarded headers)."""
    if request.client is not None and request.client.host:
        return request.client.host[:128]
    return "unknown"


@dataclass
class _ThrottleBucket:
    failure_count: int
    window_started_at: datetime
    last_attempt_at: datetime
    blocked_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class ThrottleDecision:
    """Evaluated login throttling status for a (client_address, username) attempt."""

    allowed: bool
    normalized_username: str
    client_address: str
    bucket_scope: str | None = None
    failure_count: int = 0
    retry_after_seconds: int = 0


class InMemoryLoginThrottler:
    """Process-local bounded login throttler with exponential cooldown and auto-recovery.

    Concurrency & Multi-Worker Limitations:
    - Protected per-process by an asyncio.Lock; no persistent lockouts are written to DB.
    - State is confined to a single Python worker process (not shared across multiple workers
      when Redis is disabled) and resets upon process restart.
    """

    def __init__(
        self,
        settings: AuthSettings,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = asyncio.Lock()
        self._buckets: OrderedDict[str, _ThrottleBucket] = OrderedDict()

    @staticmethod
    def _pair_key(client_address: str, normalized_username: str) -> str:
        return f"pair:{client_address}:{normalized_username}"

    @staticmethod
    def _ip_key(client_address: str) -> str:
        return f"ip:{client_address}"

    def _evict_if_needed(self, now: datetime) -> None:
        max_entries = self._settings.login_tracker_max_entries
        if len(self._buckets) < max_entries:
            return
        window = timedelta(seconds=self._settings.login_attempt_window_seconds)
        expired_keys = [
            key
            for key, bucket in self._buckets.items()
            if (bucket.blocked_until is None or now >= bucket.blocked_until)
            and (now - bucket.last_attempt_at) >= window
        ]
        for key in expired_keys:
            self._buckets.pop(key, None)
        while len(self._buckets) >= max_entries:
            self._buckets.popitem(last=False)

    def _is_bucket_stale(self, bucket: _ThrottleBucket, now: datetime) -> bool:
        window = timedelta(seconds=self._settings.login_attempt_window_seconds)
        cooldown_done = bucket.blocked_until is None or now >= bucket.blocked_until
        return cooldown_done and (now - bucket.last_attempt_at) >= window

    def _record_bucket_failure(
        self,
        key: str,
        *,
        threshold: int,
        now: datetime,
    ) -> _ThrottleBucket:
        existing = self._buckets.get(key)
        if existing is None or self._is_bucket_stale(existing, now):
            bucket = _ThrottleBucket(
                failure_count=1,
                window_started_at=now,
                last_attempt_at=now,
                blocked_until=None,
            )
            self._evict_if_needed(now)
            self._buckets[key] = bucket
        else:
            existing.failure_count += 1
            existing.last_attempt_at = now
            self._buckets.move_to_end(key)
            bucket = existing

        if bucket.failure_count >= threshold:
            exponent = min(bucket.failure_count - threshold, 16)
            cooldown = min(
                self._settings.login_base_cooldown_seconds * (2**exponent),
                self._settings.login_max_cooldown_seconds,
            )
            bucket.blocked_until = now + timedelta(seconds=cooldown)
        return bucket

    async def check(self, *, username: str, client_address: str) -> ThrottleDecision:
        """Check whether login attempts for (client_address, username) or client IP are cooled."""
        norm_user = normalize_username(username)
        addr = client_address.strip()[:128] or "unknown"
        now = self._clock()
        async with self._lock:
            pair_key = self._pair_key(addr, norm_user)
            ip_key = self._ip_key(addr)
            worst_retry = 0
            worst_scope: str | None = None
            worst_count = 0

            for scope, key in (("pair", pair_key), ("ip", ip_key)):
                bucket = self._buckets.get(key)
                if bucket is None:
                    continue
                if self._is_bucket_stale(bucket, now):
                    self._buckets.pop(key, None)
                    continue
                self._buckets.move_to_end(key)
                if bucket.blocked_until is not None and now < bucket.blocked_until:
                    retry_after = max(1, math.ceil((bucket.blocked_until - now).total_seconds()))
                    if retry_after > worst_retry:
                        worst_retry = retry_after
                        worst_scope = scope
                        worst_count = bucket.failure_count

            if worst_retry > 0:
                return ThrottleDecision(
                    allowed=False,
                    normalized_username=norm_user,
                    client_address=addr,
                    bucket_scope=worst_scope,
                    failure_count=worst_count,
                    retry_after_seconds=worst_retry,
                )
            return ThrottleDecision(
                allowed=True,
                normalized_username=norm_user,
                client_address=addr,
            )

    async def record_failure(self, *, username: str, client_address: str) -> ThrottleDecision:
        """Record an authentication failure and activate exponential cooldown if needed."""
        norm_user = normalize_username(username)
        addr = client_address.strip()[:128] or "unknown"
        now = self._clock()
        async with self._lock:
            pair_bucket = self._record_bucket_failure(
                self._pair_key(addr, norm_user),
                threshold=self._settings.login_max_failed_attempts,
                now=now,
            )
            ip_bucket = self._record_bucket_failure(
                self._ip_key(addr),
                threshold=self._settings.login_ip_max_failed_attempts,
                now=now,
            )

            pair_retry = (
                max(1, math.ceil((pair_bucket.blocked_until - now).total_seconds()))
                if pair_bucket.blocked_until is not None and now < pair_bucket.blocked_until
                else 0
            )
            ip_retry = (
                max(1, math.ceil((ip_bucket.blocked_until - now).total_seconds()))
                if ip_bucket.blocked_until is not None and now < ip_bucket.blocked_until
                else 0
            )
            if ip_retry > pair_retry:
                return ThrottleDecision(
                    allowed=False,
                    normalized_username=norm_user,
                    client_address=addr,
                    bucket_scope="ip",
                    failure_count=ip_bucket.failure_count,
                    retry_after_seconds=ip_retry,
                )
            if pair_retry > 0:
                return ThrottleDecision(
                    allowed=False,
                    normalized_username=norm_user,
                    client_address=addr,
                    bucket_scope="pair",
                    failure_count=pair_bucket.failure_count,
                    retry_after_seconds=pair_retry,
                )
            return ThrottleDecision(
                allowed=True,
                normalized_username=norm_user,
                client_address=addr,
                failure_count=pair_bucket.failure_count,
            )

    async def record_success(self, *, username: str, client_address: str) -> None:
        """Clear pair failure bucket on successful authentication."""
        norm_user = normalize_username(username)
        addr = client_address.strip()[:128] or "unknown"
        async with self._lock:
            self._buckets.pop(self._pair_key(addr, norm_user), None)
