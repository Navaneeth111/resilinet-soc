"""Typed WebSocket EventBus with monotonic sequencing and secret/payload redaction."""

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any, Protocol
from uuid import uuid4

from resilinet_soc.audit.repository import AccessScope
from resilinet_soc.core.logging import _redact_mapping
from resilinet_soc.domain.api import WebSocketEventEnvelope
from resilinet_soc.domain.enums import (
    AgentRole,
    LangGraphRouteDecision,
    WebSocketChannel,
    WebSocketEventType,
)

_STRIPPED_RAW_KEYS = frozenset(
    {
        "raw_payload",
        "raw_text",
        "raw_event",
        "credentials",
        "private_key",
        "cookie",
        "cookies",
        "set_cookie",
        "set-cookie",
        "session_token",
        "csrf_token",
        "x-csrf-token",
        "headers",
        "auth_header",
    }
)


def sanitize_websocket_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    """Strip unnecessary raw event payloads and redact secrets before WebSocket broadcast."""
    redacted = _redact_mapping(data)

    def _scrub(obj: Any) -> Any:
        if isinstance(obj, Mapping):
            cleaned: dict[str, Any] = {}
            for key, val in obj.items():
                if str(key).lower() in _STRIPPED_RAW_KEYS:
                    cleaned[str(key)] = "[STRIPPED]"
                else:
                    cleaned[str(key)] = _scrub(val)
            return cleaned
        if isinstance(obj, list):
            return [_scrub(item) for item in obj]
        return obj

    scrubbed = _scrub(redacted)
    return dict(scrubbed) if isinstance(scrubbed, Mapping) else {}


class EventBusProtocol(Protocol):
    """Decoupled publish/subscribe interface for live SOC workflow WebSocket updates."""

    async def publish(
        self,
        *,
        event_type: WebSocketEventType,
        channel: WebSocketChannel,
        payload: Mapping[str, Any],
        incident_id: str | None = None,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]: ...

    def recent_events(
        self,
        *,
        channel: WebSocketChannel | None = None,
        limit: int = 50,
    ) -> list[WebSocketEventEnvelope[dict[str, Any]]]: ...


class InMemoryEventBus:
    """Thread/async-safe in-memory WebSocket EventBus for single-process & test runs."""

    def __init__(self, *, history_size: int = 500) -> None:
        self._lock = asyncio.Lock()
        self._sequence_no = 0
        self._history: deque[
            tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]
        ] = deque(maxlen=history_size)
        self._subscribers: list[
            tuple[
                asyncio.Queue[WebSocketEventEnvelope[dict[str, Any]]],
                set[WebSocketChannel] | None,
            ]
        ] = []
        self._scoped_subscribers: list[
            tuple[
                asyncio.Queue[tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]],
                set[WebSocketChannel] | None,
            ]
        ] = []

    async def publish(
        self,
        *,
        event_type: WebSocketEventType,
        channel: WebSocketChannel,
        payload: Mapping[str, Any],
        incident_id: str | None = None,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        """Sanitize payload, assign monotonic sequence_no, archive, and fan out."""
        safe_payload = sanitize_websocket_payload(payload)
        async with self._lock:
            self._sequence_no += 1
            envelope = WebSocketEventEnvelope[dict[str, Any]](
                event_id=f"wse-{self._sequence_no:06d}-{uuid4().hex[:8]}",
                event_type=event_type,
                channel=channel,
                incident_id=incident_id,
                correlation_id=correlation_id,
                sequence_no=self._sequence_no,
                payload=safe_payload,
            )
            self._history.append((envelope, access_scope))
            for queue, allowed_channels in list(self._subscribers):
                if allowed_channels is None or channel in allowed_channels:
                    queue.put_nowait(envelope)
            for scoped_queue, allowed_channels in list(self._scoped_subscribers):
                if allowed_channels is None or channel in allowed_channels:
                    scoped_queue.put_nowait((envelope, access_scope))
            return envelope

    def recent_events(
        self,
        *,
        channel: WebSocketChannel | None = None,
        limit: int = 50,
    ) -> list[WebSocketEventEnvelope[dict[str, Any]]]:
        """Return recent published envelopes filtered by optional channel."""
        items = (
            [env for env, _scope in self._history if env.channel == channel]
            if channel is not None
            else [env for env, _scope in self._history]
        )
        return items[-max(1, limit) :]

    def recent_scoped_events(
        self,
        *,
        channel: WebSocketChannel | None = None,
        limit: int | None = None,
    ) -> list[tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]]:
        """Return recent published envelopes paired with their internal access scope."""
        items = (
            [(env, scope) for env, scope in self._history if env.channel == channel]
            if channel is not None
            else list(self._history)
        )
        if limit is None:
            return items
        return items[-max(1, limit) :]

    @asynccontextmanager
    async def subscribe(
        self,
        channels: set[WebSocketChannel] | None = None,
    ) -> AsyncIterator[asyncio.Queue[WebSocketEventEnvelope[dict[str, Any]]]]:
        """Subscribe to real-time WebSocketEventEnvelope frames."""
        queue: asyncio.Queue[WebSocketEventEnvelope[dict[str, Any]]] = asyncio.Queue()
        entry = (queue, channels)
        async with self._lock:
            self._subscribers.append(entry)
        try:
            yield queue
        finally:
            async with self._lock:
                if entry in self._subscribers:
                    self._subscribers.remove(entry)

    @asynccontextmanager
    async def subscribe_scoped(
        self,
        channels: set[WebSocketChannel] | None = None,
    ) -> AsyncIterator[
        asyncio.Queue[tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]]
    ]:
        """Subscribe to real-time WebSocketEventEnvelope frames with internal scope tags."""
        queue: asyncio.Queue[
            tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]
        ] = asyncio.Queue()
        entry = (queue, channels)
        async with self._lock:
            self._scoped_subscribers.append(entry)
        try:
            yield queue
        finally:
            async with self._lock:
                if entry in self._scoped_subscribers:
                    self._scoped_subscribers.remove(entry)

    async def publish_event_received(
        self,
        *,
        event_id: str,
        alert_type: str,
        severity: str,
        data_origin: str,
        incident_id: str | None = None,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.EVENT_INGESTED,
            channel=WebSocketChannel.EVENT_PROCESSING,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "event_id": event_id,
                "alert_type": alert_type,
                "severity": severity,
                "data_origin": data_origin,
            },
        )

    async def publish_agent_started(
        self,
        *,
        role: AgentRole,
        incident_id: str | None = None,
        event_id: str | None = None,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.AGENT_STAGE_STARTED,
            channel=WebSocketChannel.AGENT_EXECUTION,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "agent_role": role.value,
                "event_id": event_id,
            },
        )

    async def publish_agent_completed(
        self,
        *,
        role: AgentRole,
        status: str,
        route: LangGraphRouteDecision | None = None,
        incident_id: str | None = None,
        evidence_ids: list[str] | tuple[str, ...] = (),
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.AGENT_STAGE_COMPLETED,
            channel=WebSocketChannel.AGENT_EXECUTION,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "agent_role": role.value,
                "status": status,
                "next_route": route.value if route is not None else None,
                "evidence_count": len(evidence_ids),
            },
        )

    async def publish_investigation_updated(
        self,
        *,
        incident_id: str,
        attack_path_count: int,
        reachable_node_count: int,
        graph_evidence_ids: tuple[str, ...] | list[str] = (),
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.INVESTIGATION_UPDATED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "incident_id": incident_id,
                "attack_path_count": attack_path_count,
                "reachable_node_count": reachable_node_count,
                "graph_evidence_ids": list(graph_evidence_ids),
            },
        )

    async def publish_risk_assessed(
        self,
        *,
        incident_id: str,
        assessment_id: str,
        score: float,
        risk_tier: str,
        evidence_id: str,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.RISK_ASSESSED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "incident_id": incident_id,
                "assessment_id": assessment_id,
                "score": score,
                "risk_tier": risk_tier,
                "evidence_id": evidence_id,
            },
        )

    async def publish_report_generated(
        self,
        *,
        incident_id: str,
        report_id: str,
        language: str,
        audience: str,
        hallucination_rate: float,
        citation_coverage: float,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.REPORT_GENERATED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "incident_id": incident_id,
                "report_id": report_id,
                "language": language,
                "audience": audience,
                "hallucination_rate": hallucination_rate,
                "citation_coverage": citation_coverage,
            },
        )

    async def publish_report_validation_failed(
        self,
        *,
        incident_id: str,
        attempt: int,
        unsupported_claims: int,
        hallucination_rate: float,
        reason: str,
        correlation_id: str | None = None,
        access_scope: AccessScope | None = None,
    ) -> WebSocketEventEnvelope[dict[str, Any]]:
        return await self.publish(
            event_type=WebSocketEventType.REPORT_VALIDATION_FAILED,
            channel=WebSocketChannel.INCIDENT_UPDATES,
            incident_id=incident_id,
            correlation_id=correlation_id,
            access_scope=access_scope,
            payload={
                "incident_id": incident_id,
                "attempt": attempt,
                "unsupported_claims": unsupported_claims,
                "hallucination_rate": hallucination_rate,
                "reason": reason,
            },
        )
