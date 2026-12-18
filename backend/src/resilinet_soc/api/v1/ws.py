"""Secured WebSocket endpoint streaming scope-filtered live SOC workflow and incident events."""

import asyncio
from collections.abc import MutableMapping
from typing import Any, cast

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.api.dependencies import AuthenticatedPrincipal, authenticate_connection
from resilinet_soc.audit.repository import (
    _SCOPE_HIERARCHY,
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.auth import DatabaseSessionAuthProvider, is_trusted_origin
from resilinet_soc.core.config import Settings, get_settings
from resilinet_soc.core.logging import get_correlation_id, get_logger
from resilinet_soc.domain.api import WebSocketEventEnvelope
from resilinet_soc.domain.enums import AuditEventType, WebSocketChannel
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.infrastructure.database.models import IncidentORM

ws_router = APIRouter(tags=["WebSocket"])

logger = get_logger(__name__)

_FORBIDDEN_WS_QUERY_KEYS = frozenset(
    {
        "token",
        "session",
        "session_id",
        "session_token",
        "auth",
        "access_token",
        "refresh_token",
        "authorization",
        "api_key",
        "password",
        "csrf",
        "csrf_token",
        "cookie",
    }
)


def _parse_channels(raw_channels: str | None) -> set[WebSocketChannel] | None:
    if not raw_channels:
        return None
    selected: set[WebSocketChannel] = set()
    for part in raw_channels.split(","):
        cleaned = part.strip()
        if cleaned:
            try:
                selected.add(WebSocketChannel(cleaned))
            except ValueError:
                continue
    return selected or None


def _parse_incident_ids(
    incident_id: str | None, incident_ids: str | None
) -> set[str] | None:
    parsed: set[str] = set()
    if incident_id and incident_id.strip():
        parsed.add(incident_id.strip())
    if incident_ids:
        for part in incident_ids.split(","):
            cleaned = part.strip()
            if cleaned:
                parsed.add(cleaned)
    return parsed or None


def _resolve_settings(websocket: WebSocket) -> Settings:
    settings = getattr(websocket.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


def _resolve_audit_repo(websocket: WebSocket) -> SqlAlchemyAuditRepository:
    repo = getattr(websocket.app.state, "audit_repository", None)
    if isinstance(repo, SqlAlchemyAuditRepository):
        return repo
    return SqlAlchemyAuditRepository()


def _resolve_session_factory(
    websocket: WebSocket,
) -> async_sessionmaker[AsyncSession] | None:
    factory = getattr(websocket.app.state, "session_factory", None)
    if factory is None:
        return None
    return cast(async_sessionmaker[AsyncSession], factory)


async def _audit_ws_denial(
    websocket: WebSocket,
    *,
    actor: str,
    reason_code: str,
    incident_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    session_factory = _resolve_session_factory(websocket)
    if session_factory is None:
        return
    audit_repo = _resolve_audit_repo(websocket)
    safe_details: dict[str, Any] = {
        "path": str(websocket.url.path),
        "reason_code": reason_code,
    }
    if details:
        safe_details.update(details)
    try:
        await audit_repo.append_atomic(
            session_factory,
            AuditAppendInput(
                event_type=AuditEventType.AUTHORIZATION_FAILED,
                actor=actor,
                incident_id=incident_id,
                entity_type="websocket",
                entity_id=str(websocket.url.path),
                correlation_id=get_correlation_id(),
                summary=f"WebSocket connection rejected ({reason_code}).",
                details=safe_details,
                access_scope="restricted_audit",
            ),
        )
    except Exception as exc:
        logger.warning(
            "websocket_audit_denial_failed",
            reason_code=reason_code,
            error_type=type(exc).__name__,
        )


async def _revalidate_ws_principal(
    websocket: WebSocket,
    *,
    force_refresh: bool,
) -> tuple[AuthenticatedPrincipal | None, str | None]:
    provider = getattr(websocket.app.state, "auth_provider", None)
    if isinstance(provider, DatabaseSessionAuthProvider):
        principal, _record, reason = await provider.authenticate_with_reason(
            websocket, force_refresh=force_refresh
        )
        return principal, reason
    return await authenticate_connection(websocket)


async def _check_requested_subscriptions(
    *,
    websocket: WebSocket,
    principal: AuthenticatedPrincipal,
    requested_incident_ids: set[str],
) -> tuple[bool, str | None, str | None]:
    """Validate explicit ?incident_id= / ?incident_ids= subscriptions fail-closed."""
    if principal.authorized_incident_ids is not None:
        for req_id in sorted(requested_incident_ids):
            if req_id not in principal.authorized_incident_ids:
                return False, "IDOR_DENIED", req_id

    session_factory = _resolve_session_factory(websocket)
    if session_factory is None:
        return True, None, None

    allowed_scopes = _SCOPE_HIERARCHY[principal.access_scope]
    async with session_factory() as session:
        rows = (
            await session.execute(
                select(IncidentORM.incident_id, IncidentORM.access_scope).where(
                    IncidentORM.incident_id.in_(sorted(requested_incident_ids))
                )
            )
        ).all()
        for inc_id, inc_scope in rows:
            if inc_scope not in allowed_scopes:
                return False, "SCOPE_DENIED", str(inc_id)
    return True, None, None


async def _load_incident_scopes(
    websocket: WebSocket,
    incident_ids: set[str],
) -> dict[str, str]:
    """Batch-fetch authoritative incident access_scope values in one read transaction."""
    if not incident_ids:
        return {}
    session_factory = _resolve_session_factory(websocket)
    if session_factory is None:
        return {}
    async with session_factory() as session:
        rows = (
            await session.execute(
                select(IncidentORM.incident_id, IncidentORM.access_scope).where(
                    IncidentORM.incident_id.in_(sorted(incident_ids))
                )
            )
        ).all()
        await session.rollback()
        return {str(inc_id): str(inc_scope) for inc_id, inc_scope in rows}


async def _is_envelope_authorized(
    *,
    websocket: WebSocket,
    envelope: WebSocketEventEnvelope[dict[str, Any]],
    bus_scope: AccessScope | None,
    principal: AuthenticatedPrincipal,
    allowed_channels: set[WebSocketChannel] | None,
    requested_incident_ids: set[str] | None,
    preloaded_incident_scopes: dict[str, str] | None = None,
) -> bool:
    if allowed_channels is not None and envelope.channel not in allowed_channels:
        return False

    if requested_incident_ids is not None and (
        envelope.incident_id is None or envelope.incident_id not in requested_incident_ids
    ):
        return False

    if principal.authorized_incident_ids is not None:
        if envelope.incident_id is None:
            return False
        if envelope.incident_id not in principal.authorized_incident_ids:
            return False

    allowed_scopes = _SCOPE_HIERARCHY[principal.access_scope]
    if bus_scope is not None and bus_scope not in allowed_scopes:
        return False

    # Verify authoritative incident access_scope in DB when incident_id is known.
    if envelope.incident_id is not None:
        db_scope: str | None
        if (
            preloaded_incident_scopes is not None
            and envelope.incident_id in preloaded_incident_scopes
        ):
            db_scope = preloaded_incident_scopes[envelope.incident_id]
        else:
            session_factory = _resolve_session_factory(websocket)
            db_scope = None
            if session_factory is not None:
                async with session_factory() as session:
                    db_scope = await session.scalar(
                        select(IncidentORM.access_scope).where(
                            IncidentORM.incident_id == envelope.incident_id
                        )
                    )
                    await session.rollback()
        if db_scope is not None:
            return db_scope in allowed_scopes

    # Fail closed if neither explicit bus_scope nor persisted incident scope resolved cleanly.
    effective_scope: AccessScope = bus_scope if bus_scope is not None else "restricted_audit"
    return effective_scope in allowed_scopes


@ws_router.websocket("/ws/v1/events")
async def stream_soc_events(
    websocket: WebSocket,
    channels: str | None = Query(default=None),
    replay_limit: int = Query(default=10, ge=0, le=100),
    incident_id: str | None = Query(default=None),
    incident_ids: str | None = Query(default=None),
) -> None:
    """Stream scope-filtered WebSocketEventEnvelope frames with cookie session validation."""
    settings = _resolve_settings(websocket)

    # 1. Reject session/auth credentials passed inside query parameters (do not log values).
    forbidden_keys = sorted(
        key for key in websocket.query_params if key.lower() in _FORBIDDEN_WS_QUERY_KEYS
    )
    if forbidden_keys:
        await _audit_ws_denial(
            websocket,
            actor="anonymous",
            reason_code="CREDENTIALS_IN_QUERY_FORBIDDEN",
            details={"forbidden_param_keys": forbidden_keys},
        )
        logger.warning("ws_handshake_rejected", reason="credentials_in_query_forbidden")
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Session credentials must never be passed in query parameters.",
        )
        return

    # 2. Validate Origin / Referer against allowed origins to mitigate CSWSH.
    origin_ok, origin_reason = is_trusted_origin(websocket, settings)
    if not origin_ok:
        await _audit_ws_denial(
            websocket,
            actor="anonymous",
            reason_code="CSWSH_ORIGIN_REJECTED",
            details={"origin_reason": origin_reason},
        )
        logger.warning("ws_handshake_rejected", reason=origin_reason or "untrusted_origin")
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Untrusted WebSocket origin.",
        )
        return

    # 3. Fail-closed cookie session authentication prior to websocket.accept().
    principal, failure_reason = await _revalidate_ws_principal(websocket, force_refresh=True)
    if principal is None:
        reason_code = (
            "NO_VERIFIED_AUTH_PROVIDER"
            if failure_reason == "no_verified_auth_provider"
            else (failure_reason or "AUTHENTICATION_REQUIRED").upper()
        )
        await _audit_ws_denial(
            websocket,
            actor="anonymous",
            reason_code=reason_code,
        )
        logger.warning("ws_handshake_rejected", reason=failure_reason or "unauthenticated")
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Authentication required.",
        )
        return

    # 4. Pre-validate explicit incident subscriptions before accepting socket.
    requested_incidents = _parse_incident_ids(incident_id, incident_ids)
    if requested_incidents is not None:
        sub_ok, sub_reason, denied_inc = await _check_requested_subscriptions(
            websocket=websocket,
            principal=principal,
            requested_incident_ids=requested_incidents,
        )
        if not sub_ok:
            await _audit_ws_denial(
                websocket,
                actor=principal.principal_id,
                reason_code=sub_reason or "AUTHORIZATION_FAILED",
                incident_id=denied_inc,
                details={"caller_scope": principal.access_scope},
            )
            logger.warning(
                "ws_subscription_denied",
                principal_id=principal.principal_id,
                reason_code=sub_reason,
                incident_id=denied_inc,
            )
            await websocket.close(
                code=status.WS_1008_POLICY_VIOLATION,
                reason="Unauthorized incident subscription.",
            )
            return

    await websocket.accept()
    bus: InMemoryEventBus | None = getattr(websocket.app.state, "event_bus", None)
    if bus is None:
        bus = InMemoryEventBus()
        websocket.app.state.event_bus = bus

    allowed_channels = _parse_channels(channels)

    # 5. Replay recent events strictly filtered to authorized scope & incidents.
    if replay_limit > 0:
        history = bus.recent_scoped_events(limit=None)
        replay_incident_ids = {
            env.incident_id for env, _scope in history if env.incident_id is not None
        }
        preloaded_scopes = await _load_incident_scopes(websocket, replay_incident_ids)
        authorized_replay: list[WebSocketEventEnvelope[dict[str, Any]]] = []
        for envelope, bus_scope in history:
            if await _is_envelope_authorized(
                websocket=websocket,
                envelope=envelope,
                bus_scope=bus_scope,
                principal=principal,
                allowed_channels=allowed_channels,
                requested_incident_ids=requested_incidents,
                preloaded_incident_scopes=preloaded_scopes,
            ):
                authorized_replay.append(envelope)
        if authorized_replay:
            live_principal, _ = await _revalidate_ws_principal(websocket, force_refresh=True)
            if live_principal is None:
                await websocket.close(
                    code=status.WS_1008_POLICY_VIOLATION,
                    reason="Session expired or revoked.",
                )
                return
            principal = live_principal
            for item in authorized_replay[-replay_limit:]:
                await websocket.send_json(item.model_dump(mode="json"))

    # 6. Stream live events with periodic & pre-delivery session revalidation and disconnect watch.
    reval_interval = settings.auth.ws_revalidation_interval_seconds
    try:
        async with bus.subscribe_scoped(allowed_channels) as queue:
            recv_task: asyncio.Task[MutableMapping[str, Any]] = asyncio.create_task(
                websocket.receive()
            )
            queue_task: asyncio.Task[
                tuple[WebSocketEventEnvelope[dict[str, Any]], AccessScope | None]
            ] = asyncio.create_task(queue.get())
            try:
                while True:
                    done, _ = await asyncio.wait(
                        {recv_task, queue_task},
                        timeout=reval_interval,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        live_principal, _ = await _revalidate_ws_principal(
                            websocket, force_refresh=True
                        )
                        if live_principal is None:
                            await websocket.close(
                                code=status.WS_1008_POLICY_VIOLATION,
                                reason="Session expired or revoked.",
                            )
                            return
                        principal = live_principal
                        continue

                    if recv_task in done:
                        try:
                            client_msg = recv_task.result()
                        except (WebSocketDisconnect, RuntimeError):
                            return
                        if client_msg.get("type") == "websocket.disconnect":
                            return
                        recv_task = asyncio.create_task(websocket.receive())

                    if queue_task in done:
                        envelope, bus_scope = queue_task.result()
                        queue_task = asyncio.create_task(queue.get())

                        live_principal, _ = await _revalidate_ws_principal(
                            websocket, force_refresh=True
                        )
                        if live_principal is None:
                            await websocket.close(
                                code=status.WS_1008_POLICY_VIOLATION,
                                reason="Session expired or revoked.",
                            )
                            return
                        principal = live_principal

                        if await _is_envelope_authorized(
                            websocket=websocket,
                            envelope=envelope,
                            bus_scope=bus_scope,
                            principal=principal,
                            allowed_channels=allowed_channels,
                            requested_incident_ids=requested_incidents,
                        ):
                            await websocket.send_json(envelope.model_dump(mode="json"))
            finally:
                for task in (recv_task, queue_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(recv_task, queue_task, return_exceptions=True)
    except WebSocketDisconnect:
        return
