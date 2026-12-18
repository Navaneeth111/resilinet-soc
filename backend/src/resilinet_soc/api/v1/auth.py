"""Authentication, HttpOnly cookie session status, CSRF validation, and revocation routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.api.dependencies import (
    AuthenticatedPrincipal,
    get_app_settings,
    get_audit_repository,
    get_current_principal,
    get_session_factory,
)
from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.auth import (
    DatabaseSessionAuthProvider,
    InMemoryLoginThrottler,
    SessionRecord,
    resolve_client_address,
    verify_csrf_for_session,
    verify_origin_or_raise,
)
from resilinet_soc.core.config import Settings
from resilinet_soc.core.exceptions import (
    AuthenticationRequiredError,
    LoginThrottledError,
    SafetyPolicyViolationError,
)
from resilinet_soc.core.logging import get_correlation_id
from resilinet_soc.domain.api import (
    ApiResponse,
    AuthLoginRequest,
    AuthLogoutResponse,
    AuthSessionResponse,
    ResponseMeta,
)
from resilinet_soc.domain.enums import AuditEventType

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _require_session_provider(request: Request) -> DatabaseSessionAuthProvider:
    provider = getattr(request.app.state, "auth_provider", None)
    if not isinstance(provider, DatabaseSessionAuthProvider):
        raise AuthenticationRequiredError(
            "Authentication required: no verified server-side authentication provider "
            "is configured.",
            details={"reason": "no_verified_auth_provider"},
        )
    return provider


def _get_login_throttler(
    request: Request, settings: Settings
) -> InMemoryLoginThrottler:
    throttler = getattr(request.app.state, "login_throttler", None)
    if isinstance(throttler, InMemoryLoginThrottler):
        return throttler
    created = InMemoryLoginThrottler(settings.auth)
    request.app.state.login_throttler = created
    return created


def _to_session_response(
    record: SessionRecord,
    *,
    settings: Settings,
) -> AuthSessionResponse:
    return AuthSessionResponse(
        authenticated=True,
        principal_id=record.user_id,
        username=record.username,
        display_name=record.display_name,
        access_scope=record.access_scope,
        authorized_incident_ids=(
            sorted(record.authorized_incident_ids)
            if record.authorized_incident_ids is not None
            else None
        ),
        auth_mechanism=record.auth_mechanism,
        session_id=record.session_id,
        issued_at=record.issued_at,
        idle_expires_at=record.idle_expires_at,
        expires_at=record.expires_at,
        csrf_header_name=settings.auth.csrf_header_name,
        csrf_cookie_name=settings.auth.csrf_cookie_name,
    )


def _set_auth_cookies(
    response: Response,
    request: Request,
    settings: Settings,
    *,
    raw_session_token: str,
    raw_csrf_token: str,
) -> None:
    secure_flag = settings.auth.effective_cookie_secure(
        settings.app.environment,
        request_scheme=request.url.scheme,
    )
    response.set_cookie(
        key=settings.auth.cookie_name,
        value=raw_session_token,
        max_age=settings.auth.session_ttl_seconds,
        path=settings.auth.cookie_path,
        domain=settings.auth.cookie_domain,
        secure=secure_flag,
        httponly=True,
        samesite=settings.auth.cookie_samesite,
    )
    response.set_cookie(
        key=settings.auth.csrf_cookie_name,
        value=raw_csrf_token,
        max_age=settings.auth.session_ttl_seconds,
        path=settings.auth.cookie_path,
        domain=settings.auth.cookie_domain,
        secure=secure_flag,
        httponly=False,
        samesite=settings.auth.cookie_samesite,
    )


def _clear_auth_cookies(response: Response, request: Request, settings: Settings) -> None:
    secure_flag = settings.auth.effective_cookie_secure(
        settings.app.environment,
        request_scheme=request.url.scheme,
    )
    response.delete_cookie(
        key=settings.auth.cookie_name,
        path=settings.auth.cookie_path,
        domain=settings.auth.cookie_domain,
        secure=secure_flag,
        httponly=True,
        samesite=settings.auth.cookie_samesite,
    )
    response.delete_cookie(
        key=settings.auth.csrf_cookie_name,
        path=settings.auth.cookie_path,
        domain=settings.auth.cookie_domain,
        secure=secure_flag,
        httponly=False,
        samesite=settings.auth.cookie_samesite,
    )


async def _verify_origin_with_audit(
    *,
    request: Request,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    audit_repo: SqlAlchemyAuditRepository,
    actor: str,
    entity_id: str,
) -> None:
    try:
        verify_origin_or_raise(request, settings)
    except SafetyPolicyViolationError as exc:
        reason_code = (
            exc.details.get("reason_code")
            if isinstance(exc.details, dict)
            else "untrusted_origin"
        )
        await audit_repo.append_atomic(
            session_factory,
            AuditAppendInput(
                event_type=AuditEventType.AUTHORIZATION_FAILED,
                actor=actor,
                entity_type="auth_csrf",
                entity_id=entity_id,
                correlation_id=get_correlation_id(),
                summary=f"Origin check failed on '{request.url.path}': {reason_code}.",
                details={"path": str(request.url.path), "reason_code": reason_code},
                access_scope="restricted_audit",
            ),
        )
        raise


async def _verify_csrf_with_audit(
    *,
    request: Request,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    audit_repo: SqlAlchemyAuditRepository,
    principal: AuthenticatedPrincipal,
    session_record: SessionRecord,
) -> None:
    try:
        verify_csrf_for_session(
            request,
            settings=settings,
            session_csrf_token_hash=session_record.csrf_token_hash,
        )
    except SafetyPolicyViolationError as exc:
        reason_code = (
            exc.details.get("reason_code")
            if isinstance(exc.details, dict)
            else "csrf_validation_failed"
        )
        await audit_repo.append_atomic(
            session_factory,
            AuditAppendInput(
                event_type=AuditEventType.AUTHORIZATION_FAILED,
                actor=principal.principal_id,
                entity_type="auth_csrf",
                entity_id=session_record.session_id,
                correlation_id=get_correlation_id(),
                summary=(
                    f"CSRF check failed on '{request.url.path}' for session "
                    f"'{session_record.session_id}': {reason_code}."
                ),
                details={
                    "path": str(request.url.path),
                    "session_id": session_record.session_id,
                    "reason_code": reason_code,
                },
                access_scope="restricted_audit",
            ),
        )
        raise


@router.post(
    "/login",
    response_model=ApiResponse[AuthSessionResponse],
    summary="Authenticate and establish HttpOnly session cookie",
    description=(
        "Verifies username/password against salted server scrypt hashes, applies temporary "
        "in-memory login throttling on repeated failures, and sets an HttpOnly session "
        "cookie plus a JS-readable anti-CSRF cookie. Never returns secrets or CSRF plaintext "
        "in JSON."
    ),
)
async def login(
    payload: AuthLoginRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[AuthSessionResponse]:
    """Issue verified server-side session and JS-readable CSRF cookies."""
    provider = _require_session_provider(request)
    corr_id = get_correlation_id()
    await _verify_origin_with_audit(
        request=request,
        settings=settings,
        session_factory=session_factory,
        audit_repo=audit_repo,
        actor=payload.username.strip()[:128] or "anonymous",
        entity_id="/api/v1/auth/login",
    )

    throttler = _get_login_throttler(request, settings)
    client_addr = resolve_client_address(request)
    throttle_decision = await throttler.check(
        username=payload.username, client_address=client_addr
    )
    if not throttle_decision.allowed:
        await audit_repo.append_atomic(
            session_factory,
            AuditAppendInput(
                event_type=AuditEventType.AUTH_LOGIN_THROTTLED,
                actor=throttle_decision.normalized_username or "anonymous",
                entity_type="auth_login_throttle",
                entity_id=throttle_decision.bucket_scope or "pair",
                correlation_id=corr_id,
                summary=(
                    f"Temporary login throttling active ({throttle_decision.bucket_scope}) "
                    f"for client '{throttle_decision.client_address}'."
                ),
                details={
                    "username_normalized": throttle_decision.normalized_username,
                    "client_address": throttle_decision.client_address,
                    "scope": throttle_decision.bucket_scope,
                    "failure_count": throttle_decision.failure_count,
                    "retry_after_seconds": throttle_decision.retry_after_seconds,
                },
                access_scope="restricted_audit",
            ),
        )
        raise LoginThrottledError(
            "Too many failed authentication attempts. Please try again later.",
            details={
                "reason": "login_throttled",
                "retry_after_seconds": throttle_decision.retry_after_seconds,
            },
            headers={"Retry-After": str(throttle_decision.retry_after_seconds)},
        )

    outcome = await provider.service.login(
        session_factory,
        username=payload.username,
        password=payload.password,
        correlation_id=corr_id,
    )
    if outcome is None:
        after_fail = await throttler.record_failure(
            username=payload.username, client_address=client_addr
        )
        if not after_fail.allowed:
            await audit_repo.append_atomic(
                session_factory,
                AuditAppendInput(
                    event_type=AuditEventType.AUTH_LOGIN_THROTTLED,
                    actor=after_fail.normalized_username or "anonymous",
                    entity_type="auth_login_throttle",
                    entity_id=after_fail.bucket_scope or "pair",
                    correlation_id=corr_id,
                    summary=(
                        f"Login cooldown activated ({after_fail.bucket_scope}) after "
                        f"{after_fail.failure_count} failed attempts."
                    ),
                    details={
                        "username_normalized": after_fail.normalized_username,
                        "client_address": after_fail.client_address,
                        "scope": after_fail.bucket_scope,
                        "failure_count": after_fail.failure_count,
                        "retry_after_seconds": after_fail.retry_after_seconds,
                    },
                    access_scope="restricted_audit",
                ),
            )
        raise AuthenticationRequiredError(
            "Authentication failed: invalid username or password.",
            details={"reason": "invalid_credentials"},
        )

    await throttler.record_success(username=payload.username, client_address=client_addr)
    _set_auth_cookies(
        response,
        request,
        settings,
        raw_session_token=outcome.raw_session_token,
        raw_csrf_token=outcome.raw_csrf_token,
    )
    return ApiResponse(
        data=_to_session_response(outcome.session, settings=settings),
        meta=ResponseMeta(correlation_id=corr_id),
    )


@router.get(
    "/me",
    response_model=ApiResponse[AuthSessionResponse],
    summary="Inspect active authenticated principal and session status",
    description=(
        "Fails closed with 401 when unconfigured, anonymous, expired, or revoked. "
        "Returns non-secret principal metadata, expiry bounds, and CSRF cookie/header names "
        "(never returns plaintext session or CSRF tokens)."
    ),
)
async def get_auth_me(
    request: Request,
    _principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ApiResponse[AuthSessionResponse]:
    """Return active session status for the verified cookie principal."""
    provider = _require_session_provider(request)
    resolved_principal, record, reason = await provider.authenticate_with_reason(request)
    if resolved_principal is None or record is None:
        raise AuthenticationRequiredError(
            "Authentication required: active session is missing, expired, or revoked.",
            details={"reason": reason or "invalid_or_missing_credentials"},
        )
    return ApiResponse(
        data=_to_session_response(record, settings=settings),
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )


@router.post(
    "/logout",
    response_model=ApiResponse[AuthLogoutResponse],
    summary="Revoke current session and clear session cookies",
    description=(
        "Requires an authenticated cookie session and valid X-CSRF-Token header. "
        "Immediately revokes the session server-side and clears auth cookies."
    ),
)
async def logout(
    request: Request,
    response: Response,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[AuthLogoutResponse]:
    """Logout caller by revoking the server session row with CSRF verification."""
    provider = _require_session_provider(request)
    _, record, reason = await provider.authenticate_with_reason(request)
    if record is None:
        raise AuthenticationRequiredError(
            "Authentication required: active session is missing, expired, or revoked.",
            details={"reason": reason or "invalid_or_missing_credentials"},
        )

    await _verify_csrf_with_audit(
        request=request,
        settings=settings,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        session_record=record,
    )

    corr_id = get_correlation_id()
    revocation_reason = await provider.service.revoke_session(
        session_factory,
        session_id=record.session_id,
        actor=principal.principal_id,
        reason="user_logout",
        correlation_id=corr_id,
    )
    _clear_auth_cookies(response, request, settings)
    return ApiResponse(
        data=AuthLogoutResponse(
            revoked=True,
            session_id=record.session_id,
            reason=revocation_reason,
        ),
        meta=ResponseMeta(correlation_id=corr_id),
    )


@router.post(
    "/sessions/{session_id}/revoke",
    response_model=ApiResponse[AuthLogoutResponse],
    summary="Revoke a session server-side by ID",
    description=(
        "Requires authenticated cookie session and X-CSRF-Token. Callers may revoke their "
        "own sessions; principals with admin scope may revoke any session."
    ),
)
async def revoke_session_by_id(
    session_id: str,
    request: Request,
    response: Response,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[AuthLogoutResponse]:
    """Explicit server-side session revocation endpoint protected by CSRF and RBAC checks."""
    provider = _require_session_provider(request)
    _, caller_record, reason = await provider.authenticate_with_reason(request)
    if caller_record is None:
        raise AuthenticationRequiredError(
            "Authentication required: active session is missing, expired, or revoked.",
            details={"reason": reason or "invalid_or_missing_credentials"},
        )

    await _verify_csrf_with_audit(
        request=request,
        settings=settings,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        session_record=caller_record,
    )

    corr_id = get_correlation_id()
    revocation_reason = await provider.service.revoke_session(
        session_factory,
        session_id=session_id,
        actor=principal.principal_id,
        caller_user_id=principal.principal_id,
        caller_scope=principal.access_scope,
        reason="explicit_revocation",
        correlation_id=corr_id,
    )
    if session_id == caller_record.session_id:
        _clear_auth_cookies(response, request, settings)
    return ApiResponse(
        data=AuthLogoutResponse(
            revoked=True,
            session_id=session_id,
            reason=revocation_reason,
        ),
        meta=ResponseMeta(correlation_id=corr_id),
    )
