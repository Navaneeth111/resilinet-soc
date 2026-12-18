"""FastAPI application factory and lifespan management."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from resilinet_soc.api.middleware import CorrelationContextMiddleware
from resilinet_soc.api.v1.router import api_v1_router
from resilinet_soc.api.v1.ws import ws_router
from resilinet_soc.audit import SqlAlchemyAuditRepository
from resilinet_soc.auth import DatabaseSessionAuthProvider, InMemoryLoginThrottler
from resilinet_soc.core.config import Settings, get_settings
from resilinet_soc.core.exceptions import register_exception_handlers
from resilinet_soc.core.logging import configure_logging, get_logger
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.infrastructure import create_db_engine, create_session_factory

logger = get_logger(__name__)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    engine = create_db_engine(settings)
    app.state.db_engine = engine
    app.state.session_factory = create_session_factory(engine)
    logger.info(
        "application_startup",
        service=settings.app.name,
        version=settings.app.version,
        environment=settings.app.environment,
        containment_mode=settings.safety.containment_mode,
    )
    try:
        yield
    finally:
        await engine.dispose()
        logger.info("application_shutdown", service=settings.app.name)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.logging)

    app = FastAPI(
        title=resolved_settings.app.name,
        version=resolved_settings.app.version,
        description=(
            "RESILINET-SOC: Autonomous Multi-Agent Threat Triage & "
            "Incident Containment Framework Backend API."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url=f"{resolved_settings.app.api_prefix}/openapi.json",
        lifespan=_lifespan,
    )
    app.state.settings = resolved_settings
    app.state.event_bus = InMemoryEventBus()
    shared_audit_repo = SqlAlchemyAuditRepository()
    app.state.audit_repository = shared_audit_repo
    app.state.auth_provider = (
        DatabaseSessionAuthProvider(resolved_settings, audit_repository=shared_audit_repo)
        if resolved_settings.auth.enabled
        else None
    )
    app.state.login_throttler = InMemoryLoginThrottler(resolved_settings.auth)

    app.add_middleware(CorrelationContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.app.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    app.include_router(api_v1_router, prefix=resolved_settings.app.api_prefix)
    app.include_router(ws_router)
    return app


app = create_app()
