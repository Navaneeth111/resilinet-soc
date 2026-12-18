"""Health-check and dependency readiness API endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from resilinet_soc.api.dependencies import get_app_settings, get_db_engine
from resilinet_soc.core.config import Settings
from resilinet_soc.core.logging import get_correlation_id
from resilinet_soc.domain.api import (
    ApiResponse,
    HealthStatusResponse,
    ReadinessResponse,
    ResponseMeta,
)
from resilinet_soc.domain.enums import HealthState
from resilinet_soc.infrastructure import AsyncEngine, check_all_dependencies

router = APIRouter(prefix="/health", tags=["Health"])


@router.get(
    "",
    response_model=ApiResponse[HealthStatusResponse],
    summary="Service liveness check",
    description="Verify that the RESILINET-SOC API process is running and responsive.",
)
async def liveness_check(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ApiResponse[HealthStatusResponse]:
    """Return immediate process liveness and safety-mode status."""
    return ApiResponse(
        data=HealthStatusResponse(
            service=settings.app.name,
            version=settings.app.version,
            environment=settings.app.environment,
            containment_mode=settings.safety.containment_mode,
            status=HealthState.HEALTHY,
        ),
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )


@router.get(
    "/ready",
    response_model=ApiResponse[ReadinessResponse],
    summary="Infrastructure dependency readiness check",
    description=(
        "Explicitly separates application availability from actual infrastructure "
        "dependency availability (database, cache, and enabled optional services: "
        "Kafka, Ollama, ChromaDB, Neo4j). Returns 503 if any required subsystem fails."
    ),
)
async def readiness_check(
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    engine: Annotated[AsyncEngine, Depends(get_db_engine)],
) -> ApiResponse[ReadinessResponse]:
    """Return detailed readiness separating app liveness from dependency health."""
    components = await check_all_dependencies(settings, engine)

    required_healthy = all(
        comp.status == HealthState.HEALTHY for comp in components if comp.required
    )
    enabled_components = [comp for comp in components if comp.status != HealthState.DISABLED]
    dependencies_ready = all(
        comp.status == HealthState.HEALTHY for comp in enabled_components
    )
    any_degraded = any(comp.status == HealthState.DEGRADED for comp in components)

    if not required_healthy:
        overall = HealthState.UNHEALTHY
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    elif any_degraded:
        overall = HealthState.DEGRADED
    else:
        overall = HealthState.HEALTHY

    return ApiResponse(
        data=ReadinessResponse(
            service=settings.app.name,
            version=settings.app.version,
            application_available=True,
            application_status=HealthState.HEALTHY,
            dependencies_ready=dependencies_ready,
            required_dependencies_healthy=required_healthy,
            status=overall,
            components=components,
        ),
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )
