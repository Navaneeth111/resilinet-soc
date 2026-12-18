"""Integration tests for FastAPI health endpoints, OpenAPI, and error handling."""

import httpx
import pytest
from fastapi import status

from resilinet_soc.core.config import Settings
from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.domain.api import ComponentHealth
from resilinet_soc.domain.enums import HealthState
from resilinet_soc.main import create_app


@pytest.mark.integration
async def test_liveness_endpoint_returns_healthy_envelope(
    async_client: httpx.AsyncClient,
) -> None:
    response = await async_client.get(
        "/api/v1/health",
        headers={"X-Correlation-ID": "req-health-001"},
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.headers["X-Correlation-ID"] == "req-health-001"

    body = response.json()
    assert body["success"] is True
    assert body["data"]["service"] == "RESILINET-SOC"
    assert body["data"]["status"] == "healthy"
    assert body["data"]["containment_mode"] == "simulation"
    assert body["meta"]["correlation_id"] == "req-health-001"


@pytest.mark.integration
async def test_readiness_endpoint_reports_database_healthy_and_disabled_subsystems(
    async_client: httpx.AsyncClient,
) -> None:
    response = await async_client.get("/api/v1/health/ready")
    assert response.status_code == status.HTTP_200_OK

    body = response.json()
    assert body["success"] is True
    assert body["data"]["application_available"] is True
    assert body["data"]["application_status"] == "healthy"
    assert body["data"]["dependencies_ready"] is True
    assert body["data"]["required_dependencies_healthy"] is True
    assert body["data"]["status"] == "healthy"

    by_name = {comp["name"]: comp for comp in body["data"]["components"]}
    assert by_name["database"]["status"] == "healthy"
    assert by_name["database"]["required"] is True
    assert by_name["cache"]["status"] == "healthy"
    assert by_name["kafka"]["status"] == "disabled"
    assert by_name["ollama"]["status"] == "disabled"
    assert by_name["chromadb"]["status"] == "disabled"
    assert by_name["neo4j"]["status"] == "disabled"


@pytest.mark.integration
async def test_readiness_endpoint_returns_503_when_database_fails(
    async_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _unhealthy_db(_engine: object) -> ComponentHealth:
        return ComponentHealth(
            name="database",
            status=HealthState.UNHEALTHY,
            required=True,
            detail="Simulated database outage.",
            latency_ms=1.0,
        )

    monkeypatch.setattr("resilinet_soc.infrastructure.check_database_health", _unhealthy_db)
    response = await async_client.get("/api/v1/health/ready")

    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    body = response.json()
    assert body["data"]["application_available"] is True
    assert body["data"]["application_status"] == "healthy"
    assert body["data"]["dependencies_ready"] is False
    assert body["data"]["required_dependencies_healthy"] is False
    assert body["data"]["status"] == "unhealthy"
    by_name = {comp["name"]: comp for comp in body["data"]["components"]}
    assert by_name["database"]["status"] == "unhealthy"


@pytest.mark.integration
async def test_readiness_distinguishes_degraded_optional_dependency_from_app_availability(
    async_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _degraded_ollama(_settings: object) -> ComponentHealth:
        return ComponentHealth(
            name="ollama",
            status=HealthState.DEGRADED,
            required=False,
            detail="Ollama endpoint unreachable.",
            latency_ms=5.0,
        )

    monkeypatch.setattr("resilinet_soc.infrastructure.check_ollama_health", _degraded_ollama)
    response = await async_client.get("/api/v1/health/ready")

    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["data"]["application_available"] is True
    assert body["data"]["required_dependencies_healthy"] is True
    assert body["data"]["dependencies_ready"] is False
    assert body["data"]["status"] == "degraded"


@pytest.mark.integration
async def test_openapi_schema_and_standardized_404_error(
    async_client: httpx.AsyncClient,
) -> None:
    schema_resp = await async_client.get("/api/v1/openapi.json")
    assert schema_resp.status_code == status.HTTP_200_OK
    paths = schema_resp.json()["paths"]
    assert "/api/v1/health" in paths
    assert "/api/v1/health/ready" in paths

    missing_resp = await async_client.get("/api/v1/nonexistent")
    assert missing_resp.status_code == status.HTTP_404_NOT_FOUND
    err_body = missing_resp.json()
    assert err_body["success"] is False
    assert err_body["error"]["code"] == "HTTP_404"
    assert err_body["meta"]["correlation_id"] is not None


@pytest.mark.integration
async def test_domain_exception_handler_returns_structured_error(
    test_settings: Settings,
) -> None:
    app = create_app(test_settings)

    @app.get("/api/v1/_test-not-found")
    async def _raise_not_found() -> None:
        raise ResourceNotFoundError("Incident not found.", details={"incident_id": "inc-404"})

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/api/v1/_test-not-found")

    assert resp.status_code == status.HTTP_404_NOT_FOUND
    body = resp.json()
    assert body["success"] is False
    assert body["error"]["code"] == "RESOURCE_NOT_FOUND"
    assert body["error"]["details"] == {"incident_id": "inc-404"}
