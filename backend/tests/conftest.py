"""Shared pytest fixtures for unit and integration tests."""

from collections.abc import AsyncIterator

import httpx
import pytest

from resilinet_soc.core.config import (
    AppSettings,
    DatabaseSettings,
    LoggingSettings,
    Settings,
    clear_settings_cache,
)
from resilinet_soc.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Create isolated in-memory test settings."""
    clear_settings_cache()
    return Settings(
        app=AppSettings(environment="testing", debug=False),
        logging=LoggingSettings(level="WARNING", format="console"),
        database=DatabaseSettings(url="sqlite+aiosqlite:///:memory:"),
    )


@pytest.fixture
async def async_client(test_settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an ASGI AsyncClient with FastAPI lifespan initialized."""
    app = create_app(test_settings)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        yield client
