"""Infrastructure adapters and health probe utilities."""

import asyncio
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from resilinet_soc.core.config import Settings
from resilinet_soc.domain.api import ComponentHealth
from resilinet_soc.domain.enums import HealthState
from resilinet_soc.infrastructure.database.session import (
    create_db_engine,
    create_session_factory,
)

__all__ = [
    "AsyncEngine",
    "check_all_dependencies",
    "check_database_health",
    "check_ollama_health",
    "create_db_engine",
    "create_session_factory",
]


async def check_database_health(engine: AsyncEngine) -> ComponentHealth:
    """Verify relational database connectivity using SELECT 1."""
    started = time.perf_counter()
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return ComponentHealth(
            name="database",
            status=HealthState.HEALTHY,
            required=True,
            detail="Relational database connection verified.",
            latency_ms=latency_ms,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return ComponentHealth(
            name="database",
            status=HealthState.UNHEALTHY,
            required=True,
            detail=f"Database check failed: {type(exc).__name__}",
            latency_ms=latency_ms,
        )


async def _probe_tcp(host: str, port: int, timeout: float = 1.5) -> tuple[bool, float, str | None]:
    started = time.perf_counter()
    try:
        conn = asyncio.open_connection(host, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True, round((time.perf_counter() - started) * 1000, 2), None
    except Exception as exc:
        return False, round((time.perf_counter() - started) * 1000, 2), type(exc).__name__


async def check_ollama_health(settings: Settings) -> ComponentHealth:
    """Probe local Ollama HTTP endpoint when enabled."""
    if not settings.ollama.enabled:
        return ComponentHealth(
            name="ollama",
            status=HealthState.DISABLED,
            required=False,
            detail="Disabled by configuration.",
        )

    started = time.perf_counter()
    url = f"{settings.ollama.base_url.rstrip('/')}/api/tags"
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(url)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        if resp.status_code == 200:
            return ComponentHealth(
                name="ollama",
                status=HealthState.HEALTHY,
                required=False,
                detail="Ollama endpoint reachable.",
                latency_ms=latency_ms,
            )
        return ComponentHealth(
            name="ollama",
            status=HealthState.DEGRADED,
            required=False,
            detail=f"Unexpected HTTP status {resp.status_code} from Ollama.",
            latency_ms=latency_ms,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return ComponentHealth(
            name="ollama",
            status=HealthState.DEGRADED,
            required=False,
            detail=f"Ollama probe failed: {type(exc).__name__}",
            latency_ms=latency_ms,
        )


async def _check_tcp_component(
    *,
    name: str,
    enabled: bool,
    host: str,
    port: int,
    description: str,
) -> ComponentHealth:
    if not enabled:
        return ComponentHealth(
            name=name,
            status=HealthState.DISABLED,
            required=False,
            detail="Disabled by configuration.",
        )
    ok, latency_ms, err = await _probe_tcp(host, port)
    return ComponentHealth(
        name=name,
        status=HealthState.HEALTHY if ok else HealthState.DEGRADED,
        required=False,
        detail=f"{description} reachable." if ok else f"{description} unreachable ({err}).",
        latency_ms=latency_ms,
    )


async def _check_cache_health(settings: Settings) -> ComponentHealth:
    if settings.cache.backend == "memory":
        return ComponentHealth(
            name="cache",
            status=HealthState.HEALTHY,
            required=True,
            detail="In-memory TTL cache active.",
            latency_ms=0.0,
        )
    redis_parsed = urlparse(settings.cache.redis_url.get_secret_value())
    redis_host = redis_parsed.hostname or "localhost"
    redis_port = redis_parsed.port or 6379
    ok, latency_ms, err = await _probe_tcp(redis_host, redis_port)
    return ComponentHealth(
        name="cache",
        status=HealthState.HEALTHY if ok else HealthState.UNHEALTHY,
        required=True,
        detail="Redis endpoint reachable." if ok else f"Redis unreachable ({err}).",
        latency_ms=latency_ms,
    )


def _check_chroma_persistent_path(persist_directory: str) -> ComponentHealth:
    started = time.perf_counter()
    try:
        path = Path(persist_directory)
        path.mkdir(parents=True, exist_ok=True)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return ComponentHealth(
            name="chromadb",
            status=HealthState.HEALTHY,
            required=False,
            detail=f"Persistent storage path accessible: {persist_directory}",
            latency_ms=latency_ms,
        )
    except OSError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return ComponentHealth(
            name="chromadb",
            status=HealthState.DEGRADED,
            required=False,
            detail=f"ChromaDB storage path inaccessible ({type(exc).__name__}).",
            latency_ms=latency_ms,
        )


async def check_all_dependencies(settings: Settings, engine: AsyncEngine) -> list[ComponentHealth]:
    """Run readiness checks across database, cache, and optional SOC subsystems."""
    db_health = await check_database_health(engine)
    cache_health = await _check_cache_health(settings)

    kafka_first = settings.kafka.bootstrap_servers.split(",")[0].strip()
    kafka_host, _, kafka_port_str = kafka_first.partition(":")
    kafka_port = int(kafka_port_str) if kafka_port_str.isdigit() else 9092

    neo4j_parsed = urlparse(settings.neo4j.uri)
    neo4j_host = neo4j_parsed.hostname or "localhost"
    neo4j_port = neo4j_parsed.port or 7687

    chroma_health = (
        ComponentHealth(
            name="chromadb",
            status=HealthState.DISABLED,
            required=False,
            detail="Disabled by configuration; dependency not probed.",
        )
        if not settings.chroma.enabled
        else (
            _check_chroma_persistent_path(settings.chroma.persist_directory)
            if settings.chroma.mode == "persistent"
            else await _check_tcp_component(
                name="chromadb",
                enabled=True,
                host=settings.chroma.host,
                port=settings.chroma.port,
                description="ChromaDB server",
            )
        )
    )

    kafka_health, neo4j_health, ollama_health = await asyncio.gather(
        _check_tcp_component(
            name="kafka",
            enabled=settings.kafka.enabled,
            host=kafka_host,
            port=kafka_port,
            description="Kafka broker",
        ),
        _check_tcp_component(
            name="neo4j",
            enabled=settings.neo4j.enabled,
            host=neo4j_host,
            port=neo4j_port,
            description="Neo4j Bolt endpoint",
        ),
        check_ollama_health(settings),
    )

    return [db_health, cache_health, kafka_health, ollama_health, chroma_health, neo4j_health]
