"""Async SQLAlchemy engine, session factory, and transaction management."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from resilinet_soc.core.config import Settings


def _configure_sqlite_pragma(
    dbapi_connection: Any, _connection_record: Any, *, enable_wal: bool
) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=15000")
    if enable_wal:
        cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def create_db_engine(settings: Settings) -> AsyncEngine:
    """Create the async SQLAlchemy engine configured for SQLite or PostgreSQL."""
    db_url = settings.database.url
    if settings.database.is_sqlite:
        is_memory = ":memory:" in db_url
        if not is_memory and db_url.startswith("sqlite+aiosqlite:///"):
            raw_path = db_url.removeprefix("sqlite+aiosqlite:///")
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        kwargs: dict[str, Any] = {
            "echo": settings.database.echo,
            "connect_args": {"check_same_thread": False, "timeout": 15.0},
        }
        if is_memory:
            kwargs["poolclass"] = StaticPool
        engine = create_async_engine(db_url, **kwargs)
        event.listen(
            engine.sync_engine,
            "connect",
            lambda conn, rec: _configure_sqlite_pragma(conn, rec, enable_wal=not is_memory),
        )
        return engine

    return create_async_engine(
        db_url,
        echo=settings.database.echo,
        pool_size=settings.database.pool_size,
        max_overflow=settings.database.max_overflow,
        pool_pre_ping=True,
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create a typed async session factory bound to the given engine."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


@asynccontextmanager
async def transaction_scope(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Provide an atomic database session that commits or rolls back automatically."""
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
