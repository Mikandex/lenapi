"""SQLAlchemy engine and session setup for lenApi applications."""

from contextlib import asynccontextmanager, contextmanager
from collections.abc import Mapping
import math
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker


def _connection_pool_options(
    url: str,
    *,
    connection_max_age: int,
    pool_size: int,
    max_overflow: int,
    pool_timeout: float,
) -> tuple[dict[str, Any], bool]:
    """Build bounded SQLAlchemy pool options and return whether checkins close."""
    if (
        isinstance(connection_max_age, bool)
        or not isinstance(connection_max_age, int)
        or connection_max_age < 0
    ):
        raise ValueError("connection_max_age must be a non-negative integer")
    if isinstance(pool_size, bool) or not isinstance(pool_size, int) or pool_size < 1:
        raise ValueError("pool_size must be a positive integer")
    if isinstance(max_overflow, bool) or not isinstance(max_overflow, int) or max_overflow < 0:
        raise ValueError("max_overflow must be a non-negative integer")
    if (
        isinstance(pool_timeout, bool)
        or not isinstance(pool_timeout, (int, float))
        or not math.isfinite(pool_timeout)
        or pool_timeout <= 0
    ):
        raise ValueError("pool_timeout must be a positive number of seconds")

    parsed_url = make_url(url)
    sqlite_memory = (
        parsed_url.get_backend_name() == "sqlite"
        and parsed_url.database in (None, "", ":memory:")
    )
    options: dict[str, Any] = {"pool_pre_ping": True}

    # An in-memory SQLite database belongs to its connection. Preserve its
    # dialect-selected pool so requests continue to see the same database.
    if sqlite_memory:
        return options, False

    options.update(
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=float(pool_timeout),
        pool_use_lifo=True,
    )
    if connection_max_age == 0:
        # Keep QueuePool's concurrency cap, but physically close the DBAPI
        # connection as soon as a request returns it to the pool.
        return options, True

    options["pool_recycle"] = connection_max_age
    return options, False


class Database:
    """Own a SQLAlchemy engine and create one sync Session per request.

    SQLAlchemy selects the database dialect from the URL. Install the matching
    DBAPI driver for MySQL or PostgreSQL; SQLite uses Python's built-in driver.
    """

    def __init__(
        self,
        url: str = "sqlite:///lenapi.db",
        *,
        engine_options: Mapping[str, Any] | None = None,
        connection_max_age: int = 0,
        pool_size: int = 5,
        max_overflow: int = 0,
        pool_timeout: float = 30,
    ) -> None:
        options, close_on_checkin = _connection_pool_options(
            url,
            connection_max_age=connection_max_age,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
        )
        options.update(engine_options or {})
        if make_url(url).get_backend_name() == "sqlite":
            connect_args = dict(options.get("connect_args", {}))
            connect_args.setdefault("timeout", 30)
            options["connect_args"] = connect_args
            busy_timeout_ms = max(0, int(float(connect_args["timeout"]) * 1000))
        else:
            busy_timeout_ms = None
        self.engine: Engine = create_engine(url, **options)
        if close_on_checkin and "poolclass" not in (engine_options or {}):
            event.listen(self.engine, "checkin", _close_checked_in_connection)
        if self.engine.dialect.name == "sqlite":
            @event.listens_for(self.engine, "connect")
            def enable_sqlite_foreign_keys(connection, _record):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
                cursor.close()
        self.session_factory = sessionmaker(bind=self.engine, class_=Session)
        if self.engine.dialect.name == "sqlite":
            # SQLite creates a file on first connection; create it with Database().
            with self.engine.connect():
                pass

    def session(self) -> Session:
        """Create a session for manual use outside request handlers."""
        return self.session_factory()

    @contextmanager
    def transaction(self):
        """Yield a session that commits on success and rolls back on error.

        Use the yielded session for all related SQLAlchemy operations inside the
        block; do not call ``commit`` manually.
        """
        session = self.session_factory()
        try:
            with session.begin():
                yield session
        finally:
            session.close()

    def close(self) -> None:
        """Dispose the engine's connection pool during application shutdown."""
        self.engine.dispose()


class AsyncDatabase:
    """Async SQLAlchemy engine and request-scoped ``AsyncSession`` factory.

    Install the driver for the chosen database, for example ``aiosqlite`` for
    SQLite, ``asyncpg`` for PostgreSQL, or ``asyncmy`` for MySQL.
    """

    def __init__(
        self,
        url: str,
        *,
        engine_options: Mapping[str, Any] | None = None,
        connection_max_age: int = 0,
        pool_size: int = 5,
        max_overflow: int = 0,
        pool_timeout: float = 30,
    ) -> None:
        options, close_on_checkin = _connection_pool_options(
            url,
            connection_max_age=connection_max_age,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
        )
        options.update(engine_options or {})
        if make_url(url).get_backend_name() == "sqlite":
            connect_args = dict(options.get("connect_args", {}))
            connect_args.setdefault("timeout", 30)
            options["connect_args"] = connect_args
        self.engine: AsyncEngine = create_async_engine(url, **options)
        if close_on_checkin and "poolclass" not in (engine_options or {}):
            event.listen(self.engine.sync_engine, "checkin", _close_checked_in_connection)
        if self.engine.dialect.name == "sqlite":
            busy_timeout_ms = max(0, int(float(connect_args["timeout"]) * 1000))

            @event.listens_for(self.engine.sync_engine, "connect")
            def enable_async_sqlite_pragmas(connection, _record):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
                cursor.close()
        self.session_factory = async_sessionmaker(
            bind=self.engine, class_=AsyncSession, expire_on_commit=False
        )

    def session(self) -> AsyncSession:
        """Create an async session for use with ``async with``."""
        return self.session_factory()

    @asynccontextmanager
    async def transaction(self):
        """Yield an AsyncSession; commit on success and roll back on error."""
        async with self.session_factory() as session:
            async with session.begin():
                yield session

    async def close(self) -> None:
        """Dispose the async connection pool during application shutdown."""
        await self.engine.dispose()


def _close_checked_in_connection(dbapi_connection, connection_record) -> None:
    """Close a returned physical connection while retaining the pool slot."""
    if dbapi_connection is not None:
        connection_record.invalidate()
