"""Async SQLAlchemy engine, session factory, and schema initialization."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


_engine = None
_session_factory = None


def get_engine():
    global _engine
    if _engine is None:
        settings = get_settings()
        connect_args = {}
        if settings.DATABASE_URL.startswith("sqlite"):
            connect_args = {"check_same_thread": False}
        _engine = create_async_engine(settings.DATABASE_URL, echo=False, connect_args=connect_args)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False, class_=AsyncSession)
    return _session_factory


async def init_db() -> None:
    from app.models import entities  # noqa: F401

    async with get_engine().begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        def _ensure_columns(sync_conn) -> None:
            inspector = inspect(sync_conn)
            if "app_settings" in inspector.get_table_names():
                cols = {c["name"] for c in inspector.get_columns("app_settings")}
                if "redact_sensitive_data" not in cols:
                    sync_conn.execute(
                        text("ALTER TABLE app_settings ADD COLUMN redact_sensitive_data BOOLEAN NOT NULL DEFAULT TRUE")
                    )
                if "max_cpu_percent" not in cols:
                    sync_conn.execute(
                        text("ALTER TABLE app_settings ADD COLUMN max_cpu_percent INTEGER NOT NULL DEFAULT 90")
                    )
                if "gpu_mode" not in cols:
                    sync_conn.execute(
                        text("ALTER TABLE app_settings ADD COLUMN gpu_mode VARCHAR(16) NOT NULL DEFAULT 'auto'")
                    )
                if "browser_view_mode" not in cols:
                    sync_conn.execute(
                        text("ALTER TABLE app_settings ADD COLUMN browser_view_mode VARCHAR(20) NOT NULL DEFAULT 'off'")
                    )

        await conn.run_sync(_ensure_columns)


async def dispose_db() -> None:
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        yield session
