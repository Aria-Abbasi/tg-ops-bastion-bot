"""Async SQLite connection management, pragmas, and idempotent migrations."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import aiosqlite

from errors import ConfigurationError

SCHEMA_VERSION = 2
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


class Database:
    """Single-connection SQLite wrapper tuned for a small single-host service."""

    def __init__(self, path: Path | str, schema_path: Path | None = None) -> None:
        self.path = Path(path)
        self.schema_path = schema_path or SCHEMA_PATH
        self._connection: aiosqlite.Connection | None = None
        self._writer_lock = asyncio.Lock()
        self._init_lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self._connection is not None

    async def initialize(self) -> None:
        """Open the database, apply pragmas, and install the schema exactly once."""

        async with self._init_lock:
            if self._connection is not None:
                return
            if str(self.path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = await aiosqlite.connect(str(self.path))
            connection.row_factory = aiosqlite.Row
            await connection.execute("PRAGMA journal_mode=WAL")
            await connection.execute("PRAGMA foreign_keys=ON")
            await connection.execute("PRAGMA busy_timeout=5000")
            await connection.execute("PRAGMA synchronous=NORMAL")
            self._connection = connection
            try:
                await self._apply_schema(connection)
            except Exception:
                await connection.close()
                self._connection = None
                raise

    async def _apply_schema(self, connection: aiosqlite.Connection) -> None:
        cursor = await connection.execute("PRAGMA user_version")
        row = await cursor.fetchone()
        version = int(row[0]) if row else 0
        if version > SCHEMA_VERSION:
            raise ConfigurationError(
                f"database schema version {version} is newer than supported {SCHEMA_VERSION}"
            )
        schema = self.schema_path.read_text(encoding="utf-8")
        await connection.executescript(schema)
        # Version 1 databases predate resolution-delivery tracking. The schema
        # uses CREATE IF NOT EXISTS, so add the column in place for upgrades.
        columns_cursor = await connection.execute("PRAGMA table_info(alerts)")
        columns = {str(row["name"]) for row in await columns_cursor.fetchall()}
        if "resolution_notified_at" not in columns:
            await connection.execute("ALTER TABLE alerts ADD COLUMN resolution_notified_at TEXT")
        await connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        await connection.commit()

    async def close(self) -> None:
        if self._connection is not None:
            await self._connection.close()
            self._connection = None

    def _require_connection(self) -> aiosqlite.Connection:
        if self._connection is None:
            raise ConfigurationError("database is not initialized")
        return self._connection

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> aiosqlite.Cursor:
        connection = self._require_connection()
        return await connection.execute(sql, tuple(params))

    async def executemany(self, sql: str, params: Sequence[Sequence[Any]]) -> aiosqlite.Cursor:
        connection = self._require_connection()
        return await connection.executemany(sql, [tuple(row) for row in params])

    async def fetchone(self, sql: str, params: Sequence[Any] = ()) -> aiosqlite.Row | None:
        cursor = await self.execute(sql, params)
        return await cursor.fetchone()

    async def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[aiosqlite.Row]:
        cursor = await self.execute(sql, params)
        return list(await cursor.fetchall())

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Serialize a write transaction and roll it back on any exception."""

        async with self._writer_lock:
            connection = self._require_connection()
            await connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                await connection.rollback()
                raise
            else:
                await connection.commit()

    async def ping(self) -> bool:
        try:
            row = await self.fetchone("SELECT 1 AS ok")
        except (aiosqlite.Error, ConfigurationError):
            return False
        return bool(row and row["ok"] == 1)

    async def table_names(self) -> list[str]:
        rows = await self.fetchall(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
        return sorted(row["name"] for row in rows)
