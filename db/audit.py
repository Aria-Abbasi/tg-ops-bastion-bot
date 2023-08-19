"""Audit log and short-lived pending action repositories."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from db.database import Database
from errors import PendingActionError
from text import compact_excerpt, redact

AUDIT_ROLES = frozenset({"unknown", "viewer", "operator", "system"})


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(UTC)


def isoformat(value: datetime) -> str:
    """Canonical UTC ISO representation used across the database."""

    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class AuditEntry:
    id: int
    ts: str
    user_id: int
    username: str
    role: str
    action: str
    target: str | None
    totp_verified: bool
    success: bool
    status_code: int | None
    output_excerpt: str
    correlation_id: str

    @property
    def when(self) -> datetime:
        return parse_iso(self.ts)


@dataclass(frozen=True)
class AuditPage:
    entries: tuple[AuditEntry, ...]
    page: int
    pages: int
    total: int


@dataclass(frozen=True)
class PendingAction:
    id: int
    user_id: int
    role: str
    action: str
    target: str
    preconditions: dict[str, Any]
    summary: str
    created_at: str
    expires_at: str
    consumed_at: str | None
    attempts: int

    @property
    def expires_at_dt(self) -> datetime:
        return parse_iso(self.expires_at)

    @property
    def is_consumed(self) -> bool:
        return self.consumed_at is not None


@dataclass(frozen=True)
class IssuedPendingAction:
    token: str
    pending: PendingAction


def hash_token(token: str) -> str:
    """Store only a digest of random action tokens."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_totp_code(user_id: int, code: str) -> str:
    """Key used codes by user so a code cannot be submitted twice."""

    digest = hashlib.sha256(f"{user_id}:{code}".encode()).hexdigest()
    return digest


class AuditRepository:
    """Append-only audit log with paginated reads."""

    def __init__(self, database: Database, clock=utc_now) -> None:
        self.database = database
        self.clock = clock

    async def record(
        self,
        *,
        user_id: int,
        username: str | None,
        role: str,
        action: str,
        target: str | None = None,
        totp_verified: bool = False,
        success: bool,
        status_code: int | None = None,
        output: str | None = None,
        correlation_id: str | None = None,
        now: datetime | None = None,
    ) -> str:
        timestamp = isoformat(now or self.clock())
        identifier = correlation_id or str(uuid.uuid4())
        safe_role = role if role in AUDIT_ROLES else "unknown"
        safe_username = redact(username or "", 64)
        safe_target = redact(target or "", 200)
        excerpt = ""
        if output:
            excerpt = compact_excerpt(redact(output, 800), 400)
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                INSERT INTO audit_log (
                    ts, user_id, username, role, action, target, totp_verified,
                    success, status_code, output_excerpt, correlation_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    int(user_id),
                    safe_username,
                    safe_role,
                    redact(action, 120),
                    safe_target,
                    1 if totp_verified else 0,
                    1 if success else 0,
                    status_code,
                    excerpt,
                    identifier,
                ),
            )
        return identifier

    async def count(self) -> int:
        row = await self.database.fetchone("SELECT COUNT(*) AS total FROM audit_log")
        return int(row["total"]) if row else 0

    async def page(self, page: int, page_size: int = 8) -> AuditPage:
        size = max(1, page_size)
        total = await self.count()
        pages = max(1, math.ceil(total / size))
        clamped = min(max(0, page), pages - 1)
        rows = await self.database.fetchall(
            """
            SELECT * FROM audit_log
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (size, clamped * size),
        )
        entries = tuple(self._row_to_entry(row) for row in rows)
        return AuditPage(entries=entries, page=clamped, pages=pages, total=total)

    async def find_by_correlation(self, correlation_id: str) -> AuditEntry | None:
        row = await self.database.fetchone(
            "SELECT * FROM audit_log WHERE correlation_id = ? ORDER BY id DESC LIMIT 1",
            (correlation_id,),
        )
        if row is None:
            return None
        return self._row_to_entry(row)

    async def last_container_action(self, target: str) -> AuditEntry | None:
        """Return the newest successful lifecycle action for a container."""

        actions = ("container.start", "container.stop", "container.restart")
        placeholders = ", ".join("?" for _ in actions)
        row = await self.database.fetchone(
            f"""
            SELECT * FROM audit_log
            WHERE target = ? AND action IN ({placeholders}) AND success = 1
            ORDER BY id DESC
            LIMIT 1
            """,
            (target, *actions),
        )
        if row is None:
            return None
        return self._row_to_entry(row)

    @staticmethod
    def _row_to_entry(row: Any) -> AuditEntry:
        return AuditEntry(
            id=int(row["id"]),
            ts=str(row["ts"]),
            user_id=int(row["user_id"]),
            username=str(row["username"] or ""),
            role=str(row["role"]),
            action=str(row["action"]),
            target=row["target"],
            totp_verified=bool(row["totp_verified"]),
            success=bool(row["success"]),
            status_code=row["status_code"],
            output_excerpt=str(row["output_excerpt"] or ""),
            correlation_id=str(row["correlation_id"]),
        )


class PendingActionRepository:
    """Persistence for confirmation tokens bound to one actor and action."""

    def __init__(self, database: Database, clock=utc_now) -> None:
        self.database = database
        self.clock = clock

    async def create(
        self,
        *,
        user_id: int,
        role: str,
        action: str,
        target: str,
        preconditions: dict[str, Any],
        summary: str,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> IssuedPendingAction:
        timestamp = now or self.clock()
        token = secrets.token_urlsafe(24)
        token_digest = hash_token(token)
        expires = timestamp + timedelta(seconds=ttl_seconds)
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                """
                INSERT INTO pending_actions (
                    token_hash, user_id, role, action, target, preconditions,
                    summary, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_digest,
                    int(user_id),
                    role,
                    action,
                    target,
                    json.dumps(preconditions, sort_keys=True, default=str),
                    summary,
                    isoformat(timestamp),
                    isoformat(expires),
                ),
            )
            pending_id = int(cursor.lastrowid or 0)
        record = await self.get_by_token(token)
        if record is None or pending_id == 0:
            raise PendingActionError("create_failed", "Could not create a confirmation request.")
        return IssuedPendingAction(token=token, pending=record)

    async def get_by_token(self, token: str) -> PendingAction | None:
        row = await self.database.fetchone(
            "SELECT * FROM pending_actions WHERE token_hash = ?",
            (hash_token(token),),
        )
        return self._row_to_pending(row) if row is not None else None

    async def get_by_id(self, pending_id: int) -> PendingAction | None:
        row = await self.database.fetchone(
            "SELECT * FROM pending_actions WHERE id = ?",
            (int(pending_id),),
        )
        return self._row_to_pending(row) if row is not None else None

    async def record_attempt(self, pending_id: int, max_attempts: int, now: datetime) -> int:
        async with self.database.transaction() as connection:
            row = await connection.execute(
                "SELECT attempts, consumed_at FROM pending_actions WHERE id = ?",
                (int(pending_id),),
            )
            existing = await row.fetchone()
            if existing is None:
                raise PendingActionError("invalid_token", "This confirmation is no longer valid.")
            attempts = int(existing["attempts"]) + 1
            consumed_at = existing["consumed_at"]
            if attempts >= max_attempts and consumed_at is None:
                consumed_at = isoformat(now)
            await connection.execute(
                "UPDATE pending_actions SET attempts = ?, consumed_at = ? WHERE id = ?",
                (attempts, consumed_at, int(pending_id)),
            )
        return attempts

    async def finalize(
        self,
        *,
        pending_id: int,
        user_id: int,
        code_hash: str,
        now: datetime,
    ) -> PendingAction:
        """Consume a token and mark the TOTP code as used in one transaction."""

        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "SELECT * FROM pending_actions WHERE id = ?",
                (int(pending_id),),
            )
            row = await cursor.fetchone()
            if row is None:
                raise PendingActionError("invalid_token", "This confirmation is no longer valid.")
            if int(row["user_id"]) != int(user_id):
                raise PendingActionError("wrong_user", "This confirmation belongs to another user.")
            if row["consumed_at"] is not None:
                raise PendingActionError("consumed", "This confirmation has already been used.")
            if parse_iso(str(row["expires_at"])) <= now:
                raise PendingActionError("expired", "This confirmation has expired.")
            try:
                await connection.execute(
                    "INSERT INTO used_totp (user_id, code_hash, used_at) VALUES (?, ?, ?)",
                    (int(user_id), code_hash, isoformat(now)),
                )
            except sqlite3.IntegrityError as exc:
                raise PendingActionError(
                    "code_replayed", "That authentication code was already used."
                ) from exc
            await connection.execute(
                "UPDATE pending_actions SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                (isoformat(now), int(pending_id)),
            )
            updated = await connection.execute(
                "SELECT * FROM pending_actions WHERE id = ?",
                (int(pending_id),),
            )
            final_row = await updated.fetchone()
        record = self._row_to_pending(final_row)
        if record is None or record.consumed_at is None:
            raise PendingActionError("consumed", "This confirmation has already been used.")
        return record

    async def revoke(self, pending_id: int, now: datetime) -> None:
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                UPDATE pending_actions
                SET consumed_at = COALESCE(consumed_at, ?)
                WHERE id = ?
                """,
                (isoformat(now), int(pending_id)),
            )

    async def purge_expired(self, now: datetime) -> int:
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "DELETE FROM pending_actions WHERE expires_at < ?",
                (isoformat(now),),
            )
            return int(cursor.rowcount or 0)

    async def purge_used_codes(self, older_than: datetime) -> int:
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "DELETE FROM used_totp WHERE used_at < ?",
                (isoformat(older_than),),
            )
            return int(cursor.rowcount or 0)

    async def count(self, *, unconsumed_only: bool = False) -> int:
        sql = "SELECT COUNT(*) AS total FROM pending_actions"
        if unconsumed_only:
            sql += " WHERE consumed_at IS NULL"
        row = await self.database.fetchone(sql)
        return int(row["total"]) if row else 0

    @staticmethod
    def _row_to_pending(row: Any) -> PendingAction | None:
        if row is None:
            return None
        try:
            preconditions = json.loads(row["preconditions"])
        except (TypeError, ValueError):
            preconditions = {}
        if not isinstance(preconditions, dict):
            preconditions = {}
        return PendingAction(
            id=int(row["id"]),
            user_id=int(row["user_id"]),
            role=str(row["role"]),
            action=str(row["action"]),
            target=str(row["target"]),
            preconditions=preconditions,
            summary=str(row["summary"]),
            created_at=str(row["created_at"]),
            expires_at=str(row["expires_at"]),
            consumed_at=row["consumed_at"],
            attempts=int(row["attempts"]),
        )
