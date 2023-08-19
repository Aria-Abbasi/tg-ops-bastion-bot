"""Alert state, acknowledgements, silences, and resolution persistence."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from db.audit import isoformat, parse_iso, utc_now
from db.database import Database
from webhook.models import NormalizedAlert

DELIVERY_KIND_FIRING = "firing"
DELIVERY_KIND_RESOLVED = "resolved"
CLAIM_TTL_FLOOR_SECONDS = 30


@dataclass(frozen=True)
class AlertRecord:
    id: int
    fingerprint: str
    status: str
    severity: str
    summary: str
    description: str
    starts_at: str | None
    labels: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    container: str | None = None
    source_url: str = ""
    chat_id: int | None = None
    message_id: int | None = None
    acknowledged_by: int | None = None
    acknowledged_at: str | None = None
    silenced_until: str | None = None
    last_notified_at: str | None = None
    resolution_notified_at: str | None = None
    created_at: str = ""
    updated_at: str = ""

    def is_silenced(self, at: datetime) -> bool:
        if not self.silenced_until:
            return False
        return parse_iso(self.silenced_until) > at

    @property
    def is_acknowledged(self) -> bool:
        return self.acknowledged_by is not None


@dataclass(frozen=True)
class AlertPage:
    alerts: tuple[AlertRecord, ...]
    page: int
    pages: int
    total: int


class AlertRepository:
    def __init__(self, database: Database, clock=utc_now) -> None:
        self.database = database
        self.clock = clock

    async def register_firing(
        self,
        alert: NormalizedAlert,
        *,
        now: datetime,
        dedupe_seconds: int,
    ) -> tuple[AlertRecord, bool]:
        """Persist a firing alert and report whether a new card should be posted."""

        timestamp = isoformat(now)
        labels = json.dumps(alert.labels, sort_keys=True)
        annotations = json.dumps(alert.annotations, sort_keys=True)
        starts_at = alert.starts_at or timestamp
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "SELECT * FROM alerts WHERE fingerprint = ?",
                (alert.fingerprint,),
            )
            existing_row = await cursor.fetchone()
            existing = self._row_to_alert(existing_row) if existing_row is not None else None
            silenced = bool(existing and existing.status == "firing" and existing.is_silenced(now))
            if existing is None or existing.status != "firing":
                should_notify = not silenced
            else:
                should_notify = self._outside_cooldown(existing, now, dedupe_seconds)
                if silenced:
                    should_notify = False
            if existing is None:
                await connection.execute(
                    """
                    INSERT INTO alerts (
                        fingerprint, status, severity, summary, description, starts_at,
                        labels, annotations, container, source_url, created_at, updated_at
                    ) VALUES (?, 'firing', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.fingerprint,
                        alert.severity,
                        alert.summary,
                        alert.description,
                        starts_at,
                        labels,
                        annotations,
                        alert.container,
                        alert.source_url,
                        timestamp,
                        timestamp,
                    ),
                )
            else:
                if existing.status == "resolved":
                    acknowledged_by = None
                    acknowledged_at = None
                    chat_id = None
                    message_id = None
                    silenced_until = None
                    last_notified_at = None
                    resolution_notified_at = None
                else:
                    acknowledged_by = existing.acknowledged_by
                    acknowledged_at = existing.acknowledged_at
                    chat_id = existing.chat_id
                    message_id = existing.message_id
                    silenced_until = existing.silenced_until
                    last_notified_at = existing.last_notified_at
                    resolution_notified_at = existing.resolution_notified_at
                await connection.execute(
                    """
                    UPDATE alerts SET
                        status = 'firing',
                        severity = ?,
                        summary = ?,
                        description = ?,
                        starts_at = ?,
                        labels = ?,
                        annotations = ?,
                        container = ?,
                        source_url = ?,
                        chat_id = ?,
                        message_id = ?,
                        acknowledged_by = ?,
                        acknowledged_at = ?,
                        silenced_until = ?,
                        last_notified_at = ?,
                        resolution_notified_at = ?,
                        updated_at = ?
                    WHERE fingerprint = ?
                    """,
                    (
                        alert.severity,
                        alert.summary,
                        alert.description,
                        starts_at,
                        labels,
                        annotations,
                        alert.container,
                        alert.source_url,
                        chat_id,
                        message_id,
                        acknowledged_by,
                        acknowledged_at,
                        silenced_until,
                        last_notified_at,
                        resolution_notified_at,
                        timestamp,
                        alert.fingerprint,
                    ),
                )
            if should_notify:
                should_notify = await self._claim_notification(
                    connection,
                    alert.fingerprint,
                    DELIVERY_KIND_FIRING,
                    now,
                    dedupe_seconds,
                )
            updated_cursor = await connection.execute(
                "SELECT * FROM alerts WHERE fingerprint = ?",
                (alert.fingerprint,),
            )
            updated_row = await updated_cursor.fetchone()
        record = self._row_to_alert(updated_row)
        if record is None:
            raise RuntimeError("firing alert could not be persisted")
        return record, should_notify

    async def attach_message(
        self,
        fingerprint: str,
        *,
        chat_id: int,
        message_id: int,
        now: datetime,
    ) -> None:
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                UPDATE alerts
                SET chat_id = ?, message_id = ?, last_notified_at = ?, updated_at = ?
                WHERE fingerprint = ?
                """,
                (int(chat_id), int(message_id), isoformat(now), isoformat(now), fingerprint),
            )
            await connection.execute(
                """
                DELETE FROM alert_delivery_claims
                WHERE fingerprint = ? AND kind = ? AND claimed_at = ?
                """,
                (fingerprint, DELIVERY_KIND_FIRING, isoformat(now)),
            )

    async def mark_acknowledged(
        self,
        alert_id: int,
        user_id: int,
        now: datetime,
    ) -> AlertRecord | None:
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                UPDATE alerts
                SET acknowledged_by = ?, acknowledged_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (int(user_id), isoformat(now), isoformat(now), int(alert_id)),
            )
            cursor = await connection.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),))
            row = await cursor.fetchone()
        return self._row_to_alert(row)

    async def mark_silenced(
        self,
        alert_id: int,
        user_id: int,
        *,
        seconds: int,
        now: datetime,
    ) -> AlertRecord | None:
        until = now + timedelta(seconds=max(60, seconds))
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (int(alert_id),),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            await connection.execute(
                """
                UPDATE alerts SET silenced_until = ?, updated_at = ?
                WHERE id = ?
                """,
                (isoformat(until), isoformat(now), int(alert_id)),
            )
            await connection.execute(
                """
                INSERT INTO silences (alert_id, fingerprint, until, created_by, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    int(alert_id),
                    str(row["fingerprint"]),
                    isoformat(until),
                    int(user_id),
                    isoformat(now),
                ),
            )
            updated = await connection.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (int(alert_id),),
            )
            updated_row = await updated.fetchone()
        return self._row_to_alert(updated_row)

    async def mark_resolved(
        self,
        fingerprint: str,
        now: datetime,
    ) -> tuple[AlertRecord | None, bool]:
        """Mark an alert resolved and claim a resolution notification if needed.

        The second return value is true only when this call acquired the right
        to post a resolution thread update. It stays true across retries until
        `mark_resolution_notified` records a successful delivery, so an
        Alertmanager retry does not silently lose a failed resolution card.
        """

        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "SELECT * FROM alerts WHERE fingerprint = ?",
                (fingerprint,),
            )
            row = await cursor.fetchone()
            if row is None:
                return None, False
            should_notify = bool(
                row["chat_id"] is not None
                and row["message_id"] is not None
                and row["resolution_notified_at"] is None
            )
            await connection.execute(
                "UPDATE alerts SET status = 'resolved', updated_at = ? WHERE id = ?",
                (isoformat(now), int(row["id"])),
            )
            if should_notify:
                should_notify = await self._claim_notification(
                    connection,
                    fingerprint,
                    DELIVERY_KIND_RESOLVED,
                    now,
                    0,
                )
            updated = await connection.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (int(row["id"]),),
            )
            updated_row = await updated.fetchone()
        return self._row_to_alert(updated_row), should_notify

    async def mark_resolution_notified(self, fingerprint: str, now: datetime) -> None:
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                UPDATE alerts
                SET resolution_notified_at = ?, updated_at = ?
                WHERE fingerprint = ?
                """,
                (isoformat(now), isoformat(now), fingerprint),
            )
            await connection.execute(
                """
                DELETE FROM alert_delivery_claims
                WHERE fingerprint = ? AND kind = ? AND claimed_at = ?
                """,
                (fingerprint, DELIVERY_KIND_RESOLVED, isoformat(now)),
            )

    async def release_notification(
        self,
        fingerprint: str,
        *,
        kind: str,
        claimed_at: str | None = None,
    ) -> None:
        """Release a delivery claim owned by this request.

        Supplying the claim timestamp prevents a slow, failed request from
        deleting a newer claim that replaced a stale one.
        """

        async with self.database.transaction() as connection:
            if claimed_at is None:
                await connection.execute(
                    """
                    DELETE FROM alert_delivery_claims
                    WHERE fingerprint = ? AND kind = ?
                    """,
                    (fingerprint, kind),
                )
            else:
                await connection.execute(
                    """
                    DELETE FROM alert_delivery_claims
                    WHERE fingerprint = ? AND kind = ? AND claimed_at = ?
                    """,
                    (fingerprint, kind, claimed_at),
                )

    @staticmethod
    async def _claim_notification(
        connection: Any,
        fingerprint: str,
        kind: str,
        now: datetime,
        dedupe_seconds: int,
    ) -> bool:
        """Atomically claim a delivery slot inside the caller's transaction."""

        cursor = await connection.execute(
            """
            SELECT claimed_at FROM alert_delivery_claims
            WHERE fingerprint = ? AND kind = ?
            """,
            (fingerprint, kind),
        )
        existing = await cursor.fetchone()
        ttl = max(CLAIM_TTL_FLOOR_SECONDS, int(dedupe_seconds))
        if existing is not None:
            age = (now - parse_iso(str(existing["claimed_at"]))).total_seconds()
            if age < ttl:
                return False
        await connection.execute(
            """
            INSERT INTO alert_delivery_claims (fingerprint, kind, claimed_at)
            VALUES (?, ?, ?)
            ON CONFLICT(fingerprint, kind)
            DO UPDATE SET claimed_at = excluded.claimed_at
            """,
            (fingerprint, kind, isoformat(now)),
        )
        return True

    async def get_by_id(self, alert_id: int) -> AlertRecord | None:
        row = await self.database.fetchone(
            "SELECT * FROM alerts WHERE id = ?",
            (int(alert_id),),
        )
        return self._row_to_alert(row)

    async def get_by_fingerprint(self, fingerprint: str) -> AlertRecord | None:
        row = await self.database.fetchone(
            "SELECT * FROM alerts WHERE fingerprint = ?",
            (fingerprint,),
        )
        return self._row_to_alert(row)

    async def count_active(self) -> int:
        row = await self.database.fetchone(
            "SELECT COUNT(*) AS total FROM alerts WHERE status = 'firing'"
        )
        return int(row["total"]) if row else 0

    async def page_active(self, page: int, page_size: int = 6) -> AlertPage:
        size = max(1, page_size)
        total = await self.count_active()
        pages = max(1, math.ceil(total / size))
        clamped = min(max(0, page), pages - 1)
        rows = await self.database.fetchall(
            """
            SELECT * FROM alerts
            WHERE status = 'firing'
            ORDER BY updated_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (size, clamped * size),
        )
        return AlertPage(
            alerts=tuple(record for record in (self._row_to_alert(row) for row in rows) if record),
            page=clamped,
            pages=pages,
            total=total,
        )

    async def expire_silences(self, now: datetime) -> int:
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                """
                UPDATE alerts SET silenced_until = NULL, updated_at = ?
                WHERE silenced_until IS NOT NULL AND silenced_until <= ?
                """,
                (isoformat(now), isoformat(now)),
            )
            return int(cursor.rowcount or 0)

    @staticmethod
    def _outside_cooldown(existing: AlertRecord, now: datetime, dedupe_seconds: int) -> bool:
        if dedupe_seconds <= 0:
            return True
        if not existing.last_notified_at:
            return True
        last = parse_iso(existing.last_notified_at)
        return (now - last).total_seconds() >= dedupe_seconds

    @staticmethod
    def _row_to_alert(row: Any) -> AlertRecord | None:
        if row is None:
            return None
        labels = AlertRepository._load_json(row["labels"])
        annotations = AlertRepository._load_json(row["annotations"])
        return AlertRecord(
            id=int(row["id"]),
            fingerprint=str(row["fingerprint"]),
            status=str(row["status"]),
            severity=str(row["severity"]),
            summary=str(row["summary"]),
            description=str(row["description"] or ""),
            starts_at=row["starts_at"],
            labels=labels,
            annotations=annotations,
            container=row["container"],
            source_url=str(row["source_url"] or ""),
            chat_id=row["chat_id"],
            message_id=row["message_id"],
            acknowledged_by=row["acknowledged_by"],
            acknowledged_at=row["acknowledged_at"],
            silenced_until=row["silenced_until"],
            last_notified_at=row["last_notified_at"],
            resolution_notified_at=row["resolution_notified_at"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _load_json(value: Any) -> dict[str, str]:
        try:
            loaded = json.loads(value or "{}")
        except (TypeError, ValueError):
            return {}
        if not isinstance(loaded, dict):
            return {}
        return {str(key): str(item) for key, item in loaded.items()}
