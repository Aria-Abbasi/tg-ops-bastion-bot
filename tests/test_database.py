"""SQLite pragmas, schema migrations, audit immutability, and repositories."""

from __future__ import annotations

from datetime import timedelta

import pytest

from db.alerts import AlertRepository
from db.audit import AuditRepository, PendingActionRepository
from db.database import Database
from db.roles import RoleRepository
from tests.helpers import TEST_NOW
from webhook.models import NormalizedAlert


async def make_database(tmp_path) -> Database:
    database = Database(tmp_path / "test.db")
    await database.initialize()
    return database


async def test_schema_tables_and_pragmas(tmp_path):
    database = await make_database(tmp_path)
    try:
        tables = await database.table_names()
        assert {
            "audit_log",
            "pending_actions",
            "used_totp",
            "roles",
            "alerts",
            "silences",
            "alert_delivery_claims",
        }.issubset(set(tables))
        journal = await database.fetchone("PRAGMA journal_mode")
        foreign_keys = await database.fetchone("PRAGMA foreign_keys")
        assert str(journal[0]).lower() == "wal"
        assert int(foreign_keys[0]) == 1
        version = await database.fetchone("PRAGMA user_version")
        assert int(version[0]) == 2
    finally:
        await database.close()


async def test_initialize_is_idempotent(tmp_path):
    path = tmp_path / "idempotent.db"
    first = Database(path)
    await first.initialize()
    await first.close()
    second = Database(path)
    await second.initialize()
    try:
        assert await second.ping() is True
        assert "audit_log" in await second.table_names()
    finally:
        await second.close()


async def test_audit_is_append_only(tmp_path):
    database = await make_database(tmp_path)
    audit = AuditRepository(database)
    try:
        await audit.record(
            user_id=1001,
            username="operator",
            role="operator",
            action="container.restart",
            target="web",
            totp_verified=True,
            success=True,
            status_code=0,
            output="restarted",
        )
        with pytest.raises(Exception, match="append-only"):
            await database.execute("UPDATE audit_log SET success = 0")
        with pytest.raises(Exception, match="append-only"):
            await database.execute("DELETE FROM audit_log")
    finally:
        await database.close()


async def test_audit_pagination_clamps_and_orders(tmp_path):
    database = await make_database(tmp_path)
    audit = AuditRepository(database)
    try:
        for index in range(13):
            await audit.record(
                user_id=1001,
                username="operator",
                role="operator",
                action=f"test.{index}",
                success=index % 2 == 0,
            )
        first = await audit.page(0, page_size=5)
        assert len(first.entries) == 5
        assert first.entries[0].action == "test.12"
        assert first.pages == 3
        assert first.total == 13
        clamped = await audit.page(99, page_size=5)
        assert clamped.page == 2
        assert len(clamped.entries) == 3
        assert clamped.entries[-1].action == "test.0"
    finally:
        await database.close()


async def test_pending_tokens_are_hashed_and_single_use(tmp_path):
    database = await make_database(tmp_path)
    repository = PendingActionRepository(database)
    try:
        issued = await repository.create(
            user_id=1001,
            role="operator",
            action="container.restart",
            target="web",
            preconditions={"container_id": "abc"},
            summary="Restart web",
            ttl_seconds=120,
            now=TEST_NOW,
        )
        raw = await database.fetchone("SELECT token_hash FROM pending_actions")
        assert issued.token not in str(raw["token_hash"])
        record = await repository.get_by_token(issued.token)
        assert record is not None
        assert record.target == "web"
        assert record.preconditions == {"container_id": "abc"}
        finalized = await repository.finalize(
            pending_id=record.id,
            user_id=1001,
            code_hash="code-digest",
            now=TEST_NOW + timedelta(seconds=10),
        )
        assert finalized.consumed_at is not None
        with pytest.raises(Exception, match="already been used"):
            await repository.finalize(
                pending_id=record.id,
                user_id=1001,
                code_hash="another-digest",
                now=TEST_NOW + timedelta(seconds=20),
            )
    finally:
        await database.close()


async def test_pending_purge_and_roles(tmp_path):
    database = await make_database(tmp_path)
    pending = PendingActionRepository(database)
    roles = RoleRepository(database)
    try:
        await pending.create(
            user_id=1001,
            role="operator",
            action="container.stop",
            target="web",
            preconditions={},
            summary="Stop web",
            ttl_seconds=30,
            now=TEST_NOW,
        )
        assert await pending.count() == 1
        removed = await pending.purge_expired(TEST_NOW + timedelta(seconds=31))
        assert removed == 1
        await roles.set_role(2001, "operator")
        assert await roles.get_role(2001) == "operator"
        await roles.set_role(2001, "viewer")
        assert await roles.get_role(2001) == "viewer"
        assert await roles.list_roles() == [(2001, "viewer")]
        await roles.remove(2001)
        assert await roles.get_role(2001) is None
    finally:
        await database.close()


async def test_alert_persistence_dedupe_and_silence(tmp_path):
    database = await make_database(tmp_path)
    alerts = AlertRepository(database)
    try:
        alert = NormalizedAlert(
            fingerprint="fp-1",
            status="firing",
            severity="critical",
            summary="Disk full",
            description="disk pressure",
            starts_at=TEST_NOW.isoformat(),
            labels={"severity": "critical"},
        )
        record, notify = await alerts.register_firing(
            alert,
            now=TEST_NOW,
            dedupe_seconds=300,
        )
        assert notify is True
        await alerts.attach_message(
            "fp-1",
            chat_id=-100,
            message_id=55,
            now=TEST_NOW,
        )
        again, notify_again = await alerts.register_firing(
            alert,
            now=TEST_NOW + timedelta(seconds=30),
            dedupe_seconds=300,
        )
        assert notify_again is False
        assert again.message_id == 55
        silenced = await alerts.mark_silenced(
            record.id,
            1001,
            seconds=3600,
            now=TEST_NOW,
        )
        assert silenced is not None
        assert silenced.silenced_until is not None
        assert await alerts.count_active() == 1
        listing = await alerts.page_active(0, page_size=5)
        assert listing.total == 1
        expired = await alerts.expire_silences(TEST_NOW + timedelta(hours=2))
        assert expired == 1
        resolved, was_firing = await alerts.mark_resolved(
            "fp-1",
            TEST_NOW + timedelta(hours=3),
        )
        assert was_firing is True
        assert resolved is not None
        assert resolved.status == "resolved"
    finally:
        await database.close()


async def test_version_one_database_adds_resolution_tracking(tmp_path):
    import aiosqlite

    from db.database import SCHEMA_PATH

    legacy_path = tmp_path / "legacy.db"
    legacy_schema = SCHEMA_PATH.read_text(encoding="utf-8").replace(
        "    resolution_notified_at TEXT,\n", ""
    )
    async with aiosqlite.connect(legacy_path) as connection:
        await connection.executescript(legacy_schema)
        await connection.execute("PRAGMA user_version=1")
        await connection.commit()

    database = Database(legacy_path)
    await database.initialize()
    try:
        columns = await database.fetchall("PRAGMA table_info(alerts)")
        names = {str(row["name"]) for row in columns}
        assert "resolution_notified_at" in names
        assert "alert_delivery_claims" in await database.table_names()
        version = await database.fetchone("PRAGMA user_version")
        assert int(version[0]) == 2
    finally:
        await database.close()
