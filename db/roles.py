"""Runtime role mappings stored alongside configuration allowlists."""

from __future__ import annotations

from db.audit import isoformat, utc_now
from db.database import Database

VALID_ROLES = frozenset({"viewer", "operator"})


class RoleRepository:
    def __init__(self, database: Database, clock=utc_now) -> None:
        self.database = database
        self.clock = clock

    async def get_role(self, user_id: int) -> str | None:
        row = await self.database.fetchone(
            "SELECT role FROM roles WHERE user_id = ?",
            (int(user_id),),
        )
        if row is None:
            return None
        role = str(row["role"])
        return role if role in VALID_ROLES else None

    async def set_role(self, user_id: int, role: str) -> None:
        if role not in VALID_ROLES:
            raise ValueError(f"unsupported role: {role}")
        async with self.database.transaction() as connection:
            await connection.execute(
                """
                INSERT INTO roles (user_id, role, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET role = excluded.role,
                    updated_at = excluded.updated_at
                """,
                (int(user_id), role, isoformat(self.clock())),
            )

    async def remove(self, user_id: int) -> None:
        async with self.database.transaction() as connection:
            await connection.execute("DELETE FROM roles WHERE user_id = ?", (int(user_id),))

    async def list_roles(self) -> list[tuple[int, str]]:
        rows = await self.database.fetchall("SELECT user_id, role FROM roles ORDER BY user_id ASC")
        return [(int(row["user_id"]), str(row["role"])) for row in rows]
