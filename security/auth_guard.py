"""Allowlist authentication middleware and role enforcement helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, Message, TelegramObject, Update

from config import Settings
from db.audit import AuditRepository, utc_now
from db.roles import RoleRepository
from errors import ConfigurationError
from logging_setup import get_logger

logger = get_logger("auth")

GENERIC_DENIAL = "Access denied."
OPERATOR_REQUIRED = "Operator role required."


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"


@dataclass(frozen=True)
class Actor:
    user_id: int
    username: str
    role: Role

    @property
    def is_operator(self) -> bool:
        return self.role is Role.OPERATOR

    @property
    def display(self) -> str:
        return f"@{self.username}" if self.username else str(self.user_id)


class AuthGuard:
    """Resolve the authoritative role for a Telegram user."""

    def __init__(
        self,
        settings: Settings,
        roles: RoleRepository,
        *,
        clock=utc_now,
    ) -> None:
        self.settings = settings
        self.roles = roles
        self.clock = clock

    async def resolve_role(self, user_id: int) -> Role | None:
        if user_id in self.settings.operator_ids:
            return Role.OPERATOR
        if user_id in self.settings.viewer_ids:
            return Role.VIEWER
        try:
            stored = await self.roles.get_role(user_id)
        except Exception:
            logger.exception("role lookup failed for user %s", user_id)
            return None
        if stored == Role.OPERATOR.value:
            return Role.OPERATOR
        if stored == Role.VIEWER.value:
            return Role.VIEWER
        return None

    async def actor_for(self, user_id: int, username: str | None) -> Actor | None:
        role = await self.resolve_role(user_id)
        if role is None:
            return None
        return Actor(user_id=user_id, username=(username or "")[:64], role=role)


def _event_user(event: Update) -> Any:
    if event.message is not None:
        return event.message.from_user
    if event.callback_query is not None:
        return event.callback_query.from_user
    if event.edited_message is not None:
        return event.edited_message.from_user
    if event.inline_query is not None:
        return event.inline_query.from_user
    return None


def _event_kind(event: Update) -> str:
    if event.message is not None:
        return "message"
    if event.callback_query is not None:
        return "callback"
    if event.edited_message is not None:
        return "edited_message"
    return "update"


class AllowlistMiddleware(BaseMiddleware):
    """Deny unknown users before any command, callback, or FSM handler runs."""

    def __init__(
        self,
        guard: AuthGuard,
        audit: AuditRepository,
        *,
        refusal_cooldown_seconds: float = 30.0,
        clock=utc_now,
    ) -> None:
        self.guard = guard
        self.audit = audit
        self.refusal_cooldown_seconds = refusal_cooldown_seconds
        self.clock = clock
        self._last_refusal: dict[int, datetime] = {}

    async def __call__(self, handler, event: TelegramObject, data: dict[str, Any]) -> Any:
        if not isinstance(event, Update):
            return await handler(event, data)
        user = _event_user(event)
        if user is None:
            return await handler(event, data)
        actor = await self.guard.actor_for(int(user.id), user.username)
        kind = _event_kind(event)
        if actor is None:
            await self._refuse(event, data.get("bot"), int(user.id), user.username or "", kind)
            return None
        data["actor"] = actor
        data["role"] = actor.role
        data["user_id"] = actor.user_id
        return await handler(event, data)

    async def _refuse(
        self,
        event: Update,
        bot: Any,
        user_id: int,
        username: str,
        kind: str,
    ) -> None:
        now = self.clock()
        last = self._last_refusal.get(user_id)
        should_send = (
            kind == "callback"
            or last is None
            or (now - last).total_seconds() >= self.refusal_cooldown_seconds
        )
        try:
            if event.callback_query is not None:
                if bot is not None:
                    await bot.answer_callback_query(
                        event.callback_query.id,
                        text=GENERIC_DENIAL,
                        show_alert=True,
                    )
                else:
                    await event.callback_query.answer(GENERIC_DENIAL, show_alert=True)
            elif should_send and event.message is not None:
                if bot is not None:
                    await bot.send_message(chat_id=event.message.chat.id, text=GENERIC_DENIAL)
                else:
                    await event.message.answer(GENERIC_DENIAL)
        except Exception:
            logger.warning("failed to deliver access denial to user %s", user_id)
        if should_send:
            self._last_refusal[user_id] = now
        try:
            await self.audit.record(
                user_id=user_id,
                username=username,
                role="unknown",
                action="auth.denied",
                target=kind,
                success=False,
                now=now,
            )
        except Exception:
            logger.exception("failed to audit access denial for user %s", user_id)


async def require_operator(
    event: Message | CallbackQuery,
    actor: Actor,
    audit: AuditRepository,
    *,
    action: str,
    target: str | None = None,
) -> bool:
    """Return True for operators, otherwise answer and audit the denial."""

    if actor.role is Role.OPERATOR:
        return True
    if isinstance(event, CallbackQuery):
        await event.answer(OPERATOR_REQUIRED, show_alert=True)
    else:
        await event.answer(OPERATOR_REQUIRED)
    await audit.record(
        user_id=actor.user_id,
        username=actor.username,
        role=actor.role.value,
        action="permission.denied",
        target=target or action,
        success=False,
    )
    return False


def actor_from_data(data: dict[str, Any]) -> Actor:
    actor = data.get("actor")
    if not isinstance(actor, Actor):
        raise ConfigurationError("authentication middleware did not provide an actor")
    return actor


__all__ = [
    "Actor",
    "AllowlistMiddleware",
    "AuthGuard",
    "GENERIC_DENIAL",
    "OPERATOR_REQUIRED",
    "Role",
    "actor_from_data",
    "require_operator",
]
