"""Operator-only paginated audit history."""

from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message

from bot import cards
from bot.keyboards import AuditPageCB, audit_keyboard
from bot.routers.common import answer_callback, edit_callback_message
from security.auth_guard import Actor, require_operator
from services import AppServices


async def audit_command(message: Message, actor: Actor, services: AppServices) -> None:
    if not await require_operator(message, actor, services.audit, action="audit.view"):
        return
    tokens = (message.text or "").split()
    page = 0
    if len(tokens) > 1:
        try:
            page = max(0, int(tokens[1]) - 1)
        except ValueError:
            page = 0
    history = await services.audit.page(page, services.settings.audit_page_size)
    await message.answer(
        cards.format_audit_page(history),
        reply_markup=audit_keyboard(page=history.page, pages=history.pages),
    )


async def audit_page_callback(
    callback: CallbackQuery,
    callback_data: AuditPageCB,
    actor: Actor,
    services: AppServices,
) -> None:
    if not await require_operator(
        callback,
        actor,
        services.audit,
        action="audit.view",
    ):
        return
    history = await services.audit.page(
        callback_data.page,
        services.settings.audit_page_size,
    )
    edited = await edit_callback_message(
        callback,
        cards.format_audit_page(history),
        reply_markup=audit_keyboard(page=history.page, pages=history.pages),
    )
    await answer_callback(
        callback,
        "Audit page updated." if edited else "The audit page could not be updated.",
        alert=not edited,
    )


def build_router() -> Router:
    router = Router(name="audit")
    router.message.register(audit_command, Command("audit"))
    router.callback_query.register(audit_page_callback, AuditPageCB.filter())
    return router
