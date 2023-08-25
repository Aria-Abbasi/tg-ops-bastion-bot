"""Host status command with a cooldown-protected in-place refresh."""

from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message

from bot import cards
from bot.keyboards import StatusRefreshCB, status_keyboard
from bot.progress import show_typing
from bot.routers.common import answer_callback, edit_callback_message
from errors import DockerError
from security.auth_guard import Actor
from services import AppServices


async def build_status_text(services: AppServices) -> str:
    snapshot = await services.metrics.collect()
    try:
        running, total = await services.docker.summary()
        docker_line = f"{running}/{total} running"
    except DockerError:
        docker_line = "daemon unavailable"
    return cards.format_status(snapshot, docker_line, services.settings)


async def status_command(message: Message, actor: Actor, services: AppServices) -> None:
    await show_typing(message)
    text = await build_status_text(services)
    await message.answer(text, reply_markup=status_keyboard())


async def status_refresh(
    callback: CallbackQuery,
    callback_data: StatusRefreshCB,
    actor: Actor,
    services: AppServices,
) -> None:
    if callback_data.scope != "status":
        await answer_callback(callback, "This refresh action is not available.", alert=True)
        return
    key = f"status:{actor.user_id}"
    if not services.cooldowns.allow(
        key,
        services.settings.status_refresh_cooldown_seconds,
    ):
        await answer_callback(callback, "Refresh is cooling down. Try again shortly.")
        return
    text = await build_status_text(services)
    edited = await edit_callback_message(callback, text, reply_markup=status_keyboard())
    if edited:
        await answer_callback(callback, "Status refreshed.")
    else:
        await answer_callback(callback, "The status message could not be updated.", alert=True)


def build_router() -> Router:
    router = Router(name="status")
    router.message.register(status_command, Command("status"))
    router.callback_query.register(status_refresh, StatusRefreshCB.filter())
    return router
