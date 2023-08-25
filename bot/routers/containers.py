"""Container inventory, detail cards, log entry, and gated actions."""

from __future__ import annotations

import math

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, InlineKeyboardMarkup, Message

from bot import cards
from bot.keyboards import (
    ContainerActionCB,
    ContainerListCB,
    ContainerMenuCB,
    confirm_keyboard,
    container_detail_keyboard,
    containers_keyboard,
    log_keyboard,
)
from bot.progress import show_typing
from bot.routers.common import (
    answer_callback,
    edit_callback_message,
    send_private_confirmation,
)
from errors import (
    AppError,
    ContainerNotAllowedError,
    ContainerNotFoundError,
    DockerError,
    PendingActionError,
    TotpNotConfiguredError,
)
from security.auth_guard import Actor, require_operator
from services import AppServices

ALLOWED_ACTIONS = frozenset({"start", "stop", "restart"})


def _error_message(exc: Exception) -> str:
    if isinstance(exc, ContainerNotFoundError):
        return "That container no longer exists."
    if isinstance(exc, ContainerNotAllowedError):
        return "That container is not in ALLOWED_CONTAINERS."
    if isinstance(exc, DockerError):
        return "Docker is unavailable or refused the request. Check the daemon."
    return "The request could not be completed."


def _inventory_page(
    services: AppServices,
    containers,
    page: int,
) -> tuple[str, InlineKeyboardMarkup, int, int]:
    size = services.settings.container_page_size
    pages = max(1, math.ceil(len(containers) / size))
    clamped = min(max(0, page), pages - 1)
    chunk = containers[clamped * size : (clamped + 1) * size]
    return (
        cards.format_containers_page(
            chunk,
            page=clamped,
            pages=pages,
            total=len(containers),
        ),
        containers_keyboard(chunk, page=clamped, pages=pages),
        clamped,
        pages,
    )


async def containers_command(message: Message, actor: Actor, services: AppServices) -> None:
    await show_typing(message)
    try:
        containers = await services.docker.list_containers()
    except DockerError as exc:
        await message.answer(_error_message(exc))
        return
    tokens = (message.text or "").split()
    page = 0
    if len(tokens) > 1:
        try:
            page = max(0, int(tokens[1]) - 1)
        except ValueError:
            page = 0
    text, keyboard, _clamped, _pages = _inventory_page(services, containers, page)
    await message.answer(text, reply_markup=keyboard)


async def containers_page_callback(
    callback: CallbackQuery,
    callback_data: ContainerListCB,
    actor: Actor,
    services: AppServices,
) -> None:
    try:
        containers = await services.docker.list_containers()
    except DockerError as exc:
        await answer_callback(callback, _error_message(exc), alert=True)
        return
    text, keyboard, _clamped, _pages = _inventory_page(
        services,
        containers,
        callback_data.page,
    )
    edited = await edit_callback_message(callback, text, reply_markup=keyboard)
    await answer_callback(
        callback,
        "Container list updated." if edited else "The list could not be updated.",
        alert=not edited,
    )


async def container_detail_callback(
    callback: CallbackQuery,
    callback_data: ContainerMenuCB,
    actor: Actor,
    services: AppServices,
) -> None:
    try:
        containers = await services.docker.list_containers()
        info = await services.docker.get_container_info(callback_data.ref)
    except AppError as exc:
        await answer_callback(callback, _error_message(exc), alert=True)
        return
    size = services.settings.container_page_size
    pages = max(1, math.ceil(len(containers) / size))
    page = min(max(0, callback_data.page), pages - 1)
    text = cards.format_container_detail(info, page=page, pages=pages)
    edited = await edit_callback_message(
        callback,
        text,
        reply_markup=container_detail_keyboard(info, page=page, role=actor.role),
    )
    await answer_callback(
        callback,
        "Container details updated." if edited else "Could not update the details.",
        alert=not edited,
    )


async def container_action_callback(
    callback: CallbackQuery,
    callback_data: ContainerActionCB,
    actor: Actor,
    services: AppServices,
) -> None:
    try:
        info = await services.docker.get_container_info(callback_data.ref)
    except AppError as exc:
        await answer_callback(callback, _error_message(exc), alert=True)
        return
    if callback_data.action == "logs":
        try:
            view = await services.logs.open(
                owner_id=actor.user_id,
                target=f"container:{info.name}",
                lines=services.settings.default_log_lines,
            )
        except AppError as exc:
            await answer_callback(callback, _error_message(exc), alert=True)
            return
        edited = await edit_callback_message(
            callback,
            view.text,
            reply_markup=log_keyboard(view),
        )
        await answer_callback(
            callback,
            "Logs opened." if edited else "Could not open logs.",
            alert=not edited,
        )
        return
    if callback_data.action not in ALLOWED_ACTIONS:
        await answer_callback(callback, "That action is no longer available.", alert=True)
        return
    if not await require_operator(
        callback,
        actor,
        services.audit,
        action=f"container.{callback_data.action}",
        target=info.name,
    ):
        return
    if not services.settings.totp_configured:
        await services.audit.record(
            user_id=actor.user_id,
            username=actor.username,
            role=actor.role.value,
            action=f"container.{callback_data.action}",
            target=info.name,
            success=False,
            output="TOTP is not configured; destructive actions are disabled.",
        )
        await answer_callback(
            callback,
            "Destructive actions are disabled because TOTP is not configured.",
            alert=True,
        )
        return
    action = f"container.{callback_data.action}"
    details = [
        f"Container: {info.name}",
        f"Current state: {info.state}",
        f"Health: {info.health_label}",
        f"Image: {info.image}",
    ]
    summary = cards.format_confirmation(
        action=action,
        target=info.name,
        details=details,
        ttl_seconds=services.settings.totp_ttl_seconds,
    )
    try:
        token, _pending = await services.pending.create(
            user_id=actor.user_id,
            role=actor.role.value,
            action=action,
            target=info.name,
            preconditions={"container_id": info.id, "state": info.state},
            summary=summary,
        )
    except TotpNotConfiguredError as exc:
        await answer_callback(callback, str(exc), alert=True)
        return
    except PendingActionError as exc:
        await answer_callback(callback, str(exc), alert=True)
        return
    if callback.message is not None and callback.message.chat.type == "private":
        edited = await edit_callback_message(
            callback,
            summary,
            reply_markup=confirm_keyboard(token),
        )
        await answer_callback(
            callback,
            "Confirm the action and supply a code."
            if edited
            else "Could not open confirmation.",
            alert=not edited,
        )
        return
    delivered = await send_private_confirmation(
        callback.bot,
        actor.user_id,
        summary,
        token,
    )
    if delivered:
        await edit_callback_message(
            callback,
            "Confirmation sent to your private chat. Open it to continue.",
        )
        await answer_callback(callback, "Check your private chat for the confirmation.")
        return
    await services.pending.cancel(token, actor.user_id)
    await answer_callback(
        callback,
        "Open a private chat with the bot, then retry this action.",
        alert=True,
    )


def build_router() -> Router:
    router = Router(name="containers")
    router.message.register(containers_command, Command("containers"))
    router.callback_query.register(containers_page_callback, ContainerListCB.filter())
    router.callback_query.register(container_detail_callback, ContainerMenuCB.filter())
    router.callback_query.register(container_action_callback, ContainerActionCB.filter())
    return router
