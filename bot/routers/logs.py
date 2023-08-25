"""Paginated log tailing for Docker containers and allowlisted units."""

from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message

from bot.keyboards import LogPageCB, log_keyboard
from bot.progress import show_typing
from bot.routers.common import answer_callback, edit_callback_message
from errors import (
    AppError,
    ContainerNotAllowedError,
    DockerError,
    LogSnapshotExpiredError,
)
from security.auth_guard import Actor
from services import AppServices


def _usage(services: AppServices) -> str:
    units = ", ".join(sorted(services.settings.systemd_units)) or "none allowlisted"
    return (
        "Usage: /logs <container> [lines]\n"
        "Example: /logs web 80\n"
        f"Systemd units: {units}\n"
        "Use systemd:<unit> for an allowlisted unit. Use /containers for names."
    )


async def logs_command(message: Message, actor: Actor, services: AppServices) -> None:
    tokens = (message.text or "").split()
    if len(tokens) < 2:
        await message.answer(_usage(services))
        return
    target = tokens[1]
    lines = services.settings.default_log_lines
    if len(tokens) >= 3:
        try:
            requested = int(tokens[2])
        except ValueError:
            await message.answer("Line count must be a number.\n\n" + _usage(services))
            return
        if requested < 5 or requested > services.settings.max_log_lines:
            await message.answer(
                f"Line count must be between 5 and {services.settings.max_log_lines}."
            )
            return
        lines = requested
    await show_typing(message)
    try:
        view = await services.logs.open(
            owner_id=actor.user_id,
            target=target,
            lines=lines,
        )
    except LogSnapshotExpiredError as exc:
        await message.answer(str(exc))
        return
    except ContainerNotAllowedError:
        await message.answer("That container is not in ALLOWED_CONTAINERS.")
        return
    except DockerError:
        await message.answer(
            "Docker is unavailable or the container was not found. "
            "Use /containers to check the inventory."
        )
        return
    except AppError as exc:
        await message.answer(f"Logs could not be opened: {exc}")
        return
    await message.answer(view.text, reply_markup=log_keyboard(view))


async def log_page_callback(
    callback: CallbackQuery,
    callback_data: LogPageCB,
    actor: Actor,
    services: AppServices,
) -> None:
    if callback_data.motion not in {"prev", "next", "refresh"}:
        await answer_callback(callback, "This log action is no longer available.", alert=True)
        return
    try:
        if callback_data.motion == "refresh":
            view = await services.logs.refresh(
                actor.user_id,
                callback_data.token,
                callback_data.page,
            )
            message = "Log snapshot refreshed."
        else:
            view = services.logs.render(
                actor.user_id,
                callback_data.token,
                callback_data.page,
            )
            message = "Log page updated."
    except LogSnapshotExpiredError as exc:
        await answer_callback(callback, str(exc), alert=True)
        return
    except DockerError:
        await answer_callback(
            callback,
            "The container is no longer available for logs.",
            alert=True,
        )
        return
    except AppError as exc:
        await answer_callback(callback, f"Logs could not be read: {exc}", alert=True)
        return
    edited = await edit_callback_message(callback, view.text, reply_markup=log_keyboard(view))
    await answer_callback(
        callback,
        message if edited else "The log message could not be updated.",
        alert=not edited,
    )


def build_router() -> Router:
    router = Router(name="logs")
    router.message.register(logs_command, Command("logs"))
    router.callback_query.register(log_page_callback, LogPageCB.filter())
    return router
