"""Start, help, identity, cancellation, and optional IP ban commands."""

from __future__ import annotations

import ipaddress

from aiogram import Router
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.types import Message

from bot import cards
from bot.keyboards import confirm_keyboard
from bot.routers.common import send_private_confirmation
from errors import AppError, TotpNotConfiguredError
from ops.actions import ROLLBACK_ACTION, ROLLBACK_SOURCE_TO_INVERSE
from security.auth_guard import Actor, require_operator
from services import AppServices


async def start_command(message: Message, actor: Actor, services: AppServices) -> None:
    await message.answer(cards.format_start(actor, services.settings))


async def help_command(message: Message, actor: Actor, services: AppServices) -> None:
    await message.answer(cards.format_help(actor, services.settings))


async def whoami_command(message: Message, actor: Actor, services: AppServices) -> None:
    await message.answer(cards.format_whoami(actor, services.settings))


async def cancel_command(
    message: Message,
    actor: Actor,
    state: FSMContext,
    services: AppServices,
) -> None:
    data = await state.get_data()
    token = data.get("pending_token")
    if token:
        await services.pending.cancel(str(token), actor.user_id)
        await state.clear()
        await message.answer("The pending action was cancelled.")
        return
    await state.clear()
    await message.answer("Nothing to cancel.")


async def ban_command(
    message: Message,
    actor: Actor,
    services: AppServices,
) -> None:
    if not await require_operator(message, actor, services.audit, action="ban.request"):
        return
    if not services.settings.ban_ip_enabled:
        await message.answer("IP banning is disabled. Set BAN_IP_ENABLED=true to enable it.")
        return
    tokens = (message.text or "").split(maxsplit=1)
    if len(tokens) < 2 or not tokens[1].strip():
        await message.answer("Usage: /ban <ip-address>")
        return
    try:
        address = ipaddress.ip_address(tokens[1].strip())
    except ValueError:
        await message.answer("That is not a valid IPv4 or IPv6 address.")
        return
    target = str(address)
    dry_run = services.settings.ban_ip_dry_run
    details = [
        f"Address: {target}",
        f"Mode: {'dry run' if dry_run else 'live command'}",
        "Command template: " + (services.settings.ban_ip_command or "not configured"),
    ]
    summary = cards.format_confirmation(
        action="ban.ip",
        target=target,
        details=details,
        ttl_seconds=services.settings.totp_ttl_seconds,
    )
    try:
        token, _pending = await services.pending.create(
            user_id=actor.user_id,
            role=actor.role.value,
            action="ban.ip",
            target=target,
            preconditions={"ip": target, "dry_run": dry_run},
            summary=summary,
        )
    except TotpNotConfiguredError as exc:
        await message.answer(str(exc))
        return
    except AppError as exc:
        await message.answer(f"The request could not be created: {exc}")
        return
    if message.chat.type == "private":
        await message.answer(summary, reply_markup=confirm_keyboard(token))
        return
    delivered = await send_private_confirmation(
        message.bot,
        actor.user_id,
        summary,
        token,
    )
    if delivered:
        await message.answer("Confirmation sent to your private chat.")
        return
    await services.pending.cancel(token, actor.user_id)
    await message.answer("Open a private chat with the bot, then retry the ban request.")


async def rollback_command(
    message: Message,
    actor: Actor,
    services: AppServices,
) -> None:
    if not await require_operator(message, actor, services.audit, action="rollback.request"):
        return
    tokens = (message.text or "").split(maxsplit=1)
    if len(tokens) < 2 or not tokens[1].strip():
        await message.answer("Usage: /rollback <container>")
        return
    try:
        info = await services.docker.get_container_info(tokens[1].strip())
    except AppError as exc:
        await message.answer(f"The container could not be inspected: {exc}")
        return
    last = await services.audit.last_container_action(info.name)
    if last is None:
        await message.answer(
            "No successful start, stop, or restart is recorded for that container."
        )
        return
    inverse = ROLLBACK_SOURCE_TO_INVERSE.get(last.action)
    if inverse is None:
        await message.answer("The previous action cannot be rolled back automatically.")
        return
    details = [
        f"Container: {info.name}",
        f"Current state: {info.state}",
        f"Last action: {last.action}",
        f"Recorded at: {last.ts}",
        f"Compensating action: {inverse}",
    ]
    summary = cards.format_confirmation(
        action=ROLLBACK_ACTION,
        target=info.name,
        details=details,
        ttl_seconds=services.settings.totp_ttl_seconds,
    )
    try:
        token, _pending = await services.pending.create(
            user_id=actor.user_id,
            role=actor.role.value,
            action=ROLLBACK_ACTION,
            target=info.name,
            preconditions={
                "container_id": info.id,
                "state": info.state,
                "inverse_action": inverse,
                "source_action": last.action,
                "source_audit_id": last.id,
            },
            summary=summary,
        )
    except TotpNotConfiguredError as exc:
        await message.answer(str(exc))
        return
    except AppError as exc:
        await message.answer(f"The request could not be created: {exc}")
        return
    if message.chat.type == "private":
        await message.answer(summary, reply_markup=confirm_keyboard(token))
        return
    delivered = await send_private_confirmation(
        message.bot,
        actor.user_id,
        summary,
        token,
    )
    if delivered:
        await message.answer("Confirmation sent to your private chat.")
        return
    await services.pending.cancel(token, actor.user_id)
    await message.answer("Open a private chat with the bot, then retry the rollback.")


def build_router() -> Router:
    router = Router(name="account")
    router.message.register(start_command, CommandStart())
    router.message.register(help_command, Command("help"))
    router.message.register(whoami_command, Command("whoami"))
    router.message.register(cancel_command, Command("cancel"))
    router.message.register(ban_command, Command("ban"))
    router.message.register(rollback_command, Command("rollback"))
    return router
