"""Active alert listing and operator triage callbacks."""

from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message

from bot import cards
from bot.keyboards import (
    AlertActionCB,
    AlertListCB,
    alert_triage_keyboard,
    alerts_keyboard,
    confirm_keyboard,
)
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
    TotpNotConfiguredError,
)
from security.auth_guard import Actor, require_operator
from services import AppServices

ALLOWED_ACTIONS = frozenset({"ack", "silence", "restart"})


def _allow_container(services: AppServices, container: str | None) -> bool:
    if not container:
        return False
    if not services.settings.allowed_containers:
        return True
    return container in services.settings.allowed_containers


async def alerts_command(message: Message, actor: Actor, services: AppServices) -> None:
    tokens = (message.text or "").split()
    page = 0
    if len(tokens) > 1:
        try:
            page = max(0, int(tokens[1]) - 1)
        except ValueError:
            page = 0
    listing = await services.alerts.page_active(page, services.settings.alert_page_size)
    await message.answer(
        cards.format_alert_list(listing),
        reply_markup=alerts_keyboard(page=listing.page, pages=listing.pages),
    )


async def alerts_page_callback(
    callback: CallbackQuery,
    callback_data: AlertListCB,
    actor: Actor,
    services: AppServices,
) -> None:
    listing = await services.alerts.page_active(
        callback_data.page,
        services.settings.alert_page_size,
    )
    edited = await edit_callback_message(
        callback,
        cards.format_alert_list(listing),
        reply_markup=alerts_keyboard(page=listing.page, pages=listing.pages),
    )
    await answer_callback(
        callback,
        "Alert list updated." if edited else "The alert list could not be updated.",
        alert=not edited,
    )


async def alert_action_callback(
    callback: CallbackQuery,
    callback_data: AlertActionCB,
    actor: Actor,
    services: AppServices,
) -> None:
    if callback_data.action not in ALLOWED_ACTIONS:
        await answer_callback(callback, "This alert action is no longer available.", alert=True)
        return
    if not await require_operator(
        callback,
        actor,
        services.audit,
        action=f"alert.{callback_data.action}",
        target=f"alert:{callback_data.alert_id}",
    ):
        return
    alert = await services.alerts.get_by_id(callback_data.alert_id)
    if alert is None:
        await answer_callback(callback, "That alert no longer exists.", alert=True)
        return
    if alert.status != "firing":
        await answer_callback(callback, "That alert is already resolved.", alert=True)
        return
    now = services.clock()
    if callback_data.action == "ack":
        updated = await services.alerts.mark_acknowledged(alert.id, actor.user_id, now)
        if updated is None:
            await answer_callback(callback, "That alert no longer exists.", alert=True)
            return
        await services.audit.record(
            user_id=actor.user_id,
            username=actor.username,
            role=actor.role.value,
            action="alert.acknowledge",
            target=f"alert:{alert.id}",
            success=True,
        )
        edited = await edit_callback_message(
            callback,
            cards.format_alert_card(updated),
            reply_markup=alert_triage_keyboard(
                updated.id,
                allow_container=_allow_container(services, updated.container),
            ),
        )
        await answer_callback(
            callback,
            "Alert acknowledged." if edited else "Acknowledged; card could not be updated.",
            alert=not edited,
        )
        return
    if callback_data.action == "silence":
        updated = await services.alerts.mark_silenced(
            alert.id,
            actor.user_id,
            seconds=services.settings.alert_silence_seconds,
            now=now,
        )
        if updated is None:
            await answer_callback(callback, "That alert no longer exists.", alert=True)
            return
        await services.audit.record(
            user_id=actor.user_id,
            username=actor.username,
            role=actor.role.value,
            action="alert.silence",
            target=f"alert:{alert.id}",
            success=True,
        )
        edited = await edit_callback_message(
            callback,
            cards.format_alert_card(updated),
            reply_markup=alert_triage_keyboard(
                updated.id,
                allow_container=_allow_container(services, updated.container),
            ),
        )
        await answer_callback(
            callback,
            "Alert silenced for one hour." if edited else "Silenced; card could not be updated.",
            alert=not edited,
        )
        return
    if not alert.container:
        await answer_callback(
            callback,
            "This alert has no container label, so it cannot restart one.",
            alert=True,
        )
        return
    if not services.settings.totp_configured:
        await answer_callback(
            callback,
            "Destructive actions are disabled because TOTP is not configured.",
            alert=True,
        )
        return
    try:
        info = await services.docker.get_container_info(alert.container)
    except ContainerNotFoundError:
        await answer_callback(
            callback,
            "The container from this alert no longer exists.",
            alert=True,
        )
        return
    except ContainerNotAllowedError:
        await answer_callback(
            callback,
            "That container is not in ALLOWED_CONTAINERS.",
            alert=True,
        )
        return
    except DockerError:
        await answer_callback(callback, "Docker is unavailable.", alert=True)
        return
    action = "container.restart"
    details = [
        f"Alert: #{alert.id} {alert.summary}",
        f"Container: {info.name}",
        f"Current state: {info.state}",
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
            preconditions={"container_id": info.id, "alert_id": alert.id},
            summary=summary,
        )
    except TotpNotConfiguredError as exc:
        await answer_callback(callback, str(exc), alert=True)
        return
    except AppError as exc:
        await answer_callback(callback, f"Could not create confirmation: {exc}", alert=True)
        return
    await services.audit.record(
        user_id=actor.user_id,
        username=actor.username,
        role=actor.role.value,
        action="alert.restart.request",
        target=f"alert:{alert.id}",
        success=True,
    )
    if callback.message is not None and callback.message.chat.type == "private":
        await callback.message.answer(summary, reply_markup=confirm_keyboard(token))
        await answer_callback(callback, "Confirm the restart and supply a code.")
        return
    delivered = await send_private_confirmation(
        callback.bot,
        actor.user_id,
        summary,
        token,
    )
    if delivered:
        await answer_callback(callback, "Confirmation sent to your private chat.")
        return
    await services.pending.cancel(token, actor.user_id)
    await answer_callback(
        callback,
        "Open a private chat with the bot, then retry the restart.",
        alert=True,
    )


def build_router() -> Router:
    router = Router(name="alerts")
    router.message.register(alerts_command, Command("alerts"))
    router.callback_query.register(alerts_page_callback, AlertListCB.filter())
    router.callback_query.register(alert_action_callback, AlertActionCB.filter())
    return router
