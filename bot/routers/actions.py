"""Confirmation callbacks, TOTP challenge handling, and stale-callback fallback."""

from __future__ import annotations

from aiogram import Router
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, Message

from bot import cards
from bot.keyboards import ConfirmActionCB, totp_keyboard
from bot.progress import show_typing
from bot.routers.common import answer_callback, edit_callback_message
from bot.states import TotpFlow
from errors import AppError, PendingActionError, TotpNotConfiguredError
from logging_setup import get_logger
from security.auth_guard import Actor, Role, require_operator
from services import AppServices

logger = get_logger("actions")
CLEAR_ON_ERROR = frozenset(
    {
        "too_many_attempts",
        "expired",
        "consumed",
        "invalid_token",
        "code_replayed",
        "wrong_user",
        "wrong_action",
        "wrong_target",
    }
)


async def confirmation_callback(
    callback: CallbackQuery,
    callback_data: ConfirmActionCB,
    actor: Actor,
    state: FSMContext,
    services: AppServices,
) -> None:
    if callback_data.decision not in {"confirm", "cancel"}:
        await answer_callback(callback, "This confirmation is no longer available.", alert=True)
        return
    if not await require_operator(
        callback,
        actor,
        services.audit,
        action=f"confirmation.{callback_data.decision}",
    ):
        return
    if callback_data.decision == "confirm" and (
        callback.message is None or callback.message.chat.type != "private"
    ):
        await services.pending.cancel(callback_data.token, actor.user_id)
        await state.clear()
        await answer_callback(
            callback,
            "Confirm destructive actions in a private chat with the bot.",
            alert=True,
        )
        return
    if callback_data.decision == "cancel":
        try:
            record = await services.pending.preview(callback_data.token, actor.user_id)
        except PendingActionError:
            record = None
        await services.pending.cancel(callback_data.token, actor.user_id)
        await state.clear()
        if record is not None:
            await services.audit.record(
                user_id=actor.user_id,
                username=actor.username,
                role=actor.role.value,
                action="action.cancelled",
                target=record.target,
                success=True,
            )
        edited = await edit_callback_message(callback, "The pending action was cancelled.")
        await answer_callback(
            callback,
            "Cancelled." if edited else "Cancelled; the message could not be updated.",
        )
        return
    try:
        record = await services.pending.preview(callback_data.token, actor.user_id)
    except PendingActionError as exc:
        await state.clear()
        await answer_callback(callback, str(exc), alert=True)
        return
    if not services.settings.totp_configured:
        await state.clear()
        await answer_callback(
            callback,
            "Destructive actions are disabled because TOTP is not configured.",
            alert=True,
        )
        return
    await state.set_state(TotpFlow.waiting_code)
    await state.update_data(
        pending_token=callback_data.token,
        pending_action=record.action,
        pending_target=record.target,
    )
    edited = await edit_callback_message(
        callback,
        cards.format_totp_request(
            action=record.action,
            target=record.target,
            ttl_seconds=services.settings.totp_ttl_seconds,
        ),
        reply_markup=totp_keyboard(callback_data.token),
    )
    await answer_callback(
        callback,
        "Send your six-digit code." if edited else "Could not open the code challenge.",
        alert=not edited,
    )


async def totp_code_message(
    message: Message,
    actor: Actor,
    state: FSMContext,
    services: AppServices,
) -> None:
    data = await state.get_data()
    token = str(data.get("pending_token") or "")
    expected_action = data.get("pending_action")
    expected_target = data.get("pending_target")
    if not token:
        await state.clear()
        await message.answer("That confirmation expired. Start the action again.")
        return
    if actor.role is not Role.OPERATOR:
        await state.clear()
        await message.answer("Operator role required.")
        return
    if message.chat.type != "private":
        if token:
            await services.pending.cancel(token, actor.user_id)
        await state.clear()
        try:
            await message.delete()
        except Exception:
            logger.warning("could not delete a group authenticator message")
        await message.answer(
            "Authenticator codes are accepted only in a private chat. "
            "Start the action again there."
        )
        return
    text = (message.text or "").strip()
    if not text:
        await message.answer("Send the six-digit authenticator code as a text message.")
        return
    if text.startswith("/"):
        await message.answer("Send the six-digit code, or use /cancel to stop.")
        return
    await show_typing(message)
    try:
        record = await services.pending.verify_and_consume(
            user_id=actor.user_id,
            token=token,
            code=text,
            expected_action=str(expected_action) if expected_action else None,
            expected_target=str(expected_target) if expected_target else None,
        )
    except TotpNotConfiguredError as exc:
        await state.clear()
        await message.answer(str(exc))
        return
    except PendingActionError as exc:
        await services.audit.record(
            user_id=actor.user_id,
            username=actor.username,
            role=actor.role.value,
            action="totp.verify",
            target=str(expected_target or "unknown"),
            totp_verified=False,
            success=False,
            output=f"TOTP verification failed: {exc.code}",
        )
        if exc.code in CLEAR_ON_ERROR:
            await state.clear()
        await message.answer(str(exc))
        return

    await state.clear()
    result = None
    failure: str | None = None
    try:
        result = await services.executor.execute(
            record.action,
            record.target,
            preconditions=record.preconditions,
        )
    except AppError as exc:
        failure = str(exc)
    except Exception:
        logger.exception("unexpected action execution failure")
        failure = "The action could not be completed. Check the service logs."
    if result is None:
        result_status = False
        status_code = None
        output = failure or "Action failed."
    else:
        result_status = result.success
        status_code = result.status_code
        output = result.output
    correlation = await services.audit.record(
        user_id=actor.user_id,
        username=actor.username,
        role=actor.role.value,
        action=record.action,
        target=record.target,
        totp_verified=True,
        success=result_status,
        status_code=status_code,
        output=output,
    )
    await message.answer(
        cards.format_action_result(
            success=result_status,
            action=record.action,
            target=record.target,
            output=output,
            correlation_id=correlation,
        )
    )


async def stale_callback(callback: CallbackQuery) -> None:
    await answer_callback(callback, "This action is no longer available.", alert=True)


def build_router() -> Router:
    router = Router(name="actions")
    router.callback_query.register(confirmation_callback, ConfirmActionCB.filter())
    router.message.register(totp_code_message, TotpFlow.waiting_code)
    router.callback_query.register(stale_callback)
    return router
