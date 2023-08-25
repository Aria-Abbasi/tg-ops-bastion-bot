"""Global failure boundary: log, audit, and answer without leaking internals."""

from __future__ import annotations

import uuid

from aiogram import Bot
from aiogram.exceptions import TelegramAPIError
from aiogram.types.error_event import ErrorEvent

from logging_setup import get_logger
from services import AppServices

logger = get_logger("error_handler")


def _user_from_event(event: ErrorEvent):
    update = event.update
    if update.callback_query is not None:
        return update.callback_query.from_user
    if update.message is not None:
        return update.message.from_user
    if update.edited_message is not None:
        return update.edited_message.from_user
    return None


async def handle_error(event: ErrorEvent, bot: Bot, services: AppServices) -> bool:
    """Handle any uncaught update error once and acknowledge the user calmly."""

    correlation = str(uuid.uuid4())
    logger.error(
        "unhandled update failure",
        extra={"correlation_id": correlation},
        exc_info=event.exception,
    )
    user = _user_from_event(event)
    try:
        await services.audit.record(
            user_id=int(user.id) if user else 0,
            username=user.username if user else "",
            role="system",
            action="system.error",
            target=type(event.exception).__name__,
            success=False,
            output=f"error type={type(event.exception).__name__}",
            correlation_id=correlation,
        )
    except Exception:
        logger.exception(
            "failed to persist system error audit", extra={"correlation_id": correlation}
        )
    text = f"Something went wrong while processing that request. Reference: {correlation[:8]}."
    try:
        if event.update.callback_query is not None:
            await bot.answer_callback_query(
                event.update.callback_query.id,
                text=text,
                show_alert=True,
            )
        elif event.update.message is not None:
            await bot.send_message(chat_id=event.update.message.chat.id, text=text)
    except TelegramAPIError:
        logger.warning("could not deliver error notice", extra={"correlation_id": correlation})
    return True
