"""Small message-editing and callback-answering helpers shared by routers."""

from __future__ import annotations

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import CallbackQuery

from bot.keyboards import confirm_keyboard
from logging_setup import get_logger

logger = get_logger("routers")


async def send_private_confirmation(
    bot: Bot | None,
    user_id: int,
    text: str,
    token: str,
) -> bool:
    """Deliver a confirmation card to the operator's private chat.

    Group chats are common for Alertmanager cards, but a TOTP code must never be
    requested in a group. The private message carries the same single-use token
    and creates private FSM state when its button is pressed.
    """

    if bot is None:
        return False
    try:
        await bot.send_message(
            chat_id=int(user_id),
            text=text,
            reply_markup=confirm_keyboard(token),
        )
        return True
    except Exception:
        logger.warning("private confirmation delivery failed for user %s", user_id)
        return False


async def edit_callback_message(
    callback: CallbackQuery,
    text: str,
    *,
    reply_markup=None,
) -> bool:
    """Edit the callback message in place, tolerating Telegram's no-op error."""

    if callback.message is None:
        return False
    try:
        await callback.message.edit_text(text, reply_markup=reply_markup)
        return True
    except TelegramBadRequest as exc:
        if "message is not modified" in str(exc).lower():
            return True
        logger.warning("callback message edit failed: %s", exc)
        return False


async def answer_callback(callback: CallbackQuery, text: str, *, alert: bool = False) -> None:
    try:
        await callback.answer(text, show_alert=alert)
    except TelegramBadRequest:
        logger.debug("callback answer was rejected")
