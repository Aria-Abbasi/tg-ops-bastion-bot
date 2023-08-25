"""User-visible progress helpers."""

from __future__ import annotations

from aiogram.exceptions import TelegramAPIError
from aiogram.types import Message

from logging_setup import get_logger

logger = get_logger("progress")


async def show_typing(message: Message) -> None:
    """Show a typing indicator when Telegram accepts it."""

    try:
        await message.bot.send_chat_action(chat_id=message.chat.id, action="typing")
    except TelegramAPIError:
        logger.debug("typing indicator was rejected for chat %s", message.chat.id)
