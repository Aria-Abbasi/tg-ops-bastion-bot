"""Telegram implementation of the Alertmanager notifier boundary."""

from __future__ import annotations

from aiogram import Bot

from bot.cards import format_alert_card, format_alert_resolution
from bot.keyboards import alert_triage_keyboard
from db.alerts import AlertRecord


class TelegramAlertNotifier:
    def __init__(self, bot: Bot) -> None:
        self.bot = bot

    async def post_alert(
        self,
        chat_id: int,
        alert: AlertRecord,
        *,
        allow_container: bool,
    ) -> int | None:
        message = await self.bot.send_message(
            chat_id=chat_id,
            text=format_alert_card(alert),
            reply_markup=alert_triage_keyboard(
                alert.id,
                allow_container=allow_container,
            ),
            disable_web_page_preview=True,
        )
        return getattr(message, "message_id", None)

    async def post_resolution(
        self,
        chat_id: int,
        message_id: int,
        alert: AlertRecord,
    ) -> None:
        await self.bot.send_message(
            chat_id=chat_id,
            text=format_alert_resolution(alert),
            reply_to_message_id=message_id,
            disable_web_page_preview=True,
        )
