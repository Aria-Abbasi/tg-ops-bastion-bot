"""Notifier boundary between Alertmanager ingestion and Telegram."""

from __future__ import annotations

from typing import Protocol

from db.alerts import AlertRecord


class AlertNotifier(Protocol):
    async def post_alert(
        self,
        chat_id: int,
        alert: AlertRecord,
        *,
        allow_container: bool,
    ) -> int | None:
        """Post a triage card and return its Telegram message id."""

    async def post_resolution(
        self,
        chat_id: int,
        message_id: int,
        alert: AlertRecord,
    ) -> None:
        """Append a resolved update to the existing triage card."""
