"""Callback throttling middleware."""

from __future__ import annotations

from collections import deque
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, TelegramObject

from db.audit import utc_now


class CallbackThrottleMiddleware(BaseMiddleware):
    """Limit rapid inline-button traffic per user with a sliding window."""

    def __init__(
        self,
        *,
        limit: int = 10,
        window_seconds: float = 2.0,
        clock=utc_now,
    ) -> None:
        self.limit = max(1, limit)
        self.window_seconds = max(0.5, window_seconds)
        self.clock = clock
        self._events: dict[int, deque[float]] = {}

    async def __call__(self, handler, event: TelegramObject, data: dict[str, Any]) -> Any:
        if not isinstance(event, CallbackQuery):
            return await handler(event, data)
        user_id = int(event.from_user.id)
        now = self.clock().timestamp()
        bucket = self._events.setdefault(user_id, deque())
        while bucket and now - bucket[0] >= self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.limit:
            await event.answer(
                "Too many actions. Please wait a moment and try again.",
                show_alert=False,
            )
            return None
        bucket.append(now)
        return await handler(event, data)
