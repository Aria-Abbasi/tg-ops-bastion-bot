"""TOTP verification and single-use pending action tokens."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pyotp

from db.audit import (
    PendingAction,
    PendingActionRepository,
    hash_totp_code,
    parse_iso,
    utc_now,
)
from errors import PendingActionError, TotpNotConfiguredError
from text import clip

CODE_PATTERN = re.compile(r"^\d{6}$")


class TotpService:
    """Verify six-digit codes against a base32 secret with a one-step window."""

    def __init__(
        self,
        secret: str,
        *,
        issuer: str = "Bastion Ops",
        digits: int = 6,
        interval: int = 30,
        valid_window: int = 1,
        clock=utc_now,
    ) -> None:
        self.secret = secret or ""
        self.issuer = issuer
        self.digits = digits
        self.interval = interval
        self.valid_window = valid_window
        self.clock = clock

    @property
    def configured(self) -> bool:
        return bool(self.secret)

    def verify(self, code: str, at: datetime | None = None) -> bool:
        if not self.configured:
            raise TotpNotConfiguredError(
                "Destructive actions are disabled because TOTP_SECRET is not configured."
            )
        normalized = (code or "").strip().replace(" ", "")
        if not CODE_PATTERN.match(normalized):
            return False
        checker = pyotp.TOTP(self.secret, digits=self.digits, interval=self.interval)
        return bool(
            checker.verify(
                normalized,
                for_time=at or self.clock(),
                valid_window=self.valid_window,
            )
        )


@dataclass(frozen=True)
class PendingActionService:
    """Create, preview, and consume short-lived destructive action requests."""

    repository: PendingActionRepository
    totp: TotpService
    ttl_seconds: int = 120
    max_attempts: int = 3
    clock: Callable[[], datetime] = utc_now

    async def create(
        self,
        *,
        user_id: int,
        role: str,
        action: str,
        target: str,
        preconditions: dict[str, Any],
        summary: str,
    ) -> tuple[str, PendingAction]:
        if not self.totp.configured:
            raise TotpNotConfiguredError(
                "Destructive actions are disabled because TOTP_SECRET is not configured."
            )
        if not action or not target:
            raise PendingActionError("invalid_request", "The action or target is missing.")
        issued = await self.repository.create(
            user_id=user_id,
            role=role,
            action=action,
            target=target[:200],
            preconditions=preconditions,
            summary=clip(summary, 1000),
            ttl_seconds=self.ttl_seconds,
            now=self.clock(),
        )
        return issued.token, issued.pending

    async def preview(self, token: str, user_id: int) -> PendingAction:
        record = await self.repository.get_by_token(token)
        if record is None:
            raise PendingActionError("invalid_token", "This confirmation is no longer valid.")
        if record.user_id != user_id:
            raise PendingActionError("wrong_user", "This confirmation belongs to another user.")
        if record.is_consumed:
            raise PendingActionError("consumed", "This confirmation has already been used.")
        if parse_iso(record.expires_at) <= self.clock():
            raise PendingActionError("expired", "This confirmation has expired.")
        return record

    async def cancel(self, token: str, user_id: int) -> None:
        try:
            record = await self.preview(token, user_id)
        except PendingActionError:
            return
        await self.repository.revoke(record.id, self.clock())

    async def verify_and_consume(
        self,
        *,
        user_id: int,
        token: str,
        code: str,
        expected_action: str | None = None,
        expected_target: str | None = None,
    ) -> PendingAction:
        if not self.totp.configured:
            raise TotpNotConfiguredError(
                "Destructive actions are disabled because TOTP_SECRET is not configured."
            )
        record = await self.repository.get_by_token(token)
        if record is None:
            raise PendingActionError("invalid_token", "This confirmation is no longer valid.")
        if record.user_id != user_id:
            raise PendingActionError("wrong_user", "This confirmation belongs to another user.")
        if record.is_consumed:
            raise PendingActionError("consumed", "This confirmation has already been used.")
        if expected_action is not None and record.action != expected_action:
            raise PendingActionError("wrong_action", "This confirmation is for a different action.")
        if expected_target is not None and record.target != expected_target:
            raise PendingActionError("wrong_target", "This confirmation is for a different target.")
        now = self.clock()
        if parse_iso(record.expires_at) <= now:
            raise PendingActionError("expired", "This confirmation has expired.")
        normalized = (code or "").strip().replace(" ", "")
        if not CODE_PATTERN.match(normalized):
            await self.repository.record_attempt(record.id, self.max_attempts, now)
            raise PendingActionError(
                "invalid_code",
                "Enter exactly six digits from your authenticator app.",
            )
        if not self.totp.verify(normalized, at=now):
            attempts = await self.repository.record_attempt(record.id, self.max_attempts, now)
            if attempts >= self.max_attempts:
                raise PendingActionError(
                    "too_many_attempts",
                    "Too many invalid codes. The confirmation was cancelled.",
                )
            raise PendingActionError("invalid_code", "That code is not valid. Try again.")
        return await self.repository.finalize(
            pending_id=record.id,
            user_id=user_id,
            code_hash=hash_totp_code(user_id, normalized),
            now=now,
        )
