"""Idempotent maintenance jobs for expired state and replay windows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from logging_setup import get_logger
from services import AppServices

logger = get_logger("scheduler")
USED_CODE_RETENTION_SECONDS = 900


@dataclass(frozen=True)
class MaintenanceReport:
    expired_pending_actions: int
    expired_used_codes: int
    expired_silences: int


class MaintenanceScheduler:
    """Run housekeeping on an interval with coalesced, single-instance jobs."""

    def __init__(
        self,
        services: AppServices,
        *,
        interval_seconds: int = 60,
    ) -> None:
        self.services = services
        self.interval_seconds = max(15, interval_seconds)
        self._scheduler: AsyncIOScheduler | None = None

    @property
    def running(self) -> bool:
        return bool(self._scheduler and self._scheduler.running)

    async def run_once(self) -> MaintenanceReport:
        now = self.services.clock()
        expired_pending = await self.services.pending_repository.purge_expired(now)
        expired_codes = await self.services.pending_repository.purge_used_codes(
            now - timedelta(seconds=USED_CODE_RETENTION_SECONDS)
        )
        expired_silences = await self.services.alerts.expire_silences(now)
        report = MaintenanceReport(
            expired_pending_actions=expired_pending,
            expired_used_codes=expired_codes,
            expired_silences=expired_silences,
        )
        logger.info(
            "maintenance sweep completed",
            extra={
                "expired_pending_actions": expired_pending,
                "expired_used_codes": expired_codes,
                "expired_silences": expired_silences,
            },
        )
        return report

    def start(self) -> None:
        if self.running:
            return
        scheduler = AsyncIOScheduler(timezone="UTC")
        scheduler.add_job(
            self.run_once,
            trigger="interval",
            seconds=self.interval_seconds,
            id="bastion-maintenance",
            replace_existing=True,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=30,
        )
        scheduler.start()
        self._scheduler = scheduler
        logger.info(
            "maintenance scheduler started with a %s second interval", self.interval_seconds
        )

    def shutdown(self) -> None:
        if self._scheduler is not None:
            self._scheduler.shutdown(wait=False)
            self._scheduler = None
            logger.info("maintenance scheduler stopped")
