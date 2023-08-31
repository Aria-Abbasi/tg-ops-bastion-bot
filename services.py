"""Dependency container wiring persistence, security, adapters, and actions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from config import Settings
from db.alerts import AlertRepository
from db.audit import AuditRepository, PendingActionRepository, utc_now
from db.database import Database
from db.roles import RoleRepository
from ops.actions import ActionExecutor
from ops.command import CommandRunner, SubprocessRunner
from ops.docker_manager import DockerManager
from ops.logs import LogService
from ops.system_metrics import SystemMetricsService
from security.auth_guard import AuthGuard
from security.totp import PendingActionService, TotpService


class CooldownRegistry:
    """In-memory per-key cooldowns for chatty inline actions."""

    def __init__(self, clock=utc_now) -> None:
        self.clock = clock
        self._last: dict[str, float] = {}

    def allow(self, key: str, seconds: float) -> bool:
        now = self.clock().timestamp()
        last = self._last.get(key)
        if last is not None and seconds > 0 and now - last < seconds:
            return False
        self._last[key] = now
        return True


@dataclass
class AppServices:
    settings: Settings
    database: Database
    audit: AuditRepository
    pending_repository: PendingActionRepository
    pending: PendingActionService
    roles: RoleRepository
    alerts: AlertRepository
    docker: DockerManager
    metrics: SystemMetricsService
    logs: LogService
    executor: ActionExecutor
    auth: AuthGuard
    cooldowns: CooldownRegistry
    totp: TotpService
    clock: Any

    async def close(self) -> None:
        await self.docker.close()
        await self.database.close()


async def create_services(
    settings: Settings,
    *,
    docker_manager: DockerManager | None = None,
    docker_client: Any | None = None,
    runner: CommandRunner | None = None,
    psutil_module: Any | None = None,
    clock=utc_now,
) -> AppServices:
    """Initialize the database and wire the full application graph."""

    database = Database(settings.database_path)
    await database.initialize()
    audit = AuditRepository(database, clock=clock)
    pending_repository = PendingActionRepository(database, clock=clock)
    roles = RoleRepository(database, clock=clock)
    alerts = AlertRepository(database, clock=clock)
    totp = TotpService(
        settings.totp_secret,
        issuer=settings.totp_issuer,
        clock=clock,
    )
    pending = PendingActionService(
        repository=pending_repository,
        totp=totp,
        ttl_seconds=settings.totp_ttl_seconds,
        max_attempts=settings.totp_max_attempts,
        clock=clock,
    )
    docker = docker_manager or DockerManager(settings, client=docker_client, clock=clock)
    command_runner = runner or SubprocessRunner()
    metrics = SystemMetricsService(settings, psutil_module=psutil_module, clock=clock)
    logs = LogService(settings, docker, runner=command_runner, clock=clock)
    executor = ActionExecutor(settings, docker, runner=command_runner)
    auth = AuthGuard(settings, roles, clock=clock)
    cooldowns = CooldownRegistry(clock=clock)
    return AppServices(
        settings=settings,
        database=database,
        audit=audit,
        pending_repository=pending_repository,
        pending=pending,
        roles=roles,
        alerts=alerts,
        docker=docker,
        metrics=metrics,
        logs=logs,
        executor=executor,
        auth=auth,
        cooldowns=cooldowns,
        totp=totp,
        clock=clock,
    )
