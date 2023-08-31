"""Execution of TOTP-confirmed operator actions."""

from __future__ import annotations

import ipaddress
import shlex
from dataclasses import dataclass
from typing import Any

from config import Settings
from errors import ActionExecutionError, CommandTimeoutError
from ops.command import CommandResult, CommandRunner, SubprocessRunner
from ops.docker_manager import ContainerInfo, DockerManager

CONTAINER_ACTIONS = {
    "container.start": "start",
    "container.stop": "stop",
    "container.restart": "restart",
}
BAN_ACTION = "ban.ip"
ROLLBACK_ACTION = "container.rollback"
ROLLBACK_INVERSE = frozenset({"start", "stop", "restart"})
ROLLBACK_SOURCE_TO_INVERSE = {
    "container.start": "stop",
    "container.stop": "start",
    "container.restart": "restart",
}


@dataclass(frozen=True)
class ActionResult:
    success: bool
    status_code: int | None
    output: str
    label: str


class ActionExecutor:
    """Run only explicit, validated actions. No shell strings are accepted."""

    def __init__(
        self,
        settings: Settings,
        docker: DockerManager,
        *,
        runner: CommandRunner | None = None,
    ) -> None:
        self.settings = settings
        self.docker = docker
        self.runner = runner or SubprocessRunner()

    async def execute(
        self,
        action: str,
        target: str,
        *,
        preconditions: dict[str, Any] | None = None,
    ) -> ActionResult:
        if action in CONTAINER_ACTIONS or action == ROLLBACK_ACTION:
            return await self._container_action(
                action,
                target,
                preconditions or {},
            )
        if action == BAN_ACTION:
            return await self._ban_ip(target)
        raise ActionExecutionError(f"Unsupported action: {action}")

    async def _container_action(
        self,
        action: str,
        target: str,
        preconditions: dict[str, Any],
    ) -> ActionResult:
        info: ContainerInfo = await self.docker.get_container_info(target)
        expected_id = str(preconditions.get("container_id") or "")
        if expected_id and info.id != expected_id:
            raise ActionExecutionError(
                "The container changed after confirmation. Start a new request."
            )
        expected_state = str(preconditions.get("state") or "")
        if expected_state and info.state != expected_state:
            raise ActionExecutionError(
                "The container state changed after confirmation. Start a new request."
            )
        operation = CONTAINER_ACTIONS.get(action)
        if operation is None:
            operation = str(preconditions.get("inverse_action") or "")
            if action != ROLLBACK_ACTION or operation not in ROLLBACK_INVERSE:
                raise ActionExecutionError("The rollback request has no valid inverse action.")
        if operation == "start":
            updated = await self.docker.start(info.id)
        elif operation == "stop":
            updated = await self.docker.stop(info.id)
        else:
            updated = await self.docker.restart(info.id)
        return ActionResult(
            success=True,
            status_code=0,
            output=f"{updated.name} is now {updated.state}.",
            label=action,
        )

    async def _ban_ip(self, target: str) -> ActionResult:
        if not self.settings.ban_ip_enabled:
            raise ActionExecutionError("IP banning is disabled by configuration.")
        try:
            address = ipaddress.ip_address(target.strip())
        except ValueError as exc:
            raise ActionExecutionError("The target is not a valid IP address.") from exc
        template = self.settings.ban_ip_argv
        if not template:
            raise ActionExecutionError("BAN_IP_COMMAND is not configured.")
        argv = [part.replace("{ip}", str(address)) for part in template]
        if any("{ip}" in arg for arg in argv):
            raise ActionExecutionError("BAN_IP_COMMAND contains an unresolved replacement token.")
        rendered = shlex.join(argv)
        if self.settings.ban_ip_dry_run:
            return ActionResult(
                success=True,
                status_code=0,
                output=f"Dry run: would execute {rendered}",
                label=f"ban {address}",
            )
        try:
            result = await self.runner.run(
                argv,
                timeout=float(self.settings.command_timeout_seconds),
            )
        except CommandTimeoutError as exc:
            raise ActionExecutionError("The ban command timed out.") from exc
        return self._command_result(result, f"ban {address}")

    @staticmethod
    def _command_result(result: CommandResult, label: str) -> ActionResult:
        output = result.combined_output or "Command completed with no output."
        return ActionResult(
            success=result.returncode == 0,
            status_code=result.returncode,
            output=output,
            label=label,
        )
