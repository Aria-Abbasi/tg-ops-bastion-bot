"""Argument-list subprocess execution without shell interpolation."""

from __future__ import annotations

import asyncio
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from errors import CommandTimeoutError


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def combined_output(self) -> str:
        parts = [part for part in (self.stdout.strip(), self.stderr.strip()) if part]
        return "\n".join(parts)


class CommandRunner(Protocol):
    async def run(self, argv: Sequence[str], timeout: float) -> CommandResult:
        """Execute a fixed argv list and return its result."""


class SubprocessRunner:
    """Run commands in a worker thread, never through a shell."""

    async def run(self, argv: Sequence[str], timeout: float) -> CommandResult:
        arguments = [str(part) for part in argv]
        if not arguments:
            raise ValueError("argv must not be empty")
        try:
            completed = await asyncio.to_thread(
                subprocess.run,
                arguments,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CommandTimeoutError(
                f"Command timed out after {timeout:g} seconds: {arguments[0]}"
            ) from exc
        except OSError as exc:
            raise CommandTimeoutError(
                f"Command could not be started: {arguments[0]}: {exc.strerror or exc}"
            ) from exc
        return CommandResult(
            returncode=int(completed.returncode),
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
