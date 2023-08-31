"""Stable, paginated Docker and systemd log snapshots."""

from __future__ import annotations

import math
import re
import secrets
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime

from config import Settings
from db.audit import utc_now
from errors import (
    InvalidTargetError,
    LogSnapshotExpiredError,
    LogSourceError,
)
from ops.command import CommandRunner, CommandTimeoutError, SubprocessRunner
from ops.docker_manager import DockerManager
from text import clip, clip_escaped_lines, escape_html

SYSTEMD_PREFIX = "systemd:"
CONTAINER_PREFIX = "container:"
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")


@dataclass(frozen=True)
class LogSnapshot:
    token: str
    owner_id: int
    target: str
    requested_lines: int
    lines: tuple[str, ...]
    created_at: datetime


@dataclass(frozen=True)
class LogPageView:
    token: str
    target: str
    page: int
    pages: int
    total_lines: int
    text: str
    truncated: bool


class LogService:
    """Fetch a bounded snapshot once and page through it without refetching."""

    def __init__(
        self,
        settings: Settings,
        docker: DockerManager,
        *,
        runner: CommandRunner | None = None,
        clock=utc_now,
    ) -> None:
        self.settings = settings
        self.docker = docker
        self.runner = runner or SubprocessRunner()
        self.clock = clock
        self._snapshots: OrderedDict[str, LogSnapshot] = OrderedDict()
        self.max_snapshots = 200

    async def fetch(self, target: str, lines: int) -> tuple[str, list[str]]:
        bounded = max(5, min(int(lines), self.settings.max_log_lines))
        raw = (target or "").strip()
        if raw.startswith(SYSTEMD_PREFIX):
            unit = raw[len(SYSTEMD_PREFIX) :].strip()
            if unit not in self.settings.systemd_units:
                raise InvalidTargetError("That systemd unit is not in SYSTEMD_UNITS.")
            if not UNIT_RE.match(unit):
                raise InvalidTargetError("Invalid systemd unit name.")
            argv = [
                "journalctl",
                "-u",
                unit,
                "--no-pager",
                "-n",
                str(bounded),
                "--output=short-iso",
            ]
            try:
                result = await self.runner.run(
                    argv,
                    timeout=self.settings.log_fetch_timeout_seconds,
                )
            except CommandTimeoutError as exc:
                raise LogSourceError("journalctl timed out.") from exc
            if result.returncode != 0:
                detail = clip(result.stderr.strip() or "journalctl returned an error", 200)
                raise LogSourceError(f"Could not read unit logs: {detail}")
            return f"systemd:{unit}", result.stdout.splitlines()
        container_target = raw[len(CONTAINER_PREFIX) :] if raw.startswith(CONTAINER_PREFIX) else raw
        if not container_target:
            raise InvalidTargetError("A container name or id is required.")
        info = await self.docker.get_container_info(container_target)
        lines_out = await self.docker.logs(info.id, bounded)
        return f"container:{info.name}", lines_out

    async def open(self, *, owner_id: int, target: str, lines: int) -> LogPageView:
        display_target, output = await self.fetch(target, lines)
        token = secrets.token_hex(4)
        snapshot = LogSnapshot(
            token=token,
            owner_id=owner_id,
            target=display_target,
            requested_lines=max(5, min(int(lines), self.settings.max_log_lines)),
            lines=tuple(output),
            created_at=self.clock(),
        )
        self._snapshots[token] = snapshot
        self._snapshots.move_to_end(token)
        while len(self._snapshots) > self.max_snapshots:
            self._snapshots.popitem(last=False)
        return self.render(owner_id, token, 0)

    def render(self, owner_id: int, token: str, page: int) -> LogPageView:
        snapshot = self._snapshot(owner_id, token)
        pages = self._page_count(snapshot)
        clamped = min(max(0, int(page)), pages - 1)
        page_lines = self.settings.log_page_lines
        start = clamped * page_lines
        chunk = snapshot.lines[start : start + page_lines]
        total_lines = len(snapshot.lines)
        header = (
            "<b>Logs</b>\n"
            f"<code>{escape_html(snapshot.target)}</code> - "
            f"page {clamped + 1}/{pages} - {total_lines} lines"
        )
        if not chunk:
            body = "No log lines returned."
            truncated = False
        else:
            processed: list[str] = []
            clipped_any = False
            for line in chunk:
                shortened = clip(line, self.settings.log_line_max_chars, " [clipped]")
                clipped_any = clipped_any or shortened != line
                processed.append(shortened)
            budget = max(500, self.settings.telegram_message_limit - len(header) - 120)
            escaped_body, dropped = clip_escaped_lines(processed, budget)
            truncated = clipped_any or dropped
            body = "<pre>" + escaped_body + "</pre>"
            if dropped:
                body += "\nSome lines were omitted to fit Telegram limits."
        footnote = ""
        if truncated and not body.endswith("Telegram limits."):
            footnote = "\nLong lines are clipped; use Refresh for a new snapshot."
        text = f"{header}\n{body}{footnote}"
        return LogPageView(
            token=token,
            target=snapshot.target,
            page=clamped,
            pages=pages,
            total_lines=total_lines,
            text=text,
            truncated=truncated,
        )

    async def refresh(self, owner_id: int, token: str, page: int) -> LogPageView:
        snapshot = self._snapshot(owner_id, token)
        display_target, output = await self.fetch(snapshot.target, snapshot.requested_lines)
        updated = replace(
            snapshot,
            target=display_target,
            lines=tuple(output),
            created_at=self.clock(),
        )
        self._snapshots[token] = updated
        self._snapshots.move_to_end(token)
        return self.render(owner_id, token, page)

    def _snapshot(self, owner_id: int, token: str) -> LogSnapshot:
        snapshot = self._snapshots.get(token)
        if snapshot is None or snapshot.owner_id != owner_id:
            raise LogSnapshotExpiredError("This log view has expired. Open logs again.")
        age = (self.clock() - snapshot.created_at).total_seconds()
        if age > self.settings.log_snapshot_ttl_seconds:
            self._snapshots.pop(token, None)
            raise LogSnapshotExpiredError("This log view has expired. Open logs again.")
        return snapshot

    def _page_count(self, snapshot: LogSnapshot) -> int:
        page_lines = max(1, self.settings.log_page_lines)
        return max(1, math.ceil(len(snapshot.lines) / page_lines))
