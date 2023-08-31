"""Async-friendly Docker adapter with allowlist validation and domain errors."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import docker
from docker.errors import DockerException, NotFound

from config import Settings
from db.audit import utc_now
from errors import (
    ContainerNotAllowedError,
    ContainerNotFoundError,
    DockerOperationError,
    DockerUnavailableError,
    InvalidTargetError,
)
from text import humanize_seconds

TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def parse_docker_time(value: str | None) -> datetime | None:
    if not value:
        return None
    candidate = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class ContainerInfo:
    id: str
    name: str
    image: str
    state: str
    health: str | None
    started_at: datetime | None
    uptime_seconds: int | None
    exit_code: int | None = None

    @property
    def short_id(self) -> str:
        return self.id[:12]

    @property
    def uptime_label(self) -> str:
        if self.state != "running":
            return "not running"
        return (
            humanize_seconds(self.uptime_seconds) if self.uptime_seconds is not None else "unknown"
        )

    @property
    def health_label(self) -> str:
        return self.health if self.health and self.health != "none" else "n/a"


def container_info_from_attrs(container: Any, *, now: datetime | None = None) -> ContainerInfo:
    attrs = getattr(container, "attrs", {}) or {}
    state_block = attrs.get("State") or {}
    config_block = attrs.get("Config") or {}
    raw_name = attrs.get("Name") or getattr(container, "name", "")
    name = str(raw_name).lstrip("/") or str(getattr(container, "id", ""))[:12]
    state = str(state_block.get("Status") or attrs.get("status") or "unknown")
    health_block = state_block.get("Health") or {}
    health_value = health_block.get("Status") if isinstance(health_block, dict) else None
    health = str(health_value) if health_value else None
    image = str(config_block.get("Image") or attrs.get("Image") or "unknown")
    if ":" not in image and "@" not in image:
        tags = attrs.get("RepoTags")
        if isinstance(tags, list) and tags:
            image = str(tags[0])
    started_at = parse_docker_time(state_block.get("StartedAt"))
    now = now or datetime.now(UTC)
    uptime: int | None = None
    if state == "running" and started_at is not None:
        uptime = max(0, int((now - started_at).total_seconds()))
    exit_code = state_block.get("ExitCode")
    try:
        parsed_exit = int(exit_code) if exit_code is not None else None
    except (TypeError, ValueError):
        parsed_exit = None
    return ContainerInfo(
        id=str(getattr(container, "id", attrs.get("Id", ""))),
        name=name,
        image=image,
        state=state,
        health=health,
        started_at=started_at,
        uptime_seconds=uptime,
        exit_code=parsed_exit,
    )


class DockerManager:
    """Thin adapter over the Docker SDK. Blocking calls run in threads."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: Any | None = None,
        clock=utc_now,
    ) -> None:
        self.settings = settings
        self._client = client
        self._connect_lock = asyncio.Lock()
        self.clock = clock

    def _connect(self) -> Any:
        try:
            if self.settings.docker_host:
                return docker.DockerClient(base_url=self.settings.docker_host)
            return docker.from_env()
        except DockerException as exc:
            raise DockerUnavailableError(
                "Docker daemon is unreachable. Check the socket and permissions."
            ) from exc

    async def _client_or_connect(self) -> Any:
        if self._client is None:
            async with self._connect_lock:
                if self._client is None:
                    self._client = await asyncio.to_thread(self._connect)
        return self._client

    async def _in_thread(self, operation, *args, timeout: float | None = None, **kwargs):
        try:
            if timeout is None:
                return await asyncio.to_thread(operation, *args, **kwargs)
            return await asyncio.wait_for(
                asyncio.to_thread(operation, *args, **kwargs),
                timeout=timeout,
            )
        except TimeoutError as exc:
            raise DockerOperationError("Docker operation timed out.") from exc

    def validate_reference(self, reference: str) -> str:
        candidate = (reference or "").strip()
        if not TARGET_RE.match(candidate):
            raise InvalidTargetError("Invalid container name or id.")
        return candidate

    def ensure_allowed(self, info: ContainerInfo) -> None:
        allowed = self.settings.allowed_containers
        if not allowed:
            return
        candidates = {info.name, info.id, info.short_id}
        for entry in allowed:
            if entry in candidates:
                return
            if entry and info.id.startswith(entry):
                return
        raise ContainerNotAllowedError(f"Container {info.name!r} is not in ALLOWED_CONTAINERS.")

    async def list_containers(self) -> list[ContainerInfo]:
        client = await self._client_or_connect()

        def work() -> list[ContainerInfo]:
            raw = client.containers.list(all=True)
            now = self.clock()
            return [container_info_from_attrs(item, now=now) for item in raw]

        try:
            infos = await self._in_thread(work, timeout=self.settings.docker_timeout_seconds)
        except DockerException as exc:
            raise DockerUnavailableError(
                "Docker daemon is unreachable. Check the socket and permissions."
            ) from exc
        allowed: list[ContainerInfo] = []
        for info in infos:
            try:
                self.ensure_allowed(info)
            except ContainerNotAllowedError:
                continue
            allowed.append(info)
        return sorted(allowed, key=lambda item: item.name.lower())

    async def get_container_info(self, reference: str) -> ContainerInfo:
        target = self.validate_reference(reference)
        client = await self._client_or_connect()

        def work() -> ContainerInfo:
            container = client.containers.get(target)
            return container_info_from_attrs(container, now=self.clock())

        try:
            info = await self._in_thread(work, timeout=self.settings.docker_timeout_seconds)
        except NotFound as exc:
            raise ContainerNotFoundError(f"Container {target!r} was not found.") from exc
        except DockerException as exc:
            raise DockerUnavailableError("Docker daemon refused the request.") from exc
        self.ensure_allowed(info)
        return info

    async def _operate(self, reference: str, action: str) -> ContainerInfo:
        target = self.validate_reference(reference)
        info = await self.get_container_info(target)
        self.ensure_allowed(info)
        client = await self._client_or_connect()

        def work() -> None:
            container = client.containers.get(info.id)
            if action == "start":
                container.start()
            elif action == "stop":
                container.stop(timeout=self.settings.docker_timeout_seconds)
            elif action == "restart":
                container.restart(timeout=self.settings.docker_timeout_seconds)
            else:
                raise ValueError(f"unsupported action: {action}")

        try:
            await self._in_thread(
                work,
                timeout=self.settings.docker_timeout_seconds + 2,
            )
        except DockerException as exc:
            raise DockerOperationError(f"Docker {action} failed for {info.name}.") from exc
        return await self.get_container_info(info.id)

    async def start(self, reference: str) -> ContainerInfo:
        return await self._operate(reference, "start")

    async def stop(self, reference: str) -> ContainerInfo:
        return await self._operate(reference, "stop")

    async def restart(self, reference: str) -> ContainerInfo:
        return await self._operate(reference, "restart")

    async def logs(self, reference: str, tail: int = 40) -> list[str]:
        target = self.validate_reference(reference)
        bounded = max(1, min(int(tail), self.settings.max_log_lines))
        info = await self.get_container_info(target)
        client = await self._client_or_connect()

        def work() -> list[str]:
            container = client.containers.get(info.id)
            payload = container.logs(tail=bounded, timestamps=False)
            if isinstance(payload, bytes):
                text = payload.decode("utf-8", errors="replace")
            else:
                text = str(payload)
            return text.splitlines()

        try:
            lines = await self._in_thread(
                work,
                timeout=self.settings.log_fetch_timeout_seconds,
            )
        except DockerException as exc:
            raise DockerOperationError(f"Could not read logs for {info.name}.") from exc
        return lines[-bounded:] if len(lines) > bounded else lines

    async def summary(self) -> tuple[int, int]:
        infos = await self.list_containers()
        running = sum(1 for info in infos if info.state == "running")
        return running, len(infos)

    async def close(self) -> None:
        if self._client is not None:
            await self._in_thread(self._client.close)
            self._client = None


__all__ = [
    "ContainerInfo",
    "DockerManager",
    "container_info_from_attrs",
    "parse_docker_time",
]
