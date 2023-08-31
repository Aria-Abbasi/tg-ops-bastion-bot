"""psutil-backed system metrics collection and Telegram card formatting."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any

import psutil

from config import Settings
from db.audit import utc_now
from text import escape_html, humanize_seconds

GIB = 1024**3


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    cpu_percent: float
    memory_percent: float


@dataclass(frozen=True)
class MetricsSnapshot:
    cpu_percent: float
    load_1: float
    load_5: float
    load_15: float
    memory_total: int
    memory_available: int
    memory_percent: float
    swap_percent: float
    disk_path: str
    disk_total: int
    disk_used: int
    disk_percent: float
    uptime_seconds: int
    top_processes: tuple[ProcessInfo, ...] = field(default_factory=tuple)


def collect_warnings(snapshot: MetricsSnapshot, settings: Settings) -> list[str]:
    warnings: list[str] = []
    if snapshot.cpu_percent >= settings.metrics_cpu_warn:
        warnings.append(
            f"CPU at {snapshot.cpu_percent:.1f}% (warn threshold {settings.metrics_cpu_warn:.0f}%)"
        )
    if snapshot.memory_percent >= settings.metrics_memory_warn:
        warnings.append(
            f"Memory at {snapshot.memory_percent:.1f}% (warn threshold {settings.metrics_memory_warn:.0f}%)"
        )
    if snapshot.disk_percent >= settings.metrics_disk_warn:
        warnings.append(
            f"Disk at {snapshot.disk_percent:.1f}% (warn threshold {settings.metrics_disk_warn:.0f}%)"
        )
    return warnings


def format_metrics(snapshot: MetricsSnapshot, settings: Settings) -> str:
    warnings = collect_warnings(snapshot, settings)
    warning_line = ""
    if warnings:
        warning_line = "\n<b>Attention</b>\n" + "\n".join(
            f"- {escape_html(item)}" for item in warnings
        )
    memory_used = snapshot.memory_total - snapshot.memory_available
    lines = [
        "<b>Server status</b>",
        f"CPU: {snapshot.cpu_percent:.1f}%",
        f"Load: {snapshot.load_1:.2f} / {snapshot.load_5:.2f} / {snapshot.load_15:.2f}",
        (
            f"Memory: {snapshot.memory_percent:.1f}% "
            f"({memory_used / GIB:.1f} / {snapshot.memory_total / GIB:.1f} GiB)"
        ),
        f"Swap: {snapshot.swap_percent:.1f}%",
        (
            f"Disk {escape_html(snapshot.disk_path)}: {snapshot.disk_percent:.1f}% "
            f"({snapshot.disk_used / GIB:.1f} / {snapshot.disk_total / GIB:.1f} GiB)"
        ),
        f"Uptime: {humanize_seconds(snapshot.uptime_seconds)}",
    ]
    top = snapshot.top_processes
    if top:
        lines.append("<b>Top processes</b>")
        process_lines = [
            f"{escape_html(proc.name)[:40]:<40} {proc.cpu_percent:5.1f}% {proc.memory_percent:5.1f}%"
            for proc in top
        ]
        lines.append("<pre>" + "\n".join(process_lines) + "</pre>")
    if warning_line:
        lines.append(warning_line.strip())
    return "\n".join(lines)


class SystemMetricsService:
    """Collect host metrics without shelling out."""

    def __init__(
        self,
        settings: Settings,
        *,
        psutil_module: Any | None = None,
        clock=utc_now,
    ) -> None:
        self.settings = settings
        self.psutil = psutil_module or psutil
        self.clock = clock

    async def collect(self) -> MetricsSnapshot:
        return await asyncio.to_thread(self._collect_sync)

    def _collect_sync(self) -> MetricsSnapshot:
        p = self.psutil
        now = self.clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        cpu = float(p.cpu_percent(interval=None))
        load_1, load_5, load_15 = self._load_average()
        memory = p.virtual_memory()
        swap = p.swap_memory()
        disk = p.disk_usage(str(self.settings.disk_path))
        boot_time = float(p.boot_time())
        uptime = max(0, int(now.timestamp() - boot_time))
        processes = self._top_processes()
        return MetricsSnapshot(
            cpu_percent=max(0.0, min(100.0, cpu)),
            load_1=load_1,
            load_5=load_5,
            load_15=load_15,
            memory_total=int(memory.total),
            memory_available=int(memory.available),
            memory_percent=float(memory.percent),
            swap_percent=float(swap.percent),
            disk_path=str(self.settings.disk_path),
            disk_total=int(disk.total),
            disk_used=int(disk.used),
            disk_percent=float(disk.percent),
            uptime_seconds=uptime,
            top_processes=processes,
        )

    def _load_average(self) -> tuple[float, float, float]:
        try:
            values = self.psutil.getloadavg()
        except (AttributeError, OSError):
            return 0.0, 0.0, 0.0
        return tuple(float(value) for value in values[:3])  # type: ignore[return-value]

    def _top_processes(self) -> tuple[ProcessInfo, ...]:
        limit = max(1, min(20, self.settings.metrics_top_processes))
        entries: list[ProcessInfo] = []
        for process in self.psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
            try:
                info = process.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            try:
                pid = int(info.get("pid") or 0)
            except (TypeError, ValueError):
                continue
            if pid <= 0:
                continue
            entries.append(
                ProcessInfo(
                    pid=pid,
                    name=str(info.get("name") or "unknown"),
                    cpu_percent=float(info.get("cpu_percent") or 0.0),
                    memory_percent=float(info.get("memory_percent") or 0.0),
                )
            )
        entries.sort(key=lambda item: (-item.cpu_percent, -item.memory_percent, item.name))
        return tuple(entries[:limit])
