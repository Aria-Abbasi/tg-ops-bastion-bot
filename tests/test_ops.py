"""Docker adapter, psutil metrics, subprocess runner, and scheduler tests."""

from __future__ import annotations

import subprocess

import pytest

from errors import (
    CommandTimeoutError,
    ContainerNotAllowedError,
    ContainerNotFoundError,
    DockerUnavailableError,
    InvalidTargetError,
)
from ops.command import SubprocessRunner
from ops.docker_manager import container_info_from_attrs
from ops.system_metrics import SystemMetricsService, collect_warnings, format_metrics
from tests.helpers import (
    TEST_NOW,
    FakeContainer,
    FakeProcess,
    FakePsutil,
)
from webhook.models import NormalizedAlert


async def test_docker_lists_only_allowed_containers(services):
    containers = await services.docker.list_containers()
    assert [item.name for item in containers] == ["cache", "db", "web"]
    running, total = await services.docker.summary()
    assert (running, total) == (2, 3)


async def test_docker_daemon_down_is_a_domain_error(services, fake_client):
    fake_client.unavailable = True
    with pytest.raises(DockerUnavailableError):
        await services.docker.list_containers()
    with pytest.raises(DockerUnavailableError):
        await services.docker.get_container_info("web")


async def test_docker_operations_update_state(services, fake_client):
    started = await services.docker.start("db")
    assert started.state == "running"
    assert fake_client.containers.get("db").operations == [("start", None)]
    stopped = await services.docker.stop("web")
    assert stopped.state == "exited"
    restarted = await services.docker.restart("web")
    assert restarted.state == "running"
    assert fake_client.containers.get("web").operations == [
        ("stop", 15),
        ("restart", 15),
    ]


async def test_docker_allowlist_and_reference_validation(services):
    with pytest.raises(ContainerNotAllowedError):
        await services.docker.get_container_info("intruder")
    with pytest.raises(InvalidTargetError):
        await services.docker.get_container_info("web;reboot")
    with pytest.raises(ContainerNotFoundError):
        await services.docker.get_container_info("missing")


async def test_container_info_is_parsed_from_attrs(clock):
    container = FakeContainer(
        id="1234567890abcdef",
        name="api",
        status="running",
        health="healthy",
        image="ghcr.io/example/api:2.1",
        started_at="2023-08-14T07:45:00Z",
    )
    info = container_info_from_attrs(container, now=TEST_NOW)
    assert info.name == "api"
    assert info.short_id == "1234567890ab"
    assert info.image == "ghcr.io/example/api:2.1"
    assert info.health_label == "healthy"
    assert info.uptime_seconds == 3600
    assert info.uptime_label == "1h 0m"


async def test_docker_client_is_closed(services, fake_client):
    await services.docker.close()
    assert fake_client.closed is True


async def test_metrics_snapshot_and_card(services):
    snapshot = await services.metrics.collect()
    assert snapshot.cpu_percent == 12.5
    assert snapshot.memory_percent == 40.0
    assert snapshot.disk_percent == 55.0
    assert snapshot.uptime_seconds == 9900
    assert snapshot.top_processes[0].name == "python"
    text = format_metrics(snapshot, services.settings)
    assert "Server status" in text
    assert "CPU: 12.5%" in text
    assert "Top processes" in text
    assert "Attention" not in text


async def test_metrics_warn_at_configured_thresholds(services):
    strict = services.settings.model_copy(
        update={
            "metrics_cpu_warn": 10.0,
            "metrics_memory_warn": 30.0,
            "metrics_disk_warn": 50.0,
        }
    )
    snapshot = await services.metrics.collect()
    warnings = collect_warnings(snapshot, strict)
    assert len(warnings) == 3
    assert "CPU at 12.5%" in warnings[0]
    assert "Attention" in format_metrics(snapshot, strict)


async def test_metrics_clamp_impossible_cpu(services, fake_psutil):
    fake_psutil.cpu = 150.0
    assert (await services.metrics.collect()).cpu_percent == 100.0
    fake_psutil.cpu = -3.0
    assert (await services.metrics.collect()).cpu_percent == 0.0


async def test_top_processes_are_bounded(services):
    bounded = SystemMetricsService(
        services.settings.model_copy(update={"metrics_top_processes": 2}),
        psutil_module=FakePsutil(
            processes=[
                FakeProcess(1, "one", 50.0, 1.0),
                FakeProcess(2, "two", 40.0, 2.0),
                FakeProcess(3, "three", 30.0, 3.0),
            ]
        ),
        clock=services.clock,
    )
    snapshot = await bounded.collect()
    assert [proc.name for proc in snapshot.top_processes] == ["one", "two"]


async def test_load_average_falls_back_to_zero(services):
    class NoLoad(FakePsutil):
        def getloadavg(self):
            raise OSError("not supported")

    fallback = SystemMetricsService(services.settings, psutil_module=NoLoad(), clock=services.clock)
    snapshot = await fallback.collect()
    assert (snapshot.load_1, snapshot.load_5, snapshot.load_15) == (0.0, 0.0, 0.0)


async def test_subprocess_runner_uses_argv_without_a_shell(monkeypatch):
    calls: list[dict] = []

    def fake_run(argv, **kwargs):
        calls.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(argv, 0, "hello", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = await SubprocessRunner().run(["printf", "%s", "hello"], timeout=3)
    assert result.returncode == 0
    assert result.combined_output == "hello"
    assert calls[0]["argv"] == ["printf", "%s", "hello"]
    assert calls[0]["shell"] is False
    assert calls[0]["timeout"] == 3


async def test_subprocess_runner_reports_timeouts_and_missing_binaries(monkeypatch):
    def timeout_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(subprocess, "run", timeout_run)
    with pytest.raises(CommandTimeoutError):
        await SubprocessRunner().run(["sleep", "5"], timeout=1)

    def missing_run(argv, **kwargs):
        raise FileNotFoundError(2, "No such file", argv[0])

    monkeypatch.setattr(subprocess, "run", missing_run)
    with pytest.raises(CommandTimeoutError):
        await SubprocessRunner().run(["missing-binary"], timeout=1)


async def test_empty_argv_is_rejected():
    with pytest.raises(ValueError):
        await SubprocessRunner().run([], timeout=1)


async def test_scheduler_run_once_is_idempotent(services, fake_client):
    from bot.scheduler import MaintenanceScheduler

    pending_token, _pending = await services.pending.create(
        user_id=1001,
        role="operator",
        action="container.stop",
        target="web",
        preconditions={},
        summary="Stop web",
    )
    alert = NormalizedAlert(
        fingerprint="fp-silence",
        status="firing",
        severity="warning",
        summary="Disk pressure",
        description="",
        starts_at=TEST_NOW.isoformat(),
    )
    record, _notify = await services.alerts.register_firing(
        alert, now=services.clock(), dedupe_seconds=0
    )
    await services.alerts.mark_silenced(record.id, 1001, seconds=3600, now=services.clock())
    async with services.database.transaction() as connection:
        await connection.execute(
            "INSERT INTO used_totp (user_id, code_hash, used_at) VALUES (?, ?, ?)",
            (1001, "old-code", TEST_NOW.isoformat()),
        )
    services.clock.advance(4000)
    report = await MaintenanceScheduler(services).run_once()
    assert report.expired_pending_actions == 1
    assert report.expired_used_codes == 1
    assert report.expired_silences == 1
    assert await services.pending_repository.count() == 0
    assert pending_token


async def test_scheduler_starts_and_stops(services):
    from bot.scheduler import MaintenanceScheduler

    scheduler = MaintenanceScheduler(services, interval_seconds=60)
    assert scheduler.running is False
    scheduler.start()
    try:
        assert scheduler.running is True
        jobs = scheduler._scheduler.get_jobs()
        assert len(jobs) == 1
        assert jobs[0].id == "bastion-maintenance"
        scheduler.start()
        assert scheduler.running is True
    finally:
        scheduler.shutdown()
    assert scheduler.running is False
