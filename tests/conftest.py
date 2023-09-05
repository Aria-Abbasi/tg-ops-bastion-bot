"""Pytest fixtures: fresh database, fake Docker, fake psutil, and a bot."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from aiogram import Bot, Dispatcher

from bot.factory import create_dispatcher
from db.audit import utc_now
from services import AppServices, create_services
from tests.helpers import (
    FakeClock,
    FakeDockerClient,
    FakePsutil,
    RecordingRunner,
    default_containers,
    make_bot,
    make_docker_manager,
    make_settings,
)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def fake_client() -> FakeDockerClient:
    return FakeDockerClient(default_containers())


@pytest.fixture
def runner() -> RecordingRunner:
    return RecordingRunner()


@pytest.fixture
def fake_psutil() -> FakePsutil:
    return FakePsutil()


@pytest_asyncio.fixture
async def services(
    settings,
    clock: FakeClock,
    fake_client: FakeDockerClient,
    runner: RecordingRunner,
    fake_psutil: FakePsutil,
) -> AsyncIterator[AppServices]:
    manager = make_docker_manager(settings, fake_client, clock)
    service_graph = await create_services(
        settings,
        docker_manager=manager,
        runner=runner,
        psutil_module=fake_psutil,
        clock=clock,
    )
    yield service_graph
    await service_graph.close()


@pytest.fixture
def bot(settings) -> Bot:
    return make_bot(settings)


@pytest.fixture
def dispatcher(settings, services, bot) -> Dispatcher:
    return create_dispatcher(settings, services)


@pytest.fixture
def now():
    return utc_now()
