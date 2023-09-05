"""Shared fixtures and fake adapters for the offline test suite."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pyotp
from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.fsm.storage.base import StorageKey
from aiogram.types import CallbackQuery, Chat, Message, Update, User

from config import Settings
from ops.command import CommandResult
from ops.docker_manager import DockerManager

TEST_NOW = datetime(2023, 8, 14, 8, 45, tzinfo=UTC)
BOT_TOKEN = "123456789:" + "A" * 30


@dataclass
class FakeClock:
    now: datetime = TEST_NOW

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now = self.now + timedelta(seconds=seconds)


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "bot_token": BOT_TOKEN,
        "database_path": tmp_path / "bastion.db",
        "viewer_ids": frozenset({2001}),
        "operator_ids": frozenset({1001}),
        "totp_secret": pyotp.random_base32(),
        "totp_issuer": "Bastion Test",
        "totp_ttl_seconds": 120,
        "allowed_containers": frozenset({"web", "db", "cache"}),
        "systemd_units": frozenset({"nginx.service"}),
        "alert_webhook_token": "test-webhook-token-0123456789",
        "alert_chat_id": -1001234567890,
        "alert_source_url": "https://prometheus.example.internal",
        "alert_dedupe_seconds": 300,
        "alert_silence_seconds": 3600,
        "status_refresh_cooldown_seconds": 3.0,
        "callback_rate_limit": 25,
        "callback_rate_window_seconds": 2.0,
        "metrics_cpu_warn": 85.0,
        "metrics_memory_warn": 85.0,
        "metrics_disk_warn": 90.0,
        "ban_ip_enabled": False,
        "ban_ip_dry_run": True,
        "ban_ip_command": "nft add element inet filter blackhole {ip}",
    }
    values.update(overrides)
    return Settings(**values)


@dataclass
class FakeProcess:
    pid: int
    name: str
    cpu_percent: float
    memory_percent: float

    @property
    def info(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
        }


class FakePsutil:
    def __init__(
        self,
        *,
        cpu_percent: float = 12.5,
        memory_percent: float = 40.0,
        disk_percent: float = 55.0,
        boot_offset_seconds: int = 9900,
        processes: list[FakeProcess] | None = None,
    ) -> None:
        self.cpu = cpu_percent
        self.memory_percent = memory_percent
        self.disk_percent = disk_percent
        self.boot_offset_seconds = boot_offset_seconds
        self.processes = processes or [
            FakeProcess(1, "init", 0.1, 0.2),
            FakeProcess(42, "python", 22.5, 3.1),
            FakeProcess(77, "postgres", 9.0, 12.0),
            FakeProcess(88, "sleepy", 0.0, 0.1),
        ]

    def cpu_percent(self, interval=None) -> float:  # noqa: ANN001
        return self.cpu

    def virtual_memory(self):
        total = 16 * 1024**3
        available = int(total * (1 - self.memory_percent / 100))
        return SimpleNamespace(total=total, available=available, percent=self.memory_percent)

    def swap_memory(self):
        return SimpleNamespace(percent=2.5)

    def disk_usage(self, path: str):
        total = 100 * 1024**3
        used = int(total * self.disk_percent / 100)
        return SimpleNamespace(total=total, used=used, percent=self.disk_percent)

    def getloadavg(self):
        return (0.5, 0.7, 0.9)

    def boot_time(self) -> float:
        return TEST_NOW.timestamp() - self.boot_offset_seconds

    def process_iter(self, attrs=None):  # noqa: ANN001
        return list(self.processes)


class FakeContainer:
    def __init__(
        self,
        *,
        id: str,
        name: str,
        status: str = "running",
        health: str = "healthy",
        image: str = "example:latest",
        logs: list[str] | None = None,
        started_at: str = "2023-08-14T06:00:00.000000000Z",
    ) -> None:
        self.id = id
        self.name = name
        self.status = status
        self.health = health
        self.image = image
        self.log_lines = logs or [f"{name} log line {index}" for index in range(1, 46)]
        self.started_at = started_at
        self.operations: list[tuple[str, int | None]] = []
        self.attrs: dict[str, Any] = {
            "Id": id,
            "Name": f"/{name}",
            "Config": {"Image": image},
            "State": {
                "Status": status,
                "StartedAt": started_at,
                "ExitCode": 0,
                "Health": {"Status": health},
            },
        }

    def _set_status(self, status: str) -> None:
        self.status = status
        self.attrs["State"]["Status"] = status

    def start(self) -> None:
        self.operations.append(("start", None))
        self._set_status("running")

    def stop(self, timeout: int | None = None) -> None:
        self.operations.append(("stop", timeout))
        self._set_status("exited")

    def restart(self, timeout: int | None = None) -> None:
        self.operations.append(("restart", timeout))
        self._set_status("running")

    def logs(self, tail: int = 40, timestamps: bool = False) -> bytes:
        del timestamps
        return "\n".join(self.log_lines[-tail:]).encode()


class FakeContainers:
    def __init__(self, owner: FakeDockerClient, containers: list[FakeContainer]) -> None:
        self.owner = owner
        self.items = containers

    def list(self, all: bool = True):  # noqa: A002, ANN001
        del all
        if self.owner.unavailable:
            raise self.owner.docker_error()
        return list(self.items)

    def get(self, reference: str) -> FakeContainer:
        self.owner.get_calls += 1
        if self.owner.unavailable:
            raise self.owner.docker_error()
        for item in self.items:
            if reference in {item.name, item.id} or item.id.startswith(reference):
                return item
        raise self.owner.not_found(reference)


class FakeDockerClient:
    def __init__(self, containers: list[FakeContainer] | None = None) -> None:
        self.unavailable = False
        self.closed = False
        self.containers = FakeContainers(self, containers or [])
        self.get_calls = 0

    @staticmethod
    def docker_error() -> Exception:
        import docker

        return docker.errors.DockerException("daemon unavailable")

    @staticmethod
    def not_found(reference: str) -> Exception:
        import docker

        return docker.errors.NotFound(f"container {reference} not found")

    def close(self) -> None:
        self.closed = True

    def get_container(self, reference: str) -> FakeContainer:
        return self.containers.get(reference)


def default_containers() -> list[FakeContainer]:
    return [
        FakeContainer(id="aaaaaaaaaaaa", name="web", image="nginx:1.25", health="healthy"),
        FakeContainer(
            id="bbbbbbbbbbbb",
            name="db",
            status="exited",
            health="none",
            image="postgres:16",
            started_at="2023-08-13T10:00:00Z",
        ),
        FakeContainer(
            id="cccccccccccc",
            name="cache",
            image="redis:7",
            health="unhealthy",
        ),
        FakeContainer(id="dddddddddddd", name="intruder", image="evil:latest"),
    ]


def make_docker_manager(
    settings: Settings,
    client: FakeDockerClient,
    clock: FakeClock,
) -> DockerManager:
    return DockerManager(settings, client=client, clock=clock)


class RecordingRunner:
    def __init__(self, result: CommandResult | None = None) -> None:
        self.result = result or CommandResult(0, "unit line 1\nunit line 2", "")
        self.calls: list[tuple[tuple[str, ...], float]] = []
        self.timeout = False

    async def run(self, argv, timeout: float) -> CommandResult:  # noqa: ANN001
        from errors import CommandTimeoutError

        self.calls.append((tuple(argv), timeout))
        if self.timeout:
            raise CommandTimeoutError("runner timeout")
        return self.result


class RecordingSession:
    """Offline Bot API transport that records methods and delegates shortcuts.

    aiogram shortcuts build method objects and await them through the session,
    so patching `bot.send_message` alone does not intercept `Message.answer`.
    This session records every method and routes the common calls to the bot's
    AsyncMocks. Tests therefore exercise real Update parsing and routing without
    opening a network connection.
    """

    def __init__(self) -> None:
        self.methods: list[Any] = []

    async def __call__(self, bot: Bot, method: Any, timeout: int | None = None) -> Any:
        del timeout
        self.methods.append(method)
        name = type(method).__name__
        if name == "SendMessage":
            return await bot.send_message(
                chat_id=method.chat_id,
                text=method.text,
                reply_markup=method.reply_markup,
                parse_mode=method.parse_mode,
            )
        if name == "EditMessageText":
            return await bot.edit_message_text(
                chat_id=method.chat_id,
                message_id=method.message_id,
                text=method.text,
                reply_markup=method.reply_markup,
            )
        if name == "AnswerCallbackQuery":
            return await bot.answer_callback_query(
                callback_query_id=method.callback_query_id,
                text=method.text,
                show_alert=bool(method.show_alert),
            )
        if name == "SendChatAction":
            return await bot.send_chat_action(chat_id=method.chat_id, action=method.action)
        if name == "DeleteMessage":
            return await bot.delete_message(chat_id=method.chat_id, message_id=method.message_id)
        if name == "SetMyCommands":
            return await bot.set_my_commands(commands=method.commands)
        return True

    async def close(self) -> None:
        return None

    async def stream_content(self, *args: Any, **kwargs: Any):
        raise AssertionError("streaming is not used in offline tests")


def session_of(bot: Bot) -> RecordingSession:
    session = bot.session
    assert isinstance(session, RecordingSession)
    return session


def sent_texts(bot: Bot) -> list[str]:
    return [str(call.kwargs.get("text", "")) for call in bot.send_message.await_args_list]


def edited_texts(bot: Bot) -> list[str]:
    return [str(call.kwargs.get("text", "")) for call in bot.edit_message_text.await_args_list]


def callback_answers(bot: Bot) -> list[dict[str, Any]]:
    return [dict(call.kwargs) for call in bot.answer_callback_query.await_args_list]


def make_bot(settings: Settings) -> Bot:
    bot = Bot(
        token=settings.bot_token,
        session=RecordingSession(),
        default=DefaultBotProperties(parse_mode="HTML"),
    )
    bot.send_message = AsyncMock(return_value=SimpleNamespace(message_id=500))
    bot.edit_message_text = AsyncMock(return_value=SimpleNamespace(message_id=500))
    bot.answer_callback_query = AsyncMock(return_value=True)
    bot.send_chat_action = AsyncMock(return_value=True)
    bot.delete_message = AsyncMock(return_value=True)
    bot.set_my_commands = AsyncMock(return_value=True)
    return bot


def make_message(
    *,
    user_id: int,
    text: str,
    message_id: int = 10,
    username: str = "tester",
    chat_type: str = "private",
    chat_id: int | None = None,
) -> Message:
    return Message(
        message_id=message_id,
        date=TEST_NOW,
        chat=Chat(id=chat_id if chat_id is not None else user_id, type=chat_type),
        from_user=User(id=user_id, is_bot=False, first_name="Tester", username=username),
        text=text,
    )


def message_update(
    text: str,
    *,
    user_id: int = 1001,
    update_id: int = 1,
    message_id: int = 10,
    username: str = "tester",
    chat_type: str = "private",
    chat_id: int | None = None,
) -> Update:
    return Update(
        update_id=update_id,
        message=make_message(
            user_id=user_id,
            text=text,
            message_id=message_id,
            username=username,
            chat_type=chat_type,
            chat_id=chat_id,
        ),
    )


def callback_update(
    data: str,
    *,
    user_id: int = 1001,
    update_id: int = 2,
    message_id: int = 20,
    card_text: str = "card",
    username: str = "tester",
    chat_type: str = "private",
    chat_id: int | None = None,
) -> Update:
    message = make_message(
        user_id=user_id,
        text=card_text,
        message_id=message_id,
        username=username,
        chat_type=chat_type,
        chat_id=chat_id,
    )
    query = CallbackQuery(
        id=f"callback-{update_id}",
        from_user=User(id=user_id, is_bot=False, first_name="Tester", username=username),
        chat_instance="chat-instance",
        data=data,
        message=message,
    )
    return Update(update_id=update_id, callback_query=query)


async def feed(dispatcher: Dispatcher, bot: Bot, update: Update):
    return await dispatcher.feed_update(bot, update)


def sent_markup(bot: Bot):
    call = bot.send_message.call_args
    if call is None:
        return None
    return call.kwargs.get("reply_markup")


def edited_markup(bot: Bot):
    call = bot.edit_message_text.call_args
    if call is None:
        return None
    return call.kwargs.get("reply_markup")


def find_callback(markup, label: str | None = None) -> str | None:  # noqa: ANN001
    if markup is None:
        return None
    for row in markup.inline_keyboard:
        for button in row:
            if label is None or label.lower() in button.text.lower():
                return button.callback_data
    return None


def all_callbacks(markup) -> list[str]:  # noqa: ANN001
    if markup is None:
        return []
    return [
        button.callback_data
        for row in markup.inline_keyboard
        for button in row
        if button.callback_data
    ]


async def state_for(dispatcher: Dispatcher, bot: Bot, user_id: int):  # noqa: ANN201
    key = StorageKey(bot_id=bot.id, chat_id=user_id, user_id=user_id)
    return await dispatcher.storage.get_state(key)


def totp_code(settings: Settings, at: datetime) -> str:
    return pyotp.TOTP(settings.totp_secret).at(at)
