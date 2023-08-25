"""Bot and dispatcher construction with middleware and router wiring."""

from __future__ import annotations

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BotCommand

from bot.error_handler import handle_error
from bot.middlewares import CallbackThrottleMiddleware
from bot.routers import build_root_router
from config import Settings
from errors import ConfigurationError
from security.auth_guard import AllowlistMiddleware
from services import AppServices

COMMANDS = [
    BotCommand(command="start", description="Open the control plane"),
    BotCommand(command="help", description="Show command reference"),
    BotCommand(command="status", description="Host and Docker health"),
    BotCommand(command="containers", description="Browse containers"),
    BotCommand(command="logs", description="Tail container or unit logs"),
    BotCommand(command="alerts", description="Active incidents"),
    BotCommand(command="whoami", description="Show identity and role"),
    BotCommand(command="cancel", description="Cancel a pending action"),
    BotCommand(command="rollback", description="Revert the last lifecycle action"),
    BotCommand(command="audit", description="Audit history (operators)"),
]


def bot_commands(settings: Settings) -> list[BotCommand]:
    commands = list(COMMANDS)
    if settings.ban_ip_enabled:
        commands.append(BotCommand(command="ban", description="Block an IP address"))
    return commands


def create_bot(settings: Settings) -> Bot:
    if not settings.bot_token:
        raise ConfigurationError("BOT_TOKEN is required to start the bot")
    return Bot(
        token=settings.bot_token,
        default=DefaultBotProperties(
            parse_mode="HTML",
            link_preview_is_disabled=True,
        ),
    )


def create_dispatcher(settings: Settings, services: AppServices) -> Dispatcher:
    dispatcher = Dispatcher(storage=MemoryStorage())
    dispatcher["settings"] = settings
    dispatcher["services"] = services
    dispatcher.update.outer_middleware(
        AllowlistMiddleware(
            services.auth,
            services.audit,
            clock=services.clock,
        )
    )
    dispatcher.callback_query.outer_middleware(
        CallbackThrottleMiddleware(
            limit=settings.callback_rate_limit,
            window_seconds=settings.callback_rate_window_seconds,
            clock=services.clock,
        )
    )
    dispatcher.include_router(build_root_router())
    dispatcher.errors.register(handle_error)
    return dispatcher
