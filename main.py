"""Process entrypoint for the Telegram bot and Alertmanager webhook server."""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
from typing import Any

import uvicorn
from aiogram.exceptions import TelegramAPIError

from bot.factory import bot_commands, create_bot, create_dispatcher
from bot.notifier import TelegramAlertNotifier
from bot.scheduler import MaintenanceScheduler
from config import Settings
from errors import ConfigurationError
from logging_setup import configure_logging, get_logger
from services import create_services
from webhook.alert_receiver import create_app

logger = get_logger("main")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bastion Ops Telegram control plane")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration, initialize the schema, and exit",
    )
    parser.add_argument(
        "--no-webhook",
        action="store_true",
        help="Run polling only without the Alertmanager HTTP server",
    )
    return parser.parse_args(argv)


async def check_configuration(settings: Settings, *, with_webhook: bool) -> dict[str, Any]:
    settings.validate_for_runtime(require_webhook=with_webhook)
    services = await create_services(settings)
    try:
        summary = {
            "status": "ok",
            "database": str(settings.database_path),
            "tables": await services.database.table_names(),
            "viewer_ids": sorted(settings.viewer_ids),
            "operator_ids": sorted(settings.operator_ids),
            "totp_configured": settings.totp_configured,
            "webhook_enabled": with_webhook and settings.webhook_enabled,
            "webhook_port": settings.webhook_port if with_webhook else None,
            "ban_ip_enabled": settings.ban_ip_enabled,
            "ban_ip_dry_run": settings.ban_ip_dry_run,
        }
    finally:
        await services.close()
    return summary


async def run_application(settings: Settings, *, with_webhook: bool) -> None:
    settings.validate_for_runtime(require_webhook=with_webhook)
    if not settings.totp_configured:
        logger.warning("TOTP_SECRET is empty; destructive actions are disabled")
    services = await create_services(settings)
    bot = create_bot(settings)
    dispatcher = create_dispatcher(settings, services)
    notifier = TelegramAlertNotifier(bot)
    webhook_app = create_app(
        settings,
        notifier=notifier,
        database=services.database,
        alerts=services.alerts,
    )
    scheduler = MaintenanceScheduler(services)
    server = uvicorn.Server(
        uvicorn.Config(
            webhook_app,
            host=settings.webhook_host,
            port=settings.webhook_port,
            log_config=None,
            access_log=False,
            lifespan="on",
        )
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    if sys.platform == "win32":
        logger.info("signal handlers are not available on this platform")
    else:
        for signal_name in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(signal_name, stop_event.set)
            except (RuntimeError, ValueError):
                logger.warning("could not install a handler for %s", signal_name)

    try:
        await bot.set_my_commands(bot_commands(settings))
    except TelegramAPIError:
        logger.warning("could not register bot commands with Telegram")

    scheduler.start()
    tasks: list[asyncio.Task[Any]] = []
    polling_task = asyncio.create_task(
        dispatcher.start_polling(
            bot,
            handle_signals=False,
            close_bot_session=False,
        ),
        name="telegram-polling",
    )
    tasks.append(polling_task)
    if with_webhook and settings.webhook_enabled:
        tasks.append(asyncio.create_task(server.serve(), name="webhook-server"))
    stop_task = asyncio.create_task(stop_event.wait(), name="stop-signal")
    tasks.append(stop_task)
    logger.info(
        "control plane starting",
        extra={
            "webhook_enabled": with_webhook and settings.webhook_enabled,
            "webhook_port": settings.webhook_port,
        },
    )
    try:
        done, _pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task is stop_task:
                continue
            error = task.exception()
            if error is not None:
                raise error
    finally:
        stop_event.set()
        server.should_exit = True
        dispatcher.stop_polling()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        scheduler.shutdown()
        await services.close()
        await bot.session.close()
        logger.info("control plane stopped")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        settings = Settings.from_env()
        configure_logging(settings.log_level)
        with_webhook = not args.no_webhook
        if args.check:
            summary = asyncio.run(check_configuration(settings, with_webhook=with_webhook))
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0
        asyncio.run(run_application(settings, with_webhook=with_webhook))
        return 0
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
