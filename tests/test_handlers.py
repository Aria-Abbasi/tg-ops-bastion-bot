"""Command handlers, inline callbacks, FSM confirmation, and audit behavior."""

from __future__ import annotations

import dataclasses

from aiogram.fsm.storage.base import StorageKey
from aiogram.types.error_event import ErrorEvent

from bot.error_handler import handle_error
from bot.factory import create_dispatcher
from bot.keyboards import (
    AlertActionCB,
    AuditPageCB,
    ConfirmActionCB,
    ContainerActionCB,
    ContainerMenuCB,
)
from bot.states import TotpFlow
from db.alerts import NormalizedAlert
from ops.actions import ActionExecutor
from tests.helpers import (
    TEST_NOW,
    callback_update,
    edited_markup,
    feed,
    find_callback,
    message_update,
    sent_markup,
    totp_code,
)


def local_services(services, runner=None, **updates):
    settings = services.settings.model_copy(update=updates)
    overrides = {"settings": settings}
    if "ban_ip_enabled" in updates or "ban_ip_dry_run" in updates:
        overrides["executor"] = ActionExecutor(settings, services.docker, runner=runner)
    return dataclasses.replace(services, **overrides), settings


async def start_restart_confirmation(dispatcher, bot, services, *, user_id=1001):
    data = ContainerActionCB(action="restart", ref="aaaaaaaaaaaa", page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=user_id, update_id=21))
    markup = edited_markup(bot)
    confirm = find_callback(markup, "Confirm")
    assert confirm is not None
    await feed(
        dispatcher,
        bot,
        callback_update(confirm, user_id=user_id, update_id=22),
    )
    return confirm


async def seed_alert(services, *, fingerprint="fp-1", container="web"):
    alert = NormalizedAlert(
        fingerprint=fingerprint,
        status="firing",
        severity="critical",
        summary="Disk almost full",
        description="root filesystem above 90 percent",
        starts_at=TEST_NOW.isoformat(),
        labels={"severity": "critical", "container": container},
        container=container,
    )
    record, _should_notify = await services.alerts.register_firing(
        alert, now=services.clock(), dedupe_seconds=300
    )
    return record


async def test_status_command_renders_metrics_and_refresh(dispatcher, bot, services):
    await feed(dispatcher, bot, message_update("/status", user_id=2001))
    text = bot.send_message.await_args.kwargs["text"]
    assert "Server status" in text
    assert "CPU:" in text
    assert "Docker:" in text
    assert find_callback(sent_markup(bot)) == "sr:status"
    bot.send_chat_action.assert_awaited()


async def test_status_refresh_edits_in_place_then_cools_down(dispatcher, bot, services):
    await feed(dispatcher, bot, callback_update("sr:status", user_id=2001, update_id=31))
    assert bot.edit_message_text.await_count == 1
    assert "Server status" in bot.edit_message_text.await_args.kwargs["text"]
    assert bot.answer_callback_query.await_args.kwargs["text"] == "Status refreshed."
    await feed(dispatcher, bot, callback_update("sr:status", user_id=2001, update_id=32))
    assert bot.edit_message_text.await_count == 1
    assert "cooling down" in bot.answer_callback_query.await_args.kwargs["text"]


async def test_containers_pagination_uses_fresh_pages(dispatcher, bot, services):
    small, _settings = local_services(services, container_page_size=2)
    local_dispatcher = create_dispatcher(small.settings, small)
    await feed(local_dispatcher, bot, message_update("/containers", user_id=2001))
    text = bot.send_message.await_args.kwargs["text"]
    assert "Page 1/2" in text
    assert "intruder" not in text
    next_callback = find_callback(sent_markup(bot), "Next")
    assert next_callback is not None
    await feed(
        local_dispatcher,
        bot,
        callback_update(next_callback, user_id=2001, update_id=41),
    )
    edited = bot.edit_message_text.await_args.kwargs["text"]
    assert "Page 2/2" in edited
    assert "web" in edited


async def test_viewer_detail_has_no_destructive_buttons(dispatcher, bot):
    data = ContainerMenuCB(ref="aaaaaaaaaaaa", page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=2001, update_id=51))
    text = bot.edit_message_text.await_args.kwargs["text"]
    assert "nginx:1.25" in text
    assert "Logs" in text
    labels = [button.text for row in edited_markup(bot).inline_keyboard for button in row]
    assert not any(label in {"Start", "Stop", "Restart"} for label in labels)


async def test_operator_restart_requires_totp_and_executes(
    dispatcher, bot, services, settings, fake_client
):
    await start_restart_confirmation(dispatcher, bot, services)
    assert "Two-factor confirmation" in bot.edit_message_text.await_args.kwargs["text"]
    await feed(
        dispatcher,
        bot,
        message_update(
            totp_code(settings, services.clock()),
            user_id=1001,
            update_id=23,
        ),
    )
    web = fake_client.containers.get("web")
    assert web.operations == [("restart", settings.docker_timeout_seconds)]
    assert "Action completed" in bot.send_message.await_args.kwargs["text"]
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "container.restart"
    assert history.entries[0].totp_verified is True
    assert history.entries[0].success is True


async def test_invalid_totp_code_does_not_execute_the_action(
    dispatcher, bot, services, settings, fake_client
):
    await start_restart_confirmation(dispatcher, bot, services)
    valid = totp_code(settings, services.clock())
    wrong = "000000" if valid != "000000" else "111111"
    await feed(
        dispatcher,
        bot,
        message_update(wrong, user_id=1001, update_id=24),
    )
    assert fake_client.containers.get("web").operations == []
    assert "not valid" in bot.send_message.await_args.kwargs["text"]
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "totp.verify"
    assert history.entries[0].totp_verified is False
    assert history.entries[0].success is False
    await feed(
        dispatcher,
        bot,
        message_update(valid, user_id=1001, update_id=25),
    )
    assert fake_client.containers.get("web").operations == [
        ("restart", settings.docker_timeout_seconds)
    ]


async def test_cancel_callback_revokes_the_pending_token(dispatcher, bot, services):
    await start_restart_confirmation(dispatcher, bot, services)
    cancel = find_callback(edited_markup(bot), "Cancel")
    assert cancel is not None
    state_before = await services.pending_repository.count(unconsumed_only=True)
    assert state_before == 1
    await feed(
        dispatcher,
        bot,
        callback_update(cancel, user_id=1001, update_id=26),
    )
    assert await services.pending_repository.count(unconsumed_only=True) == 0
    assert "cancelled" in bot.edit_message_text.await_args.kwargs["text"].lower()
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "action.cancelled"


async def test_destructive_action_is_disabled_without_totp_secret(
    dispatcher, bot, services, fake_client, runner, fake_psutil
):
    disabled, _settings = local_services(services, totp_secret="")
    local_dispatcher = create_dispatcher(disabled.settings, disabled)
    data = ContainerActionCB(action="stop", ref="aaaaaaaaaaaa", page=0).pack()
    await feed(local_dispatcher, bot, callback_update(data, user_id=1001, update_id=61))
    assert "TOTP is not configured" in bot.answer_callback_query.await_args.kwargs["text"]
    assert fake_client.containers.get("web").operations == []
    assert await disabled.pending_repository.count() == 0


async def test_audit_command_is_operator_only_and_paginates(dispatcher, bot, services):
    for index in range(10):
        await services.audit.record(
            user_id=1001,
            username="operator",
            role="operator",
            action=f"test.action.{index}",
            success=True,
        )
    await feed(dispatcher, bot, message_update("/audit", user_id=2001, update_id=71))
    assert "Operator role required" in bot.send_message.await_args.kwargs["text"]
    await feed(dispatcher, bot, message_update("/audit", user_id=1001, update_id=72))
    assert "Page 1/2" in bot.send_message.await_args.kwargs["text"]
    next_page = AuditPageCB(page=1).pack()
    await feed(dispatcher, bot, callback_update(next_page, user_id=1001, update_id=73))
    assert "Page 2/2" in bot.edit_message_text.await_args.kwargs["text"]


async def test_alert_acknowledge_and_silence(dispatcher, bot, services):
    alert = await seed_alert(services)
    await feed(dispatcher, bot, message_update("/alerts", user_id=2001, update_id=81))
    assert "Disk almost full" in bot.send_message.await_args.kwargs["text"]
    denied = AlertActionCB(action="ack", alert_id=alert.id, page=0).pack()
    await feed(dispatcher, bot, callback_update(denied, user_id=2001, update_id=82))
    assert "Operator role required" in bot.answer_callback_query.await_args.kwargs["text"]
    ack = AlertActionCB(action="ack", alert_id=alert.id, page=0).pack()
    await feed(dispatcher, bot, callback_update(ack, user_id=1001, update_id=83))
    stored = await services.alerts.get_by_id(alert.id)
    assert stored is not None and stored.acknowledged_by == 1001
    assert "Acknowledged by user 1001" in bot.edit_message_text.await_args.kwargs["text"]
    silence = AlertActionCB(action="silence", alert_id=alert.id, page=0).pack()
    await feed(dispatcher, bot, callback_update(silence, user_id=1001, update_id=84))
    stored = await services.alerts.get_by_id(alert.id)
    assert stored is not None and stored.silenced_until is not None
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "alert.silence"


async def test_alert_restart_uses_the_same_totp_gate(
    dispatcher, bot, services, settings, fake_client
):
    alert = await seed_alert(services, fingerprint="fp-restart")
    restart = AlertActionCB(action="restart", alert_id=alert.id, page=0).pack()
    await feed(dispatcher, bot, callback_update(restart, user_id=1001, update_id=91))
    confirm = find_callback(sent_markup(bot), "Confirm")
    assert confirm is not None
    await feed(dispatcher, bot, callback_update(confirm, user_id=1001, update_id=92))
    await feed(
        dispatcher,
        bot,
        message_update(totp_code(settings, services.clock()), user_id=1001, update_id=93),
    )
    assert fake_client.containers.get("web").operations == [
        ("restart", settings.docker_timeout_seconds)
    ]
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "container.restart"
    assert history.entries[0].totp_verified is True


async def test_help_whoami_and_cancel_messages(dispatcher, bot, services, settings):
    await feed(dispatcher, bot, message_update("/help", user_id=2001, update_id=101))
    viewer_help = bot.send_message.await_args.kwargs["text"]
    assert "viewer role" in viewer_help
    assert "/audit" not in viewer_help
    await feed(dispatcher, bot, message_update("/help", user_id=1001, update_id=102))
    operator_help = bot.send_message.await_args.kwargs["text"]
    assert "/audit" in operator_help
    await feed(dispatcher, bot, message_update("/whoami", user_id=1001, update_id=103))
    assert "operator" in bot.send_message.await_args.kwargs["text"]
    await feed(dispatcher, bot, message_update("/cancel", user_id=1001, update_id=104))
    assert "Nothing to cancel" in bot.send_message.await_args.kwargs["text"]


async def test_stale_callback_is_answered(dispatcher, bot):
    await feed(dispatcher, bot, callback_update("zz:unknown", user_id=1001, update_id=111))
    assert "no longer available" in bot.answer_callback_query.await_args.kwargs["text"]
    assert bot.answer_callback_query.await_args.kwargs["show_alert"] is True


async def test_callback_rate_limit_blocks_rapid_clicks(dispatcher, bot, services):
    limited, _settings = local_services(
        services, callback_rate_limit=2, callback_rate_window_seconds=2.0
    )
    local_dispatcher = create_dispatcher(limited.settings, limited)
    for index in range(3):
        await feed(
            local_dispatcher,
            bot,
            callback_update("cn:0", user_id=1001, update_id=120 + index),
        )
    assert bot.edit_message_text.await_count == 2
    assert "Too many actions" in bot.answer_callback_query.await_args.kwargs["text"]


async def test_ban_command_dry_run_flow(dispatcher, bot, services, settings, runner):
    enabled, enabled_settings = local_services(
        services,
        runner=runner,
        ban_ip_enabled=True,
        ban_ip_dry_run=True,
    )
    local_dispatcher = create_dispatcher(enabled.settings, enabled)
    await feed(
        local_dispatcher,
        bot,
        message_update("/ban 203.0.113.9", user_id=1001, update_id=131),
    )
    confirm = find_callback(sent_markup(bot), "Confirm")
    assert confirm is not None
    await feed(
        local_dispatcher,
        bot,
        callback_update(confirm, user_id=1001, update_id=132),
    )
    await feed(
        local_dispatcher,
        bot,
        message_update(
            totp_code(enabled_settings, enabled.clock()),
            user_id=1001,
            update_id=133,
        ),
    )
    assert "Dry run" in bot.send_message.await_args.kwargs["text"]
    assert runner.calls == []
    history = await enabled.audit.page(0, 10)
    assert history.entries[0].action == "ban.ip"
    assert history.entries[0].success is True


async def test_ban_command_validates_arguments(dispatcher, bot, services):
    enabled, _settings = local_services(services, ban_ip_enabled=True)
    local_dispatcher = create_dispatcher(enabled.settings, enabled)
    await feed(local_dispatcher, bot, message_update("/ban", user_id=1001, update_id=141))
    assert "Usage: /ban" in bot.send_message.await_args.kwargs["text"]
    await feed(
        local_dispatcher,
        bot,
        message_update("/ban not-an-ip", user_id=1001, update_id=142),
    )
    assert "not a valid IPv4 or IPv6" in bot.send_message.await_args.kwargs["text"]
    await feed(
        local_dispatcher,
        bot,
        message_update("/ban 203.0.113.9", user_id=2001, update_id=143),
    )
    assert "Operator role required" in bot.send_message.await_args.kwargs["text"]
    await feed(
        dispatcher,
        bot,
        message_update("/ban 203.0.113.9", user_id=1001, update_id=144),
    )
    assert "IP banning is disabled" in bot.send_message.await_args.kwargs["text"]


async def test_global_error_handler_redacts_and_audits(dispatcher, bot, services):
    update = message_update("/status", user_id=1001, update_id=151)
    event = ErrorEvent(update=update, exception=RuntimeError("internal detail"))
    handled = await handle_error(event, bot, services)
    assert handled is True
    text = bot.send_message.await_args.kwargs["text"]
    assert "Something went wrong" in text
    assert "Reference:" in text
    assert "internal detail" not in text
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "system.error"
    assert history.entries[0].success is False


async def test_telegram_notifier_builds_the_triage_card(bot, services):
    from bot.keyboards import max_callback_data_length
    from bot.notifier import TelegramAlertNotifier

    alert = await seed_alert(services, fingerprint="fp-card")
    notifier = TelegramAlertNotifier(bot)
    message_id = await notifier.post_alert(-1001234567890, alert, allow_container=True)
    assert message_id == 500
    markup = bot.send_message.await_args.kwargs["reply_markup"]
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert labels == ["Acknowledge", "Silence 1h", "Restart Container"]
    assert max_callback_data_length() <= 64
    await notifier.post_resolution(-1001234567890, 500, alert)
    assert bot.send_message.await_args.kwargs["reply_to_message_id"] == 500


async def test_alert_card_hides_restart_without_a_container(bot, services):
    from bot.notifier import TelegramAlertNotifier

    alert = await seed_alert(services, fingerprint="fp-no-container", container=None)
    notifier = TelegramAlertNotifier(bot)
    await notifier.post_alert(-1001234567890, alert, allow_container=False)
    markup = bot.send_message.await_args.kwargs["reply_markup"]
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert "Restart Container" not in labels
    assert "Acknowledge" in labels


async def test_start_card_is_role_aware(dispatcher, bot, services):
    await feed(dispatcher, bot, message_update("/start", user_id=2001, update_id=161))
    viewer_text = bot.send_message.await_args.kwargs["text"]
    assert "viewer role" in viewer_text
    assert "/audit" not in viewer_text
    await feed(dispatcher, bot, message_update("/start", user_id=1001, update_id=162))
    operator_text = bot.send_message.await_args.kwargs["text"]
    assert "operator role" in operator_text
    assert "/audit" in operator_text
    assert "/ban" not in operator_text
    enabled, _settings = local_services(services, ban_ip_enabled=True)
    local_dispatcher = create_dispatcher(enabled.settings, enabled)
    await feed(local_dispatcher, bot, message_update("/start", user_id=1001, update_id=163))
    assert "/ban" in bot.send_message.await_args.kwargs["text"]


async def test_status_survives_a_down_docker_daemon(dispatcher, bot, fake_client):
    fake_client.unavailable = True
    await feed(dispatcher, bot, message_update("/status", user_id=2001, update_id=171))
    text = bot.send_message.await_args.kwargs["text"]
    assert "Server status" in text
    assert "Docker: daemon unavailable" in text


async def test_rollback_compensates_the_last_lifecycle_action(
    dispatcher, bot, services, settings, fake_client
):
    await services.audit.record(
        user_id=1001,
        username="operator",
        role="operator",
        action="container.stop",
        target="web",
        success=True,
    )
    await feed(dispatcher, bot, message_update("/rollback web", user_id=1001, update_id=181))
    summary = bot.send_message.await_args.kwargs["text"]
    assert "Roll back last lifecycle action" in summary
    assert "Compensating action: start" in summary
    confirm = find_callback(sent_markup(bot), "Confirm")
    assert confirm is not None
    await feed(dispatcher, bot, callback_update(confirm, user_id=1001, update_id=182))
    await feed(
        dispatcher,
        bot,
        message_update(
            totp_code(settings, services.clock()),
            user_id=1001,
            update_id=183,
        ),
    )
    assert fake_client.containers.get("web").operations == [("start", None)]
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "container.rollback"
    assert history.entries[0].totp_verified is True


async def test_rollback_requires_history_and_a_target(dispatcher, bot, services):
    await feed(dispatcher, bot, message_update("/rollback", user_id=1001, update_id=191))
    assert "Usage: /rollback" in bot.send_message.await_args.kwargs["text"]
    await feed(dispatcher, bot, message_update("/rollback web", user_id=1001, update_id=192))
    assert "No successful start, stop, or restart" in bot.send_message.await_args.kwargs["text"]


async def test_group_container_action_hands_off_to_private_chat(
    dispatcher, bot, services, settings, fake_client
):
    group_id = -1009876543210
    data = ContainerActionCB(action="restart", ref="aaaaaaaaaaaa", page=0).pack()
    await feed(
        dispatcher,
        bot,
        callback_update(
            data, user_id=1001, update_id=211, chat_type="group", chat_id=group_id
        ),
    )
    private_card = bot.send_message.await_args
    assert private_card.kwargs["chat_id"] == 1001
    assert "Confirm operator action" in private_card.kwargs["text"]
    assert "Confirmation sent to your private chat" in bot.edit_message_text.await_args.kwargs["text"]
    confirm = find_callback(private_card.kwargs["reply_markup"], "Confirm")
    assert confirm is not None
    await feed(dispatcher, bot, callback_update(confirm, user_id=1001, update_id=212))
    await feed(
        dispatcher,
        bot,
        message_update(totp_code(settings, services.clock()), user_id=1001, update_id=213),
    )
    assert fake_client.containers.get("web").operations == [
        ("restart", settings.docker_timeout_seconds)
    ]


async def test_group_confirmation_callback_is_revoked(dispatcher, bot, services):
    group_id = -1009876543211
    token, _pending = await services.pending.create(
        user_id=1001,
        role="operator",
        action="container.restart",
        target="web",
        preconditions={},
        summary="Restart web",
    )
    data = ConfirmActionCB(decision="confirm", token=token).pack()
    await feed(
        dispatcher,
        bot,
        callback_update(
            data, user_id=1001, update_id=221, chat_type="group", chat_id=group_id
        ),
    )
    assert "private chat" in bot.answer_callback_query.await_args.kwargs["text"]
    stored = await services.pending_repository.get_by_token(token)
    assert stored is not None and stored.is_consumed


async def test_group_code_is_deleted_and_state_cleared(dispatcher, bot, services):
    group_id = -1009876543212
    token, _pending = await services.pending.create(
        user_id=1001,
        role="operator",
        action="container.restart",
        target="web",
        preconditions={},
        summary="Restart web",
    )
    key = StorageKey(bot_id=bot.id, chat_id=group_id, user_id=1001)
    await dispatcher.storage.set_state(key, TotpFlow.waiting_code)
    await dispatcher.storage.set_data(
        key,
        {"pending_token": token, "pending_action": "container.restart", "pending_target": "web"},
    )
    await feed(
        dispatcher,
        bot,
        message_update("123456", user_id=1001, update_id=231, chat_type="group", chat_id=group_id),
    )
    assert bot.delete_message.await_args.kwargs["chat_id"] == group_id
    assert "private chat" in bot.send_message.await_args.kwargs["text"]
    assert await dispatcher.storage.get_state(key) is None
    stored = await services.pending_repository.get_by_token(token)
    assert stored is not None and stored.is_consumed
