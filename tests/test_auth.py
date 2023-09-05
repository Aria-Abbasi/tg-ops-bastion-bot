"""Allowlist enforcement, role gates, and callback spoof resistance."""

from __future__ import annotations

from bot.keyboards import ContainerActionCB, status_keyboard
from security.auth_guard import GENERIC_DENIAL, Role
from tests.helpers import callback_update, feed, make_bot, message_update, sent_markup


async def test_unknown_user_message_is_blocked_before_handlers(dispatcher, bot, services):
    update = message_update("/status", user_id=9999)
    await feed(dispatcher, bot, update)
    bot.send_message.assert_awaited()
    assert bot.send_message.await_args.kwargs["text"] == GENERIC_DENIAL
    bot.send_chat_action.assert_not_awaited()
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "auth.denied"
    assert history.entries[0].success is False
    assert history.entries[0].user_id == 9999


async def test_unknown_user_callback_is_blocked(dispatcher, bot, services):
    update = callback_update("cn:0", user_id=9999)
    await feed(dispatcher, bot, update)
    bot.answer_callback_query.assert_awaited()
    assert bot.answer_callback_query.await_args.kwargs["text"] == GENERIC_DENIAL
    assert bot.answer_callback_query.await_args.kwargs["show_alert"] is True
    bot.edit_message_text.assert_not_awaited()
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "auth.denied"


async def test_viewer_can_view_status(dispatcher, bot, services):
    await feed(dispatcher, bot, message_update("/status", user_id=2001))
    bot.send_message.assert_awaited()
    text = bot.send_message.await_args.kwargs["text"]
    assert "Server status" in text
    assert sent_markup(bot) is not None


async def test_viewer_destructive_callback_is_denied(dispatcher, bot, services, fake_client):
    data = ContainerActionCB(action="restart", ref="aaaaaaaaaaaa", page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=2001))
    bot.answer_callback_query.assert_awaited()
    answer = bot.answer_callback_query.await_args.kwargs
    assert "Operator role required" in answer["text"]
    assert answer["show_alert"] is True
    web = fake_client.containers.get("web")
    assert web.operations == []
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "permission.denied"
    assert history.entries[0].success is False


async def test_callback_payload_cannot_escalate_viewer_role(dispatcher, bot, services, fake_client):
    data = ContainerActionCB(action="stop", ref="aaaaaaaaaaaa", page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=2001))
    assert fake_client.containers.get("web").operations == []
    assert "Operator role required" in bot.answer_callback_query.await_args.kwargs["text"]


async def test_database_role_grants_access(dispatcher, bot, services):
    await services.roles.set_role(3001, "viewer")
    await feed(dispatcher, bot, message_update("/whoami", user_id=3001))
    text = bot.send_message.await_args.kwargs["text"]
    assert "3001" in text
    assert "viewer" in text


async def test_operator_role_resolution_priority(services):
    assert await services.auth.resolve_role(1001) is Role.OPERATOR
    assert await services.auth.resolve_role(2001) is Role.VIEWER
    assert await services.auth.resolve_role(4004) is None


def test_status_keyboard_has_refresh_callback():
    markup = status_keyboard()
    assert markup.inline_keyboard[0][0].callback_data == "sr:status"


async def test_unknown_user_refusal_is_rate_limited(dispatcher, bot, services, clock):
    await feed(dispatcher, bot, message_update("/status", user_id=7777, update_id=31))
    await feed(dispatcher, bot, message_update("/help", user_id=7777, update_id=32))
    assert bot.send_message.await_count == 1
    history = await services.audit.page(0, 10)
    assert [entry.action for entry in history.entries[:2]] == ["auth.denied", "auth.denied"]
    clock.advance(31)
    await feed(dispatcher, bot, message_update("/status", user_id=7777, update_id=33))
    assert bot.send_message.await_count == 2


async def test_require_operator_audits_viewer_denial(services):
    from security.auth_guard import require_operator
    from tests.helpers import make_message

    message = make_message(user_id=2001, text="/audit")
    message.as_(make_bot(services.settings))
    allowed = await require_operator(
        message,
        await services.auth.actor_for(2001, "tester"),
        services.audit,
        action="audit.view",
    )
    assert allowed is False
    history = await services.audit.page(0, 10)
    assert history.entries[0].action == "permission.denied"
    assert history.entries[0].success is False
