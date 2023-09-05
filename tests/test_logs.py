"""Paginated log snapshots, navigation callbacks, and target validation."""

from __future__ import annotations

from bot.keyboards import LogPageCB
from ops.command import CommandResult
from tests.helpers import FakeContainer, callback_update, feed, message_update


async def open_logs(services, *, owner=1001, target="web", lines=40):
    return await services.logs.open(owner_id=owner, target=target, lines=lines)


async def test_snapshot_paginates_clamps_and_keeps_lines_stable(services, fake_client):
    view = await open_logs(services, lines=40)
    assert view.pages == 3
    assert "page 1/3" in view.text
    assert "web log line 20" in view.text
    last = services.logs.render(1001, view.token, 99)
    assert last.page == 2
    assert "page 3/3" in last.text
    assert "web log line 45" in last.text


async def test_log_navigation_callbacks_edit_in_place(dispatcher, bot, services):
    view = await open_logs(services)
    next_data = LogPageCB(motion="next", token=view.token, page=1).pack()
    await feed(dispatcher, bot, callback_update(next_data, user_id=1001))
    bot.edit_message_text.assert_awaited()
    assert "page 2/3" in bot.edit_message_text.await_args.kwargs["text"]
    assert bot.answer_callback_query.await_args.kwargs["text"] == "Log page updated."

    previous_data = LogPageCB(motion="prev", token=view.token, page=0).pack()
    await feed(dispatcher, bot, callback_update(previous_data, user_id=1001))
    assert "page 1/3" in bot.edit_message_text.await_args.kwargs["text"]

    refresh_data = LogPageCB(motion="refresh", token=view.token, page=0).pack()
    await feed(dispatcher, bot, callback_update(refresh_data, user_id=1001))
    assert bot.answer_callback_query.await_args.kwargs["text"] == "Log snapshot refreshed."


async def test_log_snapshot_is_bound_to_its_owner(dispatcher, bot, services):
    view = await open_logs(services, owner=1001)
    data = LogPageCB(motion="next", token=view.token, page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=2001))
    assert "expired" in bot.answer_callback_query.await_args.kwargs["text"].lower()
    bot.edit_message_text.assert_not_awaited()


async def test_log_snapshot_expires(dispatcher, bot, services, clock):
    view = await open_logs(services)
    clock.advance(services.settings.log_snapshot_ttl_seconds + 1)
    data = LogPageCB(motion="refresh", token=view.token, page=0).pack()
    await feed(dispatcher, bot, callback_update(data, user_id=1001))
    assert "expired" in bot.answer_callback_query.await_args.kwargs["text"].lower()


async def test_systemd_logs_use_an_allowlisted_argv(dispatcher, bot, services, runner):
    runner.result = CommandResult(0, "nginx started\nnginx ready", "")
    await feed(
        dispatcher,
        bot,
        message_update("/logs systemd:nginx.service 20", user_id=1001),
    )
    text = bot.send_message.await_args.kwargs["text"]
    assert "nginx started" in text
    assert len(runner.calls) == 1
    argv, timeout = runner.calls[0]
    assert argv[0] == "journalctl"
    assert "nginx.service" in argv
    assert timeout == services.settings.log_fetch_timeout_seconds
    assert all(";" not in part for part in argv)


async def test_unknown_systemd_unit_never_invokes_runner(dispatcher, bot, services, runner):
    await feed(dispatcher, bot, message_update("/logs systemd:sshd.service", user_id=1001))
    text = bot.send_message.await_args.kwargs["text"]
    assert "not in SYSTEMD_UNITS" in text
    assert runner.calls == []


async def test_injection_shaped_container_target_is_rejected(
    dispatcher, bot, services, fake_client
):
    await feed(
        dispatcher,
        bot,
        message_update("/logs web;reboot 20", user_id=1001),
    )
    text = bot.send_message.await_args.kwargs["text"]
    assert "could not be opened" in text
    assert "Invalid container name or id" in text
    assert fake_client.get_calls == 0


async def test_long_log_lines_are_clipped_with_notice(services, fake_client):
    web = fake_client.containers.get("web")
    web.log_lines = [f"{'x' * 400} line {index}" for index in range(60)]
    view = await open_logs(services, lines=60)
    assert view.truncated is True
    assert "[clipped]" in view.text
    assert len(view.text) <= services.settings.telegram_message_limit + 300
    assert len(view.text) < 4096


async def test_docker_log_tail_is_bounded(services):
    lines = await services.docker.logs("web", 5)
    assert len(lines) == 5
    assert lines[-1] == "web log line 45"


async def test_empty_container_returns_page_with_message(services, fake_client):
    empty = FakeContainer(id="eeeeeeeeeeee", name="cache")
    empty.log_lines = []
    fake_client.containers.items = [empty]
    view = await open_logs(services, target="cache")
    assert "No log lines returned" in view.text
    assert view.total_lines == 0
    assert view.pages == 1
