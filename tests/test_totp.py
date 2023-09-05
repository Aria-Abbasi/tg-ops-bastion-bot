"""TOTP verification, pending-action tokens, and destructive-action gating."""

from __future__ import annotations

from datetime import timedelta

import pyotp
import pytest

from errors import (
    ActionExecutionError,
    PendingActionError,
    TotpNotConfiguredError,
)
from ops.actions import ActionExecutor
from security.totp import TotpService
from tests.helpers import TEST_NOW, RecordingRunner, totp_code


def current_code(secret: str, at=TEST_NOW) -> str:
    return pyotp.TOTP(secret).at(at)


async def create_pending(services, **overrides):
    values = {
        "user_id": 1001,
        "role": "operator",
        "action": "container.restart",
        "target": "web",
        "preconditions": {"container_id": "aaaaaaaaaaaa"},
        "summary": "Restart web",
    }
    values.update(overrides)
    return await services.pending.create(**values)


def test_totp_service_accepts_current_and_adjacent_steps(settings, clock):
    service = TotpService(settings.totp_secret, clock=clock)
    current = totp_code(settings, TEST_NOW)
    assert service.verify(current) is True
    assert service.verify(totp_code(settings, TEST_NOW - timedelta(seconds=30))) is True
    assert service.verify(totp_code(settings, TEST_NOW - timedelta(seconds=150))) is False
    assert service.verify("12345") is False
    assert service.verify("abcdef") is False


def test_totp_service_refuses_when_secret_is_missing():
    service = TotpService("")
    with pytest.raises(TotpNotConfiguredError):
        service.verify("123456")


async def test_pending_action_is_consumed_once(services, settings):
    token, pending = await create_pending(services)
    assert pending.consumed_at is None
    record = await services.pending.verify_and_consume(
        user_id=1001,
        token=token,
        code=totp_code(settings, TEST_NOW),
        expected_action="container.restart",
        expected_target="web",
    )
    assert record.consumed_at is not None
    assert record.action == "container.restart"
    with pytest.raises(PendingActionError) as excinfo:
        await services.pending.verify_and_consume(
            user_id=1001,
            token=token,
            code=totp_code(settings, TEST_NOW),
        )
    assert excinfo.value.code == "consumed"


async def test_pending_action_expires(services, settings, clock):
    token, _pending = await create_pending(services)
    clock.advance(settings.totp_ttl_seconds + 1)
    with pytest.raises(PendingActionError) as excinfo:
        await services.pending.verify_and_consume(
            user_id=1001,
            token=token,
            code=totp_code(settings, TEST_NOW),
        )
    assert excinfo.value.code == "expired"


async def test_pending_action_is_bound_to_user_action_and_target(services):
    token, _pending = await create_pending(services)
    with pytest.raises(PendingActionError) as wrong_user:
        await services.pending.preview(token, 2001)
    assert wrong_user.value.code == "wrong_user"
    with pytest.raises(PendingActionError) as wrong_action:
        await services.pending.verify_and_consume(
            user_id=1001,
            token=token,
            code="000000",
            expected_action="container.stop",
        )
    assert wrong_action.value.code == "wrong_action"
    with pytest.raises(PendingActionError) as wrong_target:
        await services.pending.verify_and_consume(
            user_id=1001,
            token=token,
            code="000000",
            expected_target="db",
        )
    assert wrong_target.value.code == "wrong_target"


async def test_invalid_codes_are_bounded_and_cancel_the_action(services, settings):
    token, pending = await create_pending(services)
    valid = totp_code(settings, TEST_NOW)
    wrong = "000000" if valid != "000000" else "111111"
    with pytest.raises(PendingActionError) as first:
        await services.pending.verify_and_consume(user_id=1001, token=token, code=wrong)
    assert first.value.code == "invalid_code"
    with pytest.raises(PendingActionError) as second:
        await services.pending.verify_and_consume(user_id=1001, token=token, code=wrong)
    assert second.value.code == "invalid_code"
    with pytest.raises(PendingActionError) as third:
        await services.pending.verify_and_consume(user_id=1001, token=token, code=wrong)
    assert third.value.code == "too_many_attempts"
    stored = await services.pending_repository.get_by_id(pending.id)
    assert stored is not None and stored.consumed_at is not None
    with pytest.raises(PendingActionError) as locked:
        await services.pending.verify_and_consume(user_id=1001, token=token, code=valid)
    assert locked.value.code == "consumed"


async def test_a_totp_code_cannot_be_replayed_for_another_action(services, settings):
    first_token, _first = await create_pending(services)
    second_token, _second = await create_pending(services, action="container.stop", target="db")
    code = totp_code(settings, TEST_NOW)
    await services.pending.verify_and_consume(user_id=1001, token=first_token, code=code)
    with pytest.raises(PendingActionError) as excinfo:
        await services.pending.verify_and_consume(user_id=1001, token=second_token, code=code)
    assert excinfo.value.code == "code_replayed"


async def test_cancel_revokes_pending_action(services):
    token, _pending = await create_pending(services)
    await services.pending.cancel(token, 1001)
    with pytest.raises(PendingActionError) as excinfo:
        await services.pending.preview(token, 1001)
    assert excinfo.value.code == "consumed"


async def test_container_action_rejects_changed_container(services, fake_client):
    with pytest.raises(ActionExecutionError):
        await services.executor.execute(
            "container.restart",
            "web",
            preconditions={"container_id": "stale-id", "state": "running"},
        )
    assert fake_client.containers.get("web").operations == []
    with pytest.raises(ActionExecutionError):
        await services.executor.execute(
            "container.restart",
            "web",
            preconditions={"container_id": "aaaaaaaaaaaa", "state": "exited"},
        )
    assert fake_client.containers.get("web").operations == []


async def test_ban_action_dry_run_does_not_execute(services, runner: RecordingRunner):
    settings = services.settings.model_copy(update={"ban_ip_enabled": True, "ban_ip_dry_run": True})
    executor = ActionExecutor(settings, services.docker, runner=runner)
    result = await executor.execute("ban.ip", "203.0.113.9")
    assert result.success is True
    assert "Dry run" in result.output
    assert runner.calls == []


async def test_ban_action_live_uses_argument_list(services, runner: RecordingRunner):
    settings = services.settings.model_copy(
        update={"ban_ip_enabled": True, "ban_ip_dry_run": False}
    )
    executor = ActionExecutor(settings, services.docker, runner=runner)
    result = await executor.execute("ban.ip", "203.0.113.9")
    assert result.success is True
    assert len(runner.calls) == 1
    argv, timeout = runner.calls[0]
    assert argv == (
        "nft",
        "add",
        "element",
        "inet",
        "filter",
        "blackhole",
        "203.0.113.9",
    )
    assert timeout == float(settings.command_timeout_seconds)


async def test_ban_action_rejects_invalid_ip_and_disabled_configuration(services):
    disabled = services.settings.model_copy(update={"ban_ip_enabled": False})
    executor = ActionExecutor(disabled, services.docker, runner=RecordingRunner())
    with pytest.raises(ActionExecutionError):
        await executor.execute("ban.ip", "203.0.113.9")
    enabled = services.settings.model_copy(update={"ban_ip_enabled": True})
    executor = ActionExecutor(enabled, services.docker, runner=RecordingRunner())
    with pytest.raises(ActionExecutionError):
        await executor.execute("ban.ip", "not-an-address")
