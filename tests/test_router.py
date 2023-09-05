"""Router construction isolation and command registration."""

from __future__ import annotations

from bot import factory
from bot.routers import (
    ROUTER_MODULES,
    account,
    actions,
    alerts,
    audit,
    build_root_router,
    containers,
    logs,
    status,
)


def test_each_router_module_builds_a_fresh_instance():
    modules = (account, actions, alerts, audit, containers, logs, status)
    assert set(modules) == set(ROUTER_MODULES)
    for module in modules:
        first = module.build_router()
        second = module.build_router()
        assert first is not second
        assert first.parent_router is None
        assert second.parent_router is None


def test_root_router_can_be_built_repeatedly():
    first = build_root_router()
    second = build_root_router()
    assert first is not second
    assert [router.name for router in first.sub_routers] == [
        "account",
        "status",
        "containers",
        "logs",
        "audit",
        "alerts",
        "actions",
    ]
    assert len(second.sub_routers) == 7


def test_create_dispatcher_is_repeatable(settings, services):
    first = factory.create_dispatcher(settings, services)
    second = factory.create_dispatcher(settings, services)
    assert first is not second
    assert first.sub_routers != second.sub_routers
    assert len(first.sub_routers) == 1
    assert len(first.sub_routers[0].sub_routers) == 7


def test_bot_commands_include_optional_ban(settings):
    names = [command.command for command in factory.bot_commands(settings)]
    assert names == [
        "start",
        "help",
        "status",
        "containers",
        "logs",
        "alerts",
        "whoami",
        "cancel",
        "rollback",
        "audit",
    ]
    enabled = settings.model_copy(update={"ban_ip_enabled": True})
    assert "ban" in [command.command for command in factory.bot_commands(enabled)]


def test_factory_refuses_a_missing_token(settings):
    import pytest

    from errors import ConfigurationError

    with pytest.raises(ConfigurationError):
        factory.create_bot(settings.model_copy(update={"bot_token": ""}))
