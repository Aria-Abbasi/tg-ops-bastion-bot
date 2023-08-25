"""Root router assembling all command and callback handlers.

Every call builds a completely new router tree. aiogram forbids attaching a
router instance to a second parent, so modules expose `build_router()` rather
than a module-level singleton. This keeps repeated `create_dispatcher()` calls
safe in tests, management commands, and long-lived processes that restart the
polling loop.
"""

from aiogram import Router

from bot.routers import account, actions, alerts, audit, containers, logs, status

ROUTER_MODULES = (account, status, containers, logs, audit, alerts, actions)


def build_root_router() -> Router:
    """Return a fresh router tree with one instance per feature module."""

    root = Router(name="root")
    for module in ROUTER_MODULES:
        root.include_router(module.build_router())
    return root


__all__ = ["ROUTER_MODULES", "build_root_router"]
