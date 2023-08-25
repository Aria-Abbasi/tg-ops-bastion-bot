"""Inline keyboards and compact callback data factories."""

from __future__ import annotations

from aiogram.filters.callback_data import CallbackData
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from ops.docker_manager import ContainerInfo
from ops.logs import LogPageView
from security.auth_guard import Role


class ContainerListCB(CallbackData, prefix="cn"):
    page: int


class ContainerMenuCB(CallbackData, prefix="cm"):
    ref: str
    page: int


class ContainerActionCB(CallbackData, prefix="ca"):
    action: str
    ref: str
    page: int


class LogPageCB(CallbackData, prefix="lg"):
    motion: str
    token: str
    page: int


class ConfirmActionCB(CallbackData, prefix="cf"):
    decision: str
    token: str


class AuditPageCB(CallbackData, prefix="au"):
    page: int


class AlertListCB(CallbackData, prefix="al"):
    page: int


class AlertActionCB(CallbackData, prefix="aa"):
    action: str
    alert_id: int
    page: int


class StatusRefreshCB(CallbackData, prefix="sr"):
    scope: str


def _button(text: str, callback_data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text=text, callback_data=callback_data)


def status_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[[_button("Refresh", StatusRefreshCB(scope="status").pack())]]
    )


def containers_keyboard(
    containers: list[ContainerInfo],
    *,
    page: int,
    pages: int,
) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    for info in containers:
        label = f"{info.name} [{info.state}]"
        rows.append(
            [
                _button(
                    label[:60],
                    ContainerMenuCB(ref=info.short_id, page=page).pack(),
                )
            ]
        )
    navigation: list[InlineKeyboardButton] = []
    if page > 0:
        navigation.append(_button("Prev", ContainerListCB(page=page - 1).pack()))
    navigation.append(_button("Refresh", ContainerListCB(page=page).pack()))
    if page < pages - 1:
        navigation.append(_button("Next", ContainerListCB(page=page + 1).pack()))
    rows.append(navigation)
    return InlineKeyboardMarkup(inline_keyboard=rows)


def container_detail_keyboard(
    info: ContainerInfo,
    *,
    page: int,
    role: Role,
) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    if role is Role.OPERATOR:
        action_row: list[InlineKeyboardButton] = []
        if info.state != "running":
            action_row.append(
                _button(
                    "Start",
                    ContainerActionCB(action="start", ref=info.short_id, page=page).pack(),
                )
            )
        else:
            action_row.append(
                _button(
                    "Stop",
                    ContainerActionCB(action="stop", ref=info.short_id, page=page).pack(),
                )
            )
        action_row.append(
            _button(
                "Restart",
                ContainerActionCB(action="restart", ref=info.short_id, page=page).pack(),
            )
        )
        rows.append(action_row)
    rows.append(
        [
            _button(
                "Logs",
                ContainerActionCB(action="logs", ref=info.short_id, page=page).pack(),
            ),
            _button(
                "Refresh",
                ContainerMenuCB(ref=info.short_id, page=page).pack(),
            ),
        ]
    )
    rows.append([_button("Back to containers", ContainerListCB(page=page).pack())])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def confirm_keyboard(token: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                _button(
                    "Confirm with code", ConfirmActionCB(decision="confirm", token=token).pack()
                ),
                _button("Cancel", ConfirmActionCB(decision="cancel", token=token).pack()),
            ]
        ]
    )


def totp_keyboard(token: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [_button("Cancel request", ConfirmActionCB(decision="cancel", token=token).pack())]
        ]
    )


def log_keyboard(view: LogPageView) -> InlineKeyboardMarkup:
    navigation: list[InlineKeyboardButton] = []
    if view.page > 0:
        navigation.append(
            _button(
                "Prev",
                LogPageCB(motion="prev", token=view.token, page=view.page - 1).pack(),
            )
        )
    navigation.append(
        _button(
            "Refresh",
            LogPageCB(motion="refresh", token=view.token, page=view.page).pack(),
        )
    )
    if view.page < view.pages - 1:
        navigation.append(
            _button(
                "Next",
                LogPageCB(motion="next", token=view.token, page=view.page + 1).pack(),
            )
        )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            navigation,
            [_button("Containers", ContainerListCB(page=0).pack())],
        ]
    )


def audit_keyboard(*, page: int, pages: int) -> InlineKeyboardMarkup:
    navigation: list[InlineKeyboardButton] = []
    if page > 0:
        navigation.append(_button("Prev", AuditPageCB(page=page - 1).pack()))
    navigation.append(_button("Refresh", AuditPageCB(page=page).pack()))
    if page < pages - 1:
        navigation.append(_button("Next", AuditPageCB(page=page + 1).pack()))
    return InlineKeyboardMarkup(inline_keyboard=[navigation])


def alerts_keyboard(*, page: int, pages: int) -> InlineKeyboardMarkup:
    navigation: list[InlineKeyboardButton] = []
    if page > 0:
        navigation.append(_button("Prev", AlertListCB(page=page - 1).pack()))
    navigation.append(_button("Refresh", AlertListCB(page=page).pack()))
    if page < pages - 1:
        navigation.append(_button("Next", AlertListCB(page=page + 1).pack()))
    return InlineKeyboardMarkup(inline_keyboard=[navigation])


def alert_triage_keyboard(
    alert_id: int,
    *,
    allow_container: bool,
    page: int = 0,
) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = [
        [
            _button(
                "Acknowledge",
                AlertActionCB(action="ack", alert_id=alert_id, page=page).pack(),
            ),
            _button(
                "Silence 1h",
                AlertActionCB(action="silence", alert_id=alert_id, page=page).pack(),
            ),
        ]
    ]
    if allow_container:
        rows.append(
            [
                _button(
                    "Restart Container",
                    AlertActionCB(action="restart", alert_id=alert_id, page=page).pack(),
                )
            ]
        )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def max_callback_data_length() -> int:
    """Return the longest callback payload produced by the static keyboards."""

    samples = [
        ConfirmActionCB(decision="confirm", token="x" * 32).pack(),
        ContainerActionCB(action="restart", ref="f" * 12, page=999).pack(),
        LogPageCB(motion="refresh", token="a" * 8, page=999).pack(),
        AlertActionCB(action="ack", alert_id=999999, page=999).pack(),
    ]
    return max(len(item.encode("utf-8")) for item in samples)
