"""Telegram HTML card formatting for commands and callbacks."""

from __future__ import annotations

import html
from collections.abc import Iterable

from config import Settings
from db.alerts import AlertPage, AlertRecord
from db.audit import AuditPage
from ops.docker_manager import ContainerInfo
from ops.logs import LogPageView
from ops.system_metrics import MetricsSnapshot, format_metrics
from security.auth_guard import Actor, Role
from text import escape_html, format_utc

ACTION_LABELS = {
    "container.start": "Start container",
    "container.stop": "Stop container",
    "container.restart": "Restart container",
    "container.rollback": "Roll back last lifecycle action",
    "ban.ip": "Ban IP address",
}


def action_label(action: str, target: str) -> str:
    label = ACTION_LABELS.get(action, action.replace(".", " ").title())
    return f"{label} {target}"


def format_start(actor: Actor, settings: Settings) -> str:
    role = "operator" if actor.role is Role.OPERATOR else "viewer"
    lines = [
        "<b>Bastion Ops</b>",
        f"Signed in as {escape_html(actor.display)} with the {role} role.",
        "",
        "Use the commands below to inspect this server or open the operational controls.",
        "",
        "<b>Monitoring</b>",
        "/status - CPU, memory, disk, load, uptime, Docker summary",
        "/containers - browse containers and actions",
        "/logs - read recent container or systemd logs",
        "/alerts - active Alertmanager incidents",
        "/whoami - show your access level",
        "/help - command reference",
    ]
    if actor.role is Role.OPERATOR:
        lines.extend(
            [
                "",
                "<b>Operator controls</b>",
                "/audit - immutable action history",
                "/rollback - revert the last container start/stop/restart",
            ]
        )
        if settings.ban_ip_enabled:
            lines.append("/ban - block an IP address")
    return "\n".join(lines)


def format_help(actor: Actor, settings: Settings) -> str:
    lines = [
        "<b>Command reference</b>",
        "/start - open the control plane",
        "/help - this reference",
        "/status - host and Docker health",
        "/containers [page] - container inventory",
        "/logs <container> [lines] - paginated log tail",
        "/alerts [page] - active incidents",
        "/whoami - identity and role",
        "/cancel - clear an active confirmation",
    ]
    if actor.role is Role.OPERATOR:
        lines.extend(
            [
                "",
                "<b>Operator commands</b>",
                "/audit [page] - append-only action log",
                "/rollback <container> - compensate the last start/stop/restart",
            ]
        )
        if settings.ban_ip_enabled:
            suffix = " (dry run)" if settings.ban_ip_dry_run else ""
            lines.append(f"/ban <ip> - block an address{suffix}")
        lines.extend(
            [
                "",
                "Destructive actions ask for confirmation and a fresh six-digit code "
                "from your authenticator app. Requests expire after "
                f"{settings.totp_ttl_seconds} seconds.",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "Your viewer role can inspect status, containers, logs, and alerts. "
                "Container controls and audit history require the operator role.",
            ]
        )
    lines.extend(
        [
            "",
            "<b>Log targets</b>",
            "Use a container name or short id for Docker logs. Units allowlisted in "
            "SYSTEMD_UNITS are available as systemd:unit-name.",
        ]
    )
    return "\n".join(lines)


def format_whoami(actor: Actor, settings: Settings) -> str:
    totp_state = "configured" if settings.totp_configured else "not configured"
    return (
        "<b>Identity</b>\n"
        f"Telegram id: <code>{actor.user_id}</code>\n"
        f"Username: {escape_html(actor.display)}\n"
        f"Role: {escape_html(actor.role.value)}\n"
        f"TOTP: {totp_state}"
    )


def format_status(snapshot: MetricsSnapshot, docker_line: str, settings: Settings) -> str:
    return format_metrics(snapshot, settings) + f"\nDocker: {escape_html(docker_line)}"


def format_containers_page(
    containers: Iterable[ContainerInfo],
    *,
    page: int,
    pages: int,
    total: int,
) -> str:
    items = list(containers)
    lines = [
        "<b>Containers</b>",
        f"Page {page + 1}/{pages} - {total} container(s) visible",
    ]
    if not items:
        lines.append("No containers are available. Check Docker and ALLOWED_CONTAINERS.")
        return "\n".join(lines)
    for info in items:
        lines.append(
            f"\n<b>{escape_html(info.name)}</b> [{escape_html(info.state)}]"
            f"\n<code>{escape_html(info.image)}</code>"
            f"\nhealth {escape_html(info.health_label)} - uptime {escape_html(info.uptime_label)}"
            f" - id {escape_html(info.short_id)}"
        )
    return "\n".join(lines)


def format_container_detail(info: ContainerInfo, *, page: int, pages: int) -> str:
    details = [
        f"<b>{escape_html(info.name)}</b>",
        f"State: {escape_html(info.state)}",
        f"Health: {escape_html(info.health_label)}",
        f"Image: <code>{escape_html(info.image)}</code>",
        f"Id: <code>{escape_html(info.short_id)}</code>",
        f"Uptime: {escape_html(info.uptime_label)}",
    ]
    if info.started_at is not None:
        details.append(f"Started: {format_utc(info.started_at)}")
    if info.exit_code is not None and info.state != "running":
        details.append(f"Exit code: {info.exit_code}")
    details.append(f"Inventory page {page + 1}/{pages}")
    if info.state == "running":
        details.append("Logs and lifecycle controls are available below.")
    else:
        details.append("The container is stopped. Start it or inspect its logs below.")
    return "\n".join(details)


def format_audit_page(page: AuditPage) -> str:
    lines = [
        "<b>Audit log</b>",
        f"Page {page.page + 1}/{page.pages} - {page.total} entries (newest first)",
    ]
    if not page.entries:
        lines.append("No entries have been recorded yet.")
        return "\n".join(lines)
    for entry in page.entries:
        actor = escape_html(entry.username or entry.user_id)
        target = escape_html(entry.target or "-")
        totp = "TOTP ok" if entry.totp_verified else "no TOTP"
        outcome = "success" if entry.success else "failed"
        status = f" - code {entry.status_code}" if entry.status_code is not None else ""
        lines.append(
            f"\n<b>#{entry.id}</b> {format_utc(entry.ts)} - {escape_html(entry.role)}"
            f"\n{actor} - {escape_html(entry.action)} - {target}"
            f"\n{totp} - {outcome}{status} - ref {escape_html(entry.correlation_id[:8])}"
        )
        if entry.output_excerpt:
            lines.append(f"<code>{escape_html(entry.output_excerpt[:160])}</code>")
    return "\n".join(lines)


def format_alert_list(page: AlertPage, *, now_label: str | None = None) -> str:
    lines = [
        "<b>Active alerts</b>",
        f"Page {page.page + 1}/{page.pages} - {page.total} active",
    ]
    if now_label:
        lines.append(f"Snapshot: {escape_html(now_label)}")
    if not page.alerts:
        lines.append("No active alerts. Alertmanager deliveries will appear here.")
        return "\n".join(lines)
    for alert in page.alerts:
        flags: list[str] = []
        if alert.is_acknowledged:
            flags.append("acknowledged")
        if alert.silenced_until:
            flags.append("silenced")
        suffix = f" ({', '.join(flags)})" if flags else ""
        lines.append(
            f"\n<b>#{alert.id}</b> [{escape_html(alert.severity)}] "
            f"{escape_html(alert.summary[:180])}{suffix}"
        )
        lines.append(f"{escape_html(alert.status)} - started {format_utc(alert.starts_at)}")
        if alert.container:
            lines.append(f"container: <code>{escape_html(alert.container)}</code>")
    return "\n".join(lines)


def format_confirmation(
    *,
    action: str,
    target: str,
    details: Iterable[str],
    ttl_seconds: int,
) -> str:
    lines = [
        "<b>Confirm operator action</b>",
        f"{escape_html(action_label(action, target))}",
        "",
    ]
    lines.extend(escape_html(item) for item in details)
    lines.extend(
        [
            "",
            f"Request expires in {ttl_seconds} seconds.",
            "Select Confirm with code, then send a fresh six-digit authenticator code. "
            "The request is single-use and bound to your account.",
        ]
    )
    return "\n".join(lines)


def format_totp_request(*, action: str, target: str, ttl_seconds: int) -> str:
    return (
        "<b>Two-factor confirmation</b>\n"
        f"{escape_html(action_label(action, target))}\n\n"
        "Send the current six-digit code from your authenticator app. "
        f"The request expires in {ttl_seconds} seconds and can be used once.\n\n"
        "Use /cancel or the button below to stop."
    )


def format_action_result(
    *,
    success: bool,
    action: str,
    target: str,
    output: str,
    correlation_id: str,
) -> str:
    status = "completed" if success else "failed"
    excerpt = escape_html(output[:700]) if output else "No output was returned."
    return (
        f"<b>Action {status}</b>\n"
        f"{escape_html(action_label(action, target))}\n\n"
        f"<code>{excerpt}</code>\n"
        f"Audit reference: <code>{escape_html(correlation_id[:8])}</code>"
    )


def format_alert_card(alert: AlertRecord) -> str:
    details = [
        f"<b>Alert #{alert.id}</b> [{escape_html(alert.severity)}]",
        f"<b>{escape_html(alert.summary)}</b>",
    ]
    if alert.description:
        details.append(escape_html(alert.description[:600]))
    details.append(f"Status: {escape_html(alert.status)}")
    if alert.starts_at:
        details.append(f"Started: {format_utc(alert.starts_at)}")
    if alert.container:
        details.append(f"Container: <code>{escape_html(alert.container)}</code>")
    if alert.labels:
        selected = list(alert.labels.items())[:6]
        rendered = " | ".join(f"{key}={value}" for key, value in selected)
        details.append(f"Labels: {escape_html(rendered[:300])}")
    if alert.is_acknowledged:
        details.append(f"Acknowledged by user {alert.acknowledged_by}")
    if alert.silenced_until:
        details.append(f"Silenced until {format_utc(alert.silenced_until)}")
    if alert.source_url:
        details.append(
            f'<a href="{html.escape(alert.source_url, quote=True)}">Open in Prometheus</a>'
        )
    return "\n".join(details)


def format_alert_resolution(alert: AlertRecord) -> str:
    return (
        f"<b>Resolved</b> alert #{alert.id} [{escape_html(alert.severity)}]\n"
        f"{escape_html(alert.summary)}"
    )


def format_log_page(view: LogPageView) -> str:
    return view.text
