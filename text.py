"""Text formatting, escaping, clipping, and redaction helpers."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable
from datetime import UTC, datetime

from errors import ConfigurationError

CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BOT_TOKEN_PATTERN = re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{20,}\b")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(token|secret|password|passwd|authorization|api[_-]?key)\b"
    r"[\"']?\s*[:=]\s*[\"']?\S+"
)


def escape_html(value: object) -> str:
    """Escape a value for Telegram HTML parse mode."""

    return html.escape(str(value), quote=False)


def clip(value: str, limit: int, marker: str = " [truncated]") -> str:
    """Clip a raw string without breaking HTML entities (call before escaping)."""

    if limit <= 0:
        raise ConfigurationError("clip limit must be positive")
    if len(value) <= limit:
        return value
    if limit <= len(marker):
        return value[:limit]
    return value[: limit - len(marker)] + marker


def clip_escaped_lines(lines: Iterable[str], limit: int) -> tuple[str, bool]:
    """Escape lines one by one and keep whole lines that fit in the limit."""

    escaped: list[str] = []
    used = 0
    dropped = False
    for raw in lines:
        value = escape_html(CONTROL_CHARS.sub("", raw))
        if used + len(value) + 1 > limit:
            dropped = True
            break
        escaped.append(value)
        used += len(value) + 1
    return "\n".join(escaped), dropped


def humanize_seconds(seconds: float | int | None) -> str:
    """Render a compact, human-friendly duration."""

    if seconds is None:
        return "unknown"
    total = max(0, int(seconds))
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def format_utc(value: str | datetime | None) -> str:
    """Render an ISO timestamp as a compact UTC label."""

    if value is None:
        return "unknown"
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    else:
        parsed = value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def redact(value: object, limit: int = 500) -> str:
    """Redact credentials from user-visible or persisted output excerpts."""

    if value is None:
        return ""
    text = CONTROL_CHARS.sub("", str(value))
    text = BOT_TOKEN_PATTERN.sub("[redacted-token]", text)
    text = SECRET_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    return clip(text.strip(), max(1, limit))


def compact_excerpt(value: object, limit: int = 300) -> str:
    """Collapse whitespace and clip output for audit or result cards."""

    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return redact(text, limit)
