"""Text escaping, clipping, redaction, and time formatting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from errors import ConfigurationError
from text import (
    clip,
    clip_escaped_lines,
    compact_excerpt,
    escape_html,
    format_utc,
    humanize_seconds,
    redact,
)


def test_escape_html_neutralizes_markup():
    assert escape_html("<b>ops & web</b>") == "&lt;b&gt;ops &amp; web&lt;/b&gt;"


def test_clip_adds_a_marker_and_validates_limits():
    assert clip("abcdefghij", 20) == "abcdefghij"
    clipped = clip("abcdefghijklmnop", 15)
    assert clipped == "abc [truncated]"
    with pytest.raises(ConfigurationError):
        clip("value", 0)


def test_redact_removes_tokens_and_secret_assignments():
    rendered = redact("BOT_TOKEN=123456789:" + "A" * 30 + " api_key=supersecret")
    assert "123456789" not in rendered
    assert "supersecret" not in rendered
    assert "[redacted" in rendered


def test_redact_removes_json_style_secret_assignments():
    rendered = redact('{"token": "json-secret-value", "password": "hunter2"}')
    assert "json-secret-value" not in rendered
    assert "hunter2" not in rendered
    assert "[redacted" in rendered


def test_control_characters_are_removed_from_excerpts():
    assert compact_excerpt("a\x00b\tc  d", 100) == "ab c d"


def test_clip_escaped_lines_stops_at_budget():
    body, dropped = clip_escaped_lines(["one", "two", "three"], 8)
    assert dropped is True
    assert body == "one\ntwo"


def test_humanize_seconds_formats_durations():
    assert humanize_seconds(None) == "unknown"
    assert humanize_seconds(0) == "0s"
    assert humanize_seconds(75) == "1m 15s"
    assert humanize_seconds(3700) == "1h 1m"
    assert humanize_seconds(90000) == "1d 1h"


def test_format_utc_handles_strings_and_naive_values():
    assert format_utc("2023-08-14T08:45:00+00:00") == "2023-08-14 08:45 UTC"
    naive = datetime(2023, 8, 14, 8, 45)
    assert format_utc(naive) == "2023-08-14 08:45 UTC"
    assert format_utc(None) == "unknown"
    assert format_utc("not-a-date") == "not-a-date"


def test_format_utc_converts_offsets_to_utc():
    value = datetime(2023, 8, 14, 10, 45, tzinfo=timezone(timedelta(hours=2)))
    assert format_utc(value) == "2023-08-14 08:45 UTC"
    assert format_utc(datetime(2023, 8, 14, tzinfo=UTC)) == "2023-08-14 00:00 UTC"
