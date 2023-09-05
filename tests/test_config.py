"""Configuration parsing and runtime validation."""

from __future__ import annotations

import pyotp
import pytest

from config import Settings
from errors import ConfigurationError

TOKEN = "123456789:" + "A" * 30


def test_from_env_parses_ids_lists_and_paths(tmp_path):
    settings = Settings.from_env(
        {
            "BOT_TOKEN": TOKEN,
            "DATABASE_PATH": str(tmp_path / "state.db"),
            "VIEWER_IDS": "2001, 2002",
            "OPERATOR_IDS": "1001;1002",
            "ALLOWED_CONTAINERS": "web, db",
            "SYSTEMD_UNITS": "nginx.service",
            "TOTP_SECRET": pyotp.random_base32(),
            "WEBHOOK_ENABLED": "false",
            "BAN_IP_ENABLED": "yes",
            "BAN_IP_DRY_RUN": "no",
            "ALERT_WEBHOOK_TOKEN": "a" * 32,
            "ALERT_CHAT_ID": "-1001234567890",
        }
    )
    assert settings.viewer_ids == frozenset({2001, 2002})
    assert settings.operator_ids == frozenset({1001, 1002})
    assert settings.allowed_containers == frozenset({"web", "db"})
    assert settings.systemd_units == frozenset({"nginx.service"})
    assert settings.database_path == tmp_path / "state.db"
    assert settings.webhook_enabled is False
    assert settings.ban_ip_enabled is True
    assert settings.ban_ip_dry_run is False
    assert settings.alert_chat_id == -1001234567890
    assert settings.webhook_configured is True


def test_from_env_rejects_invalid_bot_token():
    with pytest.raises(ConfigurationError):
        Settings.from_env({"BOT_TOKEN": "not-a-token"})


def test_from_env_rejects_non_numeric_ids():
    with pytest.raises(ConfigurationError):
        Settings.from_env({"BOT_TOKEN": TOKEN, "OPERATOR_IDS": "1001,admin"})


def test_totp_secret_is_normalized_and_validated():
    settings = Settings.from_env({"BOT_TOKEN": TOKEN, "TOTP_SECRET": pyotp.random_base32().lower()})
    assert settings.totp_secret == settings.totp_secret.upper()
    with pytest.raises(ConfigurationError):
        Settings.from_env({"BOT_TOKEN": TOKEN, "TOTP_SECRET": "too-short!"})


def test_runtime_validation_requires_operator_and_webhook_secret():
    settings = Settings.from_env({"BOT_TOKEN": TOKEN, "WEBHOOK_ENABLED": "true"})
    with pytest.raises(ConfigurationError) as excinfo:
        settings.validate_for_runtime()
    message = str(excinfo.value)
    assert "OPERATOR_IDS" in message
    assert "ALERT_WEBHOOK_TOKEN" in message
    assert "ALERT_CHAT_ID" in message


def test_runtime_validation_accepts_complete_webhook_configuration(tmp_path):
    settings = Settings.from_env(
        {
            "BOT_TOKEN": TOKEN,
            "DATABASE_PATH": str(tmp_path / "bastion.db"),
            "OPERATOR_IDS": "1001",
            "ALERT_WEBHOOK_TOKEN": "b" * 32,
            "ALERT_CHAT_ID": "-1001234567890",
        }
    )
    settings.validate_for_runtime()
    assert settings.webhook_configured is True


def test_ban_command_rejects_shell_metacharacters():
    settings = Settings.from_env(
        {
            "BOT_TOKEN": TOKEN,
            "OPERATOR_IDS": "1001",
            "BAN_IP_ENABLED": "true",
            "BAN_IP_COMMAND": "nft add element inet filter blackhole {ip}; reboot",
        }
    )
    with pytest.raises(ConfigurationError) as excinfo:
        settings.validate_for_runtime(require_webhook=False)
    assert "shell metacharacters" in str(excinfo.value).lower()


def test_invalid_boolean_and_bounds_are_rejected():
    with pytest.raises(ConfigurationError):
        Settings.from_env({"BOT_TOKEN": TOKEN, "WEBHOOK_ENABLED": "maybe"})
    with pytest.raises(ConfigurationError):
        Settings.from_env({"BOT_TOKEN": TOKEN, "TOTP_TTL_SECONDS": "999"})


def test_settings_importable_without_credentials():
    settings = Settings()
    assert settings.bot_token == ""
    assert settings.totp_configured is False


def test_malformed_ban_command_is_reported_as_configuration_error():
    settings = Settings.from_env(
        {
            "BOT_TOKEN": TOKEN,
            "OPERATOR_IDS": "1001",
            "BAN_IP_ENABLED": "true",
            "BAN_IP_COMMAND": "nft 'unterminated",
        }
    )
    with pytest.raises(ConfigurationError) as excinfo:
        settings.validate_for_runtime(require_webhook=False)
    assert "valid shell-style text" in str(excinfo.value)
    with pytest.raises(ConfigurationError):
        _ = settings.ban_ip_argv
