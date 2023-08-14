"""Environment-driven configuration with lazy runtime validation."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, field_validator

from errors import ConfigurationError

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_BAN_IP_TEMPLATE = "nft add element inet filter blackhole {ip}"
BOT_TOKEN_RE = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{20,}$")
TOTP_SECRET_RE = re.compile(r"^[A-Z2-7]{16,}=*$")
IP_TEMPLATE_TOKEN = "{ip}"
SHELL_METACHARACTERS = set(";|&>$\\\n")


def _read_env(env: Mapping[str, str] | None, dotenv_path: Path | None) -> Mapping[str, str]:
    if env is not None:
        return env
    if dotenv_path is not None:
        load_dotenv(dotenv_path=dotenv_path, override=False)
    else:
        load_dotenv(dotenv_path=BASE_DIR / ".env", override=False)
    return os.environ


def _raw(env: Mapping[str, str], name: str, default: str = "") -> str:
    return str(env.get(name, default)).strip()


def _parse_bool(raw: str, name: str, default: bool) -> bool:
    if raw == "":
        return default
    value = raw.lower().strip()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be one of true/false, yes/no, 1/0")


def _parse_int(raw: str, name: str, default: int, minimum: int, maximum: int) -> int:
    if raw == "":
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if not minimum <= parsed <= maximum:
        raise ConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _parse_float(raw: str, name: str, default: float, minimum: float, maximum: float) -> float:
    if raw == "":
        return default
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number") from exc
    if not minimum <= parsed <= maximum:
        raise ConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _parse_ids(raw: str, name: str) -> frozenset[int]:
    if raw == "":
        return frozenset()
    values: set[int] = set()
    for chunk in raw.replace(";", ",").split(","):
        item = chunk.strip()
        if not item:
            continue
        try:
            identifier = int(item)
        except ValueError as exc:
            raise ConfigurationError(f"{name} contains a non-numeric Telegram id") from exc
        if identifier <= 0:
            raise ConfigurationError(f"{name} ids must be positive")
        values.add(identifier)
    return frozenset(values)


def _parse_csv(raw: str) -> frozenset[str]:
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


class Settings(BaseModel):
    """Validated application settings.

    Construction only validates shape. 'validate_for_runtime' is called by the
    process entrypoint so importing modules and running offline tests is safe
    without a live token.
    """

    model_config = ConfigDict(frozen=True)

    bot_token: str = ""
    database_path: Path = Path("data/bastion.db")
    log_level: str = "INFO"
    viewer_ids: frozenset[int] = frozenset()
    operator_ids: frozenset[int] = frozenset()

    totp_secret: str = ""
    totp_issuer: str = "Bastion Ops"
    totp_ttl_seconds: int = 120
    totp_max_attempts: int = 3

    docker_host: str = ""
    docker_timeout_seconds: int = 15
    disk_path: Path = Path("/")
    allowed_containers: frozenset[str] = frozenset()
    systemd_units: frozenset[str] = frozenset()
    log_fetch_timeout_seconds: float = 10.0
    default_log_lines: int = 40
    max_log_lines: int = 200
    log_page_lines: int = 15
    log_line_max_chars: int = 200
    log_snapshot_ttl_seconds: int = 600

    container_page_size: int = 5
    audit_page_size: int = 8
    alert_page_size: int = 6
    status_refresh_cooldown_seconds: float = 3.0
    callback_rate_limit: int = 10
    callback_rate_window_seconds: float = 2.0

    webhook_enabled: bool = True
    webhook_host: str = "0.0.0.0"
    webhook_port: int = 8081
    alert_webhook_token: str = ""
    alert_chat_id: int | None = None
    alert_source_url: str = ""
    alert_dedupe_seconds: int = 300
    alert_silence_seconds: int = 3600
    webhook_max_body_bytes: int = 65536
    webhook_max_alerts: int = 100

    metrics_cpu_warn: float = 85.0
    metrics_memory_warn: float = 85.0
    metrics_disk_warn: float = 90.0
    metrics_top_processes: int = 5

    ban_ip_enabled: bool = False
    ban_ip_dry_run: bool = True
    ban_ip_command: str = DEFAULT_BAN_IP_TEMPLATE
    command_timeout_seconds: int = 10

    telegram_message_limit: int = 3800

    @field_validator("bot_token")
    @classmethod
    def _validate_bot_token(cls, value: str) -> str:
        if value and not BOT_TOKEN_RE.match(value):
            raise ValueError("BOT_TOKEN must look like <digits>:<secret>")
        return value

    @field_validator("totp_secret")
    @classmethod
    def _validate_totp_secret(cls, value: str) -> str:
        normalized = value.replace(" ", "").upper()
        if normalized and not TOTP_SECRET_RE.match(normalized):
            raise ValueError("TOTP_SECRET must be a base32 secret of at least 16 characters")
        return normalized

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        allowed = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
        normalized = value.upper()
        if normalized not in allowed:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(allowed)}")
        return normalized

    @field_validator("database_path", "disk_path")
    @classmethod
    def _validate_paths(cls, value: Path) -> Path:
        if not str(value):
            raise ValueError("Configured paths must not be empty")
        return value

    @field_validator("totp_ttl_seconds")
    @classmethod
    def _validate_ttl(cls, value: int) -> int:
        if not 30 <= value <= 120:
            raise ValueError("TOTP_TTL_SECONDS must be between 30 and 120")
        return value

    @field_validator("alert_chat_id")
    @classmethod
    def _validate_chat_id(cls, value: int | None) -> int | None:
        if value is not None and value == 0:
            raise ValueError("ALERT_CHAT_ID is not a valid Telegram chat id")
        return value

    @property
    def totp_configured(self) -> bool:
        return bool(self.totp_secret)

    @property
    def webhook_configured(self) -> bool:
        return bool(self.alert_webhook_token) and self.alert_chat_id is not None

    @property
    def ban_ip_argv(self) -> tuple[str, ...] | None:
        if not self.ban_ip_enabled:
            return None
        try:
            return tuple(shlex.split(self.ban_ip_command))
        except ValueError as exc:
            raise ConfigurationError("BAN_IP_COMMAND is not valid shell-style text") from exc

    def validate_for_runtime(self, require_webhook: bool = True) -> None:
        """Fail fast on missing production settings without affecting imports."""

        problems: list[str] = []
        if not self.bot_token:
            problems.append("BOT_TOKEN is required")
        if not self.operator_ids:
            problems.append("OPERATOR_IDS must contain at least one operator")
        if require_webhook and self.webhook_enabled:
            if len(self.alert_webhook_token) < 16:
                problems.append("ALERT_WEBHOOK_TOKEN must be at least 16 characters")
            if self.alert_chat_id is None:
                problems.append("ALERT_CHAT_ID is required when the webhook server is enabled")
        if self.ban_ip_enabled:
            try:
                argv = shlex.split(self.ban_ip_command)
            except ValueError:
                argv = []
                problems.append("BAN_IP_COMMAND is not valid shell-style text")
            if not argv:
                problems.append("BAN_IP_COMMAND is empty")
            if self.ban_ip_command.count(IP_TEMPLATE_TOKEN) != 1:
                problems.append("BAN_IP_COMMAND must contain exactly one {ip} replacement token")
            if any(char in self.ban_ip_command for char in SHELL_METACHARACTERS):
                problems.append("BAN_IP_COMMAND must not contain shell metacharacters")
            if argv and argv[0] == "sh":
                problems.append("BAN_IP_COMMAND must invoke a binary directly, not a shell")
        if problems:
            raise ConfigurationError("; ".join(problems))

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        dotenv_path: Path | None = None,
    ) -> Settings:
        """Build settings from a mapping or the process environment."""

        source = _read_env(env, dotenv_path)
        try:
            return cls(
                bot_token=_raw(source, "BOT_TOKEN"),
                database_path=Path(_raw(source, "DATABASE_PATH", "data/bastion.db")),
                log_level=_raw(source, "LOG_LEVEL", "INFO"),
                viewer_ids=_parse_ids(_raw(source, "VIEWER_IDS"), "VIEWER_IDS"),
                operator_ids=_parse_ids(_raw(source, "OPERATOR_IDS"), "OPERATOR_IDS"),
                totp_secret=_raw(source, "TOTP_SECRET"),
                totp_issuer=_raw(source, "TOTP_ISSUER", "Bastion Ops"),
                totp_ttl_seconds=_parse_int(
                    _raw(source, "TOTP_TTL_SECONDS"), "TOTP_TTL_SECONDS", 120, 30, 120
                ),
                totp_max_attempts=_parse_int(
                    _raw(source, "TOTP_MAX_ATTEMPTS"), "TOTP_MAX_ATTEMPTS", 3, 1, 10
                ),
                docker_host=_raw(source, "DOCKER_HOST"),
                docker_timeout_seconds=_parse_int(
                    _raw(source, "DOCKER_TIMEOUT_SECONDS"), "DOCKER_TIMEOUT_SECONDS", 15, 1, 300
                ),
                disk_path=Path(_raw(source, "DISK_PATH", "/")),
                allowed_containers=_parse_csv(_raw(source, "ALLOWED_CONTAINERS")),
                systemd_units=_parse_csv(_raw(source, "SYSTEMD_UNITS")),
                log_fetch_timeout_seconds=_parse_float(
                    _raw(source, "LOG_FETCH_TIMEOUT_SECONDS"),
                    "LOG_FETCH_TIMEOUT_SECONDS",
                    10.0,
                    1,
                    120,
                ),
                default_log_lines=_parse_int(
                    _raw(source, "DEFAULT_LOG_LINES"), "DEFAULT_LOG_LINES", 40, 5, 200
                ),
                max_log_lines=_parse_int(
                    _raw(source, "MAX_LOG_LINES"), "MAX_LOG_LINES", 200, 10, 500
                ),
                log_page_lines=_parse_int(
                    _raw(source, "LOG_PAGE_LINES"), "LOG_PAGE_LINES", 15, 5, 40
                ),
                log_line_max_chars=_parse_int(
                    _raw(source, "LOG_LINE_MAX_CHARS"), "LOG_LINE_MAX_CHARS", 200, 40, 1000
                ),
                log_snapshot_ttl_seconds=_parse_int(
                    _raw(source, "LOG_SNAPSHOT_TTL_SECONDS"),
                    "LOG_SNAPSHOT_TTL_SECONDS",
                    600,
                    60,
                    3600,
                ),
                container_page_size=_parse_int(
                    _raw(source, "CONTAINER_PAGE_SIZE"), "CONTAINER_PAGE_SIZE", 5, 1, 10
                ),
                audit_page_size=_parse_int(
                    _raw(source, "AUDIT_PAGE_SIZE"), "AUDIT_PAGE_SIZE", 8, 1, 20
                ),
                alert_page_size=_parse_int(
                    _raw(source, "ALERT_PAGE_SIZE"), "ALERT_PAGE_SIZE", 6, 1, 20
                ),
                status_refresh_cooldown_seconds=_parse_float(
                    _raw(source, "STATUS_REFRESH_COOLDOWN_SECONDS"),
                    "STATUS_REFRESH_COOLDOWN_SECONDS",
                    3.0,
                    0.0,
                    60,
                ),
                callback_rate_limit=_parse_int(
                    _raw(source, "CALLBACK_RATE_LIMIT"), "CALLBACK_RATE_LIMIT", 10, 1, 100
                ),
                callback_rate_window_seconds=_parse_float(
                    _raw(source, "CALLBACK_RATE_WINDOW_SECONDS"),
                    "CALLBACK_RATE_WINDOW_SECONDS",
                    2.0,
                    0.5,
                    60,
                ),
                webhook_enabled=_parse_bool(
                    _raw(source, "WEBHOOK_ENABLED"), "WEBHOOK_ENABLED", True
                ),
                webhook_host=_raw(source, "WEBHOOK_HOST", "0.0.0.0"),
                webhook_port=_parse_int(
                    _raw(source, "WEBHOOK_PORT"), "WEBHOOK_PORT", 8081, 1, 65535
                ),
                alert_webhook_token=_raw(source, "ALERT_WEBHOOK_TOKEN"),
                alert_chat_id=(
                    _parse_int(_raw(source, "ALERT_CHAT_ID"), "ALERT_CHAT_ID", 0, -(10**15), 10**15)
                    if _raw(source, "ALERT_CHAT_ID")
                    else None
                ),
                alert_source_url=_raw(source, "ALERT_SOURCE_URL"),
                alert_dedupe_seconds=_parse_int(
                    _raw(source, "ALERT_DEDUPE_SECONDS"), "ALERT_DEDUPE_SECONDS", 300, 0, 86400
                ),
                alert_silence_seconds=_parse_int(
                    _raw(source, "ALERT_SILENCE_SECONDS"), "ALERT_SILENCE_SECONDS", 3600, 60, 604800
                ),
                webhook_max_body_bytes=_parse_int(
                    _raw(source, "WEBHOOK_MAX_BODY_BYTES"),
                    "WEBHOOK_MAX_BODY_BYTES",
                    65536,
                    1024,
                    1048576,
                ),
                webhook_max_alerts=_parse_int(
                    _raw(source, "WEBHOOK_MAX_ALERTS"), "WEBHOOK_MAX_ALERTS", 100, 1, 500
                ),
                metrics_cpu_warn=_parse_float(
                    _raw(source, "METRICS_CPU_WARN"), "METRICS_CPU_WARN", 85.0, 1, 100
                ),
                metrics_memory_warn=_parse_float(
                    _raw(source, "METRICS_MEMORY_WARN"), "METRICS_MEMORY_WARN", 85.0, 1, 100
                ),
                metrics_disk_warn=_parse_float(
                    _raw(source, "METRICS_DISK_WARN"), "METRICS_DISK_WARN", 90.0, 1, 100
                ),
                metrics_top_processes=_parse_int(
                    _raw(source, "METRICS_TOP_PROCESSES"), "METRICS_TOP_PROCESSES", 5, 1, 20
                ),
                ban_ip_enabled=_parse_bool(_raw(source, "BAN_IP_ENABLED"), "BAN_IP_ENABLED", False),
                ban_ip_dry_run=_parse_bool(_raw(source, "BAN_IP_DRY_RUN"), "BAN_IP_DRY_RUN", True),
                ban_ip_command=_raw(source, "BAN_IP_COMMAND", DEFAULT_BAN_IP_TEMPLATE),
                command_timeout_seconds=_parse_int(
                    _raw(source, "COMMAND_TIMEOUT_SECONDS"), "COMMAND_TIMEOUT_SECONDS", 10, 1, 120
                ),
                telegram_message_limit=_parse_int(
                    _raw(source, "TELEGRAM_MESSAGE_LIMIT"),
                    "TELEGRAM_MESSAGE_LIMIT",
                    3800,
                    1000,
                    4000,
                ),
            )
        except ValueError as exc:
            raise ConfigurationError(str(exc)) from exc


def get_settings() -> Settings:
    """Convenience accessor used by the entrypoint."""

    return Settings.from_env()


__all__ = ["Settings", "get_settings"]
