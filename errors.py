"""Typed application errors shared by the bot, adapters, and API."""

from __future__ import annotations


class AppError(Exception):
    """Base class for expected, user-presentable failures."""


class ConfigurationError(AppError):
    """Raised when required configuration is missing or malformed."""


class DockerError(AppError):
    """Base class for Docker adapter failures."""


class DockerUnavailableError(DockerError):
    """The Docker daemon cannot be reached or refused the request."""


class ContainerNotFoundError(DockerError):
    """The requested container does not exist."""


class ContainerNotAllowedError(DockerError):
    """The requested container is outside the configured allowlist."""


class DockerOperationError(DockerError):
    """A Docker operation failed or timed out."""


class InvalidTargetError(AppError):
    """A user-supplied target failed validation."""


class LogSourceError(AppError):
    """A log source could not be read."""


class LogSnapshotExpiredError(AppError):
    """The cached log snapshot is no longer available."""


class TotpNotConfiguredError(AppError):
    """Destructive actions are disabled because no TOTP secret is set."""


class PendingActionError(AppError):
    """A pending action token could not be verified or consumed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AlertValidationError(AppError):
    """An inbound webhook payload is not a supported alert shape."""


class CommandTimeoutError(AppError):
    """A subprocess timed out or could not be started."""


class ActionExecutionError(AppError):
    """A confirmed operator action failed in a domain-specific way."""
