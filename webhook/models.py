"""Alertmanager and generic alert payload validation and normalization."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from errors import AlertValidationError

MAX_LABELS = 40
MAX_LABEL_LENGTH = 200
MAX_SUMMARY_LENGTH = 400
MAX_DESCRIPTION_LENGTH = 1500
MAX_FINGERPRINT_LENGTH = 128


def _safe_url(value: str | None, *, strict: bool = True) -> str:
    """Return a validated HTTP(S) URL or reject malformed payload values.

    Python's URL parser raises ValueError for malformed IPv6 literals such as
    "http://[::1". Letting that escape the request handler turns a bad
    Alertmanager payload into a 500. Payload-provided URLs are therefore
    validated here and reported as a normal 422 validation failure.
    """

    if not value:
        return ""
    candidate = value.strip()
    if not candidate:
        return ""
    try:
        parsed = urlparse(candidate)
        valid = parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except ValueError:
        valid = False
    if not valid:
        if strict:
            raise AlertValidationError(
                "Source URLs must be absolute http(s) URLs with a valid host."
            )
        return ""
    return candidate[:1000]


def _clip(value: str | None, limit: int) -> str:
    return (value or "").strip()[:limit]


def _as_utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _clean_labels(labels: dict[str, Any]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for index, (key, value) in enumerate(labels.items()):
        if index >= MAX_LABELS:
            break
        clean_key = _clip(str(key), 100)
        if not clean_key:
            continue
        cleaned[clean_key] = _clip(str(value), MAX_LABEL_LENGTH)
    return cleaned


def _fallback_fingerprint(labels: dict[str, str], starts_at: str | None, summary: str) -> str:
    canonical = json.dumps(
        {"labels": labels, "starts_at": starts_at, "summary": summary},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:64]


@dataclass(frozen=True)
class NormalizedAlert:
    fingerprint: str
    status: Literal["firing", "resolved"]
    severity: str
    summary: str
    description: str
    starts_at: str | None
    labels: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    container: str | None = None
    source_url: str = ""

    @property
    def is_resolved(self) -> bool:
        return self.status == "resolved"


class AlertmanagerAlert(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    status: Literal["firing", "resolved"]
    labels: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    startsAt: datetime | None = None
    endsAt: datetime | None = None
    generatorURL: str | None = None
    fingerprint: str | None = None


class AlertmanagerPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    version: str = "4"
    status: Literal["firing", "resolved"] | None = None
    receiver: str | None = None
    groupKey: str | None = None
    externalURL: str | None = None
    alerts: list[AlertmanagerAlert] = Field(min_length=1)


class GenericAlertPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: Literal["firing", "resolved"] = "firing"
    severity: str = "unknown"
    title: str | None = None
    summary: str | None = None
    message: str | None = None
    description: str | None = None
    starts_at: datetime | None = None
    startsAt: datetime | None = None
    labels: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    container: str | None = None
    fingerprint: str | None = None
    source_url: str | None = None


class WebhookReceipt(BaseModel):
    status: str
    received: int
    notified: int
    deduplicated: int
    resolved: int


class HealthStatus(BaseModel):
    status: str
    service: str
    uptime_seconds: int


class ReadinessStatus(BaseModel):
    status: str
    database: bool
    bot_configured: bool


def _container_from_labels(labels: dict[str, str]) -> str | None:
    for key in ("container", "container_name"):
        candidate = labels.get(key, "").strip()
        if candidate:
            return candidate[:128]
    return None


def _normalize_alertmanager_alert(
    alert: AlertmanagerAlert,
    payload: AlertmanagerPayload,
    default_source_url: str,
) -> NormalizedAlert:
    labels = _clean_labels(alert.labels)
    annotations = _clean_labels(alert.annotations)
    starts_at = _as_utc_iso(alert.startsAt)
    summary = _clip(
        annotations.get("summary") or labels.get("alertname") or "Alertmanager alert",
        MAX_SUMMARY_LENGTH,
    )
    description = _clip(
        annotations.get("description") or annotations.get("message") or "",
        MAX_DESCRIPTION_LENGTH,
    )
    fingerprint = _clip(alert.fingerprint, MAX_FINGERPRINT_LENGTH)
    if not fingerprint:
        fingerprint = _fallback_fingerprint(labels, starts_at, summary)
    generator_url = _safe_url(alert.generatorURL)
    external_url = _safe_url(payload.externalURL)
    source_url = (
        generator_url
        or external_url
        or _safe_url(default_source_url, strict=False)
    )
    return NormalizedAlert(
        fingerprint=fingerprint,
        status=alert.status,
        severity=_clip(labels.get("severity") or "unknown", 40) or "unknown",
        summary=summary,
        description=description,
        starts_at=starts_at,
        labels=labels,
        annotations=annotations,
        container=_container_from_labels(labels),
        source_url=source_url,
    )


def _normalize_generic(
    payload: GenericAlertPayload,
    default_source_url: str,
) -> NormalizedAlert:
    labels = _clean_labels(payload.labels)
    annotations = _clean_labels(payload.annotations)
    summary = _clip(
        payload.summary or payload.title or payload.message or labels.get("alertname"),
        MAX_SUMMARY_LENGTH,
    )
    if not summary:
        raise AlertValidationError("Generic payload requires title, summary, or message")
    starts_at = _as_utc_iso(payload.startsAt or payload.starts_at)
    description = _clip(payload.description or payload.message or "", MAX_DESCRIPTION_LENGTH)
    fingerprint = _clip(payload.fingerprint, MAX_FINGERPRINT_LENGTH)
    if not fingerprint:
        fingerprint = _fallback_fingerprint(labels, starts_at, summary)
    container = _clip(payload.container, 128) or _container_from_labels(labels)
    source_url = _safe_url(payload.source_url) or _safe_url(
        default_source_url, strict=False
    )
    return NormalizedAlert(
        fingerprint=fingerprint,
        status=payload.status,
        severity=_clip(payload.severity, 40) or "unknown",
        summary=summary,
        description=description,
        starts_at=starts_at,
        labels=labels,
        annotations=annotations,
        container=container,
        source_url=source_url,
    )


def normalize_payload(
    payload: Any,
    *,
    default_source_url: str = "",
    max_alerts: int = 100,
) -> list[NormalizedAlert]:
    """Validate either Alertmanager v4 or a generic alert object."""

    if not isinstance(payload, dict):
        raise AlertValidationError("Payload must be a JSON object")
    try:
        if "alerts" in payload:
            parsed = AlertmanagerPayload.model_validate(payload)
            if parsed.version != "4":
                raise AlertValidationError("Only Alertmanager webhook version 4 is supported")
            if len(parsed.alerts) > max_alerts:
                raise AlertValidationError(f"A payload may contain at most {max_alerts} alerts")
            return [
                _normalize_alertmanager_alert(alert, parsed, default_source_url)
                for alert in parsed.alerts
            ]
        generic = GenericAlertPayload.model_validate(payload)
        return [_normalize_generic(generic, default_source_url)]
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {}
        location = ".".join(str(part) for part in first.get("loc", ()))
        message = first.get("msg", "invalid payload")
        raise AlertValidationError(f"Invalid alert payload at {location}: {message}") from exc
