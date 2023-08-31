"""FastAPI Alertmanager receiver, health checks, and metrics endpoint."""

from __future__ import annotations

import hmac
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from config import Settings
from db.alerts import (
    DELIVERY_KIND_FIRING,
    DELIVERY_KIND_RESOLVED,
    AlertRepository,
)
from db.audit import isoformat, utc_now
from db.database import Database
from errors import AlertValidationError
from logging_setup import get_logger
from webhook.models import (
    HealthStatus,
    ReadinessStatus,
    WebhookReceipt,
    normalize_payload,
)
from webhook.notifier import AlertNotifier

logger = get_logger("webhook")
SERVICE_NAME = "tg-ops-bastion-bot"


@dataclass
class WebhookMetrics:
    started_at: datetime
    alerts_received: int = 0
    alerts_notified: int = 0
    alerts_deduplicated: int = 0
    alerts_resolved: int = 0
    requests_rejected: int = 0
    delivery_failures: int = 0
    clock: Any = utc_now

    def render(self) -> str:
        lines = [
            "# HELP bastion_alerts_received_total Alerts accepted from Alertmanager",
            "# TYPE bastion_alerts_received_total counter",
            f"bastion_alerts_received_total {self.alerts_received}",
            "# HELP bastion_alerts_notified_total Triage cards posted to Telegram",
            "# TYPE bastion_alerts_notified_total counter",
            f"bastion_alerts_notified_total {self.alerts_notified}",
            "# HELP bastion_alerts_deduplicated_total Repeated alerts suppressed by cooldown",
            "# TYPE bastion_alerts_deduplicated_total counter",
            f"bastion_alerts_deduplicated_total {self.alerts_deduplicated}",
            "# HELP bastion_alerts_resolved_total Alerts transitioned to resolved",
            "# TYPE bastion_alerts_resolved_total counter",
            f"bastion_alerts_resolved_total {self.alerts_resolved}",
            "# HELP bastion_webhook_rejected_total Requests rejected before processing",
            "# TYPE bastion_webhook_rejected_total counter",
            f"bastion_webhook_rejected_total {self.requests_rejected}",
            "# HELP bastion_delivery_failures_total Telegram delivery failures",
            "# TYPE bastion_delivery_failures_total counter",
            f"bastion_delivery_failures_total {self.delivery_failures}",
            "# HELP bastion_uptime_seconds Process uptime of the webhook application",
            "# TYPE bastion_uptime_seconds gauge",
            f"bastion_uptime_seconds {self.uptime_seconds()}",
        ]
        return "\n".join(lines) + "\n"

    def uptime_seconds(self) -> int:
        return max(0, int((self.clock() - self.started_at).total_seconds()))


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response


def _json_error(status_code: int, error: str, detail: str | None = None) -> JSONResponse:
    payload: dict[str, Any] = {"error": error}
    if detail:
        payload["detail"] = detail
    return JSONResponse(payload, status_code=status_code)


def _provided_token(request: Request) -> str:
    header = request.headers.get("X-Webhook-Token", "")
    if header:
        return header
    return request.query_params.get("token", "")


def _token_matches(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _container_allowed(settings: Settings, container: str | None) -> bool:
    if not container:
        return False
    if not settings.allowed_containers:
        return True
    return container in settings.allowed_containers


def create_app(
    settings: Settings,
    *,
    notifier: AlertNotifier,
    database: Database | None = None,
    alerts: AlertRepository | None = None,
    clock=utc_now,
) -> FastAPI:
    """Build the webhook app. A database is created in the lifespan when omitted."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        owns_database = False
        if database is None:
            runtime_database = Database(settings.database_path)
            await runtime_database.initialize()
            owns_database = True
        else:
            runtime_database = database
        app.state.database = runtime_database
        app.state.alerts = alerts or AlertRepository(runtime_database, clock=clock)
        app.state.notifier = notifier
        app.state.metrics = WebhookMetrics(started_at=clock(), clock=clock)
        app.state.clock = clock
        yield
        if owns_database:
            await runtime_database.close()

    app = FastAPI(
        title="Bastion Ops webhook",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(Exception)
    async def unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled webhook error on %s", request.url.path)
        return _json_error(500, "internal_error", "The request could not be completed.")

    @app.get("/healthz", response_model=HealthStatus)
    async def healthz(request: Request) -> HealthStatus:
        metrics: WebhookMetrics = request.app.state.metrics
        return HealthStatus(
            status="ok",
            service=SERVICE_NAME,
            uptime_seconds=metrics.uptime_seconds(),
        )

    @app.get("/readyz", response_model=ReadinessStatus)
    async def readyz(request: Request) -> JSONResponse:
        database_ok = await request.app.state.database.ping()
        bot_configured = bool(settings.bot_token)
        ready = database_ok and bot_configured
        payload = ReadinessStatus(
            status="ready" if ready else "not_ready",
            database=database_ok,
            bot_configured=bot_configured,
        )
        return JSONResponse(payload.model_dump(), status_code=200 if ready else 503)

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics_endpoint(request: Request) -> PlainTextResponse:
        metrics: WebhookMetrics = request.app.state.metrics
        return PlainTextResponse(
            metrics.render(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/webhook/alertmanager")
    async def alertmanager_webhook(request: Request) -> JSONResponse:
        metrics: WebhookMetrics = request.app.state.metrics
        expected_token = settings.alert_webhook_token
        if not expected_token:
            metrics.requests_rejected += 1
            return _json_error(503, "webhook_not_configured", "ALERT_WEBHOOK_TOKEN is not set.")
        if not _token_matches(_provided_token(request), expected_token):
            metrics.requests_rejected += 1
            return _json_error(401, "unauthorized", "A valid webhook token is required.")
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                metrics.requests_rejected += 1
                return _json_error(400, "invalid_request", "Content-Length is not valid.")
            if declared > settings.webhook_max_body_bytes:
                metrics.requests_rejected += 1
                return _json_error(413, "payload_too_large", "The request body is too large.")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > settings.webhook_max_body_bytes:
                metrics.requests_rejected += 1
                return _json_error(413, "payload_too_large", "The request body is too large.")
            body.extend(chunk)
        if not body:
            metrics.requests_rejected += 1
            return _json_error(422, "invalid_payload", "The request body is empty.")
        try:
            raw_payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            metrics.requests_rejected += 1
            return _json_error(400, "invalid_json", "The request body must be valid JSON.")
        try:
            normalized = normalize_payload(
                raw_payload,
                default_source_url=settings.alert_source_url,
                max_alerts=settings.webhook_max_alerts,
            )
        except AlertValidationError as exc:
            metrics.requests_rejected += 1
            return _json_error(422, "invalid_payload", str(exc))

        now = clock()
        received = len(normalized)
        notified = 0
        deduplicated = 0
        resolved = 0
        unregistered_resolved = 0
        delivery_failed = False
        metrics.alerts_received += received
        chat_id = settings.alert_chat_id
        for alert in normalized:
            if alert.is_resolved:
                existing = await request.app.state.alerts.get_by_fingerprint(
                    alert.fingerprint
                )
                if existing is None:
                    # Keep processing the rest of the Alertmanager group. A
                    # grouped payload can contain a resolved alert whose firing
                    # state was never recorded alongside a brand-new incident
                    # that must still be triaged. The response is a retryable
                    # 503 after the loop so Alertmanager delivers the missing
                    # firing alert later.
                    unregistered_resolved += 1
                    metrics.requests_rejected += 1
                    continue
                record, should_post = await request.app.state.alerts.mark_resolved(
                    alert.fingerprint,
                    now,
                )
                if record is None or not should_post:
                    continue
                resolution_chat_id = record.chat_id
                message_id = record.message_id
                if resolution_chat_id is None or message_id is None:
                    await request.app.state.alerts.release_notification(
                        alert.fingerprint,
                        kind=DELIVERY_KIND_RESOLVED,
                        claimed_at=isoformat(now),
                    )
                    continue
                try:
                    await request.app.state.notifier.post_resolution(
                        resolution_chat_id,
                        message_id,
                        record,
                    )
                except Exception:
                    await request.app.state.alerts.release_notification(
                        alert.fingerprint,
                        kind=DELIVERY_KIND_RESOLVED,
                        claimed_at=isoformat(now),
                    )
                    delivery_failed = True
                    metrics.delivery_failures += 1
                    logger.exception(
                        "failed to post alert resolution",
                        extra={"fingerprint": alert.fingerprint},
                    )
                    continue
                await request.app.state.alerts.mark_resolution_notified(
                    alert.fingerprint,
                    now,
                )
                resolved += 1
                metrics.alerts_resolved += 1
                continue
            record, should_notify = await request.app.state.alerts.register_firing(
                alert,
                now=now,
                dedupe_seconds=settings.alert_dedupe_seconds,
            )
            if should_notify and chat_id is not None:
                try:
                    message_id = await request.app.state.notifier.post_alert(
                        chat_id,
                        record,
                        allow_container=_container_allowed(settings, record.container),
                    )
                except Exception:
                    await request.app.state.alerts.release_notification(
                        alert.fingerprint,
                        kind=DELIVERY_KIND_FIRING,
                        claimed_at=isoformat(now),
                    )
                    delivery_failed = True
                    metrics.delivery_failures += 1
                    logger.exception(
                        "failed to post alert card",
                        extra={"fingerprint": alert.fingerprint},
                    )
                    continue
                if message_id is None:
                    await request.app.state.alerts.release_notification(
                        alert.fingerprint,
                        kind=DELIVERY_KIND_FIRING,
                        claimed_at=isoformat(now),
                    )
                    delivery_failed = True
                    metrics.delivery_failures += 1
                    logger.warning(
                        "notifier returned no message id",
                        extra={"fingerprint": alert.fingerprint},
                    )
                    continue
                await request.app.state.alerts.attach_message(
                    alert.fingerprint,
                    chat_id=chat_id,
                    message_id=message_id,
                    now=now,
                )
                updated = await request.app.state.alerts.get_by_fingerprint(
                    alert.fingerprint
                )
                if (
                    updated is not None
                    and updated.status == "resolved"
                    and updated.resolution_notified_at is None
                ):
                    resolution_record, should_post = (
                        await request.app.state.alerts.mark_resolved(
                            alert.fingerprint,
                            now,
                        )
                    )
                    if (
                        resolution_record is not None
                        and should_post
                        and resolution_record.chat_id is not None
                        and resolution_record.message_id is not None
                    ):
                        try:
                            await request.app.state.notifier.post_resolution(
                                resolution_record.chat_id,
                                resolution_record.message_id,
                                resolution_record,
                            )
                        except Exception:
                            await request.app.state.alerts.release_notification(
                                alert.fingerprint,
                                kind=DELIVERY_KIND_RESOLVED,
                                claimed_at=isoformat(now),
                            )
                            delivery_failed = True
                            metrics.delivery_failures += 1
                            logger.exception(
                                "failed to post raced alert resolution",
                                extra={"fingerprint": alert.fingerprint},
                            )
                        else:
                            await request.app.state.alerts.mark_resolution_notified(
                                alert.fingerprint,
                                now,
                            )
                            resolved += 1
                            metrics.alerts_resolved += 1
                notified += 1
                metrics.alerts_notified += 1
            else:
                if should_notify:
                    await request.app.state.alerts.release_notification(
                        alert.fingerprint,
                        kind=DELIVERY_KIND_FIRING,
                        claimed_at=isoformat(now),
                    )
                deduplicated += 1
                metrics.alerts_deduplicated += 1
        if delivery_failed:
            return JSONResponse(
                {
                    "status": "partial_delivery",
                    "received": received,
                    "notified": notified,
                    "deduplicated": deduplicated,
                    "resolved": resolved,
                },
                status_code=502,
            )
        if unregistered_resolved:
            return JSONResponse(
                {
                    "status": (
                        "partial_delivery"
                        if notified or resolved or deduplicated
                        else "unregistered"
                    ),
                    "error": "alert_not_registered",
                    "detail": (
                        "A resolved alert has not been recorded yet; retry the "
                        "group after its firing alert is delivered."
                    ),
                    "received": received,
                    "notified": notified,
                    "deduplicated": deduplicated,
                    "resolved": resolved,
                    "unregistered": unregistered_resolved,
                },
                status_code=503,
            )
        receipt = WebhookReceipt(
            status="accepted",
            received=received,
            notified=notified,
            deduplicated=deduplicated,
            resolved=resolved,
        )
        return JSONResponse(receipt.model_dump(), status_code=200)

    return app
