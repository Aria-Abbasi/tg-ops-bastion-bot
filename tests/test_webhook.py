"""Alertmanager webhook validation, dedupe, delivery, and health endpoints."""

from __future__ import annotations

import asyncio
import json

import aiosqlite
import httpx
import pytest
from fastapi.testclient import TestClient

from tests.helpers import FakeClock
from webhook.alert_receiver import create_app

TOKEN = "test-webhook-token-0123456789"


class FakeNotifier:
    def __init__(self) -> None:
        self.alerts: list[tuple[int, int, bool]] = []
        self.resolutions: list[tuple[int, int, int]] = []
        self.alert_attempts = 0
        self.resolution_attempts = 0
        self.fail = False
        self.fail_resolutions = 0
        self.delay = 0.0

    async def post_alert(self, chat_id, alert, *, allow_container):
        self.alert_attempts += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            raise RuntimeError("telegram down")
        self.alerts.append((chat_id, alert.id, allow_container))
        return 77

    async def post_resolution(self, chat_id, message_id, alert):
        self.resolution_attempts += 1
        if self.fail_resolutions > 0:
            self.fail_resolutions -= 1
            raise RuntimeError("telegram down")
        self.resolutions.append((chat_id, message_id, alert.id))


class BlockingNotifier(FakeNotifier):
    def __init__(self) -> None:
        super().__init__()
        self.alert_started = asyncio.Event()
        self.release_alert = asyncio.Event()

    async def post_alert(self, chat_id, alert, *, allow_container):
        self.alert_started.set()
        await self.release_alert.wait()
        return await super().post_alert(
            chat_id, alert, allow_container=allow_container
        )


def alert_payload(*, status: str = "firing", fingerprint: str = "fp-web-cpu") -> dict:
    return {
        "version": "4",
        "status": status,
        "receiver": "bastion",
        "groupKey": '{}:{alertname="HighCPU"}',
        "externalURL": "https://alertmanager.example.internal",
        "alerts": [
            {
                "status": status,
                "labels": {
                    "alertname": "HighCPU",
                    "severity": "critical",
                    "container": "web",
                },
                "annotations": {
                    "summary": "CPU above 90%",
                    "description": "web has been above the threshold for five minutes",
                },
                "startsAt": "2023-08-14T08:00:00Z",
                "endsAt": "0001-01-01T00:00:00Z",
                "generatorURL": "https://prometheus.example.internal/graph",
                "fingerprint": fingerprint,
            }
        ],
    }


@pytest.fixture
def webhook(settings, tmp_path):
    clock = FakeClock()
    notifier = FakeNotifier()
    runtime_settings = settings.model_copy(update={"database_path": tmp_path / "webhook.db"})
    app = create_app(runtime_settings, notifier=notifier, clock=clock)
    with TestClient(app) as client:
        yield client, notifier, clock, runtime_settings


def post(client, payload, *, token=TOKEN, **kwargs):
    headers = kwargs.pop("headers", {})
    if token is not None:
        headers["X-Webhook-Token"] = token
    return client.post(
        "/webhook/alertmanager",
        content=json.dumps(payload) if not isinstance(payload, str) else payload,
        headers=headers,
        **kwargs,
    )


def test_health_readiness_and_metrics(webhook):
    client, _notifier, _clock, _settings = webhook
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["uptime_seconds"] == 0
    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {
        "status": "ready",
        "database": True,
        "bot_configured": True,
    }
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "bastion_alerts_received_total" in metrics.text


def test_webhook_requires_a_valid_token(webhook):
    client, notifier, _clock, _settings = webhook
    missing = client.post("/webhook/alertmanager", json=alert_payload())
    assert missing.status_code == 401
    wrong = post(client, alert_payload(), token="wrong-token")
    assert wrong.status_code == 401
    assert wrong.json()["error"] == "unauthorized"
    assert notifier.alerts == []
    metrics = client.get("/metrics").text
    assert "bastion_webhook_rejected_total 2" in metrics


def test_webhook_accepts_alertmanager_v4_and_posts_triage_card(webhook):
    client, notifier, _clock, _settings = webhook
    response = post(client, alert_payload())
    assert response.status_code == 200
    body = response.json()
    assert body == {
        "status": "accepted",
        "received": 1,
        "notified": 1,
        "deduplicated": 0,
        "resolved": 0,
    }
    assert len(notifier.alerts) == 1
    chat_id, alert_id, allow_container = notifier.alerts[0]
    assert chat_id == -1001234567890
    assert alert_id > 0
    assert allow_container is True


def test_webhook_deduplicates_firing_alerts_within_cooldown(webhook):
    client, notifier, clock, _settings = webhook
    assert post(client, alert_payload()).status_code == 200
    duplicate = post(client, alert_payload())
    assert duplicate.status_code == 200
    assert duplicate.json()["notified"] == 0
    assert duplicate.json()["deduplicated"] == 1
    assert len(notifier.alerts) == 1
    clock.advance(301)
    third = post(client, alert_payload())
    assert third.status_code == 200
    assert third.json()["notified"] == 1
    assert len(notifier.alerts) == 2


def test_resolved_alert_posts_a_thread_update(webhook):
    client, notifier, _clock, _settings = webhook
    assert post(client, alert_payload()).status_code == 200
    resolved = post(client, alert_payload(status="resolved"))
    assert resolved.status_code == 200
    assert resolved.json()["resolved"] == 1
    assert len(notifier.resolutions) == 1
    chat_id, message_id, alert_id = notifier.resolutions[0]
    assert chat_id == -1001234567890
    assert message_id == 77
    assert alert_id > 0


def test_generic_alert_payload_is_normalized(webhook):
    client, notifier, _clock, _settings = webhook
    response = post(
        client,
        {
            "status": "firing",
            "severity": "warning",
            "title": "Disk pressure",
            "description": "root filesystem is almost full",
            "container": "db",
            "labels": {"alertname": "DiskPressure"},
            "source_url": "https://prometheus.example.internal/alerts",
        },
    )
    assert response.status_code == 200
    assert response.json()["notified"] == 1
    assert notifier.alerts[0][2] is True
    assert notifier.alerts[0][1] > 0


def test_invalid_payloads_return_json_errors(webhook):
    client, notifier, _clock, _settings = webhook
    invalid_json = post(client, "{not-json")
    assert invalid_json.status_code == 400
    assert invalid_json.json()["error"] == "invalid_json"
    empty = client.post("/webhook/alertmanager", content=b"", headers={"X-Webhook-Token": TOKEN})
    assert empty.status_code == 422
    no_alerts = post(client, {"alerts": []})
    assert no_alerts.status_code == 422
    assert no_alerts.json()["error"] == "invalid_payload"
    bad_version = post(client, {**alert_payload(), "version": "3"})
    assert bad_version.status_code == 422
    bad_time = post(client, {"title": "x", "starts_at": "not-a-timestamp"})
    assert bad_time.status_code == 422
    assert notifier.alerts == []


def test_oversized_body_is_rejected(webhook):
    client, _notifier, _clock, _settings = webhook
    payload = {"title": "x", "description": "y" * 70000}
    response = post(client, payload)
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"


def test_wrong_method_and_security_headers(webhook):
    client, _notifier, _clock, _settings = webhook
    wrong_method = client.get("/webhook/alertmanager")
    assert wrong_method.status_code == 405
    health = client.get("/healthz")
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Cache-Control"] == "no-store"


def test_query_parameter_token_is_accepted(webhook):
    client, notifier, _clock, _settings = webhook
    response = client.post(
        "/webhook/alertmanager",
        params={"token": TOKEN},
        content=json.dumps(alert_payload()),
    )
    assert response.status_code == 200
    assert len(notifier.alerts) == 1


def test_delivery_failure_releases_the_claim_for_retry(webhook):
    client, notifier, _clock, _settings = webhook
    notifier.fail = True
    response = post(client, alert_payload())
    assert response.status_code == 502
    assert response.json()["status"] == "partial_delivery"
    assert "bastion_delivery_failures_total 1" in client.get("/metrics").text
    assert notifier.alert_attempts == 1
    notifier.fail = False
    retry = post(client, alert_payload())
    assert retry.status_code == 200
    assert retry.json()["notified"] == 1
    assert notifier.alert_attempts == 2
    assert len(notifier.alerts) == 1
    third = post(client, alert_payload())
    assert third.status_code == 200
    assert third.json()["deduplicated"] == 1
    assert notifier.alert_attempts == 2
    assert len(notifier.alerts) == 1


def test_webhook_is_unconfigured_without_a_token(settings, tmp_path):
    clock = FakeClock()
    unconfigured = settings.model_copy(
        update={
            "database_path": tmp_path / "unconfigured.db",
            "alert_webhook_token": "",
        }
    )
    app = create_app(unconfigured, notifier=FakeNotifier(), clock=clock)
    with TestClient(app) as client:
        response = client.post("/webhook/alertmanager", json=alert_payload())
        assert response.status_code == 503
        assert response.json()["error"] == "webhook_not_configured"


def test_readyz_reports_not_ready_without_a_bot_token(settings, tmp_path):
    unready = settings.model_copy(
        update={"database_path": tmp_path / "unready.db", "bot_token": ""}
    )
    app = create_app(unready, notifier=FakeNotifier(), clock=FakeClock())
    with TestClient(app) as client:
        response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json()["status"] == "not_ready"
        assert response.json()["database"] is True
        assert response.json()["bot_configured"] is False


async def test_concurrent_duplicate_webhooks_post_only_one_card(settings, tmp_path):
    clock = FakeClock()
    notifier = FakeNotifier()
    notifier.delay = 0.05
    runtime = settings.model_copy(update={"database_path": tmp_path / "concurrent.db"})
    app = create_app(runtime, notifier=notifier, clock=clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:

            async def send():
                return await client.post(
                    "/webhook/alertmanager",
                    json=alert_payload(),
                    headers={"X-Webhook-Token": TOKEN},
                )

            responses = await asyncio.gather(send(), send())
    assert [response.status_code for response in responses] == [200, 200]
    assert notifier.alert_attempts == 1
    assert len(notifier.alerts) == 1
    assert sum(response.json()["notified"] for response in responses) == 1
    assert sum(response.json()["deduplicated"] for response in responses) == 1


async def test_firing_claim_is_committed_before_telegram_is_awaited(settings, tmp_path):
    clock = FakeClock()
    notifier = BlockingNotifier()
    runtime = settings.model_copy(update={"database_path": tmp_path / "claim.db"})
    app = create_app(runtime, notifier=notifier, clock=clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            firing_task = asyncio.create_task(
                client.post(
                    "/webhook/alertmanager",
                    json=alert_payload(),
                    headers={"X-Webhook-Token": TOKEN},
                )
            )
            await notifier.alert_started.wait()
            async with aiosqlite.connect(runtime.database_path) as probe:
                probe.row_factory = aiosqlite.Row
                cursor = await probe.execute(
                    "SELECT fingerprint, kind FROM alert_delivery_claims"
                )
                claims = [(row["fingerprint"], row["kind"]) for row in await cursor.fetchall()]
            assert claims == [("fp-web-cpu", "firing")]

            duplicate = await client.post(
                "/webhook/alertmanager",
                json=alert_payload(),
                headers={"X-Webhook-Token": TOKEN},
            )
            assert duplicate.status_code == 200
            assert duplicate.json()["deduplicated"] == 1
            assert duplicate.json()["notified"] == 0

            notifier.release_alert.set()
            firing_response = await firing_task
    assert firing_response.status_code == 200
    assert firing_response.json()["notified"] == 1
    assert len(notifier.alerts) == 1
    async with aiosqlite.connect(runtime.database_path) as probe:
        cursor = await probe.execute("SELECT COUNT(*) FROM alert_delivery_claims")
        assert (await cursor.fetchone())[0] == 0


def test_failed_resolution_delivery_is_retried(webhook):
    client, notifier, _clock, _settings = webhook
    notifier.fail_resolutions = 1
    assert post(client, alert_payload()).status_code == 200
    first = post(client, alert_payload(status="resolved"))
    assert first.status_code == 502
    assert notifier.resolution_attempts == 1
    assert notifier.resolutions == []
    retry = post(client, alert_payload(status="resolved"))
    assert retry.status_code == 200
    assert retry.json()["resolved"] == 1
    assert notifier.resolution_attempts == 2
    assert len(notifier.resolutions) == 1
    third = post(client, alert_payload(status="resolved"))
    assert third.status_code == 200
    assert third.json()["resolved"] == 0
    assert notifier.resolution_attempts == 2
    assert len(notifier.resolutions) == 1


def test_mixed_payload_with_unknown_resolved_still_triages_firing(webhook):
    client, notifier, _clock, _settings = webhook
    payload = alert_payload(fingerprint="fp-mixed-firing")
    unknown_resolved = alert_payload(
        fingerprint="fp-mixed-unknown",
        status="resolved",
    )["alerts"][0]
    payload["alerts"].insert(0, unknown_resolved)
    response = post(client, payload)
    assert response.status_code == 503
    body = response.json()
    assert body["error"] == "alert_not_registered"
    assert body["status"] == "partial_delivery"
    assert body["notified"] == 1
    assert body["resolved"] == 0
    assert body["unregistered"] == 1
    assert len(notifier.alerts) == 1

    # A resolved-only payload for an unknown fingerprint remains retryable and
    # posts no card or resolution.
    resolved_only = post(
        client,
        alert_payload(fingerprint="fp-still-unknown", status="resolved"),
    )
    assert resolved_only.status_code == 503
    assert resolved_only.json()["status"] == "unregistered"
    assert resolved_only.json()["notified"] == 0
    assert notifier.resolutions == []


def test_deeply_nested_json_is_rejected_without_a_500(webhook):
    client, notifier, _clock, _settings = webhook
    nested = "[" * 30000 + "]" * 30000
    response = post(client, nested)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_json"
    assert notifier.alerts == []


def test_malformed_ipv6_urls_return_422_for_both_payload_shapes(webhook):
    client, notifier, _clock, _settings = webhook
    alertmanager = alert_payload(fingerprint="fp-malformed")
    alertmanager["alerts"][0]["generatorURL"] = "http://[::1"
    response = post(client, alertmanager)
    assert response.status_code == 422
    assert response.json()["error"] == "invalid_payload"
    assert "valid" in response.json()["detail"]

    external = alert_payload(fingerprint="fp-malformed-external")
    external["alerts"][0]["generatorURL"] = None
    external["externalURL"] = "http://[::1"
    external_response = post(client, external)
    assert external_response.status_code == 422
    assert external_response.json()["error"] == "invalid_payload"

    # A valid alert-level link must not mask a malformed payload-level link.
    masked = alert_payload(fingerprint="fp-malformed-masked")
    masked["externalURL"] = "http://[::1"
    masked_response = post(client, masked)
    assert masked_response.status_code == 422
    assert masked_response.json()["error"] == "invalid_payload"

    generic = post(
        client,
        {
            "title": "Malformed source",
            "description": "still a valid alert",
            "source_url": "http://[::1",
            "fingerprint": "fp-malformed-generic",
        },
    )
    assert generic.status_code == 422
    assert generic.json()["error"] == "invalid_payload"
    assert notifier.alerts == []

    # A rejected URL must not poison later, well-formed deliveries.
    valid = post(client, alert_payload(fingerprint="fp-valid-after-bad-url"))
    assert valid.status_code == 200
    assert valid.json()["notified"] == 1
    assert len(notifier.alerts) == 1

async def test_resolved_during_firing_delivery_is_posted_after_attach(settings, tmp_path):
    clock = FakeClock()
    notifier = BlockingNotifier()
    runtime = settings.model_copy(update={"database_path": tmp_path / "raced.db"})
    app = create_app(runtime, notifier=notifier, clock=clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            firing_task = asyncio.create_task(
                client.post(
                    "/webhook/alertmanager",
                    json=alert_payload(),
                    headers={"X-Webhook-Token": TOKEN},
                )
            )
            await notifier.alert_started.wait()
            resolved_response = await client.post(
                "/webhook/alertmanager",
                json=alert_payload(status="resolved"),
                headers={"X-Webhook-Token": TOKEN},
            )
            assert resolved_response.status_code == 200
            assert resolved_response.json()["resolved"] == 0
            notifier.release_alert.set()
            firing_response = await firing_task
    assert firing_response.status_code == 200
    assert len(notifier.alerts) == 1
    assert len(notifier.resolutions) == 1


async def test_failed_resolution_after_raced_firing_is_retried(settings, tmp_path):
    clock = FakeClock()
    notifier = BlockingNotifier()
    notifier.fail_resolutions = 1
    runtime = settings.model_copy(update={"database_path": tmp_path / "raced-failed.db"})
    app = create_app(runtime, notifier=notifier, clock=clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            firing_task = asyncio.create_task(
                client.post(
                    "/webhook/alertmanager",
                    json=alert_payload(),
                    headers={"X-Webhook-Token": TOKEN},
                )
            )
            await notifier.alert_started.wait()
            early_resolution = await client.post(
                "/webhook/alertmanager",
                json=alert_payload(status="resolved"),
                headers={"X-Webhook-Token": TOKEN},
            )
            assert early_resolution.status_code == 200
            assert early_resolution.json()["resolved"] == 0
            notifier.release_alert.set()
            firing_response = await firing_task
            assert firing_response.status_code == 502
            assert notifier.resolution_attempts == 1
            assert notifier.resolutions == []

            retry = await client.post(
                "/webhook/alertmanager",
                json=alert_payload(status="resolved"),
                headers={"X-Webhook-Token": TOKEN},
            )
    assert retry.status_code == 200
    assert retry.json()["resolved"] == 1
    assert notifier.resolution_attempts == 2
    assert len(notifier.resolutions) == 1
    assert len(notifier.alerts) == 1


def test_resolved_before_firing_is_retryable_then_delivered(webhook):
    client, notifier, _clock, _settings = webhook
    early = post(client, alert_payload(status="resolved"))
    assert early.status_code == 503
    assert early.json()["error"] == "alert_not_registered"
    assert notifier.resolutions == []
    assert post(client, alert_payload()).status_code == 200
    resolved = post(client, alert_payload(status="resolved"))
    assert resolved.status_code == 200
    assert resolved.json()["resolved"] == 1
    assert len(notifier.resolutions) == 1
