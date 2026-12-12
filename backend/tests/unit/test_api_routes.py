from __future__ import annotations

import json
import logging
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from webhook_dispatcher.config import Settings
from webhook_dispatcher.domain.delivery_service import DeliveryService
from webhook_dispatcher.domain.event_service import EventService
from webhook_dispatcher.domain.models import DeliveryAttempt, EventStatus, WebhookEvent
from webhook_dispatcher.domain.security import sign_payload
from webhook_dispatcher.handlers import api_app, worker_handler
from webhook_dispatcher.handlers.api_app import create_app
from webhook_dispatcher.handlers.worker_handler import process_sqs_event


class InMemoryEventRepository:
    def __init__(self) -> None:
        self.events: dict[str, WebhookEvent] = {}
        self.idempotency_index: dict[str, str] = {}
        self.order: list[str] = []

    def create_event(
        self, event: WebhookEvent, idempotency_key_hash: str | None
    ) -> tuple[WebhookEvent, bool]:
        if idempotency_key_hash is not None and idempotency_key_hash in self.idempotency_index:
            existing_id = self.idempotency_index[idempotency_key_hash]
            return self.events[existing_id], False

        self.events[event.event_id] = event
        self.order.append(event.event_id)
        if idempotency_key_hash is not None:
            self.idempotency_index[idempotency_key_hash] = event.event_id
        return event, True

    def get_event(self, event_id: str) -> WebhookEvent | None:
        return self.events.get(event_id)

    def list_recent_events(self, limit: int) -> list[WebhookEvent]:
        recent_ids = list(reversed(self.order))[:limit]
        return [self.events[eid] for eid in recent_ids]

    def record_attempt(
        self,
        event_id: str,
        attempt: DeliveryAttempt,
        new_status: EventStatus,
        *,
        delivered_at: str | None = None,
        failed_at: str | None = None,
    ) -> WebhookEvent:
        event = self.events[event_id]
        updated = event.model_copy(
            update={
                "status": new_status,
                "attempt_count": event.attempt_count + 1,
                "attempts": [*event.attempts, attempt],
                "updated_at": attempt.timestamp,
                "delivered_at": delivered_at or event.delivered_at,
                "failed_at": failed_at or event.failed_at,
            }
        )
        self.events[event_id] = updated
        return updated

    def mark_replayed(self, event_id: str, target_url: str, replayed_at: str) -> WebhookEvent:
        event = self.events[event_id]
        updated = event.model_copy(
            update={
                "target_url": target_url,
                "status": EventStatus.PENDING,
                "replay_count": event.replay_count + 1,
                "replayed_at": replayed_at,
                "updated_at": replayed_at,
                "failed_at": None,
            }
        )
        self.events[event_id] = updated
        return updated


class FakeQueuePublisher:
    def __init__(self) -> None:
        self.published: list[str] = []

    def publish_event(self, event_id: str) -> None:
        self.published.append(event_id)


class StubDeliveryService(DeliveryService):
    def __init__(self, outcomes: dict[str, bool | Exception]) -> None:
        self._outcomes = outcomes
        self.calls: list[tuple[str, int]] = []

    def deliver(self, event_id: str, receive_count: int) -> bool:
        self.calls.append((event_id, receive_count))
        outcome = self._outcomes[event_id]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _public_resolver(host: str) -> list[str]:
    if host == "internal.local":
        return ["10.0.0.12"]
    return ["93.184.216.34"]


def _make_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "app_env": "aws",
        "self_api_origin": "https://api.example.aws",
        "cors_allow_origins": ("https://ui.example.aws",),
        "webhook_signing_secret": "whsec_test_secret",
        "mock_timeout_sleep_seconds": 0.05,
        "max_payload_bytes": 1024,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _build_client(
    *, settings: Settings | None = None
) -> tuple[TestClient, InMemoryEventRepository, FakeQueuePublisher, Settings]:
    effective_settings = settings or _make_settings()
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, effective_settings, url_resolver=_public_resolver)
    app = create_app(service, effective_settings)
    return TestClient(app), repo, publisher, effective_settings


def _seed_event(
    repo: InMemoryEventRepository,
    *,
    event_id: str,
    status: EventStatus,
    target_url: str = "https://example.com/webhook",
) -> WebhookEvent:
    event = WebhookEvent(
        event_id=event_id,
        event_type="order.paid",
        target_url=target_url,
        payload={"order_id": "ord_1", "amount": 49.5},
        status=status,
        attempt_count=3 if status == EventStatus.FAILED else 1,
        max_attempts=3,
        replay_count=0,
        attempts=[],
        created_at="2026-12-10T10:00:00+00:00",
        updated_at="2026-12-10T10:01:00+00:00",
        delivered_at="2026-12-10T10:01:00+00:00" if status == EventStatus.DELIVERED else None,
        failed_at="2026-12-10T10:01:00+00:00" if status == EventStatus.FAILED else None,
        expires_at=1797674400,
    )
    repo.events[event_id] = event
    repo.order.append(event_id)
    return event


def test_health_endpoint_returns_env_and_origin() -> None:
    client, _, _, settings = _build_client()

    response = client.get("/health", headers={"Origin": "https://ui.example.aws"})

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "env": settings.app_env,
        "self_api_origin": settings.self_api_origin,
        "demo_signing_secret": settings.webhook_signing_secret,
    }
    assert response.headers.get("access-control-allow-origin") == "https://ui.example.aws"


def test_post_events_returns_202_and_duplicate_idempotency_key_returns_200() -> None:
    client, repo, publisher, _ = _build_client()
    body = {
        "event_type": "order.paid",
        "target_url": "https://example.com/webhooks",
        "payload": {"order_id": "123", "amount": 99.9},
    }

    first = client.post("/events", json=body, headers={"Idempotency-Key": "idem-key-1"})
    second = client.post("/events", json=body, headers={"Idempotency-Key": "idem-key-1"})

    assert first.status_code == 202
    assert second.status_code == 200
    first_data = first.json()
    second_data = second.json()
    assert first_data["event_id"].startswith("evt_")
    assert first_data["status"] == "PENDING"
    assert second_data["event_id"] == first_data["event_id"]
    assert publisher.published == [first_data["event_id"]]
    assert len(repo.events) == 1


def test_post_events_rejects_ssrf_with_400_and_oversized_payload_with_413() -> None:
    client, repo, publisher, _ = _build_client(settings=_make_settings(max_payload_bytes=128))

    ssrf_scheme = client.post(
        "/events",
        json={
            "event_type": "order.paid",
            "target_url": "http://example.com/hook",
            "payload": {"ok": True},
        },
    )
    ssrf_private = client.post(
        "/events",
        json={
            "event_type": "order.paid",
            "target_url": "https://internal.local/hook",
            "payload": {"ok": True},
        },
    )
    oversized = client.post(
        "/events",
        json={
            "event_type": "order.paid",
            "target_url": "https://example.com/hook",
            "payload": {"blob": "x" * 256},
        },
    )
    invalid_body = client.post(
        "/events",
        json={
            "event_type": "   ",
            "target_url": "https://example.com/hook",
            "payload": {"ok": True},
        },
    )

    assert ssrf_scheme.status_code == 400
    assert ssrf_private.status_code == 400
    assert oversized.status_code == 413
    assert invalid_body.status_code == 422
    assert repo.events == {}
    assert publisher.published == []


def test_get_events_and_get_event_by_id_and_404() -> None:
    client, _, _, _ = _build_client()

    first = client.post(
        "/events",
        json={
            "event_type": "order.created",
            "target_url": "https://example.com/hook",
            "payload": {"seq": 1},
        },
    )
    second = client.post(
        "/events",
        json={
            "event_type": "order.paid",
            "target_url": "https://example.com/hook",
            "payload": {"seq": 2},
        },
    )
    assert first.status_code == 202
    assert second.status_code == 202
    first_id = first.json()["event_id"]
    second_id = second.json()["event_id"]

    list_resp = client.get("/events")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert [e["event_id"] for e in list_data["events"]] == [second_id, first_id]
    assert list_data["summary"] == {
        "total": 2,
        "delivered": 0,
        "retrying": 0,
        "failed": 0,
        "pending": 2,
        "window_size": 50,
    }

    limited_resp = client.get("/events?limit=1")
    assert limited_resp.status_code == 200
    assert [e["event_id"] for e in limited_resp.json()["events"]] == [second_id]
    assert limited_resp.json()["summary"]["window_size"] == 1

    detail_resp = client.get(f"/events/{first_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["event_id"] == first_id

    missing_resp = client.get("/events/evt_does_not_exist")
    assert missing_resp.status_code == 404


def test_replay_returns_202_for_failed_and_409_for_delivered_and_400_for_ssrf_override() -> None:
    client, repo, publisher, _ = _build_client()
    failed = _seed_event(repo, event_id="evt_failed_1", status=EventStatus.FAILED)
    delivered = _seed_event(repo, event_id="evt_delivered_1", status=EventStatus.DELIVERED)

    bad_override = client.post(
        f"/events/{failed.event_id}/replay",
        json={"target_url": "https://internal.local/admin"},
    )
    assert bad_override.status_code == 400
    assert repo.events[failed.event_id].status == EventStatus.FAILED
    assert publisher.published == []

    conflict = client.post(f"/events/{delivered.event_id}/replay")
    assert conflict.status_code == 409

    missing = client.post("/events/evt_missing/replay")
    assert missing.status_code == 404

    ok_override = client.post(
        f"/events/{failed.event_id}/replay",
        json={"target_url": "https://example.com/recovered"},
    )
    assert ok_override.status_code == 202
    replayed = ok_override.json()
    assert replayed["status"] == "PENDING"
    assert replayed["replay_count"] == 1
    assert replayed["target_url"] == "https://example.com/recovered"
    assert publisher.published == [failed.event_id]


def test_mock_ok_validates_hmac_and_mock_fail_returns_500_and_mock_timeout_delays() -> None:
    client, _, _, settings = _build_client()
    raw_body = json.dumps({"hello": "world"}, separators=(",", ":")).encode("utf-8")
    ts = 1700000000
    valid_sig = sign_payload(settings.webhook_signing_secret, ts, raw_body)

    valid_resp = client.post(
        "/mock/ok",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Id": "evt_123",
            "X-Webhook-Timestamp": str(ts),
            "X-Webhook-Signature": valid_sig,
        },
    )
    assert valid_resp.status_code == 200
    assert valid_resp.json() == {
        "received": True,
        "signature_valid": True,
        "webhook_id": "evt_123",
    }

    bad_sig_resp = client.post(
        "/mock/ok",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Id": "evt_123",
            "X-Webhook-Timestamp": str(ts),
            "X-Webhook-Signature": "sha256=deadbeef",
        },
    )
    assert bad_sig_resp.status_code == 200
    assert bad_sig_resp.json() == {
        "received": True,
        "signature_valid": False,
        "webhook_id": "evt_123",
    }

    bad_ts_resp = client.post(
        "/mock/ok",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Id": "evt_123",
            "X-Webhook-Timestamp": "not-an-int",
            "X-Webhook-Signature": valid_sig,
        },
    )
    assert bad_ts_resp.status_code == 200
    assert bad_ts_resp.json()["signature_valid"] is False

    fail_resp = client.post("/mock/fail", json={"test": True})
    assert fail_resp.status_code == 500
    assert fail_resp.json() == {"error": "Simulated downstream outage"}

    started = time.monotonic()
    timeout_resp = client.post("/mock/timeout", json={"test": True})
    elapsed = time.monotonic() - started
    assert timeout_resp.status_code == 200
    assert timeout_resp.json() == {"received": True, "delayed_seconds": 0.05}
    assert elapsed >= 0.04


def test_worker_handler_returns_batch_item_failures_on_failed_delivery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR)

    success_service = StubDeliveryService({"evt_ok": True})
    ok_result = process_sqs_event(
        {
            "Records": [
                {
                    "messageId": "msg-1",
                    "body": json.dumps({"event_id": "evt_ok"}),
                    "attributes": {"ApproximateReceiveCount": "1"},
                }
            ]
        },
        success_service,
    )
    assert ok_result == {"batchItemFailures": []}
    assert success_service.calls == [("evt_ok", 1)]

    mixed_service = StubDeliveryService(
        {
            "evt_ok": True,
            "evt_fail": False,
            "evt_boom": RuntimeError("unexpected db outage"),
        }
    )
    mixed_result = process_sqs_event(
        {
            "Records": [
                {
                    "messageId": "msg-1",
                    "body": json.dumps({"event_id": "evt_ok"}),
                    "attributes": {"ApproximateReceiveCount": "1"},
                },
                {
                    "messageId": "msg-2",
                    "body": json.dumps({"event_id": "evt_fail"}),
                    "attributes": {"ApproximateReceiveCount": "2"},
                },
                {
                    "messageId": "msg-3",
                    "body": json.dumps({"event_id": "evt_boom"}),
                    "attributes": {"ApproximateReceiveCount": "3"},
                },
                {
                    "messageId": "msg-poison",
                    "body": "{not valid json",
                    "attributes": {"ApproximateReceiveCount": "1"},
                },
                {
                    "messageId": "msg-missing-id",
                    "body": json.dumps({"wrong_field": "x"}),
                    "attributes": {"ApproximateReceiveCount": "1"},
                },
            ]
        },
        mixed_service,
    )
    assert mixed_result == {
        "batchItemFailures": [
            {"itemIdentifier": "msg-2"},
            {"itemIdentifier": "msg-3"},
        ]
    }
    assert mixed_service.calls == [
        ("evt_ok", 1),
        ("evt_fail", 2),
        ("evt_boom", 3),
    ]
    assert "msg-poison" in caplog.text
    assert "msg-missing-id" in caplog.text


def test_replay_without_body_requeues_with_existing_target_url() -> None:
    client, repo, publisher, _ = _build_client()
    failed = _seed_event(
        repo,
        event_id="evt_failed_no_body",
        status=EventStatus.FAILED,
        target_url="https://example.com/original",
    )

    resp = client.post(f"/events/{failed.event_id}/replay")

    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "PENDING"
    assert data["target_url"] == "https://example.com/original"
    assert data["replay_count"] == 1
    assert publisher.published == [failed.event_id]


def test_lambda_handlers_cache_production_instances(monkeypatch: pytest.MonkeyPatch) -> None:
    client_app, _, _, _ = _build_client()
    build_app_calls = 0

    def fake_build_app() -> Any:
        nonlocal build_app_calls
        build_app_calls += 1
        return client_app.app

    monkeypatch.setattr(api_app, "_mangum_handler", None)
    monkeypatch.setattr(api_app, "build_production_app", fake_build_app)

    http_event = {
        "version": "2.0",
        "routeKey": "GET /health",
        "rawPath": "/health",
        "rawQueryString": "",
        "headers": {"host": "api.example.aws"},
        "requestContext": {
            "http": {
                "method": "GET",
                "path": "/health",
                "sourceIp": "127.0.0.1",
            }
        },
        "isBase64Encoded": False,
    }
    first_api_resp = api_app.lambda_handler(http_event, None)
    second_api_resp = api_app.lambda_handler(http_event, None)
    assert first_api_resp["statusCode"] == 200
    assert second_api_resp["statusCode"] == 200
    assert build_app_calls == 1

    stub_service = StubDeliveryService({"evt_1": True})
    build_worker_calls = 0

    def fake_build_worker() -> DeliveryService:
        nonlocal build_worker_calls
        build_worker_calls += 1
        return stub_service

    monkeypatch.setattr(worker_handler, "_delivery_service", None)
    monkeypatch.setattr(worker_handler, "build_production_delivery_service", fake_build_worker)

    sqs_event = {
        "Records": [
            {
                "messageId": "msg-1",
                "body": json.dumps({"event_id": "evt_1"}),
                "attributes": {"ApproximateReceiveCount": "1"},
            }
        ]
    }
    assert worker_handler.lambda_handler(sqs_event, None) == {"batchItemFailures": []}
    assert worker_handler.lambda_handler(sqs_event, None) == {"batchItemFailures": []}
    assert build_worker_calls == 1
    assert len(stub_service.calls) == 2
