import json
import logging

import pytest

from webhook_dispatcher.config import Settings
from webhook_dispatcher.domain.delivery_service import DeliveryService
from webhook_dispatcher.domain.models import DeliveryAttempt, EventStatus, WebhookEvent
from webhook_dispatcher.domain.ports import HttpSendResult
from webhook_dispatcher.domain.security import verify_signature


class InMemoryEventRepository:
    def __init__(self, initial: list[WebhookEvent] | None = None) -> None:
        self.events: dict[str, WebhookEvent] = {e.event_id: e for e in (initial or [])}

    def create_event(
        self, event: WebhookEvent, idempotency_key_hash: str | None
    ) -> tuple[WebhookEvent, bool]:
        self.events[event.event_id] = event
        return event, True

    def get_event(self, event_id: str) -> WebhookEvent | None:
        return self.events.get(event_id)

    def list_recent_events(self, limit: int) -> list[WebhookEvent]:
        return list(self.events.values())[:limit]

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
            }
        )
        self.events[event_id] = updated
        return updated


class FakeWebhookSender:
    def __init__(self, result: HttpSendResult) -> None:
        self.result = result
        self.calls: list[tuple[str, bytes, dict[str, str], float]] = []

    def send(
        self,
        url: str,
        raw_body: bytes,
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> HttpSendResult:
        self.calls.append((url, raw_body, headers, timeout_seconds))
        return self.result


def _make_settings() -> Settings:
    return Settings(
        app_env="aws",
        webhook_signing_secret="whsec_unit_test_secret",
        self_api_origin="https://api.example.aws",
    )


def _make_event(
    *,
    event_id: str = "evt_0000000000000001",
    status: EventStatus = EventStatus.PENDING,
    target_url: str = "https://webhook.site/abc",
) -> WebhookEvent:
    return WebhookEvent(
        event_id=event_id,
        event_type="payment.approved",
        target_url=target_url,
        payload={"order_id": "123", "note": "café"},
        status=status,
        max_attempts=3,
        created_at="2026-12-11T00:00:00+00:00",
        updated_at="2026-12-11T00:00:00+00:00",
        expires_at=1800000000,
    )


def _public_resolver(_host: str) -> list[str]:
    return ["93.184.216.34"]


def test_deliver_200_marks_delivered_with_hmac_headers_and_returns_true(
    caplog: pytest.LogCaptureFixture,
) -> None:
    event = _make_event()
    repo = InMemoryEventRepository([event])
    sender = FakeWebhookSender(
        HttpSendResult(http_status=200, latency_ms=37, response_snippet='{"ok":true}', error=None)
    )
    settings = _make_settings()
    service = DeliveryService(repo, sender, settings, url_resolver=_public_resolver)

    with caplog.at_level(logging.INFO):
        should_delete = service.deliver(event.event_id, receive_count=1)

    assert should_delete is True
    assert len(sender.calls) == 1
    sent_url, raw_body, headers, timeout_seconds = sender.calls[0]
    assert sent_url == "https://webhook.site/abc"
    assert timeout_seconds == 5.0
    assert raw_body == json.dumps(event.payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    assert headers["Content-Type"] == "application/json"
    assert headers["X-Webhook-Id"] == event.event_id
    assert headers["X-Webhook-Event"] == "payment.approved"
    assert headers["X-Webhook-Attempt"] == "1"
    timestamp = int(headers["X-Webhook-Timestamp"])
    signature = headers["X-Webhook-Signature"]
    assert verify_signature(settings.webhook_signing_secret, timestamp, raw_body, signature)

    stored = repo.get_event(event.event_id)
    assert stored is not None
    assert stored.status == EventStatus.DELIVERED
    assert stored.delivered_at is not None
    assert stored.attempt_count == 1
    assert len(stored.attempts) == 1
    attempt = stored.attempts[0]
    assert attempt.http_status == 200
    assert attempt.latency_ms == 37
    assert attempt.signature_preview == f"{signature[:24]}..."
    assert attempt.signature_preview.endswith("...")
    assert any(event.event_id in rec.message for rec in caplog.records)


def test_deliver_skips_if_already_delivered_or_missing() -> None:
    delivered_event = _make_event(
        event_id="evt_delivered_000001",
        status=EventStatus.DELIVERED,
    )
    repo = InMemoryEventRepository([delivered_event])
    sender = FakeWebhookSender(
        HttpSendResult(http_status=200, latency_ms=10, response_snippet="ok", error=None)
    )
    service = DeliveryService(repo, sender, _make_settings(), url_resolver=_public_resolver)

    assert service.deliver("evt_missing_00000001", receive_count=1) is True
    assert service.deliver("evt_delivered_000001", receive_count=1) is True
    assert sender.calls == []


def test_deliver_500_before_max_attempts_marks_retrying_and_returns_false() -> None:
    event = _make_event()
    repo = InMemoryEventRepository([event])
    sender = FakeWebhookSender(
        HttpSendResult(
            http_status=500,
            latency_ms=88,
            response_snippet="Internal Server Error",
            error="HTTP 500",
        )
    )
    service = DeliveryService(repo, sender, _make_settings(), url_resolver=_public_resolver)

    should_delete = service.deliver(event.event_id, receive_count=1)

    assert should_delete is False
    stored = repo.get_event(event.event_id)
    assert stored is not None
    assert stored.status == EventStatus.RETRYING
    assert stored.failed_at is None
    assert stored.attempt_count == 1
    assert stored.attempts[0].http_status == 500


def test_deliver_404_and_timeout_on_final_attempt_mark_failed_and_return_false() -> None:
    event_404 = _make_event(event_id="evt_404_000000000001")
    event_timeout = _make_event(event_id="evt_timeout_00000001")
    repo = InMemoryEventRepository([event_404, event_timeout])

    sender_404 = FakeWebhookSender(
        HttpSendResult(
            http_status=404,
            latency_ms=19,
            response_snippet="Not Found",
            error="HTTP 404",
        )
    )
    service_404 = DeliveryService(repo, sender_404, _make_settings(), url_resolver=_public_resolver)
    assert service_404.deliver(event_404.event_id, receive_count=3) is False

    stored_404 = repo.get_event(event_404.event_id)
    assert stored_404 is not None
    assert stored_404.status == EventStatus.FAILED
    assert stored_404.failed_at is not None
    assert stored_404.attempts[0].http_status == 404

    sender_timeout = FakeWebhookSender(
        HttpSendResult(
            http_status=None,
            latency_ms=5002,
            response_snippet=None,
            error="Request timed out after 5.0s",
        )
    )
    service_timeout = DeliveryService(
        repo, sender_timeout, _make_settings(), url_resolver=_public_resolver
    )
    assert service_timeout.deliver(event_timeout.event_id, receive_count=3) is False

    stored_timeout = repo.get_event(event_timeout.event_id)
    assert stored_timeout is not None
    assert stored_timeout.status == EventStatus.FAILED
    assert stored_timeout.failed_at is not None
    assert stored_timeout.attempts[0].http_status is None
    assert stored_timeout.attempts[0].error == "Request timed out after 5.0s"


def test_deliver_truncates_response_snippet_to_500_chars() -> None:
    event = _make_event()
    repo = InMemoryEventRepository([event])
    sender = FakeWebhookSender(
        HttpSendResult(
            http_status=200,
            latency_ms=15,
            response_snippet="A" * 2000,
            error=None,
        )
    )
    service = DeliveryService(repo, sender, _make_settings(), url_resolver=_public_resolver)

    assert service.deliver(event.event_id, receive_count=1) is True
    stored = repo.get_event(event.event_id)
    assert stored is not None
    assert stored.attempts[0].response_snippet is not None
    assert len(stored.attempts[0].response_snippet) == 500


def test_deliver_blocks_ssrf_before_http_call() -> None:
    event_retry = _make_event(event_id="evt_ssrf_retry_00001")
    event_final = _make_event(event_id="evt_ssrf_final_00001")
    repo = InMemoryEventRepository([event_retry, event_final])
    sender = FakeWebhookSender(
        HttpSendResult(http_status=200, latency_ms=10, response_snippet="ok", error=None)
    )
    service = DeliveryService(
        repo,
        sender,
        _make_settings(),
        url_resolver=lambda _host: ["169.254.169.254"],
    )

    assert service.deliver(event_retry.event_id, receive_count=1) is False
    assert service.deliver(event_final.event_id, receive_count=3) is False
    assert sender.calls == []

    stored_retry = repo.get_event(event_retry.event_id)
    assert stored_retry is not None
    assert stored_retry.status == EventStatus.RETRYING
    assert stored_retry.failed_at is None
    assert len(stored_retry.attempts) == 1
    assert stored_retry.attempts[0].http_status is None
    assert stored_retry.attempts[0].error is not None
    assert "169.254.169.254" in stored_retry.attempts[0].error

    stored_final = repo.get_event(event_final.event_id)
    assert stored_final is not None
    assert stored_final.status == EventStatus.FAILED
    assert stored_final.failed_at is not None
    assert len(stored_final.attempts) == 1
    assert stored_final.attempts[0].http_status is None
