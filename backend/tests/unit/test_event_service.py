import hashlib
import logging
from datetime import UTC, datetime

import pytest

from webhook_dispatcher.config import Settings
from webhook_dispatcher.domain.event_service import (
    EventNotFoundError,
    EventNotReplayableError,
    EventService,
)
from webhook_dispatcher.domain.models import DeliveryAttempt, EventStatus, WebhookEvent
from webhook_dispatcher.domain.security import PayloadTooLargeError, SSRFValidationError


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


def _make_settings() -> Settings:
    return Settings(
        app_env="aws",
        self_api_origin="https://api.example.aws",
    )


def _public_resolver(_host: str) -> list[str]:
    return ["93.184.216.34"]


def test_ingest_creates_pending_event_and_publishes_to_sqs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)

    before_ts = int(datetime.now(UTC).timestamp())
    with caplog.at_level(logging.INFO):
        event, created = service.ingest(
            event_type="  payment.approved  ",
            target_url="  https://webhook.site/abc  ",
            payload={"order_id": "ord_1", "amount": 49.9},
        )
    after_ts = int(datetime.now(UTC).timestamp())

    assert created is True
    assert event.event_id.startswith("evt_")
    assert len(event.event_id) == len("evt_") + 16
    assert event.event_type == "payment.approved"
    assert event.target_url == "https://webhook.site/abc"
    assert event.status == EventStatus.PENDING
    assert event.attempt_count == 0
    assert event.max_attempts == 3
    assert event.replay_count == 0
    assert event.attempts == []
    assert before_ts + 7 * 86400 <= event.expires_at <= after_ts + 7 * 86400
    assert publisher.published == [event.event_id]
    assert any(event.event_id in rec.message for rec in caplog.records)


def test_ingest_duplicate_idempotency_key_does_not_republish() -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)

    first, created_first = service.ingest(
        event_type="invoice.paid",
        target_url="https://webhook.site/abc",
        payload={"invoice": "inv_1"},
        idempotency_key="  idem-key-123  ",
    )
    second, created_second = service.ingest(
        event_type="invoice.paid",
        target_url="https://webhook.site/abc",
        payload={"invoice": "inv_1"},
        idempotency_key="idem-key-123",
    )

    expected_hash = hashlib.sha256(b"idem-key-123").hexdigest()
    assert expected_hash in repo.idempotency_index
    assert created_first is True
    assert created_second is False
    assert second.event_id == first.event_id
    assert len(publisher.published) == 1
    assert publisher.published == [first.event_id]


def test_ingest_validates_ssrf_and_payload_size_before_persisting() -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(
        repo,
        publisher,
        _make_settings(),
        url_resolver=lambda _host: ["10.0.0.1"],
    )

    with pytest.raises(SSRFValidationError):
        service.ingest(
            event_type="payment.approved",
            target_url="https://internal.example.com/hook",
            payload={"ok": True},
        )
    assert repo.events == {}
    assert publisher.published == []

    public_service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)
    with pytest.raises(PayloadTooLargeError):
        public_service.ingest(
            event_type="payment.approved",
            target_url="https://webhook.site/abc",
            payload={"blob": "x" * 33000},
        )
    assert repo.events == {}
    assert publisher.published == []


def test_list_events_computes_summary_counts() -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)

    statuses = [
        EventStatus.DELIVERED,
        EventStatus.DELIVERED,
        EventStatus.RETRYING,
        EventStatus.FAILED,
        EventStatus.PENDING,
    ]
    for idx, status in enumerate(statuses):
        event = WebhookEvent(
            event_id=f"evt_{idx:016d}",
            event_type="order.created",
            target_url="https://webhook.site/abc",
            payload={"idx": idx},
            status=status,
            created_at="2026-12-11T00:00:00+00:00",
            updated_at="2026-12-11T00:00:00+00:00",
            expires_at=1800000000,
        )
        repo.create_event(event, None)

    events, summary = service.list_events()
    assert len(events) == 5
    assert summary.total == 5
    assert summary.delivered == 2
    assert summary.retrying == 1
    assert summary.failed == 1
    assert summary.pending == 1
    assert summary.window_size == 50


def test_get_event_raises_not_found_for_missing_id() -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)

    with pytest.raises(EventNotFoundError):
        service.get_event("evt_does_not_exist")


def test_replay_rejects_non_failed_event_and_invalid_override_url() -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()

    def selective_resolver(host: str) -> list[str]:
        if host == "private.internal":
            return ["169.254.169.254"]
        return ["93.184.216.34"]

    service = EventService(repo, publisher, _make_settings(), url_resolver=selective_resolver)

    for status in (EventStatus.PENDING, EventStatus.RETRYING, EventStatus.DELIVERED):
        eid = f"evt_{status.value.lower():016}"[:20]
        repo.create_event(
            WebhookEvent(
                event_id=eid,
                event_type="order.created",
                target_url="https://webhook.site/abc",
                payload={"ok": True},
                status=status,
                created_at="2026-12-11T00:00:00+00:00",
                updated_at="2026-12-11T00:00:00+00:00",
                expires_at=1800000000,
            ),
            None,
        )
        with pytest.raises(EventNotReplayableError):
            service.replay_event(eid)

    failed_event = WebhookEvent(
        event_id="evt_failed_00000001",
        event_type="order.created",
        target_url="https://webhook.site/original",
        payload={"ok": True},
        status=EventStatus.FAILED,
        attempt_count=3,
        failed_at="2026-12-11T00:01:00+00:00",
        created_at="2026-12-11T00:00:00+00:00",
        updated_at="2026-12-11T00:01:00+00:00",
        expires_at=1800000000,
    )
    repo.create_event(failed_event, None)

    with pytest.raises(SSRFValidationError):
        service.replay_event("evt_failed_00000001", target_url_override="https://private.internal")

    stored = repo.get_event("evt_failed_00000001")
    assert stored is not None
    assert stored.status == EventStatus.FAILED
    assert stored.target_url == "https://webhook.site/original"
    assert stored.replay_count == 0
    assert publisher.published == []


def test_replay_requeues_failed_event_with_optional_target_url_override(
    caplog: pytest.LogCaptureFixture,
) -> None:
    repo = InMemoryEventRepository()
    publisher = FakeQueuePublisher()
    service = EventService(repo, publisher, _make_settings(), url_resolver=_public_resolver)

    failed_event = WebhookEvent(
        event_id="evt_failed_00000002",
        event_type="payment.failed",
        target_url="https://webhook.site/old",
        payload={"order_id": "123"},
        status=EventStatus.FAILED,
        attempt_count=3,
        failed_at="2026-12-11T00:01:00+00:00",
        created_at="2026-12-11T00:00:00+00:00",
        updated_at="2026-12-11T00:01:00+00:00",
        expires_at=1800000000,
    )
    repo.create_event(failed_event, None)

    with caplog.at_level(logging.INFO):
        replayed = service.replay_event(
            "evt_failed_00000002",
            target_url_override="  https://webhook.site/new  ",
        )

    assert replayed.status == EventStatus.PENDING
    assert replayed.target_url == "https://webhook.site/new"
    assert replayed.replay_count == 1
    assert replayed.replayed_at is not None
    assert publisher.published == ["evt_failed_00000002"]
    assert any("evt_failed_00000002" in rec.message for rec in caplog.records)
