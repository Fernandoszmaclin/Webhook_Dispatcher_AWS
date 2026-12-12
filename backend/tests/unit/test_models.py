import pytest
from pydantic import ValidationError

from webhook_dispatcher.config import load_settings
from webhook_dispatcher.domain.models import (
    CreateEventRequest,
    DeliveryAttempt,
    EventStatus,
    EventSummary,
    ReplayEventRequest,
    WebhookEvent,
)


def test_load_settings_defaults_for_local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    settings = load_settings()
    assert settings.app_env == "local"
    assert settings.aws_region == "us-east-1"
    assert settings.aws_endpoint_url == "http://localhost:4566"
    assert settings.dynamodb_table_name == "webhook-dispatcher-events"
    assert settings.sqs_queue_url == "http://localhost:4566/000000000000/webhook-events"
    assert settings.webhook_signing_secret == "whsec_demo_aws_portfolio_secret"
    assert settings.self_api_origin == "http://127.0.0.1:8000"
    assert settings.cors_allow_origins == (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    assert settings.max_attempts == 3
    assert settings.http_timeout_seconds == 5.0
    assert settings.mock_timeout_sleep_seconds == 7.0
    assert settings.event_ttl_days == 7
    assert settings.max_payload_bytes == 32768
    assert settings.max_response_snippet_chars == 500
    assert settings.list_limit == 50


def test_load_settings_aws_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "aws")
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    monkeypatch.setenv("DYNAMODB_TABLE_NAME", "prod-events")
    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-west-2.amazonaws.com/123/queue")
    monkeypatch.setenv("WEBHOOK_SIGNING_SECRET", "whsec_prod_secret")
    monkeypatch.setenv("SELF_API_ORIGIN", "https://api.example.com")
    monkeypatch.setenv("MAX_ATTEMPTS", "5")
    monkeypatch.setenv("HTTP_TIMEOUT_SECONDS", "3.5")
    monkeypatch.setenv("MOCK_TIMEOUT_SLEEP_SECONDS", "8.0")
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "https://app.example.com, https://admin.example.com")

    settings = load_settings()
    assert settings.app_env == "aws"
    assert settings.aws_region == "us-west-2"
    assert settings.aws_endpoint_url is None
    assert settings.dynamodb_table_name == "prod-events"
    assert settings.sqs_queue_url == "https://sqs.us-west-2.amazonaws.com/123/queue"
    assert settings.webhook_signing_secret == "whsec_prod_secret"
    assert settings.self_api_origin == "https://api.example.com"
    assert settings.max_attempts == 5
    assert settings.http_timeout_seconds == 3.5
    assert settings.mock_timeout_sleep_seconds == 8.0
    assert settings.cors_allow_origins == (
        "https://app.example.com",
        "https://admin.example.com",
    )


def test_webhook_event_defaults() -> None:
    event = WebhookEvent(
        event_id="evt_123",
        event_type="payment.approved",
        target_url="https://webhook.site/abc",
        payload={"order_id": "123", "amount": 99.90},
        created_at="2026-12-11T00:00:00+00:00",
        updated_at="2026-12-11T00:00:00+00:00",
        expires_at=1800000000,
    )
    assert event.status == EventStatus.PENDING
    assert event.attempt_count == 0
    assert event.max_attempts == 3
    assert event.replay_count == 0
    assert event.attempts == []
    assert event.delivered_at is None
    assert event.failed_at is None
    assert event.replayed_at is None


def test_event_status_values() -> None:
    assert EventStatus.PENDING == "PENDING"
    assert EventStatus.RETRYING == "RETRYING"
    assert EventStatus.DELIVERED == "DELIVERED"
    assert EventStatus.FAILED == "FAILED"


def test_delivery_attempt_and_event_summary() -> None:
    attempt = DeliveryAttempt(
        attempt=1,
        timestamp="2026-12-11T00:00:01+00:00",
        target_url="https://webhook.site/abc",
        http_status=200,
        latency_ms=42,
        error=None,
        response_snippet='{"ok":true}',
        signature_preview="sha256=abcd1234...",
    )
    assert attempt.http_status == 200
    assert attempt.latency_ms == 42

    summary = EventSummary(
        total=10,
        delivered=6,
        retrying=1,
        failed=2,
        pending=1,
        window_size=50,
    )
    assert summary.total == 10
    assert summary.window_size == 50


def test_create_event_request_trims_and_rejects_blank_fields() -> None:
    req = CreateEventRequest(
        event_type="  payment.approved  ",
        target_url="  https://webhook.site/abc  ",
        payload={"order_id": "123"},
    )
    assert req.event_type == "payment.approved"
    assert req.target_url == "https://webhook.site/abc"

    with pytest.raises(ValidationError):
        CreateEventRequest(
            event_type="   ",
            target_url="https://webhook.site/abc",
            payload={},
        )

    with pytest.raises(ValidationError):
        CreateEventRequest(
            event_type="payment.approved",
            target_url="",
            payload={},
        )


def test_replay_event_request_validation() -> None:
    empty_req = ReplayEventRequest()
    assert empty_req.target_url is None

    trimmed_req = ReplayEventRequest(target_url="  https://webhook.site/new  ")
    assert trimmed_req.target_url == "https://webhook.site/new"

    with pytest.raises(ValidationError):
        ReplayEventRequest(target_url="   ")
