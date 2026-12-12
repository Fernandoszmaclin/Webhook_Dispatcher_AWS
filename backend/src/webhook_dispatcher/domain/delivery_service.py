"""Serviço de entrega do worker com assinatura HMAC, checagem SSRF e estado de retry/DLQ."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime

from webhook_dispatcher.config import Settings
from webhook_dispatcher.domain.models import DeliveryAttempt, EventStatus, WebhookEvent
from webhook_dispatcher.domain.ports import EventRepository, HttpSendResult, WebhookSender
from webhook_dispatcher.domain.security import (
    SSRFValidationError,
    sign_payload,
    validate_target_url,
)

logger = logging.getLogger(__name__)


class DeliveryService:
    """Executa entregas de saída de webhooks e atualiza o estado de retentativa/falha do evento."""

    def __init__(
        self,
        repo: EventRepository,
        sender: WebhookSender,
        settings: Settings,
        *,
        url_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._repo = repo
        self._sender = sender
        self._settings = settings
        self._url_resolver = url_resolver

    def deliver(self, event_id: str, receive_count: int) -> bool:
        """Entrega um evento e retorna ``True`` para ack no SQS ou ``False`` para retry/DLQ."""
        event = self._repo.get_event(event_id)
        if event is None or event.status == EventStatus.DELIVERED:
            logger.info(
                json.dumps(
                    {
                        "action": "delivery_skipped",
                        "event_id": event_id,
                        "reason": "missing" if event is None else "already_delivered",
                        "receive_count": receive_count,
                    }
                )
            )
            return True

        raw_body = json.dumps(event.payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        timestamp = int(time.time())
        signature = sign_payload(self._settings.webhook_signing_secret, timestamp, raw_body)
        signature_preview = f"{signature[:24]}..."
        attempt_number = max(receive_count, event.attempt_count + 1)

        try:
            target_url = validate_target_url(
                event.target_url,
                app_env=self._settings.app_env,
                self_api_origin=self._settings.self_api_origin,
                resolver=self._url_resolver,
            )
        except SSRFValidationError as exc:
            return self._record_result(
                event=event,
                receive_count=receive_count,
                attempt_number=attempt_number,
                target_url=event.target_url,
                signature_preview=signature_preview,
                result=HttpSendResult(
                    http_status=None,
                    latency_ms=0,
                    response_snippet=None,
                    error=str(exc),
                ),
            )

        headers = {
            "Content-Type": "application/json",
            "X-Webhook-Id": event.event_id,
            "X-Webhook-Event": event.event_type,
            "X-Webhook-Timestamp": str(timestamp),
            "X-Webhook-Signature": signature,
            "X-Webhook-Attempt": str(receive_count),
        }
        result = self._sender.send(
            target_url,
            raw_body,
            headers,
            self._settings.http_timeout_seconds,
        )
        return self._record_result(
            event=event,
            receive_count=receive_count,
            attempt_number=attempt_number,
            target_url=target_url,
            signature_preview=signature_preview,
            result=result,
        )

    def _record_result(
        self,
        *,
        event: WebhookEvent,
        receive_count: int,
        attempt_number: int,
        target_url: str,
        signature_preview: str,
        result: HttpSendResult,
    ) -> bool:
        now_iso = datetime.now(UTC).isoformat()
        snippet = result.response_snippet
        if snippet is not None:
            snippet = snippet[: self._settings.max_response_snippet_chars]

        is_success = result.http_status is not None and 200 <= result.http_status <= 299
        attempt = DeliveryAttempt(
            attempt=attempt_number,
            timestamp=now_iso,
            target_url=target_url,
            http_status=result.http_status,
            latency_ms=result.latency_ms,
            error=result.error,
            response_snippet=snippet,
            signature_preview=signature_preview,
        )

        if is_success:
            self._repo.record_attempt(
                event.event_id,
                attempt,
                EventStatus.DELIVERED,
                delivered_at=now_iso,
            )
            logger.info(
                json.dumps(
                    {
                        "action": "delivery_succeeded",
                        "event_id": event.event_id,
                        "attempt": attempt_number,
                        "receive_count": receive_count,
                        "http_status": result.http_status,
                        "latency_ms": result.latency_ms,
                    }
                )
            )
            return True

        is_final = receive_count >= event.max_attempts
        new_status = EventStatus.FAILED if is_final else EventStatus.RETRYING
        self._repo.record_attempt(
            event.event_id,
            attempt,
            new_status,
            failed_at=now_iso if is_final else None,
        )
        logger.info(
            json.dumps(
                {
                    "action": "delivery_failed",
                    "event_id": event.event_id,
                    "attempt": attempt_number,
                    "receive_count": receive_count,
                    "http_status": result.http_status,
                    "latency_ms": result.latency_ms,
                    "status": new_status.value,
                    "error": result.error,
                }
            )
        )
        return False
