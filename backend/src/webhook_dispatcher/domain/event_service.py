"""Serviço de aplicação para ingestão, consulta e reenvio (replay) de eventos de webhook."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from webhook_dispatcher.config import Settings
from webhook_dispatcher.domain.models import EventStatus, EventSummary, WebhookEvent
from webhook_dispatcher.domain.ports import EventRepository, QueuePublisher
from webhook_dispatcher.domain.security import validate_payload_size, validate_target_url

logger = logging.getLogger(__name__)


class EventNotFoundError(LookupError):
    """Lançada quando um ID de evento não existe no repositório."""


class EventNotReplayableError(ValueError):
    """Lançada quando um replay é solicitado para um evento que não está no status ``FAILED``."""


class EventService:
    """Coordena validação, idempotência, persistência e enfileiramento para eventos de webhook."""

    def __init__(
        self,
        repo: EventRepository,
        publisher: QueuePublisher,
        settings: Settings,
        *,
        url_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._repo = repo
        self._publisher = publisher
        self._settings = settings
        self._url_resolver = url_resolver

    def ingest(
        self,
        event_type: str,
        target_url: str,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> tuple[WebhookEvent, bool]:
        """Valida, persiste e enfileira um novo evento de webhook (respeitando a idempotência)."""
        cleaned_event_type = event_type.strip()
        if not cleaned_event_type:
            raise ValueError("event_type must not be empty")

        validated_url = validate_target_url(
            target_url,
            app_env=self._settings.app_env,
            self_api_origin=self._settings.self_api_origin,
            resolver=self._url_resolver,
        )
        validate_payload_size(payload, max_bytes=self._settings.max_payload_bytes)

        now = datetime.now(UTC)
        now_iso = now.isoformat()
        expires_at = int(now.timestamp()) + self._settings.event_ttl_days * 86400
        event = WebhookEvent(
            event_id=f"evt_{uuid4().hex[:16]}",
            event_type=cleaned_event_type,
            target_url=validated_url,
            payload=payload,
            status=EventStatus.PENDING,
            attempt_count=0,
            max_attempts=self._settings.max_attempts,
            replay_count=0,
            attempts=[],
            created_at=now_iso,
            updated_at=now_iso,
            expires_at=expires_at,
        )

        key_hash = _hash_idempotency_key(idempotency_key)
        stored_event, created = self._repo.create_event(event, key_hash)
        if created:
            self._publisher.publish_event(stored_event.event_id)

        logger.info(
            json.dumps(
                {
                    "action": "event_ingested",
                    "event_id": stored_event.event_id,
                    "event_type": stored_event.event_type,
                    "created": created,
                    "status": stored_event.status.value,
                }
            )
        )
        return stored_event, created

    def list_events(self, limit: int | None = None) -> tuple[list[WebhookEvent], EventSummary]:
        """Retorna eventos recentes junto com as contagens agregadas por status na janela."""
        effective_limit = (
            self._settings.list_limit
            if limit is None
            else max(1, min(limit, self._settings.list_limit))
        )
        events = self._repo.list_recent_events(effective_limit)

        counts = {status: 0 for status in EventStatus}
        for event in events:
            counts[event.status] += 1

        summary = EventSummary(
            total=len(events),
            delivered=counts[EventStatus.DELIVERED],
            retrying=counts[EventStatus.RETRYING],
            failed=counts[EventStatus.FAILED],
            pending=counts[EventStatus.PENDING],
            window_size=effective_limit,
        )
        return events, summary

    def get_event(self, event_id: str) -> WebhookEvent:
        """Busca um evento por ID ou lança ``EventNotFoundError``."""
        event = self._repo.get_event(event_id)
        if event is None:
            raise EventNotFoundError(f"Event '{event_id}' not found")
        return event

    def replay_event(
        self,
        event_id: str,
        target_url_override: str | None = None,
    ) -> WebhookEvent:
        """Valida e reenfileira um evento ``FAILED``, permitindo sobrescrever a URL de destino."""
        event = self.get_event(event_id)
        if event.status != EventStatus.FAILED:
            raise EventNotReplayableError(
                f"Event '{event_id}' in status '{event.status.value}' cannot be replayed"
            )

        next_target_url = event.target_url
        if target_url_override is not None:
            next_target_url = validate_target_url(
                target_url_override,
                app_env=self._settings.app_env,
                self_api_origin=self._settings.self_api_origin,
                resolver=self._url_resolver,
            )

        replayed_at = datetime.now(UTC).isoformat()
        updated_event = self._repo.mark_replayed(event_id, next_target_url, replayed_at)
        self._publisher.publish_event(event_id)

        logger.info(
            json.dumps(
                {
                    "action": "event_replayed",
                    "event_id": updated_event.event_id,
                    "replay_count": updated_event.replay_count,
                    "target_url": updated_event.target_url,
                }
            )
        )
        return updated_event


def _hash_idempotency_key(idempotency_key: str | None) -> str | None:
    if idempotency_key is None:
        return None
    stripped = idempotency_key.strip()
    if not stripped:
        return None
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()
