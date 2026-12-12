"""Protocolos de fronteira de domínio e objetos de valor para persistência, fila e entrega HTTP."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from webhook_dispatcher.domain.models import DeliveryAttempt, EventStatus, WebhookEvent


@dataclass(frozen=True, slots=True)
class HttpSendResult:
    """Resultado normalizado retornado por um remetente HTTP de webhooks."""

    http_status: int | None
    latency_ms: int
    response_snippet: str | None = None
    error: str | None = None


class EventRepository(Protocol):
    """Porta de persistência para armazenar e consultar eventos de webhook e tentativas."""

    def create_event(
        self, event: WebhookEvent, idempotency_key_hash: str | None
    ) -> tuple[WebhookEvent, bool]:
        """Persiste um novo evento, retornando ``(stored_event, created)``."""

    def get_event(self, event_id: str) -> WebhookEvent | None:
        """Busca um evento por ID, ou retorna ``None`` se não encontrado."""

    def list_recent_events(self, limit: int) -> list[WebhookEvent]:
        """Retorna até ``limit`` eventos criados mais recentemente."""

    def record_attempt(
        self,
        event_id: str,
        attempt: DeliveryAttempt,
        new_status: EventStatus,
        *,
        delivered_at: str | None = None,
        failed_at: str | None = None,
    ) -> WebhookEvent:
        """Adiciona uma tentativa de entrega e realiza a transição de status do evento."""

    def mark_replayed(self, event_id: str, target_url: str, replayed_at: str) -> WebhookEvent:
        """Retorna evento com falha para ``PENDING`` no replay e incrementa ``replay_count``."""


class QueuePublisher(Protocol):
    """Porta de mensageria para enfileirar IDs de eventos de webhook para entrega assíncrona."""

    def publish_event(self, event_id: str) -> None:
        """Publica um ID de evento na fila de entrega."""


class WebhookSender(Protocol):
    """Porta de transporte para envio de requisições HTTP de webhook assinadas."""

    def send(
        self,
        url: str,
        raw_body: bytes,
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> HttpSendResult:
        """Envia um HTTP POST com bytes JSON brutos, cabeçalhos e tempo limite de requisição."""
