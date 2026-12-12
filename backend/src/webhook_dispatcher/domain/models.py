"""Modelos de domínio Pydantic e enums principais para eventos de webhook."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


def _strip_non_empty(value: str) -> str:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError("must not be empty")
    return trimmed


class EventStatus(StrEnum):
    """Status do ciclo de vida de um evento de webhook."""

    PENDING = "PENDING"
    RETRYING = "RETRYING"
    DELIVERED = "DELIVERED"
    FAILED = "FAILED"


class DeliveryAttempt(BaseModel):
    """Resultado registrado de uma única tentativa de entrega HTTP de webhook."""

    attempt: int
    timestamp: str
    target_url: str
    http_status: int | None = None
    latency_ms: int
    error: str | None = None
    response_snippet: str | None = None
    signature_preview: str


class WebhookEvent(BaseModel):
    """Agregado canônico de evento de webhook armazenado e retornado pela API."""

    event_id: str
    event_type: str
    target_url: str
    payload: dict[str, Any]
    status: EventStatus = EventStatus.PENDING
    attempt_count: int = 0
    max_attempts: int = 3
    replay_count: int = 0
    attempts: list[DeliveryAttempt] = Field(default_factory=list)
    created_at: str
    updated_at: str
    delivered_at: str | None = None
    failed_at: str | None = None
    replayed_at: str | None = None
    expires_at: int


class EventSummary(BaseModel):
    """Contagens agregadas de status na janela de eventos recentes."""

    total: int
    delivered: int
    retrying: int
    failed: int
    pending: int
    window_size: int


class CreateEventRequest(BaseModel):
    """Payload de requisição da API para ingestão de um novo evento de webhook."""

    event_type: str
    target_url: str
    payload: dict[str, Any]

    @field_validator("event_type", "target_url")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        return _strip_non_empty(value)


class ReplayEventRequest(BaseModel):
    """Payload de requisição da API para reenvio (replay) de um evento de webhook com falha."""

    target_url: str | None = None

    @field_validator("target_url")
    @classmethod
    def _validate_optional_target_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_non_empty(value)
