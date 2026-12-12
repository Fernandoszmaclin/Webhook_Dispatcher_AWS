"""Configuração da aplicação carregada a partir de variáveis de ambiente."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_str(name: str, default: str) -> str:
    value = os.getenv(name)
    if value is None:
        return default
    stripped = value.strip()
    return stripped if stripped else default


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return ("http://localhost:5173", "http://127.0.0.1:5173")
    origins = tuple(item.strip() for item in raw.split(",") if item.strip())
    return origins or ("http://localhost:5173", "http://127.0.0.1:5173")


@dataclass(frozen=True, slots=True)
class Settings:
    """Configurações de execução para API, Worker e executor local."""

    app_env: str = "local"
    aws_region: str = "us-east-1"
    aws_endpoint_url: str | None = "http://localhost:4566"
    dynamodb_table_name: str = "webhook-dispatcher-events"
    sqs_queue_url: str = "http://localhost:4566/000000000000/webhook-events"
    webhook_signing_secret: str = "whsec_demo_aws_portfolio_secret"
    self_api_origin: str = "http://127.0.0.1:8000"
    cors_allow_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    max_attempts: int = 3
    http_timeout_seconds: float = 5.0
    mock_timeout_sleep_seconds: float = 7.0
    event_ttl_days: int = 7
    max_payload_bytes: int = 32768
    max_response_snippet_chars: int = 500
    list_limit: int = 50


def load_settings() -> Settings:
    """Carrega a configuração das variáveis de ambiente com padrões locais por padrão."""
    app_env = _env_str("APP_ENV", "local").lower()
    raw_endpoint = os.getenv("AWS_ENDPOINT_URL")
    if raw_endpoint is None:
        aws_endpoint_url: str | None = "http://localhost:4566" if app_env == "local" else None
    else:
        aws_endpoint_url = raw_endpoint.strip() or None

    return Settings(
        app_env=app_env,
        aws_region=_env_str("AWS_REGION", "us-east-1"),
        aws_endpoint_url=aws_endpoint_url,
        dynamodb_table_name=_env_str("DYNAMODB_TABLE_NAME", "webhook-dispatcher-events"),
        sqs_queue_url=_env_str(
            "SQS_QUEUE_URL",
            "http://localhost:4566/000000000000/webhook-events",
        ),
        webhook_signing_secret=_env_str(
            "WEBHOOK_SIGNING_SECRET",
            "whsec_demo_aws_portfolio_secret",
        ),
        self_api_origin=_env_str("SELF_API_ORIGIN", "http://127.0.0.1:8000"),
        cors_allow_origins=_parse_cors_origins(os.getenv("CORS_ALLOW_ORIGINS")),
        max_attempts=int(_env_str("MAX_ATTEMPTS", "3")),
        http_timeout_seconds=float(_env_str("HTTP_TIMEOUT_SECONDS", "5.0")),
        mock_timeout_sleep_seconds=float(_env_str("MOCK_TIMEOUT_SLEEP_SECONDS", "7.0")),
    )
