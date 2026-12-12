"""Fábrica da aplicação FastAPI, rotas HTTP, mocks integrados e adaptador Lambda."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from mangum import Mangum

from webhook_dispatcher.config import Settings, load_settings
from webhook_dispatcher.domain.event_service import (
    EventNotFoundError,
    EventNotReplayableError,
    EventService,
)
from webhook_dispatcher.domain.models import CreateEventRequest, ReplayEventRequest
from webhook_dispatcher.domain.security import (
    PayloadTooLargeError,
    SSRFValidationError,
    verify_signature,
)

_CORS_ALLOW_METHODS = ["GET", "POST", "OPTIONS"]
_CORS_ALLOW_HEADERS = [
    "Content-Type",
    "Idempotency-Key",
    "X-Webhook-Id",
    "X-Webhook-Event",
    "X-Webhook-Timestamp",
    "X-Webhook-Signature",
    "X-Webhook-Attempt",
]

_mangum_handler: Mangum | None = None


def _verify_mock_signature(
    secret: str,
    timestamp_header: str | None,
    raw_body: bytes,
    signature_header: str | None,
) -> bool:
    if timestamp_header is None or signature_header is None:
        return False
    try:
        timestamp = int(timestamp_header)
    except ValueError:
        return False
    return verify_signature(secret, timestamp, raw_body, signature_header)


def create_app(event_service: EventService, settings: Settings) -> FastAPI:
    """Cria e configura a aplicação FastAPI com os serviços de domínio injetados."""
    app = FastAPI(title="AWS Webhook Dispatcher")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_allow_origins),
        allow_methods=_CORS_ALLOW_METHODS,
        allow_headers=_CORS_ALLOW_HEADERS,
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "env": settings.app_env,
            "self_api_origin": settings.self_api_origin,
            "demo_signing_secret": settings.webhook_signing_secret,
        }

    @app.post("/events")
    async def create_event(
        body: CreateEventRequest,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> JSONResponse:
        try:
            event, created = event_service.ingest(
                body.event_type,
                body.target_url,
                body.payload,
                idempotency_key=idempotency_key,
            )
        except PayloadTooLargeError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (SSRFValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        status_code = 202 if created else 200
        return JSONResponse(status_code=status_code, content=event.model_dump())

    @app.get("/events")
    async def list_events(limit: int | None = None) -> dict[str, Any]:
        events, summary = event_service.list_events(limit=limit)
        return {
            "events": [event.model_dump() for event in events],
            "summary": summary.model_dump(),
        }

    @app.get("/events/{event_id}")
    async def get_event(event_id: str) -> dict[str, Any]:
        try:
            event = event_service.get_event(event_id)
        except EventNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return event.model_dump()

    @app.post("/events/{event_id}/replay")
    async def replay_event(
        event_id: str,
        body: ReplayEventRequest | None = None,
    ) -> JSONResponse:
        try:
            event = event_service.replay_event(
                event_id,
                target_url_override=body.target_url if body else None,
            )
        except EventNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except EventNotReplayableError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (SSRFValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(status_code=202, content=event.model_dump())

    @app.post("/mock/ok")
    async def mock_ok(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        webhook_id = request.headers.get("X-Webhook-Id")
        signature_valid = _verify_mock_signature(
            settings.webhook_signing_secret,
            request.headers.get("X-Webhook-Timestamp"),
            raw_body,
            request.headers.get("X-Webhook-Signature"),
        )
        return {
            "received": True,
            "signature_valid": signature_valid,
            "webhook_id": webhook_id,
        }

    @app.post("/mock/fail")
    async def mock_fail() -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"error": "Simulated downstream outage"},
        )

    @app.post("/mock/timeout")
    async def mock_timeout() -> dict[str, Any]:
        await asyncio.sleep(settings.mock_timeout_sleep_seconds)
        return {
            "received": True,
            "delayed_seconds": settings.mock_timeout_sleep_seconds,
        }

    return app


def build_production_app() -> FastAPI:
    """Constrói a aplicação FastAPI conectada aos adaptadores AWS de produção."""
    from webhook_dispatcher.adapters.dynamodb_repo import DynamoEventRepository
    from webhook_dispatcher.adapters.sqs_publisher import SqsQueuePublisher

    settings = load_settings()
    repo = DynamoEventRepository(
        table_name=settings.dynamodb_table_name,
        endpoint_url=settings.aws_endpoint_url,
        region_name=settings.aws_region,
    )
    publisher = SqsQueuePublisher(
        queue_url=settings.sqs_queue_url,
        endpoint_url=settings.aws_endpoint_url,
        region_name=settings.aws_region,
    )
    event_service = EventService(repo, publisher, settings)
    return create_app(event_service, settings)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Ponto de entrada AWS Lambda para eventos do API Gateway HTTP API v2."""
    global _mangum_handler
    if _mangum_handler is None:
        _mangum_handler = Mangum(build_production_app(), lifespan="off")
    return _mangum_handler(event, context)
