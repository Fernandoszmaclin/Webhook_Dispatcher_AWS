"""Handler do worker SQS e ponto de entrada AWS Lambda para entregas de webhooks."""

from __future__ import annotations

import json
import logging
from typing import Any

from webhook_dispatcher.config import load_settings
from webhook_dispatcher.domain.delivery_service import DeliveryService

logger = logging.getLogger(__name__)

_delivery_service: DeliveryService | None = None


def _parse_sqs_record(record: dict[str, Any]) -> tuple[str, str, int] | None:
    message_id = str(record.get("messageId", ""))
    try:
        body = json.loads(record["body"])
        if not isinstance(body, dict):
            raise ValueError("SQS record body must be a JSON object")
        event_id = body["event_id"]
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("SQS record body missing non-empty 'event_id'")
        receive_count = int(record.get("attributes", {}).get("ApproximateReceiveCount", "1"))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        logger.error(
            json.dumps(
                {
                    "action": "sqs_record_malformed",
                    "message_id": message_id,
                    "error": str(exc),
                }
            )
        )
        return None
    return message_id, event_id, receive_count


def process_sqs_event(
    sqs_event: dict[str, Any],
    delivery_service: DeliveryService,
) -> dict[str, list[dict[str, str]]]:
    """Processa um lote SQS e retorna falhas parciais de itens para retentativa/DLQ."""
    batch_item_failures: list[dict[str, str]] = []

    for record in sqs_event.get("Records", []):
        parsed = _parse_sqs_record(record)
        if parsed is None:
            continue
        message_id, event_id, receive_count = parsed

        try:
            delivered = delivery_service.deliver(event_id, receive_count)
        except Exception as exc:
            logger.exception(
                json.dumps(
                    {
                        "action": "sqs_delivery_exception",
                        "message_id": message_id,
                        "event_id": event_id,
                        "receive_count": receive_count,
                        "error": str(exc),
                    }
                )
            )
            batch_item_failures.append({"itemIdentifier": message_id})
            continue

        if not delivered:
            batch_item_failures.append({"itemIdentifier": message_id})

    return {"batchItemFailures": batch_item_failures}


def build_production_delivery_service() -> DeliveryService:
    """Constrói o DeliveryService conectado aos adaptadores DynamoDB e HTTP de produção."""
    from webhook_dispatcher.adapters.dynamodb_repo import DynamoEventRepository
    from webhook_dispatcher.adapters.http_sender import HttpxWebhookSender

    settings = load_settings()
    repo = DynamoEventRepository(
        table_name=settings.dynamodb_table_name,
        endpoint_url=settings.aws_endpoint_url,
        region_name=settings.aws_region,
    )
    sender = HttpxWebhookSender()
    return DeliveryService(repo, sender, settings)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, list[dict[str, str]]]:
    """Ponto de entrada AWS Lambda para lotes de eventos SQS com reporte parcial de falhas."""
    global _delivery_service
    if _delivery_service is None:
        _delivery_service = build_production_delivery_service()
    return process_sqs_event(event, _delivery_service)
