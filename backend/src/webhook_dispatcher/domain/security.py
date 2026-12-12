"""Primitivas de segurança: assinatura HMAC-SHA256, limite de payload e proteção SSRF."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import ParseResult, urlparse

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class SSRFValidationError(ValueError):
    """Lançada quando uma URL de destino de webhook falha na validação de SSRF."""


class PayloadTooLargeError(ValueError):
    """Lançada quando o payload serializado do webhook excede o limite em bytes."""


def sign_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Calcula o valor do cabeçalho de assinatura HMAC-SHA256 sobre ``{timestamp}.{raw_body}``."""
    signed_content = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(secret: str, timestamp: int, raw_body: bytes, signature: str) -> bool:
    """Verifica uma assinatura ``sha256=<hex>`` usando comparação em tempo constante."""
    expected = sign_payload(secret, timestamp, raw_body)
    return hmac.compare_digest(expected.encode("utf-8"), signature.encode("utf-8"))


def validate_payload_size(payload: dict[str, Any], max_bytes: int = 32768) -> bytes:
    """Serializa o payload como JSON UTF-8 compacto e impõe o tamanho máximo em bytes."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > max_bytes:
        raise PayloadTooLargeError(f"Payload exceeds maximum allowed size of {max_bytes} bytes")
    return raw


def _is_allowed_self_mock(
    parsed: ParseResult,
    *,
    scheme: str,
    self_api_origin: str | None,
) -> bool:
    if not self_api_origin:
        return False
    origin = urlparse(self_api_origin.strip())
    if not origin.scheme or not origin.netloc:
        return False
    if (scheme, parsed.netloc.lower()) != (origin.scheme.lower(), origin.netloc.lower()):
        return False
    return parsed.path.startswith("/mock/") and ".." not in parsed.path.split("/")


def _resolve_host_ips(host: str, resolver: Callable[[str], list[str]] | None) -> list[str]:
    if resolver is not None:
        try:
            ips = resolver(host)
        except OSError as exc:
            raise SSRFValidationError(f"Failed to resolve host '{host}': {exc}") from exc
    else:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        try:
            addr_infos = socket.getaddrinfo(host, None)
        except OSError as exc:
            raise SSRFValidationError(f"Failed to resolve host '{host}': {exc}") from exc
        ips = [str(info[4][0]) for info in addr_infos if info[4]]

    if not ips:
        raise SSRFValidationError(f"Host '{host}' did not resolve to any IP address")
    return ips


def _ensure_safe_ip(raw_ip: str, *, allow_loopback: bool) -> None:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SSRFValidationError(f"Invalid resolved IP address '{raw_ip}'") from exc

    candidates: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)

    for candidate in candidates:
        if candidate.is_loopback:
            if not allow_loopback:
                raise SSRFValidationError(f"Loopback IP address '{raw_ip}' is not allowed")
            continue

        if (
            candidate.is_private
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
            or not candidate.is_global
        ):
            raise SSRFValidationError(f"Disallowed target IP address '{raw_ip}'")


def validate_target_url(
    url: str,
    *,
    app_env: str,
    self_api_origin: str | None = None,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Valida a URL de destino do webhook quanto a esquema, credenciais e regras de IP SSRF."""
    cleaned = url.strip()
    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise SSRFValidationError("Malformed target URL") from exc

    env = app_env.strip().lower()
    is_local = env == "local"
    allowed_schemes = ("http", "https") if is_local else ("https",)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise SSRFValidationError(f"Unsupported URL scheme '{parsed.scheme}'")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Target URL must not contain embedded credentials")

    host = parsed.hostname
    if not host or not parsed.netloc:
        raise SSRFValidationError("Target URL must include a valid hostname")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise SSRFValidationError("Target URL contains an invalid port") from exc

    if _is_allowed_self_mock(parsed, scheme=scheme, self_api_origin=self_api_origin):
        return cleaned

    for raw_ip in _resolve_host_ips(host, resolver):
        _ensure_safe_ip(raw_ip, allow_loopback=is_local)

    return cleaned
