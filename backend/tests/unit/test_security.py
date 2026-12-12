import hashlib
import hmac
import json
import socket

import pytest

from webhook_dispatcher.domain.security import (
    PayloadTooLargeError,
    SSRFValidationError,
    sign_payload,
    validate_payload_size,
    validate_target_url,
    verify_signature,
)


def test_hmac_sign_and_verify_roundtrip() -> None:
    secret = "whsec_test_secret_123"
    timestamp = 1765423575
    raw_body = b'{"event":"payment.approved","amount":99.9}'

    signature = sign_payload(secret, timestamp, raw_body)

    expected_hex = hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.".encode() + raw_body,
        hashlib.sha256,
    ).hexdigest()
    assert signature == f"sha256={expected_hex}"
    assert signature.startswith("sha256=")
    assert len(signature.removeprefix("sha256=")) == 64

    assert verify_signature(secret, timestamp, raw_body, signature) is True
    assert verify_signature("wrong_secret", timestamp, raw_body, signature) is False
    assert verify_signature(secret, timestamp + 1, raw_body, signature) is False
    assert verify_signature(secret, timestamp, b'{"event":"other"}', signature) is False
    assert verify_signature(secret, timestamp, raw_body, expected_hex) is False
    assert verify_signature(secret, timestamp, raw_body, "sha256=" + ("0" * 64)) is False
    assert verify_signature(secret, timestamp, raw_body, "sha256=café") is False


def test_validate_payload_size_accepts_within_limit_and_rejects_over_32kb() -> None:
    small_payload = {"order_id": "123", "note": "café"}
    raw_small = validate_payload_size(small_payload)
    assert raw_small == json.dumps(small_payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    assert raw_small == b'{"order_id":"123","note":"caf\xc3\xa9"}'

    # Limite exato de 32768 bytes usando caractere UTF-8 multibyte ("é" = 2 bytes em UTF-8)
    prefix = b'{"d":"'
    suffix = b'"}'
    remaining = 32768 - len(prefix) - len(suffix)
    assert remaining % 2 == 0
    exact_payload = {"d": "é" * (remaining // 2)}
    raw_exact = validate_payload_size(exact_payload)
    assert len(raw_exact) == 32768

    over_payload = {"d": ("é" * (remaining // 2)) + "a"}
    with pytest.raises(PayloadTooLargeError):
        validate_payload_size(over_payload)


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "100.64.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
    ],
)
def test_ssrf_blocks_private_and_metadata_ips_in_aws(blocked_ip: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://hooks.example.com/webhook",
            app_env="aws",
            resolver=lambda _host: [blocked_ip],
        )


def test_ssrf_rejects_http_scheme_and_missing_host_and_dns_failure_in_aws() -> None:
    # HTTP rejeitado no ambiente aws
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "http://webhook.site/abc",
            app_env="aws",
            resolver=lambda _host: ["93.184.216.34"],
        )

    # Esquema não suportado rejeitado mesmo no ambiente local
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "ftp://webhook.site/abc",
            app_env="local",
            resolver=lambda _host: ["93.184.216.34"],
        )

    # Host ausente / URLs malformadas
    for invalid_url in ("", "   ", "https:///no-host", "not-a-url", "https://webhook.site:99999/a"):
        with pytest.raises(SSRFValidationError):
            validate_target_url(
                invalid_url,
                app_env="aws",
                resolver=lambda _host: ["93.184.216.34"],
            )

    # Credenciais embutidas rejeitadas
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://user:pass@webhook.site/abc",
            app_env="aws",
            resolver=lambda _host: ["93.184.216.34"],
        )

    # Falha de DNS / resolução vazia / IP inválido
    def failing_resolver(_host: str) -> list[str]:
        raise socket.gaierror("DNS lookup failed")

    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://nonexistent.invalid/hook", app_env="aws", resolver=failing_resolver
        )

    with pytest.raises(SSRFValidationError):
        validate_target_url("https://empty.invalid/hook", app_env="aws", resolver=lambda _h: [])

    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://badip.invalid/hook",
            app_env="aws",
            resolver=lambda _h: ["not-an-ip"],
        )

    # Registros DNS mistos (público + privado) ainda devem ser rejeitados
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://dual-dns.example.com/hook",
            app_env="aws",
            resolver=lambda _h: ["93.184.216.34", "10.0.0.1"],
        )


def test_ssrf_allows_public_https_and_self_mock_origin() -> None:
    # HTTPS público permitido no ambiente aws
    assert (
        validate_target_url(
            "  https://webhook.site/abc  ",
            app_env="aws",
            resolver=lambda _host: ["93.184.216.34"],
        )
        == "https://webhook.site/abc"
    )

    # self_api_origin em /mock/ permitido no aws mesmo que o host resolva para IP privado
    assert (
        validate_target_url(
            "https://api.example.aws/mock/ok",
            app_env="aws",
            self_api_origin="https://api.example.aws",
            resolver=lambda _host: ["10.0.0.5"],
        )
        == "https://api.example.aws/mock/ok"
    )

    # self_api_origin em /mock/ permitido no ambiente local
    assert (
        validate_target_url(
            "http://127.0.0.1:8000/mock/ok",
            app_env="local",
            self_api_origin="http://127.0.0.1:8000",
        )
        == "http://127.0.0.1:8000/mock/ok"
    )

    # Loopback local permitido no modo local (tanto IPv4 quanto IPv6)
    assert (
        validate_target_url(
            "http://localhost:9000/webhook",
            app_env="local",
            resolver=lambda _host: ["127.0.0.1", "::1"],
        )
        == "http://localhost:9000/webhook"
    )

    # self_api_origin NÃO contorna proteção contra SSRF para caminhos fora de /mock/ se for privado
    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://api.example.aws/internal",
            app_env="aws",
            self_api_origin="https://api.example.aws",
            resolver=lambda _host: ["10.0.0.5"],
        )

    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "https://api.example.aws/mock/../internal",
            app_env="aws",
            self_api_origin="https://api.example.aws",
            resolver=lambda _host: ["10.0.0.5"],
        )

    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "http://10.0.0.5:8000/admin",
            app_env="local",
            self_api_origin="http://10.0.0.5:8000",
        )

    # IP de metadados 169.254.169.254 e faixas privadas CONTINUAM bloqueados no modo local
    with pytest.raises(SSRFValidationError):
        validate_target_url("http://169.254.169.254/latest/meta-data/", app_env="local")

    with pytest.raises(SSRFValidationError):
        validate_target_url(
            "http://metadata.internal/latest",
            app_env="local",
            resolver=lambda _host: ["169.254.169.254"],
        )
