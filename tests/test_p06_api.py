"""Pruebas de contrato, seguridad y webhooks de P06."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.api.webhooks import WebhookDispatcher, WebhookSubscription


def test_api_is_versioned_and_denies_cross_tenant() -> None:
    """La API exige token y no permite tenant distinto al del principal."""
    client = TestClient(create_app())
    response = client.get(
        "/api/v1/tenants/tenant-b/resources/r1",
        headers={"Authorization": "Bearer user-a|tenant-a|resources:read"},
    )
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")


def test_platform_route_requires_platform_scope() -> None:
    """La superficie platform está separada y protegida por scope."""
    client = TestClient(create_app())
    assert (
        client.get("/platform/api/v1/health", headers={"Authorization": "Bearer user|platform|"}).status_code == 403
    )
    assert (
        client.get(
            "/platform/api/v1/health",
            headers={"Authorization": "Bearer admin|platform|platform:read"},
        ).status_code
        == 200
    )


def test_docs_are_disabled_in_production_and_openapi_is_31() -> None:
    """No expone documentación en producción y conserva contrato OpenAPI."""
    client = TestClient(create_app(production=True))
    assert client.get("/docs").status_code == 404
    schema = client.get("/openapi.json").json()
    assert schema["openapi"] == "3.1.0"


def test_jobs_require_idempotency_key() -> None:
    """Los jobs HTTP son asíncronos y requieren clave idempotente."""
    client = TestClient(create_app())
    headers = {"Authorization": "Bearer user-a|tenant-a|resources:read"}
    assert client.post("/api/v1/tenants/tenant-a/jobs", headers=headers).status_code == 400
    first = client.post("/api/v1/tenants/tenant-a/jobs", headers={**headers, "Idempotency-Key": "same"})
    second = client.post("/api/v1/tenants/tenant-a/jobs", headers={**headers, "Idempotency-Key": "same"})
    assert first.json() == second.json()
    assert first.status_code == 202


def test_webhook_signature_has_antireplay_and_dlq() -> None:
    """La firma HMAC exige timestamp único y los fallos van a DLQ."""
    dispatcher = WebhookDispatcher()
    subscription = WebhookSubscription("tenant-a", "https://client.test/hook", b"secret")
    body = b'{"event":"updated"}'
    timestamp = int(time.time())
    signature = dispatcher.sign(subscription, body, timestamp)
    dispatcher.verify(subscription, body, timestamp, signature, "delivery-1")
    with pytest.raises(PermissionError):
        dispatcher.verify(subscription, body, timestamp, signature, "delivery-1")
    dispatcher.record_failure("tenant-a", "delivery-2", "timeout")
    assert dispatcher.dead_letter_queue[-1]["delivery_id"] == "delivery-2"
