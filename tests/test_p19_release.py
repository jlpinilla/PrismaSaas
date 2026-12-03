from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time

from fastapi.testclient import TestClient

from src.api.app import create_app


def _signed_token(*, tenant: str, scopes: list[str], platform: bool = False) -> str:
    payload = {
        "sub": "release-check",
        "tenant": None if platform else tenant,
        "scope": scopes,
        "platform": platform,
        "iss": "prismasaas-identity",
        "aud": "prismasaas-api",
        "exp": int(time.time()) + 300,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    unsigned = f"v1.{encoded}"
    signature = hmac.new(
        b"release-test-secret",
        unsigned.encode(),
        hashlib.sha256,
    ).digest()
    return f"{unsigned}.{base64.urlsafe_b64encode(signature).decode().rstrip('=')}"


def test_release_openapi_contract_is_versioned_and_documents_iso_surface() -> None:
    client = TestClient(create_app())
    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    document = schema.json()
    assert document["openapi"] == "3.1.0"
    assert "/api/v1/iso/controls" in document["paths"]
    assert "/api/v1/audit-events" in document["paths"]


def test_release_critical_surfaces_remain_tenant_isolated() -> None:
    client = TestClient(create_app())
    tenant_a = {"Authorization": "Bearer auditor|tenant-a|iso:read"}
    tenant_b = {"Authorization": "Bearer auditor|tenant-b|iso:read"}
    assert client.get("/api/v1/iso/evidences", headers=tenant_a).json()["items"] == []
    assert client.get("/api/v1/iso/evidences", headers=tenant_b).json()["items"] == []
    denied = client.get(
        "/api/v1/audit-events",
        headers={"Authorization": "Bearer auditor|tenant-a|iso:read"},
    )
    assert denied.status_code == 403


def test_production_rejects_unsigned_legacy_tokens() -> None:
    os.environ["PRISMASAAS_AUTH_SECRET"] = "release-test-secret"
    client = TestClient(create_app(production=True))
    legacy = client.get(
        "/platform/api/v1/health",
        headers={"Authorization": "Bearer attacker|platform|platform:read"},
    )
    assert legacy.status_code == 401
    signed = client.get(
        "/platform/api/v1/health",
        headers={
            "Authorization": f"Bearer {_signed_token(tenant='platform', scopes=['platform:read'], platform=True)}"
        },
    )
    assert signed.status_code == 200
