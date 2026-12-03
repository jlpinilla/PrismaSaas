"""Pruebas de custodia, documentos privados y sesiones de firma P11."""

from __future__ import annotations

import base64
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.assets.assets import AssetService, InMemoryGlpiClient, TenantGlpiFactory
from src.assets.movements import MovementService, PrivateDocumentStore
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext

PNG = base64.b64encode(b"\x89PNG\r\n\x1a\nminimal").decode("ascii")


def _services() -> tuple[MovementService, InMemoryGlpiClient]:
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment("tenant-a", LicensePlan("assets", frozenset({"assets"}), {"assets": 50}), 9999999999)
    )
    glpi = InMemoryGlpiClient(
        [{"id": "a1", "serial": "S-1", "name": "Laptop", "center_id": "center-1", "state": "active"}]
    )
    assets = AssetService(TenantGlpiFactory({"tenant-a": glpi}), plane, AuditService())
    return MovementService(assets, PrivateDocumentStore(), AuditService()), glpi


def _context(*permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext("tenant-a", "operator", scopes), "center-1", scopes)


def test_glpi_failure_never_creates_document() -> None:
    service, glpi = _services()
    glpi.fail_status = 503
    result = service.create(
        _context("assets:write", "assets:read"),
        asset_id="a1",
        movement_type="delivery",
        user_id="user-1",
        center_id="center-1",
        accessories=["charger"],
        incident_ids=[],
        correlation_id="corr",
    )
    assert result.state == "partial"
    assert result.document_id is None


def test_document_is_versioned_and_handwritten_signature_completes() -> None:
    service, _ = _services()
    context = _context("assets:write", "assets:read", "assets:documents")
    movement = service.create(
        context,
        asset_id="a1",
        movement_type="delivery",
        user_id="user-1",
        center_id="center-1",
        accessories=["charger"],
        incident_ids=[],
        correlation_id="corr",
    )
    session_id, token, _ = service.open_signature(context, movement.movement_id, "corr")
    completed = service.complete_signature(
        context,
        session_id,
        token,
        signature_kind="handwritten",
        signature_png_base64=PNG,
        correlation_id="corr",
    )
    assert completed.state == "completed"
    assert completed.signature_kind == "handwritten"
    document = service.document(context, completed.document_id or "")
    assert document.version == 1
    assert document.content_hash


def test_expired_session_and_qualified_signature_are_explicit() -> None:
    service, _ = _services()
    context = _context("assets:write", "assets:read")
    movement = service.create(
        context,
        asset_id="a1",
        movement_type="delivery",
        user_id="user-1",
        center_id="center-1",
        accessories=[],
        incident_ids=[],
        correlation_id="corr",
    )
    session_id, token, _ = service.open_signature(context, movement.movement_id, "corr")
    service._sessions[session_id].expires_at = datetime.now(timezone.utc).replace(year=2020)
    with pytest.raises(PermissionError, match="caducada"):
        service.complete_signature(
            context,
            session_id,
            token,
            signature_kind="handwritten",
            signature_png_base64=PNG,
            correlation_id="corr",
        )

    movement_two = service.create(
        context,
        asset_id="a1",
        movement_type="return",
        user_id="user-1",
        center_id="center-1",
        accessories=[],
        incident_ids=[],
        correlation_id="corr",
    )
    session_two, token_two, _ = service.open_signature(context, movement_two.movement_id, "corr")
    with pytest.raises(NotImplementedError):
        service.complete_signature(
            context,
            session_two,
            token_two,
            signature_kind="qualified",
            signature_png_base64=None,
            correlation_id="corr",
        )


def test_api_hides_foreign_documents_and_returns_partial_glpi_state() -> None:
    service, glpi = _services()
    client = TestClient(create_app(movement_service=service, asset_service=service.assets))
    headers = {"Authorization": "Bearer operator|tenant-a|assets:write,assets:read,assets:documents"}
    response = client.post(
        "/api/v1/asset-movements",
        headers=headers,
        json={
            "asset_id": "a1",
            "movement_type": "delivery",
            "user_id": "user-1",
            "center_id": "center-1",
            "accessories": ["charger"],
        },
    )
    assert response.status_code == 200
    document_id = response.json()["document_id"]
    assert client.get(f"/api/v1/documents/{document_id}", headers=headers).status_code == 200
    foreign = {"Authorization": "Bearer other|tenant-b|assets:documents"}
    assert client.get(f"/api/v1/documents/{document_id}", headers=foreign).status_code == 403
    glpi.fail_status = 429
    partial = client.post(
        "/api/v1/asset-movements",
        headers=headers,
        json={
            "asset_id": "a1",
            "movement_type": "return",
            "user_id": "user-1",
            "center_id": "center-1",
        },
    )
    assert partial.status_code == 200
    assert partial.json()["state"] == "partial"
    assert partial.json()["document_id"] is None
