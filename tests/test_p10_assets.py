"""Pruebas del inventario GLPI tenant-scoped y sus resultados parciales."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.assets.assets import AssetService, GlpiOperationError, InMemoryGlpiClient, TenantGlpiFactory
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext


def _service(*items: dict[str, object]) -> tuple[AssetService, InMemoryGlpiClient]:
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment("tenant-a", LicensePlan("assets", frozenset({"assets"}), {"assets": 50}), 9999999999)
    )
    glpi = InMemoryGlpiClient(list(items))
    return AssetService(TenantGlpiFactory({"tenant-a": glpi}), plane, AuditService()), glpi


def _context(*permissions: str, center: str | None = "center-1") -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext("tenant-a", "operator", scopes), center, scopes)


def test_list_search_and_assignment_readback() -> None:
    service, _ = _service(
        {"id": "a1", "serial": "S-1", "name": "Laptop", "center_id": "center-1", "state": "active"}
    )
    context = _context("assets:read", "assets:write")
    items, next_link = service.list(context, serial="S-1")
    assert items[0]["id"] == "a1"
    assert next_link is None
    result = service.assign(context, "a1", "user-1", "center-1", "corr")
    assert result["status"] == "completed"
    assert service.assignments(context, "a1", "corr")["user_id"] == "user-1"


def test_duplicate_serial_and_partial_reconciliation_are_visible() -> None:
    service, glpi = _service(
        {"id": "a1", "serial": "S-1", "name": "One", "center_id": "center-1"},
        {"id": "a2", "serial": "S-1", "name": "Two", "center_id": "center-1"},
    )
    with pytest.raises(ValueError, match="duplicados"):
        service.list(_context("assets:read"))
    glpi.assets["a2"]["serial"] = "S-2"
    result = service.sync(_context("assets:read", "assets:write"), "corr")
    assert result["status"] == "completed"


def test_glpi_429_and_5xx_are_not_hidden() -> None:
    service, glpi = _service({"id": "a1", "serial": "S-1", "name": "Laptop", "center_id": "center-1"})
    context = _context("assets:read")
    glpi.fail_status = 429
    try:
        service.list(context)
    except GlpiOperationError as error:
        assert error.status_code == 429
    else:
        raise AssertionError("GLPI 429 debe propagarse")
    glpi.fail_status = 503
    try:
        service.list(context)
    except GlpiOperationError as error:
        assert error.status_code == 503
    else:
        raise AssertionError("GLPI 5xx debe propagarse")


def test_api_is_scoped_and_exposes_partial_assignment() -> None:
    service, glpi = _service(
        {"id": "a1", "serial": "S-1", "name": "Laptop", "center_id": "center-1", "state": "active"}
    )
    client = TestClient(create_app(asset_service=service))
    headers = {"Authorization": "Bearer operator|tenant-a|assets:read,assets:write"}
    assert client.get("/api/v1/assets", headers=headers).status_code == 200
    assert client.get("/api/v1/assets/a1/assignments", headers=headers).status_code == 200
    assert client.post(
        "/api/v1/assets/a1/assignments",
        headers=headers,
        json={"user_id": "user-1", "center_id": "center-1"},
    ).status_code == 200
    glpi.fail_status = 503
    response = client.get("/api/v1/assets", headers=headers)
    assert response.status_code == 502
    other = {"Authorization": "Bearer other|tenant-b|assets:read"}
    assert client.get("/api/v1/assets", headers=other).status_code == 403
