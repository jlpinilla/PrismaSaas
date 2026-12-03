"""Pruebas de listados, panel y exportaciones de P09."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from src.api.app import create_app
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.dashboard import StaffExporter, calculate_panel
from src.staff.staff import InMemoryGraphClient, StaffService, UsersService


def _service() -> StaffService:
    """Construye un servicio local con licencia de usuarios para el panel."""
    graph = InMemoryGraphClient({"example.test"})
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment("tenant-a", LicensePlan("basic", frozenset({"users"}), {"users": 10}), 9999999999)
    )
    service = StaffService(UsersService(graph, "example.test"), plane, AuditService(), "example.test")
    context = SecurityContext(
        TenantContext("tenant-a", "operator", frozenset({"staff:write", "staff:read", "staff:export"})),
        "center-1",
        frozenset({"staff:write", "staff:read", "staff:export"}),
    )
    service.create(
        context,
        {
            "nombre": "Marta",
            "apellido1": "Panel",
            "centro_principal": {"id": "center-1", "nombre": "Centro 1"},
            "puesto_principal": {"id": "teacher", "nombre": "Docente"},
            "relacion": "laboral",
        },
        "corr",
    )
    return service


def test_panel_calculation_matches_legacy_relation_buckets() -> None:
    """La extracción pura conserva buckets y exclusiones heredadas."""
    summary = calculate_panel(
        [
            {
                "displayName": "Persona",
                "userPrincipalName": "p@example.test",
                "department": "Centro 1",
                "employeeId": "center;%01",
                "accountEnabled": True,
            },
            {
                "displayName": "Buzon y cuentas de gestión",
                "userPrincipalName": "excluded@example.test",
                "department": "Centro 1",
                "employeeId": "center;%02",
            },
        ],
        "centro 1",
    )
    assert summary.total == 1
    assert summary.metrics["socios_definitivos"] == 1


def test_exports_expire_and_neutralize_formula_values() -> None:
    """CSV/XLS/PDF son descargables, caducables y no ejecutan fórmulas."""
    exporter = StaffExporter()
    rows = [{"displayName": "=SUM(A1)", "userPrincipalName": "a@example.test"}]
    expires = datetime.now(timezone.utc)
    csv_content = exporter.export_csv(rows).decode("utf-8-sig")
    assert "'=SUM(A1)" in csv_content
    assert b"<Workbook" in exporter.export_xls(rows, expires)
    assert exporter.export_pdf(calculate_panel(rows), expires).startswith(b"%PDF-")


def test_dashboard_endpoints_are_tenant_scoped_and_paginated() -> None:
    """El panel usa páginas Graph y no permite exportar sin scope de exportación."""
    client = TestClient(create_app(staff_service=_service()))
    headers = {"Authorization": "Bearer operator|tenant-a|staff:read,staff:export"}
    listing = client.get("/api/v1/staff?limit=1", headers=headers)
    assert listing.status_code == 200
    metrics = client.get("/api/v1/staff/metrics?limit=1", headers=headers)
    assert metrics.status_code == 200
    report = client.get("/api/v1/staff/reports?format=csv&limit=1", headers=headers)
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("text/csv")
    denied = client.get(
        "/api/v1/staff/reports?format=csv",
        headers={"Authorization": "Bearer operator|tenant-a|staff:read"},
    )
    assert denied.status_code == 403
