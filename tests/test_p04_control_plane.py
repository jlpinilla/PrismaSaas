"""Pruebas del plano de control, licencias y break-glass P04."""

from __future__ import annotations

import pytest

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan


def test_platform_control_does_not_expose_operational_data() -> None:
    """El plano de control solo devuelve metadatos agregados."""
    plane = ControlPlane()
    plane.create_company("company-a", "Empresa A")
    health = plane.health("company-a", "ok", "idle", 0)
    assert set(health) == {"company_id", "status", "graph", "tasks", "errors"}


def test_suspension_blocks_new_operations_and_preserves_audit() -> None:
    """Suspender bloquea operaciones sin borrar evidencias."""
    plane = ControlPlane()
    plane.create_company("company-a", "Empresa A")
    plane.suspend_company("company-a")
    with pytest.raises(PermissionError):
        plane.authorize_operation("company-a")
    assert any(event[0] == "company.suspended" for event in plane.audit_log)


def test_license_is_checked_server_side() -> None:
    """La licencia exige módulo, cuota, vigencia y empresa activa."""
    plane = ControlPlane()
    plane.create_company("company-a", "Empresa A")
    plan = LicensePlan("basic", frozenset({"users"}), {"users": 2})
    plane.assign_license(LicenseAssignment("company-a", plan, plane._clock() + 60))
    assert plane.check_license("company-a", "users", 1)
    assert not plane.check_license("company-a", "users", 2)
    assert not plane.check_license("company-a", "reports")


def test_break_glass_requires_separation_and_expiry() -> None:
    """El soporte excepcional necesita aprobación distinta y caducidad."""
    plane = ControlPlane()
    plane.create_company("company-a", "Empresa A")
    approval = plane.request_break_glass("company-a", "operator-a", "incidente")
    with pytest.raises(PermissionError):
        plane.approve_break_glass(approval, "operator-a")
    plane.approve_break_glass(approval, "operator-b")
    assert plane.can_support(approval)
