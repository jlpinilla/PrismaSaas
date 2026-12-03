"""Pruebas de gestión, reset y bajas de personal de P08."""

from __future__ import annotations

import pytest

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import (
    GraphOperationError,
    InMemoryGraphClient,
    InMemorySecureNotifier,
    StaffRetirementService,
    StaffService,
    UsersService,
)


def _services() -> tuple[StaffService, InMemoryGraphClient, SecurityContext]:
    """Construye servicios con permisos ordinarios y de alto impacto."""
    graph = InMemoryGraphClient({"example.test"})
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment("tenant-a", LicensePlan("basic", frozenset({"users"}), {"users": 10}), 9999999999)
    )
    service = StaffService(UsersService(graph, "example.test"), plane, AuditService(), "example.test")
    context = SecurityContext(
        TenantContext("tenant-a", "operator-1", frozenset({"staff:write", "staff:read", "staff:high_impact"})),
        "center-1",
        frozenset({"staff:write", "staff:read", "staff:high_impact"}),
    )
    return service, graph, context


def _payload() -> dict[str, object]:
    """Devuelve un alta mínima para preparar una cuenta gestionable."""
    return {
        "nombre": "Luis",
        "apellido1": "Pérez",
        "centro_principal": {"id": "center-1", "nombre": "Centro 1"},
        "puesto_principal": {"id": "teacher", "nombre": "Docente"},
        "relacion": "laboral",
    }


def test_search_update_reset_and_retire_are_scoped() -> None:
    """Las mutaciones reutilizan Graph, entregan reset seguro y son auditables."""
    service, graph, context = _services()
    record = service.create(context, _payload(), "corr-create")
    items, next_link = service.search(context, "Luis", 100, None)
    assert len(items) == 1
    assert next_link is None
    updated = service.update(context, record.staff_id, {"job_title": "Coordinador"}, "corr-update")
    assert updated.status == "completed"
    notifier = InMemorySecureNotifier()
    reset = service.reset_password(context, record.staff_id, notifier, "luis@example.org", "corr-reset")
    assert reset.status == "completed"
    assert "token" not in notifier.deliveries[-1]
    retired = StaffRetirementService(service.users, service.audit).retire(
        context,
        record.staff_id,
        record.graph_user_id,
        "jubilación",
        "corr-retire",
    )
    assert retired.status == "retired"
    assert graph.users[record.graph_user_id]["accountEnabled"] is False


def test_high_impact_operations_require_specific_scope() -> None:
    """Reset y baja no se permiten con el scope ordinario de escritura."""
    service, _, context = _services()
    record = service.create(context, _payload(), "corr-create")
    ordinary = SecurityContext(
        TenantContext("tenant-a", "operator-2", frozenset({"staff:write"})),
        "center-1",
        frozenset({"staff:write"}),
    )
    with pytest.raises(PermissionError):
        service.reset_password(ordinary, record.staff_id, InMemorySecureNotifier(), "a@example.org", "corr")


class FailingRevokeGraph(InMemoryGraphClient):
    """Adaptador que simula un fallo crítico al revocar sesiones."""

    def request(self, method: str, path: str, json: dict[str, object] | None = None) -> dict[str, object]:
        """Falla solo en la revocación para verificar el estado parcial."""
        if method == "POST" and path.endswith("/revokeSignInSessions"):
            raise GraphOperationError(503)
        return super().request(method, path, json)


def test_retirement_keeps_partial_state_when_critical_step_fails() -> None:
    """Un fallo crítico no produce éxito global y conserva los pasos."""
    service, _, context = _services()
    graph = FailingRevokeGraph({"example.test"})
    service.users = UsersService(graph, "example.test")
    record = service.create(context, _payload(), "corr-create")
    result = StaffRetirementService(service.users, service.audit).retire(
        context,
        record.staff_id,
        record.graph_user_id,
        "baja",
        "corr-retire",
    )
    assert result.status == "partial"
    assert result.steps[-1]["status"] == "failed:503"
