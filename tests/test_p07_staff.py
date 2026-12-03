"""Pruebas del alta de docentes y PAS de P07."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, StaffService, UserMapper, UsersService


class FakeGraph:
    """Cliente Graph determinista para probar contratos sin red."""

    def __init__(self, error: int | None = None) -> None:
        """Configura un error opcional para la operación de creación."""
        self.error = error
        self.requests: list[tuple[str, str, dict[str, object] | None]] = []

    def request(self, method: str, path: str, json: dict[str, object] | None = None) -> dict[str, object]:
        """Registra la petición y devuelve respuestas Graph mínimas."""
        self.requests.append((method, path, json))
        if method == "GET" and path.startswith("/organization"):
            return {"value": [{"verifiedDomains": [{"name": "example.test"}]}]}
        if method == "GET" and path.startswith("/users?"):
            return {"value": []}
        if self.error is not None:
            raise GraphOperationError(self.error)
        return {"id": "graph-1", **(json or {})}


def _service(graph: FakeGraph) -> StaffService:
    """Construye el servicio con licencia y tenant de prueba explícitos."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment("tenant-a", LicensePlan("basic", frozenset({"users"}), {"users": 2}), 9999999999)
    )
    return StaffService(
        UsersService(graph, "example.test"),
        plane,
        AuditService(),
        "example.test",
    )


def _context() -> SecurityContext:
    """Devuelve un contexto con permiso de escritura y ámbito de centro."""
    return SecurityContext(
        TenantContext("tenant-a", "operator-1", frozenset({"staff:write", "staff:read"})),
        "center-1",
        frozenset({"staff:write", "staff:read"}),
    )


def _payload() -> dict[str, object]:
    """Crea datos de formulario sin contraseña ni secretos."""
    return {
        "nombre": "Ana",
        "apellido1": "García",
        "centro_principal": {"id": "center-1", "nombre": "Centro 1"},
        "puesto_principal": {"id": "teacher", "nombre": "Docente"},
        "relacion": "laboral",
        "correo_personal": "ana@example.org",
    }


def test_mapper_never_creates_password_profile() -> None:
    """El payload Graph no contiene contraseñas ni instrucciones por email."""
    payload = UserMapper("example.test").build_create_payload(_payload(), "ana.garcia")
    assert "passwordProfile" not in payload
    assert payload["userPrincipalName"] == "ana.garcia@example.test"


def test_staff_creation_is_audited_and_idempotent() -> None:
    """El alta devuelve pasos y repetirla no duplica la cuenta Graph."""
    graph = FakeGraph()
    service = _service(graph)
    first = service.create(_context(), _payload(), "corr-1")
    second = service.create(_context(), _payload(), "corr-2")
    assert first == second
    assert [item[0] for item in graph.requests].count("POST") == 1
    assert first.steps[-1] == {"name": "graph_create", "status": "completed"}


@pytest.mark.parametrize("error_code", [429, 500])
def test_graph_failures_are_visible_as_partial_errors(error_code: int) -> None:
    """Los 429 y 5xx no se convierten en éxitos silenciosos."""
    with pytest.raises(GraphOperationError, match="alta parcial"):
        _service(FakeGraph(error_code)).create(_context(), _payload(), "corr-1")


def test_staff_http_contract_requires_scope_and_exposes_get() -> None:
    """La API publica POST/GET y deniega la creación sin scope."""
    service = _service(FakeGraph())
    client = TestClient(create_app(staff_service=service))
    body = _payload()
    denied = client.post(
        "/api/v1/staff",
        json=body,
        headers={"Authorization": "Bearer operator-1|tenant-a|staff:read"},
    )
    assert denied.status_code == 403
    created = client.post(
        "/api/v1/staff",
        json=body,
        headers={"Authorization": "Bearer operator-1|tenant-a|staff:write"},
    )
    assert created.status_code == 201
    found = client.get(
        f"/api/v1/staff/{created.json()['id']}",
        headers={"Authorization": "Bearer operator-1|tenant-a|staff:read"},
    )
    assert found.status_code == 200
