from __future__ import annotations

from typing import Any

import pytest

from src.alexia.adapter import (
    AlexiaError,
    AlexiaService,
    InMemoryAlexiaTransport,
    InMemoryCredentialStore,
)
from src.alexia.models import AlexiaTenantConfig
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import UsersService


class GraphStub:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((method, path, json))
        if path.startswith("/organization"):
            return {"value": [{"verifiedDomains": [{"name": "example.test"}]}]}
        return {"id": "student-1"}


def build_service(
    responses: dict[str, bytes] | None = None,
    *,
    tenant: str = "tenant-a",
    center: str = "center-1",
    endpoint: str = "https://alexia.example/soap",
    allowed_hosts: frozenset[str] = frozenset({"alexia.example"}),
) -> tuple[AlexiaService, InMemoryAlexiaTransport]:
    plane = ControlPlane()
    plane.create_company(tenant, tenant)
    plane.assign_license(
        LicenseAssignment(tenant, LicensePlan("alexia", frozenset({"alexia"}), {"alexia": 10}), 9999999999)
    )
    transport = InMemoryAlexiaTransport(responses or {"GetAlumnos": b"<Root />"})
    users = UsersService(GraphStub(), "example.test")
    service = AlexiaService(
        plane,
        AuditService(),
        transport,
        InMemoryCredentialStore({"secret": ("code", "check")}),
        configs={
            (tenant, center): AlexiaTenantConfig(
                tenant,
                center,
                endpoint,
                "institution",
                "alexia-center",
                "secret",
                allowed_hosts,
            )
        },
        users=users,
    )
    return service, transport


def context(tenant: str, *permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext(tenant, "operator", scopes), None, scopes)


def test_students_are_normalized_deduplicated_and_center_scoped() -> None:
    service, _ = build_service(
        {
            "GetAlumnos": """
                <soap:Root xmlns:soap="urn:test">
                  <soap:Alumno><GuidAlumno>G1</GuidAlumno><GuidPersona>P1</GuidPersona>
                    <NroExpediente>100</NroExpediente><Nombre>Ana</Nombre>
                    <Apellido1>García</Apellido1><Apellido2>López</Apellido2>
                    <Email>ana@example.test</Email></soap:Alumno>
                  <Alumno><GuidAlumno>G1</GuidAlumno><Nombre>Duplicada</Nombre></Alumno>
                </soap:Root>
            """.encode("utf-8")
        }
    )
    students = service.list_students(context("tenant-a", "students:read"), "center-1", "2026", "ana")
    assert len(students) == 1
    assert students[0].student_id == "G1"
    with pytest.raises(AlexiaError, match="no configurada"):
        service.list_students(context("tenant-a", "students:read"), "center-2", "2026")


def test_xml_security_and_endpoint_allowlist_are_enforced() -> None:
    service, _ = build_service({"GetAlumnos": b"<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///secret'>]><Root />"})
    with pytest.raises(AlexiaError, match="no permitida"):
        service.list_students(context("tenant-a", "students:read"), "center-1", "2026")
    bad, _ = build_service(endpoint="http://alexia.example/soap")
    with pytest.raises(AlexiaError, match="HTTPS"):
        bad.list_students(context("tenant-a", "students:read"), "center-1", "2026")


def test_tenant_configurations_do_not_cross_and_network_errors_are_sanitized() -> None:
    service, transport = build_service({"GetAlumnos": b"<Root />"})
    with pytest.raises(AlexiaError, match="no configurada"):
        service.list_students(context("tenant-a", "students:read"), "other-center", "2026")
    transport.errors["GetAlumnos"] = ConnectionError("secret endpoint")
    with pytest.raises(AlexiaError, match="error de red"):
        service.list_students(context("tenant-a", "students:read"), "center-1", "2026")


def test_email_update_validates_domain_precedence_and_idempotency() -> None:
    service, transport = build_service({"UpdateAlumnoEmail": b"<Root><OK>true</OK></Root>"})
    writer = context("tenant-a", "students:write")
    result = service.update_student_email(
        writer,
        "center-1",
        "G1",
        "ana@example.test",
        correlation_id="c1",
    )
    repeated = service.update_student_email(
        writer,
        "center-1",
        "G1",
        "ana@example.test",
        correlation_id="c2",
    )
    assert result.code == "OK"
    assert repeated == result
    assert len(transport.calls) == 1
    with pytest.raises(ValueError, match="verificado"):
        service.update_student_email(writer, "center-1", "G2", "ana@untrusted.test", correlation_id="c3")
    assert service.update_student_email(
        writer,
        "center-1",
        "G3",
        "new@example.test",
        current_email="old@example.test",
        correlation_id="c4",
    ).code == "PRECEDENCE"
