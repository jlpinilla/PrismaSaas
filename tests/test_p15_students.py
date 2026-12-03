from __future__ import annotations

from typing import Any

import pytest

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, UsersService
from src.students.service import InMemoryTemporaryPasswordDelivery, StudentAccountService


class GraphStub:
    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}
        self.fail_names: set[str] = set()

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        if method == "GET" and path.startswith("/organization"):
            return {"value": [{"verifiedDomains": [{"name": "example.test"}]}]}
        if method == "GET" and path.startswith("/users?"):
            return {"value": list(self.users.values())}
        if method == "POST" and path == "/users" and json is not None:
            if json.get("givenName") in self.fail_names:
                raise GraphOperationError(503, "Graph unavailable")
            user_id = f"user-{len(self.users) + 1}"
            self.users[user_id] = {"id": user_id, **json}
            return self.users[user_id]
        if method == "PATCH" and path.startswith("/users/") and json is not None:
            user_id = path.split("/")[2]
            self.users.setdefault(user_id, {"id": user_id}).update(json)
            return self.users[user_id]
        raise GraphOperationError(400, "unsupported")


def build_service() -> tuple[StudentAccountService, GraphStub, InMemoryTemporaryPasswordDelivery]:
    graph = GraphStub()
    users = UsersService(graph, "example.test")
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.create_company("tenant-b", "Tenant B")
    plan = LicensePlan("students", frozenset({"users"}), {"users": 100})
    plane.assign_license(LicenseAssignment("tenant-a", plan, 9999999999))
    plane.assign_license(LicenseAssignment("tenant-b", plan, 9999999999))
    delivery = InMemoryTemporaryPasswordDelivery()
    return (
        StudentAccountService(
            users,
            plane,
            AuditService(),
            delivery=delivery,
            allowed_groups={"tenant-a": {"center-1": {"G1"}}},
        ),
        graph,
        delivery,
    )


def context(tenant: str, *permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext(tenant, "operator", scopes), None, scopes)


def item(student_id: str, name: str = "Ana", password: str | None = None) -> dict[str, Any]:
    return {
        "student_id": student_id,
        "name": name,
        "first_surname": "García",
        "second_surname": "López",
        "email": f"{student_id}@example.test",
        "center_id": "center-1",
        "group_id": "G1",
        "academic_year": "2026",
        "temporary_password": password,
        "sync_alexia": False,
    }


def test_individual_reuses_graph_and_never_returns_password() -> None:
    service, graph, delivery = build_service()
    temporary = ("x" * 8) + "A1"
    result = service.create_individual(
        context("tenant-a", "students:write"),
        item("ana", password=temporary),
        "c1",
    )
    assert result["status"] == "completed"
    assert temporary not in repr(result)
    assert delivery.deliveries == [("ana@example.test", temporary)]
    assert "passwordProfile" in repr(graph.users)


def test_batch_preview_deduplicates_without_creating_accounts() -> None:
    service, graph, _ = build_service()
    rows = service.preview(context("tenant-a", "students:write"), [item("ana"), item("ana")])
    assert [row["status"] for row in rows] == ["ready", "rejected"]
    assert graph.users == {}


def test_batch_keeps_partial_failures_and_is_idempotent() -> None:
    service, graph, _ = build_service()
    graph.fail_names.add("Fail")
    ctx = context("tenant-a", "students:write", "students:read")
    job = service.start_batch(ctx, [item("ok"), item("bad", "Fail")], "c1", idempotency_key="batch-1")
    repeated = service.start_batch(ctx, [item("ok"), item("bad", "Fail")], "c2", idempotency_key="batch-1")
    assert job.job_id == repeated.job_id
    assert job.status == "partial"
    assert job.completed == 1
    assert job.failed == 1
    exported = service.export_job(ctx, job.job_id)
    assert b"Temporary" not in exported


def test_tenant_cannot_read_foreign_job() -> None:
    service, _, _ = build_service()
    job = service.start_batch(
        context("tenant-a", "students:write"),
        [item("ana")],
        "c1",
        preview=True,
    )
    with pytest.raises(LookupError):
        service.get_job(context("tenant-b", "students:read"), job.job_id)
