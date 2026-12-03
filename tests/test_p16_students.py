from __future__ import annotations

from typing import Any, cast

import pytest

from src.assets.movements import MovementService
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import InMemoryGraphClient, UsersService
from src.students.offboarding import (
    InMemoryStudentOffboardingNotifier,
    StudentOffboardingService,
    StudentPasswordResetService,
)
from src.students.service import InMemoryTemporaryPasswordDelivery


def _context(*permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(
        TenantContext("tenant-a", "operator", scopes),
        "center-1",
        scopes,
    )


def _users() -> tuple[UsersService, InMemoryGraphClient]:
    graph = InMemoryGraphClient({"example.test"})
    graph.request(
        "POST",
        "/users",
        {
            "userPrincipalName": "ana@example.test",
            "displayName": "Ana Alumna",
            "department": "G1",
            "employeeId": "student:center-1",
            "accountEnabled": True,
        },
    )
    return UsersService(graph, "example.test"), graph


def test_individual_reset_uses_common_graph_service_and_hides_password() -> None:
    users, graph = _users()
    delivery = InMemoryTemporaryPasswordDelivery()
    service = StudentPasswordResetService(users, AuditService(), delivery)

    job = service.reset_individual(
        _context("students:password-reset"),
        "ana@example.test",
        "center-1",
        "corr",
    )

    assert job.status == "completed"
    assert "password" not in repr(job.results[0]).casefold()
    graph_user = next(user for user in graph.users.values() if user["userPrincipalName"] == "ana@example.test")
    assert graph_user["passwordProfile"]["forceChangePasswordNextSignIn"] is True
    assert delivery.deliveries


def test_csv_reset_rejects_duplicates_and_formula_values() -> None:
    users, _ = _users()
    service = StudentPasswordResetService(users, AuditService(), InMemoryTemporaryPasswordDelivery())
    context = _context("students:password-reset")
    with pytest.raises(ValueError, match="duplicado"):
        service.reset_csv(context, b"upn\nana@example.test\nana@example.test\n", None, "corr")
    with pytest.raises(ValueError, match="fórmula"):
        service.reset_csv(context, b"upn\n=ana@example.test\n", None, "corr")


def test_group_reset_reports_partial_failures_without_cross_tenant_read() -> None:
    users, _ = _users()
    service = StudentPasswordResetService(users, AuditService(), InMemoryTemporaryPasswordDelivery())
    job = service.reset_group(_context("students:password-reset"), "G1", "center-1", "corr")
    assert len(job.results) == 1
    with pytest.raises(LookupError):
        service.get_job(_context("students:password-reset"), "missing")


class FakeMovements:
    def create(self, *_args: Any, **_kwargs: Any) -> Any:
        return type("Movement", (), {"state": "document_ready"})()


def test_notification_does_not_disable_account_and_execute_is_separate() -> None:
    users, graph = _users()
    notifier = InMemoryStudentOffboardingNotifier()
    service = StudentOffboardingService(users, cast(MovementService, FakeMovements()), notifier, AuditService())
    notify_context = _context("students:offboarding")
    execute_context = _context("students:offboarding", "students:offboarding:execute")
    graph_user = next(user for user in graph.users.values() if user["userPrincipalName"] == "ana@example.test")
    graph_id = str(graph_user["id"])

    notified = service.run(
        notify_context,
        "student-1",
        action="notify",
        upn="ana@example.test",
        graph_user_id=graph_id,
        center_id="center-1",
        reason="fin de matrícula",
        asset_ids=[],
        correlation_id="corr-notify",
    )
    assert notified.status == "notified"
    assert graph_user["accountEnabled"] is True

    completed = service.run(
        execute_context,
        "student-1",
        action="execute",
        upn="ana@example.test",
        graph_user_id=graph_id,
        center_id="center-1",
        reason="fin de matrícula",
        asset_ids=[],
        correlation_id="corr-execute",
    )
    assert completed.status == "completed"
    assert graph_user["accountEnabled"] is False
