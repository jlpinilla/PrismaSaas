from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.domain.contracts import TenantContext
from src.security_core.core import AuditPersistenceError, AuditService, SecurityContext


def _context(tenant: str = "tenant-a", *permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext(tenant, "operator", scopes), None, scopes)


def test_audit_events_are_sanitized_and_chain_tampering_is_detected() -> None:
    audit = AuditService()
    context = _context("tenant-a", "audit:read")
    audit.record(context, "student.password_reset", "student-1", "corr-1")
    audit.record_event(
        tenant_id="tenant-a",
        actor_id="operator",
        action="export.completed",
        target="password-profile",
        result="completed",
        correlation_id="corr-2",
    )

    events, next_cursor = audit.query(context, limit=1)
    assert len(events) == 1
    assert next_cursor == 1
    assert audit.export(context).count(b"password") == 0
    assert audit.verify_integrity()

    audit._events[0] = replace(audit._events[0], target="tampered")
    assert not audit.verify_integrity()


def test_audit_persistence_is_fail_closed_for_critical_events() -> None:
    audit = AuditService()
    audit.inject_failure()
    with pytest.raises(AuditPersistenceError):
        audit.record(_context(), "critical.operation", "resource", "corr")
    assert audit.events == ()

    safe = AuditService(failure_mode="fail_safe")
    safe.inject_failure()
    safe.record(_context(), "noncritical.operation", "resource", "corr")
    assert len(safe.events) == 1


def test_api_audit_query_and_export_are_tenant_scoped() -> None:
    audit = AuditService()
    client = TestClient(create_app(audit_service=audit))
    headers = {"Authorization": "Bearer operator|tenant-a|audit:read"}

    response = client.get("/api/v1/audit-events", headers=headers)
    assert response.status_code == 200
    assert response.json()["items"]

    export = client.get("/api/v1/audit-events/export", headers=headers)
    assert export.status_code == 200
    assert b"correlation_id" in export.content

    forbidden = client.get(
        "/api/v1/audit-events",
        headers={"Authorization": "Bearer operator|tenant-b|audit:read"},
    )
    assert forbidden.status_code == 200
    assert all(item["tenant_id"] == "tenant-b" for item in forbidden.json()["items"])
