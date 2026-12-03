from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.compliance.iso import CONTROL_CODES, IsoComplianceService
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext


def _context(tenant: str, *permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext(tenant, "auditor", scopes), None, scopes)


def test_iso_report_uses_real_evidence_and_detects_tampering() -> None:
    audit = AuditService()
    service = IsoComplianceService(audit)
    context = _context("tenant-a", "iso:read", "iso:evidence:write", "iso:write")
    evidence = service.add_evidence(
        context,
        control_code="A.5.15",
        title="Revisión de permisos",
        source="audit-events",
        content=b"evidence",
        expires_at=None,
        correlation_id="corr",
    )
    report = service.report(context)
    assert report["metrics"]["controls_total"] == len(CONTROL_CODES)
    assert report["metrics"]["controls_with_current_evidence"] == 1
    assert "percentage" not in repr(report).casefold()
    assert service.verify_evidence(context, evidence.evidence_id)
    evidence.content = b"tampered"
    assert not service.verify_evidence(context, evidence.evidence_id)


def test_iso_controls_and_evidence_are_tenant_scoped() -> None:
    service = IsoComplianceService(AuditService())
    owner = _context("tenant-a", "iso:read", "iso:evidence:write")
    other = _context("tenant-b", "iso:read")
    service.add_evidence(
        owner,
        control_code="A.8.15",
        title="Logs",
        source="api",
        content=b"hashable",
        expires_at=None,
        correlation_id="corr",
    )
    assert len(service.list_evidence(owner)) == 1
    assert service.list_evidence(other) == []
    with pytest.raises(PermissionError):
        service.report(_context("tenant-a"))


def test_iso_api_requires_auditor_scope_and_does_not_return_document_bytes() -> None:
    audit = AuditService()
    client = TestClient(create_app(audit_service=audit))
    forbidden = client.get(
        "/api/v1/iso/controls",
        headers={"Authorization": "Bearer auditor|tenant-a|staff:read"},
    )
    assert forbidden.status_code == 403

    headers = {"Authorization": "Bearer auditor|tenant-a|iso:read,iso:evidence:write"}
    content = base64.b64encode(b"policy evidence").decode()
    created = client.post(
        "/api/v1/iso/evidences",
        headers=headers,
        json={
            "control_code": "A.5.24",
            "title": "Incident plan",
            "source": "review",
            "content_base64": content,
        },
    )
    assert created.status_code == 201
    assert "content_base64" not in created.json()
    report = client.get("/api/v1/iso/reports", headers={"Authorization": headers["Authorization"]})
    assert report.status_code == 200
    assert "certificación" in report.json()["disclaimer"]
