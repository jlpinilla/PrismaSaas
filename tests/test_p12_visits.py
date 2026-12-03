from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, SecurityContext
from src.visits.service import VisitService


def build_service() -> VisitService:
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.create_company("tenant-b", "Tenant B")
    plan = LicensePlan("visits", frozenset({"visits"}), {"visits": 100})
    plane.assign_license(LicenseAssignment("tenant-a", plan, 9999999999))
    plane.assign_license(LicenseAssignment("tenant-b", plan, 9999999999))
    return VisitService(
        plane,
        AuditService(),
        centers={"tenant-a": {"center-1"}, "tenant-b": {"center-1"}},
        retention=timedelta(days=1),
        excessive_stay=timedelta(hours=1),
    )


def context(tenant: str, *permissions: str) -> SecurityContext:
    return SecurityContext(
        TenantContext(tenant, "operator", frozenset(permissions)),
        None,
        frozenset(permissions),
    )


def test_card_is_atomic_under_concurrent_visits() -> None:
    service = build_service()
    ctx = context("tenant-a", "visits:write")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def create() -> str:
        try:
            return service.create(
                ctx,
                visitor_name="Visitor",
                identity_document="12345678Z",
                identity_type="DNI",
                host_id="host",
                reason="meeting",
                center_id="center-1",
                card_id="card-1",
                correlation_id="c",
                now=start,
            ).visit_id
        except ValueError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: create(), range(2)))
    assert sum(result == "tarjeta ocupada" for result in results) == 1


def test_double_checkout_and_cross_tenant_are_rejected() -> None:
    service = build_service()
    writer = context("tenant-a", "visits:write")
    other = context("tenant-b", "visits:write")
    visit = service.create(
        writer,
        visitor_name="Visitor",
        identity_document="X1234567L",
        identity_type="NIE",
        host_id="host",
        reason="delivery",
        center_id="center-1",
        card_id="card-1",
        correlation_id="c",
    )
    with pytest.raises(LookupError):
        service.checkout(other, visit.visit_id, "card-1", "c")
    service.checkout(writer, visit.visit_id, "card-1", "c")
    with pytest.raises(ValueError, match="ya tiene salida"):
        service.checkout(writer, visit.visit_id, "card-1", "c")


def test_overdue_and_retention_do_not_store_document() -> None:
    service = build_service()
    ctx = context("tenant-a", "visits:write", "visits:read", "visits:export")
    old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    visit = service.create(
        ctx,
        visitor_name="Visitor",
        identity_document="12345678Z",
        identity_type="DNI",
        host_id="host",
        reason="meeting",
        center_id="center-1",
        card_id="card-1",
        correlation_id="c",
        now=old,
    )
    assert visit.identity_hash != "12345678Z"
    assert service.overdue(ctx, old + timedelta(hours=2))[0]["alerts"] == ["excessive_stay"]
    service.checkout(ctx, visit.visit_id, "card-1", "c", old + timedelta(hours=3))
    assert service.purge_expired(old + timedelta(days=2)) == 1
    assert service.list(ctx) == []


def test_tenant_isolation_and_export_formula_mitigation() -> None:
    service = build_service()
    writer = context("tenant-a", "visits:write")
    reader = context("tenant-a", "visits:read", "visits:export")
    visit = service.create(
        writer,
        visitor_name="=formula",
        identity_document="12345678Z",
        identity_type="DNI",
        host_id="host",
        reason="meeting",
        center_id="center-1",
        card_id="card-1",
        correlation_id="c",
    )
    assert visit.visit_id
    assert service.list(context("tenant-b", "visits:read")) == []
    assert b"'=formula" in service.export_csv(reader)
