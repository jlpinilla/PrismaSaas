from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.nfc.service import BLOCKED, FREE, NfcService
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, UsersService


class GraphStub:
    def __init__(self, fail_patch: bool = False) -> None:
        self.fail_patch = fail_patch
        self.calls: list[tuple[str, str, dict | None]] = []

    def request(self, method: str, path: str, json: dict | None = None) -> dict:
        self.calls.append((method, path, json))
        if self.fail_patch and method == "PATCH":
            raise GraphOperationError(403, "Graph denied")
        return {"id": "employee-1"}


def build_service(graph: GraphStub | None = None) -> NfcService:
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.create_company("tenant-b", "Tenant B")
    plan = LicensePlan("nfc", frozenset({"nfc"}), {"nfc": 100})
    plane.assign_license(LicenseAssignment("tenant-a", plan, 9999999999))
    plane.assign_license(LicenseAssignment("tenant-b", plan, 9999999999))
    users = UsersService(graph or GraphStub(), "example.test")
    return NfcService(
        plane,
        AuditService(),
        tenant_keys={"tenant-a": b"tenant-a-secret", "tenant-b": b"tenant-b-secret"},
        centers={"tenant-a": {"center-1"}, "tenant-b": {"center-1"}},
        users=users,
    )


def context(tenant: str, *permissions: str) -> SecurityContext:
    scopes = frozenset(permissions)
    return SecurityContext(TenantContext(tenant, "operator", scopes), None, scopes)


def test_uid_is_hmac_only_and_logical_clones_are_rejected() -> None:
    service = build_service()
    ctx = context("tenant-a", "nfc:write", "nfc:read", "nfc:manage")
    card = service.register(ctx, "04:AB:CD:EF", "center-1", "c")
    assert card.uid_hmac != "04:AB:CD:EF"
    assert "04abcdef" not in repr(card)
    with pytest.raises(ValueError, match="duplicada"):
        service.register(ctx, "04abcdef", "center-1", "c")
    assert service.read(ctx, "04:ab:cd:ef", "c")["authentication"] is False


def test_assignment_is_atomic_under_concurrency_and_requires_release() -> None:
    service = build_service()
    ctx = context("tenant-a", "nfc:write", "nfc:read", "nfc:manage")
    card = service.register(ctx, "AABBCC", "center-1", "c")

    def assign() -> str:
        try:
            service.assign(ctx, card.card_id, "employee-1", "c")["status"]
            return "completed"
        except ValueError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: assign(), range(2)))
    assert results.count("completed") == 1
    with pytest.raises(ValueError, match="desasocie"):
        service.set_state(ctx, card.card_id, BLOCKED, "c")
    service.unassign(ctx, card.card_id, "c")
    assert service.set_state(ctx, card.card_id, BLOCKED, "c")["state"] == BLOCKED


def test_graph_denial_does_not_create_local_association() -> None:
    service = build_service(GraphStub(fail_patch=True))
    ctx = context("tenant-a", "nfc:write", "nfc:manage", "nfc:read")
    card = service.register(ctx, "AABBCC", "center-1", "c")
    with pytest.raises(GraphOperationError, match="no persistida"):
        service.assign(ctx, card.card_id, "employee-1", "c", sync_graph=True)
    assert service.list(ctx, state=FREE)[0]["employee_id"] is None


def test_tenant_isolation_rejects_foreign_card() -> None:
    service = build_service()
    first = context("tenant-a", "nfc:write")
    second = context("tenant-b", "nfc:write")
    card = service.register(first, "AABBCC", "center-1", "c")
    with pytest.raises(LookupError):
        service.assign(second, card.card_id, "employee-1", "c")
