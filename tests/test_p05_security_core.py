"""Pruebas negativas del Security Core P05."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.domain.contracts import TenantContext
from src.security_core.core import FilePolicy, RateLimiter, SecurityContext, TenantScopedFactory


def _context() -> SecurityContext:
    """Crea un contexto de prueba con permiso y centro concretos."""
    return SecurityContext(
        TenantContext("tenant-a", "subject-a", frozenset({"read"})),
        "center-a",
        frozenset({"read"}),
    )


def test_rbac_denies_other_tenant_and_center() -> None:
    """Ningún permiso permite cruzar tenant o centro."""
    context = _context()
    with pytest.raises(PermissionError):
        context.require("read", "tenant-b", "center-a")
    with pytest.raises(PermissionError):
        context.require("read", "tenant-a", "center-b")
    with pytest.raises(PermissionError):
        context.require("write", "tenant-a", "center-a")


def test_factory_is_tenant_scoped() -> None:
    """Una factoría devuelve instancias separadas por tenant."""
    factory = TenantScopedFactory(lambda context: {"tenant": context.tenant_id})
    first = factory.get(_context().tenant)
    second = factory.get(TenantContext("tenant-b", "subject-b", frozenset()))
    assert first is not second
    assert first["tenant"] != second["tenant"]


def test_rate_limit_and_file_policy_deny_abuse(tmp_path: Path) -> None:
    """Los límites y la política de archivos rechazan abuso común."""
    limiter = RateLimiter(1, 60)
    assert limiter.allow("tenant-a")
    assert not limiter.allow("tenant-a")
    policy = FilePolicy(tmp_path, frozenset({".pdf"}))
    with pytest.raises(PermissionError):
        policy.resolve("../secret.txt")
    with pytest.raises(PermissionError):
        policy.resolve("payload.exe")
