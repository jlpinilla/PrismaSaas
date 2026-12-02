"""Pruebas de caracterización de los contratos definidos en P01."""

from __future__ import annotations

import pytest

from src.domain.contracts import TenantContext


def test_tenant_context_requires_non_empty_identity() -> None:
    """Caracteriza el rechazo obligatorio de identidades incompletas."""
    with pytest.raises(ValueError, match="tenant_id"):
        TenantContext("", "subject", frozenset())
    with pytest.raises(ValueError, match="subject_id"):
        TenantContext("tenant", "", frozenset())


def test_tenant_context_checks_explicit_permissions() -> None:
    """Caracteriza la autorización por permiso explícito y no por UI."""
    context = TenantContext("tenant", "subject", frozenset({"assets:read"}))
    assert context.allows("assets:read")
    assert not context.allows("assets:write")
