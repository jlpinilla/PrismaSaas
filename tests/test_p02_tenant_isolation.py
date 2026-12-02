"""Pruebas negativas de aislamiento, rollback lógico y jobs cruzados."""

from __future__ import annotations

import pytest

from src.domain.contracts import TenantContext
from src.persistence.tenant_isolation import (
    TenantMembership,
    TenantStore,
    connection_config_for,
    resolve_tenant_context,
)


def _contexts() -> tuple[TenantContext, TenantContext]:
    """Crea dos tenants ficticios con sujetos y permisos independientes."""
    first = resolve_tenant_context(
        {"sub": "user-a", "tenant": "tenant-a"},
        TenantMembership("user-a", "tenant-a", frozenset({"assets:write"})),
    )
    second = resolve_tenant_context(
        {"sub": "user-b", "tenant": "tenant-b"},
        TenantMembership("user-b", "tenant-b", frozenset({"assets:write"})),
    )
    return first, second


def test_tenants_have_distinct_credentials_and_databases() -> None:
    """Verifica que el aprovisionamiento no comparte credenciales lógicas."""
    first = connection_config_for("tenant-a")
    second = connection_config_for("tenant-b")
    assert first.database_name != second.database_name
    assert first.credential_id != second.credential_id


def test_read_write_and_export_cannot_cross_tenants() -> None:
    """Comprueba aislamiento en lectura, escritura y exportación."""
    first, second = _contexts()
    store = TenantStore()
    store.provision(first.tenant_id)
    store.provision(second.tenant_id)
    store.write_asset(first, "asset-a", "A")
    assert store.read_assets(second) == []
    assert store.export_assets(second) == []
    with pytest.raises(PermissionError):
        store.run_job(second, "job-a")
    store.close()


def test_jobs_are_bound_to_their_tenant() -> None:
    """Impide que un worker reutilice un job de otro tenant."""
    first, second = _contexts()
    store = TenantStore()
    store.provision(first.tenant_id)
    store.provision(second.tenant_id)
    store.enqueue_job(first, "job-a")
    assert store.run_job(first, "job-a") == "tenant-a:job-a"
    with pytest.raises(PermissionError):
        store.run_job(second, "job-a")
    store.close()


def test_token_and_membership_must_match() -> None:
    """Rechaza la suplantación mediante claims incompatibles."""
    with pytest.raises(PermissionError):
        resolve_tenant_context(
            {"sub": "user-a", "tenant": "tenant-b"},
            TenantMembership("user-a", "tenant-a", frozenset()),
        )
