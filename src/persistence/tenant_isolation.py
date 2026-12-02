"""Primitivas de aislamiento multi-tenant para P02."""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from typing import Callable, Mapping
from uuid import uuid4

from src.domain.contracts import TenantContext


@dataclass(frozen=True, slots=True)
class TenantMembership:
    """Membresía de un sujeto en un tenant del plano de control."""

    subject_id: str
    tenant_id: str
    roles: frozenset[str]
    active: bool = True


@dataclass(frozen=True, slots=True)
class TenantConnectionConfig:
    """Configuración no secreta de una base segregada por tenant."""

    tenant_id: str
    database_name: str
    credential_id: str


def resolve_tenant_context(
    token_claims: Mapping[str, object],
    membership: TenantMembership,
) -> TenantContext:
    """Deriva un contexto inmutable desde claims y membresía, nunca desde headers."""
    claim_subject = token_claims.get("sub")
    claim_tenant = token_claims.get("tenant")
    if claim_subject != membership.subject_id or claim_tenant != membership.tenant_id:
        raise PermissionError("claims y membresía no corresponden")
    if not membership.active:
        raise PermissionError("membresía suspendida")
    return TenantContext(membership.tenant_id, membership.subject_id, membership.roles)


def connection_config_for(tenant_id: str) -> TenantConnectionConfig:
    """Genera una configuración determinista con credencial lógica independiente."""
    if not tenant_id.strip():
        raise ValueError("tenant_id no puede estar vacío")
    suffix = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:16]
    return TenantConnectionConfig(tenant_id, f"prisma_{suffix}", f"cred_{suffix}")


class TenantStore:
    """Almacén de prueba con una conexión SQLite independiente por tenant."""

    def __init__(self, connection_factory: Callable[..., sqlite3.Connection] = sqlite3.connect) -> None:
        """Inicializa el registro de conexiones sin compartir sesiones entre tenants."""
        self._connection_factory = connection_factory
        self._connections: dict[str, sqlite3.Connection] = {}
        self._jobs: list[tuple[str, str]] = []

    def provision(self, tenant_id: str) -> TenantConnectionConfig:
        """Aprovisiona una base aislada de forma idempotente."""
        if tenant_id not in self._connections:
            connection = self._connection_factory(":memory:")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS assets (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL)"
            )
            connection.commit()
            self._connections[tenant_id] = connection
        return connection_config_for(tenant_id)

    def write_asset(self, context: TenantContext, asset_id: str, name: str) -> None:
        """Escribe solo en la conexión correspondiente al tenant autorizado."""
        connection = self._connection(context)
        connection.execute(
            "INSERT INTO assets (id, tenant_id, name) VALUES (?, ?, ?)",
            (asset_id, context.tenant_id, name),
        )
        connection.commit()

    def read_assets(self, context: TenantContext) -> list[tuple[str, str]]:
        """Lee únicamente datos de la base segregada del contexto."""
        rows = self._connection(context).execute(
            "SELECT id, name FROM assets WHERE tenant_id = ?", (context.tenant_id,)
        )
        return list(rows)

    def export_assets(self, context: TenantContext) -> list[tuple[str, str]]:
        """Exporta el conjunto ya filtrado por la conexión del tenant."""
        return self.read_assets(context)

    def enqueue_job(self, context: TenantContext, job_id: str) -> None:
        """Encola un job ligado al tenant y evita reusar contexto ajeno."""
        self._connection(context)
        self._jobs.append((context.tenant_id, job_id))

    def run_job(self, context: TenantContext, job_id: str) -> str:
        """Ejecuta un job solo cuando su tenant coincide con el contexto."""
        if (context.tenant_id, job_id) not in self._jobs:
            raise PermissionError("job no pertenece al tenant")
        return f"{context.tenant_id}:{job_id}"

    def close(self) -> None:
        """Cierra todas las conexiones y evita sesiones reutilizadas tras el ciclo."""
        for connection in self._connections.values():
            connection.close()
        self._connections.clear()

    def _connection(self, context: TenantContext) -> sqlite3.Connection:
        """Resuelve una conexión por tenant y falla si no fue aprovisionada."""
        connection = self._connections.get(context.tenant_id)
        if connection is None:
            raise LookupError("tenant no aprovisionado")
        return connection


def create_database_password(tenant_id: str) -> str:
    """Crea un secreto de prueba no reversible para fixtures locales."""
    return uuid4().hex + hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:8]
