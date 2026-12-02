"""Contratos de dominio para aislar tenants e integraciones externas."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Representa el tenant validado que acompaña a cada operación backend."""

    tenant_id: str
    subject_id: str
    roles: frozenset[str]

    def __post_init__(self) -> None:
        """Rechaza identificadores vacíos y roles ambiguos en el límite de dominio."""
        if not self.tenant_id.strip():
            raise ValueError("tenant_id no puede estar vacío")
        if not self.subject_id.strip():
            raise ValueError("subject_id no puede estar vacío")
        if any(not role.strip() for role in self.roles):
            raise ValueError("roles no puede contener valores vacíos")

    def allows(self, permission: str) -> bool:
        """Comprueba un permiso explícito sin confiar en datos enviados por el cliente."""
        return permission in self.roles


class GraphDirectory(Protocol):
    """Interfaz mínima para operaciones de identidad aisladas por tenant."""

    def list_users(self, context: TenantContext) -> Sequence[dict[str, str]]:
        """Devuelve usuarios autorizados para el tenant indicado."""


class AssetInventory(Protocol):
    """Interfaz mínima para el inventario GLPI o su sustituto SaaS."""

    def list_assets(self, context: TenantContext) -> Sequence[dict[str, str]]:
        """Devuelve activos autorizados para el tenant indicado."""


class AuditSink(Protocol):
    """Interfaz de auditoría que evita mezclar datos sensibles con eventos."""

    def record(self, context: TenantContext, action: str, resource: str) -> None:
        """Registra una acción ya autorizada sobre un recurso no sensible."""
