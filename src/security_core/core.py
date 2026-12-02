"""Controles de seguridad compartidos por API, workers y shell web."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from src.domain.contracts import TenantContext


@dataclass(frozen=True, slots=True)
class SecurityContext:
    """Contexto autenticado con tenant, centro y permisos explícitos."""

    tenant: TenantContext
    center_id: str | None
    permissions: frozenset[str]

    def require(self, permission: str, resource_tenant: str, resource_center: str | None = None) -> None:
        """Aplica denegación por defecto y evita acceso a otro tenant/centro."""
        if self.tenant.tenant_id != resource_tenant:
            raise PermissionError("tenant no autorizado")
        if self.center_id is not None and resource_center not in (None, self.center_id):
            raise PermissionError("centro no autorizado")
        if permission not in self.permissions:
            raise PermissionError("permiso insuficiente")


class AuditService:
    """Registra eventos mínimos con correlation_id sin datos sensibles."""

    def __init__(self) -> None:
        """Inicializa un registro de auditoría in-memory para pruebas."""
        self.events: list[dict[str, str]] = []

    def record(self, context: SecurityContext, action: str, resource: str, correlation_id: str) -> None:
        """Guarda actor, tenant, acción y recurso sin secretos ni payloads."""
        self.events.append(
            {
                "correlation_id": correlation_id,
                "tenant_id": context.tenant.tenant_id,
                "subject_id": context.tenant.subject_id,
                "action": action,
                "resource": resource,
            }
        )


@dataclass(frozen=True)
class SanitizedError:
    """Error público sin detalles internos ni credenciales."""

    code: str
    message: str
    correlation_id: str


class RateLimiter:
    """Límite simple por clave con ventana temporal y denegación explícita."""

    def __init__(self, limit: int, window_seconds: int, clock: Callable[[], float] = time.time) -> None:
        """Configura límites deterministas para una clave de seguridad."""
        self._limit = limit
        self._window = window_seconds
        self._clock = clock
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        """Devuelve si la petición está dentro del límite configurado."""
        now = self._clock()
        hits = [value for value in self._hits.get(key, []) if value > now - self._window]
        if len(hits) >= self._limit:
            self._hits[key] = hits
            return False
        hits.append(now)
        self._hits[key] = hits
        return True


@dataclass(frozen=True)
class SessionCookiePolicy:
    """Política segura para cookies de sesión."""

    secure: bool = True
    http_only: bool = True
    same_site: str = "Strict"


class FilePolicy:
    """Valida archivos contra una raíz permitida y extensiones explícitas."""

    def __init__(self, root: Path, extensions: frozenset[str]) -> None:
        """Configura la raíz de almacenamiento aislada."""
        self._root = root.resolve()
        self._extensions = extensions

    def resolve(self, relative_name: str) -> Path:
        """Rechaza traversal y extensiones no permitidas."""
        candidate = (self._root / relative_name).resolve()
        if self._root not in candidate.parents or candidate.suffix.lower() not in self._extensions:
            raise PermissionError("archivo no permitido")
        return candidate


class TenantScopedFactory:
    """Crea dependencias por tenant y no permite factorías sin contexto."""

    def __init__(self, builder: Callable[[TenantContext], Any]) -> None:
        """Recibe una construcción inyectable y mantiene caché segregada."""
        self._builder = builder
        self._instances: dict[str, Any] = {}

    def get(self, context: TenantContext) -> Any:
        """Devuelve una instancia exclusiva del tenant indicado."""
        if not context.tenant_id.strip():
            raise PermissionError("TenantContext requerido")
        if context.tenant_id not in self._instances:
            self._instances[context.tenant_id] = self._builder(context)
        return self._instances[context.tenant_id]


class Worker(Protocol):
    """Contrato de worker desacoplado de Qt y del framework web."""

    def run(self, context: SecurityContext, payload: dict[str, str]) -> str:
        """Ejecuta un trabajo ya autorizado y devuelve su identificador."""


def new_correlation_id() -> str:
    """Genera un identificador no sensible para trazas distribuidas."""
    return secrets.token_hex(16)
