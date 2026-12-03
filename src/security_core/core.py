"""Controles de seguridad compartidos por API, workers y shell web."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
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


class AuditPersistenceError(RuntimeError):
    """Indica que no se pudo persistir un evento de auditoría."""


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Evento de auditoría con encadenamiento de integridad."""

    event_id: str
    tenant_id: str
    actor_id: str
    action: str
    target: str
    result: str
    correlation_id: str
    occurred_at: str
    previous_hash: str
    integrity_hash: str


class AuditEventService:
    """Motor append-only, tenant-scoped y fail-closed para operaciones críticas."""

    _sensitive_tokens = (
        "password",
        "secret",
        "token",
        "credential",
        "biometric",
        "photo",
        "payload",
        "content",
    )

    def __init__(self, *, failure_mode: str = "fail_closed") -> None:
        """Inicializa almacenamiento efímero; el adaptador persistente es sustituible."""
        if failure_mode not in {"fail_closed", "fail_safe"}:
            raise ValueError("política de auditoría no válida")
        self.failure_mode = failure_mode
        self._events: list[AuditEvent] = []
        self._legacy_events: list[dict[str, str]] = []
        self._next_failure: Exception | None = None

    @property
    def events(self) -> tuple[dict[str, str], ...]:
        """Expone una vista inmutable de compatibilidad."""
        return tuple(dict(event) for event in self._legacy_events)

    def inject_failure(self, error: Exception | None = None) -> None:
        """Permite probar la política de fallo sin depender de una base externa."""
        self._next_failure = error or AuditPersistenceError("persistencia de auditoría no disponible")

    def record_event(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        action: str,
        target: str,
        result: str,
        correlation_id: str,
        critical: bool = True,
    ) -> AuditEvent:
        """Registra solo campos sanitizados y encadena el hash del evento anterior."""
        if self._next_failure is not None:
            error = self._next_failure
            self._next_failure = None
            if critical and self.failure_mode == "fail_closed":
                raise AuditPersistenceError("persistencia de auditoría fallida") from error
        sanitized_target = self._sanitize_text(target)
        previous_hash = self._events[-1].integrity_hash if self._events else ""
        event_data = {
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "action": self._sanitize_text(action),
            "target": sanitized_target,
            "result": self._sanitize_text(result),
            "correlation_id": correlation_id,
            "previous_hash": previous_hash,
        }
        integrity_hash = hashlib.sha256(self._canonical(event_data)).hexdigest()
        event = AuditEvent(
            event_id=secrets.token_hex(16),
            occurred_at=datetime.now(timezone.utc).isoformat(),
            integrity_hash=integrity_hash,
            **event_data,
        )
        self._events.append(event)
        self._legacy_events.append(
            {
                "event_id": event.event_id,
                "correlation_id": event.correlation_id,
                "tenant_id": event.tenant_id,
                "subject_id": event.actor_id,
                "action": event.action,
                "resource": event.target,
                "result": event.result,
                "occurred_at": event.occurred_at,
                "integrity_hash": event.integrity_hash,
            }
        )
        return event

    def record(self, context: SecurityContext, action: str, resource: str, correlation_id: str) -> None:
        """Mantiene la fachada histórica y registra una operación completada."""
        self.record_event(
            tenant_id=context.tenant.tenant_id,
            actor_id=context.tenant.subject_id,
            action=action,
            target=resource,
            result="completed",
            correlation_id=correlation_id,
        )

    def query(
        self,
        context: SecurityContext,
        *,
        limit: int = 50,
        cursor: int = 0,
        action: str | None = None,
    ) -> tuple[list[AuditEvent], int | None]:
        """Consulta una página del tenant sin permitir modificar eventos."""
        context.require("audit:read", context.tenant.tenant_id)
        bounded = max(1, min(limit, 100))
        events = [
            event
            for event in self._events
            if event.tenant_id == context.tenant.tenant_id and (action is None or event.action == action)
        ]
        page = events[max(0, cursor) : max(0, cursor) + bounded]
        next_cursor = cursor + bounded if cursor + bounded < len(events) else None
        return page, next_cursor

    def export(self, context: SecurityContext, *, limit: int = 100) -> bytes:
        """Exporta solo campos sanitizados y autorizados del tenant."""
        events, _ = self.query(context, limit=limit)
        lines = ["event_id,occurred_at,actor_id,action,target,result,correlation_id,integrity_hash"]
        for event in events:
            values = (
                event.event_id,
                event.occurred_at,
                event.actor_id,
                event.action,
                event.target,
                event.result,
                event.correlation_id,
                event.integrity_hash,
            )
            lines.append(",".join(self._csv(value) for value in values))
        return ("\n".join(lines) + "\n").encode("utf-8-sig")

    def verify_integrity(self) -> bool:
        """Comprueba la cadena completa y detecta manipulación de eventos."""
        previous_hash = ""
        for event in self._events:
            data = {
                "tenant_id": event.tenant_id,
                "actor_id": event.actor_id,
                "action": event.action,
                "target": event.target,
                "result": event.result,
                "correlation_id": event.correlation_id,
                "previous_hash": previous_hash,
            }
            if event.previous_hash != previous_hash or event.integrity_hash != hashlib.sha256(
                self._canonical(data)
            ).hexdigest():
                return False
            previous_hash = event.integrity_hash
        return True

    def count_for_tenant(self, tenant_id: str) -> int:
        """Devuelve procedencia agregada para servicios de cumplimiento internos."""
        return sum(event.tenant_id == tenant_id for event in self._events)

    @classmethod
    def _sanitize_text(cls, value: str) -> str:
        """Evita que nombres de campos sensibles entren en objetivos o resultados."""
        text = " ".join(str(value).split())
        lowered = text.casefold()
        if any(token in lowered for token in cls._sensitive_tokens):
            return "[redacted]"
        return text[:200]

    @staticmethod
    def _canonical(value: dict[str, str]) -> bytes:
        return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()

    @staticmethod
    def _csv(value: str) -> str:
        return '"' + value.replace('"', '""') + '"'


class AuditService(AuditEventService):
    """Nombre histórico compatible con el motor transversal P17."""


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
