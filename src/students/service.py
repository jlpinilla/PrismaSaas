"""Servicio Graph/Alexia para altas de alumnado y lotes."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from src.alexia.adapter import AlexiaError, AlexiaService
from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, UsersService

MAX_BATCH_SIZE = 100


class TemporaryPasswordDelivery(Protocol):
    """Canal autorizado para entregar un secreto temporal una sola vez."""

    def deliver(self, recipient: str, password: str) -> str:
        """Entrega el secreto sin devolverlo ni registrarlo."""


class InMemoryTemporaryPasswordDelivery:
    """Canal fixture que solo devuelve una referencia de entrega."""

    def __init__(self) -> None:
        self.deliveries: list[tuple[str, str]] = []

    def deliver(self, recipient: str, password: str) -> str:
        self.deliveries.append((recipient, password))
        return f"delivery-{len(self.deliveries)}"


@dataclass
class StudentJob:
    """Estado mutable sanitizado de un lote tenant-scoped."""

    job_id: str
    tenant_id: str
    status: str
    total: int
    completed: int
    failed: int
    results: list[dict[str, Any]]
    idempotency_key: str | None
    created_at: datetime


class StudentAccountService:
    """Orquesta altas de alumnado reutilizando Graph y Alexia existentes."""

    def __init__(
        self,
        users: UsersService,
        control_plane: ControlPlane,
        audit: AuditService,
        *,
        delivery: TemporaryPasswordDelivery,
        alexia: AlexiaService | None = None,
        allowed_groups: dict[str, dict[str, set[str]]] | None = None,
    ) -> None:
        self.users = users
        self.control_plane = control_plane
        self.audit = audit
        self.delivery = delivery
        self.alexia = alexia
        self.allowed_groups = allowed_groups or {}
        self._jobs: dict[tuple[str, str], StudentJob] = {}
        self._idempotency: dict[tuple[str, str], str] = {}
        self._lock = threading.RLock()

    def _authorize(self, context: SecurityContext, permission: str, center_id: str) -> None:
        """Comprueba permisos, empresa activa, licencia y centro."""
        context.require(permission, context.tenant.tenant_id, center_id)
        try:
            self.control_plane.authorize_operation(context.tenant.tenant_id)
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error
        if not self.control_plane.check_license(context.tenant.tenant_id, "users"):
            raise PermissionError("licencia de usuarios no disponible")

    def _validate_item(self, context: SecurityContext, item: dict[str, Any]) -> str:
        """Valida dominio Graph, grupo, centro y forma mínima antes de mutar."""
        center_id = str(item.get("center_id", "")).strip()
        group_id = str(item.get("group_id", "")).strip()
        self._authorize(context, "students:write", center_id)
        if not center_id or not group_id:
            raise ValueError("centro y grupo requeridos")
        groups = self.allowed_groups.get(context.tenant.tenant_id, {}).get(center_id)
        if groups and group_id not in groups:
            raise ValueError("grupo no autorizado para el centro")
        email = str(item.get("email", "")).strip().casefold()
        domain = email.rsplit("@", 1)[-1] if "@" in email else ""
        if domain not in self.users.get_verified_domains():
            raise ValueError("dominio de correo no verificado")
        return email

    def _graph_data(self, item: dict[str, Any]) -> dict[str, Any]:
        """Mapea el alumno al contrato Graph existente, sin passwordProfile."""
        return {
            "nombre": item["name"],
            "apellido1": item["first_surname"],
            "apellido2": item.get("second_surname"),
            "correo_personal": item["email"],
            "centro_principal": {"id": item["center_id"], "codigo": item["center_id"]},
            "puesto_principal": {"id": "student", "nombre": "Alumno"},
            "puestos": [{"id": "student", "nombre": "Alumno"}],
            "relacion": "alumnado",
        }

    def create_individual(
        self,
        context: SecurityContext,
        item: dict[str, Any],
        correlation_id: str,
    ) -> dict[str, Any]:
        """Crea una cuenta y devuelve pasos sin contraseña ni payload Graph."""
        email = self._validate_item(context, item)
        data = dict(item)
        data["email"] = email
        alias = self.users.mapper.build_alias(data["name"], data["first_surname"], data.get("second_surname"))
        upn = f"{alias}@{self.users.default_domain}"
        if self.users.find_duplicate(upn, email):
            raise ValueError("usuario duplicado")
        steps: list[dict[str, str]] = [{"name": "validated", "status": "completed"}]
        try:
            created = self.users.create_user(self._graph_data(data))
            graph_id = str(created.get("id", "")).strip()
            if not graph_id:
                raise GraphOperationError(502, "Graph no devolvió identificador")
            steps.append({"name": "graph_create", "status": "completed"})
            password = data.get("temporary_password")
            if password:
                self.users.reset_password(graph_id, str(password))
                delivery_id = self.delivery.deliver(email, str(password))
                steps.append({"name": "temporary_password", "status": "completed", "delivery_id": delivery_id})
            if data.get("sync_alexia"):
                context.require("students:alexia-sync", context.tenant.tenant_id, data["center_id"])
                if self.alexia is None:
                    raise PermissionError("sin adaptador Alexia autorizado")
                alexia_result = self.alexia.update_student_email(
                    context,
                    data["center_id"],
                    data["student_id"],
                    upn,
                    correlation_id=correlation_id,
                )
                steps.append({"name": "alexia_sync", "status": alexia_result.status})
                if alexia_result.partial:
                    return {
                        "student_id": data["student_id"],
                        "graph_user_id": graph_id,
                        "upn": upn,
                        "status": "partial",
                        "steps": steps,
                    }
        except GraphOperationError as error:
            steps.append({"name": "graph", "status": f"failed:{error.status_code}"})
            raise GraphOperationError(error.status_code, "alta de alumno parcial") from error
        except AlexiaError:
            steps.append({"name": "alexia_sync", "status": "partial"})
            return {
                "student_id": data["student_id"],
                "graph_user_id": graph_id,
                "upn": upn,
                "status": "partial",
                "steps": steps,
            }
        result = {
            "student_id": data["student_id"],
            "graph_user_id": graph_id,
            "upn": upn,
            "status": "completed",
            "steps": steps,
        }
        self.audit.record(context, "student.account.created", data["student_id"], correlation_id)
        return result

    def preview(self, context: SecurityContext, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Valida y deduplica un lote sin crear cuentas ni exponer secretos."""
        if len(items) > MAX_BATCH_SIZE:
            raise ValueError("lote superior al límite permitido")
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        for item in items:
            student_id = str(item.get("student_id", "")).strip()
            try:
                email = self._validate_item(context, item)
                key = student_id.casefold() or email
                if key in seen:
                    raise ValueError("duplicado en el lote")
                seen.add(key)
                result.append({"student_id": student_id, "email": email, "status": "ready"})
            except (PermissionError, ValueError) as error:
                result.append({"student_id": student_id, "status": "rejected", "reason": str(error)})
        return result

    def start_batch(
        self,
        context: SecurityContext,
        items: list[dict[str, Any]],
        correlation_id: str,
        *,
        idempotency_key: str | None = None,
        preview: bool = False,
    ) -> StudentJob:
        """Crea un job idempotente y procesa cada fila con fallos parciales."""
        if not items:
            raise ValueError("el lote no puede estar vacío")
        if len(items) > MAX_BATCH_SIZE:
            raise ValueError("lote superior al límite permitido")
        for item in items:
            self._authorize(context, "students:write", str(item.get("center_id", "")))
        tenant = context.tenant.tenant_id
        if idempotency_key:
            with self._lock:
                existing_id = self._idempotency.get((tenant, idempotency_key))
                if existing_id:
                    return self._jobs[(tenant, existing_id)]
        job = StudentJob(
            str(uuid4()),
            tenant,
            "preview" if preview else "running",
            len(items),
            0,
            0,
            [],
            idempotency_key,
            datetime.now(timezone.utc),
        )
        with self._lock:
            self._jobs[(tenant, job.job_id)] = job
            if idempotency_key:
                self._idempotency[(tenant, idempotency_key)] = job.job_id
        if preview:
            job.results = self.preview(context, items)
            job.completed = sum(row["status"] == "ready" for row in job.results)
            job.failed = len(job.results) - job.completed
            return job
        for item in items:
            try:
                result = self.create_individual(context, item, correlation_id)
                job.completed += 1
            except (GraphOperationError, PermissionError, ValueError) as error:
                result = {
                    "student_id": str(item.get("student_id", "")),
                    "status": "failed",
                    "reason": str(error),
                }
                job.failed += 1
            job.results.append(result)
        job.status = "completed" if job.failed == 0 else "partial"
        self.audit.record(context, "student.batch.completed", job.job_id, correlation_id)
        return job

    def get_job(self, context: SecurityContext, job_id: str) -> StudentJob:
        """Lee únicamente un job del tenant autenticado."""
        context.require("students:read", context.tenant.tenant_id)
        try:
            job = self._jobs[(context.tenant.tenant_id, job_id)]
        except KeyError as error:
            raise LookupError("job no encontrado") from error
        return job

    def export_job(self, context: SecurityContext, job_id: str) -> bytes:
        """Exporta solo resultados sanitizados, nunca passwords ni payloads."""
        job = self.get_job(context, job_id)
        headers = "student_id,graph_user_id,upn,status\n"
        rows = [
            ",".join(
                self._csv(str(result.get(key, "")))
                for key in ("student_id", "graph_user_id", "upn", "status")
            )
            for result in job.results
        ]
        return (headers + "\n".join(rows) + ("\n" if rows else "")).encode("utf-8-sig")

    @staticmethod
    def _csv(value: str) -> str:
        """Neutraliza fórmulas CSV y comillas de campos exportados."""
        safe = f"'{value}" if value.startswith(("=", "+", "-", "@")) else value
        return '"' + safe.replace('"', '""') + '"'
