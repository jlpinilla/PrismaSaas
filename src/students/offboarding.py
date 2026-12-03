"""Reset de contraseñas y bajas explícitas de alumnado."""

from __future__ import annotations

import csv
import io
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import uuid4

from src.assets.movements import MovementService
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, UsersService


class StudentPasswordDelivery(Protocol):
    """Canal autorizado de entrega de una contraseña temporal."""

    def deliver(self, recipient: str, password: str) -> str:
        """Entrega el secreto y devuelve solo una referencia efímera."""


class StudentOffboardingNotifier(Protocol):
    """Canal autorizado de notificación de baja."""

    def notify(self, recipient: str, student_id: str, reason: str) -> str:
        """Notifica sin ejecutar acciones Microsoft."""


class InMemoryStudentOffboardingNotifier:
    """Notifier fixture para pruebas y MVP local."""

    def __init__(self) -> None:
        self.notifications: list[tuple[str, str, str]] = []

    def notify(self, recipient: str, student_id: str, reason: str) -> str:
        self.notifications.append((recipient, student_id, reason))
        return f"notification-{len(self.notifications)}"


@dataclass
class PasswordResetJob:
    """Estado tenant-scoped sin secretos."""

    job_id: str
    tenant_id: str
    status: str
    results: list[dict[str, str]]


class StudentPasswordResetService:
    """Implementa los tres modos usando la fachada Graph común."""

    def __init__(
        self,
        users: UsersService,
        audit: AuditService,
        delivery: StudentPasswordDelivery,
        *,
        max_items: int = 100,
    ) -> None:
        self.users = users
        self.audit = audit
        self.delivery = delivery
        self.max_items = max(1, max_items)
        self._jobs: dict[tuple[str, str], PasswordResetJob] = {}
        self._lock = threading.RLock()

    def _authorize(self, context: SecurityContext, center_id: str | None = None) -> None:
        context.require("students:password-reset", context.tenant.tenant_id, center_id)

    def _find_upn(self, upn: str) -> dict[str, Any]:
        normalized = upn.strip().casefold()
        if "@" not in normalized:
            raise ValueError("UPN no válido")
        users, _ = self.users.search_users(normalized, limit=50)
        matches = [
            user for user in users if str(user.get("userPrincipalName", "")).casefold() == normalized
        ]
        if len(matches) != 1:
            raise LookupError("UPN no encontrado o ambiguo")
        return matches[0]

    def _reset_one(
        self,
        context: SecurityContext,
        upn: str,
        center_id: str | None,
        correlation_id: str,
    ) -> dict[str, str]:
        self._authorize(context, center_id)
        user = self._find_upn(upn)
        graph_id = str(user.get("id", "")).strip()
        if not graph_id:
            raise ValueError("usuario Graph sin identificador")
        password = secrets.token_urlsafe(18)
        self.users.reset_password(graph_id, password)
        delivery_id = self.delivery.deliver(upn, password)
        self.users.revoke_sessions(graph_id)
        result = {"upn": upn.casefold(), "status": "completed", "delivery_id": delivery_id}
        self.audit.record(context, "student.password_reset", upn.casefold(), correlation_id)
        return result

    def reset_individual(
        self, context: SecurityContext, upn: str, center_id: str | None, correlation_id: str
    ) -> PasswordResetJob:
        return self._run(context, [upn], center_id, correlation_id)

    def reset_group(
        self, context: SecurityContext, group_id: str, center_id: str | None, correlation_id: str
    ) -> PasswordResetJob:
        self._authorize(context, center_id)
        if not group_id.strip():
            raise ValueError("grupo requerido")
        users, _ = self.users.search_users(group_id.strip(), limit=self.max_items)
        members = [
            str(user.get("userPrincipalName", "")).strip()
            for user in users
            if group_id.casefold() in str(user.get("department", "")).casefold()
            or group_id.casefold() in str(user.get("employeeId", "")).casefold()
        ]
        if not members:
            raise LookupError("grupo sin alumnado localizado")
        return self._run(context, members, center_id, correlation_id)

    def reset_csv(
        self, context: SecurityContext, content: bytes, center_id: str | None, correlation_id: str
    ) -> PasswordResetJob:
        self._authorize(context, center_id)
        if len(content) > 2 * 1024 * 1024:
            raise ValueError("archivo superior al límite")
        try:
            text = content.decode("utf-8-sig")
            rows = csv.DictReader(io.StringIO(text))
        except (UnicodeDecodeError, csv.Error) as error:
            raise ValueError("Excel/CSV no válido") from error
        if not rows.fieldnames or "upn" not in {field.strip().casefold() for field in rows.fieldnames}:
            raise ValueError("la columna UPN es obligatoria")
        values: list[str] = []
        seen: set[str] = set()
        for row in rows:
            raw = next((value for key, value in row.items() if key and key.strip().casefold() == "upn"), "")
            upn = str(raw or "").strip()
            if not upn or upn.startswith(("=", "+", "-", "@")):
                raise ValueError("UPN con fórmula o valor inválido")
            key = upn.casefold()
            if key in seen:
                raise ValueError("UPN duplicado en el archivo")
            seen.add(key)
            values.append(upn)
        if not values or len(values) > self.max_items:
            raise ValueError("número de UPN fuera de límites")
        return self._run(context, values, center_id, correlation_id)

    def _run(
        self, context: SecurityContext, upns: list[str], center_id: str | None, correlation_id: str
    ) -> PasswordResetJob:
        if not upns or len(upns) > self.max_items:
            raise ValueError("número de UPN fuera de límites")
        job = PasswordResetJob(str(uuid4()), context.tenant.tenant_id, "running", [])
        for upn in upns:
            try:
                job.results.append(self._reset_one(context, upn, center_id, correlation_id))
            except (GraphOperationError, LookupError, PermissionError, ValueError) as error:
                job.results.append({"upn": upn.casefold(), "status": "failed", "reason": str(error)})
        job.status = "completed" if all(item["status"] == "completed" for item in job.results) else "partial"
        with self._lock:
            self._jobs[(job.tenant_id, job.job_id)] = job
        return job

    def get_job(self, context: SecurityContext, job_id: str) -> PasswordResetJob:
        context.require("students:password-reset", context.tenant.tenant_id)
        try:
            return self._jobs[(context.tenant.tenant_id, job_id)]
        except KeyError as error:
            raise LookupError("trabajo de reset no encontrado") from error


@dataclass
class OffboardingRecord:
    """Máquina de estados de baja con notificación separada."""

    student_id: str
    tenant_id: str
    status: str
    steps: list[dict[str, str]]


class StudentOffboardingService:
    """Coordina baja Graph y devoluciones reutilizando MovementService."""

    def __init__(
        self,
        users: UsersService,
        movements: MovementService,
        notifier: StudentOffboardingNotifier,
        audit: AuditService,
    ) -> None:
        self.users = users
        self.movements = movements
        self.notifier = notifier
        self.audit = audit
        self._records: dict[tuple[str, str], OffboardingRecord] = {}
        self._lock = threading.RLock()

    def run(
        self,
        context: SecurityContext,
        student_id: str,
        *,
        action: str,
        upn: str,
        graph_user_id: str | None,
        center_id: str,
        reason: str,
        asset_ids: list[str],
        correlation_id: str,
    ) -> OffboardingRecord:
        context.require("students:offboarding", context.tenant.tenant_id, center_id)
        if action not in {"notify", "execute"}:
            raise ValueError("acción de baja no válida")
        key = (context.tenant.tenant_id, student_id)
        with self._lock:
            record = self._records.get(key) or OffboardingRecord(student_id, key[0], "pending", [])
            self._records[key] = record
        if action == "notify":
            notification_id = self.notifier.notify(upn, student_id, reason)
            record.steps.append({"name": "notification", "status": "completed", "reference": notification_id})
            record.status = "notified"
            self.audit.record(context, "student.offboarding.notified", student_id, correlation_id)
            return record
        context.require("students:offboarding:execute", context.tenant.tenant_id, center_id)
        if record.status not in {"notified", "partial"}:
            raise ValueError("la baja debe notificarse antes de ejecutar acciones")
        resolved_id = graph_user_id or str(self._find_upn(upn).get("id", "")).strip()
        if not resolved_id:
            raise ValueError("usuario Graph sin identificador")
        try:
            self.users.set_enabled(resolved_id, False)
            record.steps.append({"name": "disable_account", "status": "completed"})
            self.users.revoke_sessions(resolved_id)
            record.steps.append({"name": "revoke_sessions", "status": "completed"})
        except GraphOperationError as error:
            record.steps.append({"name": "microsoft_action", "status": f"failed:{error.status_code}"})
            record.status = "partial"
            return record
        for asset_id in asset_ids:
            movement = self.movements.create(
                context,
                asset_id=asset_id,
                movement_type="return",
                user_id=student_id,
                center_id=center_id,
                accessories=[],
                incident_ids=[],
                correlation_id=correlation_id,
            )
            record.steps.append({"name": f"return:{asset_id}", "status": movement.state})
            if movement.state != "completed" and movement.state != "document_ready":
                record.status = "partial"
                return record
        record.status = "completed"
        self.audit.record(context, "student.offboarding.completed", student_id, correlation_id)
        return record

    def _find_upn(self, upn: str) -> dict[str, Any]:
        users, _ = self.users.search_users(upn, limit=50)
        matches = [user for user in users if str(user.get("userPrincipalName", "")).casefold() == upn.casefold()]
        if len(matches) != 1:
            raise LookupError("UPN no encontrado o ambiguo")
        return matches[0]

    def get(self, context: SecurityContext, student_id: str) -> OffboardingRecord:
        context.require("students:offboarding", context.tenant.tenant_id)
        try:
            return self._records[(context.tenant.tenant_id, student_id)]
        except KeyError as error:
            raise LookupError("baja no encontrada") from error

    def list(self, context: SecurityContext) -> list[OffboardingRecord]:
        """Devuelve el reporte de bajas del tenant sin datos operativos sensibles."""
        context.require("students:offboarding", context.tenant.tenant_id)
        return [
            record
            for (tenant_id, _), record in self._records.items()
            if tenant_id == context.tenant.tenant_id
        ]
