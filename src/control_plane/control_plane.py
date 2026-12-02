"""Servicios del plano de control, RBAC de plataforma y licencias."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Company:
    """Empresa del plano de control sin datos operativos embebidos."""

    company_id: str
    name: str
    status: str = "ACTIVE"
    onboarding_state: str = "PENDING"
    centers: set[str] = field(default_factory=set)
    administrators: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class LicensePlan:
    """Plan de módulos y cuotas aplicable a una empresa."""

    plan_id: str
    modules: frozenset[str]
    quotas: dict[str, int]


@dataclass(frozen=True)
class LicenseAssignment:
    """Asignación de licencia con vigencia explícita."""

    company_id: str
    plan: LicensePlan
    expires_at: float


@dataclass(frozen=True)
class BreakGlassApproval:
    """Autorización temporal y auditable de soporte excepcional."""

    approval_id: str
    company_id: str
    approver: str
    expires_at: float
    reason: str


class ControlPlane:
    """Administra empresas y licencias sin acceso operativo implícito."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        """Inicializa estado de control y auditoría sin clientes globales."""
        self._clock = clock
        self._companies: dict[str, Company] = {}
        self._licenses: dict[str, LicenseAssignment] = {}
        self._approvals: dict[str, BreakGlassApproval] = {}
        self.audit_log: list[tuple[str, str, str]] = []

    def create_company(self, company_id: str, name: str) -> Company:
        """Da de alta una empresa sin crear acceso a datos operativos."""
        if company_id in self._companies:
            raise ValueError("empresa ya existente")
        company = Company(company_id, name)
        self._companies[company_id] = company
        self._audit("company.created", company_id, "control-plane")
        return company

    def edit_company(self, company_id: str, name: str) -> None:
        """Actualiza metadatos de empresa activa o suspendida."""
        self._company(company_id).name = name
        self._audit("company.edited", company_id, "control-plane")

    def suspend_company(self, company_id: str) -> None:
        """Suspende nuevas operaciones sin borrar evidencias ni configuración."""
        company = self._company(company_id)
        company.status = "SUSPENDED"
        self._audit("company.suspended", company_id, "control-plane")

    def soft_delete_company(self, company_id: str) -> None:
        """Marca una baja lógica preservando auditoría y referencias."""
        company = self._company(company_id)
        company.status = "DELETED"
        self._audit("company.deleted", company_id, "control-plane")

    def authorize_operation(self, company_id: str) -> None:
        """Bloquea operaciones nuevas cuando la empresa no está activa."""
        if self._company(company_id).status != "ACTIVE":
            raise PermissionError("empresa no activa")

    def add_center(self, company_id: str, center_id: str) -> None:
        """Añade un centro únicamente al metadato de control."""
        self._company(company_id).centers.add(center_id)

    def add_administrator(self, company_id: str, subject_id: str) -> None:
        """Registra un administrador sin elevar permisos operativos."""
        self._company(company_id).administrators.add(subject_id)

    def assign_license(self, assignment: LicenseAssignment) -> None:
        """Asigna un plan con módulos y vigencia comprobables en backend."""
        self._company(assignment.company_id)
        self._licenses[assignment.company_id] = assignment

    def check_license(self, company_id: str, module: str, usage: int = 0) -> bool:
        """Comprueba empresa activa, módulo vigente y cuota antes de operar."""
        self.authorize_operation(company_id)
        assignment = self._licenses.get(company_id)
        if assignment is None or assignment.expires_at <= self._clock():
            return False
        quota = assignment.plan.quotas.get(module)
        return module in assignment.plan.modules and (quota is None or usage < quota)

    def request_break_glass(self, company_id: str, approver: str, reason: str, ttl_seconds: int = 900) -> str:
        """Crea una solicitud temporal que aún no concede acceso."""
        if ttl_seconds <= 0 or not reason.strip():
            raise ValueError("solicitud break-glass inválida")
        self._company(company_id)
        approval_id = secrets.token_urlsafe(18)
        self._approvals[approval_id] = BreakGlassApproval(
            approval_id, company_id, approver, self._clock() + ttl_seconds, reason
        )
        self._audit("break-glass.requested", company_id, approval_id)
        return approval_id

    def approve_break_glass(self, approval_id: str, approver: str) -> None:
        """Registra aprobación explícita por una persona distinta del solicitante."""
        approval = self._approval(approval_id)
        if approval.approver == approver:
            raise PermissionError("la aprobación requiere separación de funciones")
        self._audit("break-glass.approved", approval.company_id, approval_id)

    def can_support(self, approval_id: str) -> bool:
        """Comprueba vigencia y existencia de una aprobación break-glass."""
        approval = self._approval(approval_id)
        return approval.expires_at > self._clock()

    def health(self, company_id: str, graph: str, tasks: str, errors: int) -> dict[str, object]:
        """Devuelve estado operativo agregado sin leer datos ni secretos."""
        company = self._company(company_id)
        return {
            "company_id": company.company_id,
            "status": company.status,
            "graph": graph,
            "tasks": tasks,
            "errors": errors,
        }

    def _company(self, company_id: str) -> Company:
        """Obtiene metadatos de empresa y falla de forma explícita."""
        try:
            return self._companies[company_id]
        except KeyError as error:
            raise LookupError("empresa no encontrada") from error

    def _approval(self, approval_id: str) -> BreakGlassApproval:
        """Obtiene aprobación existente para las comprobaciones de soporte."""
        try:
            return self._approvals[approval_id]
        except KeyError as error:
            raise PermissionError("aprobación break-glass inválida") from error

    def _audit(self, action: str, company_id: str, resource: str) -> None:
        """Registra solo metadatos de control, nunca secretos o datos operativos."""
        self.audit_log.append((action, company_id, resource))
