"""Dominio y servicios reutilizables para el alta de docentes y PAS."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import uuid4

from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext


class GraphOperationError(RuntimeError):
    """Error de Graph conservando el estado HTTP para decidir si es reintentable."""

    def __init__(self, status_code: int, message: str = "operación Graph fallida") -> None:
        """Crea un error sanitizable sin guardar tokens ni payloads sensibles."""
        super().__init__(message)
        self.status_code = status_code


class GraphClient(Protocol):
    """Cliente mínimo que permite sustituir Graph por un fake en pruebas."""

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ejecuta una petición Graph ya autenticada para el tenant activo."""


class UserMapper:
    """Mapea datos del formulario al contrato de creación de Microsoft Graph."""

    def __init__(self, default_domain: str) -> None:
        """Configura el dominio verificado que se usará para el UPN."""
        self.default_domain = self._normalize_domain(default_domain)
        if not self.default_domain:
            raise ValueError("dominio Graph requerido")

    def build_alias(self, nombre: str, apellido1: str, apellido2: str | None = None) -> str:
        """Genera un alias determinista y sin caracteres peligrosos."""
        parts = [self._slug(value) for value in (nombre, apellido1, apellido2 or "")]
        alias = ".".join(part for part in parts if part)
        return alias[:64].strip(".")

    def build_create_payload(self, data: dict[str, Any], alias: str) -> dict[str, Any]:
        """Construye el payload Graph sin contraseñas ni instrucciones por email."""
        nombre = self._clean(data["nombre"])
        apellidos = " ".join(
            item for item in (self._clean(data["apellido1"]), self._clean(data.get("apellido2"))) if item
        )
        center = data["centro_principal"]
        puestos = data.get("puestos") or [data["puesto_principal"]]
        codes = [self._clean(item.get("codigo", item.get("id", ""))) for item in puestos]
        relation = self._clean(data["relacion"])
        center_code = self._clean(center.get("codigo", center.get("id", "")))
        return {
            "accountEnabled": True,
            "displayName": f"{nombre} {apellidos}".strip(),
            "givenName": nombre,
            "surname": apellidos,
            "mailNickname": alias,
            "userPrincipalName": f"{alias}@{self.default_domain}",
            "preferredLanguage": "es-ES",
            "usageLocation": "ES",
            "jobTitle": self._clean(data["puesto_principal"].get("nombre", data["puesto_principal"].get("id", ""))),
            "companyName": ";".join(code for code in codes if code),
            "employeeId": ";".join(part for part in (center_code, relation) if part),
            "department": self._clean(center.get("nombre", center.get("id", ""))),
            "otherMails": [self._clean(data["correo_personal"])] if data.get("correo_personal") else [],
        }

    @staticmethod
    def _clean(value: Any) -> str:
        """Normaliza espacios y evita transportar valores vacíos."""
        return " ".join(str(value or "").split()).strip()

    @staticmethod
    def _normalize_domain(value: str) -> str:
        """Normaliza un dominio DNS para comparaciones exactas."""
        return UserMapper._clean(value).removeprefix("@").casefold()

    @staticmethod
    def _slug(value: str) -> str:
        """Convierte un nombre en un alias ASCII seguro para UPN."""
        normalized = UserMapper._clean(value).casefold()
        return re.sub(r"[^a-z0-9]+", "", normalized)


class UsersService:
    """Fachada Graph reutilizable para dominios, duplicados y alta de usuarios."""

    def __init__(self, client: GraphClient, default_domain: str) -> None:
        """Recibe el cliente Graph inyectado y no crea credenciales propias."""
        self.client = client
        self.default_domain = UserMapper._normalize_domain(default_domain)
        self.mapper = UserMapper(self.default_domain)

    def get_verified_domains(self) -> set[str]:
        """Obtiene únicamente dominios verificados del tenant actual."""
        payload = self.client.request("GET", "/organization?$select=verifiedDomains")
        domains: set[str] = set()
        for organization in payload.get("value", []):
            for item in organization.get("verifiedDomains", []):
                name = UserMapper._normalize_domain(str(item.get("name", "")))
                if name:
                    domains.add(name)
        return domains

    def find_duplicate(self, upn: str, personal_email: str | None) -> bool:
        """Comprueba duplicados en Graph por UPN y correo personal normalizados."""
        payload = self.client.request("GET", "/users?$select=id,userPrincipalName,otherMails,mail")
        candidates = payload.get("value", [])
        wanted = {upn.casefold()}
        if personal_email:
            wanted.add(personal_email.casefold())
        for user in candidates:
            values = {str(user.get("userPrincipalName", "")).casefold(), str(user.get("mail", "")).casefold()}
            values.update(str(item).casefold() for item in user.get("otherMails", []))
            if wanted.intersection(values):
                return True
        return False

    def create_user(self, data: dict[str, Any]) -> dict[str, Any]:
        """Crea un usuario Graph sin passwordProfile y devuelve el resultado sanitizado."""
        alias = self.mapper.build_alias(data["nombre"], data["apellido1"], data.get("apellido2"))
        payload = self.mapper.build_create_payload(data, alias)
        return self.client.request("POST", "/users", json=payload)

    def get_user(self, user_id: str) -> dict[str, Any]:
        """Obtiene un usuario Graph por identificador sin exponer credenciales."""
        path = f"/users/{user_id}?$select=id,displayName,userPrincipalName,jobTitle,department"
        return self.client.request("GET", path)


class InMemoryGraphClient:
    """Adaptador local explícito para pruebas sin afirmar integración externa."""

    def __init__(self, verified_domains: set[str] | None = None) -> None:
        """Inicializa un directorio efímero con dominios controlados por el test."""
        self.verified_domains = verified_domains or set()
        self.users: dict[str, dict[str, Any]] = {}

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        """Responde a las operaciones mínimas del servicio sin realizar red."""
        if method == "GET" and path.startswith("/organization"):
            return {"value": [{"verifiedDomains": [{"name": value} for value in self.verified_domains]}]}
        if method == "GET" and path.startswith("/users?"):
            return {"value": list(self.users.values())}
        if method == "GET" and path.startswith("/users/"):
            user_id = path.split("/")[2].split("?")[0]
            if user_id not in self.users:
                raise GraphOperationError(404, "usuario no encontrado")
            return self.users[user_id]
        if method == "POST" and path == "/users" and json is not None:
            user_id = str(uuid4())
            result = {"id": user_id, **json}
            self.users[user_id] = result
            return result
        raise GraphOperationError(400, "operación Graph no soportada")


@dataclass(frozen=True)
class StaffRecord:
    """Representación pública y no sensible de una cuenta de personal."""

    staff_id: str
    tenant_id: str
    graph_user_id: str
    status: str
    steps: tuple[dict[str, str], ...]


class StaffService:
    """Orquesta validación, licencia, Graph, resultados parciales y auditoría."""

    def __init__(
        self,
        users: UsersService,
        control_plane: ControlPlane,
        audit: AuditService,
        domain: str,
        *,
        license_checker: Any | None = None,
    ) -> None:
        """Configura dependencias reutilizables y un dominio de tenant concreto."""
        self.users = users
        self.control_plane = control_plane
        self.audit = audit
        self.domain = UserMapper._normalize_domain(domain)
        self.license_checker = license_checker
        self._records: dict[tuple[str, str], StaffRecord] = {}

    def create(self, context: SecurityContext, data: dict[str, Any], correlation_id: str) -> StaffRecord:
        """Valida el alta y ejecuta pasos idempotentes con estado parcial visible."""
        context.require("staff:write", context.tenant.tenant_id, str(data["centro_principal"].get("id", "")))
        self.control_plane.authorize_operation(context.tenant.tenant_id)
        has_license = (
            self.license_checker(context.tenant.tenant_id, "users")
            if self.license_checker is not None
            else self.control_plane.check_license(context.tenant.tenant_id, "users")
        )
        if not has_license:
            raise PermissionError("licencia de usuarios no disponible")
        domains = self.users.get_verified_domains()
        if self.domain not in domains:
            raise PermissionError("dominio del tenant no verificado")
        center_id = str(data["centro_principal"].get("id", "")).strip()
        if not center_id:
            raise ValueError("centro principal requerido")
        if context.center_id is not None and context.center_id != center_id:
            raise PermissionError("centro no autorizado")
        upn = f"{self.users.mapper.build_alias(data['nombre'], data['apellido1'], data.get('apellido2'))}@{self.domain}"
        key = (context.tenant.tenant_id, upn.casefold())
        existing = self._records.get(key)
        if existing is not None:
            return existing
        if self.users.find_duplicate(upn, data.get("correo_personal")):
            raise ValueError("usuario duplicado")
        steps: list[dict[str, str]] = [{"name": "validated", "status": "completed"}]
        try:
            graph_user = self.users.create_user(data)
            graph_id = str(graph_user.get("id", "")).strip()
            if not graph_id:
                raise GraphOperationError(502, "Graph no devolvió identificador")
            steps.append({"name": "graph_create", "status": "completed"})
        except GraphOperationError as error:
            steps.append({"name": "graph_create", "status": f"failed:{error.status_code}"})
            raise GraphOperationError(error.status_code, f"alta parcial: {steps[-1]['status']}") from error
        record = StaffRecord(str(uuid4()), context.tenant.tenant_id, graph_id, "completed", tuple(steps))
        self._records[key] = record
        self.audit.record(context, "staff.created", record.staff_id, correlation_id)
        return record

    def get(self, context: SecurityContext, staff_id: str, correlation_id: str) -> StaffRecord:
        """Devuelve un alta solo dentro del tenant y con scope de lectura."""
        context.require("staff:read", context.tenant.tenant_id)
        for record in self._records.values():
            if record.staff_id == staff_id and record.tenant_id == context.tenant.tenant_id:
                self.audit.record(context, "staff.read", staff_id, correlation_id)
                return record
        raise LookupError("personal no encontrado")
