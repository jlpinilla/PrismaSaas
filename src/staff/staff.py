"""Dominio y servicios reutilizables para el alta de docentes y PAS."""

from __future__ import annotations

import re
import secrets
from base64 import b64decode
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import uuid4

from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext
from src.staff.dashboard import PanelSummary, calculate_panel, relation_bucket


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


class SecureNotifier(Protocol):
    """Canal autorizado para entregar un enlace de recuperación de un solo uso."""

    def send_password_reset(self, recipient: str, token: str) -> str:
        """Entrega un token efímero sin incluir contraseñas."""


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

    def search_users(
        self,
        query: str,
        limit: int = 25,
        next_link: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Busca por nombre, correo o UPN con límite y paginación Graph."""
        bounded_limit = max(1, min(limit, 50))
        normalized = " ".join(query.split()).strip()
        if not normalized:
            raise ValueError("la búsqueda requiere nombre, correo o UPN")
        escaped = normalized.replace("'", "''")
        path = next_link or (
            "/users?$select=id,displayName,givenName,surname,userPrincipalName,mail,accountEnabled,jobTitle,department"
            f"&$top={bounded_limit}&$filter=startsWith(displayName,'{escaped}')"
            f" or startsWith(mail,'{escaped}') or startsWith(userPrincipalName,'{escaped}')"
        )
        payload = self.client.request("GET", path)
        return list(payload.get("value", []))[:bounded_limit], payload.get("@odata.nextLink")

    def list_users(self, limit: int = 25, next_link: str | None = None) -> tuple[list[dict[str, Any]], str | None]:
        """Obtiene una página de directorio bajo demanda, nunca el directorio completo."""
        bounded_limit = max(1, min(limit, 50))
        path = next_link or (
            "/users?$select=id,displayName,userPrincipalName,mail,mailNickname,department,"
            f"jobTitle,employeeId,accountEnabled&$top={bounded_limit}"
        )
        payload = self.client.request("GET", path)
        return list(payload.get("value", []))[:bounded_limit], payload.get("@odata.nextLink")

    def update_user(self, user_id: str, changes: dict[str, Any]) -> dict[str, Any]:
        """Actualiza atributos Graph permitidos por el backend."""
        if not changes:
            raise ValueError("no hay atributos para actualizar")
        return self.client.request("PATCH", f"/users/{user_id}", json=changes)

    def set_enabled(self, user_id: str, enabled: bool) -> dict[str, Any]:
        """Habilita o deshabilita una cuenta sin borrar evidencias."""
        return self.update_user(user_id, {"accountEnabled": enabled})

    def revoke_sessions(self, user_id: str) -> dict[str, Any]:
        """Revoca sesiones activas después de una baja o reset."""
        return self.client.request("POST", f"/users/{user_id}/revokeSignInSessions")

    def assign_manager(self, user_id: str, manager_id: str) -> dict[str, Any]:
        """Asigna responsable mediante la referencia de manager de Graph."""
        return self.client.request(
            "PUT",
            f"/users/{user_id}/manager/$ref",
            json={"@odata.id": f"https://graph.microsoft.com/v1.0/users/{manager_id}"},
        )

    def update_photo(self, user_id: str, photo_base64: str) -> dict[str, Any]:
        """Valida una fotografía codificada y la entrega al endpoint Graph."""
        try:
            photo = b64decode(photo_base64, validate=True)
        except ValueError as error:
            raise ValueError("fotografía base64 inválida") from error
        if not photo or len(photo) > 4 * 1024 * 1024:
            raise ValueError("fotografía fuera de límites")
        return self.client.request("PUT", f"/users/{user_id}/photo/$value", json={"content": photo_base64})

    def reset_password(self, user_id: str, temporary_password: str) -> dict[str, Any]:
        """Ejecuta el cambio Graph usando un secreto que nunca se registra."""
        return self.update_user(
            user_id,
            {
                "passwordProfile": {
                    "password": temporary_password,
                    "forceChangePasswordNextSignIn": True,
                }
            },
        )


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
        if method == "PATCH" and path.startswith("/users/") and json is not None:
            user_id = path.split("/")[2]
            if user_id not in self.users:
                raise GraphOperationError(404, "usuario no encontrado")
            self.users[user_id].update(json)
            return self.users[user_id]
        if method == "POST" and path.endswith("/revokeSignInSessions"):
            return {"value": True}
        if method == "PUT" and path.endswith("/manager/$ref"):
            return {"value": True}
        if method == "PUT" and path.endswith("/photo/$value"):
            return {"value": True}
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

    def search(
        self,
        context: SecurityContext,
        query: str,
        limit: int,
        next_link: str | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Busca personal solo con permiso de lectura y resultados acotados."""
        context.require("staff:read", context.tenant.tenant_id)
        return self.users.search_users(query, limit, next_link)

    def list(
        self,
        context: SecurityContext,
        filters: dict[str, str | None],
        limit: int,
        next_link: str | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Lista personal aplicando filtros autorizados tras la página Graph."""
        context.require("staff:read", context.tenant.tenant_id)
        users, graph_next = self.users.list_users(limit, next_link)
        allowed_domain = self.domain.casefold()
        center_filter = (filters.get("center") or "").casefold()
        job_filter = (filters.get("job_title") or "").casefold()
        relation_filter = filters.get("relation")
        state_filter = (filters.get("state") or "").casefold()
        filtered: list[dict[str, Any]] = []
        for user in users:
            if str(user.get("userPrincipalName", "")).casefold().rsplit("@", 1)[-1] != allowed_domain:
                continue
            if center_filter and str(user.get("department", "")).casefold() != center_filter:
                continue
            if job_filter and str(user.get("jobTitle", "")).casefold() != job_filter:
                continue
            if state_filter:
                expected = state_filter == "active"
                if bool(user.get("accountEnabled", False)) != expected:
                    continue
            if relation_filter:
                if relation_bucket(str(user.get("employeeId", ""))) != relation_filter:
                    continue
            filtered.append(user)
        return filtered, graph_next

    def panel(
        self,
        context: SecurityContext,
        filters: dict[str, str | None],
        limit: int,
        next_link: str | None,
    ) -> tuple[PanelSummary, str | None]:
        """Calcula panel y métricas sobre una página ya autorizada."""
        users, graph_next = self.list(context, filters, limit, next_link)
        return calculate_panel(users, filters.get("center")), graph_next

    def update(
        self,
        context: SecurityContext,
        staff_id: str,
        changes: dict[str, Any],
        correlation_id: str,
    ) -> StaffOperation:
        """Edita atributos permitidos y devuelve pasos sin ocultar fallos."""
        context.require("staff:write", context.tenant.tenant_id)
        record = self.get(context, staff_id, correlation_id)
        if context.center_id is not None and changes.get("center_id") not in (None, context.center_id):
            raise PermissionError("centro no autorizado")
        field_names = {
            "display_name": "displayName",
            "job_title": "jobTitle",
            "department": "department",
            "center_id": "officeLocation",
        }
        graph_changes = {
            field_names[key]: value
            for key, value in changes.items()
            if value is not None and key in field_names
        }
        steps: list[dict[str, str]] = []
        if graph_changes:
            self.users.update_user(record.graph_user_id, graph_changes)
            steps.append({"name": "attributes", "status": "completed"})
        manager_id = changes.get("manager_id")
        if manager_id:
            self.users.assign_manager(record.graph_user_id, str(manager_id))
            steps.append({"name": "manager", "status": "completed"})
        photo = changes.get("photo_base64")
        if photo:
            self.users.update_photo(record.graph_user_id, str(photo))
            steps.append({"name": "photo", "status": "completed"})
        if not steps:
            raise ValueError("no hay cambios permitidos")
        self.audit.record(context, "staff.updated", staff_id, correlation_id)
        return StaffOperation(staff_id, "completed", tuple(steps))

    def change_enabled(
        self,
        context: SecurityContext,
        staff_id: str,
        enabled: bool,
        correlation_id: str,
    ) -> StaffOperation:
        """Habilita o deshabilita una cuenta con permiso de alto impacto."""
        context.require("staff:high_impact", context.tenant.tenant_id)
        record = self.get(context, staff_id, correlation_id)
        self.users.set_enabled(record.graph_user_id, enabled)
        status = "enabled" if enabled else "disabled"
        self.audit.record(context, f"staff.{status}", staff_id, correlation_id)
        return StaffOperation(staff_id, status, ({"name": "account", "status": "completed"},))

    def reset_password(
        self,
        context: SecurityContext,
        staff_id: str,
        notifier: SecureNotifier,
        recipient: str,
        correlation_id: str,
    ) -> PasswordReset:
        """Genera una entrega segura, revoca sesiones y nunca devuelve la contraseña."""
        context.require("staff:high_impact", context.tenant.tenant_id)
        record = self.get(context, staff_id, correlation_id)
        token = secrets.token_urlsafe(32)
        delivery_id = notifier.send_password_reset(recipient, token)
        self.users.revoke_sessions(record.graph_user_id)
        self.audit.record(context, "staff.password_reset", staff_id, correlation_id)
        return PasswordReset(staff_id, "completed", delivery_id)


@dataclass(frozen=True)
class StaffOperation:
    """Resultado de una edición con pasos confirmados."""

    staff_id: str
    status: str
    steps: tuple[dict[str, str], ...]


@dataclass(frozen=True)
class PasswordReset:
    """Resultado de reset que no contiene el token ni la contraseña."""

    staff_id: str
    status: str
    delivery_id: str


class StaffRetirementService:
    """Máquina de estados idempotente para jubilación y baja de personal."""

    def __init__(self, users: UsersService, audit: AuditService) -> None:
        """Inicializa workflows efímeros y desacoplados del ciclo HTTP."""
        self.users = users
        self.audit = audit
        self._workflows: dict[str, StaffOperation] = {}

    def retire(
        self,
        context: SecurityContext,
        staff_id: str,
        graph_user_id: str,
        reason: str,
        correlation_id: str,
    ) -> StaffOperation:
        """Ejecuta baja lógica; un fallo crítico impide marcarla completada."""
        context.require("staff:high_impact", context.tenant.tenant_id)
        if not reason.strip():
            raise ValueError("motivo de baja requerido")
        existing = self._workflows.get(f"{context.tenant.tenant_id}:{staff_id}")
        if existing is not None:
            return existing
        steps: list[dict[str, str]] = []
        try:
            self.users.set_enabled(graph_user_id, False)
            steps.append({"name": "disable", "status": "completed"})
            self.users.revoke_sessions(graph_user_id)
            steps.append({"name": "revoke_sessions", "status": "completed"})
        except GraphOperationError as error:
            steps.append({"name": "critical", "status": f"failed:{error.status_code}"})
            result = StaffOperation(staff_id, "partial", tuple(steps))
            self._workflows[f"{context.tenant.tenant_id}:{staff_id}"] = result
            return result
        result = StaffOperation(staff_id, "retired", tuple(steps))
        self._workflows[f"{context.tenant.tenant_id}:{staff_id}"] = result
        self.audit.record(context, "staff.retired", staff_id, correlation_id)
        return result


class InMemorySecureNotifier:
    """Notificador local que permite probar el flujo sin enviar correo real."""

    def __init__(self) -> None:
        """Inicializa entregas auditables sin conservar el token."""
        self.deliveries: list[dict[str, str]] = []

    def send_password_reset(self, recipient: str, token: str) -> str:
        """Registra solo el destinatario y descarta el token tras la entrega."""
        delivery_id = str(uuid4())
        self.deliveries.append({"delivery_id": delivery_id, "recipient": recipient})
        return delivery_id
