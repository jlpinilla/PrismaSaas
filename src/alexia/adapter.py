"""Transporte SOAP y servicio seguro de alumnado Alexia."""

from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import asdict
from typing import Any, Protocol
from urllib.parse import urlparse
from xml.etree import ElementTree

from src.alexia.models import AlexiaOperationResult, AlexiaTenantConfig, Group, Student, Tutor
from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import UsersService

MAX_XML_BYTES = 2 * 1024 * 1024


class AlexiaError(RuntimeError):
    """Error público de Alexia sin secretos ni XML remoto."""

    def __init__(self, code: str, message: str = "operación Alexia fallida") -> None:
        super().__init__(message)
        self.code = code


class AlexiaTransport(Protocol):
    """Cliente HTTP/SOAP inyectable con validación TLS externa al servicio."""

    def post(
        self,
        url: str,
        body: bytes,
        *,
        timeout: float,
        verify_tls: bool,
        headers: dict[str, str],
    ) -> bytes:
        """Envía un sobre SOAP y devuelve únicamente el cuerpo XML."""


class CredentialStore(Protocol):
    """Gestor de secretos; el adaptador solo recibe credenciales efímeras."""

    def get(self, credential_ref: str) -> tuple[str, str]:
        """Devuelve `codigo` y `check` sin exponerlos en logs."""


class InMemoryCredentialStore:
    """Almacén local exclusivo para fixtures y pruebas."""

    def __init__(self, values: dict[str, tuple[str, str]]) -> None:
        self._values = values

    def get(self, credential_ref: str) -> tuple[str, str]:
        try:
            return self._values[credential_ref]
        except KeyError as error:
            raise AlexiaError("CREDENTIALS", "credenciales Alexia no configuradas") from error


class InMemoryAlexiaTransport:
    """Transporte fixture que permite probar XML sin red."""

    def __init__(self, responses: dict[str, bytes], errors: dict[str, Exception] | None = None) -> None:
        self.responses = responses
        self.errors = errors or {}
        self.calls: list[tuple[str, bytes, float, bool]] = []

    def post(
        self,
        url: str,
        body: bytes,
        *,
        timeout: float,
        verify_tls: bool,
        headers: dict[str, str],
    ) -> bytes:
        self.calls.append((url, body, timeout, verify_tls))
        operation = _operation_from_body(body)
        if operation in self.errors:
            raise self.errors[operation]
        try:
            return self.responses[operation]
        except KeyError as error:
            raise AlexiaError("REMOTE", "operación Alexia no disponible") from error


class AlexiaService:
    """Fachada tenant-scoped para consultas y cambios Alexia idempotentes."""

    def __init__(
        self,
        control_plane: ControlPlane,
        audit: AuditService,
        transport: AlexiaTransport,
        credentials: CredentialStore,
        *,
        configs: dict[tuple[str, str], AlexiaTenantConfig],
        users: UsersService,
        timeout: float = 30.0,
    ) -> None:
        self.control_plane = control_plane
        self.audit = audit
        self.transport = transport
        self.credentials = credentials
        self.configs = configs
        self.users = users
        self.timeout = timeout
        self._mutation_lock = threading.RLock()
        self._mutations: dict[tuple[str, str, str, str], AlexiaOperationResult] = {}

    def _config(self, context: SecurityContext, center_id: str) -> AlexiaTenantConfig:
        """Resuelve configuración únicamente dentro del tenant autenticado."""
        self._authorize(context, "students:read", center_id)
        try:
            config = self.configs[(context.tenant.tenant_id, center_id)]
        except KeyError as error:
            raise AlexiaError("CONFIG", "Alexia no configurada para el centro") from error
        self._validate_endpoint(config)
        return config

    def _authorize(self, context: SecurityContext, permission: str, center_id: str) -> None:
        """Valida licencia, tenant, permiso y ámbito de centro."""
        context.require(permission, context.tenant.tenant_id, center_id)
        try:
            self.control_plane.authorize_operation(context.tenant.tenant_id)
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error
        if not self.control_plane.check_license(context.tenant.tenant_id, "alexia"):
            raise PermissionError("licencia Alexia no disponible")

    @staticmethod
    def _validate_endpoint(config: AlexiaTenantConfig) -> None:
        """Impide HTTP, hosts no permitidos, credenciales en URL y TLS desactivado."""
        parsed = urlparse(config.endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise AlexiaError("CONFIG", "endpoint Alexia debe usar HTTPS sin credenciales")
        if not config.verify_tls or parsed.hostname.casefold() not in {
            host.casefold() for host in config.allowed_hosts
        }:
            raise AlexiaError("CONFIG", "host Alexia fuera de allowlist o TLS no validado")

    def _soap(self, config: AlexiaTenantConfig, operation: str, fields: dict[str, str]) -> bytes:
        """Construye y envía un sobre SOAP con credenciales efímeras."""
        codigo, check = self.credentials.get(config.credential_ref)
        values = {
            "codigo": codigo,
            "check": check,
            "idInstitucion": config.institution_id,
            "idCentro": config.alexia_center_id,
            **fields,
        }
        payload = "".join(f"<{key}>{_xml_escape(value)}</{key}>" for key, value in values.items())
        body = (
            f'<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap:Body><{operation}>{payload}</{operation}></soap:Body></soap:Envelope>"
        ).encode("utf-8")
        try:
            return self.transport.post(
                config.endpoint,
                body,
                timeout=self.timeout,
                verify_tls=config.verify_tls,
                headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": operation},
            )
        except AlexiaError:
            raise
        except TimeoutError as error:
            raise AlexiaError("TIMEOUT", "timeout en Alexia") from error
        except OSError as error:
            raise AlexiaError("NETWORK", "error de red en Alexia") from error

    @staticmethod
    def _parse(xml: bytes) -> ElementTree.Element:
        """Parsea XML con límite de tamaño y rechazo explícito de DTD/entidades."""
        if len(xml) > MAX_XML_BYTES:
            raise AlexiaError("XML_LIMIT", "respuesta XML demasiado grande")
        if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
            raise AlexiaError("XML_UNSAFE", "respuesta XML no permitida")
        try:
            return ElementTree.fromstring(xml)
        except ElementTree.ParseError as error:
            raise AlexiaError("XML_INVALID", "respuesta XML inválida") from error

    def list_students(
        self,
        context: SecurityContext,
        center_id: str,
        academic_year: str,
        query: str = "",
    ) -> list[Student]:
        """Consulta y normaliza alumnos deduplicados por GUID o expediente."""
        config = self._config(context, center_id)
        root = self._parse(self._soap(config, "GetAlumnos", {"ejercicio": academic_year}))
        students: dict[str, Student] = {}
        wanted = _tokens(query)
        for node in root.iter():
            if _local_name(node.tag).casefold() not in {"alumno", "student"}:
                continue
            student = Student(
                _text(node, "GuidAlumno", "StudentId"),
                _text(node, "GuidPersona", "PersonId"),
                _text(node, "NroExpediente", "RecordNumber"),
                _text(node, "Nombre", "Name"),
                _text(node, "Apellido1", "FirstSurname"),
                _text(node, "Apellido2", "SecondSurname"),
                _text(node, "Email", "Mail"),
                center_id,
                academic_year,
            )
            if wanted and not all(token in _normalize(asdict(student)) for token in wanted):
                continue
            key = student.student_id or f"record:{student.record_number}"
            students.setdefault(key, student)
        correlation = hashlib.sha256(academic_year.encode()).hexdigest()[:16]
        self.audit.record(context, "alexia.students.read", center_id, correlation)
        return list(students.values())

    def list_groups(self, context: SecurityContext, center_id: str, academic_year: str) -> list[Group]:
        """Consulta grupos y elimina duplicados del XML remoto."""
        config = self._config(context, center_id)
        root = self._parse(self._soap(config, "GetGrupos", {"ejercicio": academic_year}))
        groups: dict[str, Group] = {}
        for node in root.iter():
            if _local_name(node.tag).casefold() not in {"grupo", "group"}:
                continue
            group = Group(
                _text(node, "GuidGrupo", "GroupId"),
                _text(node, "Nombre", "Name"),
                academic_year,
                center_id,
            )
            groups.setdefault(group.group_id or group.name, group)
        self.audit.record(context, "alexia.groups.read", center_id, academic_year)
        return list(groups.values())

    def list_tutors(self, context: SecurityContext, center_id: str, academic_year: str) -> list[Tutor]:
        """Consulta tutores y normaliza la relación con el alumno."""
        config = self._config(context, center_id)
        root = self._parse(self._soap(config, "GetTutores", {"ejercicio": academic_year}))
        tutors: dict[str, Tutor] = {}
        for node in root.iter():
            if _local_name(node.tag).casefold() not in {"tutor", "guardian"}:
                continue
            tutor = Tutor(
                _text(node, "GuidTutor", "TutorId"),
                _text(node, "GuidAlumno", "StudentId"),
                _text(node, "Nombre", "Name"),
                _text(node, "Email", "Mail"),
                center_id,
            )
            tutors.setdefault(tutor.tutor_id or f"{tutor.student_id}:{tutor.email}", tutor)
        self.audit.record(context, "alexia.tutors.read", center_id, academic_year)
        return list(tutors.values())

    def update_student_email(
        self,
        context: SecurityContext,
        center_id: str,
        student_id: str,
        email: str,
        *,
        current_email: str = "",
        allow_replace: bool = False,
        correlation_id: str,
    ) -> AlexiaOperationResult:
        """Actualiza email con dominio verificado, precedencia e idempotencia."""
        self._authorize(context, "students:write", center_id)
        config = self.configs.get((context.tenant.tenant_id, center_id))
        if config is None:
            raise AlexiaError("CONFIG", "Alexia no configurada para el centro")
        self._validate_endpoint(config)
        normalized_email = email.strip().casefold()
        domain = normalized_email.rsplit("@", 1)[-1] if "@" in normalized_email else ""
        if domain not in self.users.get_verified_domains():
            raise ValueError("dominio de correo no verificado")
        if current_email.strip() and current_email.strip().casefold() != normalized_email and not allow_replace:
            return AlexiaOperationResult("conflict", "PRECEDENCE")
        if allow_replace:
            context.require("students:write:override", context.tenant.tenant_id, center_id)
        key = (context.tenant.tenant_id, center_id, student_id, normalized_email)
        with self._mutation_lock:
            if key in self._mutations:
                return self._mutations[key]
            try:
                self._soap(config, "UpdateAlumnoEmail", {"guidAlumno": student_id, "email": normalized_email})
            except AlexiaError:
                result = AlexiaOperationResult("partial", "ALEXIA_WRITE_FAILED", partial=True)
                self._mutations[key] = result
                self.audit.record(context, "alexia.student.email_failed", student_id, correlation_id)
                return result
            result = AlexiaOperationResult("completed", "OK")
            self._mutations[key] = result
        self.audit.record(context, "alexia.student.email_updated", student_id, correlation_id)
        return result


def _xml_escape(value: str) -> str:
    """Escapa valores XML sin permitir etiquetas inyectadas."""
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _operation_from_body(body: bytes) -> str:
    """Obtiene el nombre de operación de un sobre fixture sin parsear datos."""
    match = re.search(rb"<(?:\w+:)?(GetAlumnos|GetGrupos|GetTutores|UpdateAlumnoEmail)[ >]", body)
    if not match:
        raise AlexiaError("SOAP", "operación SOAP no reconocida")
    return match.group(1).decode()


def _local_name(tag: str) -> str:
    """Elimina namespace XML para aceptar respuestas Alexia con prefijos."""
    return tag.rsplit("}", 1)[-1]


def _text(node: ElementTree.Element, *names: str) -> str:
    """Obtiene el primer hijo con nombre permitido y normaliza espacios."""
    wanted = {name.casefold() for name in names}
    for child in list(node):
        if _local_name(child.tag).casefold() in wanted:
            return " ".join((child.text or "").split())
    return ""


def _normalize(value: Any) -> str:
    """Convierte estructuras normalizadas a texto para filtros acotados."""
    if isinstance(value, dict):
        return " ".join(_normalize(item) for item in value.values())
    if isinstance(value, (tuple, list)):
        return " ".join(_normalize(item) for item in value)
    return str(value).casefold()


def _tokens(value: str) -> list[str]:
    """Normaliza términos de búsqueda sin permitir filtros remotos arbitrarios."""
    return [token for token in re.split(r"\s+", value.casefold().strip()) if token]
