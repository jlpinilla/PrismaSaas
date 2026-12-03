"""Aplicación FastAPI versionada con autorización tenant-scoped."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.responses import Response

from src.alexia.adapter import (
    AlexiaError,
    AlexiaService,
    InMemoryAlexiaTransport,
    InMemoryCredentialStore,
)
from src.alexia.api_models import AlexiaStudentsResponse, StudentEmailUpdateRequest
from src.alexia.models import AlexiaTenantConfig
from src.assets.assets import AssetService, GlpiOperationError, InMemoryGlpiClient, TenantGlpiFactory
from src.assets.models import (
    AssetAssignmentRequest,
    AssetIncidentRequest,
    AssetMovementRequest,
    AssetSearchResponse,
    AssetSyncResponse,
    DocumentResponse,
    SignatureCompleteRequest,
    SignatureSessionResponse,
)
from src.assets.movements import MovementRecord, MovementService, PrivateDocumentStore
from src.compliance.iso import IsoComplianceService
from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.nfc.models import (
    NfcAssignmentRequest,
    NfcCardCreateRequest,
    NfcCardListResponse,
    NfcCardStateRequest,
    NfcReaderRequest,
)
from src.nfc.service import NfcService
from src.security_core.core import (
    AuditEvent,
    AuditPersistenceError,
    AuditService,
    RateLimiter,
    SecurityContext,
    new_correlation_id,
)
from src.staff.dashboard import StaffExporter, calculate_panel
from src.staff.models import (
    PasswordResetRequest as StaffPasswordResetRequest,
)
from src.staff.models import (
    PasswordResetResponse,
    StaffMetricsResponse,
    StaffOperationResponse,
    StaffRequest,
    StaffResponse,
    StaffSearchResponse,
    StaffStateRequest,
    StaffUpdateRequest,
)
from src.staff.staff import (
    GraphOperationError,
    InMemoryGraphClient,
    InMemorySecureNotifier,
    StaffRetirementService,
    StaffService,
    UsersService,
)
from src.students.models import (
    OffboardingRequest,
    OffboardingResponse,
    PasswordResetJobResponse,
    StudentAccountRequest,
    StudentBatchRequest,
    StudentBatchResponse,
)
from src.students.models import (
    PasswordResetRequest as StudentPasswordResetRequest,
)
from src.students.offboarding import (
    InMemoryStudentOffboardingNotifier,
    PasswordResetJob,
    StudentOffboardingService,
    StudentPasswordResetService,
)
from src.students.service import InMemoryTemporaryPasswordDelivery, StudentAccountService, StudentJob
from src.visits.models import OcrPreviewRequest, VisitCheckoutRequest, VisitCreateRequest, VisitListResponse
from src.visits.service import VisitService


@dataclass(frozen=True)
class ApiPrincipal:
    """Identidad mínima derivada del token Bearer."""

    subject: str
    tenant_id: str | None
    scopes: frozenset[str]
    platform: bool = False


class JobResponse(BaseModel):
    """Estado público de un trabajo asíncrono."""

    job_id: str
    state: str


class ResourceResponse(BaseModel):
    """Ejemplo sanitizado de recurso tenant-scoped."""

    tenant_id: str
    resource_id: str
    etag: str


class IsoRiskRequest(BaseModel):
    """Alta de riesgo ISO con procedencia explícita."""

    title: str
    owner: str
    severity: str
    control_code: str | None = None
    due_date: str | None = None


class IsoEvidenceRequest(BaseModel):
    """Evidencia codificada sin permitir payloads arbitrarios en auditoría."""

    control_code: str
    title: str
    source: str
    content_base64: str
    expires_at: str | None = None


def _decode_signed_token(token: str) -> ApiPrincipal:
    """Valida un token HMAC compacto con claims de identidad y caducidad."""
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="credencial inválida")
    encoded_payload, encoded_signature = parts[1], parts[2]
    secret = os.environ.get("PRISMASAAS_AUTH_SECRET")
    if not secret:
        raise HTTPException(status_code=503, detail="verificador de identidad no configurado")
    try:
        signature = base64.urlsafe_b64decode(encoded_signature + "===")
        expected = hmac.new(
            secret.encode("utf-8"),
            parts[0].encode("ascii") + b"." + encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        payload = json.loads(base64.urlsafe_b64decode(encoded_payload + "==="))
    except (ValueError, UnicodeError, json.JSONDecodeError, binascii.Error) as error:
        raise HTTPException(status_code=401, detail="credencial inválida") from error
    if not hmac.compare_digest(signature, expected) or parts[0] != "v1":
        raise HTTPException(status_code=401, detail="credencial inválida")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=401, detail="credencial inválida")
    now = int(time.time())
    if (
        not isinstance(payload.get("sub"), str)
        or not isinstance(payload.get("exp"), int)
        or payload["exp"] <= now
        or payload.get("iss") != "prismasaas-identity"
        or payload.get("aud") != "prismasaas-api"
    ):
        raise HTTPException(status_code=401, detail="credencial inválida")
    tenant_id = payload.get("tenant")
    platform = payload.get("platform") is True
    if platform:
        tenant_id = None
    if tenant_id is not None and not isinstance(tenant_id, str):
        raise HTTPException(status_code=401, detail="credencial inválida")
    scopes = payload.get("scope", [])
    if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
        raise HTTPException(status_code=401, detail="credencial inválida")
    return ApiPrincipal(payload["sub"], tenant_id, frozenset(scopes), platform)


def parse_bearer(authorization: str | None, *, allow_test_tokens: bool = False) -> ApiPrincipal:
    """Valida identidad firmada; el formato legacy solo existe en tests explícitos."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="credencial requerida")
    token = authorization.removeprefix("Bearer ")
    if not allow_test_tokens:
        return _decode_signed_token(token)
    parts = token.split("|")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="credencial inválida")
    subject, tenant_id, scopes_value = parts
    scopes = frozenset(filter(None, scopes_value.split(",")))
    return ApiPrincipal(subject, None if tenant_id == "platform" else tenant_id, scopes, tenant_id == "platform")


def create_app(
    production: bool = False,
    staff_service: StaffService | None = None,
    retirement_service: StaffRetirementService | None = None,
    asset_service: AssetService | None = None,
    movement_service: MovementService | None = None,
    visit_service: VisitService | None = None,
    nfc_service: NfcService | None = None,
    alexia_service: AlexiaService | None = None,
    student_service: StudentAccountService | None = None,
    audit_service: AuditService | None = None,
    iso_service: IsoComplianceService | None = None,
    allow_test_tokens: bool | None = None,
) -> FastAPI:
    """Crea la aplicación con documentación desactivable en producción."""
    app = FastAPI(
        title="PrismaSaaS API",
        version="1.0.0",
        docs_url=None if production else "/docs",
        redoc_url=None if production else "/redoc",
    )
    limiter = RateLimiter(60, 60)
    idempotency: dict[str, JobResponse] = {}
    shared_audit = audit_service or (staff_service.audit if staff_service is not None else AuditService())
    configured_staff_service = staff_service or _local_staff_service(shared_audit)
    configured_retirement_service = retirement_service or StaffRetirementService(
        configured_staff_service.users,
        configured_staff_service.audit,
    )
    configured_asset_service = asset_service or _local_asset_service(shared_audit)
    configured_movement_service = movement_service or MovementService(
        configured_asset_service,
        PrivateDocumentStore(),
        shared_audit,
    )
    configured_visit_service = visit_service or _local_visit_service(shared_audit)
    configured_nfc_service = nfc_service or _local_nfc_service(configured_staff_service.users, shared_audit)
    configured_alexia_service = alexia_service or _local_alexia_service(configured_staff_service.users, shared_audit)
    configured_student_service = student_service or _local_student_service(
        configured_staff_service.users,
        configured_alexia_service,
        shared_audit,
    )
    configured_password_reset_service = StudentPasswordResetService(
        configured_staff_service.users,
        shared_audit,
        configured_student_service.delivery,
    )
    configured_offboarding_service = StudentOffboardingService(
        configured_staff_service.users,
        configured_movement_service,
        InMemoryStudentOffboardingNotifier(),
        shared_audit,
    )
    configured_iso_service = iso_service or IsoComplianceService(shared_audit)
    test_tokens_enabled = (
        bool(allow_test_tokens)
        if allow_test_tokens is not None
        else os.environ.get("PRISMASAAS_TEST_AUTH") == "1"
    ) and not production
    notifier = InMemorySecureNotifier()
    exporter = StaffExporter()

    @app.middleware("http")
    async def security_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Añade correlation ID y límites antes de procesar la petición."""
        correlation_id = request.headers.get("X-Correlation-ID", new_correlation_id())
        if not limiter.allow(request.client.host if request.client else "unknown"):
            return JSONResponse(
                status_code=429,
                content={
                    "type": "https://errors.prismasaas.invalid/rate-limit",
                    "title": "Rate limit",
                    "status": 429,
                    "correlation_id": correlation_id,
                },
                media_type="application/problem+json",
            )
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    @app.exception_handler(HTTPException)
    async def problem_handler(request: Request, exc: HTTPException) -> JSONResponse:
        """Transforma errores HTTP en problem+json sanitizado."""
        correlation_id = request.headers.get("X-Correlation-ID", new_correlation_id())
        try:
            current = parse_bearer(
                request.headers.get("Authorization"),
                allow_test_tokens=test_tokens_enabled,
            )
            if current.tenant_id is not None:
                shared_audit.record_event(
                    tenant_id=current.tenant_id,
                    actor_id=current.subject,
                    action="api.request.denied",
                    target=request.url.path,
                    result=f"failed:{exc.status_code}",
                    correlation_id=correlation_id,
                    critical=False,
                )
        except (HTTPException, AuditPersistenceError):
            pass
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "type": "https://errors.prismasaas.invalid/http",
                "title": "Request failed",
                "status": exc.status_code,
                "detail": str(exc.detail),
                "correlation_id": correlation_id,
            },
            media_type="application/problem+json",
        )

    def principal(authorization: str | None = Header(default=None)) -> ApiPrincipal:
        """Obtiene el principal exclusivamente del token de autorización."""
        current = parse_bearer(authorization, allow_test_tokens=test_tokens_enabled)
        if current.tenant_id is not None:
            shared_audit.record_event(
                tenant_id=current.tenant_id,
                actor_id=current.subject,
                action="authentication.success",
                target="api",
                result="completed",
                correlation_id=new_correlation_id(),
                critical=False,
            )
        return current

    def tenant_principal(
        tenant_id: str,
        current: ApiPrincipal = Depends(principal),  # noqa: B008
    ) -> ApiPrincipal:
        """Exige coincidencia de tenant y scope para rutas operativas."""
        if current.platform or current.tenant_id != tenant_id or "resources:read" not in current.scopes:
            raise HTTPException(status_code=403, detail="tenant o scope no autorizado")
        return current

    def staff_context(current: ApiPrincipal = Depends(principal)) -> SecurityContext:  # noqa: B008
        """Construye el contexto de seguridad para operaciones de personal."""
        if current.platform or current.tenant_id is None:
            raise HTTPException(status_code=403, detail="tenant de personal requerido")
        return SecurityContext(
            TenantContext(current.tenant_id, current.subject, current.scopes),
            None,
            current.scopes,
        )

    @app.post("/api/v1/visits", status_code=status.HTTP_201_CREATED)
    def create_visit(
        body: VisitCreateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Registra una entrada y ocupa la tarjeta de forma atómica."""
        try:
            record = configured_visit_service.create(
                context,
                visitor_name=body.visitor_name,
                identity_document=body.identity_document,
                identity_type=body.identity_type,
                host_id=body.host_id,
                reason=body.reason,
                center_id=body.center_id,
                card_id=body.card_id,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return configured_visit_service._public(record)

    @app.get("/api/v1/visits", response_model=VisitListResponse)
    def list_visits(
        center_id: str | None = None,
        state: str | None = None,
        limit: int = 50,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> VisitListResponse:
        """Lista visitas bajo paginación y aislamiento de centro."""
        try:
            items = configured_visit_service.list(context, center_id=center_id, state=state, limit=limit)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return VisitListResponse(items=items, total=len(items))

    @app.get("/api/v1/visits/export")
    def export_visits(
        center_id: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> Response:
        """Exporta solo campos minimizados y autorizados."""
        try:
            content = configured_visit_service.export_csv(context, center_id)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return Response(
            content,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=visits.csv"},
        )

    @app.get("/api/v1/visits/{visit_id}")
    def get_visit(
        visit_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Devuelve una visita sin identidad documental en claro."""
        try:
            return configured_visit_service.get(context, visit_id)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.post("/api/v1/students/password-resets", response_model=PasswordResetJobResponse)
    def reset_student_passwords(
        body: StudentPasswordResetRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> PasswordResetJobResponse:
        """Resetea un alumno o un grupo con entrega segura y pasos parciales."""
        correlation_id = request.headers.get("X-Correlation-ID", new_correlation_id())
        try:
            if body.group_id:
                job = configured_password_reset_service.reset_group(
                    context, body.group_id, body.center_id, correlation_id
                )
            elif body.upn:
                job = configured_password_reset_service.reset_individual(
                    context, body.upn, body.center_id, correlation_id
                )
            else:
                raise ValueError("UPN o grupo requerido")
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except (GraphOperationError, ValueError) as error:
            raise HTTPException(
                status_code=502 if isinstance(error, GraphOperationError) else 409,
                detail=str(error),
            ) from error
        return password_reset_response(job)

    @app.post("/api/v1/students/password-resets/excel", response_model=PasswordResetJobResponse)
    def reset_student_passwords_excel(
        request: Request,
        content: bytes = Body(...),
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> PasswordResetJobResponse:
        """Procesa un CSV/Excel exportado con UPN, sin aceptar fórmulas."""
        try:
            job = configured_password_reset_service.reset_csv(
                context,
                content,
                None,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except (GraphOperationError, ValueError) as error:
            raise HTTPException(
                status_code=502 if isinstance(error, GraphOperationError) else 409,
                detail=str(error),
            ) from error
        return password_reset_response(job)

    @app.get("/api/v1/students/password-resets/{job_id}", response_model=PasswordResetJobResponse)
    def get_student_password_reset(
        job_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> PasswordResetJobResponse:
        try:
            return password_reset_response(configured_password_reset_service.get_job(context, job_id))
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.post("/api/v1/students/{student_id}/offboarding", response_model=OffboardingResponse)
    def offboard_student(
        student_id: str,
        body: OffboardingRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> OffboardingResponse:
        """Notifica o ejecuta una baja; notificar nunca deshabilita la cuenta."""
        try:
            record = configured_offboarding_service.run(
                context,
                student_id,
                action=body.action,
                upn=body.upn,
                graph_user_id=body.graph_user_id,
                center_id=body.center_id,
                reason=body.reason,
                asset_ids=body.asset_ids,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except (GraphOperationError, ValueError) as error:
            raise HTTPException(
                status_code=502 if isinstance(error, GraphOperationError) else 409,
                detail=str(error),
            ) from error
        return OffboardingResponse(student_id=record.student_id, status=record.status, steps=record.steps)

    @app.get("/api/v1/students/offboarding")
    def list_student_offboarding(
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        records = configured_offboarding_service.list(context)
        return {
            "items": [
                {"student_id": record.student_id, "status": record.status, "steps": record.steps}
                for record in records
            ],
            "total": len(records),
        }

    @app.post("/api/v1/visits/{visit_id}/checkout")
    def checkout_visit(
        visit_id: str,
        body: VisitCheckoutRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Registra salida y libera la tarjeta solo si ambos estados son consistentes."""
        try:
            record = configured_visit_service.checkout(
                context,
                visit_id,
                body.card_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return configured_visit_service._public(record)

    @app.post("/api/v1/visits/ocr-preview")
    def preview_visit_ocr(
        body: OcrPreviewRequest,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, str]:
        """Previsualiza OCR sin almacenar el texto recibido."""
        try:
            return configured_visit_service.ocr_preview(context, body.ocr_text)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error

    @app.post("/api/v1/nfc-cards", status_code=status.HTTP_201_CREATED)
    def register_nfc_card(
        body: NfcCardCreateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Registra una tarjeta sin persistir el UID ni exponerlo en la respuesta."""
        try:
            card = configured_nfc_service.register(
                context,
                body.uid,
                body.center_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return configured_nfc_service._public(card)

    @app.post("/api/v1/nfc-cards/reader")
    def read_nfc_card(
        body: NfcReaderRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta una lectura efímera; el UID no es una credencial fuerte."""
        try:
            return configured_nfc_service.read(
                context,
                body.uid,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    @app.get("/api/v1/nfc-cards", response_model=NfcCardListResponse)
    def list_nfc_cards(
        center_id: str | None = None,
        state: str | None = None,
        limit: int = 100,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> NfcCardListResponse:
        """Lista tarjetas sin UID, HMAC ni carga ilimitada."""
        try:
            items = configured_nfc_service.list(context, center_id, state, limit)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return NfcCardListResponse(items=items, total=len(items))

    @app.post("/api/v1/nfc-cards/{card_id}/assignments")
    def assign_nfc_card(
        card_id: str,
        body: NfcAssignmentRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Asocia una tarjeta libre al usuario indicado."""
        try:
            return configured_nfc_service.assign(
                context,
                card_id,
                body.employee_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
                sync_graph=body.sync_graph,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except GraphOperationError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        except (LookupError, ValueError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.delete("/api/v1/nfc-cards/{card_id}/assignments")
    def unassign_nfc_card(
        card_id: str,
        body: NfcAssignmentRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Desasocia y libera una tarjeta, con sincronización Graph opcional."""
        if body.employee_id.strip() == "":
            raise HTTPException(status_code=400, detail="empleado requerido")
        try:
            return configured_nfc_service.unassign(
                context,
                card_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
                employee_id=body.employee_id,
                sync_graph=body.sync_graph,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except GraphOperationError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        except (LookupError, ValueError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.post("/api/v1/nfc-cards/{card_id}/state")
    def change_nfc_card_state(
        card_id: str,
        body: NfcCardStateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Cambia el estado administrativo con restricciones de integridad."""
        try:
            return configured_nfc_service.set_state(
                context,
                card_id,
                body.state,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except (LookupError, ValueError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get("/api/v1/students", response_model=AlexiaStudentsResponse)
    def list_students(
        center_id: str,
        academic_year: str,
        query: str = "",
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> AlexiaStudentsResponse:
        """Consulta alumnos Alexia restringidos al centro del contexto."""
        try:
            items = configured_alexia_service.list_students(context, center_id, academic_year, query)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except AlexiaError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        return AlexiaStudentsResponse(items=[asdict(student) for student in items], total=len(items))

    @app.get("/api/v1/students/groups")
    def list_student_groups(
        center_id: str,
        academic_year: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta grupos Alexia sin devolver el XML remoto."""
        try:
            items = configured_alexia_service.list_groups(context, center_id, academic_year)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except AlexiaError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        return {"items": [asdict(item) for item in items], "total": len(items)}

    @app.get("/api/v1/students/tutors")
    def list_student_tutors(
        center_id: str,
        academic_year: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta tutores Alexia minimizados y tenant-scoped."""
        try:
            items = configured_alexia_service.list_tutors(context, center_id, academic_year)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except AlexiaError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        return {"items": [asdict(item) for item in items], "total": len(items)}

    @app.post("/api/v1/students/{student_id}/email")
    def update_student_email(
        student_id: str,
        center_id: str,
        body: StudentEmailUpdateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Actualiza email Alexia con precedencia e idempotencia."""
        try:
            result = configured_alexia_service.update_student_email(
                context,
                center_id,
                student_id,
                body.email,
                current_email=body.current_email,
                allow_replace=body.allow_replace,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except AlexiaError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        return {
            "status": result.status,
            "code": result.code,
            "partial": result.partial,
        }

    @app.post("/api/v1/students", status_code=status.HTTP_201_CREATED)
    def create_student_account(
        body: StudentAccountRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Crea una cuenta individual sin devolver contraseñas."""
        try:
            return configured_student_service.create_individual(
                context,
                body.model_dump(),
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except GraphOperationError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.post("/api/v1/students/batches", response_model=StudentBatchResponse, status_code=status.HTTP_202_ACCEPTED)
    def create_student_batch(
        body: StudentBatchRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StudentBatchResponse:
        """Previsualiza o ejecuta un lote limitado con resultados parciales."""
        try:
            job = configured_student_service.start_batch(
                context,
                [item.model_dump() for item in body.items],
                request.headers.get("X-Correlation-ID", new_correlation_id()),
                idempotency_key=body.idempotency_key,
                preview=body.preview,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return student_job_response(job)

    @app.get("/api/v1/students/batches/{job_id}", response_model=StudentBatchResponse)
    def get_student_batch(
        job_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StudentBatchResponse:
        """Consulta progreso y resultados sanitizados de un lote."""
        try:
            return student_job_response(configured_student_service.get_job(context, job_id))
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.get("/api/v1/students/batches/{job_id}/export")
    def export_student_batch(
        job_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> Response:
        """Exporta solo identificadores, UPN y estados del lote."""
        try:
            content = configured_student_service.export_job(context, job_id)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return Response(
            content,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=student-batch.csv"},
        )

    @app.get("/api/v1/jobs/{job_id}", response_model=StudentBatchResponse)
    def get_student_job(
        job_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StudentBatchResponse:
        """Expone el mismo estado mediante el contrato general de jobs."""
        try:
            return student_job_response(configured_student_service.get_job(context, job_id))
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    def audit_event_response(event: AuditEvent) -> dict[str, str]:
        return {
            "event_id": event.event_id,
            "tenant_id": event.tenant_id,
            "actor_id": event.actor_id,
            "action": event.action,
            "target": event.target,
            "result": event.result,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at,
            "integrity_hash": event.integrity_hash,
        }

    @app.get("/api/v1/audit-events")
    def list_audit_events(
        request: Request,
        limit: int = 50,
        cursor: int = 0,
        action: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta eventos paginados y aislados por tenant."""
        try:
            events, next_cursor = shared_audit.query(context, limit=limit, cursor=cursor, action=action)
            shared_audit.record_event(
                tenant_id=context.tenant.tenant_id,
                actor_id=context.tenant.subject_id,
                action="audit.events.read",
                target="audit-events",
                result="completed",
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
                critical=False,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return {
            "items": [audit_event_response(event) for event in events],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/audit-events/export")
    def export_audit_events(
        request: Request,
        limit: int = 100,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> Response:
        """Exporta eventos sanitizados con permiso explícito."""
        try:
            content = shared_audit.export(context, limit=limit)
            shared_audit.record_event(
                tenant_id=context.tenant.tenant_id,
                actor_id=context.tenant.subject_id,
                action="audit.events.export",
                target="audit-events",
                result="completed",
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
                critical=False,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return Response(
            content,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=audit-events.csv"},
        )

    @app.get("/api/v1/iso/controls")
    def list_iso_controls(
        status_filter: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            controls = configured_iso_service.list_controls(context, status_filter)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return {"items": [asdict(control) for control in controls], "total": len(controls)}

    @app.post("/api/v1/iso/evidences", status_code=status.HTTP_201_CREATED)
    def create_iso_evidence(
        body: IsoEvidenceRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            content = base64.b64decode(body.content_base64, validate=True)
            evidence = configured_iso_service.add_evidence(
                context,
                control_code=body.control_code,
                title=body.title,
                source=body.source,
                content=content,
                expires_at=body.expires_at,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except (ValueError, binascii.Error) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return {
            "evidence_id": evidence.evidence_id,
            "tenant_id": evidence.tenant_id,
            "control_code": evidence.control_code,
            "title": evidence.title,
            "source": evidence.source,
            "content_hash": evidence.content_hash,
            "created_at": evidence.created_at,
            "expires_at": evidence.expires_at,
        }

    @app.get("/api/v1/iso/evidences")
    def list_iso_evidence(
        control_code: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            evidence = configured_iso_service.list_evidence(context, control_code)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return {
            "items": [
                {
                    "evidence_id": item.evidence_id,
                    "tenant_id": item.tenant_id,
                    "control_code": item.control_code,
                    "title": item.title,
                    "source": item.source,
                    "content_hash": item.content_hash,
                    "created_at": item.created_at,
                    "expires_at": item.expires_at,
                }
                for item in evidence
            ],
            "total": len(evidence),
        }

    @app.post("/api/v1/iso/risks", status_code=status.HTTP_201_CREATED)
    def create_iso_risk(
        body: IsoRiskRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            risk = configured_iso_service.create_risk(
                context,
                title=body.title,
                owner=body.owner,
                severity=body.severity,
                control_code=body.control_code,
                due_date=body.due_date,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return asdict(risk)

    @app.get("/api/v1/iso/risks")
    def list_iso_risks(
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            risks = configured_iso_service.list_risks(context)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return {"items": [asdict(risk) for risk in risks], "total": len(risks)}

    @app.get("/api/v1/iso/reports")
    def iso_report(
        control_code: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        try:
            return configured_iso_service.report(context, control_code=control_code)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get("/api/v1/tenants/{tenant_id}/resources/{resource_id}", response_model=ResourceResponse)
    def read_resource(
        tenant_id: str,
        resource_id: str,
        current: ApiPrincipal = Depends(tenant_principal),  # noqa: B008
    ) -> ResourceResponse:
        """Devuelve un recurso de ejemplo sin cruzar tenant."""
        etag = hashlib.sha256(f"{tenant_id}:{resource_id}".encode()).hexdigest()
        return ResourceResponse(tenant_id=tenant_id, resource_id=resource_id, etag=etag)

    @app.post("/api/v1/tenants/{tenant_id}/jobs", response_model=JobResponse, status_code=status.HTTP_202_ACCEPTED)
    def enqueue_job(
        tenant_id: str,
        current: ApiPrincipal = Depends(tenant_principal),  # noqa: B008
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JobResponse:
        """Acepta un job corto y devuelve estado; el trabajo no se ejecuta en HTTP."""
        if not idempotency_key:
            raise HTTPException(status_code=400, detail="Idempotency-Key requerido")
        key = f"{current.tenant_id}:{idempotency_key}"
        if key in idempotency:
            return idempotency[key]
        result = JobResponse(job_id=secrets.token_urlsafe(12), state="queued")
        idempotency[key] = result
        return result

    @app.get("/platform/api/v1/health")
    def platform_health(current: ApiPrincipal = Depends(principal)) -> dict[str, object]:  # noqa: B008
        """Expone salud agregada solo a un principal de plataforma."""
        if not current.platform or "platform:read" not in current.scopes:
            raise HTTPException(status_code=403, detail="scope de plataforma requerido")
        return {"status": "ok", "timestamp": int(time.time())}

    def movement_response(record: MovementRecord) -> dict[str, object]:
        """Serializa custodia sin incluir contenido de documentos."""
        return {
            "movement_id": record.movement_id,
            "asset_id": record.asset_id,
            "movement_type": record.movement_type,
            "user_id": record.user_id,
            "center_id": record.center_id,
            "accessories": list(record.accessories),
            "incident_ids": list(record.incident_ids),
            "state": record.state,
            "steps": record.steps,
            "document_id": record.document_id,
            "signature_session_id": record.signature_session_id,
            "signature_kind": record.signature_kind,
        }

    def student_job_response(job: StudentJob) -> StudentBatchResponse:
        """Serializa progreso de lote sin incluir secretos de entrada."""
        return StudentBatchResponse(
            job_id=job.job_id,
            status=job.status,
            total=job.total,
            completed=job.completed,
            failed=job.failed,
            progress=round((job.completed + job.failed) * 100 / job.total) if job.total else 100,
            results=list(job.results),
        )

    def password_reset_response(job: PasswordResetJob) -> PasswordResetJobResponse:
        results = list(job.results)
        completed = sum(item.get("status") == "completed" for item in results)
        return PasswordResetJobResponse(
            job_id=job.job_id,
            status=job.status,
            total=len(results),
            completed=completed,
            failed=len(results) - completed,
            results=results,
        )

    @app.post("/api/v1/asset-movements")
    def create_asset_movement(
        body: AssetMovementRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Confirma GLPI antes de crear el documento de custodia."""
        try:
            record = configured_movement_service.create(
                context,
                asset_id=body.asset_id,
                movement_type=body.movement_type,
                user_id=body.user_id,
                center_id=body.center_id,
                accessories=body.accessories,
                incident_ids=body.incident_ids,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except GlpiOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error
        return movement_response(record)

    @app.get("/api/v1/asset-movements/{movement_id}")
    def get_asset_movement(
        movement_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta el estado de custodia dentro del tenant."""
        try:
            record = configured_movement_service.get(
                context, movement_id, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return movement_response(record)

    @app.post("/api/v1/asset-movements/{movement_id}/signatures")
    def open_movement_signature(
        movement_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> SignatureSessionResponse:
        """Abre una sesión de firma de corta duración y uso único."""
        try:
            session_id, token, expires_at = configured_movement_service.open_signature(
                context, movement_id, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return SignatureSessionResponse(session_id=session_id, token=token, expires_at=expires_at.isoformat())

    @app.post("/api/v1/signatures/{session_id}/complete")
    def complete_movement_signature(
        session_id: str,
        body: SignatureCompleteRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Finaliza captura manuscrita; la firma cualificada requiere proveedor externo."""
        try:
            record = configured_movement_service.complete_signature(
                context,
                session_id,
                body.token,
                signature_kind=body.signature_kind,
                signature_png_base64=body.signature_png_base64,
                correlation_id=request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except NotImplementedError as error:
            raise HTTPException(status_code=501, detail=str(error)) from error
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return movement_response(record)

    @app.get("/api/v1/documents/{document_id}", response_model=DocumentResponse)
    def get_asset_document(
        document_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> DocumentResponse:
        """Descarga bytes privados solo con permiso documental del tenant."""
        try:
            document = configured_movement_service.document(context, document_id)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return DocumentResponse(
            document_id=document.document_id,
            movement_id=document.movement_id,
            version=document.version,
            kind=document.kind,
            content_hash=document.content_hash,
            content_base64=base64.b64encode(document.content).decode("ascii"),
        )

    @app.get("/api/v1/assets", response_model=AssetSearchResponse)
    def list_assets(
        serial: str | None = None,
        center_id: str | None = None,
        user_id: str | None = None,
        limit: int = 25,
        next_link: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> AssetSearchResponse:
        """Lista activos bajo demanda, filtrados por empresa y centro."""
        try:
            items, graph_next = configured_asset_service.list(
                context,
                serial=serial,
                center_id=center_id,
                user_id=user_id,
                limit=limit,
                next_link=next_link,
            )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except GlpiOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error
        return AssetSearchResponse(items=items, next_link=graph_next)

    @app.get("/api/v1/assets/{asset_id}")
    def get_asset(
        asset_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Devuelve la ficha del activo desde GLPI."""
        try:
            return configured_asset_service.get(
                context, asset_id, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except (PermissionError, ValueError, GlpiOperationError) as error:
            if isinstance(error, GlpiOperationError):
                raise HTTPException(
                    status_code=502 if error.status_code >= 500 else error.status_code,
                    detail=str(error),
                ) from error
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error

    @app.get("/api/v1/assets/{asset_id}/assignments")
    def get_asset_assignment(
        asset_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta la asignación efectiva registrada en GLPI."""
        try:
            return configured_asset_service.assignments(
                context, asset_id, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except (PermissionError, ValueError, GlpiOperationError) as error:
            if isinstance(error, GlpiOperationError):
                raise HTTPException(
                    status_code=502 if error.status_code >= 500 else error.status_code,
                    detail=str(error),
                ) from error
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error

    @app.post("/api/v1/assets/{asset_id}/assignments")
    def assign_asset(
        asset_id: str,
        body: AssetAssignmentRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Asigna un activo con actualización y lectura posterior de GLPI."""
        try:
            return configured_asset_service.assign(
                context,
                asset_id,
                body.user_id,
                body.center_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except GlpiOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error

    @app.post("/api/v1/assets/sync", response_model=AssetSyncResponse)
    def sync_assets(
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> AssetSyncResponse:
        """Reconcilia GLPI sin crear una copia maestra local."""
        try:
            result = configured_asset_service.sync(
                context, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except GlpiOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error
        return AssetSyncResponse(**result)

    @app.get("/api/v1/asset-incidents")
    def list_asset_incidents(
        asset_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Consulta incidencias GLPI de un activo autorizado."""
        try:
            return configured_asset_service.incidents(
                context, asset_id, request.headers.get("X-Correlation-ID", new_correlation_id())
            )
        except (PermissionError, ValueError, GlpiOperationError) as error:
            if isinstance(error, GlpiOperationError):
                raise HTTPException(
                    status_code=502 if error.status_code >= 500 else error.status_code,
                    detail=str(error),
                ) from error
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error

    @app.post("/api/v1/asset-incidents")
    def create_asset_incident(
        asset_id: str,
        body: AssetIncidentRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> dict[str, object]:
        """Crea una incidencia en GLPI, sin persistir el payload sensible."""
        try:
            return configured_asset_service.create_incident(
                context,
                asset_id,
                body.title,
                body.description,
                body.center_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except GlpiOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error

    @app.post("/api/v1/staff", response_model=StaffResponse, status_code=status.HTTP_201_CREATED)
    def create_staff(
        request: Request,
        body: StaffRequest,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffResponse:
        """Crea una cuenta de personal con autorización backend y auditoría."""
        correlation_id = request.headers.get("X-Correlation-ID", new_correlation_id())
        try:
            record = configured_staff_service.create(context, body.model_dump(), correlation_id)
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 409,
                detail=str(error),
            ) from error
        except GraphOperationError as error:
            raise HTTPException(
                status_code=502 if error.status_code >= 500 else error.status_code,
                detail=str(error),
            ) from error
        return StaffResponse(
            id=record.staff_id,
            tenant_id=record.tenant_id,
            graph_user_id=record.graph_user_id,
            status=record.status,
            steps=list(record.steps),
        )

    @app.get("/api/v1/staff/{staff_id}", response_model=StaffResponse)
    def get_staff(
        request: Request,
        staff_id: str,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffResponse:
        """Consulta un alta de personal aislada por tenant y scope."""
        correlation_id = request.headers.get("X-Correlation-ID", new_correlation_id())
        try:
            record = configured_staff_service.get(context, staff_id, correlation_id)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return StaffResponse(
            id=record.staff_id,
            tenant_id=record.tenant_id,
            graph_user_id=record.graph_user_id,
            status=record.status,
            steps=list(record.steps),
        )

    @app.get("/api/v1/staff", response_model=StaffSearchResponse)
    def search_staff(
        query: str | None = None,
        limit: int = 25,
        next_link: str | None = None,
        center: str | None = None,
        job_title: str | None = None,
        relation: str | None = None,
        state: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffSearchResponse:
        """Busca o lista personal con filtros y límites aplicados en backend."""
        try:
            if query:
                items, graph_next = configured_staff_service.search(context, query, limit, next_link)
            else:
                items, graph_next = configured_staff_service.list(
                    context,
                    {"center": center, "job_title": job_title, "relation": relation, "state": state},
                    limit,
                    next_link,
                )
        except (PermissionError, ValueError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 400,
                detail=str(error),
            ) from error
        return StaffSearchResponse(items=items, next_link=graph_next)

    @app.get("/api/v1/staff/metrics", response_model=StaffMetricsResponse)
    def staff_metrics(
        center: str | None = None,
        job_title: str | None = None,
        relation: str | None = None,
        state: str | None = None,
        limit: int = 25,
        next_link: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffMetricsResponse:
        """Calcula indicadores solo sobre la página autorizada y licenciada."""
        try:
            if not configured_staff_service.control_plane.check_license(context.tenant.tenant_id, "users"):
                raise HTTPException(status_code=403, detail="licencia Graph no disponible")
            summary, _ = configured_staff_service.panel(
                context,
                {"center": center, "job_title": job_title, "relation": relation, "state": state},
                limit,
                next_link,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        configured_staff_service.audit.record(context, "staff.metrics.read", "staff", new_correlation_id())
        return StaffMetricsResponse(
            total=summary.total,
            metrics=summary.metrics,
            unknown_relationship=summary.unknown_relationship,
        )

    @app.get("/api/v1/staff/reports")
    def staff_report(
        format: str = "csv",
        center: str | None = None,
        job_title: str | None = None,
        relation: str | None = None,
        state: str | None = None,
        limit: int = 50,
        next_link: str | None = None,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> Response:
        """Genera una exportación temporal y tenant-scoped con valores seguros."""
        try:
            context.require("staff:export", context.tenant.tenant_id)
            if not configured_staff_service.control_plane.check_license(context.tenant.tenant_id, "users"):
                raise HTTPException(status_code=403, detail="licencia Graph no disponible")
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        rows, _ = configured_staff_service.list(
            context,
            {"center": center, "job_title": job_title, "relation": relation, "state": state},
            limit,
            next_link,
        )
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)
        normalized_format = format.casefold()
        if normalized_format == "csv":
            content, media_type, suffix = exporter.export_csv(rows), "text/csv", "csv"
        elif normalized_format in {"xls", "xlsx"}:
            content, media_type, suffix = exporter.export_xls(rows, expires_at), "application/vnd.ms-excel", "xls"
        elif normalized_format == "pdf":
            content = exporter.export_pdf(calculate_panel(rows, center), expires_at)
            media_type, suffix = "application/pdf", "pdf"
        else:
            raise HTTPException(status_code=400, detail="formato de exportación no permitido")
        configured_staff_service.audit.record(context, "staff.exported", f"staff.{suffix}", new_correlation_id())
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="staff.{suffix}"',
                "Cache-Control": "private, max-age=0",
                "X-Export-Expires": expires_at.isoformat(),
            },
        )

    @app.patch("/api/v1/staff/{staff_id}", response_model=StaffOperationResponse)
    def update_staff(
        staff_id: str,
        body: StaffUpdateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffOperationResponse:
        """Edita atributos permitidos y manager con autorización de backend."""
        try:
            result = configured_staff_service.update(
                context,
                staff_id,
                body.model_dump(exclude_none=True),
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, ValueError, LookupError) as error:
            code = 403 if isinstance(error, PermissionError) else 404 if isinstance(error, LookupError) else 400
            raise HTTPException(status_code=code, detail=str(error)) from error
        return StaffOperationResponse(staff_id=result.staff_id, status=result.status, steps=list(result.steps))

    @app.post("/api/v1/staff/{staff_id}/password-reset", response_model=PasswordResetResponse)
    def reset_staff_password(
        staff_id: str,
        body: StaffPasswordResetRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> PasswordResetResponse:
        """Inicia reset seguro, revoca sesiones y nunca devuelve la contraseña."""
        try:
            result = configured_staff_service.reset_password(
                context,
                staff_id,
                notifier,
                body.recipient,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, LookupError, GraphOperationError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 502,
                detail=str(error),
            ) from error
        return PasswordResetResponse(
            staff_id=result.staff_id,
            status=result.status,
            delivery_id=result.delivery_id,
        )

    @app.post("/api/v1/staff/{staff_id}/retire", response_model=StaffOperationResponse)
    def retire_staff(
        staff_id: str,
        body: StaffStateRequest,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffOperationResponse:
        """Deshabilita, revoca sesiones y deja evidencia de la baja."""
        try:
            record = configured_staff_service.get(
                context,
                staff_id,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
            result = configured_retirement_service.retire(
                context,
                staff_id,
                record.graph_user_id,
                body.reason,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, ValueError, LookupError, GraphOperationError) as error:
            raise HTTPException(
                status_code=403 if isinstance(error, PermissionError) else 502,
                detail=str(error),
            ) from error
        return StaffOperationResponse(staff_id=result.staff_id, status=result.status, steps=list(result.steps))

    @app.post("/api/v1/staff/{staff_id}/enable", response_model=StaffOperationResponse)
    def enable_staff(
        staff_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffOperationResponse:
        """Habilita una cuenta con permiso específico de alto impacto."""
        try:
            result = configured_staff_service.change_enabled(
                context,
                staff_id,
                True,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, LookupError, GraphOperationError) as error:
            error_status = (
                403
                if isinstance(error, PermissionError)
                else 404
                if isinstance(error, LookupError)
                else 502
            )
            raise HTTPException(
                status_code=error_status,
                detail=str(error),
            ) from error
        return StaffOperationResponse(staff_id=result.staff_id, status=result.status, steps=list(result.steps))

    @app.post("/api/v1/staff/{staff_id}/disable", response_model=StaffOperationResponse)
    def disable_staff(
        staff_id: str,
        request: Request,
        context: SecurityContext = Depends(staff_context),  # noqa: B008
    ) -> StaffOperationResponse:
        """Deshabilita una cuenta con permiso específico de alto impacto."""
        try:
            result = configured_staff_service.change_enabled(
                context,
                staff_id,
                False,
                request.headers.get("X-Correlation-ID", new_correlation_id()),
            )
        except (PermissionError, LookupError, GraphOperationError) as error:
            error_status = (
                403
                if isinstance(error, PermissionError)
                else 404
                if isinstance(error, LookupError)
                else 502
            )
            raise HTTPException(
                status_code=error_status,
                detail=str(error),
            ) from error
        return StaffOperationResponse(staff_id=result.staff_id, status=result.status, steps=list(result.steps))

    # Las rutas literales deben preceder a los comodines para evitar que
    # `metrics` y `reports` se interpreten como identificadores de usuario.
    app.router.routes.sort(
        key=lambda route: (
            str(getattr(route, "path", "")).count("{"),
            -len(str(getattr(route, "path", ""))),
        )
    )
    return app


def _local_staff_service(audit: AuditService | None = None) -> StaffService:
    """Crea dependencias locales explícitas para pruebas y desarrollo."""
    graph = InMemoryGraphClient({"example.test"})
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("local", frozenset({"users"}), {"users": 100}),
            time.time() + 3600,
        )
    )
    return StaffService(UsersService(graph, "example.test"), plane, audit or AuditService(), "example.test")


def _local_asset_service(audit: AuditService | None = None) -> AssetService:
    """Crea un adaptador GLPI local explícito para pruebas y desarrollo."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("assets-local", frozenset({"assets"}), {"assets": 100}),
            time.time() + 3600,
        )
    )
    glpi = InMemoryGlpiClient(
        [
            {
                "id": "asset-1",
                "serial": "SERIAL-001",
                "name": "Portátil de pruebas",
                "center_id": "center-1",
                "state": "active",
            }
        ]
    )
    return AssetService(TenantGlpiFactory({"tenant-a": glpi}), plane, audit or AuditService())


def _local_visit_service(audit: AuditService | None = None) -> VisitService:
    """Crea un servicio local explícito para pruebas y desarrollo."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("visits-local", frozenset({"visits"}), {"visits": 100}),
            time.time() + 3600,
        )
    )
    return VisitService(plane, audit or AuditService(), centers={"tenant-a": {"center-1"}})


def _local_nfc_service(users: UsersService, audit: AuditService | None = None) -> NfcService:
    """Crea un catálogo NFC local con clave efímera de pruebas."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("nfc-local", frozenset({"nfc"}), {"nfc": 100}),
            time.time() + 3600,
        )
    )
    return NfcService(
        plane,
        audit or AuditService(),
        tenant_keys={"tenant-a": b"local-nfc-key-for-tests"},
        centers={"tenant-a": {"center-1"}},
        users=users,
    )


def _local_alexia_service(users: UsersService, audit: AuditService | None = None) -> AlexiaService:
    """Crea un adaptador Alexia fixture sin conexiones externas."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("alexia-local", frozenset({"alexia"}), {"alexia": 100}),
            time.time() + 3600,
        )
    )
    transport = InMemoryAlexiaTransport(
        {
            "GetAlumnos": b"<Root />",
            "GetGrupos": b"<Root />",
            "GetTutores": b"<Root />",
            "UpdateAlumnoEmail": b"<Root><OK>true</OK></Root>",
        }
    )
    config = AlexiaTenantConfig(
        "tenant-a",
        "center-1",
        "https://alexia.example/soap",
        "institution-a",
        "alexia-center-1",
        "local-alexia",
        frozenset({"alexia.example"}),
    )
    return AlexiaService(
        plane,
        audit or AuditService(),
        transport,
        InMemoryCredentialStore({"local-alexia": ("fixture-code", "fixture-check")}),
        configs={("tenant-a", "center-1"): config},
        users=users,
    )


def _local_student_service(
    users: UsersService,
    alexia: AlexiaService,
    audit: AuditService | None = None,
) -> StudentAccountService:
    """Crea el orquestador local de alumnado para el MVP y sus pruebas."""
    plane = ControlPlane()
    plane.create_company("tenant-a", "Tenant A")
    plane.assign_license(
        LicenseAssignment(
            "tenant-a",
            LicensePlan("students-local", frozenset({"users"}), {"users": 100}),
            time.time() + 3600,
        )
    )
    return StudentAccountService(
        users,
        plane,
        audit or AuditService(),
        delivery=InMemoryTemporaryPasswordDelivery(),
        alexia=alexia,
        allowed_groups={"tenant-a": {"center-1": {"G1", "G2"}}},
    )


app = create_app(production=os.getenv("PRISMASAAS_ENV") == "production")
