"""Aplicación FastAPI versionada con autorización tenant-scoped."""

from __future__ import annotations

import hashlib
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.responses import Response

from src.control_plane.control_plane import ControlPlane, LicenseAssignment, LicensePlan
from src.domain.contracts import TenantContext
from src.security_core.core import AuditService, RateLimiter, SecurityContext, new_correlation_id
from src.staff.models import StaffRequest, StaffResponse
from src.staff.staff import GraphOperationError, InMemoryGraphClient, StaffService, UsersService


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


def parse_bearer(authorization: str | None) -> ApiPrincipal:
    """Deriva un principal de un token de prueba sin aceptar tenant headers."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="credencial requerida")
    token = authorization.removeprefix("Bearer ")
    parts = token.split("|")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="credencial inválida")
    subject, tenant_id, scopes_value = parts
    scopes = frozenset(filter(None, scopes_value.split(",")))
    return ApiPrincipal(subject, None if tenant_id == "platform" else tenant_id, scopes, tenant_id == "platform")


def create_app(production: bool = False, staff_service: StaffService | None = None) -> FastAPI:
    """Crea la aplicación con documentación desactivable en producción."""
    app = FastAPI(
        title="PrismaSaaS API",
        version="1.0.0",
        docs_url=None if production else "/docs",
        redoc_url=None if production else "/redoc",
    )
    limiter = RateLimiter(60, 60)
    idempotency: dict[str, JobResponse] = {}
    configured_staff_service = staff_service or _local_staff_service()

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
        return parse_bearer(authorization)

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

    return app


def _local_staff_service() -> StaffService:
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
    audit = AuditService()
    return StaffService(UsersService(graph, "example.test"), plane, audit, "example.test")


app = create_app(production=os.getenv("PRISMASAAS_ENV") == "production")
