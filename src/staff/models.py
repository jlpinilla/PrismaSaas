"""Modelos de entrada, gestión y salida del contrato de personal."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class StaffRequest(BaseModel):
    """Datos personales y laborales mínimos para crear una cuenta."""

    nombre: str = Field(min_length=1, max_length=100)
    apellido1: str = Field(min_length=1, max_length=100)
    apellido2: str | None = Field(default=None, max_length=100)
    correo_personal: str | None = Field(default=None, max_length=320)
    telefono_personal: str | None = Field(default=None, max_length=40)
    centro_principal: dict[str, Any]
    centro_secundario: dict[str, Any] | None = None
    puesto_principal: dict[str, Any]
    puestos: list[dict[str, Any]] = Field(default_factory=list)
    relacion: str = Field(min_length=1, max_length=80)
    manager: dict[str, Any] | None = None


class StaffResponse(BaseModel):
    """Resultado público del alta con pasos y sin payload Graph sensible."""

    id: str
    tenant_id: str
    graph_user_id: str
    status: str
    steps: list[dict[str, str]]


class StaffSearchResponse(BaseModel):
    """Página acotada de resultados de personal."""

    items: list[dict[str, Any]]
    next_link: str | None = None


class StaffMetricsResponse(BaseModel):
    """Indicadores autorizados del panel."""

    total: int
    metrics: dict[str, int]
    unknown_relationship: int


class StaffUpdateRequest(BaseModel):
    """Atributos editables de una cuenta sin permitir cambiar su identidad."""

    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    job_title: str | None = Field(default=None, min_length=1, max_length=150)
    department: str | None = Field(default=None, min_length=1, max_length=150)
    center_id: str | None = Field(default=None, min_length=1, max_length=100)
    manager_id: str | None = Field(default=None, min_length=1, max_length=100)
    photo_base64: str | None = Field(default=None, max_length=200000)


class StaffStateRequest(BaseModel):
    """Solicitud de cambio de estado con razón auditable."""

    reason: str = Field(min_length=3, max_length=500)


class StaffOperationResponse(BaseModel):
    """Resultado de una mutación con pasos parciales y estado final."""

    staff_id: str
    status: str
    steps: list[dict[str, str]]


class PasswordResetResponse(BaseModel):
    """Resultado sanitizado de un reset sin incluir el secreto de entrega."""

    staff_id: str
    status: str
    delivery_id: str


class PasswordResetRequest(BaseModel):
    """Destino autorizado para entregar un enlace de recuperación."""

    recipient: str = Field(min_length=3, max_length=320)
