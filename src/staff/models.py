"""Modelos de entrada y salida del contrato de alta de personal."""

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
