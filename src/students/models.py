"""Contratos de alumnado y trabajos de alta."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class StudentAccountRequest(BaseModel):
    """Datos necesarios para crear una cuenta de alumno."""

    student_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=100)
    first_surname: str = Field(min_length=1, max_length=100)
    second_surname: str | None = Field(default=None, max_length=100)
    email: str = Field(min_length=3, max_length=320)
    center_id: str = Field(min_length=1, max_length=100)
    group_id: str = Field(min_length=1, max_length=100)
    academic_year: str = Field(min_length=4, max_length=20)
    temporary_password: str | None = Field(default=None, min_length=8, max_length=128)
    sync_alexia: bool = False


class StudentBatchRequest(BaseModel):
    """Lote limitado de altas con clave idempotente."""

    items: list[StudentAccountRequest] = Field(min_length=1, max_length=100)
    preview: bool = False
    idempotency_key: str | None = Field(default=None, max_length=200)


class StudentBatchResponse(BaseModel):
    """Estado público de un trabajo de alumnado."""

    job_id: str
    status: str
    total: int
    completed: int
    failed: int
    progress: int
    results: list[dict[str, Any]]


class PasswordResetRequest(BaseModel):
    """Reset individual o por grupo sin transportar contraseñas."""

    upn: str | None = Field(default=None, min_length=3, max_length=320)
    group_id: str | None = Field(default=None, max_length=100)
    center_id: str | None = Field(default=None, max_length=100)
    recipient: str | None = Field(default=None, min_length=3, max_length=320)


class PasswordResetJobResponse(BaseModel):
    """Resultado sanitizado de un trabajo de reset."""

    job_id: str
    status: str
    total: int
    completed: int
    failed: int
    results: list[dict[str, Any]]


class OffboardingRequest(BaseModel):
    """Acción explícita de notificación o baja de un alumno."""

    action: str = Field(pattern="^(notify|execute)$")
    upn: str = Field(min_length=3, max_length=320)
    graph_user_id: str | None = Field(default=None, max_length=200)
    center_id: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)
    asset_ids: list[str] = Field(default_factory=list, max_length=50)


class OffboardingResponse(BaseModel):
    """Estado y pasos de una baja, sin payloads sensibles."""

    student_id: str
    status: str
    steps: list[dict[str, str]]
