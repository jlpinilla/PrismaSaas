"""Modelos de entrada y salida HTTP para Alexia."""

from __future__ import annotations

from pydantic import BaseModel, Field


class StudentEmailUpdateRequest(BaseModel):
    """Cambio autorizado de email en Alexia."""

    email: str = Field(min_length=3, max_length=320)
    current_email: str = Field(default="", max_length=320)
    allow_replace: bool = False


class AlexiaStudentsResponse(BaseModel):
    """Página acotada de alumnos normalizados."""

    items: list[dict[str, str]]
    total: int
