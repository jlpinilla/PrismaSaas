"""Contratos del inventario de dispositivos y operaciones GLPI."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AssetSearchResponse(BaseModel):
    """Página de activos normalizados desde GLPI."""

    items: list[dict[str, Any]]
    next_link: str | None = None


class AssetAssignmentRequest(BaseModel):
    """Asignación de un activo a usuario y centro autorizados."""

    user_id: str = Field(min_length=1, max_length=200)
    center_id: str = Field(min_length=1, max_length=100)


class AssetIncidentRequest(BaseModel):
    """Incidencia asociada a un activo sin secretos ni payload GLPI."""

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    center_id: str | None = Field(default=None, max_length=100)


class AssetSyncResponse(BaseModel):
    """Resultado de sincronización con reconciliación visible."""

    status: str
    processed: int
    reconciled: int
    partial_errors: list[dict[str, str]]
