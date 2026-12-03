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


class AssetMovementRequest(BaseModel):
    """Datos de una entrega o devolución de custodia."""

    asset_id: str = Field(min_length=1, max_length=100)
    movement_type: str = Field(pattern="^(delivery|return)$")
    user_id: str = Field(min_length=1, max_length=200)
    center_id: str = Field(min_length=1, max_length=100)
    accessories: list[str] = Field(default_factory=list, max_length=50)
    incident_ids: list[str] = Field(default_factory=list, max_length=50)


class SignatureSessionResponse(BaseModel):
    """Sesión breve de firma; el token solo se devuelve al abrirla."""

    session_id: str
    token: str
    expires_at: str


class SignatureCompleteRequest(BaseModel):
    """Captura manuscrita o referencia a proveedor cualificado."""

    token: str = Field(min_length=20, max_length=200)
    signature_kind: str = Field(pattern="^(handwritten|qualified)$")
    signature_png_base64: str | None = Field(default=None, max_length=3_000_000)


class DocumentResponse(BaseModel):
    """Metadatos y bytes de un documento privado versionado."""

    document_id: str
    movement_id: str
    version: int
    kind: str
    content_hash: str
    content_base64: str
