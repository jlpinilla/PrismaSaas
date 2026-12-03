"""Contratos API para control de accesos de visitantes."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class VisitCreateRequest(BaseModel):
    """Alta minimizada de visitante."""

    visitor_name: str = Field(min_length=1, max_length=160)
    identity_document: str = Field(min_length=3, max_length=80)
    identity_type: str = Field(min_length=1, max_length=40)
    host_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=500)
    center_id: str = Field(min_length=1, max_length=100)
    card_id: str = Field(min_length=1, max_length=100)


class VisitCheckoutRequest(BaseModel):
    """Tarjeta opcional para verificar la salida."""

    card_id: str | None = Field(default=None, max_length=100)


class VisitListResponse(BaseModel):
    """Página tenant-scoped de visitas sin documento bruto."""

    items: list[dict[str, Any]]
    total: int


class OcrPreviewRequest(BaseModel):
    """Texto OCR efímero recibido de un agente local."""

    ocr_text: str = Field(min_length=1, max_length=10000)
