"""Contratos API para tarjetas NFC."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class NfcCardCreateRequest(BaseModel):
    """Alta de una tarjeta a partir de una lectura local."""

    uid: str = Field(min_length=1, max_length=256)
    center_id: str = Field(min_length=1, max_length=100)


class NfcCardStateRequest(BaseModel):
    """Cambio explícito del estado administrativo de una tarjeta."""

    state: str = Field(min_length=1, max_length=20)


class NfcAssignmentRequest(BaseModel):
    """Asociación o desasociación lógica con un usuario de Entra."""

    employee_id: str = Field(min_length=1, max_length=200)
    sync_graph: bool = False


class NfcCardResponse(BaseModel):
    """Representación pública sin UID ni HMAC."""

    card_id: str
    center_id: str
    state: str
    employee_id: str | None
    assigned_at: str | None


class NfcCardListResponse(BaseModel):
    """Listado acotado de tarjetas autorizadas."""

    items: list[dict[str, Any]]
    total: int


class NfcReaderRequest(BaseModel):
    """Lectura efímera entregada por el agente local."""

    uid: str = Field(min_length=1, max_length=256)
