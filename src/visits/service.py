"""Servicio de visitas, tarjetas, alertas y retención."""

from __future__ import annotations

import csv
import hashlib
import io
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, List, Protocol
from uuid import uuid4

from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext


class OcrAgent(Protocol):
    """Agente local opcional; nunca recibe credenciales ni persiste imágenes."""

    def extract(self) -> dict[str, str]:
        """Devuelve campos reconocidos para confirmación manual."""


@dataclass
class CardRecord:
    card_id: str
    tenant_id: str
    center_id: str
    state: str = "free"
    visit_id: str | None = None


@dataclass
class VisitRecord:
    visit_id: str
    tenant_id: str
    visitor_name: str
    identity_type: str
    identity_hash: str
    host_id: str
    reason: str
    center_id: str
    card_id: str
    entry_at: datetime
    checkout_at: datetime | None
    state: str
    alerts: list[str]


class VisitService:
    """Registra entradas/salidas con integridad de tarjeta y retención."""

    def __init__(
        self,
        control_plane: ControlPlane,
        audit: AuditService,
        *,
        centers: dict[str, set[str]] | None = None,
        retention: timedelta = timedelta(days=90),
        excessive_stay: timedelta = timedelta(hours=8),
        ocr_agent: OcrAgent | None = None,
    ) -> None:
        self.control_plane = control_plane
        self.audit = audit
        self.centers = centers or {}
        self.retention = retention
        self.excessive_stay = excessive_stay
        self.ocr_agent = ocr_agent
        self._cards: dict[tuple[str, str], CardRecord] = {}
        self._visits: dict[tuple[str, str], VisitRecord] = {}
        self._card_locks: dict[tuple[str, str], threading.Lock] = {}
        self._lock = threading.RLock()

    def _authorize(self, context: SecurityContext, permission: str, center_id: str | None = None) -> None:
        context.require(permission, context.tenant.tenant_id, center_id)
        try:
            self.control_plane.authorize_operation(context.tenant.tenant_id)
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error
        if not self.control_plane.check_license(context.tenant.tenant_id, "visits"):
            raise PermissionError("licencia de visitas no disponible")
        allowed_centers = self.centers.get(context.tenant.tenant_id)
        if center_id and allowed_centers and center_id not in allowed_centers:
            raise PermissionError("centro no autorizado")

    @staticmethod
    def _identity_hash(value: str) -> str:
        normalized = re.sub(r"\s+", "", value).casefold()
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    @staticmethod
    def _public(record: VisitRecord) -> dict[str, Any]:
        return {
            "id": record.visit_id,
            "visitor_name": record.visitor_name,
            "identity_type": record.identity_type,
            "host_id": record.host_id,
            "reason": record.reason,
            "center_id": record.center_id,
            "card_id": record.card_id,
            "entry_at": record.entry_at.isoformat(),
            "checkout_at": record.checkout_at.isoformat() if record.checkout_at else None,
            "state": record.state,
            "alerts": list(record.alerts),
        }

    def register_card(
        self, context: SecurityContext, card_id: str, center_id: str, correlation_id: str
    ) -> dict[str, str]:
        self._authorize(context, "visits:write", center_id)
        key = (context.tenant.tenant_id, card_id)
        with self._lock:
            card = self._cards.get(key)
            if card is not None and card.state != "free":
                raise ValueError("tarjeta ocupada")
            self._cards[key] = CardRecord(card_id, context.tenant.tenant_id, center_id)
        self.audit.record(context, "visit.card.registered", card_id, correlation_id)
        return {"card_id": card_id, "state": "free"}

    def create(
        self,
        context: SecurityContext,
        *,
        visitor_name: str,
        identity_document: str,
        identity_type: str,
        host_id: str,
        reason: str,
        center_id: str,
        card_id: str,
        correlation_id: str,
        now: datetime | None = None,
    ) -> VisitRecord:
        self._authorize(context, "visits:write", center_id)
        if not identity_document.strip():
            raise ValueError("documento identificativo requerido")
        key = (context.tenant.tenant_id, card_id)
        lock = self._card_locks.setdefault(key, threading.Lock())
        with lock:
            card = self._cards.get(key)
            if card is None:
                card = CardRecord(card_id, context.tenant.tenant_id, center_id)
                self._cards[key] = card
            if card.center_id != center_id:
                raise PermissionError("tarjeta fuera del centro")
            if card.state != "free" or card.visit_id:
                raise ValueError("tarjeta ocupada")
            identity_hash = self._identity_hash(identity_document)
            if any(
                item.identity_hash == identity_hash and item.state == "active"
                for item in self._visits.values()
                if item.tenant_id == context.tenant.tenant_id
            ):
                raise ValueError("ya existe una visita activa con ese documento")
            entry_at = now or datetime.now(timezone.utc)
            visit = VisitRecord(
                str(uuid4()),
                context.tenant.tenant_id,
                visitor_name.strip(),
                identity_type.strip(),
                identity_hash,
                host_id.strip(),
                reason.strip(),
                center_id,
                card_id,
                entry_at,
                None,
                "active",
                [],
            )
            card.state = "occupied"
            card.visit_id = visit.visit_id
            self._visits[(context.tenant.tenant_id, visit.visit_id)] = visit
        self.audit.record(context, "visit.created", visit.visit_id, correlation_id)
        return visit

    def checkout(
        self,
        context: SecurityContext,
        visit_id: str,
        card_id: str | None,
        correlation_id: str,
        now: datetime | None = None,
    ) -> VisitRecord:
        self._authorize(context, "visits:write")
        try:
            visit = self._visits[(context.tenant.tenant_id, visit_id)]
        except KeyError as error:
            raise LookupError("visita no encontrada") from error
        if context.center_id is not None and visit.center_id != context.center_id:
            raise PermissionError("centro no autorizado")
        expected_card = card_id or visit.card_id
        if expected_card != visit.card_id:
            raise ValueError("tarjeta no corresponde a la visita")
        key = (context.tenant.tenant_id, visit.card_id)
        with self._card_locks.setdefault(key, threading.Lock()):
            if visit.state != "active" or visit.checkout_at is not None:
                raise ValueError("la visita ya tiene salida")
            card = self._cards.get(key)
            if card is None or card.visit_id != visit.visit_id:
                raise ValueError("integridad de tarjeta inválida")
            timestamp = now or datetime.now(timezone.utc)
            visit.checkout_at = timestamp
            visit.state = "completed"
            card.state = "free"
            card.visit_id = None
        self.audit.record(context, "visit.checkout", visit.visit_id, correlation_id)
        return visit

    def list(
        self,
        context: SecurityContext,
        *,
        center_id: str | None = None,
        state: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        self._authorize(context, "visits:read", center_id)
        items = [
            item
            for item in self._visits.values()
            if item.tenant_id == context.tenant.tenant_id
            and (not center_id or item.center_id == center_id)
            and (not state or item.state == state)
            and (context.center_id is None or item.center_id == context.center_id)
        ]
        return [self._public(item) for item in items[: max(1, min(limit, 200))]]

    def get(self, context: SecurityContext, visit_id: str) -> dict[str, Any]:
        items = self.list(context, limit=200)
        for item in items:
            if item["id"] == visit_id:
                return item
        raise LookupError("visita no encontrada")

    def overdue(self, context: SecurityContext, now: datetime | None = None) -> List[dict[str, Any]]:
        self._authorize(context, "visits:read")
        current = now or datetime.now(timezone.utc)
        result: List[dict[str, Any]] = []
        for visit in self._visits.values():
            if visit.tenant_id != context.tenant.tenant_id or visit.state != "active":
                continue
            if current - visit.entry_at >= self.excessive_stay:
                if "excessive_stay" not in visit.alerts:
                    visit.alerts.append("excessive_stay")
                result.append(self._public(visit))
        return result

    def purge_expired(self, now: datetime | None = None) -> int:
        current = now or datetime.now(timezone.utc)
        cutoff = current - self.retention
        with self._lock:
            expired = [
                key
                for key, visit in self._visits.items()
                if visit.checkout_at is not None and visit.checkout_at < cutoff
            ]
            for key in expired:
                del self._visits[key]
            return len(expired)

    def export_csv(self, context: SecurityContext, center_id: str | None = None) -> bytes:
        self._authorize(context, "visits:export", center_id)
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=(
                "id",
                "visitor_name",
                "identity_type",
                "host_id",
                "center_id",
                "entry_at",
                "checkout_at",
                "state",
            ),
        )
        writer.writeheader()
        for item in self.list(context, center_id=center_id, limit=200):
            writer.writerow({key: self._safe_csv(item.get(key, "")) for key in writer.fieldnames})
        return output.getvalue().encode("utf-8-sig")

    @staticmethod
    def _safe_csv(value: Any) -> str:
        text = str(value or "")
        return f"'{text}" if text.startswith(("=", "+", "-", "@")) else text

    def ocr_preview(self, context: SecurityContext, ocr_text: str) -> dict[str, str]:
        self._authorize(context, "visits:write")
        text = ocr_text.upper()
        match = re.search(r"\b\d{8}[A-Z]\b", text)
        return {
            "visitor_name": "",
            "identity_type": "DNI" if match else "",
            "identity_document": match.group(0) if match else "",
        }
