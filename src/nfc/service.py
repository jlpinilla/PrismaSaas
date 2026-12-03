"""Catálogo de tarjetas NFC, lectores y asociaciones Entra."""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext
from src.staff.staff import GraphOperationError, UsersService

FREE = "free"
OCCUPIED = "occupied"
RETIRED = "retired"
BLOCKED = "blocked"
LOST = "lost"
CARD_STATES = frozenset({FREE, OCCUPIED, RETIRED, BLOCKED, LOST})


class NfcReader(Protocol):
    """Frontera para un agente local; el SaaS no expone puertos de lectura."""

    def read_uid(self) -> str:
        """Lee un UID y lo devuelve únicamente para procesamiento efímero."""


class NfcReaderError(RuntimeError):
    """Error sanitizado del agente lector local."""


@dataclass
class NfcCardRecord:
    """Registro interno que nunca almacena el UID en claro."""

    card_id: str
    tenant_id: str
    center_id: str
    uid_hmac: str
    state: str = FREE
    employee_id: str | None = None
    assigned_at: datetime | None = None


class NfcService:
    """Gestiona tarjetas NFC con HMAC tenant-scoped y transiciones atómicas."""

    def __init__(
        self,
        control_plane: ControlPlane,
        audit: AuditService,
        *,
        tenant_keys: dict[str, bytes],
        centers: dict[str, set[str]] | None = None,
        users: UsersService | None = None,
    ) -> None:
        self.control_plane = control_plane
        self.audit = audit
        self.tenant_keys = tenant_keys
        self.centers = centers or {}
        self.users = users
        self._cards: dict[tuple[str, str], NfcCardRecord] = {}
        self._locks: dict[tuple[str, str], threading.Lock] = {}
        self._lock = threading.RLock()

    def _authorize(
        self,
        context: SecurityContext,
        permission: str,
        center_id: str | None = None,
    ) -> None:
        """Comprueba tenant, empresa, licencia, permisos y ámbito de centro."""
        context.require(permission, context.tenant.tenant_id, center_id)
        try:
            self.control_plane.authorize_operation(context.tenant.tenant_id)
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error
        if not self.control_plane.check_license(context.tenant.tenant_id, "nfc"):
            raise PermissionError("licencia NFC no disponible")
        allowed = self.centers.get(context.tenant.tenant_id)
        if center_id and allowed and center_id not in allowed:
            raise PermissionError("centro no autorizado")

    def _key(self, tenant_id: str) -> bytes:
        """Obtiene la clave del tenant sin incluirla en registros ni respuestas."""
        try:
            return self.tenant_keys[tenant_id]
        except KeyError as error:
            raise PermissionError("clave NFC del tenant no configurada") from error

    @staticmethod
    def _normalize_uid(uid: str) -> str:
        """Normaliza formatos de lector sin conservar el valor original."""
        normalized = re.sub(r"[\s:-]+", "", uid).casefold()
        if not normalized or not re.fullmatch(r"[a-z0-9]{2,256}", normalized):
            raise ValueError("UID NFC inválido")
        return normalized

    def _uid_hmac(self, tenant_id: str, uid: str) -> str:
        """Calcula un identificador no reversible y específico del tenant."""
        return hmac.new(self._key(tenant_id), self._normalize_uid(uid).encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _public(card: NfcCardRecord) -> dict[str, Any]:
        """Serializa solo datos administrativos, nunca el UID o su HMAC."""
        return {
            "card_id": card.card_id,
            "center_id": card.center_id,
            "state": card.state,
            "employee_id": card.employee_id,
            "assigned_at": card.assigned_at.isoformat() if card.assigned_at else None,
        }

    def register(
        self,
        context: SecurityContext,
        uid: str,
        center_id: str,
        correlation_id: str,
    ) -> NfcCardRecord:
        """Registra una tarjeta una sola vez por tenant y centro autorizado."""
        self._authorize(context, "nfc:write", center_id)
        uid_hmac = self._uid_hmac(context.tenant.tenant_id, uid)
        with self._lock:
            if any(
                card.uid_hmac == uid_hmac and card.tenant_id == context.tenant.tenant_id
                for card in self._cards.values()
            ):
                raise ValueError("tarjeta NFC duplicada")
            card = NfcCardRecord(str(uuid4()), context.tenant.tenant_id, center_id, uid_hmac)
            self._cards[(card.tenant_id, card.card_id)] = card
            self._locks[(card.tenant_id, card.card_id)] = threading.Lock()
        self.audit.record(context, "nfc_card.registered", card.card_id, correlation_id)
        return card

    def read(self, context: SecurityContext, uid: str, correlation_id: str) -> dict[str, Any]:
        """Consulta una tarjeta mediante HMAC; la lectura no autentica al portador."""
        self._authorize(context, "nfc:read")
        uid_hmac = self._uid_hmac(context.tenant.tenant_id, uid)
        card = next(
            (
                item
                for item in self._cards.values()
                if item.tenant_id == context.tenant.tenant_id and item.uid_hmac == uid_hmac
            ),
            None,
        )
        self.audit.record(context, "nfc_card.read", card.card_id if card else "unknown", correlation_id)
        return {"recognized": card is not None, "card": self._public(card) if card else None, "authentication": False}

    def read_from_agent(
        self,
        context: SecurityContext,
        reader: NfcReader,
        correlation_id: str,
    ) -> dict[str, Any]:
        """Procesa una lectura local y audita errores sin guardar el UID."""
        self._authorize(context, "nfc:read")
        try:
            uid = reader.read_uid()
        except NfcReaderError as error:
            self.audit.record(context, "nfc_reader.error", "reader", correlation_id)
            raise error
        return self.read(context, uid, correlation_id)

    def list(
        self,
        context: SecurityContext,
        center_id: str | None = None,
        state: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Lista tarjetas sin identificadores físicos ni resultados ilimitados."""
        self._authorize(context, "nfc:read", center_id)
        items = [
            card
            for card in self._cards.values()
            if card.tenant_id == context.tenant.tenant_id
            and (center_id is None or card.center_id == center_id)
            and (state is None or card.state == state)
            and (context.center_id is None or card.center_id == context.center_id)
        ]
        return [self._public(card) for card in items[: max(1, min(limit, 200))]]

    def _card(self, context: SecurityContext, card_id: str) -> NfcCardRecord:
        """Obtiene una tarjeta del tenant y evita referencias cruzadas."""
        try:
            card = self._cards[(context.tenant.tenant_id, card_id)]
        except KeyError as error:
            raise LookupError("tarjeta no encontrada") from error
        if context.center_id is not None and card.center_id != context.center_id:
            raise PermissionError("centro no autorizado")
        return card

    def assign(
        self,
        context: SecurityContext,
        card_id: str,
        employee_id: str,
        correlation_id: str,
        *,
        sync_graph: bool = False,
    ) -> dict[str, Any]:
        """Asocia empleado y tarjeta; Graph se confirma antes del cambio local."""
        card = self._card(context, card_id)
        self._authorize(context, "nfc:write", card.center_id)
        lock = self._locks.setdefault((card.tenant_id, card.card_id), threading.Lock())
        with lock:
            if card.state != FREE or card.employee_id is not None:
                raise ValueError("tarjeta no disponible para asociación")
            if sync_graph:
                if self.users is None:
                    raise PermissionError("sin cliente Graph autorizado")
                try:
                    self.users.update_user(
                        employee_id,
                        {"onPremisesExtensionAttributes": {"extensionAttribute1": card.card_id}},
                    )
                except GraphOperationError as error:
                    self.audit.record(context, "nfc_card.graph_association_failed", card.card_id, correlation_id)
                    raise GraphOperationError(error.status_code, "asociación Graph no persistida") from error
            card.employee_id = employee_id
            card.assigned_at = datetime.now(timezone.utc)
            card.state = OCCUPIED
        self.audit.record(context, "nfc_card.assigned", card.card_id, correlation_id)
        return {
            "status": "completed",
            "card": self._public(card),
            "graph": "completed" if sync_graph else "not_requested",
        }

    def unassign(
        self,
        context: SecurityContext,
        card_id: str,
        correlation_id: str,
        *,
        employee_id: str | None = None,
        sync_graph: bool = False,
    ) -> dict[str, Any]:
        """Desasocia empleado y libera la tarjeta solo tras sincronización válida."""
        card = self._card(context, card_id)
        self._authorize(context, "nfc:write", card.center_id)
        lock = self._locks.setdefault((card.tenant_id, card.card_id), threading.Lock())
        with lock:
            assigned_employee_id = card.employee_id
            if assigned_employee_id is None:
                raise ValueError("tarjeta ya desasociada")
            if employee_id is not None and employee_id != assigned_employee_id:
                raise ValueError("empleado no corresponde a la tarjeta")
            if sync_graph:
                if self.users is None:
                    raise PermissionError("sin cliente Graph autorizado")
                try:
                    self.users.update_user(
                        assigned_employee_id,
                        {"onPremisesExtensionAttributes": {"extensionAttribute1": None}},
                    )
                except GraphOperationError as error:
                    self.audit.record(context, "nfc_card.graph_unassociation_failed", card.card_id, correlation_id)
                    raise GraphOperationError(error.status_code, "desasociación Graph no persistida") from error
            card.employee_id = None
            card.assigned_at = None
            card.state = FREE
        self.audit.record(context, "nfc_card.unassigned", card.card_id, correlation_id)
        return {
            "status": "completed",
            "card": self._public(card),
            "graph": "completed" if sync_graph else "not_requested",
        }

    def set_state(
        self,
        context: SecurityContext,
        card_id: str,
        state: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        """Aplica transiciones administrativas sin borrar la trazabilidad."""
        card = self._card(context, card_id)
        self._authorize(context, "nfc:manage", card.center_id)
        normalized = state.casefold().strip()
        if normalized not in CARD_STATES:
            raise ValueError("estado NFC inválido")
        lock = self._locks.setdefault((card.tenant_id, card.card_id), threading.Lock())
        with lock:
            if card.employee_id is not None and normalized != OCCUPIED:
                raise ValueError("desasocie la tarjeta antes de cambiar su estado")
            if card.state == RETIRED and normalized != RETIRED:
                raise ValueError("una tarjeta dada de baja no puede reactivarse")
            card.state = normalized
        self.audit.record(context, "nfc_card.state_changed", card.card_id, correlation_id)
        return self._public(card)
