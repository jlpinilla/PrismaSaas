"""Custodia de activos, documentos inmutables y sesiones de firma breves."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol
from uuid import uuid4

from src.assets.assets import AssetService, GlpiOperationError
from src.security_core.core import AuditService, SecurityContext


class LocalWacomAgent(Protocol):
    """Frontera para un agente local firmado; no abre puertos públicos."""

    def capture(self, movement_id: str) -> bytes:
        """Captura PNG a través del agente local aprobado."""


@dataclass(frozen=True)
class DocumentRecord:
    """Documento privado versionado por movimiento y hash de integridad."""

    document_id: str
    tenant_id: str
    movement_id: str
    version: int
    content: bytes
    content_hash: str
    kind: str
    created_at: datetime


class PrivateDocumentStore:
    """Almacén privado in-memory para MVP; no expone rutas del filesystem."""

    def __init__(self) -> None:
        self._documents: dict[str, DocumentRecord] = {}
        self._versions: dict[tuple[str, str], int] = {}
        self._lock = threading.RLock()

    def put(self, tenant_id: str, movement_id: str, kind: str, content: bytes) -> DocumentRecord:
        if not content:
            raise ValueError("documento vacío")
        key = (movement_id, kind)
        with self._lock:
            version = self._versions.get(key, 0) + 1
            record = DocumentRecord(
                str(uuid4()),
                tenant_id,
                movement_id,
                version,
                bytes(content),
                hashlib.sha256(content).hexdigest(),
                kind,
                datetime.now(timezone.utc),
            )
            self._versions[key] = version
            self._documents[record.document_id] = record
            return record

    def get(self, context: SecurityContext, document_id: str) -> DocumentRecord:
        try:
            record = self._documents[document_id]
        except KeyError as error:
            raise LookupError("documento no encontrado") from error
        if record.tenant_id != context.tenant.tenant_id:
            raise PermissionError("documento no autorizado")
        context.require("assets:documents", context.tenant.tenant_id)
        return record


@dataclass
class MovementRecord:
    """Estado auditable de una entrega o devolución."""

    movement_id: str
    tenant_id: str
    asset_id: str
    movement_type: str
    user_id: str
    center_id: str
    accessories: tuple[str, ...]
    incident_ids: tuple[str, ...]
    actor_id: str
    state: str
    steps: list[dict[str, str]]
    document_id: str | None = None
    signature_session_id: str | None = None
    signature_kind: str | None = None


@dataclass
class _SignatureSession:
    session_id: str
    tenant_id: str
    movement_id: str
    token_hash: bytes
    expires_at: datetime
    status: str = "pending"


class MovementService:
    """Coordina GLPI, documento y firma sin perder estados parciales."""

    def __init__(
        self,
        assets: AssetService,
        documents: PrivateDocumentStore,
        audit: AuditService,
        *,
        session_minutes: int = 10,
        wacom_agent: LocalWacomAgent | None = None,
    ) -> None:
        self.assets = assets
        self.documents = documents
        self.audit = audit
        self.session_timeout = timedelta(minutes=max(1, session_minutes))
        self.wacom_agent = wacom_agent
        self._movements: dict[tuple[str, str], MovementRecord] = {}
        self._by_id: dict[tuple[str, str], MovementRecord] = {}
        self._sessions: dict[str, _SignatureSession] = {}
        self._lock = threading.RLock()

    def _movement(self, context: SecurityContext, movement_id: str) -> MovementRecord:
        try:
            record = self._by_id[(context.tenant.tenant_id, movement_id)]
        except KeyError as error:
            raise LookupError("movimiento no encontrado") from error
        return record

    @staticmethod
    def _pdf(title: str, movement: MovementRecord) -> bytes:
        """Genera un PDF mínimo y determinista sin guardar datos fuera del store."""
        text = (
            f"{title}\nMovimiento: {movement.movement_id}\nActivo: {movement.asset_id}\n"
            f"Usuario: {movement.user_id}\nCentro: {movement.center_id}\n"
            f"Accesorios: {', '.join(movement.accessories) or '-'}\n"
        ).replace("(", "[").replace(")", "]").replace("\\", "/")
        stream = f"BT /F1 10 Tf 50 780 Td ({text.replace(chr(10), ') Tj 0 -14 Td (')}) Tj ET".encode()
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            ),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        ]
        result = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for index, obj in enumerate(objects, 1):
            offsets.append(len(result))
            result.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
        xref = len(result)
        result.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
        result.extend(b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets[1:]))
        result.extend(
            f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
        )
        return bytes(result)

    def create(
        self,
        context: SecurityContext,
        *,
        asset_id: str,
        movement_type: str,
        user_id: str,
        center_id: str,
        accessories: list[str],
        incident_ids: list[str],
        correlation_id: str,
    ) -> MovementRecord:
        context.require("assets:write", context.tenant.tenant_id, center_id)
        if movement_type not in {"delivery", "return"}:
            raise ValueError("tipo de movimiento no válido")
        if len(accessories) > 50 or len(incident_ids) > 50:
            raise ValueError("demasiados accesorios o incidencias")
        key = (context.tenant.tenant_id, asset_id)
        with self._lock:
            existing = self._movements.get(key)
            if existing is not None and existing.user_id == user_id and existing.movement_type == movement_type:
                return existing
            target_state = "assigned" if movement_type == "delivery" else "returned"
            target_user = user_id if movement_type == "delivery" else None
            movement_id = str(uuid4())
            try:
                glpi = self.assets.transition(
                    context,
                    asset_id,
                    user_id=target_user,
                    center_id=center_id,
                    state=target_state,
                    correlation_id=correlation_id,
                )
            except GlpiOperationError as error:
                record = MovementRecord(
                    movement_id,
                    context.tenant.tenant_id,
                    asset_id,
                    movement_type,
                    user_id,
                    center_id,
                    tuple(accessories),
                    tuple(incident_ids),
                    context.tenant.subject_id,
                    "partial",
                    [{"name": "glpi_update", "status": f"failed:{error.status_code}"}],
                )
                self._movements[key] = record
                self._by_id[(context.tenant.tenant_id, movement_id)] = record
                return record
            steps = list(glpi["steps"])
            if glpi["status"] != "completed":
                record = MovementRecord(
                    movement_id,
                    context.tenant.tenant_id,
                    asset_id,
                    movement_type,
                    user_id,
                    center_id,
                    tuple(accessories),
                    tuple(incident_ids),
                    context.tenant.subject_id,
                    "partial",
                    steps,
                )
                self._movements[key] = record
                self._by_id[(context.tenant.tenant_id, movement_id)] = record
                return record
            record = MovementRecord(
                movement_id,
                context.tenant.tenant_id,
                asset_id,
                movement_type,
                user_id,
                center_id,
                tuple(accessories),
                tuple(incident_ids),
                context.tenant.subject_id,
                "document_ready",
                steps + [{"name": "document", "status": "pending"}],
            )
            document = self.documents.put(
                context.tenant.tenant_id,
                movement_id,
                movement_type,
                self._pdf("Entrega" if movement_type == "delivery" else "Devolución", record),
            )
            record.document_id = document.document_id
            record.steps[-1] = {"name": "document", "status": "completed"}
            self._movements[key] = record
            self._by_id[(context.tenant.tenant_id, movement_id)] = record
            self.audit.record(context, f"asset.{movement_type}.created", movement_id, correlation_id)
            return record

    def get(self, context: SecurityContext, movement_id: str, correlation_id: str) -> MovementRecord:
        context.require("assets:read", context.tenant.tenant_id)
        record = self._movement(context, movement_id)
        self.audit.record(context, "asset.movement.read", movement_id, correlation_id)
        return record

    def open_signature(
        self, context: SecurityContext, movement_id: str, correlation_id: str
    ) -> tuple[str, str, datetime]:
        context.require("assets:write", context.tenant.tenant_id)
        movement = self._movement(context, movement_id)
        if movement.state != "document_ready" or not movement.document_id:
            raise ValueError("el movimiento no está listo para firmar")
        token = secrets.token_urlsafe(32)
        session = _SignatureSession(
            str(uuid4()),
            context.tenant.tenant_id,
            movement_id,
            hashlib.sha256(token.encode()).digest(),
            datetime.now(timezone.utc) + self.session_timeout,
        )
        with self._lock:
            self._sessions[session.session_id] = session
            movement.signature_session_id = session.session_id
            movement.state = "signing"
            movement.steps.append({"name": "signature", "status": "pending"})
        self.audit.record(context, "asset.signature.opened", movement_id, correlation_id)
        return session.session_id, token, session.expires_at

    @staticmethod
    def _decode_png(value: str) -> bytes:
        raw = value.partition(",")[2] if value.startswith("data:") else value
        if not raw or len(raw) > 3_000_000:
            raise ValueError("firma vacía o demasiado grande")
        try:
            content = base64.b64decode(raw, validate=True)
        except (ValueError, binascii.Error) as error:
            raise ValueError("firma no válida") from error
        if not content.startswith(b"\x89PNG\r\n\x1a\n") or len(content) > 2 * 1024 * 1024:
            raise ValueError("firma PNG no válida")
        return content

    def complete_signature(
        self,
        context: SecurityContext,
        session_id: str,
        token: str,
        *,
        signature_kind: str,
        signature_png_base64: str | None,
        correlation_id: str,
    ) -> MovementRecord:
        context.require("assets:write", context.tenant.tenant_id)
        with self._lock:
            try:
                session = self._sessions[session_id]
            except KeyError as error:
                raise LookupError("sesión de firma no encontrada") from error
            if session.tenant_id != context.tenant.tenant_id or not hmac.compare_digest(
                session.token_hash, hashlib.sha256(token.encode()).digest()
            ):
                raise PermissionError("sesión de firma no autorizada")
            if datetime.now(timezone.utc) >= session.expires_at:
                session.status = "expired"
                raise PermissionError("sesión de firma caducada")
            if session.status != "pending":
                raise ValueError("sesión de firma no disponible")
            if signature_kind == "qualified":
                raise NotImplementedError("la firma electrónica cualificada requiere un proveedor cualificado")
            if signature_kind != "handwritten" or not signature_png_base64:
                raise ValueError("tipo o captura de firma no válida")
            signature = self._decode_png(signature_png_base64)
            movement = self._movement(context, session.movement_id)
            source = self.documents.get(context, movement.document_id or "")
            signed_content = (
                source.content
                + b"\n% handwritten-signature "
                + hashlib.sha256(signature).hexdigest().encode()
            )
            signed = self.documents.put(context.tenant.tenant_id, movement.movement_id, "signed", signed_content)
            movement.document_id = signed.document_id
            movement.signature_kind = "handwritten"
            movement.state = "completed"
            movement.steps[-1] = {"name": "signature", "status": "completed"}
            session.status = "signed"
            self.audit.record(context, "asset.signature.completed", movement.movement_id, correlation_id)
            return movement

    def complete_with_wacom(
        self,
        context: SecurityContext,
        session_id: str,
        token: str,
        correlation_id: str,
    ) -> MovementRecord:
        """Completa una captura Wacom mediante un agente local ya aprobado."""
        if self.wacom_agent is None:
            raise NotImplementedError("agente local Wacom no configurado")
        with self._lock:
            try:
                session = self._sessions[session_id]
                movement = self._movement(context, session.movement_id)
                signature = self.wacom_agent.capture(movement.movement_id)
            except KeyError as error:
                raise LookupError("sesión de firma no encontrada") from error
            except Exception:
                session.status = "error"
                movement.steps[-1] = {"name": "signature", "status": "failed:wacom"}
                raise
        encoded = base64.b64encode(signature).decode("ascii")
        return self.complete_signature(
            context,
            session_id,
            token,
            signature_kind="handwritten",
            signature_png_base64=encoded,
            correlation_id=correlation_id,
        )

    def document(self, context: SecurityContext, document_id: str) -> DocumentRecord:
        return self.documents.get(context, document_id)
