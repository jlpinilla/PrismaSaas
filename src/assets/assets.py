"""Servicios tenant-scoped para inventario respaldado por GLPI."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol, cast
from uuid import uuid4

from src.control_plane.control_plane import ControlPlane
from src.security_core.core import AuditService, SecurityContext


class GlpiOperationError(RuntimeError):
    """Error sanitizable de GLPI conservando su código HTTP."""

    def __init__(self, status_code: int, message: str = "operación GLPI fallida") -> None:
        super().__init__(message)
        self.status_code = status_code


class GlpiClient(Protocol):
    """Cliente mínimo de GLPI; cada instancia pertenece a un tenant."""

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ejecuta una operación autenticada sin exponer tokens."""


class TenantGlpiClient:
    """Adaptador que fija la sesión y credenciales de un único tenant."""

    def __init__(self, client: GlpiClient, tenant_id: str) -> None:
        self._client = client
        self.tenant_id = tenant_id

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._client.request(method, path, json)


@dataclass(frozen=True)
class AssetRecord:
    """Vista pública de un activo; GLPI conserva la fuente de verdad."""

    asset_id: str
    tenant_id: str
    serial: str
    name: str
    center_id: str | None
    user_id: str | None
    state: str
    raw: dict[str, Any]


class AssetService:
    """Orquesta búsquedas, asignaciones y reconciliación contra GLPI."""

    def __init__(
        self,
        client_factory: Any,
        control_plane: ControlPlane,
        audit: AuditService,
        *,
        license_checker: Any | None = None,
    ) -> None:
        self.client_factory = client_factory
        self.control_plane = control_plane
        self.audit = audit
        self.license_checker = license_checker
        self._locks: dict[tuple[str, str], threading.Lock] = {}

    def _client(self, tenant_id: str) -> GlpiClient:
        try:
            return cast(GlpiClient, self.client_factory.get(tenant_id))
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error

    def _authorize(self, context: SecurityContext, permission: str, center_id: str | None = None) -> None:
        context.require(permission, context.tenant.tenant_id, center_id)
        try:
            self.control_plane.authorize_operation(context.tenant.tenant_id)
        except LookupError as error:
            raise PermissionError("empresa no encontrada") from error
        licensed = (
            self.license_checker(context.tenant.tenant_id, "assets")
            if self.license_checker is not None
            else self.control_plane.check_license(context.tenant.tenant_id, "assets")
        )
        if not licensed:
            raise PermissionError("licencia de inventario no disponible")

    @staticmethod
    def _normalize(item: dict[str, Any], tenant_id: str) -> AssetRecord:
        asset_id = str(item.get("id", "")).strip()
        serial = str(item.get("serial", "")).strip()
        if not asset_id or not serial:
            raise ValueError("activo GLPI inconsistente")
        center_value = item.get("center_id")
        user_value = item.get("user_id")
        return AssetRecord(
            asset_id,
            tenant_id,
            serial,
            str(item.get("name", "")).strip(),
            str(center_value).strip() if center_value is not None and str(center_value).strip() else None,
            str(user_value).strip() if user_value is not None and str(user_value).strip() else None,
            str(item.get("state", "unknown")).strip() or "unknown",
            dict(item),
        )

    @staticmethod
    def _public(record: AssetRecord) -> dict[str, Any]:
        return {
            "id": record.asset_id,
            "serial": record.serial,
            "name": record.name,
            "center_id": record.center_id,
            "user_id": record.user_id,
            "state": record.state,
        }

    def list(
        self,
        context: SecurityContext,
        *,
        serial: str | None = None,
        center_id: str | None = None,
        user_id: str | None = None,
        limit: int = 25,
        next_link: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        self._authorize(context, "assets:read", center_id)
        bounded = max(1, min(limit, 50))
        params = "&".join(
            f"{key}={value}"
            for key, value in (("serial", serial), ("center_id", center_id), ("user_id", user_id))
            if value
        )
        path = next_link or f"/Computer?limit={bounded}" + (f"&{params}" if params else "")
        payload = self._client(context.tenant.tenant_id).request("GET", path)
        records: list[AssetRecord] = []
        seen_serials: set[str] = set()
        for item in payload.get("items", payload.get("value", [])):
            record = self._normalize(item, context.tenant.tenant_id)
            if record.serial.casefold() in seen_serials:
                raise ValueError("activos duplicados por número de serie")
            seen_serials.add(record.serial.casefold())
            if context.center_id is not None and record.center_id not in (None, context.center_id):
                continue
            records.append(record)
        return [self._public(record) for record in records[:bounded]], payload.get("next_link")

    def get(self, context: SecurityContext, asset_id: str, correlation_id: str) -> dict[str, Any]:
        self._authorize(context, "assets:read")
        payload = self._client(context.tenant.tenant_id).request("GET", f"/Computer/{asset_id}")
        record = self._normalize(payload, context.tenant.tenant_id)
        context.require("assets:read", context.tenant.tenant_id, record.center_id)
        self.audit.record(context, "asset.read", asset_id, correlation_id)
        return self._public(record)

    def assignments(self, context: SecurityContext, asset_id: str, correlation_id: str) -> dict[str, Any]:
        asset = self.get(context, asset_id, correlation_id)
        return {"asset_id": asset_id, "user_id": asset["user_id"], "center_id": asset["center_id"]}

    def assign(
        self,
        context: SecurityContext,
        asset_id: str,
        user_id: str,
        center_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self._authorize(context, "assets:write", center_id)
        if context.center_id is not None and center_id != context.center_id:
            raise PermissionError("centro no autorizado")
        key = (context.tenant.tenant_id, asset_id)
        lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            current = self.get(context, asset_id, correlation_id)
            if current["user_id"] == user_id and current["center_id"] == center_id:
                return {
                    "asset_id": asset_id,
                    "status": "completed",
                    "steps": [{"name": "already_assigned", "status": "completed"}],
                }
            steps = [{"name": "validated", "status": "completed"}]
            client = self._client(context.tenant.tenant_id)
            try:
                client.request("PUT", f"/Computer/{asset_id}", {"users_id": user_id, "center_id": center_id})
                steps.append({"name": "glpi_update", "status": "completed"})
                verified = self._normalize(client.request("GET", f"/Computer/{asset_id}"), context.tenant.tenant_id)
                if verified.user_id != user_id or verified.center_id != center_id:
                    steps.append({"name": "readback", "status": "failed:inconsistent"})
                    return {"asset_id": asset_id, "status": "partial", "steps": steps}
                steps.append({"name": "readback", "status": "completed"})
            except GlpiOperationError as error:
                steps.append({"name": "glpi_update", "status": f"failed:{error.status_code}"})
                return {"asset_id": asset_id, "status": "partial", "steps": steps}
            self.audit.record(context, "asset.assigned", asset_id, correlation_id)
            return {"asset_id": asset_id, "status": "completed", "steps": steps}

    def transition(
        self,
        context: SecurityContext,
        asset_id: str,
        *,
        user_id: str | None,
        center_id: str,
        state: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        """Actualiza estado/custodia en GLPI y exige lectura posterior."""
        self._authorize(context, "assets:write", center_id)
        if context.center_id is not None and center_id != context.center_id:
            raise PermissionError("centro no autorizado")
        key = (context.tenant.tenant_id, asset_id)
        lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            current = self.get(context, asset_id, correlation_id)
            if (
                current["user_id"] == user_id
                and current["center_id"] == center_id
                and current["state"] == state
            ):
                return {"status": "completed", "steps": [{"name": "already_reconciled", "status": "completed"}]}
            steps = [{"name": "validated", "status": "completed"}]
            client = self._client(context.tenant.tenant_id)
            try:
                client.request(
                    "PUT",
                    f"/Computer/{asset_id}",
                    {"user_id": user_id, "center_id": center_id, "state": state},
                )
                steps.append({"name": "glpi_update", "status": "completed"})
                verified = self._normalize(client.request("GET", f"/Computer/{asset_id}"), context.tenant.tenant_id)
                if (
                    verified.user_id != user_id
                    or verified.center_id != center_id
                    or verified.state != state
                ):
                    steps.append({"name": "readback", "status": "failed:inconsistent"})
                    return {"status": "partial", "steps": steps}
                steps.append({"name": "readback", "status": "completed"})
            except GlpiOperationError as error:
                steps.append({"name": "glpi_update", "status": f"failed:{error.status_code}"})
                return {"status": "partial", "steps": steps}
            self.audit.record(context, "asset.transitioned", asset_id, correlation_id)
            return {"status": "completed", "steps": steps}

    def incidents(self, context: SecurityContext, asset_id: str, correlation_id: str) -> dict[str, Any]:
        asset = self.get(context, asset_id, correlation_id)
        payload = self._client(context.tenant.tenant_id).request("GET", f"/Computer/{asset_id}/incidents")
        return {
            "asset_id": asset_id,
            "items": payload.get("items", payload.get("value", [])),
            "center_id": asset["center_id"],
        }

    def create_incident(
        self,
        context: SecurityContext,
        asset_id: str,
        title: str,
        description: str,
        center_id: str | None,
        correlation_id: str,
    ) -> dict[str, Any]:
        self._authorize(context, "assets:write", center_id)
        asset = self.get(context, asset_id, correlation_id)
        if center_id and asset["center_id"] not in (None, center_id):
            raise PermissionError("centro no autorizado")
        payload = self._client(context.tenant.tenant_id).request(
            "POST",
            f"/Computer/{asset_id}/incidents",
            {"title": title, "description": description},
        )
        self.audit.record(context, "asset.incident.created", asset_id, correlation_id)
        return {"asset_id": asset_id, "incident_id": str(payload.get("id", "")), "status": "created"}

    def sync(self, context: SecurityContext, correlation_id: str) -> dict[str, Any]:
        self._authorize(context, "assets:write")
        payload = self._client(context.tenant.tenant_id).request("GET", "/Computer?limit=50")
        processed = reconciled = 0
        errors: list[dict[str, str]] = []
        for item in payload.get("items", payload.get("value", [])):
            processed += 1
            try:
                self._normalize(item, context.tenant.tenant_id)
                reconciled += 1
            except ValueError as error:
                errors.append({"asset_id": str(item.get("id", "")), "error": str(error)})
        status = "completed" if not errors else "partial"
        self.audit.record(context, "asset.sync", status, correlation_id)
        return {"status": status, "processed": processed, "reconciled": reconciled, "partial_errors": errors}


class InMemoryGlpiClient:
    """Fuente GLPI determinista para pruebas; no es un almacén SaaS paralelo."""

    def __init__(self, assets: list[dict[str, Any]] | None = None) -> None:
        self.assets = {str(item["id"]): dict(item) for item in assets or []}
        self.incidents: dict[str, list[dict[str, Any]]] = {}
        self.fail_status: int | None = None

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.fail_status is not None:
            raise GlpiOperationError(self.fail_status)
        parts = path.split("?", 1)[0].strip("/").split("/")
        if len(parts) >= 2 and parts[0] == "Computer":
            asset_id = parts[1]
            if asset_id not in self.assets:
                raise GlpiOperationError(404, "activo no encontrado")
            if len(parts) == 3 and parts[2] == "incidents":
                if method == "GET":
                    return {"items": list(self.incidents.get(asset_id, []))}
                incident = {"id": str(uuid4()), **(json or {})}
                self.incidents.setdefault(asset_id, []).append(incident)
                return incident
            if method == "GET":
                return dict(self.assets[asset_id])
            if method == "PUT":
                changes = dict(json or {})
                if "users_id" in changes:
                    changes["user_id"] = changes.pop("users_id")
                self.assets[asset_id].update(changes)
                return {"id": asset_id}
        if method == "GET" and parts and parts[0] == "Computer":
            return {"items": list(self.assets.values())}
        raise GlpiOperationError(400, "operación GLPI no soportada")


class TenantGlpiFactory:
    """Crea una instancia GLPI aislada por tenant y nunca comparte sesión."""

    def __init__(self, clients: dict[str, GlpiClient]) -> None:
        self._clients = clients

    def get(self, tenant_id: str) -> TenantGlpiClient:
        try:
            return TenantGlpiClient(self._clients[tenant_id], tenant_id)
        except KeyError as error:
            raise PermissionError("GLPI no configurado para el tenant") from error
