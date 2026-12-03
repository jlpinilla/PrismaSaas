"""Matriz ISO 27001, riesgos y evidencias verificables."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from src.security_core.core import AuditService, SecurityContext

CONTROL_CODES = (
    "A.5.15",
    "A.5.16",
    "A.5.17",
    "A.5.18",
    "A.5.24",
    "A.5.25",
    "A.5.26",
    "A.5.27",
    "A.5.28",
    "A.5.34",
    "A.8.8",
    "A.8.13",
    "A.8.15",
    "A.8.16",
    "A.8.24",
    "A.8.25",
    "A.8.28",
)


@dataclass(frozen=True)
class IsoControl:
    code: str
    title: str
    owner: str
    status: str
    review_due: str


@dataclass
class IsoEvidence:
    evidence_id: str
    tenant_id: str
    control_code: str
    title: str
    source: str
    content: bytes
    content_hash: str
    created_at: str
    expires_at: str | None


@dataclass
class IsoRisk:
    risk_id: str
    tenant_id: str
    title: str
    owner: str
    status: str
    severity: str
    control_code: str | None
    due_date: str | None


@dataclass
class IsoIncident:
    incident_id: str
    tenant_id: str
    title: str
    severity: str
    status: str
    control_code: str | None
    occurred_at: str


class IsoComplianceService:
    """Gestiona controles y evidencias sin declarar certificación."""

    def __init__(self, audit: AuditService, *, review_days: int = 365) -> None:
        self.audit = audit
        self.review_days = max(1, review_days)
        now = datetime.now(timezone.utc)
        review_due = (now + timedelta(days=self.review_days)).date().isoformat()
        self._catalog = {
            code: IsoControl(code, f"Control {code}", "security", "not_assessed", review_due)
            for code in CONTROL_CODES
        }
        self._evidence: dict[tuple[str, str], IsoEvidence] = {}
        self._risks: dict[tuple[str, str], IsoRisk] = {}
        self._incidents: dict[tuple[str, str], IsoIncident] = {}
        self._lock = threading.RLock()

    def _require(self, context: SecurityContext, permission: str) -> None:
        context.require(permission, context.tenant.tenant_id)

    def list_controls(self, context: SecurityContext, status: str | None = None) -> list[IsoControl]:
        self._require(context, "iso:read")
        controls = list(self._catalog.values())
        return [control for control in controls if status is None or control.status == status]

    def add_evidence(
        self,
        context: SecurityContext,
        *,
        control_code: str,
        title: str,
        source: str,
        content: bytes,
        expires_at: str | None,
        correlation_id: str,
    ) -> IsoEvidence:
        self._require(context, "iso:evidence:write")
        if control_code not in self._catalog:
            raise ValueError("control ISO no soportado")
        if not title.strip() or not source.strip() or not content or len(content) > 5 * 1024 * 1024:
            raise ValueError("evidencia inválida o fuera de límites")
        if expires_at is not None:
            self._parse_date(expires_at)
        evidence = IsoEvidence(
            str(uuid4()),
            context.tenant.tenant_id,
            control_code,
            title.strip()[:200],
            source.strip()[:200],
            bytes(content),
            hashlib.sha256(content).hexdigest(),
            datetime.now(timezone.utc).isoformat(),
            expires_at,
        )
        with self._lock:
            self._evidence[(evidence.tenant_id, evidence.evidence_id)] = evidence
        self.audit.record(context, "iso.evidence.created", evidence.evidence_id, correlation_id)
        return evidence

    def list_evidence(self, context: SecurityContext, control_code: str | None = None) -> list[IsoEvidence]:
        self._require(context, "iso:read")
        return [
            evidence
            for (tenant_id, _), evidence in self._evidence.items()
            if tenant_id == context.tenant.tenant_id
            and (control_code is None or evidence.control_code == control_code)
        ]

    def verify_evidence(self, context: SecurityContext, evidence_id: str) -> bool:
        self._require(context, "iso:read")
        evidence = self._get_evidence(context, evidence_id)
        return hashlib.sha256(evidence.content).hexdigest() == evidence.content_hash

    def create_risk(
        self,
        context: SecurityContext,
        *,
        title: str,
        owner: str,
        severity: str,
        control_code: str | None,
        due_date: str | None,
        correlation_id: str,
    ) -> IsoRisk:
        self._require(context, "iso:write")
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("severidad no válida")
        if control_code is not None and control_code not in self._catalog:
            raise ValueError("control ISO no soportado")
        if due_date is not None:
            self._parse_date(due_date)
        risk = IsoRisk(
            str(uuid4()),
            context.tenant.tenant_id,
            title.strip()[:200],
            owner.strip()[:200],
            "open",
            severity,
            control_code,
            due_date,
        )
        self._risks[(risk.tenant_id, risk.risk_id)] = risk
        self.audit.record(context, "iso.risk.created", risk.risk_id, correlation_id)
        return risk

    def list_risks(self, context: SecurityContext) -> list[IsoRisk]:
        self._require(context, "iso:read")
        return [
            risk
            for (tenant_id, _), risk in self._risks.items()
            if tenant_id == context.tenant.tenant_id
        ]

    def record_incident(
        self,
        context: SecurityContext,
        *,
        title: str,
        severity: str,
        control_code: str | None,
        correlation_id: str,
    ) -> IsoIncident:
        self._require(context, "iso:write")
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("severidad no válida")
        incident = IsoIncident(
            str(uuid4()),
            context.tenant.tenant_id,
            title.strip()[:200],
            severity,
            "open",
            control_code,
            datetime.now(timezone.utc).isoformat(),
        )
        self._incidents[(incident.tenant_id, incident.incident_id)] = incident
        self.audit.record(context, "iso.incident.created", incident.incident_id, correlation_id)
        return incident

    def report(self, context: SecurityContext, *, control_code: str | None = None) -> dict[str, Any]:
        self._require(context, "iso:read")
        if control_code is not None and control_code not in self._catalog:
            raise ValueError("control ISO no soportado")
        controls = self.list_controls(context, None)
        evidence = self.list_evidence(context, control_code)
        now = datetime.now(timezone.utc)
        current = [
            item
            for item in evidence
            if self.verify_evidence(context, item.evidence_id)
            and (item.expires_at is None or self._parse_date(item.expires_at) >= now)
        ]
        covered = {item.control_code for item in current}
        relevant = [item for item in controls if control_code is None or item.code == control_code]
        return {
            "disclaimer": "Indicadores operativos; no constituyen certificación ISO 27001.",
            "generated_at": now.isoformat(),
            "provenance": {
                "audit_event_count": self.audit.count_for_tenant(context.tenant.tenant_id),
                "evidence_ids": [item.evidence_id for item in current],
            },
            "metrics": {
                "controls_total": len(relevant),
                "controls_with_current_evidence": len(covered.intersection({item.code for item in relevant})),
                "controls_without_current_evidence": len(
                    {item.code for item in relevant} - covered
                ),
                "evidence_current": len(current),
            },
            "controls": [
                {
                    "code": item.code,
                    "title": item.title,
                    "owner": item.owner,
                    "status": item.status,
                    "review_due": item.review_due,
                }
                for item in relevant
            ],
        }

    def _get_evidence(self, context: SecurityContext, evidence_id: str) -> IsoEvidence:
        try:
            evidence = self._evidence[(context.tenant.tenant_id, evidence_id)]
        except KeyError as error:
            raise LookupError("evidencia no encontrada") from error
        return evidence

    @staticmethod
    def _parse_date(value: str) -> datetime:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError("fecha ISO no válida") from error
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
