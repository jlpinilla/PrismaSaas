"""Cálculos puros y exportaciones seguras para listados de personal."""

from __future__ import annotations

import csv
import io
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from html import escape
from typing import Any, Iterable

RELATION_BUCKETS = (
    "socios_definitivos",
    "socios_temp_1",
    "socios_temp_2",
    "socios_temp_3",
    "personas_contratadas",
    "personal_externo",
)
EXCLUDED_PATTERNS = ("cuentas con privilegio", "buzon y cuentas de gestion", "tecnicos flops")
EXCLUDED_MARKERS = ("?01", "?02", "8?02", "?03")


def normalize_panel_text(value: str) -> str:
    """Normaliza texto para filtros y comparación con el cálculo heredado."""
    lowered = " ".join(str(value or "").strip().casefold().split())
    return "".join(
        char for char in unicodedata.normalize("NFD", lowered) if unicodedata.category(char) != "Mn"
    )


def relation_bucket(employee_id: str) -> str | None:
    """Resuelve el bucket de relación a partir del código heredado."""
    for code, bucket in (
        ("%01", "socios_definitivos"),
        ("%03", "socios_temp_1"),
        ("%04", "socios_temp_2"),
        ("%07", "socios_temp_3"),
        ("%02", "personas_contratadas"),
        ("%05", "personal_externo"),
    ):
        if code in employee_id:
            return bucket
    return None


def is_excluded_from_panel(user: dict[str, Any]) -> bool:
    """Aplica las exclusiones funcionales heredadas sin cargar datos extra."""
    fields = ("displayName", "userPrincipalName", "mailNickname", "jobTitle", "companyName", "employeeId")
    values = [str(user.get(field) or "") for field in fields]
    normalized = " ".join(normalize_panel_text(value) for value in values if value.strip())
    if any(pattern in normalized for pattern in EXCLUDED_PATTERNS):
        return True
    raw = " ".join(value.casefold() for value in values if value)
    return any(marker in raw for marker in EXCLUDED_MARKERS)


@dataclass(frozen=True)
class PanelSummary:
    """Resumen calculado para panel, métricas y exportación."""

    total: int
    metrics: dict[str, int]
    rows: tuple[dict[str, Any], ...]
    unknown_relationship: int


def calculate_panel(users: Iterable[dict[str, Any]], center: str | None = None) -> PanelSummary:
    """Calcula panel y distribución sin efectos secundarios ni consultas Graph."""
    normalized_center = normalize_panel_text(center or "")
    metrics = {bucket: 0 for bucket in RELATION_BUCKETS}
    rows: list[dict[str, Any]] = []
    unknown = 0
    for user in users:
        department = str(user.get("department") or "").strip()
        if normalized_center and normalize_panel_text(department) != normalized_center:
            continue
        if is_excluded_from_panel(user):
            continue
        bucket = relation_bucket(str(user.get("employeeId") or ""))
        if bucket is None:
            unknown += 1
        else:
            metrics[bucket] += 1
        rows.append(
            {
                "id": user.get("id"),
                "displayName": str(user.get("displayName") or "").strip(),
                "userPrincipalName": str(user.get("userPrincipalName") or "").strip(),
                "department": department,
                "jobTitle": str(user.get("jobTitle") or "").strip(),
                "accountEnabled": bool(user.get("accountEnabled", False)),
                "relation_bucket": bucket or "unknown",
            }
        )
    return PanelSummary(len(rows), metrics, tuple(rows), unknown)


def sanitize_export_value(value: Any) -> str:
    """Mitiga formula injection en celdas que empiezan por caracteres activos."""
    text = str(value if value is not None else "")
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


class StaffExporter:
    """Genera exportaciones acotadas con tenant y caducidad."""

    def export_csv(self, rows: Iterable[dict[str, Any]]) -> bytes:
        """Genera CSV UTF-8 sanitizado para abrirlo como hoja de cálculo."""
        output = io.StringIO(newline="")
        writer = csv.DictWriter(
            output,
            fieldnames=("displayName", "userPrincipalName", "department", "jobTitle", "accountEnabled"),
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({key: sanitize_export_value(row.get(key)) for key in writer.fieldnames})
        return output.getvalue().encode("utf-8-sig")

    def export_xls(self, rows: Iterable[dict[str, Any]], expires_at: datetime) -> bytes:
        """Genera SpreadsheetML legible por Excel con fecha de caducidad."""
        values = list(rows)
        headers = ("displayName", "userPrincipalName", "department", "jobTitle", "accountEnabled")
        body = [
            '<Row><Cell><Data ss:Type="String">Caduca</Data></Cell>'
            f'<Cell><Data ss:Type="String">{escape(expires_at.isoformat())}</Data></Cell></Row>'
        ]
        header_cells = "".join(f'<Cell><Data ss:Type="String">{header}</Data></Cell>' for header in headers)
        body.append("<Row>" + header_cells + "</Row>")
        for row in values:
            body.append(
                "<Row>"
                + "".join(
                    f'<Cell><Data ss:Type="String">{escape(sanitize_export_value(row.get(header)))}</Data></Cell>'
                    for header in headers
                )
                + "</Row>"
            )
        xml = (
            '<?xml version="1.0"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" '
            'xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="Staff"><Table>'
            + "".join(body)
            + "</Table></Worksheet></Workbook>"
        )
        return xml.encode("utf-8")

    def export_pdf(self, summary: PanelSummary, expires_at: datetime) -> bytes:
        """Genera un PDF textual mínimo sin incluir datos de otro tenant."""
        lines = [f"PrismaSaaS Staff | caduca {expires_at.isoformat()}", f"Total: {summary.total}"]
        lines.extend(f"{row['displayName']} | {row['userPrincipalName']}" for row in summary.rows)
        text = "\\n".join(lines).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream = f"BT /F1 9 Tf 40 760 Td ({text[:4000]}) Tj ET".encode("latin-1", "replace")
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        ]
        content = b"%PDF-1.4\n"
        offsets = [0]
        for index, obj in enumerate(objects, 1):
            offsets.append(len(content))
            content += f"{index} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref = len(content)
        content += b"xref\n0 6\n0000000000 65535 f \n"
        content += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets[1:])
        content += f"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
        return content
