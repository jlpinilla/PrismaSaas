"""Pruebas del motor de gates y sus controles contra manipulación."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tools.gates.verify_gate import _canonical_json, _manifest_hash, _receipt_signature


def _write_fixture(root: Path, commit: str = "abc") -> None:
    """Crea un fixture mínimo para comprobar PASS y modificaciones inválidas."""
    evidence = root / "docs" / "gates" / "P00" / "evidence.txt"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("evidencia\n", encoding="utf-8")
    manifest = {
        "phase": "P00",
        "status": "PASS",
        "commit": commit,
        "branch": "main",
        "evidence": [
            {"path": "docs/gates/P00/evidence.txt", "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()}
        ],
        "ci_receipt": "docs/gates/P00/ci-receipt.json",
        "validation": {"automated": True},
    }
    manifest["manifest_hash"] = _manifest_hash(manifest)
    manifest_path = evidence.parent / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    receipt = {
        "phase": "P00",
        "status": "PASS",
        "commit": commit,
        "branch": "main",
        "manifest_hash": manifest["manifest_hash"],
        "workflow": "phase-gates",
    }
    receipt["signature"] = _receipt_signature(receipt)
    (evidence.parent / "ci-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")


def test_manifest_hash_changes_when_manifest_is_modified(tmp_path: Path) -> None:
    """Un manifiesto manipulado debe producir un hash distinto."""
    manifest = {"phase": "P00", "status": "PASS"}
    original = _manifest_hash(manifest)
    manifest["status"] = "BLOCKED"
    assert original != _manifest_hash(manifest)


def test_receipt_signature_changes_when_receipt_is_modified() -> None:
    """Un recibo modificado debe dejar de coincidir con su firma."""
    receipt = {"phase": "P00", "status": "PASS"}
    signature = _receipt_signature(receipt)
    receipt["status"] = "BLOCKED"
    assert signature != _receipt_signature(receipt)


def test_canonical_json_is_stable() -> None:
    """El orden de inserción no debe cambiar la representación firmada."""
    assert _canonical_json({"b": 1, "a": 2}) == _canonical_json({"a": 2, "b": 1})
