"""Valida manifiestos, hashes y recibos CI de los gates de PrismaSaaS."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def _canonical_json(value: Any) -> bytes:
    """Serializa datos de forma estable para calcular hashes reproducibles."""
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _sha256_file(path: Path) -> str:
    """Calcula el SHA-256 de una evidencia con saltos de línea normalizados."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk.replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def _git_value(root: Path, *arguments: str) -> str:
    """Obtiene un valor de Git y falla explícitamente si no está disponible."""
    result = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _load_json(path: Path) -> dict[str, Any]:
    """Carga un objeto JSON y valida que tenga la forma de objeto."""
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: se esperaba un objeto JSON")
    return value


def _manifest_hash(manifest: dict[str, Any]) -> str:
    """Calcula el hash del manifiesto excluyendo su propio campo de hash."""
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_hash"}
    return hashlib.sha256(_canonical_json(unsigned)).hexdigest()


def _receipt_signature(receipt: dict[str, Any]) -> str:
    """Calcula la firma de integridad del recibo excluyendo la firma."""
    unsigned = {key: value for key, value in receipt.items() if key != "signature"}
    return hashlib.sha256(_canonical_json(unsigned)).hexdigest()


def validate_gate(root: Path, phase: str, strict: bool, require_ci_receipt: bool) -> list[str]:
    """Valida el gate indicado contra el commit y la rama actualmente comprobados."""
    errors: list[str] = []
    gate_dir = root / "docs" / "gates" / phase
    manifest_path = gate_dir / "manifest.json"
    if not manifest_path.is_file():
        return [f"No existe el manifiesto de {phase}: {manifest_path}"]

    try:
        manifest = _load_json(manifest_path)
        current_commit = _git_value(root, "rev-parse", "HEAD")
        current_branch = os.environ.get("GITHUB_REF_NAME") or _git_value(root, "branch", "--show-current")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        return [f"No se pudo obtener el estado verificable del repositorio: {error}"]

    if manifest.get("phase") != phase:
        errors.append("El manifiesto no corresponde a la fase solicitada.")
    if manifest.get("status") != "PASS":
        errors.append("El manifiesto no está en estado PASS.")
    if manifest.get("commit") not in (current_commit, "$GIT_HEAD"):
        errors.append("El PASS no corresponde al commit actual.")
    if manifest.get("branch") not in (current_branch, "$GIT_BRANCH"):
        errors.append("El PASS no corresponde a la rama actual.")
    if manifest.get("manifest_hash") != _manifest_hash(manifest):
        errors.append("El manifiesto fue manipulado o su hash no está actualizado.")

    evidence = manifest.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        errors.append("La fase no declara evidencias.")
    else:
        for item in evidence:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                errors.append("Cada evidencia debe declarar un path.")
                continue
            evidence_path = root / item["path"]
            if not evidence_path.is_file():
                errors.append(f"No existe la evidencia: {item['path']}")
                continue
            expected_hash = item.get("sha256")
            if not isinstance(expected_hash, str) or _sha256_file(evidence_path) != expected_hash:
                errors.append(f"Hash inválido en la evidencia: {item['path']}")

    receipt_override = os.environ.get("CI_RECEIPT_PATH")
    receipt_path_value = receipt_override or manifest.get("ci_receipt")
    if receipt_override:
        receipt_path: Path | None = Path(receipt_override)
    elif isinstance(receipt_path_value, str):
        receipt_path = root / receipt_path_value
    else:
        receipt_path = None
    if require_ci_receipt:
        if receipt_path is None or not receipt_path.is_file():
            errors.append("Falta el recibo CI requerido.")
        else:
            try:
                receipt = _load_json(receipt_path)
                if receipt.get("phase") != phase or receipt.get("status") != "PASS":
                    errors.append("El recibo CI no valida la fase solicitada.")
                if receipt.get("commit") != current_commit or receipt.get("branch") != current_branch:
                    errors.append("El recibo CI no corresponde al commit o rama actuales.")
                if receipt.get("manifest_hash") != manifest.get("manifest_hash"):
                    errors.append("El recibo CI referencia otro manifiesto.")
                if receipt.get("signature") != _receipt_signature(receipt):
                    errors.append("La firma de integridad del recibo CI es inválida.")
            except (OSError, ValueError, json.JSONDecodeError) as error:
                errors.append(f"Recibo CI inválido: {error}")

    if strict and not manifest.get("validation", {}).get("automated"):
        errors.append("El manifiesto no declara validación automatizada.")
    return errors


def main(argv: list[str] | None = None) -> int:
    """Expone la validación del gate como comando CLI con salida explícita."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", required=True, help="Fase a validar, por ejemplo P00.")
    parser.add_argument("--strict", action="store_true", help="Exige todos los controles del manifiesto.")
    parser.add_argument("--require-ci-receipt", action="store_true", help="Exige un recibo generado por CI.")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[2]
    errors = validate_gate(root, args.phase, args.strict, args.require_ci_receipt)
    if errors:
        print("BLOCKED")
        for error in errors:
            print(f"- {error}")
        return 1
    print(f"PASS {args.phase}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
