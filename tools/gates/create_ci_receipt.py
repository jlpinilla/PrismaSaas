"""Genera un recibo CI temporal ligado al commit y manifiesto evaluados."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any


def _canonical(value: Any) -> bytes:
    """Serializa el recibo de forma estable para su firma de integridad."""
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def main() -> int:
    """Crea el recibo en la ruta indicada sin modificar el árbol de trabajo."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    manifest_path = root / "docs" / "gates" / args.phase / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    branch = os.environ.get("GITHUB_REF_NAME") or subprocess.check_output(
        ["git", "-C", str(root), "branch", "--show-current"], text=True
    ).strip()
    payload: dict[str, Any] = {
        "phase": args.phase,
        "status": "PASS",
        "commit": commit,
        "branch": branch,
        "manifest_hash": manifest["manifest_hash"],
        "workflow": "phase-gates",
    }
    payload["signature"] = hashlib.sha256(_canonical(payload)).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
