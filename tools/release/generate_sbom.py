"""Genera un SBOM CycloneDX declarativo para los componentes de la release."""

from __future__ import annotations

import json
import re
from pathlib import Path


def _python_components(requirements: Path) -> list[dict[str, object]]:
    components: list[dict[str, object]] = []
    pattern = re.compile(r"^\s*([A-Za-z0-9_.-]+)([<>=!~].*)?$")
    for line in requirements.read_text(encoding="utf-8").splitlines():
        match = pattern.match(line)
        if not match or line.lstrip().startswith("#"):
            continue
        name, constraint = match.groups()
        components.append(
            {
                "type": "library",
                "name": name,
                "version": constraint or "declared",
                "scope": "required",
                "purl": f"pkg:pypi/{name.lower().replace('_', '-')}",
                "properties": [{"name": "prismasaas:declared-constraint", "value": constraint or ""}],
            }
        )
    return components


def _npm_components(package_json: Path) -> list[dict[str, object]]:
    document = json.loads(package_json.read_text(encoding="utf-8"))
    components: list[dict[str, object]] = []
    for scope, dependencies in (
        ("required", document.get("dependencies", {})),
        ("optional", document.get("devDependencies", {})),
    ):
        for name, version in dependencies.items():
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": version,
                    "scope": scope,
                    "purl": f"pkg:npm/{name}",
                    "properties": [{"name": "prismasaas:declared-constraint", "value": version}],
                }
            )
    return components


def build(root: Path) -> dict[str, object]:
    components = _python_components(root / "requirements.txt")
    components.extend(_npm_components(root / "web" / "package.json"))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:prismasaas-p19-declared-dependencies",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "prismasaas",
                "name": "PrismaSaaS",
                "version": "release-candidate-P19",
            },
            "properties": [
                {"name": "prismasaas:backend", "value": "src/"},
                {"name": "prismasaas:frontend", "value": "web/"},
                {"name": "prismasaas:agent", "value": "not-present-in-repository"},
                {"name": "prismasaas:containers", "value": "not-present-in-repository"},
            ],
        },
        "components": components,
    }


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    output = root / "docs" / "security" / "sbom.cyclonedx.json"
    output.write_text(json.dumps(build(root), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
