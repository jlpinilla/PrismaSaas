# Catálogo de funciones

## P00

| Función | Módulo | Responsabilidad |
|---|---|---|
| `validate_gate` | `tools/gates/verify_gate.py` | Valida fase, commit, rama, evidencias, hashes y recibo CI |
| `main` | `tools/gates/verify_gate.py` | Expone el validador como comando CLI |
| `main` | `tools/gates/create_ci_receipt.py` | Genera un recibo CI ligado al manifiesto y commit |

No se han creado workers, servicios ni repositorios de producto en P00.
