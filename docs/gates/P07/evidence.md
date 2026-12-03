# Evidencia P07

## Precheck

P06 fue validado por GitHub Actions en el commit
`e748e20afbfaf2e9e9c5bacbb730663a68496484`, con recibo CI verificado antes de
iniciar P07.

## Cobertura local

- Alta REST y consulta de personal con scopes `staff:write` y `staff:read`.
- Validación de dominio verificado, licencia, duplicados, tenant y centro.
- Errores Graph 429/5xx visibles y pasos parciales.
- Mapeo sin `passwordProfile`, secretos ni contraseñas por email.
- Auditoría y repetición idempotente por tenant y UPN.
- `pytest -q`: 31 pruebas.
- `ruff check src tests`: correcto.
- `mypy tools src alembic`: correcto.

## Hipótesis y límites

La configuración prevista de las aplicaciones Graph queda documentada en
`docs/MicrosoftGraph.MD` y se acepta como hipótesis no bloqueante para el MVP.
El cliente Graph real se inyecta desde la integración de identidad; el
adaptador en memoria solo sirve para pruebas locales. La validación externa se
realizará cuando exista un tenant de pruebas y las aplicaciones estén creadas.
