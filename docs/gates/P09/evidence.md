# Evidencia P09

## Precheck

P08 pasó el precheck estricto con recibo CI antes de iniciar P09.

## Cobertura local

- Cálculo del panel comparado con buckets y exclusiones heredadas.
- Listado paginado y filtros de centro, puesto, relación, estado y dominio.
- Métricas condicionadas a licencia Graph.
- CSV, Excel compatible y PDF con caducidad.
- Mitigación de formula injection.
- Exportación protegida por `staff:export` y aislada por tenant.
- `pytest -q`: 37 pruebas.
- Ruff y mypy correctos.

## Hipótesis

El cliente Graph real sigue siendo un adaptador inyectable. El directorio en
memoria solo se usa en pruebas locales; la configuración Graph de producción
está descrita en `docs/MicrosoftGraph.MD`.
