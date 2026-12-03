# Evidencia P10

## Precheck

P09 pasó el precheck estricto con recibo CI antes de iniciar P10.

## Cobertura local

- Cliente GLPI tenant-scoped con sesión aislada y errores explícitos.
- Inventario paginado por serie, centro y usuario.
- Ficha, asignaciones e incidencias mediante API v1.
- Actualización con lectura posterior y resultado `partial`.
- Reconciliación idempotente sin inventario maestro paralelo.
- Duplicados por serie, datos inconsistentes y respuestas 429/5xx cubiertos.
- Permisos por empresa/centro, licencia y auditoría sin payload sensible.

## Hipótesis

La URL y tokens reales de GLPI se conectarán al tenant MVP mediante
`GlpiApiClient`; el adaptador in-memory solo se usa en pruebas locales.
