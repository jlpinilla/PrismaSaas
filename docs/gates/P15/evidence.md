# Evidencia P15

## Precheck

P14 pasó el precheck estricto con recibo CI antes de iniciar P15.

## Cobertura local

- Altas individuales reutilizando `UsersService`.
- Validación de dominio verificado, duplicados, grupos, centros y licencias.
- Preview sin mutación, deduplicación y límite máximo de 100 elementos.
- Lotes idempotentes tenant-scoped con progreso y fallos parciales.
- Entrega de contraseña temporal fuera del contrato de resultados.
- Exportación CSV con neutralización de fórmulas.
- Aislamiento de jobs entre tenants y sincronización Alexia opt-in.

## Hipótesis

Los adaptadores in-memory de la fábrica local se sustituyen por Graph, un canal
de entrega seguro y Alexia configurada por tenant antes de producción.
