# Evidencia P13

## Precheck

P12 pasó el precheck estricto con recibo CI antes de iniciar P13.

## Cobertura local

- Catálogo tenant-scoped y unicidad HMAC ante formatos equivalentes de UID.
- Lectura no autenticadora y ausencia del UID/HMAC en la representación pública.
- Asociación y liberación bajo concurrencia con estados consistentes.
- Bloqueo, extravío, baja y rechazo de transición mientras existe asociación.
- Aislamiento entre tenants y centros.
- Denegación Graph sin asociación local falsa.
- Frontera de agente lector y auditoría de error.

## Hipótesis

El agente lector, la clave HMAC y el permiso Graph de escritura se conectarán
mediante dependencias inyectables; el MVP usa adaptadores locales únicamente
para pruebas.
