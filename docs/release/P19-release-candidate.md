# P19 · Procedimiento de release candidate

## Publicación

1. Ejecutar tests, Ruff, mypy, SCA, secret scan y validación OpenAPI.
2. Generar SBOM desde las versiones resueltas y asociarlo al commit.
3. Crear artefactos inmutables con hash y recibo CI.
4. Revisar la matriz CRA/ISO y aprobar explícitamente los bloqueos.
5. Publicar una etiqueta de release solo con todos los gates PASS.

## Despliegue y rollback

El despliegue productivo queda prohibido mientras falte backup/restore,
lockfile frontend, escaneo de secretos local/CI verificable para el commit y
artefacto firmado. Una vez disponibles:

1. Crear backup y verificar restauración en entorno aislado.
2. Aplicar migraciones compatibles y comprobar `/openapi.json`.
3. Ejecutar smoke tests de tenant, permisos y auditoría.
4. Ante fallo crítico, detener tráfico, restaurar la última versión y backup
   verificado, y registrar el incidente con correlation ID.
5. Reconciliar Graph, GLPI y Alexia antes de reabrir operaciones.

## Incidentes y divulgación

Registrar impacto, alcance, evidencia mínima y cronología sin secretos ni PII
innecesaria. Coordinar la divulgación con proveedores afectados y conservar
los identificadores CVE/OSV/GHSA cuando existan. No publicar detalles
explotables antes de aplicar mitigación.
