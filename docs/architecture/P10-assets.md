# P10 · Inventario de dispositivos y GLPI

## Fuente de referencia

GLPI sigue siendo la fuente de verdad. `AssetService` consulta y modifica
GLPI mediante `GlpiClient`; no crea tablas ni un inventario maestro paralelo.
`InMemoryGlpiClient` solo sirve para pruebas y desarrollo local.

## Aislamiento y permisos

- `TenantGlpiFactory` entrega un cliente separado por tenant; las credenciales y
  la sesión no se comparten.
- `SecurityContext` comprueba tenant, centro y `assets:read` o `assets:write`.
- `ControlPlane` comprueba empresa activa y licencia `assets`.
- La auditoría conserva tenant, actor, acción, recurso y correlación, nunca
  tokens, incidencias completas ni payloads sensibles.

## Operaciones

`GET /api/v1/assets` pagina y filtra por serie, centro y usuario.
`GET /api/v1/assets/{id}` y `/assignments` leen la ficha y asignación.
`POST /api/v1/assets/{id}/assignments` actualiza GLPI y verifica con una lectura
posterior. Un fallo o discrepancia devuelve `partial` con pasos visibles.
`GET/POST /api/v1/asset-incidents` consulta o crea incidencias en GLPI.
`POST /api/v1/assets/sync` ejecuta una reconciliación idempotente y reporta
activos inconsistentes o duplicados por serie.

Los errores 429 y 5xx de GLPI se propagan como errores explícitos; no se usan
`sleep` ni bloqueos heredados.
