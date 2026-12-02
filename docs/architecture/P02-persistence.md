# Persistencia y aislamiento P02

## Separación de planos

- El plano de control contiene tenants, centros, suscripciones, membresías y
  referencias de conexión.
- Cada tenant obtiene una base PostgreSQL, rol SQL y credencial lógica propios.
- Los datos operativos no se almacenan en el plano de control.

## Resolución de tenant

`resolve_tenant_context` exige que `sub` y `tenant` del token coincidan con una
membresía activa. No acepta `tenant_id` desde headers o query params como
autorización.

## Recursos aislados

Las sesiones, cachés, colas, objetos y logs deben recibir el `TenantContext`.
`TenantStore` demuestra el patrón con conexiones separadas y jobs ligados al
tenant. PostgreSQL real requiere credenciales gestionadas externamente; P02 no
las inventa.

## Operación

El aprovisionador es idempotente para rol y base. La migración Alembic crea un
tenant obligatorio en datos operativos y su downgrade elimina únicamente esas
tablas. Backups, suspensión y eliminación deben ejecutarse mediante política
operativa aprobada antes de habilitar producción.
