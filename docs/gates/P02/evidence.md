# Evidencia P02

## Precheck

P01 fue validado por GitHub Actions en el commit `ac02341`; su recibo oficial
se utilizó antes de modificar P02.

## Validación

- Dos tenants ficticios (`tenant-a` y `tenant-b`) con sujetos independientes.
- Lectura, escritura, exportación y jobs cruzados rechazados o vacíos.
- Credenciales lógicas y nombres de base distintos.
- Claims incompatibles con membresía rechazados.
- Aprovisionamiento local idempotente.
- Migración Alembic con `upgrade` y `downgrade` explícitos.

La conexión PostgreSQL real no se declara validada porque no hay credenciales
ni una base externa autorizada.
