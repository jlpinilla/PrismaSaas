# ADR-0005: Consola de control y break-glass

## Estado

Aceptado para P04.

## Decisión

Separar el control plane de los datos operativos. La consola devuelve salud
agregada y metadatos mínimos; cualquier acceso excepcional requiere una
aprobación break-glass auditable, limitada temporalmente y separada del
solicitante.

## Consecuencia

La administración normal no puede inspeccionar secretos ni datos empresariales.
Las operaciones de suspensión y baja preservan evidencias para auditoría.
