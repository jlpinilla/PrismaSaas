# Evidencia P08

## Precheck

P07 pasó el precheck estricto con recibo CI antes de iniciar P08.

## Cobertura local

- Búsqueda Graph por nombre, correo o UPN con límite y paginación.
- Edición de atributos, manager y fotografía con validación backend.
- Reset con notificador inyectable, sin devolver contraseñas, y revocación.
- Habilitar/deshabilitar con permiso `staff:high_impact`.
- Baja idempotente con pasos `disable` y `revoke_sessions`.
- Estado `partial` cuando falla un paso crítico.
- Tests, Ruff y mypy ejecutados localmente.

## Hipótesis

El cliente Graph real y el canal de notificación se inyectan como adaptadores
autenticados. Los adaptadores en memoria solo sirven para pruebas locales; la
validación externa se mantiene pendiente hasta disponer del tenant MVP.
