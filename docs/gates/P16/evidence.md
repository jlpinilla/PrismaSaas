# Evidencia P16

## Precheck

P15 pasó el precheck estricto con recibo CI antes de iniciar P16.

## Cobertura local

- Reset individual por UPN y por grupo con `UsersService`.
- CSV/Excel exportado con límite, UPN duplicado y fórmula maliciosa.
- Entrega temporal sin secretos en resultados y revocación de sesiones.
- Aislamiento tenant-scoped de trabajos y permisos explícitos.
- Notificación de baja sin deshabilitar la cuenta.
- Ejecución separada de acciones Microsoft y devoluciones mediante `MovementService`.
- Estados parciales ante errores críticos.
