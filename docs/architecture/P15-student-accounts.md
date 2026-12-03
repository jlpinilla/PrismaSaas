# P15: cuentas Microsoft y altas masivas de alumnado

## Contrato

- `POST /api/v1/students` crea una cuenta individual.
- `POST /api/v1/students/batches` crea un lote o una previsualización.
- `GET /api/v1/students/batches/{id}` y `GET /api/v1/jobs/{id}` consultan el progreso.
- `GET /api/v1/students/batches/{id}/export` devuelve CSV sanitizado.

Las respuestas contienen identificadores, UPN, estado y pasos; nunca contienen
contraseñas temporales ni payloads Graph. Los lotes tienen un máximo de 100
elementos y una clave de idempotencia opcional, siempre aislada por tenant.

## Seguridad y fallos parciales

El servicio comprueba licencia `users`, permisos `students:write`/`students:read`,
ámbito de centro, dominio Microsoft verificado, duplicados y grupos autorizados
antes de mutar Graph. La creación usa `UsersService`; la contraseña temporal,
cuando el flujo la requiere, se entrega mediante `TemporaryPasswordDelivery`.

Cada fila mantiene sus pasos. Un fallo de Graph o Alexia no se presenta como
éxito global: el lote queda `partial` y la fila conserva el motivo sanitizado.
La sincronización Alexia es opt-in y exige `students:alexia-sync`.

## MVP y producción

La fábrica local usa adaptadores in-memory exclusivamente para desarrollo y
pruebas. En producción deben inyectarse el cliente Graph, el canal seguro de
entrega y el transporte/gestor de credenciales de Alexia.
