# P16: contraseñas, bajas y devoluciones de alumnado

## API

- `POST /api/v1/students/password-resets`: reset individual por UPN o por grupo.
- `POST /api/v1/students/password-resets/excel`: reset de un CSV/Excel exportado con columna `upn`.
- `GET /api/v1/students/password-resets/{id}`: consulta sanitizada del trabajo.
- `POST /api/v1/students/{id}/offboarding`: `notify` o `execute`.
- `GET /api/v1/students/offboarding`: reporte de estados.

El reset genera la contraseña en memoria, la entrega por `StudentPasswordDelivery`,
revoca sesiones y devuelve solo UPN, estado y referencia de entrega. Los archivos
se limitan a 2 MiB, 100 filas, UPN únicos y valores sin prefijos de fórmula.

## Máquina de baja

`notify` solo registra la notificación. No modifica Graph ni deshabilita la
cuenta. `execute` exige `students:offboarding:execute`, deshabilita la cuenta,
revoca sesiones y devuelve los activos usando `MovementService`; cada paso queda
visible y un error crítico produce `partial`.

El movimiento de devolución sigue siendo la fuente de verdad de GLPI y su
documento, accesorios e incidencias. No se crea un inventario de alumnado.
