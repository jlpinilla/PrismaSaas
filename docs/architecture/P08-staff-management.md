# Arquitectura P08: gestión y bajas de docentes y PAS

`UsersService` concentra las operaciones Graph reutilizadas por P07 y P08:
búsqueda acotada por nombre, correo o UPN, edición de atributos, manager,
fotografía, habilitación, deshabilitación y revocación de sesiones.

La API publica:

- `GET /api/v1/staff?query=&limit=&next_link=`
- `PATCH /api/v1/staff/{id}`
- `POST /api/v1/staff/{id}/password-reset`
- `POST /api/v1/staff/{id}/enable`
- `POST /api/v1/staff/{id}/disable`
- `POST /api/v1/staff/{id}/retire`

Las búsquedas tienen límite 50 y nunca devuelven un conjunto ilimitado. El
backend deriva tenant y scopes del token. Las operaciones de reset, baja y
cambio de estado requieren `staff:high_impact`; las cuentas privilegiadas no
pueden gestionarse con el scope ordinario.

El reset genera un token efímero y lo entrega mediante un notificador
autorizado. No devuelve ni registra contraseñas y revoca las sesiones después
de la entrega. La baja deshabilita la cuenta y revoca sesiones mediante una
máquina de pasos idempotente. Un fallo crítico produce estado `partial` y no
`retired`; el workflow conserva los pasos completados para reconciliación.
