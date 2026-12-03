# P14 · Alumnado e integración Alexia

## Aislamiento y transporte

`AlexiaService` resuelve configuración por `(tenant_id, center_id)`. Cada
configuración exige endpoint HTTPS, TLS verificado y hostname en allowlist.
Las credenciales se obtienen mediante `CredentialStore` y no se escriben en
logs, auditoría ni respuestas.

El transporte SOAP es una interfaz inyectable. El MVP incluye un transporte
fixture para pruebas; la conexión productiva debe usar un cliente HTTP con
timeouts, validación de certificados y sin redirecciones a hosts no permitidos.

## Parser y normalización

Las respuestas tienen límite de 2 MiB y se rechazan si contienen `DOCTYPE` o
`ENTITY`. Se eliminan namespaces, se normalizan campos y se deduplican alumnos
por GUID o expediente. No se conserva el XML remoto completo.

## Consultas y cambios

- `GET /api/v1/students`
- `GET /api/v1/students/groups`
- `GET /api/v1/students/tutors`
- `POST /api/v1/students/{id}/email`

Las consultas requieren `students:read`; los cambios requieren
`students:write`. El centro se valida en backend. Los emails se comparan con
dominios Microsoft verificados mediante `UsersService`; reemplazar un email
existente exige `students:write:override`.

El cambio de email remoto es idempotente por tenant, centro, alumno y email.
Si Alexia falla después de iniciar el cambio, se devuelve `partial` y se
audita el fallo, sin afirmar éxito completo.
