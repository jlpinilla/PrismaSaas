# Arquitectura P07: alta de docentes y PAS

La ruta `POST /api/v1/staff` recibe datos personales, laborales, centro,
puesto, relación y manager. El backend deriva el tenant y los scopes del
Bearer; el cliente no puede escoger permisos ni saltarse el ámbito de centro.

`StaffService` valida empresa activa, licencia `users`, dominio verificado,
duplicados y ámbito antes de invocar a `UsersService`. `UserMapper` construye
el payload de Graph sin `passwordProfile`: el acceso se completa mediante el
flujo autorizado de identidad, no por una contraseña enviada por correo.

La creación es idempotente por tenant y UPN. Los pasos completados y fallidos
se conservan como resultado parcial sanitizado. Los errores Graph 429 y 5xx
se mantienen visibles para que la capa API devuelva un error explícito.
`GET /api/v1/staff/{id}` vuelve a comprobar tenant y scope y registra auditoría.

La integración real de Graph requiere un cliente autenticado inyectado. El
adaptador `InMemoryGraphClient` solo se utiliza por defecto en pruebas y
desarrollo local; no acredita una integración externa de producción.
