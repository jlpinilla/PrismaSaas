# Instrucciones permanentes de Copilot

Estas reglas aplican a todo el desarrollo de PrismaSaaS.

## Alcance y reutilización

- Inspeccionar primero los módulos, servicios, workers, repositorios y validadores existentes.
- Reutilizar una implementación existente antes de crear otra; registrar la decisión en `docs/reuse-map.md`.
- Mantener los cambios dentro del alcance de la fase activa y no modificar estilos globales sin justificación.
- Documentar las hipótesis operativas reversibles en la evidencia de la fase.

## Seguridad, privacidad y aislamiento

- Validar el tenant en cada entrada backend y aplicar autorización server-side con mínimo privilegio.
- No aceptar identificadores de tenant, permisos ni roles únicamente desde el cliente.
- Proteger secretos mediante variables de entorno o el gestor de secretos de CI; nunca almacenarlos en el repositorio.
- Registrar auditoría sin incluir contraseñas, tokens ni datos personales innecesarios.
- Validar entradas, limitar recursos y evitar filtraciones entre tenants.

## Código y documentación

- Toda función nueva o modificada debe tener docstring o TSDoc en español.
- Añadir comentarios en español solo para bloques de lógica no evidente, incluyendo entradas, salidas, errores, seguridad y concurrencia.
- Actualizar `functions.md`, el OpenAPI afectado, `docs/reuse-map.md`, pruebas y evidencias cuando corresponda.
- Mantener tipos explícitos y errores visibles; no usar capturas amplias ni fallos silenciosos.

## Gates y entrega

- No avanzar de fase sin el gate anterior en estado `PASS`.
- El PASS requiere verificación automática de CI para el commit y rama exactos.
- No declarar integraciones externas validadas si faltan credenciales o aprobaciones.
- Ejecutar linters, tipos, pruebas, escaneo de secretos y análisis de dependencias aplicables antes del cierre.
