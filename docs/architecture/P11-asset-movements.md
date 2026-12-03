# P11 · Entrega, devolución y firma

## Regla de custodia

`MovementService.create` actualiza GLPI y exige una lectura posterior antes de
crear el documento. Si GLPI falla o devuelve datos inconsistentes, conserva un
movimiento `partial` con sus pasos y no genera documento ni abre una firma.
Las operaciones repetidas para el mismo activo y tipo son idempotentes.

## Documentos

`PrivateDocumentStore` conserva bytes privados, versiones y SHA-256. El
documento provisional no se elimina cuando la firma caduca o falla; el firmado
se guarda como una nueva versión. El acceso exige `assets:documents` y el mismo
tenant.

## Firma

La firma de navegador/tablet usa una sesión de diez minutos con token
almacenado solo como hash, un solo uso y bloqueo concurrente. La captura
manuscrita se distingue de `qualified`; esta última devuelve que requiere un
proveedor cualificado externo y nunca se presenta como firma cualificada.

El protocolo `LocalWacomAgent` representa un agente local firmado que captura
por la frontera aprobada, sin abrir puertos públicos. Los endpoints SaaS solo
reciben la captura web o coordinan la sesión.

## API

- `POST/GET /api/v1/asset-movements`
- `GET /api/v1/asset-movements/{id}`
- `POST /api/v1/asset-movements/{id}/signatures`
- `POST /api/v1/signatures/{session_id}/complete`
- `GET /api/v1/documents/{id}`

Todas las rutas aplican tenant, centro, permisos, auditoría mínima y respuestas
explícitas ante estados parciales.
