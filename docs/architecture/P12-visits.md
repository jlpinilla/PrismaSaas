# P12 · Control de accesos: visitantes

## Datos y aislamiento

`VisitService` mantiene las visitas y tarjetas segregadas por tenant y centro.
Solo persiste el tipo de documento y un hash SHA-256 normalizado; el documento
en claro, el OCR y las imágenes no se almacenan. La retención elimina visitas
finalizadas fuera de la ventana configurada.

La ocupación de tarjeta y la creación de visita usan un bloqueo por
`(tenant, card_id)`. El checkout valida visita y tarjeta bajo el mismo bloqueo,
libera la tarjeta únicamente tras una transición consistente y rechaza una
segunda salida.

## Alertas y OCR

`overdue` detecta visitas activas que superan `excessive_stay` y añade una
alerta idempotente. El OCR es una previsualización efímera: un agente local
puede entregar campos para confirmación, pero el servicio SaaS no acepta
imágenes ni conserva el texto OCR.

## API

- `POST /api/v1/visits`
- `GET /api/v1/visits` y `GET /api/v1/visits/{id}`
- `POST /api/v1/visits/{id}/checkout`
- `GET /api/v1/visits/export`
- `POST /api/v1/visits/ocr-preview`

Todas las rutas requieren permisos explícitos (`visits:read`, `visits:write` o
`visits:export`), licencia `visits`, empresa activa, tenant y centro válidos.
Las exportaciones no incluyen el hash del documento y neutralizan fórmulas CSV.
