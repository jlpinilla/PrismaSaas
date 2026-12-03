# P18 · Panel ISO 27001, riesgos y evidencias

## Alcance

P18 proporciona una matriz operativa para los controles ISO 27001:2022
seleccionados, riesgos y evidencias. No certifica el sistema ni calcula
porcentajes de cumplimiento.

## API

- `GET /api/v1/iso/controls` requiere `iso:read`.
- `GET /api/v1/iso/evidences` requiere `iso:read`.
- `POST /api/v1/iso/evidences` requiere `iso:evidence:write`.
- `GET /api/v1/iso/risks` requiere `iso:read`.
- `POST /api/v1/iso/risks` requiere `iso:write`.
- `GET /api/v1/iso/reports` requiere `iso:read`.

El tenant procede exclusivamente del token. Las evidencias se reciben como
Base64, se limitan a 5 MiB y se almacenan con SHA-256. Las respuestas nunca
devuelven el contenido documental. Fechas de caducidad e integridad se
comprueban al generar el informe.

## Controles

La matriz incluye A.5.15-A.5.18, A.5.24-A.5.28, A.5.34, A.8.8, A.8.13,
A.8.15, A.8.16, A.8.24, A.8.25 y A.8.28. Cada informe aporta fecha,
identificadores de evidencias actuales y número de eventos de auditoría como
procedencia.

## Seguridad y límites del MVP

La autorización se valida en servicio y API, con aislamiento por tenant y
auditoría de altas. Los riesgos e incidentes están modelados para su extensión
posterior; el MVP publica los riesgos y no expone conclusiones automáticas.
La persistencia actual es in-memory y debe sustituirse por almacenamiento
duradero antes de producción.
