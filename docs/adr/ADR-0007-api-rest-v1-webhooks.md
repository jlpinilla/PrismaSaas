# ADR-0007: API REST v1, OAuth2 y webhooks

## Estado

Aceptado para P06.

## Decisión

Se adopta FastAPI para publicar contratos versionados, esquemas Pydantic,
errores `problem+json`, correlación y límites reutilizando el Security Core de
P05. La implementación actual usa un parser Bearer determinista para pruebas
de contrato; la validación OIDC y credenciales de integradores se conectará al
proveedor de identidad de P03 antes de producción.

Los jobs son asíncronos e idempotentes. Las suscripciones webhook se aíslan por
tenant y se firman con HMAC sobre timestamp y cuerpo. Las entregas repetidas o
caducadas se rechazan y los fallos se conservan en DLQ sin información
confidencial.

## Consecuencias y controles

- La autorización se prueba en backend, incluyendo acceso cruzado y scopes.
- `/docs` y `/redoc` no se exponen en producción.
- El parser de pruebas no debe sustituir la integración OIDC de producción.
- La persistencia de idempotencia, replay y DLQ deberá migrarse a almacenamiento
  durable antes de escalar horizontalmente.
