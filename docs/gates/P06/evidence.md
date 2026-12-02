# Evidencia P06

## Precheck

P05 fue validado por GitHub Actions en el commit `e67c4df` antes de iniciar
P06.

## Cobertura

- Rutas operativas y de plataforma versionadas.
- Autorización derivada del token, sin confiar en `tenant_id` externo.
- OpenAPI 3.1, documentación desactivada en producción y errores problem+json.
- Correlation ID, rate limiting, jobs con `Idempotency-Key` y estados asíncronos.
- Webhooks HMAC con timestamp, antirreplay y DLQ sanitizada.
- Pruebas negativas de tenant, scope, documentación e idempotencia.
