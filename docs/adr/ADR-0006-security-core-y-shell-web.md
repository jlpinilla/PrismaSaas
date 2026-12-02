# ADR-0006: Security Core y shell web

## Estado

Aceptado para P05.

## Decisión

Centralizar autorización, auditoría, rate limiting, política de archivos,
sesiones y factorías tenant-scoped en Python. El frontend React solo representa
estado permitido y no contiene secretos ni decisiones de autorización.

## Consecuencia

Los workers pueden ejecutarse desde HTTP o procesos separados sin acoplarse a
Qt. La shell visual es accesible y responsive, pero todas las operaciones
críticas deben atravesar el Security Core.
