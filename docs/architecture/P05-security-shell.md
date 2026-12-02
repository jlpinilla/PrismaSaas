# Security Core y shell P05

## Security Core

`SecurityContext.require` exige tenant, centro y permiso. La denegación es el
comportamiento por defecto. `AuditService`, `RateLimiter`, `FilePolicy`,
`SessionCookiePolicy` y `TenantScopedFactory` son reutilizables por API,
workers y UI.

## Shell web

`web/src/App.tsx` ofrece navegación, selector de centro, filtro y tabla
accesibles con labels, headings y navegación semántica. `styles.css` contiene
un layout responsive básico. La UI nunca sustituye la autorización del backend.

## Workers

El protocolo `Worker` separa trabajos de dominio de Qt y del framework web.
Cada implementación deberá recibir `SecurityContext` y volver a autorizar el
recurso antes de ejecutar.
