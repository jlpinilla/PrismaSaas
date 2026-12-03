# Evidencia P14

## Precheck

P13 pasó el precheck estricto con recibo CI antes de iniciar P14.

## Cobertura local

- Fixtures SOAP de alumnos con namespaces, BOM lógico y duplicados.
- Consultas de alumnos, grupos y tutores limitadas por tenant y centro.
- Rechazo de DTD/entidades y XML superior al límite.
- Allowlist HTTPS, TLS obligatorio y errores de red sanitizados.
- Validación de dominio frente a dominios Microsoft verificados.
- Precedencia de email, permiso de reemplazo e idempotencia.
- Fallo remoto representado como resultado parcial sin XML en logs.

## Hipótesis

El transporte HTTPS SOAP y el gestor seguro de credenciales se conectarán al
MVP mediante `AlexiaTransport` y `CredentialStore`; los adaptadores in-memory
solo se usan en pruebas locales.
