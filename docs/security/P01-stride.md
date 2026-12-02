# Modelo STRIDE P01

| Amenaza | Superficie | Control requerido |
|---|---|---|
| Spoofing | identidad web y Graph | OIDC, validación de issuer/audience y tenant |
| Tampering | APIs, colas y exportaciones | autorización backend, firmas y hashes |
| Repudiation | operaciones administrativas | `AuditSink`, actor, tenant, acción y timestamp |
| Information disclosure | logs, PDF, SMTP y Graph | minimización, redacción y aislamiento por tenant |
| Denial of service | Graph, GLPI, SMTP y workers | timeouts, límites, backoff y circuit breaker |
| Elevation of privilege | roles y acciones técnicas | permisos explícitos y comprobación server-side |

Este modelo es un contrato de diseño; no implica que las integraciones estén
validadas.
