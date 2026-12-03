# P17: auditoría transversal e integridad

## Modelo

`AuditEventService` centraliza `tenant_id`, `actor_id`, acción, objetivo,
resultado, `correlation_id`, fecha y hash encadenado. `AuditService` permanece
como fachada compatible para los servicios P05-P16, por lo que las operaciones
existentes siguen usando el mismo motor.

Los valores que contienen passwords, tokens, secretos, credenciales, biometría,
fotografías, payloads o contenido se redactan antes de persistir. Los eventos
se consultan mediante copias inmutables y `verify_integrity()` detecta
manipulaciones.

## Fallos y acceso

La política por defecto es `fail_closed` para eventos críticos: si falla la
persistencia, la operación no recibe un falso éxito. `fail_safe` existe solo
para telemetría no crítica y queda explícitamente seleccionado por el
integrador.

`GET /api/v1/audit-events` pagina por cursor y `GET
/api/v1/audit-events/export` genera CSV sanitizado. Ambos exigen `audit:read`
y filtran por el tenant del contexto. Las autenticaciones y denegaciones de API
también producen eventos mínimos.
