# Arquitectura P06: API REST v1

La API separa las rutas operativas `/api/v1` de las rutas de plataforma
`/platform/api/v1`. El principal se deriva del token Bearer y nunca de un
header o parámetro `tenant_id`; las dependencias verifican coincidencia de
tenant y scope antes de ejecutar la operación.

FastAPI genera el contrato OpenAPI 3.1. La documentación interactiva se
desactiva cuando `PRISMASAAS_ENV=production`. Los errores HTTP se serializan
como `application/problem+json` con `correlation_id` y sin secretos.

Los jobs reciben `Idempotency-Key`, devuelven `202 Accepted` y solo registran
estado de cola. La ejecución queda fuera del ciclo HTTP. Los webhooks usan un
secreto HMAC por tenant, timestamp, identificador de entrega antirreplay y
cola de mensajes fallidos sin payload ni secreto.
