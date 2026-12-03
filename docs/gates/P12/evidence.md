# Evidencia P12

## Precheck

P11 quedó cerrado con recibo CI antes de iniciar P12.

## Cobertura local

- Alta de visita con centro, anfitrión, motivo, hora UTC y tarjeta.
- Aislamiento tenant/centro y licencia backend.
- Ocupación atómica de tarjeta bajo concurrencia.
- Doble checkout rechazado y liberación consistente.
- Alertas de permanencia excesiva y retención de visitas finalizadas.
- OCR efímero sin persistencia de documentos de identidad.
- Exportación autorizada sin hash documental y con mitigación de formula injection.

## Hipótesis

El agente OCR productivo y el repositorio durable se conectarán mediante
interfaces inyectables; el MVP usa almacenamiento en memoria para pruebas.
