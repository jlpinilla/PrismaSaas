# ADR-0002: Migración incremental del escritorio a SaaS

## Estado

Aceptado para P01.

## Decisión

Migrar por capacidades verticales detrás de contratos de dominio. Cada
integración heredada tendrá un adaptador testeable, un contexto de tenant y
auditoría backend antes de exponerse por API. No se copiarán clientes globales,
UI ni credenciales del escritorio.

## Clasificación

- **REUTILIZAR**: reglas puras y validadores con pruebas de caracterización.
- **EXTRAER**: servicios Graph, GLPI, Alexia, Exchange y repositorios que puedan
  recibir contexto explícito sin estado global.
- **ADAPTAR**: SMTP, PDF, Wacom, NFC y colas, porque necesitan límites SaaS,
  almacenamiento y ejecución asíncrona.
- **SUSTITUIR**: autenticación device-code y UI PySide6 como superficies de
  producto; se sustituyen por identidad web y APIs backend.

## Consecuencia

P01 no realiza extracción de código. Reduce el riesgo de duplicación y deja
bloqueadas las integraciones cuya seguridad, credenciales o tenant todavía no
estén verificadas.
