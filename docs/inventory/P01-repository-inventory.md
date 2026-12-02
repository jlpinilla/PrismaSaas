# Inventario del repositorio P01

## Fuente auditada

`Prisma365 - Integración GLPI/Prisma365` se inspeccionó como referencia. El
repositorio PrismaSaaS solo contenía el motor de gates al comenzar P01.

| Área | Archivos Python | Decisión |
|---|---:|---|
| `auth` | 4 | SUSTITUIR superficie device-code; EXTRAER validaciones puras |
| `graph` | 6 | EXTRAER detrás de `GraphDirectory` |
| `glpi` | 4 | EXTRAER detrás de `AssetInventory` |
| `alexia` | 7 | ADAPTAR con proveedor aislado y tenant explícito |
| `exchange` | 3 | ADAPTAR a integración asíncrona y permisos mínimos |
| `notifications` | 4 | ADAPTAR; SMTP y Teams requieren secretos gestionados |
| `database/repositories` | 12 | EXTRAER por agregado y contexto de tenant |
| `services` | 35 | Clasificar por capacidad; no copiar fachadas globales |
| `drivers/firma` y UI | 3+ | ADAPTAR/SUSTITUIR; Wacom y PySide6 no son superficie SaaS |
| `tests` | 116 | REUTILIZAR casos como caracterización, revisando dependencias |

## Funciones y workers

La documentación heredada describe `TechnicalPasswordResetWorker` y
`XLSXPasswordResetWorker`; ambos se clasifican como ADAPTAR porque deben recibir
tenant, autorización, auditoría y ejecución asíncrona. No se duplican en P01.

## Diferencias y dependencias no verificadas

- `functions.md` heredado documenta cambios UI concretos que no existen en el
  SaaS vacío; no se consideran contratos de API.
- No se verificaron credenciales Graph, GLPI, Alexia, SMTP, Teams, Wacom ni
  NFC en el nuevo repositorio.
- No existe todavía OpenAPI, persistencia SaaS ni proveedor de identidad web.
