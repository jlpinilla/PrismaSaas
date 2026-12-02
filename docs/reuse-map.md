# Mapa de reutilización

| Capacidad | Implementación reutilizada | Decisión P00 |
|---|---|---|
| Reglas de trabajo | `instructions.md` del proyecto Prisma365 legado | Adaptadas y reforzadas en `.github/copilot-instructions.md`; no se copia código de producto |
| Validación de gates | No existía un validador utilizable en el SaaS vacío | Creado `tools/gates/verify_gate.py` como único validador |
| CI | No existía workflow en el SaaS vacío | Creado `.github/workflows/phase-gates.yml` |
| Servicios, workers y repositorios | No existen todavía en PrismaSaaS | No se duplican; se decidirá en fases de producto tras inspección |

La documentación del legado se usa como referencia funcional, no como permiso
para copiar secretos, credenciales, datos operativos o implementaciones fuera del
alcance de P00.

## P01

| Capacidad | Clasificación | Destino |
|---|---|---|
| Contexto de tenant y permisos | EXTRAER | `src/domain/contracts.py` |
| Directorio Graph | EXTRAER | `GraphDirectory` |
| Inventario GLPI | EXTRAER | `AssetInventory` |
| Auditoría | EXTRAER | `AuditSink` |
| Workers de contraseñas | ADAPTAR | Migración posterior con tenant y auditoría |
| Device-code/UI PySide6 | SUSTITUIR | Identidad web y API SaaS |
| Wacom/NFC/PDF | ADAPTAR | Adaptadores aislados, no lógica duplicada |
