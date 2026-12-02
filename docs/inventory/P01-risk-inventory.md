# Inventario de riesgos P01

| Hallazgo | Evidencia | Severidad | Tratamiento |
|---|---|---|---|
| Secretos/configuración sensible | `config`, `auth`, `glpi`, `notifications` del legado | Alta | No copiar; usar secretos de CI y adaptadores |
| Dominios fijos y clientes globales | `graph`, `glpi`, `alexia` contienen clientes de integración | Alta | Exigir proveedor por tenant y dependencias inyectadas |
| Autorización solo UI | páginas PySide6 conectan acciones de negocio | Alta | Revalidar permisos en backend con `TenantContext` |
| Auditoría incompleta o acoplada | servicios heterogéneos y UI | Alta | Contrato `AuditSink` antes de migrar operaciones |
| `sleep` bloqueante | hallazgos de búsqueda en código heredado | Media | Sustituir por tareas asíncronas con timeout |
| Datos personales en logs/exportaciones | Graph, PDF, notificaciones y diagnóstico | Alta | Minimización, redacción y retención definida |
| Integraciones hardware | Wacom y NFC | Media | Mantener fuera del core SaaS; adaptador local explícito |

No se declara ningún riesgo resuelto por inspección estática únicamente. Los
riesgos de credenciales, tenancy y autorización permanecen fuera del alcance de
extracción de P01 y bloquean la implementación de cada adaptador hasta contar
con pruebas y aprobación.
