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

## P02

| Capacidad | Implementación | Decisión |
|---|---|---|
| Contexto y membresía | `src/persistence/tenant_isolation.py` | Reutiliza `TenantContext` de P01 y lo deriva de claims |
| Base de prueba segregada | `TenantStore` | Caracteriza conexiones y jobs sin compartir sesión |
| PostgreSQL | `PostgresProvisioner` | Aprovisionamiento idempotente con conector inyectado |
| Migración | `alembic/versions/0001_tenant_isolation.py` | Única fuente de DDL operativa inicial |

## P03

| Capacidad | Implementación | Decisión |
|---|---|---|
| Invitaciones | `InvitationStore` | Nueva implementación con hash, TTL, revocación y un uso |
| MFA | `MfaService` | Nueva implementación con canal verificado y límite de intentos |
| OIDC | `OidcFlow` | Nueva implementación con state, nonce y PKCE |
| Certificados | `CertificateVault` | Abstracción local de Vault/KMS; no expone secretos |
| Activación | `OnboardingSession` | Estado explícito; no activa onboarding incompleto |

## P04

| Capacidad | Implementación | Decisión |
|---|---|---|
| Empresas y centros | `ControlPlane` | Mantener metadatos fuera de datos operativos |
| Licencias | `LicensePlan` y `LicenseAssignment` | Comprobar módulo/cuota/vigencia en backend |
| Salud de plataforma | `ControlPlane.health` | Exponer estado agregado, no secretos |
| Break-glass | `BreakGlassApproval` | Aprobación separada, TTL y auditoría |

## P05

| Capacidad | Implementación | Decisión |
|---|---|---|
| RBAC y ámbitos | `SecurityContext` | Denegación por defecto y recurso explícito |
| Auditoría | `AuditService` | Correlation ID y metadatos mínimos |
| Sesiones/archivos | `SessionCookiePolicy`, `FilePolicy` | Políticas centralizadas |
| DI tenant-scoped | `TenantScopedFactory` | No crea servicios sin contexto |
| Workers | `Worker` Protocol | Desacoplados de Qt y web |
| Shell web | `web/src/App.tsx` | React semántico y responsive |

## P06

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Autorización tenant-scoped | `TenantContext` de P01 y `SecurityContext` de P05 | Adaptar en dependencias FastAPI; el token es la única fuente de tenant |
| Límites y correlación | `RateLimiter` y `new_correlation_id` de P05 | Reutilizar en middleware HTTP |
| Jobs | `Worker` Protocol de P05 | Exponer solo contrato asíncrono e idempotente; no ejecutar trabajo largo en HTTP |
| Webhooks | No existía entrega HTTP equivalente | Extraer una abstracción HMAC con antirreplay y DLQ |
| Documentación de API | No existía contrato SaaS | Crear OpenAPI generado por FastAPI y validarlo en pruebas |

## P07

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Contexto, permisos y ámbito de centro | `SecurityContext` de P05 y `TenantContext` de P01 | Reutilizar `require` en el servicio, sin confiar en el formulario |
| Licencia y estado del tenant | `ControlPlane` de P04 | Comprobar empresa activa y módulo `users` antes de llamar a Graph |
| Auditoría | `AuditService` de P05 | Registrar solo tenant, actor, acción, recurso y correlation ID |
| Mapeo de usuario | Adaptación SaaS de `utils/user_mapper.py` del legado | Separar Qt y eliminar `passwordProfile`; una única fachada `UserMapper` |
| Servicio Graph | Adaptación SaaS de `graph/users_service.py` del legado | Reutilizar dominio verificado, duplicados y cliente inyectado; no duplicar lógica en la ruta |
| API y errores | `create_app`, problem+json y principal de P06 | Añadir `/api/v1/staff` con scopes derivados del Bearer |

## P08

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Cliente Graph y mapeo | `UsersService` y `UserMapper` de P07 | Extender una única fachada; no duplicar llamadas Graph en rutas |
| Autorización y auditoría | `SecurityContext` y `AuditService` de P05 | Requerir `staff:high_impact` para reset, estados y bajas |
| Resultados parciales | `StaffRecord.steps` y contratos problem+json de P06/P07 | Mantener pasos y no marcar baja completa tras error crítico |
| Notificación | `SecureNotifier` inyectable | Entregar token efímero sin contraseñas ni secretos en logs |

## P09

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Cálculos del panel | `PanelLoadWorker` y funciones heredadas | Extraer solo normalización, exclusiones y buckets a funciones puras |
| Consultas Graph | `UsersService` de P07/P08 | Añadir paginación bajo demanda, sin cargar el directorio al abrir |
| Seguridad | `SecurityContext`, tenant y auditoría de P05/P08 | Requerir `staff:read` o `staff:export` y filtrar dominio en backend |
| Exportaciones | `ui/report_exports.py` como referencia funcional | Implementar adaptador SaaS sin Qt y neutralizar fórmulas |

## P10

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Cliente GLPI | Adaptación de `glpi/client.py` y `glpi/asset_service.py` del legado | Extraer HTTP y lectura posterior sin Qt, tokens ni sesiones compartidas |
| Inventario | `AssetService` y `GlpiClient` | GLPI es fuente de verdad; no se crea inventario maestro paralelo |
| Seguridad | `SecurityContext`, `ControlPlane` y `AuditService` | Aplicar tenant, centro, licencia y auditoría mínima |
| Reconciliación | `AssetService.sync` | Idempotencia y errores parciales explícitos |

## P11

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Custodia | `AssetService.transition` de P10 | Confirmar GLPI y lectura posterior antes del documento |
| PDF y hashes | `PrivateDocumentStore` y generador puro | Versionar bytes privados sin rutas públicas ni Qt |
| Firma web/Wacom | `LocalWacomAgent` y sesiones breves | Distinguir handwritten de qualified; Wacom queda detrás de agente local |
| Autorización | `SecurityContext` y `AuditService` | Tenant/centro/permisos y auditoría sin payload sensible |

## P12

| Capacidad | Implementación | Decisión |
|---|---|---|
| Visitas y tarjetas de recepción | `VisitService` de `src/visits/service.py` | Reutilizar locks, estados y minimización del módulo de visitas |
| Retención y alertas | `VisitService.overdue` / `purge_expired` | Extraer tareas puras/reutilizables sin almacenar documentos |
| OCR | `OcrAgent` y `VisitService.ocr_preview` | Mantener agente local opcional y OCR efímero |

## P13

| Capacidad | Implementación | Decisión |
|---|---|---|
| Catálogo y estados NFC | `NfcService` de `src/nfc/service.py` | Nueva fachada tenant-scoped, sin UID en claro |
| HMAC de identificadores | `hmac.new` con clave por tenant | Evitar UID como autenticación y prevenir clonación lógica |
| Asociaciones Entra | `UsersService.update_user` de P07/P08 | Reutilizar una única llamada Graph; sincronización opt-in |
| Agente lector | `NfcReader` Protocol | Frontera local inyectable, sin puertos públicos ni secretos |
| Seguridad y auditoría | `SecurityContext`, `ControlPlane`, `AuditService` | Mantener permisos, licencia, centro y trazabilidad mínima |

## P14

| Capacidad | Implementación | Decisión |
|---|---|---|
| Operaciones Alexia | Adaptación del cliente XML heredado | Separar transporte SOAP, parser y servicio tenant-scoped sin Qt |
| Configuración y secretos | `AlexiaTenantConfig` + `CredentialStore` | Resolver por `(tenant, centro)` y obtener credenciales solo en tiempo de llamada |
| Directorio Microsoft | `UsersService.get_verified_domains` | Reutilizar la única fuente Graph para dominios verificados |
| Seguridad XML | `AlexiaService._parse` | Rechazar DTD/entidades, limitar tamaño y no registrar respuestas completas |
| Cambios Alexia | `AlexiaService.update_student_email` | Precedencia explícita, idempotencia y estado parcial ante fallo remoto |

## P15

| Capacidad | Implementación | Decisión |
|---|---|---|
| Altas Graph | `UsersService` y `UserMapper` de P07/P08 | Reutilizar la única fachada Graph; no crear cliente ni mapeo paralelo para alumnado |
| Dominios y duplicados | `UsersService.get_verified_domains` / `find_duplicate` | Aplicar las mismas validaciones de tenant y dominio que staff |
| Sincronización académica | `AlexiaService.update_student_email` de P14 | Usar solo cuando el permiso y la configuración lo autorizan; conservar estados parciales |
| Jobs y exportación | `StudentAccountService` | Mantener jobs tenant-scoped, idempotentes, limitados y sin secretos |

## P16

| Capacidad | Implementación | Decisión |
|---|---|---|
| Reset Graph | `UsersService.reset_password` / `revoke_sessions` de P08 | No se duplica cliente ni construcción de `passwordProfile` |
| Entrega temporal | `TemporaryPasswordDelivery` de P15 | Reutilizar canal inyectable; los secretos no entran en resultados ni auditoría |
| Bajas Microsoft | `UsersService.set_enabled` / `revoke_sessions` | Notificar y ejecutar son acciones separadas con permisos distintos |
| Devoluciones | `MovementService` de P11 | Reutilizar GLPI, documentos y estados; no crear inventario educativo paralelo |

## P17

| Capacidad | Implementación | Decisión |
|---|---|---|
| Eventos comunes | `AuditEventService` en `src/security_core/core.py` | Mantener `AuditService` como fachada compatible para todos los módulos existentes |
| Integridad | Hash encadenado `previous_hash`/`integrity_hash` | Detectar tampering y mantener lectura sin mutación |
| Sanitización | Redacción central de passwords, tokens, secretos, biometría y payloads | No confiar en cada servicio para filtrar datos sensibles |
| Consulta y exportación | Endpoints `/api/v1/audit-events` | Aplicar tenant y `audit:read` en backend; no exponer almacenamiento directo |

## P18

| Capacidad | Implementación reutilizada | Decisión |
|---|---|---|
| Auditoría y procedencia | `AuditService` / `AuditEventService` de P17 | Vincular informes a conteos de eventos e IDs sin copiar el almacén de auditoría |
| Matriz ISO | `IsoComplianceService` en `src/compliance/iso.py` | Mantener catálogo explícito de controles solicitados y no inferir certificación |
| Evidencias | `IsoEvidence` con SHA-256 y expiración | Devolver metadatos, nunca bytes documentales; validar integridad antes de contabilizar |
| Autorización y segregación | `SecurityContext` de P05/P17 | Requerir scopes ISO y derivar siempre el tenant del token |
