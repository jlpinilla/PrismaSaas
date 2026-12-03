# Catálogo de funciones

## P00

| Función | Módulo | Responsabilidad |
|---|---|---|
| `validate_gate` | `tools/gates/verify_gate.py` | Valida fase, commit, rama, evidencias, hashes y recibo CI |
| `main` | `tools/gates/verify_gate.py` | Expone el validador como comando CLI |
| `main` | `tools/gates/create_ci_receipt.py` | Genera un recibo CI ligado al manifiesto y commit |

No se han creado workers, servicios ni repositorios de producto en P00.

## P01

| Función | Módulo | Responsabilidad |
|---|---|---|
| `TenantContext.__post_init__` | `src/domain/contracts.py` | Valida identidad y permisos del tenant |
| `TenantContext.allows` | `src/domain/contracts.py` | Comprueba autorización explícita |
| `GraphDirectory.list_users` | `src/domain/contracts.py` | Contrato de directorio aislado |
| `AssetInventory.list_assets` | `src/domain/contracts.py` | Contrato de inventario aislado |
| `AuditSink.record` | `src/domain/contracts.py` | Contrato de auditoría mínima |

## P02

| Función | Módulo | Responsabilidad |
|---|---|---|
| `resolve_tenant_context` | `src/persistence/tenant_isolation.py` | Deriva el tenant desde claims y membresía |
| `TenantStore.provision` | `src/persistence/tenant_isolation.py` | Provisiona conexión aislada idempotente |
| `TenantStore.read_assets` | `src/persistence/tenant_isolation.py` | Lee datos solo del tenant |
| `TenantStore.run_job` | `src/persistence/tenant_isolation.py` | Evita ejecutar jobs cruzados |
| `PostgresProvisioner.provision` | `src/persistence/postgres_provisioning.py` | Crea rol y base PostgreSQL segregados |

## P03

| Función | Módulo | Responsabilidad |
|---|---|---|
| `InvitationStore.create` / `consume` | `src/onboarding/onboarding.py` | Invitación HTTPS temporal de un uso |
| `MfaService.issue` / `verify` | `src/onboarding/onboarding.py` | Reto MFA con antiabuso |
| `OidcFlow.start` / `validate_callback` | `src/onboarding/onboarding.py` | OIDC con state, nonce y PKCE |
| `CertificateVault.register` | `src/onboarding/onboarding.py` | Guarda certificado y devuelve referencia |
| `OnboardingSession.activate` | `src/onboarding/onboarding.py` | Impide activar un onboarding incompleto |

## P04

| Función | Módulo | Responsabilidad |
|---|---|---|
| `ControlPlane.create_company` | `src/control_plane/control_plane.py` | Alta de empresa sin datos operativos |
| `ControlPlane.suspend_company` | `src/control_plane/control_plane.py` | Suspensión con auditoría |
| `ControlPlane.check_license` | `src/control_plane/control_plane.py` | Comprobación backend de licencias |
| `ControlPlane.health` | `src/control_plane/control_plane.py` | Estado agregado de plataforma |
| `ControlPlane.request_break_glass` | `src/control_plane/control_plane.py` | Solicitud temporal auditable |

## P05

| Función | Módulo | Responsabilidad |
|---|---|---|
| `SecurityContext.require` | `src/security_core/core.py` | Autoriza tenant, centro, permiso y recurso |
| `AuditService.record` | `src/security_core/core.py` | Audita sin datos sensibles |
| `RateLimiter.allow` | `src/security_core/core.py` | Aplica límites por clave |
| `FilePolicy.resolve` | `src/security_core/core.py` | Impide traversal y extensiones no permitidas |
| `TenantScopedFactory.get` | `src/security_core/core.py` | Inyección de dependencias por tenant |

## P06

| Función | Módulo | Responsabilidad |
|---|---|---|
| `create_app` | `src/api/app.py` | Construye la API versionada y desactiva documentación en producción |
| `parse_bearer` | `src/api/app.py` | Deriva el principal exclusivamente del token Bearer |
| `tenant_principal` | `src/api/app.py` | Comprueba tenant y scope antes de acceder a recursos |
| `WebhookDispatcher.sign` / `verify` | `src/api/webhooks.py` | Firma HMAC y evita replay por entrega |
| `WebhookDispatcher.record_failure` | `src/api/webhooks.py` | Conserva fallos sanitizados en la DLQ |

## P07

| Función | Módulo | Responsabilidad |
|---|---|---|
| `UserMapper.build_create_payload` | `src/staff/staff.py` | Mapea datos laborales a Graph sin contraseñas |
| `UsersService.get_verified_domains` / `find_duplicate` | `src/staff/staff.py` | Reutiliza comprobaciones de tenant Graph |
| `UsersService.create_user` | `src/staff/staff.py` | Ejecuta la creación Graph mediante cliente inyectado |
| `StaffService.create` / `get` | `src/staff/staff.py` | Valida permisos, licencia, dominio, duplicados, pasos y auditoría |
| `create_staff` / `get_staff` | `src/api/app.py` | Publica el contrato REST v1 de docentes y PAS |

## P08

| Función | Módulo | Responsabilidad |
|---|---|---|
| `UsersService.search_users` | `src/staff/staff.py` | Busca por nombre, correo o UPN con límites y `nextLink` |
| `UsersService.update_user` / `assign_manager` / `update_photo` | `src/staff/staff.py` | Centraliza edición Graph y validación de fotografía |
| `UsersService.reset_password` / `revoke_sessions` | `src/staff/staff.py` | Ejecuta cambio Graph y revoca sesiones |
| `StaffService.update` / `change_enabled` / `reset_password` | `src/staff/staff.py` | Aplica scopes, ámbito, entrega segura y auditoría |
| `StaffRetirementService.retire` | `src/staff/staff.py` | Máquina de baja idempotente con estados parciales |
| Rutas de gestión staff | `src/api/app.py` | Expone búsqueda, mutaciones, reset, estados y jubilación |

## P09

| Función | Módulo | Responsabilidad |
|---|---|---|
| `normalize_panel_text` / `relation_bucket` / `calculate_panel` | `src/staff/dashboard.py` | Extrae cálculos puros del panel heredado |
| `UsersService.list_users` | `src/staff/staff.py` | Consulta Graph paginada bajo demanda |
| `StaffService.list` / `panel` | `src/staff/staff.py` | Filtra tenant, dominio, centro, relación, puesto y estado |
| `StaffExporter.export_csv` / `export_xls` / `export_pdf` | `src/staff/dashboard.py` | Exporta con caducidad y mitigación de formula injection |
| `search_staff` / `staff_metrics` / `staff_report` | `src/api/app.py` | Publica listados, métricas y exportaciones auditadas |

## P10

| Función | Módulo | Responsabilidad |
|---|---|---|
| `GlpiApiClient.request` | `src/assets/glpi_client.py` | Ejecuta REST GLPI con sesión y tokens tenant-scoped |
| `AssetService.list` / `get` | `src/assets/assets.py` | Consulta inventario paginado y fichas desde GLPI |
| `AssetService.assign` | `src/assets/assets.py` | Actualiza asignaciones, verifica readback y expone parciales |
| `AssetService.sync` | `src/assets/assets.py` | Reconcilia datos inconsistentes sin copia maestra |
| Rutas de assets e incidencias | `src/api/app.py` | Publica contratos REST v1 tenant-scoped |

## P11

| Función | Módulo | Responsabilidad |
|---|---|---|
| `MovementService.create` | `src/assets/movements.py` | Coordina GLPI, custodia, accesorios, incidencias y documento |
| `MovementService.open_signature` / `complete_signature` | `src/assets/movements.py` | Gestiona sesiones breves y captura handwritten |
| `PrivateDocumentStore.put` / `get` | `src/assets/movements.py` | Versiona documentos privados y hashes por tenant |
| `MovementService.complete_with_wacom` | `src/assets/movements.py` | Usa agente local aprobado sin puertos públicos |
| Rutas de movimientos, firmas y documentos | `src/api/app.py` | Expone contratos REST v1 con permisos y caducidad |

## P12

| Función | Módulo | Responsabilidad |
|---|---|---|
| `VisitService.create` / `checkout` | `src/visits/service.py` | Registra entradas y salidas con tarjeta y bloqueo atómico |
| `VisitService.overdue` / `purge_expired` | `src/visits/service.py` | Detecta permanencias excesivas y aplica retención |
| `VisitService.ocr_preview` | `src/visits/service.py` | Previsualiza OCR sin persistir documentos |
| Rutas de visitas | `src/api/app.py` | Publica altas, salidas, listados, exportación y OCR |

## P13

| Función | Módulo | Responsabilidad |
|---|---|---|
| `NfcService.register` / `read` | `src/nfc/service.py` | Catálogo NFC con HMAC por tenant y lectura no autenticadora |
| `NfcService.assign` / `unassign` | `src/nfc/service.py` | Asocia empleados con locks y sincronización Graph opcional |
| `NfcService.set_state` | `src/nfc/service.py` | Aplica estados Libre, Ocupada, Baja, Bloqueada y Extraviada |
| `NfcService.read_from_agent` | `src/nfc/service.py` | Frontera inyectable para agente local y errores auditados |
| Rutas NFC | `src/api/app.py` | Publica catálogo, lector, asociaciones y estados |

## P14

| Función | Módulo | Responsabilidad |
|---|---|---|
| `AlexiaService.list_students` | `src/alexia/adapter.py` | Consulta, limita por centro y normaliza alumnos deduplicados |
| `AlexiaService.list_groups` / `list_tutors` | `src/alexia/adapter.py` | Consulta y normaliza grupos y tutores |
| `AlexiaService.update_student_email` | `src/alexia/adapter.py` | Aplica dominio verificado, precedencia, idempotencia y auditoría |
| `AlexiaService._validate_endpoint` / `_parse` | `src/alexia/adapter.py` | Valida HTTPS/allowlist/TLS y bloquea XML inseguro |
| Rutas de alumnado | `src/api/app.py` | Publica alumnos, grupos, tutores y cambios autorizados |

## P15

| Función | Módulo | Responsabilidad |
|---|---|---|
| `StudentAccountService.create_individual` | `src/students/service.py` | Crea cuentas mediante `UsersService`, entrega secretos por canal autorizado y expone pasos parciales |
| `StudentAccountService.preview` / `start_batch` | `src/students/service.py` | Valida, deduplica y procesa lotes limitados con progreso e idempotencia por tenant |
| `StudentAccountService.get_job` / `export_job` | `src/students/service.py` | Consulta y exporta resultados sanitizados sin contraseñas |
| `create_student_account` / `create_student_batch` | `src/api/app.py` | Publica altas individuales, preview, lotes y jobs versionados |

## P16

| Función | Módulo | Responsabilidad |
|---|---|---|
| `StudentPasswordResetService.reset_individual` / `reset_group` | `src/students/offboarding.py` | Resetea por UPN o grupo usando `UsersService`, entrega temporal segura y revoca sesiones |
| `StudentPasswordResetService.reset_csv` | `src/students/offboarding.py` | Valida UPN, deduplica filas y rechaza fórmulas antes de crear el trabajo |
| `StudentOffboardingService.run` | `src/students/offboarding.py` | Separa notificación de acciones Microsoft y coordina devoluciones mediante `MovementService` |
| Rutas de password reset y offboarding | `src/api/app.py` | Expone resets, trabajos, bajas y reportes tenant-scoped |

## P17

| Función | Módulo | Responsabilidad |
|---|---|---|
| `AuditEventService.record_event` / `record` | `src/security_core/core.py` | Registra eventos sanitizados con actor, tenant, resultado, correlación y hash encadenado |
| `AuditEventService.query` / `export` | `src/security_core/core.py` | Consulta páginas y exporta solo eventos del tenant autorizado |
| `AuditEventService.verify_integrity` | `src/security_core/core.py` | Detecta manipulación de la cadena append-only |
| `list_audit_events` / `export_audit_events` | `src/api/app.py` | Publica lectura y exportación con `audit:read` |

## P18

| Función | Módulo | Responsabilidad |
|---|---|---|
| `IsoComplianceService.list_controls` | `src/compliance/iso.py` | Consulta la matriz de controles ISO seleccionada |
| `IsoComplianceService.add_evidence` / `verify_evidence` | `src/compliance/iso.py` | Registra evidencias hashadas, caducidad e integridad |
| `IsoComplianceService.create_risk` / `list_risks` | `src/compliance/iso.py` | Gestiona riesgos tenant-scoped con permisos explícitos |
| `IsoComplianceService.report` | `src/compliance/iso.py` | Genera indicadores reales con procedencia y disclaimer |
| Rutas ISO | `src/api/app.py` | Publica controles, riesgos, evidencias e informes versionados |
