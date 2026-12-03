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
