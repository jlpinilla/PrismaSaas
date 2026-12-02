# ADR-0004: Onboarding Entra ID y credenciales propias

## Estado

Aceptado para P03.

## Decisión

El onboarding será una máquina de estados explícita. Invitaciones y retos MFA
son efímeros y se almacenan mediante hashes; OIDC usa state, nonce y PKCE; los
certificados se almacenan en Vault/KMS y se devuelve únicamente una referencia.

## Seguridad

La activación requiere invitación consumida, MFA correcto, callback OIDC
validado y prueba Graph no destructiva. Errores de tenant, permisos, issuer,
certificado o MFA no cambian el estado de activación.

## Integración no validada

La conexión real con Entra ID, Vault/KMS y Graph requiere credenciales y
aprobaciones externas. P03 solo valida contratos locales y no inventa
consentimientos.
