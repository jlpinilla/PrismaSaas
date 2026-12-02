# Onboarding Entra ID P03

## Flujo

1. Se genera una invitación HTTPS aleatoria; solo se persiste su hash.
2. El receptor confirma explícitamente antes de consumirla.
3. Se valida un canal MFA independiente y se limita el número de intentos.
4. Se inicia OIDC con `state`, `nonce` y PKCE S256.
5. Se valida issuer, tenant y administrador autorizado.
6. El certificado X.509 se registra en Vault/KMS por referencia opaca.
7. Se comprueba Graph de forma no destructiva antes de activar el tenant.

El navegador nunca recibe secretos después del registro. Las credenciales y
certificados quedan fuera de `OnboardingSession` y de las evidencias.
