# Configuración de Microsoft Graph para PrismaSaaS

Este documento define la configuración prevista para el MVP de alta de
docentes y PAS. La configuración se considera válida para desarrollo y
preparación del MVP aunque las aplicaciones todavía no estén creadas en
Microsoft Entra ID. La integración externa se validará cuando exista un tenant
de pruebas y credenciales autorizadas.

## Aplicaciones que se deben crear

### 1. `PrismaSaaS API - Graph`

Aplicación confidencial para el backend SaaS. Es la única aplicación que
solicita permisos de Microsoft Graph.

| Configuración | Valor |
|---|---|
| Tipo de cuenta | Según el modelo de despliegue: `solo este directorio` para un tenant controlado o `cualquier directorio de Microsoft Entra` para SaaS multi-tenant |
| Plataforma | Web/API, sin flujo implícito |
| URI de redirección | No necesaria para client credentials; si se añade OAuth administrativo, usar únicamente la URL HTTPS del backend |
| Autenticación | Preferentemente certificado o workload identity/federated credential; secreto de cliente solo como solución temporal de desarrollo |
| Uso | Obtener tokens de aplicación para Microsoft Graph desde el backend |

#### Permisos de aplicación Microsoft Graph

Conceder únicamente estos permisos, con consentimiento de administrador del
tenant cliente:

| Permiso | Motivo |
|---|---|
| `User.ReadWrite.All` | Crear la cuenta de docente/PAS y completar operaciones autorizadas sobre el usuario |
| `Domain.Read.All` | Comprobar que el dominio usado para el UPN está verificado |
| `Organization.Read.All` | Alternativa/complemento para leer `organization.verifiedDomains` cuando el tenant expone los dominios por esa ruta |

No conceder `Mail.Send`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`,
`Group.ReadWrite.All`, `Application.ReadWrite.All` ni permisos de administración
global. Tampoco se debe enviar una contraseña por correo electrónico.

El consentimiento debe quedar registrado por tenant y aplicación. El backend
debe rechazar el alta si el tenant no tiene el consentimiento requerido o si
el dominio solicitado no aparece como verificado.

### 2. `PrismaSaaS Web`

Aplicación pública para el navegador, únicamente si el MVP necesita iniciar
sesión directamente desde la SPA.

| Configuración | Valor |
|---|---|
| Tipo de cuenta | Igual que la aplicación API |
| Plataforma | SPA con URI HTTPS por entorno |
| Flujo | Authorization Code con PKCE |
| Tokens Graph | No solicitar tokens Graph desde el navegador |

#### Permisos delegados de la aplicación web

La SPA solo necesita permisos de identidad para iniciar sesión y llamar a la
API PrismaSaaS, por ejemplo `openid`, `profile`, `email` y `offline_access`
cuando el diseño de sesión lo requiera. Los scopes funcionales deben ser scopes
expuestos por `PrismaSaaS API - Graph` (por ejemplo `staff.write` y
`staff.read`), no permisos Graph de escritura.

La API valida los scopes y el tenant en backend. Nunca se acepta un tenant,
rol o permiso únicamente desde el formulario o desde una cabecera enviada por
el navegador.

## Exposición de la API propia

En `PrismaSaaS API - Graph`, exponer scopes de aplicación para la API SaaS:

| Scope | Uso |
|---|---|
| `staff.read` | Consultar `GET /api/v1/staff/{id}` |
| `staff.write` | Crear mediante `POST /api/v1/staff` |

Estos scopes de la API propia no sustituyen los permisos de aplicación Graph.
El token de usuario autoriza la operación SaaS y el token de aplicación
separado autoriza la llamada backend a Graph.

## Variables de entorno previstas

No guardar estos valores en el repositorio:

```text
ENTRA_TENANT_ID
ENTRA_API_CLIENT_ID
ENTRA_API_CERTIFICATE_REFERENCE
GRAPH_DEFAULT_DOMAIN
```

Para desarrollo local puede usarse un secreto efímero almacenado en el gestor
de secretos local. En CI y producción se debe usar el gestor de secretos de la
plataforma o una federación de identidad; nunca `o365id_bundle.o365config`,
contraseñas, tokens ni certificados privados versionados.

## Flujo mínimo del alta

1. La API valida el token de usuario, tenant, scope, centro, licencia y
   duplicados.
2. `UsersService` consulta los dominios verificados del tenant.
3. `UserMapper` construye el payload Graph sin `passwordProfile`.
4. El backend crea el usuario con el token de aplicación.
5. El backend devuelve el estado de cada paso y registra auditoría mínima.
6. La activación y el acceso inicial se resuelven mediante el flujo autorizado
   de identidad de Entra, nunca mediante una contraseña enviada por email.

Las respuestas Graph `429` y `5xx` deben conservarse como errores explícitos,
respetando `Retry-After` cuando exista. Los reintentos deben ejecutarse fuera
del ciclo HTTP y ser idempotentes.

## Checklist antes de probar el MVP

- [ ] Crear `PrismaSaaS API - Graph`.
- [ ] Crear `PrismaSaaS Web` si la SPA va a iniciar sesión directamente.
- [ ] Exponer `staff.read` y `staff.write` en la API propia.
- [ ] Conceder `User.ReadWrite.All`, `Domain.Read.All` y
      `Organization.Read.All` solo a la aplicación backend.
- [ ] Conceder consentimiento de administrador en el tenant de pruebas.
- [ ] Configurar certificado o federated credential.
- [ ] Registrar el dominio que se utilizará para el UPN y verificarlo en Entra.
- [ ] Configurar los identificadores mediante secretos del entorno.
- [ ] Ejecutar pruebas de dominio no verificado, duplicado, permisos, `429` y
      `5xx` antes de declarar integración externa validada.

Hasta completar este checklist, la configuración se considera una hipótesis
aceptada para el MVP, no una validación de producción.
