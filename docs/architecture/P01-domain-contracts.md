# Contratos de dominio P01

## TenantContext

`TenantContext` es obligatorio en las interfaces de integración. Contiene el
tenant y sujeto validados por backend y un conjunto inmutable de permisos. Los
adaptadores no deben obtener el tenant desde parámetros confiados del cliente.

## Integraciones

- `GraphDirectory`: identidad Microsoft Graph.
- `AssetInventory`: inventario GLPI o reemplazo SaaS.
- `AuditSink`: auditoría mínima sin secretos ni datos personales innecesarios.

Los contratos son `Protocol` y no contienen credenciales, clientes globales ni
efectos de red. La autenticación, autorización, límites y reintentos se
implementarán en adaptadores de fases posteriores.
