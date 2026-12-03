# P13 · NFC y asociaciones Entra

## Identificadores y lector

`NfcService` normaliza el UID solo en memoria y calcula un HMAC con una clave
específica del tenant. El catálogo conserva únicamente el HMAC y nunca lo
devuelve por API. Leer una tarjeta sirve para localizar el registro, pero no
autentica al portador ni concede permisos.

`NfcReader` es una frontera inyectable para el agente local. Los errores del
lector se auditan sin conservar el UID ni abrir puertos públicos en SaaS.

## Estados e integridad

Los estados canónicos son `free`, `occupied`, `retired`, `blocked` y `lost`.
Una asociación ocupa la tarjeta bajo un lock por tarjeta; una desasociación la
libera. No se permite bloquear, extraviar o dar de baja una tarjeta asociada,
ni reactivar una tarjeta dada de baja.

## Graph

La sincronización con `onPremisesExtensionAttributes.extensionAttribute1` es
opt-in. Graph se actualiza antes del cambio local; si Graph deniega la escritura,
la asociación local no se crea y se devuelve un error parcial explícito.
La fachada reutilizada es `UsersService.update_user`; no se duplica el cliente
Graph en las rutas NFC.

## API

- `POST/GET /api/v1/nfc-cards`
- `POST /api/v1/nfc-cards/reader`
- `POST/DELETE /api/v1/nfc-cards/{id}/assignments`
- `POST /api/v1/nfc-cards/{id}/state`

Todas las rutas requieren tenant, centro, licencia NFC, permisos explícitos y
auditoría. Ningún UID se incluye en respuestas, exportaciones o eventos.
