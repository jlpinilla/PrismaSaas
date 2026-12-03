# Evidencia P11

## Precheck

P10 pasó el precheck estricto con recibo CI antes de iniciar P11.

## Cobertura local

- Entrega y devolución con estados, accesorios, incidencias y actor.
- GLPI confirmado con lectura posterior antes de generar documentos.
- Estados `partial` sin documento falso cuando GLPI no persiste.
- Documentos privados versionados con hash SHA-256.
- Sesiones de firma breves, token hasheado, caducidad y concurrencia.
- Captura manuscrita separada de firma electrónica cualificada.
- Acceso documental tenant-scoped y agente Wacom solo como frontera local.

## Hipótesis

El almacenamiento durable privado, el proveedor de firma cualificada y el
agente Wacom firmado se conectarán al MVP mediante las interfaces inyectables
ya definidas.
