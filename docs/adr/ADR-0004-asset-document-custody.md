# ADR-0004 · Custodia documental de movimientos

## Estado

Aceptado para P11.

## Decisión

La confirmación de GLPI precede siempre a la generación documental y a la
firma. Los documentos se versionan por movimiento, se identifican con hash y
se mantienen privados por tenant; una captura fallida no borra el documento
provisional.

La captura manuscrita web/tablet y Wacom es evidencia de intención y se
clasifica como `handwritten`. La firma electrónica cualificada solo se admite
mediante un proveedor cualificado independiente y no se simula localmente.

## Consecuencias

Los movimientos pueden quedar `partial` y deben reconciliarse sin marcar éxito.
El almacén in-memory es válido para MVP/tests; el almacenamiento durable
privado y el proveedor cualificado requerirán una integración posterior.
