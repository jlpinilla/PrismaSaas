# ADR-0003 · GLPI como fuente de verdad del inventario

## Estado

Aceptado para P10.

## Decisión

El SaaS no mantiene un inventario maestro paralelo. Las fichas, asignaciones e
incidencias se consultan y actualizan a través del adaptador GLPI tenant-scoped.
La sincronización solo valida y reconcilia respuestas de GLPI, y expone errores
parciales sin convertirlos en estado local de éxito.

## Consecuencias

La disponibilidad y consistencia de GLPI forman parte del contrato operativo.
El adaptador in-memory queda limitado a tests/MVP local. Un almacenamiento de
réplicas requerirá un ADR posterior, retención definida y reconciliación formal.
