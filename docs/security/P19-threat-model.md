# P19 · Modelo de amenazas resumido

| Activo | Amenaza | Control verificable | Estado |
|---|---|---|---|
| Datos de tenant | Lectura cruzada | `SecurityContext` y pruebas de aislamiento | PASS |
| Operaciones críticas | Escopes insuficientes | Autorización backend y auditoría | PASS |
| Secretos y contraseñas | Logs/exportaciones | Sanitización central y tests | PASS |
| Dependencias | CVE/OSV aplicable | `pip-audit`, SCA frontend y lockfile | BLOCKED |
| Artefactos | Sustitución o tampering | Hashes, recibos CI y firma de artefacto | BLOCKED |
| Persistencia | Pérdida o ransomware | Backup/restore probado | BLOCKED |
| Integraciones | Graph/GLPI/Alexia fuera de servicio | Estados parciales y reconciliación | PARTIAL |

La prioridad de remediación es cerrar los controles BLOCKED antes de cualquier
despliegue. Los controles PASS no implican certificación ISO ni cumplimiento
CRA por sí solos.
