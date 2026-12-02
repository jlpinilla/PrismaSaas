# ADR-0003: Persistencia segregada por tenant

## Estado

Aceptado para P02.

## Decisión

Usar un plano de control separado y una base PostgreSQL con rol/credencial por
empresa. Las conexiones se resuelven desde una membresía validada y nunca desde
un identificador enviado por el cliente.

## Concurrencia y rollback

Los adaptadores deben limitar una sesión a un tenant, confirmar transacciones
solo después de completar la operación y hacer rollback ante error. Las colas
transportan el tenant como metadato autenticado y los workers lo vuelven a
validar.

## Consecuencias

El aislamiento reduce el impacto de una fuga de consulta, pero aumenta el
número de bases y operaciones de backup. La eliminación segura y la retención
de datos requieren una política aprobada antes de conectar PostgreSQL real.
