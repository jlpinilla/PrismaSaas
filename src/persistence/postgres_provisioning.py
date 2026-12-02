"""Aprovisionamiento idempotente de una base PostgreSQL por tenant."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from src.persistence.tenant_isolation import TenantConnectionConfig, create_database_password

_IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]{2,62}$")


def _validate_identifier(value: str) -> str:
    """Valida nombres generados antes de interpolarlos en DDL PostgreSQL."""
    if not _IDENTIFIER.fullmatch(value):
        raise ValueError("identificador PostgreSQL inválido")
    return value


class PostgresProvisioner:
    """Provisiona base y rol independientes mediante una conexión administrativa."""

    def __init__(self, connect: Callable[..., Any]) -> None:
        """Recibe un conector inyectado para no crear clientes globales ni secretos."""
        self._connect = connect

    def provision(self, config: TenantConnectionConfig) -> str:
        """Crea rol y base si no existen y devuelve el secreto solo al llamador."""
        database = _validate_identifier(config.database_name)
        role = _validate_identifier(config.credential_id)
        password = create_database_password(config.tenant_id)
        connection = self._connect()
        connection.autocommit = True
        cursor = connection.cursor()
        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
        if cursor.fetchone() is None:
            cursor.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD %s', (password,))
        cursor.execute("SELECT 1 FROM pg_database WHERE datname = %s", (database,))
        if cursor.fetchone() is None:
            cursor.execute(f'CREATE DATABASE "{database}" OWNER "{role}"')
        cursor.close()
        connection.close()
        return password
