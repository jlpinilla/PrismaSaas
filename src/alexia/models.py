"""Contratos normalizados de alumnado, grupos y tutores Alexia."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AlexiaTenantConfig:
    """Configuración no secreta por tenant y centro."""

    tenant_id: str
    center_id: str
    endpoint: str
    institution_id: str
    alexia_center_id: str
    credential_ref: str
    allowed_hosts: frozenset[str]
    verify_tls: bool = True


@dataclass(frozen=True)
class Student:
    """Alumno normalizado sin conservar la respuesta SOAP original."""

    student_id: str
    person_id: str
    record_number: str
    name: str
    first_surname: str
    second_surname: str
    email: str
    center_id: str
    academic_year: str


@dataclass(frozen=True)
class Group:
    """Grupo académico normalizado."""

    group_id: str
    name: str
    academic_year: str
    center_id: str


@dataclass(frozen=True)
class Tutor:
    """Tutor legal normalizado con email opcional."""

    tutor_id: str
    student_id: str
    name: str
    email: str
    center_id: str


@dataclass(frozen=True)
class AlexiaOperationResult:
    """Resultado sanitizado de una operación remota."""

    status: str
    code: str
    items: tuple[dict[str, Any], ...] = ()
    partial: bool = False
