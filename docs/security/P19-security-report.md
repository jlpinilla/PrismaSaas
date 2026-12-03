# P19 · Informe DevSecOps y seguridad de la release candidate

## Resultado

La release candidate queda **BLOCKED para producción**. No se declara
certificación, cobertura universal de vulnerabilidades ni despliegue
autorizado. El código Python pasa las pruebas, Ruff, mypy y `pip-audit`, pero
faltan controles operativos verificables.

El hallazgo de autenticación de la revisión P19 fue corregido: producción ya
rechaza el formato legacy y exige un token HMAC con firma, emisor, audiencia,
expiración, sujeto, scopes y tenant. El formato legacy solo se habilita
explícitamente para tests no productivos.

## Escaneos ejecutados

| Control | Resultado | Cobertura y límite |
|---|---|---|
| Pytest integral | 73 passed | Contratos y servicios MVP; no sustituye E2E productivo |
| Ruff | PASS | Código Python incluido |
| mypy | PASS | `tools`, `src`, `alembic` |
| pip-audit | PASS | Dependencias declaradas en `requirements.txt`; fuentes OSV vía herramienta |
| Secret scan local | NO EJECUTABLE | Gitleaks no está instalado; CI usa `gitleaks-action` |
| Frontend SCA/typecheck | NO EJECUTABLE LOCAL | Node/npm no están disponibles y no existe lockfile |
| Contenedores | NO APLICA / BLOCKED | No hay Dockerfile ni imagen en el repositorio |
| Agente local | NO APLICA / BLOCKED | El agente Wacom/NFC no forma parte de este repositorio |

Las fuentes de vulnerabilidad se limitan a los feeds utilizados por las
herramientas disponibles. No se afirma cobertura exhaustiva de NVD, GitHub
Advisories, CISA KEV, ENISA EUVD o avisos de fabricantes; esa correlación debe
realizarse en el pipeline con identificadores de versiones resueltas.

## Bloqueos de release

1. No existe backend persistente de backup/restore que pueda probarse.
2. No existe imagen de contenedor ni artefacto de agente que escanear y firmar.
3. Frontend sin lockfile y sin ejecución local de npm audit/typecheck.
4. Los recibos P09-P18 generados por CI están presentes localmente, pero no
   forman parte de este commit; el gate final debe comprobarlos desde CI.

Mientras cualquiera de estos puntos permanezca sin evidencia, no se debe
desplegar ni marcar la release como lista para producción.
