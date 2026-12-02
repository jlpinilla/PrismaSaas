# Evidencia P01

## Precheck

P00 fue validado por GitHub Actions en el commit `b4fb49e` mediante el
artefacto `P00-gate-evidence`. P01 comenzó después de ese PASS.

## Hipótesis

- El legado es una fuente de comportamiento y no una dependencia desplegable.
- Las integraciones externas no se consideran validadas sin credenciales,
  permisos y pruebas de contrato.
- Los workers de contraseñas se conservarán solo como comportamiento a
  caracterizar, nunca como copia directa.

## Caracterización

Las pruebas de P01 caracterizan el aislamiento mínimo de tenant y la
autorización explícita que deberán preservar las futuras extracciones.
