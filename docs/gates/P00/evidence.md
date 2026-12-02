# Evidencia P00

## Hipótesis operativas

- El repositorio remoto puede comenzar vacío y la rama inicial puede ser
  `main` o la rama que GitHub configure; el workflow valida siempre el nombre
  real de la rama.
- El proyecto SaaS se constituirá sin copiar secretos ni datos del legado.
- La integración externa de CI no se considera validada hasta que GitHub
  Actions produzca el recibo para el commit exacto.

## Validación local

Las pruebas unitarias del motor verifican estabilidad canónica y detección de
manipulación. El gate final queda pendiente de una ejecución CI real.
