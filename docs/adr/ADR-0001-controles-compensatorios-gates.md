# ADR-0001: Controles compensatorios del motor de gates

## Estado

Aceptado para P00.

## Contexto

La protección de la rama `main` no es un requisito de P00 y puede no estar
disponible en un repositorio recién constituido. Se necesita impedir el avance
accidental sin depender de esa configuración administrativa.

## Decisión

El workflow `phase-gates.yml` se ejecuta en `push` y `pull_request`, valida el
commit exacto, ejecuta calidad y seguridad, genera un recibo CI de integridad y
publica la evidencia. `verify_gate.py` rechaza commits, ramas, manifiestos,
evidencias o recibos que no coincidan.

## Controles compensatorios

- El manifiesto declara el commit y rama evaluados.
- Cada evidencia tiene SHA-256.
- El manifiesto y el recibo tienen hashes canónicos reproducibles.
- El workflow usa permisos mínimos de solo lectura.
- La ausencia de recibo CI mantiene el gate en `BLOCKED`.

## Consecuencias

El hash de recibo demuestra integridad dentro del flujo, pero la confianza
operativa final depende de la ejecución verificable de GitHub Actions. No se
declara PASS local como sustituto de CI.
