# Arquitectura P09: listados, panel y exportaciones

`src/staff/dashboard.py` extrae el cálculo puro del `PanelLoadWorker` legado:
normalización de texto, exclusiones, buckets de relación y métricas. No
depende de Qt ni realiza consultas.

`UsersService.list_users` solicita páginas Graph bajo demanda, con un máximo de
50 resultados. `StaffService.list` aplica filtros de centro, puesto, estado,
relación y dominio verificado después de la autorización tenant-scoped.

La API publica:

- `GET /api/v1/staff` para búsqueda o listado paginado.
- `GET /api/v1/staff/metrics` para indicadores licenciados.
- `GET /api/v1/staff/reports` para CSV, SpreadsheetML compatible con Excel y
  PDF temporal.

Las exportaciones requieren `staff:export`, caducan en 15 minutos y registran
auditoría. Los valores que comienzan por `=`, `+`, `-` o `@` se neutralizan
antes de entrar en una hoja de cálculo. El backend filtra el dominio
autorizado y nunca exporta datos de otro tenant.
