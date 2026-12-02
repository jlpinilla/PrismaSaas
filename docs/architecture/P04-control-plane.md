# Consola SaaS Admin P04

La consola administra únicamente metadatos de empresas, centros, membresías,
licencias y salud agregada. No expone repositorios operativos ni secretos al
administrador de plataforma por defecto.

La suspensión bloquea operaciones nuevas y conserva auditoría. La baja es
lógica. Break-glass exige motivo, aprobación explícita de otra persona,
duración limitada y eventos de auditoría.

La UI futura debe usar tablas filtrables, confirmaciones para suspensión/baja,
estados accesibles y controles responsive. El backend de `ControlPlane` es la
fuente de autorización; la UI no puede conceder permisos.
