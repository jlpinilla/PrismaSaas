import { useState } from "react";

type Module = { id: string; label: string };

type AppProps = {
  role: string;
  modules: Module[];
  centers: string[];
};

/** Shell accesible de administración; la autorización real permanece en backend. */
export function App({ role, modules, centers }: AppProps) {
  const [center, setCenter] = useState(centers[0] ?? "");
  const [query, setQuery] = useState("");
  const visibleModules = modules.filter((module) =>
    module.label.toLocaleLowerCase().includes(query.toLocaleLowerCase()),
  );

  return (
    <main aria-labelledby="admin-title" className="admin-shell">
      <header className="admin-header">
        <div>
          <p className="eyebrow">PrismaSaaS</p>
          <h1 id="admin-title">Consola de administración</h1>
        </div>
        <span aria-label={`Rol actual: ${role}`} className="role-badge">{role}</span>
      </header>
      <nav aria-label="Navegación principal">
        <a href="#overview">Resumen</a>
        <a href="#companies">Empresas</a>
        <a href="#licenses">Licencias</a>
      </nav>
      <section aria-labelledby="context-title" className="context-panel">
        <h2 id="context-title">Contexto de trabajo</h2>
        <label htmlFor="center">Centro</label>
        <select id="center" value={center} onChange={(event) => setCenter(event.target.value)}>
          {centers.map((item) => <option key={item} value={item}>{item}</option>)}
        </select>
      </section>
      <section aria-labelledby="modules-title">
        <h2 id="modules-title">Módulos disponibles</h2>
        <label htmlFor="module-filter">Filtrar módulos</label>
        <input id="module-filter" value={query} onChange={(event) => setQuery(event.target.value)} />
        <table>
          <thead><tr><th scope="col">Módulo</th><th scope="col">Estado</th></tr></thead>
          <tbody>{visibleModules.map((module) => (
            <tr key={module.id}><td>{module.label}</td><td>Disponible</td></tr>
          ))}</tbody>
        </table>
      </section>
    </main>
  );
}
