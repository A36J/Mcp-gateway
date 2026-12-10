import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api";
import { METHOD_LABELS } from "../types";
import { AddFromCatalog } from "./AddFromCatalog";
import { ErrorBox, fmtTime } from "./common";

export function CatalogStatusBar() {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["catalog-status"], queryFn: api.catalogStatus });
  const refresh = useMutation({
    mutationFn: api.refresh,
    onSuccess: (s) => {
      qc.setQueryData(["catalog-status"], s);
      qc.invalidateQueries({ queryKey: ["catalog"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
  const s = status.data;
  return (
    <div className="card flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
      <div><span className="label inline">Catalog</span> {s?.version ?? "none loaded"}</div>
      <div><span className="label inline">Entries</span> {s?.entry_count ?? "-"}</div>
      <div><span className="label inline">Last check</span> {fmtTime(s?.last_check_at)}</div>
      {s?.last_error && <div className="text-red-700">Error: {s.last_error} (keeping the last good catalog)</div>}
      {!!s?.skipped.length && (
        <details className="text-amber-700">
          <summary>{s.skipped.length} skipped entries</summary>
          <ul className="mt-1 list-disc pl-5 text-xs">
            {s.skipped.map((k, i) => <li key={i}><b>{k.id ?? k.name ?? `#${k.index}`}</b>: {k.error}</li>)}
          </ul>
        </details>
      )}
      <button className="btn ml-auto" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
        {refresh.isPending ? "Refreshing..." : "Refresh"}
      </button>
      {refresh.error && <ErrorBox error={refresh.error} />}
    </div>
  );
}

export function Marketplace({ onCreated }: { onCreated: (id: string) => void }) {
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const catalog = useQuery({ queryKey: ["catalog", search], queryFn: () => api.catalog(search) });
  const detail = useQuery({ queryKey: ["catalog-entry", selected], queryFn: () => api.catalogEntry(selected!), enabled: !!selected });

  return (
    <div className="grid gap-4 md:grid-cols-[1fr_1.3fr]">
      <div className="space-y-3">
        <input className="input" placeholder="Search the catalog" value={search} onChange={(e) => setSearch(e.target.value)} />
        {catalog.error && <ErrorBox error={catalog.error} />}
        <ul className="space-y-2">
          {catalog.data?.entries.map((e) => (
            <li key={e.id}>
              <button className={`card w-full text-left hover:border-indigo-400 ${selected === e.id ? "border-indigo-500" : ""}`}
                onClick={() => { setSelected(e.id); setAdding(false); }}>
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{e.title ?? e.name}</span>
                  <span className="text-xs text-slate-400">v{e.version}</span>
                </div>
                <p className="text-sm text-slate-600">{e.description}</p>
                <div className="mt-1 flex flex-wrap gap-1">
                  {e.tags.map((t) => <span key={t} className="badge bg-slate-100 text-slate-600">{t}</span>)}
                </div>
              </button>
            </li>
          ))}
          {catalog.data && !catalog.data.entries.length && <li className="text-sm text-slate-500">No entries.</li>}
        </ul>
      </div>
      <div>
        {detail.data && !adding && (
          <div className="card space-y-3">
            <h2 className="text-lg font-semibold">{detail.data.title}</h2>
            <p className="text-sm text-slate-600">{detail.data.description}</p>
            <dl className="grid grid-cols-[8rem_1fr] gap-1 text-sm">
              <dt className="text-slate-500">Name</dt><dd><code>{detail.data.name}</code></dd>
              <dt className="text-slate-500">Version</dt><dd>{detail.data.version}</dd>
              <dt className="text-slate-500">URL</dt><dd><code className="break-all">{detail.data.url_template}</code></dd>
              <dt className="text-slate-500">Sign-in host</dt><dd>{detail.data.recipe.sign_in_host ?? "not pinned"}</dd>
              <dt className="text-slate-500">Auth</dt>
              <dd>{detail.data.recipe.auth.map((a) => METHOD_LABELS[a.method]).join(", ")}</dd>
              {detail.data.websiteUrl && (<><dt className="text-slate-500">Website</dt>
                <dd><a className="text-indigo-600 underline" href={detail.data.websiteUrl} target="_blank" rel="noreferrer">{detail.data.websiteUrl}</a></dd></>)}
              <dt className="text-slate-500">In use by</dt><dd>{detail.data.servers_using} server(s)</dd>
            </dl>
            <button className="btn-primary" onClick={() => setAdding(true)}>Add this server</button>
          </div>
        )}
        {detail.data && adding && (
          <AddFromCatalog entry={detail.data} onCancel={() => setAdding(false)} onCreated={onCreated} />
        )}
        {!selected && <p className="text-sm text-slate-500">Pick an entry to see its details.</p>}
      </div>
    </div>
  );
}
