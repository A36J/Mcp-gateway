import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api } from "../api";
import type { CatalogDetail } from "../types";
import { AuthFields, GrantsInput, initialAuth, splitList, toChoice, type MethodOption } from "./AuthFields";
import { ErrorBox } from "./common";

function fill(template: string, values: Record<string, string>) {
  return template.replace(/\{([A-Za-z0-9_]+)\}/g, (_, k) => values[k] ?? `{${k}}`);
}

export function AddFromCatalog({ entry, onCancel, onCreated }: {
  entry: CatalogDetail; onCancel: () => void; onCreated: (id: string) => void;
}) {
  const qc = useQueryClient();
  const options: MethodOption[] = useMemo(() => entry.recipe.auth.map((a) => ({
    method: a.method, usable: true, curated: true, client: a.client, scopes: a.scopes, header: a.header,
    scheme: a.scheme, fields: a.fields, help: a.help, prerequisites: a.prerequisites,
  })), [entry]);
  const [inputs, setInputs] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(entry.variables).map(([k, v]) => [k, v.default ?? ""])));
  const [auth, setAuth] = useState(() => initialAuth(options[0]));
  const [slug, setSlug] = useState(entry.id);
  const [title, setTitle] = useState(entry.title ?? entry.name);
  const [grants, setGrants] = useState("");

  const derived: Record<string, string> = {};
  for (const [k, extra] of Object.entries(entry.recipe.inputs)) {
    const c = extra.choices?.[inputs[k]];
    if (c) Object.assign(derived, c.sets);
  }
  const all = { ...inputs, ...derived };
  const invalid = Object.entries(entry.recipe.inputs).filter(([k, extra]) => {
    const v = inputs[k] ?? "";
    if (extra.choices) return !(v in extra.choices);
    if (extra.pattern) return !new RegExp(extra.pattern).test(v);
    return false;
  }).map(([k]) => k);

  const create = useMutation({
    mutationFn: () => api.createFromCatalog({
      entry_id: entry.id, slug, title, inputs,
      auth: toChoice(auth, options.find((o) => o.method === auth.method)!),
      grants: splitList(grants), allowed_tools: entry.recipe.read_tools,
    }),
    onSuccess: (s) => { qc.invalidateQueries({ queryKey: ["servers"] }); onCreated(s.id); },
  });

  return (
    <form className="card space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
      <h2 className="text-lg font-semibold">Add {entry.title}</h2>
      {Object.entries(entry.recipe.inputs).map(([k, extra]) => (
        <div key={k}>
          <label className="label" htmlFor={`in-${k}`}>{extra.label}</label>
          {extra.choices ? (
            <select id={`in-${k}`} className="input" value={inputs[k]} onChange={(e) => setInputs({ ...inputs, [k]: e.target.value })}>
              <option value="">Choose...</option>
              {Object.entries(extra.choices).map(([v, c]) => <option key={v} value={v}>{c.label}</option>)}
            </select>
          ) : (
            <input id={`in-${k}`} className={`input ${invalid.includes(k) ? "border-red-400" : ""}`} value={inputs[k]}
              placeholder={extra.placeholder ?? ""} onChange={(e) => setInputs({ ...inputs, [k]: e.target.value })} />
          )}
          {extra.help && <p className="mt-1 text-xs text-slate-400">{extra.help}</p>}
          {invalid.includes(k) && <p className="mt-1 text-xs text-red-600">Must match {extra.pattern ?? "one of the choices"}</p>}
        </div>
      ))}
      <div className="rounded bg-slate-50 p-2 text-xs text-slate-600">
        <div>URL: <code className="break-all">{fill(entry.url_template, all)}</code></div>
        <div>Sign-in host: <code>{entry.recipe.sign_in_host ? fill(entry.recipe.sign_in_host, all) : "not pinned (stays pending)"}</code></div>
      </div>
      <AuthFields options={options} state={auth} onChange={setAuth} />
      <div className="grid grid-cols-2 gap-3">
        <div><label className="label" htmlFor="slug">Slug</label><input id="slug" className="input" value={slug} onChange={(e) => setSlug(e.target.value)} /></div>
        <div><label className="label" htmlFor="title">Title</label><input id="title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
      </div>
      <GrantsInput value={grants} onChange={setGrants} />
      <p className="text-xs text-slate-400">Tools: {entry.recipe.read_tools.length
        ? `starts with the entry's read-only tools allowed (${entry.recipe.read_tools.join(", ")})`
        : "none allowed yet; pick them on the server page"}.</p>
      {create.error && <ErrorBox error={create.error} />}
      <div className="flex gap-2">
        <button type="submit" className="btn-primary" disabled={create.isPending || invalid.length > 0}>Add server</button>
        <button type="button" className="btn" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}
