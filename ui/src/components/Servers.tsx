import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../api";
import { METHOD_LABELS, type AuthMethod, type Server } from "../types";
import { AuditTable } from "./Audit";
import { ErrorBox, PinBadge, SourceBadge, fmtTime } from "./common";

export function ServerList({ selected, onSelect }: { selected: string | null; onSelect: (id: string) => void }) {
  const servers = useQuery({ queryKey: ["servers"], queryFn: api.servers });
  if (servers.error) return <ErrorBox error={servers.error} />;
  return (
    <ul className="space-y-2">
      {servers.data?.servers.map((s) => (
        <li key={s.id}>
          <button onClick={() => onSelect(s.id)}
            className={`card w-full text-left hover:border-indigo-400 ${selected === s.id ? "border-indigo-500" : ""}`}>
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold">{s.title}</span>
              {s.update_available && <span className="badge bg-violet-100 text-violet-800">update available</span>}
            </div>
            <div className="mt-1 flex flex-wrap gap-1 text-xs">
              <SourceBadge source={s.source} />
              <span className="badge bg-slate-100 text-slate-600">{METHOD_LABELS[s.auth_method]}</span>
              <PinBadge status={s.sign_in.status} />
            </div>
          </button>
        </li>
      ))}
      {servers.data && !servers.data.servers.length && <li className="text-sm text-slate-500">No servers yet.</li>}
    </ul>
  );
}

export function ServerDetail({ id, onDeleted }: { id: string; onDeleted: () => void }) {
  const qc = useQueryClient();
  const server = useQuery({ queryKey: ["server", id], queryFn: () => api.server(id) });
  const done = (s: Server) => { qc.setQueryData(["server", id], s); qc.invalidateQueries({ queryKey: ["servers"] }); };
  const del = useMutation({ mutationFn: () => api.deleteServer(server.data!), onSuccess: () => { qc.invalidateQueries({ queryKey: ["servers"] }); onDeleted(); } });
  if (server.error) return <ErrorBox error={server.error} />;
  const s = server.data;
  if (!s) return null;
  return (
    <div className="space-y-4">
      <div className="card space-y-2">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">{s.title}</h2>
          <button className="btn-danger" onClick={() => confirm(`Delete ${s.title}?`) && del.mutate()}>Delete</button>
        </div>
        <dl className="grid grid-cols-[9rem_1fr] gap-1 text-sm">
          <dt className="text-slate-500">Source</dt>
          <dd><SourceBadge source={s.source} /> {s.catalog_entry_id && <>entry <code>{s.catalog_entry_id}</code> v{s.catalog_version}</>}
            {s.source === "detached" && <span className="ml-1 text-xs text-amber-700">(removed from the catalog; keeps working)</span>}</dd>
          <dt className="text-slate-500">Upstream URL</dt><dd><code className="break-all">{s.url}</code></dd>
          <dt className="text-slate-500">Gateway endpoint</dt><dd><code className="break-all">{location.origin}/mcp/{s.id}</code></dd>
          <dt className="text-slate-500">Auth</dt>
          <dd>{METHOD_LABELS[s.auth_method]}
            {s.auth_config.scopes !== undefined && <> · scopes: {(s.auth_config.scopes as string[]).join(" ") || "as advertised"}</>}
            {typeof s.auth_config.client_id === "string" && <> · client <code>{s.auth_config.client_id}</code></>}
            {s.client_secret_set && <> · secret set</>}
            {typeof s.auth_config.header === "string" && <> · header <code>{s.auth_config.header as string}</code></>}</dd>
          <dt className="text-slate-500">Sign-in host</dt>
          <dd><PinBadge status={s.sign_in.status} /> expected <code>{s.sign_in.expected_host ?? "-"}</code>,
            last seen <code>{s.sign_in.last_seen_host ?? "-"}</code> ({fmtTime(s.sign_in.checked_at)})</dd>
        </dl>
        {s.sign_in.differs_from_mcp_host && (
          <p className="rounded bg-amber-50 p-2 text-xs text-amber-900">
            Users sign in on {s.sign_in.expected_host ?? s.sign_in.last_seen_host}, a different domain from the MCP server's.
          </p>
        )}
        {s.sign_in.status === "mismatch" && <PinConfirm server={s} onDone={done} />}
        {s.sign_in.status === "pending" && s.sign_in.last_seen_host && s.auth_method.startsWith("oauth") && (
          <PinConfirm server={s} onDone={done} pending />
        )}
      </div>
      {s.update_available && <UpdatePanel server={s} onDone={done} />}
      <GrantsPanel server={s} onDone={done} />
      <ToolsPanel server={s} onDone={done} />
      <TrustPanel server={s} onDone={done} />
      <div className="card">
        <h3 className="mb-2 font-semibold">Recent tool calls</h3>
        <AuditTable serverId={s.id} />
      </div>
    </div>
  );
}

function TrustPanel({ server, onDone }: { server: Server; onDone: (s: Server) => void }) {
  const m = useMutation({
    mutationFn: (v: boolean) => api.updateServer(server, { trusted_annotations: v }), onSuccess: onDone });
  return (
    <div className="card space-y-1 text-sm">
      <label className="flex items-center gap-2 font-semibold">
        <input type="checkbox" checked={server.trusted_annotations} disabled={m.isPending}
          onChange={(e) => m.mutate(e.target.checked)} />
        Trust this server's tool annotations
      </label>
      <p className="text-xs text-slate-500">
        Clients then rely on hints such as read-only or destructive. Leave off unless you trust the server's operator:
        otherwise clients treat the hints as untrusted.
      </p>
      {m.error && <ErrorBox error={m.error} />}
    </div>
  );
}

function PinConfirm({ server, onDone, pending }: { server: Server; onDone: (s: Server) => void; pending?: boolean }) {
  const m = useMutation({ mutationFn: () => api.confirmPin(server, server.sign_in.last_seen_host!), onSuccess: onDone });
  return (
    <div className="rounded border border-red-200 bg-red-50 p-3 text-sm text-red-800">
      {pending
        ? <>No sign-in host is pinned. Users sign in on <b>{server.sign_in.last_seen_host}</b>; an org app's secret is not
            sent until you confirm it.</>
        : <>Sign-in moved to <b>{server.sign_in.last_seen_host}</b>, a different domain from <b>{server.sign_in.expected_host}</b>.
            Users are refused until you confirm the new host is legitimate.</>}
      <button className="btn-danger ml-2" onClick={() => m.mutate()} disabled={m.isPending}>Trust {server.sign_in.last_seen_host}</button>
      {m.error && <ErrorBox error={m.error} />}
    </div>
  );
}

function UpdatePanel({ server, onDone }: { server: Server; onDone: (s: Server) => void }) {
  const diff = useQuery({ queryKey: ["diff", server.id, server.available_version], queryFn: () => api.diff(server.id) });
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [method, setMethod] = useState<AuthMethod | "">("");
  const apply = useMutation({
    mutationFn: () => api.apply(server, {
      ...(Object.keys(inputs).length ? { inputs } : {}),
      ...(method ? { auth: { method } } : {}),
    }),
    onSuccess: onDone,
  });
  const d = diff.data;
  if (diff.error) return <ErrorBox error={diff.error} />;
  if (!d) return null;
  const newMethods = (d.changes.find((c) => c.field === "auth_methods")?.new as AuthMethod[] | undefined) ?? [];
  return (
    <div className="card space-y-3 border-violet-300">
      <h3 className="font-semibold">Update available: v{d.current_version} → v{d.available_version}</h3>
      {d.credential_affecting && (
        <div className="rounded bg-amber-50 p-2 text-sm text-amber-900">
          <b>{d.warning}</b>{d.upgrade_note && <p className="mt-1">{d.upgrade_note}</p>}
        </div>
      )}
      <table className="w-full text-left text-sm">
        <thead><tr className="text-xs uppercase text-slate-500"><th>Field</th><th>Current</th><th>New</th></tr></thead>
        <tbody>
          {d.changes.map((c) => (
            <tr key={c.field} className="border-t align-top">
              <td className="py-1 pr-2 font-medium">{c.field}{c.credential_affecting && <span title="users must reconnect"> ⚠</span>}</td>
              <td className="py-1 pr-2"><code className="break-all text-xs">{JSON.stringify(c.old)}</code></td>
              <td className="py-1"><code className="break-all text-xs">{JSON.stringify(c.new)}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
      {d.new_inputs.map((k) => (
        <div key={k}><label className="label">New input: {k}</label>
          <input className="input" value={inputs[k] ?? ""} onChange={(e) => setInputs({ ...inputs, [k]: e.target.value })} /></div>
      ))}
      {d.auth_method_dropped && (
        <div><label className="label">The current auth method was removed; choose another</label>
          <select className="input" value={method} onChange={(e) => setMethod(e.target.value as AuthMethod)}>
            <option value="">Choose...</option>
            {newMethods.map((m) => <option key={m} value={m}>{METHOD_LABELS[m]}</option>)}
          </select></div>
      )}
      <p className="text-xs text-slate-400">Grants, the tool allow-list and org-app credentials are kept.</p>
      {apply.error && <ErrorBox error={apply.error} />}
      <button className="btn-primary" onClick={() => apply.mutate()} disabled={apply.isPending}>Apply update</button>
    </div>
  );
}

function GrantsPanel({ server, onDone }: { server: Server; onDone: (s: Server) => void }) {
  const [text, setText] = useState(server.grants.join(", "));
  useEffect(() => setText(server.grants.join(", ")), [server.grants]);
  const m = useMutation({ mutationFn: () => api.setGrants(server, text.split(/[\s,]+/).filter(Boolean)), onSuccess: onDone });
  return (
    <div className="card space-y-2">
      <h3 className="font-semibold">Grants</h3>
      <div className="flex gap-2">
        <input className="input" aria-label="Granted groups" value={text} onChange={(e) => setText(e.target.value)} placeholder="no groups: nobody can use it" />
        <button className="btn" onClick={() => m.mutate()} disabled={m.isPending}>Save</button>
      </div>
      {m.error && <ErrorBox error={m.error} />}
    </div>
  );
}

function ToolsPanel({ server, onDone }: { server: Server; onDone: (s: Server) => void }) {
  const [credential, setCredential] = useState("");
  const [allowed, setAllowed] = useState<string[]>(server.allowed_tools);
  useEffect(() => setAllowed(server.allowed_tools), [server.allowed_tools]);
  const live = useMutation({ mutationFn: () => api.tools(server.id, true, credential || undefined) });
  const save = useMutation({ mutationFn: () => api.setTools(server, allowed), onSuccess: onDone });
  const names = new Map<string, string>();
  for (const t of server.known_tools) names.set(t.name, t.description);
  for (const t of live.data?.live ?? []) names.set(t.name, t.description ?? "");
  for (const t of server.allowed_tools) if (!names.has(t)) names.set(t, "");
  const liveNames = new Set((live.data?.live ?? []).map((t) => t.name));
  return (
    <div className="card space-y-3">
      <h3 className="font-semibold">Tool allow-list</h3>
      <p className="text-xs text-slate-500">Tools not allowed are hidden from users and refused. New upstream tools stay blocked until you allow them.</p>
      <div className="flex gap-2">
        {server.auth_method !== "none" && (
          <input className="input" type="password" value={credential} onChange={(e) => setCredential(e.target.value)}
            placeholder="your own upstream credential, e.g. Bearer ... (only used for this listing)" aria-label="Upstream credential" />
        )}
        <button className="btn whitespace-nowrap" onClick={() => live.mutate()} disabled={live.isPending}>Fetch live tools</button>
      </div>
      {live.data?.live_error && <p className="text-xs text-amber-700">{live.data.live_error.message}</p>}
      {live.error && <ErrorBox error={live.error} />}
      <div className="grid gap-1 sm:grid-cols-2">
        {[...names.entries()].sort().map(([name, desc]) => (
          <label key={name} className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={allowed.includes(name)}
              onChange={(e) => setAllowed(e.target.checked ? [...allowed, name] : allowed.filter((x) => x !== name))} />
            <span><code>{name}</code>{live.data && !liveNames.has(name) && <span className="text-xs text-slate-400"> (not live)</span>}
              {desc && <span className="block text-xs text-slate-400">{desc}</span>}</span>
          </label>
        ))}
        {!names.size && <p className="text-sm text-slate-500">No tools known yet. Fetch the live list, or they appear once users list tools.</p>}
      </div>
      {save.error && <ErrorBox error={save.error} />}
      <button className="btn-primary" onClick={() => save.mutate()} disabled={save.isPending}>Save allow-list</button>
    </div>
  );
}
