import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api";
import type { DetectResult } from "../types";
import { AuthFields, GrantsInput, initialAuth, splitList, toChoice, type AuthState, type MethodOption } from "./AuthFields";
import { ErrorBox } from "./common";

function optionsFrom(d: DetectResult): MethodOption[] {
  return d.methods.map((m) => ({
    method: m.method, usable: m.usable, reason: m.reason, clients: m.clients,
    header: m.defaults?.header, scheme: m.defaults?.scheme, fields: m.defaults?.fields, help: m.note ?? m.deprecated ?? null,
  }));
}

export function AddManual({ onCreated }: { onCreated: (id: string) => void }) {
  const qc = useQueryClient();
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<DetectResult | null>(null);
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [slug, setSlug] = useState("");
  const [title, setTitle] = useState("");
  const [grants, setGrants] = useState("");
  const [tools, setTools] = useState<string[]>([]);

  const detect = useMutation({
    mutationFn: () => api.detect(url),
    onSuccess: (d) => {
      setResult(d);
      const opts = optionsFrom(d);
      setAuth(initialAuth(opts.find((o) => o.method === d.suggested_method) ?? opts[opts.length - 1]));
      const host = new URL(d.url).hostname;
      setSlug(host.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase().slice(0, 60));
      setTitle(d.connect.server_info?.name ?? host);
      setTools([]);
    },
  });
  const create = useMutation({
    mutationFn: () => {
      const opt = optionsFrom(result!).find((o) => o.method === auth!.method)!;
      return api.createManual({
        url: result!.url, slug, title, auth: toChoice(auth!, opt),
        sign_in_host: auth!.method.startsWith("oauth") ? result!.sign_in_host : null,
        grants: splitList(grants), allowed_tools: tools,
      });
    },
    onSuccess: (s) => { qc.invalidateQueries({ queryKey: ["servers"] }); onCreated(s.id); },
  });

  return (
    <div className="space-y-4">
      <form className="card flex gap-2" onSubmit={(e) => { e.preventDefault(); detect.mutate(); }}>
        <input className="input" type="url" required placeholder="https://mcp.example.com/mcp" value={url}
          onChange={(e) => { setUrl(e.target.value); setResult(null); }} />
        <button className="btn-primary" type="submit" disabled={detect.isPending}>{detect.isPending ? "Detecting..." : "Detect"}</button>
      </form>
      {detect.error && <ErrorBox error={detect.error} />}
      {result && auth && (
        <form className="card space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <div className="text-sm text-slate-600">
            {result.connect.ok
              ? <>Connected without credentials (protocol {result.connect.protocol_version}, {result.connect.tools?.length ?? 0} tools).</>
              : <>Connecting without credentials failed: {result.connect.error}.</>}
            {result.authorization_server && <> Authorization server: <code>{result.authorization_server.issuer}</code>,
              sign-in host <code>{result.sign_in_host}</code>.</>}
            {result.sign_in_warning && <p className="mt-1 rounded bg-amber-50 p-2 text-xs text-amber-900">{result.sign_in_warning}</p>}
            <p className="mt-1 text-xs text-slate-400">Discovery only pre-fills this form; what you choose is what is stored.
              Adding the server pins the sign-in host shown here.</p>
          </div>
          <AuthFields options={optionsFrom(result)} state={auth} onChange={setAuth} advertisedScopes={result.scopes_supported} />
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label" htmlFor="m-slug">Slug</label><input id="m-slug" className="input" value={slug} onChange={(e) => setSlug(e.target.value)} /></div>
            <div><label className="label" htmlFor="m-title">Title</label><input id="m-title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
          </div>
          <GrantsInput value={grants} onChange={setGrants} />
          {!!result.connect.tools?.length && (
            <fieldset>
              <legend className="label">Allowed tools</legend>
              <div className="grid grid-cols-2 gap-1">
                {result.connect.tools.map((t) => (
                  <label key={t.name} className="flex items-start gap-2 text-sm">
                    <input type="checkbox" checked={tools.includes(t.name)}
                      onChange={(e) => setTools(e.target.checked ? [...tools, t.name] : tools.filter((x) => x !== t.name))} />
                    <span><code>{t.name}</code> <span className="text-slate-400">{t.description}</span></span>
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          {create.error && <ErrorBox error={create.error} />}
          <button className="btn-primary" type="submit" disabled={create.isPending}>Add server</button>
        </form>
      )}
    </div>
  );
}
