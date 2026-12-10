import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, getToken, setToken } from "./api";
import { AddManual } from "./components/AddManual";
import { AuditTable } from "./components/Audit";
import { ErrorBox } from "./components/common";
import { CatalogStatusBar, Marketplace } from "./components/Marketplace";
import { ServerDetail, ServerList } from "./components/Servers";

type Tab = "servers" | "marketplace" | "manual" | "audit";

function SignIn({ onSignedIn }: { onSignedIn: () => void }) {
  const [sub, setSub] = useState("admin");
  const [groups, setGroups] = useState("mcp-admins,eng");
  const [jwt, setJwt] = useState("");
  const [error, setError] = useState<unknown>(null);
  return (
    <div className="mx-auto mt-16 max-w-md space-y-4">
      <h1 className="text-2xl font-semibold">MCP Servers</h1>
      <form className="card space-y-3" onSubmit={async (e) => {
        e.preventDefault();
        try { setToken(await api.devLogin(sub, groups)); onSignedIn(); } catch (err) { setError(err); }
      }}>
        <h2 className="font-semibold">Dev sign-in</h2>
        <p className="text-xs text-slate-500">Gets a JWT from the local test issuer. Production consoles pass the user's real JWT.</p>
        <div><label className="label" htmlFor="sub">User</label><input id="sub" className="input" value={sub} onChange={(e) => setSub(e.target.value)} /></div>
        <div><label className="label" htmlFor="groups">Groups</label><input id="groups" className="input" value={groups} onChange={(e) => setGroups(e.target.value)} /></div>
        <button className="btn-primary" type="submit">Sign in</button>
      </form>
      <form className="card space-y-3" onSubmit={(e) => { e.preventDefault(); setToken(jwt.trim()); onSignedIn(); }}>
        <h2 className="font-semibold">Or paste a JWT</h2>
        <textarea className="input h-24 font-mono text-xs" value={jwt} onChange={(e) => setJwt(e.target.value)} aria-label="JWT" />
        <button className="btn" type="submit">Use token</button>
      </form>
      {!!error && <ErrorBox error={error} />}
    </div>
  );
}

export function App() {
  const qc = useQueryClient();
  const [, force] = useState(0);
  const [tab, setTab] = useState<Tab>("servers");
  const [selected, setSelected] = useState<string | null>(null);
  const me = useQuery({ queryKey: ["me", getToken()], queryFn: api.me, enabled: !!getToken(), retry: false });

  const signOut = () => { setToken(null); qc.clear(); force((n) => n + 1); };
  if (!getToken() || me.error) {
    return <SignIn onSignedIn={() => { qc.clear(); force((n) => n + 1); }} />;
  }
  if (!me.data) return null;
  if (!me.data.is_admin) {
    return (
      <div className="mx-auto mt-16 max-w-md card space-y-2">
        <p>Signed in as <b>{me.data.user_id}</b>. This page is for admins (the admin group is missing from your token).</p>
        <button className="btn" onClick={signOut}>Sign out</button>
      </div>
    );
  }
  const created = (id: string) => { setSelected(id); setTab("servers"); };
  const tabs: [Tab, string][] = [["servers", "Servers"], ["marketplace", "Marketplace"], ["manual", "Add manually"], ["audit", "Audit log"]];
  return (
    <div className="mx-auto max-w-6xl space-y-4 p-6">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">MCP Servers</h1>
        <div className="text-sm text-slate-500">{me.data.user_id} <button className="btn ml-2" onClick={signOut}>Sign out</button></div>
      </header>
      <CatalogStatusBar />
      <nav className="flex gap-1 border-b border-slate-200" role="tablist">
        {tabs.map(([t, label]) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${tab === t ? "border-indigo-600 text-indigo-700" : "border-transparent text-slate-500 hover:text-slate-800"}`}>
            {label}
          </button>
        ))}
      </nav>
      {tab === "servers" && (
        <div className="grid gap-4 md:grid-cols-[1fr_2fr]">
          <ServerList selected={selected} onSelect={setSelected} />
          <div>{selected ? <ServerDetail key={selected} id={selected} onDeleted={() => setSelected(null)} />
            : <p className="text-sm text-slate-500">Select a server, or add one from the Marketplace.</p>}</div>
        </div>
      )}
      {tab === "marketplace" && <Marketplace onCreated={created} />}
      {tab === "manual" && <AddManual onCreated={created} />}
      {tab === "audit" && <div className="card"><AuditTable limit={100} /></div>}
    </div>
  );
}
