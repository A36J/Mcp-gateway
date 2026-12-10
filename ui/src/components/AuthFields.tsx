import type { AuthChoice, AuthMethod, KeyField } from "../types";
import { METHOD_LABELS } from "../types";

export interface MethodOption {
  method: AuthMethod;
  usable: boolean;
  reason?: string | null;
  // Curated values from a catalog entry (fixed), or detected defaults (editable).
  client?: "public" | "confidential";
  clients?: ("public" | "confidential")[];
  scopes?: string[];
  header?: string;
  scheme?: string | null;
  fields?: KeyField[];
  help?: string | null;
  prerequisites?: string | null;
  curated?: boolean;
}

export interface AuthState extends AuthChoice {
  scopesText: string;
}

export function initialAuth(opt: MethodOption): AuthState {
  return {
    method: opt.method,
    scopesText: (opt.scopes ?? []).join(" "),
    client: opt.client ?? opt.clients?.[opt.clients.length - 1] ?? "confidential",
    client_id: "",
    client_secret: "",
    redirect_uri: "",
    header: opt.header ?? "Authorization",
    scheme: opt.scheme === undefined ? "Bearer" : opt.scheme,
    fields: opt.fields ?? [{ key: "token", label: "API key", secret: true }],
  };
}

export function toChoice(s: AuthState, opt: MethodOption): AuthChoice {
  const scopes = s.scopesText.trim() ? s.scopesText.trim().split(/[\s,]+/) : [];
  switch (s.method) {
    case "none":
      return { method: "none" };
    case "oauth_cimd":
    case "oauth_dcr":
      return { method: s.method, scopes };
    case "oauth_org_app":
      return {
        method: s.method, scopes, client: opt.curated ? undefined : s.client, client_id: s.client_id,
        redirect_uri: s.redirect_uri, ...(s.client === "confidential" && s.client_secret ? { client_secret: s.client_secret } : {}),
      };
    case "api_key":
      return opt.curated ? { method: "api_key" } : { method: "api_key", header: s.header, scheme: s.scheme || null, fields: s.fields };
  }
}

const SCHEMES = [
  { value: "Bearer", label: "Bearer <key>" },
  { value: "Basic", label: "Basic base64(user:secret)" },
  { value: "Token", label: "Token <key> (vendor prefix)" },
  { value: "", label: "Raw value" },
];

export function AuthFields({ options, state, onChange, advertisedScopes }: {
  options: MethodOption[];
  state: AuthState;
  onChange: (s: AuthState) => void;
  advertisedScopes?: string[];
}) {
  const opt = options.find((o) => o.method === state.method) ?? options[0];
  const set = (patch: Partial<AuthState>) => onChange({ ...state, ...patch });
  return (
    <div className="space-y-3">
      <div>
        <label className="label" htmlFor="auth-method">Auth method</label>
        <select id="auth-method" className="input" value={state.method}
          onChange={(e) => {
            const next = options.find((o) => o.method === e.target.value)!;
            onChange(initialAuth(next));
          }}>
          {options.map((o) => (
            <option key={o.method} value={o.method} disabled={!o.usable}>
              {METHOD_LABELS[o.method]}{!o.usable && o.reason ? ` (unavailable: ${o.reason})` : ""}
            </option>
          ))}
        </select>
        {options.filter((o) => !o.usable).map((o) => (
          <p key={o.method} className="mt-1 text-xs text-slate-400">
            <span className="font-medium">{METHOD_LABELS[o.method]}</span>: {o.reason}
          </p>
        ))}
      </div>
      {opt?.help && <p className="rounded bg-sky-50 p-2 text-xs text-sky-800">{opt.help}</p>}
      {opt?.prerequisites && <p className="rounded bg-amber-50 p-2 text-xs text-amber-800">{opt.prerequisites}</p>}

      {state.method === "oauth_org_app" && (
        <>
          {!opt.curated && (
            <div>
              <label className="label">Client type</label>
              <select className="input" value={state.client} onChange={(e) => set({ client: e.target.value as "public" | "confidential" })}>
                {(opt.clients ?? ["public", "confidential"]).map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
          )}
          <div>
            <label className="label" htmlFor="client-id">Client ID</label>
            <input id="client-id" className="input" required value={state.client_id} onChange={(e) => set({ client_id: e.target.value })} />
          </div>
          {state.client === "confidential" && (
            <div>
              <label className="label" htmlFor="client-secret">Client secret</label>
              <input id="client-secret" className="input" type="password" autoComplete="off" value={state.client_secret}
                onChange={(e) => set({ client_secret: e.target.value })} placeholder="stored encrypted, never shown again" />
            </div>
          )}
          <div>
            <label className="label" htmlFor="redirect-uri">Redirect URI</label>
            <input id="redirect-uri" className="input" required value={state.redirect_uri} placeholder="http://127.0.0.1:53682/callback"
              onChange={(e) => set({ redirect_uri: e.target.value })} />
            <p className="mt-1 text-xs text-slate-400">Exactly as registered at the provider, port included.</p>
          </div>
        </>
      )}

      {(state.method === "oauth_org_app" || state.method === "oauth_cimd" || state.method === "oauth_dcr") && (
        <div>
          <label className="label" htmlFor="scopes">Scopes</label>
          <input id="scopes" className="input" value={state.scopesText} onChange={(e) => set({ scopesText: e.target.value })}
            placeholder={advertisedScopes?.length ? advertisedScopes.join(" ") : "empty: use what the server advertises"} />
          <p className="mt-1 text-xs text-slate-400">
            Space-separated. Empty asks for the scopes the server advertises
            {advertisedScopes?.length ? ` (${advertisedScopes.join(" ")})` : ""}. Add e.g. offline_access if refresh tokens are missing.
          </p>
        </div>
      )}

      {state.method === "api_key" && (
        opt.curated ? (
          <p className="text-sm text-slate-600">
            Each user enters their own key. Sent as <code>{opt.header}: {opt.scheme ? `${opt.scheme} ` : ""}&lt;{opt.fields?.map((f) => f.key).join(":")}&gt;</code>
          </p>
        ) : (
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="key-header">Header</label>
              <input id="key-header" className="input" value={state.header} onChange={(e) => set({ header: e.target.value })} />
            </div>
            <div>
              <label className="label" htmlFor="key-scheme">Scheme</label>
              <select id="key-scheme" className="input" value={state.scheme ?? ""}
                onChange={(e) => {
                  const scheme = e.target.value;
                  set({
                    scheme,
                    fields: scheme === "Basic"
                      ? [{ key: "user", label: "User", secret: false }, { key: "secret", label: "Secret", secret: true }]
                      : [{ key: "token", label: "API key", secret: true }],
                  });
                }}>
                {SCHEMES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
              </select>
            </div>
            <p className="col-span-2 text-xs text-slate-400">No standard advertises API keys. Pick the header and scheme the vendor documents; users type their own key.</p>
          </div>
        )
      )}
    </div>
  );
}

export function GrantsInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div>
      <label className="label" htmlFor="grants">Granted groups</label>
      <input id="grants" className="input" value={value} onChange={(e) => onChange(e.target.value)} placeholder="eng, data-team" />
      <p className="mt-1 text-xs text-slate-400">Comma-separated group names from the users' JWT.</p>
    </div>
  );
}

export const splitList = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
