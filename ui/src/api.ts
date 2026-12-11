import type {
  AuditItem, AuthChoice, CatalogDetail, CatalogStatus, CatalogSummary, DetectResult, Server, UpdateDiff,
} from "./types";

const TOKEN_KEY = "mcpgw.jwt";

export function getToken(): string | null {
  try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(t: string | null) {
  try { if (t) sessionStorage.setItem(TOKEN_KEY, t); else sessionStorage.removeItem(TOKEN_KEY); } catch { /* private mode */ }
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body: unknown) { super(message); }
}

async function call<T>(method: string, path: string, body?: unknown, extraHeaders?: Record<string, string>): Promise<T> {
  const headers: Record<string, string> = { ...extraHeaders };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 204) return undefined as T;
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const err = (data as { error?: { code?: string; message?: string } }).error ?? {};
    throw new ApiError(r.status, err.code ?? "error", err.message ?? r.statusText, data);
  }
  return data as T;
}

// Admin edits send the ETag of the server they were made against; the gateway
// answers 412 if someone changed the server since (and 428 without If-Match).
type Ref = Pick<Server, "id" | "etag">;
const ifMatch = (s: Ref) => ({ "If-Match": s.etag });

export const api = {
  me: () => call<{ user_id: string; groups: string[]; is_admin: boolean }>("GET", "/api/me"),
  devLogin: async (sub: string, groups: string) => {
    const r = await fetch(`/dev-idp/dev-token?sub=${encodeURIComponent(sub)}&groups=${encodeURIComponent(groups)}`);
    if (!r.ok) throw new Error("dev IdP unavailable");
    return (await r.json()).access_token as string;
  },
  catalog: (search?: string) =>
    call<{ entries: CatalogSummary[] }>("GET", `/api/admin/catalog${search ? `?search=${encodeURIComponent(search)}` : ""}`),
  catalogEntry: (id: string) => call<CatalogDetail>("GET", `/api/admin/catalog/${encodeURIComponent(id)}`),
  catalogStatus: () => call<CatalogStatus>("GET", "/api/admin/catalog/status"),
  refresh: () => call<CatalogStatus>("POST", "/api/admin/catalog/refresh"),
  servers: () => call<{ servers: Server[] }>("GET", "/api/admin/servers"),
  server: (id: string) => call<Server>("GET", `/api/admin/servers/${id}`),
  createFromCatalog: (body: { entry_id: string; slug?: string; title?: string; inputs: Record<string, string>;
    auth: AuthChoice; grants: string[]; allowed_tools: string[] }) => call<Server>("POST", "/api/admin/servers", body),
  createManual: (body: { url: string; slug: string; title: string; description?: string; auth: AuthChoice;
    sign_in_host: string | null; grants: string[]; allowed_tools: string[] }) =>
    call<Server>("POST", "/api/admin/servers/manual", body),
  detect: (url: string) => call<DetectResult>("POST", "/api/admin/servers/detect", { url }),
  updateServer: (s: Ref, body: Partial<{ title: string; description: string; auth: AuthChoice;
    sign_in_host: string; detect: boolean; trusted_annotations: boolean }>) =>
    call<Server>("PATCH", `/api/admin/servers/${s.id}`, body, ifMatch(s)),
  deleteServer: (s: Ref) => call<void>("DELETE", `/api/admin/servers/${s.id}`, undefined, ifMatch(s)),
  setGrants: (s: Ref, grants: string[]) => call<Server>("PUT", `/api/admin/servers/${s.id}/grants`, { grants }, ifMatch(s)),
  tools: (id: string, live: boolean, credential?: string) =>
    call<{ allowed_tools: string[]; known_tools: Server["known_tools"]; live: { name: string; description?: string }[] | null;
           live_error: { code: string; message: string } | null }>(
      "GET", `/api/admin/servers/${id}/tools?live=${live}`, undefined,
      credential ? { "X-Upstream-Authorization": credential } : undefined),
  setTools: (s: Ref, allowed_tools: string[]) =>
    call<Server>("PUT", `/api/admin/servers/${s.id}/tools`, { allowed_tools }, ifMatch(s)),
  diff: (id: string) => call<UpdateDiff>("GET", `/api/admin/servers/${id}/update`),
  apply: (s: Ref, body: { inputs?: Record<string, string>; auth?: AuthChoice }) =>
    call<Server>("POST", `/api/admin/servers/${s.id}/update/apply`, body, ifMatch(s)),
  confirmPin: (s: Ref, host: string) =>
    call<Server>("POST", `/api/admin/servers/${s.id}/sign-in/confirm`, { host }, ifMatch(s)),
  audit: (params: Record<string, string>) =>
    call<{ items: AuditItem[] }>("GET", `/api/admin/audit?${new URLSearchParams(params)}`),
};
