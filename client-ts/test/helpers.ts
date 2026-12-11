/** Shared test helpers: admin calls, mock switches, a headless "browser", client factories. */
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterAll, inject } from 'vitest';
import {
  CredentialManager, CredentialStore, EraCache, GatewayApi, MemoryLogger, ServerConnection, fileKeyProvider,
  type BrowserOpener, type ServerConnectionOptions,
} from '../src/index.ts';

export const H = () => inject('harness');

let n = 0;
export function slug(prefix: string): string {
  return `${prefix}-${process.pid % 1000}-${++n}-${Math.random().toString(36).slice(2, 6)}`;
}

export async function devToken(sub = 'alice', groups = 'eng'): Promise<string> {
  const r = await fetch(`${H().oauth}/idp/dev-token?sub=${sub}&groups=${groups}`);
  return ((await r.json()) as any).access_token;
}

export async function admin(method: string, p: string, body?: unknown): Promise<Response> {
  return fetch(H().gateway + p, {
    method,
    headers: { authorization: `Bearer ${await devToken('root', 'mcp-admins')}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** PATCH a server (the gateway wants If-Match with the server's ETag when it sends one). */
export async function patchServer(id: string, body: unknown): Promise<Response> {
  const g = await admin('GET', `/api/admin/servers/${id}`);
  const etag = g.headers.get('etag');
  return fetch(`${H().gateway}/api/admin/servers/${id}`, {
    method: 'PATCH',
    headers: { authorization: `Bearer ${await devToken('root', 'mcp-admins')}`, 'content-type': 'application/json',
      ...(etag ? { 'if-match': etag } : {}) },
    body: JSON.stringify(body),
  });
}

export const XTOOLS = ['echo', 'slow', 'quiet_slow', 'ask', 'idem_create', 'drift', 'annotated', 'write_thing', 'fail_http',
  'break', 'task_tool', 'dup', 'conflict', 'bad name!', 'n'.repeat(200), 'huge_desc', 'huge_schema', 'bidi_desc', 'hdr_bad',
  'no_schema', 'elicit', 'add', 'counter'];

export async function addServer(url: string, auth: Record<string, unknown> = { method: 'none' }, prefix = 's',
  tools = XTOOLS, extra: Record<string, unknown> = {}): Promise<{ id: string; slug: string }> {
  const s = slug(prefix);
  const r = await admin('POST', '/api/admin/servers/manual', { url, slug: s, title: s, auth, grants: ['eng'], allowed_tools: tools, ...extra });
  if (r.status !== 201) throw new Error(`add server: ${r.status} ${await r.text()}`);
  const body = (await r.json()) as any;
  return { id: body.id, slug: s };
}

export const xup = (auth: 'none' | 'oauth', era: 'v2025-11-25' | 'v2026-07-28' | 'dual') => `${H().xmock}/xup/${auth}/${era}/mcp`;
export const repoUp = (auth: string, flavor: string) => `${H().upstreams}/${auth}/${flavor}/mcp`;

export const xmock = {
  async reset() { await fetch(`${H().xmock}/_ctl/reset`, { method: 'POST' }); },
  async config(cfg: Record<string, unknown>) {
    await fetch(`${H().xmock}/_ctl/config`, { method: 'POST', body: JSON.stringify(cfg), headers: { 'content-type': 'application/json' } });
  },
  async log(): Promise<any[]> { return (await fetch(`${H().xmock}/_ctl/log`)).json() as Promise<any[]>; },
  async events(kind: string): Promise<any[]> { return (await this.log()).filter((e) => e.kind === kind); },
  async revoke() { await fetch(`${H().xmock}/_ctl/revoke`, { method: 'POST' }); },
  async dropSessions() { await fetch(`${H().xmock}/_ctl/drop-sessions`, { method: 'POST' }); },
};

export const upstreamLog = {
  async clear() { await fetch(`${H().upstreams}/_inspect/clear`, { method: 'POST' }); },
  async read(): Promise<{ path: string; method: string; headers: Record<string, string> }[]> {
    return (await fetch(`${H().upstreams}/_inspect/requests`)).json() as Promise<any>;
  },
};

/** A headless "browser": follows the authorize redirect to the loopback listener. */
export function browser(opts: { tamper?: (u: URL) => void; seen?: string[] } = {}): BrowserOpener {
  return async (authorizeUrl) => {
    opts.seen?.push(authorizeUrl);
    const r = await fetch(authorizeUrl, { redirect: 'manual' });
    const location = r.headers.get('location');
    if (!location) throw new Error(`authorize did not redirect: ${r.status} ${await r.text()}`);
    const u = new URL(location);
    opts.tamper?.(u);
    await fetch(u);
  };
}

const dirs: string[] = [];
export async function tempDir(): Promise<string> {
  const d = await mkdtemp(path.join(os.tmpdir(), 'mcpgw-ts-'));
  dirs.push(d);
  return d;
}
afterAll(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

export interface Rig {
  gateway: GatewayApi;
  store: CredentialStore;
  creds: CredentialManager;
  log: MemoryLogger;
  connect(serverId: string, extra?: Partial<ServerConnectionOptions>): ServerConnection;
}

export async function rig(opts: {
  user?: string; dir?: string; openBrowser?: BrowserOpener | null; eraCache?: EraCache; skewMs?: number;
  gatewayUrl?: string; fetchImpl?: typeof fetch;
} = {}): Promise<Rig> {
  const user = opts.user ?? 'alice';
  const token = await devToken(user, 'eng');
  const gateway = new GatewayApi(opts.gatewayUrl ?? H().gateway, () => token);
  const dir = opts.dir ?? await tempDir();
  const store = new CredentialStore(dir, fileKeyProvider(path.join(dir, 'keys')));
  const log = new MemoryLogger();
  const creds = new CredentialManager({
    store, gateway, log, openBrowser: opts.openBrowser === null ? undefined : opts.openBrowser ?? browser(),
    refreshSkewMs: opts.skewMs ?? 5_000, fetchImpl: opts.fetchImpl,
  });
  const eraCache = opts.eraCache ?? new EraCache();
  return {
    gateway, store, creds, log,
    connect: (serverId, extra = {}) => new ServerConnection({
      gateway, serverId, credentials: creds, log, eraCache, idleTimeoutMs: 10_000, fetchImpl: opts.fetchImpl, ...extra,
    }),
  };
}

export function text(outcome: any): string | undefined {
  return outcome?.result?.content?.[0]?.text;
}

/** A loopback port nothing listens on (fetch refuses some well-known ports outright). */
export async function closedPort(): Promise<number> {
  const net = await import('node:net');
  const srv = net.createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as { port: number }).port;
  await new Promise((r) => srv.close(r));
  return port;
}
