/**
 * Client-held OAuth sign-in: authorization code + PKCE S256 on a loopback
 * redirect (127.0.0.1), state and RFC 9207 iss checks, and token requests
 * that never follow redirects. Endpoints come from the gateway's
 * connection-info; the client runs no discovery of its own except reading
 * the AS's iss-support flag when connection-info does not carry it.
 */
import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { ConnectionInfo, GatewayApi, OAuthInfo } from './gateway.ts';
import type { Logger } from './log.ts';
import type { StoredCredential } from './store.ts';
import { cleanText, untrusted } from './untrusted.ts';
import { checkEndpoint } from './urls.ts';

/** The token endpoint answered with an OAuth error code. */
export class OAuthError extends Error {
  constructor(readonly code: string, readonly status: number, message: string) {
    super(message);
  }
}

/** Anything else: network trouble, 5xx, a redirect, a body that never arrived. */
export class TransientTokenError extends Error {
  /** The request may have reached the AS and its answer was lost. */
  constructor(message: string, readonly responseLost = false) {
    super(message);
  }
}

export class SignInError extends Error {}

export interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  scope?: string;
}

export type BrowserOpener = (authorizeUrl: string) => void | Promise<void>;

/** Codes after which a refresh token (and the client registration) is dead. */
export const FATAL_REFRESH_ERRORS = new Set(['invalid_grant', 'invalid_client', 'unauthorized_client']);

const NEVER_SENT = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH',
  'UND_ERR_CONNECT_TIMEOUT', 'ERR_INVALID_URL']);

export function errorCode(e: unknown): string | undefined {
  const err = e as { code?: string; cause?: { code?: string; cause?: { code?: string } } };
  return err?.cause?.code ?? err?.cause?.cause?.code ?? err?.code;
}

export function neverSent(e: unknown): boolean {
  return NEVER_SENT.has(errorCode(e) ?? '');
}

export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = randomBytes(48).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

// ---------------------------------------------------------------------------
// token requests
// ---------------------------------------------------------------------------

async function parseTokenResponse(r: Response, label: string): Promise<TokenResponse> {
  if (r.status >= 300 && r.status < 400) {
    throw new TransientTokenError(`${label} answered with a redirect (HTTP ${r.status}); redirects are not followed`);
  }
  let text: string;
  try {
    text = await r.text();
  } catch {
    throw new TransientTokenError(`${label}: the response was cut off`, true);
  }
  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    if (r.status === 200) throw new TransientTokenError(`${label}: the response was cut off or not JSON`, true);
    throw new TransientTokenError(`${label} answered HTTP ${r.status}: ${untrusted(label, text, 300)}`);
  }
  if (r.status === 200 && typeof body?.access_token === 'string') return body as TokenResponse;
  if (typeof body?.error === 'string') {
    const desc = typeof body.error_description === 'string' ? ` ${untrusted(label, body.error_description, 300)}` : '';
    throw new OAuthError(cleanText(body.error, 64), r.status, `${label}: ${cleanText(body.error, 64)}${desc}`);
  }
  throw new TransientTokenError(`${label} answered HTTP ${r.status} without a token`);
}

async function post(fetchImpl: typeof fetch, url: string, init: RequestInit, label: string): Promise<Response> {
  try {
    // Never follow a redirect: the form carries a code, a verifier or a refresh token.
    return await fetchImpl(url, { ...init, method: 'POST', redirect: 'manual' });
  } catch (e) {
    throw new TransientTokenError(`${label} unreachable (${errorCode(e) ?? 'network error'})`, !neverSent(e));
  }
}

export async function tokenRequest(fetchImpl: typeof fetch, endpoint: string, form: Record<string, string>): Promise<TokenResponse> {
  const url = checkEndpoint(endpoint, 'token endpoint').toString();
  const r = await post(fetchImpl, url, {
    body: new URLSearchParams(form),
    headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
  }, 'the token endpoint');
  return parseTokenResponse(r, 'the token endpoint');
}

/** Confidential org apps: the gateway adds the client secret and relays. */
export async function relayRequest(gateway: GatewayApi, url: string, body: Record<string, string>): Promise<TokenResponse> {
  if (checkEndpoint(url, 'token relay').origin !== new URL(gateway.url).origin) {
    throw new SignInError('the token relay URL is not on the gateway');
  }
  const r = await post(gateway.fetchImpl, url, {
    body: JSON.stringify(body),
    headers: { accept: 'application/json', 'content-type': 'application/json', authorization: `Bearer ${await gateway.token()}` },
  }, 'the token relay');
  return parseTokenResponse(r, 'the token relay');
}

export async function refreshGrant(fetchImpl: typeof fetch, gateway: GatewayApi, cred: StoredCredential): Promise<TokenResponse> {
  if (!cred.refreshToken) throw new OAuthError('invalid_grant', 0, 'no refresh token');
  if (cred.relayRefreshUrl) return relayRequest(gateway, cred.relayRefreshUrl, { refresh_token: cred.refreshToken });
  return tokenRequest(fetchImpl, cred.tokenEndpoint!, {
    grant_type: 'refresh_token', refresh_token: cred.refreshToken, client_id: cred.clientId ?? '',
    ...(cred.resource ? { resource: cred.resource } : {}),
  });
}

// ---------------------------------------------------------------------------
// sign-in
// ---------------------------------------------------------------------------

interface Callback { redirectUri: string; result: Promise<URLSearchParams>; close(): void }

/** Listen on 127.0.0.1 for exactly one redirect to `path`. */
async function loopbackListener(port: number, path: string, timeoutMs: number): Promise<Callback> {
  let resolve!: (p: URLSearchParams) => void;
  let reject!: (e: Error) => void;
  const result = new Promise<URLSearchParams>((res, rej) => { resolve = res; reject = rej; });
  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method !== 'GET' || u.pathname !== path) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      .end('Sign-in finished. You can close this window.');
    resolve(u.searchParams);
  });
  await new Promise<void>((res, rej) => {
    server.once('error', rej);
    server.listen(port, '127.0.0.1', () => res());
  });
  const timer = setTimeout(() => reject(new SignInError('timed out waiting for the sign-in redirect')), timeoutMs);
  const close = () => { clearTimeout(timer); server.close(); server.closeAllConnections(); };
  result.then(close, close);
  const actual = (server.address() as AddressInfo).port;
  return { redirectUri: `http://127.0.0.1:${actual}${path}`, result, close };
}

/** A fixed loopback redirect URI from connection-info (CIMD, org app). */
function fixedLoopback(uris: (string | undefined)[]): URL {
  for (const raw of uris) {
    if (!raw) continue;
    const u = new URL(raw);
    if (u.protocol === 'http:' && u.hostname === '127.0.0.1' && u.port) return u;
  }
  throw new SignInError('no loopback redirect URI on 127.0.0.1 is configured for this server');
}

/** RFC 8414 metadata, read only for the RFC 9207 support flag. */
export async function issParamSupported(fetchImpl: typeof fetch, issuer: string, log: Logger): Promise<boolean | undefined> {
  const u = checkEndpoint(issuer, 'issuer');
  const p = u.pathname.replace(/\/+$/, '');
  for (const wk of [`/.well-known/oauth-authorization-server${p}`, `/.well-known/openid-configuration${p}`]) {
    try {
      const r = await fetchImpl(u.origin + wk, { headers: { accept: 'application/json' }, redirect: 'manual' });
      if (r.status !== 200) continue;
      const doc = await r.json() as Record<string, unknown>;
      if (doc.issuer !== issuer) continue; // RFC 8414 §3.3
      return doc.authorization_response_iss_parameter_supported === true;
    } catch {
      /* try the next */
    }
  }
  log.log('warn', 'could not read the authorization server metadata; a missing iss will be accepted', { issuer });
  return undefined;
}

export interface SignInOptions {
  info: ConnectionInfo;
  gateway: GatewayApi;
  openBrowser: BrowserOpener;
  log: Logger;
  fetchImpl?: typeof fetch;
  /** Space-separated scopes; defaults to connection-info's scope. */
  scope?: string;
  timeoutMs?: number;
  clientName?: string;
}

function checkOAuthInfo(o: OAuthInfo | undefined, method: string): OAuthInfo {
  if (!o) throw new SignInError('connection-info has no OAuth section');
  checkEndpoint(o.issuer, 'issuer');
  checkEndpoint(o.authorization_endpoint, 'authorization endpoint');
  if (!o.token_relay) checkEndpoint(o.token_endpoint, 'token endpoint');
  if (method === 'oauth_dcr') checkEndpoint(o.registration_endpoint, 'registration endpoint');
  return o;
}

export async function signIn(opts: SignInOptions): Promise<StoredCredential> {
  const { info, gateway, log } = opts;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const method = info.auth.method;
  const o = checkOAuthInfo(info.auth.oauth, method);
  const timeoutMs = opts.timeoutMs ?? 300_000;

  let cb: Callback;
  if (method === 'oauth_dcr') {
    cb = await loopbackListener(0, '/callback', timeoutMs);
  } else {
    const fixed = fixedLoopback(method === 'oauth_cimd' ? o.redirect_uris ?? [] : [o.redirect_uri]);
    cb = await loopbackListener(Number(fixed.port), fixed.pathname, timeoutMs);
  }
  try {
    let clientId = o.client_id;
    if (method === 'oauth_dcr') {
      // application_type is required of MCP clients since 2026-07-28 (SEP-837).
      const r = await post(fetchImpl, o.registration_endpoint!, {
        body: JSON.stringify({
          client_name: opts.clientName ?? 'mcpgw-client-ts', application_type: 'native', redirect_uris: [cb.redirectUri],
          grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none',
        }),
        headers: { 'content-type': 'application/json', accept: 'application/json' },
      }, 'the registration endpoint');
      const text = await r.text();
      if (r.status !== 200 && r.status !== 201) throw new SignInError(`registration failed: HTTP ${r.status} ${untrusted('the authorization server', text, 300)}`);
      clientId = JSON.parse(text).client_id;
    }
    if (!clientId) throw new SignInError('no client id');

    const scope = opts.scope ?? o.scope ?? '';
    const { verifier, challenge } = pkcePair();
    const state = randomBytes(16).toString('base64url');
    const authz = checkEndpoint(o.authorization_endpoint, 'authorization endpoint');
    const q = authz.searchParams;
    q.set('response_type', 'code');
    q.set('client_id', clientId);
    q.set('redirect_uri', cb.redirectUri);
    q.set('state', state);
    q.set('code_challenge', challenge);
    q.set('code_challenge_method', 'S256');
    q.set('resource', o.resource);
    if (scope) q.set('scope', scope);

    await opts.openBrowser(authz.toString());
    const got = await cb.result;

    if (got.get('state') !== state) throw new SignInError('state mismatch in the sign-in redirect; refused');
    const iss = got.get('iss');
    if (iss !== null) {
      if (iss !== o.issuer) throw new SignInError('issuer mismatch in the sign-in redirect (RFC 9207); refused');
    } else {
      const supported = o.authorization_response_iss_parameter_supported ?? await issParamSupported(fetchImpl, o.issuer, log);
      if (supported) throw new SignInError('the sign-in redirect has no iss although the authorization server sends one (RFC 9207); refused');
    }
    // Only after the mix-up checks: error text is attacker-controlled in a mix-up.
    if (got.get('error')) throw new SignInError(`sign-in failed: ${untrusted('the authorization server', `${got.get('error')} ${got.get('error_description') ?? ''}`, 300)}`);
    const code = got.get('code');
    if (!code) throw new SignInError('the sign-in redirect has no code');

    const exchange = { grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: cb.redirectUri };
    const tok = o.token_relay
      ? await relayRequest(gateway, o.token_relay.exchange_url, exchange)
      : await tokenRequest(fetchImpl, o.token_endpoint, { ...exchange, client_id: clientId, resource: o.resource });
    return {
      serverId: info.server.id, method, binding: info.credential_binding,
      accessToken: tok.access_token, refreshToken: tok.refresh_token,
      expiresAt: tok.expires_in ? Date.now() + tok.expires_in * 1000 : undefined,
      scope: tok.scope ?? scope, clientId, tokenEndpoint: o.token_relay ? undefined : o.token_endpoint,
      relayRefreshUrl: o.token_relay?.refresh_url, resource: o.resource, issuer: o.issuer,
    };
  } finally {
    cb.close();
  }
}

/** Build an API key value from connection-info's scheme and the user's fields. */
export function apiKeyValue(info: ConnectionInfo, fields: Record<string, string>): string {
  const keys = (info.auth.fields ?? []).map((f) => f.key);
  const missing = keys.filter((k) => !fields[k]);
  if (missing.length) throw new SignInError(`missing fields: ${missing.join(', ')}`);
  const scheme = info.auth.scheme;
  if (scheme === 'Basic') return 'Basic ' + Buffer.from(`${fields[keys[0]]}:${fields[keys[1]]}`).toString('base64');
  return scheme ? `${scheme} ${fields[keys[0]]}` : fields[keys[0]];
}

