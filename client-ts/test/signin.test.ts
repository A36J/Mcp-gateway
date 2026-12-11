/** Credentials and sign-in, against the gateway, the repo's mock AS and the client-ts mock AS. */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { CredentialStore, checkEndpoint, fileKeyProvider, signIn, userSlot } from '../src/index.ts';
import { H, addServer, browser, closedPort, patchServer, repoUp, rig, tempDir, text, xmock, xup } from './helpers.ts';

beforeEach(() => xmock.reset());

async function oauthServer(era: 'v2025-11-25' | 'v2026-07-28' = 'v2025-11-25') {
  return addServer(xup('oauth', era), { method: 'oauth_dcr' }, 'xo');
}

describe('sign-in starts from connection-info, with PKCE S256 on a 127.0.0.1 loopback redirect', () => {
  it('signs in with DCR at the client-ts AS and calls a tool', async () => {
    const s = await oauthServer();
    const seen: string[] = [];
    const r = await rig({ openBrowser: browser({ seen }) });
    const c = r.connect(s.id);
    const out = await c.call('echo', { message: 'signed in' }).outcome;
    expect(out.kind, JSON.stringify(out)).toBe('completed');
    expect(text(out)).toBe('signed in');

    const info = await r.gateway.connectionInfo(s.id);
    const authz = new URL(seen[0]);
    expect(authz.origin + authz.pathname).toBe(info.auth.oauth!.authorization_endpoint);
    expect(authz.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authz.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(authz.searchParams.get('resource')).toBe(info.auth.oauth!.resource);
    expect(new URL(authz.searchParams.get('redirect_uri')!).hostname).toBe('127.0.0.1');
    expect(authz.searchParams.get('state')).toBeTruthy();
    const reg = (await xmock.events('register'))[0];
    expect(reg.application_type).toBe('native');
    const tok = (await xmock.events('token')).find((e) => e.grant_type === 'authorization_code');
    expect(tok.has_verifier).toBe(true);
    await c.close();
  });

  it('signs in with DCR at the repo mock AS (2026-07-28 upstream)', async () => {
    const s = await addServer(repoUp('oauth', 'v2026-07-28'), { method: 'oauth_dcr' }, 'ro');
    const r = await rig();
    const c = r.connect(s.id);
    const out = await c.call('echo', { message: 'hi' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('hi');
    expect(c.protocolEra).toBe('modern');
    await c.close();
  });

  it('signs in to a confidential org app on its fixed loopback redirect, exchanging and refreshing through the relay', async () => {
    const port = await closedPort();
    const s = await addServer(repoUp('oauth', 'v2025-11-25'), {
      method: 'oauth_org_app', client: 'confidential', client_id: 'org-app', client_secret: 'org-secret',
      redirect_uri: `http://127.0.0.1:${port}/callback`,
    }, 'org', undefined, { sign_in_host: '127.0.0.1' });
    const r = await rig();
    const c = r.connect(s.id);
    expect(text(await c.call('echo', { message: 'org' }).outcome)).toBe('org');
    const cred = (await r.creds.get(s.id))!;
    expect(cred.tokenEndpoint).toBeUndefined();
    expect(cred.relayRefreshUrl).toMatch(new RegExp(`^${H().gateway}/api/client/servers/${s.id}/oauth/refresh$`));
    const next = await r.creds.refresh(s.id, 'test');
    expect(next.refreshToken).not.toBe(cred.refreshToken); // the mock's JWTs can repeat within a second
    const log = await (await fetch(`${H().oauth}/_inspect/token-requests`)).json() as any[];
    const mine = log.filter((e) => e.client_id === 'org-app').slice(-2);
    expect(mine.map((e) => e.grant_type)).toEqual(['authorization_code', 'refresh_token']);
    expect(mine.every((e) => e.auth_method !== 'none')).toBe(true); // the gateway added the secret
    await c.close();
  });

  it('refuses a redirect whose state does not match', async () => {
    const s = await oauthServer();
    const r = await rig({ openBrowser: browser({ tamper: (u) => u.searchParams.set('state', 'forged') }) });
    const out = await r.connect(s.id).call('echo', { message: 'x' }).outcome;
    expect(out.kind).toBe('refused');
    expect(JSON.stringify(out)).toMatch(/state mismatch/);
    expect((await xmock.events('token')).length).toBe(0); // the code was never exchanged
  });
});

describe('RFC 9207 iss', () => {
  it('refuses an iss that is not the issuer', async () => {
    await xmock.config({ iss_mode: 'wrong' });
    const s = await oauthServer();
    const out = await (await rig()).connect(s.id).call('echo', {}).outcome;
    expect(JSON.stringify(out)).toMatch(/issuer mismatch/);
    expect((await xmock.events('token')).length).toBe(0);
  });

  it('refuses a missing iss when the AS advertises authorization_response_iss_parameter_supported', async () => {
    await xmock.config({ iss_mode: 'omit', iss_flag: true });
    const s = await oauthServer();
    const out = await (await rig()).connect(s.id).call('echo', {}).outcome;
    expect(out.kind).toBe('refused');
    expect(JSON.stringify(out)).toMatch(/no iss/);
    expect((await xmock.events('token')).length).toBe(0);
  });

  it('accepts a missing iss when the AS does not advertise support', async () => {
    await xmock.config({ iss_mode: 'omit', iss_flag: false });
    const s = await oauthServer();
    const out = await (await rig()).connect(s.id).call('echo', { message: 'ok' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('ok');
  });
});

describe('endpoint validation', () => {
  it('accepts https and loopback http only, never userinfo', () => {
    expect(checkEndpoint('https://as.example.com/token', 't').host).toBe('as.example.com');
    expect(checkEndpoint('http://127.0.0.1:9/token', 't').port).toBe('9');
    expect(checkEndpoint('http://[::1]:9/token', 't').hostname).toBe('[::1]');
    expect(() => checkEndpoint('http://as.example.com/token', 't')).toThrow(/https/);
    expect(() => checkEndpoint('https://user:pw@as.example.com/token', 't')).toThrow(/userinfo/);
    expect(() => checkEndpoint('ftp://as.example.com/token', 't')).toThrow(/https/);
    expect(() => checkEndpoint('javascript:alert(1)', 't')).toThrow();
  });

  it('refuses a plain-http token endpoint the gateway passed on, before sending anything to it', async () => {
    await xmock.config({ token_endpoint: 'http://mcpgw-test.invalid/token' });
    const s = await oauthServer();
    const r = await rig();
    const info = await r.gateway.connectionInfo(s.id).catch((e) => e);
    if (info instanceof Error) {
      // The gateway itself refused the metadata: also a pass for the client.
      expect(String(info)).toMatch(/50\d|unsafe/);
      return;
    }
    expect(info.auth.oauth!.token_endpoint).toBe('http://mcpgw-test.invalid/token');
    const seen: string[] = [];
    await expect(signIn({ info, gateway: r.gateway, openBrowser: browser({ seen }), log: r.log })).rejects.toThrow(/https/);
    expect(seen).toEqual([]); // not even the browser was opened
    expect((await xmock.events('register')).length).toBe(0);
  });

  it('does not follow a redirect from the token endpoint', async () => {
    await xmock.config({ token_redirect: true });
    const s = await oauthServer();
    const out = await (await rig()).connect(s.id).call('echo', {}).outcome;
    expect(out.kind).toBe('refused');
    expect(JSON.stringify(out)).toMatch(/redirect/);
    expect((await xmock.events('elsewhere')).length).toBe(0);
  });
});

describe('the credential store', () => {
  it('is per user, encrypted, created 0600 in a 0700 directory, and sign-out wipes only that user', async () => {
    const s = await oauthServer();
    const dir = await tempDir();
    const alice = await rig({ user: 'alice', dir });
    const bob = await rig({ user: 'bob', dir });
    expect(text(await alice.connect(s.id).call('echo', { message: 'a' }).outcome)).toBe('a');
    expect(text(await bob.connect(s.id).call('echo', { message: 'b' }).outcome)).toBe('b');

    const aliceFile = alice.store.fileFor('alice');
    const bobFile = bob.store.fileFor('bob');
    expect(aliceFile).not.toBe(bobFile);
    expect((await fs.stat(aliceFile)).mode & 0o777).toBe(0o600);
    expect((await fs.stat(dir)).mode & 0o777).toBe(0o700);
    const aliceCred = await alice.creds.get(s.id);
    const raw = await fs.readFile(aliceFile);
    expect(raw.includes(Buffer.from(aliceCred!.accessToken!))).toBe(false);
    expect(raw.includes(Buffer.from(aliceCred!.refreshToken!))).toBe(false);
    expect((await bob.creds.get(s.id))!.accessToken).not.toBe(aliceCred!.accessToken);

    // Alice's file in Bob's slot does not open, even with Bob's key.
    await fs.copyFile(aliceFile, bobFile);
    await expect(bob.store.get('bob', H().gateway, s.id)).rejects.toThrow();
    await bob.store.wipeUser('bob');

    // Keyed by gateway URL too: the same server id on another gateway URL is a different entry.
    const other = new CredentialStore(dir, fileKeyProvider(path.join(dir, 'keys')));
    expect(await other.get('alice', 'http://127.0.0.1:1', s.id)).toBeUndefined();
    expect(await other.get('alice', H().gateway, s.id)).toBeTruthy();

    await bob.creds.signOut();
    expect(await alice.creds.get(s.id)).toBeTruthy();
    await alice.creds.signOut();
    await expect(fs.stat(aliceFile)).rejects.toThrow();
    expect(await alice.creds.get(s.id)).toBeUndefined();
    expect(userSlot('alice')).not.toBe(userSlot('bob'));
  });
});

describe('the credential binding', () => {
  it('is sent with every credential, alongside the gateway JWT', async () => {
    const s = await oauthServer();
    const sent: Headers[] = [];
    const spy: typeof fetch = (input, init) => {
      if (String(input).includes('/mcp/')) sent.push(new Headers(init?.headers));
      return fetch(input, init);
    };
    const r = await rig({ fetchImpl: spy });
    const out = await r.connect(s.id).call('echo', { message: 'x' }).outcome;
    expect(out.kind).toBe('completed');
    const info = await r.gateway.connectionInfo(s.id);
    expect(sent.length).toBeGreaterThan(0);
    for (const h of sent) {
      expect(h.get('authorization')).toMatch(/^Bearer ey/);
      expect(h.get('x-upstream-authorization')).toMatch(/^Bearer xat-/);
      expect(h.get('x-upstream-credential-binding')).toBe(info.credential_binding);
    }
  });

  it('never sends a credential that has no binding', async () => {
    const s = await oauthServer();
    const sent: Headers[] = [];
    const spy: typeof fetch = (input, init) => {
      if (String(input).includes('/mcp/')) sent.push(new Headers(init?.headers));
      return fetch(input, init);
    };
    const r = await rig({ fetchImpl: spy, openBrowser: null });
    await r.store.put('alice', H().gateway, { serverId: s.id, method: 'oauth_dcr', binding: '', accessToken: 'xat-unbound' });
    const out = await r.connect(s.id).call('echo', {}).outcome;
    expect(out.kind).toBe('refused');
    expect(sent.some((h) => h.has('x-upstream-authorization'))).toBe(false);
  });

  it('on 401 stale, discards the credential and signs in again', async () => {
    const s = await oauthServer();
    const r = await rig();
    const c = r.connect(s.id);
    expect((await c.call('echo', { message: '1' }).outcome).kind).toBe('completed');
    const first = await r.creds.get(s.id);
    // The admin changes the server's scopes: the binding changes.
    const p = await patchServer(s.id, { auth: { method: 'oauth_dcr', scopes: ['x.read', 'x.write'] } });
    expect(p.status, await p.text()).toBe(200);
    const out = await c.call('echo', { message: '2' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('2');
    expect(r.log.events.some((e) => e.msg === 'sign-in required' && e.data?.reason === 'stale')).toBe(true);
    const second = await r.creds.get(s.id);
    expect(second!.binding).not.toBe(first!.binding);
    expect(second!.accessToken).not.toBe(first!.accessToken);
    await c.close();
  });
});
