/** Refresh: proactive, once after "rejected", coalesced, error handling, rotation, lost responses, step-up. */
import { beforeEach, describe, expect, it } from 'vitest';
import { CredentialError } from '../src/index.ts';
import { H, addServer, closedPort, rig, tempDir, text, xmock, xup } from './helpers.ts';

beforeEach(() => xmock.reset());

const oauthServer = () => addServer(xup('oauth', 'v2025-11-25'), { method: 'oauth_dcr' }, 'rf');

async function signedIn(opts: Parameters<typeof rig>[0] = {}) {
  const s = await oauthServer();
  const r = await rig(opts);
  const c = r.connect(s.id);
  const first = await c.call('echo', { message: 'first' }).outcome;
  expect(first.kind, JSON.stringify(first)).toBe('completed');
  return { s, r, c };
}

const refreshes = async () => (await xmock.events('token')).filter((e) => e.grant_type === 'refresh_token');

describe('refresh', () => {
  it('refreshes proactively before expiry, before the request that needs it', async () => {
    await xmock.config({ expires_in: 2 }); // inside the 5 s skew: due at once
    const order: string[] = [];
    const spy: typeof fetch = (input, init) => {
      const u = String(input);
      if (u.includes('/mcp/')) order.push(`mcp ${JSON.parse(String(init?.body ?? '{}'))?.method ?? init?.method}`);
      if (u.endsWith('/xas/token')) order.push(`token ${new URLSearchParams(String(init?.body)).get('grant_type')}`);
      return fetch(input, init);
    };
    const { c } = await signedIn({ fetchImpl: spy });
    order.length = 0;
    const out = await c.call('echo', { message: 'later' }).outcome;
    expect(text(out)).toBe('later');
    expect(order[0]).toBe('token refresh_token');
    expect(order.indexOf('token refresh_token')).toBeLessThan(order.indexOf('mcp tools/call'));
    expect((await xmock.events('auth_rejected')).length).toBe(0); // never sent an expired token
    await c.close();
  });

  it('refreshes once after a 401 "rejected" and resends', async () => {
    const { r, c } = await signedIn();
    await xmock.revoke();
    const out = await c.call('echo', { message: 'again' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('again');
    expect((await refreshes()).length).toBe(1);
    expect(r.log.find(/refreshing credential/)[0].data?.why).toBe('rejected');
    await c.close();
  });

  it('does not loop when the refreshed token is rejected too', async () => {
    const { c } = await signedIn();
    await xmock.revoke();
    await xmock.config({ expires_in: -10 }); // the refreshed token is already expired upstream
    const out = await c.call('echo', {}).outcome;
    // The upstream saw the request ("forwarded": true), so the outcome is not "refused".
    expect(out.kind).toBe('uncertain');
    expect(JSON.stringify(out)).toMatch(/upstream credential refused \(rejected\)/);
    expect((await refreshes()).length).toBe(1);
    await c.close();
  });

  it('coalesces concurrent refreshes into one request', async () => {
    const { s, r, c } = await signedIn();
    await xmock.config({ token_delay: 0.3 });
    const results = await Promise.all(Array.from({ length: 6 }, () => r.creds.refresh(s.id, 'test')));
    expect(new Set(results.map((x) => x.accessToken)).size).toBe(1);
    expect((await refreshes()).length).toBe(1);

    // Concurrent calls that all find the token expiring share one refresh as well.
    await xmock.config({ token_delay: 0.2, expires_in: 2 });
    await r.creds.refresh(s.id, 'make it short-lived');
    const before = (await refreshes()).length;
    const outs = await Promise.all(Array.from({ length: 4 }, (_, i) => c.call('echo', { message: String(i) }).outcome));
    expect(outs.every((o) => o.kind === 'completed')).toBe(true);
    expect((await refreshes()).length - before).toBe(1);
    await c.close();
  });

  for (const code of ['invalid_grant', 'invalid_client', 'unauthorized_client']) {
    it(`deletes the credential on ${code}`, async () => {
      const { s, r, c } = await signedIn();
      await xmock.config({ refresh_mode: code });
      const e = await r.creds.refresh(s.id, 'test').catch((x) => x);
      expect(e).toBeInstanceOf(CredentialError);
      expect(e.kind).toBe('sign_in_required');
      expect(await r.creds.get(s.id)).toBeUndefined();
      await c.close();
    });
  }

  for (const mode of ['server_error', 'temporarily_unavailable']) {
    it(`keeps the credential on ${mode} (transient)`, async () => {
      const { s, r, c } = await signedIn();
      const held = await r.creds.get(s.id);
      await xmock.config({ refresh_mode: mode });
      const e = await r.creds.refresh(s.id, 'test').catch((x) => x);
      expect(e.kind).toBe('transient');
      expect(await r.creds.get(s.id)).toEqual(held);
      await c.close();
    });
  }

  it('keeps the credential when the token endpoint cannot be reached', async () => {
    const { s, r, c } = await signedIn();
    const cred = (await r.creds.get(s.id))!;
    await r.store.put('alice', H().gateway, { ...cred, tokenEndpoint: `http://127.0.0.1:${await closedPort()}/token` });
    const e = await r.creds.refresh(s.id, 'test').catch((x) => x);
    expect(e.kind).toBe('transient');
    expect((await r.creds.get(s.id))!.refreshToken).toBe(cred.refreshToken);
    await c.close();
  });

  it('saves a rotated refresh token before using the new access token', async () => {
    const dir = await tempDir();
    const order: string[] = [];
    const spy: typeof fetch = (input, init) => {
      if (String(input).includes('/mcp/') && String(init?.body ?? '').includes('tools/call')) order.push('mcp tools/call');
      return fetch(input, init);
    };
    const { s, r, c } = await signedIn({ dir, fetchImpl: spy });
    const put = r.store.put.bind(r.store);
    r.store.put = async (...a) => { await put(...a); order.push('saved'); };
    const old = (await r.creds.get(s.id))!.refreshToken;
    await xmock.revoke();
    order.length = 0;
    expect(text(await c.call('echo', { message: 'x' }).outcome)).toBe('x');
    expect(order.slice(0, 3)).toEqual(['mcp tools/call', 'saved', 'mcp tools/call']); // rejected, saved, resent
    const rotated = (await r.creds.get(s.id))!.refreshToken;
    expect(rotated).not.toBe(old);

    // A fresh process (same store) can carry on with the rotated token; the old one is dead.
    const r2 = await rig({ dir });
    expect((await r2.creds.refresh(s.id, 'after restart')).refreshToken).not.toBe(rotated);
    await c.close();
  });

  it('keeps the old set and says "may need to sign in again" when the refresh response is lost', async () => {
    const { s, r, c } = await signedIn();
    const held = await r.creds.get(s.id);
    await xmock.config({ refresh_mode: 'drop' });
    const e = await r.creds.refresh(s.id, 'test').catch((x) => x);
    expect(e.kind).toBe('may_need_sign_in');
    expect(e.message).toMatch(/may need to sign in again/);
    expect(await r.creds.get(s.id)).toEqual(held);
    // The AS did rotate: the kept token is now dead, and the next refresh says so.
    await xmock.config({ refresh_mode: 'ok' });
    const e2 = await r.creds.refresh(s.id, 'test').catch((x) => x);
    expect(e2.kind).toBe('sign_in_required');
    await c.close();
  });

  it('steps up on insufficient_scope with the challenge scope plus the current scopes', async () => {
    const { r, c } = await signedIn();
    const out = await c.call('write_thing', {}).outcome;
    expect(text(out), JSON.stringify(out)).toBe('write_thing ok');
    const authz = await xmock.events('authorize');
    expect(authz.length).toBe(2);
    expect(authz[0].scope).toBe('x.read');
    expect(authz[1].scope.split(' ').sort()).toEqual(['x.read', 'x.write']);
    expect(r.log.events.some((e) => e.msg === 'sign-in required' && e.data?.reason === 'insufficient_scope')).toBe(true);
    await c.close();
  });
});
