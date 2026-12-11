/**
 * The user's upstream credentials for one gateway: sign-in, proactive and
 * reactive refresh (coalesced), rotation, step-up, sign-out.
 *
 * Refresh rules:
 *  - only invalid_grant, invalid_client and unauthorized_client delete the
 *    credential; every other failure is transient and keeps it
 *  - a rotated refresh token is saved before the new access token is used
 *  - if the refresh response is lost, the old set is kept and the caller is
 *    told it "may need to sign in again" (the AS may have rotated already)
 */
import type { ConnectionInfo, GatewayApi } from './gateway.ts';
import type { Logger } from './log.ts';
import { FATAL_REFRESH_ERRORS, OAuthError, SignInError, TransientTokenError, apiKeyValue, refreshGrant, signIn } from './oauth.ts';
import type { BrowserOpener } from './oauth.ts';
import { CredentialStore, type StoredCredential } from './store.ts';

export type CredentialErrorKind = 'sign_in_required' | 'may_need_sign_in' | 'transient';

export class CredentialError extends Error {
  constructor(readonly kind: CredentialErrorKind, message: string) {
    super(message);
  }
}

export interface CredentialManagerOptions {
  store: CredentialStore;
  gateway: GatewayApi;
  log: Logger;
  /** Opens the authorize URL (a browser, or a test harness). Without it, OAuth sign-in is impossible. */
  openBrowser?: BrowserOpener;
  /** Asks the user for API key fields. */
  askApiKey?: (info: ConnectionInfo) => Promise<Record<string, string> | null>;
  /** Refresh this long before expiry. */
  refreshSkewMs?: number;
  fetchImpl?: typeof fetch;
  signInTimeoutMs?: number;
}

export function headerValue(cred: StoredCredential): string {
  if (cred.value) return cred.value;
  if (cred.accessToken) return `Bearer ${cred.accessToken}`;
  throw new CredentialError('sign_in_required', 'no credential value');
}

export class CredentialManager {
  private readonly refreshing = new Map<string, Promise<StoredCredential>>();
  private readonly signingIn = new Map<string, Promise<StoredCredential>>();
  readonly skew: number;

  constructor(private readonly o: CredentialManagerOptions) {
    this.skew = o.refreshSkewMs ?? 60_000;
  }

  private get gw(): GatewayApi { return this.o.gateway; }
  private user(): Promise<string> { return this.gw.user(); }

  async get(serverId: string): Promise<StoredCredential | undefined> {
    return this.o.store.get(await this.user(), this.gw.url, serverId);
  }

  async discard(serverId: string, why: string): Promise<void> {
    this.o.log.log('info', 'credential discarded', { server: serverId, why });
    await this.o.store.delete(await this.user(), this.gw.url, serverId);
  }

  /** Sign-out: wipe every credential this user holds. Other users' stores are untouched. */
  async signOut(): Promise<void> {
    await this.o.store.wipeUser(await this.user());
  }

  /** A credential ready to send with a request for `info`'s server, or null for auth method none. */
  async forRequest(info: ConnectionInfo): Promise<StoredCredential | null> {
    if (info.auth.method === 'none') return null;
    const sid = info.server.id;
    let cred = await this.get(sid);
    const issuer = info.auth.oauth?.issuer;
    if (cred && cred.issuer && issuer && cred.issuer !== issuer) {
      // Never use credentials with another authorization server (SEP-2352).
      await this.discard(sid, 'the authorization server changed');
      cred = undefined;
    }
    if (!cred) return this.signIn(info, { reason: 'missing' });
    if (cred.accessToken && cred.expiresAt !== undefined && cred.expiresAt - this.skew <= Date.now() && cred.refreshToken) {
      try {
        return await this.refresh(sid, 'expiring');
      } catch (e) {
        if (e instanceof CredentialError && e.kind === 'sign_in_required') return this.signIn(info, { reason: 'expired' });
        if (cred.expiresAt > Date.now()) return cred; // transient: the old token still works for now
        throw e;
      }
    }
    return cred;
  }

  /** One refresh per server at a time: concurrent callers share it. */
  refresh(serverId: string, why: string): Promise<StoredCredential> {
    const running = this.refreshing.get(serverId);
    if (running) return running;
    const p = this.doRefresh(serverId, why).finally(() => this.refreshing.delete(serverId));
    this.refreshing.set(serverId, p);
    return p;
  }

  private async doRefresh(serverId: string, why: string): Promise<StoredCredential> {
    const user = await this.user();
    const cred = await this.o.store.get(user, this.gw.url, serverId);
    if (!cred?.refreshToken) throw new CredentialError('sign_in_required', 'no refresh token; sign in again');
    this.o.log.log('info', 'refreshing credential', { server: serverId, why });
    let tok;
    try {
      tok = await refreshGrant(this.o.fetchImpl ?? fetch, this.gw, cred);
    } catch (e) {
      if (e instanceof OAuthError && FATAL_REFRESH_ERRORS.has(e.code)) {
        await this.discard(serverId, `refresh failed: ${e.code}`);
        throw new CredentialError('sign_in_required', `${e.message}; sign in again`);
      }
      if (e instanceof TransientTokenError && e.responseLost) {
        // The AS may have rotated the refresh token and we never saw the new
        // one. Keep the old set: it is all we have.
        this.o.log.log('warn', 'refresh response lost; keeping the current credentials', { server: serverId });
        throw new CredentialError('may_need_sign_in',
          'The refresh response was lost. The current credentials were kept, but you may need to sign in again.');
      }
      throw new CredentialError('transient', `refresh failed, credentials kept: ${(e as Error).message}`);
    }
    const next: StoredCredential = {
      ...cred,
      accessToken: tok.access_token,
      refreshToken: tok.refresh_token ?? cred.refreshToken,
      expiresAt: tok.expires_in ? Date.now() + tok.expires_in * 1000 : undefined,
      scope: tok.scope ?? cred.scope,
    };
    // Save before use: a rotated refresh token must survive a crash right after this.
    await this.o.store.put(user, this.gw.url, next);
    this.o.log.log('info', 'credentials saved', { server: serverId, rotated: next.refreshToken !== cred.refreshToken });
    return next;
  }

  /** Interactive sign-in (coalesced per server). `scope` widens it for step-up. */
  signIn(info: ConnectionInfo, opts: { reason: string; scope?: string }): Promise<StoredCredential> {
    const sid = info.server.id;
    const running = this.signingIn.get(sid);
    if (running) return running;
    const p = this.doSignIn(info, opts).finally(() => this.signingIn.delete(sid));
    this.signingIn.set(sid, p);
    return p;
  }

  private async doSignIn(info: ConnectionInfo, opts: { reason: string; scope?: string }): Promise<StoredCredential> {
    this.o.log.log('info', 'sign-in required', { server: info.server.id, reason: opts.reason, scope: opts.scope });
    let cred: StoredCredential;
    if (info.auth.method === 'api_key') {
      const fields = await this.o.askApiKey?.(info);
      if (!fields) throw new CredentialError('sign_in_required', 'an API key is required for this server');
      cred = { serverId: info.server.id, method: 'api_key', binding: info.credential_binding, value: apiKeyValue(info, fields) };
    } else {
      if (!this.o.openBrowser) throw new CredentialError('sign_in_required', 'sign-in is required for this server');
      try {
        cred = await signIn({ info, gateway: this.gw, openBrowser: this.o.openBrowser, log: this.o.log,
          fetchImpl: this.o.fetchImpl, scope: opts.scope, timeoutMs: this.o.signInTimeoutMs });
      } catch (e) {
        if (e instanceof SignInError || e instanceof OAuthError || e instanceof TransientTokenError) {
          throw new CredentialError('sign_in_required', `sign-in failed: ${e.message}`);
        }
        throw e;
      }
    }
    await this.o.store.put(await this.user(), this.gw.url, cred);
    return cred;
  }

  /** Step-up scope: the challenge's scopes plus everything held or configured now. */
  static stepUpScope(info: ConnectionInfo, cred: StoredCredential | null | undefined, challenge: string | undefined): string {
    const all = new Set<string>();
    for (const s of [cred?.scope, info.auth.oauth?.scope, ...(info.auth.oauth?.scopes ?? []), challenge]) {
      for (const part of (s ?? '').split(/\s+/)) if (part) all.add(part);
    }
    return [...all].join(' ');
  }
}
