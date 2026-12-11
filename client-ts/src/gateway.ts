/** The gateway's client API: connection-info and the registry listing. */
import { checkEndpoint } from './urls.ts';
import { untrusted } from './untrusted.ts';

export interface OAuthInfo {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  scopes?: string[];
  scope?: string;
  resource: string;
  client_id?: string;
  redirect_uri?: string;
  redirect_uris?: string[];
  token_relay?: { exchange_url: string; refresh_url: string };
  /** Not sent by the gateway today; read from AS metadata when absent (see README). */
  authorization_response_iss_parameter_supported?: boolean;
}

export interface ConnectionInfo {
  server: { id: string; slug: string; title: string };
  mcp_url: string;
  credential_binding: string;
  upstream_header: string | null;
  /** Planned gateway field: the admin trusts this server's tool hint annotations. */
  trusted_annotations?: boolean;
  auth: {
    method: 'none' | 'api_key' | 'oauth_dcr' | 'oauth_cimd' | 'oauth_org_app';
    header?: string;
    scheme?: string | null;
    fields?: { key: string; label?: string; secret?: boolean }[];
    oauth?: OAuthInfo;
  };
}

export class GatewayError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export type TokenSource = () => string | Promise<string>;

export class GatewayApi {
  readonly url: string;

  constructor(url: string, private readonly getToken: TokenSource, readonly fetchImpl: typeof fetch = fetch) {
    this.url = checkEndpoint(url, 'gateway URL').toString().replace(/\/+$/, '');
  }

  async token(): Promise<string> {
    return this.getToken();
  }

  /** The JWT's subject, unverified: used only to keep users' credentials apart. */
  async user(): Promise<string> {
    const jwt = await this.token();
    try {
      const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
      if (typeof payload.sub === 'string' && payload.sub) return payload.sub;
    } catch {
      /* fall through */
    }
    throw new GatewayError(0, 'the gateway token has no subject');
  }

  async get<T>(p: string): Promise<T> {
    const r = await this.fetchImpl(this.url + p, {
      headers: { authorization: `Bearer ${await this.token()}`, accept: 'application/json' },
      redirect: 'manual',
    });
    const text = await r.text();
    if (r.status !== 200) throw new GatewayError(r.status, `GET ${p}: ${r.status} ${untrusted('the gateway', text, 500)}`);
    return JSON.parse(text) as T;
  }

  async connectionInfo(serverId: string): Promise<ConnectionInfo> {
    const info = await this.get<ConnectionInfo>(`/api/client/servers/${encodeURIComponent(serverId)}/connection-info`);
    // The gateway JWT goes to mcp_url: it must be this gateway.
    if (checkEndpoint(info.mcp_url, 'mcp_url').origin !== new URL(this.url).origin) {
      throw new GatewayError(0, 'connection-info names an MCP URL on another origin; refused');
    }
    if (typeof info.credential_binding !== 'string' || !info.credential_binding) {
      throw new GatewayError(0, 'connection-info has no credential_binding; refusing to use credentials with it');
    }
    return info;
  }

  /** The registry listing, with the gateway's per-server metadata. */
  async servers(): Promise<{ id: string; name: string; trustedAnnotations: boolean }[]> {
    const out: { id: string; name: string; trustedAnnotations: boolean }[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 50; i++) {
      const q = cursor ? `?cursor=${encodeURIComponent(cursor)}` : '';
      const page = await this.get<{ servers: { server: any }[]; metadata?: { nextCursor?: string | null } }>(`/v0.1/servers${q}`);
      for (const { server } of page.servers) {
        const meta = server?._meta?.['ai.greenlight/gateway'] ?? {};
        out.push({ id: meta.server_id, name: server.name, trustedAnnotations: meta.trusted_annotations === true });
      }
      cursor = page.metadata?.nextCursor ?? undefined;
      if (!cursor) break;
    }
    return out;
  }
}
