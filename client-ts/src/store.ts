/**
 * Credential store: one encrypted file per gateway user.
 *
 * Entries are keyed by (gateway URL, server id) inside the user's file, so a
 * credential belongs to exactly one (gateway user, gateway URL, server id).
 * Users never share a file or a key, and the user id is bound into the AEAD
 * associated data, so a file copied into another user's slot does not open.
 * Files are created 0600 (O_EXCL, in a 0700 directory) before anything is
 * written, then renamed into place.
 *
 * The data key comes from a KeyProvider. A desktop host should keep it in the
 * OS keychain; `fileKeyProvider` (a 0600 key file next to the store) is for
 * tests and headless use and protects only against reading the store file
 * alone (see README, residual risks).
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { promises as fs, constants as FS } from 'node:fs';
import path from 'node:path';

export interface StoredCredential {
  serverId: string;
  method: string;
  /** connection-info's credential_binding when this credential was obtained. */
  binding: string;
  value?: string; // api_key: the full header value
  accessToken?: string;
  refreshToken?: string;
  expiresAt?: number; // epoch ms
  scope?: string;
  clientId?: string;
  tokenEndpoint?: string; // direct; absent when the gateway relays
  relayRefreshUrl?: string;
  resource?: string;
  issuer?: string;
}

export type KeyProvider = (user: string) => Promise<Buffer>;

const VERSION = 1;

export function userSlot(user: string): string {
  return createHash('sha256').update(`mcpgw-client-ts\n${user}`).digest('hex').slice(0, 32);
}

async function writePrivate(file: string, data: Buffer | string): Promise<void> {
  const tmp = `${file}.${randomBytes(4).toString('hex')}.tmp`;
  const fh = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | (FS.O_NOFOLLOW ?? 0), 0o600);
  try {
    await fh.writeFile(data);
    await fh.sync();
  } finally {
    await fh.close();
  }
  await fs.rename(tmp, file);
}

async function privateDir(dir: string): Promise<void> {
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.chmod(dir, 0o700);
}

/** A random 256-bit key per user in a 0600 file. Use the OS keychain in a real desktop host. */
export function fileKeyProvider(dir: string): KeyProvider {
  return async (user) => {
    await privateDir(dir);
    const file = path.join(dir, `${userSlot(user)}.key`);
    try {
      const key = await fs.readFile(file);
      if (key.length === 32) return key;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
    const key = randomBytes(32);
    await writePrivate(file, key);
    return key;
  };
}

export class CredentialStore {
  private chains = new Map<string, Promise<unknown>>();

  constructor(readonly dir: string, private readonly keys: KeyProvider) {}

  fileFor(user: string): string {
    return path.join(this.dir, `${userSlot(user)}.cred`);
  }

  static entryKey(gatewayUrl: string, serverId: string): string {
    return `${gatewayUrl.replace(/\/+$/, '')}#${serverId}`;
  }

  /** Serialise read-modify-write per user so concurrent saves never lose an update. */
  private locked<T>(user: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.chains.get(user) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    this.chains.set(user, next.catch(() => undefined));
    return next;
  }

  private aad(user: string): Buffer {
    return Buffer.from(`mcpgw-client-ts/v${VERSION}\n${user}`);
  }

  private async readAll(user: string): Promise<Record<string, StoredCredential>> {
    let blob: Buffer;
    try {
      blob = await fs.readFile(this.fileFor(user));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return {};
      throw e;
    }
    if (blob[0] !== VERSION || blob.length < 1 + 12 + 16) throw new Error('credential store is corrupt');
    const key = await this.keys(user);
    const d = createDecipheriv('aes-256-gcm', key, blob.subarray(1, 13));
    d.setAAD(this.aad(user));
    d.setAuthTag(blob.subarray(13, 29));
    const plain = Buffer.concat([d.update(blob.subarray(29)), d.final()]);
    return JSON.parse(plain.toString('utf8'));
  }

  private async writeAll(user: string, data: Record<string, StoredCredential>): Promise<void> {
    await privateDir(this.dir);
    const key = await this.keys(user);
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(this.aad(user));
    const body = Buffer.concat([c.update(JSON.stringify(data), 'utf8'), c.final()]);
    await writePrivate(this.fileFor(user), Buffer.concat([Buffer.from([VERSION]), iv, c.getAuthTag(), body]));
  }

  get(user: string, gatewayUrl: string, serverId: string): Promise<StoredCredential | undefined> {
    return this.locked(user, async () => (await this.readAll(user))[CredentialStore.entryKey(gatewayUrl, serverId)]);
  }

  put(user: string, gatewayUrl: string, cred: StoredCredential): Promise<void> {
    return this.locked(user, async () => {
      const all = await this.readAll(user);
      all[CredentialStore.entryKey(gatewayUrl, cred.serverId)] = cred;
      await this.writeAll(user, all);
    });
  }

  delete(user: string, gatewayUrl: string, serverId: string): Promise<void> {
    return this.locked(user, async () => {
      const all = await this.readAll(user);
      delete all[CredentialStore.entryKey(gatewayUrl, serverId)];
      await this.writeAll(user, all);
    });
  }

  /** Sign-out: remove this user's file (all gateways, all servers). Other users are untouched. */
  wipeUser(user: string): Promise<void> {
    return this.locked(user, async () => {
      await fs.rm(this.fileFor(user), { force: true });
    });
  }
}
