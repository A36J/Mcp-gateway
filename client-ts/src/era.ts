/**
 * Protocol era per endpoint URL, for `connect({ prior })`.
 *
 * A modern verdict keeps the `server/discover` result (zero round trips next
 * time). A legacy verdict is dated and expires: an upgraded server still
 * answers `initialize`, so a stale legacy verdict would never correct itself.
 * The connection drops an entry on -32022 and after a 404 on a legacy
 * session, never on -32020 / -32021 (those come from modern servers).
 */
import type { DiscoverResult } from '@modelcontextprotocol/client';

export type EraVerdict = { kind: 'modern'; discover: DiscoverResult } | { kind: 'legacy'; at: number };

export class EraCache {
  private readonly m = new Map<string, EraVerdict>();
  constructor(readonly legacyMaxAgeMs = 24 * 3600_000) {}

  get(url: string): EraVerdict | undefined {
    const v = this.m.get(url);
    if (v?.kind === 'legacy' && Date.now() - v.at > this.legacyMaxAgeMs) {
      this.m.delete(url);
      return undefined;
    }
    return v;
  }

  set(url: string, v: EraVerdict): void {
    this.m.set(url, v);
  }

  delete(url: string): void {
    this.m.delete(url);
  }
}
