import { describe, expect, it } from 'vitest';
import { addServer, repoUp, rig, text, xup, xmock } from './helpers.ts';

describe('smoke', () => {
  it('calls echo on each era through the gateway', async () => {
    await xmock.reset();
    const r = await rig();
    for (const url of [repoUp('none', 'v2025-11-25'), repoUp('none', 'v2026-07-28'), xup('none', 'v2025-11-25'), xup('none', 'v2026-07-28')]) {
      const s = await addServer(url);
      const c = r.connect(s.id);
      const tools = await c.listTools();
      expect(tools.tools.map((t) => t.name)).toContain('echo');
      const out = await c.call('echo', { message: 'hi' }).outcome;
      expect(out.kind, JSON.stringify(out)).toBe('completed');
      expect(text(out)).toBe('hi');
      await c.close();
    }
  });
});
