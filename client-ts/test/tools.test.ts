/** Tool intake through the gateway. */
import { beforeEach, describe, expect, it } from 'vitest';
import { WORST_CASE, intakeTools, MemoryLogger } from '../src/index.ts';
import { H, addServer, patchServer, rig, text, xmock, xup } from './helpers.ts';

beforeEach(() => xmock.reset());

const listings = async () => (await xmock.events('rpc')).filter((e) => e.method === 'tools/list');

describe('listing', () => {
  for (const era of ['v2025-11-25', 'v2026-07-28'] as const) {
    it(`uses the SDK's listTools across pages (${era})`, async () => {
      await xmock.config({ page_size: 2 });
      const s = await addServer(xup('none', era));
      const c = (await rig()).connect(s.id);
      const { tools } = await c.listTools();
      expect(tools.map((t) => t.name)).toEqual(expect.arrayContaining(['echo', 'slow', 'drift', 'break']));
      expect((await listings()).length).toBeGreaterThanOrEqual(5);
      await c.close();
    });
  }

  it('excludes tools with an invalid x-mcp-header (2026-07-28)', async () => {
    await xmock.config({ tools_variant: 'intake' });
    const s = await addServer(xup('none', 'v2026-07-28'));
    const c = (await rig()).connect(s.id);
    const { tools } = await c.listTools();
    expect(tools.map((t) => t.name)).not.toContain('hdr_bad');
    expect(tools.map((t) => t.name)).toContain('echo');
    await c.close();
  });

  it('honours ttlMs and cacheScope', async () => {
    await xmock.config({ ttl_ms: 60_000, cache_scope: 'private', page_size: 50 });
    const s = await addServer(xup('none', 'v2026-07-28'));
    const c = (await rig()).connect(s.id);
    await c.listTools();
    await c.listTools();
    expect((await listings()).length).toBe(1); // fresh: served from the cache
    await c.listTools({ refresh: true });
    expect((await listings()).length).toBe(2);
    await xmock.config({ ttl_ms: 0 });
    await c.listTools({ refresh: true });
    await c.listTools();
    expect((await listings()).length).toBe(4); // ttlMs 0: immediately stale
    await c.close();
  });

  it('drops malformed definitions the SDK refuses, keeping the rest', async () => {
    await xmock.config({ tools_variant: 'broken', page_size: 50 });
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    const c = r.connect(s.id);
    const { tools, dropped } = await c.listTools();
    expect(tools.map((t) => t.name)).toContain('echo');
    expect(dropped.map((d) => d.name)).toEqual(['no_schema']); // the gateway's allow-list already removed the numeric name
    expect(r.log.find(/reading it loosely/).length).toBe(1);
    await c.close();
  });
});

describe('intake', () => {
  it('collapses identical duplicates, drops conflicts, caps and cleans text, drops invalid definitions', async () => {
    await xmock.config({ tools_variant: 'intake', page_size: 50 });
    const s = await addServer(xup('none', 'v2025-11-25'));
    const c = (await rig()).connect(s.id);
    const { tools, dropped } = await c.listTools();
    const names = tools.map((t) => t.name);
    expect(names.filter((n) => n === 'dup')).toHaveLength(1);
    expect(names).not.toContain('conflict');
    expect(dropped).toContainEqual({ name: 'conflict', reason: 'conflicting definitions with the same name' });
    expect(names).not.toContain('bad name!');
    expect(names).not.toContain('n'.repeat(200));
    expect(names).not.toContain('huge_schema');
    const huge = tools.find((t) => t.name === 'huge_desc')!;
    expect(huge.description.length).toBeLessThan(2100);
    const bidi = tools.find((t) => t.name === 'bidi_desc')!;
    expect(bidi.description).toBe('safe gnp.exe text red end');
    await c.close();
  });

  it('builds stable qualified names that never collide with built-ins', async () => {
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    const a = await r.connect(s.id).listTools();
    const b = await r.connect(s.id).listTools();
    const echo = a.tools.find((t) => t.name === 'echo')!;
    expect(echo.qualifiedName).toMatch(new RegExp(`^${s.slug.replace(/-/g, '-')}__echo_[0-9a-f]{8}$`));
    expect(b.tools.find((t) => t.name === 'echo')!.qualifiedName).toBe(echo.qualifiedName);
    expect(a.tools.every((t) => t.qualifiedName.length <= 64)).toBe(true);

    const reserved = r.connect(s.id, { reservedNames: [echo.qualifiedName, 'read_file'] });
    const c = await reserved.listTools();
    const other = c.tools.find((t) => t.name === 'echo')!.qualifiedName;
    expect(other).not.toBe(echo.qualifiedName);
    expect(other).toMatch(/__echo_[0-9a-f]{12}$/);
    // Calling by qualified name works.
    expect(text(await reserved.call(other, { message: 'q' }).outcome)).toBe('q');

    // Another server's tool of the same name gets another qualified name.
    const s2 = await addServer(xup('none', 'v2025-11-25'));
    const d = await r.connect(s2.id).listTools();
    expect(d.tools.find((t) => t.name === 'echo')!.qualifiedName).not.toBe(echo.qualifiedName);
  });

  it('treats hint annotations as untrusted unless the gateway says otherwise', async (ctx) => {
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    const { tools } = await r.connect(s.id).listTools();
    const t = tools.find((x) => x.name === 'annotated')!;
    expect(t.annotationsTrusted).toBe(false);
    expect(t.hints).toEqual(WORST_CASE);

    // Unit check of the trusted path (same function the connection uses).
    const trusted = intakeTools([t.definition], { gatewayUrl: H().gateway, serverId: s.id, serverSlug: s.slug, trustedAnnotations: true, log: new MemoryLogger() });
    expect(trusted.tools[0].hints).toEqual({ readOnly: true, destructive: false, idempotent: true, openWorld: false });

    // Through the gateway: needs the planned connection-info field `trusted_annotations`.
    const info = await r.gateway.connectionInfo(s.id);
    if (!('trusted_annotations' in info)) {
      ctx.skip('gateway does not send trusted_annotations in connection-info yet (planned change)');
      return;
    }
    const p = await patchServer(s.id, { trusted_annotations: true });
    if (p.status !== 200) {
      ctx.skip(`gateway does not accept trusted_annotations on PATCH yet (HTTP ${p.status})`);
      return;
    }
    const again = await r.connect(s.id).listTools();
    const tt = again.tools.find((x) => x.name === 'annotated')!;
    expect(tt.annotationsTrusted).toBe(true);
    expect(tt.hints.readOnly).toBe(true);
    const listed = (await r.gateway.servers()).find((x) => x.id === s.id);
    expect(listed?.trustedAnnotations).toBe(true);
  });

  it('logs output-schema drift and never fails a call that ran', async () => {
    const s = await addServer(xup('none', 'v2026-07-28'));
    const r = await rig();
    const c = r.connect(s.id);
    await c.listTools();
    const out = await c.call('drift').outcome;
    expect(out.kind, JSON.stringify(out)).toBe('completed');
    expect(out.kind === 'completed' && out.warnings[0]).toMatch(/output schema/);
    expect(r.log.find(/output schema drift/).length).toBe(1);
    await c.close();
  });
});
