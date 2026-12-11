/** Protocol era, honest capabilities, input_required, long calls and tasks. */
import { beforeEach, describe, expect, it } from 'vitest';
import { EraCache } from '../src/index.ts';
import { addServer, repoUp, rig, text, upstreamLog, xmock, xup } from './helpers.ts';

beforeEach(() => xmock.reset());

const discoverPosts = async () => (await upstreamLog.read()).filter((r) => r.headers['mcp-method'] === 'server/discover').length;

describe('protocol era cache', () => {
  for (const [flavor, era] of [['v2026-07-28', 'modern'], ['v2025-11-25', 'legacy']] as const) {
    it(`caches the ${era} era per endpoint URL and skips the probe next time`, async () => {
      const s = await addServer(repoUp('none', flavor));
      const eraCache = new EraCache();
      const r = await rig({ eraCache });
      await upstreamLog.clear();
      const c1 = r.connect(s.id);
      await c1.connect();
      expect(c1.protocolEra).toBe(era);
      expect(await discoverPosts()).toBe(1);
      const info = await r.gateway.connectionInfo(s.id);
      expect(eraCache.get(info.mcp_url)?.kind).toBe(era);
      await c1.close();

      await upstreamLog.clear();
      const c2 = r.connect(s.id);
      expect(text(await c2.call('echo', { message: 'cached' }).outcome)).toBe('cached');
      expect(c2.protocolEra).toBe(era);
      expect(await discoverPosts()).toBe(0);
      await c2.close();
    });
  }

  it('re-probes on -32022 and logs the downgrade loudly', async () => {
    const s = await addServer(xup('none', 'dual'));
    const r = await rig();
    const c = r.connect(s.id);
    await c.connect();
    expect(c.protocolEra).toBe('modern');
    await xmock.config({ dual_era: 'legacy' });
    const out = await c.call('echo', { message: 'after downgrade' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('after downgrade');
    expect(c.protocolEra).toBe('legacy');
    const loud = r.log.find(/PROTOCOL DOWNGRADE/);
    expect(loud.length).toBe(1);
    expect(loud[0].level).toBe('error');
    expect((await xmock.events('modern_refused')).length).toBeGreaterThan(0);
    await c.close();
  });

  for (const code of [-32020, -32021]) {
    it(`never treats ${code} as "legacy"`, async () => {
      const s = await addServer(xup('none', 'v2026-07-28'));
      const eraCache = new EraCache();
      const r = await rig({ eraCache });
      const c = r.connect(s.id);
      await c.connect();
      await xmock.config({ modern_error: code, modern_error_sticky: true });
      const out = await c.call('echo', { message: 'x' }).outcome;
      expect(out.kind, JSON.stringify(out)).toBe('error');
      expect((out as { code: number }).code).toBe(code);
      await xmock.config({ modern_error: null });
      expect(c.protocolEra).toBe('modern');
      expect(eraCache.get((await r.gateway.connectionInfo(s.id)).mcp_url)?.kind).toBe('modern');
      expect(r.log.find(/probing the protocol era again|DOWNGRADE/).length).toBe(0);
      expect(text(await c.call('echo', { message: 'still modern' }).outcome)).toBe('still modern');
      await c.close();
    });
  }

  it('re-probes after a 404 on a legacy session', async () => {
    await xmock.config({ dual_era: 'legacy' });
    const s = await addServer(xup('none', 'dual'));
    const r = await rig();
    const c = r.connect(s.id);
    await c.connect();
    expect(c.protocolEra).toBe('legacy');
    // The server upgrades and forgets its sessions.
    await xmock.config({ dual_era: 'modern' });
    await xmock.dropSessions();
    const out = await c.call('echo', { message: 'new era' }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('new era');
    expect(c.protocolEra).toBe('modern');
    expect((await xmock.events('session_not_found')).length).toBe(1);
    expect(r.log.find(/probing the protocol era again/)[0].data?.reason).toMatch(/404/);
    await c.close();
  });
});

describe('honest capabilities', () => {
  it('declares nothing it does not implement (2025 initialize)', async () => {
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    await r.connect(s.id).connect();
    await r.connect(s.id, { onElicit: async () => null }).connect();
    const inits = await xmock.events('initialize');
    expect(inits.map((e) => e.capabilities)).toEqual([{}, { elicitation: { form: {} } }]);
  });

  it('declares nothing it does not implement (2026-07-28 _meta)', async () => {
    const s = await addServer(xup('none', 'v2026-07-28'));
    const r = await rig();
    for (const extra of [{}, { onElicit: async () => null }]) {
      const c = r.connect(s.id, extra);
      await c.call('echo', {}).outcome;
      await c.close();
    }
    const calls = (await xmock.events('rpc')).filter((e) => e.method === 'tools/call');
    const caps = calls.map((e) => e.meta['io.modelcontextprotocol/clientCapabilities']);
    expect(caps).toEqual([{}, { elicitation: { form: {} } }]);
  });
});

describe('input_required and elicitation', () => {
  it('answers through the harness on 2026-07-28 (MRTR)', async () => {
    const s = await addServer(repoUp('none', 'v2026-07-28'));
    const asked: string[] = [];
    const c = (await rig()).connect(s.id, { onElicit: async (q) => { asked.push(q.message); return { action: 'accept', content: { name: 'Ada' } }; } });
    expect(text(await c.call('elicit').outcome)).toBe('hello Ada');
    expect(asked).toEqual(['What is your name?']);
    await c.close();
  });

  it('ends as not completed without an answer, with no automatic loop', async () => {
    const s = await addServer(xup('none', 'v2026-07-28'));
    const r = await rig();
    const noHandler = r.connect(s.id);
    const out = await noHandler.call('ask').outcome;
    expect(out.kind).toBe('not_completed');
    const unanswered = r.connect(s.id, { onElicit: async () => null });
    expect((await unanswered.call('ask').outcome).kind).toBe('not_completed');
    const calls = (await xmock.events('rpc')).filter((e) => e.tool === 'ask');
    expect(calls.length).toBe(2); // one request each; nothing was retried on its own
    await noHandler.close();
    await unanswered.close();
  });

  it('answers server-sent elicitation on 2025 sessions', async () => {
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    const c = r.connect(s.id, { onElicit: async () => ({ action: 'accept', content: { name: 'Grace' } }) });
    expect(text(await c.call('ask').outcome)).toBe('hello Grace');
    const plain = r.connect(s.id);
    const out = await plain.call('ask').outcome;
    expect(out.kind === 'completed' && out.isError).toBe(true); // the server saw no elicitation capability
    await c.close();
    await plain.close();
  });
});

describe('long calls', () => {
  for (const era of ['v2025-11-25', 'v2026-07-28'] as const) {
    it(`keeps a call alive while progress arrives, and times out a silent one (${era})`, async () => {
      const s = await addServer(xup('none', era));
      const c = (await rig()).connect(s.id, { idleTimeoutMs: 500 });
      const progress: number[] = [];
      const h = c.call('slow', { steps: 12, interval_ms: 150 }, { onprogress: (p) => progress.push(p.progress) });
      const t0 = Date.now();
      const out = await h.outcome;
      expect(text(out), JSON.stringify(out)).toBe('done');
      expect(Date.now() - t0).toBeGreaterThan(1500); // three times the idle deadline
      expect(progress.length).toBe(12);
      const silent = await c.call('quiet_slow', { ms: 1500 }).outcome;
      expect(silent.kind).toBe('uncertain');
      expect(JSON.stringify(silent)).toMatch(/timed out/);
      await c.close();
    });
  }

  it('uses tasks where the server offers them (2025-11-25 tasks)', async () => {
    const s = await addServer(xup('none', 'v2025-11-25'));
    const r = await rig();
    const c = r.connect(s.id, { idleTimeoutMs: 400 });
    await c.listTools();
    const out = await c.call('task_tool', { ms: 1200 }).outcome;
    expect(text(out), JSON.stringify(out)).toBe('task done');
    const created = await xmock.events('task_created');
    expect(created.length).toBe(1);
    const polls = (await xmock.events('task_rpc')).filter((e) => e.method === 'tasks/get');
    expect(polls.length).toBeGreaterThan(2);

    // Stop cancels the task.
    const h = c.call('task_tool', { ms: 5000 });
    await new Promise((res) => setTimeout(res, 300));
    h.stop();
    expect((await h.outcome).kind).toBe('uncertain');
    expect((await xmock.events('task_rpc')).some((e) => e.method === 'tasks/cancel')).toBe(true);
    await c.close();
  });
});
