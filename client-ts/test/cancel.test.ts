/** Stop: 2026-07-28 closes the stream, 2025 sends notifications/cancelled; queued calls are never sent. */
import { beforeEach, describe, expect, it } from 'vitest';
import { addServer, rig, xmock, xup } from './helpers.ts';

beforeEach(() => xmock.reset());

async function startSlow(era: 'v2025-11-25' | 'v2026-07-28') {
  const s = await addServer(xup('none', era));
  const c = (await rig()).connect(s.id);
  await c.connect();
  let first!: () => void;
  const progressed = new Promise<void>((r) => { first = r; });
  const h = c.call('slow', { steps: 100, interval_ms: 100 }, { onprogress: () => first() });
  await progressed;
  const rpc = (await xmock.events('rpc')).find((e) => e.tool === 'slow');
  return { c, h, rpc };
}

async function waitFor<T>(fn: () => Promise<T | undefined>, ms = 3000): Promise<T | undefined> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
  return undefined;
}

describe('Stop', () => {
  it('closes the stream on 2026-07-28, and the upstream sees it through the gateway', async () => {
    const { c, h, rpc } = await startSlow('v2026-07-28');
    h.stop();
    const out = await h.outcome;
    expect(out.kind).toBe('uncertain');
    expect(JSON.stringify(out)).toMatch(/stopped/);
    const closed = await waitFor(async () => (await xmock.events('stream_closed')).find((e) => e.id === rpc.id));
    expect(closed).toBeTruthy();
    expect((await xmock.events('cancelled')).length).toBe(0); // no notification on the stateless era
    await c.close();
  });

  it('sends notifications/cancelled on 2025 revisions, and the upstream sees it through the gateway', async () => {
    const { c, h, rpc } = await startSlow('v2025-11-25');
    h.stop();
    expect((await h.outcome).kind).toBe('uncertain');
    const cancelled = await waitFor(async () => (await xmock.events('cancelled')).find((e) => e.requestId === rpc.id));
    expect(cancelled).toBeTruthy();
    await c.close();
  });

  it('never sends a call that was still queued', async () => {
    const s = await addServer(xup('none', 'v2026-07-28'));
    const c = (await rig()).connect(s.id, { maxConcurrentCalls: 1 });
    await c.connect();
    const running = c.call('slow', { steps: 100, interval_ms: 50 });
    const queued = c.call('echo', { message: 'must-never-arrive' });
    expect(queued.state).toBe('queued');
    queued.stop();
    running.stop();
    const out = await queued.outcome;
    expect(out).toEqual({ kind: 'refused', reason: 'stopped before it was sent' });
    await running.outcome;
    // The slot is free again and later calls go through.
    expect((await c.call('echo', { message: 'later' }).outcome).kind).toBe('completed');
    const echoes = (await xmock.events('rpc')).filter((e) => e.tool === 'echo').map((e) => e.args.message);
    expect(echoes).toEqual(['later']);
    await c.close();
  });
});
