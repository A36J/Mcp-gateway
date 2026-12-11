/**
 * One MCP server through the gateway, on the official SDK's Client and
 * Streamable HTTP transport.
 *
 *  - every request carries the gateway JWT (Authorization: Bearer) and, for
 *    servers with auth, X-Upstream-Authorization plus the credential binding
 *    from connection-info; a credential is never sent without its binding
 *  - 401 upstream_auth_required: stale -> discard and sign in again;
 *    rejected -> one refresh, then resend; insufficient_scope -> step-up
 *  - the era (2025 handshake vs 2026-07-28) is cached per endpoint URL and
 *    re-probed on -32022 and after a 404 on a legacy session
 *  - calls are queued (bounded concurrency); Stop on a queued call means it is
 *    never sent; Stop on a running call aborts it (the SDK closes the stream
 *    on 2026-07-28 and sends notifications/cancelled on 2025 revisions)
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import {
  Client, ProtocolError, SdkError, SdkHttpError, StreamableHTTPClientTransport,
  type CallToolResult, type Progress, type Tool,
} from '@modelcontextprotocol/client';
import { AjvJsonSchemaValidator } from '@modelcontextprotocol/client/validators/ajv';
import { z } from 'zod';
import { CredentialError, CredentialManager, headerValue } from './credentials.ts';
import { EraCache, type EraVerdict } from './era.ts';
import type { ConnectionInfo, GatewayApi } from './gateway.ts';
import type { Logger } from './log.ts';
import { neverSent } from './oauth.ts';
import { classifyHttp, uncertain, CHECK_REMOTE_STATE, type CallOutcome, type CallRecord } from './outcome.ts';
import type { StoredCredential } from './store.ts';
import { intakeTools, type IntakeResult, type IntakeTool } from './tools.ts';
import { cleanText, untrusted } from './untrusted.ts';

export interface ElicitRequest { serverId: string; message: string; schema: unknown }
export interface ElicitAnswer { action: 'accept' | 'decline' | 'cancel'; content?: Record<string, unknown> }
/** Return null to leave the request unanswered (the call ends as not completed). */
export type ElicitHandler = (req: ElicitRequest) => Promise<ElicitAnswer | null>;

export interface ServerConnectionOptions {
  gateway: GatewayApi;
  serverId: string;
  credentials: CredentialManager;
  log: Logger;
  eraCache?: EraCache;
  /** Declares the elicitation capability only when set. */
  onElicit?: ElicitHandler;
  /** A call fails as uncertain after this long without a result or a progress notification. */
  idleTimeoutMs?: number;
  /** Optional overall ceiling; none by default (long calls are fine while they report progress). */
  maxTotalMs?: number;
  maxConcurrentCalls?: number;
  /** Rounds of input_required answered per call; each needs an answer from onElicit. */
  maxInputRounds?: number;
  /** Built-in tool names of the host; qualified names never equal them. */
  reservedNames?: Iterable<string>;
  clientInfo?: { name: string; version: string };
  fetchImpl?: typeof fetch;
}

export interface CallOptions {
  onprogress?: (p: Progress) => void;
  /** Set by retry(): this call repeats one whose outcome was uncertain. */
  retryOf?: CallHandle;
}

export interface CallHandle {
  readonly id: string;
  readonly tool: string;
  readonly args: Record<string, unknown>;
  /** queued -> running -> done */
  state: 'queued' | 'running' | 'done';
  stop(): void;
  readonly outcome: Promise<CallOutcome & { note?: string; idempotencyKey?: string }>;
}

const CreateTaskResult = z.object({ task: z.object({ taskId: z.string(), status: z.string(), pollInterval: z.number().optional() }).loose() }).loose();
const TaskState = z.object({ taskId: z.string(), status: z.string(), pollInterval: z.number().optional(), statusMessage: z.string().optional() }).loose();
const LooseResult = z.object({}).loose();
const LooseToolList = z.object({ tools: z.array(z.unknown()), nextCursor: z.string().optional() }).loose();

const TERMINAL = new Set(['completed', 'failed', 'cancelled', 'input_required']);

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason);
    const t = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => { clearTimeout(t); reject(signal.reason); }, { once: true });
  });
}

class StopRequested extends Error {}

interface Waiter { resolve: () => void; granted: boolean }

export class ServerConnection {
  readonly serverId: string;
  info?: ConnectionInfo;
  private client?: Client;
  private cred: StoredCredential | null = null;
  private connecting?: Promise<void>;
  private readonly als = new AsyncLocalStorage<CallRecord>();
  private readonly eras: EraCache;
  private readonly validator = new AjvJsonSchemaValidator();
  private tools = new Map<string, IntakeTool>();
  private running = 0;
  private readonly queue: Waiter[] = [];
  private era?: 'modern' | 'legacy';
  private sessionLost = false;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly o: ServerConnectionOptions) {
    this.serverId = o.serverId;
    this.eras = o.eraCache ?? new EraCache();
    this.fetchImpl = o.fetchImpl ?? fetch;
  }

  get protocolEra(): 'modern' | 'legacy' | undefined { return this.era; }
  get sdkClient(): Client | undefined { return this.client; }

  // ------------------------------------------------------------------ connect

  async connect(): Promise<void> {
    if (this.client) return;
    this.connecting ??= this.doConnect().finally(() => { this.connecting = undefined; });
    return this.connecting;
  }

  private async doConnect(reprobeReason?: string): Promise<void> {
    this.info = await this.o.gateway.connectionInfo(this.serverId);
    this.cred = await this.o.credentials.forRequest(this.info);
    const url = this.info.mcp_url;
    const before = this.eras.get(url);
    const prior = reprobeReason ? undefined : before;
    let client = this.newClient();
    try {
      await client.connect(this.transport(url), prior ? { prior: prior.kind === 'modern' ? prior : { kind: 'legacy' } } : {});
    } catch (e) {
      if (!prior) throw e;
      // The cached verdict no longer holds: probe again.
      this.o.log.log('warn', 'cached protocol era failed at connect; probing again', { url, era: prior.kind });
      this.eras.delete(url);
      await client.close().catch(() => undefined);
      client = this.newClient();
      await client.connect(this.transport(url));
    }
    const era = client.getProtocolEra() === 'modern' ? 'modern' : 'legacy';
    const verdict: EraVerdict = era === 'modern' ? { kind: 'modern', discover: client.getDiscoverResult()! } : { kind: 'legacy', at: Date.now() };
    this.eras.set(url, verdict);
    const was = this.era ?? before?.kind;
    if (was === 'modern' && era === 'legacy') {
      this.o.log.log('error', 'PROTOCOL DOWNGRADE: this server was on 2026-07-28 and now speaks only a 2025 revision', {
        url, server: this.serverId, reason: reprobeReason ?? 'connect',
        version: client.getNegotiatedProtocolVersion(),
      });
    }
    this.era = era;
    this.client = client;
    this.sessionLost = false;
    this.o.log.log('info', 'connected', { server: this.serverId, era, version: client.getNegotiatedProtocolVersion() });
  }

  private newClient(): Client {
    const client = new Client(this.o.clientInfo ?? { name: 'mcpgw-client-ts', version: '0.1.0' }, {
      // Honest capabilities: only what this client implements.
      capabilities: this.o.onElicit ? { elicitation: { form: {} } } : {},
      versionNegotiation: { mode: 'auto' },
      inputRequired: { autoFulfill: false },
    });
    if (this.o.onElicit) {
      const ask = this.o.onElicit;
      client.setRequestHandler('elicitation/create', async (req) => {
        const p = req.params as { message?: string; requestedSchema?: unknown };
        const answer = await ask({ serverId: this.serverId, message: cleanText(p.message ?? '', 1000), schema: p.requestedSchema });
        return (answer ?? { action: 'cancel' }) as never;
      });
    }
    return client;
  }

  private transport(url: string): StreamableHTTPClientTransport {
    return new StreamableHTTPClientTransport(new URL(url), {
      fetch: (input, init) => this.gatewayFetch(input, init),
      redirectPolicy: 'same-origin',
      reconnectionOptions: { maxRetries: 0, initialReconnectionDelay: 1000, maxReconnectionDelay: 1000, reconnectionDelayGrowFactor: 1 },
    });
  }

  async close(): Promise<void> {
    const c = this.client;
    this.client = undefined;
    await c?.close().catch(() => undefined);
  }

  private async reprobe(reason: string): Promise<void> {
    this.o.log.log('warn', 'probing the protocol era again', { server: this.serverId, reason });
    if (this.info) this.eras.delete(this.info.mcp_url);
    await this.close();
    this.connecting ??= this.doConnect(reason).finally(() => { this.connecting = undefined; });
    await this.connecting;
  }

  // ------------------------------------------------------------------ HTTP

  private async headers(init?: RequestInit): Promise<Headers> {
    const h = new Headers(init?.headers);
    h.set('authorization', `Bearer ${await this.o.gateway.token()}`);
    h.delete('x-upstream-authorization');
    h.delete('x-upstream-credential-binding');
    if (this.info && this.info.auth.method !== 'none') {
      const cred = this.cred;
      // Never send a credential without the binding it was obtained for.
      if (!cred) throw new CredentialError('sign_in_required', 'no credential for this server');
      if (!cred.binding) throw new CredentialError('sign_in_required', 'credential has no binding; refusing to send it');
      h.set('x-upstream-authorization', headerValue(cred));
      h.set('x-upstream-credential-binding', cred.binding);
    }
    return h;
  }

  private async send(input: string | URL | Request, init: RequestInit | undefined, rec?: CallRecord): Promise<Response> {
    const headers = await this.headers(init);
    try {
      const res = await this.fetchImpl(input, { ...init, headers, redirect: 'manual' });
      if (rec) rec.sent = true;
      return res;
    } catch (e) {
      if (rec) {
        if (neverSent(e)) rec.neverSent = true;
        else rec.sent = true;
      }
      throw e;
    }
  }

  /** The SDK's fetch: credentials, auth recovery, and what the call record needs. */
  private async gatewayFetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    const rec = this.als.getStore();
    let res: Response;
    try {
      res = await this.send(input, init, rec);
      if (res.status === 401) {
        const err = await res.clone().json().then((b: any) => b?.error, () => undefined);
        if (err?.code === 'upstream_auth_required' && await this.recoverAuth(err)) {
          res = await this.send(input, init, rec);
        }
      }
    } catch (e) {
      if (e instanceof CredentialError && rec) rec.authFailure = e.message;
      throw e;
    }
    if (rec && res.status >= 400) {
      rec.status = res.status;
      rec.body = (await res.clone().text().catch(() => '')).slice(0, 4000);
    }
    if (res.status === 404 && new Headers(init?.headers).has('mcp-session-id')) this.sessionLost = true;
    if (rec && res.body) {
      // Notice a stream that breaks after the answer started.
      const { readable, writable } = new TransformStream();
      res.body.pipeTo(writable).catch(() => { rec.streamBroken = true; });
      return new Response(readable, { status: res.status, statusText: res.statusText, headers: res.headers });
    }
    return res;
  }

  private async recoverAuth(err: { auth?: { reason?: string; upstream_challenge?: { scope?: string } } }): Promise<boolean> {
    const reason = err.auth?.reason;
    const info = this.info!;
    this.o.log.log('info', 'upstream credential needs attention', { server: this.serverId, reason });
    if (reason === 'missing') {
      this.cred = await this.o.credentials.signIn(info, { reason });
      return true;
    }
    if (reason === 'stale') {
      // The server changed since sign-in: the old credential must not be used again.
      await this.o.credentials.discard(this.serverId, 'the gateway says the binding is stale');
      this.info = await this.o.gateway.connectionInfo(this.serverId);
      this.cred = await this.o.credentials.signIn(this.info, { reason });
      return true;
    }
    if (reason === 'rejected') {
      try {
        this.cred = await this.o.credentials.refresh(this.serverId, 'rejected');
      } catch (e) {
        if (!(e instanceof CredentialError) || e.kind !== 'sign_in_required') throw e;
        this.cred = await this.o.credentials.signIn(info, { reason: 'refresh failed' });
      }
      return true; // one resend; a second rejection goes back to the caller
    }
    if (reason === 'insufficient_scope') {
      const scope = CredentialManager.stepUpScope(info, this.cred, err.auth?.upstream_challenge?.scope);
      this.cred = await this.o.credentials.signIn(info, { reason, scope });
      return true;
    }
    return false;
  }

  // ------------------------------------------------------------------ tools

  async listTools(opts: { refresh?: boolean } = {}): Promise<IntakeResult> {
    await this.connect();
    let listed: unknown[];
    try {
      // SDK: pagination, x-mcp-header exclusion, ttlMs / cacheScope.
      listed = (await this.client!.listTools(undefined, { cacheMode: opts.refresh ? 'refresh' : 'use' })).tools;
    } catch (e) {
      if (!(e instanceof SdkError) || e instanceof SdkHttpError) throw e;
      // The SDK refuses a whole page if one definition is malformed. Read the
      // pages loosely and let intake drop the bad entries; tools declaring
      // x-mcp-header are dropped too, since the SDK's check did not run.
      this.o.log.log('warn', 'tool list failed SDK validation; reading it loosely', { server: this.serverId, error: cleanText(e.message, 300) });
      listed = await this.looseList();
    }
    const result = intakeTools(listed, {
      gatewayUrl: this.o.gateway.url, serverId: this.serverId, serverSlug: this.info!.server.slug,
      trustedAnnotations: this.info!.trusted_annotations === true, reserved: this.o.reservedNames, log: this.o.log,
    });
    this.tools = new Map(result.tools.flatMap((t) => [[t.name, t], [t.qualifiedName, t]]));
    return result;
  }

  private async looseList(): Promise<unknown[]> {
    const out: unknown[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 64; i++) {
      const page = await this.client!.request({ method: 'tools/list', params: cursor ? { cursor } : {} }, LooseToolList);
      out.push(...page.tools.filter((t) => !JSON.stringify((t as any)?.inputSchema ?? {}).includes('"x-mcp-header"')));
      cursor = page.nextCursor;
      if (!cursor) break;
    }
    return out;
  }

  // ------------------------------------------------------------------ calls

  /** Start a call. `tool` is the tool's name or its qualified name. */
  call(tool: string, args: Record<string, unknown> = {}, opts: CallOptions = {}): CallHandle {
    const abort = new AbortController();
    let stopped = false;
    let waiter: Waiter | undefined;
    const handle: CallHandle = {
      id: randomUUID(), tool, args, state: 'queued',
      stop: () => {
        if (stopped || handle.state === 'done') return;
        stopped = true;
        abort.abort(new StopRequested('stopped by the user'));
        if (waiter && !waiter.granted) {
          this.queue.splice(this.queue.indexOf(waiter), 1);
          waiter.resolve();
        }
      },
      outcome: undefined as never,
    };
    (handle as { outcome: CallHandle['outcome'] }).outcome = (async () => {
      if (this.running < (this.o.maxConcurrentCalls ?? 4)) {
        this.running++;
      } else {
        await new Promise<void>((resolve) => { waiter = { resolve, granted: false }; this.queue.push(waiter); });
        if (!waiter!.granted) {
          // Stopped while queued: it is never sent.
          handle.state = 'done';
          return { kind: 'refused', reason: 'stopped before it was sent' } as CallOutcome;
        }
      }
      try {
        if (stopped) return { kind: 'refused', reason: 'stopped before it was sent' } as CallOutcome;
        handle.state = 'running';
        const out = await this.execute(handle, abort.signal, opts);
        if (opts.retryOf) return { ...out, note: `This repeats an earlier call whose outcome was uncertain. ${CHECK_REMOTE_STATE}` };
        return out;
      } finally {
        handle.state = 'done';
        const next = this.queue.shift();
        if (next) {
          next.granted = true; // hand the slot over
          next.resolve();
        } else {
          this.running--;
        }
      }
    })();
    return handle;
  }

  /** A retry is a new call: new request, new idempotency key, and the caller is told to check remote state. */
  retry(previous: CallHandle): CallHandle {
    return this.call(previous.tool, previous.args, { retryOf: previous });
  }

  private async execute(handle: CallHandle, signal: AbortSignal, opts: CallOptions): Promise<CallOutcome & { idempotencyKey?: string }> {
    const connectRec: CallRecord = {};
    try {
      await this.als.run(connectRec, () => this.connect());
    } catch (e) {
      return this.failure(e, connectRec, signal);
    }
    const tool = this.tools.get(handle.tool);
    const name = tool?.name ?? handle.tool;
    const args = { ...handle.args };
    let idempotencyKey: string | undefined;
    if (tool?.idempotencyField) {
      idempotencyKey = randomUUID();
      args[tool.idempotencyField] = idempotencyKey;
    }
    for (let attempt = 0; ; attempt++) {
      const rec: CallRecord = {};
      try {
        this.cred = await this.o.credentials.forRequest(this.info!);
        const out = await this.als.run(rec, () => this.invoke(name, args, tool, signal, opts));
        return { ...out, idempotencyKey };
      } catch (e) {
        // Both mean "not processed": probe the era again and resend once.
        const versionGone = e instanceof ProtocolError && e.code === -32022;
        const sessionGone = this.era === 'legacy' && this.sessionLost && rec.status === 404;
        if (attempt === 0 && (versionGone || sessionGone) && !signal.aborted) {
          try {
            await this.reprobe(versionGone ? 'server answered -32022' : 'legacy session not found (404)');
            continue;
          } catch (e2) {
            return { ...this.failure(e2, {}, signal), idempotencyKey };
          }
        }
        return { ...this.failure(e, rec, signal), idempotencyKey };
      }
    }
  }

  private failure(e: unknown, rec: CallRecord, signal: AbortSignal): CallOutcome {
    if (signal.aborted) return uncertain('stopped by the user after it was sent');
    let inner: unknown = e;
    for (let i = 0; i < 5 && inner && !(inner instanceof CredentialError); i++) inner = (inner as { cause?: unknown }).cause;
    if (inner instanceof CredentialError) e = inner;
    if (neverSent(e)) rec.neverSent = true;
    if (e instanceof CredentialError) {
      return { kind: 'refused', reason: e.kind === 'sign_in_required' ? 'sign-in required' : 'credentials unavailable', detail: e.message };
    }
    if (rec.authFailure) return { kind: 'refused', reason: 'sign-in required', detail: rec.authFailure };
    if (rec.neverSent && !rec.status) return { kind: 'refused', reason: 'the connection never opened', detail: cleanText(String(e), 300) };
    if (e instanceof ProtocolError) {
      if ((e.data as { forwarded?: unknown } | undefined)?.forwarded === false) {
        return { kind: 'refused', reason: `the gateway refused the call (JSON-RPC ${e.code})`, detail: untrusted('the gateway', e.message, 1000) };
      }
      return { kind: 'error', code: e.code, message: untrusted('the server', e.message, 1000) };
    }
    if (rec.status) return classifyHttp(rec.status, rec.body);
    if (rec.streamBroken) return uncertain('the response stream broke');
    if (e instanceof SdkError && e.code === 'REQUEST_TIMEOUT') return uncertain('timed out waiting for the result or progress');
    if (!rec.sent && !rec.neverSent && !(e instanceof SdkError)) return { kind: 'refused', reason: 'not sent', detail: cleanText(String(e), 300) };
    return uncertain('failed after the request was sent', cleanText(String(e), 300));
  }

  private requestOptions(signal: AbortSignal, opts: CallOptions) {
    return {
      signal,
      timeout: this.o.idleTimeoutMs ?? 60_000,
      // The deadline moves with every progress notification: long calls are fine.
      resetTimeoutOnProgress: true,
      maxTotalTimeout: this.o.maxTotalMs,
      onprogress: (p: Progress) => opts.onprogress?.(p),
    };
  }

  private async invoke(name: string, args: Record<string, unknown>, tool: IntakeTool | undefined,
    signal: AbortSignal, opts: CallOptions): Promise<CallOutcome> {
    const client = this.client!;
    const ro = this.requestOptions(signal, opts);
    const caps = client.getServerCapabilities() as any;
    const taskSupport = (tool?.definition as any)?.execution?.taskSupport;
    if (this.era === 'legacy' && caps?.tasks?.requests?.tools?.call && (taskSupport === 'optional' || taskSupport === 'required')) {
      return this.invokeAsTask(name, args, tool, signal, ro);
    }
    // Output schemas are checked here, not by the SDK: drift is logged, never fatal.
    const definition = tool ? ({ ...tool.definition, outputSchema: undefined } as Tool) : undefined;
    let params: Record<string, unknown> = { name, arguments: args };
    for (let round = 0; ; round++) {
      const res = await client.callTool(params as never, { ...ro, allowInputRequired: true, toolDefinition: definition }) as any;
      if (res?.resultType !== 'input_required') return this.completed(res as CallToolResult, tool);
      const answers = await this.answerInputRequests(res.inputRequests, round);
      if (!answers) return { kind: 'not_completed', reason: 'the server asked for input that was not given', inputRequests: res.inputRequests };
      params = { name, arguments: args, inputResponses: answers, ...(res.requestState !== undefined ? { requestState: res.requestState } : {}) };
    }
  }

  private async answerInputRequests(requests: Record<string, any> | undefined, round: number): Promise<Record<string, unknown> | null> {
    if (!this.o.onElicit || !requests || round >= (this.o.maxInputRounds ?? 3)) return null;
    const out: Record<string, unknown> = {};
    for (const [key, req] of Object.entries(requests)) {
      if (req?.method !== 'elicitation/create') return null; // not a capability this client declared
      const p = req.params ?? {};
      const answer = await this.o.onElicit({ serverId: this.serverId, message: cleanText(p.message ?? '', 1000), schema: p.requestedSchema });
      if (!answer) return null;
      out[key] = answer;
    }
    return out;
  }

  private completed(result: CallToolResult, tool: IntakeTool | undefined): CallOutcome {
    const warnings: string[] = [];
    if (tool?.outputSchema && result.structuredContent !== undefined && !result.isError) {
      try {
        const check = this.validator.getValidator(tool.outputSchema as never)(result.structuredContent);
        if (!check.valid) {
          const msg = `output does not match the tool's output schema: ${cleanText(check.errorMessage ?? '', 300)}`;
          warnings.push(msg);
          this.o.log.log('warn', 'output schema drift', { server: this.serverId, tool: tool.name, error: msg });
        }
      } catch (e) {
        this.o.log.log('warn', 'output schema could not be checked', { server: this.serverId, tool: tool.name, error: String(e) });
      }
    }
    return { kind: 'completed', result, isError: result.isError === true, warnings };
  }

  /** 2025-11-25 tasks: create, poll tasks/get, fetch tasks/result; Stop sends tasks/cancel. */
  private async invokeAsTask(name: string, args: Record<string, unknown>, tool: IntakeTool | undefined, signal: AbortSignal,
    ro: ReturnType<ServerConnection['requestOptions']>): Promise<CallOutcome> {
    const client = this.client!;
    const short = { timeout: ro.timeout };
    const created = await client.request({ method: 'tools/call', params: { name, arguments: args, task: { ttl: 3_600_000 } } },
      CreateTaskResult, { ...short, signal });
    const taskId = created.task.taskId;
    this.o.log.log('info', 'tool call running as a task', { server: this.serverId, tool: name, taskId });
    let state: z.infer<typeof TaskState> = created.task as never;
    try {
      while (!TERMINAL.has(state.status)) {
        await sleep(Math.max(100, Math.min(state.pollInterval ?? 1000, 5000)), signal);
        state = await client.request({ method: 'tasks/get', params: { taskId } }, TaskState, short);
      }
    } catch (e) {
      if (signal.aborted) {
        await client.request({ method: 'tasks/cancel', params: { taskId } }, LooseResult, short).catch(() => undefined);
        this.o.log.log('info', 'task cancelled', { server: this.serverId, taskId });
      }
      throw e;
    }
    if (state.status === 'input_required') return { kind: 'not_completed', reason: 'the task needs input this client does not provide' };
    if (state.status === 'cancelled') return uncertain('the task was cancelled by the server', untrusted('the server', state.statusMessage ?? ''));
    const result = await client.request({ method: 'tasks/result', params: { taskId } }, LooseResult, short) as unknown as CallToolResult;
    return this.completed(result, tool);
  }
}
