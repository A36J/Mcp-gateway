/**
 * Tool intake: what a host may show to a person or a model.
 *
 *  - unique names: identical duplicates collapse, conflicting ones are dropped
 *  - qualified name `<server>__<tool>_<hash>`: the hash is stable for
 *    (gateway URL, server id, tool name) and the name never equals a
 *    built-in (reserved) name or another qualified name
 *  - hint annotations are untrusted unless the gateway says the admin trusts
 *    them; untrusted hints read as the worst case
 *  - descriptions are cleaned and capped, schemas capped; invalid definitions
 *    are dropped; all tool text is treated as untrusted
 */
import { createHash } from 'node:crypto';
import type { Tool } from '@modelcontextprotocol/client';
import type { Logger } from './log.ts';
import { cleanText } from './untrusted.ts';

export const LIMITS = {
  descriptionChars: 2048,
  titleChars: 128,
  schemaBytes: 32 * 1024,
  qualifiedNameChars: 64,
};

// MCP tool names: 1-128 of A-Z a-z 0-9 _ - . (2025-11-25 "Tool names").
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const IDEMPOTENCY_FIELD = /^idempotency[_-]?key$/i;

export interface Hints { readOnly: boolean; destructive: boolean; idempotent: boolean; openWorld: boolean }
/** What a host must assume when it cannot trust a server's hints. */
export const WORST_CASE: Hints = { readOnly: false, destructive: true, idempotent: false, openWorld: true };

export interface IntakeTool {
  qualifiedName: string;
  name: string;
  serverId: string;
  title?: string;
  /** Cleaned and capped; still server-written text. */
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  hints: Hints;
  annotationsTrusted: boolean;
  /** Input property that takes an idempotency key, if the schema declares one. */
  idempotencyField?: string;
  /** The definition as listed, for the SDK (header mirroring). */
  definition: Tool;
}

export interface IntakeResult { tools: IntakeTool[]; dropped: { name: string; reason: string }[] }

export interface IntakeContext {
  gatewayUrl: string;
  serverId: string;
  serverSlug: string;
  trustedAnnotations: boolean;
  reserved?: Iterable<string>;
  log: Logger;
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function invalid(t: any): string | undefined {
  if (!t || typeof t !== 'object') return 'not an object';
  if (typeof t.name !== 'string' || !TOOL_NAME.test(t.name)) return 'invalid name';
  const s = t.inputSchema;
  if (!s || typeof s !== 'object' || s.type !== 'object') return 'inputSchema must be an object schema';
  if (s.properties !== undefined && (typeof s.properties !== 'object' || s.properties === null || Array.isArray(s.properties))) {
    return 'inputSchema.properties must be an object';
  }
  if (t.outputSchema !== undefined && (typeof t.outputSchema !== 'object' || t.outputSchema?.type !== 'object')) {
    return 'outputSchema must be an object schema';
  }
  if (t.description !== undefined && typeof t.description !== 'string') return 'description must be a string';
  const bytes = Buffer.byteLength(JSON.stringify(s)) + Buffer.byteLength(JSON.stringify(t.outputSchema ?? {}));
  if (bytes > LIMITS.schemaBytes) return `schemas larger than ${LIMITS.schemaBytes} bytes`;
  return undefined;
}

function hash(ctx: IntakeContext, name: string, len: number): string {
  return createHash('sha256').update(`${ctx.gatewayUrl}\n${ctx.serverId}\n${name}`).digest('hex').slice(0, len);
}

function safePart(s: string): string {
  return s.replace(/[^A-Za-z0-9_-]/g, '_');
}

export function qualifiedName(ctx: IntakeContext, name: string, taken: Set<string>): string {
  for (const len of [8, 12, 16, 24, 32]) {
    const suffix = `_${hash(ctx, name, len)}`;
    const base = `${safePart(ctx.serverSlug)}__${safePart(name)}`.slice(0, LIMITS.qualifiedNameChars - suffix.length);
    const q = base + suffix;
    if (!taken.has(q)) return q;
  }
  throw new Error(`cannot find a free qualified name for ${name}`);
}

function hints(a: any, trusted: boolean): Hints {
  if (!trusted || !a || typeof a !== 'object') return { ...WORST_CASE };
  // Spec defaults: readOnly false, destructive true, idempotent false, openWorld true.
  return {
    readOnly: a.readOnlyHint === true,
    destructive: a.destructiveHint !== false,
    idempotent: a.idempotentHint === true,
    openWorld: a.openWorldHint !== false,
  };
}

export function intakeTools(listed: unknown[], ctx: IntakeContext): IntakeResult {
  const dropped: { name: string; reason: string }[] = [];
  const byName = new Map<string, Tool[]>();
  for (const t of listed) {
    const why = invalid(t);
    const name = cleanText((t as any)?.name ?? '?', 80);
    if (why) {
      dropped.push({ name, reason: why });
      continue;
    }
    const tool = t as Tool;
    byName.set(tool.name, [...(byName.get(tool.name) ?? []), tool]);
  }
  const taken = new Set<string>(ctx.reserved ?? []);
  const out: IntakeTool[] = [];
  for (const [name, defs] of byName) {
    if (new Set(defs.map(canonical)).size > 1) {
      dropped.push({ name, reason: 'conflicting definitions with the same name' });
      continue; // a duplicate that differs could be either one: use neither
    }
    const t = defs[0] as any;
    const q = qualifiedName(ctx, name, taken);
    taken.add(q);
    const props = (t.inputSchema.properties ?? {}) as Record<string, unknown>;
    out.push({
      qualifiedName: q,
      name,
      serverId: ctx.serverId,
      title: t.title ?? t.annotations?.title ? cleanText(t.title ?? t.annotations?.title, LIMITS.titleChars) : undefined,
      description: cleanText(t.description ?? '', LIMITS.descriptionChars),
      inputSchema: t.inputSchema,
      outputSchema: t.outputSchema,
      hints: hints(t.annotations, ctx.trustedAnnotations),
      annotationsTrusted: ctx.trustedAnnotations,
      idempotencyField: Object.keys(props).find((k) => IDEMPOTENCY_FIELD.test(k)),
      definition: t as Tool,
    });
  }
  for (const d of dropped) ctx.log.log('warn', 'tool definition dropped', { server: ctx.serverId, tool: d.name, reason: d.reason });
  return { tools: out, dropped };
}
