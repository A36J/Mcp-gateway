/**
 * What happened to a call, from the caller's point of view.
 *
 *  completed      the server answered with a result (isError may be set)
 *  error          the server (or gateway) answered with a JSON-RPC error
 *  refused        it was never executed: a gateway refusal ("forwarded": false,
 *                 in error.forwarded or a JSON-RPC error's data.forwarded), a
 *                 connection that never opened, or a call stopped while still
 *                 queued. Safe to retry.
 *  uncertain      it may have run: timeouts, broken streams, 5xx, 408, 499,
 *                 a stop after sending, anything else after forwarding.
 *                 A retry is a new call; check the remote state first.
 *  not_completed  the server needs input (elicitation) nobody gave
 */
import type { CallToolResult } from '@modelcontextprotocol/client';
import { untrusted } from './untrusted.ts';

export const CHECK_REMOTE_STATE =
  'The call may or may not have run. Check the remote state before retrying; a retry is a new call.';

export type CallOutcome =
  | { kind: 'completed'; result: CallToolResult; isError: boolean; warnings: string[] }
  | { kind: 'error'; code: number; message: string }
  | { kind: 'refused'; reason: string; detail?: string }
  | { kind: 'uncertain'; reason: string; detail?: string; advice: string }
  | { kind: 'not_completed'; reason: string; inputRequests?: unknown };

/** What the fetch layer saw for one call. */
export interface CallRecord {
  status?: number;
  body?: string;
  /** The request could not be sent: the connection never opened. */
  neverSent?: boolean;
  /** A request left the client (network error after that point, or an answer). */
  sent?: boolean;
  streamBroken?: boolean;
  authFailure?: string;
}

export function uncertain(reason: string, detail?: string): CallOutcome {
  return { kind: 'uncertain', reason, detail, advice: CHECK_REMOTE_STATE };
}

function parse(body?: string): any {
  try {
    return body ? JSON.parse(body) : undefined;
  } catch {
    return undefined;
  }
}

/** Classify an HTTP answer that ended a call. */
export function classifyHttp(status: number, body?: string): CallOutcome {
  const json = parse(body);
  const err = json?.error;
  const detail = body ? untrusted('the gateway or upstream', body, 500) : undefined;
  if (err && typeof err === 'object' && err.forwarded === false) {
    return { kind: 'refused', reason: `the gateway refused the call (${String(err.code ?? status)})`, detail };
  }
  if (status === 401 && err?.code === 'upstream_auth_required') {
    const why = `upstream credential refused (${String(err.auth?.reason ?? 'unknown')})`;
    // missing / stale never leave the gateway; an upstream 401/403 did reach the upstream.
    const gatewayOnly = err.forwarded === undefined && ['missing', 'stale'].includes(err.auth?.reason);
    return gatewayOnly ? { kind: 'refused', reason: why, detail } : uncertain(why, detail);
  }
  return uncertain(`HTTP ${status}`, detail);
}
