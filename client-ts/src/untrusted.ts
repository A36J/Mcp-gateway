/**
 * Text that comes from a server (error bodies, tool descriptions, elicitation
 * messages) is untrusted: it is shown to people and may reach a model. It is
 * stripped of control and bidirectional-override characters, bounded, and
 * framed so nobody mistakes it for the client's own words.
 */

// C0/C1 controls except \t and \n, DEL, bidi embeddings/overrides/isolates,
// LRM/RLM/ALM, zero-width characters and the BOM.
// eslint-disable-next-line no-control-regex
const UNSAFE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F؜​-‏‪-‮⁠-⁩﻿]/g;
// ANSI escape sequences, removed whole so no "[31m" residue remains.
// eslint-disable-next-line no-control-regex
const ANSI = /\u001B\[[0-9;?]*[ -/]*[@-~]/g;

export const DEFAULT_MAX = 2000;

export function cleanText(input: unknown, max = DEFAULT_MAX): string {
  let s = typeof input === 'string' ? input : JSON.stringify(input) ?? '';
  s = s.replace(ANSI, '').replace(UNSAFE, '');
  if (s.length > max) s = s.slice(0, max) + ` [... ${s.length - max} more characters dropped]`;
  return s;
}

/** Frame server-supplied text so it is never presented as the client's own. */
export function untrusted(source: string, input: unknown, max = DEFAULT_MAX): string {
  return `[untrusted text from ${cleanText(source, 100)}] ${cleanText(input, max)} [end of untrusted text]`;
}
