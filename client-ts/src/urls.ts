/** Endpoint checks for everything the client sends a credential or a code to. */
export class EndpointError extends Error {}

const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK.has(hostname) || /^127\.\d+\.\d+\.\d+$/.test(hostname);
}

/** https only (http only to a loopback host), no userinfo, no fragment. */
export function checkEndpoint(raw: unknown, label: string): URL {
  if (typeof raw !== 'string') throw new EndpointError(`${label} is missing`);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new EndpointError(`${label} is not a URL`);
  }
  if (url.username || url.password) throw new EndpointError(`${label} must not carry userinfo`);
  if (url.hash) throw new EndpointError(`${label} must not have a fragment`);
  if (url.protocol === 'https:') return url;
  if (url.protocol === 'http:' && isLoopbackHost(url.hostname)) return url;
  throw new EndpointError(`${label} must use https (http is allowed only to a loopback address): ${url.origin}`);
}
