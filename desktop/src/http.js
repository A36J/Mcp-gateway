"use strict";

const TIMEOUT_MS = 20_000;

/** An error with a ``code`` that the app turns into a message for the person. */
function problem(code, message, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra });
}

/**
 * POST a form to a token endpoint. Resolves with the JSON body, or rejects with the code
 * ``rejected`` (and ``reason``) for a refusal and ``network`` for anything that may pass.
 * It follows no redirects, which could carry a token elsewhere.
 */
async function postForm(url, form, { signal } = {}) {
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  let answer;
  let body = null;
  try {
    answer = await fetch(url, {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams(form),
      redirect: "manual",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    const text = await answer.text();
    try {
      body = JSON.parse(text);
    } catch {
      // Keycloak answers a revocation with nothing. Others are judged by their status.
    }
  } catch (cause) {
    signal?.throwIfAborted();
    throw problem("network", `${new URL(url).host} can't be reached`, { cause });
  }
  if (answer.ok) return body ?? {};
  if (answer.status >= 400 && answer.status < 500 && answer.status !== 429) {
    throw problem("rejected", `${new URL(url).host} answered ${answer.status}`, {
      reason: body?.error,
    });
  }
  throw problem("network", `${new URL(url).host} answered ${answer.status}`);
}

module.exports = { postForm, problem };
