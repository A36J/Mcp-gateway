// One sign-in for the three parts that need one: the window and the host at the central
// server, and the gateway at Keycloak. The browser goes through them in one tab. The person
// gives the password at the first, and Keycloak's session answers the others.

"use strict";

const http = require("node:http");
const { createHash, randomBytes } = require("node:crypto");

const { postForm, problem } = require("./http");

const TIMEOUT_MS = 5 * 60_000;
const DONE = ["You're signed in", "You can close this tab and go back to the app."];
const FAILED = ["Sign-in was not completed", "Close this tab and try again in the app."];

const page = ([title, text]) =>
  `<!doctype html><html lang="en"><meta charset="utf-8"><title>${title}</title>` +
  '<body style="font-family:system-ui;text-align:center;padding:60px">' +
  `<h2>${title}</h2><p>${text}</p></body></html>`;

/**
 * @param {{
 *   serverUrl: string,
 *   keycloak: ReturnType<import("./keycloak").createKeycloak>,
 *   openExternal: (url: string) => Promise<unknown>,
 *   signal?: AbortSignal,
 *   differentAccount?: boolean,
 *   timeoutMs?: number,
 * }} options ``differentAccount`` ends the browser's session first. Asking Keycloak for the
 *   password again (``prompt=login``) isn't enough: it only takes that of the same person.
 * @returns {Promise<{ email: string, person: string, window: object, host: object }>}
 *   ``window`` and ``host`` have ``token``, ``refreshToken``, ``expiresIn`` and ``userId``.
 *   Keycloak's tokens are in ``keycloak``. Rejects with ``code`` ``different_people``,
 *   ``canceled``, ``timed_out``, ``refused``, ``network`` or ``no_browser``, and has then
 *   ended what was signed in already.
 */
async function signIn({
  serverUrl,
  keycloak,
  openExternal,
  signal,
  differentAccount = false,
  timeoutMs = TIMEOUT_MS,
}) {
  const undo = [];
  let failed = false;
  // An exchange may still be under way when the person cancels.
  const undoLater = async (end) => (failed ? end() : undo.push(end));
  const central = async (answer) => {
    const signedIn = await centralSignIn(serverUrl, answer);
    await undoLater(() => revokeAtServer(serverUrl, signedIn.refreshToken));
    return signedIn;
  };
  const result = {};
  const steps = [
    {
      url: (request) => centralLoginUrl(serverUrl, request),
      finish: async (answer) => {
        result.window = await central(answer);
      },
    },
    {
      url: (request) => centralLoginUrl(serverUrl, request),
      finish: async (answer) => {
        result.host = await central(answer);
      },
    },
    // Last: after a sign-in for offline access that started the browser's session, Keycloak
    // ends that session, and the next sign-in would ask for the password again.
    {
      url: (request) => keycloak.authorizeUrl(request),
      finish: async (answer) => {
        const tokens = await keycloak.exchange(answer);
        await undoLater(() => keycloak.discard(tokens));
        const names = [result.window.userId, result.host.userId, tokens.email];
        if (new Set(names.map((name) => name.toLowerCase())).size > 1) {
          throw problem("different_people", "the sign-ins are for different people");
        }
        result.tokens = tokens;
      },
    },
  ];
  if (differentAccount) {
    steps.unshift({ url: (request) => keycloak.logoutUrl(request), withoutCode: true });
  }

  try {
    await visit(steps, { openExternal, signal, timeoutMs });
  } catch (error) {
    failed = true;
    await Promise.all(undo.map((end) => end()));
    throw signal?.aborted ? problem("canceled", "the sign-in was canceled") : error;
  }
  const { tokens, window, host } = result;
  keycloak.keep(tokens);
  return { email: window.userId, person: tokens.person, window, host };
}

/** Sends the browser through ``steps``, each of which comes back to one local address. */
function visit(steps, { openExternal, signal, timeoutMs }) {
  return new Promise((resolve, reject) => {
    let redirectUri;
    let waiting = null; // The step that the browser is at.

    const open = (index) => {
      const verifier = randomBytes(48).toString("base64url");
      const state = randomBytes(24).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      waiting = { index, state, verifier };
      return steps[index].url({ redirectUri, state, challenge });
    };

    const server = http.createServer(async (request, response) => {
      const answer = (status, headers, body = "") => {
        response.writeHead(status, {
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
          Connection: "close",
          ...headers,
        });
        response.end(body);
      };
      const show = (status, texts) =>
        answer(status, { "Content-Type": "text/html; charset=utf-8" }, page(texts));

      const url = URL.parse(request.url, redirectUri);
      if (url?.pathname !== "/callback") {
        answer(404, {});
        return;
      }
      // An old tab, or another program, must not end this sign-in.
      if (!waiting || url.searchParams.get("state") !== waiting.state) {
        show(400, FAILED);
        return;
      }
      const { index, verifier } = waiting;
      waiting = null;
      try {
        const step = steps[index];
        const code = url.searchParams.get("code");
        if (!step.withoutCode) {
          if (!code) {
            throw problem("refused", `refused: ${url.searchParams.get("error")}`, {
              description: url.searchParams.get("error_description") ?? undefined,
            });
          }
          await step.finish({ code, verifier, redirectUri }).catch((error) => {
            throw error.code === "rejected" ? problem("refused", error.message) : error;
          });
        }
        if (!server.listening) {
          show(400, FAILED); // Canceled or timed out meanwhile.
        } else if (index + 1 < steps.length) {
          answer(302, { Location: open(index + 1) });
        } else {
          show(200, DONE);
          end(resolve);
        }
      } catch (error) {
        show(400, FAILED);
        end(reject, error);
      }
    });

    const timer = setTimeout(
      () => end(reject, problem("timed_out", "nobody finished the sign-in")),
      timeoutMs,
    );
    const cancel = () => end(reject, problem("canceled", "the sign-in was canceled"));
    function end(settle, value) {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
      server.close();
      settle(value);
    }

    signal?.addEventListener("abort", cancel, { once: true });
    if (signal?.aborted) {
      cancel();
      return;
    }
    server.on("error", (error) => end(reject, error));
    server.listen(0, "127.0.0.1", () => {
      redirectUri = `http://127.0.0.1:${server.address().port}/callback`;
      Promise.resolve(openExternal(open(0))).catch(() =>
        end(reject, problem("no_browser", "the browser couldn't be opened")),
      );
    });
  });
}

function atServer(serverUrl, path) {
  return serverUrl.replace(/\/+$/, "") + path;
}

function centralLoginUrl(serverUrl, { redirectUri, state, challenge }) {
  return `${atServer(serverUrl, "/auth/login")}?${new URLSearchParams({
    native_redirect_uri: redirectUri,
    native_state: state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  })}`;
}

async function centralSignIn(serverUrl, { code, verifier, redirectUri }) {
  const answer = await postForm(atServer(serverUrl, "/auth/native-token"), {
    code,
    code_verifier: verifier,
    redirect_uri: redirectUri,
  });
  if (![answer.token, answer.refresh_token, answer.user_id].every((v) => typeof v === "string")) {
    throw problem("refused", "the central server's answer has no session that can be renewed");
  }
  return {
    token: answer.token,
    refreshToken: answer.refresh_token,
    expiresIn: answer.expires_in,
    userId: answer.user_id,
  };
}

/** Ends a session at the central server. Resolves with whether the server confirmed it. */
async function revokeAtServer(serverUrl, refreshToken) {
  try {
    await postForm(atServer(serverUrl, "/oauth/revoke"), { refresh_token: refreshToken });
    return true;
  } catch (error) {
    console.warn("[gateway] A session couldn't be revoked:", error.code);
    return false;
  }
}

module.exports = { revokeAtServer, signIn };
