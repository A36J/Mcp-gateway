// What the app does from the first start to signing out, and what the person sees of it.
// The parts it steers are passed in, so all of it can be tested without Electron.

"use strict";

const { problem } = require("./http");

const RETRY_MS = 5_000;

const TEXTS = {
  signed_out: "Sign in with your work account.",
  signing_in: "Finish signing in in your browser.",
  starting: "Starting…",
  sign_in_again: "Your sign-in has ended. Sign in again to go on.",
  server_offline: "Can't reach the server. Check your connection. The app keeps trying.",
  signing_out: "Signing out…",
  ready: "",
};
const ACTIONS = {
  signed_out: ["sign_in"],
  signing_in: ["cancel"],
  starting: [],
  no_access: ["try_again", "different_account"],
  sign_in_again: ["sign_in", "different_account"],
  server_offline: ["try_again", "sign_out"],
  signing_out: [],
  ready: [],
};
const SIGN_IN_FAILURES = {
  different_people:
    "The browser signed in different people. Use a different account to choose one again.",
  timed_out: "The sign-in took too long. Try again.",
  network: "The sign-in couldn't be completed. Check your connection, then try again.",
  no_browser: "Your browser couldn't be opened. Set a default browser, then try again.",
  refused: "The sign-in was refused. Try again, or ask your administrator.",
};
const NOT_STARTED = "A part of the app didn't start. Try again, or restart the app.";
const LEFT_SIGNED_IN =
  "The sign-in couldn't be ended at the server. It ends by itself, or your administrator can end it.";

/**
 * @param {{
 *   keycloak: ReturnType<import("./keycloak").createKeycloak>,
 *   signIn: (options: { signal: AbortSignal, differentAccount: boolean }) => Promise<object>,
 *   revokeAtServer: (refreshToken: string) => Promise<boolean>,
 *   windowGrant: { load(): object | null, save(value: object): void, remove(): void },
 *   connector: ReturnType<import("./connector_process").createConnectorProcess>,
 *   host: {
 *     start(): Promise<void>, stop(): Promise<void>, isRunning(): boolean,
 *     saveSignIn(host: object): void, takeSignIn(): string | null,
 *   },
 *   forgetWindow: () => Promise<void>,
 *   serverIsReachable: () => Promise<boolean>,
 *   onState: (state: { name: string, message: string, actions: string[] }) => void,
 *   retryMs?: number,
 * }} options ``forgetWindow`` ends what the chat window still has of the last person.
 */
function createAppSession({
  keycloak,
  signIn,
  revokeAtServer,
  windowGrant,
  connector,
  host,
  forgetWindow,
  serverIsReachable,
  onState,
  retryMs = RETRY_MS,
}) {
  let state;
  let canceling = null;
  let retry = null;
  let opening = null; // The start under way.
  let lastPerson = keycloak.who()?.person; // Also after their sign-in has ended.
  let run = 0; // Goes up when a start under way no longer counts.

  function enter(name, message = TEXTS[name]) {
    clearTimeout(retry);
    state = { name, message, actions: ACTIONS[name] };
    onState(state);
  }

  const isSignedIn = () => Boolean(keycloak.who() && windowGrant.load());

  /** From the saved sign-in to an open window, as far as it gets. */
  function open() {
    opening ??= doOpen(run).finally(() => {
      opening = null;
    });
    return opening;
  }

  async function doOpen(mine) {
    const isOver = () => mine !== run;
    if (!isSignedIn()) {
      enter(keycloak.who() || windowGrant.load() ? "sign_in_again" : "signed_out");
      return;
    }
    enter("starting");
    try {
      await connector.start(keycloak.who().person);
      const { message, offline } = await connector.check();
      if (isOver()) return;
      if (!keycloak.who()) {
        enter("sign_in_again");
        return;
      }
      // With the gateway offline, the chat opens and shows the connector's own error.
      if (message && !offline) {
        enter("no_access", message);
        return;
      }
      if (!(await serverIsReachable())) {
        if (isOver()) return;
        enter("server_offline");
        retry = setTimeout(open, retryMs);
        return;
      }
      await host.start();
    } catch (error) {
      if (isOver()) return;
      console.error("[gateway] The start failed:", error.message);
      enter("no_access", NOT_STARTED);
      return;
    }
    if (!isOver()) enter("ready");
  }

  async function signInNow({ differentAccount = false } = {}) {
    canceling?.abort();
    const mine = (canceling = new AbortController());
    const before = state;
    run += 1;
    enter("signing_in");
    let result;
    try {
      result = await signIn({ signal: mine.signal, differentAccount });
    } catch (error) {
      if (canceling !== mine) return; // A newer attempt has taken over.
      canceling = null;
      const text =
        error.code === "refused" && error.description
          ? `The sign-in was refused: ${error.description.slice(0, 200)}`
          : (SIGN_IN_FAILURES[error.code] ?? SIGN_IN_FAILURES.network);
      enter(before.name, error.code === "canceled" ? before.message : text);
      return;
    }
    canceling = null;

    const oldGrant = windowGrant.load()?.refreshToken;
    windowGrant.save({ refreshToken: result.window.refreshToken });
    if (oldGrant) void revokeAtServer(oldGrant);
    // The window would go on with the last person's session, which is valid for hours.
    const samePerson = lastPerson === result.person;
    lastPerson = result.person;
    if (!samePerson) await forgetWindow();
    if (samePerson && host.isRunning()) {
      // Its agents may be at work, and its own sign-in still holds.
      void revokeAtServer(result.host.refreshToken);
    } else {
      await host.stop();
      const oldHost = host.takeSignIn();
      if (oldHost) void revokeAtServer(oldHost);
      host.saveSignIn(result.host);
    }
    await opening;
    await open();
  }

  async function signOut() {
    canceling?.abort();
    canceling = null;
    run += 1;
    // Forgotten first: signing out here holds even if everything else is offline.
    const windowToken = windowGrant.load()?.refreshToken;
    windowGrant.remove();
    lastPerson = null;
    enter("signing_out");
    await forgetWindow();
    await host.stop();
    const hostToken = host.takeSignIn();
    // The gateway only deletes the key for somebody who is signed in, so before Keycloak.
    let keyWarning;
    try {
      const person = keycloak.who()?.person;
      if (person) await connector.start(person);
      keyWarning = await connector.signOut();
    } catch {
      keyWarning = "This computer's gateway key couldn't be deleted. It may work for up to 7 days.";
    }
    const ended = await Promise.all([
      windowToken ? revokeAtServer(windowToken) : true,
      hostToken ? revokeAtServer(hostToken) : true,
      keycloak.signOut(),
    ]);
    const warnings = [keyWarning, ended.every(Boolean) ? null : LEFT_SIGNED_IN].filter(Boolean);
    enter("signed_out", ["You're signed out.", ...warnings].join(" "));
  }

  enter("starting");
  return {
    state: () => state,
    open,
    signOut,

    /** What a button on the screen does. */
    async act(action) {
      if (!state.actions.includes(action)) return;
      if (action === "sign_in") await signInNow();
      if (action === "different_account") await signInNow({ differentAccount: true });
      if (action === "cancel") canceling?.abort();
      if (action === "try_again") await open();
      if (action === "sign_out") await signOut();
    },

    /** The connector's question for the person's identity token. */
    async identityToken() {
      try {
        return await keycloak.accessToken();
      } catch (error) {
        // While the chat is open it stays so, and the screen says it beside the chat.
        if (error.code === "sign_in_needed" && state.name === "ready") enter("sign_in_again");
        throw error;
      }
    },

    /** The refresh token of the chat window's session. */
    windowToken() {
      const token = windowGrant.load()?.refreshToken;
      if (!token) throw problem("sign_in_needed", "the window has no sign-in");
      return token;
    },

    /** The central server refused the window's refresh token. */
    windowTokenRefused(refreshToken) {
      // Not if the person has signed in again meanwhile.
      if (windowGrant.load()?.refreshToken === refreshToken) windowGrant.remove();
    },

    async close() {
      run += 1;
      canceling?.abort();
      clearTimeout(retry);
      await connector.stop();
    },
  };
}

module.exports = { createAppSession };
