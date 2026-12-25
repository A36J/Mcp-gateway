// The person's sign-in at Keycloak. The gateway accepts its access token, and its offline
// token brings new ones without a browser.

"use strict";

const { postForm, problem } = require("./http");

/** The browser session that a sign-in belongs to. */
function sessionOf({ refreshToken }) {
  try {
    return JSON.parse(Buffer.from(refreshToken.split(".")[1], "base64url")).sid;
  } catch {
    return undefined;
  }
}

/** An access token with less left is renewed, as it could end on its way. */
const SHORTEST_LEFT_MS = 30_000;

/**
 * @param {{
 *   issuer: string,
 *   clientId: string,
 *   store: { load(): object | null, save(value: object): void, remove(): void },
 *   now?: () => number,
 * }} options ``store`` keeps the offline token where only this person can read it.
 */
function createKeycloak({ issuer, clientId, store, now = Date.now }) {
  const endpoint = (name) => `${issuer.replace(/\/+$/, "")}/protocol/openid-connect/${name}`;
  let current = null; // What the last exchange or renewal brought.
  let renewal = null;
  let generation = 0; // Goes up when a renewal under way must not be kept any more.

  async function ask(form, options) {
    const askedAt = now();
    const answer = await postForm(endpoint("token"), { client_id: clientId, ...form }, options);
    if (typeof answer.access_token !== "string" || typeof answer.refresh_token !== "string") {
      throw problem("network", "Keycloak's answer has no tokens");
    }
    return {
      accessToken: answer.access_token,
      endsAt: askedAt + (Number(answer.expires_in) || 0) * 1000,
      refreshToken: answer.refresh_token,
      idToken: answer.id_token,
    };
  }

  function save(tokens) {
    current = tokens;
    const { refreshToken, email, person } = tokens;
    try {
      store.save({ refreshToken, email, person });
    } catch (error) {
      // It still works until the app is closed.
      console.warn("[gateway] The sign-in couldn't be saved:", error.name);
    }
  }

  const known = () => current ?? store.load();

  async function renew(saved) {
    const mine = generation;
    let tokens;
    try {
      tokens = await ask({ grant_type: "refresh_token", refresh_token: saved.refreshToken });
    } catch (error) {
      if (error.code !== "rejected") throw error;
      if (mine === generation) {
        current = null;
        store.remove();
      }
      throw problem("sign_in_needed", "Keycloak ended the sign-in", { cause: error });
    }
    if (mine !== generation) {
      await discard(tokens);
      throw problem("sign_in_needed", "signed out meanwhile");
    }
    save({ ...saved, ...tokens });
    return tokens.accessToken;
  }

  /** Ends an offline token. Resolves with whether Keycloak confirmed it. */
  async function revoke({ refreshToken }) {
    try {
      await postForm(endpoint("revoke"), {
        client_id: clientId,
        token: refreshToken,
        token_type_hint: "refresh_token",
      });
      return true;
    } catch (error) {
      console.warn("[gateway] The sign-in couldn't be revoked:", error.code);
      return false;
    }
  }

  /**
   * Ends a sign-in that isn't kept. All sign-ins from one browser session share one offline
   * session at Keycloak, so ending one of them would end the kept one too.
   */
  async function discard(tokens) {
    const kept = known();
    if (kept && sessionOf(kept) === sessionOf(tokens)) return true;
    return revoke(tokens);
  }

  return {
    authorizeUrl: ({ redirectUri, state, challenge }) =>
      `${endpoint("auth")}?${new URLSearchParams({
        client_id: clientId,
        response_type: "code",
        redirect_uri: redirectUri,
        scope: "openid email offline_access",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
      })}`,

    /**
     * Ends the browser's session, after Keycloak has asked the person. A token as a hint
     * would spare them the question, but would be in the browser's command line and history.
     */
    logoutUrl: ({ redirectUri, state }) =>
      `${endpoint("logout")}?${new URLSearchParams({
        client_id: clientId,
        post_logout_redirect_uri: redirectUri,
        state,
      })}`,

    /** The tokens for a code, with whose they are. Nothing is kept until ``keep``. */
    async exchange({ code, verifier, redirectUri }, options) {
      const tokens = await ask(
        {
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: redirectUri,
        },
        options,
      );
      // It came straight from Keycloak, so its signature adds nothing.
      const claims = JSON.parse(Buffer.from(tokens.idToken.split(".")[1], "base64url"));
      return { ...tokens, email: claims.email ?? "", person: `${claims.iss} ${claims.sub}` };
    },

    /** Takes the place of the last sign-in, and ends that. */
    keep(tokens) {
      const last = known();
      generation += 1;
      renewal = null;
      save(tokens);
      if (last?.refreshToken) void discard(last);
    },

    discard,

    /** Who is signed in: ``{ email, person }``, or null. */
    who() {
      const saved = known();
      return saved && { email: saved.email, person: saved.person };
    },

    /**
     * An access token with some life left. Rejects with ``sign_in_needed`` or ``network``.
     * One renewal serves all who ask: with token rotation, Keycloak takes each offline
     * token once.
     */
    async accessToken() {
      if (current && now() < current.endsAt - SHORTEST_LEFT_MS) return current.accessToken;
      if (!renewal) {
        const saved = known();
        if (!saved?.refreshToken) throw problem("sign_in_needed", "nobody is signed in");
        const mine = renew(saved).finally(() => {
          if (renewal === mine) renewal = null;
        });
        renewal = mine;
      }
      return renewal;
    },

    /** Forgets the sign-in, then ends it. Resolves with whether Keycloak confirmed it. */
    async signOut() {
      const saved = known();
      const underWay = renewal;
      generation += 1;
      renewal = null;
      current = null;
      store.remove();
      if (!saved?.refreshToken) return true;
      if (underWay) {
        // It brings a new token, revokes that, and rejects.
        await underWay.catch(() => {});
      }
      return revoke(saved);
    },
  };
}

module.exports = { createKeycloak };
