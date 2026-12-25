// What Omnigent's desktop app asks for about the window's sign-in, answered by our session.
// It takes the place of Omnigent's oidc-credentials.js.

"use strict";

const { serverEndpoint } = require("../oidc-credentials");
const { postForm, problem } = require("./http");

let session = null;

/** Omnigent's names for problems with a sign-in. */
const NO_SIGN_IN = () => problem("NO_STORED_TOKEN", "the window has no sign-in");

async function refreshSession(serverUrl) {
  let refreshToken;
  try {
    refreshToken = session.windowToken();
  } catch {
    throw NO_SIGN_IN();
  }
  try {
    const answer = await postForm(serverEndpoint(serverUrl, "/oauth/token"), {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    });
    return { token: answer.access_token ?? answer.token, expiresIn: answer.expires_in ?? null };
  } catch (error) {
    if (error.code !== "rejected") throw error;
    session.windowTokenRefused(refreshToken);
    throw problem("invalid_grant", "the server ended the window's sign-in");
  }
}

module.exports = {
  serverEndpoint,
  use(appSession) {
    session = appSession;
  },
  refreshSession,
  // Signing in starts on our own first screen only.
  signInWithBrowser: async () => {
    throw NO_SIGN_IN();
  },
  signOut: () => session.signOut(),
  hasStoredGrant: () => true,
  removeStoredGrant: () => false,
};
