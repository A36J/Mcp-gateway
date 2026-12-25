// The app's sign-in on its own, for the tests in chain/. It prints the address that the app
// would open in the browser, then the result, with tokens: only for test servers.
//
//   node real_sign_in.js <server> <issuer> <client ID> <host's folder> [different-account] [sign-out]

"use strict";

const { createKeycloak } = require("../src/keycloak");
const { revokeAtServer, signIn } = require("../src/joined_sign_in");
const { takeHostSignIn, writeHostSignIn } = require("../src/host_sign_in");
const { memoryStore } = require("./fakes");

async function main([serverUrl, issuer, clientId, folder, ...options]) {
  const store = memoryStore();
  const keycloak = createKeycloak({ issuer, clientId, store });
  const result = await signIn({
    serverUrl,
    keycloak,
    openExternal: async (url) => console.log(url),
    differentAccount: options.includes("different-account"),
    timeoutMs: 60_000,
  });
  writeHostSignIn(folder, serverUrl, result.host);
  result.access_token = await keycloak.accessToken();
  result.refresh_token = store.saved.refreshToken;
  if (options.includes("sign-out")) {
    result.ended = [
      await revokeAtServer(serverUrl, result.window.refreshToken),
      await revokeAtServer(serverUrl, takeHostSignIn(folder, serverUrl)),
      await keycloak.signOut(),
    ];
  }
  console.log(JSON.stringify(result));
}

main(process.argv.slice(2));
