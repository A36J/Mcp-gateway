"use strict";

const { afterEach, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { createKeycloak } = require("../src/keycloak");
const { signIn } = require("../src/joined_sign_in");
const { FakeServices, browser, memoryStore } = require("./fakes");

describe("createKeycloak", () => {
  let services, store, clock;
  const make = () =>
    createKeycloak({
      issuer: services.issuer,
      clientId: "gateway-desktop",
      store,
      now: () => clock,
    });
  const signedIn = async () => {
    const keycloak = make();
    await signIn({ serverUrl: services.serverUrl, keycloak, openExternal: browser() });
    return keycloak;
  };

  beforeEach(async () => {
    services = await new FakeServices().start();
    store = memoryStore();
    clock = 1_000_000;
  });
  afterEach(() => services.stop());

  it("uses an access token until shortly before its end, then renews it", async () => {
    const keycloak = await signedIn();
    const first = await keycloak.accessToken();
    clock += 200_000;
    assert.equal(await keycloak.accessToken(), first);
    clock += 80_000; // 20 of its 300 seconds are left, such as after a sleep.
    assert.notEqual(await keycloak.accessToken(), first);
  });

  it("renews after a restart without a browser", async () => {
    await signedIn();
    const visits = services.count("/openid-connect/auth");
    assert.ok(await make().accessToken());
    assert.equal(services.count("/openid-connect/auth"), visits);
  });

  it("refreshes once for questions at the same moment", async () => {
    await signedIn();
    const keycloak = make();
    const before = services.count("/token");
    const [first, second] = await Promise.all([keycloak.accessToken(), keycloak.accessToken()]);
    assert.equal(first, second);
    assert.equal(services.count("/token"), before + 1);
  });

  it("saves the replaced offline token before it gives out the access token", async () => {
    await signedIn();
    const old = store.saved.refreshToken;
    await make().accessToken();
    assert.notEqual(store.saved.refreshToken, old);
    assert.ok(services.grants.has(store.saved.refreshToken));
    assert.equal(store.saved.email, "alice@corp.test");
  });

  it("asks for a sign-in once Keycloak refuses the offline token", async () => {
    await signedIn();
    services.grants.clear();
    const keycloak = make();
    await assert.rejects(keycloak.accessToken(), { code: "sign_in_needed" });
    assert.equal(store.saved, null);
    await assert.rejects(keycloak.accessToken(), { code: "sign_in_needed" });
  });

  it("keeps the sign-in while Keycloak can't be reached", async () => {
    await signedIn();
    const keycloak = make();
    services.answers["/keycloak/token"] = ({ json }) => json(502, {});
    await assert.rejects(keycloak.accessToken(), { code: "network" });
    assert.ok(store.saved);
    services.answers["/keycloak/token"] = ({ request }) => request.socket.destroy();
    await assert.rejects(keycloak.accessToken(), { code: "network" });
    delete services.answers["/keycloak/token"];
    assert.ok(await keycloak.accessToken());
  });

  it("goes on when the offline token can't be saved", async () => {
    const keycloak = await signedIn();
    store.save = () => {
      throw new Error("locked");
    };
    clock += 300_000;
    assert.ok(await keycloak.accessToken());
    clock += 300_000;
    assert.ok(await keycloak.accessToken());
  });

  it("signs out here even if Keycloak can't be reached", async () => {
    const keycloak = await signedIn();
    services.answers["/keycloak/revoke"] = ({ request }) => request.socket.destroy();
    assert.equal(await keycloak.signOut(), false);
    assert.equal(store.saved, null);
    await assert.rejects(keycloak.accessToken(), { code: "sign_in_needed" });
  });

  it("revokes the offline token at sign-out, also one that a refresh just brought", async () => {
    await signedIn();
    const keycloak = make();
    const refreshing = keycloak.accessToken().catch(() => {});
    assert.equal(await keycloak.signOut(), true);
    await refreshing;
    assert.equal(store.saved, null);
    // The two of the central server are left: they are signed out separately.
    assert.equal(services.grants.size, 2);
  });

  const signInAgain = (keycloak, differentAccount) =>
    signIn({
      serverUrl: services.serverUrl,
      keycloak,
      openExternal: browser(),
      differentAccount,
    });
  const atKeycloak = () => [...services.grants.keys()].filter((token) => token.startsWith("x."));

  it("ends the last sign-in when another takes its place", async () => {
    const keycloak = await signedIn();
    const old = store.saved.refreshToken;
    await signInAgain(keycloak, true);
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.ok(!services.grants.has(old));
    assert.deepEqual(atKeycloak(), [store.saved.refreshToken]);
  });

  it("doesn't end the last sign-in if the new one shares its session", async () => {
    const keycloak = await signedIn();
    await signInAgain(keycloak, false);
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.ok(services.grants.has(store.saved.refreshToken));
    clock += 300_000;
    assert.ok(await keycloak.accessToken());
  });

  it("puts no token in the address for the browser", async () => {
    const keycloak = await signedIn();
    const url = keycloak.logoutUrl({ redirectUri: "http://127.0.0.1:1/callback", state: "s" });
    assert.deepEqual([...new URL(url).searchParams.keys()].sort(), [
      "client_id",
      "post_logout_redirect_uri",
      "state",
    ]);
  });
});
