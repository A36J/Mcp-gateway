"use strict";

const { afterEach, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { createKeycloak } = require("../src/keycloak");
const { signIn } = require("../src/joined_sign_in");
const { FakeServices, browser, memoryStore } = require("./fakes");

describe("signIn", () => {
  let services, store, keycloak, pages;

  beforeEach(async () => {
    services = await new FakeServices().start();
    store = memoryStore();
    keycloak = createKeycloak({ issuer: services.issuer, clientId: "gateway-desktop", store });
    pages = [];
  });
  afterEach(() => services.stop());

  const run = (options = {}) =>
    signIn({ serverUrl: services.serverUrl, keycloak, openExternal: browser(pages), ...options });

  it("gives three sign-ins from one browser tab", async () => {
    const opened = [];
    const result = await run({
      openExternal: async (url) => {
        opened.push(url);
        await browser(pages)(url);
      },
    });

    assert.equal(opened.length, 1);
    assert.equal(result.email, "alice@corp.test");
    assert.equal(result.person, `${services.issuer} id-of-alice@corp.test`);
    assert.notEqual(result.window.token, result.host.token);
    assert.equal(result.host.expiresIn, 28800);
    assert.equal(
      new Set([result.window.refreshToken, result.host.refreshToken, store.saved.refreshToken]).size,
      3,
    );
    assert.equal(services.grants.size, 3);
    assert.equal(services.count("/logout"), 0);
  });

  it("visits Keycloak last, which would end the browser's session otherwise", async () => {
    await run();
    const visited = services.requests
      .map((request) => request.path)
      .filter((path) => /\/(login|auth)$/.test(path));
    assert.deepEqual(visited, [
      "/auth/login",
      "/auth/login",
      "/realms/corp/protocol/openid-connect/auth",
    ]);
  });

  it("tells the browser tab that it is done", async () => {
    await run();
    await until(() => pages.length);
    assert.equal(pages[0].status, 200);
    assert.match(pages[0].text, /You're signed in/);
  });

  it("refuses two different people and leaves nothing behind", async () => {
    services.people.keycloak = "bob@corp.test";

    await assert.rejects(run(), { code: "different_people" });

    assert.equal(services.grants.size, 0);
    assert.equal(store.saved, null);
    await until(() => pages.length);
    assert.match(pages[0].text, /not completed/);
  });

  it("compares email addresses without their case", async () => {
    services.people.keycloak = "Alice@Corp.test";
    assert.equal((await run()).email, "alice@corp.test");
  });

  it("ends the browser's session first for a different account", async () => {
    await run({ differentAccount: true });
    const paths = services.requests.map((request) => request.path);
    assert.ok(paths[0].endsWith("/logout"));
    assert.equal(paths[1], "/auth/login");
  });

  it("can be canceled halfway and started again", async () => {
    services.answers["/keycloak/auth"] = () => {}; // The person closes the tab here.
    const canceled = new AbortController();
    const first = run({ signal: canceled.signal });
    await until(() => services.count("/openid-connect/auth"));
    canceled.abort();

    await assert.rejects(first, { code: "canceled" });
    assert.equal(services.grants.size, 0);
    assert.equal(store.saved, null);

    delete services.answers["/keycloak/auth"];
    assert.equal((await run()).email, "alice@corp.test");
  });

  it("undoes an exchange that ends after the person canceled", async () => {
    let answer;
    services.answers["/auth/native-token"] = ({ json }) => {
      services.grants.set("late", "alice@corp.test");
      answer = () => json(200, { token: "t", user_id: "a", expires_in: 1, refresh_token: "late" });
    };
    const canceled = new AbortController();
    const first = run({ signal: canceled.signal });
    await until(() => answer);
    canceled.abort();
    await assert.rejects(first, { code: "canceled" });

    answer();

    await until(() => services.grants.size === 0);
  });

  it("ends when nobody finishes it", async () => {
    await assert.rejects(run({ openExternal: async () => {}, timeoutMs: 50 }), {
      code: "timed_out",
    });
  });

  it("gives the server's reason for a refusal", async () => {
    services.answers["/auth/login"] = ({ redirect, query }) =>
      redirect(query.native_redirect_uri, {
        state: query.native_state,
        error: "access_denied",
        error_description: "Not in this organisation",
      });

    await assert.rejects(run(), { code: "refused", description: "Not in this organisation" });
  });

  it("reports a failed exchange, and undoes what came before", async () => {
    services.answers["/keycloak/token"] = ({ json }) => json(503, {});
    await assert.rejects(run(), { code: "network" });
    assert.equal(services.grants.size, 0);
  });

  it("reports a browser that can't be opened", async () => {
    const openExternal = async () => {
      throw new Error("none");
    };
    await assert.rejects(run({ openExternal }), { code: "no_browser" });
  });

  it("ignores requests that aren't the callback it waits for", async () => {
    const statuses = [];
    const result = await run({
      openExternal: async (url) => {
        const callback = new URL(url).searchParams.get("native_redirect_uri");
        for (const extra of ["?code=x&state=wrong", "?code=x", "/other"]) {
          statuses.push((await fetch(callback + extra)).status);
        }
        await browser(pages)(url);
      },
    });
    assert.deepEqual(statuses, [400, 400, 404]);
    assert.equal(result.email, "alice@corp.test");
  });

  it("shows nothing of a refusal's text in the browser", async () => {
    services.answers["/auth/login"] = ({ redirect, query }) =>
      redirect(query.native_redirect_uri, {
        state: query.native_state,
        error: "x",
        error_description: "<script>",
      });
    await assert.rejects(run());
    await until(() => pages.length);
    assert.doesNotMatch(pages[0].text, /<script>/);
  });
});

async function until(check) {
  const deadline = Date.now() + 5000;
  while (!check()) {
    assert.ok(Date.now() < deadline, "It didn't happen.");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}
