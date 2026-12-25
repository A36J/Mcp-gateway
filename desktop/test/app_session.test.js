"use strict";

const { beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { createAppSession } = require("../src/app_session");
const { memoryStore } = require("./fakes");

const ALICE = { email: "alice@corp.test", person: "issuer alice" };
const BOB = { email: "bob@corp.test", person: "issuer bob" };

const failure = (code, extra) => Object.assign(new Error(code), { code, ...extra });

describe("the app", () => {
  let world, session;

  /** All the parts around the session, which note what they are told. */
  function makeWorld() {
    const w = {
      log: [],
      states: [],
      who: null, // Signed in at Keycloak.
      next: ALICE, // Who signs in next in the browser.
      signInFails: null,
      check: { message: null, offline: false },
      reachable: true,
      hostRuns: false,
      hostToken: null,
      count: 0,
      windowGrant: memoryStore(),
      token: async () => "access",
    };
    w.keycloak = {
      who: () => w.who,
      accessToken: () => w.token(),
      signOut: async () => {
        w.log.push("keycloak signed out");
        w.who = null;
        return w.keycloakConfirms ?? true;
      },
    };
    w.signIn = async ({ signal, differentAccount }) => {
      w.log.push(differentAccount ? "browser, different account" : "browser");
      if (w.hold) await w.hold;
      if (signal.aborted) throw failure("canceled");
      if (w.signInFails) throw w.signInFails;
      w.who = w.next;
      w.count += 1;
      return {
        ...w.next,
        window: { refreshToken: `window-${w.count}` },
        host: { refreshToken: `host-${w.count}` },
      };
    };
    w.revokeAtServer = async (token) => {
      w.log.push(`revoked ${token}`);
      return true;
    };
    w.connector = {
      start: async (person) => {
        if (w.connectorFails) throw failure("connector");
        w.log.push(`connector for ${person}`);
      },
      check: async () => w.check,
      signOut: async () => {
        w.log.push("key deleted");
        return w.keyWarning ?? null;
      },
      stop: async () => w.log.push("connector stopped"),
    };
    w.host = {
      start: async () => {
        w.hostRuns = true;
        w.log.push("host started");
      },
      stop: async () => {
        if (w.hostRuns) w.log.push("host stopped");
        w.hostRuns = false;
      },
      isRunning: () => w.hostRuns,
      saveSignIn: (_person, host) => {
        if (w.saveFails) throw new Error("disk full");
        w.hostToken = host.refreshToken;
      },
      takeSignIns: () => {
        const tokens = [w.hostToken].filter(Boolean);
        w.hostToken = null;
        return tokens;
      },
    };
    w.forgetWindow = async () => w.log.push("window forgotten");
    w.serverIsReachable = async () => w.reachable;
    w.onState = (state) => w.states.push(state.name);
    return w;
  }

  beforeEach(() => {
    world = makeWorld();
    session = createAppSession({ ...world, retryMs: 5 });
  });

  async function signedIn() {
    await session.open();
    await session.act("sign_in");
    assert.equal(session.state().name, "ready");
    world.log.length = 0;
    world.states.length = 0;
  }

  async function until(name) {
    const deadline = Date.now() + 2000;
    while (session.state().name !== name) {
      assert.ok(Date.now() < deadline, `still ${session.state().name}`);
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
  }

  it("starts the connector, then the host, then the window, after one sign-in", async () => {
    await session.open();
    assert.deepEqual(session.state().actions, ["sign_in"]);

    await session.act("sign_in");

    assert.deepEqual(world.states, ["starting", "signed_out", "signing_in", "starting", "ready"]);
    assert.deepEqual(world.log, [
      "browser",
      "window forgotten",
      "connector for issuer alice",
      "host started",
    ]);
    assert.equal(session.windowToken(), "window-1");
    assert.equal(world.hostToken, "host-1");
  });

  it("needs no browser after a restart", async () => {
    await signedIn();
    const again = createAppSession({ ...world, retryMs: 5 });
    await again.open();
    assert.equal(again.state().name, "ready");
    assert.ok(!world.log.includes("browser"));
  });

  // The rows of the error table in the approved plan.

  for (const missing of ["role", "access profile"]) {
    it(`says that the ${missing} is missing, and can try again`, async () => {
      const message = `Your account has no ${missing} on the gateway. Ask your administrator for one.`;
      world.check = { message, offline: false };
      await session.open();
      await session.act("sign_in");

      assert.equal(session.state().name, "no_access");
      assert.equal(session.state().message, message);
      assert.ok(!world.log.includes("host started"));

      world.check = { message: null, offline: false };
      await session.act("try_again");
      assert.equal(session.state().name, "ready");
      assert.equal(world.log.filter((entry) => entry === "browser").length, 1);
    });
  }

  it("offers to sign in again when the sign-in has ended, and keeps the chat open", async () => {
    await signedIn();
    world.token = async () => {
      world.who = null;
      throw failure("sign_in_needed");
    };
    await assert.rejects(session.identityToken(ALICE.person), { code: "sign_in_needed" });

    assert.equal(session.state().name, "sign_in_again");
    assert.ok(session.state().actions.includes("sign_in"));
    assert.deepEqual(world.log, []); // Nothing was stopped.
    assert.equal(world.hostRuns, true);
  });

  it("goes on with the same agents after signing in again", async () => {
    await signedIn();
    world.token = async () => {
      world.who = null;
      throw failure("sign_in_needed");
    };
    await session.identityToken(ALICE.person).catch(() => {});

    await session.act("sign_in");

    assert.equal(session.state().name, "ready");
    assert.ok(!world.log.includes("host stopped"));
    assert.ok(!world.log.includes("window forgotten"));
    assert.equal(world.hostToken, "host-1");
    // The one that isn't used, and the window's old one.
    assert.deepEqual(world.log.filter((entry) => entry.startsWith("revoked")).sort(), [
      "revoked host-2",
      "revoked window-1",
    ]);
  });

  it("opens the chat with the gateway offline, where the connector's error shows", async () => {
    world.check = { message: "Can't reach the gateway", offline: true };
    await session.open();
    await session.act("sign_in");
    assert.equal(session.state().name, "ready");
  });

  it("says that the server can't be reached, and opens by itself once it can", async () => {
    await signedIn();
    world.reachable = false;
    await session.open();
    assert.equal(session.state().name, "server_offline");
    assert.match(session.state().message, /Can't reach the server/);

    world.reachable = true;
    await until("ready");
  });

  it("lets the person use a different account", async () => {
    world.check = { message: "Your account has no role", offline: false };
    await session.open();
    await session.act("sign_in");
    world.check = { message: null, offline: false };
    world.next = BOB;
    world.log.length = 0;

    await session.act("different_account");

    assert.equal(session.state().name, "ready");
    assert.ok(world.log.includes("browser, different account"));
    assert.ok(world.log.includes("connector for issuer bob"));
    assert.ok(world.log.includes("revoked host-1"));
    assert.equal(world.hostToken, "host-2");
  });

  it("restarts the host for another person", async () => {
    await signedIn();
    world.token = async () => {
      throw failure("sign_in_needed");
    };
    await session.identityToken(ALICE.person).catch(() => {});
    world.next = BOB;
    await session.act("different_account");
    assert.ok(world.log.indexOf("host stopped") < world.log.indexOf("host started"));
    // Or the window would go on showing the first person's chats.
    assert.ok(world.log.includes("window forgotten"));
    assert.equal(world.hostToken, "host-2");
  });

  // Failures of the sign-in itself.

  for (const [code, text] of [
    ["different_people", /different people/],
    ["timed_out", /too long/],
    ["network", /connection/],
    ["no_browser", /browser/],
    ["refused", /administrator/],
  ]) {
    it(`explains a sign-in that failed: ${code}`, async () => {
      await session.open();
      world.signInFails = failure(code);
      await session.act("sign_in");
      assert.equal(session.state().name, "signed_out");
      assert.match(session.state().message, text);
      assert.deepEqual(session.state().actions, ["sign_in"]);
    });
  }

  it("shows the server's own reason for a refusal", async () => {
    await session.open();
    world.signInFails = failure("refused", { description: "Not in this organisation" });
    await session.act("sign_in");
    assert.match(session.state().message, /Not in this organisation/);
  });

  it("can cancel a sign-in and start another", async () => {
    await session.open();
    const { promise, resolve } = Promise.withResolvers();
    world.hold = promise;
    const first = session.act("sign_in");
    assert.equal(session.state().name, "signing_in");
    await session.act("cancel");
    resolve();
    await first;
    assert.equal(session.state().name, "signed_out");

    world.hold = null;
    await session.act("sign_in");
    assert.equal(session.state().name, "ready");
  });

  it("offers another try when a part of the app doesn't start", async () => {
    world.connectorFails = true;
    await session.open();
    await session.act("sign_in");
    assert.match(session.state().message, /didn't start/);
    world.connectorFails = false;
    await session.act("try_again");
    assert.equal(session.state().name, "ready");
  });

  it("asks for a sign-in when the server ended the window's", async () => {
    await signedIn();
    session.windowTokenRefused("an older one");
    assert.equal(session.windowToken(), "window-1");
    session.windowTokenRefused("window-1");
    assert.throws(() => session.windowToken(), { code: "sign_in_needed" });
    await session.open();
    assert.equal(session.state().name, "sign_in_again");
  });

  // Signing out.

  it("stops the agents, deletes the key and ends all three sign-ins", async () => {
    await signedIn();
    await session.signOut();
    assert.equal(session.state().name, "signed_out");
    assert.deepEqual(world.log.slice(0, 2), ["window forgotten", "host stopped"]);
    assert.ok(world.log.indexOf("key deleted") < world.log.indexOf("keycloak signed out"));
    assert.ok(world.log.includes("revoked window-1"));
    assert.ok(world.log.includes("revoked host-1"));
    assert.equal(world.windowGrant.saved, null);
    assert.equal(world.hostToken, null);
  });

  it("signs out with the gateway or Keycloak offline, and says what is left", async () => {
    await signedIn();
    world.keyWarning = "The key may still work until 2027-01-01 10:00 UTC.";
    world.keycloakConfirms = false;
    await session.signOut();
    assert.match(session.state().message, /until 2027-01-01/);
    assert.match(session.state().message, /couldn't be ended/);
    assert.deepEqual(session.state().actions, ["sign_in"]);
  });

  it("doesn't open the window after a sign-out during the start", async () => {
    await signedIn();
    const { promise, resolve } = Promise.withResolvers();
    world.connector.check = () => promise;
    const opening = session.open();
    await new Promise((done) => setImmediate(done));
    await session.signOut();
    resolve({ message: null, offline: false });
    await opening;
    assert.equal(session.state().name, "signed_out");
  });

  it("starts no host after a sign-out while it looks at the server", async () => {
    await signedIn();
    const { promise, resolve } = Promise.withResolvers();
    world.serverIsReachable = () => promise;
    session = createAppSession({ ...world, retryMs: 5 });
    const opening = session.open();
    await new Promise((done) => setImmediate(done));
    await session.signOut();
    resolve(true);
    await opening;
    assert.equal(session.state().name, "signed_out");
    assert.equal(world.hostRuns, false);
  });

  it("stops a host that was starting during the sign-out", async () => {
    await signedIn();
    world.hostRuns = false;
    const { promise, resolve } = Promise.withResolvers();
    world.host.start = async () => {
      await promise;
      world.hostRuns = true;
    };
    const opening = session.open();
    await new Promise((done) => setImmediate(done));
    await session.signOut();
    resolve();
    await opening;
    assert.equal(world.hostRuns, false);
  });

  it("gives nobody another person's token", async () => {
    await signedIn();
    world.who = BOB; // Has just signed in, and Alice's agents are still at work.
    await assert.rejects(session.identityToken(ALICE.person), { code: "sign_in_needed" });
    assert.equal(session.state().name, "ready");
    assert.equal(await session.identityToken(BOB.person), "access");
  });

  it("can open the browser again, and goes back when that is canceled too", async () => {
    await session.open();
    world.hold = new Promise(() => {});
    void session.act("sign_in");
    const { promise, resolve } = Promise.withResolvers();
    world.hold = promise;
    const second = session.act("open_browser");
    assert.equal(world.log.filter((entry) => entry === "browser").length, 2);
    await session.act("cancel");
    resolve();
    await second;
    assert.equal(session.state().name, "signed_out");
  });

  it("isn't stuck when the sign-in can't be saved", async () => {
    await session.open();
    world.saveFails = true;
    await session.act("sign_in");
    assert.deepEqual(session.state().actions, ["try_again", "different_account"]);
  });

  it("forgets the connector's address even if the connector doesn't start", async () => {
    await signedIn();
    world.connectorFails = true;
    await session.signOut();
    assert.ok(world.log.includes("key deleted"));
    assert.ok(world.log.includes("keycloak signed out"));
  });

  it("signs out as far as it can", async () => {
    await signedIn();
    world.host.stop = async () => {
      throw new Error("no answer");
    };
    await session.signOut();
    assert.equal(session.state().name, "signed_out");
    assert.match(session.state().message, /still on this computer/);
    assert.ok(world.log.includes("key deleted"));
    assert.ok(world.log.includes("keycloak signed out"));
  });

  it("stops the agents before the connector when the app ends", async () => {
    await signedIn();
    await session.close();
    assert.deepEqual(world.log, ["host stopped", "connector stopped"]);
  });

  it("ignores buttons that the screen doesn't show", async () => {
    await signedIn();
    await session.act("different_account");
    assert.deepEqual(world.log, []);
  });
});
