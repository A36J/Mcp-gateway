"use strict";

const { afterEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const { createConnectorProcess } = require("../src/connector_process");
const { memoryStore } = require("./fakes");

const FAKE = path.join(__dirname, "fake_connector.js");

describe("the connector's process", () => {
  let connector, addresses, address, token;

  function make(...args) {
    addresses = [];
    token = async (person) => `identity of ${person}`;
    connector = createConnectorProcess({
      command: [process.execPath, FAKE, ...args],
      gatewayUrl: "https://gateway.test",
      name: "Laptop",
      identityToken: (person) => token(person),
      addressOf: () => address,
      onAddress: (found) => addresses.push(found),
      pauseMs: 10,
    });
  }
  address = memoryStore();
  afterEach(async () => {
    await connector.stop();
    address = memoryStore();
  });

  it("starts once per person and answers for the sign-in", async () => {
    make();
    await connector.start("alice");
    await connector.start("alice");
    assert.deepEqual(addresses, [{ url: "http://127.0.0.1:4000", token: "new", person: "alice" }]);
    assert.deepEqual(address.saved, { port: 4000, token: "new" });
    const { message } = await connector.check();
    assert.deepEqual(JSON.parse(message), { id: 7, token: "identity of alice" });
  });

  it("tells an ended sign-in from one that can't be checked now", async () => {
    make();
    await connector.start("alice");
    token = async () => {
      throw Object.assign(new Error(), { code: "sign_in_needed" });
    };
    assert.equal((await connector.check()).message, '{"id":7,"sign_in_needed":true}');
    token = async () => {
      throw Object.assign(new Error(), { code: "network" });
    };
    assert.equal((await connector.check()).message, '{"id":7,"unreachable":true}');
    token = async () => {
      throw new Error("something else");
    };
    assert.equal((await connector.check()).message, '{"id":7}');
  });

  it("comes back at the same address after a crash", async () => {
    make();
    await connector.start("alice");
    token = async () => "die";
    await assert.rejects(connector.check(), { code: "connector" });

    const deadline = Date.now() + 5000;
    while (addresses.length < 2) {
      assert.ok(Date.now() < deadline);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.deepEqual(addresses[1], addresses[0]);
  });

  it("takes another port when the last one is taken", async () => {
    address.saved = { port: 5000, token: "old" };
    make("5000");
    await connector.start("alice");
    assert.deepEqual(addresses, [{ url: "http://127.0.0.1:4000", token: "new", person: "alice" }]);
  });

  it("reports a program that isn't there", async () => {
    make();
    connector = createConnectorProcess({
      command: ["/nowhere/connector"],
      gatewayUrl: "",
      name: "",
      identityToken: (person) => token(person),
      addressOf: () => address,
      onAddress: () => {},
      pauseMs: 10,
    });
    await assert.rejects(connector.start("alice"), { code: "connector" });
  });

  it("signs out once and ends", async () => {
    make();
    await connector.start("alice");
    assert.equal(await connector.signOut(), "left");
    assert.equal(await connector.signOut(), null);
    assert.equal(address.saved, null); // Who comes next gets another token.
  });
});
