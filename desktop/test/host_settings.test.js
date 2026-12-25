"use strict";

const { afterEach, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { prepareEnvironment, writeProvider } = require("../src/host_settings");
const { createSecureStore } = require("../src/secure_store");

let folder;
beforeEach(() => {
  folder = fs.mkdtempSync(path.join(os.tmpdir(), "settings é "));
});
afterEach(() => fs.rmSync(folder, { recursive: true }));

describe("the settings for the host", () => {
  it("drops what would lead past the gateway", () => {
    const env = {
      PATH: "/bin",
      ANTHROPIC_API_KEY: "own",
      OMNIGENT_DATA_DIR: "/own",
      GATEWAY_TOKEN: "old",
      no_proxy: "corp.test",
    };
    prepareEnvironment(env, { folder, piLauncher: "/pi", piEntry: "/entry" });
    assert.equal(env.PATH, "/bin");
    assert.equal(env.ANTHROPIC_API_KEY, undefined);
    assert.equal(env.GATEWAY_TOKEN, undefined);
    assert.equal(env.OMNIGENT_DATA_DIR, path.join(folder, "data"));
    assert.equal(env.NO_PROXY, "corp.test,127.0.0.1");
  });

  it("writes the provider, and later changes only its address", () => {
    const file = path.join(folder, "config", "config.yaml");
    writeProvider(folder, "http://127.0.0.1:4000", "model");
    const { gateway } = JSON.parse(fs.readFileSync(file, "utf8")).providers;
    assert.equal(gateway.anthropic.base_url, "http://127.0.0.1:4000/anthropic");
    assert.equal(gateway.anthropic.models.default, "model");

    const own = "host:\n  host_id: abc\nx:\n  base_url: http://127.0.0.1:4000/anthropic\n";
    fs.writeFileSync(file, own); // As Omnigent rewrites it.
    writeProvider(folder, "http://127.0.0.1:4001", "model");
    assert.equal(fs.readFileSync(file, "utf8"), own.replace("4000", "4001"));
  });
});

describe("the secure store", () => {
  const cipher = (available) => ({
    isEncryptionAvailable: () => available,
    encryptString: (text) => Buffer.from(text).reverse(),
    decryptString: (data) => Buffer.from(data).reverse().toString(),
  });

  it("keeps an encrypted value until it is removed", () => {
    const file = path.join(folder, "deep", "value");
    createSecureStore(file, cipher(true)).save({ refreshToken: "secret" });
    assert.ok(!fs.readFileSync(file, "utf8").includes("secret"));
    const again = createSecureStore(file, cipher(true));
    assert.deepEqual(again.load(), { refreshToken: "secret" });
    again.remove();
    assert.equal(again.load(), null);
    assert.equal(createSecureStore(file, cipher(true)).load(), null);
  });

  it("never writes plain text", () => {
    const file = path.join(folder, "value");
    const store = createSecureStore(file, cipher(false));
    store.save({ refreshToken: "secret" });
    assert.deepEqual(store.load(), { refreshToken: "secret" });
    assert.ok(!fs.existsSync(file));
  });

  it("reads a damaged file as nothing", () => {
    const file = path.join(folder, "value");
    fs.writeFileSync(file, "damaged");
    assert.equal(createSecureStore(file, cipher(true)).load(), null);
  });
});
