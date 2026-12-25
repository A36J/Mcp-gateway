"use strict";

const { afterEach, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { prepareEnvironment, useFolder, writeProvider } = require("../src/host_settings");
const { allFolders, folderOf, mayHaveHost } = require("../src/people");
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
    prepareEnvironment(env, { piLauncher: "/pi", piEntry: "/entry" });
    assert.equal(env.PATH, "/bin");
    assert.equal(env.ANTHROPIC_API_KEY, undefined);
    assert.equal(env.GATEWAY_TOKEN, undefined);
    assert.equal(env.OMNIGENT_DATA_DIR, undefined);
    useFolder(env, folder);
    assert.equal(env.OMNIGENT_DATA_DIR, path.join(folder, "data"));
    assert.equal(env.OMNIGENT_CONFIG_HOME, path.join(folder, "config"));
    assert.equal(env.NO_PROXY, "corp.test,127.0.0.1");
  });

  it("writes the provider, and later keeps what Omnigent has added", () => {
    const file = path.join(folder, "config", "config.yaml");
    const read = () => JSON.parse(fs.readFileSync(file, "utf8"));
    writeProvider(folder, "http://127.0.0.1:4000", "model", JSON.parse);
    fs.writeFileSync(file, JSON.stringify({ ...read(), host: { host_id: "abc" } }));
    writeProvider(folder, "http://127.0.0.1:4001", "newer", JSON.parse);
    assert.deepEqual(read().host, { host_id: "abc" });
    const { anthropic } = read().providers.gateway;
    assert.equal(anthropic.base_url, "http://127.0.0.1:4001/anthropic");
    assert.equal(anthropic.models.default, "newer");
  });

  it("replaces unreadable settings", () => {
    fs.mkdirSync(path.join(folder, "config"));
    fs.writeFileSync(path.join(folder, "config", "config.yaml"), "{damaged");
    writeProvider(folder, "http://127.0.0.1:4000", "model", JSON.parse);
    assert.match(fs.readFileSync(path.join(folder, "config", "config.yaml"), "utf8"), /4000/);
  });
});

describe("the people on one computer account", () => {
  it("each have a folder, whose name doesn't tell who they are", () => {
    assert.deepEqual(allFolders(folder), []);
    const alice = folderOf(folder, "issuer alice");
    assert.notEqual(alice, folderOf(folder, "issuer bob"));
    assert.ok(!path.basename(alice).includes("alice"));
    fs.mkdirSync(alice, { recursive: true });
    assert.deepEqual(allFolders(folder), [alice]);
  });

  it("may have a host that outlived the app", () => {
    const daemons = path.join(folder, "data", "daemons");
    assert.equal(mayHaveHost(folder), false);
    fs.mkdirSync(daemons, { recursive: true });
    const record = path.join(daemons, "a.json");
    fs.writeFileSync(record, "damaged");
    assert.equal(mayHaveHost(folder), false);
    fs.writeFileSync(record, JSON.stringify({ pid: 2 ** 30 }));
    assert.equal(mayHaveHost(folder), false);
    fs.writeFileSync(record, JSON.stringify({ pid: process.pid }));
    assert.equal(mayHaveHost(folder), true);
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
