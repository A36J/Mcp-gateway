"use strict";

const { afterEach, beforeEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { takeHostSignIn, writeHostSignIn } = require("../src/host_sign_in");

const HOST = { token: "t", refreshToken: "r", userId: "alice@corp.test", expiresIn: 100 };

describe("the host's sign-in", () => {
  let folder, file;
  beforeEach(() => {
    folder = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "host-")), "data");
    file = path.join(folder, "auth_tokens.json");
  });
  afterEach(() => fs.rmSync(path.dirname(folder), { recursive: true }));
  const read = () => JSON.parse(fs.readFileSync(file, "utf8"));

  it("is written as Omnigent does", () => {
    writeHostSignIn(folder, "https://chat.corp.test/", HOST, () => 5000);
    assert.deepEqual(read(), {
      "https://chat.corp.test": {
        token: "t",
        user_id: "alice@corp.test",
        expires_at: 105,
        refresh_token: "r",
      },
    });
    assert.deepEqual(fs.readdirSync(folder), ["auth_tokens.json"]);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      assert.equal(fs.statSync(folder).mode & 0o777, 0o700);
    }
  });

  it("leaves other servers' entries", () => {
    fs.mkdirSync(folder);
    fs.writeFileSync(file, '{"https://other.test":{"token":"o"}}');
    writeHostSignIn(folder, "https://chat.corp.test", HOST);
    assert.deepEqual(Object.keys(read()).sort(), ["https://chat.corp.test", "https://other.test"]);
    assert.equal(takeHostSignIn(folder, "https://chat.corp.test"), "r");
    assert.deepEqual(read(), { "https://other.test": { token: "o" } });
  });

  it("replaces an unreadable file, and has nothing to take without one", () => {
    assert.equal(takeHostSignIn(folder, "https://chat.corp.test"), null);
    fs.mkdirSync(folder);
    for (const broken of ["{", "[]", "null"]) {
      fs.writeFileSync(file, broken);
      writeHostSignIn(folder, "https://chat.corp.test", HOST);
      assert.equal(takeHostSignIn(folder, "https://chat.corp.test"), "r");
    }
  });
});
