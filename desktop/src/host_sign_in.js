// The host's session, in the file where the ``omnigent`` program looks for it.
// Same form as ``store_token`` in Omnigent's cli_auth.py. Only use this while no host runs:
// a host renews its session in this file.

"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { randomUUID } = require("node:crypto");

const FILE = "auth_tokens.json";
const nameOf = (serverUrl) => serverUrl.replace(/\/+$/, "");

/** ``dataDir`` is what the host gets as ``OMNIGENT_DATA_DIR``. */
function writeHostSignIn(dataDir, serverUrl, host, now = Date.now) {
  const entries = read(dataDir);
  entries[nameOf(serverUrl)] = {
    token: host.token,
    user_id: host.userId,
    expires_at: now() / 1000 + host.expiresIn,
    refresh_token: host.refreshToken,
  };
  write(dataDir, entries);
}

/** Removes the host's session and returns its refresh token, or null if there is none. */
function takeHostSignIn(dataDir, serverUrl) {
  const entries = read(dataDir);
  const entry = entries[nameOf(serverUrl)];
  if (!entry) return null;
  delete entries[nameOf(serverUrl)];
  write(dataDir, entries);
  return entry.refresh_token ?? null;
}

function read(dataDir) {
  try {
    const entries = JSON.parse(fs.readFileSync(path.join(dataDir, FILE), "utf8"));
    return entries && typeof entries === "object" && !Array.isArray(entries) ? entries : {};
  } catch {
    return {};
  }
}

function write(dataDir, entries) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const draft = path.join(dataDir, `.${FILE}.${randomUUID()}.tmp`);
  try {
    fs.writeFileSync(draft, JSON.stringify(entries, null, 2), { mode: 0o600, flush: true });
    fs.renameSync(draft, path.join(dataDir, FILE));
  } catch (error) {
    fs.rmSync(draft, { force: true });
    throw error;
  }
}

module.exports = { takeHostSignIn, writeHostSignIn };
