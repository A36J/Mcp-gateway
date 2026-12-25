// One value, encrypted by the operating system for this person's account.

"use strict";

const fs = require("node:fs");
const path = require("node:path");

/**
 * Without encryption, a value is only kept until the app closes: a sign-in in plain text
 * would be worse than signing in again.
 *
 * @param {string} file
 * @param {{ isEncryptionAvailable(): boolean, encryptString(text: string): Buffer,
 *   decryptString(data: Buffer): string }} safeStorage Electron's.
 */
function createSecureStore(file, safeStorage) {
  let value; // Undefined until it is first asked for.

  function read() {
    try {
      return JSON.parse(safeStorage.decryptString(fs.readFileSync(file)));
    } catch {
      return null; // There is none, or it comes from another account or computer.
    }
  }

  return {
    load() {
      if (value === undefined) value = read();
      return value;
    },
    save(next) {
      value = next;
      if (!safeStorage.isEncryptionAvailable()) {
        console.warn("[gateway] This computer can't encrypt, so nothing is saved.");
        return;
      }
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const draft = `${file}.tmp`;
      fs.writeFileSync(draft, safeStorage.encryptString(JSON.stringify(next)), {
        mode: 0o600,
        flush: true,
      });
      fs.renameSync(draft, file);
    },
    remove() {
      value = null;
      fs.rmSync(file, { force: true });
    },
  };
}

module.exports = { createSecureStore };
