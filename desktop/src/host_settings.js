// What the programs that the app starts need to know. trial/runner.py is the same for tests.

"use strict";

const fs = require("node:fs");
const path = require("node:path");

// Settings that would lead the agent past the gateway or to another Omnigent's files.
const FOREIGN = /^(ANTHROPIC|OPENAI|OMNIGENT|PI|GATEWAY)_/i;

/** Changes ``env``, which every program the app starts inherits. */
function prepareEnvironment(env, { piLauncher, piEntry }) {
  for (const name of Object.keys(env)) if (FOREIGN.test(name)) delete env[name];
  const local = [env.no_proxy ?? env.NO_PROXY, "127.0.0.1"].filter(Boolean).join(",");
  Object.assign(env, {
    OMNIGENT_PI_PATH: piLauncher,
    GATEWAY_PI_ENTRY: piEntry,
    // Omnigent filters the environment of its agents. These may pass.
    OMNIGENT_RUNNER_ENV_PASSTHROUGH: "GATEWAY_PI_ENTRY,GATEWAY_URL,GATEWAY_TOKEN",
    OMNIGENT_NO_UPDATE_CHECK: "1",
    OMNIGENT_DISABLE_CATALOG_LOOKUP: "1",
    DO_NOT_TRACK: "1",
    PYTHONUTF8: "1",
    NO_PROXY: local,
    ...(process.platform !== "win32" && { no_proxy: local }),
  });
}

/** Has the programs that start from now on use ``folder`` for their settings and state. */
function useFolder(env, folder) {
  env.OMNIGENT_CONFIG_HOME = path.join(folder, "config");
  env.OMNIGENT_DATA_DIR = path.join(folder, "data");
}

/** Points Omnigent's model provider at the connector, and keeps its other settings. */
function writeProvider(folder, connectorUrl, model, readYaml) {
  const file = path.join(folder, "config", "config.yaml");
  let settings = null;
  try {
    settings = readYaml(fs.readFileSync(file, "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") console.warn("[gateway] The host's settings were unreadable.");
  }
  if (!settings || typeof settings !== "object") settings = {};
  // Omnigent has added this computer's ID, which must stay.
  settings.providers = {
    gateway: {
      kind: "gateway",
      default: ["anthropic", "pi"],
      anthropic: {
        base_url: `${connectorUrl}/anthropic`,
        api_key_ref: "env:GATEWAY_TOKEN",
        models: { default: model },
      },
    },
  };
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify(settings, null, 2)); // Which is YAML too.
}

module.exports = { prepareEnvironment, useFolder, writeProvider };
