// What the programs that the app starts need to know. trial/runner.py is the same for tests.

"use strict";

const fs = require("node:fs");
const path = require("node:path");

const BASE_URL = /http:\/\/127\.0\.0\.1:\d+\/anthropic/;
// Settings that would lead the agent past the gateway or to another Omnigent's files.
const FOREIGN = /^(ANTHROPIC|OPENAI|OMNIGENT|PI|GATEWAY)_/i;

/** Changes ``env``, which every program the app starts inherits. */
function prepareEnvironment(env, { folder, piLauncher, piEntry }) {
  for (const name of Object.keys(env)) if (FOREIGN.test(name)) delete env[name];
  const local = [env.no_proxy ?? env.NO_PROXY, "127.0.0.1"].filter(Boolean).join(",");
  Object.assign(env, {
    OMNIGENT_CONFIG_HOME: path.join(folder, "config"),
    OMNIGENT_DATA_DIR: path.join(folder, "data"),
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

/** Points Omnigent's model provider at the connector, and keeps its other settings. */
function writeProvider(folder, connectorUrl, model) {
  const file = path.join(folder, "config", "config.yaml");
  const baseUrl = `${connectorUrl}/anthropic`;
  let text = null;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  if (text && BASE_URL.test(text)) {
    // Omnigent has added this computer's ID, which must stay.
    text = text.replace(BASE_URL, baseUrl);
  } else {
    const gateway = {
      kind: "gateway",
      default: ["anthropic", "pi"],
      anthropic: {
        base_url: baseUrl,
        api_key_ref: "env:GATEWAY_TOKEN",
        models: { default: model },
      },
    };
    text = JSON.stringify({ providers: { gateway } }, null, 2); // Which is YAML too.
  }
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, text);
}

module.exports = { prepareEnvironment, writeProvider };
