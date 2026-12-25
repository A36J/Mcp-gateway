// Starts the built app for a test on Linux: without a keyring, and with the test's browser
// and answers.

"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { app, dialog, safeStorage, shell } = require("electron");

const { E2E_HOME, E2E_APP, GATEWAY_APP_CONFIG } = process.env;
const note = (file, text) => fs.appendFileSync(path.join(E2E_HOME, file), `${text}\n`);

app.whenReady().then(() => safeStorage.setUsePlainTextEncryption(true));
shell.openExternal = async (url) => note("opened", url);
// The test can't press buttons outside of a page, so it says beforehand which ones.
const ANSWERS = (process.env.E2E_ANSWERS ?? "").split("|");
dialog.showMessageBox = async (_window, { message, buttons }) => {
  note("questions", JSON.stringify({ message, buttons }));
  return { response: buttons.findIndex((button) => ANSWERS.includes(button)) };
};
// As if an administrator had ended the person's sign-in at Keycloak.
process.on("SIGUSR2", async () => {
  const { issuer, clientId } = JSON.parse(fs.readFileSync(GATEWAY_APP_CONFIG, "utf8"));
  const file = path.join(app.getPath("userData"), "gateway", "sign-in");
  const { refreshToken } = JSON.parse(safeStorage.decryptString(fs.readFileSync(file)));
  const form = new URLSearchParams({ client_id: clientId, token: refreshToken });
  await fetch(`${issuer}/protocol/openid-connect/revoke`, { method: "POST", body: form });
  note("ended", "yes");
});
require(path.join(E2E_APP, "src", "main.js"));
