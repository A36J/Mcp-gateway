// Connects the session to Electron and to Omnigent's desktop app.

"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { app, dialog, ipcMain, safeStorage, session: electronSession, shell } = require("electron");

const { createAppSession } = require("./app_session");
const { createConnectorProcess } = require("./connector_process");
const credentials = require("./credentials");
const { prepareEnvironment, writeProvider } = require("./host_settings");
const { takeHostSignIn, writeHostSignIn } = require("./host_sign_in");
const { revokeAtServer, signIn } = require("./joined_sign_in");
const { createKeycloak } = require("./keycloak");
const { createSecureStore } = require("./secure_store");

const REACH_MS = 5_000;
/** A window whose page failed to load isn't sent there again sooner. */
const SAME_FAILURE_MS = 5_000;

const QUESTIONS = { sign_in: "Sign in again", different_account: "Use a different account" };

let session = null;

function readConfig() {
  const file =
    (!app.isPackaged && process.env.GATEWAY_APP_CONFIG) ||
    path.join(process.resourcesPath, "app-config.json");
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

/** ``omnigent`` has the parts of Omnigent's main.js that this needs. */
function start(omnigent) {
  const config = readConfig();
  const { serverUrl } = config;
  const folder = path.join(app.getPath("userData"), "gateway");
  const dataDir = path.join(folder, "data");
  const store = (name) => createSecureStore(path.join(folder, name), safeStorage);
  prepareEnvironment(process.env, { folder, ...config });

  // The first screen comes first: it opens the chat once everything runs.
  const settings = omnigent.loadSettings();
  delete settings.server_url;
  omnigent.saveSettings({ ...settings, omnigent_path: config.omnigent });

  const keycloak = createKeycloak({
    issuer: config.issuer,
    clientId: config.clientId,
    store: store("sign-in"),
  });
  const connector = createConnectorProcess({
    command: config.connector,
    gatewayUrl: config.gatewayUrl,
    name: os.hostname(),
    identityToken: async () => {
      try {
        return await session.identityToken();
      } catch (error) {
        if (error.code === "sign_in_needed") offerSignIn();
        throw error;
      }
    },
    address: store("connector-address"),
    onAddress({ url, token }) {
      process.env.GATEWAY_URL = url;
      process.env.GATEWAY_TOKEN = token;
      writeProvider(folder, url, config.model);
    },
  });

  session = createAppSession({
    keycloak,
    connector,
    windowGrant: store("window-sign-in"),
    signIn: (options) =>
      signIn({ ...options, serverUrl, keycloak, openExternal: (url) => shell.openExternal(url) }),
    revokeAtServer: (refreshToken) => revokeAtServer(serverUrl, refreshToken),
    host: {
      async start() {
        const result = await omnigent.serverManager.ensureHostConnected(
          omnigent.resolvedCliPath(),
          serverUrl,
        );
        if (!result.ok) throw new Error(`the host didn't start: ${result.error}`);
      },
      async stop() {
        if (omnigent.serverManager.ownsLiveHost(hostKey(serverUrl))) {
          await omnigent.serverManager.disconnectHost(omnigent.resolvedCliPath(), serverUrl);
        }
      },
      isRunning: () => omnigent.serverManager.ownsLiveHost(hostKey(serverUrl)),
      saveSignIn: (host) => writeHostSignIn(dataDir, serverUrl, host),
      takeSignIn: () => takeHostSignIn(dataDir, serverUrl),
    },
    async forgetWindow() {
      await electronSession.defaultSession.clearStorageData({ origin: new URL(serverUrl).origin });
      for (const win of omnigent.mainWindows()) {
        if (!onFirstScreen(win)) void omnigent.loadSetupPage(win);
      }
    },
    async serverIsReachable() {
      try {
        const answer = await fetch(`${hostKey(serverUrl)}/.well-known/omnigent.json`, {
          signal: AbortSignal.timeout(REACH_MS),
        });
        return answer.ok;
      } catch {
        return false;
      }
    },
    onState: (state) => setImmediate(show, state),
  });
  credentials.use(session);

  // --- What the person sees ---

  const onFirstScreen = (win) => omnigent.isSetupPageUrl(win.webContents.getURL());
  const openedAt = new WeakMap();
  let asking = false;

  function show(state) {
    if (state !== session.state()) return; // A newer one follows.
    const windows = omnigent.mainWindows();
    for (const win of windows.filter(onFirstScreen)) {
      win.webContents.send("gateway:state", state);
      if (state.name === "ready") openChat(win);
    }
    if (state.name === "ready") {
      omnigent.saveSettings({ ...omnigent.loadSettings(), server_url: serverUrl });
    }
    if (state.name === "sign_in_again") offerSignIn();
  }

  function openChat(win) {
    const wait = (openedAt.get(win) ?? -Infinity) + SAME_FAILURE_MS - Date.now();
    if (wait > 0) {
      setTimeout(() => {
        // The start looks at the server and the sign-in again, and says what is wrong.
        if (!win.isDestroyed() && onFirstScreen(win) && session.state().name === "ready") {
          openedAt.delete(win);
          void session.open();
        }
      }, wait);
      return;
    }
    openedAt.set(win, Date.now());
    // A failure brings the window back to the first screen, which asks again.
    omnigent.loadServerUrl(win, serverUrl).catch(() => {});
  }

  /** With a chat open, the sign-in is offered in front of it, and the chat stays. */
  async function offerSignIn() {
    const win = omnigent.mainWindows().find((candidate) => !onFirstScreen(candidate));
    const { name, message, actions } = session.state();
    if (!win || asking || name !== "sign_in_again") return;
    asking = true;
    try {
      const { response } = await dialog.showMessageBox(win, {
        type: "info",
        message,
        buttons: [...actions.map((action) => QUESTIONS[action]), "Not now"],
        cancelId: actions.length,
        noLink: true,
      });
      if (actions[response]) void session.act(actions[response]);
    } finally {
      asking = false;
    }
  }

  const fromFirstScreen = (event) => {
    if (!omnigent.isSetupPageSender(event)) throw new Error("Only for the app's first screen.");
  };
  ipcMain.handle("gateway:state", (event) => {
    fromFirstScreen(event);
    setImmediate(show, session.state());
    return session.state();
  });
  ipcMain.handle("gateway:act", (event, action) => {
    fromFirstScreen(event);
    return session.act(action);
  });

  void session.open();
}

const hostKey = (serverUrl) => serverUrl.replace(/\/+$/, "");

module.exports = { start, stop: () => session?.close() };
