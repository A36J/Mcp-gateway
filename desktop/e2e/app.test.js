// The built app in its real window, with a real Keycloak, gateway and central server.
//
//   python desktop/build.py $APP_SOURCE, then pnpm install in its web/electron
//   KEYCLOAK_HOME=… GATEWAY_BIN=… APP_SOURCE=… PYTHON=<the environment with Omnigent> \
//     BROWSER=<Chrome or Chromium> xvfb-run -a node --test desktop/e2e/app.test.js
//
// With SCREENSHOTS=<folder>, it keeps a picture of each screen.

"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { APP_SOURCE, PYTHON, BROWSER, KEYCLOAK_HOME, GATEWAY_BIN, SCREENSHOTS } = process.env;
const skip =
  APP_SOURCE && PYTHON && BROWSER && KEYCLOAK_HOME && GATEWAY_BIN
    ? false
    : "APP_SOURCE, PYTHON, BROWSER, KEYCLOAK_HOME or GATEWAY_BIN not set";

const CLIENT = path.join(__dirname, "..", "..");
const ELECTRON_APP = path.join(APP_SOURCE ?? "", "web", "electron");
const ALICE = "alice@trial.test";
const BOB = "bob@trial.test";
const CAROL = "carol@trial.test";
const COMPOSER = "textarea[placeholder]:not(.xterm-helper-textarea)";

let playwright;
let bench;
let benchProcess;

before(async () => {
  if (skip) return;
  playwright = require(path.join(ELECTRON_APP, "node_modules", "playwright"));
  benchProcess = spawn(PYTHON, ["-m", "desktop.e2e.bench"], {
    cwd: CLIENT,
    stdio: ["pipe", "pipe", "inherit"],
  });
  const [line] = await Promise.race([
    once(benchProcess.stdout, "data"),
    once(benchProcess, "exit").then(() => assert.fail("the bench didn't start")),
  ]);
  bench = JSON.parse(line);
});

after(async () => {
  if (!benchProcess || benchProcess.exitCode !== null) return;
  benchProcess.stdin.end();
  await once(benchProcess, "exit");
});

async function until(look, what, ms = 30_000) {
  const end = Date.now() + ms;
  for (;;) {
    const found = await look();
    if (found) return found;
    if (Date.now() > end) assert.fail(`waited too long for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/** One computer account: its files stay from one start of the app to the next. */
class Computer {
  constructor(t) {
    this.home = fs.mkdtempSync(path.join(os.tmpdir(), "app-e2e-"));
    this.visited = 0;
    const config = {
      ...bench,
      gatewayPassword: undefined,
      passwords: undefined,
      model: "claude-sonnet-4-6",
      omnigent: path.join(path.dirname(PYTHON), "omnigent"),
      connector: [PYTHON, path.join(__dirname, "run_connector.py")],
      piLauncher: path.join(path.dirname(PYTHON), "gateway-pi"),
      piEntry: path.join(
        CLIENT,
        "node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js",
      ),
    };
    fs.writeFileSync(path.join(this.home, "config.json"), JSON.stringify(config));
    t.after(async () => {
      if (!t.passed && this.window) await this.picture(`failed ${t.name}`).catch(() => {});
      await this.quit();
      await this.browser?.close();
      if (t.passed) fs.rmSync(this.home, { recursive: true, force: true, maxRetries: 5 });
      else console.error(`The app's files are in ${this.home}`);
    });
  }

  file(name) {
    const file = path.join(this.home, name);
    return fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  }

  async start() {
    const log = fs.openSync(path.join(this.home, "app.log"), "a");
    this.app = spawn(
      path.join(ELECTRON_APP, "node_modules", "electron", "dist", "electron"),
      [path.join(__dirname, "main.js"), "--no-sandbox", "--remote-debugging-port=0"],
      {
        stdio: ["ignore", log, "pipe"],
        env: {
          ...process.env,
          HOME: this.home,
          XDG_CONFIG_HOME: path.join(this.home, ".config"),
          PYTHONPATH: CLIENT,
          E2E_HOME: this.home,
          E2E_APP: ELECTRON_APP,
          E2E_ANSWERS: "Sign in again|Open the browser again",
          GATEWAY_APP_CONFIG: path.join(this.home, "config.json"),
        },
      },
    );
    this.gone = once(this.app, "exit");
    let output = "";
    this.app.stderr.on("data", (data) => {
      output += data;
      fs.writeSync(log, data);
    });
    const address = await until(
      () => output.match(/DevTools listening on (ws:\S+)/)?.[1],
      "the app's start",
    );
    // Connecting while the window is being made can hang, so it is tried again soon.
    const connection = await until(
      () => playwright.chromium.connectOverCDP(address, { timeout: 3_000 }).catch(() => null),
      "a connection to the app",
    );
    this.window = await until(
      () =>
        connection
          .contexts()
          .flatMap((context) => context.pages())
          .find((page) => /setup\/index|^http/.test(page.url())),
      "the app's window",
    );
  }

  async quit() {
    if (!this.app) return;
    this.app.kill("SIGTERM");
    const stopped = await Promise.race([
      this.gone.then(() => true),
      new Promise((resolve) => setTimeout(resolve, 12_000, false)),
    ]);
    if (!stopped) this.app.kill("SIGKILL");
    this.app = this.window = null;
    assert.ok(stopped, "the app didn't quit");
  }

  /** Command lines of what still runs from this computer account. */
  processes() {
    return fs.readdirSync("/proc").flatMap((pid) => {
      try {
        const environment = fs.readFileSync(`/proc/${Number(pid)}/environ`, "utf8");
        if (!environment.split("\0").includes(`E2E_HOME=${this.home}`)) return [];
        return [fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replaceAll("\0", " ")];
      } catch {
        return []; // Not a process, or gone meanwhile.
      }
    });
  }

  /** What the person does in the browser tab that the app opens. */
  async finishInBrowser(person, { signOutFirst = false } = {}) {
    const address = await until(
      () => this.file("opened").split("\n").filter(Boolean)[this.visited],
      "the browser to open",
    );
    this.visited += 1;
    this.browser ??= await playwright.chromium.launch({
      executablePath: BROWSER,
      args: ["--no-sandbox", "--no-proxy-server"],
    });
    this.profile ??= await this.browser.newContext();
    const tab = await this.profile.newPage();
    await tab.goto(address);
    if (signOutFirst) await tab.click("#kc-logout");
    if (person) {
      await tab.fill("#username", person);
      await tab.fill("#password", bench.passwords[person]);
      await tab.click("#kc-login");
    }
    await tab.waitForSelector("text=You're signed in");
    await tab.close();
  }

  press(button) {
    return this.window.click(`button:has-text("${button}")`);
  }

  async chatOpens() {
    await until(() => this.window.url().startsWith(bench.serverUrl), "the chat to open");
    // The folder shows once this computer is connected, and a message can only go then.
    await this.window.waitForSelector(`text=${path.basename(this.home)}`);
    await this.window.waitForSelector(COMPOSER);
  }

  async signIn(person) {
    await this.press("Sign in");
    await this.finishInBrowser(person);
    await this.chatOpens();
  }

  async signOut() {
    // The page goes away while it waits for the answer.
    this.window.evaluate(() => window.omnigentDesktop.signOutOfServer()).catch(() => {});
    await this.window.waitForSelector("text=You're signed out.");
  }

  agents() {
    return this.processes().filter((line) => /omnigent(\.| host)/.test(line));
  }

  person() {
    return until(
      async () => (await this.window.innerText("body")).match(/\w+@trial\.test/)?.[0],
      "the person's name",
    );
  }

  async say(text) {
    const composer = this.window.locator(COMPOSER).first();
    const shown = async () => (await this.window.innerText("body")).split(text).length;
    const before = await shown();
    // After a renewed sign-in the page loads again, and drops what was typed meanwhile.
    await until(async () => {
      if (!(await composer.inputValue())) await composer.fill(text);
      await composer.press("Enter");
      await this.window.waitForTimeout(1_000);
      return (await shown()) > before;
    }, "the message to be sent");
  }

  async answers() {
    return ((await this.window.innerText("body")).match(/DONE/g) ?? []).length;
  }

  async getsAnswer(text) {
    const had = await this.answers();
    await this.say(text);
    await until(async () => (await this.answers()) > had, "the answer");
  }

  async screen(title) {
    await this.window.waitForSelector(`h1:has-text("${title}")`);
    return this.window.innerText("main");
  }

  async picture(name) {
    if (!SCREENSHOTS) return;
    fs.mkdirSync(SCREENSHOTS, { recursive: true });
    await this.window.screenshot({ path: path.join(SCREENSHOTS, `${name}.png`) });
  }

  /** As if an administrator had ended the person's sign-in. */
  async endSignIn() {
    this.app.kill("SIGUSR2");
    await until(() => this.file("ended"), "the sign-in to end");
  }

  gatewayKeys() {
    return Object.values(JSON.parse(this.file("gateway-key.json") || "{}"));
  }
}

async function deleteAtGateway(key) {
  const headers = { Origin: bench.gatewayUrl, "Content-Type": "application/json" };
  const signedIn = await fetch(`${bench.gatewayUrl}/api/session/login`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "admin@trial.test", password: bench.gatewayPassword }),
  });
  headers.Cookie = signedIn.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0])
    .join("; ");
  const address = `${bench.gatewayUrl}/api/governance/virtual-keys/${key.id}`;
  assert.equal((await fetch(address, { method: "DELETE", headers })).status, 200);
}

test("one password gives a chat, and a restart needs no browser", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.screen("Welcome");
  await computer.picture("welcome");
  await computer.signIn(ALICE);
  await computer.getsAnswer("USE_ECHO");
  await computer.picture("chat");
  const chat = new URL(computer.window.url()).pathname;

  await computer.quit();
  await until(() => computer.processes().length === 0, "everything to stop", 10_000);

  await computer.start();
  await computer.chatOpens();
  assert.equal(await computer.person(), ALICE);
  assert.equal(computer.file("opened").trim().split("\n").length, 1);

  // An older chat still has the gateway's tools.
  await computer.window.click(`a[href*="${chat}"]`);
  await until(async () => (await computer.answers()) === 1, "the older chat");
  await computer.getsAnswer("USE_ECHO");
  await until(
    async () => /ECHO-OK[^]*ECHO-OK/.test(await computer.window.innerText("body")),
    "the tool's result",
  );
});

test("a command waits for the person's yes", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  await computer.say(`USE_SHELL echo yes > ${computer.home}/made.txt`);
  await computer.window.waitForSelector("text=/asks you to approve/");
  await computer.picture("approve");
  assert.equal(computer.file("made.txt"), "");
  await computer.press("Approve");
  await until(() => computer.file("made.txt") === "yes\n", "the command to run");
});

test("signing out leaves nothing, and only the app is signed out", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  assert.equal(computer.gatewayKeys().length, 1);

  await computer.signOut();
  await computer.picture("signed out");
  assert.deepEqual(computer.gatewayKeys(), []);
  await until(() => computer.agents().length === 0, "the agents to stop", 10_000);

  await computer.signIn(); // The browser still knows the person.
  assert.equal(await computer.person(), ALICE);
});

test("no access says so, and a different account can sign in", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.press("Sign in");
  await computer.finishInBrowser(CAROL);
  assert.match(await computer.screen("You can't chat yet"), /Ask your administrator/);
  await computer.picture("no access");
  await computer.press("Try again");
  await computer.screen("You can't chat yet");

  await computer.press("Use a different account");
  await computer.finishInBrowser(ALICE, { signOutFirst: true });
  await computer.chatOpens();
  assert.equal(await computer.person(), ALICE);
});

test("two people can share a computer account", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  await computer.getsAnswer("USE_ECHO");
  await computer.signOut();

  computer.profile = null; // Bob uses a browser that doesn't know Alice.
  await computer.signIn(BOB);
  assert.equal(await computer.person(), BOB);
  assert.equal(await computer.answers(), 0);
  await computer.getsAnswer("USE_ECHO");
  assert.equal(computer.gatewayKeys().length, 1);
});

test("signing out stops agents that outlived a killed app", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  await computer.getsAnswer("USE_ECHO");
  computer.app.kill("SIGKILL");
  await computer.gone;
  assert.ok(computer.agents().length > 0);

  await computer.start();
  await computer.chatOpens();
  await computer.signOut();
  await until(() => computer.agents().length === 0, "the agents to stop", 10_000);
});

test("an ended sign-in is renewed beside the open chat", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  // A key that is only minutes old isn't renewed, so this needs a fresh connector.
  await computer.quit();
  await computer.start();
  await computer.chatOpens();
  await computer.getsAnswer("USE_ECHO");
  const chat = computer.window.url();

  await computer.endSignIn();
  for (const key of computer.gatewayKeys()) await deleteAtGateway(key);
  await computer.say("USE_ECHO again");
  await until(() => computer.file("questions"), "the question to sign in again");
  assert.match(computer.file("questions"), /Your sign-in has ended/);
  assert.equal(computer.window.url(), chat);
  await computer.picture("sign-in ended");

  // The person closes that tab, so the next message asks again.
  await until(() => computer.file("opened").trim().split("\n").length === 2, "the browser");
  computer.visited += 1;
  await computer.window.waitForTimeout(1_500);
  await computer.say("USE_ECHO once more");
  await until(() => computer.file("questions").includes("Finish signing in"), "the question");

  await computer.finishInBrowser();
  // These messages failed; the next one goes on with the new sign-in.
  await until(() => computer.gatewayKeys().length, "the new sign-in");
  await computer.window.waitForTimeout(1_500);
  await computer.getsAnswer("USE_ECHO third");
  assert.equal(computer.window.url(), chat);
});

test("the server offline: the app says so, and opens by itself", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  await computer.quit();

  process.kill(bench.serverPid, "SIGSTOP");
  try {
    await computer.start();
    assert.match(await computer.screen("Can't reach the server"), /The app keeps trying/);
    await computer.picture("server offline");
  } finally {
    process.kill(bench.serverPid, "SIGCONT");
  }
  await computer.chatOpens();
});

// Last, because the gateway stays offline.
test("the gateway offline: the chat says so", { skip }, async (t) => {
  const computer = new Computer(t);
  await computer.start();
  await computer.signIn(ALICE);
  await computer.getsAnswer("USE_ECHO");
  process.kill(bench.gatewayPid, "SIGTERM");
  await computer.window.waitForTimeout(700);
  const asked = Date.now();
  await computer.say("USE_ECHO again");
  const notice = computer.window.locator("text=/ran into an error/");
  await notice.waitFor();
  const took = Date.now() - asked;
  await notice.click();
  await computer.window.waitForSelector("text=/Can't reach the gateway/");
  // The connector first tries for 10 seconds, so that a short drop doesn't end a chat.
  assert.ok(took < 15_000, `the error took ${took} ms`);
  await computer.picture("gateway offline");
});
