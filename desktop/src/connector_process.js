// Runs the connector and talks to it as described in connector/__main__.py.

"use strict";

const { spawn } = require("node:child_process");
const readline = require("node:readline");

const { problem } = require("./http");

const START_MS = 30_000;
const STOP_MS = 5_000;
const LONGEST_PAUSE_MS = 30_000;

/**
 * @param {{
 *   command: string[],
 *   gatewayUrl: string,
 *   name: string,
 *   identityToken: (person: string) => Promise<string>,
 *   addressOf: (person: string) => { load(): object | null, save(value: object): void, remove(): void },
 *   onAddress: (address: { url: string, token: string, person: string }) => void,
 *   pauseMs?: number,
 * }} options ``name`` tells this computer apart in the gateway's list of keys. ``addressOf``
 *   keeps the port and token until the person signs out. A chat that is continued needs the
 *   same ones, or it silently loses the gateway's tools.
 */
function createConnectorProcess({
  command,
  gatewayUrl,
  name,
  identityToken,
  addressOf,
  onAddress,
  pauseMs = 1000,
}) {
  let running = null; // The program, what it was asked, and whose it is.

  async function start(person) {
    if (running?.person === person && !running.ended) return running.ready;
    await stop();
    try {
      return await launch(person, pauseMs);
    } catch {
      // The port of the last time may be taken. ``heard`` has forgotten it.
      await stop();
      return launch(person, pauseMs);
    }
  }

  function launch(person, pause) {
    const [program, ...args] = command;
    const child = spawn(program, args, { stdio: ["pipe", "pipe", "inherit"], windowsHide: true });
    const address = addressOf(person);
    const mine = { child, person, address, waiting: new Map(), stopping: false, retry: null };
    running = mine;
    mine.exited = new Promise((resolve) => {
      child.once("close", resolve);
      child.once("error", resolve);
    });
    // It ends when its input does; writing to one that has gone must not end the app.
    child.stdin.on("error", () => {});
    mine.send = (message) => child.stdin.write(`${JSON.stringify(message)}\n`);

    const startedAt = Date.now();
    mine.ready = expect(mine, "ready", START_MS).then(({ url, token }) => {
      address.save({ port: Number(new URL(url).port), token });
      onAddress({ url, token, person });
    });
    mine.ready.catch(() => {});
    readline.createInterface({ input: child.stdout }).on("line", (line) => heard(mine, line));
    mine.exited.then(() => {
      mine.ended = true;
      for (const { reject } of mine.waiting.values()) {
        reject(problem("connector", "the connector ended"));
      }
      if (mine.stopping || running !== mine) return;
      // Agents go on using its address, so it has to come back by itself.
      const next = Date.now() - startedAt > LONGEST_PAUSE_MS ? pauseMs : pause * 2;
      mine.retry = setTimeout(
        () => launch(person, Math.min(next, LONGEST_PAUSE_MS)).catch(() => {}),
        pause,
      );
    });
    mine.send({ gateway_url: gatewayUrl, person, name, ...address.load() });
    return mine.ready;
  }

  function heard(mine, line) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (message.event === "identity_token") {
      identityToken(mine.person).then(
        (token) => mine.send({ id: message.id, token }),
        (error) =>
          mine.send({
            id: message.id,
            ...(error.code === "sign_in_needed" && { sign_in_needed: true }),
            ...(error.code === "network" && { unreachable: true }),
          }),
      );
    } else if (message.event === "failed") {
      // Perhaps another program has the port by now.
      mine.address.remove();
      mine.waiting.get("ready")?.reject(problem("connector", message.message));
    } else {
      mine.waiting.get(message.event)?.resolve(message);
    }
  }

  function expect(mine, event, timeoutMs) {
    const known = mine.waiting.get(event);
    if (known) return known.promise;
    const answer = Promise.withResolvers();
    mine.waiting.set(event, answer);
    const timer =
      timeoutMs &&
      setTimeout(() => answer.reject(problem("connector", `no ${event} in time`)), timeoutMs);
    const done = () => {
      clearTimeout(timer);
      mine.waiting.delete(event);
    };
    answer.promise.then(done, done);
    return answer.promise;
  }

  async function ask(command, event) {
    const mine = running;
    if (!mine) throw problem("connector", "the connector isn't running");
    await mine.ready;
    const isAsked = mine.waiting.has(event);
    const answer = expect(mine, event);
    if (!isAsked) mine.send({ command });
    return answer;
  }

  async function stop() {
    const mine = running;
    running = null;
    if (!mine) return;
    mine.stopping = true;
    clearTimeout(mine.retry);
    mine.child.stdin.end();
    const timer = setTimeout(() => mine.child.kill("SIGKILL"), STOP_MS);
    await mine.exited;
    clearTimeout(timer);
  }

  return {
    /** Starts it for ``person``, or does nothing if it runs for them. */
    start,
    /** Makes sure there is a key. Resolves with ``{ message, offline }``. */
    check: () => ask("check", "checked"),
    /** Deletes the key. Resolves with null or what to tell the person. */
    async signOut() {
      const mine = running;
      if (!mine) return null;
      mine.stopping = true;
      try {
        return (await ask("sign_out", "signed_out")).warning;
      } finally {
        await stop();
        mine.address.remove(); // The token in it was good for this person's agents only.
      }
    },
    stop,
  };
}

module.exports = { createConnectorProcess };
