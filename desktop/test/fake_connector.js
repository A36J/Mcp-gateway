// Speaks as connector/__main__.py does. "die" as the person's name of a computer ends it.
"use strict";

const readline = require("node:readline");
const taken = process.argv[2];
const say = (message) => console.log(JSON.stringify(message));

let started = false;
readline
  .createInterface({ input: process.stdin })
  .on("line", (line) => {
    const message = JSON.parse(line);
    if (!started) {
      started = true;
      if (String(message.port) === taken) {
        say({ event: "failed", message: "taken" });
        process.exit(1);
      }
      const port = message.port ?? 4000;
      say({ event: "ready", url: `http://127.0.0.1:${port}`, token: message.token ?? "new" });
    } else if (message.command === "check") {
      say({ event: "identity_token", id: 7 });
    } else if (message.id === 7) {
      if (message.token === "die") process.exit(3);
      say({ event: "checked", message: JSON.stringify(message), offline: false });
    } else if (message.command === "sign_out") {
      say({ event: "signed_out", warning: "left" });
      process.exit(0);
    }
  })
  .on("close", () => process.exit(0));
