# The whole chain on Linux

Checked on 25 December 2026 with Omnigent 0.27.0, Keycloak 26.5.0 and the gateway from
`claude/gateway-fork`. The model and the MCP server behind the gateway are stand-ins, so this
says nothing about a real model's answers. Windows and macOS were not tried.

`chain/tests/test_chain.py` starts Keycloak, the gateway, a central server with the settings
in `server/`, and two people, each with their own sign-in, connector and Omnigent host.

## What works

- One password in one browser gives all three sign-ins: window, host and gateway.
- Every model and MCP request is in the gateway's log under the person who made it, with the
  ID of the chat.
- Nobody can see, read or write in another person's chat, or use their computer.
- Only our agent is offered.
- Shell commands and file changes wait for the person. A refusal stops the turn, and the chat
  goes on with the next message.
- The file tools refuse paths outside the project, also through `..` and links, even if the
  person approves.
- A prompt that the gateway blocks shows the gateway's reason and never reaches the model.
- The connector's token, the gateway key and Keycloak's offline token are nowhere on the
  central server, including its log.

## What we learned

- **Keycloak's sign-in has to come last.** After a sign-in for offline access that started
  the browser's session, Keycloak ends that session, and the next sign-in asks for the
  password again.
- **Omnigent offers about 45 tools by default.** Some would go around the question before a
  shell command: `sys_watch_set` runs a command itself. `server/config.yaml` therefore names
  the tools that are allowed, and a new Omnigent can't add one unnoticed.
- `auth_tokens.json` is in `OMNIGENT_DATA_DIR`, so the app can keep it apart from another
  Omnigent on the same computer.

## Limits

- **A shell command that the person approves can reach files outside the project.** Only a
  sandbox on the person's computer would stop that.
- A blocked prompt appears inside a technical message (`inner executor error: 400 {...}`).
  The app should show only the reason.
- An edit outside the project asks first and is refused afterwards.

## Run it

    export GATEWAY_BIN=/path/to/gateway KEYCLOAK_HOME=/path/to/keycloak-26.5.0
    python -m pytest chain

It takes about two minutes. Without the two variables the tests are skipped.
