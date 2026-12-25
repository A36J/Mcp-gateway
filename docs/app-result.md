# The desktop app with one sign-in, on Linux

Checked on 25 December 2026 with Omnigent 0.27.0 (Electron 45.2.1), Keycloak 26.5.0 and the
gateway from `claude/gateway-fork`. `desktop/e2e/app.test.js` uses the real app window and a
real browser. The model is a stand-in, and the keyring is replaced by a file, because the test
computer has none. **Windows and macOS were not tried**, and there is no installer yet.

| What happens | What the person sees | Test |
| --- | --- | --- |
| First start | Welcome, one password in the browser, then the chat | one password gives a chat |
| Next start | The chat, without a browser | one password gives a chat |
| Quit | Nothing of the app keeps running | one password gives a chat |
| No role, no access profile, or no account on the gateway | What is missing, **Try again**, **Use a different account** | no access says so |
| Wrong account | Keycloak asks who it is | no access says so |
| The sign-in has ended | A question in front of the open chat, which then goes on | an ended sign-in |
| The gateway is offline | The connector's error in the chat | the gateway offline |
| The central server is offline | **Can't reach the server**, and it opens by itself later | the server offline |
| Sign out | Agents stop, the gateway key is deleted, three sign-ins end | signing out |

The window test for "no access" uses an account that the gateway doesn't know. That a missing
role and a missing access profile give their own texts is tested in the connector.

## Limits

- An error in a chat is folded: the person has to open "Gateway-pi ran into an error during
  this turn" to read the reason, which stands inside a technical message.
- With the gateway offline, the error takes about 11 seconds. The connector tries for 10, so
  that a short network drop doesn't end a chat.
- A key that is only minutes old isn't renewed if the gateway refuses it. If an administrator
  deletes such a key, the chat fails until the key is 5 minutes old or the app starts again.
- Omnigent's own logo, "Powered by Omnigent", Automations, Workflows and Share still show.
  They belong to the branding step.

## Run it

    python desktop/build.py ../shell && (cd ../shell/web/electron && pnpm install)
    node --test "desktop/test/*.test.js"

`desktop/e2e/app.test.js` says at its top what the window tests need. They take about four
minutes, and are skipped without it.
