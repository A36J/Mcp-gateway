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
| Wrong account | Keycloak confirms the sign-out in the browser, then asks who it is | no access says so |
| Somebody else uses the same computer account | Their own chats, agents and key | two people can share |
| The sign-in has ended | A question in front of the open chat, which then goes on. After a closed browser tab, the next message asks again | an ended sign-in |
| The gateway is offline | The connector's error in the chat | the gateway offline |
| The central server is offline | **Can't reach the server**, and it opens by itself later | the server offline |
| Sign out | Agents stop, the gateway key is deleted, three sign-ins end | signing out leaves nothing |
| Sign out after the app was killed | The agents that outlived it stop too | agents that outlived |

The window test for "no access" uses an account that the gateway doesn't know. That a missing
role and a missing access profile give their own texts is tested in the connector.

## Limits

- An error in a chat is folded: the person has to open "Gateway-pi ran into an error during
  this turn" to read the reason, which stands inside a technical message.
- With the gateway offline, the error takes about 11 seconds. The connector tries for 10, so
  that a short network drop doesn't end a chat.
- A key that is only minutes old isn't renewed if the gateway refuses it. If an administrator
  deletes such a key, the chat fails until the key is 5 minutes old or the app starts again.
- The connector's port and token stay the same until the person signs out, encrypted by the
  system, so that older chats keep the gateway's tools. Chats from before a sign-out lose
  them. Omnigent also keeps that token on disk with each chat.
- If the app is killed, its agents stay until it is started again. Without the app they get no
  new gateway key and can't use the gateway.
- After signing in again beside an open chat, the page loads once more. Text typed in that
  moment is lost.
- Two sign-ins from one browser session share one offline session at Keycloak, and revoking
  one ends both. So the app only revokes an old one if it is from another browser session.
- **Before there is an installer:** Omnigent's updater still asks Omnigent's own address. A
  packaged app could replace itself with the original there. Turn it off or point it to ours.
- Omnigent's own logo, "Powered by Omnigent", Automations, Workflows and Share still show.
  They belong to the branding step.

## Run it

    python desktop/build.py ../shell && (cd ../shell/web/electron && pnpm install)
    node --test "desktop/test/*.test.js"

`desktop/e2e/app.test.js` says at its top what the window tests need. They take about five
minutes, and are skipped without it.
