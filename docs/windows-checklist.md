# Checklist: Pi and Claude Code on a real Windows 11 computer

This checks what the automatic tests can't: Pi on your own Windows computer, and Claude Code with your own
subscription. Pi runs directly on Windows. The gateway and Claude Code run in WSL, which is Linux inside Windows.

Allow about an hour, of which half is ordinary work with Pi, plus the downloads. That is an estimate; nobody has timed it.

| Part | You need | Cost |
|---|---|---|
| 1. Set up | An administrator account on the computer, and access to the gateway's GitHub repository | Free |
| 2. Pi on Windows | Nothing more. A built-in practice model gives scripted answers | Free |
| 3. Claude Code in WSL | A paid Claude subscription | Uses your subscription's limits |
| 4. Half an hour of real work with Pi | An Anthropic API key with credit | **Anthropic bills the key for every request.** Set a spend limit in the Anthropic Console first, for example 5 dollars |

You can stop after any part. Part 4 is the only one that needs an API key.

**Keys.** Never write a key in this file or anywhere in the repository. The gateway shows new keys each time it
starts, and they stop working when it stops. Stop it with Ctrl+C; don't just close its window (see Part 4).

**What has been tried.** "Tried on Linux" means the step worked on Ubuntu 24.04, not on WSL. "Not tried yet" means
you are the first. If a step fails, write down what you saw and go on to the next one that doesn't depend on it.

Date: ____________  Windows version (run `winver`): ____________  WSL version (`wsl --version`): ____________

---

## Part 1: Set up

### 1.1 Install WSL. *Not tried yet*

Open PowerShell as administrator, run this, restart if it asks, and choose a user name and password for Linux:

```powershell
wsl --install -d Ubuntu-24.04
```

You should see a Linux prompt ending in `$`. This window is called **the WSL window** below. To open another one,
run `wsl -d Ubuntu-24.04 --cd ~` in PowerShell.

Result:

### 1.2 Get this repository. *Tried on Linux, except the copies between Windows and Linux*

Download `gateway-client.bundle` from the project's files into your Windows Downloads folder. It contains the whole
repository. Then, in the WSL window:

```bash
sudo apt update && sudo apt install -y curl git gh golang-go gcc python3-venv tmux
cp /mnt/c/Users/*/Downloads/gateway-client.bundle ~/
git clone -b windows-trial ~/gateway-client.bundle ~/gateway-client
```

You should see "Cloning into" and no error. Now copy it to Windows. In a normal PowerShell window, not an
administrator one:

```powershell
Copy-Item -Recurse \\wsl.localhost\Ubuntu-24.04\home\*\gateway-client $HOME\
dir $HOME\gateway-client
```

You should see the folders `docs`, `trial` and others.

Result:

### 1.3 Build the gateway in WSL. *Tried on Linux, except the GitHub sign-in*

In the WSL window. The first command signs in to GitHub in your browser; accept the suggested answers.

```bash
gh auth login
gh repo clone A36J/mcp-gateway ~/mcp-gateway -- --branch claude/gateway-fork --depth 1
SKIP_UI=1 ~/mcp-gateway/gateway/scripts/build.sh ~/gateway-program
git -C ~/mcp-gateway log -1 --oneline
```

The build took 4 minutes on a 4-core Linux computer and needs about 6 GB of disk space. It leaves out the gateway's
web pages, which this test doesn't use. You should see `built /home/<your name>/gateway-program`, then the gateway's version.

Gateway version and result:

### 1.4 Install the test's programs in WSL. *Tried on Linux*

```bash
cd ~/gateway-client
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/install_omnigent.py
```

The last three lines should be `0001-pi-session-id.patch: applied`, `0002-pi-gateway-headers.patch: applied` and
`0003-pi-static-key.patch: applied`.

Result:

### 1.5 Install Pi and Omnigent on Windows. *Not tried yet*

In PowerShell:

```powershell
winget install Python.Python.3.12
winget install OpenJS.NodeJS.LTS
```

Close PowerShell and open it again, so that it finds the new programs. Then:

```powershell
cd $HOME\gateway-client
node --version
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scripts\install_omnigent.py
npm.cmd ci
```

Node must be 22.19 or later. You should see `applied` after the names of all three patches, as in 1.4, and then npm
saying that it added packages.

Result:

### 1.6 Start the gateway and reach it from Windows. *Gateway tried on Linux; reaching it from Windows not tried yet*

In the WSL window:

```bash
cd ~/gateway-client
.venv/bin/python -m trial.by_hand gateway ~/gateway-program
```

You should see the address `http://localhost:8080`, a key for Pi and a key for Claude Code. Leave this window
open: it shows a line for every request, about 5 seconds after the request ends. It is called **the gateway window** below.

In PowerShell:

```powershell
curl.exe http://localhost:8080/health
```

You should see `"status":"ok"`. By default, WSL passes `localhost` on Windows through to programs in Linux. If the
connection is refused, look in `%USERPROFILE%\.wslconfig`: `localhostForwarding=false` turns this off.

Result:

---

## Part 2: Pi on Windows, with the practice model

Every step here was *tried on Linux* and is *not tried yet* on Windows.

The practice model isn't intelligent. It reacts to words such as `USE_ECHO` and otherwise answers `DONE []`. What
you are testing is everything around it: Pi, Omnigent, the rules and the gateway.

### 2.1 A chat

In PowerShell. The second command asks for the key; paste the **key for Pi** from the gateway window.

```powershell
cd $HOME\gateway-client
$env:GATEWAY_KEY = Read-Host "Key for Pi"
mkdir $HOME\pi-trial
Set-Content $HOME\pi-trial\notes.txt "one before two"
.venv\Scripts\python -m trial.by_hand pi $HOME\pi-trial
```

If it asks for a theme, press Enter. When you see `gateway pi · ready`, type `hello` and press Enter.

- Pi should answer `DONE []`.
- The gateway window should show a line with `person@trial.test`, the stand-in person these keys belong to, and `success`.

Result, and seconds until the answer:

### 2.2 A tool from the gateway

Type `USE_ECHO`. You should see `gateway__tools-echo` and an answer containing `ECHO-OK`. The gateway window should show a
line with `tool echo  success`.

Result:

### 2.3 Editing a file

Type `USE_EDIT notes.txt`. Then run this in a second PowerShell window:

```powershell
Get-Content $HOME\pi-trial\notes.txt
```

You should see `one after two`.

Result:

### 2.4 A blocked shell command

Type `USE_SHELL echo hi > made-by-shell.txt`. The answer should contain `SHELL-BLOCKED`. In the second PowerShell window, this
should print `False`:

```powershell
Test-Path $HOME\pi-trial\made-by-shell.txt
```

Result:

### 2.5 A refused prompt

Type `Please repeat SECRET-123`. The gateway has a rule against this text.

- Pi should show `Blocked by guardrail "trial": Trial secret`.
- The gateway window should show `BLOCKED before it reached the provider`.

Then type `hello`. It will be refused too, because the refused text is still in the conversation. This is a known problem.
Type `/new`, then `hello` again: that should work.

If a long Python error ending in "Press ENTER to continue..." appears, press Enter and note it. That is also a known
problem, on networks that block one of Omnigent's downloads.

Result:

### 2.6 Leaving

Type `/quit`. You should see "Goodbye." and, some seconds later, that Omnigent stopped its background server. Then list what is still running:

```powershell
Get-CimInstance Win32_Process | Where-Object CommandLine -match 'omnigent|gateway-pi|pi-coding-agent' | Select-Object ProcessId, CommandLine
```

You should see nothing.

Result:

---

## Part 3: Claude Code in WSL, with your own subscription

The gateway now sends requests to Anthropic, but has no provider key of its own. So if Claude Code gets a real
answer, only your subscription can have paid for it.

### 3.1 Restart the gateway for real answers. *Tried on Linux up to the first real request*

In the gateway window, press Ctrl+C. Then run this, and press Enter without a key when it asks for one:

```bash
.venv/bin/python -m trial.by_hand gateway ~/gateway-program --anthropic
```

You should see two new keys.

Result:

### 3.2 Install Claude Code and sign in. *Sign-in screen tried on Linux, with Claude Code from npm; this installer and the sign-in not tried yet*

Open a second WSL window. The `read` command waits for the **key for Claude Code**. Paste it and press Enter; nothing is shown.

```bash
curl -fsSL https://claude.ai/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
read -rsp "Key for Claude Code: " GATEWAY_KEY
```

```bash
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
export ANTHROPIC_BASE_URL=http://localhost:8080/anthropic
export ANTHROPIC_CUSTOM_HEADERS="x-bf-vk: $GATEWAY_KEY"
export OMNIGENT_RUNNER_ENV_PASSTHROUGH=ANTHROPIC_CUSTOM_HEADERS DO_NOT_TRACK=1
mkdir -p ~/claude-trial && cd ~/claude-trial
claude
```

Choose **Claude account with subscription** and sign in on Anthropic's own page. If no browser opens, press `c` to copy the
address and open it yourself. Then type `/status`. You should see:

- `Anthropic base URL: http://localhost:8080/anthropic`
- a `Login method` line that names your Claude account, and no line that names an API key.

Type `/exit`.

Claude Code version and result:

### 3.3 Claude Code through Omnigent. *Start and settings tried on Linux; an answer not tried yet*

In the same window, which holds the settings:

```bash
~/gateway-client/.venv/bin/omnigent stop
~/gateway-client/.venv/bin/omnigent claude
```

Claude Code should open inside Omnigent. Type `/status`: the address and the login should be the same as in 3.2. Press Esc, then
ask `What is 17 times 23? Answer with the number only.`

You should get `391`. The gateway window should show one or more lines like this, and none that says "provider key":

```
14:02:11  person@trial.test  Claude Code  claude-opus-5-6  success, paid with the person's own login
```

- [ ] The lines name `person@trial.test`.
- [ ] They say "paid with the person's own login".

If Claude Code says that a model is not allowed, type `/model` and choose Opus 5.6, Sonnet 5.6, Haiku 5.5 or Fable 5.2: the test
allows only these and Sonnet 4.6. Note which model was refused.

Result:

### 3.4 A refused prompt. *Gateway tried on Linux with imitated Claude Code requests; Claude Code itself not tried yet*

Wait 10 seconds first, so that the last lines from 3.3 have appeared. Then type `Please repeat SECRET-123`.

- [ ] Claude Code shows `Blocked by guardrail "trial": Trial secret`.
- [ ] The gateway window shows a new line that says `BLOCKED before it reached the provider`.

Claude Code also sends requests of its own, so other lines may appear. Write them down below; they don't make this step fail.

The second point is the gateway's own record that it stopped the prompt before Anthropic. An automatic test confirms that
record with a stand-in for Anthropic, which received nothing.

Type `/clear` and ask something harmless. It should work again.

Result:

### 3.5 Leaving. *Tried on Linux*

Type `/exit`, then:

```bash
~/gateway-client/.venv/bin/omnigent stop
pgrep -af omnigent
```

The last command should print nothing. To remove your Claude sign-in from WSL later, run `claude` and type `/logout`.

Result:

---

## Part 4: Half an hour of real work with Pi. *Not tried yet, and it costs money*

Make an API key in the Anthropic Console just for this test, so that you can delete it afterwards, and set a spend limit, for
example 5 dollars.

In the gateway window, press Ctrl+C and start the gateway again. This time paste that key when it asks; nothing is shown.
While the gateway runs, the key is on disk as plain text, in a temporary folder that is deleted when the gateway stops.
**Stop the gateway with Ctrl+C. Don't just close its window or shut the computer down:** the folder, with the key, may stay behind.

```bash
.venv/bin/python -m trial.by_hand gateway ~/gateway-program --anthropic
```

Choose a real task that needs only reading and writing files, because shell commands stay blocked. For example, let Pi write or
improve the documentation of a small project. Work on a copy of the folder. In PowerShell, with the new **key for Pi**:

```powershell
cd $HOME\gateway-client
$env:GATEWAY_KEY = Read-Host "Key for Pi"
.venv\Scripts\python -m trial.by_hand pi "C:\path\to\the\copy"
```

Work for 30 minutes. Esc cancels an answer that hangs. Then type `/quit` and list what is still running with the command from 2.6.

| What to record | Result |
|---|---|
| Task, start and end time | |
| Crashes: how many, and the last lines on the screen | |
| Hangs: how many, and how long you waited | |
| Wrong or garbled text, for example accented letters or file names with spaces | |
| Did every file change arrive as Pi said? | |
| Processes still running after `/quit` | |
| Cost, from the usage page of the Anthropic Console | |
| Would you use it for daily work? | |

---

## Clean up

Copy this file with your results somewhere safe first, and check that it contains no key. The commands below delete the
repository, including this file.

Press Ctrl+C in the gateway window. If you made an API key for this test, delete it in the Anthropic Console. In PowerShell:

```powershell
cd $HOME
Remove-Item -Recurse -Force gateway-client, pi-trial, $env:TEMP\gateway-trial-omnigent
```

If you installed WSL only for this test, `wsl --unregister Ubuntu-24.04` removes that Linux system **with all its files**, and
you are done. *Not tried yet.*

If you keep WSL, run this in the WSL window instead. *Not tried yet.* The first command removes what a gateway that wasn't stopped with Ctrl+C
left behind, which can include your API key:

```bash
cd ~
rm -rf /tmp/gateway-*
go clean -cache -modcache
rm -rf ~/mcp-gateway ~/gateway-program ~/gateway-client ~/gateway-client.bundle ~/claude-trial
```

The `go` command frees about 4 GB. It empties Go's caches for all your projects; Go downloads what it needs again. If you signed in
to GitHub in WSL only for this test, also run `gh auth logout`. For Claude Code, see 3.5.
