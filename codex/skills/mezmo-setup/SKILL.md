---
name: mezmo-setup
description: Set up, reconfigure or check Mezmo for Codex - the Mezmo ledger and the Mezmo MCP server with a personal access token, and optionally Mezmo Governance on each tool call with the same token. Use when the user asks Codex to set up, configure, connect or check Mezmo, Mezmo Governance, the ledger, the Mezmo MCP or a Mezmo token.
---

# Set up Mezmo for Codex

One **personal access token** turns on the ledger, the Mezmo MCP and, if asked, governance:

- **The ledger**: a hook records each tool call, with its arguments, in the Mezmo ledger, as the
  person the token belongs to. Only the Mezmo MCP server's tools keep their output unless setup
  adds more.
- **The Mezmo MCP**: Codex connects to Mezmo's MCP server as `mezmo`, so an investigation can read
  the ledger (`get_ledger_investigation`, `list_ledger_entries`).
- **Governance**, off unless turned on: before each tool call, a hook asks Mezmo Governance whether
  this exact call may run, and blocks it when the answer is no.

Everything follows one MCP URL, production's unless the user names another environment, and the
keys are saved for that environment. Never ask which environment.

## Running the commands

The plugin root is the folder two levels above this file's folder: this file is
`<plugin root>/skills/mezmo-setup/SKILL.md`. Below, `<plugin root>` stands for that folder's
absolute path. Write it out in each command, quoted. Never show it, or any version number, to the
user: tell them what a command does, not where it is.

Run every command here as usual, inside the sandbox. **The user saves the setup themselves, in
their own terminal (step 4):** setup writes `~/.mezmo`, Codex's `config.toml` and the macOS
Keychain or the Linux keyring, and checks the key over the network. Codex's sandbox allows none of
that, and Codex can't reach the Keychain even with extra permissions. Don't try to run setup
yourself, inside or outside the sandbox.

**Never ask for a token in the chat, and never put one in a command.** The ledger records every
shell command's arguments in Mezmo. Setup asks for each token itself, at a prompt that doesn't show it.

## 1. See what is saved

```bash
python3 "<plugin root>/mezmo_setup.py" --status
```

It prints the MCP URL and the Mezmo API next to it, whether the ledger and governance are on,
whether each token is saved for that environment, and the Codex MCP entry. It never prints a token.
Exit 1 means nothing is saved yet.

If the Codex MCP line says `(not written by setup)`, Codex already has a server named `mezmo` that
someone added by hand. Ask now whether setup may replace it (it backs up `config.toml` first). If
yes, add `--replace-mcp` to the command in step 4.

## 2. Say what it turns on

Tell the user, briefly:

- The Mezmo ledger records every tool call, with its arguments, as the person the token belongs
  to. `--no-ledger` turns it off. Only the Mezmo MCP server's tools keep their output: shell
  commands and other tools are recorded without it, because output can hold secrets or customer
  data. They can add tools with `--keep-output-for "mezmo,Bash"` (a server's name, a tool or a
  pattern such as `mcp__github__*`). If they do, tell them that whatever those tools print is then
  stored in the ledger on their responsibility, and get a yes first. `--keep-output-for default`
  goes back.
- The Mezmo MCP server is added as `mezmo` with only its two ledger read tools turned on, and
  those run without asking. Codex reads the token from where setup saved it each time it connects;
  `config.toml` never holds it.
- Governance, only if they want it: every tool call waits for Mezmo Governance before it runs. A
  call the policy denies is blocked with the policy's reason. A call the policy sends to a person
  waits for their decision, up to about 10 minutes, and is blocked if nobody decides. If Mezmo
  Governance can't be reached, calls are blocked.

## 3. What they need

- **A current Codex.** Setup refuses one too old to keep the token on the MCP URL setup saved, saves
  nothing, and says how to upgrade.
- **A personal access token**, created in Mezmo under **User Preferences > Access Tokens**. If
  `--status` shows one is already saved for this environment, setup can keep it: add `--keep-key`.
- **For governance, nothing more.** Setup registers an agent for the personal access token, named for
  this user and machine, and Mezmo applies the account's default policy. The Claude Code plugin and a
  rerun reuse that agent. Setup sends a test call and turns governance on only if Mezmo answers it.
  An older setup's service token (from **Organization > API Keys**) keeps working until a run with
  `--governance on`, or until Mezmo refuses it; then setup moves governance to the personal access
  token once the test call passes. The service token stays saved for a plugin not yet updated, and
  setup prints how to remove it once both plugins are updated.
- **For another Mezmo environment only, its MCP URL**, such as `https://mcp.use.dev.mezmo.it/mcp`:
  add `--mcp-url <url>`. Don't ask for it otherwise.

## 4. They run setup in their terminal

First show what setup will change, inside the sandbox:

```bash
python3 "<plugin root>/mezmo_setup.py" --preview
```

Give it the same options as the setup command below (`--mcp-url`, `--ledger off`, `--governance`,
`--keep-output-for`): what it shows is what that command writes. It takes no key file, and refuses
`--remove`, `--status` and `--scan`. It reads only, writes nothing and sends nothing. It lists each file and key store entry setup writes, the hooks the plugin brings, and what
Mezmo records: every tool call with its arguments, under their name, with output kept only for the
tools on the `Output kept for:` list. Show it as printed and ask whether to go on. If they say no,
stop: nothing was written.

Check that the setup command exists, inside the sandbox:

```bash
test -x ~/.mezmo/bin/mezmo-setup && echo ok
```

If it prints `ok`, ask the user to run this in a terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup
```

If it doesn't exist yet, give them `python3 "<plugin root>/mezmo_setup.py"` with `<plugin root>`
written out: the one time you show the path. Once setup saves, `~/.mezmo/bin/mezmo-setup` exists
for next time.

Add `--ledger off` if they want the ledger off (`--ledger on` turns it back on; otherwise it stays as saved), `--keep-key` to keep a saved token, `--governance on`
or `--governance off` if they said, `--mcp-url <url>` only for another environment they named, and
`--replace-mcp` if they agreed in step 1, `--keep-output-for <list>` only if they asked for it in
step 2. Add nothing else: the command asks for the rest.

Once Codex setup has run, a run with only `--governance off` or `--ledger off` just saves that switch:
it asks for no token, sends nothing to Mezmo and changes nothing else. To replace a token too, run
setup without them first.

Tell them what it asks, in order: the personal access token, which they paste at a prompt that shows
nothing, then press Enter; and whether to turn on Mezmo Governance. On a rerun, Enter at a token
prompt keeps the one already saved. It checks the token with Mezmo, and saves nothing unless every
check passes. If the governance test call fails, setup saves the rest with governance off, prints
`FAIL` and what to fix, and exits 1:

- No default policy, or the agent setup found already registered has no policy: an admin assigns
  this agent a policy, or sets a default policy for agents, in Mezmo Governance; then they run
  setup again.
- The agent is deactivated: they create a new personal access token and run setup again.
- The token lacks a permission it names (`agent:write`, `service_account:read`,
  `access_token:read`): an admin grants it, or they make a token that has it.
- Another active agent has this user and machine's instance id: an admin deactivates it.

When only an admin can fix it, setup prints `Only a Mezmo admin can fix this: ask them for`
what is missing, then a short message they can send their admin (for the two permissions, a new
token that has them fixes it first), naming the account and the
agent and never a key. If they pasted it to you, help them send it as is. The ledger switch is
shared with the Claude Code plugin on this machine. Governance is on or off per Mezmo environment, and applies to Claude Code wherever it uses
the same one. Ask them to tell you when
it's done, and what it printed if it failed.

Until setup is done, Codex may warn "Mezmo isn't set up". That is expected: before setup, the hooks
let every call run and record nothing.

## 5. Check what it saved

Run `--status` again (step 1) and confirm the MCP URL and the MCP entry. For the tokens, go by what
setup printed in the user's terminal: "saved the keys for ..." means every token passed its checks.
Inside the sandbox `--status` can't see the Keychain or the keyring, so it says a token "can't be
checked from here". If the user didn't see that message, ask what it printed.

## 6. Start a new session and trust the hooks

If setup printed "Quit Codex completely and start it again to use the Mezmo MCP", say so: the Codex
app, the IDE extension and every `codex` must be quit, not just a new session started, because Codex
reads the variable setup put in its `.env` only when it starts. Until then the Mezmo MCP gets no
token.

Tell the user to start a new Codex session, run `/hooks`, and trust the five Mezmo hooks:

- "Checking Mezmo Governance" and "Recording the governed result"
- "Recording the call in the Mezmo Ledger", "Recording the result in the Mezmo Ledger" and
  "Recording the turn's end in the Mezmo Ledger"

Until they are trusted, Codex skips them and every tool call runs ungoverned and unrecorded. After
each plugin update, Codex asks to trust them again.

## 7. Check it

If the workspace is a clone of the plugin's repository (it has a `mezmo-governance` script at its
root), run `./mezmo-governance doctor codex` there: it checks the hooks' trust, the tokens, the
ledger and the MCP connection.

Then the user can ask Codex to investigate an incident: it reads the Mezmo ledger first.

To undo all of it, the user runs `~/.mezmo/bin/mezmo-setup --remove` in their own terminal, as in step
4: it deletes this environment's saved tokens, the settings and the MCP entry setup wrote, and turns
Mezmo off for the Claude Code plugin too.

## 8. Offer a first try

Codex has only the two ledger tools turned on (`get_ledger_investigation`, `list_ledger_entries`),
so offer a try only when `--status` shows the ledger on and the Codex MCP line shows setup's own
entry (not `not set up` or `(not written by setup)`), and never a governance one. End with up to
two numbered one-line offers; the person picks one or none:

1. "What did my team's agents do on `<service/env>` today?" (`list_ledger_entries` with `target`
   `<service/env>`, `from_time` the start of today, `utc_offset` from `date +%z` and `limit` 500. It
   reads one service's calls by everyone in the account, and takes no person or agent filter, so
   group its `entries` by `person.name` and `agent` yourself, with no person for a headless run.
   Give each entry its `outcome`. "Who changed `<service/env>`?" is the same call: count as a change
   only an entry whose `access` is `write` and whose `outcome` is `ran`. Show a write whose `outcome`
   is `not_run` (denied, or held and never run) or `failed` as that, with its `decision.status`, never
   as a change; and one that is `no_result`, `running` or `unconfirmed` as not confirmed. Say so when
   `truncated` is true.) Ask for the service.
2. "Catch up on an incident." (`get_ledger_investigation` with its PagerDuty, Jira or Slack key.)

With the ledger off or no MCP entry of setup's, offer none.

## 9. Optional: what this machine could send

Only if the user asks what to send to Mezmo, or wants a first pipeline, run the scan yourself:

```bash
python3 "<plugin root>/mezmo_setup.py" --scan
```

It reads only and changes nothing. It lists Kubernetes contexts and namespaces, running Docker
containers, cloud CLI profile names, OpenTelemetry Collector, Vector and Fluent Bit configs with
their source types, and log folders. Then it proposes Mezmo pipeline source types. Show the user
the summary and the proposals. Create nothing from them. A probe marked `absent`, `timeout` or
`error` is unknown, not a no: the sandbox may stop `kubectl` from reaching the cluster. Add
`--json` for a result another step can read.
The scan is experimental: it runs only when `MEZMO_EXPERIMENTAL` names `scan`. If it says it is
off, tell the user it needs `MEZMO_EXPERIMENTAL=scan` in the environment their agent starts with.
Don't set it yourself.
