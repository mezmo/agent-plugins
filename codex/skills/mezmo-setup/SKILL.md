---
name: mezmo-setup
description: Set up, reconfigure or check Mezmo for Codex - the Mezmo ledger and the Mezmo MCP server with a personal access token or a Mezmo service key, and optionally Mezmo Governance on each tool call. Use when the user asks Codex to set up, configure, connect or check Mezmo, Mezmo Governance, the ledger, the Mezmo MCP or a Mezmo token.
---

# Set up Mezmo for Codex

One token, a **personal access token** or a **Mezmo service key**, turns on the ledger, the Mezmo MCP
and, if asked, governance:

- **The ledger**: a hook records each tool call, with its arguments, in the Mezmo ledger, as the
  person the token belongs to. Only the Mezmo MCP server's tools keep their output unless setup
  adds more.
- **The Mezmo MCP**: Codex connects to Mezmo's MCP server as `mezmo`, so an investigation can read
  the ledger (`get_ledger_investigation`, `list_ledger_entries`), and Codex can read Mezmo
  Governance's decisions (`list_governance_decision`, `get_governance_decision`).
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

If the user named another Mezmo environment, add its URL: `--status --mcp-url <url>`. The tokens
it reports, and any signup link, are then that environment's.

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
- The Mezmo MCP server is added as `mezmo` with only its ledger and decision read tools turned on,
  and those run without asking. Codex reads the token from where setup saved it each time it connects;
  `config.toml` never holds it.
- Governance, only if they want it: every tool call waits for Mezmo Governance before it runs. A
  call the policy denies is blocked with the policy's reason. A call the policy sends to a person
  waits for their decision, up to about 10 minutes, and is blocked if nobody decides. If Mezmo
  Governance can't be reached, calls are blocked.

## 3. What they need

- **A current Codex.** Setup refuses one too old to keep the token on the MCP URL setup saved, saves
  nothing, and says how to upgrade.
- **A Mezmo account.** Ask first: "Do you already have a Mezmo account?" Never assume the user needs
  to sign up, and never skip the question. Both answers lead to the same token and setup steps.
  - An existing account: they sign in to the Mezmo web app. If `--status` (step 1) shows a
    `governance for <host> sends: the governance service token` line, setup keeps it there, as below.
  - A new account: they sign up at https://www.mezmo.com/platform/governance and verify their email.
    If `--status` or setup printed a signup link (experimental), give them that one instead, as printed.
    If colleagues already use Mezmo, they ask them for an invite rather than start a new account.
- **A personal access token**, created in Mezmo under **User Preferences > Access Tokens**, or a
  Mezmo service key alone: then setup runs everything on it (give it with `--governance-key-file`).
  If `--status` shows a token is already saved for this environment, setup can keep it: add
  `--keep-key`. With neither, setup saves nothing and names both ways to give one.
- **For governance, either token.** On the personal access token, setup registers an agent for it,
  named for this user and machine, and Mezmo applies the account's default policy. The Claude Code
  plugin and a rerun reuse that agent. Setup sends a test call and turns governance on only if Mezmo
  answers it. A Mezmo service key (`sts_...`, a governance service token, from **Settings >
  Organization > API Keys**) is a normal choice too: `--governance-key-file` saves and chooses one.
  Setup records the choice per environment, keeps it on a rerun, and never deletes the other token.
  With both saved and none recorded, governance sends the service key. `--governance-credential pat`
  or `--governance-credential service-token` switches; only add it when the user asks to switch.
  Once Mezmo refuses the service token, a rerun that names no credential moves governance to the
  personal access token; a named credential never gives way. On an older Mezmo server that refuses
  the personal access token an agent (`HTTP 400 EINVAL`), with no credential named: setup uses a
  saved service token, or asks for one with `--governance-key-file`. An unreadable key, a recorded
  one that is no longer saved, or a move to another account while governance is on stops setup with
  the reason: tell the user the fix it prints. To delete a token, point the user to the lines for
  their key store in the plugin README's **Setup** section.
- **For another Mezmo environment only, its MCP URL**, such as `https://mcp.use.dev.mezmo.it/mcp`:
  add `--mcp-url <url>`. Don't ask for it otherwise.

## 4. They run setup in their terminal

First show what setup will change, inside the sandbox:

```bash
python3 "<plugin root>/mezmo_setup.py" --preview
```

Give it the same options as the setup command below (`--mcp-url`, `--ledger off`, `--governance`,
`--governance-credential`, `--governance-key-file <path>`, `--keep-key`, `--keep-output-for`, and
`--replace-mcp` if they agreed in step 1): what it shows is what that command writes. It never opens the
key file. It refuses `--remove`, `--status` and `--scan`. It reads only, writes nothing and sends nothing.
It lists each file and key store entry setup writes, the hooks the plugin brings, and what
Mezmo records: every tool call with its arguments, under their name, with output kept only for the
tools on the `Output kept for:` list. Its Governance line says which token governance sends (the one
chosen or recorded, else a saved service key before the personal access token), how setup checks it,
and when the other one takes over. Show it as printed and ask whether to go on. If they say no,
stop: nothing was written.

Check that the setup command exists and finds this plugin, inside the sandbox:

```bash
test -x ~/.mezmo/bin/mezmo-setup && grep -qsF '"cache" / "mezmo" / "mezmo")' ~/.mezmo/bin/mezmo-setup && echo ok
```

If it prints `ok`, ask the user to run this in a terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup
```

For another Mezmo environment, add `--mcp-url <url>` to that command.

If it prints nothing, the command doesn't exist yet, can't run, or looks for the plugin's
old name, `mezmo-governance`. Give them `python3 "<plugin root>/mezmo_setup.py"` with `<plugin root>` written
out: the one time you show the path. Once setup saves, `~/.mezmo/bin/mezmo-setup` works for next time.

Add `--ledger off` if they want the ledger off (`--ledger on` turns it back on; otherwise it stays as saved), `--keep-key` to keep a saved token, `--governance on`
or `--governance off` if they said, `--mcp-url <url>` only for another environment they named, and
`--replace-mcp` if they agreed in step 1, `--keep-output-for <list>` only if they asked for it in
step 2. Add `--governance-credential pat` or `--governance-credential service-token` only if they
chose which token governance sends, and `--governance-key-file <path>` only for a private file they
named that holds a service key. That file chooses the service token, so leave out
`--governance-credential` with it. Add nothing else: the command asks for the rest.

Once Codex setup has run, a run with only `--governance off` or `--ledger off` just saves that switch:
it asks for no token, sends nothing to Mezmo and changes nothing else. To replace a token too, run
setup without them first.

Only the user may take protection away. `--governance off`, `--ledger off`, `--no-ledger`, `--remove`,
and `--mcp-url` for an environment without governance while it is on for the one Codex uses now: give
them the command for their own terminal, and never run it yourself, nor edit `~/.mezmo` or
`config.toml` to the same effect. Before such a move, offer to bring governance along with
`--governance on`. Without a terminal, setup refuses the move and saves nothing.

Tell them what it asks, in order: the personal access token, which they paste at a prompt that shows
nothing, then press Enter; and whether to turn on Mezmo Governance. On a rerun, Enter at a token
prompt keeps the one already saved; with only a service key saved, Enter skips the personal access
token. It checks the token with Mezmo, and saves nothing unless every
check passes. If the governance test call fails, setup saves the rest with governance off, prints
`FAIL` and what to fix, and exits 1:

- No default policy: an admin sets one in Mezmo Governance, or assigns the agent a policy if it is
  already registered. Then they run setup again. This holds for an existing account
  too.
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

With governance on, make the first governed call. Make up a check word for this run: 12 random
lowercase letters and digits, such as `k3f9q2x7m1ab`, new each time. Run this harmless shell command
with it in place of `<nonce>`:

```bash
echo mezmo-check-<nonce>
```

**A call that runs is not proof that Mezmo Governance checked it, and a block is not proof that a
policy did.** A hook says `Policy denied the call.` even when Mezmo's evaluation failed. Only Mezmo's
own decision on the call is proof; a hook's message, a status line or a local file is not. Whether
the call ran or was blocked, read the decision from Mezmo:

1. Call the `mezmo` MCP tool `list_governance_decision`. It lists the account's decisions, newest
   first. Your own Mezmo MCP calls get decisions too; skip them.
2. Look for a decision that meets all of these:
   - Its `request_id` starts with `codex:`.
   - Its `items` hold a `Bash` call with `tool_namespace` `codex`.

   Read pages with `meta.nextCursor`, up to five pages first.
3. Read each candidate with `get_governance_decision`, with its `workflow_id`. It is the one when an
   item's `arguments.command` is exactly the command you ran, check word and all. Only the check word ties a
   decision to this run: another session's decision has another word. A denied call prints nothing:
   select the decision by the check word in its `arguments.command`, never by output or by a time.

If the pages you read end with a `meta.nextCursor` and hold no match, the decision was not found in the pages read: the result is unknown, not a pass. Read further pages, or ask the person.

That decision is the proof only when Mezmo's policy judged the call: its `evaluation.errors` is empty
and its `evaluation.recourse` is `allow` or `deny`. A decision with errors means Mezmo failed closed,
not that a policy checked the call, whatever the hook's message said. Tell the user the session is
governed, and name the decision's time and recourse:
`allow` means Mezmo allowed the call; `deny` means Mezmo blocked it.
Allowed does not mean it ran: Codex can still block it at its own approval check.
Read the tool's own result to say whether it ran.

Only a list read to its end, with no `meta.nextCursor`, and no match means Mezmo Governance did not check the call. If it was blocked, relay the hook's
message too. The user trusts the five Mezmo hooks
in `/hooks` (step 6), or turns governance on for this environment with setup (step 4). `--status`
(step 1) shows whether governance is on.

If the tools are missing, or Mezmo refuses the read, the result is unknown, not a pass. Tell the
user Mezmo couldn't show the decision, and don't say the session is governed. The tools are missing
when an earlier setup turned on only the ledger tools: the user runs setup again (step 4), then quits
Codex completely and starts it again. A refusal names what the token lacks.

Then the user can ask Codex to investigate an incident: it reads the Mezmo ledger first.

The same steps, for any agent, are in the Set up Mezmo guide:
https://github.com/mezmo/agent-plugins/blob/main/docs/set-up-mezmo.md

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
   Give each entry its `outcome`. "Who changed `<service/env>`?" is the same call: list the entries
   whose `access` is `write` and whose `outcome` is `ran`, and call them "write-classified calls
   that ran", never changes. The ledger sets `access` from the words of the command, so an `echo` of a
   `kubectl` write can count. Say that something changed only when another source shows it, such as a
   read-only look at the service. Show a write whose `outcome` is `not_run` (denied, or held and never
   run) or `failed` as that, with its `decision.status`, and one that is `no_result`, `running` or
   `unconfirmed` as not confirmed. Say so when `truncated` is true.) Ask for the service.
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

If the user wants a first pipeline built from a proposal, preview it inside the sandbox:

```bash
python3 "<plugin root>/mezmo_setup.py" --first-pipeline --source <type>
```

`<type>` is `http`, `fluent` or `mezmo-agent`; left out, it takes the scan's first proposal it can
build. The preview prints the manifest (one source, one transform, the Log Analysis destination)
and every call it would make, and sends and saves nothing. Show it and ask whether to go on. If yes,
ask the user to run the same command with `--apply` in their own terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup --first-pipeline --source <type> --apply
```

It needs the network and the saved token, which the sandbox can't reach. It creates the pipeline
with the saved personal access token, saves the source's access key in the store setup uses (never
shown), sends one test event to an `http` source and checks pipeline health. A failure before the
key is saved deletes the pipeline again. It is experimental: it runs only when `MEZMO_EXPERIMENTAL`
names `first-pipeline` (and `scan` too, without `--source`).

## 10. Optional: telemetry

Only if the user asks to send Codex's own telemetry (OpenTelemetry logs, traces and metrics) to
Mezmo. It needs a Mezmo **ingestion key**, from **Settings > API Keys > Ingestion Keys**, not the
personal access token, and setup must have run once (step 4). Show what it writes, inside the
sandbox:

```bash
python3 "<plugin root>/mezmo_setup.py" --preview --telemetry on
```

It shows the `[otel]` table setup adds to Codex's `config.toml`: each signal over OTLP/HTTP to
`https://logs.mezmo.com/otel`, a `headers_helper` that reads the key from the key store, so
`config.toml` never holds it, and no tool output. Prompts stay out too. If it says setup stops at
OpenTelemetry settings it did not write, the user removes them first. Ask whether to go on; if yes,
ask them to run this in their own terminal, outside Codex:

```bash
~/.mezmo/bin/mezmo-setup --telemetry on
```

It asks for the ingestion key at a prompt that doesn't show it (Enter keeps a saved one), backs up
`config.toml` and writes the table. They quit Codex completely and start it again for it to apply.
`~/.mezmo/bin/mezmo-setup --telemetry off` takes it out again, with the key.
