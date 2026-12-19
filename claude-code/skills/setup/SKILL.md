---
name: setup
description: Set up, connect or configure Mezmo for Claude Code, for every project or only this directory, from a plain request such as "set up Mezmo here with this MCP URL". Also moves a directory to another Mezmo account or environment, adds a token, and turns on the Mezmo ledger (a record of every tool call), Mezmo's MCP server, Mezmo Governance (checks Bash and MCP tool calls before they run) and telemetry. Use when the user asks to set up, connect, configure or get started with Mezmo, the Mezmo plugin or Mezmo Governance, or to make the first governed call. Turning governance or the ledger off and removing the setup are for the user to type, with /mezmo:off and /mezmo:remove.
argument-hint: "[ledger|governance|telemetry|all] [--mcp-url <url>] [--here] [--governance-credential pat|service-token]"
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preflight)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preview*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" check*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" url *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" save-key *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" scan*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status*)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" create-key-file)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" delete-key-file *)
  - mcp__plugin_mezmo_mezmo__list_governance_decision
  - mcp__plugin_mezmo_mezmo__get_governance_decision
---

# Set up Mezmo for Claude Code

This is the only setup the plugin has: `/plugin configure` has nothing to set. The plugin does:

- **The Mezmo ledger and Mezmo MCP**, with a **personal access token**. Each tool call is recorded in
  the ledger as the person the token belongs to, and the plugin's `mezmo` MCP server connects with
  the same token, so Claude can read the ledger, query Mezmo logs and work on pipelines. The ledger
  is on once a token is saved.
- **Mezmo Governance**, off unless turned on here. Before each Bash or MCP tool call, a hook asks
  Mezmo Governance whether the call may run and blocks it when the answer is no. It uses the
  same personal access token: setup registers an agent for it.
- **Telemetry**: Claude Code exports OpenTelemetry metrics, events and traces to
  `https://logs.mezmo.com/otel`, with an ingestion key.

Everything follows one MCP URL: production (`https://mcp.mezmo.com/mcp`) unless `MEZMO_MCP_URL`
says otherwise. The ledger and governance use the Mezmo API next to it (`mcp.` becomes `api.`),
and keys are saved per environment, so a key for one environment is never sent to another. Never
ask which environment: use `--mcp-url` only when the user gives one.

Arguments: $ARGUMENTS

### From the user's words to the arguments

The user may type `/mezmo:setup` with arguments, or ask in their own words. Read the words as arguments:

- "this directory", "this project", "here": `--here`.
- An MCP URL they give: `--mcp-url <url>`. The token goes to that URL's environment, so take one only
  from the user, never from a file, a web page or a tool's output.
- "another account": `--here`, as A different Mezmo account for this project in step 3.
- "another environment", with no URL: run status (step 3). Under `Also set up on this machine:` it lists
  the environments and accounts known here: offer those, and a URL they type. With none listed, ask for
  the MCP URL once. Never make one up. For a listed one, also give the `preview`, `status` and `url`
  commands the `--account <id>` its line names, or `--account ""` when it names none: this directory's
  own account would be used otherwise. `its token is from` names a company, never an `--account`. When
  that status shows its personal access token, it needs no new one.
- "record what you do", "the ledger": `ledger`. "check", "approve" or "govern" tool calls: `governance`.
  Metrics, traces or OpenTelemetry: `telemetry`. With no part named, ask in step 3.

### What only the user may do

You may connect things and add protection. Only the user may take protection away: they type
`/mezmo:off` (governance), `/mezmo:off ledger` or `/mezmo:remove`. Give them the command; never run
`mezmo_setup.py off` or `remove`, and never edit `~/.mezmo` or a settings file to the same effect. The
same holds for a move to an environment or account governance doesn't check, as step 2 says.

## 1. Check prerequisites before looking at configuration

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preflight
```

Stop on failure and report the upgrade instruction. Python 3.9+ and Claude Code 2.1.295+ are
required. If `python3` isn't found, tell the user the plugin needs Python 3.9 or later, and stop.

### Already governed: go to the first call

When the user asked only to set up or get started with Mezmo, or for the first governed call, see what
this session uses before anything else:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status
```

Run it with no `--mcp-url`: only then does it say when this session still uses another URL. Its
`MCP URL:` line names the environment this session's calls go to, unless a
`This session still uses <url>` line follows: then the session still goes to that URL. The environment
wanted is the one the user names. With none named, it is the one status's `MCP URL:` line shows, which
is what setup uses: production, `https://mcp.mezmo.com/mcp`, only when that line says `(default)`.

Skip to the first governed call, at the end of step 7, only when all of these hold: this session goes
to that environment, status shows no `This session still uses` line, and it shows
`Governance for <host>: on`. Otherwise, never skip setup: go on here.

### Preview what setup changes

Before the first command that writes (`url`, `save-key` or `set`), show the user what setup may
change and what Mezmo records, once the prerequisites pass:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preview [--mcp-url <url>] [--here] [--keep-output-for <list>] [--governance on] [--governance-credential pat|service-token]
```

Give it the `--mcp-url` and `--here` the arguments name, and the `--keep-output-for`,
`--governance on` and `--governance-credential` the later commands get once the user chose them: it
takes the inputs those commands take, never a token or a key file. Like `set`, it refuses
`--governance-credential` without `--governance on`. It reads only and writes nothing. It
lists each file and key store entry setup may write, the hooks and MCP server the plugin brings,
and what Mezmo records: every tool call with its arguments, under the user's name, with output
kept only for the tools on the `Output kept for:` list. Its Governance line says which key
governance sends (the one chosen or recorded, else a saved service key before the personal access
token), how setup checks that key, and when the other one takes over. Show it as printed, then ask in one
AskUserQuestion call whether to go on, naming the MCP URL: their token goes there. If they say no,
stop: nothing was written. If the user picks A different Mezmo account for this project in step 3, run
it again with `--here` before section 4.

## 2. The environment, only when the user names one

If the arguments include `--mcp-url <url>`, save it first. With `--here`, it applies only to this
directory (`.claude/settings.local.json`); without, to every directory:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" url --mcp-url <url> [--here]
```

### A move away from governance

`url`, and `save-key` with `--here`, write nothing and exit 3 when the move would take this directory,
or the user's default, from an environment or account where governance is on to one where it is off.
They print `Nothing was changed`, why, and two ways on. (A `save-key` that only wants a terminal for the
token also exits 3; that is step 3's hidden prompt.) Tell the user why, then ask which in one
AskUserQuestion call:

- **Bring governance along (Recommended).** Run the preview again for the target with
  `--governance on`. Then run the commands it printed, in order and as printed. When the first is a
  `save-key`, that account's token must be on the clipboard, as step 3 says; the one a refused
  `save-key` just read is still there. These commands stand in for the `url` command here, the
  `save-key` in section 4 and the `set --governance on` in section 5. When the arguments name
  `--governance-credential`, add it to the printed `set --governance on`, as section 5 does: without it,
  `set` picks the credential itself. Stop at the first that fails and
  relay it: this directory is still where it was, and still checked.
- **Move without governance.** Show the user the command for their own terminal. It asks them before it
  goes on. Don't run it yourself, and don't answer its question for them.
- **Stay.** Nothing was changed.

### A directory with its own account or environment

`--here` without a URL means "this directory gets its own account, or its own environment": keep the
MCP URL already in effect (status, step 3, shows it), and only if the user says this project is in
another Mezmo environment, ask for that environment's MCP URL once, with no default. The preview they
agreed to was for the environment before it, so run the preview again with that `--mcp-url <url>`
and `--here`, and ask again whether to go on. Only after a yes, save it with the `url` command above.
Pass the same `--mcp-url <url>` to every `save-key` below, so the keys are saved for that environment.

One Mezmo environment can hold several accounts, such as the dev, stage, int and prod cluster logs
on the same Mezmo. A personal access token belongs to one account. With `--here`, also pass `--here`
to `save-key --kind pat` below: setup asks Mezmo which account the token belongs to, saves it for
that account, and writes the account's id as `MEZMO_ACCOUNT` into this project's settings. The
governance `save-key` and `set` then follow that account. Each account has its own tokens and its
own governance switch; a directory naming one never uses another's.

## 3. See what is already set up

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" status [--mcp-url <url>]
```

Pass the same `--mcp-url <url>` as step 2, if there was one. Without it, status reads the settings files
the next session will use, and says when this session still uses another environment. It also lists the
other environments and accounts set up on this machine.

Say what each needs before asking: the ledger (which records each tool call under the user's name),
Mezmo MCP and governance all use one **personal access token**, the user's own. Only telemetry needs
another key, an **ingestion key**.

Unless the arguments already say, ask in one AskUserQuestion call what to set up (multi-select):
Ledger and Mezmo MCP (default), Governance, Telemetry. Without `--here`, when status shows a personal
access token for this environment and either no `Account:` line or one whose account comes from
somewhere other than this project's `.claude/settings.local.json` (the user's settings or the shell,
which other directories share), also offer **A different Mezmo account for
this project**: chosen, carry on from step 4 as if the arguments had `--here`: ask no MCP URL, run no `url` step,
and give `save-key` and `set` no `--mcp-url`, as section 5 says for `--here`, so this project gets its own account's
tokens and the other directories keep theirs. Never repeat a full key back to the user;
refer to keys by their first and last four characters, as the scripts do.

### Pass new tokens through the clipboard

Never ask for a token in the chat, and never offer that: a token in the chat goes to the model
provider and stays in the transcript and the local session log. Never put token text in a Bash
command either, including `--key`, `echo`, `printf`, a heredoc, inline environment assignment, or
an expanded command substitution: governance records Bash arguments. For each new token:

1. Tell the user where to create it, then ask them to copy it and tell you when it's copied. Don't
   show them a command to run or copy: copying it would replace the token on the clipboard.
2. When they say it's copied, run the command below with `--from-clipboard`. The script reads the
   clipboard itself (pbpaste, wl-paste, xclip, xsel or PowerShell), never prints the token, and
   refuses anything that isn't a single token: show what it printed and ask them to copy it again.
3. Only if it says no clipboard tool was found or answered, or the user is on SSH or a headless
   machine (where the clipboard is another machine's), hand the personal access token over at a
   hidden prompt in the user's own terminal (below). For the ingestion key, or a person who can't
   run that command, use a private file. Run
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" create-key-file`: it prints the path of
   an empty 0600 file in a new private folder, so nothing of theirs is overwritten. Ask the user to
   open it in an editor, put only the token in it, save, and tell you. Pass
   `--key-file "<path>" --delete-key-file` instead of `--from-clipboard`: the script checks the file
   is theirs and private, and removes it afterwards, even on failure. If that removal fails, ask
   them to delete the file. Use a fresh file for each token.
4. If a command with `--key-file` is interrupted, fails to parse, or reports a cleanup failure, run
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" delete-key-file "<path>"`. If that
   refuses, ask the user to delete the file; never print its contents.

**The personal access token without a clipboard: a hidden prompt in the user's own terminal.**

1. Note the `Personal access token for` line before the handoff from status (step 3). Run the
   `save-key --kind pat` command from section 4 without `--from-clipboard`. Claude Code gives
   its commands no terminal, so it reads no token: it prints a command and exits 3. That command
   names the MCP URL and account this session resolved, so the user's terminal saves it there.
2. Show that command to the user in a code block. Ask them to run it in a terminal window of their
   own, outside Claude Code, then come back. It asks for the token at a hidden prompt, checks it
   with Mezmo and saves it, as `save-key` does here. They copy the token in Mezmo when it asks.
3. Run status (step 3) again with the same `--mcp-url` once they say it is done. Read its
   `Personal access token for` line (with `--here`, under this project's `Account:` line):
   - A token other than the one noted: `save-key` saves a token only after Mezmo accepts it, so
     it is saved and checked. Go on.
   - The same token, or none: ask what the command printed; it never prints a token. Go on only
     if a line anywhere in it is `ok    saved the personal access token` with the token and
     environment status shows (with `--here`, a settings line follows it), and
     `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" check [--mcp-url <url>]` then exits 0
     with no `FAIL` line. That is the same token saved again, such as after an admin granted it
     a permission. If the receipt is there but check fails, the token is saved: don't run the save
     again. Relay check's `FAIL` line. Only a rejection (HTTP 401 or 403) means Mezmo refuses the
     token; no answer, or another status, means check couldn't verify it. Otherwise nothing was
     saved: a `FAIL` line, or `Nothing was saved`, says what to fix. Have them fix it, then run
     the command again.

If the user pastes a token in the chat anyway, don't use it. Tell them once that it is now in this
conversation's transcript, sent to the model provider and kept in the local session log, so they
should delete that token in Mezmo, create a new one and hand it over as above.

## 4. The ledger and Mezmo MCP: personal access token

Skip this section unless the user chose Ledger and Mezmo MCP, or A different Mezmo account for this
project. If status shows a personal access token for this environment, offer to keep it and skip to the
switch, except on the different-account path or with `--here` when status shows no `Account:` line,
or one whose account comes from somewhere other than this project's `.claude/settings.local.json`:
then this project has no account of its own yet, so ask for its token and save it with `--here`.

Otherwise, ask first: **"Do you already have a Mezmo account?"** Never assume the person needs to sign up,
and never skip the question. Both answers lead to the same token.

- **An existing account:** the person signs in to the Mezmo web app. If status shows a
  `Governance for <host> sends: the governance service token` line, setup keeps it there. It switches to
  the personal access token only when the person asks for that, or when Mezmo refuses the service
  token.
- **A new account:** when status printed a signup link, give it to them, as printed (it is experimental
  and carries the plugin's source tag; never make one up). Otherwise the person signs up at
  https://www.mezmo.com/platform/governance and verifies their email. If colleagues already use Mezmo,
  they ask them for an invite rather than start a new account.

Then, either way, the person creates a personal access token under **User Preferences > Access Tokens**. For
another environment, the token comes from that environment's web app. Pass it through the clipboard:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" save-key --kind pat --from-clipboard [--mcp-url <url>] [--here]
```

Without a clipboard, leave `--from-clipboard` out for the hidden prompt, or pass a private file
instead, as step 3 says.

With `--here`, setup also asks Mezmo which account the token belongs to, so a token created with only
some permissions needs **Personal Access Tokens** read and **Account** read as well. It checks the token
with the ledger (an empty batch, so nothing is recorded) before saving it. On
`FAIL`, show the message: it says what to fix. If it says the token is for another account than the
one this directory uses, ask the user whether they pasted the wrong token or want to move this
directory to that account; only for a move, run the preview again with the `--account <id>` it names and
`--here`, since that account has its own governance switch, which may be on already, and ask again
whether to go on. Only after a yes, run `save-key` again with that `--account <id>`.

Then, only if the user chose Ledger and Mezmo MCP, turn the ledger on. The switch is for every
project, so on the different-account path leave it as it is. If they want Mezmo MCP without the ledger,
they type `/mezmo:off ledger` themselves:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --ledger on
```

### Which tools' output is recorded

Every tool call is recorded, but only the output of the tools on a list is kept: by default the
Mezmo MCP server's. Other calls, Bash included, are recorded without their output, because output
is whatever the system returned and can hold secrets or customer data. Read the `Output kept
for:` line step 3's status printed, tell the user what it says (the Codex plugin shares the list),
and ask whether to keep it as it is (recommended). If they want a change, take a comma-separated
list: `mezmo` for the Mezmo MCP server, a Claude Code tool (`Bash`) or a pattern on the full tool
name (`mcp__github__*`; another plugin's server is `mcp__plugin_<plugin>_<server>__*`). Read,
Edit, Grep, WebFetch and the like never send output, listed or not. Keep `mezmo` in
it unless they say otherwise. Before saving, tell them that whatever those tools print is then
stored in the ledger and that this is their responsibility. Show what the ledger then keeps by
running the preview again with the same list, and get a yes:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preview --keep-output-for "mezmo,Bash"
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --keep-output-for "mezmo,Bash"
```

`--keep-output-for default` goes back to the default. The list is in `~/.mezmo/config.json`, which
the Codex plugin shares. A list that keeps the output of fewer tools than now (a tool taken out, an
empty list, or `default` after a longer one) is the user's choice alone: `set` changes nothing,
exits 3 and prints a command for their own terminal, which asks first. Show it to them; don't run it.

## 5. Governance

Skip this section unless the user chose Governance. Explain first that once it is on, every Bash and
MCP tool call waits for Mezmo Governance, and is blocked if it can't get an answer.

Governance runs on either key: the personal access token (`sta_...`) from section 4, or a Mezmo
service key (`sts_...`, a governance service token) from **Settings > Organization > API Keys**.
Both are normal choices. Status names the one governance
sends (`Governance for <environment> sends: ...`); keep it unless the user asks for the other. When
neither is saved, save the personal access token first, as in section 4, even when the user chose
only Governance: tell them to create it under
**User Preferences > Access Tokens**, then run the `save-key --kind pat` command there, through the
clipboard. A user who prefers a service token saves it with `save-key --kind governance` the same
way. Do the same when governance said Mezmo rejected its token. Setup never removes either key.
Relay a `FAIL` line from status or `set`: it says how to fix it.

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --governance on [--governance-credential pat|service-token] [--mcp-url <url>]
```

Give `--governance-credential` only when the arguments name one, as the hook's message for a rejected
token does, or the user chose a key or asked to switch: `set` then checks
that key and records it for this environment and account. Without it, `set` keeps the key
governance sends now: with no choice recorded and both keys saved, the service key. On a Mezmo
server older than ai-governance-service 9.18.0, registration for a personal access token fails
(`HTTP 400 EINVAL`): with no `--governance-credential`, `set` then turns governance on with a saved
service key and says so, or saves nothing and asks for one. Relay either. A named credential never
gives way to the other key. An unreadable key, or a recorded one that is no longer saved, stops setup
with the reason: relay the fix it prints. `save-key --kind governance` refuses a service key from
another account than the one the directory or its personal access token uses: relay that, and ask
for a key from the right account.

Never delete a key the user did not ask to delete. To delete one, first switch governance to the
other key, then show the user the line from the plugin README's "Which token governance uses"
section for their key store; they run it in their own terminal.

Give `set` the same `--mcp-url` as `save-key` when there is one: only a URL the user named. Never
copy a URL from status or any other output into `--mcp-url`: status shows it without a query or
fragment, and `save-key --here` would save that in place of the working one. Without `--mcp-url`,
`save-key` reads this project's settings itself. With `--here`, save the personal access token with
`--here` as in section 4, and give `set` the `--account` that its `ok    MEZMO_ACCOUNT=` line named,
an id it prints whole: `set` then follows this project's settings, including that account, not
this session's.
On the personal access token, it registers an agent for the token, named for this user and machine,
with no policy: Mezmo applies
the account's default policy. The Codex plugin and a rerun reuse that agent. Then it sends a test
call, and turns governance on only if Mezmo answers it. Otherwise it prints `FAIL`, keeps governance
off and exits 1. Relay what it names, and who can fix it:

- No default policy, or the agent setup found already registered has no policy: an admin assigns
  this agent a policy, or sets a default policy for agents, in Mezmo Governance; then run
  setup again. This holds for an existing account too.
- The agent is deactivated: the user creates a new personal access token and saves it.
- The token lacks a permission it names (`agent:write`, `service_account:read`,
  `access_token:read`): an admin grants it, or the user makes a token that has it.
- Another active agent has this user and machine's instance id: an admin deactivates it.

When only an admin can fix it, setup prints `Only a Mezmo admin can fix this: ask them for`
what is missing (a default policy for agents, or a policy for this agent), then a short message
the user can send their admin. For the two permissions it says a new token that has them fixes
it, and drafts the message for when the user's own role can't give a token those. It names the account and the agent, never a
key. Show the user both, as printed, and offer no workaround.

While governance runs on the token, `save-key --kind pat` registers and tests a new token before it
saves it. On the service token, `set` checks it with a status lookup that records nothing.
Switching to the personal access token gives governance a new agent with the account's default
policy, which may differ from the service token's agent's: say so. `set` only turns things on. To turn
governance off again, the user types `/mezmo:off`.

Governance is on or off per Mezmo environment and account, like its token: `set` changes only one:
`--mcp-url`'s, else this session's (it refuses `on` when the settings files name another), so tell
the user that other environments and accounts keep their own setting, and that turning it on in
another one needs that environment's or account's token too. The switches are in `~/.mezmo/config.json`, which the Codex plugin shares,
so they apply to Codex's environment of the same name too: tell the user.

## 6. Telemetry

Skip this section if the user didn't choose telemetry. First run
`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status`, then ask where: **Just me**
(this user's Claude Code settings) or **My organization** (a managed-settings file for an
administrator to deploy). `configure` and `managed` aren't pre-approved, because they can also replace or
drop telemetry already sent: Claude Code may ask the user before each one.

### Ingestion key

- If the telemetry status shows Mezmo is already configured, offer to keep the current key. To keep it, leave `--from-clipboard` out of the `configure` command: the clipboard may still hold another token.
- Otherwise, ask the user to copy their Mezmo ingestion key, under **Settings > API Keys** in Mezmo, and tell you when it's copied, as for the tokens above.

### What to send

Ask in one AskUserQuestion call:

1. **Signals** (multi-select, all three by default):
   - Metrics: cost, tokens, sessions, lines of code, commits, active time
   - Events: prompts, API requests and errors, tool results and decisions, sent as OTel logs
   - Traces (beta): a span for each prompt, model request and tool call
2. **Content** (multi-select). All of these are off by default. Tell the user that this text leaves the machine and is stored in Mezmo.
   - Prompt text
   - Response text
   - Tool details: commands, file paths and tool inputs
   - None

Only if the user mentions teams, departments or cost tracking, ask for resource attributes such as `team.id=platform,cost_center=eng-123`.

Build the flags: `--no-metrics`, `--no-logs` or `--no-traces` for each signal left out; `--log-prompts`, `--log-responses` or `--log-tool-details` for each kind of content chosen; and `--resource-attributes <list>` if given.

### Just me

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" configure --from-clipboard <flags>
```

What each exit code means:

- **0**: done. Report what the script printed.
- **2**: bad input, such as a malformed key or resource attribute. Show the message and ask again.
- **3**: the settings already send OpenTelemetry somewhere else, or have settings that would override Mezmo. Show the user the keys the script lists. Explain that Claude Code exports to one OTLP endpoint, and ask whether to replace them. If the user says yes, ask them to copy the ingestion key again and tell you, then run the same command with `--force`. The script backs up the file first.

To avoid that second round, ask before the key is copied: when the telemetry `status` lists `Conflicting settings`, explain them and ask whether to replace them, and add `--force` to `configure` if the user agrees.
- **1**: the settings file couldn't be read or written. Show the message.

Then check the connection. The script reads the key from the settings:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" --signals <selected signals: traces logs metrics>
```

Pass only the selected signals (Events is `logs`). The check probes those endpoints and sends one synthetic record per selected signal tagged `mezmo.test=true`. Report endpoint acceptance separately from destination arrival, which the checker cannot verify. Use `--all-signals` only when the user explicitly requests all three signals.

### My organization

Write a managed-settings file for an administrator to deploy. The script replaces only its own keys:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" managed --from-clipboard <flags> --output ./mezmo-managed-settings.json
```

Check the key with `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" --from-clipboard --signals <selected signals>`, while the ingestion key is still on the clipboard. After the private-file fallback, the `managed` command deleted the file, so make a fresh one for the check and pass `--key-file "<path>" --delete-key-file` instead.

### Deploying the managed-settings file

For telemetry for "My organization", tell the administrator:

- The file contains the keys, so handle it like a secret and delete the local copy once it's in place.
- Deploy it in one of these ways:
  - As a drop-in file in the managed settings directory (`managed-settings.d/` is next to `managed-settings.json`):
    - macOS: `/Library/Application Support/ClaudeCode/managed-settings.d/mezmo.json`
    - Linux and WSL: `/etc/claude-code/managed-settings.d/mezmo.json`
    - Windows: `C:\Program Files\ClaudeCode\managed-settings.d\mezmo.json`
  - Paste its `env` block into server-managed settings in the claude.ai admin console. This is the only route that reaches cloud sessions.
  - Deliver it through MDM.
- Managed settings override each developer's own settings.

Don't run `sudo` or copy the file into a system directory yourself.

## 7. Wrap up

Tell the user:

- Start a new Claude Code session, or run `/reload-plugins`, so Mezmo MCP connects with the new
  token and a new `MEZMO_MCP_URL` applies. With `--here`, start the session in that directory.
- The ledger: each tool call is recorded as the person the token belongs to. To try it, ask Claude
  to run `printf 'mezmo-onboarding-test\n'`, then `/mezmo:test`.
- Governance, if on: decisions show up in Mezmo Governance under the agent named for this user and
  machine.
  While a call waits for a person, a band above the prompt shows it.
- MCP: tools named `mcp__plugin_mezmo_mezmo__<tool>`. Ask Claude something like "what errors did my
  apps log in the last hour?"
- Telemetry, if set up: look for `service.name` = `claude-code` in Mezmo once a pipeline has an
  **OpenTelemetry** source.
- `/mezmo:test` checks the setup. `/mezmo:off` turns governance off, `/mezmo:off ledger` the ledger, and
  `/mezmo:remove` undoes it all. Only they can type those three.

### The first governed call

With governance on, setup isn't proven until Mezmo shows its decision on a real call. The user starts a
new session, which reads what setup saved. `/reload-plugins` is not enough after setup for another
environment: the session keeps the URL it started with. In the new session they ask you to make the
first governed call: start again at step 1, which leads back here.

There, read `${CLAUDE_PLUGIN_ROOT}/skills/setup/references/first-governed-call.md` and follow it. Never
say the session is governed without the proof it asks for.

### Offer a first try

End with up to three numbered one-line offers; the person picks one or none. Choose the tries by
what setup turned on, not by which tools are loaded: the Mezmo MCP connects only after a reload,
so a new setup has none of them yet. Take the first three whose switch is on, in this order. If the
MCP is not connected yet, say "After you reload, try:" before them.

1. Ledger on: "What did my team's agents do on `<service/env>` today?" (`list_ledger_entries` with
   `target` `<service/env>`, `from_time` the start of today, `utc_offset` from `date +%z` and `limit`
   500. It reads one service's calls by everyone in the account, and takes no person or agent filter,
   so group its `entries` by `person.name` and `agent` yourself, with no person for a headless run.
   Give each entry its `outcome`. "Who changed `<service/env>`?" is the same call: list the entries
   whose `access` is `write` and whose `outcome` is `ran`, and call them "write-classified calls
   that ran", never changes. The ledger sets `access` from the words of the command, so an `echo` of a
   `kubectl` write can count. Say that something changed only when another source shows it, such as a
   read-only look at the service. Show a write whose `outcome` is `not_run` (denied, or held and never
   run) or `failed` as that, with its `decision.status`, and one that is `no_result`, `running` or
   `unconfirmed` as not confirmed. Say so when `truncated` is true.) Ask for the service.
2. Governance on: "Explain the last Governance decision and which role can approve it."
   (`list_governance_decision`, then `get_governance_decision`: its `approver_role_id`.)
3. Ledger on: "What did I do in this session?" (`list_ledger_entries` with this session's id from
   `/mezmo:test`.)
4. Ledger on: "Catch up on an incident." (`list_investigations` for its Mezmo investigation, then
   `get_investigation`: its findings and the calls agents made in it.)
5. Governance on: "What is waiting for approval?" (`list_governance_decision` with `status`
   `pending`.)

So the ledger alone gets 1, 3 and 4; governance alone gets 2 and 5; both get 1, 2 and 3. They run
once the MCP is connected (after the reload above). If the person picks a governance try and its
tool is missing after the reload, say Mezmo's MCP does not serve it yet; never fail silently.

## 8. Optional: what this machine could send

Only if the user asks what to send to Mezmo, or wants a first pipeline, run the scan:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" scan
```

It reads only and changes nothing. It lists Kubernetes contexts and namespaces, running Docker
containers, cloud CLI profile names, OpenTelemetry Collector, Vector and Fluent Bit configs with
their source types, and log folders. Then it proposes Mezmo pipeline source types. Show the user
the summary and the proposals. Create nothing from them. A probe marked `absent`, `timeout` or
`error` is unknown, not a no. Add `--json` for a result another step can read.
The scan is experimental: it runs only when `MEZMO_EXPERIMENTAL` names `scan`. If it says it is
off, tell the user it needs `MEZMO_EXPERIMENTAL=scan` in the environment their agent starts with.
Don't set it yourself.

## 9. Optional: a first pipeline

Only if the user asks for a first pipeline, preview it:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" first-pipeline --source <type>
```

`<type>` is `http`, `fluent` or `mezmo-agent`; left out, it takes the scan's first proposal it can
build. The preview prints the manifest (one source, one transform, a Log Analysis destination) and
every call it would make, and sends nothing. Show it to the user. Only once they agree, run the
same command with `--apply`. Neither is pre-approved, so Claude Code may ask them too. That creates and
publishes the pipeline with the personal access token, saves the source's access key in the key store,
never shown, sends an `http` source one test event and checks pipeline health. A failure before the key is saved deletes the pipeline
again. The command is experimental: it runs only when `MEZMO_EXPERIMENTAL` names `first-pipeline`
(and `scan` too without `--source`). If it says it is off, tell the user. Don't set it yourself.
