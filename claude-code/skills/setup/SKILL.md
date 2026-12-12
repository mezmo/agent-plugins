---
name: setup
description: Set up Mezmo for Claude Code - record every tool call in the Mezmo ledger and connect Mezmo's MCP server with a personal access token, optionally check Bash and MCP tool calls with Mezmo Governance with the same token, and send telemetry (metrics, events and traces) to Mezmo. The only way to set up the plugin; also points one directory at another Mezmo environment.
argument-hint: "[ledger|governance|telemetry|all] [--mcp-url <url>] [--here]"
disable-model-invocation: true
allowed-tools:
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" *)
  - Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" *)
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

## 1. Check prerequisites before looking at configuration

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" preflight
```

Stop on failure and report the upgrade instruction. Python 3.9+ and Claude Code 2.1.295+ are
required. If `python3` isn't found, tell the user the plugin needs Python 3.9 or later, and stop.

## 2. The environment, only when the user names one

If the arguments include `--mcp-url <url>`, save it first. With `--here`, it applies only to this
directory (`.claude/settings.local.json`); without, to every directory:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" url --mcp-url <url> [--here]
```

`--here` without a URL means "this directory uses its own environment or account": if status (step
3) shows the MCP URL already comes from this project's settings file, keep it; otherwise ask for its
MCP URL once, with no default. Pass the same `--mcp-url <url>` to every `save-key` below, so the keys are saved
for that environment.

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
the next session will use, and says when this session still uses another environment.

Unless the arguments already say, ask in one AskUserQuestion call what to set up (multi-select):
Ledger and Mezmo MCP (default), Governance, Telemetry. Never repeat a full key back to the user;
refer to keys by their first and last four characters, as the scripts do.

### Hand over new tokens without the chat

Never ask for a token in the chat, and never offer that: a token in the chat goes to the model
provider and stays in the transcript and the local session log. Never put token text in a Bash
command either, including `--key`, `echo`, `printf`, a heredoc, inline environment assignment, or
an expanded command substitution: governance and the ledger record Bash arguments.

**The personal access token: a hidden prompt in the user's own terminal.**

1. Note the `Personal access token for` line before the handoff from status (step 3). Run the
   `save-key --kind pat` command from section 4 as written, with no `--key-file`. Claude Code gives
   its commands no terminal, so it reads no token: it prints a command and exits 3. That command
   names the MCP URL and account this session resolved, so the user's terminal saves it there.
2. Show that command to the user in a code block. Ask them to run it in a terminal window of their
   own, outside Claude Code, then come back. It asks for the token at a hidden prompt, checks it
   with Mezmo and saves it, as `save-key` does here. They copy the token in Mezmo when it asks.
3. Run status (step 3) again with the same `--mcp-url` once they say it is done. Read its
   `Personal access token for` line (with `--here`, under this project's `Account:` line):
   - A token other than the one noted: `save-key` saves a token only after Mezmo accepts it, so
     it is saved and checked. Go on.
   - The same token, or none: ask for the last line the command printed. Go on only if it is
     `ok    saved the personal access token` with the token and environment status shows, and
     `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" check [--mcp-url <url>]` then exits 0
     with no `FAIL` line. That is the same token saved again, such as after an admin granted it
     a permission. Otherwise nothing was saved: a `FAIL` line, or `Nothing was saved`, says what
     to fix. Have them fix it, then run the command again.

**The ingestion key, or a person who can't run that command: a private file.**

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" create-key-file`. It prints only a
   path to an empty 0600 file inside a private 0700 directory.
2. Ask the user to fill it themselves: copy the token in Mezmo, then type
   `! pbpaste > "<KEY_FILE>"` here (macOS), or open the file in an editor, paste the token and
   save. Wait until they say it is done. Never read the file or show it.
3. Pass the quoted path as `--key-file "<KEY_FILE>" --delete-key-file`. The script checks
   ownership and permissions, rejects links, and removes the file after the action, including an
   action failure. Use a fresh file for each command; the previous one is gone.
4. If the command is interrupted, fails to parse, or reports cleanup failure, run
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_common.py" delete-key-file "<KEY_FILE>"`.
   If that refuses, ask the user to remove it locally; never print its contents.

If the user pastes a token in the chat anyway, don't use it. Tell them once that it is now in this
conversation's transcript, sent to the model provider and kept in the local session log, so they
should delete that token in Mezmo, create a new one and hand it over as above.

## 4. The ledger and Mezmo MCP: personal access token

Skip this section unless the user chose Ledger and Mezmo MCP. If status shows a personal access token for this environment, offer to keep it and skip to the
switch, except with `--here` when status shows no `Account:` line: then this project has no account
of its own yet, so ask for its token and save it with `--here`. Otherwise tell the user to create one in Mezmo under **User Preferences > Access Tokens**,
then have them type it at the hidden prompt (step 3):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" save-key --kind pat [--mcp-url <url>] [--here]
```

Only if they can't run the command it prints, add `--key-file "<KEY_FILE>" --delete-key-file`
with a private file instead.

With `--here`, setup also asks Mezmo which account the token belongs to, so a token created with only
some permissions needs **Personal Access Tokens** read and **Account** read as well. It checks the token
with the ledger (an empty batch, so nothing is recorded) before saving it. On
`FAIL`, show the message: it says what to fix. If it says the token is for another account than the
one this directory uses, ask the user whether they pasted the wrong token or want to move this
directory to that account; only for a move, run it again with the `--account <id>` it names. Then turn the ledger on, or off if the user only wants
Mezmo MCP:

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
stored in the ledger and that this is their responsibility, and get a yes:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --keep-output-for "mezmo,Bash"
```

`--keep-output-for default` goes back to the default. The list is in `~/.mezmo/config.json`, which
the Codex plugin shares.

## 5. Governance

Skip this section unless the user chose Governance. Explain first that once it is on, every Bash and
MCP tool call waits for Mezmo Governance, and is blocked if it can't get an answer.

Governance uses the personal access token from section 4; ask for no other token. If status shows
none saved for this environment, save one first, as in section 4, even when the user chose only
Governance: tell them to create it under **User Preferences > Access Tokens**, then run the
`save-key --kind pat` command there, which they finish at the hidden prompt. Do the same when governance said
Mezmo rejected its token. `set` registers the agent on the saved personal access token and, once
its test call passes, moves governance to it. An older setup's governance service token stays
saved for a plugin not yet updated; `set` prints how to remove it by hand once the Claude Code and
Codex plugins are both updated. Relay that, and a `FAIL` line from status or `set`: it says how to
fix it.

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --governance on [--mcp-url <url>]
```

Give `set` the same `--mcp-url` as `save-key` when there is one. With `--here`, always give
`save-key` and `set` this project's MCP URL (the one status shows) as `--mcp-url`, even when you
kept it, and save the personal access token with `--here` as in section 4: they then follow this
project's settings, including the account the personal access token step wrote, not this session's.
It registers an agent for the token, named for this user and machine, with no policy: Mezmo applies
the account's default policy. The Codex plugin and a rerun reuse that agent. Then it sends a test
call, and turns governance on only if Mezmo answers it. Otherwise it prints `FAIL`, keeps governance
off and exits 1. Relay what it names, and who can fix it:

- No default policy: an admin sets one in Mezmo Governance, then the user runs setup again.
- The agent is deactivated: the user creates a new personal access token and saves it.
- The token lacks a permission it names (`agent:write`, `service_account:read`,
  `access_token:read`): an admin grants it, or the user makes a token that has it.
- Another active agent has this user and machine's instance id: an admin deactivates it.

While governance runs on the token, `save-key --kind pat` registers and tests a new token before it
saves it. An older setup's governance service token keeps working until `set --governance on`
runs again. To turn governance off again: `set --governance off`.

Governance is on or off per Mezmo environment and account, like its token: `set` changes only one:
`--mcp-url`'s, else this session's (it refuses `on` when the settings files name another), so tell
the user that other environments and accounts keep their own setting, and that turning it on in
another one needs that environment's or account's token too. The switches are in `~/.mezmo/config.json`, which the Codex plugin shares,
so they apply to Codex's environment of the same name too: tell the user.

## 6. Telemetry

Skip this section if the user didn't choose telemetry. First run
`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" status`, then ask where: **Just me**
(this user's Claude Code settings) or **My organization** (a managed-settings file for an
administrator to deploy).

### Ingestion key

- If the telemetry status shows Mezmo is already configured, offer to keep the current key. To keep it, leave `--key` out of the `configure` command.
- Otherwise, the user needs their Mezmo ingestion key, under **Settings > API Keys** in Mezmo. Take it
  through a private file (step 3), never the chat.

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
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" configure --key-file "<KEY_FILE>" --delete-key-file <flags>
```

What each exit code means:

- **0**: done. Report what the script printed.
- **2**: bad input, such as a malformed key or resource attribute. Show the message and ask again.
- **3**: the settings already send OpenTelemetry somewhere else, or have settings that would override Mezmo. Show the user the keys the script lists. Explain that Claude Code exports to one OTLP endpoint. Ask whether to replace them. If the user says yes, run the same command with `--force`. The script backs up the file first.
- **1**: the settings file couldn't be read or written. Show the message.

Then check the connection. The script reads the key from the settings:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" --signals <selected signals: traces logs metrics>
```

Pass only the selected signals (Events is `logs`). The check probes those endpoints and sends one synthetic record per selected signal tagged `mezmo.test=true`. Report endpoint acceptance separately from destination arrival, which the checker cannot verify. Use `--all-signals` only when the user explicitly requests all three signals.

### My organization

Write a managed-settings file for an administrator to deploy. The script replaces only its own keys:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/claude_code_otel.py" managed --key-file "<KEY_FILE>" --delete-key-file <flags> --output ./mezmo-managed-settings.json
```

Check the key with `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_check.py" --key-file "<KEY_FILE>" --delete-key-file --signals <selected signals>`.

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
- `/mezmo:test` checks the setup, and `/mezmo:remove` undoes it.
