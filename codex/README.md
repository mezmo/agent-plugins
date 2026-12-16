# Codex + Mezmo Governance

Codex command hooks that record each tool call in the Mezmo ledger and, when
turned on, ask Mezmo Governance before each tool runs. With governance on, if
Mezmo denies the call or the hook cannot get an answer, the hook denies and
Codex skips the tool. The ledger and the Mezmo MCP need only a Mezmo personal
access token; governance is optional and uses the same token (see
[Setup](#setup) and [Ledger](#ledger)).
With governance on, the governance hook also appends a local JSONL record
after each approved tool finishes. It keeps up to 2000 characters of each tool
result, which can hold secrets, so the hook creates it readable by you alone
(file 0600, folder 0700).

Official docs: https://developers.openai.com/codex/hooks

The script needs Python 3.9 or later and uses only the standard library.

## Getting started

Mezmo needs Codex 0.174.0 or later (`brew upgrade --cask codex` or
`npm install -g @openai/codex`): setup refuses an older one. See
[The Mezmo MCP](#the-mezmo-mcp) for why.

1. `codex plugin marketplace add mezmo/agent-plugins`
2. `codex plugin add mezmo@mezmo`
3. Start `codex` as usual, in the default sandbox. Until Mezmo is set up,
   the hooks let every call run and record nothing, and Codex warns once a
   session "Mezmo isn't set up" (once the hooks are trusted, step 5).
4. Ask Codex to "set up Mezmo". Its `mezmo-setup` skill checks what is saved,
   says what setup turns on, and asks you to run one command in your own
   terminal, outside Codex:

   ```bash
   ~/.mezmo/bin/mezmo-setup
   ```

   It asks for a personal access token (create one in Mezmo under User
   Preferences > Access Tokens), at a prompt that shows nothing, and whether
   to turn on Mezmo Governance. A Mezmo service key works in its place: see
   [Setup](#setup). It checks the token, saves it in the
   Keychain, and connects the Mezmo MCP. Codex can't do this itself: its
   sandbox can't write `~/.mezmo`, Codex's `config.toml` or the Keychain. Then
   tell Codex it's done, and it checks what was saved. See [Setup](#setup).
5. Setup ends with "Quit Codex completely and start it again to use the Mezmo MCP":
   the app, the IDE extension and every `codex`, since Codex reads the variable setup
   puts in its `.env` only when it starts. Then run `/hooks`, and trust all
   five Mezmo hooks.
6. Ask Codex to investigate an incident, such as "investigate PagerDuty
   incident Q34FCCWSTU9OI2". Its `mezmo-investigate` skill joins the
   incident's investigation and reads the Mezmo ledger before it changes
   anything. See [Incident investigations](#incident-investigations).

Codex picks a plugin's skill when your request matches it. To name one
yourself, type `$` and pick it, or run `/skills`: Codex lists them as
`mezmo:mezmo-setup`, `mezmo:mezmo-investigate`, `mezmo:mezmo-test`,
`mezmo:mezmo-off` and `mezmo:mezmo-remove`. `mezmo-test` checks the setup
from inside the sandbox. Codex never picks `mezmo-off` or `mezmo-remove` on
its own (`allow_implicit_invocation: false`): you name them, and they hand
you the command for your own terminal. For the [file install](#install),
which has no skills, see [Setup](#setup) and
[Incident investigations](#incident-investigations).

## What Codex does differently

The Codex plugin does what the Claude Code plugin does, with these
differences. Each comes from Codex itself, checked on Codex CLI 0.177.4 and
its documentation, unless it says otherwise.

- **You run setup, not Codex.** Claude Code runs setup itself. Codex's
  sandbox can't write `~/.mezmo`, its own `config.toml` or the Keychain. A
  command Codex runs takes its input from Codex, not from you, so a token
  typed there would pass through the model. Codex can ask to run one
  command outside the sandbox (`approval_policy = "on-request"`), but in
  plugin 0.8.1 a fresh install refused that, and the sandbox did not reach
  the Keychain even with extra permissions; that was not tested again on
  0.177.4. Adding `~/.mezmo` as a writable root would
  let every command the agent runs change the governance settings. So the
  skills run only what reads: `--status`, `--preview`, `--scan` and the
  `--first-pipeline` preview. Each command that writes is one you run in
  your terminal.
- **Only you turn protection off.** Claude Code's `/mezmo:off` and
  `/mezmo:remove` are commands the model can't start. Codex has no such
  command: `mezmo-off` and `mezmo-remove` are skills Codex never picks on its
  own (`allow_implicit_invocation: false`), and they hand you the command.
- **One account per Mezmo environment.** Claude Code can name an account
  per directory (`MEZMO_ACCOUNT`, `--here`) in a project's
  `.claude/settings.local.json`. Codex has no safe place for it. A project's
  `.codex/config.toml` loads only in a trusted project, a profile needs
  `--profile` on each run, and Codex ignores `profile`, `profiles` and `otel`
  in a project's config. A project that changes the Mezmo MCP URL gets no
  token, on purpose (see [The Mezmo MCP](#the-mezmo-mcp)).
- **Telemetry is per machine, with fixed content.** `--telemetry on` writes
  Codex's `[otel]` table, which Codex reads only from your own
  `config.toml`. Prompts and tool output stay out; Claude Code's
  `--log-prompts` and `--log-tool-details` have no Codex option. It checks
  the ingestion key's form, not with Mezmo: Codex warns at startup if the
  helper finds no key, and Mezmo refuses a wrong one.
- **No `check`.** Claude Code's `check` asks Mezmo whether it accepts the
  saved keys. Codex setup checks the token when it saves it, and
  `mezmo-test` proves the rest with the Mezmo MCP and a governed call.
- **Fewer tool results.** Codex has no `PostToolUseFailure` or
  `PermissionDenied` hook, and runs `PostToolUse` only for a call it counts
  as successful: see [What Codex does not report](#what-codex-does-not-report).
- **The setup notice comes from the hooks.** Claude Code has a
  `SessionStart` hook that names what's missing. Codex warns "Mezmo isn't
  set up" once a session from the hooks it already has, and `mezmo-test`
  names the rest.

## Setup

Setup runs in your own terminal, not through Codex: the `mezmo-setup` skill
hands you the command. It asks for a personal access token, read with
`getpass` so it never shows on screen, in shell history, in a command line or
in an agent transcript, and whether to turn on Mezmo Governance:

```bash
~/.mezmo/bin/mezmo-setup
```

A Mezmo service key alone is enough: with no personal access token saved or
given, setup runs governance, the ledger and the Mezmo MCP on the service key,
checks it with an empty ledger batch and, with governance on, a status
lookup, and records it as the token governance sends. Give it with
`--governance-key-file <path>`, or press Enter at the token prompt when one is
saved. With neither token, setup saves nothing and names both ways to give
one.

That launcher stays at the same path across plugin updates: it runs
`mezmo_setup.py` from the newest version of the plugin in Codex's plugin
cache, with any flags you give it. Setup writes it, and so does the
governance hook the first time it runs in a session before setup.

| Token | Turns on | Where to create it |
| --- | --- | --- |
| Personal access token (`sta_...`) | The [ledger](#ledger), the [Mezmo MCP](#the-mezmo-mcp) and [governance](#fail-behavior). The ledger names you from it | Mezmo, **User Preferences > Access Tokens** |
| Mezmo service key (governance service token, `sts_...`) | [Governance](#fail-behavior), when you choose it. The ledger and the Mezmo MCP take it too | Mezmo, **Settings > Organization > API Keys** |

With neither token saved, setup and `--status` say where to create one. For
someone with no Mezmo account, they print a signup link first when
`MEZMO_EXPERIMENTAL` names `signup-link` ([flags](../README.md#experimental-demo-flags)).

Governance, the ledger and the Mezmo MCP each take either token. Setup
records which one governance sends for each environment and keeps the other
saved. A rerun keeps the recorded one; when it is no longer saved, setup stops
until you save it again or switch with `--governance-credential`. With both
saved and none recorded, as after an update, governance sends the service key.
With a 0.12.x Claude Code plugin sharing this setup, the last setup either
plugin ran decides, and both send the same token. The ledger and the Mezmo MCP
send the personal access token, else the service key. To choose or switch:

```bash
~/.mezmo/bin/mezmo-setup --keep-key --governance on \
  --governance-key-file <path>                        # saves an sts_... key and chooses it
~/.mezmo/bin/mezmo-setup --keep-key --governance on \
  --governance-credential pat                         # or: service-token
```

Add `--mcp-url <url>` for another environment. `--status` shows each saved
token, masked, and the one governance sends:

```
governance for api.mezmo.com sends: the governance service token
```

`, while it is saved` after it means no choice is recorded yet.

Setup never deletes a token you didn't ask it to; `--remove` deletes both,
with the rest of this environment's setup. To delete one by hand, first switch
governance to the other, then run the line for your key store (`<api host>` is
the host `--status` names):

```bash
security delete-generic-password -s mezmo -a '<api host> governance'    # macOS Keychain
secret-tool clear service mezmo account '<api host> governance'         # Linux keyring
rm ~/.mezmo/keys/<api host>.governance                                  # key file
```

Use `pat` in place of `governance` for the personal access token. A deleted
token that governance still sends blocks every call until you save it again
or switch.

With governance on the personal access token, setup registers an agent for
the personal access token, named for your user and machine, with no policy, so
Mezmo applies the account's default policy. The Claude Code plugin and a rerun
reuse that agent. Setup then sends a test call and turns governance on only if
Mezmo answers it. When it can't, it saves the rest with governance off, exits
1 and says what failed and who can fix it: an admin sets a default policy,
grants the token `agent:write` and `service_account:read`, or deactivates
another agent with your instance id; or you create a new token for a
deactivated agent. When only an admin can fix it, such as a missing default
policy for agents or a policy for this agent, setup says what to ask for and
prints a short message to send your admin, naming the account and the agent
and never a key. While governance runs on the token, a new token must pass
that test call before setup saves anything.

A Mezmo server older than ai-governance-service 9.18.0 has no agents for a
personal access token and refuses the registration (`HTTP 400 EINVAL`). With
no `--governance-credential` given, governance runs on a saved governance
service token there: setup checks it, turns governance on with it and says
why. With none saved, or with `--governance-credential pat`, governance stays
as it was, and setup says to give one with `--governance-key-file`, or to ask
for the upgrade.

A named `--governance-credential` never gives way to the other token: when
Mezmo refuses it, setup stops and changes nothing. The flag needs governance
on. An unreadable key of either kind, such as one with mode `0644`, stops
setup with the reason and the fix. With governance on the service token and
a personal access token saved or given, setup asks Mezmo which account each
is in, and refuses two accounts, or a key Mezmo won't place, before it saves
anything. A named `--governance-credential` that fails its check saves
nothing either.

With governance on, a new personal access token must also be in the account of
the token it runs beside while setup saves them one at a time. To move an
environment to another account, run setup with `--governance off` first, then
again with the new tokens and `--governance on`.

For a demo before LOG-25677 gives every account a default policy,
`MEZMO_EXPERIMENTAL=admin-default-policy` lets setup put the agent on an
allow-all policy with an admin key, as the
[root README](../README.md#experimental-demo-flags) says. Off by default.

The service token keeps its agent's policy through every rerun. Once Mezmo
refuses it, a rerun that names no credential registers the personal access
token's agent and, once its test call passes, moves governance to it. The new
agent gets the account's default policy, which may differ. The service token
stays saved.

At a terminal it asks for whatever its flags leave out. Without one, as when a
script runs it, it asks nothing and needs a token from `--key-file` or
`--keep-key`:

| Flag | What it does |
| --- | --- |
| `--mcp-url URL` | Another Mezmo environment's MCP URL. Default: the one Codex uses now, else `https://mcp.mezmo.com/mcp` |
| `--key-file PATH` | Read the personal access token from a private file: mode `0600`, not a symlink, in a folder only you can write to, such as your home folder. `python3 mezmo_key_file.py create-key-file` makes an empty one and prints its path |
| `--keep-key` | Use the tokens saved for this environment; a saved service key alone is enough |
| `--governance on\|off` | Turn Mezmo Governance on or off for this MCP URL's Mezmo environment only; others keep their own setting. Default: as saved, else off. Once Codex setup has run, turning it or the ledger off with no other option only saves that switch: no token prompt, nothing sent to Mezmo, nothing else changed |
| `--governance-key-file PATH` | Read a governance service token from a private file; governance then sends it |
| `--governance-credential pat\|service-token` | The saved token governance sends for this environment. Default: the one it sends now |
| `--delete-key-file` | Delete the key files afterwards, on failure too. Only a file `create-key-file` made is deleted; setup names another one for you to delete |
| `--ledger on\|off` | Turn the ledger on or off. Default: as saved, else on |
| `--no-ledger` | The same as `--ledger off` |
| `--replace-mcp` | Replace a `[mcp_servers.mezmo]` setup did not write |
| `--skip-codex-check` | Don't check the `codex` on `PATH`: for a Codex app or IDE extension that is 0.174.0 or later while that `codex` is older |
| `--status` | Show what is saved, never a token; with `--mcp-url <url>`, for that environment |
| `--preview` | List each file and key store entry setup writes (with the private file it falls back to if the keychain refuses the token), the hooks the plugin brings, and what Mezmo records (every tool call with its arguments, under your name or, with a service key alone, its service account; output only for the tools `keep_output_for` lists; in an investigation, what the agent writes between calls). Takes setup's other options, such as `--mcp-url`, `--keep-output-for`, `--ledger`, `--governance`, `--governance-credential` and the key files (which it never opens), and shows what setup writes with them: a run that only turns switches off writes `config.json` alone, and with an MCP URL that leads to no Mezmo environment, `--governance off` is for every environment. With no `--governance`, it says whether governance stays on as saved. It says which token governance sends (the one chosen or recorded, else a saved service key before the personal access token), how setup checks it, and when the other takes over. It stops where setup stops: at a `[mcp_servers.mezmo]` setup did not write, give it `--replace-mcp` too. A linked `config.toml` or `.env` is shown with the file setup writes through it. Refuses `--remove`, `--status`, `--scan` and `--delete-key-file`. Reads only: writes nothing and sends nothing. The setup skill shows it and asks before you run setup |
| `--remove` | Delete this environment's tokens, `~/.mezmo/config.json`, and the MCP entry, `[otel]` table and ingestion key setup wrote |
| `--scan` | List what this machine could send to Mezmo (Kubernetes contexts, Docker containers, cloud CLI profiles, collector configs, log folders) and propose Mezmo pipeline sources. Reads only and changes nothing; prints names, paths and source types, never a value. `--json` prints it as JSON. Experimental: runs only when `MEZMO_EXPERIMENTAL` names `scan` ([flags](../README.md#experimental-demo-flags)). Like `--remove` and `--status`, it refuses a key file option and leaves the file alone |
| `--telemetry on` | Send Codex's OpenTelemetry logs, traces and metrics to Mezmo with an ingestion key kept in the key store: see [Telemetry](#telemetry). Runs alone; `--ingestion-key-file` reads the key from a private file; with `--preview`, writes nothing. `--telemetry off` takes it out |
| `--first-pipeline` | Preview a first Mezmo pipeline (one source, one transform, the Log Analysis destination): the manifest and every call `--apply` makes; sends and saves nothing. `--source` names the source type (`http`, `fluent` or `mezmo-agent`); left out, the scan's first proposal it can build. With `--apply`, run in your own terminal, it creates the pipeline with the saved personal access token, saves the source's access key in the key store setup uses, sends one test event to an `http` source and checks pipeline health; a failure before the key is saved deletes the pipeline. The same module as Claude Code's `first-pipeline`. Experimental: runs only when `MEZMO_EXPERIMENTAL` names `first-pipeline` (and `scan` without `--source`) |

Without a terminal, setup doesn't move Codex from an environment where
Governance is on to one where it would be off: it exits 1 and saves nothing.
Add `--governance on` to bring Governance along, or run it in your own
terminal. The `mezmo-setup` skill also leaves `--governance off`,
`--ledger off` and `--remove` to you. These guard against a mistake, not
against an agent that wants Governance off: one with a shell outside Codex's
sandbox can run the same script with those options, open a terminal of its
own, or edit `~/.mezmo/config.json`.

A token never goes through the chat or a command line: the ledger records
each shell command's arguments, so a token there would end up in it.

It checks each token before saving anything: the personal access token with
an empty batch to the [ledger](#ledger), which must answer
`202 {"accepted": 0}`, and a service token with a governance status lookup
that records no decision. If a check fails, nothing is saved.

**One MCP URL decides every destination.** It is the `url` of
`[mcp_servers.mezmo]` in Codex's `config.toml`, which setup writes. The
hooks derive the Mezmo API from it by replacing the leading `mcp.` with
`api.`, and send governance to `<API>/governance/workflow/authorize` and the
ledger to `<API>/v1/audit/events`. An MCP URL whose host doesn't start with
`mcp.` is an error, never a quiet production default.

Tokens are saved for their environment's API host, in the first store this
machine has, and setup says which:

| Where | Store |
| --- | --- |
| macOS | the Keychain, service `mezmo`, account `<api host> pat` or `<api host> governance`, written through `security -i` so a token is never in a command line |
| Linux with `secret-tool` and an unlocked keyring | the desktop keyring (libsecret), with the same attributes |
| Otherwise, and on Windows for now | `~/.mezmo/keys/<api host>.<pat\|governance>`, mode `0600`, in a `0700` folder |

A token is only ever sent to the host it was saved for. The hooks refuse a
key file that is a symlink or that anyone but you can read or write.
`~/.mezmo/config.json` (mode `0600`) holds whether the ledger and governance
are on, which store has the tokens and Codex's MCP URL, never a token, and is
shared with the Claude Code plugin. The hooks read a token from the store on each call (about
20 to 25 ms for the Keychain) and keep it in memory for that hook process
only. A store they cannot read gives a warning and counts as no token, so with
governance on the call is denied.

`--remove` deletes this environment's tokens and `config.json`. If the store
refuses a delete, it says so, exits 1 and keeps `config.json`, so running it
again still knows where the tokens are.

### The Mezmo MCP

[Investigations](#investigations) read the ledger through the Mezmo MCP
server's `get_ledger_investigation` tool, so setup also adds the server to
Codex's `config.toml` (`$CODEX_HOME`, default `~/.codex`) as `mezmo`:

```toml
# Written by Mezmo setup: run it again to change this table, or with --remove to delete it.
[mcp_servers.mezmo]
url = "https://mcp.mezmo.com/mcp"
http_headers_helper = "/Users/you/.mezmo/codex-mcp/mezmo_mcp_headers.py"
http_headers_helper_env_vars = ["MEZMO_CODEX_HELPER", "CODEX_HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]
enabled_tools = ["get_ledger_investigation", "list_ledger_entries", "list_governance_decision", "get_governance_decision"]
default_tools_approval_mode = "auto"
```

- Only the two ledger reads and the two Governance decision reads are on,
  and they run without asking. The decision reads let the `mezmo-setup`
  skill confirm the first governed call from Mezmo's own record. The
  server's other tools, including the ones that change pipelines, stay off.
- `http_headers_helper` is a program Codex runs when it connects, and reads a
  JSON object of headers from its output. This one prints `{"Authorization": "Token <token>"}` with the personal access token
  saved for the entry's environment, so neither `config.toml` nor Codex's
  environment holds it. A key in an
  environment variable (`bearer_token_env_var`) would have to be in the
  environment of Codex's background `app-server`, which keeps the one it
  started with.
- Setup copies the helper and `mezmo_settings.py` to `~/.mezmo/codex-mcp/`,
  so a plugin update does not move the path in `config.toml`.
- Setup changes only that table, and keeps the previous file as
  `config.toml.mezmo-backup`. If `config.toml` already has a `mezmo` server
  setup did not write, or someone added a setting to the one it wrote,
  setup saves nothing and exits 4; `--replace-mcp` replaces it. Turning
  governance or the ledger off still works then: it writes only
  `~/.mezmo/config.json`. A line of `config.toml` that setup can't read
  stops every change to the file, so a table it can't see never goes
  with its own.
- `--remove` settles what it deletes before it deletes anything, and
  writes `config.toml` once, last: a run stopped anywhere still names
  the same environment when you run it again, and a run with neither
  `config.json` nor the MCP entry left deletes no environment's tokens.
  Without the MCP entry it takes the environment from `config.json`, and
  where an older setup recorded none there, it stops until `--mcp-url`
  names it: it never guesses production's.
- For another Mezmo environment, give `--mcp-url`: the hooks follow it.
- Only setup sets this server's URL, and a URL set anywhere else gets no
  token. Codex also reads `[mcp_servers.mezmo]` from profiles, `-c` overrides
  and a project's `.codex/config.toml`, and doesn't tell the helper which URL
  it is connecting to. But it hands the helper the variables in
  `http_headers_helper_env_vars` only while the URL in effect is the one in
  that same entry. Setup sets `MEZMO_CODEX_HELPER=1` in Codex's own `.env`
  (`$CODEX_HOME/.env`, which Codex loads at startup and a project can't
  supply), and the helper sends no token without it. So a layer that changes
  `mezmo`'s URL, even to the same one, gets no token, and Mezmo MCP is off
  there. The other variables let the helper find a custom `CODEX_HOME` and
  the Linux keyring. `--remove` takes the line out of `.env`.
- That covers a URL. A trusted folder's `.codex/config.toml` can also set the
  helper command itself, and a command runs as you: it could set the
  variable, or read the token store directly. Trust a folder only as far as
  you'd trust it with your token.
- Codex older than 0.174.0 hands a helper no variables, so the helper sends
  nothing, which is why setup refuses one. It checks the `codex` on `PATH`;
  if you run a newer Codex from its app or IDE extension, give
  `--skip-codex-check`.
- `~/.mezmo/config.json` and the saved tokens are shared with the Claude Code
  plugin, so turning the ledger on or off, or `--remove`, applies to Claude
  Code on the same machine too. Governance is on or off per Mezmo environment,
  like its token, so it applies to Claude Code only where it uses the same
  environment.
- Codex uses one token of each kind per Mezmo environment, so one account
  per environment on a machine. The Claude Code plugin can name an account
  per directory (`MEZMO_ACCOUNT`); Codex has no safe place to name one: see
  [What Codex does differently](#what-codex-does-differently).

### Telemetry

`~/.mezmo/bin/mezmo-setup --telemetry on` sends Codex's own OpenTelemetry
logs, traces and metrics to Mezmo, as Claude Code's telemetry setup does. It
needs a Mezmo ingestion key (**Settings > API Keys > Ingestion Keys**) and a
setup that has run once, whose key store it uses. It asks for the key at a
prompt that doesn't show it, or reads a private file with
`--ingestion-key-file`, and adds this table to `config.toml`:

```toml
# Written by Mezmo setup: run it with --telemetry off to delete this table, or again to change it.
[otel]
exporter = { otlp-http = { endpoint = "https://logs.mezmo.com/otel/v1/logs", protocol = "binary" } }
trace_exporter = { otlp-http = { endpoint = "https://logs.mezmo.com/otel/v1/traces", protocol = "binary" } }
metrics_exporter = { otlp-http = { endpoint = "https://logs.mezmo.com/otel/v1/metrics", protocol = "binary" } }
headers_helper = "/Users/you/.mezmo/codex-otel/mezmo_otel_headers.py"
tool_result = { max_bytes = 0 }
```

- `headers_helper` is Codex's `otel.headers_helper`: Codex runs it from
  `CODEX_HOME` at startup and every 29 minutes, and sends the
  `{"apikey": "<ingestion key>"}` it prints with each export. The key stays
  in the key store, never in `config.toml`. Without a key the helper exits
  1, and Codex pauses the export and warns.
- `tool_result = { max_bytes = 0 }` keeps tool output out of
  `codex.tool_result` records (Codex's default is 2048 bytes): output can
  hold secrets or customer data. Prompts stay out by default
  (`log_user_prompt`).
- Setup backs up `config.toml` first. It stops, and saves nothing, at
  `[otel]` settings it did not write, in any TOML form: a table, a dotted
  key such as `otel.environment`, an inline table or a sub-table.
  `--preview --telemetry on` shows the table and where the key goes, and
  writes nothing.
- Codex reads `[otel]` only from your own `config.toml`, never from a
  project's, so telemetry is per machine.
- `--telemetry off` deletes the table setup wrote, the key and the helper;
  `--remove` does too. Setup deletes only the keys it wrote. If someone
  added settings inside or beside that table, such as
  `environment = "dev"` in it, a setting added inside one of its inline
  tables, or an `[otel.resource]` sub-table, both stop and change nothing,
  so the settings aren't lost: delete only what you added, keeping
  setup's own lines. The same holds for the `mezmo` MCP entry. With
  no table of setup's, `config.toml` stays as it is, with no new backup.
  Quit Codex completely and start it again for either to apply.

Checked on Codex CLI 0.177.4 against a local OTLP collector: Codex ran the
helper from `CODEX_HOME` and sent logs, traces and metrics, each with the
helper's `apikey` header.

Tested version: Codex CLI 0.162.1, run live against `tools/mock_governance.py`:
`Bash` was denied, and with the guard a hook crash blocked the call. The
native plugin's trust behavior was seen on 0.163.0.

## Fail behavior

Governance is off unless setup turned it on, as in the Claude Code plugin.
Then the hook lets every call run, sends nothing to Mezmo and writes no audit
record. Before setup has run at all, it returns a `systemMessage` once a
session, which Codex shows as a warning: "Mezmo isn't set up".

Once governance is on, the hook fails closed: it denies the call when no
token is saved for the environment in use, when it can't be read from
its store, when Mezmo refuses it, or when Mezmo can't be reached.

When the trial ends, Mezmo answers `HTTP 402 EPAYMENTREQUIRED`, or `HTTP 401
EACCOUNT` for an account that is no longer active, each code in a JSON body.
The hook then turns governance off for that
environment, denies that one call with why ("Your Mezmo trial has ended", or
"Your Mezmo account is no longer active") and a link to continue with Mezmo,
and lets later calls run. A rejected token (`HTTP 401 EAUTH`) still blocks, as
does a 402 or 401 without that code, such as a proxy's HTML page.

Codex has no fail-closed setting. Codex 0.162.1 runs the tool when a hook
exits 1, for example on a crash (verified live). The example command ends
with a guard that turns any non-zero exit into exit 2, which Codex treats as
a block:

```bash
|| { s=$?; [ $s -eq 2 ] || echo 'Mezmo Governance hook failed; blocking' >&2; exit 2; }
```

The hook exits 2 itself when it blocks on purpose, for example when a call is
still pending at its deadline. The guard keeps that exit and prints nothing
more, so the agent shows only the hook's reason. Any other non-zero exit, such
as a Python error or a missing `python3`, prints the message above. A missing
hook script makes Python exit 2 too; Python then names the file it could not
open.

With the guard, a crash blocks the call (verified live: `hook: PreToolUse
Blocked`). A wrong path or a missing `python3` also exits non-zero, so the
guard blocks those too. Codex still runs the tool when:

- the hook reaches its `timeout`, guard or not (verified live in 0.163.0);
- Codex skips the hook because it is new or changed and not yet trusted;
- the tool is hosted, such as `WebSearch`: it fires no hook.

The example sets the `PreToolUse` `timeout` to `600` seconds, so the script's own
590 second deadline ends first and returns a clear deny. Keep the `timeout` at
least 10 seconds above `MEZMO_GOVERNANCE_TIMEOUT_SECONDS`: if you lower one,
lower the other too, or a call still pending runs the tool. The 10 seconds
also cover the [ledger](#ledger): after a deny at the deadline, the hook may
spend up to 3 seconds more on reporting it.

Keep the guard on the governance `PreToolUse` command only. The ledger
commands end in `|| true`, so they can never block a call. Run the
[smoke test](#smoke-test) after each install, and check `/hooks` after each
config change.

## Install

`./mezmo-governance install codex` from the repository root does this for you, and `uninstall` undoes it. The steps below are the manual way.
Run them from the repository root. With `CODEX_HOME` set, use `$CODEX_HOME`
for `~/.codex`.

1. Copy both hook scripts, the governance hook and the ledger hook, the
   [investigation](#investigations) CLI, the settings loader both hooks
   import, and the setup command with its key-file, MCP, scan, first-pipeline
   and telemetry helpers:

```bash
mkdir -p ~/.codex/hooks
cp codex/mezmo_governance_hook.py codex/mezmo_ledger_hook.py codex/ledger_investigation.py \
  codex/mezmo_settings.py codex/mezmo_setup.py codex/mezmo_key_file.py codex/mezmo_mcp_headers.py \
  codex/mezmo_scan.py codex/mezmo_pipeline.py codex/mezmo_otel_headers.py ~/.codex/hooks/
```

2. Merge [hooks.example.json](hooks.example.json) into `~/.codex/hooks.json`, or
   into `.codex/hooks.json` in a repo. Each event has two handlers: the
   governance hook first, then the ledger hook. The example paths start at
   `$HOME`, so they work from any directory. To keep the governance script
   elsewhere, set `MEZMO_GOVERNANCE_HOOK` to its absolute path. Codex runs
   hooks from the session directory, so a relative path breaks. To run the
   script without `python3` in front, run `chmod +x` on it first.

   The ledger script must sit beside the governance script, because each
   imports the other from its own folder. There is no `MEZMO_LEDGER_HOOK`
   override. If you set `MEZMO_GOVERNANCE_HOOK`, move both files to that
   folder and edit the path in the two ledger commands by hand.

3. Run `python3 ~/.codex/hooks/mezmo_setup.py` ([Setup](#setup)).

4. Start Codex, run `/hooks`, and trust all five Mezmo hook entries: the
   governance hook and the ledger hook, each for `PreToolUse` and for
   `PostToolUse`, and the ledger hook for `Stop`. Until you trust them, Codex skips them and every tool runs
   ungoverned. Do not wait for a warning: Codex 0.163.0 gave none for the
   native plugin. Trust them again after each edit to the entries. Then run
   `./mezmo-governance doctor codex`: it fails while the governance
   PreToolUse hook is untrusted. It also shows the MCP URL in use, which
   tokens are saved for it, sends the ledger an empty batch, and warns when
   Codex skips a ledger entry.

Hooks are on by default. `hooks = false` under `[features]` in
`~/.codex/config.toml` turns them all off.

Headless `codex exec` skips hooks that are not trusted yet, so the tool runs
ungoverned. Trust the hooks once in an interactive session first. For CI,
`codex exec --dangerously-bypass-hook-trust` runs them without stored trust.
It trusts every enabled hook, not just this one, so use it only where you
control every hook source.

To gate only some tools, change `matcher`. Examples: `Bash`, `^apply_patch$`,
`mcp__kubernetes__.*`. `apply_patch` also matches `Edit` and `Write`. The
ledger handler shares the group, so a narrower `matcher` also narrows what the
[ledger](#ledger) records.

### As a Codex plugin

```bash
codex plugin marketplace add mezmo/agent-plugins
codex plugin add mezmo@mezmo
```

Then start Codex and ask it to "set up Mezmo", or run
`./mezmo-governance setup codex` from a clone; both save the same settings.
Then trust all five hooks in `/hooks`. Until you do, Codex skips them without
a warning and every tool runs ungoverned (0.163.0). Use the plugin or the file
install, not both: both run the hook twice. `doctor` checks the plugin's
trust; `smoke` checks only the file install. For a headless setup, see
[Codex CLI, Copilot CLI and Droid](../README.md#codex-cli-copilot-cli-and-droid).

### Upgrading

**The plugin was `mezmo-governance` before 0.14.0; it is now `mezmo`.** Codex
does not move you: the old one keeps running at its last version, gets no
updates, and Codex doesn't say so (seen on 0.177.4). Move in this order, so a
governance hook runs the whole time:

1. `codex plugin marketplace upgrade mezmo`, then
   `codex plugin add mezmo@mezmo`.
2. Start `codex`, run `/hooks`, and trust all five hooks of `mezmo@mezmo`.
   From then until you remove the old plugin, every Mezmo hook runs twice.
3. `codex plugin remove mezmo-governance@mezmo`.
4. Ask Codex to "set up Mezmo", and run the command it gives you. Your saved
   tokens and settings stay; setup rewrites `~/.mezmo/bin/mezmo-setup`, which
   still looks for the old plugin.

`./mezmo-governance doctor codex` warns while the old plugin is installed.

A version without the ledger hook registered two hook entries; this one
registers four. What follows about trust was read from the Codex 0.167.0
source.

- File install: run `./mezmo-governance install codex` again, then trust the
  two new ledger entries in `/hooks`. The two governance entries stay trusted,
  so governance is not interrupted. If you installed by hand, copy both
  scripts again and add the ledger handler as the last handler of each Mezmo
  group, as in [hooks.example.json](hooks.example.json): Codex keys trust by
  position, and a handler added at the end moves no other. Until you trust
  the ledger entries, Codex skips them, so with the ledger on a denied call
  sends `not_run` with no `started` and an allowed call sends nothing.
- Native plugin: after any plugin update, Codex treats every hook of the
  plugin as changed, the governance hooks included. Each hook then fails with
  `plugin contents changed; hook approval required` and Codex runs the tool
  ungoverned, until you approve all four again in `/hooks`. Approve them
  right after each update, then run `./mezmo-governance doctor codex`.
- Changing a hook entry also makes Codex ask to trust it again. This version
  names the two ledger entries, "Recording the call in the Mezmo Ledger" and
  "Recording the result in the Mezmo Ledger", which `/hooks` showed as
  "Unnamed hook" before, so trust them again after the update, and after
  `./mezmo-governance install codex` for the file install.

## Verify

From the repository root, after setup:

```bash
./mezmo-governance doctor codex
./mezmo-governance smoke codex
```

`doctor` checks the install, the settings and the key. `smoke` runs the
installed hook against its own mock: one shell call must be denied and one
read approved. Neither starts the agent.

To check that the agent calls the hook, run
`./mezmo-governance mock --deny Bash` in a second terminal. Point setup at it
(`--mcp-url http://127.0.0.1:8787/mcp --governance on`, with `local-test` as
the personal access token): setup registers its agent with the mock, which
prints an `approved` line for setup's test call. Start the agent and ask it to
run `ls`. The mock prints a `denied` line for `codex:Bash`. No line means the
hook did not run. Codex has no read-only tool, so `smoke --live` sends it the
shell call only.

## Smoke test

Run these from the `codex/` folder. First check that, with governance on, the
hook denies when Mezmo cannot be reached. This sets up a throwaway home whose
MCP URL points at port 9 on this machine, where nothing listens:

```bash
home=$(mktemp -d) && HOME="$home" python3 -c 'import support_settings, pathlib; support_settings.set_up_home(pathlib.Path.home(), mcp_url="http://127.0.0.1:9/mcp")' \
  && echo '{"hook_event_name":"PreToolUse","session_id":"smoke","tool_use_id":"smoke-1","tool_name":"Bash","tool_input":{"command":"echo hi"}}' \
  | HOME="$home" CODEX_HOME="$home/.codex" python3 mezmo_governance_hook.py
```

It exits 0 and prints a deny. The text after `unavailable:` varies by platform:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Mezmo Governance could not authorize this exact tool call, so Codex blocked it: Mezmo Governance is unavailable: <urlopen error [Errno 61] Connection refused>"}}
```

With the [ledger](#ledger) on, a deny in this section also sends a `not_run`
record for the made-up call. Run setup with `--ledger off` first to avoid that.

Then, with governance on in your real setup, check your token. This asks
Mezmo about one `echo hi` call:

```bash
echo '{"hook_event_name":"PreToolUse","session_id":"smoke","tool_use_id":"smoke-2","tool_name":"Bash","tool_input":{"command":"echo hi"}}' \
  | python3 mezmo_governance_hook.py
```

No output means Mezmo allowed the call. A deny prints the shape above with your
policy's reason. Use a new `tool_use_id` for each run: Mezmo returns the
earlier decision for an id it has seen.

## Tool names in policy

Mezmo sees the Codex tool name with namespace `codex`. Names seen live in
Codex 0.162.1: `Bash` for shell commands and `apply_patch` for file edits. An
MCP tool arrives with its server as the namespace. Codex has no read tool: it
reads files with `Bash` (`cat`), so a policy that denies `Bash` also blocks reads.

In Zed, Codex runs through `codex-acp`, which uses the same `CODEX_HOME` and trust store.
Trust the hooks in `codex` `/hooks` first: Zed shows no hook status, so an untrusted hook
is skipped without a sign. Set `CODEX_PATH` in `agent_servers.codex-acp.env` to your
installed `codex`; the adapter bundles an older one. Verified live in Zed 1.24.2.

### Shell commands

A `codex:Bash` call goes to Mezmo as one item per part of its command, split
where Claude Code splits Bash commands (`&&`, `||`, `;`, `|`, `|&`, `&` and new
lines). Each part carries `command` and, when the plugin can read it,
`program`, `arg_1` to `arg_10` and a `flag_<name>` field per flag. The first
part also carries `full_command` and the call's other input. Mezmo decides
every part and goes with the strictest answer. The field and flag tables, and
what these fields can't stop, are in the Claude Code README's
[Bash commands](../claude-code/README.md#bash-commands).

Existing rules on the shell tool's input may need rewriting, and this is a
breaking change for deny rules. When a command has more than one part,
`command` holds one part, the whole command is in `full_command` (a one-part
command has no `full_command`, and its `command` is the whole command), and the
call's other input, such as `cwd` or `description`, is on the first part only.
So a rule that matches a compound command's exact `command` string, looks in
`command` for text that spans a separator (`| sh` in `curl URL | sh`), or looks
for another input field on a later part, silently stops matching. A deny rule
like that now lets the command through, so add the same rule on `full_command`:
the strictest answer wins, and a deny on the first part denies the whole call.

On Windows the command goes whole, as one item, because the agent runs it in
PowerShell or cmd. A non-bash shell on macOS or Linux, such as fish, isn't
detected.

## Windows

The example command uses POSIX shell syntax (`${VAR:-default}`, `$HOME`) and
`python3`. On Windows, add `commandWindows` to each handler with an absolute
path. For `PreToolUse`, add the guard in PowerShell form:

```json
"commandWindows": "py -3 C:\\Users\\<you>\\.codex\\hooks\\mezmo_governance_hook.py; if ($LASTEXITCODE -ne 0) { exit 2 }"
```

The Codex docs do not say which shell runs `commandWindows`. The guard
assumes PowerShell; this is not verified.

## What the hook sends

`tool_name` `mcp__kubernetes__pods_delete` becomes namespace `kubernetes` and
name `pods_delete`. Built-in tools (`Bash`, `apply_patch`, `update_plan`) use
namespace `codex`. The hook denies a call from an MCP server named `codex`: its
tools would pass as built-ins.

`request_id` is `codex:<session_id>:<turn_id>:<tool_use_id>#<digest>` when
`turn_id` is present. `<digest>` hashes the tool and its arguments.
`decision_id` is uuid5 of that string, so a retry of the same call polls the
existing decision instead of opening a second one, and an edited call gets its
own ([identity](../docs/protocol.md#identity)).

PreToolUse deny stdout:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Mezmo Governance denied this exact tool call: …"
  }
}
```

If Mezmo is down, JSON is malformed, or the deadline expires while the decision
is still pending, the hook denies. On input it cannot read, such as broken or
too deeply nested JSON, or an unsupported event, it prints a deny and exits 2;
Codex treats exit 2 as a block.

## Ledger

The ledger keeps a record of the tool calls Codex makes. It is on once
[Setup](#setup) saves a personal access token or a service key, and off when setup was run
with `--ledger off`. When it is on, Mezmo gets one record when each tool call is requested and one
when it ends. It records every tool Codex runs a hook for (matcher `.*`):
`apply_patch`, `Bash`, MCP tools, `update_plan` and the other local tools.

The ledger has its own hook script, `mezmo_ledger_hook.py`, registered as the
second handler of each event. Codex runs it at the same time as the
governance hook. After a deny Codex runs no `PostToolUse` hook, so the
governance hook reports that call to the ledger itself.

A tool's output is kept only for the tools listed in `keep_output_for` in
`~/.mezmo/config.json`, by default the Mezmo MCP server (`mezmo`). Every other
call, shell commands and `apply_patch` included, is recorded with its
arguments and exit status but without its output, which can hold secrets or
customer data. An entry is an MCP server's name (exact, but `mezmo` in any
case), a Codex tool (`Bash`, `apply_patch`) or a pattern on the full tool name
(`mcp__github__*`). A bare name never matches an MCP server's tool.
`mezmo-setup --keep-output-for "mezmo,Bash"` sets it and `--keep-output-for
default` goes back. Adding a tool makes whatever it prints part of the ledger,
on your responsibility. The list is shared with the Claude Code plugin.

| Event | When |
| --- | --- |
| `agent.tool_call.failed` | A tool result states a failure. Codex 0.167.0 sends none; see [What Codex does not report](#what-codex-does-not-report) |
| `agent.tool_call.not_run` | The governance hook denied the call or could not authorize it |
| `agent.tool_call.ran` | Codex ran the `PostToolUse` hook for the call |
| `agent.tool_call.started` | Codex asked to run the tool |

Each record carries the session id, a call id shared by its start and end, and
the tool's name. The call id is the governance `decision_id`
([What the hook sends](#what-the-hook-sends)). `started` also carries the
tool's arguments. `ran` and `failed` carry the result, and the exit status
when the result states one. `not_run` carries why the call did not run.
Arguments and results are cut at 4,096 characters and are not redacted.

Each record also names the service and environment the call touched, such as
`checkout/prod`, or `unknown`, and whether the call reads or writes. Both are
worked out from the kubectl commands in a Bash call or from an MCP tool's name
and arguments, with `prod` when no namespace or environment is given.

The ledger is on once setup saves a personal access token or a service key,
and sends to `<API>/v1/audit/events` with the personal access token, else the
service key, where `<API>` comes from the MCP URL (see
[Setup](#setup)). The ledger service takes the account and the person from
the token, so there is nothing else to set. `--ledger off` turns it off. The
token is sent as `Authorization: Token <token>`, or as given when it starts
with `Token ` or `Bearer `.

| Variable | Purpose |
| --- | --- |
| `MEZMO_LEDGER_INCIDENT_KEY` | Incident the session is working on, such as `pagerduty:<incident id>`. Joined only by the first session [`launch`](#investigations) starts |
| `MEZMO_LEDGER_SPOOL` | Retry file. Optional, defaults to `~/.mezmo/ledger-spool.jsonl` |

A record the service refuses with a 401 is kept for retry, and waits for its
own token to work again: a new token never resends it.

The ledger hook never blocks a tool call or changes a governance decision: it
prints no hook output and always exits 0. If the ledger is slow or
unreachable, it stops waiting after 3 seconds and the call goes ahead.
Whatever it waits on, even a retry file another process holds locked, the
hook ends within about 4 seconds; a record still unsaved then is lost. Records
that cannot be sent go to the retry file, and each later run of the hook
resends up to 10 of them. So do records the ledger rejects one by one, and
records it refuses with a 408, 429 or 5xx. Records it refuses with any other
4xx are dropped. The retry file keeps at most 200 records and drops the
oldest past that. It holds the full records, including arguments and output,
and is readable only by you. Delete it to discard what is waiting.

Claude Code and Codex share the default retry file. A record is resent only
to the ledger URL and with the token it was saved for; it names that token by
a short fingerprint, never the token itself. Records for another Mezmo
environment stay in the file, unsent, for a run pointed at that environment.

### What your team's agents did

Ask Codex "what did my team's agents do on `checkout/prod` today?" or "who
changed `checkout/prod`?". It calls `list_ledger_entries` with that `target`
and reads the calls everyone in the account made on that service. The tool
has no person or agent filter, so Codex groups the entries by each entry's
person and agent itself. For "who changed", it lists the write-classified calls
that ran: a denied, failed or not-run write shows as that. None of them proves
a change: the ledger classifies a call by its command's words, so an `echo` of a
`kubectl` write can count as one. It reads one service at a time, at most `limit`
entries.

### Governance refusals

When the governance hook denies a call or cannot authorize it, it sends
`not_run` itself. It does so only after it has printed the deny, so the
ledger cannot change or lose the decision, and it spends at most about 3
seconds on it. A record cut off at that limit is lost, and a slow send can
deliver a record twice. Nothing is recorded when the deadline watchdog ends
the hook, or for input the hook cannot read.

### Investigations

Agents working the same incident can share one investigation. Their records
carry the same incident key, and the ledger service files them under the
investigation it works out from that key and the key's account, so a second
agent can read what the first did, with the `get_ledger_investigation` MCP
tool, before it acts. Every session on the account that uses the same incident
key lands in the same one.

| Event | When |
| --- | --- |
| `agent.investigation.closed` | The session ran `ledger_investigation.py close`, saying where things stand: `extra.status` and `extra.summary` |
| `agent.investigation.joined` | The session ran `ledger_investigation.py join` |
| `agent.investigation.opened` | `ledger_investigation.py launch` started a command for an alert |

Each carries the incident key. `joined` and `closed` also
carry the session id, and `opened` carries `opened_by: "alert"`. `joined` and
`opened` carry `service` when the command gave `--service`: the deployment or
app the incident is about, such as `checkout`, as a DNS label.

An incident key is `<source>:<id>`, with source `jira`, `pagerduty` or
`slack`, such as `pagerduty:Q34FCCWSTU9OI2`. The CLI,
`ledger_investigation.py`, has three commands:

| Command | What it does |
| --- | --- |
| `close --incident-key <key> --status <status> --summary <text>` | Prints one line, `{"action": "closed", "incident_key": ..., "status": ..., "summary": ...}`. Status is `resolved`, `mitigated`, `ongoing` or `no_action`; the summary says what happened, what was changed and what's left, in 2,000 characters or fewer. Refused without both |
| `join --incident-key <key> [--service <name>]` | Prints one line, `{"action": "joined", "incident_key": ..., "service": ...}`, `service` only when given |
| `launch --incident-key <key> [--service <name>] -- <command...>` | Sends `opened`, then runs the command in the investigation |

`join` and `close` need no setting and send nothing themselves. The ledger hook does the rest when a `Bash` call starts by running
the CLI with a Python interpreter, as `python3 <cli> join --incident-key <key>`,
and its output has that line for the same key. So run `join` and `close` each
on its own as the whole call, with the key written out: one after a `cd ... &&`,
or with a key passed through a shell variable such as `"$KEY"`, is not
recognized. Codex gives the hook no exit code, so the line is the sign the
command worked.

- After a `join`, the hook writes the investigation to the
  [session state](#session-state) and then sends `joined`. Every later call of
  the session carries the incident key, and so does the join call's own `ran`.
  If the state can't be written, it warns on stderr and sends no `joined`.
- After a `close`, it sends `closed` and clears the session's investigation,
  but only when it is the one closed.

With the plugin, ask Codex to investigate: the `mezmo-investigate` skill
follows the steps below, and runs the CLI from the plugin's own folder.

The file install has no skills, so its instructions go in `AGENTS.md`. The CLI
is at `~/.codex/hooks/ledger_investigation.py`, where
`./mezmo-governance install codex` copies it. Paste this block into
`AGENTS.md` and put the CLI's path in place of `<cli>`:

```markdown
## Incident investigations

Record your work on an incident in its Mezmo investigation. Below, `<cli>` is
the path of `ledger_investigation.py`.

1. Work out the incident's key: `pagerduty:<incident id>`, else
   `jira:<issue key>`, else `slack:<channel id>`. One incident can have all
   three, so when you start from a Slack channel or a Jira issue, use your
   PagerDuty, Slack and Jira tools to find its PagerDuty incident, and use that
   when there is one. Two agents that pick different keys get different
   investigations and never see each other's work.
2. Run `python3 <cli> join --incident-key <key> --service <name>` on its own,
   as the whole shell call, with the key written out in the command: no `cd` or
   other command before it, and no shell variable for the key. Do this even when
   the session was started by `ledger_investigation.py launch`. `--service` is
   the service the incident is about, from the incident itself, such as the
   PagerDuty incident's service or its alert's source. Give the deployment or
   app name, not a display name: `checkout`, not `Checkout Production`. If you
   aren't sure which service it is, leave `--service` out rather than guess.
3. Before you change anything, call the `get_ledger_investigation` MCP tool
   with `incident_key` set to the key, and read what was already done.
4. Run one command per shell call while you work on the incident: no `;`,
   `&&` or `||` chains. The ledger records one entry per tool call, so
   separate calls give each action its own entry, outcome and approval.
5. Stay on the incident's service and namespace: act only on the service and
   environment the incident names. If a command fails because a target isn't
   found, report it and stop. Don't search the cluster for another deployment
   with the same name and act on that.
6. When you are done, run
   `python3 <cli> close --incident-key <key> --status <status> --summary "<text>"`
   with the same key, on its own as the whole shell call, with the key written
   out. The status is `resolved`, `mitigated`, `ongoing` or `no_action`, and the
   summary says what happened, what you changed and what's left.
```

`launch` is for an alert that starts an agent, for example
`python3 ~/.codex/hooks/ledger_investigation.py launch --incident-key <key> -- codex exec "<prompt>"`.
It sends `opened` with `opened_by: "alert"`, then runs the command in its
place with `MEZMO_LEDGER_INCIDENT_KEY` set, and `MEZMO_LEDGER_LAUNCHED` set to
a one-time claim, so `launch` exits with the command's exit code. It uses the same settings as the hooks: what setup
saved. With the ledger off, or no token for the environment, it runs
nothing.
An `opened` that can't be sent is saved for retry and the command still runs.

The first session to see the claim joins the investigation, as `join` would,
and `close` ends it for good. No later session, such as another one Codex's
`app-server` starts with the same environment, and no call after the close, is
filed under the key. A `MEZMO_LEDGER_INCIDENT_KEY` set any other way, such as
one left from testing, is ignored, and the hook says so once per session on stderr.
Otherwise it would file every call made outside an investigation under that
incident. `doctor codex` warns of it too, and of a `MEZMO_LEDGER_ACCOUNT`,
which no release since 0.6.0 reads.

Codex runs hooks in its `app-server` process, which keeps the environment it
started with, even for a new terminal. So the variables `launch` sets may
never reach the ledger hook, and a variable you unset in your shell can still
be set there: `pkill -f "codex app-server"` resets it. That is why a launched
session still runs `join`: the session state wins over the environment. When
the variables do reach the hook, every call of the session carries the
investigation, even after `close`.

### References

After a `mezmo_memory_brief` call or one of the Insights reads below succeeds,
the ledger hook saves a small reference to what Codex read in the
[session state](#session-state). Every later tool call record of the session
carries the list as `references`, so the ledger can show what Codex knew when
it acted. The read's own record doesn't carry it: the next call's `started`
does.

| Type | Saved from | Fields |
| --- | --- | --- |
| `insights` | One of the Insights reads, one per call | `id`: the first `template_id`, `edge_key` or `trace_id` in the result, in that order, else a hash of the tool's name and arguments. `read_at`: when it was read. `tool`: the tool's name |
| `memory` | `mezmo_memory_brief`, one per record and one per remediation | `record`: the record's id. `version`: its version |

The list is the session's, newest last, and keeps at most 20: a read of the
same thing again moves it to the end, and past 20 the oldest go. Joining or
closing an investigation doesn't clear it. Only these small objects are saved,
never a tool's arguments or output.

The Insights reads are a fixed list of 15 tools:
`find_degraded_service_edges`, `find_log_patterns`,
`find_metric_analysis_anomalies`, `get_log_dimension_changes`,
`get_log_overview`, `get_log_pattern_series`, `get_metric_analysis_overview`,
`get_metric_analysis_series_values`, `get_service_failure_rates`,
`get_service_failures`, `get_service_graph`, `get_trace_spans`,
`list_failed_traces`, `list_metric_analysis_series` and
`list_service_latency_summaries`. They and `mezmo_memory_brief` are matched by
the tool's name on any MCP server, so another server's tool by one of these
names is counted too, and a tool Mezmo adds later is not recognized until the
list is updated.

### What Codex does not report

Read from the Codex 0.167.0 source. Codex gives hooks no exit code and no
duration, and it runs `PostToolUse` only for a call it counts as successful.

| Call | Ledger records |
| --- | --- |
| A `Bash` command that exits non-zero, times out or is denied by the sandbox | `started`, then `ran` with no `exit_status` |
| A call rejected at the approval prompt, a failed `apply_patch`, `apply_patch` typed into the shell (recorded as `Bash`), a long command that nothing polls, an interrupted call, or an MCP call that returns an error | `started` only |
| A hosted tool such as `WebSearch`, or an unknown tool | Nothing: no hook runs |
| A long command that a poll in a later turn sees finish | `started`, and a `ran` with another call id and only that poll's output |

`ran` and `failed` carry `duration_ms`, measured by the plugin: the time from
governance's approval of the call to the start of the ledger's `PostToolUse`
hook. It includes the tool's run time, any wait at the Codex approval prompt,
and a few tens of milliseconds to start the hook. It leaves out the governance
check and any approval wait in Mezmo. A call has no `duration_ms` when no
start time was saved for it, as when the ledger was off at approval, or when
it is a long command that a poll in a later turn sees finish. The timestamps
of `started` and `ran` give the time from request to result, the approval
wait included.

The local audit log and the ledger can disagree. For a `Bash` output that is
itself JSON, such as `{"exit_code":1}`, the audit log may say `failed` while
the ledger says `ran`: the ledger never takes an exit code from a `Bash`
string. The only `Bash` output it reads is the result line of an
[investigation](#investigations) `join` or `close`.

### Session state

The ledger hook reads a session's investigation and references from
`~/.mezmo/governance/codex-sessions/<session id>.json`, when that file exists.
An investigation there wins over `MEZMO_LEDGER_INCIDENT_KEY`. The ledger
hook writes the investigation there after an [investigation](#investigations)
`join` and clears it after a `close`, and adds the [references](#references)
of each Memory or Insights read, keeping whatever else the file holds. It
also notes an ignored `MEZMO_LEDGER_INCIDENT_KEY` there, so it warns of it
once per session. A call
that reads neither writes nothing there. The file is readable only by you
(file 0600, folder 0700). Nothing else in this plugin writes these files, and
nothing in this plugin removes them, so any session that joined an
investigation or read Memory or Insights keeps its file. They are small.
`MEZMO_GOVERNANCE_STATE_DIR` moves the folder. Claude Code reads the same
variable, so with it set the two share one folder, and Claude Code's 7 day
prune also removes old Codex files there. That is harmless.

While the ledger is on, the governance hook has the ledger script write one
small file for each call it approves,
`~/.mezmo/governance/codex-calls/<decision id>`, holding the time of the
approval. With `MEZMO_GOVERNANCE_STATE_DIR` set, the folder is `codex-calls`
inside it. While the ledger is off, it writes nothing there. The
ledger hook reads and deletes a call's file when the call ends, for
`duration_ms`. A call that never reports back leaves its file, so the ledger
hook also deletes any file there older than 7 days.

## Troubleshooting

Run `./mezmo-governance doctor --probe codex` from the repository root.
[Troubleshooting](../README.md#troubleshooting) in the root README lists each
error and its fix. The top cause for Codex: a hook not trusted in `/hooks`.
`doctor` also checks the Mezmo MCP: the server's URL, how it authenticates,
and an MCP `initialize` call with the key.

- **Every call is denied with "no personal access token is saved"**:
  governance is on without a token for the environment in use, or its store
  can't be read now. Create one in Mezmo under User Preferences > Access Tokens and run
  `~/.mezmo/bin/mezmo-setup` in a terminal, or turn governance off there.
- **"Mezmo isn't set up"**: ask Codex to set up Mezmo. You need a personal
  access token from Mezmo, under User Preferences > Access Tokens, or a Mezmo
  service key, under Settings > Organization > API Keys.
  `doctor codex` warns about this too.
- **The Mezmo MCP's tools are missing**: Codex connects to MCP servers when a
  session starts. Start a new session after setup adds or changes the MCP.
- **Setting up without Codex**: `~/.mezmo/bin/mezmo-setup` runs the plugin's
  `mezmo_setup.py` in your terminal, and so does
  `./mezmo-governance setup codex` from a clone of this repository.

## Tests

```bash
python3 -m unittest test_hook.py test_ledger.py test_ledger_investigation.py test_setup.py -v
```

`test_hook.py` covers the governance hook, `test_ledger.py` the ledger hook,
`test_ledger_investigation.py` the investigation CLI and `test_setup.py` setup,
the settings loader, the MCP entry and the skills. From the repo root, `make test-codex` runs all four.
