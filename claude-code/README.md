# Mezmo plugin for Claude Code

This plugin records Claude Code's tool calls in the [Mezmo](https://www.mezmo.com) ledger and
connects Claude to [Mezmo MCP](https://docs.mezmo.com/docs/mezmo-mcp), so it can read the ledger,
query your logs and work on pipelines. Both need only a Mezmo personal access token or service key.

It can also put Bash and MCP tool calls under Mezmo Governance, which asks whether each exact call
is allowed and blocks it if the policy says no, and send Claude Code's metrics, events and traces to
Mezmo's [OpenTelemetry source](https://docs.mezmo.com/telemetry-pipelines/open-telemetry-source).
Each is optional and set up separately.

A small status display in the prompt footer tells you whether governance and telemetry are
working.

## What it sends, and where

Until you run `/mezmo:setup`, the plugin sends nothing. After that it sends only to Mezmo, and
only for the parts you turned on. Every destination comes from the [MCP URL](#mezmo-mcp),
`https://mcp.mezmo.com/mcp` by default, whose Mezmo API is `https://api.mezmo.com`. The plugin
sends nothing to Anthropic or to anyone else.

| Part | On when | Sends to | What it sends |
| --- | --- | --- | --- |
| [Mezmo MCP](#mezmo-mcp) | Setup saves a personal access token | `https://mcp.mezmo.com/mcp` | The calls Claude makes to the `mezmo` server's tools, with their arguments, and your personal access token |
| [Ledger](#ledger) | Setup saves a personal access token. `/mezmo:setup ledger` turns it off | `https://api.mezmo.com/v1/audit/events` | A record when each tool call starts and one when it ends: the session id, the tool's name, and whether it ran. For Bash and MCP calls, their arguments, exit status and duration, and their output only for the tools you list (by default, the `mezmo` server's). For other tools, such as Read or WebFetch, only the file path, search path, URL host, description or subagent type, never file contents, patterns, prompts or results. Arguments and output are cut at 4,096 characters and are not redacted. In an [investigation](#investigations), also what Claude writes between its calls, up to 2,000 characters each |
| [Governance](#governance) | You turn it on with `/mezmo:setup governance` | `https://api.mezmo.com/governance/workflow/authorize` | Each Bash command, split into its parts, and each MCP tool call with its arguments, before it runs, and the token setup recorded for governance: the personal access token or a governance service token |
| [MCP inventory](#mcp-inventory) | Governance is on; `MEZMO_INVENTORY_SYNC=off` turns it off | `https://api.mezmo.com/v3/governance/agent/<instance id>/inventory` | Your MCP servers' names, addresses and packages, and each tool's name, description, schemas and annotations. No header, key, environment value or call argument |
| [Telemetry](#telemetry) | You turn it on with `/mezmo:setup telemetry` | `https://logs.mezmo.com/otel` | Claude Code's own OpenTelemetry metrics, events and traces, sent by Claude Code from the settings setup writes. Prompt text, response text and tool details only if you opt in |
| Setup and `/mezmo:test` | You run them | The Mezmo API | Checks that record nothing: an empty batch to the ledger, and a status read of a made-up governance decision |
| [Status display](#the-status-display-mod) | This session or your user settings send telemetry to Mezmo | `https://logs.mezmo.com/otel/v1/logs` | Once per session, `{}` with your ingestion key, to check that Mezmo accepts the key. Mezmo publishes nothing from it |
| Setup's scan | You ask setup for it, with `MEZMO_EXPERIMENTAL=scan` ([experimental](../README.md#experimental-demo-flags)) | Nowhere: it prints to the session | What this machine could send to Mezmo: Kubernetes contexts and namespaces, running Docker containers, cloud CLI profile names, collector configs' source types and log folders. Names and paths only, never a value; it changes nothing |
| Setup's first pipeline | You ask setup for it with `--apply`, with `MEZMO_EXPERIMENTAL=first-pipeline` | The Mezmo Pipeline API (`https://api.mezmo.com/v3/pipeline`), then the new source at `https://pipeline.mezmo.com/v1/<consumer_id>`, the id of its gateway route's consumer | A pipeline with one source, a `compact-fields` transform and Log Analysis, sent with your personal access token; then one test event, `Mezmo setup test event`, to an `http` source, with the source's access key. The key is saved in the key store and never shown |

On your machine, setup keeps each token in the macOS Keychain, the Linux keyring or a file under
`~/.mezmo/keys` readable only by you, and its settings in `~/.mezmo/config.json`. Ledger records
that couldn't be sent wait in `~/.mezmo/ledger-spool.jsonl`, also readable only by you.
`/mezmo:remove` deletes the settings and the current environment's tokens. Delete the retry file
yourself to discard what's waiting there.

What Mezmo does with this data is covered by the
[Mezmo Privacy Policy](https://www.mezmo.com/privacy-policy).

### The status display (mod)

The [status display](#status-in-claude-code) is a mod, `hooks/register.ts`, that Claude Code runs
inside its own process. It reads:

- Claude Code's telemetry variables (`CLAUDE_CODE_ENABLE_TELEMETRY`,
  `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_HEADERS`), from its environment and from the
  `env` of your user settings file
- this session's governance status file in `~/.mezmo/governance/sessions/`, which the governance
  hook writes
- each tool call Claude makes: the tool's name and the first 60 characters of its command, path,
  URL, pattern, query or description. It keeps these in memory only while the call runs, to show
  which call is waiting for a person

It makes one network request. When this session or your user settings send telemetry to Mezmo, it
sends `{}` in a `POST` to `https://logs.mezmo.com/otel/v1/logs`, with your ingestion key in the
`apikey` header, once per key per session. Mezmo answers whether it accepts the key and publishes
nothing. The mod sends no tool call, prompt, file or setting, and contacts no other host.

It runs no commands, scripts or tools. Its tool-call hook passes every call on unchanged and never
runs, changes, approves or blocks one: the governance check is the separate
`scripts/governance_hook.py` command hook. The `/mezmo` command it adds only prints this session's
status.

## Getting started

1. **Install** from inside Claude Code:

   ```text
   /plugin marketplace add mezmo/agent-plugins
   /plugin install mezmo@mezmo
   ```

   `/plugin install mezmo@mezmo` installs at user scope, for every project, without asking: that's
   [Claude Code's own behavior](https://code.claude.com/docs/en/plugins/install.md) since 2.1.339,
   and the right scope for this plugin. Which Mezmo
   environment and account a project uses is set by `/mezmo:setup`, not by the install scope. Until
   you run setup, the plugin records nothing and blocks nothing, and says so at the start of each
   session.
2. **Create a personal access token** in Mezmo under **User Preferences > Access Tokens**, and copy
   it. The ledger, Mezmo MCP and governance all use this one token.
   For someone with no Mezmo account, setup can give a signup link first, with
   `MEZMO_EXPERIMENTAL=signup-link` ([experimental](../README.md#experimental-demo-flags)).
3. **Run `/mezmo:setup`.** It is the only setup. Before it writes anything, it shows a preview
   (`mezmo_setup.py preview`, which writes nothing and takes the same `--mcp-url`, `--here`,
   `--keep-output-for`, `--governance` and `--governance-credential` as the commands after it): each file and key store entry it may write,
   the telemetry settings, their backup and `./mezmo-managed-settings.json` included, the hooks and MCP server the plugin brings, what Mezmo records and [which token governance sends](#which-token-governance-uses), and asks whether to go on.
   Then it reads the token from the clipboard, checks it with Mezmo and saves it, turns the [ledger](#ledger) on, connects [Mezmo MCP](#mezmo-mcp), and
   asks whether to turn on [governance](#governance) and [telemetry](#telemetry). Then run
   `/reload-plugins`, or start a new session.

   For a project in another Mezmo environment or account than the rest, run `/mezmo:setup --here`
   in it instead: the environment and account then apply to that project only. See
   [Another environment, everywhere or in one directory](#another-environment-everywhere-or-in-one-directory)
   and [Several accounts in one environment](#several-accounts-in-one-environment).
4. **Check it**: `/mezmo:test`. It shows the Mezmo environment in use, the ledger's last send, such
   as `Ledger: last send 16:14:40 UTC to api.mezmo.com, HTTP 202, 2 events`, whether the
   `mezmo` MCP server connects, and this session's id (from `CLAUDE_CODE_SESSION_ID`), which
   Claude passes to `list_ledger_entries` to read back its own calls.
   Ask "what did my team's agents do on `checkout/prod` today?" or "who changed
   `checkout/prod`?": Claude reads that service's ledger entries for everyone in the account and
   groups them by person and agent itself, since `list_ledger_entries` has no person filter.
   For "who changed", it lists the write-classified calls that ran: a denied, failed or not-run write
   shows as that. None of them proves a change: the ledger classifies a call by its command's words,
   so an `echo` of a `kubectl` write can count as one.
   Each environment's URLs: [URLs for each Mezmo environment](../README.md#urls-for-each-mezmo-environment).
5. **Investigate**: ask Claude to investigate an incident. It opens or joins the incident's Mezmo
   [investigation](#investigations) and reads it first, so it sees what other agents and people
   already found, then records findings on it. `/mezmo:investigate <incident>` does the same by
   name.

### Upgrading from 0.11 or earlier

Earlier releases set the plugin up through its options dialog and `MEZMO_*` variables. This release
reads none of those, so uninstall the old version first, install this one and run `/mezmo:setup`.
Then delete what the old setup left behind:

- `MEZMO_GOVERNANCE_URL`, `MEZMO_GOVERNANCE_ACCESS_KEY`, `MEZMO_GOVERNANCE_TOKEN`,
  `MEZMO_GOVERNANCE_REQUIRED`, `MEZMO_LEDGER_URL`, `MEZMO_LEDGER_KEY`, `MEZMO_LEDGER_ACCOUNT` and
  `MEZMO_MCP_KEY` in the `env` of `~/.claude/settings.json` and of any directory's
  `.claude/settings.local.json`
- a user-scope `mezmo` MCP server: `claude mcp remove mezmo -s user`
- `~/.mezmo/codex.json` and `~/.mezmo/codex-key`, if you set up the Codex plugin before

## Fail behavior

Until governance is turned on in `/mezmo:setup`, the plugin lets every call run and sends nothing to
Governance. Once it is on, a governance hook that crashes or times out blocks the call on Claude
Code 2.1.295 or later. Older
versions ignore the hook's `onFailure: "block"`, so the tool runs. `--safe-mode` and
`"disableAllHooks": true` turn the governance check off along with your other hooks.

When governance blocks every call, as with a rejected, revoked or missing token, Claude
can't run `/mezmo:setup` either: its steps are Bash calls. Type `/mezmo:governance-off`, then run
`/mezmo:setup governance` with a working token. Claude Code runs that command's one script while it
expands the command, not as a tool call, so the governance hook doesn't stop it. Claude can't run
it: only you can type it.

Editors that run Claude Code over ACP, such as Zed, use the Claude CLI bundled with
`@agentclientprotocol/claude-agent-acp`. An older adapter bundles an older CLI: 0.85.1 bundles
2.1.286, so a crash there lets the tool run. Set `CLAUDE_CODE_EXECUTABLE` to your installed
`claude` in the agent's `env` (Zed: `agent_servers.claude-acp.env`). Verified live in Zed 1.24.2
with adapter 0.93.0 and that setting: `Bash` denied, `Read` approved.

## Install

You need Python 3.9 or later. The scripts only use the standard library.
You need Claude Code v2.1.295 or later (see [Fail behavior](#fail-behavior)).

Tested version: Claude Code 2.1.301 with this plugin, run live against
`tools/mock_governance.py`: `Bash` was denied and `Read` was approved, and a
hook crash blocked the call.

From inside Claude Code, as in [Getting started](#getting-started), or from a shell:

```bash
claude plugin marketplace add mezmo/agent-plugins
```

```bash
claude plugin install mezmo@mezmo
```

Then run `/mezmo:setup` in Claude Code.

Or, from a clone of this repository, run `./mezmo-governance install claude-code`
(add `--dry-run` to see the change first). It removes the older
`mezmo-governance` plugin, which would check every call twice. It then
installs `mezmo` from the clone, unless a `mezmo` marketplace is already set
up. Keep the clone where it is: Claude Code loads the plugin from it.
`./mezmo-governance uninstall claude-code` undoes it. After you update the clone, run `uninstall`,
then `install`: Claude Code keeps its own copy, and `install` leaves an existing one alone.

Uninstalling the plugin leaves `~/.mezmo` and the saved tokens in place; `/mezmo:remove` deletes
them.

| Command | What it does |
| --- | --- |
| `/mezmo:setup [ledger\|governance\|telemetry\|all] [--mcp-url <url>] [--here] [--governance-credential pat\|service-token]` | The only setup: the personal access token, the ledger, governance, telemetry, and another Mezmo environment for everywhere or only this directory |
| `/mezmo:get-started` | Walks you from no setup to a first governed call: account, token, `/mezmo:setup governance`, then a test call. Claude also uses it when you ask it to set up Mezmo |
| `/mezmo:test` | Checks your tokens and shows what's set up and where it sends |
| `/mezmo:remove [mezmo\|here\|telemetry\|all]` | Undoes setup. Uninstalling the plugin doesn't |
| `/mezmo:governance-off` | Turns governance off when it blocks every call, `/mezmo:setup` included. See [Fail behavior](#fail-behavior) |
| `/mezmo:sync` | Sends Mezmo this agent's [MCP servers and tools](#mcp-inventory) now, and prints what it found. It starts each `stdio` server once to read its tools |
| `/mezmo:investigate <incident>` | Opens or joins the incident's Mezmo [investigation](#investigations) and records findings on it, citing the tool calls that show them |
| `/mezmo` | Shows this session's status right away, without a Claude turn |

To try the plugin for one session without installing it, run
`claude --plugin-dir /path/to/agent-plugins/claude-code`.

## Verify

Setup checks your Claude version before asking for a token. The marketplace can install
the plugin on an older CLI, so installation alone does not mean it will work.
`mezmo_setup.py preflight` says whether you need to upgrade. The repository installer reports the
binary and version it checks.

For an end-to-end check after setup:

1. Start a new Claude session. Run `/mezmo:test`; it tests only configured signals.
   Use `/mezmo:test --signals traces` to select traces explicitly, `--all-signals` to
   deliberately test all three, or `--check-only` to probe without publishing records.
2. Find the printed `test.run_id`, `service.name=mezmo-claude-plugin`, and `mezmo.test=true`
   in the pipeline destination. The checker confirms endpoint acceptance, not arrival.
3. Ask Claude to run `printf 'mezmo-onboarding-test\n'` using Bash, then confirm its
   decision under the intended Governance agent. Read/Edit/Write are not governed.
4. Separately look for actual Claude spans under `service.name=claude-code`.

Keep prompt, response and tool-detail capture off for this test. Governance still sends
Bash/MCP arguments for authorization, independently of telemetry content capture.
Choose your account and have your administrator prepare the token, policy and pipeline
before testing. The checker does not set them up for you.

To check the setup from the repository root, run `./mezmo-governance doctor claude-code` and
`./mezmo-governance smoke claude-code`. `smoke` uses its own mock. `/mezmo:test` checks the saved
tokens from inside Claude Code.

## Passing a token safely

No token is ever in a Bash command, which the ledger records, or in the chat. A token in the chat
would go to the model provider and stay in the transcript and the local session log, so setup never
asks for one there, and won't use one pasted anyway: delete that token in Mezmo and make a new one.

During `/mezmo:setup`, copy the token in Mezmo and tell Claude it's copied: setup reads it from the
clipboard with pbpaste, wl-paste, xclip, xsel or PowerShell, prints only its first and last four
characters, and refuses anything that isn't a single token.

Without a clipboard, such as over SSH, `/mezmo:setup` prints a command for you to run in a
terminal of your own. It names the environment and account to save for, and asks for the personal
access token at a prompt that doesn't show it. The ingestion key, or a token you can't give that
way, goes in a private file: Claude creates an empty one in a new private folder and tells you its
path. Open it in an editor, paste only the token, save, and tell Claude. Setup reads it from there
and deletes it afterwards, on success or failure. To save a token from a terminal instead, outside Claude Code, run the plugin's
scripts from the project's folder (the version folder is the plugin's installed version):

```bash
cd ~/.claude/plugins/cache/mezmo/mezmo/<version>/scripts
python3 mezmo_common.py create-key-file     # prints the path of an empty private file
# open that file in an editor, paste only the token, save; then, from the project's folder:
python3 ~/.claude/plugins/cache/mezmo/mezmo/<version>/scripts/mezmo_setup.py \
  save-key --kind pat --key-file <path> --delete-key-file [--here]
```

Leave out `--key-file <path> --delete-key-file` to type the token at the hidden prompt instead.

The file must be yours and
readable only by you, in a folder only you can write to, such as your home folder. The scripts
reject symlinks, hard links, shared permissions and files owned by another user. Key files need
macOS or Linux.

Setup saves each token for its Mezmo environment's API host: in the macOS Keychain (service
`mezmo`, account `<api host> pat` or `<api host> governance`), the Linux keyring through
`secret-tool`, or else `~/.mezmo/keys/<api host>.<pat|governance>` (0600). A token is only ever
sent to the host it was saved for.

## Governance

With governance on, a `PreToolUse` hook sends each Bash and MCP tool call to Mezmo Governance
before it runs:

| Policy says | What happens |
| --- | --- |
| Allow | The tool runs |
| Deny | The tool is blocked, and Claude sees the policy's reason |
| Ask a person | The call waits while someone approves or denies it in Mezmo, for up to 590 seconds. If nobody decides, it's blocked |
| Nothing: the service is unreachable, or rejects the key | The tool is blocked |

Bash calls show up in Mezmo under namespace `claude_code`, one call per part of the command (see
[Bash commands](#bash-commands)). MCP calls show up under the server's name, such as `mezmo`, with
the tool's own arguments. Other built-in tools, such
as Read, Edit and Write, don't go to Mezmo. Neither do the MCP servers the Claude desktop app adds
for its own task list, panes and sessions (`ccd_turn`, `ccd_session` and the like).

Governance stays off until you turn it on in `/mezmo:setup governance`, and the ledger and Mezmo MCP
don't need it. Until then the hook lets every call through and sends nothing to Governance.

It runs on a personal access token or a Mezmo service key; see
[Which token governance uses](#which-token-governance-uses). With a personal access token,
setup registers an agent for that token, named for Claude Code, your user and machine, with no policy, so
Mezmo applies the account's default policy; a rerun reuses it. Mezmo runs one agent per token, and the Codex
plugin shares this token, so both run as the agent registered first, with its name, Runtime Name
(`claude_code` or `codex`) and policy. A new token given to either plugin moves both to a new agent;
the old one stays until an admin deactivates it. Setup then
sends a test call and turns governance on only if Mezmo answers it. When it can't, it keeps
governance off and says what failed and who can fix it: an admin sets a default policy, grants
the token `agent:write` and `service_account:read`, or deactivates another agent with your
instance id; or you create a new token for a deactivated agent. When only an admin can fix it,
such as a missing default policy for agents or a policy for this agent, setup says what to ask
for and prints a short message to send your admin, naming the account and the agent and never a
key. With a service key, setup checks
it with a status lookup that records nothing, and governance runs on the agent bound to that
key's service account.

### Which token governance uses

Governance, the ledger and the Mezmo MCP each take either token:

| Token | Looks like | Where to create it |
| --- | --- | --- |
| Personal access token | `sta_...` | Mezmo, **User Preferences > Access Tokens** |
| Mezmo service key (governance service token) | `sts_...` | Mezmo, **Settings > Organization > API Keys** |

Setup records which one governance sends, for each environment and account. Choose or switch with
`/mezmo:setup governance` and say which token you want, or from a terminal (`<version>` as in
[Passing a token safely](#passing-a-token-safely)):

```bash
python3 ~/.claude/plugins/cache/mezmo/mezmo/<version>/scripts/mezmo_setup.py \
  save-key --kind governance --key-file <path> --delete-key-file   # saves an sts_... key
python3 ~/.claude/plugins/cache/mezmo/mezmo/<version>/scripts/mezmo_setup.py \
  set --governance on --governance-credential service-token        # or: pat
```

Add `--mcp-url <url>` and `--account <id>` for another environment or account. Without
`--governance-credential`, `set --governance on` keeps the token governance sends now. Switching
to the personal access token gives governance a new agent with the account's default policy,
which may differ from the service key's agent's.

- **Both saved, no choice recorded** (as after an update from 0.12.x): governance sends the
  service key, as before. The first `set --governance-credential` records a choice.
- **A 0.12.x Codex plugin sharing this setup**: the last setup either plugin ran decides, and
  both send the same token.
- **The ledger and the Mezmo MCP** send the personal access token, else the service key. Saving a
  service key with no personal access token checks it against the ledger first.
- **A service key Mezmo rejects**, with no `--governance-credential` given, gives way to a saved
  personal access token, with a warning. A named credential never gives way: setup stops instead.
- **A recorded token that is no longer saved** never gives way to the other one: setup stops until
  you save it again or switch with `--governance-credential`.
- **An unreadable key of either kind**, such as one with mode `0644`, stops setup with the reason
  and the fix. Setup changes nothing until you fix it or save a new one.
- **One account per environment.** A service key must be in the account the directory names, and
  in the account of the personal access token saved beside it. Setup asks Mezmo which account
  each key is in whenever both would be used: `save-key` of either kind and `set --governance on`,
  the old-server fallback included. A key for another account, or one Mezmo won't place, is
  refused and nothing is saved.
- **A Mezmo server older than ai-governance-service 9.18.0** has no agents for a personal access
  token and refuses the registration (`HTTP 400 EINVAL`). With no `--governance-credential` given,
  setup then checks a saved service key, turns governance on with it and says why. With none
  saved, or with `--governance-credential pat`, it saves nothing and says to save one with
  `save-key --kind governance`, or to ask for the upgrade.
- **Setup never deletes a token you didn't ask it to.** Switching keeps the other one saved, and
  `/mezmo:remove` deletes both, with the rest of this environment's setup. To delete one by hand, first switch governance to the other, then run
  the line for your key store (`<api host>` is the host in status, with `#<account>` for an
  account):

  ```bash
  security delete-generic-password -s mezmo -a '<api host> governance'    # macOS Keychain
  secret-tool clear service mezmo account '<api host> governance'         # Linux keyring
  rm ~/.mezmo/keys/<api host>.governance                                  # key file
  ```

  Use `pat` in place of `governance` for the personal access token. A deleted token that
  governance still sends blocks every call until you save it again or switch.

`/mezmo:test` shows each saved token, masked, and the one governance sends, then checks that one:

```
Personal access token for api.mezmo.com: sta_…1a2b (keychain)
Governance service token for api.mezmo.com: sts_…9z8y
Governance for api.mezmo.com sends: the governance service token
```

`, while it is saved` after that last line means no choice is recorded yet.

For a demo before LOG-25677 gives every account a default policy, `MEZMO_EXPERIMENTAL=admin-default-policy`
lets setup put the agent on an allow-all policy with an admin key, as the
[root README](../README.md#experimental-demo-flags) says. Off by default.

Once it is on, governance fails closed: with no token saved for the environment in use,
an MCP URL with no Mezmo API, or an unreadable `~/.mezmo/config.json`, every Bash and MCP call is
blocked, with a message that says how to fix it. Governance sends to
`<API>/governance/workflow/authorize`, where `<API>` comes from the [MCP URL](#mezmo-mcp).

The service only accepts plain identifiers as argument names, so an MCP tool with an argument
such as `max-results` gets blocked, and the message says which argument.

### Bash commands

Claude often runs several commands in one Bash call, such as `cd /repo && git push origin main`.
The plugin splits the command where Claude Code splits it for its own permission rules (`&&`,
`||`, `;`, `|`, `|&`, `&` and new lines) and sends each part to Mezmo as its own call. Mezmo
decides every part and goes with the strictest answer, so an allowed `cd` can't carry a
`git push` through. A part that runs once another has finished (after `&&`, `||` or `;`) names it
in `dependencies`.

Each part carries fields a rule can match:

| Field | For `git push --force origin main` |
| --- | --- |
| `command` | `git push --force origin main` |
| `program` | `git` |
| `arg_1`, `arg_2`, … | `push`, `origin`, `main`: flags left out, and only the first 10 |
| `flag_<name>` | `flag_force`: `true` |

Flags are read the common ways, without knowing the tool:

| Written | Fields |
| --- | --- |
| `--force` | `flag_force`: `true` |
| `--force-with-lease=main` | `flag_force_with_lease`: `"main"` |
| `-f` | `flag_f`: `true` |
| `-rf` | `flag_r` and `flag_f`, each `true` |
| `-delete`, a one-dash word of 3 letters or more | `flag_d`, `flag_e`, `flag_l`, `flag_t` and `flag_delete`, since `find`, `go` and `java` take long options after one dash |
| `-n5` | `flag_n`: `"5"` |
| `-9` | `flag_9`: `true` |

So a policy that sends force pushes to a person needs a rule for each spelling: `program eq git`,
`arg_1 eq push` and `flag_force eq true`, then the same with `flag_f`, and with
`flag_force_with_lease`. Rules can't say "either". A push of `+main` forces without any flag.

The first part also carries `full_command`, the whole command as Claude wrote it, and the call's
`description`. Every part also carries that description as `tool_call_intent`, cut to 2,048
characters, which Mezmo shows approvers as the call's reason. Claude writes it, so it says what
Claude claims the command does, not what it does. Policy rules can't match on it. The wrappers Claude Code skips (`timeout`, `time`, `nice`, `nohup`, `stdbuf`,
`command`, `builtin` and a bare `xargs`) are skipped here too, as are `env` and `exec` without an
option or assignment, so `timeout 60 npm test` has `program` `npm`.

Some wrappers change how a command runs, so they stay the `program`, and the command they run
follows as a part of its own, with no `dependencies` on the wrapper's part:

| Written | Parts |
| --- | --- |
| `sudo git push --force` | `program` `sudo`, then `program` `git` with `flag_force` |
| `doas -u deploy npm test` | `program` `doas`, then `program` `npm` |
| `env FOO=1 git push` | `program` `env`, then `program` `git` |
| `eval "git push; rm -rf x"` | `program` `eval`, then `git` and `rm`, from the string eval runs |

Both parts carry the wrapper's text in `command`, except the parts of what `eval` runs, which
carry their own. Since the strictest answer wins, a rule that allows `sudo` no longer passes
whatever `sudo` runs: allow those commands too. A rule that sends `git push` to a person now
catches `sudo git push`. `sudo` or `doas` with an option other than `-E`, `-H`, `-P`, `-S`, `-b`,
`-k`, `-n`, `-D`, `-T`, `-g`, `-p` or `-u` (`sudo -s`, `sudo -i`) sends only its own part.

A part the plugin can't fully read gets no `program`, `arg_` or `flag_` fields: one with a variable
(`$HOME`), a redirect to a file, a subshell, an assignment such as `PATH=/tmp ls`, or a shell
keyword. A rule that allows by `program` can't match it, so it falls to your other rules or the
policy's default. Write those allow rules with `eq` or `in`, because `neq` and `nin` also match a
part with no `program`. A command the plugin can't split at all (a `$(...)` substitution,
backticks, a heredoc or a backslash at the very end) goes as one call with only Claude's input, as
before. A backslash at the end of a line joins the two lines, as in bash, so `pu\` at the end of
one line and `sh` at the start of the next read as `push`.

These fields are a guardrail, not a boundary. `git -C . push`, `bash -c "…"`, a script or a
Makefile gets past a rule that sends `git push` to a person, and an option's value lands among the
arguments: `kubectl -n prod delete` has `arg_1` `prod`. So list what may run, such as
`program in [ls, cat, rg]` with an allow rule, and send everything else to a person.

### Auto mode

When Mezmo Governance allows a call, the hook doesn't approve it on Claude Code's behalf, so in
auto mode Claude Code's classifier still checks it. When the classifier blocks one of these
calls, the hook counts it and adds a `blocked_by_auto_mode` line with the classifier's reason to
the audit log, and `/mezmo` shows the count. Governance doesn't hear about these blocks. With
[ledger](#ledger) sending on, each one goes to the ledger service as `agent.tool_call.not_run`.

With the ledger on, auto mode blocks four Mezmo MCP calls unless you allow them:
`open_investigation`, `add_investigation_finding`, `close_investigation` and
`reopen_investigation`. The ledger hook [adds the session](#numbered-calls) to these calls, and auto
mode can't review an input a hook changed. `/mezmo:investigate` allows them until your next
message. To allow them all the time, `claude -p` runs included, add this to
`~/.claude/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "mcp__plugin_mezmo_mezmo__open_investigation",
      "mcp__plugin_mezmo_mezmo__add_investigation_finding",
      "mcp__plugin_mezmo_mezmo__close_investigation",
      "mcp__plugin_mezmo_mezmo__reopen_investigation"
    ]
  }
}
```

If you added the Mezmo MCP server yourself, use its name instead, as in
`mcp__mezmo__open_investigation`. Mezmo Governance still checks a call you allow.

## Ledger

The ledger keeps a record of the tool calls Claude Code makes: Mezmo gets one record when each
tool call is requested and one when it ends. That covers built-in tools such as Read, Edit, Write,
Grep and WebFetch, which governance leaves alone, as well as Bash and MCP calls. The Claude desktop
app's own servers (`ccd_*`) aren't recorded.

Bash and MCP calls are recorded with their arguments. Their result is kept only for the tools in
the [output allowlist](#which-tools-output-is-recorded): by default the Mezmo MCP server's. For the built-in tools governance
leaves alone, only what a call is about leaves the machine: the tool, its file path, search path,
URL host, description or subagent type, and whether it worked. Nothing else they're given or return is sent: not a
file's contents, a Grep pattern, a search query, a subagent's prompt or answer, or an error or an
auto-mode denial's reason, which can quote any of those. Such a call is titled by its subject, such as `Read /etc/hosts`, and one
that changes files is recorded as a write.

The ledger is on once `/mezmo:setup` saves a personal access token, and sends to
`<API>/v1/audit/events` with it, where `<API>` comes from the [MCP URL](#mezmo-mcp). The ledger
service takes the account and the person from the token, so there is nothing else to set.
`/mezmo:setup ledger` turns it off or on. It works with governance off.

### Which tools' output is recorded

A tool's output is whatever the system returned, and can hold secrets or customer data, so the
ledger keeps it only for the tools listed in `keep_output_for` in `~/.mezmo/config.json`. The default
is the Mezmo MCP server (`mezmo`). Every other call is still recorded, with its arguments, exit
status and duration, but without its output or the first line of it. A denied call keeps its
reason.

An entry is the Mezmo MCP server's name (`mezmo`, in any case), a Claude Code tool (`Bash`) or a
pattern on the full tool name (`mcp__github__*`; another plugin's server is
`mcp__plugin_<plugin>_<server>__*`). A bare name never matches another server's tool. Built-in
tools governance leaves alone (Read, Edit, Grep, WebFetch and the like) never send output, listed or
not. `/mezmo:setup ledger` changes the list, or:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --keep-output-for "mezmo,Bash"
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_setup.py" set --keep-output-for default
```

Adding a tool makes whatever it prints part of the ledger. That is the user's responsibility. The
list is shared with the Codex plugin.

The ledger has its own hook script, `scripts/ledger_hook.py`, in a hook group of its own that
matches every tool. For Bash and MCP calls Claude Code runs it beside the governance hook, in
parallel with it. When governance refuses a call, Claude Code runs no other
hook, so the governance hook reports that call to the ledger itself, with a 2 second timeout.

| Event | When |
| --- | --- |
| `agent.tool_call.failed` | The tool ran and failed, or was interrupted |
| `agent.tool_call.not_run` | Governance or auto mode blocked the call |
| `agent.tool_call.ran` | The tool ran and succeeded |
| `agent.tool_call.started` | Claude asked to run the tool |

A call you reject at Claude Code's permission prompt has only `started`, because Claude Code
runs no hook then.

Each record carries the session id, a call id shared by its start and end, and the tool's name.
For Bash and MCP calls, `started` also carries the tool's arguments, `ran` and `failed` carry the
result or error (for [listed tools](#which-tools-output-is-recorded) only), the exit status and how
long the tool took, and `not_run` carries why the call didn't run. Those arguments and results are
cut at 4,096 characters and are not redacted. A
built-in call governance leaves alone carries only what the section above lists: no result, error
or reason, and a call id made from the session and tool-use ids, not from the input.

Each record also names the service and environment the call touched, such as `checkout/prod`, or
`unknown`, and whether the call reads or writes. Both are worked out from the kubectl commands in a
Bash call or from an MCP tool's name and arguments, with `prod` when no namespace or environment
is given.

`/mezmo:test` shows whether the ledger is on, the Mezmo environment it sends to, an empty-batch check
of the token (`POST []`, answered `202` with `{"accepted": 0}`, which records nothing), and the
hook's last send, which the hook keeps in the session state: the time, the host, the HTTP status or
network error, and the event count, never the token or the events. Anything but `202` is a failure,
and `401` means a wrong token or one for another environment. With no send yet, ask Claude to run a
harmless command such as `printf 'mezmo-onboarding-test\n'`.

### Retries

The ledger never changes a governance decision, and blocks a call only for a cited number it
doesn't know ([Numbered calls](#numbered-calls)): its hook always exits successfully. If the ledger is slow or unreachable, the ledger hook stops waiting after 3
seconds and the call goes ahead. Records that can't be sent go to the retry file,
`~/.mezmo/ledger-spool.jsonl` (`MEZMO_LEDGER_SPOOL` moves it), and are resent on later tool calls.
So do records the ledger rejects one by one, and records it refuses with a 401, 408, 429 or 5xx. A
record refused with a 401 waits for its own token to work again: a new token never resends it.
Records refused with any other 4xx are dropped. The retry
file keeps at most 200 records and drops the oldest past that. A record is resent only to the
environment and with the token it was saved for: each record names its token by a short
fingerprint, never the token itself, so a directory pointed at another environment leaves the
others' records waiting for their own. The retry file holds the full records, including arguments
and output, and is readable only by you. Delete it to discard what's waiting.

### Investigations

Agents working on the same incident file their tool calls under one investigation, so each can
read what the others already did before it acts. The session holds an investigation's id once a
tool of [Mezmo MCP](#mezmo-mcp) says it is in one, and every record the hook sends while it holds
one carries that id as a top-level `investigation_id`. A record sent while it holds none has no
`investigation_id`. No record carries an incident key. The governance hook sends the same id as
`scope.investigation_id` on each call it asks about, so Mezmo can show which investigations have
calls waiting for approval.

The hook reads the reply of five of the Mezmo server's tools after they run. An open or reopen
changes the session before the hook sends the call's own `ran`; a close changes it after:

| Tool and reply | Session |
| --- | --- |
| `open_investigation`, `result` `joined` or `created` | holds its `investigation_id`; one held before is closed |
| `open_investigation`, `result` `closed` or `choose` | unchanged |
| `close_investigation`, `state` `closed`, of the investigation held | holds none |
| `reopen_investigation`, `state` `open` | holds its `investigation_id`, as for an open |
| `add_investigation_finding` or `get_investigation`, `state` `closed`, of the investigation held | holds none: another session closed it |

So the open's `started` has no id and its `ran` has it, and the close's `started` and `ran` both
have it. A reply that is an error, or whose text isn't a JSON object, changes
nothing; so does a tool of the same name on another server. `get_investigation` and
`list_investigations` aren't recorded, as `list_ledger_entries` isn't: reading the investigation
is no work on it. The hook still reads `get_investigation`'s
reply. The other investigation tools are recorded as
ordinary calls.

While the session holds an investigation, the ledger hook reads the session's transcript and
sends what Claude writes between its calls as steps, at the time Claude wrote it, the way the
Codex plugin records Codex's messages:

| Field | Value |
| --- | --- |
| `event` | `agent.session.step` |
| `entity_type` | `agent_step` |
| `entity_id` | the session id |
| `investigation_id` | the investigation the session held when Claude wrote it |
| `extra` | `agent`, `session_id`, `text` (at most 2,000 characters) and `step_id`, the transcript record's id |

A `Stop` hook sends the turn's last words. Text written before the session held an investigation
or after it closed one isn't sent. A hook sends at most 50 steps and leaves the rest to the next
one, so a session that ends with more unsent than that loses the remainder. A step can be sent
twice, with the same `step_id`, and readers keep one. Nothing Claude writes while the ledger is off
is sent, even after it's turned back on. Claude's thinking isn't recorded: the transcript keeps it
without its text. Nor is a subagent's side of the conversation.

### Numbered calls

While the session holds an investigation, the hook numbers each Bash and MCP call that ends, ran
or failed, from 1, and tells Claude `Ledger call <n>.` with the call's result. A subagent's calls
share the session's numbers. The investigation tools get none, nor do the other built-in tools,
which the ledger records without what they read or ran. Each number keeps a copy of the call,
what the ledger got for it, in `<session>.calls.jsonl` beside the session's state in
`~/.mezmo/governance/sessions`, readable only by you:

| Field | Value |
| --- | --- |
| `n` | the number |
| `call_id` | the call's `call_id` in the ledger |
| `tool` | `<namespace>.<name>`, such as `claude_code.Bash` |
| `title` | the call's intent, at most 200 characters; left out when it is only the tool's name |
| `arguments` | the call's arguments as the ledger records them, at most 4,096 characters |
| `output` | its output as the ledger records it, or `null` for a tool whose output isn't recorded |
| `time` | when the call ended |

Before an `open_investigation`, `add_investigation_finding`, `close_investigation` or
`reopen_investigation` call goes to the Mezmo server, the hook adds `session` (the agent and
session id), and on a finding turns the numbers Claude cites in `cites` into those copies, as
`calls`, and adds `via_call_id`, the finding call's own `call_id`. The tools hide these fields from
Claude, and the hook replaces any Claude sends. A number the session didn't give, or one cited
twice, denies the call with a reason. If the hook fails, the call goes out as Claude wrote it, and
the tool refuses `cites` with its own message. The hook never approves these four calls: your own
permissions decide, and Mezmo Governance still does too. In [auto mode](#auto-mode) they need an
allow rule. The call's ledger end and its line in the governance audit log keep the ids of the call
as it was approved. After `/compact`, the hook lists the last 40 numbered calls for Claude again, so
Claude can cite an earlier call without running it again.

### References

After a `mezmo_memory_brief` call or one of the Insights reads below succeeds, the ledger hook saves
a small reference to what Claude read in the session's state file, in
`~/.mezmo/governance/sessions/`. Every later tool call record of the session carries the list
as `references`, so the ledger can show what Claude knew when it acted. The read's own record
doesn't carry it: the next call's `started` does.

| Type | Saved from | Fields |
| --- | --- | --- |
| `insights` | One of the Insights reads, one per call | `id`: the first `template_id`, `edge_key` or `trace_id` in the result, in that order, else a hash of the tool's name and arguments. `read_at`: when it was read. `tool`: the tool's name |
| `memory` | `mezmo_memory_brief`, one per record and one per remediation | `record`: the record's id. `version`: its version |

The list is the session's, newest last, and keeps at most 20: a read of the same thing again moves
it to the end, and past 20 the oldest go. Joining or closing an investigation doesn't clear it.
Only these small objects are saved, never a tool's arguments or output.

The Insights reads are a fixed list of 15 tools: `find_degraded_service_edges`,
`find_log_patterns`, `find_metric_analysis_anomalies`, `get_log_dimension_changes`,
`get_log_overview`, `get_log_pattern_series`, `get_metric_analysis_overview`,
`get_metric_analysis_series_values`, `get_service_failure_rates`, `get_service_failures`,
`get_service_graph`, `get_trace_spans`, `list_failed_traces`, `list_metric_analysis_series` and
`list_service_latency_summaries`. They and `mezmo_memory_brief` are matched by the tool's name on
any MCP server, so another server's tool by one of these names is counted too, and a tool Mezmo
adds later is not recognized until the list is updated.

The state file is the one governance keeps for [`/mezmo`](#status-in-claude-code). With governance
off, the first reference creates it, and `/mezmo` then shows zero counts for the session.

## Telemetry

You need a Mezmo ingestion key, from Settings > API Keys in Mezmo, and a pipeline with an
OpenTelemetry source. Mezmo accepts data without that source but doesn't route it anywhere.

A plugin can't set environment variables for Claude Code, so `/mezmo:setup telemetry` writes them
into the `env` block of `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR/settings.json`). It backs
the file up first, and stops to ask if the file already sends OpenTelemetry somewhere else. With
every signal on, it writes:

```json
{
  "env": {
    "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
    "OTEL_METRICS_EXPORTER": "otlp",
    "OTEL_LOGS_EXPORTER": "otlp",
    "OTEL_TRACES_EXPORTER": "otlp",
    "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA": "1",
    "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "https://logs.mezmo.com/otel",
    "OTEL_EXPORTER_OTLP_HEADERS": "apikey=<your Mezmo ingestion key>"
  }
}
```

Prompt text, response text and tool details stay out unless you opt in during setup. You can also
copy the block above in by hand. It has to go in your user settings or managed settings, because
Claude Code ignores these variables in a repository's `.claude/settings.json`.

In Mezmo, filter on `service.name` = `claude-code`. Cost and tokens are in the
`claude_code.cost.usage` and `claude_code.token.usage` metrics and in `claude_code.api_request`
events. [Claude Code monitoring](https://code.claude.com/docs/en/monitoring-usage) lists everything
else Claude Code sends.

## Mezmo MCP

[Mezmo MCP](https://docs.mezmo.com/docs/mezmo-mcp) gives Claude tools to analyze your logs (root
causes, patterns, histograms, correlated timelines), look at traces and AI investigations, and
inspect and change Telemetry Pipelines.

The plugin brings the server, named `mezmo`. Claude Code connects to `MEZMO_MCP_URL`, or
`https://mcp.mezmo.com/mcp` when it isn't set, and gets the `Authorization` header from
`scripts/mezmo_mcp_headers.py`, which prints the personal access token saved for that server's
environment. No settings file holds the token. Its tools are named
`mcp__plugin_mezmo_mezmo__<tool>`; `/mezmo:investigate` allows its six investigation tools,
`open_investigation`, `get_investigation`, `list_investigations`, `add_investigation_finding`,
`close_investigation` and `reopen_investigation`, under that name and as `mcp__mezmo__<tool>`. The
governance hook and the ledger treat the server as namespace `mezmo`.

**The MCP URL decides every destination.** The plugin derives the Mezmo API from it, replacing the
leading `mcp.` with `api.` (`https://mcp.use.dev.mezmo.it/mcp` gives `https://api.use.dev.mezmo.it`),
and governance, the ledger and setup's checks all go there, with the tokens saved for that host.
An MCP URL whose host doesn't start with `mcp.` is an error, never a quiet production default.

Some tools change pipelines: they create, update, delete, pause and publish them. Claude Code asks
before each MCP tool call unless you allow it. With governance on, these calls also go through
Mezmo Governance under namespace `mezmo`, so a policy can send deletes and publishes to a person.

### Another environment, everywhere or in one directory

`/mezmo:setup --mcp-url <url>` sets `MEZMO_MCP_URL` in the `env` of `~/.claude/settings.json`, for
every directory. Add `--here` to set it only in this directory's `.claude/settings.local.json`,
which isn't committed, such as an investigation folder for stage:

```json
{
  "env": {
    "MEZMO_MCP_URL": "https://mcp.use.stage.mezmo.it/mcp"
  }
}
```

That one variable moves everything in that directory: Mezmo MCP, the ledger and governance. Each
environment needs its own personal access token, which setup saves for its host; a token saved for
one environment is never sent to another. Each session that uses a non-production environment
says so when it starts, with the settings file that set it, so a directory pointed at the wrong one
shows at once. `/mezmo:remove here` clears a directory's setting.

### Several accounts in one environment

One Mezmo environment can hold several accounts, such as separate accounts for the logs of dev,
stage, int and prod clusters, all on the same Mezmo. A personal access token belongs to one
account, so each project that works in one of them saves that account's token for itself:

```bash
/mezmo:setup --mcp-url https://mcp.mezmo.com/mcp --here
```

Setup asks Mezmo which account the token belongs to, saves the token for that account, and writes
the account's id as `MEZMO_ACCOUNT` beside `MEZMO_MCP_URL` in the project's
`.claude/settings.local.json`. That file is at the git top level, where Claude Code reads it, so
there is one account per repository:

| Setting | Chooses |
| --- | --- |
| `MEZMO_MCP_URL` | the Mezmo environment (API host) |
| `MEZMO_ACCOUNT` | the account in it, by id, and so which saved token is used |

Tokens are saved per environment and account (`api.mezmo.com#<id>` in the key store). A directory
naming an account only ever uses that account's token, never the environment's own or another
account's; with none saved it sends nothing and says so. `/mezmo:test` shows the account and company
of the token the directory uses.

- **Governance is per account.** Each account has its own switch, and governance sends that
  account's own personal access token, whose agent belongs to that account. Turning governance on
  for the environment, or for one account, changes no other.
- **Directories naming no account** use the token saved for the environment itself. Once an
  environment has account tokens, the session notice says which account that is.
- **Telemetry isn't per account.** It goes to the one ingestion key set by `/mezmo:setup telemetry`.
- **Codex** has no per-directory settings, so it uses one account per environment.

`MEZMO_MCP_URL` (with `MEZMO_ACCOUNT` when you need it) is all the plugin reads from the environment.
Everything else is in
`~/.mezmo/config.json`, which `/mezmo:setup` writes. The Codex plugin shares that file and the saved
tokens, so turning the ledger on or off, or `/mezmo:remove`, applies to Codex on the same machine
too. Governance is on or off per Mezmo environment and account, like its token: turning it on in a
dev directory changes nothing for prod, and it applies to Codex only when Codex uses the same
environment. An older setup's single switch keeps covering every environment that has no setting of its own;
otherwise an environment is off until governance is turned on for it. An MCP URL that leads to no
Mezmo environment is governed while governance is on anywhere, so a mistyped one fails closed.

## Status in Claude Code

The plugin includes a [mod](https://code.claude.com/docs/en/plugins/mods/overview) that adds one
label at the right of the prompt footer, such as `Mezmo · Governance 14 ✓ 1 ✗ · Telemetry ✓`.
It only shows the parts you've set up:

| Part | Meaning |
| --- | --- |
| `Governance 14 ✓ 1 ✗` | This session's governance checks so far |
| `Governance ⏳ 1 waiting` | A tool call is waiting for a person to decide |
| `Telemetry ✓` | This session sends telemetry to Mezmo |
| `Telemetry: start a new session to begin exporting` | You set up telemetry after this session started |
| `Telemetry ✗ key rejected`, `Telemetry ✗ unreachable` | The telemetry key check it runs once per session failed |

While a call waits for a person, a band above the prompt shows which call it is, how long it has
waited and the policy's reason, and the time ticks up every second. When the person decides, a
toast tells you. `/mezmo` prints the same information as text, and also works in `claude -p`.

The mod needs Claude Code 2.1.287 or later. Governance doesn't depend on it: the Python hook does
the blocking, so it keeps working where an organization blocks user-installed mods. The hook keeps
each session's counts and pending decisions in `~/.mezmo/governance/sessions/` for the mod to
read. It never writes tool arguments there.

## Rolling out to an organization

Each person runs `/mezmo:setup` with their own personal access token, so their ledger entries name
them. An administrator can install the plugin on each machine with `extraKnownMarketplaces` and
`enabledPlugins` (`"mezmo@mezmo": true`) in managed settings, and pin every session to one Mezmo
environment by setting `MEZMO_MCP_URL` in the managed settings' `env`, which wins over the user's.
"My organization" in `/mezmo:setup telemetry` writes a managed-settings file for telemetry.

## MCP inventory

With governance on, the plugin sends Mezmo this agent's MCP servers and the tools each one lists: when a session
starts, when setup turns governance on, and when you type `/mezmo:sync`. The first works in a process of its own, so
Claude Code never waits, and a failure changes nothing. The other two print what they found.

It reads the servers from `~/.claude.json`, managed settings, your plugins and the project's `.mcp.json`, and contacts
a project's server only if you approved it in Claude Code. It asks Streamable HTTP servers for their
tools. Setup and `/mezmo:sync` also start every `stdio` server as configured, with your permissions, read its tools and stop it.
A session does that a minute after it starts, only for one whose tools it doesn't have yet or whose command changed.
A server with a `headersHelper` is asked after running that command, as Claude Code runs it; one from a project or a
local configuration only once you have trusted the folder.
An MCP call then tells Mezmo which of these servers it uses and the digest of its tool's definition. A server that needs a sign-in
is reported without its tools. Connectors
you added on claude.ai are not in those files, so they are missing, and so are the servers another plugin names in its
manifest instead of a `.mcp.json`.

`MEZMO_INVENTORY_SYNC=off` turns it off. What is sent, and what never is:
[docs/protocol.md](../docs/protocol.md#mcp-inventory).

**Rules after an update to 0.16.0:** MCP tool names are sent in a [normalized form](../docs/protocol.md#mcp-tool-names): a rule that names a tool as an
earlier release sent it (`pods.list`) must be changed to the normalized name (`pods_list`), or it stops matching. Change such rules first.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| The session says Mezmo isn't set up | Run `/mezmo:setup` |
| No personal access token for this environment | Create one in Mezmo under **User Preferences > Access Tokens**, then run `/mezmo:setup` in that directory |
| Calls go to the wrong Mezmo environment | `/mezmo:test` shows the MCP URL in use and the settings file that set it. Fix or remove `MEZMO_MCP_URL` there |
| Every call blocked: no personal access token is saved | Governance is on without a token for this environment. `/mezmo:setup` is blocked too: type `/mezmo:governance-off`, then create one under **User Preferences > Access Tokens** and run `/mezmo:setup governance` |
| One call blocked with "Your Mezmo trial has ended" or "Your Mezmo account is no longer active" | Mezmo answered `HTTP 402 EPAYMENTREQUIRED` or `HTTP 401 EACCOUNT`, so the plugin turned governance off for that environment and later calls run. Follow the message's link to continue with Mezmo, then run `/mezmo:setup governance` to turn it back on |
| Tool calls blocked with `HTTP 401` | Mezmo Governance rejected the token, and `/mezmo:setup` is blocked too: type `/mezmo:governance-off`, then run `/mezmo:setup governance` with a current one. Add `--governance-credential pat` to move governance from a service key to a personal access token |
| Blocked with `ENOAGENT`, `EAGENTINACTIVE` or `EPOLICYUNASSIGNED` | The token works, but no active agent with a policy is bound to its service account |
| Blocked with `approval still pending` | Nobody decided in time. Approve the call in Mezmo, and Claude's retry goes through |
| `/mezmo:test` shows the ledger's last send failed with `HTTP 401` | The ledger rejected the personal access token: a wrong or expired one, or one for another environment. Run `/mezmo:setup` with a current one |
| The `mezmo` MCP server fails to connect | No personal access token is saved for the server's environment, or Mezmo rejected it. Run `/mezmo:setup`, then `/reload-plugins` |
| The Mezmo MCP tools aren't available right after setup | The session started before setup. Run `/reload-plugins`, or start a new session |
| `/mezmo:investigate` says the investigation tools are not enabled | The `mezmo` MCP server is connected, but the investigation tools are not on in your account's region yet. A new token doesn't change that |
| Auto mode blocks an investigation call because "a hook changed this call's input" | Allow the four calls the [ledger](#ledger) adds the session to, as in [Auto mode](#auto-mode). You don't need to turn the plugin off |
| Telemetry checks pass, but nothing shows up in Mezmo | Start a new session, make sure a pipeline has an OpenTelemetry source, and give metrics a minute |
| Telemetry setup reports conflicting settings | Your settings already send OpenTelemetry somewhere else. Claude Code only exports to one endpoint |

To see Claude Code's own telemetry export log:

```bash
claude -p "hello" --debug-file /tmp/claude-otel.log && grep "3P telemetry" /tmp/claude-otel.log
```

## Development

```bash
python3 -m unittest discover -s tests
```

From the repo root: `make test-claude-code`. `make test-claude-code-mod` runs `claude plugin test`.

```bash
claude plugin test
```

```bash
claude plugin validate .claude-plugin/plugin.json
```

Validation also lists every event the mod hooks and every call it makes, and type-checks the mod
and `tests/mod.test.ts`.

`scripts/` holds the Python that runs the governance and ledger hooks, the MCP header helper, and
setup. `mezmo_settings.py` decides where every call goes and which token it sends, and is the same
file in the Codex plugin.
`skills/` has the slash commands, and `hooks/` has the mod and the hook registrations.
