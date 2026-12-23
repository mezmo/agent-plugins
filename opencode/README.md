# OpenCode + Mezmo Governance

An OpenCode plugin that throws before a tool runs when Mezmo Governance
denies the call (or cannot be reached). The after hook appends a local JSONL
record. With a personal access token it also records each call in the Mezmo
Ledger and follows the Mezmo investigation a session works in: see
[Ledger and investigations](#ledger-and-investigations).

One file serves both majors. Its default export carries `server` for
OpenCode 1.x and `setup` for OpenCode 2.x; each version ignores the other key.

| OpenCode | Install | Settings from | Block hook |
| --- | --- | --- | --- |
| 1.x, tested 1.19.6 | `mezmo-governance.ts` and `mezmo-governance/` in `plugins/` | environment | `tool.execute.before` |
| 2.x, tested 2.0.25 and 2.6.7 | this folder, named in `opencode.json` `plugins` | plugin options | `tool.hook("execute.before")` |

Tested with a type check against `@opencode-ai/plugin` 1.19.6 and
`@opencode/plugin` 2.0.25 and 2.6.7, tests with fake runtimes that follow each
version's loader and hook call sites, and live runs of the real 1.19.6,
2.0.25 and 2.6.7 binaries with a scripted model and a stand-in for Mezmo. On
2.0.25, a live `opencode run` through the background service, against
`tools/mock_governance.py`, denied `shell` and allowed `read`.

Official docs: https://opencode.ai/docs/plugins/

## Background service (2.x)

OpenCode 2.x runs tools in a background service (`opencode serve
--service`). The service starts once, on its own, so it does not see the
variables you export in the shell that runs `opencode`. With only
environment variables, every call is blocked with
`MEZMO_GOVERNANCE_URL is required`: safe, but nothing runs. Use plugin
options on 2.x. `opencode run --standalone` starts a private server from
your shell, so the environment works there.

Plugin options use the variable names as keys and win over the environment.
OpenCode 2.x passes options only to a plugin folder named in `opencode.json`,
not to files it finds in `plugins/`.

## Install on 2.x

`./mezmo-governance install opencode` from the repository root does this for you, and `uninstall` undoes it. The steps below are the manual way.

1. Copy this folder to a place outside any `plugins/` folder, and put the key
   in a file only you can read. Run these from the repository root:

   ```bash
   cp -R opencode ~/.config/opencode/mezmo-governance
   mkdir -p ~/.config/mezmo
   printf '%s\n' '<service account token>' > ~/.config/mezmo/governance-key
   chmod 600 ~/.config/mezmo/governance-key
   ```

2. Name the folder in `~/.config/opencode/opencode.json` (or a project's
   `opencode.json`; a relative path starts at that file's folder):

   ```json
   {
     "plugins": [
       {
         "package": "./mezmo-governance",
         "options": {
           "MEZMO_GOVERNANCE_URL": "https://api.mezmo.com/governance/workflow/authorize",
           "MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/governance-key}"
         }
       }
     ]
   }
   ```

   OpenCode replaces `{file:...}` with the file's content, so the key stays
   out of the config. Register the agent once with the token in that file, by
   running `./mezmo-governance register opencode` from the repository root with
   the same two variables in front, as in [Verify it works](#verify-it-works).
   A missing file becomes an empty key, which blocks every call. `index.ts` is the folder's entry. Do not also copy the plugin into
   `plugins/`: OpenCode would load it twice, and the copy without options
   blocks every call.

## Install on 1.x

Copy the plugin file and its `mezmo-governance/` folder into a plugin
directory OpenCode loads automatically:

```bash
mkdir -p ~/.config/opencode/plugins
cp -R mezmo-governance.ts mezmo-governance ~/.config/opencode/plugins/
```

To upgrade, copy both again. With a file missing, OpenCode does not load the
plugin and **runs every tool unchecked**; `./mezmo-governance doctor opencode`
finds that.

Or copy both into `.opencode/plugins/` of a project. OpenCode loads every
`plugins/*.ts` file at startup as a plugin, so keep `client.ts` inside the
`mezmo-governance/` folder: as a top-level file it fails to load. If an
earlier install left `plugins/client.ts` behind, delete it. Do not copy
`index.ts` there: it would load the plugin a second time.

Then:

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
export MEZMO_GOVERNANCE_TOKEN="<personal access token>"
```

Then register the agent once, from the repository root, in the same shell:

```bash
./mezmo-governance register opencode
```

Use a personal access token made for OpenCode alone. With a service
account token, an admin registers the agent instead. See
[Register an agent](../README.md#register-an-agent).

## Settings

The variables in the [root README](../README.md#settings), and these. On 2.x,
set them as plugin options: the background service ignores the environment
(see [Background service (2.x)](#background-service-2x)).

| Name | Default | Purpose |
| --- | --- | --- |
| `MEZMO_PERSONAL_ACCESS_TOKEN` | none | Turns the [Ledger](#ledger-and-investigations) on. It goes only to the Ledger |
| `MEZMO_MCP_URL` | `https://mcp.mezmo.com/mcp` | The Mezmo MCP address of your environment. The Ledger is on the `api.` host beside its `mcp.` host |
| `MEZMO_LEDGER_KEEP_OUTPUT_FOR` | `mezmo` | The MCP servers and tools whose output is recorded, separated by commas |
| `MEZMO_GOVERNANCE_STATE_DIR` | `~/.mezmo/opencode/sessions` | Where each session's investigation and numbered calls are kept |
| `MEZMO_GOVERNANCE_ENABLED` | `true` | `false` turns Governance off, so **every call runs unchecked**. For using the Ledger alone. Any other value keeps it on |

Each audit line keeps up to 2,000 characters of the tool's result; the log is
created 0600 in a 0700 folder.

## Verify it works

1. From the plugin directory, check the URL, the key and your policy. This
   prints the decision for one shell call, or why there is none (Node 22.18+).
   On 2.x the plugin options are not in your shell, so prefix the command with
   `MEZMO_GOVERNANCE_URL=https://api.mezmo.com/governance/workflow/authorize MEZMO_GOVERNANCE_TOKEN="$(cat ~/.config/mezmo/governance-key)"`:

   ```bash
   node --input-type=module -e 'import { approvalPayload, authorize } from "./mezmo-governance/client.ts";
   authorize(approvalPayload({ sessionId: "verify", toolCallId: crypto.randomUUID(), toolName: "shell", arguments: { command: "ls" } }))
     .then(console.log, (error) => console.log("no decision:", error.message));'
   ```

   To see a deny and an allow without Mezmo, run
   `./mezmo-governance mock --deny shell` from the repository root in a second
   terminal, and export the two lines it prints. The command above then
   prints:

   ```text
   { approved: false, reason: 'mock policy: opencode:shell is denied' }
   ```

   With `toolName: "read"` it prints:

   ```text
   { approved: true, reason: null }
   ```

2. Check that OpenCode blocks when Mezmo cannot answer. Set the URL to a
   closed port, such as `http://127.0.0.1:9/authorize` (on 2.x in the plugin
   options, on 1.x in `MEZMO_GOVERNANCE_URL`), and ask for a tool call:
   `opencode run "Run ls in the shell"`. The tool error must say
   `Mezmo Governance could not authorize this exact tool call, so OpenCode
   blocked it`. If `ls` output appears, the plugin did not load.

3. With the real URL, run any tool, then read the last audit line:
   `tail -1 ~/.mezmo/governance-audit.jsonl`.

On OpenCode 2.x, `opencode plugin list` shows `mezmo-governance` in the ID
column once the plugin has loaded. An ID of `-` means it failed to load, and
tools run ungated. Right after the server starts, the list can still be
empty; run it again.

## Load order

OpenCode runs plugin hooks in load order and hands each the same event, so a
plugin that runs after this one can change the arguments (and on 2.x the tool
name) after Mezmo approved them. Load this plugin last: a plugin that
rewrites tool input after it runs input Mezmo never approved. Install only
plugins you trust next to this one. When what ran differs from what was approved, the audit line carries
`"arguments_changed": true`.

Do not also rely on `permission.ask` for this gate on 1.x. That hook is not
triggered on every 1.x release; `tool.execute.before` is the one that can
throw and stop the call.

## What it sends

`request_id` is `opencode:<sessionID>:<callID>#<digest>` on 1.x.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)). Early 2.x releases, such
as 2.0.25, run every inner tool call of one `execute` script under its id,
so on 2.x each call sends `<callID>#<random UUID>#<digest>`: no two calls share a
decision. Built-in tools use namespace
`opencode`. Names of the form `mcp__<server>__<tool>` split into that server
and tool. OpenCode MCP naming is not uniform across versions; unknown names stay
in namespace `opencode`. A server named `opencode` is denied: its tools would
pass as built-ins.

The audit line is `failed` when the shell exit code (`metadata.exit`) is
non-zero, or null because the command was killed. It is also `failed` when an
MCP result has `isError`, when the tool returned no result, or on 2.x when
the call ended with `status: "error"` or an `execute` script threw.

With the Ledger on, a call made in an investigation also carries its id, as
`scope.investigation_id`.

### Tool names for policy

OpenCode sends built-in tools in namespace `opencode`. The shell tool is
`shell` on 2.x and `bash` on 1.x; files are read with `read`. Live on 2.x,
the plugin sent `opencode:shell` and `opencode:read`. Write policy for both
shell names if you run both majors.

An MCP tool is `opencode:<server>_<tool>`, such as
`opencode:github_delete_repo`. From 2.4 on, the model can also call it as
`github.delete_repo`; the plugin sends the name with `_` then too, so one rule
covers both.

### Shell commands

An `opencode:shell` (2.x) or `opencode:bash` (1.x) call goes to Mezmo as one
item per part of its command, split where Claude Code splits Bash commands
(`&&`, `||`, `;`, `|`, `|&`, `&` and new lines). Each part carries `command`
and, when the plugin can read it, `program`, `arg_1` to `arg_10` and a
`flag_<name>` field per flag. The first part also carries `full_command` and
the call's other input. Mezmo decides every part and goes with the strictest
answer. The field and flag tables, and what these fields can't stop, are in the
Claude Code README's [Bash commands](../claude-code/README.md#bash-commands).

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

On Windows the command goes whole, as one item, because the agent may run it in
a shell the parser would misread, such as PowerShell or cmd. A non-bash shell
on macOS or Linux, such as fish, isn't detected.

## Ledger and investigations

The Ledger is Mezmo's record of what agents did. An investigation is the
shared record of one incident: its findings, and the tool calls that show
them. Both work with Governance on or off.

### Turn it on

1. Create a personal access token in Mezmo under User Preferences > Access
   Tokens, and put it in a file only you can read:

   ```bash
   mkdir -p ~/.config/mezmo
   (umask 077; cat > ~/.config/mezmo/personal-access-token)
   ```

   Paste the token, then press Enter and Ctrl-D.

2. Give it to the plugin. On 2.x, add this line to the plugin's `options` in
   `opencode.json`. On 1.x, export the variable of the same name.

   ```json
   "MEZMO_PERSONAL_ACCESS_TOKEN": "{file:~/.config/mezmo/personal-access-token}"
   ```

3. To work in investigations, add the Mezmo MCP server to `opencode.json`.
   Both majors read this form. The server must be named `mezmo`: the plugin
   follows investigations only through a server of that name.

   ```json
   {
     "mcp": {
       "mezmo": {
         "type": "remote",
         "url": "https://mcp.mezmo.com/mcp",
         "oauth": false,
         "headers": { "Authorization": "Token {file:~/.config/mezmo/personal-access-token}" }
       }
     }
   }
   ```

For another Mezmo environment, change the server's `url` and set
`MEZMO_MCP_URL` to the same address.

Then ask OpenCode to investigate an incident. The plugin brings the
`mezmo-investigate` skill with it, which has the steps.

### What is recorded

| Event | When |
| --- | --- |
| `agent.tool_call.started` | Governance let the call go, before OpenCode asks for its own permission |
| `agent.tool_call.ran` | The tool finished |
| `agent.tool_call.failed` | It failed, or a command's exit code was not 0 |
| `agent.tool_call.not_run` | Governance refused the call or could not decide it, a finding cited an unknown call, or the user or one of OpenCode's permission rules turned it down |
| `agent.session.step` | OpenCode wrote text while the session was in an investigation. Its reasoning, its summaries and a subagent's text are left out |

- The shell, `execute` scripts and MCP tools are recorded with their
  arguments. Every other tool is recorded with only its file path, search
  path, description, subagent type and a URL's scheme and host, because the
  rest can hold a file's contents or a secret. For the same reason, a refusal
  of one of these is recorded without its reason.
- Output is recorded only for the servers and tools in
  `MEZMO_LEDGER_KEEP_OUTPUT_FOR`. Name an MCP server, a built-in tool such as
  `shell`, or a pattern on OpenCode's name for the tool, such as `github_*`.
  Whatever a tool you add prints becomes part of the Ledger.
- Arguments and output are cut at 4,096 characters, and are not redacted.
- An MCP tool is recorded under its server's own name, such as
  `github.create_issue`. Governance still gets OpenCode's name for it
  (`opencode:github_create_issue`), so your policies keep working.
- A subagent's calls are recorded under the session that started it.

The Ledger never blocks a call, except a finding that cites a call the session
never made, and no call waits for Mezmo's answer to a record. Records that do not get through are sent again while
OpenCode runs, at most 200 of them. They are lost when it stops.

### In an investigation

When the Mezmo server's `open_investigation` or `reopen_investigation` reply
says the investigation is open, the session's later calls are filed under it,
and those of its subagents, until a reply says it is closed. This goes on after
OpenCode restarts.

- Each call that ends gets a number. Its result starts with it, as in
  `Ledger call 14.` On 2.x, the result of an `execute` script lists the calls
  the script made with their numbers.
- A finding cites calls by number, and the plugin replaces the numbers with a
  copy of what was recorded. It refuses a number the session did not give.
- The plugin adds the session to every call that changes an investigation.
- Later calls carry the ids of the Mezmo Insights and Memory records the
  session read.
- When OpenCode compacts the conversation, the last 40 numbered calls it no
  longer shows are listed for the model again.

The numbered calls are kept in `MEZMO_GOVERNANCE_STATE_DIR`, readable only by
you, for 7 days after the session's last call.

### Limits

- A call that throws, or an MCP call that answers with an error, is recorded
  but gets no number.
- On 2.x, a script's call that ends after the script's own result gets no
  number. With several scripts side by side, a call's number can be on another
  one's result: OpenCode does not say which of them made it.
- On 2.x, when a script fails with several of its calls unfinished, they are all
  recorded as `failed`, even if you turned one of them down.
- On 2.0.25, an MCP call inside a script that you turn down with a message is
  recorded as `failed`: OpenCode does not say why it ended.
- A fork starts outside the investigation, with numbers that go on from the
  ones its conversation shows. Open the investigation again in it.

## Troubleshooting

`doctor` does not check this library: its setup lives in app code. The
[root table](../README.md#troubleshooting) lists each Mezmo error and its fix.
`MEZMO_GOVERNANCE_URL is required` or `must be a non-empty string` means the
process that runs the agent lacks the variables. On 2.x, set them as plugin options: the background service ignores the shell.

When nothing reaches the Ledger, look for a line that starts with
`Mezmo Ledger` in OpenCode's log (`opencode run --print-logs`). It names a
setting the plugin can't use, or the status Mezmo answered with.

## Tests

Node 22.18+:

```bash
node --test test/*.test.ts
```

From the repo root: `make test-opencode`.
