# Pi + Mezmo Governance

A Pi coding-agent extension that asks Mezmo Governance in `tool_call` before
each tool runs. When Mezmo denies the call, cannot be reached, or gives no
decision in time, the tool does not run. If the handler itself throws, Pi also
blocks the call. `tool_result` appends a local JSONL record.

Tested with Pi 1.3.0: a live `pi -p -e` run against `tools/mock_governance.py`
(see below). The type check against its `ExtensionAPI` and the tests with a
fake runtime used `@earendil-works/pi-coding-agent` 1.2.0. Pi moved from
`@mariozechner/pi-coding-agent` to `@earendil-works/pi-coding-agent`. The
`tool_call` and `tool_result` fields this extension reads are the same in
`@mariozechner/pi-coding-agent` 0.73. The extension imports neither package.

Official docs: https://pi.dev/docs/latest/extensions

## Set up

`./mezmo-governance setup pi` from the repository root sets up Mezmo
for Pi in one run:

- It asks for your Mezmo personal access token at a hidden prompt, and
  checks it with the Mezmo Ledger.
- It asks whether to turn Mezmo Governance on (the default is no). On yes,
  it registers the agent with Mezmo and sends one test call.
- Only when every check passed does it write: the token in the macOS
  Keychain, the Linux keyring or a 0600 file, the Ledger switch in
  `~/.mezmo/config.json`, and the hook, as `install` does.

`--preview` lists each file and key-store write and changes nothing. A
refused token or registration changes nothing. A saved token stays unless
you answer yes to replacing it. The governance switch is per Mezmo
environment and shared with Claude Code and Codex, so setup turns it
off only when you name the environment:
`./mezmo-governance setup pi --mcp-url <url> --governance off`
turns it off there, for every agent.

For a Mezmo environment other than production, such as a dev setup,
add `--mcp-url <url>`. Setup saves that URL in `~/.mezmo/config.json`,
and the extension and the Ledger follow it, also when Pi
starts with no shell variables. A `MEZMO_MCP_URL` set where it starts
takes over.
The URL is saved for this agent alone: setting up another agent for
another environment leaves it as it is.
A later `setup pi` with no `--mcp-url`, such as `--ledger off`,
keeps the environment saved for it; production only when none is.

Pi has no MCP client, so setup adds no Mezmo MCP server.

Only an agent's own setup makes it follow the saved settings and the
Ledger: setting up another agent leaves it as it was, with no Ledger
and governance from the variables.

With the Ledger on, the Pi plugin records each tool call
through `ledger.ts`, as application `mezmo-pi-plugin`, with
every tool call's full arguments, not only Bash and MCP, and output
only for the tools `keep_output_for` lists (the Mezmo MCP by default).
Setup turns the Ledger on unless it is saved off; `./mezmo-governance
setup pi --ledger off` keeps it off, for every agent. It reads the saved token as
the Python hooks do. A Ledger failure never blocks a tool call, and
holds it at most 2 seconds. Mezmo's audit service refuses that name
until LOG-25879 ships, so until then no event is kept.

After setup, governance follows the saved setting too: off, each call
runs and is recorded; on, each call goes to Mezmo Governance with the
saved key, and a key that can't be read blocks the call. Set
`MEZMO_GOVERNANCE_URL` or `MEZMO_GOVERNANCE_TOKEN` where Pi starts and
the extension reads those instead, as below.

## Install

`./mezmo-governance install pi` from the repository root runs `pi install` on this folder, and `uninstall` runs `pi remove`. Pi then loads the extension from the checkout. The steps below copy it instead.

By hand, from the repository root: `pi install ./pi`. Or copy the extension
into its own folder under a trusted extension path:

```bash
mkdir -p ~/.pi/agent/extensions/mezmo-governance
cp pi/mezmo-governance.ts pi/client.ts pi/ledger.ts pi/package.json \
  ~/.pi/agent/extensions/mezmo-governance/
```

Keep the files in that folder. Pi loads every `.ts` file directly under
`extensions/` as an extension, and `client.ts` and `ledger.ts` are not. Inside the folder,
`package.json` (`"pi": { "extensions": ["./mezmo-governance.ts"] }`) names
the entry point, so `pi install` of the folder also works.

Project-local: `.pi/extensions/mezmo-governance/` after the project is trusted.
One session only: `pi -e ./mezmo-governance.ts`.

Then:

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
# Read the token from your key store: never type it on a command line.
export MEZMO_GOVERNANCE_TOKEN="$(security find-generic-password -s mezmo-governance -w)"
```

Save the token in the macOS Keychain once with `security add-generic-password
-s mezmo-governance -a mezmo -w`, which asks for it without showing it. On
Linux use `secret-tool store` and `secret-tool lookup`, or your password
manager's command line.

## Settings

The variables in the [root README](../README.md#settings). Each audit line
keeps up to 2,000 characters of the tool's result; the log is created 0600 in
a 0700 folder.

## Verify it works

1. From this folder (Node 22.18+), check the URL, the key and your policy. This prints the
   decision for one `bash` call, or why there is none:

   ```bash
   node --input-type=module -e 'import { approvalPayload, authorize } from "./client.ts";
   authorize(approvalPayload({ sessionId: "verify", toolCallId: crypto.randomUUID(), toolName: "bash", arguments: { command: "ls" } }))
     .then(console.log, (error) => console.log("no decision:", error.message));'
   ```

   To see a deny and an allow without Mezmo, run
   `./mezmo-governance mock --deny bash` from the repository root in a second
   terminal, and export the two lines it prints. The command above then
   prints:

   ```text
   { approved: false, reason: 'mock policy: pi:bash is denied' }
   ```

   With `toolName: "read"` it prints:

   ```text
   { approved: true, reason: null }
   ```

2. Check that Pi blocks when Mezmo cannot answer. Point the extension at a
   closed port and ask for a tool call:

   ```bash
   MEZMO_GOVERNANCE_URL=http://127.0.0.1:9/authorize pi -p "Run ls in the shell"
   ```

   The tool result must say `Mezmo Governance could not authorize this exact
   tool call, so Pi blocked it`. If `ls` output appears, the extension did not
   load.

3. With the real URL, run any tool, then read the last audit line:
   `tail -1 ~/.mezmo/governance-audit.jsonl`.

## Load order

Pi runs `tool_call` handlers in load order: project `.pi/extensions/`, then
`~/.pi/agent/extensions/`, then `-e` paths. A handler may change
`event.input` in place, so an extension that loads after this one can change
the arguments after Mezmo approved them. Load this extension last, for
example with `-e`: an extension that rewrites tool input after it runs input
Mezmo never approved. Install only extensions you trust next to this one. When the arguments that ran differ from the approved ones,
the audit line carries `"arguments_changed": true`.

## What it sends

The extension calls `ctx.ui.setStatus("mezmo-governance", ...)` while waiting.
`request_id` is `pi:<sessionId>:<toolCallId>#<digest>`. Without a Pi session
id, `<sessionId>` is `ephemeral-` plus a random id made once per process, so an
approval never carries over to the next run.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)). Built-in tools use namespace
`pi`. Names of the form `mcp__<server>__<tool>` split the same way as Codex.
A server named `pi` is denied: its tools would pass as built-ins.

### Tool names for policy

Pi's built-in tools are `bash`, `powershell`, `read`, `edit`, `write`,
`grep`, `find` and `ls`, in namespace `pi`. A live `pi -p -e` run with Pi
1.3.0 against `tools/mock_governance.py` sent `pi:bash` and `pi:read`.

### Shell commands

A `pi:bash` call goes to Mezmo as one item per part of its command, split
where Claude Code splits Bash commands (`&&`, `||`, `;`, `|`, `|&`, `&` and new
lines). Each part carries `command` and, when the extension can read it,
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

On Windows the command goes whole, as one item, because the agent may run it in
a shell the parser would misread, such as PowerShell or cmd. A non-bash shell
on macOS or Linux, such as fish, isn't detected. `powershell` calls always go
whole.

## Troubleshooting

`doctor` does not check this library: its setup lives in app code. The
[root table](../README.md#troubleshooting) lists each Mezmo error and its fix.
`MEZMO_GOVERNANCE_URL is required` or `must be a non-empty string` means the
process that runs the agent lacks the variables.

## Tests

Node 22.18+ (type stripping):

```bash
node --test test/*.test.ts
```

`test/drift.test.ts` compares this `client.ts` with the OpenCode, Mastra and
Claude Agent SDK copies. It skips when those directories are absent.

From the repo root: `make test-pi`.
