# Factory Droid + Mezmo Governance

A Factory Droid command hook that asks Mezmo Governance before each tool runs.
If Mezmo denies the call, or the hook cannot get an answer, the hook denies and
Droid skips the tool. After a tool finishes, the same script appends a local
JSONL record.
The audit log keeps up to 2000 characters of each tool result, which can hold
secrets; the hook creates it readable by you alone (file 0600, folder 0700).

Official docs: https://docs.factory.com/reference/hooks-reference (hooks) and
https://docs.factory.com/harness/plugins (plugins), read 2026-10-17.

The script needs Python 3.9 or later and uses only the standard library.

Tested version: Droid 0.244.0, run live on 2026-10-17 with `droid exec` and a
bring-your-own-key Anthropic model, against `tools/mock_governance.py` and
production Mezmo. `Execute` (`touch marker`) was denied and no file was
written; `Read` was approved. With the guard, a hook crash blocked the call.
The plugin install gave the same deny and approve against the mock. The other hook fields, exit codes and file
locations below come from those docs and from the Droid 0.244.0 binary
(`@factory/cli-darwin-arm64` on npm).

## Fail behavior

Droid has no fail-closed setting. In Droid 0.244.0 a hook that exits 1,
crashes, cannot start or is killed only logs a warning, and the tool runs.
The example command ends with a guard that turns any non-zero exit into exit
2, which Droid treats as a block:

```bash
|| { s=$?; [ $s -eq 2 ] || echo 'Mezmo Governance hook failed; blocking' >&2; exit 2; }
```

The hook exits 2 itself when it blocks on purpose, for example when a call is
still pending at its deadline. The guard keeps that exit and prints nothing
more, so the agent shows only the hook's reason. Any other non-zero exit, such
as a Python error or a missing `python3`, prints the message above. A missing
hook script makes Python exit 2 too; Python then names the file it could not
open.

Droid reads the JSON deny first, then the exit code. Droid still runs the tool
when:

- the hook reaches its `timeout` (Droid 0.244.0 binary, not verified live);
- hooks are off: `hooksDisabled: true` in `hooks.json` or under `hooks` in
  `settings.json`;
- org-managed settings set `allowManagedHooksOnly`, which ignores user hooks.

Droid's `timeout` is in seconds and defaults to 60. The example sets the
`PreToolUse` `timeout` to `600`, so the script's own 590 second deadline ends
first and returns a clear deny. Keep the `timeout` at least 10 seconds above
`MEZMO_GOVERNANCE_TIMEOUT_SECONDS`.

In an interactive session in a folder you have not trusted yet, Droid 0.244.0
skips every hook until you trust the folder. Whether a tool can run before
that is not verified.

Keep the guard on `PreToolUse` only. Run the [smoke test](#smoke-test) after
each install, and check `/hooks` after each config change: Droid reads hooks
at startup.

## Set up

`./mezmo-governance setup droid` from the repository root sets up Mezmo
for Droid in one run:

- It asks for your Mezmo personal access token at a hidden prompt, and
  checks it with the Mezmo Ledger.
- It asks whether to turn Mezmo Governance on (the default is no). On yes,
  it registers the agent with Mezmo and sends one test call.
- Only when every check passed does it write: the token in the macOS
  Keychain, the Linux keyring or a 0600 file, the Ledger switch in
  `~/.mezmo/config.json`, and the hook, as `install` does.
- Then it adds the Mezmo MCP server to ~/.factory/mcp.json. The entry names the
  variable `MEZMO_MCP_TOKEN`, never the token.

`--preview` lists each file and key-store write and changes nothing. A
refused token or registration changes nothing. A saved token stays unless
you answer yes to replacing it. The governance switch is per Mezmo
environment and shared with Claude Code and Codex, so setup turns it
off only when you name the environment:
`./mezmo-governance setup droid --mcp-url <url> --governance off`
turns it off there, for every agent.

For a Mezmo environment other than production, such as a dev setup,
add `--mcp-url <url>`. Setup saves that URL in `~/.mezmo/config.json`,
and the hook and the Ledger follow it, also when Droid
starts with no shell variables. A `MEZMO_MCP_URL` set where it starts
takes over.
The URL is saved for this agent alone: setting up another agent for
another environment leaves it as it is.
A later `setup droid` with no `--mcp-url`, such as `--ledger off`,
keeps the environment saved for it; production only when none is.

Setup then prints the line that sets `MEZMO_MCP_TOKEN` from the key store,
for your shell startup file. Add it, then quit Droid and start it again: it
reads the variable only at start. Do not type the token on a command line
or into a config file.
For another environment the variable is named for its MCP host and a
hash of it, such as `MEZMO_MCP_TOKEN_MCP_DEV_EXAMPLE_TEST_8B3F9527`, so
agents set up for two environments never send one environment's token
to the other. Setup prints the name to use.

Only an agent's own setup makes it follow the saved settings and the
Ledger: setting up another agent leaves it as it was, with no Ledger
and governance from the variables.

After setup the hook reads the saved token, so the variables below are
not needed. With `MEZMO_GOVERNANCE_URL` or `MEZMO_GOVERNANCE_TOKEN` set,
the hook uses those instead, as before. With the Ledger on, the hook
records each tool call as application `mezmo-droid-plugin`, with
every tool call's full arguments, not only Bash and MCP, and output
only for the tools `keep_output_for` lists (the Mezmo MCP by default).
Setup turns the Ledger on unless it is saved off; `./mezmo-governance
setup droid --ledger off` keeps it off, for every agent. A Ledger failure never blocks
a tool call. Mezmo's audit service refuses that name until LOG-25879
ships, so until then no event is kept.

## Install

`./mezmo-governance install droid` from the repository root does this for you,
and `uninstall` undoes it. The steps below are the manual way. Run them from
the repository root.

1. Copy the hook:

```bash
mkdir -p ~/.factory/hooks
cp droid/mezmo_governance_hook.py ~/.factory/hooks/
```

2. Merge [hooks.example.json](hooks.example.json) into `~/.factory/hooks.json`.
   That file holds the events at its top level, with no `hooks` key. The
   example path starts at `$HOME`, so it works from any directory. To keep the
   script elsewhere, set `MEZMO_GOVERNANCE_HOOK` to its absolute path.
   `FACTORY_HOME_OVERRIDE` moves `~/.factory` to `$FACTORY_HOME_OVERRIDE/.factory`.

   Droid lays `hooks.json` over the `hooks` key of `settings.json`, one event
   at a time (0.244.0; its docs say `settings.json` hooks count only while
   `hooks.json` is absent). It reads the older `~/.factory/hooks/hooks.json`
   only while `hooks.json` is absent. Move hooks from either into `hooks.json`
   first, or they stop running. `install` refuses, and changes nothing, until
   you do.

3. Export the URL and the service account token. The token is a standard
   Mezmo service key, not a key of the agent; see
   [Connect to Mezmo](../README.md#connect-to-mezmo):

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
# Read the token from your key store: never type it on a command line.
export MEZMO_GOVERNANCE_TOKEN="$(security find-generic-password -s mezmo-governance -w)"
```

Save the token in the macOS Keychain once with `security add-generic-password
-s mezmo-governance -a mezmo -w`, which asks for it without showing it. On
Linux use `secret-tool store` and `secret-tool lookup`, or your password
manager's command line.

4. Start Droid and run `/hooks`. Check that the **Effective** tab lists both
   Mezmo hooks.

Droid inherits the environment of the shell that launches it.

To gate only some tools, set `matcher`: an exact name such as `Execute`, or a
case-sensitive regex such as `mcp__.*`. An empty, omitted or `*` matcher
matches every tool.

### As a Droid plugin

This repository is a Droid marketplace: `.factory-plugin/marketplace.json`
lists the plugin in this folder. Droid reads that file before
`.claude-plugin/marketplace.json`, so it installs this hook, not the Claude
Code plugin.

```bash
droid plugin marketplace add mezmo/agent-plugins
droid plugin marketplace list
droid plugin install mezmo-governance@agent-plugins --scope user
```

Droid names the marketplace after its source repository, `agent-plugins`;
`droid plugin marketplace list` shows it. The plugin's [hooks/hooks.json](hooks/hooks.json) is the
example with `${DROID_PLUGIN_ROOT}` for the script path. Use the plugin or the
file install, not both: both run the hook twice. `doctor` and `smoke` check
only the file install. Run live on 2026-10-17 against the mock: `Execute`
was denied, with no marker file, and `Read` was approved.

Before this folder existed, the same commands offered the Claude Code plugin
`mezmo`. In Droid it sends the Claude Code origin, and Droid 0.244.0 drops its
`onFailure: block`, so a hook crash lets the tool run. If you installed it, run
`droid plugin uninstall mezmo@ai-governance-plugins --scope user` (the marketplace keeps the
repository's old name it was added under).

## Verify

From the repository root, with the two variables exported:

```bash
./mezmo-governance doctor droid
./mezmo-governance smoke droid
```

`doctor` checks the install, the settings and the key. `smoke` runs the
installed hook against its own mock: one shell call must be denied and one
read approved. Neither starts the agent.

To check that the agent calls the hook, run
`./mezmo-governance mock --deny Execute` in a second terminal. In the agent's
terminal, export the two lines it prints, start the agent, and ask it to run
`ls`. The
mock prints a `denied` line for `droid:Execute`. No line means the hook did not
run.

## Smoke test

Run these from the `droid/` folder. First check that the hook
denies when Mezmo cannot be reached. Nothing listens on port 9:

```bash
echo '{"hook_event_name":"PreToolUse","session_id":"smoke","tool_name":"Execute","tool_input":{"command":"echo hi"}}' \
  | MEZMO_GOVERNANCE_URL="http://127.0.0.1:9/governance/workflow/authorize" \
    MEZMO_GOVERNANCE_TOKEN="test" python3 mezmo_governance_hook.py
```

It exits 0 and prints a deny. The text after `unavailable:` varies by platform:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Mezmo Governance could not authorize this exact tool call, so Droid blocked it: Mezmo Governance is unavailable: <urlopen error [Errno 61] Connection refused>"}}
```

Then check your key with the variables from step 3 set. This asks Mezmo about
one `echo hi` call:

```bash
echo '{"hook_event_name":"PreToolUse","session_id":"smoke","tool_name":"Execute","tool_input":{"command":"echo hi"}}' \
  | python3 mezmo_governance_hook.py
```

No output means Mezmo allowed the call. A deny prints the shape above with your
policy's reason.

## Tool names in policy

Mezmo sees the Droid tool name with namespace `droid`. Names from the Droid
docs: `Execute` for shell commands, `Read`, `Edit`, `Create`, `ApplyPatch`,
`LS`, `Glob`, `Grep`, `Task`, `FetchUrl` and `WebSearch`. An MCP tool arrives
with its server as the namespace.

### Shell commands

A `droid:Execute` call goes to Mezmo as one item per part of its command, split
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

## What the hook sends

`tool_name` `mcp__kubernetes__pods_delete` becomes namespace `kubernetes` and
name `pods_delete`. Built-in tools use namespace `droid`. The hook denies a
call from an MCP server named `droid`: its tools would pass as built-ins.

Droid sends no tool call id, so `request_id` is
`droid:<session_id>:run-<uuid>#<digest>`, new for every run. A repeated
identical call opens a new decision instead of reusing an earlier one through
HTTP 409 ([identity](../docs/protocol.md#identity)). The post-tool record has
`decision_id` and `request_id` set to `null` for the same reason.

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
Droid treats exit 2 as a block.

## Troubleshooting

Run `./mezmo-governance doctor --probe droid` from the repository root.
[Troubleshooting](../README.md#troubleshooting) in the root README lists each
error and its fix. For Droid, check the **Effective** tab of `/hooks`, and that `hooksDisabled` is not set.

## Tests

```bash
python3 -m unittest test_hook.py -v
```

From the repo root: `make test-droid`.
