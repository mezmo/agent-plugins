# Cursor + Mezmo Governance

A Cursor agent hook that asks Mezmo Governance before a tool runs. The example
config uses `preToolUse` so every tool type is gated once (`Shell`, `Read`,
`Write`, MCP, Task). Do not also register `beforeShellExecution` /
`beforeMCPExecution` on the same script unless you want a second authorize call
for those tools.

Official docs: https://cursor.com/docs/hooks

The script needs Python 3.9 or later and uses only the standard library.

Tested version: Cursor CLI (`cursor-agent`) 2026.10.14, run live against
`tools/mock_governance.py`: a shell call was denied, a read was approved, and
a hook crash blocked the call. The Cursor editor was not run.

## Fail behavior

Keep `failClosed: true` on the gating hook. Without it, Cursor lets the action
through when the hook crashes, times out, exits with a code other than 0 or 2,
or prints nothing.

Cursor still runs tools ungoverned when:

- `failClosed` is missing from the `preToolUse` entry;
- a cloud agent runs in a project without the hook in `.cursor/hooks.json`:
  cloud agents do not load `~/.cursor/hooks.json`.

## Install

`./mezmo-governance install cursor` from the repository root does this for you, and `uninstall` undoes it. The steps below are the manual way.
Run them from the repository root. Cursor has no override for the
`~/.cursor` folder.

1. Copy the hook:

```bash
mkdir -p ~/.cursor/hooks
cp cursor/mezmo_governance_hook.py cursor/mezmo_inventory.py ~/.cursor/hooks/
```

2. Merge [hooks.example.json](hooks.example.json) into `~/.cursor/hooks.json`
   or `.cursor/hooks.json`. The example path starts at `$HOME`, so it works
   from any directory. Cursor runs user hooks from `~/.cursor/` and project
   hooks from the project root, so a relative path points at different files.
   To keep the script elsewhere, set `MEZMO_GOVERNANCE_HOOK` to its absolute
   path. To run the script without `python3` in front, run `chmod +x` on it
   first.

3. Export the settings in the shell that starts Cursor:

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
export MEZMO_GOVERNANCE_TOKEN="<personal access token>"
```

   Then register the agent once, from the repository root, in the same shell:

```bash
./mezmo-governance register cursor
```

   It ends by sending Mezmo the agent's MCP servers and tools, and starts each
   `stdio` server once to read them: see [MCP inventory](#mcp-inventory).
   Use a personal access token made for Cursor alone. With a service
   account token, an admin registers the agent instead. See
   [Register an agent](../README.md#register-an-agent).

   Start Cursor from that shell (`cursor-agent`, or `cursor .` for the
   editor). Started from the Dock, the Cursor editor 3.25.9 read the variables
   from the login shell (verified live), so exporting them in your shell
   profile is enough.

4. Run the checks in [Verify](#verify), then one tool call your policy denies.

Optional matchers: `Shell`, `Read`, `Write`, `MCP:<tool_name>`. MCP lifecycle
hooks are deferred in cloud agents; `preToolUse` is the safer gate.

If you prefer the MCP-specific events, the script also handles
`beforeMCPExecution` / `afterMCPExecution` (`tool_input` may be a JSON string,
`mcp_server_name` becomes `tool_namespace`) and `beforeShellExecution` /
`afterShellExecution` (tool name `Shell`, arguments `{ "command": "..." }`).

## Verify

From the repository root, with the two variables exported:

```bash
./mezmo-governance doctor cursor
./mezmo-governance smoke cursor
```

`doctor` checks the install, the settings and the key. `smoke` runs the
installed hook against its own mock: one shell call must be denied and one
read approved. Neither starts the agent.

To check that the agent calls the hook, run
`./mezmo-governance mock --deny Shell` in a second terminal. In the agent's
terminal, export the two lines it prints, start the agent, and ask it to run
`ls`. The
mock prints a `denied` line for `cursor:Shell`. No line means the hook did not
run.

## Smoke test

Run these from the `cursor/` folder. First check that the hook
denies when Mezmo cannot be reached. Nothing listens on port 9:

```bash
echo '{"hook_event_name":"preToolUse","conversation_id":"smoke","tool_use_id":"smoke-1","tool_name":"Shell","tool_input":{"command":"echo hi"}}' \
  | MEZMO_GOVERNANCE_URL="http://127.0.0.1:9/governance/workflow/authorize" \
    MEZMO_GOVERNANCE_TOKEN="test" python3 mezmo_governance_hook.py
```

It exits 0 and prints a deny. The text after `unavailable:` varies by platform:

```json
{"permission":"deny","user_message":"Mezmo Governance could not authorize this exact tool call, so Cursor blocked it: Mezmo Governance is unavailable: <urlopen error [Errno 61] Connection refused>","agent_message":"Mezmo Governance could not authorize this exact tool call, so Cursor blocked it: Mezmo Governance is unavailable: <urlopen error [Errno 61] Connection refused>"}
```

Then check your key with the variables above set. This asks Mezmo about one
`echo hi` call:

```bash
echo '{"hook_event_name":"preToolUse","conversation_id":"smoke","tool_use_id":"smoke-2","tool_name":"Shell","tool_input":{"command":"echo hi"}}' \
  | python3 mezmo_governance_hook.py
```

`{"permission":"allow"}` means Mezmo allowed the call. A deny prints the shape
above with your policy's reason. Use a new `tool_use_id` for each run: Mezmo
returns the earlier decision for an id it has seen.

## MCP tools under preToolUse

Cursor's docs give the `MCP:<tool_name>` matcher for `preToolUse`, but not the
input fields for an MCP call. This is not verified. The hook reads
`MCP:<tool>` or `mcp__<server>__<tool>` as the tool name, and
`mcp_server_name` as the namespace when present. Without a server name, an MCP
call goes to Mezmo with namespace `mcp`, so a policy keyed on the server
name does not match it. To gate MCP tools by server, use `beforeMCPExecution`,
which always sends `mcp_server_name`. The hook denies a call from an MCP server
named `cursor`: its tools would pass as built-ins.

## Windows

Cursor's docs do not say which shell runs a hook command on Windows. The
example uses POSIX shell syntax (`${VAR:-default}`, `$HOME`) and `python3`. On
Windows, use an absolute path:

```json
"command": "py -3 C:/Users/<you>/.cursor/hooks/mezmo_governance_hook.py"
```

In PowerShell, set the variables with `$env:MEZMO_GOVERNANCE_URL = "..."` and
`$env:MEZMO_GOVERNANCE_TOKEN = "..."` before you start Cursor.

## What the hook sends

Allow:

```json
{ "permission": "allow" }
```

Deny:

```json
{
  "permission": "deny",
  "user_message": "Mezmo Governance denied this exact tool call: …",
  "agent_message": "Mezmo Governance denied this exact tool call: …"
}
```

`request_id` is `cursor:<conversation_id>:<tool_use_id>#<digest>`.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)). The shell and MCP
events carry no `tool_use_id`, so the hook uses a fresh `run-<uuid>` for each
run. A repeated identical command then gets its own decision instead of
reusing an earlier one. Their post-tool records have `decision_id: null`.

Post-tool events only append the local JSONL audit log. Cursor sends
`tool_output` and `result_json` as JSON text; the hook parses it to spot a
failed call. The audit log keeps up to 2000 characters of each tool result, which can hold
secrets; the hook creates it readable by you alone (file 0600, folder 0700).

### Shell commands

A `cursor:Shell` call, from either the `preToolUse` or the
`beforeShellExecution` event, goes to Mezmo as one item per part of its
command, split where Claude Code splits Bash commands (`&&`, `||`, `;`, `|`,
`|&`, `&` and new lines). Each part carries `command` and, when the plugin can
read it, `program`, `arg_1` to `arg_10` and a `flag_<name>` field per flag. The
first part also carries `full_command` and the call's other input. Mezmo
decides every part and goes with the strictest answer. The field and flag
tables, and what these fields can't stop, are in the Claude Code README's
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

## MCP inventory

When a session starts, `mezmo_inventory.py` sends Mezmo the MCP servers in `~/.cursor/mcp.json` and the project's `.cursor/mcp.json`
and the tools each one lists. It works in a process of its own, so Cursor never waits for it, and a failure
changes nothing. It asks Streamable HTTP servers for their tools, and a minute later starts each `stdio` server whose tools it
doesn't have yet, or whose command changed, reads its tools and stops it. An MCP call then tells Mezmo which of these servers it uses and the digest of its tool's definition. The project's servers are reported from the file and not contacted: Cursor doesn't record which projects you trust
where a hook can read it. To run it now and see the result, from the repository root, with
`MEZMO_GOVERNANCE_URL` and `MEZMO_GOVERNANCE_TOKEN` exported:

```bash
./mezmo-governance sync cursor
```

That one starts every `stdio` server at once, as configured, with your permissions, reads its tools and
stops it.

Without this repository, `python3 ~/.cursor/hooks/mezmo_inventory.py cursor --now` does the same.

`MEZMO_INVENTORY_SYNC=off` turns it off. What is sent, and what never is:
[docs/protocol.md](../docs/protocol.md#mcp-inventory).

MCP tool names are sent in a [normalized form](../docs/protocol.md#mcp-tool-names): a rule that names a tool as an
earlier release sent it (`pods.list`) must be changed to the normalized name (`pods_list`), or it stops matching.

## Troubleshooting

Run `./mezmo-governance doctor --probe cursor` from the repository root.
[Troubleshooting](../README.md#troubleshooting) in the root README lists each
error and its fix. For Cursor, check `failClosed: true` on the `preToolUse` entry. A cloud agent loads only the project `.cursor/hooks.json`.

## Tests

```bash
python3 -m unittest test_hook.py -v
```

From the repo root: `make test-cursor`.
