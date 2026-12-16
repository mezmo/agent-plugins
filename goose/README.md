# Goose + Mezmo Governance

A Goose plugin with a command hook that asks Mezmo Governance before each tool
runs. If Mezmo denies the call, or the hook cannot get an answer, the hook
prints a block decision and Goose skips the tool. After a tool finishes, the
same script appends a local JSONL record.

Official docs: https://goose-docs.ai/docs/guides/context-engineering/hooks/

The script needs Python 3.9 or later and uses only the standard library.

Tested version: Goose CLI 1.54.0 (Homebrew formula `block-goose-cli`), run
live with `goose run` and OpenAI `gpt-5-mini` against
`tools/mock_governance.py`. Do not use `brew install goose`: that formula is a
different program, a database migration tool.

## Fail behavior

The `PreToolUse` action sets `"on_failure": "block"`. Goose then blocks the
tool call when the hook crashes, cannot start, times out, prints output Goose
cannot read, or does not receive its payload. Verified live in 1.54.0:

- a crash (exit 1) blocked the call: "Tool call blocked because policy hook
  `mezmo-governance` could not complete: the hook exited with status 1 and no
  usable decision";
- a hook that ran past a 3 second `timeout` blocked the call: "the hook
  command failed to run";
- the same crash without `on_failure` let `ls` run. That is Goose's default.

A Goose version without `on_failure` ignores the field, so a crash there lets
the tool run. Goose still runs the tool when:

- the plugin is turned off: listed in `disabledPlugins` in a Goose
  `settings.json`, or set to `enabled: false` under `plugins` in Goose's
  `config.yaml`;
- `hooks.json` does not parse or has an invalid field. Goose skips the whole
  file with a warning. `on_failure` does not cover load errors.

The hook denies every Code Mode (`execute_typescript`, `execute_bash`) and
`delegate` call without asking Mezmo: their inner tool calls fire no
`PreToolUse`. To use Goose with this hook, turn Code Mode off in
`goose configure`. See [Tool names in policy](#tool-names-in-policy).

The `timeout` is in seconds. The example sets `600`, so the script's own 590
second deadline ends first and returns a clear deny.

## Set up

`./mezmo-governance setup goose` from the repository root sets up Mezmo
for Goose in one run:

- It asks for your Mezmo personal access token at a hidden prompt, and
  checks it with the Mezmo Ledger.
- It asks whether to turn Mezmo Governance on (the default is no). On yes,
  it registers the agent with Mezmo and sends one test call.
- Only when every check passed does it write: the token in the macOS
  Keychain, the Linux keyring or a 0600 file, the Ledger switch in
  `~/.mezmo/config.json`, and the hook, as `install` does.
- Then it adds the Mezmo MCP server to `extensions` in ~/.config/goose/config.yaml
  (`$GOOSE_PATH_ROOT/config/config.yaml` with `GOOSE_PATH_ROOT` set). The entry names the
  variable `MEZMO_MCP_TOKEN`, never the token.

`--preview` lists each file and key-store write and changes nothing. A
refused token or registration changes nothing. A saved token stays unless
you answer yes to replacing it. The governance switch is per Mezmo
environment and shared with Claude Code and Codex, so setup turns it
off only when you name the environment:
`./mezmo-governance setup goose --mcp-url <url> --governance off`
turns it off there, for every agent.

For a Mezmo environment other than production, such as a dev setup,
add `--mcp-url <url>`. Setup saves that URL in `~/.mezmo/config.json`,
and the hook and the Ledger follow it, also when Goose
starts with no shell variables. A `MEZMO_MCP_URL` set where it starts
takes over.
The URL is saved for this agent alone: setting up another agent for
another environment leaves it as it is.
A later `setup goose` with no `--mcp-url`, such as `--ledger off`,
keeps the environment saved for it; production only when none is.

Setup then prints the line that sets `MEZMO_MCP_TOKEN` from the key store,
for your shell startup file. Add it, then quit Goose and start it again: it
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
records each tool call as application `mezmo-goose-plugin`, with
every tool call's full arguments, not only Bash and MCP, and output
only for the tools `keep_output_for` lists (the Mezmo MCP by default).
Setup turns the Ledger on unless it is saved off; `./mezmo-governance
setup goose --ledger off` keeps it off, for every agent. A Code Mode or `delegate` call
the hook denies itself is recorded as not run, with the reason. A Ledger
failure never blocks a tool call. Mezmo's audit service refuses that name
until LOG-25879 ships, so until then no event is kept.

## Install

`./mezmo-governance install goose` from the repository root does this for you, and `uninstall` undoes it. The steps below are the manual way.

Run them from the repository root.

1. Copy the plugin into Goose's user plugin folder:

```bash
mkdir -p ~/.agents/plugins/mezmo-governance/hooks
cp goose/plugin.json goose/mezmo_governance_hook.py ~/.agents/plugins/mezmo-governance/
cp goose/hooks/hooks.json ~/.agents/plugins/mezmo-governance/hooks/
```

   Goose also loads `<project>/.agents/plugins/<name>/` when it starts in that
   project. With `GOOSE_PATH_ROOT` set, the user folder is
   `$GOOSE_PATH_ROOT/.agents/plugins/`.

2. Export the settings in the shell that starts `goose`:

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
# Read the token from your key store: never type it on a command line.
export MEZMO_GOVERNANCE_TOKEN="$(security find-generic-password -s mezmo-governance -w)"
```

   Save the token in the macOS Keychain once with `security add-generic-password
   -s mezmo-governance -a mezmo -w`, which asks for it without showing it. On
   Linux use `secret-tool store` and `secret-tool lookup`, or your password
   manager's command line.

   Hook commands inherit Goose's environment. They run with `sh -c`, and
   Goose sets `PLUGIN_ROOT` to the plugin folder.

3. Run the checks in [Verify](#verify), then one tool call your policy denies.

The rules in `hooks.json` have no `matcher`, so they run for every tool. A
matcher is a regular expression: a bare `"*"` is invalid, and Goose skips that
rule without blocking anything.

## Verify

From the repository root, with the two variables exported:

```bash
./mezmo-governance doctor goose
./mezmo-governance smoke goose
```

`doctor` checks the install, the settings and the key. `smoke` runs the
installed hook against its own mock: one shell call must be denied and one
read approved. Neither starts the agent.

To check that the agent calls the hook, run
`./mezmo-governance mock --deny shell` in a second terminal. In the agent's
terminal, export the two lines it prints, start the agent, and ask it to run
`ls`. The
mock prints a `denied` line for `goose:shell`. No line means the hook did not
run.

## Smoke test

Run these from the `goose/` folder. First check that the hook denies when Mezmo
cannot be reached. Nothing listens on port 9:

```bash
echo '{"event":"PreToolUse","session_id":"smoke","tool_call_id":"call_smoke","tool_name":"shell","tool_input":{"command":"echo hi"}}' \
  | MEZMO_GOVERNANCE_URL="http://127.0.0.1:9/governance/workflow/authorize" \
    MEZMO_GOVERNANCE_TOKEN="test" python3 mezmo_governance_hook.py
```

It exits 0 and prints a block. The text after `unavailable:` varies by
platform:

```json
{"decision":"block","reason":"Mezmo Governance could not authorize this exact tool call, so Goose blocked it: Mezmo Governance is unavailable: <urlopen error [Errno 61] Connection refused>"}
```

Then run the same line without the two inline variables, with your settings
exported. No output means Mezmo allowed the call.

To watch Goose itself, start `python3 tools/mock_governance.py --deny shell`
from the repository root, point `MEZMO_GOVERNANCE_URL` at it, and ask Goose to
run `ls`. The mock prints `denied goose:shell`, and Goose reports "Tool call
denied by policy hook `mezmo-governance`: Mezmo Governance denied this exact
tool call: mock policy: goose:shell is denied".

## Tool names in policy

Mezmo sees built-in tools with namespace `goose`. The `developer`, `analyze`,
`summon` and `code_execution` extensions expose bare names. Names seen live in
1.54.0: `shell`, `tree`, `analyze`, `write`, `read_image`, `load`,
`load_skill` and `delegate`. Goose has no file read tool: the model reads files
with `shell` or `analyze`.

Other extensions name tools `<extension>__<tool>`. The hook splits at the first
`__`, so `apps__delete_app` reaches Mezmo as namespace `apps`, tool
`delete_app` (seen live). An extension key that itself contains `__` splits in
the wrong place. The hook denies a call from an extension named `goose`: its
tools would pass as built-ins.

The hook denies Code Mode (the `code_execution` extension) scripts itself,
without asking Mezmo. The tool calls a script makes go to the extensions
directly, without a `PreToolUse` event. Verified live before this rule: with
`tree` denied, a script that called `Developer.tree` ran, and Mezmo saw only
`execute_typescript` and `list_functions`. So the hook blocks every
`execute_typescript` and `execute_bash` call, and Mezmo still decides
`list_functions` and `get_function_details`. To use Goose with this hook, turn
Code Mode off: run `goose configure`, choose Toggle Extensions, and disable
Code Mode.

The hook also denies `delegate` without asking Mezmo. A subagent that
`delegate` starts runs its tools without a `PreToolUse` event. Verified live
in 1.54.0 before this rule: with `shell` and `write` denied, a delegated
`shell` call wrote a file, and Mezmo saw only `delegate`.

### Shell commands

A `goose:shell` call goes to Mezmo as one item per part of its command, split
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

Code Mode's `execute_bash` is still denied outright.

## What the hook sends

Allow prints nothing. Deny:

```json
{ "decision": "block", "reason": "Mezmo Governance denied this exact tool call: …" }
```

`request_id` is `goose:<session_id>:<tool_call_id>#<digest>`.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)). Goose takes the call id
from the model provider, or makes a UUID when the provider sends none. A call
with an empty id is denied.

`PostToolUse` and `PostToolUseFailure` events only append the local JSONL
audit log, joined to the decision by `decision_id`. Goose 1.54.0 sends no tool
result, so `result_preview` is `null`, and a `PostToolUseFailure` is recorded
as `failed`. The audit log keeps up to 2000 characters of each tool result, which can hold
secrets; the hook creates it readable by you alone (file 0600, folder 0700).

## Troubleshooting

Run `./mezmo-governance doctor --probe goose` from the repository root.
[Troubleshooting](../README.md#troubleshooting) in the root README lists each
error and its fix. For Goose, put the plugin in `~/.agents/plugins/` and use no `"*"` matcher.

## Tests

```bash
python3 -m unittest test_hook.py -v
```

From the repo root: `make test-goose`.
