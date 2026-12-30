# OpenAI Agents SDK + Mezmo Governance

`MezmoGovernance` asks Mezmo before each function tool and MCP tool of an
OpenAI Agents SDK agent runs, through `Runner.run`, `Runner.run_sync` and
`Runner.run_streamed`. It is a tool input guardrail: the SDK runs it after the
model asks for a call and before the tool runs. When Mezmo denies the call,
the tool does not run, and the model gets
`Mezmo Governance denied this tool call: <reason>` in place of the tool
result. The run keeps going.

Tested against `openai-agents` 0.24.0: the tests run real `Runner` loops with
the SDK's `ScriptedModel`, and [examples/check.sh](../examples/) runs one with
`gpt-5-mini`.

## Install

Python 3.10+. Install the package into your project's environment:

```bash
pip install ./openai-agents        # from a checkout of this repository
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
export MEZMO_GOVERNANCE_TOKEN="<service account token>"
```

An admin can register the app's agent for a service account, with a policy, as
in [Register an agent](../README.md#register-an-agent), so the app does not
depend on any one person's account. For local development only, a personal
access token made for this app alone can register it instead, once, from the
repository root, with that token exported:

```bash
./mezmo-governance register openai-agents --name <app>
```

`<app>` is the app's name, and tells it from your other apps on this machine.
A personal access token stops working when its owner revokes it, and then the app's governed
tool calls are blocked.

To run the tests from this directory instead:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```python
from agents import Agent, RunConfig, Runner, function_tool
from mezmo_governance_openai_agents import MezmoGovernance


@function_tool
def delete_note(name: str) -> bool:
    """Delete a note by name."""
    ...


agent = Agent(name="notes", model="gpt-5-mini", tools=[delete_note])
MezmoGovernance().govern(agent)

result = Runner.run_sync(agent, "Delete the note todo", run_config=RunConfig(group_id="my-session"))
```

`MezmoGovernance()` reads `MEZMO_GOVERNANCE_URL` and
`MEZMO_GOVERNANCE_TOKEN` per call. Pass an endpoint and
`access_key=` to use those instead.
The URL must use `https://`; plain `http://` works only to a loopback
address such as `127.0.0.1`, for a local mock. A URL with a password is refused.

`govern(agent)` adds the guardrail, first in line, to:

- every `FunctionTool` on the agent, including agents wrapped with `as_tool`;
- every MCP server in `mcp_servers`, so each tool the server lists is gated;
- the same, in turn, for each handoff target and each agent behind `as_tool`.

To reach the agent behind `as_tool` or `handoff()`, it reads private SDK
fields. If they are missing, as in a newer SDK, `govern` raises
`GovernanceError` rather than leave that agent's tools ungated.

`pyproject.toml` allows `openai-agents>=0.24`, but only 0.24.0 is tested. Pin
it, `pip install openai-agents==0.24.0`, until a newer SDK is checked.

Call it once the agent's tools are final: a tool or server added later is not
gated. It adds its guardrail to a tool once, so a second `govern` call (or a
second `MezmoGovernance`) leaves the first in place.

To gate one tool by hand, add `MezmoGovernance().guardrail()` to its
`tool_input_guardrails`, or `guardrail(namespace="<server>")` to an MCP
server's.

## Settings

The variables in the [root README](../README.md#settings), except
`MEZMO_GOVERNANCE_AUDIT_LOG`: this package writes no audit file. The
guardrail waits for a decision inside the run for up to
`MEZMO_GOVERNANCE_TIMEOUT_SECONDS` (default and maximum 590).

## Verify it works

With the package installed and the two variables set, ask Mezmo about one
call. This prints the decision, or raises `GovernanceError` with the reason
there is none:

```bash
python -c 'import asyncio, uuid
from mezmo_governance_openai_agents import approval_payload, authorize
payload = approval_payload(session_id="verify", tool_call_id=str(uuid.uuid4()),
                           tool_name="read_note", arguments={"name": "todo"})
print(asyncio.run(authorize(payload)))'
```

To see a deny and an allow without Mezmo, run
`./mezmo-governance mock --deny 'delete_*'` from the repository root in a
second terminal, and export the two lines it prints. The command above then
prints:

```text
Decision(approved=True, reason=None)
```

With `tool_name="delete_note"` it prints:

```text
Decision(approved=False, reason='mock policy: openai_agents:delete_note is denied')
```

For a full smoke test with a real model, run
`examples/check.sh openai-agents` from the repository root with
`OPENAI_API_KEY` set. It starts the mock with `--deny 'delete_*'` and fails
unless `read_note` runs and `delete_note` does not, and neither runs when
Mezmo is unreachable.

## How it fails closed

The tool does not run, and the model gets
`Mezmo Governance could not authorize this tool call, so the OpenAI Agents SDK blocked it: <error>`,
when:

- the URL or key is missing, or a seconds setting is not a finite number above 0;
- Mezmo cannot be reached, returns an HTTP error, or a reply that is not JSON,
  not an object, or has no boolean `approved`;
- a decision is still pending at the deadline, or arrives after it;
- the tool arguments are not a JSON object;
- anything else in the guardrail raises.

If the guardrail crashes outside its own error handling, the SDK raises
`UserError` and stops the run; the tool still does not run.

## What is not gated

The SDK runs tool input guardrails only for function tools, so these kinds
are not gated:

| Tool kind | Where it runs | What `govern` does |
| --- | --- | --- |
| `WebSearchTool`, `FileSearchTool`, `CodeInterpreterTool`, `ImageGenerationTool`, `ToolSearchTool` | on OpenAI's servers; no call reaches your process before it runs | leaves them in place, not gated |
| `HostedMCPTool` | on OpenAI's servers, which call the remote MCP server's tools, side effects included | raises `GovernanceError`; connect the server through `Agent(mcp_servers=[...])`, which is gated |
| `ShellTool`, `LocalShellTool`, `ComputerTool`, `ApplyPatchTool`, `CustomTool` | on your machine, with no guardrail | raises `GovernanceError`, so the agent never runs them ungated |
| Any other kind, such as one a newer SDK adds | unknown | raises `GovernanceError`: `govern` passes only `FunctionTool`, the hosted kinds above and `ProgrammaticToolCallingTool` |

`ProgrammaticToolCallingTool` stays. Its hosted program calls your function
tools through the runner, and openai-agents 0.24.0 runs their input
guardrails as for a direct call: a test sends a program-owned call to a
denied tool and the tool does not run. Other hosted tools the program
calls are not gated, as above.

For the local kinds, the SDK's `needs_approval` and `on_approval` decide per
call; this package does not wire those to Mezmo.

A handoff itself (the `transfer_to_<agent>` call) is not sent to Mezmo; the
tools of the agent it hands to are. Realtime and voice agents are not tested.

## What it sends

`request_id` is `openai_agents:<session_id>:<call_id>#<digest>`, and `origin.kind` is
`openai_agents_guardrail`. `session_id` is `RunConfig.group_id`, else the
run's trace id, else one random id per `MezmoGovernance` instance (with
tracing off, every run through that instance shares it). The SDK refuses a
tool call without a call id before the guardrail runs; if one gets through,
it gets a random id, so it never reuses an earlier decision.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)).

The guardrail sees the call but none of the model's text, so it sends no
reason for the call on its own. `MezmoGovernance(intent_provider=...)` is
opt-in and off by default. It gets the `ToolInputGuardrailData` and returns a
string or `None`. Its value goes in `items[0].tool_call_intent`, cut at 2,048
characters, and Mezmo shows it to approvers as the call's reason. If it raises,
the call is blocked like any other failure before a decision
([optional item field](../docs/protocol.md#optional-item-field)).

```python
governance = MezmoGovernance(
    intent_provider=lambda data: my_reasons.get(data.context.tool_call_id),
)
```

### Tool names for policy

| Tool | `tool_namespace` | `tool_name` | Policy |
| --- | --- | --- | --- |
| `@function_tool`, `as_tool` | `openai_agents` | the tool name (for `@function_tool`, the function name) | `openai_agents:<tool>` |
| MCP server tool | the server's `name` | the MCP tool name | `<server>:<tool>` |
| tool in an SDK tool namespace | that namespace | the tool name | `<namespace>:<tool>` |

`arguments` is the JSON object the model sent for the call.

The guardrail blocks a call from an MCP server or SDK namespace named
`openai_agents`, in any case: its tools would pass as built-ins.

## MCP inventory

Give `MezmoGovernance` the name you registered the app with, and it sends Mezmo the app's MCP servers and the tools each
one lists, in the background: nothing waits for it, and a failure changes nothing.

```python
governance = MezmoGovernance(app_name="billing")
governance.govern(agent)  # starts the sync

outcome = await governance.sync_inventory(agent)  # or when you choose; outcome["result"]: "sent", "unchanged", ...
```

**Don't leave the name out.** Without `app_name` or `MEZMO_GOVERNANCE_APP_NAME`, the inventory isn't sent and nothing
says so: tool calls are still checked, but Mezmo shows the app with no MCP servers. The name must be the one you
registered. To see why nothing arrives, call `await governance.sync_inventory(agent)` yourself: its
outcome has the `reason`, or the HTTP `status` when Mezmo refused it (404: no agent is registered under that name).

The agent's connected MCP servers are asked over the connection they have, and other Streamable HTTP servers
directly. It never starts a server. An MCP call then tells Mezmo which of these servers it uses and the digest of its tool's definition.
`MEZMO_GOVERNANCE_APP_NAME` can give the name instead, and `MEZMO_INVENTORY_SYNC=off` stops the background sync. What is
sent, and what never is: [docs/protocol.md](../docs/protocol.md#mcp-inventory).

MCP tool names are sent in a [normalized form](../docs/protocol.md#mcp-tool-names): a rule that names a tool as an
earlier release sent it (`pods.list`) must be changed to the normalized name (`pods_list`), or it stops matching.

## Troubleshooting

`doctor` does not check this library: its setup lives in app code. The
[root table](../README.md#troubleshooting) lists each Mezmo error and its fix.
`MEZMO_GOVERNANCE_URL is required` or `must be a non-empty string` means the
process that runs the agent lacks the variables.

## Tests

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHONPATH=. .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

`tests/test_client.py` has no SDK dependency. It also checks that
`mezmo_governance_openai_agents/client.py` matches `langchain/`'s copy except
for the agent name, `origin.kind` and `origin.reason`: the copy keeps this
package installable without LangChain. The guardrail tests skip unless the SDK
is installed, so run them with the venv. From the repo root:
`make test-openai-agents`.
