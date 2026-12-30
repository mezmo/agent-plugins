# Mezmo for Python Strands

Keep the model, tools, and deployment you already have. This package adds a native Strands `Plugin` that can send tool decisions to Mezmo Governance and record tool outcomes in Mezmo Ledger. The two capabilities can be enabled independently. It does not install or configure an MCP client; give it the one your agent uses for Mezmo and it follows the [investigation](#investigate-an-incident) the agent opens.

## Install on an existing agent

Requires Python 3.10+ and Strands Agents 1.69.x. From this repository:

```sh
python -m pip install ./strands
```

Configure the enabled credentials in the agent process's secret store or environment:

| Variable | Purpose |
| --- | --- |
| `MEZMO_MCP_URL` | Optional deployment selector. Defaults to `https://mcp.mezmo.com/mcp`. For a dedicated or dev deployment, set its exact MCP URL: any `https://mcp.<domain>` host is accepted. The plugin sends your tokens to the matching `https://api.<domain>`, so set only a host you trust. |
| `MEZMO_PERSONAL_ACCESS_TOKEN` | Required for Ledger; only send this credential to your chosen Mezmo deployment. |
| `MEZMO_GOVERNANCE_TOKEN` | Required for Governance. Register a `strands` agent, assign a policy, and use its dedicated authorize-only service key rather than a policy administrator key. |

An admin can register the agent for a service account, with a policy, as in [Register an agent](../README.md#register-an-agent), so the app does not depend on any one person's account. For local development, a personal access token made for this app alone can register the agent instead. Run this once from the repository root, with `MEZMO_GOVERNANCE_TOKEN` exported as that token and the API host of your deployment in the URL. `<app>` is the app's name, and tells it from your other apps on this machine. A personal access token stops working when its owner revokes it, and then governed tool calls are blocked:

```bash
MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize" \
  ./mezmo-governance register strands --name <app>
```

Add the plugin last in your existing `Agent(plugins=...)` list. Start with Ledger only if you are not ready to enforce policy:

```python
from mezmo_strands import MezmoStrands

mezmo = MezmoStrands.from_env(ledger=True)
# Keep your current model and tools.
agent = Agent(model=model, tools=tools, plugins=[*existing_plugins, mezmo])
```

With a sandbox policy assigned, use `MezmoStrands.from_env(ledger=True, governance=True)`. Use `governance=True` alone for policy checks without Ledger. Missing credentials for an enabled feature stop setup. Governance is opt-in and blocks dispatch on denial, malformed decisions, timeout, or loss of the policy service. An approval that is still pending never counts as allowed. Policies use the `strands` tool namespace by default; if a registered name belongs to another namespace, set it explicitly (for example, `tool_namespaces={"list_pipelines": "mezmo"}`). This mapping is application configuration, not model-controlled routing.

## Investigate an incident

A Mezmo investigation is the shared record of an incident: its findings, the tool calls that show them, and how it ended. Connect the agent to the Mezmo MCP server, and pass the same client to the plugin:

```python
import os

from strands import Agent
from strands.tools.mcp import MCPClient

from mezmo_strands import INVESTIGATION_PROMPT, MezmoStrands

mezmo_mcp = MCPClient(
    url=os.environ.get("MEZMO_MCP_URL", "https://mcp.mezmo.com/mcp"),
    headers={"Authorization": f"Token {os.environ['MEZMO_PERSONAL_ACCESS_TOKEN']}"},
)
mezmo = MezmoStrands.from_env(
    ledger=True,
    mezmo_mcp=mezmo_mcp,
    record_arguments=True,
    keep_output_for=["kubectl_get_*", "query_metrics"],
    record_steps=True,
)
agent = Agent(
    model=model,
    tools=[*tools, mezmo_mcp],
    plugins=[*existing_plugins, mezmo],
    system_prompt=f"{your_prompt}\n\n{INVESTIGATION_PROMPT}",
)
```

- **Linking.** Once the agent opens, joins or reopens an investigation, each later call is filed under it in Ledger, and Governance requests name it, until it is closed. Each agent holds its own. Only replies from `mezmo_mcp` count, so another server's tool of the same name changes nothing.
- **Citations.** While the agent is in an investigation, each tool result it reads ends with a number, such as `Ledger call 14.` When it cites numbers in `add_investigation_finding`, the plugin sends copies of those calls in their place: what Ledger was sent for them, so a call's arguments and result are there only if they were recorded. A number it was never given refuses the finding. Citations need `ledger=True`.
- **Prompt.** `INVESTIGATION_PROMPT` tells the agent when to open, read, record and close. It lets the agent create an investigation when none is open, without asking a person. Write your own if that does not fit.
- **Restarts.** The plugin keeps the investigation, the numbers and the latest calls in the agent's state, under `mezmo_strands`. With a Strands session manager, a restarted agent goes on in the same investigation and can still cite those calls. The saved calls include the arguments and results you record, up to about 100,000 characters in all. Loading a snapshot into an agent, even one already in use, takes it back to what it held when the snapshot was taken. If your app reloads only the messages, the agent has to join the investigation again and cannot cite its earlier calls; their numbers are never given to other calls.

To choose the investigation yourself, pass `investigation_id` (24 lowercase hexadecimal characters). It then applies to every call made through that plugin instance, and nothing the agent opens or closes changes it. Use an incident-specific plugin instance when setting it.

### What Ledger records

| Call | Always | Arguments | Result |
| --- | --- | --- | --- |
| Your tools | Tool name, outcome, exit status, times, linked decision | With `record_arguments=True` | For tools named in `keep_output_for` (names or patterns, as the agent sees them) |
| `mezmo_mcp`'s tools | The same | Yes | Yes |

Arguments and results are cut at 4,096 characters and are not scanned for secrets. They can hold credentials or customer data, so name only tools whose output you are content to store in Mezmo. With arguments recorded, a call's `service` and `env` (or `environment`, or `namespace`) also say which service it touched. Reads of the record itself (`get_investigation`, `list_investigations`, `list_ledger_entries`) are governed but not recorded.

With `record_steps=True`, Ledger also gets what the agent writes while it is in an investigation, up to 2,000 characters a message, so the record can say why it made a call. The model's reasoning and your users' messages are not sent.

After the agent reads Mezmo Insights or a Memory brief, on any MCP server, its later calls carry references to the last 20 things it read: ids, versions and times, never what they said.

Tools from `mezmo_mcp` use the `mezmo` namespace in Governance and Ledger, unless `tool_namespaces` maps them to another.

## Publish the Governance catalog

Once the MCP tools are discovered and attached to the agent, explicitly publish a snapshot. For example, if the agent already exposes the MCP tool `list_pipelines`, set its Governance namespace to the server name and call:

```python
mezmo = MezmoStrands.from_env(
    governance=True, tool_namespaces={"list_pipelines": "mezmo"}
)
agent = Agent(model=model, tools=tools, plugins=[*existing_plugins, mezmo])
receipt = await mezmo.sync_catalog(agent)
```

The sync uses the same registered agent service key as tool authorization and sends to `/v3/governance/catalog` on the configured Mezmo API host. The service identifies the agent from the key. Configure distinct namespaces for different MCP servers; a single unmapped server uses the same `strands` default as authorization. The snapshot includes names, descriptions, and declared input schemas, not call arguments, results, or MCP connection credentials. Review tool definitions for sensitive content before publishing.

Sync is opt-in: it doesn't run on startup or in the tool execution path. It inventories already registered MCP tools without reconnecting or invoking them; it is not a server health check. Native Python tools are not included. Resync after a tool or schema change. An empty local inventory is refused, and omitting a server does not delete its prior entries.

A receipt contains the event ID and submitted counts. HTTP 202 means accepted for processing, not that all rows are visible. Check the catalog as an authorized operator before relying on it. In dev, use a never-run harmless tool, wait until its schema appears, create a deny rule for its catalog namespace/name, and then verify its first attempted call never reaches the handler.

## Verify in a sandbox

1. Enable Ledger, then run one uniquely named, harmless tool call through the existing agent. Find the Strands call in Ledger from a separate authorized client and confirm the actor, timestamp, and outcome. An HTTP success, successful tool discovery, or a tool result alone is not readback.
2. For a shared investigation, have the agent open one, make a harmless call, and record a finding that cites it ([Investigate an incident](#investigate-an-incident)). Open the investigation's page and check that the call and the finding are on it before claiming the handoff works.
3. If enabling Governance, add a sandbox policy that denies one harmless call and allows another. Verify the denied handler is never entered and Ledger records `not_run` rather than `ran`. Do not switch a live policy or disable existing controls to run the check.

To connect Insights or Memory, use a separate [Strands MCP client](https://strandsagents.com/docs/api/python/strands.tools.mcp.mcp_client/index) for the [Mezmo MCP server](https://docs.mezmo.com/docs/mezmo-mcp). The plugin applies to tool executions routed through the agent's Strands middleware, including tools supplied by that MCP client.

## MCP inventory

With `governance=True` and the name you registered the app with, the plugin sends Mezmo the agent's MCP servers and the
tools each one lists when Strands starts the agent, in the background: nothing waits for it, and a failure changes
nothing.

```python
mezmo = MezmoStrands.from_env(governance=True, app_name="billing")
agent = Agent(model=model, tools=tools, plugins=[*existing_plugins, mezmo])

outcome = await mezmo.sync_inventory(agent)  # or when you choose; outcome["result"]: "sent", "unchanged", ...
```

**Don't leave the name out.** Without `app_name` or `MEZMO_GOVERNANCE_APP_NAME`, the inventory isn't sent and nothing
says so: tool calls are still checked, but Mezmo shows the app with no MCP servers. The name must be the one you
registered. To see why nothing arrives, call `await mezmo.sync_inventory(agent)` yourself: its
outcome has the `reason`, or the HTTP `status` when Mezmo refused it (404: no agent is registered under that name).

It asks the MCP clients the agent already has and starts none. An MCP call then tells Mezmo which of these servers it uses and the digest of its tool's definition. `MEZMO_GOVERNANCE_APP_NAME` can give the name instead,
and `MEZMO_INVENTORY_SYNC=off` stops the background sync. What is sent, and what never is:
[docs/protocol.md](../docs/protocol.md#mcp-inventory). It is separate from `sync_catalog` above, which publishes the
names Strands uses, not the normalized ones.

MCP tool names are sent in a [normalized form](../docs/protocol.md#mcp-tool-names): a rule that names a tool as an
earlier release sent it (`pods.list`) must be changed to the normalized name (`pods_list`), or it stops matching.

## What the plugin covers

- It wraps Strands' `ExecuteToolStage` after input transforms. Register it as the **last execution wrapper** so downstream middleware cannot replace the authorized tool or change its inputs. Each retry that enters this stage gets a new decision. Calls outside Strands, tools blocked by an earlier Strands hook, and side effects an allowed tool performs internally are not plugin enforcement or audit boundaries. Keep runtime permissions scoped independently.
- Governed inputs must be JSON objects. The exact input goes to the configured Governance endpoint. After approval the plugin changes only Mezmo's own investigation writes: it adds the agent session to them, and to a finding the copies of the calls it cites. Ledger events carry the application name `mezmo-strands-plugin` and send tool identity, timestamps, linked policy decision where present, and outcomes, and never policy response bodies. Arguments and results are sent only as [What Ledger records](#what-ledger-records) says.
- A Ledger event that does not get through never changes the agent's result. The agent waits up to 3 seconds for the answer to each event, and never for a resend. If Ledger is busy, down or does not answer, the plugin logs a warning, keeps the event in memory and sends it again in the background. It keeps the latest 200 events, and gives them up to 3 seconds more when the process ends. Events are lost if the process is killed or Ledger stays down past that, or if Ledger refuses them for good, such as for a wrong token; the log says so, except after a kill. Where the process is frozen between requests, as in AWS Lambda, call `mezmo.flush()` before you return (`await asyncio.to_thread(mezmo.flush)` in async code).
- An interrupted call can have a start with no confirmed result. Treat missing records as unverified rather than as successful execution.

The tests run a real Strands agent and a local Mezmo protocol fixture without AWS or Mezmo credentials. A live Mezmo tenant has not been verified by these tests. Run `make test-strands` with the package installed, or run `python -m unittest discover -s strands/tests -v` in that environment.
