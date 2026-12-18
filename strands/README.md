# Mezmo for Python Strands

Keep the model, tools, and deployment you already have. This package adds a native Strands `Plugin` that can send tool decisions to Mezmo Governance and record tool outcomes in Mezmo Ledger. The two capabilities can be enabled independently. It does not install or configure an MCP client.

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

Add the plugin last in your existing `Agent(plugins=...)` list. Start with Ledger only if you are not ready to enforce policy:

```python
from mezmo_strands import MezmoStrands

mezmo = MezmoStrands.from_env(ledger=True)
# Keep your current model and tools.
agent = Agent(model=model, tools=tools, plugins=[*existing_plugins, mezmo])
```

With a sandbox policy assigned, use `MezmoStrands.from_env(ledger=True, governance=True)`. Use `governance=True` alone for policy checks without Ledger. Missing credentials for an enabled feature stop setup. Governance is opt-in and blocks dispatch on denial, malformed decisions, timeout, or loss of the policy service. An approval that is still pending never counts as allowed. Policies use the `strands` tool namespace by default; if a registered name belongs to another namespace, set it explicitly (for example, `tool_namespaces={"list_pipelines": "mezmo"}`). This mapping is application configuration, not model-controlled routing.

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
2. For a shared investigation, pass an existing `investigation_id` (24 lowercase hexadecimal characters). This is trusted setup input and applies to all calls made by that plugin instance, in both the Ledger events and the Governance requests; use an incident-specific agent when setting it. The plugin does not open investigations. Check that the call is linked to the expected record before claiming the handoff works.
3. If enabling Governance, add a sandbox policy that denies one harmless call and allows another. Verify the denied handler is never entered and Ledger records `not_run` rather than `ran`. Do not switch a live policy or disable existing controls to run the check.

To connect Insights or Memory, use a separate [Strands MCP client](https://strandsagents.com/docs/api/python/strands.tools.mcp.mcp_client/index) for the [Mezmo MCP server](https://docs.mezmo.com/docs/mezmo-mcp). The plugin applies to tool executions routed through the agent's Strands middleware, including tools supplied by that MCP client.

## What the plugin covers

- It wraps Strands' `ExecuteToolStage` after input transforms. Register it as the **last execution wrapper** so downstream middleware cannot replace the authorized tool or change its inputs. Each retry that enters this stage gets a new decision. Calls outside Strands, tools blocked by an earlier Strands hook, and side effects an allowed tool performs internally are not plugin enforcement or audit boundaries. Keep runtime permissions scoped independently.
- Governed inputs must be JSON objects. The exact input goes to the configured Governance endpoint. Ledger events carry the application name `mezmo-strands-plugin` and send tool identity, timestamps, linked policy decision where present, and outcomes, not raw inputs, output, or policy response bodies.
- Ledger logs delivery warnings without changing the agent's result. It does not buffer or retry rejected writes. An interrupted call can have a start with no confirmed result. Treat missing records as unverified rather than as successful execution.

The tests run a real Strands agent and a local Mezmo protocol fixture without AWS or Mezmo credentials. A live Mezmo tenant has not been verified by these tests. Run `make test-strands` with the package installed, or run `python -m unittest discover -s strands/tests -v` in that environment.
