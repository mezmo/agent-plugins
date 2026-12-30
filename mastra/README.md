# Mastra + Mezmo Governance

Mastra agent hooks that ask Mezmo Governance before each tool runs. Denied or
failed checks skip the tool (`proceed: false`). After an approved tool finishes,
`afterToolCall` appends a local JSONL record.

Requires `@mastra/core` 1.49.0 or later (agent `hooks`). Tested against
`@mastra/core` 1.77.0: a type check against its `ToolHooks` and
`Agent.generate` options, plus tests that call the hooks directly. A live run
with `gpt-5-mini` through `generate` and `stream` passed: see
[examples/check.sh](../examples/) `mastra`. Official docs:
https://mastra.ai/docs/agents/using-tools

## Install

Node 22.18+. Copy `mezmo-governance.ts` and `client.ts` into one folder of
your Mastra project, for example
`cp mastra/mezmo-governance.ts mastra/client.ts src/mastra/governance/`. Keep
both files together: `mezmo-governance.ts` imports `./client.ts`. Set the
variables, then pass the hooks to the agent:

```bash
export MEZMO_GOVERNANCE_URL="https://api.mezmo.com/governance/workflow/authorize"
export MEZMO_GOVERNANCE_TOKEN="<service account token>"
```

An admin can register the app's agent for a service account, with a policy, as
in [Register an agent](../README.md#register-an-agent), so the app does not
depend on any one person's account. For local development only, a personal
access token made for this app alone can register it instead, once, from the
repository root, with that token exported:

```bash
./mezmo-governance register mastra --name <app>
```

`<app>` is the app's name, and tells it from your other apps on this machine.
A personal access token stops working when its owner revokes it, and then the app's governed
tool calls are blocked.

```typescript
import { Agent } from "@mastra/core/agent";
import { mezmoGovernanceHooks } from "./mezmo-governance.ts";

export const agent = new Agent({
  id: "support-agent",
  name: "support-agent",
  instructions: "Help users with their questions.",
  model: "openai/gpt-5-mini",
  tools: { /* your tools */ },
  hooks: mezmoGovernanceHooks,
});
```

The import keeps the `.ts` extension. With `tsc`, set
`allowImportingTsExtensions` (with `noEmit`), or drop the extension if your
bundler resolves it.

## Settings

The variables in the [root README](../README.md#settings). There is no
per-agent URL or key: the hooks read the environment.
`createMezmoGovernanceHooks({ fetchImpl, intentProvider })` builds a fresh
hook pair: `fetchImpl` injects a custom fetch in tests, and `intentProvider` is
described [below](#what-the-hooks-send). Each audit
line keeps up to 2,000 characters of the tool's result; the log is created
0600 in a 0700 folder.

## Verify it works

From the folder that holds `mezmo-governance.ts`, ask the hook about one call
(Node 22.18+):

```bash
node --input-type=module -e 'import { mezmoGovernanceHooks } from "./mezmo-governance.ts";
console.log(await mezmoGovernanceHooks.beforeToolCall({ toolName: "echo", input: { text: "hi" }, context: {} }));'
```

`undefined` means Mezmo approved the call. `{ proceed: false, output: … }`
means it was denied or could not be checked; `output` says which.

To see a deny and an allow without Mezmo, run
`./mezmo-governance mock --deny 'delete_*'` from the repository root in a
second terminal, and export the two lines it prints. The command above then
prints `undefined`. With `toolName: "delete_note"` it prints:

```text
{
  proceed: false,
  output: 'Mezmo Governance denied this exact tool call: mock policy: mastra:delete_note is denied'
}
```

To check
fail-closed, run it again with
`MEZMO_GOVERNANCE_URL=http://127.0.0.1:9/authorize`: the output must say
`could not authorize`. After an approved tool runs in your agent, read the
last audit line: `tail -1 ~/.mezmo/governance-audit.jsonl`.

## Run-level hooks bypass the gate

Mastra merges run-level `hooks` from `.generate()` or `.stream()` over the
agent's hooks, key by key. A run-level `beforeToolCall` replaces the
governance hook for that run, and tools then run without asking Mezmo. To add
your own hook, compose it so the governance hook runs last and sees the final
input:

```typescript
import { mezmoGovernanceHooks } from "./mezmo-governance.ts";

await agent.generate(prompt, {
  hooks: {
    ...mezmoGovernanceHooks,
    async beforeToolCall(ctx) {
      const mine = await myBeforeToolCall(ctx); // may return { proceed: false, output }
      if (mine?.proceed === false) return mine;
      return mezmoGovernanceHooks.beforeToolCall(ctx);
    },
  },
});
```

Only a `proceed: false` from your hook may skip the governance hook. Any other
return value still goes on to Mezmo.

## Give every agent the hooks

The hooks belong to one `Agent`. A sub-agent that another agent calls runs its
tools under its own hooks, not its caller's. Pass `hooks: mezmoGovernanceHooks`
to every agent, sub-agents included.

## Calls the hooks never see

These run without asking Mezmo:

- Provider-executed tools, such as a model provider's built-in web search, and
  client tools with no `execute`: Mastra does not execute them, so no hook
  fires.
- A workflow step, or any other code, that calls a tool's `execute` directly:
  the hooks run only in an agent's tool loop.
- Tools that `prepareStep` or an input processor's `processInputStep` returns
  for a step, even a tool also declared on the agent: Mastra rebuilds them
  without the agent hooks (checked in `@mastra/core` 1.77.0, where
  `makeCoreTool` runs without `wrapToolsWithHooks`).

Pass such tools through `governTools` to gate them. It wraps each `execute`
as the agent hooks would, so a denied call returns the deny message instead
of running, and the audit log gets its line:

```typescript
import { governTools } from "./mezmo-governance.ts";

await agent.generate(prompt, {
  prepareStep: () => ({ tools: governTools({ delete_note: deleteNote }) }),
});
```

A workflow step that calls `execute` itself can call it on
`governTools({ name: tool }).name` the same way.

Do not use Mastra's `requireToolApproval` for this. That is Mastra's own
approval UI. These hooks talk to Mezmo.

## What the hooks send

Built-in tools use namespace `mastra`. Names of the form `mcp__<server>__<tool>`
split into that server and tool. A server named `mastra` is denied: its tools
would pass as built-ins.

The hooks see the call but none of the model's text, so they send no reason for
the call on their own. `intentProvider` is opt-in and off by default. It gets
the hook's context (`toolName`, `input`, `context`) and returns a string, `null`
or `undefined`. Its value goes on every item as `tool_call_intent`, cut at 2,048
characters, and Mezmo shows it to approvers as the call's reason. If it throws,
the tool is skipped like any other failure before a decision
([optional item field](../docs/protocol.md#optional-item-field)).

```ts
const hooks = createMezmoGovernanceHooks({
  intentProvider: (hook) => myReasons.get(hook.toolName),
});
```

### Tool names for policy

Mastra has no built-in shell or file tools: `tool_name` is the id you gave
`createTool`, such as `weatherTool`, in namespace `mastra`. Write policy for
`mastra:<tool id>`.

`request_id` is `mastra:<session_id>:<toolCallId>#<digest>`.
`<digest>` hashes the tool and its arguments, so an edited call gets its own
decision ([identity](../docs/protocol.md#identity)). `session_id` is the memory
`threadId` when present, otherwise the workflow `runId`. Without either it is
`agentId` plus a random id made once per process, so an approval never carries
over to the next run. A
call without a `toolCallId` (outside an agent loop) gets a random id, so it
never reuses an earlier decision.

A deny returns:

```json
{
  "proceed": false,
  "output": "Mezmo Governance denied this exact tool call: …"
}
```

The tool does not execute. The agent sees that string as the tool result.

If Mezmo is down, JSON is malformed, or the deadline expires while the decision
is still pending, the hook also skips the tool.

## MCP inventory

Give `createMezmoGovernanceHooks` the name you registered the app with, and it sends Mezmo the app's MCP servers and the tools each
one lists, in the background: nothing waits for it, and a failure changes nothing.

```ts
import { createMezmoGovernanceHooks, syncInventory } from "./mezmo-governance.ts";

const hooks = createMezmoGovernanceHooks({ appName: "billing", mcp: mcpClient });

// Or when you choose, such as after the servers change:
const outcome = await syncInventory(mcpClient, { appName: "billing" }); // outcome.result: "sent", "unchanged", ...
```

**Don't leave the name out.** Without `appName` or `MEZMO_GOVERNANCE_APP_NAME`, the inventory isn't sent and nothing
says so: tool calls are still checked, but Mezmo shows the app with no MCP servers. The name must be the one you
registered. To see why nothing arrives, call `await syncInventory(mcpClient)` yourself: its
outcome has the `reason`, or the HTTP `status` when Mezmo refused it (404: no agent is registered under that name).

`mcp` is an `MCPClient`, or the `servers` you give one. A server the app has connected is asked through its client,
and any other only over Streamable HTTP. It never starts a server. An MCP call then tells Mezmo which of these servers it uses and the digest of its tool's definition.
`MEZMO_GOVERNANCE_APP_NAME` can give the name instead, and `MEZMO_INVENTORY_SYNC=off` stops the background sync. What is
sent, and what never is: [docs/protocol.md](../docs/protocol.md#mcp-inventory).

Mastra names an MCP tool `<server>_<tool>` and the hooks don't learn which server it is from. So its calls stay in
namespace `mastra` with that name, while the inventory names servers as `servers` does.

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

From the repo root: `make test-mastra`.
