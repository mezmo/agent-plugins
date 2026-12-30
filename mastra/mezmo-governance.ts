import { randomBytes, randomUUID } from "node:crypto";

import {
  AGENT,
  appendAudit,
  approvalPayload,
  argumentsObject,
  authorize,
  callIdentity,
  resultFailed,
  resultPreview,
  splitToolName,
  type FetchLike,
} from "./client.ts";
import { askClient, callFieldsByName, configuredServer, startSync, syncNow } from "./inventory.ts";
import type { InventoryServer, Known, McpClient, SyncOutcome } from "./inventory.ts";

export type HookContext = {
  toolName: string;
  input?: unknown;
  context?: unknown;
  metadata?: Record<string, unknown>;
  output?: unknown;
  error?: unknown;
};

export type BeforeHookResult = {
  proceed: false;
  output: string;
};

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function stringField(record: Record<string, unknown> | undefined, key: string): string {
  const value = record?.[key];
  return typeof value === "string" && value.trim() ? value.trim() : "";
}

// agentId names the agent, not the run: a per-process nonce keeps an
// approval from carrying over to the next run.
const PROCESS_NONCE = randomBytes(8).toString("hex");

export function sessionFromHook(
  context: unknown,
  metadata?: Record<string, unknown>,
): string {
  const ctx = asRecord(context);
  const agent = asRecord(ctx?.agent);
  const workflow = asRecord(ctx?.workflow);
  const run = stringField(agent, "threadId") || stringField(workflow, "runId");
  if (run) {
    return run;
  }
  const name = stringField(agent, "agentId") || stringField(metadata, "agentId") || "unknown";
  return `${name}-${PROCESS_NONCE}`;
}

export function toolCallIdFromHook(context: unknown): string {
  return stringField(asRecord(asRecord(context)?.agent), "toolCallId");
}

// Without a runtime toolCallId, every call gets a fresh random id, so two
// identical calls never share one decision. afterToolCall receives the same
// context object as beforeToolCall, which lets it find that id for the audit.
function fallbackIds() {
  const pending = new WeakMap<object, string>();
  return {
    before(hook: HookContext): string {
      const fromAgent = toolCallIdFromHook(hook.context);
      if (fromAgent) {
        return fromAgent;
      }
      const id = randomUUID();
      const key = asRecord(hook.context);
      if (key) {
        pending.set(key, id);
      }
      return id;
    },
    // "" when no beforeToolCall sent an id for this call: none joins it.
    after(hook: HookContext): string {
      const fromAgent = toolCallIdFromHook(hook.context);
      if (fromAgent) {
        return fromAgent;
      }
      const key = asRecord(hook.context);
      const id = key && pending.get(key);
      if (key) {
        pending.delete(key);
      }
      return id || "";
    },
  };
}

function deny(message: string): BeforeHookResult {
  return { proceed: false, output: message };
}

export type MezmoGovernanceOptions = {
  fetchImpl?: FetchLike;
  // Opt-in: returns why the model made this call, which Mezmo shows approvers as
  // items[].tool_call_intent. One that throws skips the call.
  intentProvider?: (hook: HookContext) => string | null | undefined;
  // The name the app is registered with, and its MCPClient or the `servers` one takes. With both, Mezmo gets the
  // servers and their tools in the background.
  appName?: string;
  mcp?: unknown;
};

async function inventoryServers(mcp: unknown): Promise<InventoryServer[]> {
  const client = asRecord(mcp);
  // An MCPClient keeps what it was given in serverConfigs, and its open connections in mcpClientsById.
  const configs = asRecord(client?.serverConfigs) ?? client ?? {};
  const open = client?.mcpClientsById instanceof Map ? client.mcpClientsById : new Map<string, unknown>();
  return await Promise.all(
    Object.entries(configs).map(async ([name, config]) => {
      const definition = asRecord(config) ?? {};
      const given = asRecord(definition.requestInit)?.headers;
      const headers = given ? Object.fromEntries(new Headers(given as HeadersInit)) : undefined;
      const server = configuredServer(name, { ...definition, headers });
      const connection = asRecord(asRecord(open.get(name))?.client);
      // Asked only when the app has connected it: Mastra would otherwise start a stdio server.
      return connection?.transport ? { ...server, ...(await askClient(connection as unknown as McpClient)) } : server;
    }),
  );
}

/** Send Mezmo the app's MCP servers with the tools each one lists. `mcp` is an MCPClient, or the `servers` one takes, and
 * `appName` the name the app is registered with. A connected server is asked through its client, and another only over
 * Streamable HTTP: nothing is ever started. It never rejects: the outcome's `result` says what happened, such as `sent`
 * or `unchanged`. */
export async function syncInventory(mcp: unknown, options: { appName?: string; force?: boolean } = {}): Promise<SyncOutcome> {
  return await syncNow(() => inventoryServers(mcp), { runtime: AGENT, app: options.appName }, options.force);
}

export function createMezmoGovernanceHooks(options: MezmoGovernanceOptions = {}) {
  const ids = fallbackIds();
  const known: Known = new Map();
  if (options.mcp) {
    startSync(() => inventoryServers(options.mcp), { runtime: AGENT, app: options.appName }, known);
  }
  return {
    async beforeToolCall(hook: HookContext): Promise<BeforeHookResult | undefined> {
      try {
        const payload = approvalPayload({
          sessionId: sessionFromHook(hook.context, hook.metadata),
          toolCallId: ids.before(hook),
          toolName: hook.toolName,
          arguments: argumentsObject(hook.input ?? {}),
          eventName: "beforeToolCall",
          intent: options.intentProvider?.(hook),
        });
        // Mastra doesn't say which server a tool is from, so the tool's name has to.
        Object.assign(payload.items[0], callFieldsByName(known, hook.toolName));
        const decision = await authorize(payload, { fetchImpl: options.fetchImpl });
        if (decision.approved) {
          return undefined;
        }
        const detail = decision.reason || "Policy denied the call.";
        return deny(`Mezmo Governance denied this exact tool call: ${detail}`);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return deny(
          `Mezmo Governance could not authorize this exact tool call, so Mastra skipped it: ${message}`,
        );
      }
    },

    async afterToolCall(hook: HookContext): Promise<void> {
      try {
        const sessionId = sessionFromHook(hook.context, hook.metadata);
        const toolCallId = ids.after(hook);
        const input = hook.input ?? {};
        // beforeToolCall denied an input that is not an object before Mezmo saw it.
        const identity =
          toolCallId && asRecord(input) ? callIdentity(sessionId, toolCallId, hook.toolName, input) : null;
        const tool = splitToolName(hook.toolName);
        await appendAudit({
          ts: new Date().toISOString(),
          agent: AGENT,
          decision_id: identity?.decisionId ?? null,
          request_id: identity?.requestId ?? null,
          tool_namespace: tool.namespace,
          tool_name: tool.name,
          status: hook.error || resultFailed(hook.output) ? "failed" : "observed",
          result_preview: resultPreview(hook.error ?? hook.output),
        });
      } catch (error) {
        console.error(
          `Mezmo Governance could not write the local audit log: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    },
  };
}

export const mezmoGovernanceHooks = createMezmoGovernanceHooks();

type GovernanceHooks = ReturnType<typeof createMezmoGovernanceHooks>;

// Mastra's own wrapper (Agent.wrapToolWithHooks in @mastra/core 1.77.0), for
// tools Mastra builds without it. The copy keeps the tool's prototype, so it
// still passes Mastra's `instanceof Tool` check.
function governTool(toolName: string, tool: unknown, hooks: GovernanceHooks): unknown {
  const execute = asRecord(tool)?.execute;
  if (typeof execute !== "function") {
    return tool;
  }
  const copy = Object.create(
    Object.getPrototypeOf(tool),
    Object.getOwnPropertyDescriptors(tool),
  );
  Object.defineProperty(copy, "execute", {
    configurable: true,
    enumerable: true,
    writable: true,
    async value(input: unknown, context: unknown) {
      const hook: HookContext = { toolName, input, context };
      const before = await hooks.beforeToolCall(hook);
      if (before?.proceed === false) {
        return before.output;
      }
      let output: unknown;
      try {
        output = await execute.call(tool, input, context);
      } catch (error) {
        await hooks.afterToolCall({ ...hook, error });
        throw error;
      }
      await hooks.afterToolCall({ ...hook, output });
      return output;
    },
  });
  return copy;
}

// Mastra rebuilds the tools that `prepareStep` or an input processor's
// `processInputStep` returns without the agent hooks. Pass new tools through
// this so each call still asks Mezmo first.
export function governTools<T extends Record<string, unknown>>(
  tools: T,
  hooks: GovernanceHooks = mezmoGovernanceHooks,
): T {
  return Object.fromEntries(
    Object.entries(tools).map(([name, tool]) => [name, governTool(name, tool, hooks)]),
  ) as T;
}
