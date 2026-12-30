import { randomUUID } from "node:crypto";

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
  withSettings,
} from "./mezmo-governance/client.ts";
import { callFieldsByName, configuredServer, serverLabel, startSync } from "./mezmo-governance/inventory.ts";
import type { InventoryServer, Known } from "./mezmo-governance/inventory.ts";

type BeforeInput = {
  tool: string;
  sessionID: string;
  callID: string;
};

type BeforeOutput = {
  args: unknown;
};

type AfterInput = BeforeInput & {
  args?: unknown;
};

type AfterOutput = {
  title?: string;
  output?: unknown;
  metadata?: unknown;
};

// OpenCode runs plugin hooks in load order and passes the same args object to
// each, then to the tool. Remember what Mezmo approved so the after hook can
// flag a call whose arguments a later plugin changed.
const MAX_PENDING = 1000;
type Approved = Map<string, string>;

// The shell tools whose commands go as parts, with the input field holding the command: OpenCode
// 1.x names it bash and 2.x shell.
const SHELL_TOOLS: Record<string, string> = { bash: "command", shell: "command" };

function shellCommandField(toolName: string): string | undefined {
  return Object.hasOwn(SHELL_TOOLS, toolName) ? SHELL_TOOLS[toolName] : undefined;
}

// Ask Mezmo about one call; throw to stop it. Returns the approved arguments
// as JSON so the after hook can tell whether they changed.
async function gate(
  sessionId: string,
  toolCallId: string,
  toolName: string,
  rawArgs: unknown,
  eventName: string,
  known: Known,
): Promise<string> {
  try {
    const args = argumentsObject(rawArgs ?? {});
    const payload = approvalPayload({
      sessionId,
      toolCallId,
      toolName,
      arguments: args,
      eventName,
      shellCommandField: shellCommandField(toolName),
      // On Windows the shell may be one the parser would misread, so the call goes whole there.
      splitShellCommand: process.platform !== "win32",
    });
    // OpenCode doesn't say which server a tool is from, so the tool's name has to.
    Object.assign(payload.items[0], callFieldsByName(known, toolName));
    const decision = await authorize(payload);
    if (!decision.approved) {
      const detail = decision.reason || "Policy denied the call.";
      throw new Error(`Mezmo Governance denied this exact tool call: ${detail}`);
    }
    return JSON.stringify(args);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Mezmo Governance denied")) {
      throw error;
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Mezmo Governance could not authorize this exact tool call, so OpenCode blocked it: ${message}`,
    );
  }
}

function remember<V>(map: Map<string, V>, key: string, value: V) {
  if (!map.has(key) && map.size >= MAX_PENDING) {
    map.delete(map.keys().next().value as string);
  }
  map.set(key, value);
}

async function before(input: BeforeInput, output: BeforeOutput, approved: Approved, known: Known) {
  const args = await gate(input.sessionID, input.callID, input.tool, output.args, "tool.execute.before", known);
  remember(approved, `${input.sessionID}:${input.callID}`, args);
}

// Built-in tools return { title, output, metadata }; the shell tool reports its
// exit code as metadata.exit (null when killed). MCP tools return the raw
// result with isError. A missing result means the tool failed.
function afterFailed(output: AfterOutput | undefined): boolean {
  if (!output || typeof output !== "object") {
    return true;
  }
  const metadata = output.metadata;
  if (metadata && typeof metadata === "object" && "exit" in metadata) {
    const exit = (metadata as Record<string, unknown>).exit;
    if (exit === null || (typeof exit === "number" && exit !== 0)) {
      return true;
    }
  }
  return resultFailed(output);
}

type Observed = {
  sessionId: string;
  toolCallId: string;
  toolName: string;
  // The call Mezmo approved, when known: the identity covers its arguments.
  approved: { tool: string; args: unknown };
  failed: boolean;
  preview: unknown;
  changed: boolean;
};

// The after hooks never throw: OpenCode 2.x turns a rejected execute.after
// into a defect, not a tool error.
async function audit(observe: () => Observed) {
  try {
    const seen = observe();
    const identity = callIdentity(seen.sessionId, seen.toolCallId, seen.approved.tool, seen.approved.args);
    const tool = splitToolName(seen.toolName);
    await appendAudit({
      ts: new Date().toISOString(),
      agent: AGENT,
      decision_id: identity.decisionId,
      request_id: identity.requestId,
      tool_namespace: tool.namespace,
      tool_name: tool.name,
      status: seen.failed ? "failed" : "observed",
      result_preview: resultPreview(seen.preview),
      ...(seen.changed ? { arguments_changed: true } : {}),
    });
  } catch (error) {
    console.error(
      `Mezmo Governance could not write the local audit log: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

function after(input: AfterInput, output: AfterOutput | undefined, approved: Approved) {
  return audit(() => {
    const key = `${input.sessionID}:${input.callID}`;
    const approvedArgs = approved.get(key);
    approved.delete(key);
    return {
      sessionId: input.sessionID,
      toolCallId: input.callID,
      toolName: input.tool,
      approved: {
        tool: input.tool,
        args: approvedArgs !== undefined ? JSON.parse(approvedArgs) : (input.args ?? {}),
      },
      failed: afterFailed(output),
      preview: output?.output ?? output ?? null,
      changed: approvedArgs !== undefined && approvedArgs !== JSON.stringify(input.args ?? {}),
    };
  });
}

// OpenCode 2.x: tool.hook("execute.before") may throw to fail that call
// alone. Code Mode runs every inner tool call of one `execute` call with the
// outer call id, so each call sends `<id>#<random>`: no two calls can share a
// decision, however many other calls run in between.
type V2Before = { tool: string; sessionID: string; id: string; input: unknown };
type V2After = V2Before &
  (
    | { status: "completed"; result: AfterOutput & { content?: unknown } }
    | { status: "error"; error: unknown }
  );
type V2Context = {
  options?: Record<string, unknown>;
  tool: {
    hook(name: "execute.before", callback: (event: V2Before) => Promise<void>): Promise<unknown>;
    hook(name: "execute.after", callback: (event: V2After) => Promise<void>): Promise<unknown>;
  };
  mcp?: {
    transform?: (read: (editor: { list(): readonly (readonly [string, unknown])[] }) => void) => Promise<unknown>;
  };
};
type Pending = { tool: string; args: string; callId: string };
// Approved calls waiting for their after hook, per `<sessionID>:<id>`. Losing
// an evicted entry only loses the audit line's pairing, never a decision.
type Calls = Map<string, Pending[]>;

async function beforeV2(event: V2Before, calls: Calls, known: Known) {
  const callId = `${event.id}#${randomUUID()}`;
  const args = await gate(event.sessionID, callId, event.tool, event.input, "execute.before", known);
  const key = `${event.sessionID}:${event.id}`;
  const pending = calls.get(key) ?? [];
  pending.push({ tool: event.tool, args, callId });
  remember(calls, key, pending);
}

function afterV2(event: V2After, calls: Calls) {
  return audit(() => {
    const key = `${event.sessionID}:${event.id}`;
    const pending = calls.get(key) ?? [];
    const args = JSON.stringify(event.input ?? {});
    const exact = pending.findIndex((item) => item.tool === event.tool && item.args === args);
    const index = exact >= 0 ? exact : pending.findIndex((item) => item.tool === event.tool);
    const [match] = pending.splice(index >= 0 ? index : 0, 1);
    if (!pending.length) {
      calls.delete(key);
    }
    return {
      sessionId: event.sessionID,
      toolCallId: match?.callId ?? event.id,
      toolName: event.tool,
      approved: match ? { tool: match.tool, args: JSON.parse(match.args) } : { tool: event.tool, args: event.input ?? {} },
      failed: event.status === "error" || afterFailed(event.result),
      preview: event.status === "error" ? event.error : (event.result.output ?? event.result.content ?? null),
      // A later hook may change the tool or its input after Mezmo approved it.
      changed: match !== undefined && exact < 0,
    };
  });
}

// Plugin options use the variable names as keys and win over the
// environment: `"MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/key}"`.
type Options = Record<string, unknown> | undefined;

// OpenCode's own reading of its configuration, with {env:} and {file:} already replaced.
type V1Input = { client?: { config?: { get?: () => Promise<{ data?: { mcp?: Record<string, unknown> } }> } } };

function inventoryServers(servers: Iterable<readonly [string, unknown]>): InventoryServer[] {
  return [...servers].map(([name, config]) => configuredServer(serverLabel(name, /[^A-Za-z0-9_-]/g), config));
}

async function serversV1(input: V1Input | undefined): Promise<InventoryServer[]> {
  const reply = await input?.client?.config?.get?.();
  if (!reply?.data) {
    throw new Error("OpenCode gave no configuration");
  }
  return inventoryServers(Object.entries(reply.data.mcp ?? {}));
}

// A transform that only reads: OpenCode runs it with the servers it is about to use, again whenever they change. It never
// rejects, because OpenCode runs tools ungoverned when a plugin fails to load.
async function syncV2(context: V2Context, known: Known): Promise<void> {
  try {
    await context.mcp?.transform?.((editor) => {
      try {
        const servers = inventoryServers(JSON.parse(JSON.stringify(editor.list())) as [string, unknown][]);
        withSettings(context.options, () => startSync(() => servers, { runtime: AGENT }, known));
      } catch {
        // The inventory is never OpenCode's problem.
      }
    });
  } catch {
    // Nor is an OpenCode without this API.
  }
}

export const MezmoGovernance = async (input?: unknown, options?: Options) => {
  const approved: Approved = new Map();
  const known: Known = new Map();
  // In the background, and in this process: OpenCode is one program with no Node beside it to run a script.
  try {
    withSettings(options, () => startSync(() => serversV1(input as V1Input | undefined), { runtime: AGENT }, known));
  } catch {
    // OpenCode runs tools ungoverned when a plugin fails to load.
  }
  return {
    "tool.execute.before": (input: BeforeInput, output: BeforeOutput) =>
      withSettings(options, () => before(input, output, approved, known)),
    "tool.execute.after": (input: AfterInput, output: AfterOutput) =>
      withSettings(options, () => after(input, output, approved)),
  };
};

// One default export for both majors: OpenCode 1.x calls `server`, 2.x calls
// `setup`, and each ignores the other key.
export default {
  id: "mezmo-governance",
  server: MezmoGovernance,
  async setup(context: V2Context) {
    const calls: Calls = new Map();
    const known: Known = new Map();
    const options = context.options;
    await context.tool.hook("execute.before", (event) => withSettings(options, () => beforeV2(event, calls, known)));
    await context.tool.hook("execute.after", (event) => withSettings(options, () => afterV2(event, calls)));
    void syncV2(context, known);
  },
};
