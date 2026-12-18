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

// The Mezmo Ledger, once ./mezmo-governance setup opencode saved a key. Loaded on its own: a copy
// without ledger.ts still governs every call, and only records nothing.
type Ledger = typeof import("./mezmo-governance/ledger.ts");
const ledger: Promise<Ledger | null> = import("./mezmo-governance/ledger.ts").catch(() => null);

// Governance from what `./mezmo-governance setup opencode` saved, or null to read MEZMO_GOVERNANCE_URL and
// MEZMO_GOVERNANCE_TOKEN as before: either is set (plugin option or variable), setup saved nothing, or
// ledger.ts is missing.
type SavedGovernance = NonNullable<Awaited<ReturnType<Ledger["savedGovernance"]>>>;

async function savedGovernance(options: Options): Promise<SavedGovernance | null> {
  try {
    return (await (await ledger)?.savedGovernance(options, AGENT)) ?? null;
  } catch {
    return null;
  }
}

async function recordCall(...args: Parameters<Ledger["recordCall"]>): Promise<void> {
  try {
    await (await ledger)?.recordCall(...args);
  } catch {
    // A Ledger failure never blocks a tool call.
  }
}

// Plugin options use the variable names as keys and win over the
// environment: `"MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/key}"`.
type Options = Record<string, unknown> | undefined;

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
// The approved arguments as JSON, and whether governance decided the call (off in the saved settings: not).
type Approved = Map<string, { args: string; governed: boolean }>;

// The shell tools whose commands go as parts, with the input field holding the command: OpenCode
// 1.x names it bash and 2.x shell.
const SHELL_TOOLS: Record<string, string> = { bash: "command", shell: "command" };

function shellCommandField(toolName: string): string | undefined {
  return Object.hasOwn(SHELL_TOOLS, toolName) ? SHELL_TOOLS[toolName] : undefined;
}

// Ask Mezmo about one call; throw to stop it. Returns the approved arguments
// as JSON so the after hook can tell whether they changed, and whether governance decided it.
async function gate(
  sessionId: string,
  toolCallId: string,
  toolName: string,
  rawArgs: unknown,
  eventName: string,
  options: Options,
): Promise<{ args: string; governed: boolean }> {
  try {
    const saved = await savedGovernance(options);
    if (saved && !saved.on) {
      // Setup saved governance off for this environment: the call runs, and the Ledger records it.
      await recordCall("started", sessionId, toolCallId, toolName, rawArgs ?? {}, { governed: false });
      return { args: JSON.stringify(rawArgs ?? {}), governed: false };
    }
    if (saved && "problem" in saved) {
      throw new Error(saved.problem);
    }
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
    const decision = saved
      ? await withSettings({ ...options, MEZMO_GOVERNANCE_URL: saved.url, MEZMO_GOVERNANCE_TOKEN: saved.token }, () =>
        authorize(payload))
      : await authorize(payload);
    if (!decision.approved) {
      const detail = decision.reason || "Policy denied the call.";
      await recordCall("not_run", sessionId, toolCallId, toolName, args, { outcome: "denied", reason: decision.reason });
      throw new Error(`Mezmo Governance denied this exact tool call: ${detail}`);
    }
    await recordCall("started", sessionId, toolCallId, toolName, args);
    return { args: JSON.stringify(args), governed: true };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Mezmo Governance denied")) {
      throw error;
    }
    const message = error instanceof Error ? error.message : String(error);
    await recordCall("not_run", sessionId, toolCallId, toolName, rawArgs, { outcome: "blocked", reason: message });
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

async function before(input: BeforeInput, output: BeforeOutput, approved: Approved, options: Options) {
  const call = await gate(input.sessionID, input.callID, input.tool, output.args, "tool.execute.before", options);
  remember(approved, `${input.sessionID}:${input.callID}`, call);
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
  governed: boolean;
};

// The after hooks never throw: OpenCode 2.x turns a rejected execute.after
// into a defect, not a tool error.
async function audit(observe: () => Observed) {
  try {
    const seen = observe();
    const identity = callIdentity(seen.sessionId, seen.toolCallId, seen.approved.tool, seen.approved.args);
    // The event names the approved call; its output rule (keep_output_for) is that tool's. Output another tool
    // produced, after a later hook changed the tool, is never sent under it.
    const output = seen.toolName === seen.approved.tool ? { response: seen.preview } : {};
    await recordCall(seen.failed ? "failed" : "ran", seen.sessionId, seen.toolCallId, seen.approved.tool,
      seen.approved.args, { ...output, ...(seen.governed ? {} : { governed: false }) });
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
    const call = approved.get(key);
    const approvedArgs = call?.args;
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
      governed: call?.governed ?? true,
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
};
type Pending = { tool: string; args: string; callId: string; governed: boolean };
// Approved calls waiting for their after hook, per `<sessionID>:<id>`. Losing
// an evicted entry only loses the audit line's pairing, never a decision.
type Calls = Map<string, Pending[]>;

async function beforeV2(event: V2Before, calls: Calls, options: Options) {
  const callId = `${event.id}#${randomUUID()}`;
  const call = await gate(event.sessionID, callId, event.tool, event.input, "execute.before", options);
  const key = `${event.sessionID}:${event.id}`;
  const pending = calls.get(key) ?? [];
  pending.push({ tool: event.tool, args: call.args, callId, governed: call.governed });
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
      governed: match?.governed ?? true,
    };
  });
}

export const MezmoGovernance = async (_input?: unknown, options?: Options) => {
  const approved: Approved = new Map();
  return {
    "tool.execute.before": (input: BeforeInput, output: BeforeOutput) =>
      withSettings(options, () => before(input, output, approved, options)),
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
    const options = context.options;
    await context.tool.hook("execute.before", (event) => withSettings(options, () => beforeV2(event, calls, options)));
    await context.tool.hook("execute.after", (event) => withSettings(options, () => afterV2(event, calls)));
  },
};
