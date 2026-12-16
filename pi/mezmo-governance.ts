import { randomBytes } from "node:crypto";

import {
  AGENT,
  appendAudit,
  approvalPayload,
  argumentsObject,
  authorize,
  callIdentity,
  resultPreview,
  splitToolName,
  withSettings,
} from "./client.ts";

// The Mezmo Ledger, once ./mezmo-governance setup pi saved a key. Loaded on its own: a copy without
// ledger.ts still governs every call, and only records nothing.
type Ledger = typeof import("./ledger.ts");
const ledger: Promise<Ledger | null> = import("./ledger.ts").catch(() => null);

async function recordCall(...args: Parameters<Ledger["recordCall"]>): Promise<void> {
  try {
    await (await ledger)?.recordCall(...args);
  } catch {
    // A Ledger failure never blocks a tool call.
  }
}

// Governance from what `./mezmo-governance setup pi` saved, or null to read MEZMO_GOVERNANCE_URL and
// MEZMO_GOVERNANCE_TOKEN as before: either is set, setup saved nothing, or ledger.ts is missing.
type SavedGovernance = NonNullable<Awaited<ReturnType<Ledger["savedGovernance"]>>>;

async function savedGovernance(): Promise<SavedGovernance | null> {
  try {
    return (await (await ledger)?.savedGovernance(undefined, AGENT)) ?? null;
  } catch {
    return null;
  }
}

type SessionManager = {
  getSessionId?: () => string | undefined | null;
};

type Ui = {
  setStatus?: (id: string, text: string | undefined) => void;
};

type ToolCallEvent = {
  toolName: string;
  toolCallId: string;
  input: unknown;
};

type ToolResultEvent = {
  toolName: string;
  toolCallId: string;
  input?: unknown;
  content?: unknown;
  structuredContent?: unknown;
  isError?: boolean;
};

type ExtensionContext = {
  sessionManager: SessionManager;
  ui?: Ui;
};

type ExtensionAPI = {
  on(event: "tool_call", handler: (event: ToolCallEvent, ctx: ExtensionContext) => Promise<unknown> | unknown): void;
  on(event: "tool_result", handler: (event: ToolResultEvent, ctx: ExtensionContext) => Promise<unknown> | unknown): void;
};

// Without a Pi session id, one random id per process: an approval never
// carries over to the next run.
const EPHEMERAL = `ephemeral-${randomBytes(8).toString("hex")}`;

function sessionId(ctx: ExtensionContext): string {
  const value = ctx.sessionManager.getSessionId?.();
  if (typeof value === "string" && value.trim()) {
    return value.trim();
  }
  return EPHEMERAL;
}

// Pi runs tool_call handlers in load order, and a handler may mutate
// event.input in place. Remember what Mezmo approved so tool_result can flag a
// call whose arguments a later extension changed.
const MAX_PENDING = 1000;

// The input field holding the command of Pi's bash tool, whose commands go as parts. Pi's
// powershell tool never splits.
function shellCommandField(toolName: string): string | undefined {
  return toolName === "bash" ? "command" : undefined;
}

export default function mezmoGovernance(pi: ExtensionAPI) {
  const approved = new Map<string, string>();
  // The calls that ran with governance off in the saved settings, with the arguments their start was recorded
  // with: their Ledger events carry no decision, and the ending joins the start even if a later extension
  // changed the arguments.
  const ungoverned = new Map<string, string>();

  pi.on("tool_call", async (event, ctx) => {
    ctx.ui?.setStatus?.("mezmo-governance", "Checking Mezmo Governance");
    const session = sessionId(ctx);
    try {
      const saved = await savedGovernance();
      if (saved && !saved.on) {
        // Setup saved governance off for this environment: the call runs, and the Ledger records it.
        if (ungoverned.size >= MAX_PENDING) {
          ungoverned.delete(ungoverned.keys().next().value as string);
        }
        // A copy, never argumentsObject: with governance off a call is never blocked for its arguments' shape.
        const started = JSON.stringify(event.input ?? {});
        ungoverned.set(event.toolCallId, started);
        await recordCall("started", session, event.toolCallId, event.toolName, JSON.parse(started), {
          governed: false,
        });
        return undefined;
      }
      if (saved && "problem" in saved) {
        throw new Error(saved.problem);
      }
      const args = argumentsObject(event.input);
      const payload = approvalPayload({
        sessionId: session,
        toolCallId: event.toolCallId,
        toolName: event.toolName,
        arguments: args,
        eventName: "tool_call",
        shellCommandField: shellCommandField(event.toolName),
        // On Windows bash may be a shell the parser would misread, so the call goes whole there.
        splitShellCommand: process.platform !== "win32",
      });
      const decision = saved
        ? await withSettings({ MEZMO_GOVERNANCE_URL: saved.url, MEZMO_GOVERNANCE_TOKEN: saved.token }, () =>
          authorize(payload))
        : await authorize(payload);
      if (!decision.approved) {
        const detail = decision.reason || "Policy denied the call.";
        await recordCall("not_run", session, event.toolCallId, event.toolName, args, {
          outcome: "denied",
          reason: decision.reason,
        });
        return {
          block: true,
          reason: `Mezmo Governance denied this exact tool call: ${detail}`,
        };
      }
      if (approved.size >= MAX_PENDING) {
        approved.delete(approved.keys().next().value as string);
      }
      approved.set(event.toolCallId, JSON.stringify(args));
      await recordCall("started", session, event.toolCallId, event.toolName, args);
      return undefined;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await recordCall("not_run", session, event.toolCallId, event.toolName, event.input, {
        outcome: "blocked",
        reason: message,
      });
      return {
        block: true,
        reason: `Mezmo Governance could not authorize this exact tool call, so Pi blocked it: ${message}`,
      };
    } finally {
      ctx.ui?.setStatus?.("mezmo-governance", undefined);
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    try {
      const tool = splitToolName(event.toolName);
      const ungovernedArgs = ungoverned.get(event.toolCallId);
      ungoverned.delete(event.toolCallId);
      const governed = ungovernedArgs === undefined;
      const approvedArgs = approved.get(event.toolCallId) ?? ungovernedArgs;
      approved.delete(event.toolCallId);
      const changed = approvedArgs !== undefined && approvedArgs !== JSON.stringify(event.input ?? {});
      // The identity covers the arguments: use the approved ones to join the decision.
      const args = approvedArgs !== undefined ? JSON.parse(approvedArgs) : (event.input ?? {});
      const identity = callIdentity(sessionId(ctx), event.toolCallId, event.toolName, args);
      await recordCall(event.isError ? "failed" : "ran", sessionId(ctx), event.toolCallId, event.toolName, args, {
        response: event.structuredContent ?? event.content ?? null,
        ...(governed ? {} : { governed: false }),
      });
      await appendAudit({
        ts: new Date().toISOString(),
        agent: AGENT,
        decision_id: identity.decisionId,
        request_id: identity.requestId,
        tool_namespace: tool.namespace,
        tool_name: tool.name,
        status: event.isError ? "failed" : "observed",
        result_preview: resultPreview(event.structuredContent ?? event.content ?? null),
        ...(changed ? { arguments_changed: true } : {}),
      });
    } catch (error) {
      console.error(
        `Mezmo Governance could not write the local audit log: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  });
}
