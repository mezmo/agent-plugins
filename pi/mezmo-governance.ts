import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import {
  AGENT,
  appendAudit,
  approvalPayload,
  argumentsObject,
  authorize,
  callIdentity,
  resultPreview,
  splitToolName,
} from "./client.ts";
import { callFields, configuredServer, serverLabel, startSync } from "./inventory.ts";
import type { InventoryServer, Known } from "./inventory.ts";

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
  cwd?: string;
  isProjectTrusted?: () => boolean;
};

type ExtensionAPI = {
  on(event: "session_start", handler: (event: unknown, ctx: ExtensionContext) => Promise<unknown> | unknown): void;
  on(event: "tool_call", handler: (event: ToolCallEvent, ctx: ExtensionContext) => Promise<unknown> | unknown): void;
  on(event: "tool_result", handler: (event: ToolResultEvent, ctx: ExtensionContext) => Promise<unknown> | unknown): void;
  getMcpServers?: () => { name: string; config: unknown }[];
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

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readMcpServers(path: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8").replace(/^\ufeff/, ""));
    return isObject(parsed) && isObject(parsed.mcpServers) ? parsed.mcpServers : {};
  } catch {
    return {};
  }
}

// The servers Pi gives this session, by its own rules: the user's mcp.json, then a trusted project's, whose entry replaces
// a user one of the same name or only overrides whether it is on, then the ones other extensions registered.
function inventoryServers(pi: ExtensionAPI, ctx: ExtensionContext): InventoryServer[] {
  const servers = new Map(Object.entries(readMcpServers(join(process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent"), "mcp.json"))));
  if (ctx.cwd && ctx.isProjectTrusted?.()) {
    for (const [name, entry] of Object.entries(readMcpServers(join(ctx.cwd, ".pi", "mcp.json")))) {
      const overrides = isObject(entry) && !["command", "url", "type"].some((key) => Object.hasOwn(entry, key));
      const base = servers.get(name);
      if (!overrides) {
        servers.set(name, entry);
      } else if (isObject(base)) {
        servers.set(name, { ...base, ...entry });
      }
    }
  }
  const label = (name: string) => serverLabel(name, /[^A-Za-z0-9_]/g);
  const taken = new Set([...servers.keys()].map(label));
  for (const { name, config } of pi.getMcpServers?.() ?? []) {
    if (!taken.has(label(name))) {
      servers.set(name, config);
    }
  }
  return [...servers].map(([name, config]) => configuredServer(label(name), config));
}

export default function mezmoGovernance(pi: ExtensionAPI) {
  const approved = new Map<string, string>();
  const known: Known = new Map();

  // In the background, and in this process: Pi is a Node program, and nothing here waits for a server.
  pi.on("session_start", (_event, ctx) => {
    startSync(() => inventoryServers(pi, ctx), { runtime: AGENT }, known);
  });

  pi.on("tool_call", async (event, ctx) => {
    ctx.ui?.setStatus?.("mezmo-governance", "Checking Mezmo Governance");
    try {
      const args = argumentsObject(event.input);
      const payload = approvalPayload({
        sessionId: sessionId(ctx),
        toolCallId: event.toolCallId,
        toolName: event.toolName,
        arguments: args,
        eventName: "tool_call",
        shellCommandField: shellCommandField(event.toolName),
        // On Windows bash may be a shell the parser would misread, so the call goes whole there.
        splitShellCommand: process.platform !== "win32",
      });
      const [item] = payload.items;
      Object.assign(item, callFields(known, String(item.tool_namespace), String(item.tool_name)));
      const decision = await authorize(payload);
      if (!decision.approved) {
        const detail = decision.reason || "Policy denied the call.";
        return {
          block: true,
          reason: `Mezmo Governance denied this exact tool call: ${detail}`,
        };
      }
      if (approved.size >= MAX_PENDING) {
        approved.delete(approved.keys().next().value as string);
      }
      approved.set(event.toolCallId, JSON.stringify(args));
      return undefined;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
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
      const approvedArgs = approved.get(event.toolCallId);
      approved.delete(event.toolCallId);
      const changed = approvedArgs !== undefined && approvedArgs !== JSON.stringify(event.input ?? {});
      // The identity covers the arguments: use the approved ones to join the decision.
      const args = approvedArgs !== undefined ? JSON.parse(approvedArgs) : (event.input ?? {});
      const identity = callIdentity(sessionId(ctx), event.toolCallId, event.toolName, args);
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
