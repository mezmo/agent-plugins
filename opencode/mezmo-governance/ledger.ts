// Records each tool call in the Mezmo Ledger, and follows the Mezmo investigation a session works in.
//
// Event names, fields and limits are those of the Claude Code plugin (claude-code/scripts/ledger.py),
// so Mezmo reads both the same way. Nothing here decides whether a call may run, except that a
// finding can't cite a call the session never made.
import { homedir } from "node:os";
import { join } from "node:path";

import { AGENT, callIdentity } from "./client.ts";
import { Outbox, type Reply } from "./outbox.ts";
import { isRecord, readReferences, type Reference, sorted } from "./references.ts";
import { type Copy, described, oneLine, Sessions } from "./sessions.ts";
import { keepsOutput, type LedgerSettings, MEZMO_SERVER, type Options, type Tool } from "./settings.ts";
import { resolveTarget } from "./target.ts";

export const APPLICATION = { name: "mezmo-opencode-plugin", version: "0.3.0" };
const SEND_TIMEOUT_MS = 3000;
const OPENCODE_TIMEOUT_MS = 2000;
const MAX_JSON_CHARACTERS = 4096;
const MAX_MESSAGE_CHARACTERS = 200;
const MAX_REASON_CHARACTERS = 300;
const MAX_STEP_CHARACTERS = 2000;
const MAX_REPLY_CHARACTERS = 1_000_000;
const MAX_PARENTS = 20;

// The Mezmo server's investigation tools. None of their calls gets a number.
const INVESTIGATION_TOOLS = new Set([
  "add_investigation_finding", "close_investigation", "get_investigation", "list_investigations",
  "open_investigation", "reopen_investigation",
]);
// The ones that change the record. The plugin adds the session to their input.
const WRITE_TOOLS = new Set([
  "add_investigation_finding", "close_investigation", "open_investigation", "reopen_investigation",
]);
// A reply from one of these with state closed means the investigation is closed, by whoever closed it.
const CLOSING_TOOLS = new Set(["add_investigation_finding", "close_investigation", "get_investigation"]);
// The fields the plugin sets on those calls. The tools hide them from the model, which can still send them.
const PLUGIN_FIELDS = new Set(["calls", "session", "via_call_id"]);

// The tools whose whole input says what they do: the shell, and OpenCode 2.x's scripts.
const FULL_TOOLS = new Set(["bash", "execute", "shell"]);
// What another built-in or local tool is recorded with. The rest of its input, such as a file's new
// text, a search pattern or a prompt, can hold a secret.
const SHARED_ARGUMENTS = ["agent", "description", "filePath", "path", "subagent_type", "url"];
// The arguments that say what a tool's call is about, for its title: "read /etc/hosts".
const TITLE_ARGUMENTS: Record<string, string[]> = { subagent: ["description"], task: ["description"], webfetch: ["url"] };
const DEFAULT_TITLE_ARGUMENTS = ["filePath", "path"];

const ENDINGS = { failed: "failed", not_run: "not run", ran: "ok" };
export const SCRIPT_LINE = "Calls made from scripts have numbers of their own:";

export type Call = {
  sessionId: string;
  callId: string;
  // OpenCode's name for the tool, which the call's ids are made from.
  toolName: string;
  tool: Tool;
  args: unknown;
  governed: boolean;
};

// One call, as each of its events names it.
export type Entry = {
  root: string;
  sessionId: string;
  tool: Tool;
  args: Record<string, unknown>;
  // The investigation held when the call started: the call belongs to it, whatever runs beside it.
  investigation: string | null;
  callId: string;
  recorded: boolean;
  // Its arguments are left out but for a few, so a reason, which can quote them, is too.
  limited: boolean;
  keepsOutput: boolean;
  arguments: string;
  title: string;
  startedAt: number;
  extra: Record<string, unknown>;
};

export type Result = { failed: boolean; exit?: unknown; text: string; reply?: unknown };

// By code point, so a cut never splits a character in two.
function cut(text: string, limit: number): string {
  return text.length <= limit ? text : [...text.slice(0, limit * 2)].slice(0, limit).join("");
}

function firstLine(text: string): string {
  return oneLine(text.split("\n").find((line) => line.trim()) ?? "");
}

// The scheme, host and port only: the rest of a URL can carry a credential, such as a share link's.
function shareableUrl(value: string): string {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}`;
  } catch {
    return "";
  }
}

// The JSON object a tool replied with, from its text when OpenCode gives no parsed one.
export function replyObject(value: unknown, text: string): Record<string, unknown> | undefined {
  if (isRecord(value)) {
    return value;
  }
  try {
    const reply = text.length <= MAX_REPLY_CHARACTERS ? JSON.parse(text) : undefined;
    return isRecord(reply) ? reply : undefined;
  } catch {
    return undefined;
  }
}

// The call numbers a tool result starts with, or none.
export function numbersIn(text: string): number[] {
  const numbers: number[] = [];
  for (const line of text.startsWith("Ledger call ") ? text.split("\n") : []) {
    const number = /^Ledger call (\d{1,9})\./.exec(line)?.[1];
    if (number) {
      numbers.push(Number(number));
    } else if (line !== SCRIPT_LINE) {
      break;
    }
  }
  return numbers;
}

function stateDirectory(options: Options): string {
  const configured = options?.MEZMO_GOVERNANCE_STATE_DIR ?? process.env.MEZMO_GOVERNANCE_STATE_DIR;
  return typeof configured === "string" && configured.trim() ? configured.trim() : join(homedir(), ".mezmo", "opencode", "sessions");
}

async function post(settings: LedgerSettings, events: unknown[]): Promise<Reply | null> {
  try {
    const response = await fetch(settings.url, {
      method: "POST",
      headers: { Authorization: settings.authorization, "Content-Type": "application/json" },
      body: JSON.stringify(events),
      signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
      // A 3xx comes back as itself, so the token never goes to another URL.
      redirect: "manual",
    });
    return { status: response.status, body: await response.text(), retryAfter: response.headers.get("retry-after") };
  } catch {
    // The error can quote the token, so nothing is said of it.
    return null;
  }
}

// Wait at most a moment for what OpenCode says of its sessions and tools.
export async function inTime<T>(work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("OpenCode did not answer in time")), OPENCODE_TIMEOUT_MS);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
}

export class Ledger {
  private readonly settings: LedgerSettings;
  private readonly sessions: Sessions;
  private readonly outbox: Outbox;
  // Gives a session's parent, for a subagent's session.
  private readonly parent: (sessionId: string) => Promise<string | undefined>;
  private readonly roots = new Map<string, string>();
  // The highest number each session's conversation showed the model.
  private readonly shown = new Map<string, number>();

  constructor(settings: LedgerSettings, options: Options, parent: (sessionId: string) => Promise<string | undefined>) {
    this.settings = settings;
    this.sessions = new Sessions(stateDirectory(options));
    this.outbox = new Outbox((events) => post(settings, events));
    this.parent = parent;
  }

  async entry(call: Call): Promise<Entry> {
    const root = await this.root(call.sessionId);
    const { tool } = call;
    const args = isRecord(call.args) ? call.args : {};
    const builtIn = tool.namespace === AGENT;
    const limited = builtIn && !FULL_TOOLS.has(tool.name);
    const shared = limited
      ? Object.fromEntries(
          Object.entries(args)
            .filter(([name, value]) => SHARED_ARGUMENTS.includes(name) && typeof value === "string")
            .map(([name, value]) => [name, name === "url" ? shareableUrl(value as string) : value]),
        )
      : args;
    // With no decision to point at, a hash of the contents would only confirm a guess at them.
    const identity = callIdentity(call.sessionId, call.callId, call.toolName, limited && !call.governed ? {} : args);
    const description = builtIn && FULL_TOOLS.has(tool.name) && typeof args.description === "string" ? oneLine(args.description) : "";
    const about = limited
      ? (TITLE_ARGUMENTS[tool.name] ?? DEFAULT_TITLE_ARGUMENTS).map((name) => oneLine(String(shared[name] ?? ""))).find(Boolean)
      : "";
    const references = this.sessions.references(root);
    const { target, access } = resolveTarget(tool, args);
    return {
      root,
      sessionId: call.sessionId,
      tool,
      args,
      investigation: this.sessions.held(root),
      callId: identity.decisionId,
      recorded:
        builtIn ||
        !(tool.name === "list_ledger_entries" ||
          (tool.namespace === MEZMO_SERVER && ["get_investigation", "list_investigations"].includes(tool.name))),
      limited,
      keepsOutput: keepsOutput(this.settings, tool),
      arguments: cut(JSON.stringify(sorted(shared)), MAX_JSON_CHARACTERS),
      title: description || (about ? `${tool.name} ${about}` : `${tool.namespace}.${tool.name}`),
      startedAt: Date.now(),
      extra: {
        access,
        agent: AGENT,
        call_id: identity.decisionId,
        ...(call.governed ? { decision_id: identity.decisionId } : {}),
        intent_source: description ? "tool_description" : about ? "tool_arguments" : "none",
        ...(references.length ? { references } : {}),
        request_id: identity.requestId,
        session_id: root,
        target,
        tool_name: tool.name,
        tool_namespace: tool.namespace,
      },
    };
  }

  // Copies of the calls a finding cites. Throws UnknownCall for a number the session didn't give.
  cited(entry: Entry): Copy[] {
    return this.mezmoTool(entry) === "add_investigation_finding" ? this.sessions.cited(entry.root, entry.args.cites) : [];
  }

  // The input to send in place of the model's for a call that changes an investigation, else null.
  input(entry: Entry, cited: Copy[]): Record<string, unknown> | null {
    const name = this.mezmoTool(entry);
    if (!name || !WRITE_TOOLS.has(name)) {
      return null;
    }
    const finding = name === "add_investigation_finding";
    return {
      ...Object.fromEntries(
        Object.entries(entry.args).filter(([field]) => !PLUGIN_FIELDS.has(field) && !(finding && field === "cites")),
      ),
      session: { agent: AGENT, session_id: entry.root },
      ...(finding ? { ...(cited.length ? { calls: cited } : {}), via_call_id: entry.callId } : {}),
    };
  }

  started(entry: Entry) {
    entry.startedAt = Date.now();
    this.send(entry, "started", entry.title, { arguments: entry.arguments });
  }

  notRun(entry: Entry, outcome: string, reason: string, started = false) {
    const line = entry.limited ? "" : cut(oneLine(reason), MAX_REASON_CHARACTERS);
    this.send(entry, "not_run", `${entry.title}: ${ENDINGS.not_run}${line ? ` - ${line}` : ""}`, {
      // Without a start, this one event says what the call would have done.
      ...(started ? {} : { arguments: entry.arguments }),
      output: JSON.stringify(line ? { outcome, reason: line } : { outcome }),
    });
  }

  // Record how a call ended. Gives the call's number, and the line that names it in a list, when it
  // got one. It gets one only when `numbered`: when the model will see it.
  ended(entry: Entry, result: Result, numbered: boolean): { number: number; line: string } | null {
    const time = new Date().toISOString();
    const kind = result.failed ? "failed" : "ran";
    const exit = typeof result.exit === "number" ? result.exit : 0;
    const output = entry.keepsOutput ? cut(result.text, MAX_JSON_CHARACTERS) : null;
    const line = output ? firstLine(output) : "";
    const reply = result.failed ? undefined : replyObject(result.reply, result.text);
    const change = this.change(entry, reply);
    this.send(
      entry,
      kind,
      `${entry.title}: ${ENDINGS[kind]}${line ? ` - ${line}` : ""}`,
      {
        duration_ms: Date.now() - entry.startedAt,
        exit_status: result.failed ? exit || 1 : 0,
        ...(output === null ? {} : { output }),
      },
      // The call that opens an investigation is the first one filed under it.
      { investigation: change.hold ?? entry.investigation, time },
    );
    if (change.hold) {
      this.sessions.hold(entry.root, change.hold);
    } else if (change.release) {
      this.sessions.release(entry.root, change.release);
    }
    if (!result.failed && entry.tool.namespace !== AGENT) {
      // The read itself doesn't carry what it read; the calls after it do.
      this.sessions.addReferences(entry.root, readReferences(entry.tool.name, entry.args, reply, time));
    }
    const name = this.mezmoTool(entry);
    if (!numbered || !entry.recorded || !entry.investigation || (name && INVESTIGATION_TOOLS.has(name))) {
      return null;
    }
    const tool = `${entry.tool.namespace}.${entry.tool.name}`;
    const copy: Copy = {
      call_id: entry.callId,
      tool,
      ...(entry.title === tool ? {} : { title: cut(entry.title, MAX_MESSAGE_CHARACTERS) }),
      arguments: entry.arguments,
      output,
      time,
    };
    const number = this.sessions.number(entry.root, entry.sessionId, copy, this.shown.get(entry.root));
    return { number, line: `Ledger call ${number}. ${described(copy)}` };
  }

  // What the agent wrote between its calls, while it works in an investigation. Only a session of its
  // own holds one, so a subagent's text is left out, as in the other plugins.
  step(sessionId: string, stepId: string, text: string) {
    const said = cut(text.trim(), MAX_STEP_CHARACTERS);
    const investigation = said ? this.sessions.held(sessionId) : null;
    if (investigation) {
      this.outbox.add(
        this.envelope({
          root: sessionId,
          entity: { entity_id: sessionId, entity_type: "agent_step" },
          event: "agent.session.step",
          extra: { agent: AGENT, session_id: sessionId, step_id: stepId, text: said },
          message: oneLine(said),
          investigation,
          time: new Date().toISOString(),
        }),
      );
    }
  }

  // The session's numbered calls that `results`, the tool results its conversation still shows, don't
  // have, as text for the model, or null.
  async missing(sessionId: string, results: string[]): Promise<string | null> {
    const numbers = new Set(results.flatMap(numbersIn));
    const root = await this.root(sessionId);
    this.shown.set(root, Math.max(this.shown.get(root) ?? 0, ...numbers));
    return this.sessions.list(root, sessionId, numbers);
  }

  flush(timeoutMs = SEND_TIMEOUT_MS): Promise<boolean> {
    return this.outbox.flush(timeoutMs);
  }

  // The session a subagent's session belongs to, or the session itself. Its calls are filed as one
  // agent's work, with one investigation and one run of numbers.
  private async root(sessionId: string): Promise<string> {
    const known = this.roots.get(sessionId);
    if (known) {
      return known;
    }
    let root = sessionId;
    try {
      for (let depth = 0; depth < MAX_PARENTS; depth += 1) {
        const parent = await inTime(this.parent(root));
        if (!parent) {
          break;
        }
        root = parent;
      }
    } catch {
      // Asked again on the next call.
      return sessionId;
    }
    this.roots.set(sessionId, root);
    return root;
  }

  // The Mezmo MCP server's own name for the call's tool, or null for any other tool.
  private mezmoTool(entry: Entry): string | null {
    return entry.tool.namespace === MEZMO_SERVER ? entry.tool.name : null;
  }

  // The investigation a Mezmo tool's reply says to hold or let go of.
  private change(entry: Entry, reply: Record<string, unknown> | undefined): { hold?: string; release?: string } {
    const name = this.mezmoTool(entry);
    const id = reply?.investigation_id;
    if (!name || !reply || typeof id !== "string" || !/^[0-9a-f]{24}$/.test(id)) {
      return {};
    }
    if (
      (name === "open_investigation" && (reply.result === "created" || reply.result === "joined")) ||
      (name === "reopen_investigation" && reply.state === "open")
    ) {
      return { hold: id };
    }
    return CLOSING_TOOLS.has(name) && reply.state === "closed" ? { release: id } : {};
  }

  private send(
    entry: Entry,
    kind: "started" | keyof typeof ENDINGS,
    message: string,
    extra: Record<string, unknown>,
    at: { investigation: string | null; time?: string } = { investigation: entry.investigation },
  ) {
    if (!entry.recorded) {
      return;
    }
    this.outbox.add(
      this.envelope({
        root: entry.root,
        // Mezmo shows this as the service the call touched.
        entity: { entity_id: entry.extra.target as string, entity_type: "tool_call" },
        event: `agent.tool_call.${kind}`,
        extra: { ...entry.extra, ...extra, entry_key: `${entry.callId}:${kind === "started" ? "start" : "end"}` },
        message,
        investigation: at.investigation,
        time: at.time ?? new Date().toISOString(),
      }),
    );
  }

  private envelope(event: {
    root: string;
    entity: { entity_id: string; entity_type: string };
    event: string;
    extra: Record<string, unknown>;
    message: string;
    investigation: string | null;
    time: string;
  }) {
    return {
      actor: { pk: `${AGENT}:${event.root}`, type: "agent" },
      application: APPLICATION,
      ...event.entity,
      event: event.event,
      extra: event.extra,
      internal: false,
      ...(event.investigation ? { investigation_id: event.investigation } : {}),
      message: cut(event.message, MAX_MESSAGE_CHARACTERS),
      timestamp: event.time,
    };
  }
}
