import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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
import { type Call, type Entry, inTime, Ledger, type Result, SCRIPT_LINE } from "./mezmo-governance/ledger.ts";
import { isRecord } from "./mezmo-governance/references.ts";
import { UnknownCall } from "./mezmo-governance/sessions.ts";
import { governanceOn, ledgerSettings, type Options, type Tool } from "./mezmo-governance/settings.ts";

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
  // An MCP result has these in place of output.
  content?: unknown;
  structuredContent?: unknown;
};

type Plugin = {
  ledger: Ledger | null;
  governed: boolean;
  approved: Approved;
  // The names OpenCode's config gives its MCP servers.
  servers: string[];
};

// OpenCode runs plugin hooks in load order and passes the same args object to
// each, then to the tool. Remember what Mezmo approved so the after hook can
// flag a call whose arguments a later plugin changed.
const MAX_PENDING = 1000;
// What Mezmo approved, what the tool then gets, and the call's Ledger entry. The last two differ from
// the first only for a call that changes an investigation, which the plugin adds the session to.
type Admitted = { approved: string; sent: string; input: Record<string, unknown> | null; entry: Entry | null };
type Approved = Map<string, Admitted>;

// The shell tools whose commands go as parts, with the input field holding the command: OpenCode
// 1.x names it bash and 2.x shell.
const SHELL_TOOLS: Record<string, string> = { bash: "command", shell: "command" };

function shellCommandField(toolName: string): string | undefined {
  return Object.hasOwn(SHELL_TOOLS, toolName) ? SHELL_TOOLS[toolName] : undefined;
}

// A call that must not run. `outcome` and `reason` are what the Ledger says of it.
class Refused extends Error {
  outcome: string;
  reason: string;
  constructor(message: string, outcome: string, reason: string) {
    super(message);
    this.outcome = outcome;
    this.reason = reason;
  }
}

// Ask Mezmo about one call; throw to stop it. Returns the approved arguments
// as JSON so the after hook can tell whether they changed.
async function gate(call: Call, eventName: string, investigation: string | null): Promise<string> {
  try {
    const args = argumentsObject(call.args ?? {});
    const payload = approvalPayload({
      sessionId: call.sessionId,
      toolCallId: call.callId,
      toolName: call.toolName,
      arguments: args,
      eventName,
      shellCommandField: shellCommandField(call.toolName),
      // On Windows the shell may be one the parser would misread, so the call goes whole there.
      splitShellCommand: process.platform !== "win32",
    });
    const scope = { ...payload.scope, ...(investigation ? { investigation_id: investigation } : {}) };
    const decision = await authorize({ ...payload, scope });
    if (!decision.approved) {
      const detail = decision.reason || "Policy denied the call.";
      throw new Refused(`Mezmo Governance denied this exact tool call: ${detail}`, "denied", detail);
    }
    return JSON.stringify(args);
  } catch (error) {
    if (error instanceof Refused) {
      throw error;
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new Refused(
      `Mezmo Governance could not authorize this exact tool call, so OpenCode blocked it: ${message}`,
      /still pending|after the deadline/.test(message) ? "expired" : "error",
      message,
    );
  }
}

// The arguments as JSON, to compare. Governance refuses any that have no JSON form.
function jsonOf(args: unknown): string {
  try {
    return JSON.stringify(args ?? {});
  } catch {
    return "";
  }
}

// Trouble with the Ledger never stops a call, or lets one run that must not.
function quietly<T>(work: () => T): T | null {
  try {
    return work();
  } catch (error) {
    ledgerTrouble(error);
    return null;
  }
}

function ledgerTrouble(error: unknown): null {
  console.error(`Mezmo Ledger: ${error instanceof Error ? error.message : String(error)}`);
  return null;
}

// Decide one call, and record that it starts or why it doesn't. Throws to stop it.
async function admit(call: Call, eventName: string, ledger: Ledger | null): Promise<Admitted> {
  const entry = ledger ? await ledger.entry(call).catch(ledgerTrouble) : null;
  try {
    // Before Governance, so nobody is asked to approve a call that can't go out.
    const cited = ledger && entry ? ledger.cited(entry) : [];
    const approved = call.governed ? await gate(call, eventName, entry?.investigation ?? null) : jsonOf(call.args);
    const input = ledger && entry ? ledger.input(entry, cited) : null;
    quietly(() => entry && ledger?.started(entry));
    return { approved, sent: input ? JSON.stringify(input) : approved, input, entry };
  } catch (error) {
    const refused = error instanceof Refused ? error : null;
    const outcome = refused?.outcome ?? (error instanceof UnknownCall ? "unknown_call" : "error");
    quietly(() => entry && ledger?.notRun(entry, outcome, refused?.reason ?? String((error as Error).message)));
    throw error;
  }
}

function remember<V>(map: Map<string, V>, key: string, value: V) {
  if (!map.has(key) && map.size >= MAX_PENDING) {
    map.delete(map.keys().next().value as string);
  }
  map.set(key, value);
}

// Where an MCP tool comes from. OpenCode 1.x names it <server>_<tool>, with other characters than these
// as "_", so only the servers' names tell the two apart. Governance gets OpenCode's own name for the
// tool, which existing policies match on.
function serverTool(id: string, servers: string[]): Tool {
  const [server] = servers
    .filter((name) => name.toLowerCase() !== AGENT && id.startsWith(`${name.replace(/[^a-zA-Z0-9_-]/g, "_")}_`))
    .sort((one, other) => other.length - one.length);
  if (server && id.length > server.length + 1) {
    return { namespace: server, name: id.slice(server.length + 1), id };
  }
  try {
    return { ...splitToolName(id), id };
  } catch {
    return { namespace: AGENT, name: id, id };
  }
}

async function before(input: BeforeInput, output: BeforeOutput, plugin: Plugin) {
  const admitted = await admit(
    {
      sessionId: input.sessionID,
      callId: input.callID,
      toolName: input.tool,
      tool: serverTool(input.tool, plugin.servers),
      args: output.args,
      governed: plugin.governed,
    },
    "tool.execute.before",
    plugin.ledger,
  );
  if (admitted.input && isRecord(output.args)) {
    // OpenCode 1.x gives the tool this same object, whatever the hook puts in its place.
    for (const name of Object.keys(output.args)) {
      delete output.args[name];
    }
    Object.assign(output.args, admitted.input);
  }
  remember(plugin.approved, `${input.sessionID}:${input.callID}`, admitted);
}

// Built-in tools return { title, output, metadata }; the shell tool reports its
// exit code as metadata.exit (null when killed), and a 2.x script that threw
// has metadata.error. MCP tools return the raw result with isError. A missing
// result means the tool failed.
function afterFailed(output: AfterOutput | undefined): boolean {
  if (!output || typeof output !== "object") {
    return true;
  }
  const { metadata } = output;
  if (isRecord(metadata)) {
    const { exit, error } = metadata;
    if (exit === null || (typeof exit === "number" && exit !== 0) || error === true) {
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

// The text of a result's content, which is a list of blocks or, on 2.x, may be a string.
function contentText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  const blocks = Array.isArray(content) ? content : [];
  return blocks.map((block) => (typeof block?.text === "string" ? block.text : "")).filter(Boolean).join("\n");
}

function exitCode(output: AfterOutput | undefined): unknown {
  return isRecord(output?.metadata) ? output.metadata.exit : undefined;
}

async function after(input: AfterInput, output: AfterOutput | undefined, plugin: Plugin) {
  const key = `${input.sessionID}:${input.callID}`;
  const admitted = plugin.approved.get(key);
  plugin.approved.delete(key);
  const written = plugin.governed && audit(() => ({
    sessionId: input.sessionID,
    toolCallId: input.callID,
    toolName: input.tool,
    approved: {
      tool: input.tool,
      args: admitted ? JSON.parse(admitted.approved) : (input.args ?? {}),
    },
    failed: afterFailed(output),
    preview: output?.output ?? output ?? null,
    changed: admitted !== undefined && admitted.sent !== JSON.stringify(input.args ?? {}),
  }));
  const { ledger } = plugin;
  if (ledger && admitted?.entry) {
    const { entry } = admitted;
    const text = typeof output?.output === "string" ? output.output : contentText(output?.content);
    const result = { failed: afterFailed(output), exit: exitCode(output), text, reply: output?.structuredContent };
    const numbered = quietly(() => ledger.ended(entry, result, true));
    // First, since OpenCode cuts the end off a long MCP result after this.
    if (numbered && typeof output?.output === "string") {
      output.output = `Ledger call ${numbered.number}.\n${output.output}`;
    } else if (numbered && Array.isArray(output?.content)) {
      output.content.unshift({ type: "text", text: `Ledger call ${numbered.number}.` });
    }
  }
  await written;
}

// OpenCode 1.x runs no after hook when a tool throws, when an MCP server answers with an error, or
// when the user declines the call. The call's message part then ends with an error.
function endedInError(part: Record<string, unknown>, plugin: Plugin) {
  const key = `${part.sessionID}:${part.callID}`;
  const admitted = plugin.approved.get(key);
  if (part.type !== "tool" || !isRecord(part.state) || part.state.status !== "error" || !admitted) {
    return;
  }
  plugin.approved.delete(key);
  recordError(plugin.ledger, admitted.entry, part.state.error);
}

function errorText(error: unknown): string {
  return isRecord(error) && typeof error.message === "string" ? error.message : String(error ?? "");
}

// How OpenCode says that the user, or a permission rule, turned a call down: in words, or on 2.x by the
// kind of the error or of what caused it.
const DECLINED = /^The user (declined|rejected|has specified a rule which prevents)/;
// What a 2.x script's own error says when the user turns down a call it made.
const SCRIPT_DECLINED = /^(Error: )?Permission\.DeclinedError\b/;

function recordError(ledger: Ledger | null, entry: Entry | null, error: unknown) {
  const cause = isRecord(error) && isRecord(error.error) && /^Permission\./.test(String(error.error._tag)) ? error.error : null;
  const text = errorText(cause) || String(cause?.feedback ?? "") || errorText(error);
  const declined = cause || (isRecord(error) && error.type === "permission.rejected") || DECLINED.test(text);
  quietly(() => {
    if (entry && declined) {
      ledger?.notRun(entry, "declined", text, true);
    } else if (entry) {
      ledger?.ended(entry, { failed: true, text }, false);
    }
  });
}

// OpenCode 2.x: tool.hook("execute.before") may throw to fail that call
// alone. Code Mode runs every inner tool call of one `execute` call with the
// outer call id, so each call sends `<id>#<random>`: no two calls can share a
// decision, however many other calls run in between.
type ToolInfo = { id?: string; name: string; options?: { namespace?: string } };
type V2Before = {
  tool: string;
  sessionID: string;
  messageID?: string;
  id: string;
  input: unknown;
  // Later 2.x releases say which tool it is, and whether a script made the call.
  info?: ToolInfo;
  codemode?: boolean;
};
type V2After = V2Before &
  (
    | { status: "completed"; result: AfterOutput }
    | { status: "error"; error: unknown }
  );
type V2Request = { sessionID: string; system: { type: "text"; text: string }[]; messages: unknown[] };
type V2Skill = { id: string; name: string; description: string; path: string; content: string };
type V2Context = {
  options?: Record<string, unknown>;
  tool: {
    hook(name: "execute.before", callback: (event: V2Before) => Promise<void>): Promise<unknown>;
    hook(name: "execute.after", callback: (event: V2After) => Promise<void>): Promise<unknown>;
    list(): Promise<readonly ToolInfo[]>;
  };
  session: {
    hook(name: "context", callback: (event: V2Request) => Promise<void>): Promise<unknown>;
    get(input: { sessionID: string }): Promise<{ parentID?: string }>;
  };
  mcp: { list(): Promise<{ data: readonly { name: string }[] }> };
  // OpenCode's own type for a skill marks its id and path, which only its library can do.
  skill: { transform(callback: (editor: { add(skill: any): void }) => void): Promise<unknown> };
  event: { subscribe(): AsyncIterable<{ type: string; data?: unknown }> };
};
// `runs` is the script this call is. `inner` says that a script made the call, and `script` which one,
// when that is clear.
type Pending = Admitted & { tool: string; callId: string; runs?: Script; inner: boolean; script?: Script };
// Approved calls waiting for their after hook, per `<sessionID>:<id>`. Losing
// an evicted entry only loses the audit line's pairing, never a decision.
type Calls = Map<string, Pending[]>;
// A Code Mode script, with the lines that name the numbered calls it made. Once it ended, no result can
// show the model another one.
type Script = { sessionID: string; messageID?: string; id: string; lines: string[]; ended: boolean };
type PluginV2 = {
  ledger: Ledger | null;
  governed: boolean;
  calls: Calls;
  scripts: Set<Script>;
  // The sessions this copy of the plugin works for. The background service runs one per folder, and
  // each one sees every session's events.
  sessions: Set<string>;
  tools: () => Promise<readonly ToolInfo[]>;
  // The names OpenCode's config gives its MCP servers.
  servers: () => Promise<string[]>;
};

const SCRIPT_TOOL = "execute";

// OpenCode's id for the tool, which policies match on. From 2.4 on the model can also call a tool by the
// name that scripts use, <namespace>.<name>, and no id has a dot.
function toolId(event: V2Before): string {
  return event.tool.replaceAll(".", "_");
}

// Where a tool comes from, for the Ledger. Only an MCP server's namespace counts: OpenCode and other
// plugins have some too, such as `automation`, and their tools are recorded as built-in ones.
async function namespaced(event: V2Before, id: string, plugin: PluginV2): Promise<Tool> {
  const info = event.info ?? (await plugin.tools()).find((tool) => tool.id === id);
  const namespace = info?.options?.namespace;
  if (info && namespace && namespace.toLowerCase() !== AGENT) {
    const server = (await plugin.servers()).find((name) => name.replace(/[^a-zA-Z0-9_-]/g, "_") === namespace);
    if (server) {
      return { namespace: server, name: info.name, id };
    }
  }
  return { namespace: AGENT, name: id, id };
}

// The running scripts that may have made this call. The script has the call's id, or from 2.4 on only
// its message.
function scriptsOf(event: V2Before, plugin: PluginV2): Script[] {
  return [...plugin.scripts].filter(
    (script) =>
      script.sessionID === event.sessionID &&
      (event.codemode ? script.messageID === event.messageID : script.id === event.id),
  );
}

async function beforeV2(event: V2Before, plugin: PluginV2) {
  const callId = `${event.id}#${randomUUID()}`;
  plugin.sessions.add(event.sessionID);
  const tool = toolId(event);
  const scripts = scriptsOf(event, plugin);
  // OpenCode gives no info for a Code Mode tool that the model called itself.
  const inner = event.codemode ? event.info !== undefined : scripts.length > 0;
  const builtIn = { namespace: AGENT, name: tool, id: tool };
  const admitted = await admit(
    {
      sessionId: event.sessionID,
      callId,
      toolName: tool,
      tool: plugin.ledger ? ((await inTime(namespaced(event, tool, plugin)).catch(ledgerTrouble)) ?? builtIn) : builtIn,
      args: event.input,
      governed: plugin.governed,
    },
    "execute.before",
    plugin.ledger,
  );
  if (admitted.input) {
    event.input = admitted.input;
  }
  const key = `${event.sessionID}:${event.id}`;
  const pending = plugin.calls.get(key) ?? [];
  const runs =
    plugin.ledger && tool === SCRIPT_TOOL && !inner && !event.codemode
      ? { sessionID: event.sessionID, messageID: event.messageID, id: event.id, lines: [], ended: false }
      : undefined;
  if (runs) {
    plugin.scripts.add(runs);
  }
  pending.push({ ...admitted, tool, callId, runs, inner, script: inner && scripts.length === 1 ? scripts[0] : undefined });
  remember(plugin.calls, key, pending);
}

async function afterV2(event: V2After, plugin: PluginV2) {
  const key = `${event.sessionID}:${event.id}`;
  const pending = plugin.calls.get(key) ?? [];
  const args = jsonOf(event.input);
  const tool = toolId(event);
  const exact = pending.findIndex((item) => item.tool === tool && item.sent === args);
  const index = exact >= 0 ? exact : pending.findIndex((item) => item.tool === tool);
  const [match] = pending.splice(index >= 0 ? index : 0, 1);
  if (!pending.length) {
    plugin.calls.delete(key);
  }
  const written = plugin.governed && audit(() => ({
    sessionId: event.sessionID,
    toolCallId: match?.callId ?? event.id,
    toolName: tool,
    approved: match ? { tool: match.tool, args: JSON.parse(match.approved) } : { tool, args: event.input ?? {} },
    failed: event.status === "error" || afterFailed(event.result),
    preview: event.status === "error" ? event.error : (event.result.output ?? event.result.content ?? null),
    // A later hook may change the tool or its input after Mezmo approved it.
    changed: match !== undefined && exact < 0,
  }));
  const { ledger } = plugin;
  if (ledger && match) {
    recordV2(event, match, plugin, ledger);
  }
  await written;
}

function endScript(script: Script, plugin: PluginV2) {
  script.ended = true;
  plugin.scripts.delete(script);
}

// A script that failed takes the calls it was waiting for with it, and OpenCode says nothing of them.
// Nor does it say which one the user turned down, so that is clear only when there is one. Returns
// whether there was any.
function endInner(script: Script, declined: boolean, plugin: PluginV2, ledger: Ledger): boolean {
  const left: Pending[] = [];
  for (const [key, pending] of plugin.calls) {
    const others = pending.filter((call) => call.script !== script);
    left.push(...pending.filter((call) => call.script === script));
    if (others.length) {
      plugin.calls.set(key, others);
    } else {
      plugin.calls.delete(key);
    }
  }
  for (const { entry } of left) {
    recordError(
      ledger,
      entry,
      declined && left.length === 1 ? "The user declined this tool call" : "The script that made this call failed before it ended",
    );
  }
  return left.length > 0;
}

function recordV2(event: V2After, call: Pending, plugin: PluginV2, ledger: Ledger) {
  const { entry, runs, inner } = call;
  if (runs) {
    endScript(runs, plugin);
  }
  if (event.status === "error") {
    recordError(ledger, entry, event.error);
    return;
  }
  const { output, content } = event.result;
  // From 2.4 on, OpenCode puts a hint before the result of a tool the model called by another name.
  const own = Array.isArray(content) ? content.filter((block) => !String(block?.text).startsWith("<tool-repair>")) : content;
  const result: Result = {
    failed: afterFailed(event.result),
    exit: exitCode(event.result),
    text: contentText(own) || (typeof output === "string" ? output : output === undefined ? "" : jsonOf(output)),
    reply: output,
  };
  if (runs && result.failed) {
    endInner(runs, SCRIPT_DECLINED.test(result.text), plugin, ledger);
  }
  // The script reads an inner call's result, so the model sees the number on the script's own. With
  // several scripts side by side that can be another one's.
  const script = inner ? (call.script ?? scriptsOf(event, plugin)[0]) : undefined;
  const numbered = entry && quietly(() => ledger.ended(entry, result, inner ? script?.ended === false : true));
  if (inner) {
    script?.lines.push(...(numbered ? [numbered.line] : []));
    return;
  }
  const lines = [
    ...(numbered ? [`Ledger call ${numbered.number}.`] : []),
    ...(runs?.lines.length ? [SCRIPT_LINE, ...runs.lines] : []),
  ];
  if (lines.length) {
    const blocks = Array.isArray(content) ? content : [{ type: "text", text: result.text }];
    // First, since OpenCode cuts a long result after this.
    event.result = { ...event.result, content: [{ type: "text", text: lines.join("\n") }, ...blocks] };
  }
}

// OpenCode 2.x runs no after hook for a call the user declines or interrupts, or one for a tool that
// is gone. It only says so in an event, as it does with what the agent writes.
async function follow(context: V2Context, plugin: PluginV2, ledger: Ledger) {
  for await (const { type, data } of context.event.subscribe()) {
    if (!isRecord(data) || typeof data.sessionID !== "string" || !plugin.sessions.has(data.sessionID)) {
      continue;
    }
    const { sessionID, text } = data;
    if (type === "session.text.ended" && typeof text === "string") {
      quietly(() => ledger.step(sessionID, `${data.assistantMessageID}:${data.ordinal}`, text));
    } else if (type === "session.tool.failed") {
      const key = `${data.sessionID}:${data.id}`;
      const script = plugin.calls.get(key)?.find((call) => call.runs)?.runs;
      if (script) {
        endScript(script, plugin);
      }
      const byInner = script && endInner(script, DECLINED.test(errorText(data.error)), plugin, ledger);
      for (const { entry } of plugin.calls.get(key) ?? []) {
        recordError(ledger, entry, byInner ? "A call that this script made did not end" : data.error);
      }
      plugin.calls.delete(key);
    }
  }
}

// Every text in a value.
function* texts(value: unknown): Generator<string> {
  if (typeof value === "string") {
    yield value;
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) {
      yield* texts(item);
    }
  }
}

// The Ledger's settings can be wrong while Governance's are right, so they never stop the plugin.
function openLedger(options: Options, parent: (sessionId: string) => Promise<string | undefined>): Ledger | null {
  try {
    const settings = ledgerSettings(options);
    return settings && new Ledger(settings, options, parent);
  } catch (error) {
    console.error(`Mezmo Ledger is off: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }
}

function skillsFolder(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "mezmo-governance", "skills");
}

// The investigate skill as OpenCode 2.x takes it.
async function investigateSkill(): Promise<V2Skill> {
  const path = join(skillsFolder(), "mezmo-investigate", "SKILL.md");
  const [, head, content] = /^---\n([^]*?)\n---\n\s*([^]*)$/.exec(await readFile(path, "utf8")) ?? [];
  const field = (name: string) => new RegExp(`^${name}: (.*)$`, "m").exec(head ?? "")?.[1] ?? "";
  return { id: field("name"), name: field("name"), description: field("description"), path, content: content ?? "" };
}

// What the plugin uses of OpenCode 1.x's plugin input and events (@opencode-ai/plugin).
type InputV1 = { client: { session: { get(input: { path: { id: string } }): Promise<{ data?: { parentID?: string } }> } } };
type ConfigV1 = { mcp?: Record<string, unknown>; skills?: { paths?: string[] } };
type MessageV1 = { info: { sessionID?: string }; parts: { type: string; state?: unknown }[] };

// The results of the tool calls that OpenCode 1.x still shows the model.
function shownResults(messages: MessageV1[]): string[] {
  return messages
    .flatMap((message) => message.parts)
    .map((part) => (part.type === "tool" && isRecord(part.state) ? part.state : {}))
    .filter((state) => !(isRecord(state.time) && state.time.compacted))
    .map((state) => (typeof state.output === "string" ? state.output : ""));
}

// Plugin options use the variable names as keys and win over the
// environment: `"MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/key}"`.
export const MezmoGovernance = async (input?: InputV1, options?: Options) => {
  const ledger = openLedger(options, async (id) => {
    const session = (await input?.client.session.get({ path: { id } }))?.data;
    if (!session) {
      // The client gives an error as an answer, which must not pass for a session with no parent.
      throw new Error("OpenCode did not give the session");
    }
    return session.parentID;
  });
  const plugin: Plugin = { ledger, governed: governanceOn(options), approved: new Map(), servers: [] };
  const gated = {
    "tool.execute.before": (call: BeforeInput, output: BeforeOutput) =>
      withSettings(options, () => before(call, output, plugin)),
    "tool.execute.after": (call: AfterInput, output: AfterOutput) =>
      withSettings(options, () => after(call, output, plugin)),
  };
  return ledger ? { ...gated, ...recording(ledger, plugin) } : (gated as typeof gated & Partial<ReturnType<typeof recording>>);
};

// The OpenCode 1.x hooks only the Ledger needs.
function recording(ledger: Ledger, plugin: Plugin) {
  // The messages of a compaction, whose text is a summary and not a step.
  const summaries = new Set<unknown>();
  const missing = new Map<string, string | null>();
  return {
    config: async (config: ConfigV1) => {
      plugin.servers = Object.keys(config.mcp ?? {});
      quietly(() => {
        config.skills = { ...config.skills, paths: [...(config.skills?.paths ?? []), skillsFolder()] };
      });
    },
    event: async ({ event }: { event: { type: string; properties?: unknown } }) => {
      const { info, part } = isRecord(event.properties) ? event.properties : {};
      if (event.type === "message.part.updated" && isRecord(part)) {
        endedInError(part, plugin);
      } else if (event.type === "message.updated" && isRecord(info) && info.summary === true) {
        summaries.add(info.id);
      }
    },
    "experimental.text.complete": async (
      said: { sessionID: string; messageID: string; partID: string },
      output: { text: string },
    ) => {
      if (!summaries.has(said.messageID)) {
        quietly(() => ledger.step(said.sessionID, said.partID, output.text));
      }
    },
    // OpenCode 1.x runs these two one after the other for each request to the model. Only the first
    // has the messages, and only the second can add to the request without changing them.
    "experimental.chat.messages.transform": async (_: object, output: { messages: MessageV1[] }) => {
      const session = output.messages.at(-1)?.info.sessionID;
      if (session) {
        missing.set(session, await ledger.missing(session, shownResults(output.messages)).catch(ledgerTrouble));
      }
    },
    "experimental.chat.system.transform": async (request: { sessionID?: string }, output: { system: string[] }) => {
      const list = missing.get(request.sessionID ?? "");
      if (list) {
        output.system.push(list);
      }
    },
    dispose: async () => {
      await ledger.flush();
    },
  };
}

// What only the Ledger needs of OpenCode 2.x.
async function recordingV2(context: V2Context, plugin: PluginV2, ledger: Ledger) {
  await context.session.hook("context", async (event) => {
    plugin.sessions.add(event.sessionID);
    const results = event.messages.filter((message) => isRecord(message) && message.role === "tool");
    const list = await ledger.missing(event.sessionID, [...texts(results)]).catch(ledgerTrouble);
    if (list) {
      event.system.push({ type: "text", text: list });
    }
  });
  void follow(context, plugin, ledger).catch(ledgerTrouble);
  const skill = await investigateSkill();
  await context.skill.transform((editor) => editor.add(skill));
}

// One default export for both majors: OpenCode 1.x calls `server`, 2.x calls
// `setup`, and each ignores the other key.
export default {
  id: "mezmo-governance",
  server: MezmoGovernance,
  async setup(context: V2Context) {
    const options = context.options;
    const ledger = openLedger(options, async (sessionID) => (await context.session.get({ sessionID })).parentID);
    const plugin: PluginV2 = {
      ledger,
      governed: governanceOn(options),
      calls: new Map(),
      scripts: new Set(),
      sessions: new Set(),
      tools: async () => context.tool.list(),
      servers: async () => (await context.mcp.list()).data.map((server) => server.name),
    };
    await context.tool.hook("execute.before", (event) => withSettings(options, () => beforeV2(event, plugin)));
    await context.tool.hook("execute.after", (event) => withSettings(options, () => afterV2(event, plugin)));
    if (ledger) {
      // A plugin that fails to load lets every tool run, so nothing the Ledger needs may fail it.
      await recordingV2(context, plugin, ledger).catch(ledgerTrouble);
      return async () => {
        await ledger.flush();
      };
    }
  },
};
