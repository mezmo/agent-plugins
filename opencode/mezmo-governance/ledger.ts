// The Mezmo Ledger for the TypeScript agents (Pi, OpenCode): the event Codex's ledger hook builds
// (codex/mezmo_ledger_hook.py ledger_event, as tools/mezmo_agent_ledger.py uses it for the Python
// agents), sent with the key `./mezmo-governance setup <agent>` saved. pi/ledger.ts and
// opencode/mezmo-governance/ledger.ts are the same file; tools/fixtures/agent-ledger-events.json
// pins the event to the Python one (pi/test/ledger.test.ts, tools/test_agent_ledger.py).
//
// A Ledger failure never blocks or delays a tool call past LEDGER_WAIT_MS: record() never throws,
// and gives up waiting after that long. Nothing is kept for a retry.

import { execFile } from "node:child_process";
import { lstat, readFile, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

import { AGENT, callIdentity, splitToolName } from "./client.ts";

export const LEDGER_VERSION = "0.15.1";
export const LEDGER_PATH = "/v1/audit/events";
// The longest a tool call waits for its event: the key read and the send together.
export const LEDGER_WAIT_MS = 2000;
const KEY_SECONDS = 1.5;
const KEY_CACHE_MS = 60_000;
const DEFAULT_KEEP_OUTPUT_FOR = ["mezmo"];
const MAX_DETAIL_CHARACTERS = 300;
const MAX_INTENT_COMMAND_CHARACTERS = 80;
const MAX_LEDGER_JSON_CHARACTERS = 4096;
const MAX_LEDGER_MESSAGE_CHARACTERS = 200;
const LEDGER_ENDINGS: Record<string, string> = { failed: "failed", no_result: "no result reported", not_run: "not run" };
// What resolveTarget reads, as codex/mezmo_ledger_hook.py's resolve_target: demo only, until there is a
// service catalog.
const DEMO_DEFAULT_ENV = "prod";
const DEMO_TARGETS: Record<string, string> = { checkout: "checkout/prod" };
// Each agent's own shell tools, whose `command` is read as Codex reads Bash's: OpenCode 1.x names its
// shell tool bash, 2.x shell. The governance side's shellCommandField splits the same tools.
const SHELL_TOOLS: Record<string, string[]> = { opencode: ["bash", "shell"], pi: ["bash"] };
const KUBECTL_FILE_FLAGS = ["--filename", "--kustomize", "-f", "-k"];
const KUBECTL_KINDS = [
  "deploy", "deployment", "deployments", "service", "services", "statefulset", "statefulsets", "sts", "svc",
];
const KUBECTL_READ_ROLLOUTS = ["history", "status"];
const KUBECTL_SERVICE_TYPES = ["clusterip", "externalname", "loadbalancer", "nodeport"];
const KUBECTL_TARGET_VALUE_FLAGS = [
  "--clusterip", "--external-name", "--field-selector", "--label-columns", "--node-port", "--output",
  "--selector", "--sort-by", "--tcp", "--template", "--templatefile", "-l", "-o",
];
const KUBECTL_VALUE_FLAGS = [
  "--as", "--as-group", "--as-uid", "--as-user-extra", "--cache-dir", "--certificate-authority",
  "--client-certificate", "--client-key", "--cluster", "--context", "--kubeconfig", "--kuberc",
  "--log-flush-frequency", "--namespace", "--password", "--profile", "--profile-output",
  "--request-timeout", "--server", "--tls-server-name", "--token", "--user", "--username", "--v",
  "--vmodule", "-n", "-s", "-v",
];
const KUBECTL_WRITE_VERBS = [
  "annotate", "apply", "create", "delete", "drain", "edit", "label", "patch", "replace", "restart",
  "rollout", "scale", "set", "taint",
];
// Above this many code points, commandWords splits as UNQUOTED_WORD does, as Python skips shlex.
const MAX_SHLEX_CHARACTERS = 100_000;
const SHELL_PUNCTUATION = "();<>|&\n";
// Python's str.isspace() characters, and a word shlex doesn't read: a run of SHELL_PUNCTUATION, or
// of other characters that aren't whitespace.
const PY_SPACE = /[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/u;
// Python's str.strip().
const PY_STRIP = new RegExp(`^${PY_SPACE.source}+|${PY_SPACE.source}+$`, "gu");
const UNQUOTED_WORD =
  /[();<>|&\n]+|[^\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000();<>|&\n]+/gu;
const MCP_ENV_ARGUMENTS = ["env", "environment", "namespace"];
const MCP_READ_PREFIXES = ["describe", "fetch", "find", "get", "list", "query", "read", "search", "show", "watch"];
const MCP_SERVICE_ARGUMENTS = ["service", "service_name"];
const MCP_WRITE_WORDS = ["apply", "create", "delete", "patch", "restart", "rollback", "scale", "undo", "update"];
const PLAIN_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export type LedgerKind = "started" | "ran" | "failed" | "not_run";

export type LedgerCall = {
  agent: string;
  kind: LedgerKind;
  // The tool as splitToolName gives it, and the name the agent sent.
  namespace: string;
  name: string;
  toolName: string;
  arguments: Record<string, unknown>;
  identity: { decisionId: string; requestId: string; sessionId: string };
  // Governance decided this call: the event carries its decision id.
  governed: boolean;
  outcome?: string | null;
  reason?: string | null;
  // The tool's result; a call without the key has none.
  response?: unknown;
  keepOutputFor?: readonly string[];
};

export function application(agent: string): string {
  return `mezmo-${agent}-plugin`;
}

// --- the event, as codex/mezmo_ledger_hook.py builds it ---------------------------------------

// Python slices by code point; a JavaScript string by UTF-16 unit.
function cut(text: string, limit: number): string {
  if (text.length <= limit) {
    return text;
  }
  let out = "";
  let count = 0;
  for (const point of text) {
    if (count === limit) {
      break;
    }
    out += point;
    count += 1;
  }
  return out;
}

// Python's str.split() and str.splitlines() separators.
const SPACE = /[\s\x1c-\x1f\x85]+/u;
const LINE = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/u;

function oneLine(text: string): string {
  return text.split(SPACE).filter(Boolean).join(" ");
}

function firstLine(text: string): string {
  return oneLine(text.split(LINE).find((line) => line.trim()) ?? "");
}

function sortedJson(value: unknown): string {
  return JSON.stringify(value, (_key, item) => {
    // An Error's own fields are not enumerable: it would render as "{}".
    if (item instanceof Error) {
      return { message: item.message, name: item.name };
    }
    if (item && typeof item === "object" && !Array.isArray(item)) {
      return Object.fromEntries(Object.keys(item).sort().map((key) => [key, (item as Record<string, unknown>)[key]]));
    }
    return item;
  });
}

export function ledgerJson(value: unknown, limit = MAX_LEDGER_JSON_CHARACTERS): string {
  if (typeof value === "string") {
    return cut(value, limit);
  }
  let rendered: string | undefined;
  try {
    rendered = sortedJson(value);
  } catch {
    rendered = undefined;
  }
  return cut(rendered ?? String(value), limit);
}

function blockText(blocks: unknown[]): string {
  return blocks
    .filter((block) => block && typeof block === "object" && typeof (block as Record<string, unknown>).text === "string")
    .map((block) => (block as Record<string, string>).text)
    .join("\n");
}

function outputText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    return blockText(value);
  }
  if (!value || typeof value !== "object") {
    return "";
  }
  const record = value as Record<string, unknown>;
  const { stdout, stderr, content } = record;
  if (typeof stdout === "string" || typeof stderr === "string") {
    if (typeof stdout === "string" && stdout.trim()) {
      return stdout;
    }
    return typeof stderr === "string" ? stderr : "";
  }
  if (typeof content === "string") {
    return content;
  }
  return Array.isArray(content) ? blockText(content) : "";
}

function plainName(value: unknown): string | null {
  const name = typeof value === "string" ? value.replace(PY_STRIP, "").toLowerCase() : "";
  return PLAIN_NAME.test(name) && !/^\d+$/.test(name) ? name : null;
}

function demoTarget(words: string[]): [string | null, string] {
  for (const [key, target] of Object.entries(DEMO_TARGETS)) {
    if (words.some((word) => word.toLowerCase().includes(key))) {
      const [service, env = ""] = target.split("/");
      return [service, env];
    }
  }
  return [null, ""];
}

function nameTokens(name: string): string[] {
  const spaced = name.replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").replace(/([a-z0-9])([A-Z])/g, "$1 $2");
  return spaced.split(/[^A-Za-z0-9]+/).filter(Boolean).map((token) => token.toLowerCase());
}

function mcpAccess(name: string): string {
  const tokens = nameTokens(name);
  if (tokens.length && MCP_READ_PREFIXES.includes(tokens[0])) {
    return "read";
  }
  return tokens.some((token) => MCP_WRITE_WORDS.includes(token)) ? "write" : "read";
}

function mcpTarget(args: Record<string, unknown>, name: string): string {
  let service = MCP_SERVICE_ARGUMENTS.map((key) => plainName(args[key])).find((found) => found) ?? null;
  let env: string | null = "";
  if (service === null) {
    [service, env] = demoTarget([name]);
  }
  if (service === null) {
    return "unknown";
  }
  const key = MCP_ENV_ARGUMENTS.find((item) => args[item] !== undefined && args[item] !== null && args[item] !== "");
  if (key !== undefined) {
    env = plainName(args[key]);
    if (env === null) {
      return "unknown";
    }
  }
  return `${service}/${env || DEMO_DEFAULT_ENV}`;
}

// The words shlex.shlex(command, posix=True, punctuation_chars=SHELL_PUNCTUATION) gives, with
// whitespace " \t\r", whitespace_split and no commenters. Throws where shlex raises ValueError.
function shlexWords(command: string): string[] {
  const words: string[] = [];
  let state: string | null = " ";
  let position = 0;
  let pushed = "";
  for (;;) {
    let token = "";
    let quoted = false;
    let escapedState = " ";
    for (;;) {
      const next = pushed || (command[position] ?? "");
      if (pushed) {
        pushed = "";
      } else if (next) {
        position += 1;
      }
      const space = next === " " || next === "\t" || next === "\r";
      if (state === null) {
        break;
      } else if (state === " ") {
        if (!next) {
          state = null;
          break;
        } else if (space) {
          continue;
        } else if (next === "\\") {
          [escapedState, state] = ["a", next];
        } else if (SHELL_PUNCTUATION.includes(next)) {
          [token, state] = [next, "c"];
        } else if (next === "'" || next === '"') {
          state = next;
        } else {
          [token, state] = [next, "a"];
        }
      } else if (state === "'" || state === '"') {
        quoted = true;
        if (!next) {
          throw new Error("No closing quotation");
        } else if (next === state) {
          state = "a";
        } else if (next === "\\" && state === '"') {
          [escapedState, state] = [state, next];
        } else {
          token += next;
        }
      } else if (state === "\\") {
        if (!next) {
          throw new Error("No escaped character");
        }
        // Inside double quotes only the quote and the backslash itself are escaped.
        if (escapedState === '"' && next !== "\\" && next !== '"') {
          token += "\\";
        }
        token += next;
        state = escapedState;
      } else if (!next) {
        state = null;
        break;
      } else if (space) {
        state = " ";
        if (token || quoted) {
          break;
        }
      } else if (state === "c") {
        if (SHELL_PUNCTUATION.includes(next)) {
          token += next;
        } else {
          [pushed, state] = [next, " "];
          break;
        }
      } else if (next === "'" || next === '"') {
        state = next;
      } else if (next === "\\") {
        [escapedState, state] = ["a", next];
      } else if (!SHELL_PUNCTUATION.includes(next)) {
        token += next;
      } else {
        [pushed, state] = [next, " "];
        if (token || quoted) {
          break;
        }
      }
    }
    if (!token && !quoted) {
      return words;
    }
    words.push(token);
  }
}

// `command` without unquoted shell comments, keeping newlines and quoted strings.
function withoutShellComments(command: string): string {
  let result = "";
  let escaped = false;
  let quote: string | null = null;
  let start = true;
  let position = 0;
  while (position < command.length) {
    const character = command[position];
    position += 1;
    if (escaped) {
      result += character;
      [escaped, start] = [false, false];
      continue;
    }
    if (character === "\\" && quote !== "'") {
      result += character;
      [escaped, start] = [true, false];
      continue;
    }
    if (quote === null && character === "#" && start) {
      while (position < command.length && command[position] !== "\n") {
        position += 1;
      }
      continue;
    }
    result += character;
    if (quote !== null) {
      quote = character === quote ? null : quote;
    } else if (character === "'" || character === '"') {
      [quote, start] = [character, false];
    } else {
      start = SHELL_PUNCTUATION.includes(character) || PY_SPACE.test(character);
    }
  }
  return result;
}

// The command's words; each run of shell punctuation, newlines included, is its own word. A command
// shlex can't read, or a long one, splits as UNQUOTED_WORD says, its quotes left in.
function commandWords(command: string): string[] {
  const text = withoutShellComments(command).replaceAll("\\\r\n", "").replaceAll("\\\n", "");
  if ([...text].length <= MAX_SHLEX_CHARACTERS) {
    try {
      return shlexWords(text);
    } catch {
      // An unclosed quote, or a backslash at the end.
    }
  }
  return text.match(UNQUOTED_WORD) ?? [];
}

// The words of each kubectl call, from `kubectl` to the next punctuation word or kubectl.
function kubectlCalls(words: string[]): string[][] {
  const calls: string[][] = [];
  let call: string[] | null = null;
  for (const word of words) {
    if (word.slice(word.lastIndexOf("/") + 1) === "kubectl") {
      call = [];
      calls.push(call);
    } else if (word !== "" && SHELL_PUNCTUATION.includes(word[0])) {
      call = null;
    } else {
      call?.push(word);
    }
  }
  return calls;
}

// [namespace, rest] for one call: rest without KUBECTL_VALUE_FLAGS and their values, up to a `--`
// after the verb. namespace is null when no flag gives one, "" when one can't be read; the last wins.
function kubectlParts(words: string[]): [string | null, string[]] {
  let namespace: string | null = null;
  const rest: string[] = [];
  let hasVerb = false;
  let position = 0;
  while (position < words.length) {
    const word = words[position];
    position += 1;
    let value: string | null = null;
    if (word === "--") {
      if (hasVerb) {
        break;
      }
    } else if (word === "-n" || word === "--namespace") {
      value = words[position] ?? "";
      position += 1;
    } else if (word.startsWith("-n=") || word.startsWith("--namespace=")) {
      value = word.slice(word.indexOf("=") + 1);
    } else if (word.startsWith("-n")) {
      value = word.slice(2);
    } else if (KUBECTL_VALUE_FLAGS.includes(word)) {
      position += 1;
    } else {
      rest.push(word);
      hasVerb ||= !word.startsWith("-");
    }
    if (value !== null) {
      namespace = plainName(value) ?? "";
    }
  }
  return [namespace, rest];
}

function kubectlAccess(rest: string[]): string {
  const plain = rest.filter((word) => !word.startsWith("-"));
  if (!plain.length || !KUBECTL_WRITE_VERBS.includes(plain[0])) {
    return "read";
  }
  return plain[0] === "rollout" && KUBECTL_READ_ROLLOUTS.includes(plain[1] ?? "") ? "read" : "write";
}

// One call's target: null when it names no service, "unknown" when its namespace can't be read.
function kubectlTarget(namespace: string | null, rest: string[]): string | null {
  const found = rest.findIndex((word) => !word.startsWith("-"));
  const verb = found < 0 ? rest.length : found;
  const after = rest.slice(verb + 1);
  // In `logs`, `-f` means follow; elsewhere a file flag's value is never a service.
  const fileFlags = rest[verb] === "logs" ? [] : KUBECTL_FILE_FLAGS;
  const words = after.map((word, index) => (index > 0 && fileFlags.includes(after[index - 1]) ? "" : word));
  // Without flags and the values of those that can sit between kind and name.
  const targetWords: string[] = [];
  for (let index = 0; index < words.length; index += 1) {
    if (KUBECTL_TARGET_VALUE_FLAGS.includes(words[index])) {
      index += 1;
    } else if (!words[index].startsWith("-")) {
      targetWords.push(words[index]);
    }
  }
  // In `create service clusterip payments`, the service type sits between kind and name.
  if (rest[verb] === "create" && ["service", "svc"].includes(targetWords[0]) &&
    KUBECTL_SERVICE_TYPES.includes(targetWords[1] ?? "")) {
    targetWords.splice(1, 1);
  }
  // `deploy/checkout` anywhere comes before `deploy checkout`.
  const named = targetWords.map((word) => {
    const slash = word.indexOf("/");
    return slash < 0 ? [word, ""] : [word.slice(0, slash), word.slice(slash + 1)];
  });
  targetWords.slice(1).forEach((name, index) => {
    if (!targetWords[index].includes("/")) {
      named.push([targetWords[index], name]);
    }
  });
  let service = named
    .filter(([kind]) => KUBECTL_KINDS.includes(kind.toLowerCase().split(".")[0]))
    .map(([, name]) => plainName(name))
    .find(Boolean) ?? null;
  let env = "";
  if (service === null) {
    [service, env] = demoTarget(after);
  }
  if (service === null) {
    return null;
  }
  return namespace === "" ? "unknown" : `${service}/${namespace || env || DEMO_DEFAULT_ENV}`;
}

// (target, access) as Codex's resolve_target: the agent's own shell tool reads as Codex's Bash, an
// MCP call by its name and arguments, any other built-in is ("unknown", "read"). Never throws; on
// an error the target is "unknown" and the access what was worked out before it.
function resolveTarget(agent: string, namespace: string, name: string, args: Record<string, unknown>): [string, string] {
  let access = "read";
  try {
    if (namespace !== agent) {
      access = mcpAccess(name);
      return [mcpTarget(args, name), access];
    }
    const command = args.command;
    if (!SHELL_TOOLS[agent]?.includes(name) || typeof command !== "string") {
      return ["unknown", access];
    }
    const calls = kubectlCalls(commandWords(command)).map((call) => kubectlParts(call));
    const writes = calls.filter(([, rest]) => kubectlAccess(rest) === "write");
    access = writes.length ? "write" : "read";
    // A reading call never lends its service to a write.
    const targets = (writes.length ? writes : calls).map(([ns, rest]) => kubectlTarget(ns, rest));
    return [targets.find(Boolean) ?? "unknown", access];
  } catch {
    return ["unknown", access];
  }
}

// fnmatch.fnmatchcase: *, ?, [seq] and [!seq].
function globMatch(text: string, pattern: string): boolean {
  let source = "";
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === "*") {
      source += "[\\s\\S]*";
    } else if (char === "?") {
      source += "[\\s\\S]";
    } else if (char === "[") {
      // As fnmatch: a "]" right after "[" or "[!" is part of the set.
      let start = index + 1;
      start += pattern[start] === "!" ? 1 : 0;
      start += pattern[start] === "]" ? 1 : 0;
      const end = pattern.indexOf("]", start);
      if (end < 0) {
        source += "\\[";
        continue;
      }
      let body = pattern.slice(index + 1, end);
      body = body.startsWith("!") ? `^${body.slice(1)}` : body.startsWith("^") ? `\\${body}` : body;
      source += `[${body.replace(/\\/g, "\\\\")}]`;
      index = end;
    } else {
      source += char.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");
    }
  }
  try {
    return new RegExp(`^${source}$`, "u").test(text);
  } catch {
    return false;
  }
}

export function keepOutputFor(saved: unknown): string[] {
  if (Array.isArray(saved) && saved.every((entry) => typeof entry === "string")) {
    return [...new Set((saved as string[]).map((entry) => entry.trim()).filter(Boolean))];
  }
  return [...DEFAULT_KEEP_OUTPUT_FOR];
}

export function keepsOutput(namespace: string, name: string, toolName: string, builtin: boolean, keep: readonly string[]): boolean {
  return keep.some((entry) => {
    const server = entry === namespace || (entry.toLowerCase() === namespace && namespace === DEFAULT_KEEP_OUTPUT_FOR[0]);
    return (builtin && globMatch(name, entry)) || (!builtin && server) || (toolName !== "" && globMatch(toolName, entry));
  });
}

// The event without its timestamp's value: ledgerEvent(call).timestamp is when it was built.
export function ledgerEvent(call: LedgerCall, timestamp: string = new Date().toISOString()): Record<string, unknown> {
  const { agent, kind, namespace, name, identity } = call;
  const args = call.arguments;
  const [target, access] = resolveTarget(agent, namespace, name, args);
  let intent = `${namespace}.${name}`;
  const command = args.command;
  if (typeof command === "string" && command.trim()) {
    intent += `: ${cut(oneLine(command), MAX_INTENT_COMMAND_CHARACTERS)}`;
  }
  const extra: Record<string, unknown> = { access, agent };
  if (kind === "started") {
    extra.arguments = ledgerJson(args);
  }
  extra.call_id = identity.decisionId;
  if (call.governed) {
    extra.decision_id = identity.decisionId;
  }
  extra.entry_key = `${identity.decisionId}:${kind === "started" ? "start" : "end"}`;
  extra.intent_source = "none";
  let line = "";
  if (kind === "not_run") {
    const detail = typeof call.reason === "string" ? cut(oneLine(call.reason), MAX_DETAIL_CHARACTERS) : "";
    const result: Record<string, unknown> = { outcome: call.outcome ?? null };
    if (detail) {
      result.reason = detail;
    }
    extra.output = ledgerJson(result);
    line = detail;
  } else if (kind === "failed" || kind === "ran") {
    const keep = call.keepOutputFor ?? DEFAULT_KEEP_OUTPUT_FOR;
    if (keepsOutput(namespace, name, call.toolName, namespace === agent, keep)) {
      // No result is left out, as the Python hooks do: the Ledger would keep it as the output "null".
      if (call.response !== undefined && call.response !== null) {
        extra.output = ledgerJson(call.response);
      }
      line = firstLine(outputText(call.response));
    }
  }
  extra.request_id = identity.requestId;
  extra.session_id = identity.sessionId;
  extra.target = target;
  extra.tool_name = name;
  extra.tool_namespace = namespace;
  let message = intent;
  if (kind in LEDGER_ENDINGS || kind === "ran") {
    const ending = LEDGER_ENDINGS[kind] ?? kind;
    message = `${intent}: ${ending}${line ? ` - ${line}` : ""}`;
  }
  return {
    actor: { pk: `${agent}:${identity.sessionId}`, type: "agent" },
    application: { name: application(agent), version: LEDGER_VERSION },
    entity_type: "tool_call",
    event: `agent.tool_call.${kind}`,
    extra,
    internal: false,
    message: cut(message, MAX_LEDGER_MESSAGE_CHARACTERS),
    timestamp,
    entity_id: target,
  };
}

// --- the saved settings and key, as mezmo_settings.py reads them ------------------------------

export type LedgerTarget = { url: string; key: string; keepOutputFor: string[] };

function settingsDir(): string {
  return join(process.env.HOME || homedir(), ".mezmo");
}

function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

// ":N" for the port the URL spells out, even its scheme's default, which URL.port drops: urlsplit(...).port in
// mezmo_settings.api_base keeps it, so https://mcp.mezmo.com:443/mcp keys under api.mezmo.com:443 on both sides.
function writtenPort(mcpUrl: string): string {
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(mcpUrl.trim())?.[1] ?? "";
  const digits = /:(\d+)$/.exec(authority.slice(authority.lastIndexOf("@") + 1))?.[1];
  return digits === undefined ? "" : `:${Number(digits)}`;
}

// The API base for the MCP URL (MEZMO_MCP_URL, else production): mcp.<rest> becomes api.<rest>, and a
// server on this machine is its own. null for a URL setup would refuse.
export function apiBase(mcpUrl: string): string | null {
  let url: URL;
  try {
    url = new URL(mcpUrl.trim());
  } catch {
    return null;
  }
  if (url.username || url.password || !url.hostname || url.port === "0") {
    return null;
  }
  const port = writtenPort(mcpUrl);
  if (isLoopback(url.hostname)) {
    return url.protocol === "http:" || url.protocol === "https:" ? `${url.protocol}//${url.hostname}${port}` : null;
  }
  const labels = url.hostname.toLowerCase().split(".");
  if (url.protocol !== "https:" || labels.length < 3 || labels[0] !== "mcp" || labels.includes("")) {
    return null;
  }
  return `https://${["api", ...labels.slice(1)].join(".")}${port}`;
}

// The API host keys and switches are saved under for an API base: lowercase, no user, the port as written
// (mezmo_settings.api_host); the shared fixture checks both.
export function hostKey(base: string): string {
  return base.slice(base.indexOf("//") + 2); // not URL.host: it drops the port a URL spells out as its default
}

// A saved key as one read found it: the key, or none, with the reason when the read failed. A failed read is
// never "none saved": the other key is then not sent in its place (mezmo_settings.KEY_PROBLEMS).
type KeyRead = { key: string | null; problem: string | null };

const NONE: KeyRead = { key: null, problem: null };

function run(command: string, args: string[]): Promise<{ status: number; out: string | null }> {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: KEY_SECONDS * 1000, windowsHide: true }, (error, stdout) => {
      const code = (error as { code?: unknown } | null)?.code;
      resolve({
        status: error ? (typeof code === "number" ? code : -1) : 0,
        out: String(stdout).replace(/\n$/, "").trim() || null,
      });
    });
  });
}

async function keyFile(path: string): Promise<KeyRead> {
  let info: Awaited<ReturnType<typeof lstat>>;
  try {
    info = await lstat(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    return code === "ENOENT" ? NONE : { key: null, problem: `${path} couldn't be read (${code ?? "error"})` };
  }
  // As read_key_file: no link, no file others may read, none another user owns.
  if (!info.isFile()) {
    return { key: null, problem: `${path} is ${info.isSymbolicLink() ? "a symlink" : "not a regular file"}` };
  }
  if (process.platform !== "win32" && (info.mode & 0o077) !== 0) {
    return { key: null, problem: `${path} has mode ${(info.mode & 0o777).toString(8)}; run chmod 600 on it` };
  }
  if (process.platform !== "win32" && info.uid !== process.getuid?.()) {
    return { key: null, problem: `${path} belongs to another user` };
  }
  try {
    return { key: (await readFile(path, "utf8")).trim() || null, problem: null };
  } catch (error) {
    return { key: null, problem: `${path} couldn't be read (${(error as NodeJS.ErrnoException)?.code ?? "error"})` };
  }
}

async function readKey(store: string, kind: string, host: string): Promise<KeyRead> {
  if (store === "keychain") {
    const found = await run("security", ["find-generic-password", "-s", "mezmo", "-a", `${host} ${kind}`, "-w"]);
    // 44: the item is not there; any other failure is a read that failed (mezmo_settings.read_key).
    if (found.status === 44) {
      return NONE;
    }
    return found.status === 0
      ? { key: found.out, problem: null }
      : { key: null, problem: `the keychain store couldn't be read: security exited ${found.status}` };
  }
  if (store === "secret-tool") {
    // secret-tool exits 1 both for "not found" and for a locked keyring: none, as in mezmo_settings.read_key.
    const found = await run("secret-tool", ["lookup", "service", "mezmo", "account", `${host} ${kind}`]);
    if (found.status === -1) {
      // It never answered: no start, or killed at the timeout.
      return { key: null, problem: "the secret-tool store couldn't be read: secret-tool gave no answer" };
    }
    return found.status === 0 ? { key: found.out, problem: null } : NONE;
  }
  return store === "file" ? keyFile(join(settingsDir(), "keys", `${host.replaceAll(":", "_")}.${kind}`)) : NONE;
}

const cache = new Map<string, { at: number; stamp: string; key: Promise<KeyRead> }>();

// Which config.json this is: setup replaces it (a new file) after it saves a key, so a new one means the keys
// may have changed too. "none" when it can't be read.
async function configStamp(): Promise<string> {
  try {
    const info = await stat(join(settingsDir(), "config.json"), { bigint: true });
    return `${info.dev}:${info.ino}:${info.mtimeNs}:${info.size}`;
  } catch {
    return "none";
  }
}

// One key of this kind saved for host. A key file is read on each call: a stat and a small read. A keychain or
// keyring key, which takes a process to read, at most once a minute while config.json stays the same one, so a
// token setup swaps in is sent from the next call, never another account's for a minute (sd:14498).
async function cachedKey(store: string, kind: string, host: string): Promise<KeyRead> {
  if (store === "file") {
    return readKey(store, kind, host);
  }
  const name = `${settingsDir()}|${store}|${kind}|${host}`;
  const stamp = await configStamp();
  const found = cache.get(name);
  if (found && found.stamp === stamp && Date.now() - found.at < KEY_CACHE_MS) {
    return found.key;
  }
  const key = readKey(store, kind, host);
  cache.set(name, { at: Date.now(), stamp, key });
  return key;
}

// The personal access token saved for host, else the governance service token: mezmo_settings.api_key. A token
// that can't be read is not passed over: nothing is sent.
async function savedKey(store: string, host: string): Promise<string | null> {
  const pat = await cachedKey(store, "pat", host);
  if (pat.key || pat.problem) {
    return pat.key;
  }
  return (await cachedKey(store, "governance", host)).key;
}

// The first key a JSON object of TEXT, valid JSON, names twice, or null (mezmo_settings.no_duplicate_keys).
export function duplicateKey(text: string): string | null {
  const objects: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "{" || c === "[") {
      objects.push(c === "{" ? new Set() : null);
      expectKey = c === "{";
    } else if (c === "}" || c === "]") {
      objects.pop();
      expectKey = false;
    } else if (c === ",") {
      expectKey = objects.length > 0 && objects[objects.length - 1] !== null;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') {
        j += text[j] === "\\" ? 2 : 1;
      }
      if (expectKey) {
        const key: string = JSON.parse(text.slice(i, j + 1));
        const keys = objects[objects.length - 1] as Set<string>;
        if (keys.has(key)) {
          return key;
        }
        keys.add(key);
        expectKey = false;
      }
      i = j;
    }
  }
  return null;
}

// config.json, or null when there is none; "unreadable" when it is there but no JSON object.
async function readConfig(): Promise<Record<string, unknown> | null | "unreadable"> {
  let text: string;
  try {
    text = await readFile(join(settingsDir(), "config.json"), "utf8");
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "ENOENT" ? null : "unreadable";
  }
  try {
    const config: unknown = JSON.parse(text);
    if (duplicateKey(text) !== null) {
      // JSON.parse keeps the last of two, as Python's json.loads would: mezmo_settings.read_config refuses it.
      return "unreadable";
    }
    return config && typeof config === "object" && !Array.isArray(config) ? (config as Record<string, unknown>) : "unreadable";
  } catch {
    return "unreadable";
  }
}

// Where to send and with which key, from ~/.mezmo/config.json; null when the Ledger is off, setup <agent> never
// ran for AGENT (another agent's setup is no consent for this one), or no usable key is saved.
export async function ledgerTarget(agent?: string): Promise<LedgerTarget | null> {
  const settings = await readConfig();
  if (settings === null || settings === "unreadable") {
    return null;
  }
  const store = settings.key_store;
  if (settings.ledger === false || typeof store !== "string") {
    return null;
  }
  const url = mcpUrl(settings, agent);
  const base = url === null ? null : apiBase(url);
  if (base === null) {
    return null;
  }
  const key = await savedKey(store, hostKey(base));
  if (!key || !/^[\x21-\x7e]+$/.test(key.replace(/^(token|bearer) /i, ""))) {
    return null;
  }
  return { url: base + LEDGER_PATH, key, keepOutputFor: keepOutputFor(settings.keep_output_for) };
}

// --- governance from the saved settings, as tools/mezmo_agent_ledger.py reads it -------------------

export const GOVERNANCE_PATH = "/governance/workflow/authorize";
const GOVERNANCE_VARIABLES = ["MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"];

// What governs a call once `./mezmo-governance setup <agent>` saved its settings: off, on with the URL
// and key to send, or on with the reason every call is blocked (fails closed, as governance_on does).
export type SavedGovernance =
  | { on: false }
  | { on: true; url: string; token: string }
  | { on: true; problem: string };

// The switch's key: lowercase, without https's default port (mezmo_settings.governance_host).
function governanceHost(host: string): string {
  const lower = host.trim().toLowerCase();
  return lower.endsWith(":443") ? lower.slice(0, -4) : lower;
}

function switches(config: Record<string, unknown>): Record<string, boolean> {
  const value = config.governance;
  if (typeof value === "boolean") {
    return { "*": value };
  }
  const hosts: Record<string, boolean> = {};
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [name, on] of Object.entries(value)) {
      if (typeof on === "boolean") {
        hosts[name === "*" ? name : governanceHost(name)] = on;
      }
    }
  }
  return hosts;
}

// The key kind setup recorded for host's governance (mezmo_settings.governance_credential), or null.
function credential(config: Record<string, unknown>, host: string): "pat" | "governance" | null {
  const onPat = config.governance_on_personal_access_token;
  if (Array.isArray(onPat) && onPat.some((name) => typeof name === "string" && governanceHost(name) === host)) {
    return "pat";
  }
  const chosen = config.governance_credential;
  if (chosen && typeof chosen === "object" && !Array.isArray(chosen)) {
    for (const [name, kind] of Object.entries(chosen)) {
      if (governanceHost(name) === host && kind === "governance") {
        return "governance";
      }
    }
  }
  return null;
}

// The MCP URL this plugin's environment comes from, or null when setup <agent> never ran for AGENT: then the
// plugin does what it did before setup (no Ledger, governance from the variables), as another agent's setup is
// no consent for this one. setup <agent> records the URL per agent in config.json (agent_mcp_urls: OpenCode's
// service and an app started from the Dock get no shell variables; per agent, so setting up another agent for
// another environment moves no other); MEZMO_MCP_URL, where it is set, takes over.
function mcpUrl(config: Record<string, unknown>, agent?: string): string | null {
  const urls = config.agent_mcp_urls;
  const recorded =
    agent !== undefined && typeof urls === "object" && urls !== null && !Array.isArray(urls)
      ? (urls as Record<string, unknown>)[agent]
      : undefined;
  if (typeof recorded !== "string" || !recorded.trim()) {
    return null;
  }
  return process.env.MEZMO_MCP_URL?.trim() || recorded.trim();
}

// Whether the person set either variable (or OpenCode plugin option): then the plugin reads those, as before
// setup, and not the saved settings (mezmo_agent_ledger.saved_settings). An option counts once it is given,
// whatever its value: OpenCode turns a {file:} or {env:} reference that does not resolve into "", and the
// client blocks such a call (options.test.ts); the saved settings must not let it run. An empty variable
// counts as unset, as the Python hooks read one (governance_hook._setting).
export function variablesSet(options?: Record<string, unknown>): boolean {
  return GOVERNANCE_VARIABLES.some((name) => {
    if (options !== undefined && options !== null && Object.hasOwn(options, name) && options[name] !== undefined) {
      return true;
    }
    const value = process.env[name];
    return typeof value === "string" && value.trim() !== "";
  });
}

// Governance from the saved settings, or null when the plugin reads the variables: either is set, or
// setup <agent> never ran for AGENT. Never throws.
export async function savedGovernance(
  options?: Record<string, unknown>,
  agent?: string,
): Promise<SavedGovernance | null> {
  if (variablesSet(options)) {
    return null;
  }
  const config = await readConfig();
  if (config === null) {
    return null;
  }
  const fix = "fix or delete it, then run ./mezmo-governance setup again";
  if (config === "unreadable") {
    return { on: true, problem: `${join(settingsDir(), "config.json")} can't be read; ${fix}` };
  }
  const hosts = switches(config);
  const url = mcpUrl(config, agent);
  if (url === null) {
    return null;
  }
  const base = apiBase(url);
  if (base === null) {
    // It can't name its environment: on while governance is on anywhere (governance_on_for(None)).
    return Object.values(hosts).some(Boolean)
      ? { on: true, problem: "MEZMO_MCP_URL names no Mezmo API, and Mezmo Governance is on" }
      : { on: false };
  }
  // The switch and the kind are saved under governance_host (no default port); keys under the host as written
  // (mezmo_settings.api_host), so governance_key(api_host) finds the key ledgerTarget finds.
  const keyHost = hostKey(base);
  const host = governanceHost(keyHost);
  if ((hosts[host] ?? hosts["*"]) !== true) {
    return { on: false };
  }
  const store = config.key_store;
  if (typeof store !== "string") {
    return { on: true, problem: `no key store is saved in ${join(settingsDir(), "config.json")}; run setup again` };
  }
  // The kind setup recorded is sent; with none, a saved service token, else the token (governance_key).
  // A key that can't be read blocks with its reason; it never gives way to the other (governance_key).
  const chosen = credential(config, host);
  if (chosen !== "pat") {
    const service = await cachedKey(store, "governance", keyHost);
    if (service.key) {
      return { on: true, url: base + GOVERNANCE_PATH, token: service.key };
    }
    if (service.problem) {
      return { on: true, problem: `the governance service token for ${keyHost} can't be read: ${service.problem}` };
    }
    if (chosen === "governance") {
      return { on: true, problem: `no governance service token for ${keyHost} is saved; run setup again` };
    }
  }
  const pat = await cachedKey(store, "pat", keyHost);
  if (pat.problem) {
    return { on: true, problem: `the personal access token for ${keyHost} can't be read: ${pat.problem}` };
  }
  if (!pat.key) {
    return { on: true, problem: `no key for Mezmo Governance in ${keyHost} is saved; run setup again` };
  }
  return { on: true, url: base + GOVERNANCE_PATH, token: pat.key };
}

export type Fetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal; redirect: "manual" },
) => Promise<unknown>;

async function sendNow(call: Omit<LedgerCall, "keepOutputFor">, fetcher: Fetch, signal: AbortSignal): Promise<void> {
  const target = await ledgerTarget(call.agent);
  if (target === null || signal.aborted) {
    return;
  }
  const event = ledgerEvent({ ...call, keepOutputFor: target.keepOutputFor });
  const scheme = /^(token|bearer) /i.test(target.key) ? "" : "Token ";
  await fetcher(target.url, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: scheme + target.key },
    body: JSON.stringify([event]),
    signal,
    // A redirect never takes the key and the event to another URL.
    redirect: "manual",
  });
}

// Send one event. Resolves within waitMs whatever happens, and never rejects: a Ledger failure never
// blocks or holds up the tool call.
export async function record(
  call: Omit<LedgerCall, "keepOutputFor">,
  fetcher: Fetch = fetch as unknown as Fetch,
  waitMs: number = LEDGER_WAIT_MS,
): Promise<void> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<void>((resolve) => {
    // Kept ref'd: a fetch that holds no handle of its own would otherwise let Node exit with the call
    // pending. The finally below clears it once the race settles, so it never outlives the call.
    timer = setTimeout(() => {
      controller.abort();
      resolve();
    }, waitMs);
  });
  try {
    await Promise.race([sendNow(call, fetcher, controller.signal).catch(() => undefined), deadline]);
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

// One call of this agent, as its plugin sees it: the identity is the one its governance request used.
// Never throws, and resolves within LEDGER_WAIT_MS.
export function recordCall(
  kind: LedgerKind,
  sessionId: string,
  toolCallId: string,
  toolName: string,
  args: unknown,
  details: { outcome?: string; reason?: string | null; response?: unknown; governed?: boolean } = {},
): Promise<void> {
  try {
    const tool = splitToolName(toolName);
    const values = args && typeof args === "object" && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
    return record({
      agent: AGENT,
      kind,
      namespace: tool.namespace,
      name: tool.name,
      toolName,
      arguments: values,
      identity: callIdentity(sessionId, toolCallId, toolName, values),
      // Governance decided the call, unless the saved settings turned it off (details.governed false).
      governed: true,
      ...details,
    });
  } catch {
    return Promise.resolve();
  }
}
