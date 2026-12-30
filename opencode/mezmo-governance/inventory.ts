// Sends Mezmo an agent's bill of materials (AgBOM): its MCP servers and the tools each one lists.
//
// The twin of mezmo_inventory.py, and the same file in pi, opencode, mastra and claude-agent-sdk/typescript: change them
// together. It never starts a program, sends a credential to Mezmo or throws from sync().

import { createHash } from "node:crypto";
import { closeSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { homedir, hostname, userInfo } from "node:os";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { unescape } from "node:querystring";

import { authorizationHeader, authorizeUrl, normalizedToolName } from "./client.ts";

const AGBOM_VERSION = "0.1.0";
const IDENTITY_SPEC = 1;
const CLIENT_INFO = { name: "mezmo-inventory", version: "1.0.0" };
const AUTHORIZE_PATH = "/governance/workflow/authorize";
const AGENT_PATH = "/v3/governance/agent";

// What Mezmo takes in one request.
const MAX_TOOLS = 1000;
const MAX_NAME = 512;
const MAX_VERSION = 255;
const MAX_URL = 2048;
const MAX_DESCRIPTION = 8192;
const MAX_BODY = 1_000_000;

const RESEND_SECONDS = 24 * 60 * 60;
const MEZMO_MS = 15_000;
const SERVER_MS = 10_000;
const SERVERS_AT_ONCE = 16;
const MAX_REPLY = 10 * 1024 * 1024;
const MAX_PAGES = 50;
// A sync that crashed leaves its lock behind; none runs this long.
const STALE_LOCK_MS = 10 * 60 * 1000;

type Json = Record<string, unknown>;
type Digest = { algorithm: "sha-256"; value: string };

/** One MCP server of an agent. `name` is the label its tool calls carry as tool_namespace. */
export type InventoryServer = {
  name: string;
  transport?: string;
  url?: string;
  /** Sent to the server itself when it is asked for its tools, and never to Mezmo. */
  headers?: Record<string, string>;
  command?: string;
  args?: readonly string[];
  env?: Record<string, string | undefined>;
  auth?: string;
  status?: string;
  evidence?: string;
  /** The tool objects of its tools/list reply. */
  tools?: readonly unknown[];
  serverInfo?: unknown;
  protocolVersion?: string;
  /** False when it must not be contacted. */
  ask?: boolean;
  /** Text to mask in the URL's path, such as a key the configuration put there. */
  secrets?: readonly string[];
};

export type SyncOutcome = {
  result: "sent" | "unchanged" | "none" | "refused" | "busy" | "failed";
  reason?: string;
  status?: number;
  servers?: number;
  tools?: number;
  /** How many servers were sent. */
  sent?: number;
};

export type Http = (method: string, url: string, payload: Json, authorization: string) => Promise<{ status: number; body: Json }>;

/** Where an AgBOM goes: the agent's instance id (or agent id), its own Mezmo key, and the API's address. */
export type Target = { instanceId: string; credential: string; base: string };

/** What a call can say of a server: the server, and the digest of each tool by the name calls carry. A digest is
 * undefined where two tools share a name, and `tools` when they are unknown. */
export type CallRecord = { server: Json; tools?: Map<string, string | undefined> };

/** The servers a sync has found, by label, for the authorize calls to their tools. */
export type Known = Map<string, CallRecord>;

/** `known`, when given, gets what callFields() reads. */
export type SyncOptions = Target & { background?: boolean; force?: boolean; http?: Http; known?: Known };

/** Why something can't be read or sent. The text never holds a key or a header. */
export class InventoryError extends Error {}

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// --- digests: RFC 8785 JSON, then SHA-256 ---------------------------------------------------------

function whole(text: string): string {
  if (/\p{Surrogate}/u.test(text)) {
    throw new InventoryError("text holds half of a surrogate pair");
  }
  return text;
}

/** `value` as RFC 8785 canonical JSON. Throws InventoryError for what JSON can't carry. */
export function canonical(value: unknown): string {
  if (value === null || typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(whole(value));
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new InventoryError("a number is not finite");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  if (isObject(value)) {
    // The default sort is by UTF-16 code unit, as the RFC asks.
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(whole(key))}:${canonical(value[key])}`).join(",")}}`;
  }
  throw new InventoryError(`${typeof value} is not JSON`);
}

export function digest(value: unknown): string {
  return createHash("sha256").update(canonical(value), "utf8").digest("hex");
}

const DEFINITION_FIELDS = [
  ["title", "title"],
  ["description", "description"],
  ["input_schema", "inputSchema"],
  ["output_schema", "outputSchema"],
  ["annotations", "annotations"],
] as const;

/** What an MCP tool's digest covers: its definition as the server sent it, without its name. */
export function toolDefinition(tool: Json): Json {
  const definition: Json = {};
  for (const [ours, theirs] of DEFINITION_FIELDS) {
    if (tool[theirs] !== undefined && tool[theirs] !== null) {
      definition[ours] = tool[theirs];
    }
  }
  return definition;
}

function compare(a: string, b: string): number {
  return a < b ? -1 : Number(a > b);
}

/** The digest of a server's whole listing, from each tool's normalized name and its digest. */
export function listingDigest(tools: Iterable<readonly [string, string]>): string {
  return digest([...tools].sort((a, b) => compare(a[0], b[0]) || compare(a[1], b[1])));
}

function wrapped(value: string): Digest {
  return { algorithm: "sha-256", value };
}

function length(text: string): number {
  return [...text].length;
}

type Listed = { digest: string; definition: Json };
/** What a server listed, by its own tool names. Two of them can share one normalized name. */
export type Listing = Map<string, Listed>;

/** The tools a server listed, or undefined when the listing can't be reported whole. A listing is one fact: leaving
 * out a tool Mezmo can't take would report a listing the server never gave. */
export function readListing(tools: unknown): Listing | undefined {
  if (!Array.isArray(tools) || tools.length > MAX_TOOLS) {
    return undefined;
  }
  const listing: Listing = new Map();
  try {
    for (const tool of tools) {
      const name = isObject(tool) ? tool.name : undefined;
      if (typeof name !== "string" || name === "" || length(name) > MAX_NAME || listing.has(name)) {
        return undefined;
      }
      whole(name);
      const definition = toolDefinition(tool);
      listing.set(name, { digest: digest(definition), definition });
    }
  } catch {
    return undefined;
  }
  return listing;
}

// --- what a configuration may say about a server (ADR-101) ----------------------------------------

const KEY_CHAR = "[A-Za-z0-9_=+-]";
// A hex key or digest, a base64 SHA-256 or longer, or 24 characters with both cases and a digit, as in a JWT.
const SECRET = new RegExp(
  "[0-9A-Fa-f]{32,}|[A-Za-z0-9+/]{43}=" +
    `|(?<!${KEY_CHAR})(?=${KEY_CHAR}*[a-z])(?=${KEY_CHAR}*[A-Z])(?=${KEY_CHAR}*[0-9])${KEY_CHAR}{24,}`,
);

/** Whether a URL path segment holds what looks like a credential. */
export function looksSecret(segment: string): boolean {
  return SECRET.test(unescape(segment));
}

/** `url` without its user name, password, query and fragment, and with a path segment that holds what looks like a
 * credential, or one of `secrets`, replaced by *. Undefined when it is not a URL Mezmo can take. */
export function redactUrl(url: unknown, secrets: Iterable<string> = []): string | undefined {
  if (typeof url !== "string") {
    return undefined;
  }
  const trimmed = url.replace(/^[\0-\x20]+/, "").replace(/[\0-\x20]+$/, "");
  const found = /^(https?):\/\/([^/?#]*)([^?#]*)/i.exec(trimmed);
  if (!found || /[\0-\x20\x7f\\]/.test(trimmed)) {
    return undefined;
  }
  const host = found[2].slice(found[2].lastIndexOf("@") + 1);
  const known = [...secrets].filter(Boolean);
  const path = found[3]
    .split("/")
    .map((part) => (looksSecret(part) || known.some((secret) => part.includes(secret)) ? "*" : part))
    .join("/");
  const redacted = `${found[1]}://${host}${path}`;
  return host && length(redacted) <= MAX_URL ? redacted : undefined;
}

const NPM_NAME = "(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*";
const PACKAGE_SHAPES = {
  npm: new RegExp(`^(?:(?:${NPM_NAME}@npm:)?${NPM_NAME}(?:@[A-Za-z0-9._+~^<>=|*-]+)?)$`, "i"),
  pypi: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._,-]+\])?(?:(?:@|[=<>!~]=?=?)[A-Za-z0-9._+!*-]+)?$/,
  nuget: /^[A-Za-z0-9_][A-Za-z0-9._-]*(?:@[A-Za-z0-9._+*-]+)?$/,
  oci: /^(?:[a-z0-9.-]+(?::[0-9]+)?\/)?[a-z0-9]+(?:[._/-]+[a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9._-]*)?(?:@sha256:[a-f0-9]{64})?$/,
};

type Launcher = {
  type: keyof typeof PACKAGE_SHAPES;
  package?: string[];
  version?: string[];
  registry?: string[];
  value?: string[];
  boolean?: string[];
  registryEnv?: string[];
  optionsAfter?: boolean;
};

const words = (text: string): string[] => text.split(" ");
const NPX: Launcher = {
  type: "npm",
  package: words("-p --package"),
  registry: ["--registry"],
  value: words("--cache --prefix --loglevel"),
  boolean: words("-y --yes -q --quiet --silent --prefer-offline --prefer-online --offline"),
  registryEnv: words("npm_config_registry NPM_CONFIG_REGISTRY"),
};
const UVX: Launcher = {
  type: "pypi",
  package: ["--from"],
  registry: words("--index --index-url -i --default-index --extra-index-url -f --find-links"),
  value: words("-p --python --with --directory --project --cache-dir --prerelease --resolution"),
  boolean: words("-q --quiet -v --verbose -n --no-cache --isolated --refresh --offline --native-tls --no-progress --no-config --no-index"),
  registryEnv: words("UV_INDEX UV_INDEX_URL UV_DEFAULT_INDEX UV_EXTRA_INDEX_URL UV_FIND_LINKS"),
};
const BUNX: Launcher = {
  type: "npm",
  package: words("-p --package"),
  registry: ["--registry"],
  boolean: words("--bun --no-install --silent --verbose"),
  registryEnv: words("npm_config_registry NPM_CONFIG_REGISTRY BUN_CONFIG_REGISTRY"),
};
const PNPM: Launcher = {
  type: "npm",
  package: ["--package"],
  registry: ["--registry"],
  boolean: words("-s --silent -c --shell-mode"),
  registryEnv: NPX.registryEnv,
};
const DNX: Launcher = {
  type: "nuget",
  version: ["--version"],
  registry: words("--source -s --add-source --configfile"),
  value: words("--verbosity -v --framework"),
  boolean: words(
    "-y --yes --prerelease --interactive --allow-roll-forward --no-http-cache --ignore-failed-sources --disable-parallel",
  ),
  optionsAfter: true,
};
const DOCKER: Launcher = {
  type: "oci",
  value: words(
    "-e --env --env-file -p --publish -v --volume --mount --name --network --net -w --workdir -u --user --entrypoint " +
      "--platform --pull -l --label -m --memory --cpus --add-host -h --hostname --cap-add --cap-drop --security-opt --tmpfs " +
      "--gpus --restart --ulimit --shm-size --pids-limit --log-driver --log-opt --dns",
  ),
  boolean: words("-i --interactive -t --tty --rm --init --read-only --privileged -q --quiet"),
};
const LAUNCHERS: [string[], Launcher][] = [
  [["npx"], NPX],
  [["bunx"], BUNX],
  [["bun", "x"], BUNX],
  [["pnpm", "dlx"], PNPM],
  [["pnpx"], PNPM],
  [
    ["yarn", "dlx"],
    {
      type: "npm",
      package: words("-p --package"),
      boolean: words("-q --quiet"),
      registryEnv: ["YARN_NPM_REGISTRY_SERVER"],
    },
  ],
  [["uvx"], UVX],
  [["uv", "tool", "run"], UVX],
  [
    ["pipx", "run"],
    {
      type: "pypi",
      package: ["--spec"],
      registry: words("--index-url -i --pip-args"),
      value: ["--python"],
      boolean: words("--no-cache -q --quiet -v --verbose --system-site-packages"),
      registryEnv: words("PIP_INDEX_URL PIP_EXTRA_INDEX_URL"),
    },
  ],
  [["dnx"], DNX],
  [["dotnet", "dnx"], DNX],
  [["docker", "run"], DOCKER],
  [["podman", "run"], DOCKER],
];

const VERSION_SHAPE = /^[A-Za-z0-9._+*[\](),-]{1,255}$/;

const SHELLS = ["sh", "bash", "dash", "zsh"];
const SHELL_COMMAND = /^-[a-z]*c$/;
const SHELL_SYNTAX = /[;&|<>()$`]/;
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

function programOf(command: string): string {
  return (command.trim().split(/[/\\]/).at(-1) ?? "").toLowerCase().replace(/\.(?:exe|cmd|bat)$/, "");
}

/** The words of a shell command, split as Python's shlex.split does, or undefined when a quote is left open. */
function shellWords(text: string): string[] | undefined {
  const words: string[] = [];
  let word: string | undefined;
  let quote = "";
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    const next = text[index + 1];
    if (char === "\\" && quote !== "'" && (!quote || next === quote || next === "\\")) {
      if (next === undefined) {
        return undefined;
      }
      word = (word ?? "") + next;
      index += 1;
    } else if (quote ? char === quote : char === "'" || char === '"') {
      quote = quote ? "" : char;
      word ??= "";
    } else if (!quote && /[ \t\r\n]/.test(char)) {
      if (word !== undefined) {
        words.push(word);
      }
      word = undefined;
    } else {
      word = (word ?? "") + char;
    }
  }
  if (quote) {
    return undefined;
  }
  return word === undefined ? words : [...words, word];
}

/** The command that `env`, `cmd /c` or a shell's `-c` runs, with its arguments and the variables set for it. A command
 * that is none of those is returned as it is. */
function unwrapped(command: string, args: unknown, env: unknown): { command: string; args: string[]; env: Json } {
  let words = [command, ...(Array.isArray(args) ? args.filter((word): word is string => typeof word === "string") : [])];
  const variables: Json = isObject(env) ? { ...env } : {};
  while (words.length > 0) {
    const program = programOf(words[0]);
    if (program === "env") {
      words = words.slice(1);
    } else if (program === "cmd" && words[1]?.toLowerCase() === "/c") {
      words = words.slice(2);
    } else if (SHELLS.includes(program)) {
      let at = 1;
      while (words[at]?.startsWith("-") && !SHELL_COMMAND.test(words[at])) {
        at += 1;
      }
      const script = SHELL_COMMAND.test(words[at] ?? "") ? words[at + 1] : undefined;
      const inner = script === undefined || /[\r\n]/.test(script.trim()) ? undefined : shellWords(script);
      if (!inner) {
        break;
      }
      words = inner;
    } else {
      break;
    }
    while (words.length > 0 && (words[0] === "exec" || ASSIGNMENT.test(words[0]))) {
      const [name] = words[0].split("=", 1);
      variables[name] = words[0].slice(name.length + 1);
      words = words.slice(1);
    }
  }
  return { command: words[0] ?? "", args: words.slice(1), env: variables };
}

/** What a stdio server's command says about the package it runs: the program's name alone, unless every word up to the
 * package is one the launcher's grammar knows. The arguments themselves are never returned. */
export function readLaunch(command: unknown, args: unknown = [], env: unknown = {}): Record<string, string> | undefined {
  if (typeof command !== "string") {
    return undefined;
  }
  const executable = programOf(command);
  // A command holding its own arguments is one program name to the host, and could hold a key.
  if (!executable || length(executable) > MAX_NAME || /\s/.test(executable)) {
    return undefined;
  }
  const inner = unwrapped(command, args, env);
  const program = programOf(inner.command);
  for (const [prefix, launcher] of LAUNCHERS) {
    if (prefix[0] === program && prefix.slice(1).every((word, index) => inner.args[index] === word)) {
      const found = readPackage(launcher, inner.args.slice(prefix.length - 1), inner.env);
      // What a wrapper runs can end in the shell's own syntax: `npx pkg@1; other`.
      if (found.package && (program === executable || !SHELL_SYNTAX.test(found.package))) {
        return { executable: program, ...found };
      }
    }
  }
  return { executable };
}

function readPackage(launcher: Launcher, given: string[], env: Json): Record<string, string> {
  let name: string | undefined;
  let version: string | undefined;
  let custom = (launcher.registryEnv ?? []).some((key) => Boolean(env[key]));
  let named = false;
  const has = (list: string[] | undefined, option: string) => Boolean(list?.includes(option));
  for (let index = 0; index < given.length; ) {
    const word = given[index];
    index += 1;
    if (word === "--") {
      name ??= given[index];
      break;
    }
    if (!word.startsWith("-") || word === "-") {
      if (name === undefined) {
        name = word;
        if (!launcher.optionsAfter) {
          break;
        }
        continue;
      }
      if (named) {
        break; // The package came from an option, so this is the program it runs.
      }
      return {};
    }
    const equals = word.indexOf("=");
    const option = equals < 0 ? word : word.slice(0, equals);
    if (has(launcher.boolean, option) && equals < 0) {
      continue;
    }
    if (/^-[A-Za-z]{2,}$/.test(word) && [...word.slice(1)].every((letter) => has(launcher.boolean, `-${letter}`))) {
      continue;
    }
    const known = [launcher.package, launcher.version, launcher.registry, launcher.value].some((list) => has(list, option));
    if (!known || (equals < 0 && index >= given.length)) {
      return {};
    }
    const value = equals < 0 ? given[index] : word.slice(equals + 1);
    index += equals < 0 ? 1 : 0;
    if (has(launcher.package, option)) {
      if (name !== undefined) {
        return {};
      }
      name = value;
      named = true;
    } else if (has(launcher.version, option)) {
      version = value;
    } else if (has(launcher.registry, option)) {
      custom = true;
    }
  }
  if (name === undefined || length(name) > MAX_NAME || !PACKAGE_SHAPES[launcher.type].test(name)) {
    return {};
  }
  if (version !== undefined && !VERSION_SHAPE.test(version)) {
    return {};
  }
  return {
    type: launcher.type,
    package: name,
    ...(version === undefined ? {} : { version }),
    ...(custom ? { registry: "custom" } : {}),
  };
}

/** The version of its package npx last ran, which is the real one behind `pkg@latest` or no version at all. npx keeps
 * each spec it was given in a folder of its cache named by the spec's hash. Nothing is started or looked up. */
export function installedVersion(
  launch: Record<string, string>,
  command: unknown,
  args: unknown = [],
  env: unknown = {},
): string | undefined {
  const name = launch.package;
  if (launch.executable !== "npx" || !name) {
    return undefined;
  }
  const inner = unwrapped(String(command), args, env);
  if (inner.args.some((word) => ["--cache", "--prefix"].includes(word.split("=")[0]))) {
    return undefined; // Another cache than the one read here.
  }
  const local = process.platform === "win32" ? process.env.LOCALAPPDATA : undefined;
  const cache =
    String(inner.env.npm_config_cache || inner.env.NPM_CONFIG_CACHE || "") || process.env.npm_config_cache || process.env.NPM_CONFIG_CACHE ||
    (local ? join(local, "npm-cache") : join(process.env.HOME || homedir(), ".npm"));
  const folder = createHash("sha512").update(name).digest("hex").slice(0, 16);
  const path = join(cache, "_npx", folder, "node_modules", name.replace(/(?<=.)@.*$/, ""), "package.json");
  try {
    const version: unknown = (JSON.parse(readFileSync(path, "utf8")) as Json | null)?.version;
    return typeof version === "string" && VERSION_SHAPE.test(version) ? version : undefined;
  } catch {
    return undefined;
  }
}

// --- HTTP -----------------------------------------------------------------------------------------

type Exchange = {
  method: string;
  headers: Record<string, string>;
  body?: string;
  deadline: number;
  /** Whether the app may exit while this is under way. */
  background: boolean;
  /** Reads a 2xx reply. It gets the text so far, and returns a value to stop there. */
  read?: (text: string, ended: boolean, headers: IncomingHttpHeaders) => unknown;
};

/** One request on a connection of its own, following no redirect. */
function exchange(url: string, options: Exchange): Promise<{ status: number; headers: IncomingHttpHeaders; value?: unknown }> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const send = target.protocol === "https:" ? httpsRequest : httpRequest;
    let request: ClientRequest | undefined;
    const finish = (settle: () => void) => {
      clearTimeout(timer);
      settle();
      request?.destroy();
    };
    const fail = (error: Error) => finish(() => reject(error));
    const left = Math.max(1, options.deadline - Date.now());
    const timer = setTimeout(() => fail(new InventoryError("the server took too long")), left);
    if (options.background) {
      timer.unref?.();
    }
    const receive = (response: IncomingMessage) => {
      const status = response.statusCode ?? 0;
      const done = (value?: unknown) => finish(() => resolve({ status, headers: response.headers, value }));
      if (!options.read || status < 200 || status > 299) {
        done();
        return;
      }
      let text = "";
      let size = 0;
      const take = (ended: boolean) => {
        try {
          const value = options.read?.(text, ended, response.headers);
          if (value !== undefined || ended) {
            done(value);
          }
        } catch (error) {
          fail(error as Error);
        }
      };
      response.setEncoding("utf8");
      response.on("data", (chunk: string) => {
        text += chunk;
        size += Buffer.byteLength(chunk);
        if (size > MAX_REPLY) {
          fail(new InventoryError("the reply is too large"));
          return;
        }
        take(false);
      });
      response.on("end", () => take(true));
      response.on("error", fail);
      response.on("aborted", () => fail(new InventoryError("the reply was cut short")));
    };
    try {
      const length = options.body === undefined ? {} : { "Content-Length": String(Buffer.byteLength(options.body)) };
      request = send(target, { method: options.method, headers: { ...options.headers, ...length }, agent: false }, receive);
    } catch (error) {
      fail(error as Error);
      return;
    }
    request.on("error", fail);
    if (options.background) {
      request.on("socket", (socket) => socket.unref?.());
    }
    request.end(options.body);
  });
}

// --- asking a Streamable HTTP server for its tools ------------------------------------------------

const LEGACY_PROTOCOL = "2025-06-18";
// The revision with no handshake: a server that refuses initialize may speak only this one.
const STATELESS_PROTOCOL = "2026-07-28";

class Refused extends InventoryError {
  status: number;
  oauth: boolean;
  constructor(status: number, oauth: boolean) {
    super(`HTTP ${status}`);
    this.status = status;
    this.oauth = oauth;
  }
}

class RpcError extends InventoryError {}

/** What a server said when asked. */
export type Answer = Pick<InventoryServer, "status" | "evidence" | "tools" | "serverInfo" | "protocolVersion" | "auth">;

/** One short conversation with a Streamable HTTP MCP server. It only ever lists tools. */
class McpSession {
  url: string;
  headers: Record<string, string>;
  deadline: number;
  background: boolean;
  nextId = 0;

  constructor(url: string, headers: Record<string, string>, ms: number, background: boolean) {
    const target = new URL(url);
    if (target.username || target.password) {
      // The host decides what a user name in a URL means: don't guess.
      throw new InventoryError("the URL holds a user name");
    }
    this.url = url;
    this.headers = { ...headers };
    this.deadline = Date.now() + ms;
    this.background = background;
  }

  async open(method: string, body?: string, read?: Exchange["read"]) {
    const headers = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "User-Agent": "mezmo-inventory",
      ...this.headers,
    };
    for (let hop = 0; hop < 4; hop += 1) {
      const reply = await exchange(this.url, { method, headers, body, read, deadline: this.deadline, background: this.background });
      if (reply.status >= 200 && reply.status <= 299) {
        return reply;
      }
      const target = new URL(reply.headers.location ?? "", this.url);
      // Followed only on the same server, so its headers go nowhere the host didn't send them.
      if ([307, 308].includes(reply.status) && target.href !== new URL(this.url).href && target.origin === new URL(this.url).origin) {
        this.url = target.href;
        continue;
      }
      throw new Refused(reply.status, (reply.headers["www-authenticate"] ?? "").includes("resource_metadata"));
    }
    throw new InventoryError("too many redirects");
  }

  async request(method: string, params: Json): Promise<Json> {
    this.nextId += 1;
    const id = this.nextId;
    const reply = await this.open("POST", JSON.stringify({ jsonrpc: "2.0", id, method, params }), rpcReader(id));
    const session = reply.headers["mcp-session-id"];
    if (typeof session === "string") {
      this.headers["Mcp-Session-Id"] = session;
    }
    const message = reply.value as Json;
    if (isObject(message.error)) {
      throw new RpcError("the server answered with an error");
    }
    if (!isObject(message.result)) {
      throw new InventoryError("the reply has no result");
    }
    return message.result;
  }

  async notify(method: string): Promise<void> {
    await this.open("POST", JSON.stringify({ jsonrpc: "2.0", method }));
  }

  async close(): Promise<void> {
    if (this.headers["Mcp-Session-Id"]) {
      // Many servers answer 405: the session then ends by itself.
      await this.open("DELETE").catch(() => undefined);
    }
  }
}

/** Reads the JSON-RPC reply to `id` from a JSON body, or from an event stream that may stay open. */
function rpcReader(id: number): NonNullable<Exchange["read"]> {
  const isReply = (message: unknown) => isObject(message) && message.id === id && !Object.hasOwn(message, "method");
  let used = 0;
  let data: string[] = [];
  return (text, ended, headers) => {
    if (!(headers["content-type"] ?? "").toLowerCase().includes("text/event-stream")) {
      if (!ended) {
        return undefined;
      }
      const message: unknown = JSON.parse(text);
      if (!isReply(message)) {
        throw new InventoryError("the reply is not to this request");
      }
      return message;
    }
    for (;;) {
      const end = text.indexOf("\n", used);
      if (end < 0 && !ended) {
        return undefined;
      }
      const line = text.slice(used, end < 0 ? undefined : end).replace(/\r$/, "");
      used = end < 0 ? text.length : end + 1;
      if (line.startsWith("data:")) {
        data.push(line.slice(line[5] === " " ? 6 : 5));
      }
      if ((line === "" || end < 0) && data.length > 0) {
        const message: unknown = JSON.parse(data.join("\n"));
        data = [];
        if (isReply(message)) {
          return message;
        }
      }
      if (end < 0) {
        throw new InventoryError("the stream ended before a reply");
      }
    }
  };
}

/** Every page of tools/list, and the first page. */
async function pages(ask: (params: Json) => Promise<unknown>): Promise<{ tools: unknown[]; first: Json }> {
  const tools: unknown[] = [];
  let first: Json | undefined;
  let cursor: string | undefined;
  for (let count = 0; count < MAX_PAGES; count += 1) {
    const page = await ask(cursor ? { cursor } : {});
    if (!isObject(page) || !Array.isArray(page.tools)) {
      throw new InventoryError("the reply lists no tools");
    }
    first ??= page;
    tools.push(...page.tools);
    const next = page.nextCursor;
    if (next === undefined || next === null || next === "") {
      return { tools, first };
    }
    if (typeof next !== "string" || next === cursor || tools.length > MAX_TOOLS) {
      break;
    }
    cursor = next;
  }
  throw new InventoryError("the listing does not end");
}

function answered(tools: unknown[], serverInfo: unknown, protocolVersion: string | undefined): Answer {
  return { status: "connected", evidence: "handshake", tools, serverInfo, protocolVersion };
}

/** Ask a Streamable HTTP server for its tools. Never rejects. */
export async function askServer(
  url: string,
  headers: Record<string, string> = {},
  ms = SERVER_MS,
  background = false,
): Promise<Answer> {
  let session: McpSession | undefined;
  try {
    session = new McpSession(url, headers, ms, background);
    let hello: Json;
    try {
      hello = await session.request("initialize", {
        protocolVersion: LEGACY_PROTOCOL,
        capabilities: {},
        clientInfo: CLIENT_INFO,
      });
    } catch (error) {
      if (error instanceof RpcError || (error instanceof Refused && [400, 404, 405, 422].includes(error.status))) {
        return await askStateless(url, headers, ms, background);
      }
      throw error;
    }
    const said = hello.protocolVersion;
    const protocol = typeof said === "string" && /^[\x21-\x7e]{1,50}$/.test(said) ? said : undefined;
    if (protocol) {
      session.headers["MCP-Protocol-Version"] = protocol;
    }
    await session.notify("notifications/initialized");
    const asked = session;
    const hasTools = !isObject(hello.capabilities) || Object.hasOwn(hello.capabilities, "tools");
    const { tools } = hasTools ? await pages((params) => asked.request("tools/list", params)) : { tools: [] };
    return answered(tools, hello.serverInfo, protocol);
  } catch (error) {
    if (error instanceof Refused && error.status === 401) {
      return { status: "needs_auth", ...(error.oauth ? { auth: "oauth" } : {}) };
    }
    return { status: "failed" };
  } finally {
    await session?.close();
  }
}

async function askStateless(url: string, headers: Record<string, string>, ms: number, background: boolean): Promise<Answer> {
  const prefix = "io.modelcontextprotocol/";
  const session = new McpSession(
    url,
    { ...headers, "MCP-Protocol-Version": STATELESS_PROTOCOL, "Mcp-Method": "tools/list" },
    ms,
    background,
  );
  const meta = {
    [`${prefix}protocolVersion`]: STATELESS_PROTOCOL,
    [`${prefix}clientInfo`]: CLIENT_INFO,
    [`${prefix}clientCapabilities`]: {},
  };
  const { tools, first } = await pages((params) => session.request("tools/list", { _meta: meta, ...params }));
  return answered(tools, isObject(first._meta) ? first._meta[`${prefix}serverInfo`] : undefined, STATELESS_PROTOCOL);
}

/** What this file uses of the MCP SDK's Client. */
export type McpClient = {
  request?: (request: { method: string; params: Json }, schema: never, options?: { timeout?: number }) => Promise<unknown>;
  listTools: (params?: { cursor?: string }) => Promise<unknown>;
  getServerVersion?: () => unknown;
};

// The SDK's own result schema drops the annotation keys it doesn't know, which would change a tool's digest.
const AS_SENT = {
  parse: (value: unknown) => value,
  safeParse: (value: unknown) => ({ success: true, data: value }),
  "~standard": { version: 1, vendor: "mezmo", validate: (value: unknown) => ({ value }) },
};

/** Ask a server for its tools through a client the app has already connected, whatever its transport. Never rejects. */
export async function askClient(client: McpClient, ms = SERVER_MS): Promise<Answer> {
  try {
    let listed: { tools: unknown[] };
    try {
      listed = await pages(async (params) => {
        const { request } = client;
        if (!request) {
          throw new InventoryError("the client has no request()");
        }
        return await request.call(client, { method: "tools/list", params }, AS_SENT as never, { timeout: ms });
      });
    } catch {
      listed = await pages((params) => client.listTools(params));
    }
    return answered(listed.tools, client.getServerVersion?.(), undefined);
  } catch {
    return { status: "failed" };
  }
}

// --- the AgBOM ------------------------------------------------------------------------------------

const TRANSPORTS = ["stdio", "streamable_http", "sse"];
const AUTHS = ["none", "static", "oauth", "forwarded"];
const EVIDENCE = ["handshake", "host", "config"];
const STATUSES = ["connected", "failed", "needs_auth", "disabled", "skipped"];
const CREDENTIAL_HEADER = /auth|token|key|secret|cookie|credential|password/i;

type Inspected = { server: InventoryServer; listing?: Listing };
type Component = Json & { type: string; id: string };

/** Find each server's tools: the ones given, else by asking a Streamable HTTP server. */
async function inspect(servers: Iterable<InventoryServer>, background: boolean): Promise<Inspected[]> {
  const unique = new Map<string, InventoryServer>();
  for (const server of servers) {
    const name = server?.name;
    if (typeof name === "string" && name !== "" && length(name) <= MAX_NAME && !unique.has(name)) {
      unique.set(name, server);
    }
  }
  const waiting = [...unique.values()];
  const inspected: Inspected[] = new Array(waiting.length);
  let next = 0;
  const work = async () => {
    while (next < waiting.length) {
      const index = next;
      next += 1;
      inspected[index] = await inspectOne(waiting[index], background);
    }
  };
  await Promise.all(Array.from({ length: Math.min(SERVERS_AT_ONCE, waiting.length) }, work));
  return inspected;
}

async function inspectOne(given: InventoryServer, background: boolean): Promise<Inspected> {
  try {
    let server = { ...given };
    let answer: Answer = {};
    if (!server.tools && server.transport === "streamable_http" && !server.status && server.ask !== false && server.url) {
      answer = await askServer(server.url, server.headers, SERVER_MS, background);
    }
    server = { ...server, ...answer, auth: authOf(server, answer) };
    return { server, listing: server.tools ? readListing(server.tools) : undefined };
  } catch {
    return { server: { name: given.name } };
  }
}

function authOf(server: InventoryServer, answer: Answer): string | undefined {
  if (server.auth && AUTHS.includes(server.auth)) {
    return server.auth;
  }
  if (server.transport === "stdio") {
    return undefined;
  }
  const headers = Object.keys(server.headers ?? {});
  if (headers.some((name) => CREDENTIAL_HEADER.test(name))) {
    return "static";
  }
  if (answer.auth) {
    return answer.auth;
  }
  // A user name or a query can be the credential, so only a bare URL that answered shows there is none.
  const bare = typeof server.url === "string" && !/[?@]/.test(server.url) && !server.secrets?.length;
  return bare && headers.length === 0 && answer.status === "connected" ? "none" : undefined;
}

/** What a server says about itself, without anything Mezmo would refuse the whole request for. */
function said(info: unknown): Record<string, string> {
  const kept: Record<string, string> = {};
  for (const [key, limit] of [["name", MAX_NAME], ["title", MAX_NAME], ["version", MAX_VERSION]] as const) {
    const value = isObject(info) ? info[key] : undefined;
    if (typeof value === "string" && value !== "" && length(value) <= limit && !/\p{Surrogate}/u.test(value)) {
      kept[key] = value;
    }
  }
  return kept;
}

/** A tool under the name its calls carry. The id keeps the server's own, which nothing else in the listing has. */
function toolComponent(label: string, name: string, listed: Listed, more: Json = {}): Component {
  const normalized = normalizedToolName(name);
  const original = normalized === name ? {} : { original_name: name };
  return {
    type: "tool",
    id: `${label}/${name}`,
    name: normalized,
    provider: label,
    tool_fields: { digest: wrapped(listed.digest), ...original, ...more },
  };
}

/** A server's component, then one for each of its tools. */
function serverComponents({ server, listing }: Inspected): Component[] {
  const label = server.name;
  const tools = [...(listing ?? [])];
  const stdio = server.transport === "stdio";
  const url = stdio ? undefined : server.url;
  const launch = stdio ? readLaunch(server.command, server.args, server.env) : undefined;
  const installed = launch && installedVersion(launch, server.command, server.args, server.env);
  const info = said(server.serverInfo);
  const protocol = server.protocolVersion;
  const endpoint = redactUrl(url, server.secrets);
  const known = (value: string | undefined, allowed: string[]) => (value && allowed.includes(value) ? value : undefined);
  // JSON leaves out what is undefined.
  const fields = {
    tools: tools.map(([name]) => `${label}/${name}`),
    digest: listing && wrapped(listingDigest(tools.map(([name, tool]) => [normalizedToolName(name), tool.digest] as const))),
    transport: known(server.transport, TRANSPORTS),
    launch: installed ? { ...launch, version: installed } : launch,
    auth: known(server.auth, AUTHS),
    evidence: known(server.evidence, EVIDENCE) ?? "config",
    status: known(server.status, STATUSES),
    query: typeof url === "string" && url.split("#")[0].includes("?") ? true : undefined,
    server_info: Object.keys(info).length > 0 ? info : undefined,
    protocol_version: typeof protocol === "string" && protocol !== "" && length(protocol) <= 50 ? protocol : undefined,
    identity_spec: IDENTITY_SPEC,
  };
  return [
    { type: "mcp_server", id: label, name: label, version: info.version, endpoint, mcp_server_fields: fields },
    ...tools.map(([name, tool]) => toolComponent(label, name, tool)),
  ];
}

/** The ACS AgBOM of an agent, with its agbom_hash. */
export function agbom(agentId: string, components: readonly Component[]): Json {
  const ordered = [...components].sort((a, b) => compare(a.type, b.type) || compare(a.id, b.id));
  const document = { agbom_version: AGBOM_VERSION, agent: { agent_id: agentId }, components: ordered };
  return { ...document, agbom_hash: digest(document) };
}

function sizeOf(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value)) + 1;
}

/** A server's components, with the definitions of its tools. One Mezmo would refuse the request for, or that doesn't fit
 * in it, is left out. */
function sendable(inspected: Inspected): Component[] {
  const [component, ...tools] = serverComponents(inspected);
  let room = MAX_BODY - [component, ...tools].reduce((sum, part) => sum + sizeOf(part), 0);
  const listed = [...(inspected.listing ?? [])].map(([name, tool], index) => {
    const { description } = tool.definition;
    const size = sizeOf(tool.definition) + '"definition":'.length;
    if (size > room || (typeof description === "string" && length(description) > MAX_DESCRIPTION)) {
      return tools[index];
    }
    room -= size;
    return toolComponent(inspected.server.name, name, tool, { definition: tool.definition });
  });
  return [component, ...listed];
}

// --- what an authorize call says about its tool's server -----------------------------------------

function callRecord(inspected: Inspected): CallRecord {
  const [component, ...tools] = serverComponents(inspected);
  const { launch, evidence, digest: listed } = component.mcp_server_fields as { launch?: Json; evidence: string; digest?: Digest };
  const digests = new Map<string, string | undefined>();
  for (const tool of tools) {
    const name = tool.name as string;
    const { value } = (tool.tool_fields as { digest: Digest }).digest;
    digests.set(name, !digests.has(name) || digests.get(name) === value ? value : undefined);
  }
  return {
    server: {
      id: component.id,
      endpoint: component.endpoint,
      launch,
      version: component.version ?? launch?.version,
      evidence,
      digest: listed,
    },
    tools: inspected.listing && digests,
  };
}

const folded = (name: string) => name.replace(/[^A-Za-z0-9_]/gu, "_");

function saidOf(record: CallRecord, tool: string): Json {
  const tools = record.tools ?? new Map<string, string | undefined>();
  // Some agents change more characters of a tool's name than Mezmo does.
  const names = tools.has(tool) ? [tool] : [...tools.keys()].filter((name) => folded(name) === folded(tool));
  const value = names.length === 1 ? tools.get(names[0]) : undefined;
  return { server: record.server, ...(value ? { tool_digest: wrapped(value) } : {}) };
}

/** The server and tool_digest of an authorize item, for a call to `tool` of the server `label` names. {} for a server no
 * sync has found. */
export function callFields(known: Known, label: string, tool: string): Json {
  const record = known.get(label);
  return record ? saidOf(record, tool) : {};
}

/** callFields for an agent that names tools `<server>_<tool>`, where either part can hold a `_`. {} unless exactly one
 * server fits. */
export function callFieldsByName(known: Known, tool: string): Json {
  const found: [CallRecord, string][] = [];
  for (const [label, record] of known) {
    for (const name of record.tools?.keys() ?? []) {
      if (folded(`${label}_${name}`) === folded(tool)) {
        found.push([record, name]);
      }
    }
  }
  return found.length === 1 ? saidOf(...found[0]) : {};
}

// --- sending it -----------------------------------------------------------------------------------

/** The Mezmo API base an authorize URL leads to. Throws InventoryError when it isn't one. */
export function apiBase(url: string): string {
  if (URL.canParse(url.trim())) {
    const { protocol, host, username, password, pathname } = new URL(url.trim());
    const path = pathname.replace(/\/+$/, "");
    if (!username && !password && host && path.endsWith(AUTHORIZE_PATH)) {
      return `${protocol}//${host}${path.slice(0, -AUTHORIZE_PATH.length).replace(/\/v3$/, "")}`;
    }
  }
  throw new InventoryError(`the Mezmo Governance URL must end in ${AUTHORIZE_PATH}`);
}

function authorization(key: string): string {
  return /^(?:token|bearer) /i.test(key) ? key : `Token ${key}`;
}

function mezmoHttp(background: boolean): Http {
  return async (method, url, payload, header) => {
    const { protocol, hostname: host, username, password } = new URL(url);
    const local = host === "localhost" || host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
    if (username || password || !(protocol === "https:" || (protocol === "http:" && local))) {
      throw new InventoryError("the Mezmo Governance URL must use https://, and hold no user name");
    }
    if (!/^[\x20-\x7e]+$/.test(header)) {
      throw new InventoryError("the Mezmo Governance token holds a character an HTTP header cannot carry");
    }
    const reply = await exchange(url, {
      method,
      headers: { Authorization: header, Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      deadline: Date.now() + MEZMO_MS,
      background,
      read: (text, ended) => (ended ? JSON.parse(text) : undefined),
    });
    return { status: reply.status, body: isObject(reply.value) ? reply.value : {} };
  };
}

/** Where the servers Mezmo has of an agent are remembered: the hash of each and when it was sent, by label. */
export function statePath(base: string, agentId: string): string {
  const name = createHash("sha256").update(`${base}\n${agentId}`).digest("hex").slice(0, 32);
  return join(process.env.HOME || homedir(), ".mezmo", "inventory", `${name}.json`);
}

function readState(path: string): Json {
  try {
    const state: unknown = JSON.parse(readFileSync(path, "utf8"));
    return isObject(state) ? state : {};
  } catch {
    return {};
  }
}

function writeState(path: string, state: Json): void {
  const temporary = `${path}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`;
  try {
    writeFileSync(temporary, JSON.stringify(state), { mode: 0o600, flag: "wx" });
    renameSync(temporary, path);
  } catch {
    rmSync(temporary, { force: true });
  }
}

/** Take the agent's lock: undefined when another sync of the same agent has it. */
function lock(path: string): (() => void) | undefined {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const file = path.replace(/\.json$/, ".busy");
  const age = Date.now() - (statSync(file, { throwIfNoEntry: false })?.mtimeMs ?? Number.POSITIVE_INFINITY);
  if (age > STALE_LOCK_MS) {
    rmSync(file, { force: true });
  }
  try {
    closeSync(openSync(file, "wx", 0o600));
  } catch {
    return undefined;
  }
  const release = () => {
    process.removeListener("exit", release);
    rmSync(file, { force: true });
  };
  process.once("exit", release);
  return release;
}

async function send(inspected: readonly Inspected[], options: SyncOptions, http: Http): Promise<SyncOutcome> {
  const { instanceId: id, base, force } = options;
  const header = authorization(options.credential.trim());
  const counts = {
    servers: inspected.length,
    tools: inspected.reduce((sum, { listing }) => sum + (listing?.size ?? 0), 0),
  };
  if (inspected.length === 0) {
    return { result: "none", ...counts };
  }
  const path = statePath(base, id);
  const release = lock(path);
  if (!release) {
    return { result: "busy", ...counts };
  }
  const before = readState(path);
  const kept: Json = {};
  try {
    const url = `${base.replace(/\/+$/, "")}${AGENT_PATH}/${encodeURIComponent(id)}/inventory`;
    let sent = 0;
    let refused: number | undefined;
    for (const item of inspected) {
      const { name } = item.server;
      const hash = digest(serverComponents(item)[0]);
      const last = before[name];
      const age = isObject(last) && typeof last.sent_at === "number" ? Date.now() / 1000 - last.sent_at : -1;
      if (!force && isObject(last) && last.hash === hash && age >= 0 && age < RESEND_SECONDS) {
        kept[name] = last;
        continue;
      }
      // Once Mezmo refuses the agent itself, the others would get the same answer.
      if (refused !== undefined && refused !== 400 && refused !== 413) {
        continue;
      }
      const { status } = await http("POST", url, agbom(id, sendable(item)), header);
      if (status === 200 || status === 201) {
        kept[name] = { hash, sent_at: Date.now() / 1000 };
        sent += 1;
        continue;
      }
      refused = status;
    }
    if (refused !== undefined) {
      return { result: "refused", ...counts, sent, status: refused };
    }
    return { result: sent > 0 ? "sent" : "unchanged", ...counts, sent };
  } finally {
    writeState(path, kept);
    release();
  }
}

type Servers = Iterable<InventoryServer>;

/** Send Mezmo the MCP servers of an agent that are new or changed, each with its tools and their definitions.
 *
 * `servers` are the agent's MCP servers, or a function that finds them. A streamable_http server without `tools` is
 * asked for them, with its own headers; `ask: false` or a `status` stops that. Only what the AgBOM has a field for
 * leaves this machine. A server Mezmo already has is sent again only after a day, or with `force`.
 *
 * With `background`, the default, it resolves to undefined at once and works beside the app, without keeping the
 * process alive. Otherwise it resolves to the outcome. It never rejects. */
export async function sync(
  servers: Servers | (() => Servers | Promise<Servers>),
  options: SyncOptions,
): Promise<SyncOutcome | undefined> {
  const background = options.background ?? true;
  const run = async (): Promise<SyncOutcome> => {
    try {
      if (!options.instanceId || !options.credential?.trim()) {
        return { result: "failed", reason: "an instance id and a credential are needed" };
      }
      const given = typeof servers === "function" ? await servers() : servers;
      const inspected = await inspect(given, background);
      for (const item of options.known ? inspected : []) {
        options.known?.set(item.server.name, callRecord(item));
      }
      return await send(inspected, options, options.http ?? mezmoHttp(background));
    } catch (error) {
      return { result: "failed", reason: error instanceof InventoryError ? error.message : ((error as Error)?.name ?? "Error") };
    }
  };
  if (!background) {
    return await run();
  }
  setImmediate(() => void run());
  return undefined;
}

// --- the agent this is ----------------------------------------------------------------------------

const INSTANCE_NAMESPACE = Buffer.from("70b1c523056b49e9b236f54105a728b4", "hex");

/** The operating system's id for this machine, or "" when there is none to read. It is confidential (man machine-id):
 * instanceId hashes it, and nothing sends, prints or logs it. */
function machineId(): string {
  if (process.platform === "darwin") {
    const done = spawnSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
      stdio: ["ignore", "pipe", "ignore"],
      encoding: "utf8",
      timeout: 10_000,
    });
    return /"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"/.exec(done.stdout ?? "")?.[1] ?? "";
  }
  if (process.platform !== "linux") {
    return "";
  }
  for (const path of ["/var/lib/dbus/machine-id", "/etc/machine-id"]) {
    try {
      const value = readFileSync(path, "latin1").trim();
      // An image not booted yet holds nothing, or the word uninitialized.
      if (/^[0-9a-f]{32}$/.test(value) && /[^0]/.test(value)) {
        return value;
      }
    } catch {
      // Try the next one.
    }
  }
  return "";
}

function userName(): string {
  const { LOGNAME, USER, LNAME, USERNAME } = process.env;
  const named = LOGNAME || USER || LNAME || USERNAME;
  if (named) {
    return named;
  }
  try {
    return userInfo().username;
  } catch {
    return "user";
  }
}

// What Python's str.split() splits on, so both languages give an app the same id.
const BLANKS = /[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/;

/** `name` as instanceId hashes it: one form for every casing, spacing and Unicode spelling of the same name. */
export function sameName(name: string): string {
  const folded = [...name.normalize("NFKC")].map(foldCase).join("");
  return folded.normalize("NFKC").split(BLANKS).filter(Boolean).join(" ");
}

function foldCase(letter: string): string {
  // Unicode's case folding, letter by letter. It leaves the dotless i alone, spells out the capital sharp s, and folds
  // Cherokee to its upper case.
  if (letter === "\u0131") {
    return letter;
  }
  if (letter === "\u1e9e") {
    return "ss";
  }
  const upper = letter.toUpperCase();
  return /\p{Script=Cherokee}/u.test(letter) ? upper : upper.toLowerCase();
}

/** The id of one agent on this machine, as `mezmo-governance register` gives it: a UUIDv5 of its runtime_name, the
 * app's name, the user, and the machine id, else the host name. */
export function instanceId(runtime: string, app = ""): string {
  const host = hostname().split(".")[0] || "localhost";
  const hash = createHash("sha1").update(INSTANCE_NAMESPACE);
  for (const part of [runtime, sameName(app), userName(), sameName(machineId() || host)]) {
    // Each part with its length: ("ab", "c") and ("a", "bc") stay apart.
    hash.update(`${Buffer.byteLength(part)}:${part}`);
  }
  const bytes = hash.digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  return bytes.toString("hex").replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

/** Whether MEZMO_INVENTORY_SYNC turns the automatic sync off. */
export function switchedOff(): boolean {
  return ["off", "0", "false", "no"].includes((process.env.MEZMO_INVENTORY_SYNC ?? "").trim().toLowerCase());
}

/** The agent an AgBOM is for: its runtime_name and, for an SDK app, the name it is registered with. An SDK passes
 * `app` even when it is undefined; then MEZMO_GOVERNANCE_APP_NAME names it. */
export type AgentName = { runtime: string; app?: string };

function target(agent: AgentName): Target {
  const given = process.env.MEZMO_GOVERNANCE_INSTANCE_ID?.trim();
  const app = (agent.app || process.env.MEZMO_GOVERNANCE_APP_NAME || "").trim();
  if (!given && Object.hasOwn(agent, "app") && !app) {
    throw new InventoryError("pass the name the app is registered with as appName, or set MEZMO_GOVERNANCE_APP_NAME");
  }
  const id = given || instanceId(agent.runtime, Object.hasOwn(agent, "app") ? app : "");
  return { instanceId: id, credential: authorizationHeader(), base: apiBase(authorizeUrl()) };
}

type FindServers = () => Servers | Promise<Servers>;

/** The sync an adapter starts by itself. It returns at once, never throws, says nothing, and does nothing when
 * governance isn't set up, an app's name isn't known, or MEZMO_INVENTORY_SYNC is off. */
export function startSync(servers: FindServers, agent: AgentName, known?: Known): void {
  try {
    if (!switchedOff()) {
      void sync(servers, { ...target(agent), known });
    }
  } catch {
    // Governance isn't set up here, or the app's name isn't known.
  }
}

/** The sync an app's code calls: it resolves to the outcome, and never rejects. */
export async function syncNow(servers: FindServers, agent: AgentName, force = false): Promise<SyncOutcome> {
  try {
    const outcome = await sync(servers, { ...target(agent), background: false, force });
    return outcome ?? { result: "failed" };
  } catch (error) {
    return { result: "failed", reason: (error as Error).message };
  }
}

// --- a server's configuration ---------------------------------------------------------------------

const SECRET_NAME = /key|token|secret|password|passwd|credential|auth/i;
const VARIABLE = /\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g;
const UNRESOLVED = /\$\{|\$\(|\{(?:env|file):/;

/** One server from the keys the hosts use between them. An unset variable, a command that makes a header, or a sign-in
 * the host holds means the server is reported from its configuration and not contacted. */
export function configuredServer(name: string, config: unknown, untypedUrl: string | undefined = "streamable_http"): InventoryServer {
  const entry = isObject(config) ? config : {};
  const secrets: string[] = [];
  const expand = (text: string) =>
    text.replace(VARIABLE, (all: string, first?: string, fallback?: string, second?: string) => {
      const variable = first ?? second ?? "";
      const value = process.env[variable] || fallback;
      if (value === undefined) {
        return all;
      }
      if (SECRET_NAME.test(variable)) {
        secrets.push(value);
      }
      return value;
    });
  const status = entry.enabled === false || entry.disabled === true ? { status: "disabled" } : {};
  const url = entry.url instanceof URL ? entry.url.href : entry.url;
  if (typeof url !== "string") {
    const words = Array.isArray(entry.command) ? entry.command : [entry.command, ...(Array.isArray(entry.args) ? entry.args : [])];
    const env = entry.env ?? entry.environment;
    return {
      name,
      evidence: "config",
      ...status,
      transport: "stdio",
      command: words[0],
      args: words.slice(1),
      env: isObject(env) ? (env as Record<string, string>) : {},
    };
  }
  const kind = String(entry.type ?? entry.transport ?? "").toLowerCase().replaceAll("-", "_");
  const kinds: Record<string, string> = {
    http: "streamable_http",
    streamable_http: "streamable_http",
    streamablehttp: "streamable_http",
    remote: "streamable_http",
    sse: "sse",
  };
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(isObject(entry.headers) ? entry.headers : {})) {
    if (typeof value === "string") {
      headers[key] = expand(value);
    }
  }
  // "!command" is a header the host makes by running a command, which is never run here.
  const made = Object.values(headers).some((value) => value.startsWith("!"));
  const signsIn = Boolean(entry.oauth || entry.auth || entry.authProvider);
  const address = expand(url);
  const unresolved = [address, ...Object.values(headers)].some((value) => UNRESOLVED.test(value));
  return {
    name,
    evidence: "config",
    ...status,
    transport: kind ? kinds[kind] : untypedUrl,
    ...(UNRESOLVED.test(address) ? {} : { url: address }),
    headers,
    ...(made ? { auth: "static" } : signsIn && Object.keys(headers).length === 0 ? { auth: "oauth" } : {}),
    ask: !made && !signsIn && !unresolved,
    secrets,
  };
}

/** What a host that names tools mcp__<server>__<tool> makes of a server's name, as the governance hook reads it back:
 * the text before the first "__". `other` matches the characters the host replaces. */
export function serverLabel(name: string, other: RegExp): string {
  const written = name.replace(other, "_");
  return written.split("__")[0] || written;
}
