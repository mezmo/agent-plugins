// The service a call touches, as "<service>/<env>" or "unknown", and whether it reads or writes.
//
// A port of resolve_target in claude-code/scripts/ledger.py without its demo service, so Mezmo files
// one service's calls together whichever agent made them. test/target.test.ts compares the two.
import { AGENT } from "./client.ts";

const DEFAULT_ENV = "prod";
const SHELL_TOOLS = new Set(["bash", "shell"]);
const WRITE_TOOLS = new Set(["apply_patch", "edit", "multiedit", "patch", "write"]);

const READ_PREFIXES = new Set(["describe", "fetch", "find", "get", "list", "query", "read", "search", "show", "watch"]);
const WRITE_WORDS = new Set(["apply", "create", "delete", "patch", "restart", "rollback", "scale", "undo", "update"]);

// kubectl flags whose value is a file, never a service. In `logs`, `-f` means follow instead.
const FILE_FLAGS = new Set(["--filename", "--kustomize", "-f", "-k"]);
const KINDS = new Set([
  "deploy", "deployment", "deployments", "service", "services", "statefulset", "statefulsets", "sts", "svc",
]);
// `rollout` subcommands that only read. Every other `rollout` writes.
const READ_ROLLOUTS = new Set(["history", "status"]);
// `create service` subcommands, which sit between kind and name.
const SERVICE_TYPES = new Set(["clusterip", "externalname", "loadbalancer", "nodeport"]);
// Resource flags whose value is the next word, and which can sit between kind and name.
const TARGET_VALUE_FLAGS = new Set([
  "--clusterip", "--external-name", "--field-selector", "--label-columns", "--node-port", "--output",
  "--selector", "--sort-by", "--tcp", "--template", "--templatefile", "-l", "-o",
]);
// Global flags whose value is the next word.
const VALUE_FLAGS = new Set([
  "--as", "--as-group", "--as-uid", "--as-user-extra", "--cache-dir", "--certificate-authority",
  "--client-certificate", "--client-key", "--cluster", "--context", "--kubeconfig", "--kuberc",
  "--log-flush-frequency", "--namespace", "--password", "--profile", "--profile-output",
  "--request-timeout", "--server", "--tls-server-name", "--token", "--user", "--username", "--v",
  "--vmodule", "-n", "-s", "-v",
]);
const WRITE_VERBS = new Set([
  "annotate", "apply", "create", "delete", "drain", "edit", "label", "patch", "replace", "restart",
  "rollout", "scale", "set", "taint",
]);
// The characters that become words of their own and end a kubectl call.
const PUNCTUATION = "();<>|&\n";

// A DNS label that isn't all digits, or null.
function plainName(value: unknown): string | null {
  const name = typeof value === "string" ? value.trim().toLowerCase() : "";
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name) && !/^[0-9]+$/.test(name) ? name : null;
}

function withoutComments(command: string): string {
  let result = "";
  let escaped = false;
  let quote = "";
  let start = true;
  for (let position = 0; position < command.length; position += 1) {
    const character = command[position];
    if (escaped) {
      escaped = false;
      start = false;
    } else if (character === "\\" && quote !== "'") {
      escaped = true;
      start = false;
    } else if (!quote && character === "#" && start) {
      while (position + 1 < command.length && command[position + 1] !== "\n") {
        position += 1;
      }
      continue;
    } else if (quote) {
      quote = character === quote ? "" : quote;
    } else {
      quote = character === "'" || character === '"' ? character : "";
      start = !quote && (PUNCTUATION.includes(character) || /\s/.test(character));
    }
    result += character;
  }
  return result;
}

// The command's words, with each run of punctuation as its own word, split as Python's shlex does.
// A command with an open quote is split without regard to quotes.
function words(command: string): string[] {
  const clean = withoutComments(command).replace(/\\\r?\n/g, "");
  const found: string[] = [];
  let word: string | null = null;
  let quote = "";
  for (let position = 0; position < clean.length; position += 1) {
    const character = clean[position];
    const next = clean[position + 1];
    if (character === "\\" && quote !== "'") {
      if (next === undefined) {
        return clean.match(/[();<>|&\n]+|[^\s();<>|&\n]+/g) ?? [];
      }
      word = (word ?? "") + (quote && next !== "\\" && next !== quote ? character : "") + next;
      position += 1;
    } else if (quote) {
      word = character === quote ? word : (word ?? "") + character;
      quote = character === quote ? "" : quote;
    } else if (character === "'" || character === '"') {
      quote = character;
      word ??= "";
    } else if (PUNCTUATION.includes(character) || " \t\r".includes(character)) {
      if (word !== null) {
        found.push(word);
        word = null;
      }
      if (PUNCTUATION.includes(character)) {
        let run = character;
        while (clean[position + 1] !== undefined && PUNCTUATION.includes(clean[position + 1])) {
          position += 1;
          run += clean[position];
        }
        found.push(run);
      }
    } else {
      word = (word ?? "") + character;
    }
  }
  if (quote) {
    return clean.match(/[();<>|&\n]+|[^\s();<>|&\n]+/g) ?? [];
  }
  return word === null ? found : [...found, word];
}

// The words of each kubectl call, from `kubectl` to the next punctuation word or kubectl.
function kubectlCalls(all: string[]): string[][] {
  const calls: string[][] = [];
  let call: string[] | null = null;
  for (const word of all) {
    if (word.split("/").at(-1) === "kubectl") {
      call = [];
      calls.push(call);
    } else if (word && PUNCTUATION.includes(word[0])) {
      call = null;
    } else {
      call?.push(word);
    }
  }
  return calls;
}

// A call's namespace, and its words without the global flags and their values, up to a bare `--` that
// follows the verb. The namespace is null when no flag gives one and "" when one can't be read.
function kubectlParts(call: string[]): { namespace: string | null; rest: string[] } {
  let namespace: string | null = null;
  const rest: string[] = [];
  for (let position = 0; position < call.length; position += 1) {
    const word = call[position];
    let value: string | null = null;
    if (word === "--") {
      if (rest.some((kept) => !kept.startsWith("-"))) {
        break;
      }
    } else if (word === "-n" || word === "--namespace") {
      position += 1;
      value = call[position] ?? "";
    } else if (word.startsWith("-n=") || word.startsWith("--namespace=")) {
      value = word.slice(word.indexOf("=") + 1);
    } else if (word.startsWith("-n")) {
      value = word.slice(2);
    } else if (VALUE_FLAGS.has(word)) {
      position += 1;
    } else {
      rest.push(word);
    }
    if (value !== null) {
      namespace = plainName(value) ?? "";
    }
  }
  return { namespace, rest };
}

function kubectlWrites(rest: string[]): boolean {
  const [verb, subcommand] = rest.filter((word) => !word.startsWith("-"));
  return WRITE_VERBS.has(verb) && !(verb === "rollout" && READ_ROLLOUTS.has(subcommand));
}

// `list` without flags, and flag values that can sit between resource kind and name.
function withoutFlags(list: string[]): string[] {
  return list.filter((word, index) => !word.startsWith("-") && !flagTakesNext(list, index - 1));
}

// Whether the word at `index` is a flag that takes the next word, and not itself such a flag's value.
function flagTakesNext(list: string[], index: number): boolean {
  return index >= 0 && TARGET_VALUE_FLAGS.has(list[index]) && !flagTakesNext(list, index - 1);
}

// One call's target: null when it names no service, "unknown" when its namespace can't be read.
function kubectlTarget({ namespace, rest }: { namespace: string | null; rest: string[] }): string | null {
  const at = rest.findIndex((word) => !word.startsWith("-"));
  const verb = rest[at];
  const after = at < 0 ? [] : rest.slice(at + 1);
  const named = withoutFlags(
    after.map((word, index) => (verb !== "logs" && index && FILE_FLAGS.has(after[index - 1]) ? "" : word)),
  );
  if (verb === "create" && ["service", "svc"].includes(named[0]) && SERVICE_TYPES.has(named[1])) {
    named.splice(1, 1);
  }
  // `deploy/checkout` anywhere comes before `deploy checkout`.
  const pairs = named.map((word) => [word.split("/")[0], word.split("/").slice(1).join("/")]);
  named.slice(0, -1).forEach((kind, index) => {
    if (!kind.includes("/")) {
      pairs.push([kind, named[index + 1]]);
    }
  });
  const service = pairs
    .filter(([kind]) => KINDS.has(kind.toLowerCase().split(".")[0]))
    .map(([, name]) => plainName(name))
    .find(Boolean);
  if (!service) {
    return null;
  }
  return namespace === "" ? "unknown" : `${service}/${namespace ?? DEFAULT_ENV}`;
}

function mcpTarget(args: Record<string, unknown>): string {
  const service = plainName(args.service) ?? plainName(args.service_name);
  const given = [args.env, args.environment, args.namespace].find((value) => value != null && value !== "");
  const env = given === undefined ? DEFAULT_ENV : plainName(given);
  return service && env ? `${service}/${env}` : "unknown";
}

function mcpAccess(name: string): string {
  const tokens = name
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((token) => token.toLowerCase());
  return !READ_PREFIXES.has(tokens[0]) && tokens.some((token) => WRITE_WORDS.has(token)) ? "write" : "read";
}

export function resolveTarget(
  tool: { namespace: string; name: string },
  args: Record<string, unknown>,
): { target: string; access: string } {
  if (tool.namespace !== AGENT) {
    return { target: mcpTarget(args), access: mcpAccess(tool.name) };
  }
  if (!SHELL_TOOLS.has(tool.name) || typeof args.command !== "string") {
    return { target: "unknown", access: WRITE_TOOLS.has(tool.name) ? "write" : "read" };
  }
  const calls = kubectlCalls(words(args.command)).map(kubectlParts);
  const writes = calls.filter((call) => kubectlWrites(call.rest));
  // A reading call never lends its service to a write.
  const target = (writes.length ? writes : calls).map(kubectlTarget).find(Boolean);
  return { target: target ?? "unknown", access: writes.length ? "write" : "read" };
}
