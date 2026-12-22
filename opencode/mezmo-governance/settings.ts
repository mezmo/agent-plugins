// The settings of the Ledger, which records calls in Mezmo, read from the plugin options or the
// environment under the same names.
import { AGENT, GovernanceError } from "./client.ts";

export type Options = Record<string, unknown> | undefined;

export type LedgerSettings = {
  url: string;
  authorization: string;
  // The MCP servers and tools whose output is recorded.
  keepOutputFor: string[];
};

// A tool by the name Mezmo knows it by. `id` is OpenCode's own name for it.
export type Tool = { namespace: string; name: string; id: string };

const DEFAULT_MCP_URL = "https://mcp.mezmo.com/mcp";
// The name OpenCode's config gives the Mezmo MCP server, as in the other plugins.
export const MEZMO_SERVER = "mezmo";

function setting(options: Options, name: string): unknown {
  return options?.[name] ?? process.env[name];
}

function text(options: Options, name: string): string {
  const value = setting(options, name);
  return typeof value === "string" ? value.trim() : "";
}

// The API of the deployment an MCP address belongs to: https://mcp.<domain> goes with
// https://api.<domain>, as in the other plugins. The token goes there, so nothing else is taken.
function apiBase(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new GovernanceError("MEZMO_MCP_URL is not a valid URL");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new GovernanceError("MEZMO_MCP_URL must not carry a user name, a password, a query or a fragment");
  }
  if (["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) && /^https?:$/.test(url.protocol)) {
    return url.origin;
  }
  const labels = url.hostname.split(".");
  if (url.protocol !== "https:" || labels.length < 3 || labels[0] !== "mcp" || labels.includes("")) {
    throw new GovernanceError(`MEZMO_MCP_URL must be an https address whose host starts with mcp., such as ${DEFAULT_MCP_URL}`);
  }
  return `https://${["api", ...labels.slice(1)].join(".")}${url.port ? `:${url.port}` : ""}`;
}

function authorization(token: string): string {
  const scheme = /^(token|bearer) /i.exec(token)?.[0] ?? "";
  // fetch quotes a header value it refuses, so no error may reach it.
  if (!/^[\x21-\x7e]+$/.test(token.slice(scheme.length))) {
    throw new GovernanceError("MEZMO_PERSONAL_ACCESS_TOKEN must be printable ASCII without spaces");
  }
  return scheme ? token : `Token ${token}`;
}

// null when no token is set, which leaves the Ledger off. Throws on a setting it can't use.
export function ledgerSettings(options?: Options): LedgerSettings | null {
  const token = text(options, "MEZMO_PERSONAL_ACCESS_TOKEN");
  if (!token) {
    return null;
  }
  const keep = setting(options, "MEZMO_LEDGER_KEEP_OUTPUT_FOR") ?? MEZMO_SERVER;
  return {
    url: `${apiBase(text(options, "MEZMO_MCP_URL") || DEFAULT_MCP_URL)}/v1/audit/events`,
    authorization: authorization(token),
    keepOutputFor: (Array.isArray(keep) ? keep : String(keep).split(","))
      .filter((entry): entry is string => typeof entry === "string")
      .map((entry) => entry.trim())
      .filter(Boolean),
  };
}

// Governance decides every call unless it is turned off by name. Anything but false keeps it on.
export function governanceOn(options?: Options): boolean {
  return String(setting(options, "MEZMO_GOVERNANCE_ENABLED")).trim().toLowerCase() !== "false";
}

function matches(name: string, pattern: string): boolean {
  const parts = pattern.split(/([*?])/).map((part) =>
    part === "*" ? "[^]*" : part === "?" ? "[^]" : part.replace(/[\\^$.|+()[\]{}]/g, "\\$&"),
  );
  return new RegExp(`^${parts.join("")}$`).test(name);
}

// Whether an entry names the call's MCP server or, as a name or a pattern, OpenCode's name for the
// tool. A bare tool name never covers an MCP tool, so "mezmo" is only ever the server.
export function keepsOutput(settings: LedgerSettings, tool: Tool): boolean {
  return settings.keepOutputFor.some((entry) => {
    if (tool.namespace === AGENT) {
      return entry.toLowerCase() !== MEZMO_SERVER && matches(tool.id, entry);
    }
    const server = tool.namespace === MEZMO_SERVER ? entry.toLowerCase() : entry;
    return server === tool.namespace || matches(tool.id, entry);
  });
}
