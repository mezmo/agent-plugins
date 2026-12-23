// References to the Mezmo Insights and Memory records a session has read.
//
// Later events carry them, so Mezmo can show what the agent knew when it acted. They are the ones the
// Claude Code plugin gives (tool_references and merge_references in claude-code/scripts/ledger.py):
// ids only, never a tool's arguments or output.
import { createHash } from "node:crypto";

export type Reference = Record<string, string | number>;

// The Mezmo MCP server's Insights reads, matched by name on any MCP server.
const INSIGHTS_TOOLS = new Set([
  "find_degraded_service_edges",
  "find_log_patterns",
  "find_metric_analysis_anomalies",
  "get_log_dimension_changes",
  "get_log_overview",
  "get_log_pattern_series",
  "get_metric_analysis_overview",
  "get_metric_analysis_series_values",
  "get_service_failure_rates",
  "get_service_failures",
  "get_service_graph",
  "get_trace_spans",
  "list_failed_traces",
  "list_metric_analysis_series",
  "list_service_latency_summaries",
]);
const MEMORY_BRIEF_TOOL = "mezmo_memory_brief";
const MAX_REFERENCES = 20;
// The fields an Insights reference takes its id from. The first one the reply has wins.
const ID_FIELDS = ["template_id", "edge_key", "trace_id"];
const MAX_ID_CHARACTERS = 128;
const MAX_VALUES = 10_000;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function idOf(value: unknown): string | null {
  const id = typeof value === "string" ? value.trim() : "";
  return id && id.length <= MAX_ID_CHARACTERS ? id : null;
}

// `item` with only a reference's own fields, or null when it is not a valid one.
function reference(item: unknown): Reference | null {
  if (!isRecord(item)) {
    return null;
  }
  if (item.type === "memory") {
    const record = idOf(item.record);
    const version = item.version;
    return record && typeof version === "number" && Number.isSafeInteger(version) && version >= 0
      ? { record, type: "memory", version }
      : null;
  }
  const [id, readAt, tool] = [idOf(item.id), idOf(item.read_at), idOf(item.tool)];
  return item.type === "insights" && id && readAt && tool ? { id, read_at: readAt, tool, type: "insights" } : null;
}

// The first id in a reply, read depth first, for the first of ID_FIELDS it has.
function insightsId(reply: unknown): string | null {
  const found = new Map<string, string>();
  const stack: [key: string, value: unknown][] = [["", reply]];
  for (let read = 0; read < MAX_VALUES && stack.length && !found.has(ID_FIELDS[0]); read += 1) {
    const [key, value] = stack.pop()!;
    const id = ID_FIELDS.includes(key) && !found.has(key) ? idOf(value) : null;
    if (id) {
      found.set(key, id);
    }
    if (Array.isArray(value)) {
      stack.push(...value.slice(0, MAX_VALUES).map((item): [string, unknown] => ["", item]).reverse());
    } else if (isRecord(value)) {
      stack.push(...Object.entries(value).slice(0, MAX_VALUES).reverse());
    }
  }
  return ID_FIELDS.map((field) => found.get(field)).find(Boolean) ?? null;
}

// `value` with its keys in order, so one call always gives the same text.
export function sorted(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sorted);
  }
  return isRecord(value) ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted(value[key])])) : value;
}

// The references an MCP tool's successful call gives, or [] for any other tool.
export function readReferences(tool: string, args: unknown, reply: unknown, readAt: string): Reference[] {
  let items: unknown[] = [];
  if (tool === MEMORY_BRIEF_TOOL) {
    const records = isRecord(reply) && Array.isArray(reply.records) ? reply.records.slice(0, MAX_REFERENCES) : [];
    items = records
      .filter(isRecord)
      .flatMap((record) => [record, record.remediation])
      .filter(isRecord)
      .map((entry) => ({ record: entry.record_id, type: "memory", version: entry.version }));
  } else if (INSIGHTS_TOOLS.has(tool)) {
    // When nothing in the reply names it, the call itself does.
    const call = () => JSON.stringify([tool, sorted(isRecord(args) ? args : {})]);
    const id = insightsId(reply) ?? createHash("sha256").update(call()).digest("hex").slice(0, 16);
    items = [{ id, read_at: readAt, tool, type: "insights" }];
  }
  return items.map(reference).filter((item) => item !== null);
}

// The valid references of both, newest last: each once, at its last place, and the last MAX_REFERENCES.
export function mergeReferences(existing: unknown, added: unknown[]): Reference[] {
  const kept = new Map<string, Reference>();
  for (const item of [...(Array.isArray(existing) ? existing : []), ...added]) {
    const valid = reference(item);
    if (valid) {
      const { read_at: _, ...identity } = valid;
      const key = JSON.stringify(identity);
      kept.delete(key);
      kept.set(key, valid);
    }
  }
  return [...kept.values()].slice(-MAX_REFERENCES);
}
