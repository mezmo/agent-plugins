import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ENV = {
  MEZMO_GOVERNANCE_URL: "https://api.example.test/governance/workflow/authorize",
  MEZMO_GOVERNANCE_TOKEN: "sts_test",
  MEZMO_GOVERNANCE_TIMEOUT_SECONDS: "30",
  MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS: "1",
};

export type FakeFetch = (url: string, init?: { body?: string }) => Promise<unknown>;

// Set by a developer's own shell, these would turn the Ledger on or Governance off in a test.
const UNSET = ["MEZMO_PERSONAL_ACCESS_TOKEN", "MEZMO_MCP_URL", "MEZMO_LEDGER_KEEP_OUTPUT_FOR", "MEZMO_GOVERNANCE_ENABLED"];

// Point the plugin at a fake Mezmo (a stubbed fetch), a temporary audit log and temporary session files.
export async function withFakeMezmo(fetchImpl: FakeFetch, fn: (audit: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), "mezmo-gov-oc-"));
  const audit = join(dir, "audit.jsonl");
  const values: Record<string, string> = {
    ...ENV,
    MEZMO_GOVERNANCE_AUDIT_LOG: audit,
    MEZMO_GOVERNANCE_STATE_DIR: join(dir, "sessions"),
  };
  const previous = new Map<string, string | undefined>();
  for (const key of [...Object.keys(values), ...UNSET]) {
    previous.set(key, process.env[key]);
    delete process.env[key];
  }
  Object.assign(process.env, values);
  const realFetch = globalThis.fetch;
  globalThis.fetch = fetchImpl as typeof fetch;
  try {
    await fn(audit);
  } finally {
    globalThis.fetch = realFetch;
    for (const [key, value] of previous) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  }
}

export function decision(body: unknown): FakeFetch {
  return async () => ({ status: 200, text: async () => JSON.stringify(body) });
}

export const LEDGER = { MEZMO_PERSONAL_ACCESS_TOKEN: "pat_test" };
export const HELD = "6582a1b2c3d4e5f601234567";

// A fake Mezmo with both services. `asked` holds the Governance requests and `events` the Ledger's.
export function mezmo(decide: (payload: any) => unknown = () => ({ approved: true })) {
  const asked: any[] = [];
  const events: any[] = [];
  const fetch: FakeFetch = async (url, init) => {
    const body = JSON.parse(String(init?.body));
    if (url.endsWith("/v1/audit/events")) {
      events.push(...body);
      return { status: 202, headers: new Headers(), text: async () => "" };
    }
    asked.push(body);
    return { status: 200, text: async () => JSON.stringify(decide(body)) };
  };
  return { asked, events, fetch };
}

// Let the requests a hook started in the background finish.
export const settle = () => new Promise((resolve) => setTimeout(resolve, 5));

export async function auditLines(path: string) {
  return (await readFile(path, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
}
