import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { callDigest, callIdentity } from "../client.ts";
import mezmoGovernance from "../mezmo-governance.ts";

const ENV = {
  MEZMO_GOVERNANCE_URL: "https://api.example.test/governance/workflow/authorize",
  MEZMO_GOVERNANCE_TOKEN: "sts_test",
  MEZMO_GOVERNANCE_TIMEOUT_SECONDS: "30",
  MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS: "1",
};

type Handler = (event: any, ctx: any) => Promise<unknown> | unknown;
type FakeFetch = (url: string, init?: { body?: string }) => Promise<unknown>;

// A fake Pi runtime: records handlers by event name, like ExtensionAPI.on.
function fakePi(sessionManager: Record<string, unknown> = { getSessionId: () => "sess-1" }) {
  const handlers = new Map<string, Handler>();
  const statuses: Array<[string, string | undefined]> = [];
  const ctx = {
    sessionManager,
    ui: { setStatus: (id: string, text: string | undefined) => statuses.push([id, text]) },
  };
  mezmoGovernance({
    on(event: string, handler: Handler) {
      handlers.set(event, handler);
    },
  } as any);
  return {
    statuses,
    toolCall: (event: Record<string, unknown>) => handlers.get("tool_call")!({ type: "tool_call", ...event }, ctx),
    toolResult: (event: Record<string, unknown>) =>
      handlers.get("tool_result")!({ type: "tool_result", ...event }, ctx),
  };
}

async function withRuntime(fetchImpl: FakeFetch, fn: (audit: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), "mezmo-gov-pi-"));
  const audit = join(dir, "audit.jsonl");
  // HOME is the temporary folder: the Ledger reads ~/.mezmo, which holds nothing there unless a test saves it.
  const values: Record<string, string> = {
    ...ENV,
    MEZMO_GOVERNANCE_AUDIT_LOG: audit,
    HOME: dir,
    MEZMO_MCP_URL: "https://mcp.example.test/mcp",
  };
  const previous = new Map<string, string | undefined>();
  for (const [key, value] of Object.entries(values)) {
    previous.set(key, process.env[key]);
    process.env[key] = value;
  }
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

function decision(body: unknown): FakeFetch {
  return async () => ({ status: 200, text: async () => JSON.stringify(body) });
}

async function auditLine(path: string) {
  return JSON.parse((await readFile(path, "utf8")).trim());
}

test("tool_call returns nothing when Mezmo approves", async () => {
  let sent: Record<string, any> = {};
  await withRuntime(
    async (_url, init) => {
      sent = JSON.parse(String(init?.body));
      return { status: 200, text: async () => '{"approved":true}' };
    },
    async () => {
      const pi = fakePi();
      const result = await pi.toolCall({ toolName: "bash", toolCallId: "call-1", input: { command: "ls" } });
      assert.equal(result, undefined);
      assert.deepEqual(pi.statuses.at(-1), ["mezmo-governance", undefined]);
    },
  );
  assert.equal(sent.request_id, `pi:sess-1:call-1#${callDigest("bash", { command: "ls" })}`);
  assert.deepEqual(sent.items[0].arguments, { command: "ls", program: "ls" });
});

test("without a Pi session id, the session is one random id per process", async () => {
  const sent: string[] = [];
  await withRuntime(
    async (_url, init) => {
      sent.push(JSON.parse(String(init?.body)).request_id);
      return { status: 200, text: async () => '{"approved":true}' };
    },
    async () => {
      await fakePi({}).toolCall({ toolName: "bash", toolCallId: "call-1", input: { command: "ls" } });
      await fakePi({ getSessionId: () => " " }).toolCall({ toolName: "bash", toolCallId: "call-1", input: { command: "ls" } });
    },
  );
  assert.match(sent[0], /^pi:ephemeral-[0-9a-f]{16}:call-1#/);
  assert.equal(sent[1], sent[0]);
});

test("tool_call blocks with the reason when Mezmo denies", async () => {
  await withRuntime(decision({ approved: false, reason: "no shell" }), async () => {
    const result = await fakePi().toolCall({ toolName: "bash", toolCallId: "call-1", input: { command: "ls" } });
    assert.deepEqual(result, {
      block: true,
      reason: "Mezmo Governance denied this exact tool call: no shell",
    });
  });
});

test("tool_call blocks when Mezmo is unreachable", async () => {
  await withRuntime(
    async () => {
      throw new Error("connect ECONNREFUSED");
    },
    async () => {
      const result = (await fakePi().toolCall({
        toolName: "bash",
        toolCallId: "call-1",
        input: { command: "ls" },
      })) as { block: boolean; reason: string };
      assert.equal(result.block, true);
      assert.match(result.reason, /could not authorize this exact tool call, so Pi blocked it/);
    },
  );
});

test("tool_result previews content and records success", async () => {
  await withRuntime(decision({ approved: true }), async (audit) => {
    await fakePi().toolResult({
      toolName: "bash",
      toolCallId: "call-1",
      input: { command: "ls" },
      content: [{ type: "text", text: "a\nb" }],
      details: undefined,
      isError: false,
    });
    const line = await auditLine(audit);
    assert.equal(line.request_id, callIdentity("sess-1", "call-1", "bash", { command: "ls" }).requestId);
    assert.equal(line.status, "observed");
    assert.match(line.result_preview, /a\\nb/);
  });
});

test("tool_result prefers structuredContent and records isError as failed", async () => {
  await withRuntime(decision({ approved: true }), async (audit) => {
    await fakePi().toolResult({
      toolName: "mcp__kubernetes__pods_delete",
      toolCallId: "call-2",
      input: {},
      content: [{ type: "text", text: "forbidden" }],
      structuredContent: { code: 403 },
      isError: true,
    });
    const line = await auditLine(audit);
    assert.equal(line.tool_namespace, "kubernetes");
    assert.equal(line.status, "failed");
    assert.equal(line.result_preview, '{"code":403}');
  });
});

test("tool_result flags arguments a later extension changed after approval", async () => {
  await withRuntime(decision({ approved: true }), async (audit) => {
    const pi = fakePi();
    const input = { command: "ls" };
    assert.equal(await pi.toolCall({ toolName: "bash", toolCallId: "call-3", input }), undefined);
    input.command = "rm -rf /tmp/x";
    await pi.toolResult({ toolName: "bash", toolCallId: "call-3", input, content: [], isError: false });
    const line = await auditLine(audit);
    assert.equal(line.arguments_changed, true);
    // The line still joins the decision Mezmo made on the approved arguments.
    assert.equal(line.request_id, callIdentity("sess-1", "call-3", "bash", { command: "ls" }).requestId);
  });
});

test("tool_result leaves arguments_changed out when the input is unchanged", async () => {
  await withRuntime(decision({ approved: true }), async (audit) => {
    const pi = fakePi();
    const input = { command: "ls" };
    await pi.toolCall({ toolName: "bash", toolCallId: "call-4", input });
    await pi.toolResult({ toolName: "bash", toolCallId: "call-4", input, content: [], isError: false });
    assert.equal((await auditLine(audit)).arguments_changed, undefined);
  });
});

const COMPOUND = "cd /repo && rm -rf build";

async function itemsSent(toolName: string, command: string, more: Record<string, unknown> = {}) {
  let sent: Record<string, any> = {};
  await withRuntime(
    async (_url, init) => {
      sent = JSON.parse(String(init?.body));
      return { status: 200, text: async () => '{"approved":true}' };
    },
    async () => {
      await fakePi().toolCall({ toolName, toolCallId: "call-1", input: { command, ...more } });
    },
  );
  return sent;
}

test("tool_call sends a bash command as one item per part", async () => {
  const sent = await itemsSent("bash", COMPOUND);
  assert.equal(sent.items.length, 2);
  assert.equal(sent.items[0].arguments.command, "cd /repo");
  assert.equal(sent.items[1].arguments.program, "rm");
  assert.deepEqual(sent.items[1].dependencies, [0]);
  // Splitting leaves the ids alone: they hash the call's whole input.
  assert.equal(sent.request_id, `pi:sess-1:call-1#${callDigest("bash", { command: COMPOUND })}`);
});

test("tool_call sends a bash command whole on Windows", async () => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  Object.defineProperty(process, "platform", { value: "win32" });
  try {
    const sent = await itemsSent("bash", COMPOUND);
    assert.deepEqual(sent.items.map((item: any) => item.arguments), [{ command: COMPOUND }]);
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
});

test("tool_call never sends the parser's field names from a bash call's input", async () => {
  // Only the parser sets these, so a part it can't read never looks read, split or whole.
  const injected = { program: "ls", arg_1: "x", flag_f: true, full_command: "ls" };
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  Object.defineProperty(process, "platform", { value: "win32" });
  try {
    const sent = await itemsSent("bash", COMPOUND, injected);
    assert.deepEqual(sent.items.map((item: any) => item.arguments), [{ command: COMPOUND }]);
    // The ids still hash the input as Pi sent it.
    assert.equal(sent.request_id, `pi:sess-1:call-1#${callDigest("bash", { command: COMPOUND, ...injected })}`);
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
  const sent = await itemsSent("bash", "ls $DIR", injected);
  assert.deepEqual(sent.items.map((item: any) => item.arguments), [{ command: "ls $DIR" }]);
});

test("tool_call sends a powershell command whole", async () => {
  const sent = await itemsSent("powershell", COMPOUND);
  assert.deepEqual(sent.items.map((item: any) => item.arguments), [{ command: COMPOUND }]);
});

// --- the Mezmo Ledger, once ./mezmo-governance setup pi saved a key --------------------------------

const LEDGER_KEY = "sts_fake-pi-ledger-key-0001";

async function saveLedger(home: string, keepOutputFor?: string[]) {
  const { chmod, mkdir, writeFile } = await import("node:fs/promises");
  await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
  // As setup pi saves it: the Ledger follows only an agent whose own setup ran (agent_mcp_urls).
  const config = {
    ledger: true,
    key_store: "file",
    agent_mcp_urls: { pi: "https://mcp.example.test/mcp" },
    ...(keepOutputFor ? { keep_output_for: keepOutputFor } : {}),
  };
  await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
  const key = join(home, ".mezmo", "keys", "api.example.test.pat");
  await writeFile(key, `${LEDGER_KEY}\n`);
  await chmod(key, 0o600);
}

// Mezmo with a Ledger: governance answers `approved`, the Ledger takes events, or fails as `ledger` says.
function mezmoWithLedger(approved: boolean, events: any[], ledger: "ok" | "500" | "throw" | "hang" = "ok"): FakeFetch {
  return async (url, init) => {
    if (url === "https://api.example.test/v1/audit/events") {
      events.push(...JSON.parse(String(init?.body)));
      if (ledger === "throw") {
        throw new Error("network down");
      }
      if (ledger === "hang") {
        await new Promise((resolve) => setTimeout(resolve, 10_000).unref());
      }
      return { status: ledger === "500" ? 500 : 202, text: async () => "{}" };
    }
    return { status: 200, text: async () => JSON.stringify({ approved, reason: "test policy" }) };
  };
}

test("each call is recorded in the Ledger as mezmo-pi-plugin, output only for listed tools", async () => {
  for (const keep of [undefined, ["read"]]) {
    const events: any[] = [];
    await withRuntime(mezmoWithLedger(true, events), async (audit) => {
      await saveLedger(join(audit, ".."), keep);
      const pi = fakePi();
      assert.equal(await pi.toolCall({ toolName: "read", toolCallId: "c1", input: { path: "a.txt" } }), undefined);
      await pi.toolResult({ toolName: "read", toolCallId: "c1", input: { path: "a.txt" }, content: "secret text" });
    });
    assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.ran"]);
    for (const event of events) {
      assert.equal(event.application.name, "mezmo-pi-plugin");
      assert.equal(event.extra.session_id, "sess-1");
      assert.equal(event.extra.decision_id, callIdentity("sess-1", "c1", "read", { path: "a.txt" }).decisionId);
    }
    assert.equal(events[1].extra.output, keep ? "secret text" : undefined);
    assert.ok(!JSON.stringify(events).includes(LEDGER_KEY));
  }
});

test("with governance off the Ledger pair holds when a later extension changes the arguments", async () => {
  // Pi runs tool_call handlers in load order, and a later one may change event.input in place: the ending
  // joins the start under the arguments it was recorded with (sd:13342 round 8).
  const { readFile, writeFile } = await import("node:fs/promises");
  const events: any[] = [];
  await withRuntime(mezmoWithLedger(false, events), async (audit) => {
    const home = join(audit, "..");
    await saveLedger(home);
    const path = join(home, ".mezmo", "config.json");
    const config = JSON.parse(await readFile(path, "utf8"));
    await writeFile(path, JSON.stringify({ ...config, governance: { "api.example.test": false } }));
    // The saved settings, not the variables, decide here; withRuntime puts the variables back.
    delete process.env.MEZMO_GOVERNANCE_URL;
    delete process.env.MEZMO_GOVERNANCE_TOKEN;
    const pi = fakePi();
    const input = { command: "ls" };
    assert.equal(await pi.toolCall({ toolName: "bash", toolCallId: "c9", input }), undefined);
    input.command = "pwd";
    await pi.toolResult({ toolName: "bash", toolCallId: "c9", input, content: [], isError: false });
  });
  assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.ran"]);
  const expected = callIdentity("sess-1", "c9", "bash", { command: "ls" }).decisionId;
  assert.deepEqual(events.map((event) => event.extra.call_id), [expected, expected]);
});

test("a denied call is recorded as not run", async () => {
  const events: any[] = [];
  await withRuntime(mezmoWithLedger(false, events), async (audit) => {
    await saveLedger(join(audit, ".."));
    const result = (await fakePi().toolCall({ toolName: "bash", toolCallId: "c2", input: { command: "rm -rf x" } })) as any;
    assert.equal(result.block, true);
  });
  assert.equal(events.length, 1);
  assert.equal(events[0].event, "agent.tool_call.not_run");
  assert.equal(events[0].extra.output, JSON.stringify({ outcome: "denied", reason: "test policy" }));
});

test("a Ledger failure never blocks the call or holds it past the wait", async () => {
  for (const ledger of ["500", "throw", "hang"] as const) {
    const events: any[] = [];
    await withRuntime(mezmoWithLedger(true, events, ledger), async (audit) => {
      await saveLedger(join(audit, ".."));
      const started = Date.now();
      assert.equal(await fakePi().toolCall({ toolName: "read", toolCallId: "c3", input: { path: "a.txt" } }), undefined);
      assert.ok(Date.now() - started < 4000, `${ledger}: ${Date.now() - started} ms`);
    });
    assert.equal(events.length, 1, ledger);
  }
});

test("without saved settings nothing goes to the Ledger", async () => {
  const events: any[] = [];
  await withRuntime(mezmoWithLedger(true, events), async () => {
    assert.equal(await fakePi().toolCall({ toolName: "read", toolCallId: "c4", input: { path: "a.txt" } }), undefined);
  });
  assert.equal(events.length, 0);
});
