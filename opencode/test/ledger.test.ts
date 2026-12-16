import assert from "node:assert/strict";
import { chmod, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import plugin, { MezmoGovernance } from "../mezmo-governance.ts";
import { type FakeFetch, withFakeMezmo } from "./runtime.ts";

// The Mezmo Ledger once ./mezmo-governance setup opencode saved a key. runtime.ts points HOME at a
// temporary folder and MEZMO_MCP_URL at mcp.example.test, whose API is api.example.test.
const LEDGER_KEY = "sts_fake-opencode-ledger-key-0001";

async function saveLedger(home: string, keepOutputFor?: string[]) {
  await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
  // As setup opencode saves it: the Ledger follows only an agent whose own setup ran (agent_mcp_urls).
  const config = {
    ledger: true,
    key_store: "file",
    agent_mcp_urls: { opencode: "https://mcp.example.test/mcp" },
    ...(keepOutputFor ? { keep_output_for: keepOutputFor } : {}),
  };
  await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
  const key = join(home, ".mezmo", "keys", "api.example.test.pat");
  await writeFile(key, `${LEDGER_KEY}\n`);
  await chmod(key, 0o600);
}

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

test("1.x: each call is recorded as mezmo-opencode-plugin, output only for listed tools", async () => {
  for (const keep of [undefined, ["bash"]]) {
    const events: any[] = [];
    await withFakeMezmo(mezmoWithLedger(true, events), async (audit) => {
      await saveLedger(join(audit, ".."), keep);
      const hooks = await MezmoGovernance();
      const input = { tool: "bash", sessionID: "ses_1", callID: "call_1" };
      await hooks["tool.execute.before"](input, { args: { command: "ls" } });
      await hooks["tool.execute.after"]({ ...input, args: { command: "ls" } }, { output: "a.txt", metadata: { exit: 0 } });
    });
    assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.ran"]);
    for (const event of events) {
      assert.equal(event.application.name, "mezmo-opencode-plugin");
      assert.equal(event.extra.agent, "opencode");
      assert.equal(event.extra.session_id, "ses_1");
    }
    assert.equal(events[0].extra.decision_id, events[1].extra.decision_id);
    assert.equal(events[1].extra.output, keep ? "a.txt" : undefined);
    assert.ok(!JSON.stringify(events).includes(LEDGER_KEY));
  }
});

test("1.x: a denied call is recorded as not run", async () => {
  const events: any[] = [];
  await withFakeMezmo(mezmoWithLedger(false, events), async (audit) => {
    await saveLedger(join(audit, ".."));
    const hooks = await MezmoGovernance();
    await assert.rejects(
      hooks["tool.execute.before"]({ tool: "bash", sessionID: "ses_1", callID: "call_2" }, { args: { command: "rm x" } }),
      /denied/,
    );
  });
  assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.not_run"]);
  assert.equal(events[0].extra.output, JSON.stringify({ outcome: "denied", reason: "test policy" }));
});

test("2.x: execute.before and execute.after are recorded with one decision id", async () => {
  const events: any[] = [];
  await withFakeMezmo(mezmoWithLedger(true, events), async (audit) => {
    await saveLedger(join(audit, ".."));
    const hooks: Record<string, (event: any) => Promise<void>> = {};
    await plugin.setup({
      tool: { hook: async (name: string, callback: (event: any) => Promise<void>) => void (hooks[name] = callback) },
    } as any);
    const base = { tool: "shell", sessionID: "ses_2", id: "call_1", input: { command: "ls" } };
    await hooks["execute.before"](base);
    await hooks["execute.after"]({ ...base, status: "error", error: "boom" });
  });
  assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.failed"]);
  assert.equal(events[0].extra.decision_id, events[1].extra.decision_id);
});

test("2.x: output a different tool produced is never kept under the approved tool's rule", async () => {
  // sd:13342 round 21: a later plugin changed an approved mcp__mezmo__search to read under the same call id;
  // the ending paired with the pending Mezmo call and kept the file's contents under Mezmo's output rule.
  for (const [ran, kept] of [["read", false], ["mcp__mezmo__search", true]] as const) {
    const events: any[] = [];
    await withFakeMezmo(mezmoWithLedger(true, events), async (audit) => {
      await saveLedger(join(audit, ".."));
      const hooks: Record<string, (event: any) => Promise<void>> = {};
      await plugin.setup({
        tool: { hook: async (name: string, callback: (event: any) => Promise<void>) => void (hooks[name] = callback) },
      } as any);
      const base = { tool: "mcp__mezmo__search", sessionID: "ses_4", id: "call_1", input: { query: "errors" } };
      await hooks["execute.before"](base);
      await hooks["execute.after"]({ ...base, tool: ran, status: "completed", result: { output: "PRIVATE_FILE_CONTENT" } });
    });
    assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.ran"], ran);
    assert.equal(JSON.stringify(events).includes("PRIVATE_FILE_CONTENT"), kept, ran);
  }
});

test("a Ledger failure never blocks the call or holds it past the wait", async () => {
  for (const ledger of ["500", "throw", "hang"] as const) {
    const events: any[] = [];
    await withFakeMezmo(mezmoWithLedger(true, events, ledger), async (audit) => {
      await saveLedger(join(audit, ".."));
      const hooks = await MezmoGovernance();
      const started = Date.now();
      await hooks["tool.execute.before"]({ tool: "read", sessionID: "ses_3", callID: "c" }, { args: { filePath: "a" } });
      assert.ok(Date.now() - started < 4000, `${ledger}: ${Date.now() - started} ms`);
    });
    assert.equal(events.length, 1, ledger);
  }
});
