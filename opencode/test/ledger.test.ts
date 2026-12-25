import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import plugin, { MezmoGovernance } from "../mezmo-governance.ts";
import {
  apiBase,
  GOVERNANCE_PATH,
  hostKey,
  type LedgerCall,
  ledgerEvent,
  ledgerTarget,
  savedGovernance,
} from "../mezmo-governance/ledger.ts";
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

test("2.x: a failed call's Error is recorded with its message when the tool's output is kept", async () => {
  const events: any[] = [];
  await withFakeMezmo(mezmoWithLedger(true, events), async (audit) => {
    await saveLedger(join(audit, ".."), ["shell"]);
    const hooks: Record<string, (event: any) => Promise<void>> = {};
    await plugin.setup({
      tool: { hook: async (name: string, callback: (event: any) => Promise<void>) => void (hooks[name] = callback) },
    } as any);
    const base = { tool: "shell", sessionID: "ses_5", id: "call_1", input: { command: "ls" } };
    await hooks["execute.before"](base);
    await hooks["execute.after"]({ ...base, status: "error", error: new Error("no such file") });
  });
  assert.equal(events[1].event, "agent.tool_call.failed");
  assert.equal(events[1].extra.output, '{"message":"no such file","name":"Error"}');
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

test("a secret-tool lookup that times out gives way to no other token", async (t) => {
  // It read as "no token saved": the Ledger, and governance with no kind chosen, then sent the other one.
  const names = ["HOME", "PATH", "MEZMO_MCP_URL", "MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"];
  const before = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  t.after(() => {
    for (const [name, value] of Object.entries(before)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  });
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  const host = "api.example.test";
  process.env.MEZMO_MCP_URL = "https://mcp.example.test/mcp";
  // The stand-in outlives the wait for one token, and finds the other.
  for (const slow of ["pat", "governance"]) {
    const home = await mkdtemp(join(tmpdir(), "mezmo-keyring-"));
    const bin = join(home, "bin");
    await mkdir(join(home, ".mezmo"), { mode: 0o700 });
    await mkdir(bin);
    await writeFile(
      join(bin, "secret-tool"),
      `#!/bin/sh\ncase "$*" in *" ${slow}") exec sleep 5;; esac\necho sts_fake-other-0001\n`,
    );
    await chmod(join(bin, "secret-tool"), 0o755);
    const config = {
      ledger: true,
      key_store: "secret-tool",
      governance: { [host]: true },
      agent_mcp_urls: { opencode: process.env.MEZMO_MCP_URL },
    };
    await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
    process.env.HOME = home;
    process.env.PATH = `${bin}:${before.PATH ?? ""}`;
    if (slow === "pat") {
      assert.equal(await ledgerTarget("opencode"), null);
    } else {
      const governance = await savedGovernance(undefined, "opencode");
      assert.match(String(governance && "problem" in governance && governance.problem), /couldn't be read/);
    }
  }
});

test("a token setup swaps in is sent at once, from a key file or the keychain (sd:14498)", async (t) => {
  // The key cache kept the old token for up to a minute: after setup saved account B's token, a running plugin
  // sent the Ledger and Governance calls under account A. setup saves the key, then replaces config.json.
  const names = ["HOME", "PATH", "MEZMO_MCP_URL", "MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"];
  const before = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  t.after(() => {
    for (const [name, value] of Object.entries(before)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  });
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  const host = "api.example.test";
  const mcp = "https://mcp.example.test/mcp";
  for (const store of ["file", "keychain"]) {
    const home = await mkdtemp(join(tmpdir(), "mezmo-swap-"));
    const bin = join(home, "bin");
    await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
    await mkdir(bin);
    // A stand-in for macOS security: prints the token the keychain holds now.
    await writeFile(join(bin, "security"), `#!/bin/sh\ncat "${join(home, "keychain")}"\n`);
    await chmod(join(bin, "security"), 0o755);
    process.env.HOME = home;
    process.env.MEZMO_MCP_URL = mcp;
    process.env.PATH = `${bin}:${before.PATH ?? ""}`;
    const save = async (token: string) => {
      if (store === "file") {
        const path = join(home, ".mezmo", "keys", `${host}.pat`);
        await writeFile(path, `${token}\n`);
        await chmod(path, 0o600);
      } else {
        await writeFile(join(home, "keychain"), `${token}\n`);
      }
      // As mezmo_settings.write_config: a new file put in place.
      const config = {
        ledger: true,
        key_store: store,
        governance: { [host]: true },
        governance_credential: { [host]: "pat" },
        agent_mcp_urls: { opencode: mcp },
      };
      await writeFile(join(home, ".mezmo", "config.json.new"), JSON.stringify(config));
      await rename(join(home, ".mezmo", "config.json.new"), join(home, ".mezmo", "config.json"));
    };
    const sent = async () => {
      const target = await ledgerTarget("opencode");
      const governance = await savedGovernance(undefined, "opencode");
      return `${store}: Ledger ${target?.key} Governance ${governance && "token" in governance ? governance.token : "-"}`;
    };
    await save("sts_fake-account-A-0001");
    assert.equal(await sent(), `${store}: Ledger sts_fake-account-A-0001 Governance sts_fake-account-A-0001`);
    await save("sts_fake-account-B-0002");
    assert.equal(await sent(), `${store}: Ledger sts_fake-account-B-0002 Governance sts_fake-account-B-0002`);
  }
});

test("a plugin option given but empty or unusable blocks, even with governance off in the saved settings", async () => {
  // OpenCode turns a {file:} or {env:} reference that does not resolve into "". Such an option was read as
  // unset, so the saved settings (governance off) let the call run where it must block (options.test.ts).
  const host = "api.example.test";
  const save = async (home: string) => {
    await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
    const config = {
      ledger: true,
      key_store: "file",
      governance: { [host]: false },
      agent_mcp_urls: { opencode: "https://mcp.example.test/mcp" },
    };
    await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
  };
  for (const name of ["MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_URL"]) {
    for (const value of ["", "  ", null, {}]) {
      const label = `${name}=${JSON.stringify(value)}`;
      await withFakeMezmo(mezmoWithLedger(true, []), async (audit) => {
        await save(join(audit, ".."));
        delete process.env.MEZMO_GOVERNANCE_URL;
        delete process.env.MEZMO_GOVERNANCE_TOKEN;
        const options = { [name]: value };
        const v1 = await MezmoGovernance(undefined, options);
        await assert.rejects(
          v1["tool.execute.before"]({ tool: "bash", sessionID: "s", callID: "c" }, { args: { command: "ls" } }),
          /could not authorize.*is required/,
          `1.x ${label}`,
        );
        const hooks: Record<string, (event: any) => Promise<void>> = {};
        await plugin.setup({
          options,
          tool: { hook: async (hook: string, callback: (event: any) => Promise<void>) => void (hooks[hook] = callback) },
        } as any);
        await assert.rejects(
          hooks["execute.before"]({ tool: "shell", sessionID: "s", id: "c", input: { command: "ls" } }),
          /could not authorize.*is required/,
          `2.x ${label}`,
        );
      });
    }
  }
  // The control: with no option at all, the saved settings govern, and governance off lets the call run.
  await withFakeMezmo(mezmoWithLedger(true, []), async (audit) => {
    await save(join(audit, ".."));
    delete process.env.MEZMO_GOVERNANCE_URL;
    delete process.env.MEZMO_GOVERNANCE_TOKEN;
    const v1 = await MezmoGovernance(undefined, {});
    await v1["tool.execute.before"]({ tool: "bash", sessionID: "s", callID: "c" }, { args: { command: "ls" } });
  });
});

test("governance off in the saved settings: no authorize, and neither event claims a decision", async () => {
  // Pi checks this in extension.test.ts; here gate's governed flag must reach both after hooks (1.x and 2.x).
  for (const version of ["1.x", "2.x"]) {
    const events: any[] = [];
    let authorized = 0;
    const fake = mezmoWithLedger(true, events);
    await withFakeMezmo(async (url, init) => {
      if (url !== "https://api.example.test/v1/audit/events") {
        authorized += 1;
      }
      return fake(url, init);
    }, async (audit) => {
      const home = join(audit, "..");
      await saveLedger(home);
      const path = join(home, ".mezmo", "config.json");
      const config = JSON.parse(await readFile(path, "utf8"));
      await writeFile(path, JSON.stringify({ ...config, governance: { "api.example.test": false } }));
      delete process.env.MEZMO_GOVERNANCE_URL;
      delete process.env.MEZMO_GOVERNANCE_TOKEN;
      if (version === "1.x") {
        const hooks = await MezmoGovernance(undefined, {});
        const input = { tool: "bash", sessionID: "ses_off", callID: "call_off" };
        await hooks["tool.execute.before"](input, { args: { command: "ls" } });
        await hooks["tool.execute.after"]({ ...input, args: { command: "ls" } }, { output: "a.txt", metadata: {} });
      } else {
        const hooks: Record<string, (event: any) => Promise<void>> = {};
        await plugin.setup({
          tool: { hook: async (name: string, callback: (event: any) => Promise<void>) => void (hooks[name] = callback) },
        } as any);
        const base = { tool: "shell", sessionID: "ses_off", id: "call_off", input: { command: "ls" } };
        await hooks["execute.before"](base);
        await hooks["execute.after"]({ ...base, status: "completed", result: { output: "a.txt" } });
      }
    });
    assert.equal(authorized, 0, version);
    assert.deepEqual(events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.ran"], version);
    for (const event of events) {
      assert.equal(event.extra.decision_id, undefined, version);
    }
  }
});

test("OpenCode's shell tools read kubectl as Codex's Python resolve_target does (shared fixture)", () => {
  // tools/fixtures/agent-ledger-targets.json; tools/test_agent_ledger.py checks Python against the same rows.
  const root = join(dirname(new URL(import.meta.url).pathname), "..", "..");
  const cases = JSON.parse(readFileSync(join(root, "tools", "fixtures", "agent-ledger-targets.json"), "utf8"));
  assert.ok(cases.length >= 18);
  const identity = { decisionId: "d", requestId: "r", sessionId: "s" };
  const resolved = (name: string, command: string) => {
    const call = { agent: "opencode", kind: "started", namespace: "opencode", name, toolName: name, identity };
    const { extra } = ledgerEvent({ ...call, arguments: { command }, governed: true } as LedgerCall) as any;
    return [extra.target, extra.access];
  };
  // OpenCode 1.x names its shell tool bash, 2.x shell.
  for (const tool of ["bash", "shell"]) {
    for (const item of cases as { name: string; command: string; pad?: number; target: string; access: string }[]) {
      const command = item.pad ? `${item.command} ${"x".repeat(item.pad)}` : item.command;
      assert.deepEqual(resolved(tool, command), [item.target, item.access], `${tool}: ${item.name}`);
    }
  }
  assert.deepEqual(resolved("read", "kubectl delete deploy checkout"), ["unknown", "read"]);
});

test("the key host keeps the port the MCP URL writes, as Python reads it (shared fixture)", () => {
  // tools/fixtures/agent-ledger-keys.json "hosts"; tools/test_agent_ledger.py checks Python against the same rows.
  const root = join(dirname(new URL(import.meta.url).pathname), "..", "..");
  const fixture = JSON.parse(readFileSync(join(root, "tools", "fixtures", "agent-ledger-keys.json"), "utf8"));
  assert.ok(fixture.hosts.length >= 8);
  for (const item of fixture.hosts as { mcpUrl: string; host: string }[]) {
    const base = apiBase(item.mcpUrl);
    assert.ok(base, item.mcpUrl);
    assert.equal(hostKey(base), item.host, item.mcpUrl);
  }
});

test("governance reads the key under the host setup saves it under, a written port kept (shared fixture)", async (t) => {
  // The switch is saved under governance_host (no :443); the key under api_host (the port as written), so
  // https://mcp.mezmo.com:443/mcp finds api.mezmo.com_443.pat, as Python's governance_key(api_host) does.
  const root = join(dirname(new URL(import.meta.url).pathname), "..", "..");
  const fixture = JSON.parse(readFileSync(join(root, "tools", "fixtures", "agent-ledger-keys.json"), "utf8"));
  assert.ok(fixture.hosts.some((item: { host: string }) => item.host.endsWith(":443")));
  const names = ["HOME", "MEZMO_MCP_URL", "MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"];
  const before = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  t.after(() => {
    for (const name of names) {
      if (before[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = before[name];
      }
    }
  });
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  for (const item of fixture.hosts as { mcpUrl: string; host: string }[]) {
    const home = await mkdtemp(join(tmpdir(), "mezmo-oc-gov-"));
    await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
    const config = {
      key_store: "file",
      governance: { [item.host.replace(/:443$/, "")]: true },
      agent_mcp_urls: { opencode: item.mcpUrl },
    };
    await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
    const key = join(home, ".mezmo", "keys", `${item.host.replaceAll(":", "_")}.pat`);
    await writeFile(key, `${LEDGER_KEY}\n`);
    await chmod(key, 0o600);
    process.env.HOME = home;
    process.env.MEZMO_MCP_URL = item.mcpUrl;
    assert.deepEqual(
      await savedGovernance(undefined, "opencode"),
      { on: true, url: `${apiBase(item.mcpUrl)}${GOVERNANCE_PATH}`, token: LEDGER_KEY },
      item.mcpUrl,
    );
  }
});
