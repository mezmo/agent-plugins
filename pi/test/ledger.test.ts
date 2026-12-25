import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { chmod, mkdir, mkdtemp, rename, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  application,
  apiBase,
  duplicateKey,
  GOVERNANCE_PATH,
  type LedgerCall,
  ledgerEvent,
  hostKey,
  ledgerTarget,
  record,
  savedGovernance,
} from "../ledger.ts";

const REPO = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const FIXTURE = join(REPO, "tools", "fixtures", "agent-ledger-events.json");
const FAKE_KEY = "sts_fake-ts-ledger-key-0001";

type Case = { name: string; input: LedgerCall; event: Record<string, unknown> };

test("each event matches the one Codex's Python ledger_event builds (shared fixture)", (t) => {
  if (!existsSync(FIXTURE)) {
    t.skip("the fixture needs the whole repository");
    return;
  }
  const cases = JSON.parse(readFileSync(FIXTURE, "utf8")) as Case[];
  assert.ok(cases.length >= 9);
  for (const item of cases) {
    const { timestamp, ...event } = ledgerEvent(item.input);
    assert.match(String(timestamp), /^\d{4}-\d\d-\d\dT/);
    assert.deepEqual(event, item.event, item.name);
  }
});

const TARGETS = join(REPO, "tools", "fixtures", "agent-ledger-targets.json");
type TargetCase = { name: string; command: string; pad?: number; target: string; access: string };

// The (target, access) of one built-in call, as its event records them.
function shellTarget(agent: string, name: string, command: string): [unknown, unknown] {
  const identity = { decisionId: "d", requestId: "r", sessionId: "s" };
  const call = { agent, kind: "started", namespace: agent, name, toolName: name, arguments: { command }, identity };
  const { extra } = ledgerEvent({ ...call, governed: true } as LedgerCall) as { extra: Record<string, unknown> };
  return [extra.target, extra.access];
}

test("Pi's bash reads kubectl as Codex's Python resolve_target does (shared fixture)", (t) => {
  if (!existsSync(TARGETS)) {
    t.skip("the fixture needs the whole repository");
    return;
  }
  const cases = JSON.parse(readFileSync(TARGETS, "utf8")) as TargetCase[];
  assert.ok(cases.length >= 18);
  for (const { name, command, pad, target, access } of cases) {
    const full = pad ? `${command} ${"x".repeat(pad)}` : command;
    assert.deepEqual(shellTarget("pi", "bash", full), [target, access], name);
  }
  // Only the agent's own shell tool is read: Pi has no shell tool named shell.
  assert.deepEqual(shellTarget("pi", "shell", "kubectl delete deploy checkout"), ["unknown", "read"]);
  assert.deepEqual(shellTarget("pi", "read", "kubectl delete deploy checkout"), ["unknown", "read"]);
});

test("the application is named for the agent", () => {
  assert.equal(application("pi"), "mezmo-pi-plugin");
  assert.equal(application("opencode"), "mezmo-opencode-plugin");
});

test("the API base follows the MCP URL as setup's does", () => {
  assert.equal(apiBase("https://mcp.mezmo.com/mcp"), "https://api.mezmo.com");
  assert.equal(apiBase("https://mcp.dev.example.test:8443/mcp"), "https://api.dev.example.test:8443");
  assert.equal(apiBase("http://127.0.0.1:9000/mcp"), "http://127.0.0.1:9000");
  for (const refused of ["http://mcp.example.test/mcp", "https://example.test/mcp", "https://u:p@mcp.example.test/", "nope"]) {
    assert.equal(apiBase(refused), null, refused);
  }
});

// --- sending -----------------------------------------------------------------------------------

type Seen = { url: string; authorization: string | undefined; body: unknown[] };

async function standIn(status: number, delayMs = 0): Promise<{ server: Server; port: number; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("end", () => {
      seen.push({ url: request.url ?? "", authorization: request.headers.authorization, body: JSON.parse(body || "[]") });
      setTimeout(() => {
        response.writeHead(status, { "Content-Type": "application/json" });
        response.end(JSON.stringify({ accepted: 1 }));
      }, delayMs).unref();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return { server, port: typeof address === "object" && address ? address.port : 0, seen };
}

// Settings as setup <agent> saves them; for Pi and OpenCode both, unless CONFIG names its own agent_mcp_urls.
async function savedSettings(port: number, config: Record<string, unknown>, key: string | null = FAKE_KEY) {
  const home = await mkdtemp(join(tmpdir(), "mezmo-ledger-"));
  await mkdir(join(home, ".mezmo", "keys"), { recursive: true, mode: 0o700 });
  const url = `http://127.0.0.1:${port}/mcp`;
  const saved = "agent_mcp_urls" in config ? config : { ...config, agent_mcp_urls: { pi: url, opencode: url } };
  await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(saved));
  if (key !== null) {
    const path = join(home, ".mezmo", "keys", `127.0.0.1_${port}.pat`);
    await writeFile(path, `${key}\n`);
    await chmod(path, 0o600);
  }
  return home;
}

async function withHome<T>(home: string, port: number, fn: () => Promise<T>): Promise<T> {
  const previous = { HOME: process.env.HOME, MEZMO_MCP_URL: process.env.MEZMO_MCP_URL };
  process.env.HOME = home;
  process.env.MEZMO_MCP_URL = `http://127.0.0.1:${port}/mcp`;
  try {
    return await fn();
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
}

const CALL: Omit<LedgerCall, "keepOutputFor"> = {
  agent: "pi",
  kind: "ran",
  namespace: "pi",
  name: "read",
  toolName: "read",
  arguments: { path: "a.txt" },
  identity: { decisionId: "d-1", requestId: "pi:s1:t1#x", sessionId: "s1" },
  governed: true,
  response: "secret text",
};

test("record sends the event with the saved key and the saved keep_output_for", async () => {
  const { server, port, seen } = await standIn(202);
  try {
    const home = await savedSettings(port, { ledger: true, key_store: "file", keep_output_for: ["read"] });
    await withHome(home, port, () => record(CALL));
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, "/v1/audit/events");
    assert.equal(seen[0].authorization, `Token ${FAKE_KEY}`);
    const [event] = seen[0].body as Record<string, Record<string, unknown>>[];
    assert.equal(event.application.name, "mezmo-pi-plugin");
    assert.equal(event.extra.output, "secret text");
  } finally {
    server.close();
  }
});

test("record sends no output for a call that gave none", async () => {
  const { server, port, seen } = await standIn(202);
  try {
    const home = await savedSettings(port, { ledger: true, key_store: "file", keep_output_for: ["read"] });
    for (const response of [null, undefined]) {
      await withHome(home, port, () => record({ ...CALL, response }));
    }
    assert.equal(seen.length, 2);
    for (const { body } of seen) {
      const [event] = body as Record<string, Record<string, unknown>>[];
      assert.equal("output" in event.extra, false);
    }
  } finally {
    server.close();
  }
});

test("a kept output that is or holds an Error keeps its name and message", () => {
  const error = new TypeError("no such file");
  const shown = '{"message":"no such file","name":"TypeError"}';
  for (const [response, output] of [[error, shown], [{ cause: error }, `{"cause":${shown}}`]]) {
    const event = ledgerEvent({ ...CALL, kind: "failed", response, keepOutputFor: ["read"] }) as { extra: Record<string, unknown> };
    assert.equal(event.extra.output, output);
  }
});

test("record sends nothing with the Ledger off, no settings or no key", async () => {
  const { server, port, seen } = await standIn(202);
  try {
    for (const [config, key] of [
      [{ ledger: false, key_store: "file" }, FAKE_KEY],
      [{ ledger: true }, FAKE_KEY],
      [{ ledger: true, key_store: "file" }, null],
    ] as const) {
      const home = await savedSettings(port, config, key);
      await withHome(home, port, () => record(CALL));
      assert.equal(await withHome(home, port, () => ledgerTarget("pi")), null);
    }
    const empty = await mkdtemp(join(tmpdir(), "mezmo-ledger-"));
    await withHome(empty, port, () => record(CALL));
    assert.equal(seen.length, 0);
  } finally {
    server.close();
  }
});

test("a key file others can read is not used", async () => {
  const { server, port, seen } = await standIn(202);
  try {
    const home = await savedSettings(port, { ledger: true, key_store: "file" });
    await chmod(join(home, ".mezmo", "keys", `127.0.0.1_${port}.pat`), 0o644);
    await withHome(home, port, () => record(CALL));
    assert.equal(seen.length, 0);
  } finally {
    server.close();
  }
});

test("a Ledger failure never rejects or holds the call past the wait", async () => {
  for (const [status, delay] of [[500, 0], [400, 0], [202, 5000]]) {
    const { server, port } = await standIn(status, delay);
    try {
      const home = await savedSettings(port, { ledger: true, key_store: "file" });
      const started = Date.now();
      await withHome(home, port, () => record(CALL, undefined, 300));
      assert.ok(Date.now() - started < 1500, `status ${status} delay ${delay} took ${Date.now() - started} ms`);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  }
});

test("a fetch that never settles and holds no handle still resolves by the wait (B2)", async () => {
  // Only record()'s own deadline keeps the process alive here: an unref'd timer let Node exit
  // with the call still pending.
  const home = await savedSettings(9, { ledger: true, key_store: "file" });
  const started = Date.now();
  await withHome(home, 9, () => record(CALL, () => new Promise(() => undefined), 300));
  assert.ok(Date.now() - started < 1500, `took ${Date.now() - started} ms`);
});

test("an unreachable Ledger or a throwing fetch never rejects", async () => {
  const home = await savedSettings(9, { ledger: true, key_store: "file" });
  await withHome(home, 9, () => record(CALL, undefined, 300));
  await withHome(home, 9, () =>
    record(CALL, () => {
      throw new Error("fetch blew up");
    }),
  );
});

test("the key never reaches the event", async () => {
  const { server, port, seen } = await standIn(202);
  try {
    const home = await savedSettings(port, { ledger: true, key_store: "file", keep_output_for: ["*"] });
    await withHome(home, port, () => record({ ...CALL, kind: "started" }));
    assert.equal(seen.length, 1);
    assert.ok(!JSON.stringify(seen[0].body).includes(FAKE_KEY));
  } finally {
    server.close();
  }
});

test("governance follows the saved settings as the Python hooks do (saved_settings, governance_key)", async (t) => {
  // No server is reached: savedGovernance only reads ~/.mezmo. The variables this shell may set go first.
  const shell = { URL: process.env.MEZMO_GOVERNANCE_URL, TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[`MEZMO_GOVERNANCE_${name}`] = value;
      }
    }
  });
  const port = 9;
  const host = `127.0.0.1:${port}`;
  const url = `http://${host}/governance/workflow/authorize`;
  const off = await savedSettings(port, { ledger: true, key_store: "file", governance: { [host]: false } });
  assert.deepEqual(await withHome(off, port, () => savedGovernance(undefined, "pi")), { on: false });
  const on = await savedSettings(port, { ledger: true, key_store: "file", governance: { [host]: true } });
  assert.deepEqual(await withHome(on, port, () => savedGovernance(undefined, "pi")), { on: true, url, token: FAKE_KEY });
  // An older setup's one switch covers every host.
  const all = await savedSettings(port, { key_store: "file", governance: true });
  assert.deepEqual(await withHome(all, port, () => savedGovernance(undefined, "pi")), { on: true, url, token: FAKE_KEY });
  // Either variable, or an OpenCode option, set: the plugin reads those, not the saved settings.
  process.env.MEZMO_GOVERNANCE_URL = "https://api.example.test/governance/workflow/authorize";
  try {
    assert.equal(await withHome(on, port, () => savedGovernance(undefined, "pi")), null);
  } finally {
    delete process.env.MEZMO_GOVERNANCE_URL;
  }
  assert.equal(await withHome(on, port, () => savedGovernance({ MEZMO_GOVERNANCE_TOKEN: "x" }, "pi")), null);
  // An option given counts whatever its value: OpenCode makes an unresolved reference "", which must block.
  for (const value of ["", "  ", null, {}]) {
    assert.equal(await withHome(off, port, () => savedGovernance({ MEZMO_GOVERNANCE_TOKEN: value }, "pi")), null);
  }
  // An empty variable counts as unset, as the Python hooks read one (governance_hook._setting).
  process.env.MEZMO_GOVERNANCE_TOKEN = " ";
  try {
    assert.deepEqual(await withHome(off, port, () => savedGovernance(undefined, "pi")), { on: false });
  } finally {
    delete process.env.MEZMO_GOVERNANCE_TOKEN;
  }
  // No settings: the variables, as before setup.
  const empty = await mkdtemp(join(tmpdir(), "mezmo-ledger-"));
  assert.equal(await withHome(empty, port, () => savedGovernance(undefined, "pi")), null);
  // Fails closed: an unreadable config.json, a missing key, or a service token setup chose and can't find.
  const broken = await savedSettings(port, {});
  await writeFile(join(broken, ".mezmo", "config.json"), "{not json");
  const noKey = await savedSettings(port, { key_store: "file", governance: { [host]: true } }, null);
  const chosen = await savedSettings(port, {
    key_store: "file",
    governance: { [host]: true },
    governance_credential: { [host]: "governance" },
  });
  for (const home of [broken, noKey, chosen]) {
    const found = await withHome(home, port, () => savedGovernance(undefined, "pi"));
    assert.ok(found && found.on && "problem" in found, JSON.stringify(found));
    assert.ok(!JSON.stringify(found).includes(FAKE_KEY));
  }
});

test("a config.json naming a key twice reads as unreadable, as Python reads it (sd:13342 round 13)", async (t) => {
  const shell = { URL: process.env.MEZMO_GOVERNANCE_URL, TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[`MEZMO_GOVERNANCE_${name}`] = value;
      }
    }
  });
  // JSON.parse keeps the last agent_mcp_urls: Pi's entry in the first would be lost. Python refuses the file
  // (mezmo_settings.read_config): governance blocks, the Ledger sends nothing.
  const home = await savedSettings(9, { ledger: true, key_store: "file", governance: { "127.0.0.1:9": true } });
  const url = "http://127.0.0.1:9/mcp";
  await writeFile(join(home, ".mezmo", "config.json"),
    `{"ledger": true, "key_store": "file", "agent_mcp_urls": {"pi": "${url}"}, "agent_mcp_urls": {"droid": "${url}"}}`);
  assert.equal(duplicateKey('{"a": {"x": 1}, "b": {"x": 2}}'), null);
  assert.equal(duplicateKey('{"a": 1, "a": 2}'), "a");
  assert.equal(await withHome(home, 9, () => ledgerTarget("pi")), null);
  const found = await withHome(home, 9, () => savedGovernance(undefined, "pi"));
  assert.ok(found && found.on && "problem" in found && found.problem.includes("can't be read"), JSON.stringify(found));
});

test("keys are read under the host setup saves them under (shared fixture, as Python saves)", async () => {
  // tools/fixtures/agent-ledger-keys.json "hosts"; tools/test_agent_ledger.py checks setup and the hooks against
  // the same table. A port the URL writes stays in the host on both sides: https://mcp.mezmo.com:443/mcp is
  // api.mezmo.com:443, as mezmo_settings.api_host reads it.
  const fixture = JSON.parse(readFileSync(join(REPO, "tools", "fixtures", "agent-ledger-keys.json"), "utf8"));
  assert.ok(fixture.hosts.length >= 8);
  for (const item of fixture.hosts as { mcpUrl: string; host: string }[]) {
    const base = apiBase(item.mcpUrl);
    assert.ok(base, item.mcpUrl);
    assert.equal(hostKey(base), item.host, item.mcpUrl);
  }
  const url = "https://MCP.Mezmo.com:443/mcp";
  const home = await savedSettings(9, { ledger: true, key_store: "file", agent_mcp_urls: { pi: url } }, null);
  const path = join(home, ".mezmo", "keys", "api.mezmo.com_443.pat");
  await writeFile(path, `${FAKE_KEY}\n`);
  await chmod(path, 0o600);
  const target = await withHome(home, 9, () => {
    process.env.MEZMO_MCP_URL = url;
    return ledgerTarget("pi");
  });
  assert.equal(target?.key, FAKE_KEY);
  assert.equal(target?.url, "https://api.mezmo.com:443/v1/audit/events");
});

test("governance reads the key under the host setup saves it under, a written port kept (shared fixture)", async (t) => {
  const shell = { URL: process.env.MEZMO_GOVERNANCE_URL, TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[`MEZMO_GOVERNANCE_${name}`] = value;
      }
    }
  });
  // The switch is saved under governance_host (no :443); the key under api_host (the port as written), so
  // https://mcp.mezmo.com:443/mcp finds api.mezmo.com_443.pat, as Python's governance_key(api_host) does.
  const fixture = JSON.parse(readFileSync(join(REPO, "tools", "fixtures", "agent-ledger-keys.json"), "utf8"));
  assert.ok(fixture.hosts.some((item: { host: string }) => item.host.endsWith(":443")));
  for (const item of fixture.hosts as { mcpUrl: string; host: string }[]) {
    const config = {
      key_store: "file",
      governance: { [item.host.replace(/:443$/, "")]: true },
      agent_mcp_urls: { pi: item.mcpUrl },
    };
    const home = await savedSettings(9, config, null);
    const path = join(home, ".mezmo", "keys", `${item.host.replaceAll(":", "_")}.pat`);
    await writeFile(path, `${FAKE_KEY}\n`);
    await chmod(path, 0o600);
    const found = await withHome(home, 9, () => {
      process.env.MEZMO_MCP_URL = item.mcpUrl;
      return savedGovernance(undefined, "pi");
    });
    assert.deepEqual(found, { on: true, url: `${apiBase(item.mcpUrl)}${GOVERNANCE_PATH}`, token: FAKE_KEY }, item.mcpUrl);
  }
});

test("a key that can't be read is never passed over for the other (shared fixture, as Python chooses)", async (t) => {
  // tools/fixtures/agent-ledger-keys.json; tools/test_agent_ledger.py checks Python against the same cases.
  const fixture = JSON.parse(readFileSync(join(REPO, "tools", "fixtures", "agent-ledger-keys.json"), "utf8"));
  const shell = { URL: process.env.MEZMO_GOVERNANCE_URL, TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[`MEZMO_GOVERNANCE_${name}`] = value;
      }
    }
  });
  assert.equal(fixture.mcpUrl, "http://127.0.0.1:9/mcp");
  assert.ok(fixture.cases.length >= 10);
  const kinds: Record<string, string> = Object.fromEntries(
    Object.entries(fixture.values as Record<string, string>).map(([kind, value]) => [value, kind]),
  );
  for (const item of fixture.cases) {
    const home = await savedSettings(9, item.config, null);
    for (const [kind, mode] of Object.entries(item.keys as Record<string, string | null>)) {
      if (mode !== null) {
        const path = join(home, ".mezmo", "keys", `127.0.0.1_9.${kind}`);
        await writeFile(path, `${fixture.values[kind]}\n`);
        await chmod(path, Number.parseInt(mode, 8));
      }
    }
    const target = await withHome(home, 9, () => ledgerTarget("pi"));
    assert.equal(target ? kinds[target.key] : null, item.ledger, item.name);
    const found = await withHome(home, 9, () => savedGovernance(undefined, "pi"));
    assert.ok(found && found.on, item.name);
    const outcome = "problem" in found ? "blocked" : "token" in found ? kinds[found.token] : "off";
    assert.equal(outcome, item.governance, item.name);
    if ("problem" in found) {
      assert.ok(!found.problem.includes("sts_fake-fixture"), item.name);
    }
  }
});

test("with no MEZMO_MCP_URL the plugin follows the environment setup used, or blocks (sd:13342 round 5)", async (t) => {
  // OpenCode's service, or an app started from the Dock, gets no shell variables: the plugin reads the MCP URL
  // setup recorded for its agent, never production, whose governance is off. With none recorded for it and
  // governance on only for another environment, it can't tell where it is: on, with a problem, never off.
  const shell = {
    MEZMO_GOVERNANCE_URL: process.env.MEZMO_GOVERNANCE_URL,
    MEZMO_GOVERNANCE_TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN,
  };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[name] = value;
      }
    }
  });
  const port = 9;
  const host = `127.0.0.1:${port}`;
  const config = { ledger: true, key_store: "file", governance: { [host]: true } };
  const clean = async <T>(home: string, fn: () => Promise<T>): Promise<T> =>
    withHome(home, port, async () => {
      delete process.env.MEZMO_MCP_URL;
      return fn();
    });
  const governed = { on: true, url: `http://${host}/governance/workflow/authorize`, token: FAKE_KEY };
  // setup cursor on this (dev) environment with governance on, then setup pi on production with it off
  // (round 6): each reads its own, so Pi is ungoverned on production and Cursor, here OpenCode, stays governed.
  const two = await savedSettings(port, {
    ...config,
    governance: { [host]: true, "api.mezmo.com": false },
    agent_mcp_urls: { opencode: `http://${host}/mcp`, pi: "https://mcp.mezmo.com/mcp" },
  });
  assert.deepEqual(await clean(two, () => savedGovernance(undefined, "opencode")), governed);
  assert.equal((await clean(two, () => ledgerTarget("opencode")))?.url, `http://${host}/v1/audit/events`);
  assert.deepEqual(await clean(two, () => savedGovernance(undefined, "pi")), { on: false });
  // setup <agent> never ran for this agent (none saved, an empty one, or only another agent's): it does what it
  // did before setup, no Ledger and governance from the variables, so null (round 7: no consent).
  for (const unrecorded of [
    { ...config, agent_mcp_urls: {} },
    { ...config, agent_mcp_urls: { opencode: "" } },
    { ...config, agent_mcp_urls: { cursor: `http://${host}/mcp` } },
  ]) {
    const home = await savedSettings(port, unrecorded);
    assert.equal(await clean(home, () => savedGovernance(undefined, "opencode")), null);
    assert.equal(await clean(home, () => ledgerTarget("opencode")), null);
  }
});

test("another agent's setup is no consent: Pi and OpenCode send nothing until their own (sd:13342 round 7)", async (t) => {
  // setup cursor turns the Ledger on and saves the token; Pi and OpenCode, installed but never set up, must
  // send no Ledger event and read no saved governance, with MEZMO_MCP_URL set or not.
  const shell = {
    MEZMO_GOVERNANCE_URL: process.env.MEZMO_GOVERNANCE_URL,
    MEZMO_GOVERNANCE_TOKEN: process.env.MEZMO_GOVERNANCE_TOKEN,
  };
  delete process.env.MEZMO_GOVERNANCE_URL;
  delete process.env.MEZMO_GOVERNANCE_TOKEN;
  t.after(() => {
    for (const [name, value] of Object.entries(shell)) {
      if (value !== undefined) {
        process.env[name] = value;
      }
    }
  });
  const { server, port, seen } = await standIn(202);
  t.after(() => server.close());
  const host = `127.0.0.1:${port}`;
  const home = await savedSettings(port, {
    ledger: true,
    key_store: "file",
    governance: { [host]: false },
    agent_mcp_urls: { cursor: `http://${host}/mcp` },
  });
  for (const agent of ["pi", "opencode"]) {
    await withHome(home, port, () => record({ ...CALL, agent, kind: "started" }));
    assert.equal(await withHome(home, port, () => ledgerTarget(agent)), null);
    assert.equal(await withHome(home, port, () => savedGovernance(undefined, agent)), null);
  }
  assert.deepEqual(seen, []);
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
      agent_mcp_urls: { pi: process.env.MEZMO_MCP_URL },
    };
    await writeFile(join(home, ".mezmo", "config.json"), JSON.stringify(config));
    process.env.HOME = home;
    process.env.PATH = `${bin}:${before.PATH ?? ""}`;
    if (slow === "pat") {
      assert.equal(await ledgerTarget("pi"), null);
    } else {
      const governance = await savedGovernance(undefined, "pi");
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
        agent_mcp_urls: { pi: mcp },
      };
      await writeFile(join(home, ".mezmo", "config.json.new"), JSON.stringify(config));
      await rename(join(home, ".mezmo", "config.json.new"), join(home, ".mezmo", "config.json"));
    };
    const sent = async () => {
      const target = await ledgerTarget("pi");
      const governance = await savedGovernance(undefined, "pi");
      return `${store}: Ledger ${target?.key} Governance ${governance && "token" in governance ? governance.token : "-"}`;
    };
    await save("sts_fake-account-A-0001");
    assert.equal(await sent(), `${store}: Ledger sts_fake-account-A-0001 Governance sts_fake-account-A-0001`);
    await save("sts_fake-account-B-0002");
    assert.equal(await sent(), `${store}: Ledger sts_fake-account-B-0002 Governance sts_fake-account-B-0002`);
  }
});
