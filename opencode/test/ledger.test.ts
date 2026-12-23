import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { callDigest, callIdentity } from "../mezmo-governance/client.ts";
import { MezmoGovernance } from "../mezmo-governance.ts";
import { APPLICATION } from "../mezmo-governance/ledger.ts";
import { LEDGER, mezmo, settle, withFakeMezmo } from "./runtime.ts";

type Hooks = Awaited<ReturnType<typeof MezmoGovernance>>;
const SHELL = { tool: "bash", sessionID: "ses_1", callID: "call_1" };

// Run the plugin on OpenCode 1.x, with the MCP servers of `config`.
async function onV1(
  service: ReturnType<typeof mezmo>,
  fn: (hooks: Hooks) => Promise<void>,
  options: Record<string, unknown> = LEDGER,
) {
  await withFakeMezmo(service.fetch, async () => {
    const hooks = await MezmoGovernance({ client: { session: { get: async () => ({ data: {} }) } } }, options);
    await hooks.config?.({ mcp: { mezmo: {}, github: {}, git: {}, my: {}, "my.server": {} } });
    await fn(hooks);
  });
}

async function call(hooks: Hooks, input: typeof SHELL, args: Record<string, unknown>, output: any) {
  await hooks["tool.execute.before"](input, { args });
  await hooks["tool.execute.after"]({ ...input, args }, output);
  await settle();
  return output;
}

test("a shell call is recorded when it starts and when it ends", async () => {
  const service = mezmo();
  const command = "kubectl rollout restart deploy/payments -n prod";
  await onV1(service, async (hooks) => {
    await call(hooks, SHELL, { command, description: "Restart  payments" }, { output: "restarted", metadata: { exit: 0 } });
  });
  const identity = callIdentity("ses_1", "call_1", "bash", { command, description: "Restart  payments" });
  const [started, ran] = service.events;
  assert.equal(service.events.length, 2);
  const { timestamp, ...event } = started;
  assert.match(timestamp, /^\d{4}-\d\d-\d\dT[\d:.]+Z$/);
  assert.deepEqual(event, {
    actor: { pk: "opencode:ses_1", type: "agent" },
    application: { name: "mezmo-opencode-plugin", version: event.application.version },
    entity_id: "payments/prod",
    entity_type: "tool_call",
    event: "agent.tool_call.started",
    extra: {
      access: "write",
      agent: "opencode",
      arguments: `{"command":"${command}","description":"Restart  payments"}`,
      call_id: identity.decisionId,
      decision_id: identity.decisionId,
      entry_key: `${identity.decisionId}:start`,
      intent_source: "tool_description",
      request_id: identity.requestId,
      session_id: "ses_1",
      target: "payments/prod",
      tool_name: "bash",
      tool_namespace: "opencode",
    },
    internal: false,
    message: "Restart payments",
  });
  assert.equal(ran.event, "agent.tool_call.ran");
  assert.equal(ran.message, "Restart payments: ok");
  assert.equal(ran.extra.entry_key, `${identity.decisionId}:end`);
  assert.equal(ran.extra.call_id, identity.decisionId);
  assert.equal(ran.extra.exit_status, 0);
  assert.equal(typeof ran.extra.duration_ms, "number");
  // A command's output can hold anything, so it is sent only when the settings name the tool.
  assert.equal("output" in ran.extra, false);
  assert.equal("arguments" in ran.extra, false);
  assert.equal(service.asked[0].decision_id, identity.decisionId);
});

test("without a personal access token nothing is recorded", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    assert.deepEqual(Object.keys(hooks).sort(), ["tool.execute.after", "tool.execute.before"]);
    await call(hooks, SHELL, { command: "ls" }, { output: "a", metadata: { exit: 0 } });
  }, {});
  assert.equal(service.asked.length, 1);
  assert.deepEqual(service.events, []);
});

test("a setting the Ledger can't use leaves it off, and Governance on", async () => {
  const service = mezmo(() => ({ approved: false, reason: "no" }));
  const said: unknown[] = [];
  const error = console.error;
  console.error = (message) => said.push(message);
  try {
    await onV1(service, async (hooks) => {
      await assert.rejects(hooks["tool.execute.before"](SHELL, { args: { command: "ls" } }), /denied/);
    }, { ...LEDGER, MEZMO_MCP_URL: "https://example.test" });
  } finally {
    console.error = error;
  }
  assert.deepEqual(service.events, []);
  assert.match(String(said), /^Mezmo Ledger is off: MEZMO_MCP_URL/);
  assert.doesNotMatch(String(said), /pat_test/);
});

test("a call Governance refuses is recorded as not run, with the reason", async () => {
  const service = mezmo(() => ({ approved: false, reason: "no\nshell" }));
  await onV1(service, async (hooks) => {
    await assert.rejects(hooks["tool.execute.before"](SHELL, { args: { command: "ls" } }), /no\nshell/);
    await settle();
  });
  assert.equal(service.events.length, 1);
  const [event] = service.events;
  assert.equal(event.event, "agent.tool_call.not_run");
  assert.equal(event.message, "opencode.bash: not run - no shell");
  assert.equal(event.extra.output, '{"outcome":"denied","reason":"no shell"}');
  assert.equal(event.extra.arguments, '{"command":"ls"}');
  assert.match(event.extra.entry_key, /:end$/);
});

test("a call Governance can't decide is recorded as an error", async () => {
  const service = mezmo(() => ({}));
  await onV1(service, async (hooks) => {
    await assert.rejects(hooks["tool.execute.before"](SHELL, { args: { command: "ls" } }), /blocked it/);
    await settle();
  });
  assert.equal(JSON.parse(service.events[0].extra.output).outcome, "error");
});

test("a failed command keeps its exit code", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    await call(hooks, SHELL, { command: "false" }, { output: "", metadata: { exit: 3 } });
    await call(hooks, { ...SHELL, callID: "call_2" }, { command: "sleep 9" }, { output: "", metadata: { exit: null } });
  });
  assert.deepEqual(
    service.events.filter((event) => !/started/.test(event.event)).map((event) => [event.event, event.extra.exit_status]),
    [["agent.tool_call.failed", 3], ["agent.tool_call.failed", 1]],
  );
});

test("a built-in tool is recorded without what it reads or writes", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    const run = (tool: string, args: Record<string, unknown>) =>
      call(hooks, { ...SHELL, tool, callID: tool }, args, { output: "s3cret", metadata: {} });
    await run("write", { filePath: "/tmp/a", content: "s3cret" });
    await run("grep", { pattern: "s3cret", path: "/src" });
    await run("webfetch", { url: "https://me:s3cret@example.test:8443/s3cret?k=s3cret#s3cret" });
    await run("task", { description: "Look around", prompt: "s3cret", subagent_type: "explore" });
    await run("own_tool", { anything: "s3cret" });
  });
  assert.doesNotMatch(JSON.stringify(service.events), /s3cret/);
  const started = service.events.filter((event) => /started/.test(event.event));
  assert.deepEqual(started.map((event) => [event.message, event.extra.arguments, event.extra.intent_source, event.extra.access]), [
    ["write /tmp/a", '{"filePath":"/tmp/a"}', "tool_arguments", "write"],
    ["grep /src", '{"path":"/src"}', "tool_arguments", "read"],
    ["webfetch https://example.test:8443", '{"url":"https://example.test:8443"}', "tool_arguments", "read"],
    ["task Look around", '{"description":"Look around","subagent_type":"explore"}', "tool_arguments", "read"],
    ["opencode.own_tool", "{}", "none", "read"],
  ]);
});

test("with no decision to point at, a built-in's ids hold no hash of its contents", async () => {
  // Anyone who can guess the contents could confirm them by it.
  const service = mezmo();
  const args = { filePath: "/tmp/a", content: "s3cret" };
  await onV1(service, async (hooks) => {
    await call(hooks, { ...SHELL, tool: "write" }, args, { output: "", metadata: {} });
  }, { ...LEDGER, MEZMO_GOVERNANCE_ENABLED: "false" });
  const { call_id, request_id } = service.events[0].extra;
  assert.notEqual(call_id, callIdentity("ses_1", "call_1", "write", args).decisionId);
  assert.doesNotMatch(request_id, new RegExp(callDigest("write", args)));
});

test("an MCP tool is recorded under its server's name, and Governance still gets OpenCode's", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    const run = (tool: string, output: unknown) => call(hooks, { ...SHELL, tool, callID: tool }, { service: "web" }, output);
    await run("github_get_issue", { content: [{ type: "text", text: "s3cret" }] });
    await run("git_hub_status", { content: [] });
    await run("my_server_list_things", { content: [] });
    await run("mezmo_get_log_overview", { content: [{ type: "text", text: "\n12 errors\nmore" }] });
  });
  assert.deepEqual(service.asked.map((asked) => `${asked.items[0].tool_namespace}:${asked.items[0].tool_name}`), [
    "opencode:github_get_issue", "opencode:git_hub_status", "opencode:my_server_list_things", "opencode:mezmo_get_log_overview",
  ]);
  const ended = service.events.filter((event) => /ran/.test(event.event));
  assert.deepEqual(ended.map((event) => [event.message, event.extra.target, event.extra.output]), [
    ["github.get_issue: ok", "web/prod", undefined],
    ["git.hub_status: ok", "web/prod", undefined],
    ["my.server.list_things: ok", "web/prod", undefined],
    ["mezmo.get_log_overview: ok - 12 errors", "web/prod", "\n12 errors\nmore"],
  ]);
});

test("long arguments, output and messages are cut to what Mezmo takes", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    const input = { ...SHELL, tool: "mezmo_get_log_overview" };
    await call(hooks, input, { q: "😀".repeat(5000) }, { content: [{ type: "text", text: "y".repeat(5000) }] });
  });
  const [started, ran] = service.events;
  assert.equal([...started.extra.arguments].length, 4096);
  assert.equal(ran.extra.output.length, 4096);
  assert.equal(ran.message.length, 200);
});

// OpenCode 1.x runs no after hook for these. It only says so in an event.
test("a call that throws is recorded from its error event, once", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    const input = { ...SHELL, tool: "mezmo_get_log_overview" };
    await hooks["tool.execute.before"](input, { args: {} });
    const part = {
      type: "tool", tool: input.tool, sessionID: "ses_1", callID: "call_1",
      state: { status: "error", error: "no such service", input: {}, time: { start: 1, end: 2 } },
    };
    const event = { type: "message.part.updated", properties: { part } };
    await hooks.event!({ event: { ...event, properties: { part: { ...part, state: { status: "running" } } } } });
    await hooks.event!({ event });
    await hooks.event!({ event });
    await hooks.event!({ event: { type: "session.idle", properties: {} } });
    await settle();
  });
  assert.deepEqual(service.events.map((event) => event.event), ["agent.tool_call.started", "agent.tool_call.failed"]);
  assert.equal(service.events[1].message, "mezmo.get_log_overview: failed - no such service");
  assert.equal(service.events[1].extra.output, "no such service");
  assert.equal(service.events[1].extra.exit_status, 1);
});

test("a call the user or a permission rule turns down is recorded as not run", async () => {
  for (const error of [
    "The user rejected permission to use this specific tool call.",
    "The user has specified a rule which prevents you from using this specific tool call. Here are some rules []",
  ]) {
    const service = mezmo();
    await onV1(service, async (hooks) => {
      await hooks["tool.execute.before"](SHELL, { args: { command: "ls" } });
      const part = { type: "tool", tool: "bash", sessionID: "ses_1", callID: "call_1", state: { status: "error", error } };
      await hooks.event!({ event: { type: "message.part.updated", properties: { part } } });
      await settle();
    });
    assert.equal(service.events[1].event, "agent.tool_call.not_run");
    assert.equal(JSON.parse(service.events[1].extra.output).outcome, "declined");
  }
});

test("no trouble with the Ledger reaches a tool call", async () => {
  const error = console.error;
  console.error = () => {};
  try {
    const service = mezmo();
    const broken = {
      ...service,
      fetch: async (url: string, init?: any) => {
        if (url.endsWith("/events")) {
          throw new Error("connect ECONNREFUSED");
        }
        return service.fetch(url, init);
      },
    };
    await onV1(broken, async (hooks) => {
      process.env.MEZMO_GOVERNANCE_STATE_DIR = "/dev/null/sessions";
      const output = await call(hooks, SHELL, { command: "ls", n: 1n }, { output: "a", metadata: { exit: 0 } }).catch((e) => e);
      assert.match(String(output), /could not authorize/);
      assert.equal((await call(hooks, SHELL, { command: "ls" }, { output: "a", metadata: { exit: 0 } })).output, "a");
    });
  } finally {
    console.error = error;
  }
});

test("with Governance off by name, calls are only recorded, with no decision to point at", async () => {
  const service = mezmo();
  await onV1(service, async (hooks) => {
    await call(hooks, SHELL, { command: "ls" }, { output: "a", metadata: { exit: 0 } });
  }, { ...LEDGER, MEZMO_GOVERNANCE_ENABLED: "false", MEZMO_GOVERNANCE_TOKEN: "", MEZMO_GOVERNANCE_URL: "" });
  assert.deepEqual(service.asked, []);
  assert.equal(service.events.length, 2);
  assert.equal("decision_id" in service.events[0].extra, false);
  assert.equal(service.events[0].extra.call_id, service.events[1].extra.call_id);
});

test("the personal access token goes to the Ledger only, and the Governance token never does", async () => {
  const sent: string[] = [];
  const service = mezmo();
  const watched = {
    ...service,
    fetch: async (url: string, init?: any) => {
      // Followed, a redirect would take the token to another address.
      sent.push(`${new URL(url).pathname} ${init.headers.Authorization} ${init.redirect}`);
      return service.fetch(url, init);
    },
  };
  await onV1(watched, async (hooks) => {
    await call(hooks, SHELL, { command: "ls" }, { output: "a", metadata: { exit: 0 } });
  });
  assert.deepEqual([...new Set(sent)], [
    "/governance/workflow/authorize Token sts_test manual",
    "/v1/audit/events Token pat_test manual",
  ]);
});

test("events name the version in package.json", async () => {
  const { version } = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(APPLICATION.version, version);
});

test("a refusal's reason, which can quote a call's contents, is kept only for a tool recorded in full", async () => {
  const service = mezmo(() => ({ approved: false, reason: "matches s3cret" }));
  await onV1(service, async (hooks) => {
    const refused = (tool: string, args: object) =>
      assert.rejects(call(hooks, { ...SHELL, tool, callID: tool }, args as any, undefined), /matches s3cret/);
    await refused("write", { filePath: "/tmp/a", content: "s3cret" });
    await refused("bash", { command: "ls" });
  });
  assert.deepEqual(service.events.map((event) => [event.message, event.extra.output]), [
    ["write /tmp/a: not run", '{"outcome":"denied"}'],
    ["opencode.bash: not run - matches s3cret", '{"outcome":"denied","reason":"matches s3cret"}'],
  ]);
});
