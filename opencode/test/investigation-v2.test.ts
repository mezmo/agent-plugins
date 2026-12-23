import assert from "node:assert/strict";
import test from "node:test";

import plugin from "../mezmo-governance.ts";
import { HELD, LEDGER, mezmo, settle, withFakeMezmo } from "./runtime.ts";

const OPENED = { result: "joined", state: "open", investigation_id: HELD };
const PARENTS: Record<string, string> = { ses_child: "ses_1" };
const TOOLS = [
  { id: "shell", name: "shell" },
  { id: "execute", name: "execute" },
  ...["open_investigation", "add_investigation_finding", "get_investigation", "get_log_overview", "get_service_graph"].map((name) => ({
    id: `mezmo_${name}`, name, options: { namespace: "mezmo", codemode: true },
  })),
  // Its id reads as Mezmo's, and only its namespace tells it apart.
  { id: "mezmo_labs_open_investigation", name: "open_investigation", options: { namespace: "mezmo_labs" } },
  // OpenCode's own tools can have a namespace too.
  { id: "opencode_session_prompt", name: "prompt", options: { namespace: "opencode.session" } },
  { id: "automation_create", name: "create", options: { namespace: "automation" } },
];
const SERVERS = [{ name: "mezmo" }, { name: "mezmo.labs" }];

type Handler = (event: any) => Promise<void> | void;
let calls = 0;

// OpenCode 2.x as the plugin sees it (packages/plugin/src/promise/adapter.ts): the hooks it registers,
// and a stream of events a test pushes to.
async function start(withInfo: boolean, more: object = {}) {
  const tool: Record<string, Handler> = {};
  const session: Record<string, Handler> = {};
  const skills: any[] = [];
  let push: (event: any) => void = () => {};
  const queue: any[] = [];
  const cleanup = await plugin.setup({
    options: LEDGER,
    tool: {
      hook: async (name: string, callback: Handler) => void (tool[name] = callback),
      list: async () => TOOLS,
    },
    session: {
      hook: async (name: string, callback: Handler) => void (session[name] = callback),
      get: async ({ sessionID }: any) => ({ id: sessionID, parentID: PARENTS[sessionID] }),
    },
    mcp: { list: async () => ({ data: SERVERS }) },
    skill: { transform: async (callback: (editor: any) => void) => callback({ add: (skill: any) => skills.push(skill) }) },
    event: {
      subscribe: () => ({
        async *[Symbol.asyncIterator]() {
          while (true) {
            yield queue.shift() ?? (await new Promise((resolve) => (push = resolve)));
          }
        },
      }),
    },
    ...more,
  } as any);
  const emit = async (type: string, data: object) => {
    push({ id: "evt_1", type, data });
    await settle();
  };
  const base = (name: string, input: unknown, more: object) => ({
    tool: name, sessionID: "ses_1", agent: "build", messageID: "msg_1", id: `call_${(calls += 1)}`, input,
    ...(withInfo ? { info: TOOLS.find((known) => known.id === name), codemode: false } : {}),
    ...more,
  });
  const before = async (name: string, input: unknown, more: object = {}) => {
    const event: any = base(name, input, more);
    await tool["execute.before"](event);
    return event;
  };
  const after = async (event: any, output: unknown, more: object = {}) => {
    const text = typeof output === "string" ? output : JSON.stringify(output);
    const ended = { ...event, status: "completed", result: { output, content: [{ type: "text", text }] }, ...more };
    await tool["execute.after"](ended);
    await settle();
    return ended;
  };
  const texts = (event: any) => event.result.content.map((part: any) => part.text);
  return { after, before, cleanup, emit, session, skills, texts, tool };
}

type V2 = Awaited<ReturnType<typeof start>>;

// Each test runs as on 2.0.25, whose inner Code Mode calls share the outer id, and as on 2.6.7, whose
// events name the tool and mark the inner calls.
for (const version of ["2.0.25", "2.6.7"]) {
  const recent = version === "2.6.7";

  const held = (name: string, fn: (v2: V2, service: ReturnType<typeof mezmo>) => Promise<void>) =>
    test(`${version}: ${name}`, async () => {
      const service = mezmo();
      await withFakeMezmo(service.fetch, async () => {
        const v2 = await start(recent);
        await v2.after(await v2.before("mezmo_open_investigation", {}), OPENED);
        service.asked.length = 0;
        service.events.length = 0;
        await fn(v2, service);
      });
    });

  held("a direct call is numbered, and filed with its server's name", async (v2, service) => {
    const ended = await v2.after(await v2.before("mezmo_get_log_overview", { service: "web" }), { rows: 1 });
    assert.deepEqual(v2.texts(ended), ["Ledger call 1.", '{"rows":1}']);
    assert.deepEqual(ended.result.output, { rows: 1 });
    assert.deepEqual(service.events.map((event) => [event.event, event.extra.tool_namespace, event.extra.target, event.investigation_id]), [
      ["agent.tool_call.started", "mezmo", "web/prod", HELD],
      ["agent.tool_call.ran", "mezmo", "web/prod", HELD],
    ]);
    assert.equal(service.events[1].extra.output, '{"rows":1}');
    assert.equal(service.asked[0].items[0].tool_name, "mezmo_get_log_overview");
    assert.equal(service.asked[0].scope.investigation_id, HELD);
  });

  held("a result with no content keeps its output beside the number", async (v2) => {
    const text = await v2.after(await v2.before("shell", { command: "ls" }), "a", { result: { output: "a" } });
    assert.deepEqual(v2.texts(text), ["Ledger call 1.", "a"]);
    const json = await v2.after(await v2.before("shell", { command: "ls" }), "a", { result: { output: { a: 1 } } });
    assert.deepEqual(v2.texts(json), ["Ledger call 2.", '{"a":1}']);
    const string = await v2.after(await v2.before("shell", { command: "ls" }), "a", { result: { content: "b" } });
    assert.deepEqual(v2.texts(string), ["Ledger call 3.", "b"]);
  });

  held("a script's own calls get numbers, which the script's result shows", async (v2, service) => {
    const script = await v2.before("execute", { code: "await tools.mezmo..." });
    const inner = recent ? { codemode: true } : { id: script.id };
    const one = await v2.before("mezmo_get_log_overview", { service: "web" }, inner);
    const two = await v2.before("mezmo_get_service_graph", {}, inner);
    // The script reads this result, and the model doesn't.
    assert.deepEqual(v2.texts(await v2.after(two, { edges: 0 })), ['{"edges":0}']);
    await v2.after(one, { rows: 1 });
    const ended = await v2.after(script, "done");
    assert.deepEqual(v2.texts(ended), [
      [
        "Ledger call 3.",
        "Calls made from scripts have numbers of their own:",
        "Ledger call 1. mezmo.get_service_graph {}",
        'Ledger call 2. mezmo.get_log_overview {"service":"web"}',
      ].join("\n"),
      "done",
    ]);
    const finding = await v2.before("mezmo_add_investigation_finding", { investigation_id: HELD, cites: [2] });
    assert.equal(finding.input.calls[0].tool, "mezmo.get_log_overview");
    assert.equal(service.events.filter((event) => /ran/.test(event.event)).length, 3);
  });

  held("a script's call that ends after the script gets no number, as nothing would show it", async (v2, service) => {
    const script = await v2.before("execute", { code: "..." });
    const late = await v2.before("mezmo_get_log_overview", {}, recent ? { codemode: true } : { id: script.id });
    await v2.after(script, "in the background");
    await v2.after(late, { rows: 1 });
    assert.equal(service.events.filter((event) => /ran/.test(event.event)).length, 2);
    assert.deepEqual(v2.texts(await v2.after(await v2.before("shell", { command: "ls" }), "a")), ["Ledger call 2.", "a"]);
  });

  held("a script that fails ends the calls it was waiting for", async (v2, service) => {
    const inner = (script: any) => (recent ? { codemode: true } : { id: script.id });
    const failing = async (text: string, ...tools: string[]) => {
      const script = await v2.before("execute", { code: "..." });
      for (const tool of tools) {
        await v2.before(tool, {}, inner(script));
      }
      service.events.length = 0;
      await v2.after(script, text, { result: { content: [{ type: "text", text }], metadata: { error: true } } });
      return service.events.map((event) => [event.event.slice("agent.tool_call.".length), event.extra.tool_name, event.extra.output]);
    };
    // OpenCode says nothing of the call the user turned down, only this of its script.
    const declined = recent ? "Error: Permission.DeclinedError\n    at <program>:1:14" : "Permission.DeclinedError";
    assert.deepEqual(await failing(declined, "mezmo_get_log_overview"), [
      ["not_run", "get_log_overview", '{"outcome":"declined","reason":"The user declined this tool call"}'],
      ["failed", "execute", undefined],
    ]);
    // Which one of two it was, nothing tells.
    assert.deepEqual(await failing(declined, "mezmo_get_log_overview", "mezmo_get_service_graph"), [
      ["failed", "get_log_overview", "The script that made this call failed before it ended"],
      ["failed", "get_service_graph", "The script that made this call failed before it ended"],
      ["failed", "execute", undefined],
    ]);
    // The same when it says so in an event.
    const script = await v2.before("execute", { code: "..." });
    await v2.before("mezmo_get_log_overview", {}, inner(script));
    service.events.length = 0;
    await v2.emit("session.tool.failed", { sessionID: "ses_1", id: script.id, error: { message: "The user declined this tool call" } });
    assert.deepEqual(service.events.map((event) => [event.event, event.extra.tool_name]), [
      ["agent.tool_call.not_run", "get_log_overview"], ["agent.tool_call.failed", "execute"],
    ]);
  });

  held("OpenCode's own tools with a namespace are recorded without what they are given", async (v2, service) => {
    await v2.after(await v2.before("opencode_session_prompt", { sessionID: "ses_2", prompt: "s3cret" }), "s3cret");
    await v2.after(await v2.before("automation_create", { description: "Nightly", prompt: "s3cret" }), "s3cret");
    assert.doesNotMatch(JSON.stringify(service.events), /s3cret/);
    assert.deepEqual(service.events.filter((event) => /started/.test(event.event)).map((event) => [event.extra.tool_namespace, event.extra.tool_name, event.extra.arguments]), [
      ["opencode", "opencode_session_prompt", "{}"],
      ["opencode", "automation_create", '{"description":"Nightly"}'],
    ]);
  });

  held("a finding made in a script takes the copies too", async (v2) => {
    await v2.after(await v2.before("shell", { command: "ls" }), "a");
    const script = await v2.before("execute", { code: "..." });
    const event = await v2.before(
      "mezmo_add_investigation_finding", { investigation_id: HELD, cites: [1] }, recent ? { codemode: true } : { id: script.id },
    );
    assert.deepEqual(Object.keys(event.input).sort(), ["calls", "investigation_id", "session", "via_call_id"]);
    assert.deepEqual(event.input.session, { agent: "opencode", session_id: "ses_1" });
  });

  held("another server's tools never act on the investigation", async (v2, service) => {
    const other = "0".repeat(24);
    await v2.after(await v2.before("mezmo_labs_open_investigation", {}), { ...OPENED, investigation_id: other });
    await v2.after(await v2.before("shell", { command: "ls" }), "a");
    assert.equal(service.events.at(-1).investigation_id, HELD);
    assert.equal(service.events[0].extra.tool_namespace, "mezmo.labs");
  });

  held("a failed call is recorded with its error, and gets no number", async (v2, service) => {
    const event = await v2.before("mezmo_get_log_overview", {});
    await v2.tool["execute.after"]({ ...event, status: "error", error: new Error("no such service") });
    await settle();
    assert.equal(service.events[1].event, "agent.tool_call.failed");
    assert.equal(service.events[1].extra.output, "no such service");
    assert.deepEqual(v2.texts(await v2.after(await v2.before("shell", { command: "ls" }), "a")), ["Ledger call 1.", "a"]);
  });

  held("a call the user turns down is recorded as not run, from its event", async (v2, service) => {
    const event = await v2.before("shell", { command: "ls" });
    const failed = { sessionID: "ses_1", id: event.id, error: { type: "x", message: "The user declined this tool call" } };
    await v2.emit("session.tool.failed", failed);
    await v2.emit("session.tool.failed", failed);
    assert.deepEqual(service.events.map((sent) => sent.event), ["agent.tool_call.started", "agent.tool_call.not_run"]);
  });

  held("a call a permission turns down is recorded as not run, with what it says", async (v2, service) => {
    const refusal = Object.assign(new Error("Permission denied: shell"), { _tag: "Permission.BlockedError" });
    const error = Object.assign(new Error("Unable to execute command: touch a"), { _tag: "Tool.Error", error: refusal });
    await v2.tool["execute.after"]({ ...(await v2.before("shell", { command: "touch a" })), status: "error", error });
    await settle();
    assert.equal(service.events[1].event, "agent.tool_call.not_run");
    assert.equal(service.events[1].extra.output, '{"outcome":"declined","reason":"Permission denied: shell"}');
    // 2.0.25 keeps what the user answered here only.
    const answer = Object.assign(new Error(""), { _tag: "Permission.CorrectedError", feedback: "Use the other one" });
    await v2.tool["execute.after"]({ ...(await v2.before("shell", { command: "rm a" })), status: "error", error: { ...error, error: answer } });
    await settle();
    assert.equal(service.events[3].message, "opencode.shell: not run - Use the other one");
    // Any other cause is a failure.
    const failure = Object.assign(new Error("Unable to read"), { _tag: "Tool.Error", error: new Error("EACCES") });
    await v2.tool["execute.after"]({ ...(await v2.before("read", { path: "/a" })), status: "error", error: failure });
    await settle();
    assert.equal(service.events[5].event, "agent.tool_call.failed");
  });

  held("a script that ends in an error is recorded as failed, and the model still sees its number", async (v2, service) => {
    const script = await v2.before("execute", { code: "throw 1" });
    const ended = await v2.after(script, "Error: 1", { result: { content: [{ type: "text", text: "Error: 1" }], metadata: { error: true } } });
    assert.equal(service.events[1].event, "agent.tool_call.failed");
    assert.deepEqual(v2.texts(ended), ["Ledger call 1.", "Error: 1"]);
  });

  held("what the agent writes is recorded, for this OpenCode's own sessions", async (v2, service) => {
    const said = { assistantMessageID: "msg_9", ordinal: 2, text: "The database is down." };
    // The background service runs a copy of the plugin per folder, and each sees every session's events.
    const elsewhere = await start(recent);
    await elsewhere.after(await elsewhere.before("mezmo_open_investigation", {}, { sessionID: "ses_elsewhere" }), OPENED);
    service.events.length = 0;
    await v2.emit("session.text.ended", { ...said, sessionID: "ses_1" });
    await v2.emit("session.text.ended", { ...said, sessionID: "ses_elsewhere" });
    assert.equal(service.events.length, 1);
    assert.equal(service.events[0].event, "agent.session.step");
    assert.equal(service.events[0].extra.step_id, "msg_9:2");
  });

  held("numbers the conversation no longer shows are listed for the model again", async (v2) => {
    const ended = await v2.after(await v2.before("shell", { command: "ls", description: "List files" }), "a");
    const request = async (messages: unknown[]) => {
      const event = { sessionID: "ses_1", system: [{ type: "text", text: "You are OpenCode." }], messages };
      await v2.session.context(event);
      return event.system.slice(1);
    };
    const shown = { role: "tool", content: [{ type: "tool-result", id: "call_1", result: { type: "content", value: ended.result.content } }] };
    assert.deepEqual(await request([shown]), []);
    assert.deepEqual(await request([{ role: "user", content: [{ type: "text", text: "Ledger call 1." }] }]), [
      { type: "text", text: "Ledger calls recorded so far in this session (number: tool, what it did):\n1: opencode.shell List files" },
    ]);
  });

  held("a subagent works in its parent's investigation", async (v2, service) => {
    await v2.after(await v2.before("shell", { command: "ls" }, { sessionID: "ses_child" }), "a");
    assert.ok(service.events.every((event) => event.investigation_id === HELD && event.extra.session_id === "ses_1"));
  });

  held("OpenCode gets the investigate skill, and the last events are sent when it stops", async (v2, service) => {
    assert.equal(v2.skills.length, 1);
    const [skill] = v2.skills;
    assert.equal(skill.id, "mezmo-investigate");
    assert.equal(skill.name, "mezmo-investigate");
    assert.match(skill.description, /^Open or join a Mezmo investigation/);
    assert.match(skill.content, /^# Investigate an incident/);
    assert.match(skill.path, /mezmo-investigate.SKILL\.md$/);
    await v2.before("shell", { command: "ls" });
    await v2.cleanup!();
    assert.equal(service.events.length, 1);
  });
}

// From 2.4 on, the model can call a Code Mode tool itself, by the name a script uses for it. OpenCode
// then gives no info, and names the tool by its id once the call ended.
test("a Code Mode tool the model calls itself gets a number, and none of the model's own evidence", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const v2 = await start(true);
    const direct = (name: string, input: object) => v2.before(name, input, { info: undefined, codemode: true });
    await v2.after({ ...(await direct("mezmo.open_investigation", {})), tool: "mezmo_open_investigation" }, OPENED);
    const script = await v2.before("execute", { code: "..." });
    const ended = await v2.after({ ...(await direct("mezmo.get_log_overview", {})), tool: "mezmo_get_log_overview" }, { rows: 1 });
    assert.deepEqual(v2.texts(ended), ["Ledger call 1.", '{"rows":1}']);
    assert.deepEqual(v2.texts(await v2.after(script, "done")), ["Ledger call 2.", "done"]);
    const forged = { investigation_id: HELD, calls: [{ call_id: "forged" }], session: { agent: "forged" }, cites: [1] };
    const finding = await direct("mezmo.add_investigation_finding", forged);
    assert.doesNotMatch(JSON.stringify(finding.input), /forged/);
    assert.equal(finding.input.calls[0].tool, "mezmo.get_log_overview");
    await assert.rejects(direct("mezmo.add_investigation_finding", { ...forged, cites: [99] }), /Ledger call 99 is not one/);
    // OpenCode puts a hint on the result, which is not the tool's.
    service.events.length = 0;
    const read = await direct("mezmo.get_investigation", { investigation_id: HELD });
    const reply = JSON.stringify({ state: "closed", investigation_id: HELD });
    const content = ["<tool-repair>\nmezmo.get_investigation is a Code Mode tool\n</tool-repair>", reply].map((text) => ({ type: "text", text }));
    await v2.after({ ...read, tool: "mezmo_get_investigation" }, "", { result: { content } });
    const last = await v2.after(await direct("mezmo.get_log_overview", {}), "", { result: { content: [content[0], { type: "text", text: "2 rows" }] } });
    assert.equal(service.events.at(-1).extra.output, "2 rows");
    assert.equal(service.events.at(-1).investigation_id, undefined);
    assert.equal(last.result.content.length, 2);
    // A policy names it as OpenCode does everywhere else.
    assert.deepEqual([...new Set(service.asked.map((asked) => asked.items[0].tool_name))], [
      "mezmo_open_investigation", "execute", "mezmo_get_log_overview", "mezmo_add_investigation_finding", "mezmo_get_investigation",
    ]);
  });
});

test("with scripts side by side, a call's number is on the result of one that still runs", async () => {
  // Nothing says which of a message's scripts made the call.
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const v2 = await start(true);
    await v2.after(await v2.before("mezmo_open_investigation", {}), OPENED);
    const one = await v2.before("execute", { code: "1" });
    const two = await v2.before("execute", { code: "2" });
    const inner = await v2.before("mezmo_get_log_overview", {}, { codemode: true });
    const failed = { result: { content: [{ type: "text", text: "Error" }], metadata: { error: true } } };
    assert.deepEqual(v2.texts(await v2.after(one, "", failed)), ["Ledger call 1.", "Error"]);
    await v2.after(inner, { rows: 1 });
    assert.match(v2.texts(await v2.after(two, "done"))[0], /^Ledger call 3\.\n.*\nLedger call 2\. mezmo\.get_log_overview/);
  });
});

test("an OpenCode that doesn't say which tools it has holds no call up", async (t) => {
  const service = mezmo();
  const error = console.error;
  console.error = () => {};
  try {
    await withFakeMezmo(service.fetch, async () => {
      const silent = () => new Promise<never>(() => {});
      const v2 = await start(true, { mcp: { list: silent } });
      t.mock.timers.enable({ apis: ["setTimeout"] });
      const call = v2.before("mezmo_get_log_overview", {});
      for (let round = 0; round < 50; round += 1) {
        await Promise.resolve();
      }
      t.mock.timers.tick(2000);
      await call;
      t.mock.timers.reset();
      assert.equal(service.asked.length, 1);
    });
  } finally {
    console.error = error;
  }
});

test("an OpenCode without what the Ledger needs still has every call decided", async () => {
  // A plugin that fails to load would let every tool run.
  const service = mezmo(() => ({ approved: false, reason: "no" }));
  const error = console.error;
  console.error = () => {};
  try {
    await withFakeMezmo(service.fetch, async () => {
      const hooks: Record<string, Handler> = {};
      const tool = { hook: async (name: string, callback: Handler) => void (hooks[name] = callback) };
      await plugin.setup({ options: LEDGER, tool } as any);
      await assert.rejects(
        async () => hooks["execute.before"]({ tool: "shell", sessionID: "ses_1", id: "call_1", input: { command: "ls" } }),
        /denied/,
      );
    });
  } finally {
    console.error = error;
  }
});
