import assert from "node:assert/strict";
import test from "node:test";

import { MezmoGovernance } from "../mezmo-governance.ts";
import { HELD, LEDGER, mezmo, settle, withFakeMezmo } from "./runtime.ts";

type Hooks = Awaited<ReturnType<typeof MezmoGovernance>>;
type Run = (tool: string, args?: Record<string, any>, reply?: unknown, session?: string) => Promise<{ args: any; text: string }>;

const PARENTS: Record<string, string> = { ses_child: "ses_1", ses_grandchild: "ses_child" };
const STARTED = (event: any) => event.event === "agent.tool_call.started";
const OPENED = { result: "joined", state: "open", investigation_id: HELD };

let calls = 0;

// Start the plugin as OpenCode 1.x does. Each `run` is one call with the reply its tool gives: a JSON
// object from an MCP tool, or a string from a built-in one.
async function start(options: Record<string, unknown> = LEDGER): Promise<{ hooks: Hooks; run: Run }> {
  const get = async ({ path }: any) => ({ data: { id: path.id, parentID: PARENTS[path.id] } });
  const hooks = await MezmoGovernance({ client: { session: { get } } }, options);
  await hooks.config!({ mcp: { mezmo: {}, other: {} } });
  const run: Run = async (tool, args = {}, reply = "ok", sessionID = "ses_1") => {
    const input = { tool, sessionID, callID: `call_${(calls += 1)}` };
    await hooks["tool.execute.before"](input, { args });
    const output: any =
      typeof reply === "string" ? { output: reply, metadata: { exit: 0 } } : { content: [{ type: "text", text: JSON.stringify(reply) }] };
    await hooks["tool.execute.after"]({ ...input, args }, output);
    await settle();
    return { args, text: output.output ?? output.content.map((part: any) => part.text).join("\n\n") };
  };
  return { hooks, run };
}

async function withInvestigation(fn: (context: { hooks: Hooks; run: Run; service: ReturnType<typeof mezmo> }) => Promise<void>) {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const { hooks, run } = await start();
    await run("mezmo_open_investigation", { reference: { source: "url", id: "https://example.test/1" } }, OPENED);
    service.asked.length = 0;
    service.events.length = 0;
    await fn({ hooks, run, service });
  });
}

test("opening an investigation files the session's later calls under it", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const { run } = await start();
    await run("bash", { command: "ls" });
    await run("mezmo_open_investigation", {}, OPENED);
    await run("bash", { command: "ls" });
  });
  assert.deepEqual(service.events.map((event) => event.investigation_id), [undefined, undefined, undefined, HELD, HELD, HELD]);
  assert.deepEqual(service.asked.map((asked) => asked.scope.investigation_id), [undefined, undefined, HELD]);
});

test("only a reply that opens an investigation holds it, and only Mezmo's", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const { run } = await start();
    await run("mezmo_open_investigation", {}, { result: "choose", investigations: [] });
    await run("mezmo_open_investigation", {}, { ...OPENED, result: "closed", state: "closed" });
    await run("mezmo_open_investigation", {}, { ...OPENED, investigation_id: "not-an-id" });
    await run("mezmo_get_investigation", { investigation_id: HELD }, { ...OPENED });
    await run("other_open_investigation", {}, OPENED);
    await run("open_investigation", {}, JSON.stringify(OPENED));
    assert.equal((await run("bash", { command: "ls" }, "a")).text, "a");
    await run("mezmo_reopen_investigation", { investigation_id: HELD }, { state: "open", investigation_id: HELD });
    assert.equal((await run("bash", { command: "ls" }, "a")).text, "Ledger call 1.\na");
  });
});

test("the investigation is let go when any reply says it is closed", async () => {
  for (const tool of ["close_investigation", "add_investigation_finding", "get_investigation"]) {
    await withInvestigation(async ({ run }) => {
      await run(`mezmo_${tool}`, { investigation_id: "0".repeat(24) }, { state: "closed", investigation_id: "0".repeat(24) });
      assert.match((await run("bash", { command: "ls" })).text, /^Ledger call 1\./);
      await run(`mezmo_${tool}`, { investigation_id: HELD }, { state: "closed", investigation_id: HELD });
      assert.equal((await run("bash", { command: "ls" }, "a")).text, "a");
    });
  }
});

test("each call in the investigation gets a number, which its result starts with", async () => {
  await withInvestigation(async ({ run }) => {
    assert.equal((await run("bash", { command: "ls" }, "a\nb")).text, "Ledger call 1.\na\nb");
    // OpenCode cuts the end off a long result after this, so a number there could be lost.
    assert.equal((await run("mezmo_get_log_overview", {}, { rows: 1 })).text, 'Ledger call 2.\n\n{"rows":1}');
    assert.equal((await run("mezmo_get_investigation", {}, { state: "open" })).text, '{"state":"open"}');
    assert.equal((await run("mezmo_list_ledger_entries", {}, { rows: 1 })).text, '{"rows":1}');
    assert.match((await run("read", { filePath: "/a" })).text, /^Ledger call 3\./);
  });
});

test("reads of the record itself are not recorded", async () => {
  await withInvestigation(async ({ run, service }) => {
    for (const tool of ["mezmo_get_investigation", "mezmo_list_investigations", "mezmo_list_ledger_entries", "other_list_ledger_entries"]) {
      await run(tool, {}, {});
    }
    assert.deepEqual(service.events, []);
    await run("other_get_investigation", {}, {});
    assert.equal(service.events.length, 2);
  });
});

test("the investigation tools get the session, and none of the plugin's fields from the model", async () => {
  await withInvestigation(async ({ run, service }) => {
    const forged = { calls: [{ call_id: "x" }], session: { agent: "x" }, via_call_id: "x" };
    const { args } = await run("mezmo_close_investigation", { investigation_id: HELD, ...forged }, {});
    assert.deepEqual(args, { investigation_id: HELD, session: { agent: "opencode", session_id: "ses_1" } });
    // Mezmo decides on, and records, the call as the model made it.
    assert.deepEqual(service.asked[0].items[0].arguments, { investigation_id: HELD, ...forged });
    assert.match(service.events[0].extra.arguments, /"via_call_id":"x"/);
    const other = await run("other_close_investigation", { investigation_id: HELD, ...forged }, {});
    assert.deepEqual(other.args, { investigation_id: HELD, ...forged });
  });
});

test("a finding takes copies of the calls it cites", async () => {
  await withInvestigation(async ({ run, service }) => {
    await run("bash", { command: "kubectl get pods", description: "List pods" }, "web-1");
    await run("mezmo_get_log_overview", { service: "web" }, { rows: 1 });
    const ended = service.events.filter((event) => !STARTED(event));
    const { args } = await run("mezmo_add_investigation_finding", { investigation_id: HELD, content: [], cites: [2, 1] }, {});
    const finding = service.events.findLast(STARTED);
    assert.deepEqual(args, {
      investigation_id: HELD,
      content: [],
      session: { agent: "opencode", session_id: "ses_1" },
      calls: [
        {
          call_id: ended[1].extra.call_id, tool: "mezmo.get_log_overview", arguments: '{"service":"web"}',
          output: '{"rows":1}', time: ended[1].timestamp,
        },
        {
          call_id: ended[0].extra.call_id, tool: "opencode.bash", title: "List pods",
          arguments: '{"command":"kubectl get pods","description":"List pods"}', output: null, time: ended[0].timestamp,
        },
      ],
      via_call_id: finding.extra.call_id,
    });
  });
});

test("a finding that cites a number the session didn't give is refused before anyone is asked", async () => {
  await withInvestigation(async ({ run, service }) => {
    const args = { investigation_id: HELD, content: [], cites: [4] };
    await assert.rejects(run("mezmo_add_investigation_finding", args), /^UnknownCall: Ledger call 4 is not one of/);
    await settle();
    assert.deepEqual(service.asked, []);
    assert.equal(service.events.length, 1);
    assert.equal(service.events[0].event, "agent.tool_call.not_run");
    assert.equal(JSON.parse(service.events[0].extra.output).outcome, "unknown_call");
  });
});

test("the plugin's own fields don't count as a change after approval", async () => {
  const service = mezmo();
  const { auditLines } = await import("./runtime.ts");
  await withFakeMezmo(service.fetch, async (audit) => {
    const { run } = await start();
    await run("mezmo_open_investigation", { create: true, title: "x" }, OPENED);
    const [line] = await auditLines(audit);
    assert.equal(line.request_id, service.asked[0].request_id);
    assert.equal("arguments_changed" in line, false);
  });
});

test("a subagent works in its parent's investigation, and its calls can be cited", async () => {
  await withInvestigation(async ({ run, service }) => {
    assert.match((await run("bash", { command: "ls" }, "a", "ses_grandchild")).text, /^Ledger call 1\./);
    assert.match((await run("bash", { command: "ls" }, "a")).text, /^Ledger call 2\./);
    assert.ok(service.events.every((event) => event.investigation_id === HELD && event.extra.session_id === "ses_1"));
    const { args } = await run("mezmo_add_investigation_finding", { investigation_id: HELD, cites: [1] }, {});
    assert.equal(args.calls.length, 1);
    // Governance keeps the session OpenCode names.
    assert.equal(service.asked[0].scope.session_id, "ses_grandchild");
  });
});

test("a subagent whose parent OpenCode couldn't name at first joins its investigation later", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    // How the client of OpenCode 1.x answers when its server doesn't.
    const answers: object[] = [{ error: { name: "UnknownError" } }, { data: { id: "ses_child", parentID: "ses_1" } }];
    const get = async ({ path }: any) => (path.id === "ses_child" ? answers.shift() : { data: { id: path.id } }) as any;
    const hooks = await MezmoGovernance({ client: { session: { get } } }, LEDGER);
    const sessions: string[] = [];
    for (const callID of ["one", "two"]) {
      await hooks["tool.execute.before"]({ tool: "bash", sessionID: "ses_child", callID }, { args: { command: "ls" } });
      await settle();
      sessions.push(service.events.at(-1).extra.session_id);
    }
    assert.deepEqual(sessions, ["ses_child", "ses_1"]);
  });
});

test("a session goes on with its investigation after OpenCode restarts", async () => {
  await withInvestigation(async ({ run, service }) => {
    await run("bash", { command: "ls" });
    service.events.length = 0;
    const again = await start();
    assert.match((await again.run("bash", { command: "ls" })).text, /^Ledger call 2\./);
    assert.ok(service.events.every((event) => event.investigation_id === HELD));
    assert.equal((await again.run("mezmo_add_investigation_finding", { cites: [1] }, {})).args.calls.length, 1);
  });
});

const toolMessage = (output: string, time: object = {}) => ({
  info: { sessionID: "ses_1", role: "assistant" },
  parts: [{ type: "tool", sessionID: "ses_1", state: { status: "completed", output, time } }],
});

async function system(hooks: Hooks, messages: unknown[], sessionID = "ses_1") {
  const output = { system: ["You are OpenCode."] };
  await hooks["experimental.chat.messages.transform"]!({}, { messages: messages as any });
  await hooks["experimental.chat.system.transform"]!({ sessionID }, output);
  return output.system.slice(1);
}

test("numbers the conversation no longer shows are listed for the model again", async () => {
  await withInvestigation(async ({ hooks, run }) => {
    const first = await run("bash", { command: "ls", description: "List files" });
    const second = await run("mezmo_get_log_overview", { service: "web" }, {});
    assert.deepEqual(await system(hooks, [toolMessage(first.text), toolMessage(second.text)]), []);
    // OpenCode keeps an old result it cleared, but doesn't show it to the model.
    const cleared = [toolMessage(first.text, { compacted: 1 }), toolMessage(second.text)];
    assert.deepEqual(await system(hooks, cleared), [
      "Ledger calls recorded so far in this session (number: tool, what it did):\n1: opencode.bash List files",
    ]);
    const summary = { info: { sessionID: "ses_1", role: "assistant" }, parts: [{ type: "text", text: "Ledger call 1. Ledger call 2." }] };
    assert.match((await system(hooks, [summary]))[0], /\n1: opencode\.bash List files\n2: mezmo\.get_log_overview \{"service":"web"\}$/);
    assert.deepEqual(await system(hooks, [{ info: { sessionID: "ses_2", role: "user" }, parts: [] }], "ses_2"), []);
  });
});

test("a forked session's numbers start after the ones its conversation shows", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const { hooks, run } = await start();
    await system(hooks, [toolMessage("Ledger call 7.\na"), toolMessage("see Ledger call 9.")]);
    await run("mezmo_open_investigation", {}, OPENED);
    assert.match((await run("bash", { command: "ls" })).text, /^Ledger call 8\./);
    await assert.rejects(run("mezmo_add_investigation_finding", { cites: [7] }), /Ledger call 7/);
  });
});

test("what the agent writes is recorded while it works in an investigation", async () => {
  await withInvestigation(async ({ hooks, run, service }) => {
    const said = (text: string, sessionID = "ses_1", messageID = "msg_1") =>
      hooks["experimental.text.complete"]!({ sessionID, messageID, partID: `prt_${text.length}` }, { text });
    await said(" The database\nis down. ");
    await said("   ");
    await said("From a subagent", "ses_child");
    await said("In another session", "ses_2");
    await hooks.event!({ event: { type: "message.updated", properties: { info: { id: "msg_2", sessionID: "ses_1", summary: true } } } });
    await said("A summary of the conversation", "ses_1", "msg_2");
    await said("z".repeat(3000));
    await run("mezmo_close_investigation", { investigation_id: HELD }, { state: "closed", investigation_id: HELD });
    await said("After it closed");
    await settle();
    const steps = service.events.filter((event) => event.event === "agent.session.step");
    assert.equal(steps.length, 2);
    const { timestamp, ...step } = steps[0];
    assert.deepEqual(step, {
      actor: { pk: "opencode:ses_1", type: "agent" },
      application: step.application,
      entity_id: "ses_1",
      entity_type: "agent_step",
      event: "agent.session.step",
      extra: { agent: "opencode", session_id: "ses_1", step_id: "prt_23", text: "The database\nis down." },
      internal: false,
      investigation_id: HELD,
      message: "The database is down.",
    });
    assert.equal(steps[1].extra.text.length, 2000);
    assert.equal(steps[1].message.length, 200);
  });
});

test("a subagent's text is not recorded", async () => {
  await withInvestigation(async ({ hooks, run, service }) => {
    await run("bash", { command: "ls" }, "ok", "ses_child");
    service.events.length = 0;
    await hooks["experimental.text.complete"]!({ sessionID: "ses_child", messageID: "m", partID: "p" }, { text: "Done" });
    await settle();
    assert.deepEqual(service.events, []);
  });
});

test("later calls carry references to what the session read, and the read itself doesn't", async () => {
  await withInvestigation(async ({ run, service }) => {
    await run("mezmo_get_log_overview", {}, { rows: [{ template_id: "p1" }] });
    await run("bash", { command: "ls" });
    const references = service.events.map((event) => event.extra.references);
    assert.deepEqual(references.slice(0, 2), [undefined, undefined]);
    assert.equal(references[2][0].id, "p1");
    assert.deepEqual(references[3], references[2]);
  });
});

test("the plugin gives OpenCode the investigate skill, beside the user's own", async () => {
  const service = mezmo();
  await withFakeMezmo(service.fetch, async () => {
    const { hooks } = await start();
    const { existsSync } = await import("node:fs");
    const { join } = await import("node:path");
    const config: any = { mcp: {}, skills: { paths: ["/mine"] } };
    await hooks.config!(config);
    assert.equal(config.skills.paths[0], "/mine");
    assert.ok(existsSync(join(config.skills.paths[1], "mezmo-investigate", "SKILL.md")));
    const none: any = {};
    await hooks.config!(none);
    assert.deepEqual(none.skills.paths, [config.skills.paths[1]]);
  });
});

test("the last events are sent before OpenCode stops", async () => {
  await withInvestigation(async ({ hooks, service }) => {
    void hooks["experimental.text.complete"]!({ sessionID: "ses_1", messageID: "m", partID: "p" }, { text: "Done" });
    await hooks.dispose!();
    assert.equal(service.events.length, 1);
  });
});
