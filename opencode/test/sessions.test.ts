import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { Sessions, UnknownCall } from "../mezmo-governance/sessions.ts";
import { HELD } from "./runtime.ts";

const directory = async () => join(await mkdtemp(join(tmpdir(), "mezmo-oc-sessions-")), "sessions");
const copy = (id: string, more = {}) => ({
  call_id: id, tool: "github.get_issue", arguments: '{"n":1}', output: null, time: "2026-12-22T10:00:00Z", ...more,
});

test("numbers start at 1, go up by one, and go on after a restart", async () => {
  const path = await directory();
  const first = new Sessions(path);
  assert.equal(first.number("ses_1", "ses_1", copy("a")), 1);
  assert.equal(first.number("ses_1", "ses_1", copy("b")), 2);
  assert.equal(first.number("ses_2", "ses_2", copy("c")), 1);
  assert.equal(new Sessions(path).number("ses_1", "ses_1", copy("d")), 3);
});

test("two OpenCodes on one session never give the same number", async () => {
  const path = await directory();
  const script = `
    import { Sessions } from ${JSON.stringify(new URL("../mezmo-governance/sessions.ts", import.meta.url).href)};
    const sessions = new Sessions(${JSON.stringify(path)});
    const copy = { call_id: "a", tool: "t", arguments: "{}", output: null, time: "" };
    console.log(JSON.stringify(Array.from({ length: 300 }, () => sessions.number("ses_1", "ses_1", copy))));
  `;
  const run = () => promisify(execFile)(process.execPath, ["--input-type=module", "-e", script]);
  const numbers = (await Promise.all([run(), run(), run()])).flatMap(({ stdout }) => JSON.parse(stdout));
  assert.equal(numbers.length, 900);
  assert.equal(new Set(numbers).size, 900);
  const kept = (await readFile(join(path, "ses_1.calls.jsonl"), "utf8")).trim().split("\n").map((line) => JSON.parse(line).n);
  assert.deepEqual(kept, Array.from({ length: 900 }, (_, index) => index + 1));
  assert.deepEqual((await readdir(path)).sort(), ["ses_1.calls.jsonl", "ses_1.json"]);
});

test("a session's lock left by an OpenCode that was killed is taken over", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.hold("ses_1", HELD);
  const lock = join(path, "ses_1.lock");
  await mkdir(lock);
  // One that is in use is not.
  assert.throws(() => sessions.number("ses_1", "ses_1", copy("a")), /in use/);
  const before = new Date(Date.now() - 60_000);
  await utimes(lock, before, before);
  assert.equal(sessions.number("ses_1", "ses_1", copy("a")), 1);
  assert.equal(sessions.held("ses_1"), HELD);
});

test("a number the conversation already shows is never given again", async () => {
  const sessions = new Sessions(await directory());
  assert.equal(sessions.number("ses_1", "ses_1", copy("a"), 7), 8);
  assert.equal(sessions.number("ses_1", "ses_1", copy("b"), 7), 9);
});

test("cited numbers become the calls' copies, in the order cited", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.number("ses_1", "ses_1", copy("a", { title: "List pods" }));
  sessions.number("ses_1", "ses_child", copy("b"));
  assert.deepEqual(new Sessions(path).cited("ses_1", [2, 1]), [copy("b"), copy("a", { title: "List pods" })]);
  assert.deepEqual(sessions.cited("ses_1", undefined), []);
  assert.deepEqual(sessions.cited("ses_1", null), []);
  assert.deepEqual(sessions.cited("ses_1", []), []);
  assert.deepEqual(sessions.cited("ses_1", 1), [copy("a", { title: "List pods" })]);
});

test("a number the session didn't give, or one cited twice, is refused", async () => {
  const sessions = new Sessions(await directory());
  sessions.number("ses_1", "ses_1", copy("a"));
  for (const cites of [[2], [1, 1], ["1"], [1.5], [true], "1", { 1: 1 }]) {
    assert.throws(() => sessions.cited("ses_1", cites), UnknownCall);
  }
  assert.throws(() => sessions.cited("ses_2", [1]), /Ledger call 1 is not one of this session's numbered calls/);
});

test("an investigation is held until that same one is let go", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  assert.equal(sessions.held("ses_1"), null);
  sessions.hold("ses_1", HELD);
  assert.equal(new Sessions(path).held("ses_1"), HELD);
  sessions.release("ses_1", "0".repeat(24));
  assert.equal(sessions.held("ses_1"), HELD);
  sessions.release("ses_1", HELD);
  assert.equal(sessions.held("ses_1"), null);
});

test("the list has a session's own calls that its conversation no longer shows, at most 40", async () => {
  const sessions = new Sessions(await directory());
  assert.equal(sessions.list("ses_1", "ses_1", new Set()), null);
  sessions.number("ses_1", "ses_1", copy("a", { title: "List pods" }));
  sessions.number("ses_1", "ses_child", copy("b"));
  sessions.number("ses_1", "ses_1", copy("c", { arguments: `{"q":"${"x\\n".repeat(100)}"}` }));
  sessions.number("ses_1", "ses_1", copy("d"));
  assert.equal(
    sessions.list("ses_1", "ses_1", new Set([4])),
    [
      "Ledger calls recorded so far in this session (number: tool, what it did):",
      "1: github.get_issue List pods",
      `3: github.get_issue ${`{"q":"${"x\\n".repeat(100)}"}`.slice(0, 120)}`,
    ].join("\n"),
  );
  for (let index = 0; index < 50; index += 1) {
    sessions.number("ses_1", "ses_1", copy("e"));
  }
  const lines = sessions.list("ses_1", "ses_1", new Set())!.split("\n");
  assert.equal(lines.length, 41);
  assert.match(lines[1], /^15: /);
  assert.match(lines[40], /^54: /);
});

test("the list has the calls that another OpenCode on the session recorded", async () => {
  const path = await directory();
  const [one, two] = [new Sessions(path), new Sessions(path)];
  one.number("ses_1", "ses_1", copy("a", { title: "One" }));
  two.number("ses_1", "ses_1", copy("b", { title: "Two" }));
  const lines = (sessions: Sessions) => sessions.list("ses_1", "ses_1", new Set())!.split("\n").slice(1);
  assert.deepEqual(lines(one), ["1: github.get_issue One", "2: github.get_issue Two"]);
  // Also when its own call came after the other's.
  two.number("ses_1", "ses_1", copy("c", { title: "Three é" }));
  one.number("ses_1", "ses_1", copy("d", { title: "Four" }));
  for (const sessions of [one, two]) {
    assert.deepEqual(lines(sessions).slice(2), ["3: github.get_issue Three é", "4: github.get_issue Four"]);
  }
});

test("the files hold tool output, so only their owner can read them", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.hold("ses_1", HELD);
  sessions.number("ses_1", "ses_1", copy("a"));
  assert.equal(((await stat(path)).mode & 0o777).toString(8), "700");
  const files = await readdir(path);
  assert.deepEqual(files.sort(), ["ses_1.calls.jsonl", "ses_1.json"]);
  for (const file of files) {
    assert.equal(((await stat(join(path, file))).mode & 0o777).toString(8), "600");
  }
});

test("a damaged file is an empty session, and a session id never leaves the folder", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.hold("ses_1", HELD);
  await writeFile(join(path, "ses_1.json"), "{");
  await writeFile(join(path, "ses_1.calls.jsonl"), '{"n":1');
  assert.equal(sessions.held("ses_1"), null);
  assert.throws(() => sessions.cited("ses_1", [1]), UnknownCall);
  sessions.hold("../../escape", HELD);
  assert.ok((await readdir(path)).includes(".._.._escape.json"));
});

test("a session's files go a week after its last call", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.number("ses_old", "ses_old", copy("a"));
  sessions.number("ses_kept", "ses_kept", copy("a"));
  const longAgo = Date.now() / 1000 - 8 * 86_400;
  for (const file of ["ses_old.json", "ses_old.calls.jsonl"]) {
    await utimes(join(path, file), longAgo, longAgo);
  }
  new Sessions(path).hold("ses_new", HELD);
  assert.deepEqual((await readdir(path)).sort(), ["ses_kept.calls.jsonl", "ses_kept.json", "ses_new.json"]);
});

test("a session that goes on after a week keeps the calls it made before", async () => {
  const path = await directory();
  const sessions = new Sessions(path);
  sessions.number("ses_1", "ses_1", copy("a"));
  const longAgo = Date.now() / 1000 - 8 * 86_400;
  for (const file of ["ses_1.json", "ses_1.calls.jsonl"]) {
    await utimes(join(path, file), longAgo, longAgo);
  }
  sessions.hold("ses_1", HELD);
  new Sessions(path).hold("ses_new", HELD);
  assert.deepEqual(sessions.cited("ses_1", [1]), [copy("a")]);
});
