import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { mergeReferences, readReferences } from "../mezmo-governance/references.ts";

const AT = "2026-12-22T10:00:00.000Z";

test("an Insights read is referenced by the first id its reply has", () => {
  const read = (reply: unknown) => readReferences("get_log_overview", {}, reply, AT);
  const reference = (id: string) => [{ id, read_at: AT, tool: "get_log_overview", type: "insights" }];
  assert.deepEqual(read({ rows: [{ trace_id: "t1" }, { edge_key: "e1" }, { template_id: " p1 " }] }), reference("p1"));
  assert.deepEqual(read({ rows: [{ trace_id: "t1" }, { edge_key: "e1" }] }), reference("e1"));
  assert.deepEqual(read({ rows: [{ trace_id: "t1" }, { trace_id: "t2" }] }), reference("t1"));
});

test("with no id in the reply, the call itself gives one that is the same each time", () => {
  const id = (args: unknown) => readReferences("get_log_overview", args, { rows: [] }, AT)[0].id;
  const expected = createHash("sha256").update('["get_log_overview",{"a":1,"b":{"c":2,"d":3}}]').digest("hex").slice(0, 16);
  assert.equal(id({ b: { d: 3, c: 2 }, a: 1 }), expected);
  assert.equal(id({ a: 1, b: { c: 2, d: 3 } }), expected);
});

test("a memory brief gives its records and their remediations", () => {
  const reply = {
    records: [
      { record_id: "r1", version: 2, remediation: { record_id: "r2", version: 0 } },
      { record_id: "r3", version: -1 },
      { record_id: "", version: 1 },
      "r4",
    ],
  };
  assert.deepEqual(readReferences("mezmo_memory_brief", {}, reply, AT), [
    { record: "r1", type: "memory", version: 2 },
    { record: "r2", type: "memory", version: 0 },
  ]);
});

test("no other tool gives a reference", () => {
  assert.deepEqual(readReferences("list_pipelines", {}, { template_id: "p1" }, AT), []);
});

test("references are kept once, newest last, at most 20", () => {
  const memory = (version: number) => ({ record: "r", type: "memory", version });
  const all = Array.from({ length: 25 }, (_, version) => memory(version));
  assert.deepEqual(mergeReferences(all, []), all.slice(-20));
  assert.deepEqual(mergeReferences([memory(1), memory(2)], [memory(1)]), [memory(2), memory(1)]);
  assert.deepEqual(mergeReferences([{ ...memory(1), note: "x" }, { type: "other" }, null], []), [memory(1)]);
  assert.deepEqual(mergeReferences("damaged", [memory(1)]), [memory(1)]);
});
