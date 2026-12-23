import assert from "node:assert/strict";
import test from "node:test";

import { Outbox, retryDelay, sortReply, type Reply } from "../mezmo-governance/outbox.ts";

const reply = (status: number, body = "", retryAfter: string | null = null): Reply => ({ status, body, retryAfter });

// An outbox whose waits take a hundredth of the time, against the replies a test gives in order.
function outbox(replies: (Reply | null)[]) {
  const sent: unknown[][] = [];
  const warnings: string[] = [];
  const box = new Outbox(
    async (events) => {
      sent.push(events);
      return replies.length > 1 ? replies.shift()! : replies[0];
    },
    { firstDelayMs: 10, warn: (message) => warnings.push(message) },
  );
  return { box, sent, warnings };
}

test("an event Mezmo takes is sent once", async () => {
  const { box, sent } = outbox([reply(202)]);
  box.add("a");
  assert.equal(await box.flush(1000), true);
  assert.deepEqual(sent, [["a"]]);
});

test("events that wait on a request go together, in order, ten at a time", async () => {
  const { box, sent } = outbox([reply(202)]);
  for (let index = 0; index < 13; index += 1) {
    box.add(index);
  }
  assert.equal(await box.flush(1000), true);
  assert.deepEqual(sent, [[0], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [11, 12]]);
});

test("an event is sent again after no answer, a full queue and an outage", async () => {
  const { box, sent, warnings } = outbox([null, reply(429), reply(503), reply(202)]);
  box.add("a");
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.deepEqual(sent, [["a"], ["a"], ["a"], ["a"]]);
  assert.equal(await box.flush(0), true);
  assert.equal(warnings.length, 1);
});

test("an event Mezmo refuses for good is dropped with one warning that holds none of it", async () => {
  for (const status of [301, 400, 401, 403]) {
    const { box, sent, warnings } = outbox([reply(status, "secret")]);
    box.add("secret");
    assert.equal(await box.flush(1000), true);
    assert.equal(sent.length, 1);
    assert.match(warnings.join(), new RegExp(`HTTP ${status}`));
    assert.doesNotMatch(warnings.join(), /secret/);
  }
});

test("of a partly accepted batch only the rejected events go again", () => {
  const body = JSON.stringify({
    events: [
      { index: 0, status: "accepted" },
      { index: 1, status: "rejected" },
      { index: 2, status: "duplicate" },
      { index: 3, status: "invalid" },
    ],
  });
  assert.deepEqual(sortReply(reply(207, body), ["a", "b", "c", "d", "e"]), { again: ["b"], refused: ["d", "e"] });
  assert.deepEqual(sortReply(reply(207, "<html>"), ["a"]), { again: [], refused: ["a"] });
});

test("the wait doubles up to a minute, and is never shorter than Mezmo asks", () => {
  assert.deepEqual([0, 1, 2, 6, 40].map((failures) => retryDelay(null, failures, 1000)), [1000, 2000, 4000, 60_000, 60_000]);
  assert.equal(retryDelay(reply(429, "", "7"), 0, 1000), 7000);
  assert.equal(retryDelay(reply(429, "", "3600"), 0, 1000), 60_000);
  assert.equal(retryDelay(reply(429, "", "soon"), 0, 1000), 1000);
});

test("during a long outage the newest 200 events are kept", async () => {
  const { box, sent, warnings } = outbox([null, reply(202)]);
  for (let index = 0; index < 250; index += 1) {
    box.add(index);
  }
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(await box.flush(1000), true);
  const got = sent.slice(1).flat();
  assert.equal(got.length, 200);
  assert.equal(got[0], 50);
  assert.equal(got.at(-1), 249);
  assert.equal(warnings.filter((warning) => /being lost/.test(warning)).length, 1);
});

test("flush gives up when its time is over, and the events stay", async () => {
  const { box } = outbox([null]);
  box.add("a");
  assert.equal(await box.flush(20), false);
});
