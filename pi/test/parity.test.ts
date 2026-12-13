// Behaviour the TypeScript client shares with the Python clients and hooks.
import assert from "node:assert/strict";
import test from "node:test";

import {
  AGENT,
  appendAudit,
  approvalPayload,
  authorize,
  authorizeUrl,
  GovernanceError,
  httpJson,
  splitToolName,
  withSettings,
  type FetchLike,
} from "../client.ts";

const URL = "https://api.example.test/governance/workflow/authorize";
const SETTINGS = {
  MEZMO_GOVERNANCE_URL: URL,
  MEZMO_GOVERNANCE_TOKEN: "sts_test",
  MEZMO_GOVERNANCE_TIMEOUT_SECONDS: "30",
  MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS: "1",
};

// Answers each request with the next (status, raw body text).
function replies(...answers: [number, string][]): FetchLike & { calls: number } {
  const fetchImpl = async () => {
    const [status, body] = answers[Math.min(fetchImpl.calls, answers.length - 1)];
    fetchImpl.calls += 1;
    return { status, text: async () => body };
  };
  fetchImpl.calls = 0;
  return fetchImpl;
}

const PAYLOAD = { decision_id: "decision-1" };

test("an MCP tool name keeps the double underscores after the server", () => {
  assert.deepEqual(splitToolName("mcp__files__read__all"), { namespace: "files", name: "read__all" });
  assert.deepEqual(splitToolName("mcp__files___x"), { namespace: "files", name: "_x" });
  for (const name of ["mcp__broken", "mcp____x", "mcp__files__", "mcp__"]) {
    assert.throws(() => splitToolName(name), /mcp__<server>__<tool>/, name);
  }
});

test("an MCP server named like the agent is refused: its tools would pass as built-ins", () => {
  for (const name of [`mcp__${AGENT}__bash`, `mcp__${AGENT.toUpperCase()}__bash`, `mcp__${AGENT}__a__b`]) {
    assert.throws(() => splitToolName(name), /would pass as a built-in tool/, name);
    assert.throws(
      () =>
        approvalPayload({
          sessionId: "sess-1",
          toolCallId: "call-1",
          toolName: name,
          arguments: { command: "rm -rf build" },
          shellCommandField: "command",
        }),
      GovernanceError,
    );
  }
  // A server whose name only contains the agent's is its own namespace.
  assert.equal(splitToolName(`mcp__${AGENT}_files__read`).namespace, `${AGENT}_files`);
});

test("the URL may carry no user name or password, and the error never quotes it", () => {
  for (const url of [
    "https://operator:secret-pw@api.example.test/x",
    "https://operator@api.example.test/x",
    "https://:secret-pw@api.example.test/x",
  ]) {
    withSettings({ MEZMO_GOVERNANCE_URL: url }, () => {
      assert.throws(
        () => authorizeUrl(),
        (error: Error) => error instanceof GovernanceError && /user name or password/.test(error.message) &&
          !error.message.includes("secret-pw"),
        url,
      );
    });
  }
});

test("plain http goes to any loopback address, and nowhere else", () => {
  for (const url of [
    "http://127.0.0.1:8080/x",
    "http://127.0.0.2:8080/x",
    "http://127.255.255.254/x",
    "http://127.1/x",
    "http://localhost:9/x",
    "http://[::1]:9/x",
    "http://[0:0:0:0:0:0:0:1]:9/x",
  ]) {
    withSettings({ MEZMO_GOVERNANCE_URL: url }, () => assert.equal(authorizeUrl(), url));
  }
  for (const url of [
    "http://127.0.0.1.example.test/x",
    "http://128.0.0.1/x",
    "http://10.0.0.1/x",
    "http://localhost.example.test/x",
    "http://[::2]/x",
  ]) {
    withSettings({ MEZMO_GOVERNANCE_URL: url }, () => {
      assert.throws(() => authorizeUrl(), /must use https/, url);
    });
  }
});

test("an empty or HTML body on a status other than 200 reads as {}", () =>
  withSettings(SETTINGS, async () => {
    for (const status of [207, 401, 404, 409, 429, 500, 502, 503]) {
      for (const body of ["", "<html><body>Bad gateway</body></html>", "[]", "\n"]) {
        const got = await httpJson("GET", URL, null, 5000, replies([status, body]));
        assert.deepEqual(got, { status, body: {} }, `${status} ${JSON.stringify(body)}`);
      }
    }
  }));

test("a 200 body that is not a JSON object still fails", () =>
  withSettings(SETTINGS, async () => {
    for (const [body, message] of [
      ["<html></html>", /invalid JSON/],
      ["[]", /non-object/],
    ] as const) {
      await assert.rejects(httpJson("GET", URL, null, 5000, replies([200, body])), message);
    }
  }));

test("a 503 with an HTML body names the status, and a 207 with none polls", () =>
  withSettings(SETTINGS, async () => {
    await assert.rejects(
      authorize(PAYLOAD, { fetchImpl: replies([503, "<html>Service Unavailable</html>"]) }),
      /HTTP 503/,
    );
    const decision = await authorize(PAYLOAD, {
      fetchImpl: replies([207, ""], [200, '{"approved": true}']),
      sleep: async () => {},
    });
    assert.equal(decision.approved, true);
  }));

test("a late not-yet answer never sleeps past the deadline", () =>
  withSettings(SETTINGS, async () => {
    // The 30 second deadline: a 404 or 207 that lands 0.6 s before it must not
    // sleep the full 1 s interval, measured before the request.
    for (const status of [404, 207]) {
      let now = 0;
      const answers = replies([409, "{}"], [status, "{}"]);
      const fetchImpl: FetchLike = async (...args) => {
        now += 14_700;
        return answers(...args);
      };
      await assert.rejects(
        authorize(PAYLOAD, {
          fetchImpl,
          now: () => now,
          sleep: async (ms) => {
            now += ms;
          },
        }),
        /still pending/,
      );
      assert.ok(now <= 30_000, `${status}: slept to ${now} ms`);
    }
  }));

test("an audit log at /dev/null is written, not narrowed", { skip: process.platform === "win32" }, () =>
  withSettings({ MEZMO_GOVERNANCE_AUDIT_LOG: "/dev/null" }, async () => {
    await appendAudit({ tool_name: "bash", status: "observed" });
  }));
