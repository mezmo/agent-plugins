import assert from "node:assert/strict";
import test from "node:test";

import { governanceOn, keepsOutput, ledgerSettings } from "../mezmo-governance/settings.ts";

const TOKEN = { MEZMO_PERSONAL_ACCESS_TOKEN: "pat_test" };

function withEnv(values: Record<string, string>, fn: () => void) {
  const names = ["MEZMO_PERSONAL_ACCESS_TOKEN", "MEZMO_MCP_URL", "MEZMO_LEDGER_KEEP_OUTPUT_FOR", "MEZMO_GOVERNANCE_ENABLED"];
  const previous = names.map((name) => [name, process.env[name]] as const);
  for (const name of names) {
    delete process.env[name];
  }
  Object.assign(process.env, values);
  try {
    fn();
  } finally {
    for (const [name, value] of previous) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
}

test("the Ledger is off until a personal access token is set", () => {
  withEnv({}, () => {
    assert.equal(ledgerSettings(), null);
    assert.equal(ledgerSettings({ MEZMO_PERSONAL_ACCESS_TOKEN: "  " }), null);
  });
});

test("the Ledger's address follows the Mezmo MCP server's", () => {
  withEnv(TOKEN, () => {
    assert.equal(ledgerSettings()?.url, "https://api.mezmo.com/v1/audit/events");
    for (const [mcp, url] of [
      ["https://mcp.eu.example.com/mcp", "https://api.eu.example.com/v1/audit/events"],
      ["https://mcp.example.com:8443/mcp", "https://api.example.com:8443/v1/audit/events"],
      ["http://127.0.0.1:9000/mcp", "http://127.0.0.1:9000/v1/audit/events"],
      ["http://[::1]:9000/mcp", "http://[::1]:9000/v1/audit/events"],
    ]) {
      assert.equal(ledgerSettings({ MEZMO_MCP_URL: mcp })?.url, url);
    }
  });
});

test("the token is never sent to an address that isn't Mezmo MCP's shape, and no message quotes it", () => {
  withEnv(TOKEN, () => {
    for (const url of [
      "http://mcp.example.com/mcp",
      "https://api.example.com/mcp",
      "https://mcp.com/mcp",
      "https://user:hunter2@mcp.example.com/mcp",
      "https://mcp.example.com/mcp?key=hunter2",
      "hunter2",
    ]) {
      assert.throws(
        () => ledgerSettings({ MEZMO_MCP_URL: url }),
        (error: Error) => /MEZMO_MCP_URL/.test(error.message) && !error.message.includes("hunter2"),
      );
    }
  });
});

test("the token gets the Token scheme, unless it names its own", () => {
  withEnv({}, () => {
    const header = (token: string) => ledgerSettings({ MEZMO_PERSONAL_ACCESS_TOKEN: token })?.authorization;
    assert.equal(header("pat_1"), "Token pat_1");
    assert.equal(header("Bearer pat_1\n"), "Bearer pat_1");
    assert.throws(() => header("pat 1"), (error: Error) => !error.message.includes("pat 1"));
  });
});

test("plugin options win over the environment", () => {
  withEnv({ MEZMO_PERSONAL_ACCESS_TOKEN: "from-env" }, () => {
    assert.equal(ledgerSettings({ MEZMO_PERSONAL_ACCESS_TOKEN: "from-options" })?.authorization, "Token from-options");
  });
});

test("only Mezmo's own output is kept, until the setting names other tools", () => {
  withEnv(TOKEN, () => {
    const kept = (options: Record<string, unknown>, namespace: string, name: string, id: string) =>
      keepsOutput(ledgerSettings(options)!, { namespace, name, id });
    assert.equal(kept({}, "mezmo", "get_log_overview", "mezmo_get_log_overview"), true);
    assert.equal(kept({}, "opencode", "bash", "bash"), false);
    assert.equal(kept({}, "opencode", "mezmo", "mezmo"), false);
    const more = { MEZMO_LEDGER_KEEP_OUTPUT_FOR: "Mezmo, bash, github_get_*" };
    assert.equal(kept(more, "mezmo", "get_log_overview", "mezmo_get_log_overview"), true);
    assert.equal(kept(more, "opencode", "bash", "bash"), true);
    assert.equal(kept(more, "bash", "run", "bash_run"), true);
    assert.equal(kept(more, "github", "get_issue", "github_get_issue"), true);
    assert.equal(kept(more, "github", "create_issue", "github_create_issue"), false);
    assert.equal(kept({ MEZMO_LEDGER_KEEP_OUTPUT_FOR: ["bash"] }, "mezmo", "get_log_overview", "mezmo_x"), false);
    assert.equal(kept({ MEZMO_LEDGER_KEEP_OUTPUT_FOR: "" }, "mezmo", "get_log_overview", "mezmo_x"), false);
  });
});

test("Governance is on unless the setting says false", () => {
  withEnv({}, () => {
    assert.equal(governanceOn(), true);
    for (const value of ["", "0", "no", "true", "off"]) {
      assert.equal(governanceOn({ MEZMO_GOVERNANCE_ENABLED: value }), true);
    }
    assert.equal(governanceOn({ MEZMO_GOVERNANCE_ENABLED: "false" }), false);
    assert.equal(governanceOn({ MEZMO_GOVERNANCE_ENABLED: false }), false);
  });
});
