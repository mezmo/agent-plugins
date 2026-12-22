import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { resolveTarget } from "../mezmo-governance/target.ts";

// What the Claude Code plugin makes of the same calls. One service's calls are filed together
// whichever agent made them, so the two must agree.
const SHELL: [command: string, target: string, access: string][] = [
  ["ls -la", "unknown", "read"],
  ["kubectl get pods", "unknown", "read"],
  ["kubectl -n prod rollout restart deploy/payments", "payments/prod", "write"],
  ["kubectl rollout status deployment payments -n=staging", "payments/staging", "read"],
  ["kubectl rollout undo deployment.apps/payments --namespace staging", "payments/staging", "write"],
  ["kubectl logs -f deploy/payments -nqa", "payments/qa", "read"],
  ["kubectl apply -f svc/payments", "unknown", "write"],
  ["/usr/local/bin/kubectl scale --replicas 3 sts orders", "orders/prod", "write"],
  ["kubectl create service clusterip orders --tcp 80:80", "orders/prod", "write"],
  ["kubectl get svc/orders -o yaml | grep port; kubectl delete svc web", "web/prod", "write"],
  ["kubectl get deploy orders; kubectl annotate node n1 a=b", "unknown", "write"],
  ["kubectl get -l app=x deploy orders", "orders/prod", "read"],
  ["kubectl get deploy orders -n '$NS'", "unknown", "read"],
  ["kubectl exec -n prod deploy/orders -- kubectl delete svc web", "web/prod", "write"],
  ["kubectl exec deploy/orders -- rm -n x svc/web", "orders/prod", "read"],
  ["# kubectl delete deploy orders\nkubectl get deploy web", "web/prod", "read"],
  ["echo 'it#s' && kubectl get deploy \"web\"", "web/prod", "read"],
  ["kubectl get deploy \\\n  web -n prod", "web/prod", "read"],
  ["echo 'unclosed; kubectl get deploy web", "web/prod", "read"],
  ["kubectl get deploy 123", "unknown", "read"],
  ["(kubectl get deploy web)", "web/prod", "read"],
  ["", "unknown", "read"],
];
const MCP: [name: string, args: Record<string, unknown>, target: string, access: string][] = [
  ["get_log_overview", { service: "Payments" }, "payments/prod", "read"],
  ["get_log_overview", { service_name: "payments", env: "staging" }, "payments/staging", "read"],
  ["restart_deployment", { service: "payments", namespace: "qa" }, "payments/qa", "write"],
  ["getUpdatedRows", {}, "unknown", "read"],
  ["rollbackRelease", { service: "payments", environment: "a b" }, "unknown", "write"],
  ["issues", { service: "not a name" }, "unknown", "read"],
  ["issues", { service: 7, env: "" }, "unknown", "read"],
];

test("a shell call's target and access come from its kubectl calls", () => {
  for (const [command, target, access] of SHELL) {
    for (const name of ["bash", "shell"]) {
      assert.deepEqual(resolveTarget({ namespace: "opencode", name }, { command }), { target, access }, command);
    }
  }
});

test("an MCP call's target comes from its arguments and its access from its name", () => {
  for (const [name, args, target, access] of MCP) {
    assert.deepEqual(resolveTarget({ namespace: "ops", name }, args), { target, access }, name);
  }
});

test("the built-in tools that change files write", () => {
  for (const [name, access] of [["edit", "write"], ["write", "write"], ["apply_patch", "write"], ["read", "read"]]) {
    assert.deepEqual(resolveTarget({ namespace: "opencode", name }, { command: "kubectl delete svc web" }), {
      target: "unknown",
      access,
    });
  }
});

test("the Claude Code plugin gives the same targets", (t) => {
  const scripts = join(dirname(fileURLToPath(import.meta.url)), "../../claude-code/scripts");
  if (!existsSync(join(scripts, "ledger.py"))) {
    t.skip("the Claude Code plugin is not present");
    return;
  }
  const program = `
import json, sys
sys.path.insert(0, sys.argv[1])
import ledger
calls = json.load(sys.stdin)
print(json.dumps([ledger.resolve_target(ledger.AGENT if n == "Bash" else "ops", n, a) for n, a in calls]))
`;
  const calls = [...SHELL.map(([command]) => ["Bash", { command }]), ...MCP.map(([name, args]) => [name, args])];
  const run = spawnSync(process.env.PYTHON ?? "python3", ["-c", program, scripts], {
    input: JSON.stringify(calls),
    encoding: "utf8",
  });
  if (run.error) {
    t.skip("python3 is not present");
    return;
  }
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), [
    ...SHELL.map(([, target, access]) => [target, access]),
    ...MCP.map(([, , target, access]) => [target, access]),
  ]);
});
