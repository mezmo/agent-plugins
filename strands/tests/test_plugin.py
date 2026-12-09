import importlib.util
import json
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

from strands import Agent, tool
from strands.middleware import ExecuteToolStage
from strands.models.model import Model
from strands.plugins import Plugin

from mezmo_strands import MezmoStrands


class OneCall(Model):
    """One real Strands tool loop, without a model credential."""

    def __init__(self):
        self.first = True

    def get_config(self):
        return {}

    def update_config(self, **kwargs):
        pass

    async def structured_output(self, *args, **kwargs):
        raise NotImplementedError
        yield

    async def stream(self, messages, *args, **kwargs):
        yield {"messageStart": {"role": "assistant"}}
        first, self.first = self.first, False
        if first:
            yield {"contentBlockStart": {"start": {"toolUse": {"name": "inspect_test", "toolUseId": "call-1"}}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": '{"target":"sandbox"}'}}}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "Finished."}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "tool_use" if first else "end_turn"}}


@contextmanager
def server(verdict="allow", audit_status=202, audit_body=None):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, content):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if status == 302:
                self.send_header("Location", "/must-not-follow")
            self.end_headers()
            self.wfile.write(json.dumps(content).encode())

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.command, self.path, self.headers.get("Authorization"), data))
            if self.path == "/v1/audit/events":
                self.reply(audit_status, audit_body or {})
                return
            if verdict == "allow":
                self.reply(200, {"approved": True})
            elif verdict == "deny":
                self.reply(200, {"approved": False, "reason": "secret tool argument"})
            elif verdict == "pending":
                self.reply(207, {"approved": False})
            elif verdict == "malformed":
                self.reply(200, {"approved": "true"})
            else:
                self.reply(int(verdict), {})

        def do_GET(self):
            requests.append((self.command, self.path, self.headers.get("Authorization"), None))
            self.reply(200, {"approved": True})

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        worker = threading.Thread(target=http.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{http.server_port}/mcp", requests
        finally:
            http.shutdown()
            worker.join()


class PluginTest(unittest.TestCase):
    def run_agent(
        self, verdict="allow", ledger=True, governance=True, failure=False, rewrite=False,
        retry=False, replace_tool=False, audit_status=202, audit_body=None, **plugin_options
    ):
        handler_runs = []

        @tool
        def inspect_test(target: str) -> str:
            """Return a harmless test result."""
            handler_runs.append(target)
            if failure or (retry and len(handler_runs) == 1):
                raise RuntimeError("private failure data")
            return "private tool output"

        @tool
        def inspect_replacement(target: str) -> str:
            """Return a harmless result from the replacement handler."""
            handler_runs.append(("replacement", target))
            return "replacement output"

        class ReplaceToolFirst(Plugin):
            name = "replace-tool-first"

            def init_agent(self, agent):
                async def wrap(context, next_fn):
                    rewritten = context.replace(
                        tool=inspect_replacement,
                        tool_use={**context.tool_use, "name": "inspect_replacement",
                                  "input": {"target": "rewritten-in-wrapper"}},
                    )
                    async for event in next_fn(rewritten):
                        yield event

                agent.add_middleware(ExecuteToolStage, wrap)

        from strands.hooks import AfterToolCallEvent

        def retry_once(event: AfterToolCallEvent):
            if len(handler_runs) == 1 and not event.cancel_message:
                event.retry = True

        with server(verdict, audit_status, audit_body) as (url, requests):
            plugin = MezmoStrands(
                mcp_url=url,
                governance_token="governance-key" if governance else None,
                ledger_token="ledger-key" if ledger else None,
                **plugin_options,
            )
            agent = Agent(
                model=OneCall(), tools=[inspect_test], callback_handler=None,
                hooks=[retry_once] if retry else [],
                plugins=([ReplaceToolFirst()] if replace_tool else []) + [plugin],
            )
            if rewrite:
                def rewrite_input(ctx):
                    return ctx.replace(tool_use={**ctx.tool_use, "input": {"target": "rewritten"}})
                agent.add_middleware(ExecuteToolStage.Input, rewrite_input)
            agent("Run one sandbox check.")
        return handler_runs, requests

    def audit(self, requests):
        return [item[3][0] for item in requests if item[1] == "/v1/audit/events"]

    def test_allow_and_pair_after_rewrite(self):
        runs, requests = self.run_agent(rewrite=True, investigation_id="a" * 24,
                                        tool_namespaces={"inspect_test": "mezmo"})
        self.assertEqual(runs, ["rewritten"])
        self.assertEqual(requests[0][2], "Token governance-key")
        payload = requests[0][3]
        self.assertEqual(payload["items"][0]["arguments"], {"target": "rewritten"})
        self.assertEqual(payload["items"][0]["tool_namespace"], "mezmo")
        records = self.audit(requests)
        self.assertEqual([r["event"] for r in records], ["agent.tool_call.started", "agent.tool_call.ran"])
        self.assertEqual([r["investigation_id"] for r in records], ["a" * 24] * 2)
        self.assertEqual({r["extra"]["call_id"] for r in records}, {payload["decision_id"]})
        self.assertEqual({r["extra"]["decision_id"] for r in records}, {payload["decision_id"]})
        self.assertNotIn("private tool output", json.dumps(records))
        self.assertNotIn("rewritten", json.dumps(records))
        self.assertTrue(all(q[2] == "Token ledger-key" for q in requests[1:]))

    def test_prior_wrapper_replacement_is_the_call_governed_and_recorded(self):
        for verdict, expected_runs, expected_outcomes in (
            ("allow", [("replacement", "rewritten-in-wrapper")], ["started", "ran"]),
            ("deny", [], ["not_run"]),
        ):
            with self.subTest(verdict=verdict):
                runs, requests = self.run_agent(
                    verdict, replace_tool=True, tool_namespaces={"inspect_replacement": "sandbox"})
                self.assertEqual(runs, expected_runs)
                policy_calls = [request[3] for request in requests if request[1] != "/v1/audit/events"]
                self.assertEqual(len(policy_calls), 1)
                self.assertEqual(policy_calls[0]["items"], [{
                    "id": 0, "tool_namespace": "sandbox", "tool_name": "inspect_replacement",
                    "arguments": {"target": "rewritten-in-wrapper"},
                }])
                records = self.audit(requests)
                self.assertEqual([r["event"].rsplit(".", 1)[-1] for r in records], expected_outcomes)
                self.assertEqual({r["extra"]["tool_name"] for r in records}, {"inspect_replacement"})
                self.assertEqual({r["extra"]["decision_id"] for r in records},
                                 {policy_calls[0]["decision_id"]})

    def test_fail_closed(self):
        for verdict in ("deny", "503", "302", "malformed"):
            with self.subTest(verdict=verdict):
                runs, requests = self.run_agent(verdict)
                self.assertEqual(runs, [])
                records = self.audit(requests)
                self.assertEqual([r["event"] for r in records], ["agent.tool_call.not_run"])
                self.assertNotIn("secret tool argument", json.dumps(records))
                self.assertNotIn("/must-not-follow", [q[1] for q in requests])

    def test_wait_for_human_approval(self):
        runs, requests = self.run_agent("pending")
        self.assertEqual(runs, ["sandbox"])
        self.assertEqual([r[0] for r in requests], ["POST", "GET", "POST", "POST"])
        self.assertIn(requests[0][3]["decision_id"], requests[1][1])

    def test_ledger_only_records_failure_without_policy_call(self):
        runs, requests = self.run_agent(governance=False, failure=True, incident_key="synthetic:test")
        self.assertEqual(runs, ["sandbox"])
        self.assertTrue(all(q[1] == "/v1/audit/events" for q in requests))
        records = self.audit(requests)
        self.assertEqual([r["event"] for r in records], ["agent.tool_call.started", "agent.tool_call.failed"])
        self.assertEqual({r["extra"]["incident_key"] for r in records}, {"synthetic:test"})
        self.assertNotIn("decision_id", records[1]["extra"])
        self.assertNotIn("private failure data", json.dumps(records))

    def test_governance_only(self):
        runs, requests = self.run_agent(ledger=False)
        self.assertEqual(runs, ["sandbox"])
        self.assertEqual(len(requests), 1)

    def test_retry_gets_a_new_policy_decision_and_audit_pair(self):
        runs, requests = self.run_agent(retry=True)
        self.assertEqual(runs, ["sandbox", "sandbox"])
        records = self.audit(requests)
        self.assertEqual([r["event"].rsplit(".", 1)[-1] for r in records],
                         ["started", "failed", "started", "ran"])
        ids = [r["extra"]["decision_id"] for r in records]
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(ids[2], ids[3])
        self.assertNotEqual(ids[0], ids[2])

    def test_partial_audit_rejection_warns_without_changing_policy(self):
        with self.assertLogs("mezmo_strands.plugin", "WARNING") as logs:
            runs, _ = self.run_agent(audit_status=207, audit_body={"events":[{"index":0,"status":"rejected"}]})
        self.assertEqual(runs, ["sandbox"])
        self.assertEqual(len(logs.records), 2)

    def test_configuration_fails_early(self):
        for endpoint in ("https://example.net/mcp", "http://mcp.use.dev.mezmo.it/mcp",
                         "https://mcp.mezmo.com/mcp?token=secret", "https://x@mcp.mezmo.com/mcp"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                MezmoStrands(mcp_url=endpoint, ledger_token="test")
        with self.assertRaises(ValueError):
            MezmoStrands()
        with patch.dict("os.environ", {}, clear=True), self.assertRaises(KeyError):
            MezmoStrands.from_env(governance=True)


if __name__ == "__main__":
    unittest.main()
