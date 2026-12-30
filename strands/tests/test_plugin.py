import asyncio
import atexit
import importlib.util
import json
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import AsyncMock, Mock, patch

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

from strands import Agent, tool
from strands.middleware import ExecuteToolStage
from strands.models.model import Model
from strands.plugins import Plugin
from strands.tools.mcp import MCPAgentTool
from mcp.types import Tool as MCPTool

from mezmo_strands import CatalogSyncError, MezmoStrands, client, outbox


def setUpModule():
    # These tests' servers are gone when the process ends, so there is nobody to send kept events to.
    atexit.unregister(outbox.flush_at_exit)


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
def server(verdict="allow", audit_status=202, audit_body=None, catalog_status=202, denied_pairs=(), audit_replies=()):
    """``audit_replies`` are (status, body, headers) for the first Ledger requests, before ``audit_status``."""
    requests, first_replies = [], list(audit_replies)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, content, headers=None):
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            if status == 302:
                self.send_header("Location", "/must-not-follow")
            self.end_headers()
            self.wfile.write(json.dumps(content).encode())

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.command, self.path, self.headers.get("Authorization"), data))
            if self.path == "/v1/audit/events":
                self.reply(*(first_replies.pop(0) if first_replies else (audit_status, audit_body or {})))
                return
            if self.path == "/v3/governance/catalog":
                self.reply(catalog_status, {})
                return
            if verdict == "catalog_rule":
                item = data["items"][0]
                pair = (item["tool_namespace"], item["tool_name"])
                self.reply(200, {"approved": pair not in denied_pairs})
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
        # Mezmo refuses Ledger events from an application name it does not know.
        self.assertEqual({r["application"]["name"] for r in records}, {"mezmo-strands-plugin"})
        self.assertFalse(any("incident_key" in r["extra"] for r in records))
        self.assertEqual({r["extra"]["call_id"] for r in records}, {payload["decision_id"]})
        self.assertEqual({r["extra"]["decision_id"] for r in records}, {payload["decision_id"]})
        self.assertNotIn("private tool output", json.dumps(records))
        self.assertNotIn("rewritten", json.dumps(records))
        self.assertTrue(all(q[2] == "Token ledger-key" for q in requests[1:]))

    def test_governance_scope_names_the_investigation_only_when_one_is_set(self):
        for options in ({"investigation_id": "a" * 24}, {}):
            with self.subTest(options=options):
                runs, requests = self.run_agent(**options)
                self.assertEqual(runs, ["sandbox"])
                scope = requests[0][3]["scope"]
                # The whole scope: a null investigation_id is not the same as none.
                self.assertEqual(scope, {"kind": "single", "session_id": scope["session_id"], **options})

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
        runs, requests = self.run_agent(governance=False, failure=True)
        self.assertEqual(runs, ["sandbox"])
        self.assertTrue(all(q[1] == "/v1/audit/events" for q in requests))
        records = self.audit(requests)
        self.assertEqual([r["event"] for r in records], ["agent.tool_call.started", "agent.tool_call.failed"])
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

    @staticmethod
    def mcp_tool(wire, *, native_name="remote_list", exposed_name="list_for_agent"):
        definition = MCPTool.model_validate({
            "name": native_name,
            "description": "List harmless fixtures",
            "inputSchema": {
                "type": "object", "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
        })
        return MCPAgentTool(definition, wire, name_override=exposed_name)

    def test_catalog_before_first_call_then_deny_by_published_identity(self):
        wire = Mock(call_tool_async=AsyncMock())
        remote = self.mcp_tool(wire, exposed_name="inspect_test")

        @tool
        def native_tool() -> str:
            """Native Python tool, not part of this catalog."""
            return "unused"

        deny_rules = []
        with server("catalog_rule", denied_pairs=deny_rules) as (url, requests):
            plugin = MezmoStrands(
                mcp_url=url, governance_token="governance-key",
                tool_namespaces={"inspect_test": "sandbox_mcp"},
            )
            agent = Agent(model=OneCall(), callback_handler=None,
                          tools=[native_tool, remote], plugins=[plugin])

            receipt = asyncio.run(plugin.sync_catalog(agent))
            wire.call_tool_async.assert_not_awaited()
            self.assertEqual(len(requests), 1)
            method, path, credential, manifest = requests[0]
            self.assertEqual((method, path, credential),
                             ("POST", "/v3/governance/catalog", "Token governance-key"))
            self.assertEqual(set(manifest), {"event", "version", "event_id", "emitted_at", "agent"})
            self.assertEqual((manifest["event"], manifest["version"], manifest["event_id"]),
                             ("mcp_catalog", "1", receipt.event_id))
            self.assertEqual((receipt.submitted_servers, receipt.submitted_tools), (1, 1))
            self.assertEqual(manifest["agent"]["mcp_servers"], [{
                "name": "sandbox_mcp", "status": "connected", "tools": [{
                    "name": "inspect_test", "description": "List harmless fixtures",
                    "input_schema": {"type": "object", "properties": {"target": {"type": "string"}},
                                     "required": ["target"]},
                }],
            }])

            # The test receiver exposes the snapshot to the simulated operator, who uses its
            # namespace and agent-facing name (not the backend MCP name) to configure the rule.
            published = manifest["agent"]["mcp_servers"][0]
            deny_rules.append((published["name"], published["tools"][0]["name"]))
            agent("Try one harmless remote call")
            wire.call_tool_async.assert_not_awaited()
            self.assertEqual(len(requests), 2)
            item = requests[1][3]["items"][0]
            self.assertEqual((item["tool_namespace"], item["tool_name"]), deny_rules[0])

    def test_an_mcp_tool_is_renamed_in_the_request_only(self):
        class Call(OneCall):
            async def stream(self, *args, **kwargs):
                async for event in super().stream(*args, **kwargs):
                    start = event.get("contentBlockStart", {}).get("start", {}).get("toolUse")
                    if start:
                        start["name"] = "_inspect"
                    yield event

        @tool(name="_inspect")
        def native(target: str) -> str:
            """A Python tool of the same name."""
            return target

        wire = Mock(call_tool_async=AsyncMock(return_value={"status": "success", "toolUseId": "call-1", "content": []}))
        for given, sent in ((self.mcp_tool(wire, native_name="_inspect", exposed_name="_inspect"), "inspect"), (native, "_inspect")):
            with self.subTest(sent=sent), server() as (url, requests):
                plugin = MezmoStrands(mcp_url=url, governance_token="governance-key", ledger_token="ledger-key")
                Agent(model=Call(), callback_handler=None, tools=[given], plugins=[plugin])("Try one harmless call")
                payload = requests[0][3]
                self.assertEqual(payload["items"][0]["tool_name"], sent)
                digest = client.call_digest("strands", "_inspect", {"target": "sandbox"})
                self.assertTrue(payload["request_id"].endswith("#" + digest))
                records = self.audit(requests)
                self.assertEqual([record["extra"]["tool_name"] for record in records], ["_inspect", "_inspect"])
        self.assertEqual(wire.call_tool_async.await_args.kwargs["name"], "_inspect")

    def test_catalog_refuses_wrong_scope_and_propagates_http_failure(self):
        first = self.mcp_tool(Mock(call_tool_async=AsyncMock()))
        other = self.mcp_tool(Mock(call_tool_async=AsyncMock()), exposed_name="another_server_tool")
        with server(catalog_status=403) as (url, requests):
            ledger = MezmoStrands(mcp_url=url, ledger_token="ledger-key")
            with self.assertRaisesRegex(ValueError, "Governance service credential"):
                asyncio.run(ledger.sync_catalog(Agent(model=OneCall(), tools=[first])))
            gov = MezmoStrands(mcp_url=url, governance_token="governance-key")
            with self.assertRaisesRegex(ValueError, "No MCP tools"):
                asyncio.run(gov.sync_catalog(Agent(model=OneCall())))
            with self.assertRaisesRegex(ValueError, "Multiple MCP servers"):
                asyncio.run(gov.sync_catalog(Agent(model=OneCall(), tools=[first, other])))
            self.assertEqual(requests, [])
            with self.assertRaisesRegex(CatalogSyncError, "HTTP 403"):
                asyncio.run(gov.sync_catalog(Agent(model=OneCall(), tools=[first])))
            self.assertEqual(len(requests), 1)

    def test_catalog_deadline_raises_catalog_sync_error(self):
        async def stalled_post(*args, **kwargs):
            await asyncio.Event().wait()

        wire = Mock(call_tool_async=AsyncMock())
        agent = Agent(model=OneCall(), tools=[self.mcp_tool(wire)])
        plugin = MezmoStrands(mcp_url="http://127.0.0.1/mcp", governance_token="governance-key")
        with patch("mezmo_strands.catalog._CATALOG_TIMEOUT", 0.01), patch(
            "mezmo_strands.catalog.httpx.AsyncClient.post", stalled_post
        ), self.assertRaisesRegex(CatalogSyncError, "Could not reach"):
            asyncio.run(plugin.sync_catalog(agent))
        wire.call_tool_async.assert_not_awaited()

    def test_mcp_url_variable_selects_the_deployment(self):
        for url, base in (
            (None, "https://api.mezmo.com"),
            ("https://mcp.use.dev.mezmo.it/mcp", "https://api.use.dev.mezmo.it"),
            ("https://mcp.logs.example.com/mcp", "https://api.logs.example.com"),
            ("https://mcp.logs.example.com:8443/mcp", "https://api.logs.example.com:8443"),
        ):
            env = {"MEZMO_PERSONAL_ACCESS_TOKEN": "test", **({"MEZMO_MCP_URL": url} if url else {})}
            with self.subTest(url=url), patch.dict("os.environ", env, clear=True):
                self.assertEqual(MezmoStrands.from_env(ledger=True)._base, base)

    def test_configuration_fails_early(self):
        for endpoint in ("https://example.net/mcp", "http://mcp.use.dev.mezmo.it/mcp",
                         "http://mcp.logs.example.com/mcp", "https://mcp.example/mcp",
                         "https://mcp..example.com/mcp", "https://api.mezmo.com/mcp",
                         "https://mcp.mezmo.com/mcp?token=secret", "https://x@mcp.mezmo.com/mcp"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                MezmoStrands(mcp_url=endpoint, ledger_token="test")
        with self.assertRaises(ValueError):
            MezmoStrands()
        with patch.dict("os.environ", {}, clear=True), self.assertRaises(KeyError):
            MezmoStrands.from_env(governance=True)


if __name__ == "__main__":
    unittest.main()
