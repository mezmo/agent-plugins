"""Investigations in Ledger: linking, recorded arguments and results, and cited calls."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

from mcp.types import Tool as MCPTool
from strands import Agent, tool
from strands.hooks import AfterToolCallEvent
from strands.tools.mcp import MCPAgentTool, MCPClient
from test_plugin import OneCall, server

from mezmo_strands import INVESTIGATION_PROMPT, MezmoStrands
from mezmo_strands.investigation import MAX_KEPT_CALLS, AgentSession, UnknownCall, call_access, call_target, recorded_text

FIRST, SECOND = "a" * 24, "b" * 24


class Calls(OneCall):
    """A real Strands loop that makes the given (tool, input) calls, one a turn."""

    def __init__(self, *calls):
        self.calls = list(calls)
        self.made = 0

    async def stream(self, messages, *args, **kwargs):
        yield {"messageStart": {"role": "assistant"}}
        call = self.calls.pop(0) if self.calls else None
        if call:
            self.made += 1
            start = {"toolUse": {"name": call[0], "toolUseId": f"call-{self.made}"}}
            yield {"contentBlockStart": {"start": start}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(call[1])}}}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "Finished."}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "tool_use" if call else "end_turn"}}


def mcp_client(**replies):
    """An MCP server connection: each tool answers with its reply, a dict as JSON text, or with the next of a list."""
    async def answer(*, tool_use_id, name, arguments, **_):
        reply = replies[name].pop(0) if isinstance(replies[name], list) else replies[name]
        failed = isinstance(reply, Exception)
        text = str(reply) if failed else json.dumps(reply)
        return {"toolUseId": tool_use_id, "status": "error" if failed else "success", "content": [{"text": text}]}

    client = Mock(spec=MCPClient)
    client.call_tool_async = AsyncMock(side_effect=answer)
    client.tools = [
        MCPAgentTool(MCPTool(name=name, description=name, inputSchema={"type": "object"}), client) for name in replies
    ]
    return client


def joined(investigation_id, result="joined"):
    return {"result": result, "investigation_id": investigation_id, "state": "open"}


@tool
def inspect(service: str = "", env: str = "", token: str = "") -> str:
    """Return a harmless test result."""
    return f"depth of {service} is 42"


@tool
def explode() -> str:
    """Always fail."""
    raise RuntimeError("private failure")


class InvestigationTest(unittest.TestCase):
    def run_calls(self, *calls, mezmo=None, others=(), verdict="allow", governance=False, ledger=True, **options):
        clients = [client for client in (mezmo, *others) if client is not None]
        with server(verdict) as (url, requests):
            plugin = MezmoStrands(
                mcp_url=url, ledger_token="ledger-key" if ledger else None,
                governance_token="governance-key" if governance else None, mezmo_mcp=mezmo, **options,
            )
            agent = Agent(
                model=Calls(*calls), tools=[inspect, explode, *(t for client in clients for t in client.tools)],
                callback_handler=None, plugins=[plugin],
            )
            agent("Work the incident.")
        self.events = [request[3][0] for request in requests if request[1] == "/v1/audit/events"]
        self.policies = [request[3] for request in requests if request[1].startswith("/governance/")]
        self.results = [
            block["toolResult"] for message in agent.messages for block in message["content"] if "toolResult" in block
        ]

    def filed(self):
        """(tool, outcome, investigation) for each Ledger event."""
        return [
            (e["extra"]["tool_name"], e["event"].rsplit(".", 1)[-1], e.get("investigation_id")) for e in self.events
        ]

    def told(self, index):
        return [block["text"] for block in self.results[index]["content"] if "text" in block]

    # --- linking

    def test_calls_are_filed_under_the_investigation_the_agent_opens_until_it_closes(self):
        mezmo = mcp_client(
            open_investigation=joined(FIRST, "created"),
            close_investigation={"investigation_id": FIRST, "state": "closed"},
        )
        self.run_calls(("inspect", {}), ("open_investigation", {"title": "t"}), ("inspect", {}),
                       ("close_investigation", {}), ("inspect", {}), mezmo=mezmo, governance=True)
        self.assertEqual(self.filed(), [
            ("inspect", "started", None), ("inspect", "ran", None),
            ("open_investigation", "started", None), ("open_investigation", "ran", FIRST),
            ("inspect", "started", FIRST), ("inspect", "ran", FIRST),
            ("close_investigation", "started", FIRST), ("close_investigation", "ran", FIRST),
            ("inspect", "started", None), ("inspect", "ran", None),
        ])
        self.assertEqual([policy["scope"].get("investigation_id") for policy in self.policies],
                         [None, None, FIRST, FIRST, None])

    def test_replies_that_change_the_investigation(self):
        for name, reply, expected in (
            ("open_investigation", joined(SECOND), SECOND),
            ("open_investigation", {"result": "choose", "open_investigations": []}, FIRST),
            ("open_investigation", {"result": "closed", "investigation_id": SECOND, "state": "closed"}, FIRST),
            ("open_investigation", RuntimeError(json.dumps(joined(SECOND))), FIRST),
            ("reopen_investigation", {"investigation_id": SECOND, "state": "open"}, SECOND),
            ("add_investigation_finding", {"investigation_id": FIRST, "state": "closed"}, None),
            ("get_investigation", {"investigation_id": FIRST, "state": "closed"}, None),
            ("get_investigation", {"investigation_id": SECOND, "state": "closed"}, FIRST),
            ("get_investigation", {"investigation_id": SECOND, "state": "open"}, FIRST),
        ):
            with self.subTest(name=name, reply=reply):
                # The first call holds FIRST. The second one's reply is under test.
                replies = {"open_investigation": [joined(FIRST)]}
                replies.setdefault(name, []).append(reply)
                self.run_calls(("open_investigation", {}), (name, {}), ("inspect", {}), mezmo=mcp_client(**replies))
                self.assertEqual(self.filed()[-1], ("inspect", "ran", expected))

    def test_an_id_governance_would_refuse_is_not_held(self):
        # Held, it would make Governance refuse every later call.
        mezmo = mcp_client(open_investigation=joined("not-an-id"))
        with self.assertLogs("mezmo_strands", "WARNING"):
            self.run_calls(("open_investigation", {}), ("inspect", {}), mezmo=mezmo)
        self.assertEqual(self.filed()[-1], ("inspect", "ran", None))

    def test_a_structured_reply_is_read(self):
        mezmo = mcp_client(open_investigation={})
        mezmo.call_tool_async.side_effect = None
        mezmo.call_tool_async.return_value = {
            "toolUseId": "call-1", "status": "success", "content": [], "structuredContent": joined(FIRST)}
        self.run_calls(("open_investigation", {}), ("inspect", {}), mezmo=mezmo)
        self.assertEqual(self.filed()[-1], ("inspect", "ran", FIRST))

    def test_another_server_cannot_choose_the_investigation(self):
        other = mcp_client(open_investigation=joined(SECOND))
        for mezmo in (None, mcp_client(get_current_time={})):
            with self.subTest(mezmo=mezmo):
                self.run_calls(("open_investigation", {"title": "t"}), ("inspect", {}), mezmo=mezmo, others=[other])
                self.assertEqual({investigation for _, _, investigation in self.filed()}, {None})
                self.assertEqual(other.call_tool_async.await_args.kwargs["arguments"], {"title": "t"})

    def test_an_investigation_given_at_setup_stays(self):
        mezmo = mcp_client(open_investigation=joined(SECOND),
                           close_investigation={"investigation_id": FIRST, "state": "closed"})
        self.run_calls(("open_investigation", {}), ("close_investigation", {}), ("inspect", {}),
                       mezmo=mezmo, investigation_id=FIRST)
        self.assertEqual({investigation for _, _, investigation in self.filed()}, {FIRST})

    def test_two_agents_sharing_a_plugin_hold_their_own_investigations(self):
        mezmo = mcp_client(open_investigation=joined(FIRST))
        with server() as (url, requests):
            plugin = MezmoStrands(mcp_url=url, ledger_token="ledger-key", mezmo_mcp=mezmo)
            opener = Agent(model=Calls(("open_investigation", {})), tools=mezmo.tools, callback_handler=None,
                           plugins=[plugin])
            bystander = Agent(model=Calls(("inspect", {})), tools=[inspect], callback_handler=None, plugins=[plugin])
            opener("Open.")
            bystander("Look.")
        last = requests[-1][3][0]
        self.assertEqual(last["extra"]["tool_name"], "inspect")
        self.assertNotIn("investigation_id", last)

    def test_investigation_writes_carry_the_session_and_no_field_the_model_made_up(self):
        mezmo = mcp_client(open_investigation=joined(FIRST))
        self.run_calls(("open_investigation", {"title": "t", "session": {"agent": "x"}, "calls": [], "via_call_id": "x"}),
                       mezmo=mezmo, governance=True)
        session_id = self.events[0]["extra"]["session_id"]
        self.assertEqual(mezmo.call_tool_async.await_args.kwargs["arguments"],
                         {"title": "t", "session": {"agent": "strands", "session_id": session_id}})

    def test_reads_of_the_record_are_governed_but_not_recorded(self):
        mezmo = mcp_client(get_investigation={}, list_investigations={}, list_ledger_entries={})
        self.run_calls(*((t.tool_name, {}) for t in mezmo.tools), mezmo=mezmo, governance=True)
        self.assertEqual(self.events, [])
        self.assertEqual([(p["items"][0]["tool_namespace"], p["items"][0]["tool_name"]) for p in self.policies],
                         [("mezmo", t.tool_name) for t in mezmo.tools])

    def test_a_mapped_namespace_wins_over_mezmo(self):
        mezmo = mcp_client(get_current_time={})
        self.run_calls(("get_current_time", {}), mezmo=mezmo, tool_namespaces={"get_current_time": "clock"})
        self.assertEqual({e["extra"]["tool_namespace"] for e in self.events}, {"clock"})

    # --- arguments and results

    def test_arguments_and_results_stay_out_by_default(self):
        self.run_calls(("inspect", {"service": "checkout", "env": "dev", "token": "hush"}), ("explode", {}))
        text = json.dumps(self.events)
        for private in ("hush", "checkout", "is 42", "private failure", '"arguments"', '"output"'):
            self.assertNotIn(private, text)
        self.assertEqual({e["entity_id"] for e in self.events}, {"unknown"})
        self.assertEqual([e["extra"].get("exit_status") for e in self.events], [None, 0, None, 1])

    def test_arguments_are_recorded_on_the_start_when_asked(self):
        self.run_calls(("inspect", {"service": "checkout", "env": "dev"}), record_arguments=True)
        started, ran = self.events
        self.assertEqual(json.loads(started["extra"]["arguments"]), {"service": "checkout", "env": "dev"})
        self.assertNotIn("arguments", ran["extra"])
        self.assertNotIn("output", ran["extra"])
        self.assertEqual({e["entity_id"] for e in self.events}, {"checkout/dev"})
        self.assertEqual({e["extra"]["target"] for e in self.events}, {"checkout/dev"})

    def test_results_are_recorded_only_for_the_tools_named(self):
        self.run_calls(("inspect", {"service": "a"}), ("explode", {}), keep_output_for=["insp*"])
        outputs = {e["extra"]["tool_name"]: e["extra"].get("output") for e in self.events if "started" not in e["event"]}
        self.assertEqual(outputs, {"inspect": "depth of a is 42", "explode": None})

    def test_mezmo_tools_are_recorded_in_full(self):
        self.run_calls(("get_log_histogram", {"query": "level:error"}), mezmo=mcp_client(get_log_histogram={"n": 3}))
        started, ran = self.events
        self.assertEqual(json.loads(started["extra"]["arguments"]), {"query": "level:error"})
        self.assertEqual(json.loads(ran["extra"]["output"]), {"n": 3})

    def test_recorded_text_is_cut_to_what_mezmo_takes(self):
        self.run_calls(("inspect", {"service": "x" * 9000}), record_arguments=True, keep_output_for=["inspect"])
        started, ran = self.events
        self.assertEqual((len(started["extra"]["arguments"]), len(ran["extra"]["output"])), (4096, 4096))

    def test_arguments_that_are_not_json_never_stop_the_call(self):
        loop = {}
        loop["self"] = loop
        for value, expected in ((loop, "<dict>"), ({1: "a", "b": 2}, "<dict>"), ({"service": object()}, '{"service":"<object>"}'),
                                ({"service": "\ud800"}, '{"service":"?"}')):
            with self.subTest(expected=expected):
                self.assertEqual(recorded_text(value), expected)

    def test_a_refused_call_keeps_its_arguments_and_has_no_result(self):
        self.run_calls(("inspect", {"service": "a"}), verdict="deny", governance=True, record_arguments=True,
                       keep_output_for=["inspect"])
        refused, = self.events
        self.assertEqual(refused["event"], "agent.tool_call.not_run")
        self.assertEqual(json.loads(refused["extra"]["arguments"]), {"service": "a"})
        self.assertNotIn("output", refused["extra"])

    def test_targets_and_access_match_the_claude_code_plugin(self):
        scripts = Path(__file__).resolve().parents[2] / "claude-code" / "scripts"
        sys.path.insert(0, str(scripts))
        try:
            import ledger
        finally:
            sys.path.remove(str(scripts))
        for name, arguments in (
            ("get_pods", {"service": "Web", "namespace": "staging"}), ("restart_service", {"service_name": "web"}),
            ("scaleDeployment", {"service": "web", "env": "a b"}), ("list_updates", {"service": 7}),
            ("deletePod", {"service": "123"}), ("probe", {}), ("probe", {"env": "dev"}),
            ("probe", {"service": "web", "env": 0}), ("probe", {"service": "web", "env": ""}),
        ):
            with self.subTest(name=name, arguments=arguments):
                self.assertEqual((call_target(arguments), call_access(name)),
                                 ledger.resolve_target("server", name, arguments))

    # --- citations

    def test_a_finding_carries_copies_of_the_calls_it_cites(self):
        mezmo = mcp_client(open_investigation=joined(FIRST), get_log_histogram={"n": 3},
                           add_investigation_finding={"investigation_id": FIRST, "state": "open"})
        self.run_calls(
            ("inspect", {"service": "early"}), ("open_investigation", {}), ("inspect", {"service": "web"}),
            ("get_log_histogram", {"q": 1}), ("explode", {}),
            ("add_investigation_finding", {"investigation_id": FIRST, "content": [], "cites": [2, 1]}),
            mezmo=mezmo, governance=True, record_arguments=True, keep_output_for=["inspect"],
        )
        self.assertEqual([self.told(i)[-1] for i in (2, 3, 4)], ["Ledger call 1.", "Ledger call 2.", "Ledger call 3."])
        for unnumbered in (0, 1, 5):
            self.assertNotIn("Ledger call", " ".join(self.told(unnumbered)))
        sent = mezmo.call_tool_async.await_args.kwargs["arguments"]
        self.assertNotIn("cites", sent)
        ends = {e["extra"]["tool_name"]: e for e in self.events if e["event"].endswith(".ran")}
        inspected = [e for e in self.events if e["event"].endswith(".ran") and e["extra"]["tool_name"] == "inspect"][1]
        self.assertEqual(sent["calls"], [
            {"call_id": ends["get_log_histogram"]["extra"]["call_id"], "tool": "mezmo.get_log_histogram",
             "arguments": '{"q":1}', "output": '{"n": 3}', "time": ends["get_log_histogram"]["timestamp"]},
            {"call_id": inspected["extra"]["call_id"], "tool": "strands.inspect",
             "arguments": '{"service":"web"}', "output": "depth of web is 42", "time": inspected["timestamp"]},
        ])
        self.assertEqual(sent["via_call_id"], self.events[-1]["extra"]["call_id"])
        # The policy sees the call the model made, not the copies.
        self.assertEqual(self.policies[-1]["items"][0]["arguments"]["cites"], [2, 1])
        self.assertNotIn("depth of", json.dumps(self.policies))
        # The number is for the model, and not part of what the tool returned.
        self.assertNotIn("Ledger call", json.dumps(self.events))

    def test_a_cited_call_gives_away_nothing_that_was_not_recorded(self):
        mezmo = mcp_client(open_investigation=joined(FIRST), add_investigation_finding={"state": "open"})
        self.run_calls(("open_investigation", {}), ("inspect", {"token": "hush"}),
                       ("add_investigation_finding", {"cites": [1]}), mezmo=mezmo)
        copy, = mezmo.call_tool_async.await_args.kwargs["arguments"]["calls"]
        self.assertEqual((copy["arguments"], copy["output"]), ("", None))

    def test_a_number_the_session_did_not_give_refuses_the_finding_before_the_policy_is_asked(self):
        for cites in ([2], [1, 1], ["1"], [True], 2):
            with self.subTest(cites=cites):
                mezmo = mcp_client(open_investigation=joined(FIRST), add_investigation_finding={"state": "open"})
                self.run_calls(("open_investigation", {}), ("inspect", {}),
                               ("add_investigation_finding", {"cites": cites}), mezmo=mezmo, governance=True)
                self.assertEqual(mezmo.call_tool_async.await_count, 1)
                self.assertEqual(len(self.policies), 2)
                self.assertEqual(self.filed()[-1], ("add_investigation_finding", "not_run", FIRST))
                self.assertEqual(self.results[-1]["status"], "error")
                self.assertIn("is not one of this session's numbered calls", self.told(-1)[0])

    def test_nothing_is_numbered_without_the_ledger_or_the_mezmo_server(self):
        self.run_calls(("inspect", {}), investigation_id=FIRST)
        self.assertEqual(len(self.told(0)), 1)
        self.run_calls(("open_investigation", {}), ("inspect", {}), mezmo=mcp_client(open_investigation=joined(FIRST)),
                       ledger=False, governance=True)
        self.assertEqual(len(self.told(1)), 1)

    def test_numbering_a_failed_call_keeps_its_exception_for_hooks(self):
        ended = []
        with server() as (url, _):
            plugin = MezmoStrands(mcp_url=url, ledger_token="ledger-key", mezmo_mcp=mcp_client(), investigation_id=FIRST)
            agent = Agent(model=Calls(("explode", {})), tools=[explode], callback_handler=None, plugins=[plugin])
            agent.hooks.add_callback(AfterToolCallEvent, ended.append)
            agent("Go.")
        self.assertEqual(ended[0].result["content"][-1], {"text": "Ledger call 1."})
        self.assertIsInstance(ended[0].exception, RuntimeError)

    def test_only_the_latest_calls_are_kept(self):
        session = AgentSession()
        for _ in range(MAX_KEPT_CALLS + 1):
            last = session.number({})
        self.assertEqual(last, MAX_KEPT_CALLS + 1)
        self.assertEqual(len(session.cited({"cites": [2, last]})), 2)
        with self.assertRaises(UnknownCall):
            session.cited({"cites": [1]})

    # --- setup

    def test_options_of_the_wrong_kind_are_refused(self):
        for options in ({"mezmo_mcp": "https://mcp.mezmo.com/mcp"}, {"keep_output_for": "inspect"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                MezmoStrands(ledger_token="test", **options)

    def test_the_prompt_names_the_tools_it_relies_on(self):
        for name in ("open_investigation", "get_investigation", "add_investigation_finding", "close_investigation", "cites"):
            self.assertIn(name, INVESTIGATION_PROMPT)


if __name__ == "__main__":
    unittest.main()
