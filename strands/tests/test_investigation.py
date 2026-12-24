"""Investigations in Ledger: linking, recorded arguments and results, and cited calls."""
import importlib.util
import json
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import AsyncMock, Mock

if importlib.util.find_spec("strands") is None:
    raise unittest.SkipTest("Install strands/requirements.txt to run the Strands plugin tests")

from mcp.types import Tool as MCPTool
from strands import Agent, tool
from strands.hooks import AfterToolCallEvent
from strands.session import FileSessionManager
from strands.tools.mcp import MCPAgentTool, MCPClient
from test_plugin import OneCall, server

from mezmo_strands import INVESTIGATION_PROMPT, MezmoStrands
from mezmo_strands.investigation import MAX_KEPT_CALLS, AgentSession, UnknownCall, call_access, call_target, recorded_text

FIRST, SECOND = "a" * 24, "b" * 24


class Calls(OneCall):
    """A real Strands loop that makes the given (tool, input) calls, one a turn, each after any text given with it."""

    def __init__(self, *calls):
        self.calls = list(calls)
        self.made = 0

    async def stream(self, messages, *args, **kwargs):
        yield {"messageStart": {"role": "assistant"}}
        call = self.calls.pop(0) if self.calls else None
        if call:
            self.made += 1
            if len(call) > 2:
                yield {"contentBlockStart": {"start": {}}}
                yield {"contentBlockDelta": {"delta": {"text": call[2]}}}
                yield {"contentBlockStop": {}}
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


def claude_code_ledger():
    """The Claude Code plugin's ledger module, which the same data must match."""
    scripts = Path(__file__).resolve().parents[2] / "claude-code" / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        import ledger
    finally:
        sys.path.remove(str(scripts))
    return ledger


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

    def test_messages_name_the_call_as_the_claude_code_plugin_does(self):
        # Mezmo shows a start's message as what the call was for, so it carries no outcome.
        endings = claude_code_ledger().LEDGER_ENDINGS
        self.run_calls(("inspect", {}), ("explode", {}))
        self.assertEqual([e["message"] for e in self.events], [
            "strands.inspect", f"strands.inspect: {endings['ran']}",
            "strands.explode", f"strands.explode: {endings['failed']}",
        ])
        self.run_calls(("inspect", {}), verdict="deny", governance=True)
        self.assertEqual([e["message"] for e in self.events], [f"strands.inspect: {endings['not_run']}"])

    def test_targets_and_access_match_the_claude_code_plugin(self):
        ledger = claude_code_ledger()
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
            last = session.number({}, [])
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


class SessionTest(unittest.TestCase):
    """What outlives one Agent object, and what Ledger gets beside the calls."""

    def run_agent(self, *calls, mezmo=None, others=(), agent_options=None, snapshot=None, **options):
        """One process: a new plugin and a new Agent. Returns the agent, its Ledger events and its new results."""
        mezmo = mezmo or self.mezmo()
        with server() as (url, requests):
            plugin = MezmoStrands(
                mcp_url=url, ledger_token="ledger-key", mezmo_mcp=mezmo, **{"record_arguments": True, **options})
            agent = Agent(
                model=Calls(*calls), tools=[inspect, *mezmo.tools, *(t for other in others for t in other.tools)],
                callback_handler=None, plugins=[plugin], **(agent_options or {}),
            )
            if snapshot is not None:
                agent.load_snapshot(snapshot)
            before = len(agent.messages)
            agent("Work the incident.")
        told = [
            block["toolResult"]["content"][-1]["text"]
            for message in agent.messages[before:] for block in message["content"] if "toolResult" in block
        ]
        return agent, [request[3][0] for request in requests], told

    def mezmo(self):
        return mcp_client(open_investigation=joined(FIRST), add_investigation_finding={"state": "open"})

    # --- restarts

    def test_a_restarted_agent_keeps_its_investigation_its_numbers_and_its_calls(self):
        def stored(folder):
            return {"agent_id": "a", "session_manager": FileSessionManager("s", storage_dir=folder)}

        for kind in ("session manager", "snapshot"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as folder:
                saved = kind == "session manager"
                first, before, _ = self.run_agent(("open_investigation", {}), ("inspect", {"service": "old"}),
                                                  agent_options=stored(folder) if saved else None)
                mezmo = self.mezmo()
                _, after, told = self.run_agent(
                    ("inspect", {"service": "new"}), ("add_investigation_finding", {"cites": [1, 2]}), mezmo=mezmo,
                    agent_options=stored(folder) if saved else None,
                    snapshot=None if saved else first.take_snapshot(preset="session"),
                )
                self.assertEqual({event.get("investigation_id") for event in after}, {FIRST})
                self.assertEqual({event["extra"]["session_id"] for event in after}, {before[0]["extra"]["session_id"]})
                self.assertEqual(told[0], "Ledger call 2.")
                cited = mezmo.call_tool_async.await_args.kwargs["arguments"]["calls"]
                self.assertEqual([json.loads(call["arguments"])["service"] for call in cited], ["old", "new"])

    def test_a_number_already_in_the_conversation_is_never_given_again(self):
        # An application can reload the messages and not the agent's state.
        first, _, _ = self.run_agent(("open_investigation", {}), ("inspect", {"service": "old"}))
        mezmo = self.mezmo()
        _, _, told = self.run_agent(
            ("open_investigation", {}), ("inspect", {"service": "new"}), ("add_investigation_finding", {"cites": [1]}),
            ("add_investigation_finding", {"cites": [2]}), mezmo=mezmo, agent_options={"messages": first.messages},
        )
        self.assertEqual(told[1], "Ledger call 2.")
        self.assertIn("Ledger call 1 is not one of this session's numbered calls", told[2])
        self.assertEqual([call.kwargs["name"] for call in mezmo.call_tool_async.await_args_list],
                         ["open_investigation", "add_investigation_finding"])

    def test_a_closed_investigation_stays_closed_after_a_restart(self):
        mezmo = mcp_client(open_investigation=joined(FIRST),
                           close_investigation={"investigation_id": FIRST, "state": "closed"})
        first, _, _ = self.run_agent(("open_investigation", {}), ("close_investigation", {}), mezmo=mezmo)
        _, after, _ = self.run_agent(("inspect", {}), snapshot=first.take_snapshot(preset="session"))
        self.assertEqual({event.get("investigation_id") for event in after}, {None})

    def test_a_snapshot_loaded_into_the_same_agent_brings_back_what_it_held(self):
        mezmo = mcp_client(
            open_investigation=[joined(FIRST), joined(SECOND)], add_investigation_finding={"state": "open"},
            close_investigation={"investigation_id": FIRST, "state": "closed"},
            mezmo_memory_brief={"records": [{"id": "lesson-1", "type": "lesson", "version": 1}]},
        )
        with server() as (url, requests):
            agent = Agent(
                model=Calls(), tools=[inspect, *mezmo.tools], callback_handler=None,
                plugins=[MezmoStrands(mcp_url=url, ledger_token="ledger-key", mezmo_mcp=mezmo, record_arguments=True)],
            )

            def go_on(*calls):
                agent.model.calls, sent = list(calls), len(requests)
                agent("Work the incident.")
                return [request[3][0] for request in requests[sent:]]

            session_id = go_on(("inspect", {}))[0]["extra"]["session_id"]
            before = agent.take_snapshot(preset="session")
            go_on(("open_investigation", {}), ("inspect", {"service": "old"}))
            during = agent.take_snapshot(preset="session")
            for left_by in ("close_investigation", "open_investigation"):
                with self.subTest(left_by=left_by):
                    go_on((left_by, {}), ("mezmo_memory_brief", {}), ("inspect", {"service": "other"}))
                    agent.load_snapshot(during)
                    events = go_on(("inspect", {"service": "new"}), ("add_investigation_finding", {"cites": [1, 2]}))
                    self.assertEqual({event.get("investigation_id") for event in events}, {FIRST})
                    self.assertEqual({event["extra"]["session_id"] for event in events}, {session_id})
                    self.assertFalse([event for event in events if "references" in event["extra"]])
                    cited = mezmo.call_tool_async.await_args.kwargs["arguments"]["calls"]
                    self.assertEqual([json.loads(call["arguments"])["service"] for call in cited], ["old", "new"])
            with self.subTest("a snapshot from before the investigation"):
                go_on(("mezmo_memory_brief", {}))
                agent.load_snapshot(before)
                events = go_on(("inspect", {}))
                self.assertEqual({event.get("investigation_id") for event in events}, {None})
                self.assertEqual({event["extra"]["session_id"] for event in events}, {session_id})
                self.assertFalse([event for event in events if "references" in event["extra"]])

    def test_an_investigation_given_at_setup_wins_over_a_saved_one(self):
        first, _, _ = self.run_agent(("open_investigation", {}))
        _, after, _ = self.run_agent(("inspect", {}), snapshot=first.take_snapshot(preset="session"),
                                     investigation_id=SECOND)
        self.assertEqual({event["investigation_id"] for event in after}, {SECOND})

    def test_an_investigation_given_at_setup_is_not_saved(self):
        # The application chose it for that run. A later run without it must not file calls there.
        first, _, _ = self.run_agent(("inspect", {}), investigation_id=FIRST)
        _, after, told = self.run_agent(("inspect", {}), snapshot=first.take_snapshot(preset="session"))
        self.assertEqual({event.get("investigation_id") for event in after}, {None})

    def test_saved_state_the_plugin_cannot_read_is_left_out(self):
        session_id = "strands-" + "0" * 32
        for saved in ("x", {}, {"session_id": 7}, {"session_id": "a b", "investigation_id": FIRST},
                      {"session_id": session_id, "investigation_id": "nope", "last_number": "many", "calls": [1, {}],
                       "references": 5}, {"session_id": session_id, "calls": 3, "references": [1]}):
            with self.subTest(saved=saved):
                agent, events, _ = self.run_agent(("inspect", {}), agent_options={"state": {"mezmo_strands": saved}})
                self.assertEqual([event["event"] for event in events],
                                 ["agent.tool_call.started", "agent.tool_call.ran"])
                self.assertEqual({event.get("investigation_id") for event in events}, {None})

    def test_an_agent_with_nothing_to_keep_saves_nothing(self):
        agent, _, _ = self.run_agent(("inspect", {}))
        self.assertEqual(agent.state.get(), {})

    def test_the_saved_calls_stay_small_and_the_latest_are_kept(self):
        from mezmo_strands.investigation import MAX_SAVED_CHARACTERS

        agent = Agent(model=Calls(), callback_handler=None)
        session = AgentSession()
        session.restore(agent.state)
        for _ in range(60):
            last = session.number({"arguments": "a" * 4096, "output": "b" * 4096}, [])
        session.save(agent.state)
        self.assertLess(len(json.dumps(agent.state.get())), MAX_SAVED_CHARACTERS * 1.1)
        # The agent that made them can still cite them all.
        session.restore(agent.state)
        self.assertEqual(len(session.cited({"cites": [1, last]})), 2)
        restored = AgentSession()
        restored.restore(agent.state)
        self.assertEqual(len(restored.cited({"cites": [last]})), 1)
        with self.assertRaises(UnknownCall):
            restored.cited({"cites": [1]})
        self.assertEqual(restored.number({}, []), last + 1)

    def test_calls_that_end_on_different_threads_never_share_a_number(self):
        # Strands runs background tool calls on a thread of their own.
        agent, session = Agent(model=Calls(), callback_handler=None), AgentSession()

        def end_calls(_):
            numbers = []
            for _ in range(150):
                numbers.append(session.number({"arguments": "a"}, []))
                session.save(agent.state)
            return numbers

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            with ThreadPoolExecutor(4) as threads:
                numbers = [number for given in threads.map(end_calls, range(4)) for number in given]
        finally:
            sys.setswitchinterval(interval)
        self.assertEqual(sorted(numbers), list(range(1, 601)))

    # --- the agent's words

    def test_what_the_agent_writes_in_an_investigation_is_recorded_when_asked(self):
        mezmo = mcp_client(open_investigation=joined(FIRST),
                           close_investigation={"investigation_id": FIRST, "state": "closed"})
        calls = (("inspect", {}, "Too early."), ("open_investigation", {}, "Opening."),
                 ("inspect", {}, " Depth is high,\n so I check web. "), ("inspect", {}), ("inspect", {}, "x" * 5000),
                 ("close_investigation", {}, "Closing."))
        _, events, _ = self.run_agent(*calls, mezmo=mezmo, record_steps=True)
        steps = [event for event in events if event["event"] == "agent.session.step"]
        self.assertEqual([step["extra"]["text"] for step in steps],
                         ["Depth is high,\n so I check web.", "x" * 2000, "Closing."])
        step = steps[0]
        session_id = step["extra"]["session_id"]
        self.assertEqual((step["entity_type"], step["entity_id"], step["investigation_id"], step["message"]),
                         ("agent_step", session_id, FIRST, "Depth is high, so I check web."))
        self.assertEqual(set(step["extra"]), {"agent", "session_id", "step_id", "text"})
        self.assertEqual(len({step["extra"]["step_id"] for step in steps}), 3)
        self.assertEqual(len(steps[1]["message"]), 200)
        # It comes before the call it led to.
        following = events[events.index(step) + 1]
        self.assertEqual((following["event"], following["extra"]["session_id"]), ("agent.tool_call.started", session_id))
        _, events, _ = self.run_agent(*calls, mezmo=mezmo)
        self.assertNotIn("agent.session.step", [event["event"] for event in events])

    def test_the_last_words_of_a_turn_are_recorded_and_the_users_are_not(self):
        _, events, _ = self.run_agent(investigation_id=FIRST, record_steps=True)
        self.assertEqual([event["extra"]["text"] for event in events], ["Finished."])

    # --- what the agent had read

    def test_later_calls_carry_what_the_agent_read_in_insights_and_memory(self):
        insights = mcp_client(find_log_patterns={"patterns": [{"trace_id": "late", "template_id": "t-1"}]})
        memory = mcp_client(mezmo_memory_brief={"records": [
            {"record_id": "m-1", "version": 3, "remediation": {"record_id": "m-2", "version": 1}}]})
        first, events, _ = self.run_agent(("find_log_patterns", {}), ("mezmo_memory_brief", {}), ("inspect", {}),
                                          others=[insights, memory])
        seen = [event["extra"].get("references") for event in events]
        pattern = {"id": "t-1", "read_at": events[1]["timestamp"], "tool": "find_log_patterns", "type": "insights"}
        records = [{"record": "m-1", "type": "memory", "version": 3}, {"record": "m-2", "type": "memory", "version": 1}]
        self.assertEqual(seen, [None, None, [pattern], [pattern], [pattern, *records], [pattern, *records]])
        _, events, _ = self.run_agent(("inspect", {}), snapshot=first.take_snapshot(preset="session"))
        self.assertEqual(events[0]["extra"]["references"], [pattern, *records])

    def test_only_a_read_that_worked_on_an_mcp_server_is_a_reference(self):
        @tool
        def get_service_graph() -> str:
            """A local tool that shares an Insights tool's name."""
            return '{"edge_key": "e-1"}'

        local = Mock(tools=[get_service_graph])
        for name, other in (("find_log_patterns", mcp_client(find_log_patterns=RuntimeError('{"template_id": "t"}'))),
                            ("get_current_time", mcp_client(get_current_time={"template_id": "t"})),
                            ("get_service_graph", local)):
            with self.subTest(name=name):
                agent, events, _ = self.run_agent((name, {}), ("inspect", {}), others=[other])
                self.assertNotIn("references", events[-1]["extra"])
                self.assertEqual(agent.state.get(), {})

    def test_references_match_the_claude_code_plugin(self):
        from mezmo_strands.references import INSIGHTS_TOOLS, MEMORY_BRIEF_TOOL, merge_references, read_references

        ledger, at = claude_code_ledger(), "2026-01-01T00:00:00+00:00"
        self.assertEqual(INSIGHTS_TOOLS, ledger.INSIGHTS_TOOL_NAMES)
        deep = {"a": [{"trace_id": "tr"}, {"edge_key": " e "}, {"template_id": ""}, {"template_id": "x" * 129}]}
        memory = {"records": [{"record_id": " r ", "version": 1, "remediation": {"record_id": "q", "version": 2**53}},
                              {"record_id": "s", "version": True}, 5, {"record_id": 5, "version": 1},
                              *({"record_id": f"n{i}", "version": i} for i in range(30))]}
        for name, reply in (("find_log_patterns", deep), ("get_service_graph", {}), ("get_service_graph", "not an object"),
                            ("get_trace_spans", [{"template_id": "in a list"}]), (MEMORY_BRIEF_TOOL, memory),
                            (MEMORY_BRIEF_TOOL, {"records": 3}), ("get_current_time", deep)):
            with self.subTest(name=name, reply=str(reply)[:60]):
                text, arguments = json.dumps(reply), {"b": 1, "a": ["\u00e9"]}
                self.assertEqual(
                    read_references(name, arguments, {"status": "success", "content": [{"text": text}]}, at),
                    ledger.tool_references(read_at=at, hook_input={
                        "tool_name": f"mcp__mezmo__{name}", "tool_input": arguments,
                        "tool_response": [{"type": "text", "text": text}]}))
        kept = [{"type": "memory", "record": f"r{i}", "version": 1, "extra": "dropped"} for i in range(19)]
        insight = {"type": "insights", "id": "i", "tool": "t", "read_at": "1"}
        for existing, new in (([], []), (None, [insight]), ([insight, *kept], [{**insight, "read_at": "2"}]),
                              (kept, [insight, {"type": "other"}, 5, {**insight, "id": "j"}, {"type": "insights"}])):
            self.assertEqual(merge_references(existing, new), ledger.merge_references(existing=existing, new=new))


if __name__ == "__main__":
    unittest.main()
