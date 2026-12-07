"""./mezmo-governance policy propose --agent ID: a rules file learned from the agent's Ledger records.

One test per row of the failure table in the pull request: each piece of evidence a call must carry, a reply
that cannot be read, the file's name and its round trip through policy apply --rules.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import policy_propose  # noqa: E402
import policy_rules  # noqa: E402
from policy_rules import Refused  # noqa: E402

AGENT_ID = "65a1b2c3d4e5f6a7b8c9d0e1"
SERVICE = "65a1b2c3d4e5f6a7b8c9d0ff"
OTHER = "65a1b2c3d4e5f6a7b8c9d000"
NOW = datetime(2026, 12, 5, 17, 0, 0, tzinfo=timezone.utc)
# A Mezmo key shape: no output line may show it.
CANARY = "sts_" + "C4nary0000000000"


def agent(**more: Any) -> dict:
    return {"agent_id": AGENT_ID, "name": "Claude Code on example.test", "status": "active",
            "service_account_id": SERVICE, **more}


def call(command: str, n: int, subject: str = SERVICE, ran_command: Optional[str] = None, **ran: Any) -> List[dict]:
    """A started and a ran record of one Bash call, as the gateway returns them. RAN_COMMAND is the command
    the end saw when another hook rewrote the call; its input_digest names that input."""
    stamp = {"access_subject_id": subject, "access_subject_type": "service", "agent": "claude_code",
             "call_id": f"call-{n}", "tool_namespace": "claude_code", "tool_name": "Bash"}
    application = {"name": policy_propose.APPLICATION, "version": "0.12.0"}
    started = {"event": policy_propose.STARTED, "application": application,
               "extra": {**stamp, "arguments": json.dumps({"command": command, "description": "x"})}}
    seen = {"command": command if ran_command is None else ran_command, "description": "x"}
    end = {"exit_status": 0, "decided_by_person": False, "key_source": "option",
           "input_digest": policy_propose.HOOK.call_digest("claude_code", "Bash", seen), **ran}
    finished = {"event": policy_propose.RAN, "application": application,
                "extra": {**stamp, **{key: value for key, value in end.items() if value is not DROP}}}
    return [finished, started]


DROP = object()


def mcp_call(server: str, tool: str, n: int, arguments: Optional[dict] = None, subject: str = SERVICE,
             ran_arguments: Optional[dict] = None, **ran: Any) -> List[dict]:
    """A started and a ran record of one MCP call, as the gateway returns them. The hook records the
    server as tool_namespace and the tool's own name as tool_name, from mcp__<server>__<tool>."""
    arguments = {"namespace": "default"} if arguments is None else arguments
    stamp = {"access_subject_id": subject, "access_subject_type": "service", "agent": "claude_code",
             "call_id": f"mcp-{n}", "tool_namespace": server, "tool_name": tool}
    application = {"name": policy_propose.APPLICATION, "version": "0.12.0"}
    started = {"event": policy_propose.STARTED, "application": application,
               "extra": {**stamp, "arguments": json.dumps(arguments)}}
    seen = arguments if ran_arguments is None else ran_arguments
    end = {"exit_status": 0, "decided_by_person": False, "key_source": "option",
           "input_digest": policy_propose.HOOK.call_digest(server, tool, seen), **ran}
    finished = {"event": policy_propose.RAN, "application": application,
                "extra": {**stamp, **{key: value for key, value in end.items() if value is not DROP}}}
    return [finished, started]


class Ledger:
    """GET /v1/audit/events: each answer in turn, (status, body); the queries it was asked, in order."""

    def __init__(self, *answers: Tuple[int, Any]) -> None:
        self.answers = list(answers)
        self.queries: List[Dict[str, List[str]]] = []

    def __call__(self, what: str, path: str) -> Tuple[int, Any]:
        self.queries.append(parse_qs(urlparse(path).query))
        return self.answers.pop(0)


def page(*records: dict, cursor: Optional[str] = None) -> Tuple[int, Any]:
    return 200, {"events": list(records), "next_cursor": cursor}


class ProposeCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.lines: List[str] = []
        self.agents = [agent()]
        self.servers: List[str] = []

    def run_propose(self, ledger: Ledger) -> Path:
        return policy_propose.propose(AGENT_ID, lambda path, what: self.agents, ledger, self.dir,
                                      self.lines.append, now=NOW, mcp_servers=self.servers)

    def proposal(self, *records: dict) -> dict:
        path = self.run_propose(Ledger(page(*records)))
        return json.loads(path.read_text())

    def programs(self, *records: dict) -> List[str]:
        return [rule["args"][0]["value"] for rule in self.proposal(*records)["rules"] if rule.get("args")]

    def mcp_rules(self, *records: dict) -> List[dict]:
        return [rule for rule in self.proposal(*records)["rules"] if rule["namespace"]["value"] != "claude_code"]

    def refused(self, ledger: Ledger) -> str:
        with self.assertRaises(Refused) as caught:
            self.run_propose(ledger)
        self.assertEqual(list(self.dir.iterdir()), [], "nothing written")
        return str(caught.exception)


class EvidenceTests(ProposeCase):
    def test_learns_a_plain_call(self) -> None:
        self.assertEqual(self.programs(*call("ls -la", 1), *call("ls", 2), *call("jq .a f", 3)), ["ls", "jq"])

    def test_an_approved_hold_is_not_learned(self) -> None:
        # Row 1: a person answered a Governance hold; the call ran with exit 0 all the same.
        self.assertEqual(self.programs(*call("make deploy", 1, decided_by_person=True)), [])
        self.assertIn("  skipped 1: a person decided it", self.lines)

    def test_an_unknown_decision_is_not_learned(self) -> None:
        # Row 1: no answer kept (a lost state write) is unknown, not no.
        self.assertEqual(self.programs(*call("make", 1, decided_by_person=DROP), *call("make", 2, decided_by_person=None)), [])

    def test_a_compound_command_is_not_learned(self) -> None:
        # Row 2: a compound command's exit status need not be its first program's: `grep -q x /dev/null; true`
        # exits 0 after grep failed, and `echo x || date` skips date. Only one simple command is evidence.
        compound = {
            "grep -q missing /dev/null; true": "compound", "grep -q x f;": "compound", "echo x || date": "compound",
            "ls && make": "compound", "ls | wc -l": "compound", "jq . f |& tee log": "compound",
            "grep -q x f &": "compound", "cat f & ls": "compound", "grep -q x f\ntrue": "compound",
            "eval ls": "off the list", "(grep -q x f)": "unreadable", "{ grep -q x f; }": "unreadable",
            "ls $(date)": "unreadable", "ls `date`": "unreadable", "ls $HOME": "unreadable",
            "diff <(ls) f": "unreadable", "cat <<EOF\nx\nEOF": "unreadable", "! grep -q x f": "unreadable",
        }
        records = [record for n, command in enumerate(compound) for record in call(command, n)]
        self.assertEqual(self.programs(*records), [])
        counts = {kind: list(compound.values()).count(kind) for kind in set(compound.values())}
        self.assertIn(f"  skipped {counts['compound']}: not one simple command", self.lines)
        self.assertIn(f"  skipped {counts['unreadable']}: command cut off or unreadable", self.lines)

    def test_one_simple_command_is_learned(self) -> None:
        # Row 2: a redirection to /dev/null or another stream, a comment and a line continuation keep it simple.
        # make is simple too, but a Makefile chooses what it runs: it is not on the learnable list.
        self.assertEqual(self.programs(*call("grep -q x f 2>/dev/null", 1), *call("make 2>&1", 2),
                                       *call("jq . f # a; b", 3), *call("cat \\\n a.txt", 4)),
                         ["cat", "grep", "jq"])
        self.assertIn("  skipped 1: not on the learnable list", self.lines)

    # Only programs that read or print and run nothing they are given. Left out on doubt: sort
    # (--compress-program), rg (--pre), yq, file (-z), uniq (writes its output file), hostname (sets it),
    # diff (--output writes a file), date (-s sets the clock).
    LEARNABLE = {
        "basename", "cat", "cmp", "cut", "df", "dirname", "du", "echo", "egrep", "fgrep", "grep", "head", "id",
        "jq", "ls", "printf", "pwd", "realpath", "stat", "tail", "tr", "uname", "wc", "which", "whoami",
    }

    def test_the_learnable_list_is_pinned(self) -> None:
        self.assertEqual(set(policy_propose.LEARNABLE), self.LEARNABLE)
        records = [record for n, program in enumerate(sorted(self.LEARNABLE)) for record in call(f"{program} x", n)]
        self.assertEqual(sorted(self.programs(*records)), sorted(self.LEARNABLE))

    def test_a_program_off_the_list_is_not_learned(self) -> None:
        # Each runs code a file, a script, a hook, an alias or an argument chooses, or is left out on doubt.
        # A name in another case is another program on a case-sensitive disk, and on macOS it runs rm or
        # make; a path names a file the evidence did not pin.
        programs = ["pytest", "git", "tar", "sed", "awk", "less", "more", "sort", "rg", "yq", "file", "uniq",
                    "hostname", "diff", "date", "make", "python3.12", "npm", "sh", "find", "true", "false", "RM", "Make", "LS",
                    "Cat", "/usr/bin/ls", "./ls", "~/bin/cat"]
        records = [record for n, program in enumerate(programs) for record in call(f"{program} x", n)]
        self.assertEqual(self.programs(*records), [])
        self.assertIn(f"  skipped {len(programs)}: not on the learnable list", self.lines)

    def test_wrappers_are_not_learned(self) -> None:
        # Row 3: a wrapper the parser keeps is the program, and it runs what follows it; one the parser
        # unwraps leaves the program it runs, which must be on the list itself.
        commands = ["/bin/rm -rf x", "timeout 5 rm -rf x", "env A=1 curl x", "sudo ls", "nohup rm x",
                    "/usr/bin/env python3 x.py", "doas ls", "bash -c 'ls'", "nice -n 5 rm x", "xargs pytest"]
        records = [record for n, command in enumerate(commands) for record in call(command, n)]
        self.assertEqual(self.programs(*records), [])
        self.assertIn(f"  skipped {len(commands)}: not on the learnable list", self.lines)

    def test_a_learned_rule_does_not_match_a_call_that_writes_through_a_redirect(self) -> None:
        # The hook's own request for a call that writes to a file carries no program field, so a learned
        # `program eq` rule cannot match it: Governance guards each args term with `context.arguments has
        # "program"` (ai-governance-service lib/policy/compile.js argumentCondition). propose skips them too.
        def items(command: str) -> list:
            event = {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_use_id": "t1",
                     "tool_name": "Bash", "tool_input": {"command": command}}
            return policy_propose.HOOK.approval_payload(event)["items"]

        writes = ["echo x > ~/.zshrc", "cat a > b", "cat a >> b", "ls 1>f", "echo x >| b", "echo x &> b",
                  "ls 2>err"]
        for command in writes:
            with self.subTest(command=command):
                (item,) = items(command)
                rule = policy_propose.rule_for(command.split()[0])
                fields = [arg["field"] for arg in rule["args"]]
                self.assertEqual(fields, ["program"])
                self.assertNotIn("program", item["arguments"], item)
        records = [record for n, command in enumerate(writes) for record in call(command, n)]
        self.assertEqual(self.programs(*records), [])
        # The boundary: a stream to /dev/null or another stream writes no file, and keeps its program.
        for command, program in (("ls >/dev/null", "ls"), ("ls 2>/dev/null", "ls"), ("echo x 2>&1", "echo"),
                                 ("cat <a", "cat")):
            with self.subTest(command=command):
                (item,) = items(command)
                self.assertEqual(item["arguments"].get("program"), program)

    def test_an_unwrapped_call_learns_the_program_it_runs(self) -> None:
        # The hook sends `nohup ls` and `command ls` as ls, so the rule on ls matches them.
        self.assertEqual(self.programs(*call("nohup ls", 1), *call("command ls -la", 2)), ["ls"])

    def test_another_agents_records_are_not_learned(self) -> None:
        # Row 4: two Claude Code agents in one account; only the gateway's stamp tells them apart.
        unstamped = call("make", 3)
        for record in unstamped:
            del record["extra"]["access_subject_id"]
        personal = call("tar x", 4)
        for record in personal:
            record["extra"]["access_subject_type"] = "access"
        self.assertEqual(self.programs(*call("make", 1, subject=OTHER), *unstamped, *personal), [])

    def test_the_query_asks_for_the_agents_service_account(self) -> None:
        ledger = Ledger(page())
        self.run_propose(ledger)
        (query,) = ledger.queries
        self.assertEqual(query["extra.access_subject_id"], [SERVICE])
        self.assertEqual(query["extra.access_subject_type"], ["service"])
        self.assertEqual(query["event"], [f"{policy_propose.STARTED},{policy_propose.RAN}"])
        self.assertEqual(query["application"], [policy_propose.APPLICATION])
        self.assertEqual(query["from"], ["2026-11-05T17:00:00Z"])

    def test_an_env_key_record_is_skipped_and_the_rest_learned(self) -> None:
        # Row 5: an environment key keeps the hook on for an agent the plugin options turned off, so its
        # record is never learned. Once the key moves into the plugin options, the next propose learns the
        # calls since, while the older env-key records stay in the 30-day window and are skipped.
        self.assertEqual(self.programs(*call("ls", 1), *call("make deploy", 2, key_source="env")), ["ls"])
        self.assertIn("  skipped 1: key from an environment variable", self.lines)

    def test_only_env_key_records_refuse(self) -> None:
        # With nothing else learnable, the run says why, and what to do, instead of writing an empty policy.
        reason = self.refused(Ledger(page(*call("ls", 1, key_source="env"), *call("ls", 2, key_source=DROP))))
        self.assertIn("1 of the agent's calls ran with a key from an environment variable", reason)
        self.assertIn("propose again", reason)

    def test_an_older_plugins_records_are_not_learned(self) -> None:
        self.assertEqual(self.programs(*call("ls", 1, key_source=DROP)), [])
        self.assertIn("  skipped 1: no key source (an older plugin)", self.lines)

    def test_a_failed_or_odd_exit_is_not_learned(self) -> None:
        self.assertEqual(self.programs(*call("ls", 1, exit_status=1), *call("ls", 2, exit_status=False),
                                       *call("ls", 3, exit_status=DROP), *call("ls", 4, exit_status="0")), [])

    def test_a_cut_or_missing_command_is_not_learned(self) -> None:
        cut = call("ls", 1)
        cut[1]["extra"]["arguments"] = '{"command":"ls -la /very/long'
        alone = call("ls", 2)[:1]
        unreadable = call("echo $(date)", 3)
        self.assertEqual(self.programs(*cut, *alone, *unreadable), [])

    def test_a_rewritten_call_is_not_learned(self) -> None:
        # Row 9: another hook rewrote `git status` to `rtk git status`; the end pairs with the start, but git never ran.
        self.assertEqual(self.programs(*call("git status", 1, ran_command="rtk git status")), [])
        self.assertIn("  skipped 1: the command that ran is not the one started", self.lines)

    def test_an_end_without_its_input_is_not_learned(self) -> None:
        # Row 9: an older plugin's end names no input, so what ran is unknown.
        self.assertEqual(self.programs(*call("ls", 1, input_digest=DROP), *call("ls", 2, input_digest=7)), [])
        self.assertIn("  skipped 2: no record of the command that ran (an older plugin)", self.lines)

    def test_a_started_record_of_another_tool_is_not_learned(self) -> None:
        # Row 10: the digest binds the tool too; a start recorded as another tool is no Bash command.
        other = call("ls", 1)
        other[1]["extra"]["tool_name"] = "Grep"
        self.assertEqual(self.programs(*other), [])
        self.assertIn("  skipped 1: the started record is not a Bash call", self.lines)

    def test_mcp_calls_are_not_learned_by_default(self) -> None:
        # No server named: no MCP rule, and one skipped count per server the records show.
        records = [*mcp_call("kubernetes", "get_pods", 1), *mcp_call("kubernetes", "list_nodes", 2),
                   *mcp_call("mezmo", "get_logs", 3), *call("ls", 4)]
        proposal = self.proposal(*records)
        self.assertEqual([rule["namespace"]["value"] for rule in proposal["rules"]], ["claude_code"])
        self.assertIn("  skipped 2: MCP server kubernetes not named with --mcp-server", self.lines)
        self.assertIn("  skipped 1: MCP server mezmo not named with --mcp-server", self.lines)

    def test_a_built_in_tool_other_than_bash_is_not_learned(self) -> None:
        read = call("ls", 1)
        for record in read:
            record["extra"]["tool_name"] = "Read"
        self.assertEqual(self.programs(*read), [])
        self.assertIn("  skipped 1: a built-in tool other than Bash", self.lines)


class McpTests(ProposeCase):
    """--mcp-server NAME: an allow rule per named server for the read tools its calls proved."""

    def test_a_named_server_learns_one_rule(self) -> None:
        self.servers = ["kubernetes"]
        records = [*mcp_call("kubernetes", "list_nodes", 1), *mcp_call("kubernetes", "get_pods", 2),
                   *mcp_call("kubernetes", "get_pods", 3, {"namespace": "kube-system"}),
                   *mcp_call("github", "get_issue", 4)]
        self.assertEqual(self.mcp_rules(*records), [
            {"recourse": "allow", "namespace": {"op": "eq", "value": "kubernetes"},
             "tool": {"op": "in", "value": ["get_pods", "list_nodes"]}}])
        self.assertIn("  allow  MCP server kubernetes tools get_pods, list_nodes  (3 calls)", self.lines)
        self.assertIn("  skipped 1: MCP server github not named with --mcp-server", self.lines)

    def test_a_proposal_apply_cannot_read_is_never_written(self) -> None:
        # apply reads at most FILE_MAX bytes: many long MCP tool names can pass it, so propose stops first.
        self.servers = ["kubernetes"]
        records = [r for n in range(40) for r in mcp_call("kubernetes", f"get_{'x' * 100}_{n}", n)]
        with patch.object(policy_rules, "FILE_MAX", 2000):
            said = self.refused(Ledger(page(*records)))
        self.assertIn("over the 2000 bytes policy apply reads", said)
        self.assertIn("nothing written", said)

    def test_mezmo_is_learned_only_when_named(self) -> None:
        records = mcp_call("mezmo", "get_logs", 1)
        self.assertEqual(self.mcp_rules(*records), [])
        for path in self.dir.iterdir():
            path.unlink()  # the next run writes the same second's name
        self.servers = ["mezmo"]
        self.assertEqual([rule["tool"]["value"] for rule in self.mcp_rules(*mcp_call("mezmo", "get_logs", 2))],
                         [["get_logs"]])

    # The class pass on the tool-name filter: the first word must be a read verb and no word a write word.
    # A word ends at _, -, . or a lower-to-upper case change; case does not matter. A name of any other
    # shape, or one that looks like a key, is skipped.
    TOOL_NAMES = {
        "get_pods": True, "getPods": True, "GetPods": True, "get-pods": True, "get.pods": True,
        "GET_PODS": True, "list": True, "listNamespaces": True, "search_logs": True, "read_file": True,
        "describe_pod": True, "show_config": True, "get_settings": True, "list_runs": True,
        "fetch_url": False, "query_logs": False, "watch_pods": False, "find_files": False,
        "getaway": False, "listen": False, "showcase": False, "list2": False, "delete_pod": False,
        "create_issue": False, "get_or_create_pod": False, "getOrCreate": False, "list_and_delete": False,
        "read-write": False, "Get_SET": False, "search_replace": False, "get__delete": False,
        "mcp__kubernetes__get_pods": False, "": False, "get pods": False, "get_p\u00f6ds": False,
        "_get_pods": False, "-get": False, "get/pods": False, "get_pods\n": False,
        "get_" + CANARY: False,
    }

    def test_the_tool_name_filter(self) -> None:
        self.servers = ["kubernetes"]
        records = [record for n, name in enumerate(self.TOOL_NAMES) for record in mcp_call("kubernetes", name, n)]
        (rule,) = self.mcp_rules(*records)
        self.assertEqual(rule["tool"]["value"], sorted(name for name, read in self.TOOL_NAMES.items() if read))
        skipped = sum(1 for read in self.TOOL_NAMES.values() if not read)
        self.assertIn(f"  skipped {skipped}: MCP server kubernetes: the tool name is not a read", self.lines)
        for name, read in self.TOOL_NAMES.items():
            with self.subTest(name=name):
                self.assertEqual(policy_propose.read_tool(name), read)
        for name in (None, 7, ["get_pods"]):
            with self.subTest(name=name):
                self.assertFalse(policy_propose.read_tool(name))
        odd = mcp_call("kubernetes", "get_pods", 99)
        for record in odd:
            record["extra"]["tool_name"] = None
        self.lines.clear()
        for path in self.dir.iterdir():
            path.unlink()
        self.assertEqual(self.mcp_rules(*odd), [])
        self.assertIn("  skipped 1: MCP server kubernetes: the tool name is not a read", self.lines)

    def test_mcp_evidence_is_the_bash_evidence(self) -> None:
        self.servers = ["kubernetes"]
        cut = mcp_call("kubernetes", "get_pods", 7)
        cut[1]["extra"]["arguments"] = '{"namespace":"def'
        other_tool = mcp_call("kubernetes", "get_pods", 8)
        other_tool[1]["extra"]["tool_name"] = "list_pods"
        records = [
            *mcp_call("kubernetes", "get_pods", 1, decided_by_person=True),
            *mcp_call("kubernetes", "get_pods", 2, decided_by_person=None),
            *mcp_call("kubernetes", "get_pods", 3, key_source=DROP),
            *mcp_call("kubernetes", "get_pods", 4, exit_status=1),
            *mcp_call("kubernetes", "get_pods", 5)[:1],
            *mcp_call("kubernetes", "get_pods", 6, ran_arguments={"namespace": "prod"}),
            *cut, *other_tool,
            *mcp_call("kubernetes", "get_pods", 9, input_digest=DROP),
            *mcp_call("kubernetes", "get_pods", 10, subject=OTHER),
        ]
        self.assertEqual(self.mcp_rules(*records), [])
        for line in ("a person decided it", "unknown who decided it", "no key source (an older plugin)",
                     "no exit status 0", "no started record", "the call that ran is not the one started",
                     "arguments cut off or unreadable", "the started record is another tool",
                     "no record of the call that ran (an older plugin)"):
            with self.subTest(line=line):
                self.assertIn(f"  skipped 1: {line}", self.lines)

    def test_an_env_key_on_a_named_server_refuses(self) -> None:
        self.servers = ["kubernetes"]
        reason = self.refused(Ledger(page(*mcp_call("kubernetes", "get_pods", 1, key_source="env"))))
        self.assertIn("1 of the agent's calls ran with a key from an environment variable", reason)

    def test_an_error_result_is_never_learned(self) -> None:
        # The real hook writes the records. An MCP result with isError true, sent as PostToolUse, and a
        # PostToolUseFailure both end as agent.tool_call.failed (claude-code/scripts/ledger.py
        # ledger_result), which propose never asks for; only the call that succeeded is learned.
        scripts = TOOLS.parent / "claude-code" / "scripts"
        scratch = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, scratch)
        env = {"HOME": scratch, "PATH": os.environ.get("PATH", ""), "MEZMO_GOVERNANCE_STATE_DIR": scratch,
               "MEZMO_GOVERNANCE_AUDIT_LOG": str(Path(scratch) / "audit.jsonl")}
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "path", [str(scripts), *sys.path]):
            import ledger
            import ledger_hook
            config = ledger.LedgerConfig(key="", url="https://audit.example.test/v1/events")
            events = []
            ends = {"get_pods": {"hook_event_name": "PostToolUse", "tool_response": {
                        "content": [{"type": "text", "text": "[]"}], "isError": False}},
                    "list_nodes": {"hook_event_name": "PostToolUse", "tool_response": {
                        "content": [{"type": "text", "text": "forbidden"}], "isError": True}},
                    "describe_pod": {"hook_event_name": "PostToolUseFailure", "error": "forbidden"}}
            for n, (tool, end) in enumerate(ends.items()):
                call_input = {"session_id": "session-1", "tool_use_id": f"use-{n}", "tool_input": {"pod": "a"},
                              "tool_name": f"mcp__kubernetes__{tool}"}
                with patch.object(ledger, "person_email", return_value=None):
                    for hook_input in ({**call_input, "hook_event_name": "PreToolUse"}, {**call_input, **end}):
                        event = ledger_hook._new_event(config=config, hook_input=hook_input)
                        event["extra"].update(access_subject_id=SERVICE, access_subject_type="service")
                        events.append(event)
        self.assertEqual([event["event"] for event in events[1::2]],
                         [policy_propose.RAN, "agent.tool_call.failed", "agent.tool_call.failed"])
        self.servers = ["kubernetes"]
        # The Ledger answers only the events the query names; the failed ones are given here all the same.
        (rule,) = self.mcp_rules(*events)
        self.assertEqual(rule["tool"]["value"], ["get_pods"])

    def test_the_agents_own_namespace_is_no_server(self) -> None:
        for name in ("claude_code", "Claude_Code", "", " ", " kubernetes", "mcp__kubernetes"):
            with self.subTest(name=name):
                self.servers = [name]
                self.assertIn("--mcp-server", self.refused(Ledger(page())))

    def test_mcp_rules_come_first_in_the_rule_budget(self) -> None:
        self.servers = ["kubernetes"]
        names = [f"tool{n}" for n in range(policy_rules.RULES_MAX)]
        records = [record for n, name in enumerate(names) for record in call(f"{name} x", n)]
        with patch.object(policy_propose, "LEARNABLE", frozenset(names)):
            proposal = self.proposal(*records, *mcp_call("kubernetes", "get_pods", 1))
        self.assertEqual(len(proposal["rules"]), policy_rules.RULES_MAX)
        self.assertEqual(proposal["rules"][0]["namespace"]["value"], "kubernetes")
        self.assertIn("note  1 more programs left out: a policy holds 250 rules", self.lines)

    def test_the_file_with_mcp_rules_is_one_apply_reads_unchanged(self) -> None:
        self.servers = ["kubernetes", "mezmo"]
        path = self.run_propose(Ledger(page(*mcp_call("kubernetes", "get_pods", 1), *mcp_call("mezmo", "list_pipelines", 2),
                                            *call("ls", 3))))
        read = policy_rules.read_file(str(path))
        written = json.loads(path.read_text())
        self.assertEqual({key: read[key] for key in written}, written)
        self.assertEqual([policy_rules.rule_text(rule) for rule in written["rules"]],
                         ["allow kubernetes tool in get_pods", "allow mezmo tool in list_pipelines",
                          "allow claude_code tool eq Bash args program eq (2 chars)"])
        self.assertIn("description", written)
        self.assertIn("2 MCP calls", written["description"])


class ReplyTests(ProposeCase):
    def test_paging_is_followed(self) -> None:
        ledger = Ledger(page(*call("ls", 1), cursor="c1"), page(*call("jq . f", 2)))
        path = self.run_propose(ledger)
        self.assertEqual([rule["args"][0]["value"] for rule in json.loads(path.read_text())["rules"]], ["jq", "ls"])
        self.assertEqual(ledger.queries[1]["cursor"], ["c1"])
        self.assertNotIn("cursor", ledger.queries[0])

    def test_paging_stops_at_the_cap_and_says_so(self) -> None:
        answers = [page(*call("ls", n), cursor=f"c{n}") for n in range(policy_propose.MAX_PAGES)]
        ledger = Ledger(*answers)
        self.run_propose(ledger)
        self.assertEqual(len(ledger.queries), policy_propose.MAX_PAGES)
        self.assertTrue(any(line.startswith(f"note  stopped after {policy_propose.MAX_PAGES} pages") for line in self.lines))

    def test_a_repeated_cursor_refuses(self) -> None:
        reason = self.refused(Ledger(page(cursor="c1"), page(cursor="c1")))
        self.assertIn("next_cursor repeats", reason)

    def test_an_unreadable_reply_refuses(self) -> None:
        for answer in [(200, []), (200, {"events": {}, "next_cursor": None}), (200, {"next_cursor": None}),
                       (200, {"events": [], "next_cursor": 5}), (200, "text")]:
            with self.subTest(answer=answer):
                self.assertIn("Mezmo's reply has", self.refused(Ledger(answer)))

    def test_an_http_error_refuses_without_its_text(self) -> None:
        reason = self.refused(Ledger((403, {"error": f"forbidden for {CANARY}"})))
        self.assertIn("HTTP 403", reason)
        self.assertNotIn(CANARY, reason)

    def test_an_unknown_agent_refuses(self) -> None:
        for agents in ([], [agent(status="inactive")], [agent(agent_id=OTHER)], [agent(service_account_id=None)]):
            with self.subTest(agents=agents):
                self.agents = agents
                self.refused(Ledger(page()))

    def test_an_agent_list_of_another_shape_refuses(self) -> None:
        for agents in ({"data": []}, [{"name": "no id"}]):
            with self.subTest(agents=agents):
                self.agents = agents  # type: ignore[assignment]
                self.refused(Ledger(page()))


class FileTests(ProposeCase):
    def test_the_file_is_one_apply_reads_unchanged(self) -> None:
        path = self.run_propose(Ledger(page(*call("ls", 1), *call("/usr/local/bin/jq . f", 2))))
        read = policy_rules.read_file(str(path))
        written = json.loads(path.read_text())
        self.assertEqual({key: read[key] for key in written}, written)
        self.assertEqual(written["agent"], AGENT_ID)
        self.assertEqual(written["default_action"], {"recourse": "approval_required"})
        self.assertEqual({rule["recourse"] for rule in written["rules"]}, {"allow"})

    def test_an_existing_file_is_never_overwritten(self) -> None:
        # Row 6: the same second twice, or a person's file of that name.
        name = f"propose-{AGENT_ID}-20261205T170000Z.json"
        (self.dir / name).write_text("a person's edits")
        with self.assertRaises(Refused) as caught:
            self.run_propose(Ledger(page(*call("ls", 1))))
        self.assertIn("exists; nothing written", str(caught.exception))
        self.assertEqual((self.dir / name).read_text(), "a person's edits")

    def test_a_failed_write_leaves_no_file(self) -> None:
        with patch.object(policy_propose.os, "fdopen", side_effect=OSError("disk full")):
            self.refused(Ledger(page(*call("ls", 1))))

    def test_the_rule_budget_holds(self) -> None:
        # The learnable list is far shorter than a policy's rule limit: a longer one still stops at it.
        names = [f"tool{n}" for n in range(policy_rules.RULES_MAX + 3)]
        records = [record for n, name in enumerate(names) for record in call(f"{name} x", n)]
        with patch.object(policy_propose, "LEARNABLE", frozenset(names)):
            self.assertEqual(len(self.programs(*records)), policy_rules.RULES_MAX)
        self.assertIn("note  3 more programs left out: a policy holds 250 rules", self.lines)


class MaskTests(ProposeCase):
    def test_no_line_or_file_shows_a_key(self) -> None:
        # Row 8: a program named like a key, a key in a record's other fields, an agent name holding one.
        self.agents = [agent(name=f"agent {CANARY}")]
        keyed = call(f"{CANARY} --flag", 1)
        noisy = call("ls", 2)
        noisy[0]["message"] = f"ls: ok - {CANARY}"
        path = self.run_propose(Ledger(page(*keyed, *noisy)))
        self.assertNotIn(CANARY, "\n".join(self.lines))
        self.assertNotIn(CANARY, path.read_text())
        self.assertIn("  skipped 1: not on the learnable list", self.lines)

    def test_a_url_shaped_like_a_key_prints_no_apply_command(self) -> None:
        path = policy_propose.propose(AGENT_ID, lambda path, what: self.agents, Ledger(page()), self.dir,
                                      self.lines.append, now=NOW, base=f"https://{CANARY}.example.test/v3/governance")
        self.assertTrue(path.exists())
        self.assertNotIn(CANARY, "\n".join(self.lines))
        self.assertFalse(any(f"then: {policy_rules.LAUNCHER} policy apply" in line for line in self.lines))
        self.assertIn("the command is not shown", "\n".join(self.lines))
        self.assertIn("its URL holds", "\n".join(self.lines))

    def test_a_rules_path_shaped_like_a_key_blames_the_path_not_the_url(self) -> None:
        folder = self.dir / CANARY
        folder.mkdir()
        path = policy_propose.propose(AGENT_ID, lambda path, what: self.agents, Ledger(page()), folder,
                                      self.lines.append, now=NOW, base="https://api.example.test/v3/governance")
        self.assertTrue(path.exists())
        shown = "\n".join(self.lines)
        self.assertNotIn(CANARY, shown)
        self.assertIn("the command is not shown", shown)
        self.assertIn("the rules file's path holds", shown)
        self.assertNotIn("its URL holds", shown)

    def test_an_mcp_name_shaped_like_a_key_is_masked_and_never_written(self) -> None:
        self.servers = ["kubernetes"]
        path = self.run_propose(Ledger(page(*mcp_call(CANARY, "get_pods", 1), *mcp_call("kubernetes", f"get_{CANARY}", 2))))
        self.assertNotIn(CANARY, "\n".join(self.lines))
        self.assertNotIn(CANARY, path.read_text())
        self.assertIn("  skipped 1: MCP server **** not named with --mcp-server", self.lines)

    def test_a_name_cannot_forge_a_line(self) -> None:
        self.programs(*call("printf\\nok x", 1))
        self.assertTrue(all("\n" not in line for line in self.lines))


class CliTests(unittest.TestCase):
    """./mezmo-governance policy propose, against the mock's agents and a Ledger beside them."""

    def setUp(self) -> None:
        import threading
        from http.server import ThreadingHTTPServer

        import mock_governance
        from test_mezmo_governance_cli import ADMIN, CliTestCase

        self.admin = ADMIN
        governance = mock_governance.governance_state()
        (self.agent,) = governance["agents"]
        subject = self.agent["service_account_id"]
        self.records = call("ls -la", 1, subject=subject) + mcp_call("kubernetes", "get_pods", 2, subject=subject)
        records = self.records
        base = mock_governance.make_handler([], [], governance)

        class Handler(base):  # type: ignore[valid-type, misc]
            def do_GET(self) -> None:
                if self.path.startswith(policy_propose.AUDIT_PATH + "?"):
                    self.reply(200, {"events": records, "next_cursor": None})
                else:
                    super().do_GET()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}/v3/governance"
        self.case = CliTestCase()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.case.env["MEZMO_GOVERNANCE_ADMIN_KEY"] = ADMIN

    def test_propose_writes_a_file_apply_reads(self) -> None:
        result = self.case.cli("policy", "propose", "--url", self.base, "--agent", self.agent["agent_id"], stdin="")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(self.admin, result.stdout + result.stderr)
        (path,) = self.case.tmp.glob("propose-*.json")
        self.assertIn(f"ok    wrote {path.name}", result.stdout)
        self.assertEqual([rule["args"][0]["value"] for rule in policy_rules.read_file(str(path))["rules"]], ["ls"])
        plan = self.case.cli("policy", "apply", "--url", self.base, "--rules", path.name, stdin="")
        # apply reads the file and plans against the policy; the mock's own probe rule then conflicts.
        self.assertIn(f"target   {self.agent['name']}", plan.stdout)
        self.assertNotIn("rules file", plan.stdout)

    def test_propose_with_mcp_server_writes_a_rule_apply_previews(self) -> None:
        result = self.case.cli("policy", "propose", "--url", self.base, "--agent", self.agent["agent_id"],
                               "--mcp-server", "kubernetes", "--mcp-server", "github", stdin="")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("  allow  MCP server kubernetes tools get_pods  (1 call)", result.stdout)
        (path,) = self.case.tmp.glob("propose-*.json")
        plan = self.case.cli("policy", "apply", "--url", self.base, "--rules", path.name, stdin="")
        self.assertIn(f"target   {self.agent['name']}", plan.stdout)
        self.assertIn("allow kubernetes tool in get_pods", plan.stdout)
        self.assertNotIn("rules file", plan.stdout)

    def test_mcp_server_names_are_checked(self) -> None:
        agent_id = self.agent["agent_id"]
        for args, why in ((["--mcp-server"], "--mcp-server needs a value"),
                          (["--mcp-server", "claude_code"], "--mcp-server claude_code names the agent's own tools"),
                          (["--mcp-server", "mcp__kubernetes"], "give --mcp-server the server's name"),
                          (["--mcp-server", ""], "give --mcp-server the server's name")):
            with self.subTest(args=args):
                result = self.case.cli("policy", "propose", "--agent", agent_id, *args, stdin="")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(why, result.stderr)
        applied = self.case.cli("policy", "apply", "--mcp-server", "kubernetes", stdin="")
        self.assertEqual(applied.returncode, 2)
        self.assertIn("policy apply: unknown option --mcp-server", applied.stderr)

    def test_printed_commands_carry_the_url(self) -> None:
        # A staging run's apply command, pasted, must not send the staging admin key to production.
        result = self.case.cli("policy", "propose", "--url", self.base, "--agent", self.agent["agent_id"], stdin="")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (path,) = self.case.tmp.glob("propose-*.json")
        self.assertIn(f"then: {policy_rules.LAUNCHER} policy apply --url {self.base} --rules {path.resolve()}", result.stdout)
        unknown = self.case.cli("policy", "propose", "--url", self.base, "--agent", "65a1b2c3d4e5f6a7b8c9d0aa", stdin="")
        self.assertEqual(unknown.returncode, 1, unknown.stdout)
        self.assertIn(f"policy show --url {self.base} lists them", unknown.stdout)

    def test_propose_needs_an_agent(self) -> None:
        for args, why in (([], "give --agent ID"), (["claude-code", "--agent", "x"], "give --agent ID"),
                          (["--agent", "x", "--yes"], "unknown option --yes")):
            with self.subTest(args=args):
                result = self.case.cli("policy", "propose", *args, stdin="")
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"policy propose: {why}", result.stderr)

    def test_help_names_propose(self) -> None:
        self.assertIn("policy propose --agent ID [--mcp-server NAME]...", self.case.cli("help").stdout)


if __name__ == "__main__":
    unittest.main()
