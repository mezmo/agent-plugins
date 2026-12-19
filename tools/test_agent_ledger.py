"""The Python agent hooks with tools/mezmo_agent_ledger.py beside them, as setup installs them.

Each test copies one agent's hook, the adapter, Codex's mezmo_ledger_hook.py and mezmo_settings.py into a scratch
folder, saves settings and a fake key in a scratch HOME, and runs the hook against a local stand-in for Mezmo.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, List, Optional
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
FAKE_KEY = "sts_fake-ledger-key-0001"
HOOK_FILE = "mezmo_governance_hook.py"
# Beside the hook: the adapter, then the Codex modules it reuses.
LEDGER_FILES = (
    REPO / "tools" / "mezmo_agent_ledger.py",
    REPO / "codex" / "mezmo_ledger_hook.py",
    REPO / "codex" / "mezmo_settings.py",
)

# argv and stdin for one allowed call and its result, per agent.
CALLS = {
    "cursor": (
        [], {"hook_event_name": "preToolUse", "conversation_id": "s1", "tool_use_id": "t1",
             "tool_name": "Read", "tool_input": {"path": "a.txt"}},
        [], {"hook_event_name": "postToolUse", "conversation_id": "s1", "tool_use_id": "t1",
             "tool_name": "Read", "tool_input": {"path": "a.txt"}, "tool_output": "secret text"},
    ),
    "copilot": (
        ["preToolUse"], {"sessionId": "s1", "toolName": "view", "toolArgs": "{\"path\": \"a.txt\"}"},
        ["postToolUse"], {"sessionId": "s1", "toolName": "view", "toolArgs": "{\"path\": \"a.txt\"}",
                          "toolResult": {"resultType": "success", "textResultForLlm": "secret text"}},
    ),
    "antigravity": (
        ["PreToolUse"], {"conversationId": "s1", "toolCall": {"name": "view_file", "args": {"path": "a.txt"}}},
        ["PostToolUse"], {"conversationId": "s1", "toolCall": {"name": "view_file", "args": {"path": "a.txt"}}},
    ),
    "windsurf": (
        [], {"agent_action_name": "pre_read_code", "trajectory_id": "s1", "tool_info": {"file_path": "a.txt"}},
        [], {"agent_action_name": "post_read_code", "trajectory_id": "s1", "tool_info": {"file_path": "a.txt"}},
    ),
    "goose": (
        [], {"event": "PreToolUse", "session_id": "s1", "tool_call_id": "t1", "tool_name": "read",
             "tool_input": {"path": "a.txt"}},
        [], {"event": "PostToolUse", "session_id": "s1", "tool_call_id": "t1", "tool_name": "read",
             "tool_input": {"path": "a.txt"}, "tool_output": "secret text"},
    ),
    "droid": (
        [], {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Read",
             "tool_input": {"file_path": "a.txt"}},
        [], {"hook_event_name": "PostToolUse", "session_id": "s1", "tool_name": "Read",
             "tool_input": {"file_path": "a.txt"}, "tool_response": "secret text"},
    ),
}


class StandIn(ThreadingHTTPServer):
    """Mezmo on this machine: governance answers `approved`, the Ledger `ledger_status`."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.approved = True
        self.ledger_status = 202
        self.ledger_delay = 0.0
        # Governance's answer to the POST, and to a poll: 503 is unavailable, 207 sent for approval.
        self.governance_status = 200
        # None: a poll for a decision Mezmo never recorded, 404 (the setup and doctor key check).
        self.poll_answer: Optional[dict] = {"status": "pending"}
        # Keys Mezmo refuses, 401, as a revoked token is.
        self.refused_keys: set = set()
        # Called on each poll, when set: its return is the poll's answer.
        self.on_poll: Optional[Any] = None
        self.requests: List[dict] = []


class Handler(BaseHTTPRequestHandler):
    server: StandIn

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"null")
        self.server.requests.append({"path": self.path, "authorization": self.headers.get("Authorization"),
                                     "host": self.headers.get("Host"), "body": body})
        if self.refused():
            status, answer = 401, {"error": "unauthorized"}
        elif self.path.startswith("/v1/audit/events"):
            time.sleep(self.server.ledger_delay)
            status, answer = self.server.ledger_status, {"accepted": len(body)}
        elif self.server.governance_status != 200:
            status, answer = self.server.governance_status, {"approved": False, "error": "unavailable"}
        else:
            status, answer = 200, {"approved": self.server.approved, "reason": "test policy"}
        self.answer(status, answer)

    def do_GET(self) -> None:  # noqa: N802
        self.server.requests.append({"path": self.path, "authorization": self.headers.get("Authorization"),
                                     "host": self.headers.get("Host"), "body": None})
        if self.refused():
            self.answer(401, {"error": "unauthorized"})
        elif self.server.on_poll is not None:
            self.answer(200, self.server.on_poll())
        elif self.server.poll_answer is None:
            self.answer(404, {"error": "not found"})
        else:
            self.answer(200, self.server.poll_answer)

    def refused(self) -> bool:
        sent = self.headers.get("Authorization") or ""
        return any(key in sent for key in self.server.refused_keys)

    def answer(self, status: int, answer: Any) -> None:
        data = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


KUBECTL_WRITE = "kubectl delete deployment checkout -n prod"
# (agent, argv, event, the tool name it records): every shell tool each hook's SHELL_TOOLS names.
SHELL_CALLS = (
    ("cursor", [], {"hook_event_name": "preToolUse", "conversation_id": "s1", "tool_use_id": "t1",
                    "tool_name": "Shell", "tool_input": {"command": KUBECTL_WRITE}}, "Shell"),
    ("cursor", [], {"hook_event_name": "beforeShellExecution", "conversation_id": "s1",
                    "command": KUBECTL_WRITE}, "Shell"),
    *(("copilot", ["preToolUse"], {"sessionId": "s1", "toolName": name,
                                   "toolArgs": json.dumps({"command": KUBECTL_WRITE})}, name)
      for name in ("bash", "run_in_terminal", "Bash")),
    ("antigravity", ["PreToolUse"], {"conversationId": "s1", "toolCall": {
        "name": "run_command", "args": {"CommandLine": KUBECTL_WRITE}}}, "run_command"),
    ("windsurf", [], {"agent_action_name": "pre_run_command", "trajectory_id": "s1",
                      "tool_info": {"command_line": KUBECTL_WRITE}}, "run_command"),
    ("goose", [], {"event": "PreToolUse", "session_id": "s1", "tool_call_id": "t1", "tool_name": "shell",
                   "tool_input": {"command": KUBECTL_WRITE}}, "shell"),
    ("droid", [], {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Execute",
                   "tool_input": {"command": KUBECTL_WRITE}}, "Execute"),
)


class AgentLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.server = StandIn()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = f"127.0.0.1:{self.server.server_address[1]}"
        self.home = self.scratch / "home"

    def settings(self, governance: bool, keep_output_for: Optional[list] = None) -> None:
        mezmo = self.home / ".mezmo"
        (mezmo / "keys").mkdir(parents=True, mode=0o700)
        # As setup <agent> saves them for every hook agent here (Gemini CLI has no setup; its hook reads them
        # only when they name it).
        url = f"http://{self.host}/mcp"
        config: dict = {"ledger": True, "key_store": "file", "governance": {self.host: governance},
                        "agent_mcp_urls": {agent: url for agent in (*CALLS, "gemini_cli")}}
        if keep_output_for is not None:
            config["keep_output_for"] = keep_output_for
        (mezmo / "config.json").write_text(json.dumps(config))
        key = mezmo / "keys" / f"{self.host.replace(':', '_')}.pat"
        key.write_text(FAKE_KEY + "\n")
        key.chmod(0o600)

    def install(self, agent: str, ledger: bool = True) -> Path:
        folder = self.scratch / agent
        folder.mkdir()
        shutil.copy2(REPO / agent / HOOK_FILE, folder / HOOK_FILE)
        if ledger:
            for source in LEDGER_FILES:
                shutil.copy2(source, folder / source.name)
        return folder / HOOK_FILE

    def start(self, hook: Path, agent: str, post: dict) -> None:
        """Run the start of the call `post` ends: an ending's output leaves only with a start on its host."""
        names = {"postToolUse": "preToolUse", "postToolUseFailure": "preToolUse", "PostToolUse": "PreToolUse",
                 "afterMCPExecution": "beforeMCPExecution", "afterShellExecution": "beforeShellExecution"}
        outputs = ("tool_output", "tool_response", "result_json", "error_message", "toolResult", "error")
        pre = {k: names.get(v, v) if k in ("hook_event_name", "event") else v
               for k, v in post.items() if k not in outputs}
        if str(pre.get("agent_action_name", "")).startswith("post_"):
            pre["agent_action_name"] = "pre_" + pre["agent_action_name"][5:]
            pre["tool_info"] = {k: v for k, v in pre["tool_info"].items() if k != "mcp_result"}
        self.run_hook(hook, CALLS[agent][0], pre)

    def run_hook(self, hook: Path, argv: list, event: dict, env: Optional[dict] = None) -> subprocess.CompletedProcess:
        base = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_")}
        base.update({
            "HOME": str(self.home),
            "MEZMO_MCP_URL": f"http://{self.host}/mcp",
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.scratch / "audit.jsonl"),
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "10",
        })
        base.update(env or {})
        base = {key: value for key, value in base.items() if value is not None}
        return subprocess.run([sys.executable, str(hook), *argv], input=json.dumps(event), capture_output=True,
                              text=True, env=base, timeout=60, check=False)

    def ledger_events(self) -> List[dict]:
        return [event for request in self.server.requests if request["path"].startswith("/v1/audit/events")
                for event in request["body"]]

    def governance_requests(self) -> List[dict]:
        return [request for request in self.server.requests if "/governance/" in request["path"]]

    def test_each_hook_records_its_calls_with_its_application_name(self) -> None:
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=True)
                hook = self.install(agent)
                first = self.run_hook(hook, pre_argv, pre)
                second = self.run_hook(hook, post_argv, post)
                self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
                events = self.ledger_events()
                self.assertEqual([event["event"] for event in events],
                                 ["agent.tool_call.started", "agent.tool_call.ran"])
                self.assertEqual({event["application"]["name"] for event in events}, {f"mezmo-{agent}-plugin"})
                self.assertEqual({event["extra"]["agent"] for event in events}, {agent})
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                self.assertEqual({r["authorization"] for r in ledger}, {f"Token {FAKE_KEY}"})
                # Governance decided the call with the saved key: no variable named it.
                self.assertEqual({r["authorization"] for r in self.governance_requests()}, {f"Token {FAKE_KEY}"})

    def test_one_call_has_one_id_in_governance_and_both_ledger_events(self) -> None:
        # Most of these agents give a call no id that its pre and post hooks share: the hook pairs them, so the
        # Ledger's decision_id is the one governance decided. Two identical calls still get two ids.
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=True)
                hook = self.install(agent)
                for _ in range(2):
                    self.run_hook(hook, pre_argv, pre)
                    self.run_hook(hook, post_argv, post)
                decided = [request["body"]["decision_id"] for request in self.governance_requests()]
                events = self.ledger_events()
                self.assertEqual([event["event"].rsplit(".", 1)[1] for event in events],
                                 ["started", "ran", "started", "ran"])
                ids = [event["extra"].get("decision_id") for event in events]
                self.assertEqual(ids, [decided[0], decided[0], decided[1], decided[1]])
                if agent not in ("cursor", "goose"):  # these two fixtures carry the agent's own call id
                    self.assertNotEqual(decided[0], decided[1])
                self.assertEqual([event["extra"]["call_id"] for event in events], ids)

    def test_a_shell_write_is_recorded_as_a_write_with_its_target(self) -> None:
        # Codex's classifier reads only a tool named Bash with a command field. Each agent's own shell tool,
        # from the field its hook's SHELL_TOOLS names, is now read the same, and keeps its own name.
        for agent, argv, event, tool in SHELL_CALLS:
            with self.subTest(agent=agent, tool=tool, event=event.get("hook_event_name")):
                self.setUp()
                self.settings(governance=False)
                result = self.run_hook(self.install(agent), argv, event)
                self.assertEqual(result.returncode, 0, result.stderr)
                [started] = self.ledger_events()
                self.assertEqual(started["event"], "agent.tool_call.started")
                self.assertEqual((started["extra"]["access"], started["extra"]["target"]), ("write", "checkout/prod"))
                self.assertEqual((started["extra"]["tool_namespace"], started["extra"]["tool_name"]), (agent, tool))
                self.assertEqual(started["message"], f"{agent}.{tool}: {KUBECTL_WRITE}")

    def test_gemini_cli_s_shell_write_would_be_recorded_as_a_write(self) -> None:
        # Gemini CLI's hook records nothing yet, so this asks the adapter beside it directly.
        self.settings(governance=False)
        folder = self.install("gemini-cli").parent
        probe = (
            "import json, sys, mezmo_agent_ledger as a\n"
            "event = a.ledger_event(json.load(sys.stdin), 'started', decided=False)\n"
            "print(json.dumps([event['extra'][k] for k in ('access', 'target', 'tool_name')] + [event['message']]))\n"
        )
        event = {"hook_event_name": "BeforeTool", "session_id": "s1", "tool_name": "run_shell_command",
                 "tool_input": {"command": KUBECTL_WRITE}}
        env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_")}
        result = subprocess.run(
            [sys.executable, "-c", probe], cwd=folder, input=json.dumps(event), capture_output=True, text=True,
            env={**env, "HOME": str(self.home), "MEZMO_MCP_URL": f"http://{self.host}/mcp"}, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["write", "checkout/prod", "run_shell_command",
                                                     f"gemini_cli.run_shell_command: {KUBECTL_WRITE}"])

    def test_a_moved_mcp_url_never_pairs_one_hosts_key_with_another(self) -> None:
        # Setup can save another MCP URL while a call waits for a person. Every request must carry the key saved
        # for the host it goes to: the polls went to the first host with the second host's key (review round 2).
        gemini = ([], {"hook_event_name": "BeforeTool", "session_id": "s1", "tool_name": "read_file",
                       "tool_input": {"path": "a.txt"}})
        for agent, (pre_argv, pre) in {**{name: call[:2] for name, call in CALLS.items()}, "gemini-cli": gemini}.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=True)
                other = f"localhost:{self.server.server_address[1]}"
                keys = {self.host: FAKE_KEY, other: "sts_fake-key-for-the-other-host"}
                path = self.home / ".mezmo" / "config.json"
                config = json.loads(path.read_text())
                config["governance"][other] = True
                path.write_text(json.dumps(config))
                key = self.home / ".mezmo" / "keys" / f"{other.replace(':', '_')}.pat"
                key.write_text(keys[other] + "\n")
                key.chmod(0o600)
                moved = {**config, "agent_mcp_urls": {name: f"http://{other}/mcp" for name in config["agent_mcp_urls"]}}
                polls: list = []

                def poll(polls: list = polls, path: Path = path, moved: dict = moved) -> dict:
                    polls.append(1)
                    if len(polls) == 1:
                        path.write_text(json.dumps(moved))
                        return {"status": "pending"}
                    return {"approved": True}

                self.server.on_poll = poll
                self.server.governance_status = 207
                result = self.run_hook(self.install(agent), pre_argv, pre, {
                    "MEZMO_MCP_URL": None, "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("deny", result.stdout)
                self.assertGreaterEqual(len(polls), 2)
                self.assertEqual({r["host"] for r in self.governance_requests()}, {self.host})
                # The call's Ledger event goes where its approval went, never to the host saved meanwhile.
                self.assertEqual({r["host"] for r in self.server.requests}, {self.host})
                for request in self.server.requests:
                    self.assertEqual((request["host"], request["authorization"]),
                                     (request["host"], f"Token {keys[request['host']]}"))

    def test_a_calls_ending_goes_where_its_start_went_after_the_url_moves(self) -> None:
        # The post hook is its own process: it read the URL setup saved meanwhile and sent the call's output to
        # that other host (lane review of 0456d58). An ending whose start went elsewhere is not sent.
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=True, keep_output_for=["*"])
                other = f"localhost:{self.server.server_address[1]}"
                path = self.home / ".mezmo" / "config.json"
                config = json.loads(path.read_text())
                config["governance"][other] = True
                key = self.home / ".mezmo" / "keys" / f"{other.replace(':', '_')}.pat"
                key.write_text("sts_fake-key-for-the-other-host\n")
                key.chmod(0o600)
                hook = self.install(agent)
                env = {"MEZMO_MCP_URL": None}
                first = self.run_hook(hook, pre_argv, pre, env)
                path.write_text(json.dumps({**config, "agent_mcp_urls": {
                    name: f"http://{other}/mcp" for name in config["agent_mcp_urls"]}}))
                second = self.run_hook(hook, post_argv, post, env)
                self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
                self.assertEqual([e["event"] for e in self.ledger_events()], ["agent.tool_call.started"])
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                self.assertEqual([r["host"] for r in ledger], [self.host])

    def move_url(self) -> str:
        """Save a second host with its own key, and point every agent's MCP URL at it. Returns that host."""
        other = f"localhost:{self.server.server_address[1]}"
        path = self.home / ".mezmo" / "config.json"
        config = json.loads(path.read_text())
        config["governance"][other] = config["governance"][self.host]
        config["agent_mcp_urls"] = {name: f"http://{other}/mcp" for name in config["agent_mcp_urls"]}
        path.write_text(json.dumps(config))
        key = self.home / ".mezmo" / "keys" / f"{other.replace(':', '_')}.pat"
        key.write_text("sts_fake-key-for-the-other-host\n")
        key.chmod(0o600)
        return other

    def test_a_call_the_agent_names_ends_where_its_own_start_went(self) -> None:
        # Two identical calls the agent gives their own ids: t1 starts on the first host and stays open, t2
        # starts and ends on the second. t2's ending paired with t1's start and went to the first host
        # (lane review of d8dfaa7).
        env = {"MEZMO_MCP_URL": None}
        for agent, id_field in (("cursor", "tool_use_id"), ("goose", "tool_call_id")):
            pre_argv, pre, post_argv, post = CALLS[agent]
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                self.run_hook(hook, pre_argv, pre, env)
                other = self.move_url()
                self.run_hook(hook, pre_argv, {**pre, id_field: "t2"}, env)
                self.run_hook(hook, post_argv, {**post, id_field: "t2"}, env)
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                self.assertEqual([(r["host"], r["body"][0]["event"]) for r in ledger],
                                 [(self.host, "agent.tool_call.started"), (other, "agent.tool_call.started"),
                                  (other, "agent.tool_call.ran")])

    def test_a_start_that_sent_nothing_still_keeps_its_ending_off_a_new_host(self) -> None:
        # The first host had no usable key, so the start sent nothing and saved no destination; the ending then
        # went to the host setup saved meanwhile with the call's output (lane review of d8dfaa7).
        env = {"MEZMO_MCP_URL": None}
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                (self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.pat").unlink()
                hook = self.install(agent)
                self.run_hook(hook, pre_argv, pre, env)
                self.move_url()
                self.run_hook(hook, post_argv, post, env)
                self.assertNotIn("secret text", json.dumps(self.ledger_events()))

    def test_no_output_reaches_a_host_the_call_did_not_start_on(self) -> None:
        # Lane review of b355657: the Ledger turned on mid-call on another host, and a later identical call took
        # an unfinished call's start; each sent output to a host the call did not start on.
        env = {"MEZMO_MCP_URL": None}
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent, case="ledger turned on mid-call"):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                path = self.home / ".mezmo" / "config.json"
                path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": False}))
                self.run_hook(hook, pre_argv, pre, env)
                self.move_url()
                path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": True}))
                self.run_hook(hook, post_argv, post, env)
                self.assertNotIn("secret text", json.dumps(self.ledger_events()))
            with self.subTest(agent=agent, case="an unfinished call's start"):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                self.run_hook(hook, pre_argv, pre, env)
                other = self.move_url()
                self.run_hook(hook, pre_argv, pre, env)
                self.run_hook(hook, post_argv, post, env)
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                self.assertNotIn("secret text", json.dumps([r["body"] for r in ledger if r["host"] != other]))

    def test_an_ending_that_sent_nothing_leaves_no_start_for_the_next_call(self) -> None:
        # The Ledger was off when the first call ended, so its ending skipped the pair file; the same call made
        # next on another host took that stale start and sent its output to the first host (lane review of
        # 0301f87).
        env = {"MEZMO_MCP_URL": None}
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                path = self.home / ".mezmo" / "config.json"
                self.run_hook(hook, pre_argv, pre, env)
                path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": False}))
                self.run_hook(hook, post_argv, post, env)
                other = self.move_url()
                path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": True}))
                self.run_hook(hook, pre_argv, pre, env)
                self.run_hook(hook, post_argv, post, env)
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                self.assertEqual([(r["host"], r["body"][0]["event"]) for r in ledger],
                                 [(self.host, "agent.tool_call.started"), (other, "agent.tool_call.started"),
                                  (other, "agent.tool_call.ran")])

    def test_nothing_from_a_guessed_ending_reaches_another_host(self) -> None:
        # Lane review of 35a889d: a guessed ending sent without output still named the shell command, token and
        # all, to the new host; and an ending the Ledger was off for left its start for a later call to take.
        env = {"MEZMO_MCP_URL": None}
        pre = {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Execute",
               "tool_input": {"command": "curl -H Authorization:FAKE_PRIVATE_VALUE https://service"}}
        post = {**pre, "hook_event_name": "PostToolUse", "tool_response": "secret text"}
        with self.subTest(case="the command"):
            self.setUp()
            self.settings(governance=False, keep_output_for=["*"])
            hook = self.install("droid")
            self.run_hook(hook, [], pre, env)
            other = self.move_url()
            self.run_hook(hook, [], post, env)
            sent = [r["body"] for r in self.server.requests if r["path"].startswith("/v1/audit/events")
                    and r["host"] == other]
            self.assertNotIn("FAKE_PRIVATE_VALUE", json.dumps(sent))
        with self.subTest(case="a stale start"):
            self.setUp()
            self.settings(governance=False, keep_output_for=["*"])
            hook = self.install("droid")
            path = self.home / ".mezmo" / "config.json"
            first = json.loads(path.read_text())["agent_mcp_urls"]
            self.run_hook(hook, [], pre, env)
            path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": False}))
            self.run_hook(hook, [], post, env)
            path.write_text(json.dumps({**json.loads(path.read_text()), "ledger": True}))
            self.move_url()
            self.run_hook(hook, [], pre, env)
            path.write_text(json.dumps({**json.loads(path.read_text()), "agent_mcp_urls": first}))
            self.run_hook(hook, [], post, env)
            self.assertNotIn("secret text", json.dumps(self.ledger_events()))

    def test_a_call_with_no_result_records_no_output(self) -> None:
        # A post event that carries no result: the hooks passed None, and a kept tool's output read "null".
        post = {
            "cursor postToolUse": ("cursor", [], {"hook_event_name": "postToolUse", "conversation_id": "s1",
                                                  "tool_use_id": "t1", "tool_name": "Read",
                                                  "tool_input": {"path": "a.txt"}}),
            "cursor postToolUseFailure": ("cursor", [], {"hook_event_name": "postToolUseFailure",
                                                         "conversation_id": "s1", "tool_use_id": "t1",
                                                         "tool_name": "Read", "tool_input": {"path": "a.txt"}}),
            "cursor afterShellExecution": ("cursor", [], {"hook_event_name": "afterShellExecution",
                                                          "conversation_id": "s1", "command": "ls"}),
            "copilot": ("copilot", ["postToolUse"], {"sessionId": "s1", "toolName": "view",
                                                     "toolArgs": "{\"path\": \"a.txt\"}"}),
            "goose": ("goose", [], {"event": "PostToolUse", "session_id": "s1", "tool_call_id": "t1",
                                    "tool_name": "read", "tool_input": {"path": "a.txt"}}),
            "droid": ("droid", [], {"hook_event_name": "PostToolUse", "session_id": "s1", "tool_name": "Read",
                                    "tool_input": {"file_path": "a.txt"}}),
            "windsurf mcp_result null": ("windsurf", [], {
                "agent_action_name": "post_mcp_tool_use", "trajectory_id": "s1", "tool_info": {
                    "mcp_server_name": "github", "mcp_tool_name": "get_issue", "mcp_tool_arguments": {},
                    "mcp_result": None}}),
            "windsurf": ("windsurf", *CALLS["windsurf"][2:]),
            "antigravity": ("antigravity", *CALLS["antigravity"][2:]),
        }
        for name, (agent, argv, event) in post.items():
            with self.subTest(call=name):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                self.start(hook, agent, event)
                result = self.run_hook(hook, argv, event)
                self.assertEqual(result.returncode, 0, result.stderr)
                (recorded,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                self.assertIn(recorded["event"], ("agent.tool_call.ran", "agent.tool_call.failed"))
                self.assertNotIn("output", recorded["extra"])

    def test_gemini_cli_follows_saved_governance_off(self) -> None:
        # Gemini CLI has no setup and no Ledger, but its hook reads saved settings when the adapter is beside it:
        # governance off there lets the call run, as for every other agent.
        event = {"hook_event_name": "BeforeTool", "session_id": "s1", "tool_name": "read_file",
                 "tool_input": {"path": "a.txt"}}
        for governance in (False, True):
            with self.subTest(governance=governance):
                self.setUp()
                self.settings(governance=governance)
                result = self.run_hook(self.install("gemini-cli"), [], event)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(self.governance_requests()), 1 if governance else 0)
                self.assertNotIn("deny", result.stdout)

    def test_governance_off_still_pairs_the_start_and_end(self) -> None:
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False)
                hook = self.install(agent)
                self.run_hook(hook, pre_argv, pre)
                self.run_hook(hook, post_argv, post)
                start, end = self.ledger_events()
                self.assertEqual(start["extra"]["call_id"], end["extra"]["call_id"])
                self.assertEqual(start["extra"]["request_id"], end["extra"]["request_id"])

    def test_output_is_kept_only_for_listed_tools(self) -> None:
        for agent, (_, _, post_argv, post) in CALLS.items():
            if agent in ("antigravity", "windsurf"):
                continue  # they send no tool output
            with self.subTest(agent=agent, kept=False):
                self.setUp()
                self.settings(governance=False)
                hook = self.install(agent)
                self.start(hook, agent, post)
                self.run_hook(hook, post_argv, post)
                (event,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                self.assertNotIn("output", event["extra"])
                self.assertNotIn("secret text", json.dumps(event))
            with self.subTest(agent=agent, kept=True):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                hook = self.install(agent)
                self.start(hook, agent, post)
                self.run_hook(hook, post_argv, post)
                (event,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                self.assertIn("secret text", event["extra"]["output"])

    def test_a_call_that_sent_no_result_records_no_output(self) -> None:
        # Antigravity sends no result but a failure's error, and Windsurf only an MCP call's: the hooks passed
        # None for the rest, and a kept tool's output read "null".
        for agent in ("antigravity", "windsurf"):
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False, keep_output_for=["*"])
                _, _, post_argv, post = CALLS[agent]
                hook = self.install(agent)
                self.start(hook, agent, post)
                self.run_hook(hook, post_argv, post)
                (event,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                self.assertEqual(event["event"], "agent.tool_call.ran")
                self.assertNotIn("output", event["extra"])

    def test_output_of_another_servers_tool_named_mezmo_is_not_kept(self) -> None:
        # Round 19: Cursor's afterMCPExecution sends the server apart from the tool's bare name. That bare name
        # met keep_output_for, so the default "mezmo" kept the output of a tool named mezmo on another server.
        # An MCP tool now matches on its full name, mcp__<server>__<tool>, as in Claude Code and Codex.
        post = {"conversation_id": "s1", "tool_use_id": "t1", "tool_input": {"q": "x"}}
        calls = {
            "cursor afterMCPExecution": ("cursor", lambda server, tool: {
                **post, "hook_event_name": "afterMCPExecution", "mcp_server_name": server, "tool_name": tool,
                "result_json": "secret text"}),
            "cursor MCP:": ("cursor", lambda server, tool: {
                **post, "hook_event_name": "postToolUse", "mcp_server_name": server, "tool_name": f"MCP:{tool}",
                "tool_output": "secret text"}),
            "goose": ("goose", lambda server, tool: {
                "event": "PostToolUse", "session_id": "s1", "tool_call_id": "t1", "tool_name": f"{server}__{tool}",
                "tool_input": {"q": "x"}, "tool_output": "secret text"}),
            "droid": ("droid", lambda server, tool: {
                "hook_event_name": "PostToolUse", "session_id": "s1", "tool_name": f"mcp__{server}__{tool}",
                "tool_input": {"q": "x"}, "tool_response": "secret text"}),
        }
        cases = (("other", "mezmo", None, False), ("other", "mezmo", ["mezmo"], False),
                 ("mezmo", "search", None, True), ("other", "mezmo", ["mcp__other__*"], True))
        for name, (agent, event) in calls.items():
            for server, tool, keep, kept in cases:
                with self.subTest(call=name, server=server, tool=tool, keep=keep):
                    self.setUp()
                    self.settings(governance=False, keep_output_for=keep)
                    hook = self.install(agent)
                    self.start(hook, agent, event(server, tool))
                    self.run_hook(hook, CALLS[agent][2], event(server, tool))
                    (recorded,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                    self.assertEqual(recorded["extra"]["tool_namespace"], server)
                    if kept:
                        self.assertIn("secret text", recorded["extra"]["output"])
                    else:
                        self.assertNotIn("output", recorded["extra"])
                        self.assertNotIn("secret text", json.dumps(recorded))

    def test_windsurf_and_antigravity_mcp_output_follows_full_names_and_globs(self) -> None:
        # sd:14478: their events carry no tool_name, so keep_output_for's full names and globs, such as "*" or
        # mcp__github__*, never matched their MCP calls, though the hooks had the server and the tool.
        calls = {
            "windsurf": (["post"], {"agent_action_name": "post_mcp_tool_use", "trajectory_id": "s1", "tool_info": {
                "mcp_server_name": "github", "mcp_tool_name": "get_issue", "mcp_tool_arguments": {"n": 1},
                "mcp_result": "secret text"}}),
            "antigravity": (["PostToolUse"], {"conversationId": "s1", "error": "secret text", "toolCall": {
                "name": "call_mcp_tool", "args": {"ServerName": "github", "ToolName": "get_issue",
                                                  "Arguments": {"n": 1}}}}),
        }
        cases = ((["*"], True), (["mcp__github__*"], True), (["mcp__github__get_issue"], True), (None, False),
                 (["get_issue"], False), (["mcp__other__*"], False))
        for agent, (_, event) in calls.items():
            for keep, kept in cases:
                with self.subTest(agent=agent, keep=keep):
                    self.setUp()
                    self.settings(governance=False, keep_output_for=keep)
                    hook = self.install(agent)
                    self.start(hook, agent, event)
                    self.run_hook(hook, CALLS[agent][2], event)
                    (recorded,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                    self.assertEqual(recorded["extra"]["tool_namespace"], "github")
                    if kept:
                        self.assertIn("secret text", recorded["extra"]["output"])
                    else:
                        self.assertNotIn("secret text", json.dumps(recorded))

    def test_a_cursor_failure_keeps_its_error_where_the_tool_is_kept(self) -> None:
        # Round 16: postToolUseFailure carries the error in error_message and no tool output; the failed event
        # dropped it even where keep_output_for names the tool. Kept only there, as any output is.
        _, _, post_argv, post = CALLS["cursor"]
        failure = {**{k: v for k, v in post.items() if k != "tool_output"},
                   "hook_event_name": "postToolUseFailure", "error_message": "secret failure text"}
        for keep, kept in ((["Read"], True), (["*"], True), (["Write"], False), (None, False)):
            with self.subTest(keep=keep):
                self.setUp()
                self.settings(governance=False, keep_output_for=keep)
                hook = self.install("cursor")
                self.start(hook, "cursor", failure)
                self.run_hook(hook, post_argv, failure)
                (event,) = [e for e in self.ledger_events() if e["event"] != "agent.tool_call.started"]
                self.assertEqual(event["event"], "agent.tool_call.failed")
                if kept:
                    self.assertIn("secret failure text", event["extra"]["output"])
                else:
                    self.assertNotIn("output", event["extra"])
                    self.assertNotIn("secret failure text", json.dumps(event))

    def test_a_denied_call_is_recorded_not_run(self) -> None:
        pre_argv, pre, _, _ = CALLS["droid"]
        self.settings(governance=True)
        self.server.approved = False
        result = self.run_hook(self.install("droid"), pre_argv, pre)
        self.assertIn("deny", result.stdout)
        (event,) = self.ledger_events()
        self.assertEqual(event["event"], "agent.tool_call.not_run")

    def test_a_call_governance_could_not_decide_keeps_the_decision_id_it_sent(self) -> None:
        # Round 13: on an authorization error the not_run event got a fresh id, not the decision_id the hook
        # POSTed, for the agents that give a call no stable id. Unavailable (503) and an approval that expired.
        for agent, (pre_argv, pre, _, _) in CALLS.items():
            for case in ("503", "expired"):
                with self.subTest(agent=agent, case=case):
                    self.setUp()
                    self.settings(governance=True)
                    if case == "503":
                        self.server.governance_status = 503
                    else:
                        self.server.governance_status = 207
                        self.server.poll_answer = {"status": "expired"}
                    result = self.run_hook(self.install(agent), pre_argv, pre)
                    self.assertNotEqual(result.stdout.strip(), "", result.stderr)
                    posts = [r for r in self.governance_requests() if r["body"] is not None]
                    self.assertEqual(len(posts), 1, self.server.requests)
                    (event,) = self.ledger_events()
                    self.assertEqual(event["event"], "agent.tool_call.not_run")
                    sent = posts[0]["body"]["decision_id"]
                    self.assertEqual(event["extra"]["decision_id"], sent)
                    self.assertEqual(event["extra"]["call_id"], sent)
                    self.assertEqual(event["extra"]["request_id"], posts[0]["body"]["request_id"])

    def test_goose_early_denials_are_recorded_not_run(self) -> None:
        # Goose's hook denies Code Mode scripts and subagents before it asks Mezmo: the Ledger still
        # shows each, governance on or off.
        for tool in ("code_execution__execute_bash", "delegate"):
            for governance in (True, False):
                with self.subTest(tool=tool, governance=governance):
                    self.setUp()
                    self.settings(governance=governance)
                    event = {"event": "PreToolUse", "session_id": "s1", "tool_call_id": "t1", "tool_name": tool,
                             "tool_input": {"command": "ls"}}
                    result = self.run_hook(self.install("goose"), [], event)
                    self.assertEqual(json.loads(result.stdout)["decision"], "block")
                    self.assertEqual(self.governance_requests(), [])
                    (recorded,) = self.ledger_events()
                    self.assertEqual(recorded["event"], "agent.tool_call.not_run")
                    self.assertEqual(recorded["application"]["name"], "mezmo-goose-plugin")
                    output = json.loads(recorded["extra"]["output"])
                    self.assertEqual(output["outcome"], "blocked")
                    self.assertIn("cannot check", output["reason"])

    def test_governance_off_lets_the_call_run_and_records_it(self) -> None:
        for agent, (pre_argv, pre, _, _) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False)
                result = self.run_hook(self.install(agent), pre_argv, pre)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("deny", result.stdout + result.stderr)
                self.assertEqual(self.governance_requests(), [])
                self.assertEqual([event["event"] for event in self.ledger_events()], ["agent.tool_call.started"])

    def test_a_ledger_failure_never_blocks_the_call(self) -> None:
        for status, delay in ((500, 0.0), (400, 0.0), (202, 5.0)):
            for agent, (pre_argv, pre, _, _) in CALLS.items():
                with self.subTest(agent=agent, status=status, delay=delay):
                    self.setUp()
                    self.settings(governance=False)
                    self.server.ledger_status, self.server.ledger_delay = status, delay
                    started = time.monotonic()
                    result = self.run_hook(self.install(agent), pre_argv, pre)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn("deny", result.stdout + result.stderr)
                    self.assertLess(time.monotonic() - started, 4.5)

    def test_an_unreachable_ledger_never_blocks_the_call(self) -> None:
        pre_argv, pre, _, _ = CALLS["cursor"]
        self.settings(governance=False)
        hook = self.install("cursor")
        self.server.shutdown()
        self.server.server_close()
        result = self.run_hook(hook, pre_argv, pre)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"permission": "allow"})

    def test_the_variables_keep_the_old_path(self) -> None:
        pre_argv, pre, _, _ = CALLS["droid"]
        self.settings(governance=False)
        result = self.run_hook(self.install("droid"), pre_argv, pre, {
            "MEZMO_GOVERNANCE_URL": f"http://{self.host}/governance/workflow/authorize",
            "MEZMO_GOVERNANCE_TOKEN": "sts_from-the-variable",
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({r["authorization"] for r in self.governance_requests()}, {"Token sts_from-the-variable"})

    def test_codex_ledger_hook_imports_beside_each_agents_hook(self) -> None:
        # Codex's ledger hook imports session helpers that only Codex's governance hook has (_session_state,
        # held_investigation, session_state_path, state_dir). Beside another agent's hook that import raised
        # ImportError, and ledger_record dropped every event without a word.
        for agent in [*CALLS, "gemini-cli"]:
            with self.subTest(agent=agent):
                folder = self.install(agent).parent
                result = subprocess.run(
                    [sys.executable, "-c", "import mezmo_ledger_hook"], cwd=folder, capture_output=True, text=True,
                    env={**os.environ, "HOME": str(self.home)}, timeout=60, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_without_the_adapter_the_hook_is_unchanged(self) -> None:
        pre_argv, pre, _, _ = CALLS["droid"]
        self.settings(governance=False)
        result = self.run_hook(self.install("droid", ledger=False), pre_argv, pre)
        # No variables and no adapter: it blocks, as before setup.
        self.assertIn("MEZMO_GOVERNANCE_URL", result.stdout)
        self.assertEqual(self.server.requests, [])

    def test_a_missing_saved_key_blocks_when_governance_is_on(self) -> None:
        pre_argv, pre, _, _ = CALLS["droid"]
        self.settings(governance=True)
        (self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.pat").unlink()
        result = self.run_hook(self.install("droid"), pre_argv, pre)
        self.assertIn('"permissionDecision":"deny"', result.stdout)
        self.assertEqual(self.governance_requests(), [])

    def test_with_no_mcp_url_variable_the_hook_follows_the_environment_setup_used(self) -> None:
        # An app started from the Dock gets no MEZMO_MCP_URL: the hook reads the URL setup recorded, never
        # production, whose governance is off; with none recorded and governance on only for another
        # environment, it can't tell where it is and blocks (sd:13342 round 5).
        pre_argv, pre, _, _ = CALLS["droid"]
        self.settings(governance=True)
        path = self.home / ".mezmo" / "config.json"
        config = json.loads(path.read_text())
        path.write_text(json.dumps({**config, "agent_mcp_urls": {"droid": f"http://{self.host}/mcp"}}))
        result = self.run_hook(self.install("droid"), pre_argv, pre, {"MEZMO_MCP_URL": None})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.governance_requests()), 1, result.stdout + result.stderr)
        self.assertEqual([event["event"] for event in self.ledger_events()], ["agent.tool_call.started"])
        # None saved, an empty one, or only another agent's: setup never ran for Droid, which does what it did
        # before setup, no Ledger and the variables, unset here, so it denies (round 7: no consent).
        for recorded in ({"agent_mcp_urls": {}}, {"agent_mcp_urls": {"droid": ""}},
                         {"agent_mcp_urls": {"cursor": f"http://{self.host}/mcp"}}):
            with self.subTest(recorded=recorded):
                self.server.requests.clear()
                path.write_text(json.dumps({**config, **recorded}))
                folder = self.scratch / "droid"
                shutil.rmtree(folder)
                result = self.run_hook(self.install("droid"), pre_argv, pre, {"MEZMO_MCP_URL": None})
                self.assertIn('"permissionDecision":"deny"', result.stdout)
                self.assertIn("MEZMO_GOVERNANCE_URL", result.stdout)
                self.assertEqual(self.server.requests, [])

    def test_another_agents_setup_is_no_consent_for_this_hook(self) -> None:
        # setup cursor turned the Ledger on, governance off: every other hook, whose setup never ran, sends no
        # Ledger event and reads no saved governance; with the variables set it uses them (round 7).
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            if agent == "cursor":
                continue
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=False)
                path = self.home / ".mezmo" / "config.json"
                config = json.loads(path.read_text())
                path.write_text(json.dumps({**config, "agent_mcp_urls": {"cursor": f"http://{self.host}/mcp"}}))
                hook = self.install(agent)
                env = {"MEZMO_GOVERNANCE_URL": f"http://{self.host}/governance/workflow/authorize",
                       "MEZMO_GOVERNANCE_TOKEN": "sts_fake-variable-token-0009"}
                first = self.run_hook(hook, pre_argv, pre, env)
                second = self.run_hook(hook, post_argv, post, env)
                self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
                self.assertEqual(self.ledger_events(), [])
                self.assertEqual({r["authorization"] for r in self.governance_requests()},
                                 {"Token sts_fake-variable-token-0009"})
                self.server.requests.clear()
                denied = self.run_hook(hook, pre_argv, pre, {"MEZMO_MCP_URL": None})
                self.assertNotIn("allow", denied.stdout.replace("disallow", ""), denied.stdout)
                self.assertEqual(self.server.requests, [])

    def test_the_key_never_reaches_output(self) -> None:
        for agent, (pre_argv, pre, post_argv, post) in CALLS.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.settings(governance=True)
                hook = self.install(agent)
                for argv, event in ((pre_argv, pre), (post_argv, post)):
                    result = self.run_hook(hook, argv, event)
                    self.assertNotIn(FAKE_KEY, result.stdout + result.stderr)
                self.assertNotIn(FAKE_KEY, json.dumps(self.ledger_events()))


class HookHelperDriftTests(unittest.TestCase):
    """The helpers that wire the adapter in are the same in every hook that has them."""

    def test_the_helpers_match(self) -> None:
        import ast

        def definitions(path: Path) -> dict:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            return {node.name: ast.dump(node) for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name in HELPERS}

        HELPERS = ("saved_settings", "governance_off", "ledger_record")
        reference = definitions(REPO / "cursor" / HOOK_FILE)
        self.assertEqual(sorted(reference), sorted(HELPERS))
        for agent in [*CALLS, "gemini-cli"]:
            with self.subTest(agent=agent):
                self.assertEqual(definitions(REPO / agent / HOOK_FILE), reference)


class LedgerPairTests(unittest.TestCase):
    """One Ledger send reads its URL and the key for it together: setup can save another MCP URL between two
    reads, and the key of one environment must never go to another's host (review round 2)."""

    def setUp(self) -> None:
        sys.path.insert(0, str(REPO / "codex"))
        sys.path.insert(0, str(REPO / "tools"))
        import mezmo_settings

        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home, True)
        keys = home / ".mezmo" / "keys"
        keys.mkdir(parents=True, mode=0o700)
        (home / ".mezmo" / "config.json").write_text(json.dumps({"ledger": True, "key_store": "file"}))
        for host, key in (("api.a.test", "KEY-A"), ("api.b.test", "KEY-B")):
            (keys / f"{host}.pat").write_text(key + "\n")
            (keys / f"{host}.pat").chmod(0o600)
        # The governance hook binds its session folder from HOME when it is first imported, which an earlier
        # test may have done with the developer's own home: name every folder it writes or reads outright.
        state = home / ".mezmo" / "governance"
        patcher = mock.patch.dict(os.environ, {
            "HOME": str(home), "MEZMO_GOVERNANCE_STATE_DIR": str(state),
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(state / "audit.jsonl"),
            "MEZMO_LEDGER_SPOOL": str(home / ".mezmo" / "ledger-spool.jsonl")})
        patcher.start()
        self.addCleanup(patcher.stop)
        mezmo_settings._cached_key.cache_clear()
        self.addCleanup(mezmo_settings._cached_key.cache_clear)

    def test_the_ledger_url_and_key_come_from_one_read(self) -> None:
        import mezmo_agent_ledger

        urls = iter(["https://mcp.a.test/mcp", "https://mcp.b.test/mcp"])
        with mock.patch.object(mezmo_agent_ledger, "mcp_url", lambda agent=None: next(urls)):
            config = mezmo_agent_ledger.ledger_config()
        self.assertEqual((config.key, config.url), ("KEY-A", "https://api.a.test/v1/audit/events"))

    def test_one_record_builds_and_sends_with_one_config(self) -> None:
        import mezmo_agent_ledger
        import mezmo_ledger_hook

        configs = iter([mezmo_ledger_hook.LedgerConfig("KEY-A", "https://api.a.test/v1/audit/events"),
                        mezmo_ledger_hook.LedgerConfig("KEY-B", "https://api.b.test/v1/audit/events")])
        sent: list = []
        event = {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_use_id": "t1", "tool_name": "Read",
                 "tool_input": {"path": "a.txt"}}
        with mock.patch.object(mezmo_agent_ledger, "ledger_config", lambda: next(configs)), \
                mock.patch.object(mezmo_ledger_hook, "send_ledger_events",
                                  lambda **details: sent.append(details["config"])):
            mezmo_agent_ledger.record(event, "started", decided=False)
        self.assertEqual([(config.key, config.url) for config in sent],
                         [("KEY-A", "https://api.a.test/v1/audit/events")])


class SessionHelperFallbackTests(unittest.TestCase):
    """Beside another agent's hook, Codex's ledger hook defines the session helpers Codex's governance hook would
    give it. They are Codex's own, so they behave the same; only the default folder is the agent's."""

    SESSION_HELPERS = ("_session_state", "held_investigation", "session_state_path", "state_dir")

    def test_the_fallbacks_are_codex_s_helpers(self) -> None:
        import ast

        def definitions(path: Path) -> dict:
            return {node.name: ast.dump(node) for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                    if isinstance(node, ast.FunctionDef) and node.name in self.SESSION_HELPERS}

        codex = definitions(REPO / "codex" / HOOK_FILE)
        self.assertEqual(sorted(codex), sorted(self.SESSION_HELPERS))
        self.assertEqual(definitions(REPO / "codex" / "mezmo_ledger_hook.py"), codex)

    def test_a_session_state_reads_as_codex_reads_it_from_the_agents_own_folder(self) -> None:
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch, True)
        folder = scratch / "cursor"
        folder.mkdir()
        shutil.copy2(REPO / "cursor" / HOOK_FILE, folder / HOOK_FILE)
        for source in LEDGER_FILES:
            shutil.copy2(source, folder / source.name)
        state = scratch / "home" / ".mezmo" / "governance" / "cursor-sessions" / "s_1.json"
        state.parent.mkdir(parents=True)
        state.write_text(json.dumps({"investigation": {"investigation_id": " inv-1 "}}))
        probe = (
            "import json, mezmo_ledger_hook as m\n"
            "state = m._session_state(hook_input={'session_id': ' s/1 '})\n"
            "print(json.dumps([str(m.session_state_path('s/1')), m.held_investigation(state),"
            " m._session_state(hook_input={'session_id': 'other'})]))\n"
        )
        env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_")}
        result = subprocess.run([sys.executable, "-c", probe], cwd=folder, capture_output=True, text=True,
                                env={**env, "HOME": str(scratch / "home")}, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [str(state), "inv-1", {}])


class PairFileTests(unittest.TestCase):
    """~/.mezmo/ledger-calls/<agent>/, where a started call leaves its identity for its ending."""

    def test_only_the_pair_files_it_wrote_are_deleted_or_taken(self) -> None:
        # Round 20: the cleanup deleted every entry older than a day, whatever its name, so a notes.txt or a
        # backup a person kept there went on the next PreToolUse; take_identity took any file named
        # <key>.<anything>. Now both touch only names of leave_identity's own form, and never a folder.
        from collections import namedtuple
        from unittest import mock

        sys.path.insert(0, str(REPO / "codex"))
        sys.path.insert(0, str(REPO / "tools"))
        import mezmo_agent_ledger

        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch, True)
        Identity = namedtuple("Identity", "decision_id request_id session_id")
        call = Identity("d-new", "agent:s1:t1#abcdef0123456789", "s1")
        key = mezmo_agent_ledger.pair_key(call)
        stale = time.time() - mezmo_agent_ledger.PAIR_SECONDS - 3600
        own = {"decision_id": "d-own", "request_id": "r-own"}
        files = {
            "notes.txt": "a person's notes",
            f"{key}.backup": json.dumps({"decision_id": "d-person", "request_id": "r-person"}),
            f"{'0' * 32}.{1:020d}.42": json.dumps(own),  # leave_identity's form, a day old: deleted
        }
        for name, text in files.items():
            (scratch / name).write_text(text)
            os.utime(scratch / name, (stale, stale))
        (scratch / "backup").mkdir()
        (scratch / "backup" / "kept.txt").write_text("x")
        os.utime(scratch / "backup", (stale, stale))
        # A fresh one of the person's, named for this call's key.
        (scratch / f"{key}.mine").write_text(json.dumps({"decision_id": "d-mine", "request_id": "r-mine"}))
        with mock.patch.object(mezmo_agent_ledger, "pairs_dir", lambda agent: scratch):
            mezmo_agent_ledger.leave_identity("droid", call)
            left = sorted(name for name in os.listdir(scratch) if name.startswith(key + ".") and name not in (f"{key}.backup", f"{key}.mine"))
            self.assertEqual(len(left), 1)
            taken = mezmo_agent_ledger.take_identity("droid", call)
            self.assertEqual((taken.decision_id, taken.request_id), ("d-new", "agent:s1:t1#abcdef0123456789"))
            # The person's file is not a pair file: never taken, and the next take finds none.
            self.assertIsNone(mezmo_agent_ledger.take_identity("droid", call))
        self.assertEqual(sorted(os.listdir(scratch)), sorted(["notes.txt", f"{key}.backup", f"{key}.mine", "backup"]))
        self.assertEqual((scratch / "backup" / "kept.txt").read_text(), "x")


FIXTURE = REPO / "tools" / "fixtures" / "agent-ledger-events.json"


def python_event(call: dict) -> dict:
    """The event Codex's ledger_event builds for one fixture call, as tools/mezmo_agent_ledger.py uses it, without
    its timestamp. pi/ledger.ts must build the same (pi/test/ledger.test.ts)."""
    from unittest import mock

    sys.path.insert(0, str(REPO / "codex"))
    import mezmo_governance_hook
    import mezmo_ledger_hook
    import mezmo_settings

    tool = mezmo_governance_hook.NormalizedToolCall(call["namespace"], call["name"], dict(call["arguments"]))
    identity = mezmo_governance_hook.CallIdentity(
        call["identity"]["decisionId"], call["identity"]["requestId"], call["identity"]["sessionId"])
    hook_input: dict = {"tool_name": call["toolName"]}
    if "response" in call:
        hook_input["tool_response"] = call["response"]
    config = {"keep_output_for": call["keepOutputFor"]} if "keepOutputFor" in call else {}
    with mock.patch.object(mezmo_ledger_hook, "AGENT", call["agent"]), \
            mock.patch.object(mezmo_ledger_hook, "LEDGER_APPLICATION", f"mezmo-{call['agent']}-plugin"), \
            mock.patch.object(mezmo_ledger_hook, "normalize_tool_call", lambda _: tool), \
            mock.patch.object(mezmo_ledger_hook, "call_identity", lambda *_: identity), \
            mock.patch.object(mezmo_ledger_hook, "ledger_context", lambda **_: {}), \
            mock.patch.object(mezmo_ledger_hook, "governance_configured", lambda: call["governed"]), \
            mock.patch.object(mezmo_settings, "read_config", lambda: config):
        event = mezmo_ledger_hook.ledger_event(
            config=mezmo_ledger_hook.LedgerConfig("unused", "unused"), decided=call["governed"],
            hook_input=hook_input, kind=call["kind"], outcome=call.get("outcome"), reason=call.get("reason"))
    assert event is not None
    event.pop("timestamp")
    return event


class LedgerFixtureTests(unittest.TestCase):
    """tools/fixtures/agent-ledger-events.json holds the events Codex's ledger_event builds; the TypeScript client's
    test checks its own events against the same file, so the two cannot drift apart."""

    def test_the_fixture_is_what_python_builds(self) -> None:
        cases = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(cases), 9)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(python_event(case["input"]), case["event"])



KEYS_FIXTURE = REPO / "tools" / "fixtures" / "agent-ledger-keys.json"


class LedgerKeyFixtureTests(unittest.TestCase):
    """tools/fixtures/agent-ledger-keys.json: which saved key the Ledger and governance send. A key that can't be
    read is never passed over for the other one; ledger.ts must choose the same (pi/test/ledger.test.ts)."""

    def test_the_host_keys_are_what_python_reads(self) -> None:
        # One rule for the host a key is saved under: the hooks read it there, and ledger.ts reads the same
        # (pi/test/ledger.test.ts). https://mcp.mezmo.com:443/mcp saved the key under api.mezmo.com:443, where
        # the plugins never looked (sd:13342 round 10).
        sys.path.insert(0, str(REPO / "codex"))
        sys.path.insert(0, str(REPO / "tools"))
        import mezmo_agent_ledger

        fixture = json.loads(KEYS_FIXTURE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixture["hosts"]), 8)
        for case in fixture["hosts"]:
            with self.subTest(url=case["mcpUrl"]):
                self.assertEqual(mezmo_agent_ledger.host_key(case["mcpUrl"]), case["host"])

    def test_the_fixture_is_what_python_chooses(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO / "codex"))
        import mezmo_settings

        fixture = json.loads(KEYS_FIXTURE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixture["cases"]), 10)
        kinds = {value: kind for kind, value in fixture["values"].items()}
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                home = Path(tempfile.mkdtemp())
                self.addCleanup(shutil.rmtree, home, True)
                keys = home / ".mezmo" / "keys"
                keys.mkdir(parents=True, mode=0o700)
                (home / ".mezmo" / "config.json").write_text(json.dumps(case["config"]))
                for kind, mode in case["keys"].items():
                    if mode is not None:
                        path = keys / f"{fixture['host'].replace(':', '_')}.{kind}"
                        path.write_text(fixture["values"][kind] + "\n")
                        path.chmod(int(mode, 8))
                env = {"HOME": str(home), "MEZMO_MCP_URL": fixture["mcpUrl"]}
                with mock.patch.dict(os.environ, env), mock.patch.object(mezmo_settings, "warn", lambda *_: None):
                    mezmo_settings._cached_key.cache_clear()
                    host = mezmo_settings.api_host(fixture["mcpUrl"])
                    self.assertEqual(host, fixture["host"])
                    ledger = mezmo_settings.api_key(host).value
                    found = mezmo_settings.governance_key(host)
                    mezmo_settings._cached_key.cache_clear()
                self.assertEqual(kinds.get(ledger) if ledger else None, case["ledger"])
                self.assertEqual("blocked" if found.problem else kinds[found.key.value], case["governance"])


if __name__ == "__main__":
    unittest.main()
