"""The mock server, driven by the real Claude Code hook over HTTP."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mock_governance  # noqa: E402

# Mezmo setup's files under a temporary HOME, as the plugin tests write them.
sys.path.insert(0, str(Path(__file__).parent.parent / "codex"))
import support_settings  # noqa: E402

HOOK = Path(__file__).parent.parent / "claude-code" / "scripts" / "governance_hook.py"
# Both plugins let every call run until Mezmo setup turns governance on, and then block a call with no key.
CODEX_HOOK = Path(__file__).parent.parent / "codex" / "mezmo_governance_hook.py"


def event(tool: str, call: str) -> dict:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "tool_use_id": call,
        "tool_name": tool,
        "tool_input": {"command": "ls"},
    }


class MockGovernanceTests(unittest.TestCase):
    def setUp(self) -> None:
        handler = mock_governance.make_handler(["Bash", "kubernetes:*"], ["Write", "create_issue"])
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.home = Path(state.name) / "home"
        self.url = f"http://127.0.0.1:{self.server.server_port}{mock_governance.PATH}"
        # The hooks read what Mezmo setup saved, never the developer's own: governance on for the mock, which a
        # server on this machine is its own Mezmo API for, and the ledger off.
        self.mcp_url = f"http://127.0.0.1:{self.server.server_port}/mcp"
        self.env = {
            **{key: value for key, value in os.environ.items() if not key.startswith(("MEZMO_LEDGER_", "MEZMO_GOVERNANCE_", "MEZMO_CODEX_", "MEZMO_ACCOUNT"))},
            **support_settings.set_up_home(self.home, mcp_url=self.mcp_url, pat=None, governance_key="local-test"),
            "MEZMO_MCP_URL": self.mcp_url,
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2",
            "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.2",
            "MEZMO_GOVERNANCE_STATE_DIR": state.name,
        }

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_the_ledger_takes_a_batch_with_a_token_and_keeps_nothing(self) -> None:
        url = f"http://127.0.0.1:{self.server.server_port}{mock_governance.LEDGER_PATH}"
        cases = (
            ({"Authorization": "Token t"}, b"[]", 202, {"accepted": 0}),
            ({"Authorization": "Token t"}, b'[{"a": 1}]', 202, {"accepted": 1}),
            ({}, b"[]", 401, None),
            ({"Authorization": "Token t"}, b'{"a": 1}', 400, None),
            ({"Authorization": "Token t"}, b"not json", 400, None),
        )
        for headers, body, status, answer in cases:
            with self.subTest(headers=headers, body=body):
                request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", **headers}, method="POST")
                try:
                    with urllib.request.urlopen(request, timeout=5) as response:
                        got, data = response.status, json.loads(response.read())
                except urllib.error.HTTPError as error:
                    got, data = error.code, None
                self.assertEqual(got, status)
                if answer is not None:
                    self.assertEqual(data, answer)

    def run_hook(self, payload: dict, hook: Path = HOOK) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(hook)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=self.env,
            timeout=30,
        )

    def decision(self, result: subprocess.CompletedProcess) -> str | None:
        if not result.stdout.strip():
            return None
        return json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"]

    def test_matching_patterns(self) -> None:
        self.assertEqual(mock_governance.decide({"tool_name": "Bash"}, ["Bash"], []), "denied")
        item = {"tool_namespace": "kubernetes", "tool_name": "pods_delete"}
        self.assertEqual(mock_governance.decide(item, ["kubernetes:*"], []), "denied")
        self.assertEqual(mock_governance.decide(item, [], ["pods_*"]), "pending")
        self.assertEqual(mock_governance.decide({"tool_name": "Read"}, ["Bash"], []), "approved")

    def test_hook_allows_unmatched_tool(self) -> None:
        result = self.run_hook(event("mcp__github__list_issues", "c1"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(self.decision(result))

    def test_hook_denies_matched_tool_with_reason(self) -> None:
        result = self.run_hook(event("Bash", "c2"))
        self.assertEqual(self.decision(result), "deny")
        self.assertIn("mock policy", result.stdout)

    def test_hook_denies_mcp_namespace(self) -> None:
        result = self.run_hook(event("mcp__kubernetes__pods_delete", "c3"))
        self.assertEqual(self.decision(result), "deny")

    def test_held_call_times_out_and_denies(self) -> None:
        result = self.run_hook(event("mcp__github__create_issue", "c4"))
        self.assertEqual(self.decision(result), "deny")
        self.assertIn("pending", result.stdout)

    def test_held_call_answers_like_mezmo(self) -> None:
        # Mezmo answers 207 while a call waits for a person, on the POST and on each poll.
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen

        url = self.url
        headers = {"Authorization": "Token local-test", "Content-Type": "application/json"}

        def call(method: str, query: str = "", body: dict | None = None) -> tuple[int, dict]:
            data = json.dumps(body).encode() if body is not None else None
            try:
                with urlopen(Request(url + query, data=data, headers=headers, method=method)) as reply:
                    return reply.status, json.loads(reply.read())
            except HTTPError as error:
                return error.code, json.loads(error.read())

        post = {"decision_id": "d1", "items": [{"tool_name": "Write"}]}
        self.assertEqual(call("POST", body=post)[0], 207)
        self.assertEqual(call("POST", body=post)[0], 409)
        self.assertEqual(call("GET", "?decision_id=d1"), (207, {"approved": False, "reason": None}))
        self.assertEqual(call("POST", body={"decision_id": "d2", "items": [{"tool_name": "Read"}]})[0], 200)
        self.assertEqual(call("GET", "?decision_id=d2"), (200, {"approved": True, "reason": None}))

    def test_arguments_are_not_printed(self) -> None:
        import contextlib
        import io

        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            payload = event("Bash", "c6")
            payload["tool_input"] = {"command": "export API_KEY=CANARY_SECRET"}
            self.run_hook(payload)
        self.assertIn("denied", captured.getvalue())
        self.assertNotIn("CANARY_SECRET", captured.getvalue())

    def test_each_decision_is_one_write(self) -> None:
        # Parallel calls run on parallel threads; a line split over two writes interleaves.
        import contextlib

        class Writes:
            def __init__(self) -> None:
                self.calls: list[str] = []

            def write(self, text: str) -> int:
                self.calls.append(text)
                return len(text)

            def flush(self) -> None:
                pass

        writes = Writes()
        with contextlib.redirect_stdout(writes):
            self.run_hook(event("mcp__github__list_issues", "c7"))
        self.assertEqual(writes.calls, ["approved github:list_issues\n"])

    def test_a_missing_key_is_denied_once_governance_is_on(self) -> None:
        # Before setup: allowed, with the once-a-session notice.
        support_settings.set_up_home(self.home, mcp_url=self.mcp_url, governance=None, ledger=None)
        result = self.run_hook(event("Read", "c5"), CODEX_HOOK)
        self.assertIn("isn't set up", json.loads(result.stdout)["systemMessage"])
        # Governance on with no key for the mock's host: denied, and Mezmo is never asked.
        support_settings.set_up_home(self.home, mcp_url=self.mcp_url, pat=None, governance_key=None)
        for hook in (HOOK, CODEX_HOOK):
            with self.subTest(hook=hook.name):
                # A tool the mock would approve: the deny is the hook's own.
                result = self.run_hook(event("mcp__github__list_issues", "c6"), hook)
                self.assertEqual(self.decision(result), "deny")
                self.assertIn("no personal access token is saved", result.stdout)


class SetupAgainstTheMockTests(unittest.TestCase):
    """The README's walkthrough: Codex setup, with only a personal access token, registers its agent with the mock
    and turns governance on; the hook then asks the mock with that token."""

    def test_codex_setup_registers_its_agent_and_turns_governance_on(self) -> None:
        state = mock_governance.governance_state()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler(["Bash"], [], state))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        mcp_url = f"http://127.0.0.1:{server.server_port}/mcp"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            key_file = home / "keys-in" / "key"
            key_file.parent.mkdir(mode=0o700)
            key_file.write_text("local-test-pat", encoding="utf-8")
            key_file.chmod(0o600)
            # The file store, which config.json names: the child is past the tests' guard, and the Keychain or
            # keyring it would pick is the developer's own, whatever HOME says.
            settings = home / ".mezmo"
            settings.mkdir(mode=0o700)
            (settings / "config.json").write_text(json.dumps({"key_store": "file"}), encoding="utf-8")
            calls = support_settings.store_calls()
            env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_")}
            env.update(HOME=str(home), CODEX_HOME=str(home / ".codex"), NO_PROXY="*")
            setup = Path(__file__).parent.parent / "codex" / "mezmo_setup.py"
            command = [sys.executable, str(setup), "--key-file", str(key_file), "--delete-key-file", "--governance", "on",
                       "--mcp-url", mcp_url, "--no-ledger", "--skip-codex-check"]
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertNotIn("local-test-pat", result.stdout + result.stderr)
            self.assertIn("registered the agent", result.stdout)
            self.assertEqual(support_settings.store_calls(), calls)
            self.assertTrue(any((settings / "keys").iterdir()))
            registered = [agent for agent in state["agents"] if agent.get("instance_id")]
            self.assertEqual(len(registered), 1)
            self.assertEqual(registered[0]["user_id"], mock_governance.USER_ID)
            # The hook sends the personal access token, and the mock denies Bash.
            hook = subprocess.run([sys.executable, str(CODEX_HOOK)], input=json.dumps(event("Bash", "w1")), env=env,
                                  capture_output=True, text=True, timeout=60)
            self.assertIn('"permissionDecision":"deny"', hook.stdout.replace(" ", ""))
            self.assertIn("mock policy", hook.stdout)


class PolicyCreateTests(unittest.TestCase):
    def setUp(self) -> None:
        handler = mock_governance.make_handler([], [], mock_governance.governance_state())
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}{mock_governance.API}/policy"

    def create(self, body: object) -> int:
        request = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": "Token local-test", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status
        except urllib.error.HTTPError as error:
            return error.code

    def test_malformed_rules_get_a_400_not_a_closed_connection(self) -> None:
        bodies = {
            "rules not a list": {"rules": 5},
            "rules null": {"rules": None},
            "a tool not an object": {"rules": [{"recourse": "deny", "tool": "Bash"}]},
            "a namespace not an object": {"rules": [{"recourse": "deny", "namespace": ["x"]}]},
        }
        for label, rules in bodies.items():
            with self.subTest(label):
                body = {"name": f"starter {label}", "default_action": {"recourse": "deny"}, **rules}
                self.assertEqual(self.create(body), 400)


class AgentPutTests(unittest.TestCase):
    """The agent PUT, as Mezmo's (ai-governance-service routes/public/governance/agent/_agent_id/put-detail.js and
    lib/agent/update.js) takes it: name required, service_account_id optional, and refused on a user-bound agent."""

    def setUp(self) -> None:
        self.state = mock_governance.governance_state()
        self.service_agent = self.state["agents"][0]
        self.user_agent = {"agent_id": mock_governance.object_id(), "name": "Codex on example.test",
                           "instance_id": "codex-example-test", "user_id": mock_governance.USER_ID,
                           "service_account_id": None, "policy_id": None, "status": "active"}
        self.state["agents"].append(self.user_agent)
        self.policy_id = self.state["policies"][0]["policy_id"]
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], self.state))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}{mock_governance.API}/agent/"

    def put(self, agent_id: str, body: object) -> tuple[int, dict]:
        request = urllib.request.Request(
            self.url + agent_id, data=json.dumps(body).encode(), method="PUT",
            headers={"Authorization": "Token local-test", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status, json.loads(reply.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_a_put_without_service_account_id_stores_the_policy(self) -> None:
        for agent in (self.service_agent, self.user_agent):
            with self.subTest(agent=agent["name"]):
                linked = agent["service_account_id"]
                status, reply = self.put(agent["agent_id"], {"name": agent["name"], "policy_id": self.policy_id})
                self.assertEqual(status, 200, reply)
                self.assertEqual(reply["data"]["policy_id"], self.policy_id)
                self.assertEqual(agent["policy_id"], self.policy_id)
                # A field the body leaves out is kept.
                self.assertEqual(agent["service_account_id"], linked)

    def test_a_user_bound_agent_refuses_a_service_account(self) -> None:
        before = dict(self.user_agent)
        status, reply = self.put(self.user_agent["agent_id"],
                                 {"name": "Codex on example.test", "service_account_id": mock_governance.object_id()})
        self.assertEqual((status, reply.get("code")), (400, "EINVAL"))
        self.assertEqual(reply.get("message"), "a user-bound agent cannot link a service account")
        self.assertEqual(self.user_agent, before)

    def test_a_put_still_needs_a_name_and_known_fields(self) -> None:
        for body in ({"policy_id": self.policy_id}, {"name": "x", "user_id": "someone"}, ["name"]):
            with self.subTest(body=body):
                status, reply = self.put(self.service_agent["agent_id"], body)
                self.assertEqual((status, reply.get("code")), (400, "EINVAL"))


class CheckScriptTests(unittest.TestCase):
    def test_exit_status_survives_cleanup(self) -> None:
        # Stopping the mock must not replace the script's own exit status.
        script = Path(__file__).parent.parent / "examples" / "check.sh"
        result = subprocess.run(["sh", str(script), "no-such-example"], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2, result.stderr)


if __name__ == "__main__":
    unittest.main()
