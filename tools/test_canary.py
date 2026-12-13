"""A fake key in the environment must never reach stdout, stderr, a log or a written file.

Each hook command runs as the agent runs it, against a local stub that answers every request
with an error status and echoes the Authorization header back in its body and headers, as a
careless proxy or a verbose server might. The test fails if the key shows up in the hook's
stdout or stderr, or in any file under the scratch HOME the hook ran with (the audit log, the
session state, the ledger retry file).

Governance can also answer HTTP 200 with a deny whose reason echoes the key, on the POST or on a
later poll; those replies must not show the key either.

The CLI and doctor commands already run their own canary checks (CANARY in their tests).
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parents[1]
CANARY = "canary-key-3c9a51e7"
# Statuses the stub answers with. 404 and 409 answer the POST; a poll then gets the same status.
STATUSES = (400, 401, 403, 404, 409, 422, 429, 500, 502, 503)
SHELL = "kubectl delete pod demo-pod -n staging"
# The library adapters: the error they raise reaches the agent as a deny reason.
SDK_CLIENTS = (
    "langchain/mezmo_governance/client.py",
    "openai-agents/mezmo_governance_openai_agents/client.py",
    "claude-agent-sdk/python/mezmo_governance_claude_agent_sdk/client.py",
)
REQUIRES = re.compile(r'^requires-python\s*=\s*["\']([^"\']+)["\']', re.M)
OPS = {">=": lambda a, b: a >= b, ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, "<": lambda a, b: a < b,
       "==": lambda a, b: a == b, "!=": lambda a, b: a != b}


def python_unmet(path: str, running: Tuple[int, int] = sys.version_info[:2]) -> str:
    """Why a client cannot load on the running Python, from requires-python in its own nearest pyproject.toml,
    or "" when it can. Each clause is major.minor; one this reads no operator of counts as met, so the test runs."""
    folder = (REPO / path).parent
    while folder != REPO and not (folder / "pyproject.toml").is_file():
        folder = folder.parent
    found = REQUIRES.search((folder / "pyproject.toml").read_text()) if (folder / "pyproject.toml").is_file() else None
    if not found:
        return ""
    for clause in found.group(1).split(","):
        clause = clause.strip()
        op = next((op for op in sorted(OPS, key=len, reverse=True) if clause.startswith(op)), None)
        numbers = re.fullmatch(r"(\d+)\.(\d+)(?:\.[\d*]+)?", clause[len(op):].strip()) if op else None
        if numbers and not OPS[op](running, (int(numbers.group(1)), int(numbers.group(2)))):
            where = (folder / "pyproject.toml").relative_to(REPO)
            return f"{path} needs Python {found.group(1)} ({where} requires-python); this is {running[0]}.{running[1]}"
    return ""


TS_CLIENTS = (
    "pi/client.ts",
    "mastra/client.ts",
    "opencode/mezmo-governance/client.ts",
    "claude-agent-sdk/typescript/client.ts",
)
# Calls authorize in a TypeScript client and prints what it throws.
TS_CALL = """
const [path] = process.argv.slice(1);
const client = await import(new URL(`file://${path}`).href);
try {
  const decision = await client.authorize({ decision_id: "decision-1", items: [] });
  console.log(JSON.stringify(decision));
} catch (error) {
  console.log(String(error && error.message));
}
"""


# Hooks whose key comes from Mezmo's settings files, not the environment: the test calls their
# http_json in a fresh Python with the key handed in, so no setup file is needed.
SETTINGS_HOOKS = ("claude-code/scripts/governance_hook.py", "codex/mezmo_governance_hook.py")
# Calls one hook's http_json with the key handed in and prints the status and body it returns.
HTTP_JSON_CALL = """
import json, sys
folder, name, url, key = sys.argv[1:5]
sys.path.insert(0, folder)
hook = __import__(name)
if hasattr(hook, "required_config"):
    hook.required_config = lambda: hook.Config(url, key)
else:
    hook.authorization_header = lambda: "Token " + key
status, body = hook.http_json("POST", url, {"decision_id": "decision-1"}, 5)
print(json.dumps({"status": status, "body": body}))
"""
# Asks one settings hook's authorize, which polls after a 207, with the key handed in, and prints
# the decision it returns.
AUTHORIZE_CALL = """
import json, sys
folder, name, url, key = sys.argv[1:5]
sys.path.insert(0, folder)
hook = __import__(name)
if hasattr(hook, "required_config"):
    hook.required_config = lambda: hook.Config(url, key)
else:
    hook.authorize_url = lambda: url
    hook.authorization_header = lambda: "Token " + key
decision = hook.authorize({"decision_id": "decision-1"})
print(json.dumps({"approved": decision.approved, "reason": decision.reason}))
"""


def shell_events() -> Dict[str, Tuple[List[str], Dict[str, Any]]]:
    """Per hook script: its extra arguments and one shell PreToolUse event in that agent's shape.

    Claude Code and Codex read their key from Mezmo's settings files; SETTINGS_HOOKS covers them."""
    common = {"hook_event_name": "PreToolUse", "session_id": "session-1", "cwd": "/tmp/demo"}
    return {
        "antigravity/mezmo_governance_hook.py": (["PreToolUse"], {
            "conversationId": "conversation-1", "stepIdx": 1, "workspacePaths": ["/tmp/demo"],
            "toolCall": {"name": "run_command", "args": {"CommandLine": SHELL, "Cwd": "/tmp/demo"}},
        }),
        "copilot/mezmo_governance_hook.py": (["preToolUse"], {
            **common, "tool_use_id": "toolu_01", "tool_name": "run_in_terminal", "tool_input": {"command": SHELL},
        }),
        "cursor/mezmo_governance_hook.py": ([], {
            "hook_event_name": "beforeShellExecution", "conversation_id": "conv-1",
            "generation_id": "gen-1", "command": SHELL,
        }),
        "droid/mezmo_governance_hook.py": ([], {**common, "tool_name": "Execute", "tool_input": {"command": SHELL}}),
        "gemini-cli/mezmo_governance_hook.py": ([], {
            **common, "hook_event_name": "BeforeTool", "tool_name": "run_shell_command",
            "tool_input": {"command": SHELL},
        }),
        "goose/mezmo_governance_hook.py": ([], {
            "event": "PreToolUse", "session_id": "20261015_1", "matcher_context": "shell",
            "tool_call_id": "call_01", "tool_name": "shell", "tool_input": {"command": SHELL},
        }),
        "windsurf/mezmo_governance_hook.py": ([], {
            "agent_action_name": "pre_run_command", "trajectory_id": "trajectory-1",
            "execution_id": "execution-1", "tool_info": {"command_line": SHELL, "cwd": "/tmp/demo"},
        }),
    }


# The deny modes: Governance answers HTTP 200 with a deny whose reason echoes the key, either on the
# POST ("deny") or on the poll after a POST that answers 207 ("deny-after-poll").
DENY_MODES = ("deny", "deny-after-poll")


def deny_reply(method: str, echo: str, mode: str) -> Tuple[int, Dict[str, Any]]:
    """The status and body a deny mode answers `method` with; the deny's reason echoes `echo`."""
    if mode == "deny-after-poll" and method == "POST":
        return 207, {"approved": False, "reason": None}
    return 200, {"approved": False, "reason": f"policy denied the call for key {echo}"}


class EchoStub:
    """Answers every request with `status` and echoes the Authorization header back.

    With `mode` set to one of DENY_MODES it answers with a deny_reply instead."""

    def __init__(self) -> None:
        self.status = 500
        self.json = True
        self.mode = ""
        self.seen: List[str] = []
        self.methods: List[str] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                echo = self.headers.get("Authorization") or ""
                stub.seen.append(echo)
                stub.methods.append(self.command)
                status = stub.status
                if stub.mode:
                    status, reply = deny_reply(self.command, echo, stub.mode)
                    body = json.dumps(reply).encode()
                elif stub.json:
                    body = json.dumps({
                        "code": echo, "message": f"bad key {echo}", "error": echo,
                        "reason": echo, "approved": False, "status": echo,
                    }).encode()
                else:
                    body = f"<html>bad key {echo}</html>".encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json" if stub.json or stub.mode else "text/html")
                self.send_header("X-Echo", echo)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = answer

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


def leaks(root: Path) -> List[str]:
    """Files under `root` whose bytes hold the canary."""
    found = []
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink() and CANARY.encode() in path.read_bytes():
            found.append(str(path.relative_to(root)))
    return found


def fake_httpx(status: int, mode: str = "", methods: Any = None) -> Any:
    """A stand-in httpx module whose every reply has `status` and echoes the Authorization header.

    With `mode` set to one of DENY_MODES it answers with a deny_reply instead, and appends each
    request's method to `methods`."""

    class Response:
        def __init__(self, method: str, echo: str) -> None:
            self.status_code = status
            self.body: Dict[str, Any] = {"code": echo, "message": f"bad key {echo}", "reason": echo}
            if mode:
                self.status_code, self.body = deny_reply(method, echo, mode)

        def json(self) -> Any:
            return self.body

    class AsyncClient:
        def __init__(self, **_: Any) -> None:
            pass

        async def __aenter__(self) -> "AsyncClient":
            return self

        async def __aexit__(self, *_: Any) -> None:
            pass

        async def request(self, method: str, url: str, json: Any = None, headers: Any = None) -> Response:
            if methods is not None:
                methods.append(method)
            return Response(method, headers["Authorization"])

    class Module:
        TimeoutException = TimeoutError

    module = Module()
    module.AsyncClient = AsyncClient  # type: ignore[attr-defined]
    return module


def node_strips_types() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    version = subprocess.run([node, "--version"], capture_output=True, text=True, check=False).stdout
    major, minor = (int(part) for part in version.lstrip("v").split(".")[:2])
    return (major, minor) >= (22, 18)


class CanaryKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.stub = EchoStub()
        cls.stub.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stub.server.shutdown()
        cls.stub.server.server_close()

    def setUp(self) -> None:
        self.stub.mode = ""
        self.addCleanup(setattr, self.stub, "mode", "")

    def environment(self, home: Path) -> Dict[str, str]:
        """Only what the hook needs, so no developer setting reaches it; every MEZMO_* key is the canary."""
        url = f"{self.stub.url}/v3/governance/workflow/authorize"
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "TMPDIR": str(home / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "MEZMO_GOVERNANCE_URL": url,
            "MEZMO_GOVERNANCE_TOKEN": CANARY,
            "MEZMO_GOVERNANCE_ACCESS_KEY": CANARY,
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2",
            "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.2",
            "MEZMO_GOVERNANCE_AUDIT_LOG": str(home / "audit.jsonl"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(home / "sessions"),
            "MEZMO_LEDGER_URL": f"{self.stub.url}/v3/ledger",
            "MEZMO_LEDGER_KEY": CANARY,
            "MEZMO_LEDGER_SPOOL": str(home / "ledger-spool.jsonl"),
            "CLAUDE_PLUGIN_DATA": str(home / "plugin-data"),
        }

    def run_hook(self, script: str, args: List[str], event: Dict[str, Any], home: Path) -> subprocess.CompletedProcess:
        (home / "tmp").mkdir(parents=True, exist_ok=True)
        return subprocess.run(
            [sys.executable, str(REPO / script), *args], input=json.dumps(event), capture_output=True,
            text=True, env=self.environment(home), cwd=str(home), timeout=60, check=False,
        )

    def assert_no_canary(self, result: subprocess.CompletedProcess, home: Path, sent_before: int) -> None:
        self.assertGreater(len(self.stub.seen), sent_before, "the hook sent no request, so nothing was tested")
        self.assertIn(CANARY, self.stub.seen[-1], "the stub got no key to echo")
        self.assertNotIn(CANARY, result.stdout, "the key reached stdout")
        self.assertNotIn(CANARY, result.stderr, "the key reached stderr")
        self.assertEqual(leaks(home), [], "the key reached a written file")
        # Every error path still blocks the call: a deny on stdout, or exit 2.
        blocked = result.returncode == 2 or any(word in result.stdout for word in ('"deny"', '"block"'))
        self.assertTrue(blocked, result.stdout + result.stderr)

    def test_no_hook_shows_the_key_on_an_error_reply_that_echoes_it(self) -> None:
        for script, (args, event) in shell_events().items():
            for status in STATUSES:
                with self.subTest(hook=script, status=status), tempfile.TemporaryDirectory() as scratch:
                    self.stub.status, self.stub.json = status, True
                    home = Path(scratch)
                    sent = len(self.stub.seen)
                    result = self.run_hook(script, args, event, home)
                    self.assert_no_canary(result, home, sent)

    def assert_deny_without_key(self, shown: str, sent_before: int, mode: str) -> None:
        """The deny `mode` was asked as it means to be, and `shown` holds its reason with the key masked."""
        methods = self.stub.methods[sent_before:]
        self.assertTrue(methods, "the adapter sent no request, so nothing was tested")
        self.assertIn(CANARY, self.stub.seen[-1], "the stub got no key to echo")
        self.assertEqual("GET" in methods, mode == "deny-after-poll", methods)
        self.assertNotIn(CANARY, shown, "the key reached what the adapter shows")
        self.assertIn("<redacted>", shown, "the deny reason was not shown, so nothing was tested")

    def test_no_hook_shows_the_key_from_a_deny_reason_that_echoes_it(self) -> None:
        for script, (args, event) in shell_events().items():
            for mode in DENY_MODES:
                with self.subTest(hook=script, mode=mode), tempfile.TemporaryDirectory() as scratch:
                    self.stub.mode = mode
                    home = Path(scratch)
                    sent = len(self.stub.seen)
                    result = self.run_hook(script, args, event, home)
                    self.assert_no_canary(result, home, sent)
                    self.assert_deny_without_key(result.stdout + result.stderr, sent, mode)

    def test_no_settings_hook_returns_a_deny_reason_that_shows_the_key(self) -> None:
        for script in SETTINGS_HOOKS:
            for mode in DENY_MODES:
                with self.subTest(hook=script, mode=mode), tempfile.TemporaryDirectory() as scratch:
                    self.stub.mode = mode
                    home = Path(scratch)
                    (home / "tmp").mkdir()
                    path = REPO / script
                    sent = len(self.stub.seen)
                    result = subprocess.run(
                        [sys.executable, "-c", AUTHORIZE_CALL, str(path.parent), path.stem,
                         f"{self.stub.url}/v3/governance/workflow/authorize", CANARY],
                        capture_output=True, text=True,
                        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch,
                             "TMPDIR": str(home / "tmp"), "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "5",
                             "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.2"},
                        cwd=scratch, timeout=60, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(json.loads(result.stdout)["approved"])
                    self.assert_deny_without_key(result.stdout + result.stderr, sent, mode)
                    self.assertEqual(leaks(home), [])

    def test_no_hook_shows_the_key_from_a_reply_that_is_not_json(self) -> None:
        for script, (args, event) in shell_events().items():
            for status in (200, 500):
                with self.subTest(hook=script, status=status), tempfile.TemporaryDirectory() as scratch:
                    self.stub.status, self.stub.json = status, False
                    home = Path(scratch)
                    sent = len(self.stub.seen)
                    result = self.run_hook(script, args, event, home)
                    self.assert_no_canary(result, home, sent)

    def test_no_settings_hook_returns_a_reply_that_shows_the_key(self) -> None:
        for script in SETTINGS_HOOKS:
            for status in (200, *STATUSES):
                with self.subTest(hook=script, status=status), tempfile.TemporaryDirectory() as scratch:
                    self.stub.status, self.stub.json = status, True
                    home = Path(scratch)
                    (home / "tmp").mkdir()
                    path = REPO / script
                    sent = len(self.stub.seen)
                    result = subprocess.run(
                        [sys.executable, "-c", HTTP_JSON_CALL, str(path.parent), path.stem,
                         f"{self.stub.url}/v3/governance/workflow/authorize", CANARY],
                        capture_output=True, text=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                             "HOME": scratch, "TMPDIR": str(home / "tmp")},
                        cwd=scratch, timeout=60, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertGreater(len(self.stub.seen), sent, "the hook sent no request")
                    self.assertIn(CANARY, self.stub.seen[-1], "the stub got no key to echo")
                    self.assertEqual(json.loads(result.stdout)["status"], status)
                    self.assertNotIn(CANARY, result.stdout + result.stderr)
                    self.assertEqual(leaks(home), [])

    def test_a_client_runs_only_on_the_python_its_pyproject_requires(self) -> None:
        # Each listed client's own pyproject decides: Jenkins runs 3.9, and the SDK clients need 3.10.
        for path in SDK_CLIENTS:
            with self.subTest(client=path):
                self.assertIn("requires-python", python_unmet(path, (3, 9)))
                self.assertEqual(python_unmet(path, (3, 10)), "")
                self.assertEqual(python_unmet(path, (3, 13)), "")

    def test_no_sdk_client_raises_an_error_that_shows_the_key(self) -> None:
        for path in SDK_CLIENTS:
            unmet = python_unmet(path)
            if unmet:
                with self.subTest(client=path):
                    self.skipTest(unmet)
                continue
            spec = importlib.util.spec_from_file_location(f"canary_{Path(path).parent.name}", REPO / path)
            assert spec is not None and spec.loader is not None
            client = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(client)
            for status in STATUSES:
                env = {"MEZMO_GOVERNANCE_TOKEN": CANARY, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2",
                       "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.2"}
                with self.subTest(client=path, status=status), \
                        unittest.mock.patch.dict(os.environ, env), \
                        unittest.mock.patch.dict(sys.modules, {"httpx": fake_httpx(status)}):
                    with self.assertRaises(client.GovernanceError) as raised:
                        asyncio.run(client.authorize({"decision_id": "decision-1"}, url=self.stub.url + "/authorize"))
                    self.assertNotIn(CANARY, str(raised.exception))
                    self.assertIn(f"HTTP {status}", str(raised.exception))

    def test_no_sdk_client_returns_a_deny_reason_that_shows_the_key(self) -> None:
        for path in SDK_CLIENTS:
            unmet = python_unmet(path)
            if unmet:
                with self.subTest(client=path):
                    self.skipTest(unmet)
                continue
            spec = importlib.util.spec_from_file_location(f"canary_deny_{Path(path).parent.name}", REPO / path)
            assert spec is not None and spec.loader is not None
            client = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(client)
            for mode in DENY_MODES:
                env = {"MEZMO_GOVERNANCE_TOKEN": CANARY, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "2",
                       "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.2"}
                methods: List[str] = []
                with self.subTest(client=path, mode=mode), \
                        unittest.mock.patch.dict(os.environ, env), \
                        unittest.mock.patch.dict(sys.modules, {"httpx": fake_httpx(200, mode, methods)}):
                    decision = asyncio.run(client.authorize({"decision_id": "decision-1"},
                                                            url=self.stub.url + "/authorize"))
                    self.assertFalse(decision.approved)
                    self.assertEqual("GET" in methods, mode == "deny-after-poll", methods)
                    self.assertNotIn(CANARY, repr(decision))
                    self.assertIn("<redacted>", str(decision.reason))

    def test_no_typescript_client_returns_a_deny_reason_that_shows_the_key(self) -> None:
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        for path in TS_CLIENTS:
            for mode in DENY_MODES:
                with self.subTest(client=path, mode=mode), tempfile.TemporaryDirectory() as scratch:
                    self.stub.mode = mode
                    home = Path(scratch)
                    env = {**self.environment(home), "MEZMO_GOVERNANCE_URL": f"{self.stub.url}/authorize"}
                    sent = len(self.stub.seen)
                    result = subprocess.run(
                        ["node", "--input-type=module", "-e", TS_CALL, str(REPO / path)], capture_output=True,
                        text=True, env=env, cwd=scratch, timeout=60, check=False,
                    )
                    self.assertIn('"approved":false', result.stdout, result.stderr)
                    self.assert_deny_without_key(result.stdout + result.stderr, sent, mode)
                    self.assertEqual(leaks(home), [])

    def test_no_typescript_client_throws_an_error_that_shows_the_key(self) -> None:
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        for path in TS_CLIENTS:
            for status in STATUSES:
                with self.subTest(client=path, status=status), tempfile.TemporaryDirectory() as scratch:
                    self.stub.status, self.stub.json = status, True
                    home = Path(scratch)
                    env = {**self.environment(home), "MEZMO_GOVERNANCE_URL": f"{self.stub.url}/authorize"}
                    sent = len(self.stub.seen)
                    result = subprocess.run(
                        ["node", "--input-type=module", "-e", TS_CALL, str(REPO / path)], capture_output=True,
                        text=True, env=env, cwd=scratch, timeout=60, check=False,
                    )
                    self.assertGreater(len(self.stub.seen), sent, result.stderr)
                    self.assertIn(f"HTTP {status}", result.stdout, result.stderr)
                    self.assertNotIn(CANARY, result.stdout + result.stderr)
                    self.assertEqual(leaks(home), [])


if __name__ == "__main__":
    unittest.main()
