"""Every client acts on each HTTP status as docs/http-status-policy.json says.

The governance clients are copies, so one of them could start treating a 429 or a 503 as
"wait" while the rest deny. This test drives each copy's authorize through every row of the
table with a fake transport, and both ledger senders' retry rule, and fails on any
disagreement. Change the table and every client together.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Tuple
from unittest import mock

from test_canary import node_strips_types, python_unmet

REPO = Path(__file__).resolve().parents[1]
TABLE = json.loads((REPO / "docs" / "http-status-policy.json").read_text(encoding="utf-8"))["statuses"]
HOOKS = (
    "antigravity/mezmo_governance_hook.py",
    "claude-code/scripts/governance_hook.py",
    "codex/mezmo_governance_hook.py",
    "copilot/mezmo_governance_hook.py",
    "cursor/mezmo_governance_hook.py",
    "droid/mezmo_governance_hook.py",
    "gemini-cli/mezmo_governance_hook.py",
    "goose/mezmo_governance_hook.py",
    "windsurf/mezmo_governance_hook.py",
)
SDK_CLIENTS = (
    "langchain/mezmo_governance/client.py",
    "openai-agents/mezmo_governance_openai_agents/client.py",
    "claude-agent-sdk/python/mezmo_governance_claude_agent_sdk/client.py",
    "strands/mezmo_strands/client.py",
)
TS_CLIENTS = (
    "pi/client.ts",
    "mastra/client.ts",
    "opencode/mezmo-governance/client.ts",
    "claude-agent-sdk/typescript/client.ts",
)
LEDGERS = ("claude-code/scripts/ledger.py", "codex/mezmo_ledger_hook.py")
URL = "https://api.example.test/v3/governance/workflow/authorize"
ENV = {
    "MEZMO_GOVERNANCE_URL": URL,
    "MEZMO_GOVERNANCE_TOKEN": "sts_test",
    "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_test",
    "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "30",
    "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1",
}
APPROVED = (200, {"approved": True})
# Bodies a proxy or load balancer sends in place of Mezmo's JSON. On any status but 200 the
# hooks read them as {}, so the status alone decides; each client must do the same.
UNREADABLE_BODIES = ("", "<html><body><h1>502 Bad Gateway</h1></body></html>")


def reply(status: int) -> Tuple[int, Dict[str, Any]]:
    return APPROVED if status == 200 else (status, {})


def replies(stage: str, status: int) -> List[Tuple[int, Dict[str, Any]]]:
    """The replies for one row: the status under test, then an approval for a client that waits."""
    if stage == "authorize":
        return [reply(status), APPROVED]
    return [(207, {}), reply(status), APPROVED]


def outcome(stage: str, calls: int, approved: Any) -> str:
    """Name what the client did from how many requests it sent before it was approved."""
    if approved is not True:
        return f"unexpected result {approved!r}"
    decided_at = 1 if stage == "authorize" else 2
    return {decided_at: "decide", decided_at + 1: "wait"}.get(calls, f"{calls} requests")


def load(path: str) -> ModuleType:
    """A client module by path, its sibling imports read from its own folder.

    Claude Code and Codex each hold a mezmo_settings.py, so a sibling module another client
    loaded first is set aside while this one loads."""
    folder = (REPO / path).parent
    name = "policy_" + path.replace("/", "_").replace("-", "_").removesuffix(".py")
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "path", [str(folder), *sys.path]), mock.patch.dict(sys.modules):
        for sibling in folder.glob("*.py"):
            sys.modules.pop(sibling.stem, None)
        spec.loader.exec_module(module)
    return module


# Runs every row through a TypeScript client's authorize and prints each outcome as JSON.
TS_RUN = """
const [path, rowsJson] = process.argv.slice(1);
const client = await import(new URL(`file://${path}`).href);
const out = [];
for (const { stage, status, replies } of JSON.parse(rowsJson)) {
  let calls = 0;
  const fetchImpl = async () => {
    const [code, body] = replies[Math.min(calls, replies.length - 1)];
    calls += 1;
    return { status: code, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) };
  };
  try {
    const decision = await client.authorize({ decision_id: "decision-1" }, { fetchImpl, sleep: async () => {} });
    out.push({ stage, status, calls, approved: decision.approved });
  } catch (error) {
    out.push({ stage, status, calls, error: String(error && error.message) });
  }
}
console.log(JSON.stringify(out));
"""


def fake_httpx(answers: List[Tuple[int, Any]]) -> Any:
    """A stand-in httpx module whose client answers with ``answers``, the last one repeated.

    A str body goes as written; any other as JSON. ``sent`` counts the requests."""

    class Response:
        def __init__(self, status: int, body: Any) -> None:
            self.status_code = status
            self.content = (body if isinstance(body, str) else json.dumps(body)).encode()

        def json(self) -> Any:
            return json.loads(self.content)

    class AsyncClient:
        def __init__(self, **_: Any) -> None:
            pass

        async def __aenter__(self) -> "AsyncClient":
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def request(self, *_: Any, **__: Any) -> Response:
            module.sent += 1
            return Response(*answers[min(module.sent, len(answers)) - 1])

    class TimeoutException(Exception):
        pass

    module = ModuleType("httpx")
    module.sent = 0  # type: ignore[attr-defined]
    module.AsyncClient = AsyncClient  # type: ignore[attr-defined]
    module.TimeoutException = TimeoutException  # type: ignore[attr-defined]
    return module


@mock.patch.dict(os.environ, ENV)
class StatusPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        # No client reads the developer's own settings or writes to their home.
        patcher = mock.patch.dict(os.environ, {"HOME": scratch.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def rows(self) -> List[Tuple[str, int, str]]:
        return [(stage, row["status"], row[stage]) for row in TABLE for stage in ("authorize", "poll")]

    def test_the_table_covers_the_statuses_that_matter(self) -> None:
        statuses = [row["status"] for row in TABLE]
        self.assertEqual(len(statuses), len(set(statuses)), "a status is listed twice")
        for status in (200, 207, 401, 403, 404, 409, 429, 500, 503):
            self.assertIn(status, statuses)
        for row in TABLE:
            self.assertIn(row["authorize"], ("decide", "wait", "fail"))
            self.assertIn(row["poll"], ("decide", "wait", "fail"))
            self.assertIn(row["ledger"], ("retry", "drop") if row["status"] >= 300 else (None,))

    def test_each_hook_follows_the_table(self) -> None:
        for path in HOOKS:
            hook = load(path)
            for stage, status, want in self.rows():
                # Claude Code and Codex read the URL from Mezmo's settings files, not the environment.
                with self.subTest(client=path, stage=stage, status=status), \
                        mock.patch.object(hook, "authorize_url", return_value=URL):
                    answers = replies(stage, status)
                    sent: List[str] = []

                    def http(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
                        sent.append(method)
                        return answers[min(len(sent), len(answers)) - 1]

                    try:
                        decision = hook.authorize({"decision_id": "decision-1"}, http=http, sleep=lambda _: None)
                        got = outcome(stage, len(sent), decision.approved)
                    except hook.HookContractError as error:
                        got = "fail"
                        self.assertIn(f"HTTP {status}", str(error))
                    self.assertEqual(got, want)

    def test_each_sdk_client_follows_the_table(self) -> None:
        for path in SDK_CLIENTS:
            unmet = python_unmet(path)
            if unmet:
                with self.subTest(client=path):
                    self.skipTest(unmet)
                continue
            client = load(path)
            for stage, status, want in self.rows():
                with self.subTest(client=path, stage=stage, status=status):
                    answers = replies(stage, status)
                    sent: List[str] = []

                    async def http(method: str, url: str, payload: Any, timeout: float) -> Tuple[int, Dict[str, Any]]:
                        sent.append(method)
                        return answers[min(len(sent), len(answers)) - 1]

                    async def sleep(_: float) -> None:
                        return None

                    try:
                        decision = asyncio.run(client.authorize({"decision_id": "decision-1"}, http=http, sleep=sleep))
                        got = outcome(stage, len(sent), decision.approved)
                    except client.GovernanceError as error:
                        got = "fail"
                        self.assertIn(f"HTTP {status}", str(error))
                    self.assertEqual(got, want)

    def test_each_typescript_client_follows_the_table(self) -> None:
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        rows = [{"stage": stage, "status": status, "replies": replies(stage, status)} for stage, status, _ in self.rows()]
        wants = {(stage, status): want for stage, status, want in self.rows()}
        for path in TS_CLIENTS:
            with tempfile.TemporaryDirectory() as scratch:
                result = subprocess.run(
                    ["node", "--input-type=module", "-e", TS_RUN, str(REPO / path), json.dumps(rows)],
                    capture_output=True, text=True, cwd=scratch, timeout=120, check=False,
                    env={**os.environ, "HOME": scratch},
                )
            self.assertEqual(result.returncode, 0, result.stderr)
            for run in json.loads(result.stdout):
                with self.subTest(client=path, stage=run["stage"], status=run["status"]):
                    if "error" in run:
                        got = "fail"
                        self.assertIn(f"HTTP {run['status']}", run["error"])
                    else:
                        got = outcome(run["stage"], run["calls"], run["approved"])
                    self.assertEqual(got, wants[(run["stage"], run["status"])])

    def unreadable_rows(self) -> List[Tuple[str, int, str, str]]:
        return [(stage, status, want, body) for stage, status, want in self.rows() if status != 200
                for body in UNREADABLE_BODIES]

    @staticmethod
    def with_body(answers: List[Tuple[int, Any]], body: str) -> List[Tuple[int, Any]]:
        """The replies with each body but the approval's replaced by ``body``."""
        return [(code, reply_body if code == 200 else body) for code, reply_body in answers]

    def test_each_sdk_client_reads_an_unreadable_error_body_as_empty(self) -> None:
        for path in SDK_CLIENTS:
            unmet = python_unmet(path)
            if unmet:
                with self.subTest(client=path):
                    self.skipTest(unmet)
                continue
            client = load(path)
            for stage, status, want, body in self.unreadable_rows():
                with self.subTest(client=path, stage=stage, status=status, body=body):
                    answers = self.with_body(replies(stage, status), body)
                    httpx = fake_httpx(answers)

                    async def sleep(_: float) -> None:
                        return None

                    try:
                        with mock.patch.dict(sys.modules, {"httpx": httpx}):
                            decision = asyncio.run(client.authorize({"decision_id": "decision-1"}, sleep=sleep))
                        got = outcome(stage, httpx.sent, decision.approved)
                    except client.GovernanceError as error:
                        got = "fail"
                        self.assertIn(f"HTTP {status}", str(error))
                    self.assertEqual(got, want)

    def test_each_typescript_client_reads_an_unreadable_error_body_as_empty(self) -> None:
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        cases = self.unreadable_rows()
        rows = [{"stage": stage, "status": status, "replies": self.with_body(replies(stage, status), body)}
                for stage, status, _, body in cases]
        for path in TS_CLIENTS:
            with tempfile.TemporaryDirectory() as scratch:
                result = subprocess.run(
                    ["node", "--input-type=module", "-e", TS_RUN, str(REPO / path), json.dumps(rows)],
                    capture_output=True, text=True, cwd=scratch, timeout=120, check=False,
                    env={**os.environ, "HOME": scratch},
                )
            self.assertEqual(result.returncode, 0, result.stderr)
            for run, (stage, status, want, body) in zip(json.loads(result.stdout), cases):
                with self.subTest(client=path, stage=stage, status=status, body=body):
                    if "error" in run:
                        got = "fail"
                        self.assertIn(f"HTTP {status}", run["error"])
                    else:
                        got = outcome(stage, run["calls"], run["approved"])
                    self.assertEqual(got, want)

    def test_each_ledger_sender_retries_as_the_table_says(self) -> None:
        for path in LEDGERS:
            ledger = load(path)
            for row in TABLE:
                if row["ledger"] is None:
                    continue
                with self.subTest(ledger=path, status=row["status"]):
                    self.assertEqual("retry" if ledger._retryable(row["status"]) else "drop", row["ledger"])


if __name__ == "__main__":
    unittest.main()
