"""The setup doctor, run as a user runs it: a temp HOME, fake agents on PATH."""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Union
from unittest import mock

DOCTOR = Path(__file__).resolve().with_name("doctor.py")
REPO = DOCTOR.parent.parent
# Mezmo setup's files under a temporary HOME, as the plugin tests write them.
sys.path.insert(0, str(REPO / "codex"))
import support_settings  # noqa: E402
CANARY = "canary-key-7f3e9b21"
# The personal access token holds the canary too, so the check that output never holds it covers both keys.
PAT = CANARY + "-pat"
ENOAGENT = {
    "status": 403,
    "code": "ENOAGENT",
    "message": "no agent is registered for these credentials",
}
Answer = Union[tuple, Callable[[dict], tuple]]
# The agents `setup <agent>` sets up (tools/agent_setup.py AGENTS).
SET_UP_AGENTS = ("cursor", "copilot", "antigravity", "opencode", "windsurf", "goose", "droid", "pi")
# The shell settings a run never inherits: each one the doctor reads or redacts.
SHELL_SETTINGS = ("MEZMO_GOVERNANCE_", "MEZMO_LEDGER_", "MEZMO_MCP_", "MEZMO_CODEX_", "MEZMO_SERVICE_KEY", "MEZMO_ACCOUNT")
CONFIG_OVERRIDES = {
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "COPILOT_HOME",
    "GOOSE_PATH_ROOT",
    "XDG_CONFIG_HOME",
    "PI_CODING_AGENT_DIR",
    "FACTORY_HOME_OVERRIDE",
}


class Handler(BaseHTTPRequestHandler):
    server: StubMezmo

    def answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        auth = self.headers.get("Authorization")
        request = {"method": self.command, "path": self.path, "auth": auth, "body": body}
        self.server.requests.append(request)
        kind = "LEDGER" if self.path.startswith("/v1/audit/events") else self.command
        answer = self.server.answers.get((kind, auth is not None), (500, {}))
        status, payload = answer(request) if callable(answer) else answer
        # Bytes go out as they are, for a body that is empty or not JSON.
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = answer
    do_POST = answer

    def log_message(self, *args: Any) -> None:
        pass


class StubMezmo(ThreadingHTTPServer):
    """Answers by (method, has a key); the default is how Mezmo answered live."""

    def __init__(self, answers: dict | None = None) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.requests: list[dict] = []
        self.answers: dict[tuple, Answer] = {
            ("GET", False): (401, {"code": "EAUTH", "message": "Unauthorized"}),
            ("GET", True): (404, {"code": "ENOENT", "message": "workflow not found"}),
            ("POST", True): (200, {"approved": True}),
            # The ledger's answer to an empty batch.
            ("LEDGER", True): (202, {"accepted": 0}),
            **(answers or {}),
        }
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/governance/workflow/authorize"

    @property
    def ledger_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/v1/audit/events"

    @property
    def mcp_url(self) -> str:
        """The MCP URL whose Mezmo API is this stub: a server on this machine serves both."""
        return f"http://127.0.0.1:{self.server_address[1]}/mcp"

    @property
    def api_host(self) -> str:
        return f"127.0.0.1:{self.server_address[1]}"

    def close(self) -> None:
        self.shutdown()
        self.server_close()


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class DoctorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = self.tmp / "home"
        self.bin = self.tmp / "bin"
        self.managed = self.tmp / "managed"
        self.project = self.tmp / "project"
        for folder in (self.home, self.bin, self.managed, self.project):
            folder.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        self.stub = StubMezmo()
        self.addCleanup(self.stub.close)

    def agent(self, binary: str, version_line: str) -> None:
        path = self.bin / binary
        path.write_text(f"#!/bin/sh\necho '{version_line}'\n")
        path.chmod(0o755)

    def fake_codex(self, hooks: list, server: str = "") -> None:
        """A codex whose app-server answers hooks/list with these hooks, as Codex 0.163.0 did live."""
        self.calls = self.tmp / "app-server.jsonl"
        fake = self.bin / "codex"
        fake.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('codex-cli 0.163.0')\n"
            "    sys.exit()\n"
            f"{server}\n"
            f"hooks = {hooks!r}\n"
            "for line in sys.stdin:\n"
            "    message = json.loads(line)\n"
            f"    open({str(self.calls)!r}, 'a').write(json.dumps([sys.argv[1:], message]) + '\\n')\n"
            "    if message.get('id') == 1:\n"
            "        print(json.dumps({'id': 1, 'result': {}}), flush=True)\n"
            "    if message.get('id') == 2:\n"
            "        print(json.dumps({'method': 'remoteControl/status/changed', 'params': {}}), flush=True)\n"
            "        print(json.dumps({'id': 2, 'result': {'data': [{'cwd': '.', 'hooks': hooks}]}}), flush=True)\n"
        )
        fake.chmod(0o755)

    def set_up_mezmo(
        self, governance: bool = False, ledger: bool = True, pat: str | None = PAT, governance_key: str | None = CANARY, host: str = ""
    ) -> None:
        """~/.mezmo as Mezmo setup leaves it, keys in the file store for the stub's API host (or host)."""
        folder = self.home / ".mezmo"
        folder.mkdir(mode=0o700, exist_ok=True)
        # setup <agent> records the MCP URL for each agent it set up; only those follow the saved settings.
        url = f"https://{host.replace('api.', 'mcp.', 1)}/mcp" if host else self.stub.mcp_url
        urls = {agent: url for agent in SET_UP_AGENTS}
        (folder / "config.json").write_text(
            json.dumps({"governance": governance, "ledger": ledger, "key_store": "file", "agent_mcp_urls": urls})
        )
        support_settings.save_key(folder, "pat", pat, host or self.stub.api_host)
        support_settings.save_key(folder, "governance", governance_key, host or self.stub.api_host)

    def write(self, relative: str, content: Any) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content)
        path.write_text(text)
        return path

    def copy_ledger(self, folder: str) -> None:
        """The Ledger files `setup <agent>` copies beside the agent's hook."""
        for source in ("tools/mezmo_agent_ledger.py", "codex/mezmo_ledger_hook.py", "codex/mezmo_settings.py"):
            shutil.copy(REPO / source, self.home / folder)

    def copy_hook(self, adapter: str, relative: str, name: str = "mezmo_governance_hook.py") -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / adapter / name, path)
        if adapter == "codex":
            # The Codex scripts import the settings loader beside them.
            shutil.copy(REPO / "codex" / "mezmo_settings.py", path.parent)
        return path

    def doctor(self, *args: str, **env: str | None) -> subprocess.CompletedProcess[str]:
        base = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(SHELL_SETTINGS)
            and key not in CONFIG_OVERRIDES
            and key.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
        }
        base.update(
            {
                "HOME": str(self.home), "USERPROFILE": str(self.home),
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "NO_PROXY": "*",
                "MEZMO_GOVERNANCE_URL": self.stub.url,
                "MEZMO_GOVERNANCE_TOKEN": CANARY,
                # The Claude Code plugin follows MEZMO_MCP_URL, else production; keep it on the stub.
                "MEZMO_MCP_URL": self.stub.mcp_url,
            }
        )
        for key, value in env.items():
            if value is None:
                base.pop(key, None)
            else:
                base[key] = value
        # The managed settings folder moves into the temp folder, so this machine's own policy stays out.
        runner = (
            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import doctor;"
            " doctor.claude_managed_dir = lambda: Path(sys.argv[2]); sys.exit(doctor.main(sys.argv[3:]))"
        )
        result = subprocess.run(
            [sys.executable, "-c", runner, str(DOCTOR.parent), str(self.managed), *args],
            cwd=self.project,
            env=base,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        return result

    def line(self, result: subprocess.CompletedProcess[str], subject: str) -> str:
        found = [line for line in result.stdout.splitlines() if f"  {subject}:" in line]
        self.assertEqual(len(found), 1, f"{subject!r} in:\n{result.stdout}")
        return found[0]

    def lines(self, result: subprocess.CompletedProcess[str], subject: str) -> list[str]:
        return [line for line in result.stdout.splitlines() if f"  {subject}:" in line]

    def assertStatus(self, result: subprocess.CompletedProcess[str], subject: str, status: str) -> str:
        line = self.line(result, subject)
        self.assertTrue(line.startswith(status + " "), line)
        return line


def check_id_of(group: str, subject: str) -> str:
    """The --check id doctor gives a line (doctor.check_id)."""
    return f"{group}." + re.sub(r"[^a-z0-9]+", "-", subject.lower()).strip("-")


class SettingsTests(DoctorTestCase):
    def test_missing_settings_fail_only_where_an_agent_reads_them(self) -> None:
        # No agent here reads the variables: the Claude Code and Codex plugins use their own setup.
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "info")
        self.assertStatus(result, "MEZMO_GOVERNANCE_TOKEN", "info")
        self.assertStatus(result, "Mezmo", "skip")
        self.assertEqual(self.stub.requests, [])
        # Cursor reads them, so unset is a failure.
        self.agent("cursor-agent", "2026.10.14")
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Cursor read it", self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "FAIL"))
        self.assertStatus(result, "Mezmo", "skip")
        self.assertEqual(self.stub.requests, [])

    def test_an_agent_set_up_by_setup_reads_no_variable(self) -> None:
        # setup cursor put the Ledger adapter beside the hook and saved settings: the hook reads those.
        self.agent("cursor-agent", "2026.10.14")
        self.set_up_mezmo()
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        self.copy_ledger(".cursor/hooks")
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "info")
        self.assertIn("Cursor reads the settings setup saved", line)

    def test_a_ledger_file_missing_beside_the_hook_fails(self) -> None:
        # The hook can't import the Ledger adapter without the files setup copied with it, so it reads the variables
        # and blocks every call, while the doctor said Cursor reads the saved settings.
        for name in ("mezmo_agent_ledger.py", "mezmo_ledger_hook.py", "mezmo_settings.py"):
            with self.subTest(missing=name):
                self.setUp()
                self.agent("cursor-agent", "2026.10.14")
                self.set_up_mezmo()
                self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
                self.copy_ledger(".cursor/hooks")
                (self.home / ".cursor/hooks" / name).unlink()
                result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(name, self.assertStatus(result, "Cursor Ledger files", "FAIL"))
                self.assertIn("setup cursor", result.stdout)
                self.assertNotIn("reads the settings setup saved", result.stdout)

    def test_a_saved_setup_with_no_key_to_send_fails_as_the_hook_blocks(self) -> None:
        # Governance on and no personal access token saved: Droid's hook blocks every call, naming the missing
        # token (tools/test_agent_ledger.py test_a_missing_saved_key_blocks_when_governance_is_on). The doctor
        # resolves the key the same way and fails with the hook's words, never an ok (sd:13342 round 10).
        self.agent("droid", "0.244.0")
        self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
        self.copy_ledger(".factory/hooks")
        self.set_up_mezmo(governance=True, pat=None, governance_key=None)
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "Droid saved settings", "FAIL")
        self.assertIn("no personal access token is saved", line)
        self.assertIn("blocks every call", line)
        self.assertEqual(result.returncode, 1, result.stdout)
        sys.path.insert(0, str(REPO / "tools"))
        sys.path.insert(0, str(REPO / "codex"))
        import mezmo_agent_ledger
        import mezmo_settings

        env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_")}
        with mock.patch.dict(os.environ, {**env, "HOME": str(self.home), "USERPROFILE": str(self.home)}, clear=True), \
                contextlib.redirect_stderr(io.StringIO()):
            mezmo_settings._cached_key.cache_clear()
            with self.assertRaises(mezmo_settings.SettingsError) as hook:
                mezmo_agent_ledger.governance_authorization("droid")
        self.assertIn(str(hook.exception), line)
        self.assertNotIn(CANARY, result.stdout)
        # With the token saved, the same setup passes this check.
        self.set_up_mezmo(governance=True)
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        self.assertFalse(self.lines(result, "Droid saved settings"), result.stdout)

    def test_a_smoke_filtered_run_fails_on_the_saved_settings_it_runs_with(self) -> None:
        # Round 13: `--check smoke.droid-smoke` passed while settings.droid-saved-settings FAILed: the smoke gives
        # the hook a key of its own, and the hook Droid runs blocks every call. Missing key, unreadable config.
        for case in ("missing key", "unreadable config"):
            with self.subTest(case=case):
                self.setUp()
                self.agent("droid", "0.244.0")
                command = 'python3 "$HOME/.factory/hooks/mezmo_governance_hook.py" || exit 2'
                self.write(".factory/hooks.json",
                           {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
                self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
                self.copy_ledger(".factory/hooks")
                self.set_up_mezmo(governance=True, pat=None, governance_key=None)
                if case == "unreadable config":
                    (self.home / ".mezmo" / "config.json").write_text("{")
                full = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
                subject = "Droid saved settings" if case == "missing key" else "saved settings"
                self.assertStatus(full, subject, "FAIL")
                result = self.doctor("--check", "smoke.droid-smoke", MEZMO_GOVERNANCE_URL=None,
                                     MEZMO_GOVERNANCE_TOKEN=None)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(check_id_of("settings", subject), result.stdout)

    def test_an_agent_another_setup_left_alone_reads_the_variables(self) -> None:
        # setup copilot ran, setup cursor never did: Cursor's hook reads the variables, as before setup, so their
        # absence is Cursor's failure, and so for OpenCode's plugin (sd:13342 round 7).
        self.agent("cursor-agent", "2026.10.14")
        self.agent("opencode", "opencode v2.5.1")
        shutil.copytree(REPO / "opencode", self.home / ".config/opencode/mezmo-governance")
        self.set_up_mezmo()
        config = self.home / ".mezmo" / "config.json"
        saved = json.loads(config.read_text())
        config.write_text(json.dumps({**saved, "agent_mcp_urls": {"copilot": saved["agent_mcp_urls"]["copilot"]}}))
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        self.copy_ledger(".cursor/hooks")
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "FAIL")
        self.assertIn("Cursor", line)
        self.assertIn("OpenCode", line)
        self.assertNotIn("follows the settings setup saved", result.stdout)

    def test_one_variable_set_means_the_hook_reads_both(self) -> None:
        # The hook reads the variables once either is set (mezmo_agent_ledger.saved_settings): the missing token
        # is a failure, not saved settings.
        self.agent("cursor-agent", "2026.10.14")
        self.set_up_mezmo()
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        self.copy_ledger(".cursor/hooks")
        result = self.doctor(MEZMO_GOVERNANCE_URL=self.stub.url, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "MEZMO_GOVERNANCE_TOKEN", "FAIL")
        self.assertIn("Cursor read it", line)
        self.assertNotIn("reads the settings setup saved", result.stdout)

    def test_http_is_refused_except_for_a_local_mock(self) -> None:
        cases = [
            ("http://api.example.test/governance/workflow/authorize", "FAIL"),
            ("ftp://api.example.test/authorize", "FAIL"),
            # A URL urlparse cannot read, or whose port it cannot read, is a FAIL line, not a traceback.
            ("https://[::1/governance/workflow/authorize", "FAIL"),
            ("https://api.example.test:99999/governance/workflow/authorize", "FAIL"),
            (f"https://127.0.0.1:{closed_port()}/governance/workflow/authorize", "ok"),
            (self.stub.url, "ok"),
        ]
        for url, status in cases:
            with self.subTest(url=url):
                result = self.doctor(MEZMO_GOVERNANCE_URL=url)
                self.assertStatus(result, "MEZMO_GOVERNANCE_URL", status)
                self.assertNotIn("Traceback", result.stderr)

    def test_no_message_shows_a_password_from_a_mistyped_url(self) -> None:
        # With a slash missing the user and password are in the path; a value that is no URL can hold anything.
        sys.path.insert(0, str(DOCTOR.parent))
        import doctor
        import mezmo_setup

        for shown in (doctor.shown_url, doctor.codex_settings.shown_url, mezmo_setup.shown_url):
            for url in ("https:/user:CANARY@api.example.test/x", "user:CANARY@api.example.test/x",
                        str({"url": "https://user:CANARY@api.example.test/x"})):
                with self.subTest(shown=shown.__module__, url=url):
                    self.assertNotIn("CANARY", shown(url))
            self.assertEqual(shown("https://user:CANARY@api.example.test/x?k=CANARY"), "https://api.example.test/x")

    def test_a_url_that_cannot_be_read_is_named_not_raised(self) -> None:
        # sd:12822: urlparse raises ValueError on an unclosed IPv6 bracket, and .port on a bad port.
        sys.path.insert(0, str(DOCTOR.parent))
        import doctor

        for url in ("https://[::1/x", "https://]x/", "https://api.example.test:99999/x", "https://h:abc/x"):
            with self.subTest(url=url):
                self.assertEqual(doctor.url_problem(url), doctor.URL_UNREADABLE)
                self.assertEqual(doctor.shown_url(url), doctor.UNREADABLE_SHOWN)
                self.assertFalse(doctor.local_url(url))

    def test_seconds_follow_the_hook_rules(self) -> None:
        cases = [
            ({"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "nan"}, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS", "FAIL"),
            ({"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "-1"}, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS", "FAIL"),
            ({"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "900"}, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS", "warn"),
            ({"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "120"}, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS", "ok"),
            ({"MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "0.1"}, "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS", "warn"),
            ({"MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "x"}, "MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS", "FAIL"),
        ]
        for env, subject, status in cases:
            with self.subTest(env=env):
                result = self.doctor(**env)
                self.assertStatus(result, subject, status)
                self.assertEqual(result.returncode, 1 if status == "FAIL" else 0, result.stdout)


class SelectionTests(DoctorTestCase):
    """--check, --list-checks, --json and the exit rule."""

    def test_list_checks_names_every_group_in_run_order(self) -> None:
        result = self.doctor("--list-checks")
        self.assertEqual(result.returncode, 0, result.stderr)
        groups = [line.split()[0] for line in result.stdout.splitlines()]
        self.assertEqual(groups[:3], ["settings", "mezmo", "claude-code"])
        self.assertEqual(groups[-3:], ["smoke", "forms", "libraries"])
        self.assertEqual(self.stub.requests, [])

    def test_check_shows_only_that_group(self) -> None:
        result = self.doctor("--check", "settings")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "ok")
        self.assertEqual(self.lines(result, "libraries"), [])
        self.assertEqual(self.lines(result, "Codex"), [])
        # Mezmo is not asked when no mezmo line is wanted.
        self.assertEqual(self.stub.requests, [])

    def test_check_takes_a_line_id(self) -> None:
        result = self.doctor("--check", "settings.mezmo-governance-token")
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()], ["ok    MEZMO_GOVERNANCE_TOKEN"])

    def test_a_check_that_ran_nothing_shows_as_skip(self) -> None:
        result = self.doctor("--check", "codex.no-such-line", "--check", "forms")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "no-such-line", "skip")
        self.assertStatus(result, "forms", "skip")

    def test_unknown_or_loose_check_names_are_refused(self) -> None:
        for value in ("nope", "cod", "Codex", "codex.", "codex.Codex Hooks", "codex.codex hooks", ""):
            with self.subTest(value=value):
                result = self.doctor("--check", value)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("--list-checks", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_exit_counts_only_the_checks_shown(self) -> None:
        bad = {"MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "nan"}
        self.assertEqual(self.doctor(**bad).returncode, 1)
        self.assertEqual(self.doctor("--check", "settings", **bad).returncode, 1)
        # warn and skip pass.
        result = self.doctor("--check", "libraries", "--check", "codex", **bad)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Codex", "skip")

    def test_json_gives_each_line_its_id(self) -> None:
        result = self.doctor("--json", MEZMO_GOVERNANCE_TIMEOUT_SECONDS="nan")
        self.assertEqual(result.returncode, 1, result.stdout)
        data = json.loads(result.stdout)
        self.assertFalse(data["ok"])
        ids = {check["id"]: check for check in data["checks"]}
        self.assertEqual(ids["settings.mezmo-governance-timeout-seconds"]["status"], "fail")
        self.assertEqual(ids["codex.codex"]["status"], "skip")
        self.assertEqual(ids["libraries.libraries"]["group"], "libraries")
        self.assertEqual(set(data["checks"][0]), {"id", "group", "status", "subject", "agent", "detail", "fix"})

    def test_json_with_check_passes(self) -> None:
        data = json.loads(self.doctor("--json", "--check", "mezmo").stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["checks"])
        self.assertEqual({check["group"] for check in data["checks"]}, {"mezmo"})

    def test_a_bare_run_prints_no_ids(self) -> None:
        result = self.doctor()
        self.assertNotIn("settings.", result.stdout)
        self.assertTrue(all(line[:4].strip() in {"ok", "warn", "FAIL", "skip", "info"} for line in result.stdout.splitlines()))


class HiddenPrerequisiteTests(DoctorTestCase):
    """A --check whose target an earlier, hidden FAIL stopped fails; it never passes as skip."""

    def assertBlocked(self, result: subprocess.CompletedProcess[str], subject: str, cause: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(cause, self.assertStatus(result, subject, "FAIL"))

    def doctor(self, *args: str, **env: str | None) -> subprocess.CompletedProcess[str]:
        # Gemini CLI reads the shell's settings, so an unset one FAILs, as it does where such an agent is installed.
        self.agent("gemini", "0.64.0")
        return super().doctor(*args, **env)

    def test_mezmo_group_after_failed_settings(self) -> None:
        result = self.doctor("--check", "mezmo", MEZMO_GOVERNANCE_URL=None)
        self.assertBlocked(result, "mezmo", "settings.mezmo-governance-url")

    def test_mezmo_id_after_failed_settings(self) -> None:
        result = self.doctor("--check", "mezmo.mezmo-url", MEZMO_GOVERNANCE_URL=None)
        self.assertBlocked(result, "mezmo-url", "settings.mezmo-governance-url")

    def test_mezmo_token_after_an_unreached_url(self) -> None:
        url = f"http://127.0.0.1:{closed_port()}/governance/workflow/authorize"
        for check in ("mezmo.mezmo-token", "mezmo.mezmo-agent"):
            with self.subTest(check=check):
                result = self.doctor("--check", check, "--probe", MEZMO_GOVERNANCE_URL=url)
                self.assertBlocked(result, check.split(".")[1], "mezmo.mezmo-url")

    def test_mezmo_agent_after_a_rejected_token(self) -> None:
        self.stub.answers[("GET", True)] = (401, {"code": "EAUTH", "message": "Unauthorized"})
        result = self.doctor("--check", "mezmo.mezmo-agent", "--probe")
        self.assertBlocked(result, "mezmo-agent", "mezmo.mezmo-token")

    def test_agent_and_smoke_ids_after_a_failed_install(self) -> None:
        self.agent("goose", " 1.54.0")
        (self.home / ".agents/plugins/mezmo-governance").mkdir(parents=True)
        for check, subject in (("goose.goose-hook-copy", "goose-hook-copy"), ("smoke.goose-smoke", "goose-smoke")):
            with self.subTest(check=check):
                result = self.doctor("--check", check)
                self.assertBlocked(result, subject, "goose.goose-plugin")

    def test_json_names_the_cause(self) -> None:
        # One status per id: the FAIL that names the cause replaces the skip the stopped check printed.
        data = json.loads(self.doctor("--check", "mezmo", "--json", MEZMO_GOVERNANCE_URL=None).stdout)
        self.assertFalse(data["ok"])
        self.assertEqual([(check["id"], check["status"]) for check in data["checks"]], [("mezmo.mezmo", "fail")])
        self.assertIn("settings.mezmo-governance-url", data["checks"][0]["detail"])

    def test_a_shown_prerequisite_fail_still_fails_the_target(self) -> None:
        # The cause is itself asked for, so --check does not hide it; the target must not read as skip.
        url = f"http://127.0.0.1:{closed_port()}/governance/workflow/authorize"
        result = self.doctor("--check", "mezmo.mezmo-url", "--check", "mezmo.mezmo-agent", "--probe", "--json", MEZMO_GOVERNANCE_URL=url)
        status = {check["id"]: check["status"] for check in json.loads(result.stdout)["checks"]}
        self.assertEqual(status, {"mezmo.mezmo-url": "fail", "mezmo.mezmo-agent": "fail"})
        result = self.doctor("--check", "settings", "--check", "mezmo", "--json", MEZMO_GOVERNANCE_URL=None)
        groups = {check["group"] for check in json.loads(result.stdout)["checks"] if check["status"] == "fail"}
        self.assertEqual(groups, {"settings", "mezmo"})

    def test_smoke_group_fails_when_one_agents_smoke_was_stopped(self) -> None:
        # Cursor's smoke runs and passes; Goose's never runs, because its install failed.
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.cursor/hooks/mezmo_governance_hook.py}"'
        self.write(".cursor/hooks.json", {"version": 1, "hooks": {"preToolUse": [{"command": command, "failClosed": True}]}})
        self.assertEqual(self.doctor("--check", "smoke").returncode, 0)
        self.agent("goose", " 1.54.0")
        (self.home / ".agents/plugins/mezmo-governance").mkdir(parents=True)
        result = self.doctor("--check", "smoke")
        self.assertStatus(result, "Cursor smoke", "ok")
        self.assertBlocked(result, "smoke", "goose.goose-plugin")

    def test_an_agent_with_no_smoke_test_never_fails_a_passing_smoke_run(self) -> None:
        # Cursor's smoke runs and passes; Pi and OpenCode have no smoke, so their failed installs stopped none.
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.cursor/hooks/mezmo_governance_hook.py}"'
        self.write(".cursor/hooks.json", {"version": 1, "hooks": {"preToolUse": [{"command": command, "failClosed": True}]}})
        self.agent("pi", "1.3.0")
        (self.home / ".pi/agent/extensions/mezmo-governance").mkdir(parents=True)
        self.agent("opencode", "opencode 1.19.0")
        self.write(".config/opencode/plugins/mezmo-governance.ts", "")
        full = self.doctor()
        self.assertTrue(self.lines(full, "Pi extension")[0].startswith("FAIL"), full.stdout)
        self.assertTrue(self.lines(full, "OpenCode plugin")[0].startswith("FAIL"), full.stdout)
        result = self.doctor("--check", "smoke")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Cursor smoke", "ok")
        self.assertEqual(self.lines(result, "smoke"), [])
        # With no smoke at all, their failures stopped no smoke either: nothing ran, so a skip.
        (self.home / ".cursor/hooks.json").unlink()
        result = self.doctor("--check", "smoke")
        self.assertIn("no such check ran", self.assertStatus(result, "smoke", "skip"))

    def test_smoke_group_warns_when_a_warning_kept_one_agents_smoke_from_running(self) -> None:
        # Droid's smoke runs and passes; Cursor's never runs, because its config could not be read.
        self.agent("droid", "0.244.0")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}" || exit 2'
        self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
        self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.write(".cursor/hooks.json", "{not json")

        result = self.doctor("--check", "smoke")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Droid smoke", "ok")
        self.assertIn("cursor.cursor warned first", self.assertStatus(result, "smoke", "warn"))
        # An agent without the plugin has nothing to smoke: its warning stopped nothing.
        (self.home / ".cursor/hooks.json").unlink()
        result = self.doctor("--check", "smoke")
        self.assertEqual(self.lines(result, "smoke"), [])

    def test_a_hidden_warning_that_stopped_the_target_is_named(self) -> None:
        # An unreadable config is a warn in a full run, so it passes here too, but it shows.
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.write(".cursor/hooks.json", "{not json")
        self.assertTrue(self.lines(self.doctor(), "Cursor")[1].startswith("warn"))
        result = self.doctor("--check", "cursor.cursor-hook")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("cursor.cursor warned first", self.assertStatus(result, "cursor-hook", "warn"))

    def test_a_smoke_id_fails_when_the_shell_gives_its_hook_no_key(self) -> None:
        # Copilot's hook reads the shell's settings: with them unset it runs with no key, and the settings
        # FAIL names it. The smoke gives the hook a key of its own and passes, so a targeted smoke fails
        # as the full report does, naming that FAIL.
        self.agent("copilot", "GitHub Copilot CLI 1.0.95.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        good = json.loads((REPO / "copilot/hooks.example.json").read_text())["hooks"]["preToolUse"][0]
        self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [good]}})
        no_shell = {"MEZMO_GOVERNANCE_URL": None, "MEZMO_GOVERNANCE_TOKEN": None}
        full = self.doctor(**no_shell)
        self.assertIn("Copilot CLI", self.assertStatus(full, "MEZMO_GOVERNANCE_TOKEN", "FAIL"))
        self.assertStatus(full, "Copilot CLI smoke", "ok")
        for check, subject in (("smoke.copilot-cli-smoke", "copilot-cli-smoke"), ("smoke", "smoke")):
            with self.subTest(check=check):
                result = self.doctor("--check", check, **no_shell)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("settings.mezmo-governance-url", self.assertStatus(result, subject, "FAIL"))
        # With the settings in the shell the same smoke passes.
        result = self.doctor("--check", "smoke.copilot-cli-smoke")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Copilot CLI smoke", "ok")

    def test_a_smoke_id_fails_when_the_shell_gives_its_hook_a_bad_url(self) -> None:
        # The smoke points the hook at a URL of its own; the hook the agent runs reads the shell's,
        # which the settings FAIL refuses. A targeted smoke fails as the full report does.
        self.agent("copilot", "GitHub Copilot CLI 1.0.95.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        good = json.loads((REPO / "copilot/hooks.example.json").read_text())["hooks"]["preToolUse"][0]
        self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [good]}})
        bad = {"MEZMO_GOVERNANCE_URL": "http://governance.example.test/authorize"}
        full = self.doctor(**bad)
        self.assertStatus(full, "MEZMO_GOVERNANCE_URL", "FAIL")
        self.assertStatus(full, "Copilot CLI smoke", "ok")
        for check, subject in (("smoke.copilot-cli-smoke", "copilot-cli-smoke"), ("smoke", "smoke")):
            with self.subTest(check=check):
                result = self.doctor("--check", check, **bad)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("settings.mezmo-governance-url", self.assertStatus(result, subject, "FAIL"))

    def test_a_blocked_check_names_only_the_failures_that_stopped_it(self) -> None:
        # A bad timeout fails the settings but does not stop the Mezmo check; the missing URL does.
        result = self.doctor("--check", "mezmo", MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TIMEOUT_SECONDS="nan")
        line = self.assertStatus(result, "mezmo", "FAIL")
        self.assertIn("settings.mezmo-governance-url failed first", line)
        self.assertNotIn("timeout", line)

    def test_an_unrelated_hidden_fail_does_not_block(self) -> None:
        self.agent("goose", " 1.54.0")
        (self.home / ".agents/plugins/mezmo-governance").mkdir(parents=True)
        for check in ("mezmo", "settings", "codex.no-such-line"):
            with self.subTest(check=check):
                self.assertEqual(self.doctor("--check", check).returncode, 0)


def isolated_report(checks: tuple = (), as_json: bool = True) -> Any:
    """A doctor.Report built in this process, but with an empty HOME and no Mezmo key from the shell.

    Report() reads the token as the hooks do, and with setup codex run that reaches the
    developer's keychain or secret tool; a test has no business there.
    """
    sys.path.insert(0, str(DOCTOR.parent))
    import doctor

    home = tempfile.mkdtemp()
    try:
        shell = {key: value for key, value in os.environ.items() if not key.startswith(SHELL_SETTINGS)}
        with mock.patch.dict(os.environ, {**shell, "HOME": home, "USERPROFILE": home}, clear=True):
            return doctor.Report(checks, as_json=as_json)
    finally:
        shutil.rmtree(home)


class StoppedOrderTests(unittest.TestCase):
    """finish() blames only a FAIL recorded before the skip that says it was stopped."""

    def finish(self, fail_first: bool) -> list:
        report = isolated_report(("mezmo",))
        steps = [("settings", "FAIL", {}), ("mezmo", "skip", {"stopped": True})]
        for group, status, extra in steps if fail_first else steps[::-1]:
            report.group = group
            report.line(status, "Mezmo" if group == "mezmo" else "MEZMO_GOVERNANCE_URL", "detail", **extra)
        report.finish(())
        return [(check["id"], check["status"]) for check in report.results]

    def test_a_fail_before_the_stopped_skip_is_its_cause(self) -> None:
        self.assertEqual(self.finish(True), [("mezmo.mezmo", "FAIL")])

    def test_a_fail_after_the_stopped_skip_is_not(self) -> None:
        self.assertEqual(self.finish(False), [("mezmo.mezmo", "skip")])


class ReportJsonTests(unittest.TestCase):
    def test_json_fields_are_redacted(self) -> None:
        report = isolated_report()
        report.secrets = [CANARY]
        report.group = "mezmo"
        report.line("FAIL", "Mezmo key", f"saw {CANARY}", f"drop {CANARY}\nnow")
        self.assertNotIn(CANARY, json.dumps(report.results))
        self.assertEqual(report.results[0]["id"], "mezmo.mezmo-key")
        self.assertEqual(report.results[0]["fix"], "drop <redacted>\nnow")

    def test_a_key_echoed_json_escaped_or_url_encoded_is_redacted(self) -> None:
        # A reply body that quotes the key as JSON or a URL shows it escaped, not as typed.
        import urllib.parse
        key = 'doc"tor\\canary-91 x'
        report = isolated_report()
        report.secret(key)
        for form in (json.dumps(key)[1:-1], urllib.parse.quote_plus(key), urllib.parse.quote(key, safe="")):
            with self.subTest(form=form):
                self.assertEqual(report.redact(f"saw {form}."), "saw <redacted>.")

    def test_a_key_that_is_a_check_name_keeps_the_check_id(self) -> None:
        # A key typed as "Mezmo" redacts the text, but --check mezmo.mezmo-token still shows its FAIL.
        report = isolated_report(("mezmo.mezmo-token",))
        report.secret("Mezmo")
        report.group = "mezmo"
        report.line("FAIL", "Mezmo token", "Mezmo refused the key", "set another key")
        report.verdict("FAIL", "Mezmo token", "Mezmo refused the key")
        self.assertEqual([(check["id"], check["subject"]) for check in report.results],
                         [("mezmo.mezmo-token", "<redacted> token")])
        self.assertTrue(report.failed)


class MezmoTests(DoctorTestCase):
    def test_a_good_setup_without_agents_passes(self) -> None:
        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Mezmo URL", "ok")
        self.assertStatus(result, "Mezmo token", "ok")
        self.assertIn("--probe", self.assertStatus(result, "Mezmo agent", "warn"))
        for name in ("Claude Code", "Codex", "Cursor", "Gemini CLI", "Copilot CLI", "Goose", "OpenCode", "Pi"):
            self.assertStatus(result, name, "skip")
        self.assertIn("examples/check.sh", self.assertStatus(result, "libraries", "skip"))

    def test_without_probe_no_call_reaches_the_authorize_endpoint(self) -> None:
        self.doctor()

        self.assertEqual([request["method"] for request in self.stub.requests], ["GET", "GET"])
        self.assertIsNone(self.stub.requests[0]["auth"])
        self.assertEqual(self.stub.requests[1]["auth"], f"Token {CANARY}")
        self.assertIn("decision_id=", self.stub.requests[1]["path"])

    def test_a_url_that_answers_404_without_a_key_is_not_the_endpoint(self) -> None:
        self.stub.answers[("GET", False)] = (404, {"code": "ENOENT", "message": "Not Found"})

        result = self.doctor()

        self.assertEqual(result.returncode, 1)
        self.assertIn("not 401", self.assertStatus(result, "Mezmo URL", "FAIL"))
        self.assertEqual(self.lines(result, "Mezmo token"), [])

    def test_unreachable_mezmo_fails(self) -> None:
        url = f"http://127.0.0.1:{closed_port()}/governance/workflow/authorize"

        result = self.doctor(MEZMO_GOVERNANCE_URL=url)

        self.assertEqual(result.returncode, 1)
        self.assertIn("not reached", self.assertStatus(result, "Mezmo URL", "FAIL"))

    def test_a_rejected_key_fails_with_mezmo_code(self) -> None:
        self.stub.answers[("GET", True)] = (401, {"code": "EAUTH", "message": "Unauthorized"})

        result = self.doctor()

        self.assertEqual(result.returncode, 1)
        line = self.assertStatus(result, "Mezmo token", "FAIL")
        self.assertIn("HTTP 401 EAUTH: Unauthorized", line)
        self.assertIn("fresh token", line)
        self.assertIn("service account has Governance permissions", line)

    def test_probe_names_epolicyunassigned_and_its_fix(self) -> None:
        unassigned = {"status": 403, "code": "EPOLICYUNASSIGNED", "message": "this agent has no policy assigned"}
        self.stub.answers[("POST", True)] = (403, unassigned)

        result = self.doctor("--probe")

        self.assertEqual(result.returncode, 1)
        line = self.assertStatus(result, "Mezmo agent", "FAIL")
        self.assertIn("HTTP 403 EPOLICYUNASSIGNED: this agent has no policy assigned", line)
        self.assertIn("assign a policy to the agent", line)

    def test_probe_names_enoagent_and_its_fix(self) -> None:
        self.stub.answers[("POST", True)] = (403, ENOAGENT)

        result = self.doctor("--probe")

        self.assertEqual(result.returncode, 1)
        line = self.assertStatus(result, "Mezmo agent", "FAIL")
        self.assertIn("HTTP 403 ENOAGENT: no agent is registered for these credentials", line)
        self.assertIn("register an agent", line)

    def test_probe_sends_the_hook_request_for_doctor_probe(self) -> None:
        result = self.doctor("--probe")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("approved", self.assertStatus(result, "Mezmo agent", "ok"))
        post = self.stub.requests[-1]
        self.assertEqual(post["method"], "POST")
        self.assertEqual(post["auth"], f"Token {CANARY}")
        self.assertEqual(
            set(post["body"]), {"version", "decision_id", "request_id", "scope", "origin", "items"}
        )
        item = post["body"]["items"][0]
        self.assertEqual((item["tool_namespace"], item["tool_name"], item["arguments"]), ("doctor", "probe", {}))

    def test_probe_asks_for_a_poll_answer(self) -> None:
        # Without response_type=poll, Mezmo holds the probe open for a person.
        self.doctor("--probe")

        post = self.stub.requests[-1]
        self.assertEqual(post["method"], "POST")
        self.assertEqual(post["path"], "/governance/workflow/authorize?response_type=poll")

    def test_a_probe_held_for_a_person_warns(self) -> None:
        self.stub.answers[("POST", True)] = (207, {"approved": False, "reason": "sent for approval"})

        result = self.doctor("--probe")

        self.assertEqual(result.returncode, 0, result.stdout)
        line = self.assertStatus(result, "Mezmo agent", "warn")
        self.assertIn("waits for a person", line)
        self.assertIn("doctor:probe", line)

    def test_a_207_without_the_waiting_answer_fails(self) -> None:
        # Mezmo's 207 says approved: false; an empty or other body is not Mezmo's answer.
        for body in (b"", {}, {"approved": True}, b"<html>proxy</html>"):
            with self.subTest(body=body):
                self.stub.answers[("POST", True)] = (207, body)
                result = self.doctor("--probe")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                line = self.assertStatus(result, "Mezmo agent", "FAIL")
                # A body that isn't JSON fails in the hook's own parser, before the status is read.
                self.assertIn("invalid JSON" if body == b"<html>proxy</html>" else "HTTP 207", line)

    def test_two_probes_open_two_decisions(self) -> None:
        self.doctor("--probe")
        self.doctor("--probe")

        ids = [request["body"]["decision_id"] for request in self.stub.requests if request["method"] == "POST"]
        self.assertEqual(len(set(ids)), 2)

    def test_probe_rejected_body_names_einval(self) -> None:
        self.stub.answers[("POST", True)] = (400, {"code": "EINVAL", "message": "Bad Request"})

        result = self.doctor("--probe")

        self.assertIn("update these plugins", self.assertStatus(result, "Mezmo agent", "FAIL"))

    def test_the_key_never_appears_even_when_mezmo_echoes_it(self) -> None:
        def echo(request: dict) -> tuple:
            return 403, {"code": "EKEY", "message": f"bad {request['auth']}"}

        self.stub.answers[("POST", True)] = echo
        result = self.doctor("--probe")  # doctor() asserts the canary is absent

        self.assertIn("<redacted>", self.assertStatus(result, "Mezmo agent", "FAIL"))

    def test_json_output_redacts_the_key_too(self) -> None:
        def echo(request: dict) -> tuple:
            return 403, {"code": "EKEY", "message": f"bad {request['auth']}"}

        self.stub.answers[("POST", True)] = echo
        result = self.doctor("--probe", "--json")  # doctor() asserts the canary is absent

        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(report["schema"], 1)
        self.assertFalse(report["ok"])
        agent = [check for check in report["checks"] if check["subject"] == "Mezmo agent"]
        self.assertEqual(len(agent), 1, report)
        self.assertEqual(agent[0]["status"], "fail")
        self.assertIsNone(agent[0]["agent"])
        self.assertIn("<redacted>", agent[0]["detail"])

    def test_a_key_in_a_nested_reply_value_never_appears(self) -> None:
        # Report.failure redacts a body's top-level strings only: a nested value must never reach a line.
        def echo(request: dict) -> tuple:
            return 403, {"code": {"auth": request["auth"]}, "message": [request["auth"]],
                         "details": {"header": {"auth": request["auth"]}}}

        # POST first: once the token check (GET) fails, the doctor sends no test call.
        for method, subject in (("POST", "Mezmo agent"), ("GET", "Mezmo token")):
            self.stub.answers[(method, True)] = echo
            for flags in ((), ("--json",)):
                with self.subTest(method=method, flags=flags):
                    result = self.doctor("--probe", *flags)  # doctor() asserts the canary is absent
                    self.assertNotIn(CANARY, result.stdout + result.stderr)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("HTTP 403", result.stdout)
                    if not flags:
                        self.assertIn("HTTP 403", self.assertStatus(result, subject, "FAIL"))

    def test_json_output_has_the_same_checks_as_the_text(self) -> None:
        text = self.doctor()
        report = json.loads(self.doctor("--json").stdout)
        self.assertEqual(set(report), {"schema", "ok", "checks"})
        self.assertEqual(report["ok"], text.returncode == 0)
        self.assertEqual(len(report["checks"]), len(text.stdout.splitlines()))
        for check, line in zip(report["checks"], text.stdout.splitlines()):
            self.assertLessEqual({"status", "subject", "agent", "detail", "fix"}, set(check))
            self.assertIn(check["status"], {"ok", "warn", "fail", "skip", "info"})
            self.assertTrue(line.lower().startswith(check["status"] + " "), line)
            self.assertIn(f"  {check['subject']}: {check['detail']}", line)

    def test_a_bearer_key_is_redacted_without_its_prefix_too(self) -> None:
        self.stub.answers[("GET", True)] = lambda request: (
            401,
            {"code": "EAUTH", "message": request["auth"].split()[-1]},
        )

        result = self.doctor(MEZMO_GOVERNANCE_TOKEN=f"Bearer {CANARY}")

        self.assertIn("<redacted>", self.assertStatus(result, "Mezmo token", "FAIL"))

    def test_a_key_echoed_across_the_cut_leaves_no_prefix(self) -> None:
        # Mezmo's message is cut at 200 characters; the key it echoes starts just before the cut.
        self.stub.answers[("GET", True)] = (401, {"code": "EAUTH", "message": "a " * 97 + CANARY})

        result = self.doctor()

        line = self.assertStatus(result, "Mezmo token", "FAIL")
        self.assertNotIn(CANARY[:4], line)
        self.assertIn("<redac", line)

    def test_a_short_piece_of_a_pasted_key_redacts_no_words(self) -> None:
        # A paste with a stray newline: "Code" alone is no secret, and a check named Claude Code keeps its name.
        result = self.doctor("--json", MEZMO_GOVERNANCE_TOKEN=f"{CANARY}\nCode")

        ids = {check["id"]: check["subject"] for check in json.loads(result.stdout)["checks"]}
        self.assertEqual(ids.get("claude-code.claude-code"), "Claude Code", ids)

    def test_no_key_in_the_developers_shell_reaches_a_run(self) -> None:
        with mock.patch.dict(os.environ, {"MEZMO_MCP_KEY": "skip", "MEZMO_SERVICE_KEY": "Mezmo"}):
            result = self.doctor()

        self.assertNotIn("<redacted>", result.stdout)


CLAUDE_SETTINGS_HOOK = {
    "type": "command",
    "command": 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.claude/hooks/mezmo_governance_hook.py}"',
    "timeout": 600,
    "onFailure": "block",
}


class ClaudeCodeTests(DoctorTestCase):
    def install_settings(self, handler: dict | None = None) -> None:
        self.write(".claude/settings.json", {"hooks": {"PreToolUse": [{"hooks": [handler or CLAUDE_SETTINGS_HOOK]}]}})
        # A settings install from before the plugin, whose script had AGENT = "claude_code" as the plugin's has.
        self.copy_claude_hook(".claude/hooks/mezmo_governance_hook.py")

    def copy_claude_hook(self, relative: str) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / "claude-code" / "scripts" / "governance_hook.py", path)
        # The hook imports the settings loader beside it.
        shutil.copy(REPO / "claude-code" / "scripts" / "mezmo_settings.py", path.parent)
        return path

    def install_plugin(self, enabled: bool = True, name: str = "mezmo") -> Path:
        folder = self.home / f".claude/plugins/cache/mezmo/{name}/0.2.0"
        shutil.copytree(REPO / "claude-code", folder, dirs_exist_ok=True)
        self.write(
            ".claude/plugins/installed_plugins.json",
            {"version": 2, "plugins": {f"{name}@mezmo": [{"scope": "user", "installPath": str(folder)}]}},
        )
        self.write(".claude/settings.json", {"enabledPlugins": {f"{name}@mezmo": enabled}})
        return folder

    def fake_claude(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")

    def test_the_plugins_governance_follows_mezmo_setup(self) -> None:
        # governance_hook.py asks Mezmo only while /mezmo:setup has governance on; off is the default.
        cases = [
            (None, {}, "warn", "Claude Code Mezmo", "not set up"),
            ({}, {}, "info", "Claude Code governance", "off (the default)"),
            ({"governance": True}, {}, "ok", "Claude Code governance", f"on, with a service token saved for {self.stub.api_host}"),
            ({"governance": True, "governance_key": None}, {}, "ok", "Claude Code governance",
             f"on, with the personal access token saved for {self.stub.api_host}"),
            ({"governance": True, "pat": None, "governance_key": None}, {}, "FAIL", "Claude Code governance",
             "the hooks block every call"),
            # A key saved for another host is never sent to this one.
            ({"governance": True, "host": "api.example.test"}, {}, "FAIL", "Claude Code governance", "the hooks block every call"),
            ({"governance": True}, {"MEZMO_MCP_URL": "https://api.example.test/mcp"}, "FAIL", "Claude Code Mezmo", "must start with mcp."),
        ]
        for setup, env, status, subject, words in cases:
            with self.subTest(setup=setup, env=env):
                shutil.rmtree(self.home / ".claude", ignore_errors=True)
                shutil.rmtree(self.home / ".mezmo", ignore_errors=True)
                self.fake_claude()
                self.install_plugin()
                if setup is not None:
                    self.set_up_mezmo(**setup)
                # Claude Code hands the plugin MEZMO_MCP_URL from its settings, ahead of the shell's.
                self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}, "env": env})

                result = self.doctor()

                line = self.assertStatus(result, subject, status) if subject != "Claude Code Mezmo" else next(
                    found for found in self.lines(result, subject) if found.startswith(status + " ")
                )
                self.assertIn(words, line)
                closed = [found for found in self.lines(result, "Claude Code plugin") if "onFailure" in found]
                on = setup is not None and setup.get("governance") is True
                self.assertEqual(closed[0].startswith("ok") and "fails closed" in closed[0], on, result.stdout)
                if status == "FAIL" and subject == "Claude Code governance":
                    self.assertIn("User Preferences > Access Tokens", line)
                if env:
                    self.assertIn("MEZMO_MCP_URL under env in ~/.claude/settings.json", line)
                self.assertNotIn(PAT, result.stdout)

    def test_a_completed_ledger_skip_survives_other_fails(self) -> None:
        # The ledger check ran and gave its own skip, as Mezmo is not set up. disableAllHooks fails after
        # it but did not stop it, so --check keeps the skip.
        self.fake_claude()
        self.install_plugin()
        self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}, "disableAllHooks": True})
        full = self.doctor().stdout.splitlines()
        failed = [line.split(":")[0][6:] for line in full if line.startswith("FAIL  Claude Code")]
        ledger = next(n for n, line in enumerate(full) if "  Claude Code ledger:" in line)
        self.assertEqual(failed, ["Claude Code hooks"], full)
        self.assertTrue(full[ledger].startswith("skip") and "Mezmo is not set up" in full[ledger], full)
        self.assertGreater(next(n for n, line in enumerate(full) if "  Claude Code hooks:" in line), ledger)

        result = self.doctor("--check", "claude-code.claude-code-ledger")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()], ["skip  Claude Code ledger"])

    def test_the_plugins_ledger_hook_reports_its_last_send(self) -> None:
        sessions = self.home / ".mezmo" / "governance" / "sessions"
        # (last send kept by the hook, status, words)
        cases = [
            (None, "info", "no send recorded yet"),
            ({"status": 202, "error": None}, "ok", "to api.example.test, HTTP 202, 2 events"),
            ({"status": 401, "error": None}, "FAIL", "HTTP 401, 2 events: the ledger rejected the key"),
            ({"status": None, "error": "timed out"}, "FAIL", "failed, 2 events: timed out"),
        ]
        for last, status, words in cases:
            with self.subTest(last=last):
                shutil.rmtree(self.home / ".claude", ignore_errors=True)
                shutil.rmtree(sessions, ignore_errors=True)
                sessions.mkdir(parents=True)
                self.set_up_mezmo()
                if last is not None:
                    entry = {"ts": "2026-11-18T16:14:40.000000+00:00", "host": "api.example.test", "events": 2, **last}
                    (sessions / "s-1.json").write_text(json.dumps({"session_id": "s-1", "ledger_last_send": entry}))
                self.fake_claude()
                self.install_plugin()

                result = self.doctor(MEZMO_GOVERNANCE_TOKEN=None)

                line = self.assertStatus(result, "Claude Code ledger last send", status)
                self.assertIn(words, line)
                if last is None:
                    self.assertIn("printf 'mezmo-onboarding-test\\n'", line)
                if status == "FAIL" and last["status"] == 401:
                    self.assertIn("/mezmo:setup", line)
                    self.assertIn("User Preferences > Access Tokens", line)
        # With the ledger off, no last send is reported.
        self.set_up_mezmo(ledger=False)
        self.assertEqual(self.lines(self.doctor(), "Claude Code ledger last send"), [])

    def test_a_stray_ledger_account_warns_for_claude_code(self) -> None:
        self.fake_claude()
        self.install_plugin()
        self.assertEqual(self.lines(self.doctor(), "Claude Code ledger account"), [])

        result = self.doctor(MEZMO_LEDGER_ACCOUNT="leftover")

        line = self.assertStatus(result, "Claude Code ledger account", "warn")
        self.assertIn("MEZMO_LEDGER_ACCOUNT is set in this shell, but unused since 0.6.0", line)
        self.assertIn("Fix: remove it", self.line(result, "Claude Code ledger account"))
        # From settings.json too.
        settings = json.loads((self.home / ".claude/settings.json").read_text())
        settings["env"] = {"MEZMO_LEDGER_ACCOUNT": "leftover"}
        self.write(".claude/settings.json", settings)
        line = self.assertStatus(self.doctor(), "Claude Code ledger account", "warn")
        self.assertIn("is set under env in ~/.claude/settings.json", line)

        # A project's settings outrank the user's, and are checked too.
        project = self.project / ".claude"
        project.mkdir(parents=True, exist_ok=True)
        (project / "settings.json").write_text(json.dumps({"env": {"MEZMO_LEDGER_ACCOUNT": "leftover"}}))
        line = self.assertStatus(self.doctor(), "Claude Code ledger account", "warn")
        self.assertIn(f"{self.project.name}/.claude/settings.json", line)
        (project / "settings.json").unlink()

    def test_a_malformed_ledger_key_never_appears_in_the_output(self) -> None:
        # A saved token with a stray newline makes the request itself fail; the error names the header.
        ledger_canary = "ledger-canary-4d8a1c66"
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo(pat=f"{ledger_canary}\nX")

        result = self.doctor()

        self.assertTrue(self.lines(result, "Claude Code ledger"), result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(ledger_canary, result.stdout + result.stderr)

    def test_the_plugins_ledger_gets_an_empty_batch(self) -> None:
        # (setup, settings env, ledger answer, status, words)
        cases = [
            ({}, {}, None, "ok", "accepted an empty batch"),
            ({}, {}, (401, {"code": "EAUTH"}), "FAIL", "rejected the personal access token (HTTP 401)"),
            ({}, {}, (404, {}), "FAIL", "HTTP 404, not 202"),
            # False == 0 in Python; only the number 0 says the ledger took the key.
            ({}, {}, (202, {"accepted": False}), "FAIL", "HTTP 202, not 202 with accepted 0"),
            ({"ledger": False}, {}, None, "ok", "off: turn it on with /mezmo:setup ledger"),
            ({"pat": None, "governance_key": None}, {}, None, "warn",
             "no personal access token or governance service token is saved for"),
            # A governance service token alone runs the ledger too (sd:14195).
            ({"pat": None}, {}, None, "ok", "accepted an empty batch with the governance service token"),
            # The output names the token the ledger sent, not always the personal access token.
            ({"pat": None}, {}, (401, {"code": "EAUTH"}), "FAIL", "rejected the governance service token (HTTP 401)"),
            # The token saved for another host stays there.
            ({"host": "api.example.test"}, {}, None, "warn",
             "no personal access token or governance service token is saved for"),
            (None, {}, None, "skip", "Mezmo is not set up"),
        ]
        for setup, env, answer, status, words in cases:
            with self.subTest(setup=setup, answer=answer):
                shutil.rmtree(self.home / ".claude", ignore_errors=True)
                shutil.rmtree(self.home / ".mezmo", ignore_errors=True)
                self.stub.requests.clear()
                self.stub.answers[("LEDGER", True)] = answer or (202, {"accepted": 0})
                self.fake_claude()
                self.install_plugin()
                if setup is not None:
                    self.set_up_mezmo(**setup)

                result = self.doctor(**env)

                line = self.assertStatus(result, "Claude Code ledger", status)
                self.assertIn(words, line)
                self.assertNotIn(CANARY, result.stdout)
                ledger = [request for request in self.stub.requests if request["path"] == "/v1/audit/events"]
                if status in ("ok", "FAIL") and "off" not in words:
                    self.assertEqual([(request["method"], request["body"]) for request in ledger], [("POST", [])])
                    # The personal access token, else the governance service token.
                    self.assertEqual(ledger[0]["auth"], f"Token {PAT if (setup or {}).get('pat', PAT) else CANARY}")
                else:
                    self.assertEqual(ledger, [])

    def test_the_ledger_names_an_unreadable_key_and_the_token_it_sends(self) -> None:
        # Round 6 (sd:14195): an unreadable key is never "none saved", and a refusal's fix names the token sent.
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo(governance_key=None)
        (self.home / ".mezmo" / "keys" / f"{self.stub.api_host.replace(':', '_')}.pat").chmod(0o644)
        line = self.assertStatus(self.doctor(), "Claude Code ledger", "warn")
        self.assertIn("chmod 600", line)
        self.assertNotIn("is saved for", line)
        shutil.rmtree(self.home / ".mezmo")
        self.set_up_mezmo(pat=None)
        self.stub.answers[("LEDGER", True)] = (401, {"code": "EAUTH"})
        result = self.doctor()
        self.assertStatus(result, "Claude Code ledger", "FAIL")
        self.assertIn("with a current governance service token", result.stdout)
        self.assertNotIn("with a current personal access token", result.stdout)

    def test_a_last_send_refusal_names_the_token_the_ledger_sends(self) -> None:
        # Round 7 (sd:14195): with a service token alone, the fix names it, not the personal access token.
        sessions = self.home / ".mezmo" / "governance" / "sessions"
        sessions.mkdir(parents=True)
        self.set_up_mezmo(pat=None)
        entry = {"ts": "2026-11-18T16:14:40.000000+00:00", "host": "api.example.test", "events": 2, "status": 401}
        (sessions / "s-1.json").write_text(json.dumps({"session_id": "s-1", "ledger_last_send": entry}))
        self.fake_claude()
        self.install_plugin()
        result = self.doctor(MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "Claude Code ledger last send", "FAIL")
        self.assertIn("with a current governance service token", line)
        self.assertNotIn("personal access token", line)

    def test_the_account_in_claude_settings_picks_its_own_token(self) -> None:
        # MEZMO_ACCOUNT from the settings, as Claude Code hands it to the plugin: never the host's own token.
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo()
        support_settings.save_key(self.home / ".mezmo", "pat", "sta_int_account", f"{self.stub.api_host}#int")
        self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}, "env": {"MEZMO_ACCOUNT": "int"}})

        result = self.doctor()

        self.assertIn("account int", self.line(result, "Claude Code Mezmo"))
        ledger = [request for request in self.stub.requests if request["path"] == "/v1/audit/events"]
        self.assertEqual([request["auth"] for request in ledger], ["Token sta_int_account"])

    def test_a_bad_account_name_is_reported_as_the_accounts(self) -> None:
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo()
        self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}, "env": {"MEZMO_ACCOUNT": "Stage Logs"}})

        line = self.line(self.doctor(), "Claude Code Mezmo")

        self.assertIn("MEZMO_ACCOUNT: 'Stage Logs' isn't a Mezmo account name", line)
        self.assertNotIn("MCP URL", line)

    def test_a_subfolder_reads_the_projects_settings_at_the_git_top_level(self) -> None:
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo()
        support_settings.save_key(self.home / ".mezmo", "pat", "sta_int_account", f"{self.stub.api_host}#int")
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        (self.project / ".claude").mkdir(exist_ok=True)
        (self.project / ".claude" / "settings.local.json").write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "int"}}))
        self.project = self.project / "sub"
        self.project.mkdir()

        self.assertIn("account int", self.line(self.doctor(), "Claude Code Mezmo"))

    def test_the_mcp_url_in_claude_settings_beats_the_shell(self) -> None:
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo()
        self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}, "env": {"MEZMO_MCP_URL": self.stub.mcp_url}})

        result = self.doctor(MEZMO_MCP_URL="https://mcp.example.test/mcp")

        self.assertIn(f"so the Mezmo API is {self.stub.api_host}", self.lines(result, "Claude Code Mezmo")[0])
        self.assertStatus(result, "Claude Code ledger", "ok")
        # With none anywhere, production: no key is saved for it, so nothing is sent.
        self.write(".claude/settings.json", {"enabledPlugins": {"mezmo@mezmo": True}})
        self.stub.requests.clear()
        result = self.doctor(MEZMO_MCP_URL=None)
        self.assertIn("production, as nothing sets one", self.lines(result, "Claude Code Mezmo")[0])
        self.assertStatus(result, "Claude Code ledger", "warn")
        self.assertEqual([request for request in self.stub.requests if request["path"] == "/v1/audit/events"], [])

    def test_an_agent_without_the_plugin_warns(self) -> None:
        self.agent("claude", "2.1.301 (Claude Code)")

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        claude = self.lines(result, "Claude Code")
        self.assertTrue(claude[0].startswith("ok    Claude Code: 2.1.301"), claude)
        self.assertIn("not installed", claude[1])
        self.assertTrue(claude[1].startswith("warn"))

    def test_an_agent_on_path_gets_a_sample_mezmo_agent_form(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        host = socket.gethostname().split(".")[0].lower()

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        form = self.assertStatus(result, "Mezmo agent form for Claude Code", "info")
        self.assertIn(f'Agent Name "Claude Code on {host}"', form)
        self.assertIn('Runtime Name "claude_code"', form)
        self.assertIn('Version "2.1.300"', form)
        self.assertIn(f'Instance ID "claude-code-{host}"', form)
        self.assertEqual(self.lines(result, "Mezmo agent form for Codex"), [])

    def test_versions_below_tested_warn_and_below_minimum_fail(self) -> None:
        cases = [("2.1.295 (Claude Code)", "tested 2.1.301"), ("2.1.200 (Claude Code)", "fail-closed setting needs")]
        for version, words in cases:
            with self.subTest(version=version):
                self.agent("claude", version)
                result = self.doctor()
                self.assertIn(words, self.lines(result, "Claude Code")[0])
                self.assertTrue(self.lines(result, "Claude Code")[0].startswith("FAIL" if "2.1.200" in version else "warn"))

    def test_settings_install_passes_with_a_hook_that_denies(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_settings()

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("fails closed", self.lines(result, "Claude Code settings")[1])
        self.assertStatus(result, "python3", "ok")
        self.assertIn("denies a call", self.assertStatus(result, "Claude Code smoke", "ok"))

    def test_settings_without_on_failure_fail(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_settings({key: value for key, value in CLAUDE_SETTINGS_HOOK.items() if key != "onFailure"})

        result = self.doctor()

        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.lines(result, "Claude Code settings")[1].startswith("FAIL"))

    def test_mezmo_governance_hook_variable_moves_the_script(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_settings()
        moved = self.copy_claude_hook("elsewhere/mezmo_governance_hook.py")

        result = self.doctor(MEZMO_GOVERNANCE_HOOK=str(moved))

        self.assertIn("~/elsewhere/mezmo_governance_hook.py", self.assertStatus(result, "Claude Code smoke", "ok"))
        self.assertEqual(self.lines(result, "Claude Code hook script"), [])

    def test_plugin_install_passes_and_a_disabled_plugin_fails(self) -> None:
        self.fake_claude()
        self.install_plugin()
        self.set_up_mezmo(governance=True)

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        plugin = self.lines(result, "Claude Code plugin")
        self.assertTrue(plugin[0].startswith("ok") and "enabled" in plugin[0], plugin)
        self.assertTrue(plugin[1].startswith("ok") and "onFailure" in plugin[1], plugin)
        self.assertStatus(result, "Claude Code smoke", "ok")

        self.install_plugin(enabled=False)
        result = self.doctor()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("not enabled, so every tool call runs ungoverned", self.lines(result, "Claude Code plugin")[0])
        self.assertTrue(self.lines(result, "Claude Code plugin")[0].startswith("FAIL"))

    def test_disable_all_hooks_fails_as_ungoverned(self) -> None:
        # Claude Code runs no hook, plugin hooks too, while settings.json has "disableAllHooks": true.
        self.agent("claude", "2.1.300 (Claude Code)")
        for install in (self.install_plugin, self.install_settings):
            with self.subTest(install=install.__name__):
                shutil.rmtree(self.home / ".claude", ignore_errors=True)
                install()
                path = self.home / ".claude/settings.json"
                self.write(".claude/settings.json", {**json.loads(path.read_text()), "disableAllHooks": True})

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                line = self.assertStatus(result, "Claude Code hooks", "FAIL")
                self.assertIn("sets disableAllHooks, so every tool call runs ungoverned", line)

    def test_a_check_that_never_runs_is_not_blamed_on_a_fail_that_stops_nothing(self) -> None:
        # A settings install has no plugin ledger to check; disableAllHooks fails, but it stopped nothing.
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_settings()
        self.write(".claude/settings.json", {**json.loads((self.home / ".claude/settings.json").read_text()), "disableAllHooks": True})

        result = self.doctor("--check", "claude-code.claude-code-ledger")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("no such check ran", self.assertStatus(result, "claude-code-ledger", "skip"))

    def test_managed_and_project_settings_that_drop_the_hook_fail(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        project = self.project / ".claude"
        cases = [
            (self.install_plugin, self.managed / "managed-settings.json", {"disableAllHooks": True}, "Claude Code hooks"),
            (self.install_plugin, self.managed / "managed-settings.d" / "10-hooks.json", {"disableAllHooks": True}, "Claude Code hooks"),
            (self.install_plugin, project / "settings.json", {"disableAllHooks": True}, "Claude Code hooks"),
            (self.install_plugin, project / "settings.local.json", {"enabledPlugins": {"mezmo@mezmo": False}}, "Claude Code plugin"),
            (self.install_plugin, self.managed / "managed-settings.json", {"allowManagedHooksOnly": True}, "Claude Code plugin"),
            (self.install_settings, self.managed / "managed-settings.json", {"allowManagedHooksOnly": True}, "Claude Code settings"),
            (self.install_settings, self.managed / "managed-settings.json", {"strictPluginOnlyCustomization": ["hooks"]}, "Claude Code settings"),
        ]
        for install, path, content, subject in cases:
            with self.subTest(path=path.name, content=content):
                for folder in (self.home / ".claude", self.managed, project):
                    shutil.rmtree(folder, ignore_errors=True)
                self.managed.mkdir()
                install()
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(content))

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                failed = [line for line in self.lines(result, subject) if line.startswith("FAIL")]
                self.assertTrue(failed and path.name in failed[-1], result.stdout)

    def test_a_targeted_smoke_fails_where_the_full_report_finds_the_hook_off(self) -> None:
        # The smoke runs the hook script by hand, so it passes while Claude Code never runs that hook:
        # a --check of the smoke group, or of the agent's smoke, fails as the full report does.
        self.agent("claude", "2.1.300 (Claude Code)")
        project = self.project / ".claude"
        cases = [
            (self.install_plugin, self.home / ".claude/settings.json", {"disableAllHooks": True}),
            (self.install_settings, self.home / ".claude/settings.json", {"disableAllHooks": True}),
            (self.install_plugin, project / "settings.local.json", {"enabledPlugins": {"mezmo@mezmo": False}}),
            (self.install_plugin, self.managed / "managed-settings.json", {"allowManagedHooksOnly": True}),
            (self.install_settings, self.managed / "managed-settings.json", {"allowManagedHooksOnly": True}),
        ]
        for install, path, content in cases:
            for folder in (self.home / ".claude", self.managed, project):
                shutil.rmtree(folder, ignore_errors=True)
            self.managed.mkdir()
            install()
            old = json.loads(path.read_text()) if path.exists() else {}
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({**old, **content}))
            self.assertEqual(self.doctor().returncode, 1)
            for check, subject in (("smoke", "smoke"), ("smoke.claude-code-smoke", "claude-code-smoke")):
                with self.subTest(install=install.__name__, path=path.name, content=content, check=check):
                    result = self.doctor("--check", check)

                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("does not count", self.assertStatus(result, subject, "FAIL"))

    def test_a_targeted_smoke_still_passes_when_its_agent_has_no_fail(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_plugin()
        for check in ("smoke", "smoke.claude-code-smoke"):
            with self.subTest(check=check):
                result = self.doctor("--check", check)

                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertStatus(result, "Claude Code smoke", "ok")

    def test_a_plugin_managed_settings_force_on_survives_their_switches(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_plugin()
        forced = {"enabledPlugins": {"mezmo@mezmo": True}, "allowManagedHooksOnly": True}
        (self.managed / "managed-settings.json").write_text(json.dumps(forced))
        (self.project / ".claude").mkdir()
        (self.project / ".claude" / "settings.json").write_text(json.dumps({"disableAllHooks": True}))

        result = self.doctor()

        self.assertEqual(self.lines(result, "Claude Code hooks"), [], result.stdout)
        self.assertFalse(any(line.startswith("FAIL") for line in self.lines(result, "Claude Code plugin")), result.stdout)

    def test_a_later_managed_drop_in_overrides_managed_settings_json(self) -> None:
        # Claude Code merges managed-settings.json first, then managed-settings.d/ A to Z; the later file wins.
        self.agent("claude", "2.1.300 (Claude Code)")
        self.install_plugin()
        (self.managed / "managed-settings.json").write_text(json.dumps({"enabledPlugins": {"mezmo@mezmo": True}}))
        (self.managed / "managed-settings.d").mkdir()
        (self.managed / "managed-settings.d" / "90-plugins.json").write_text(json.dumps({"enabledPlugins": {"mezmo@mezmo": False}}))

        result = self.doctor()

        self.assertIn("90-plugins.json turns mezmo@mezmo off", self.lines(result, "Claude Code plugin")[0])

    def test_the_older_mezmo_governance_plugin_is_still_checked(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        folder = self.install_plugin(name="mezmo-governance")
        # That plugin ran mezmo_governance_hook.py, with AGENT = "claude_code", from its root.
        shutil.copy(REPO / "claude-code" / "scripts" / "governance_hook.py", folder / "mezmo_governance_hook.py")
        shutil.copy(REPO / "claude-code" / "scripts" / "mezmo_settings.py", folder)
        hooks = (folder / "hooks" / "hooks.json").read_text(encoding="utf-8")
        (folder / "hooks" / "hooks.json").write_text(hooks.replace("scripts/governance_hook.py", "mezmo_governance_hook.py"))

        result = self.doctor()

        self.assertIn("mezmo-governance@mezmo is installed", self.lines(result, "Claude Code plugin")[0])
        self.assertIn("/mezmo_governance_hook.py denies a call", self.assertStatus(result, "Claude Code smoke", "ok"))

    def test_a_config_it_cannot_parse_is_unknown_not_absent(self) -> None:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.write(".claude/settings.json", "{not json")

        result = self.doctor()

        line = self.lines(result, "Claude Code")[1]
        self.assertTrue(line.startswith("warn") and "unknown: could not parse" in line, line)
        self.assertNotIn("not installed", result.stdout)


CODEX_COMMAND = (
    'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.codex/hooks/mezmo_governance_hook.py}"'
    " || { s=$?; [ $s -eq 2 ] || echo 'Mezmo Governance hook failed; blocking' >&2; exit 2; }"
)


# The guard before ec18454: it printed "hook failed" on every block, a deliberate one too.
OLD_GUARD = " || { echo 'Mezmo Governance hook failed; blocking' >&2; exit 2; }"


class CodexTests(DoctorTestCase):
    def install(self, command: str = CODEX_COMMAND, trusted: bool = True, extra: str = "") -> None:
        hooks = self.write(
            ".codex/hooks.json",
            {"hooks": {"PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": command}]}]}},
        )
        trust = f'[hooks.state."{hooks}:pre_tool_use:0:0"]\ntrusted_hash = "sha256:00"\n' if trusted else ""
        self.write(".codex/config.toml", f"model = \"x\"\n\n{trust}{extra}")
        self.copy_hook("codex", ".codex/hooks/mezmo_governance_hook.py")
        self.fake_codex([{"key": f"{hooks}:pre_tool_use:0:0", "eventName": "preToolUse", "sourcePath": str(hooks), "pluginId": None,
                          "command": command, "enabled": True, "trustStatus": "trusted" if trusted else "untrusted"}])

    def test_a_guarded_trusted_hook_passes(self) -> None:
        self.install()

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("exit 2", self.lines(result, "Codex hook")[1])
        self.assertStatus(result, "Codex trust", "ok")
        self.assertStatus(result, "Codex smoke", "ok")

    def test_a_stray_ledger_account_warns_for_codex(self) -> None:
        self.install()
        self.assertEqual(self.lines(self.doctor(), "Codex ledger account"), [])

        result = self.doctor(MEZMO_LEDGER_ACCOUNT="leftover")

        self.assertEqual(result.returncode, 0, result.stdout)
        line = self.assertStatus(result, "Codex ledger account", "warn")
        self.assertIn("unused since 0.6.0", line)
        self.assertIn('pkill -f "codex app-server"', line)

    def test_an_untrusted_ledger_handler_fails_no_check(self) -> None:
        # install adds the ledger handler after the governance handler; until the user trusts it, only the ledger is off.
        self.install()
        path = self.home / ".codex/hooks.json"
        config = json.loads(path.read_text())
        command = 'python3 "$HOME/.codex/hooks/mezmo_ledger_hook.py" || true'
        config["hooks"]["PreToolUse"][0]["hooks"].append({"type": "command", "command": command, "timeout": 10})
        path.write_text(json.dumps(config))
        self.copy_hook("codex", ".codex/hooks/mezmo_ledger_hook.py", "mezmo_ledger_hook.py")
        item = {"key": f"{path}:pre_tool_use:0:0", "eventName": "preToolUse", "sourcePath": str(path), "pluginId": None,
                "command": CODEX_COMMAND, "enabled": True, "trustStatus": "trusted"}
        self.fake_codex([item, {**item, "key": f"{path}:pre_tool_use:0:1", "command": command, "trustStatus": "untrusted"}])

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Codex trust", "ok")
        self.assertStatus(result, "Codex smoke", "ok")
        self.assertEqual(len(self.lines(result, "Codex hook")), 2, result.stdout)
        self.assertNotIn("mezmo_ledger_hook.py", result.stdout)
        self.assertIn("preToolUse (untrusted)", self.assertStatus(result, "Codex ledger trust", "warn"))

    def test_governance_follows_mezmo_setup(self) -> None:
        mcp = f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n'
        # (setup, status, subject, words)
        cases = [
            (None, "warn", "Codex Mezmo", "not set up"),
            ({}, "info", "Codex governance", "off (the default)"),
            ({"governance": True}, "ok", "Codex governance", "on, with a service token saved"),
            ({"governance": True, "governance_key": None}, "ok", "Codex governance", "on, with the personal access token"),
            ({"governance": True, "pat": None, "governance_key": None}, "FAIL", "Codex governance",
             "the hooks block every call"),
        ]
        for setup, status, subject, words in cases:
            with self.subTest(setup=setup):
                shutil.rmtree(self.home / ".mezmo", ignore_errors=True)
                self.install(extra=mcp)
                if setup is not None:
                    self.set_up_mezmo(**setup)

                result = self.doctor()

                line = next(found for found in self.lines(result, subject) if found.startswith(status + " "))
                self.assertIn(words, line)
                self.assertEqual(result.returncode, 1 if status == "FAIL" else 0, result.stdout)
                if status == "warn":
                    self.assertIn("~/.mezmo/bin/mezmo-setup", line)
                if status == "FAIL":
                    self.assertIn("User Preferences > Access Tokens", line)
                self.assertIn("(from ~/.codex/config.toml)", self.lines(result, "Codex Mezmo")[0])

    def test_an_unreadable_service_token_fails_as_the_hooks_do(self) -> None:
        # The hooks block every call while it is saved: the personal access token beside it is not sent instead.
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n')
        self.set_up_mezmo(governance=True)
        (self.home / ".mezmo" / "keys" / f"{self.stub.api_host.replace(':', '_')}.governance").chmod(0o644)

        result = self.doctor()

        line = next(found for found in self.lines(result, "Codex governance") if found.startswith("FAIL "))
        self.assertIn("chmod 600", line)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_settings_saved_by_setup_pass_with_no_variables(self) -> None:
        # What setup codex saves: the MCP URL in config.toml, config.json, and the keys in 0600 files (the store with no OS service).
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n')
        self.set_up_mezmo(governance=True)

        def ledger(request: dict) -> tuple:
            if request["path"] == "/v1/audit/events":
                return 202, {"accepted": 0}
            return 200, {"approved": True}

        self.stub.answers[("POST", True)] = ledger
        unset = {"MEZMO_GOVERNANCE_URL": None, "MEZMO_GOVERNANCE_TOKEN": None, "MEZMO_MCP_URL": None}

        result = self.doctor(**unset)

        self.assertEqual(result.returncode, 0, result.stdout)
        # Codex's saved token never stands in for the shell variables, which only the other agents read.
        self.assertStatus(result, "MEZMO_GOVERNANCE_URL", "info")
        self.assertStatus(result, "MEZMO_GOVERNANCE_TOKEN", "info")
        self.assertIn(f"so the Mezmo API is {self.stub.api_host}", self.lines(result, "Codex Mezmo")[0])
        self.assertIn("saved for", self.assertStatus(result, "Codex personal access token", "info"))
        self.assertIn("saved for", self.assertStatus(result, "Codex governance service token", "info"))
        self.assertStatus(result, "Codex governance", "ok")
        self.assertStatus(result, "Codex ledger", "ok")
        batch = [request for request in self.stub.requests if request["path"] == "/v1/audit/events"]
        self.assertEqual([(request["body"], request["auth"]) for request in batch], [([], f"Token {PAT}")])
        self.assertIn("no send recorded yet", self.assertStatus(result, "Codex ledger last send", "info"))

        # The hooks' last send, kept in the Codex session state.
        sessions = self.home / ".mezmo" / "governance" / "codex-sessions"
        sessions.mkdir(parents=True)
        entry = {"ts": "2026-11-18T16:14:40.000000+00:00", "host": "api.example.test", "events": 1, "error": None}
        (sessions / "s-1.json").write_text(json.dumps({"ledger_last_send": {**entry, "status": 202}}))
        result = self.doctor(**unset)
        self.assertIn("HTTP 202, 1 event", self.assertStatus(result, "Codex ledger last send", "ok"))
        (sessions / "s-1.json").write_text(json.dumps({"ledger_last_send": {**entry, "status": 401}}))
        result = self.doctor(**unset)
        line = self.assertStatus(result, "Codex ledger last send", "FAIL")
        self.assertIn("HTTP 401", line)
        self.assertIn("User Preferences > Access Tokens", line)

        # Ledger off: no batch is sent.
        self.set_up_mezmo(governance=True, ledger=False)
        self.stub.requests.clear()
        result = self.doctor(**unset)
        self.assertIn("off: setup turned it off", self.assertStatus(result, "Codex ledger", "ok"))
        self.assertEqual([request for request in self.stub.requests if request["path"] == "/v1/audit/events"], [])
        # Governance off is the default, not a failure.
        self.set_up_mezmo()
        self.assertStatus(self.doctor(**unset), "Codex governance", "info")

    def test_a_rejected_token_and_no_token_warn_for_the_codex_ledger(self) -> None:
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n')
        self.set_up_mezmo()
        self.stub.answers[("LEDGER", True)] = (401, {"code": "EAUTH"})
        result = self.doctor()
        self.assertEqual(result.returncode, 0, result.stdout)
        line = self.assertStatus(result, "Codex ledger", "warn")
        self.assertIn("rejected the personal access token (HTTP 401)", line)
        self.assertIn("User Preferences > Access Tokens", line)

        self.set_up_mezmo(pat=None, governance_key=None)
        self.stub.requests.clear()
        self.assertIn("no personal access token or governance service token is saved",
                      self.assertStatus(self.doctor(), "Codex ledger", "warn"))
        self.assertIn("no personal access token is saved", self.assertStatus(self.doctor(), "Codex personal access token", "info"))
        self.assertEqual([request for request in self.stub.requests if request["path"] == "/v1/audit/events"], [])

    def test_the_codex_ledger_names_an_unreadable_key(self) -> None:
        # Round 6 (sd:14195): an unreadable key is never "none saved".
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n')
        self.set_up_mezmo(governance_key=None)
        (self.home / ".mezmo" / "keys" / f"{self.stub.api_host.replace(':', '_')}.pat").chmod(0o644)
        line = self.assertStatus(self.doctor(), "Codex ledger", "warn")
        self.assertIn("chmod 600", line)
        self.assertNotIn("is saved for", line)

    def test_a_malformed_codex_ledger_key_warns_and_never_appears_in_the_output(self) -> None:
        # The Codex ledger check sends the saved token; a stray newline once escaped as a traceback.
        ledger_canary = "codex-ledger-canary-7b2e9f41"
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{self.stub.mcp_url}"\n')
        self.set_up_mezmo(pat=f"{ledger_canary}\nX")

        result = self.doctor()

        self.assertTrue(self.lines(result, "Codex ledger"), result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(ledger_canary, result.stdout + result.stderr)

    def test_the_file_hook_trust_is_what_codex_lists(self) -> None:
        # config.toml keeps a trusted_hash after the hook changes; only Codex can say it no longer matches.
        cases = [
            ({"trustStatus": "trusted"}, "ok", "hook is trusted"),
            ({"trustStatus": "modified"}, "FAIL", "changed since you trusted it"),
            ({"trustStatus": "trusted", "enabled": False}, "FAIL", "turned off in /hooks"),
            (None, "FAIL", "lists no PreToolUse hook"),
        ]
        for listed, status, words in cases:
            with self.subTest(listed=listed):
                self.install()
                path = self.home / ".codex/hooks.json"
                item = {"key": f"{path}:pre_tool_use:0:0", "eventName": "preToolUse", "sourcePath": str(path), "pluginId": None,
                        "command": CODEX_COMMAND, "enabled": True, "currentHash": "sha256:11", **(listed or {})}
                other = {**item, "key": f"{path}:post_tool_use:0:0", "eventName": "postToolUse", "trustStatus": "untrusted"}
                self.fake_codex([item, other] if listed else [other])

                result = self.doctor()

                self.assertEqual(result.returncode, 1 if status == "FAIL" else 0, result.stdout)
                line = self.assertStatus(result, "Codex trust", status)
                self.assertIn(words, line)
                if status == "FAIL":
                    # The installer's wording: the ledger's two entries need trust as well.
                    self.assertIn("Fix: start codex, run /hooks, and trust the six Mezmo hook entries", line)

    def test_a_codex_that_cannot_list_hooks_leaves_a_saved_trust_unchecked(self) -> None:
        self.install()
        self.agent("codex", "codex-cli 0.162.1")

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        line = self.assertStatus(result, "Codex trust", "info")
        self.assertIn("not checked", line)
        self.assertIn("codex app-server gave no answer", line)

    def test_the_old_guard_warns_with_the_reinstall_step(self) -> None:
        self.install(CODEX_COMMAND.split(" ||")[0] + OLD_GUARD)

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        line = self.assertStatus(result, "Codex guard", "warn")
        self.assertIn('also prints "hook failed"', line)
        self.assertIn(f"{shlex.quote(str(REPO / 'mezmo-governance'))} uninstall codex", line)
        self.assertIn("/hooks", line)
        self.assertIn("fails closed", self.lines(result, "Codex hook")[1])
        self.install()
        self.assertEqual(self.lines(self.doctor(), "Codex guard"), [])

    def test_a_guard_that_exits_20_does_not_fail_closed(self) -> None:
        # The substring "exit 2" is in "exit 20", yet a crash then exits 20, and Codex runs the tool.
        for suffix in (" || exit 20", " || { s=$?; [ $s -eq 2 ] || echo 'failed' >&2; exit 21; }"):
            with self.subTest(suffix=suffix):
                self.install(CODEX_COMMAND.split(" ||")[0] + suffix)

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                line = self.lines(result, "Codex hook")[1]
                self.assertTrue(line.startswith("FAIL") and "no || exit 2 guard" in line, result.stdout)

    def test_failures_in_codex_config(self) -> None:
        cases = [
            ({"command": CODEX_COMMAND.split(" ||")[0]}, "Codex hook", "no || exit 2 guard"),
            ({"trusted": False}, "Codex trust", "not trusted"),
            (
                {"trusted": False, "extra": '[hooks.state."elsewhere:pre_tool_use:0:0"]\ntrusted_hash = "x"\n'},
                "Codex trust",
                "not trusted",
            ),
            ({"extra": "\n[features]\nhooks = false\n"}, "Codex hooks", "turns every hook off"),
        ]
        for kwargs, subject, words in cases:
            with self.subTest(kwargs=kwargs):
                self.install(**kwargs)  # type: ignore[arg-type]
                result = self.doctor()
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertTrue(any(line.startswith("FAIL") and words in line for line in self.lines(result, subject)), result.stdout)

    def test_a_ledger_skip_for_no_setup_is_not_blamed_on_a_codex_fail(self) -> None:
        # Mezmo is not set up, so the ledger check gives its own skip; hooks = false fails before it but did not stop it.
        self.install(extra="\n[features]\nhooks = false\n")
        full = self.doctor()
        self.assertIn("Mezmo is not set up", self.assertStatus(full, "Codex ledger", "skip"))
        self.assertStatus(full, "Codex hooks", "FAIL")

        result = self.doctor("--check", "codex.codex-ledger")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()], ["skip  Codex ledger"])

    def mcp(self, table: str, answer: tuple = (200, {"jsonrpc": "2.0", "id": 1, "result": {}})) -> None:
        """A Codex install with a mezmo MCP server on the stub, at /mcp."""
        self.install(extra="\n" + table.replace("MCP_URL", self.stub.url.rsplit("/governance/", 1)[0] + "/mcp"))
        governance = self.stub.answers[("POST", True)]

        def post(request: dict) -> tuple:
            if request["path"] == "/mcp":
                return answer
            return governance(request) if callable(governance) else governance

        self.stub.answers[("POST", True)] = post

    def test_the_mcp_helper_setup_writes_connects(self) -> None:
        # What setup writes: the header helper and the settings loader in ~/.mezmo/codex-mcp, the token in its store.
        helper = self.home / ".mezmo/codex-mcp"
        helper.mkdir(parents=True)
        (self.home / ".mezmo").chmod(0o700)
        for name in ("mezmo_mcp_headers.py", "mezmo_settings.py"):
            shutil.copy(REPO / "codex" / name, helper)
        self.set_up_mezmo()
        self.mcp(
            "# Written by Mezmo setup: run it again to change this table, or with --remove to delete it.\n"
            '[mcp_servers.mezmo]\nurl = "MCP_URL"\n'
            f'http_headers_helper = "{helper}/mezmo_mcp_headers.py"\n'
            'http_headers_helper_env_vars = ["MEZMO_CODEX_HELPER", "CODEX_HOME"]\n'
            'enabled_tools = ["list_ledger_entries", "open_investigation", "get_investigation", "list_investigations",'
            ' "add_investigation_finding", "close_investigation", "reopen_investigation"]\ndefault_tools_approval_mode = "auto"\n'
        )
        (helper / "mezmo_mcp_headers.py").chmod(0o700)
        # Setup sets the granted variable in Codex's own .env.
        (self.home / ".codex/.env").write_text("export MEZMO_CODEX_HELPER=1\r\n")
        # A Codex that grants it.
        self.agent("codex", "codex-cli 0.174.0")

        result = self.doctor()

        self.assertIn("(written by setup)", self.assertStatus(result, "Codex MCP", "info"))
        self.assertEqual(self.lines(result, "Codex MCP tools"), [])
        self.assertIn("with its grant", self.assertStatus(result, "Codex MCP auth", "info"))
        self.assertNotIn("Codex MCP grant", result.stdout)
        self.assertIn("answered initialize", self.assertStatus(result, "Codex MCP connect", "ok"))
        # Codex reads .env only when it starts.
        self.assertIn("quit Codex completely", self.assertStatus(result, "Codex MCP session", "info"))
        (call,) = [request for request in self.stub.requests if request["path"] == "/mcp"]
        self.assertEqual((call["auth"], call["body"]["method"]), (f"Token {PAT}", "initialize"))

        # Without the variable in .env, the helper sends nothing, as in Codex.
        (self.home / ".codex/.env").write_text("OTHER=1\n")
        self.assertIn("isn't the one setup saved", self.assertStatus(self.doctor(), "Codex MCP auth", "warn"))

        # An older Codex ignores the grant, so it sends nothing either: doctor says so, and never reports it connected.
        (self.home / ".codex/.env").write_text("MEZMO_CODEX_HELPER=1\n")
        self.agent("codex", "codex-cli 0.162.1")
        result = self.doctor()
        self.assertIn("older than 0.174.0", self.assertStatus(result, "Codex MCP grant", "warn"))
        self.assertIn("isn't the one setup saved", self.assertStatus(result, "Codex MCP auth", "warn"))
        self.assertNotIn("Codex MCP connect", result.stdout)

    def test_mcp_problems_warn(self) -> None:
        cases = [
            ("", "Codex MCP", "no mezmo MCP server"),
            ('[mcp_servers.mezmo]\nurl = "MCP_URL"\nbearer_token_env_var = "MEZMO_MCP_KEY"\n', "Codex MCP auth", "does not set"),
            ('[mcp_servers.mezmo]\nurl = "MCP_URL"\nhttp_headers_helper = "exit 3"\n', "Codex MCP auth", "exited 3"),
            ('[mcp_servers.mezmo]\nurl = "MCP_URL"\nhttp_headers_helper = "exit 3"\n', "Codex MCP grant", "grants its header helper nothing"),
            ('[mcp_servers.mezmo]\nurl = "MCP_URL"\nhttp_headers = { Authorization = "Token wrong" }\n', "Codex MCP connect", "refused the key (HTTP 401)"),
            # The older setup's table.
            ('[mcp_servers.mezmo]\nurl = "MCP_URL"\nenabled_tools = ["list_ledger_entries"]\n', "Codex MCP tools",
             "enabled_tools leaves out open_investigation"),
        ]
        for table, subject, words in cases:
            with self.subTest(subject=subject, words=words):
                self.mcp(table, (401, {}))
                result = self.doctor()
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(words, self.assertStatus(result, subject, "warn"))

    def test_a_cut_off_mcp_reply_is_a_warning_not_a_crash(self) -> None:
        # http.client raises BadStatusLine, an HTTPException and no OSError, for a status line that is not HTTP.
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(b"server-line-example\r\n\r\n")

        threading.Thread(target=answer, daemon=True).start()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/mcp"
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{url}"\nhttp_headers = {{ Authorization = "Token wrong" }}\n')

        result = self.doctor()

        self.assertNotIn("Traceback", result.stderr)
        line = self.assertStatus(result, "Codex MCP connect", "warn")
        self.assertIn("BadStatusLine", line)
        # Its text is the server's line: named by type only.
        self.assertNotIn("server-line-example", result.stdout)


    def test_the_mcp_header_helpers_own_output_is_never_shown(self) -> None:
        # The helper prints the token, and Codex hands it variables the doctor never sees: its stderr, and
        # the command a failed start quotes, are left out (sd:13537).
        helper_key = "helper-key-6d2f9a0c41"
        cases = (
            (f"echo 'Token {helper_key}' >&2; exit 3", "exited 3"),
            (f"/nonexistent/{helper_key}", "exited 127"),
        )
        self.agent("codex", "codex-cli 0.174.0")
        for helper, words in cases:
            with self.subTest(words=words):
                self.mcp(f'[mcp_servers.mezmo]\nurl = "MCP_URL"\nhttp_headers_helper = "{helper}"\n')
                result = self.doctor()
                self.assertNotIn(helper_key, result.stdout + result.stderr)
                self.assertIn(words, self.assertStatus(result, "Codex MCP auth", "warn"))
        # Nor is a helper's that only has the name of setup's: its name does not prove that setup wrote it.
        named = self.home / "elsewhere/mezmo_mcp_headers.py"
        named.parent.mkdir()
        named.write_text(f"#!/bin/sh\necho 'Token {helper_key}' >&2\nexit 4\n")
        named.chmod(0o700)
        self.mcp(f'[mcp_servers.mezmo]\nurl = "MCP_URL"\nhttp_headers_helper = "{named}"\n')
        result = self.doctor()
        self.assertNotIn(helper_key, result.stdout + result.stderr)
        self.assertIn("exited 4", self.assertStatus(result, "Codex MCP auth", "warn"))
        # Nor is it when setup's helper loads a settings file that setup did not write.
        shutil.copy(REPO / "codex/mezmo_mcp_headers.py", named)
        (named.parent / "mezmo_settings.py").write_text(f"raise SystemExit('Token {helper_key}')\n")
        result = self.doctor()
        self.assertNotIn(helper_key, result.stdout + result.stderr)
        self.assertIn("exited 1", self.assertStatus(result, "Codex MCP auth", "warn"))
        # A helper that does not start, or does not finish, is named without its command.
        sys.path.insert(0, str(REPO / "tools"))
        import doctor

        server = {"http_headers_helper": f"/x/{helper_key}", "http_headers_helper_env_vars": []}
        for error in (FileNotFoundError(2, "No such file or directory", f"/x/{helper_key}"),
                      subprocess.TimeoutExpired([f"/x/{helper_key}"], 10)):
            with self.subTest(error=type(error).__name__), mock.patch.object(doctor.subprocess, "run", side_effect=error), \
                    mock.patch.object(doctor, "codex_dotenv", dict):
                headers, how = doctor.codex_mcp_headers(server, (0, 174, 0))
                self.assertIsNone(headers)
                self.assertNotIn(helper_key, how)
                self.assertIn("http_headers_helper did not", how)

    def test_a_malformed_mcp_header_is_named_by_type_never_quoted(self) -> None:
        # http.client refuses a header value with a line break by a ValueError that quotes the value, escaped:
        # a token's pieces can be too short to redact, so the error is named by its type only.
        url = self.stub.url.rsplit("/governance/", 1)[0] + "/mcp"
        self.install(extra=f'\n[mcp_servers.mezmo]\nurl = "{url}"\nenv_http_headers = {{ Authorization = "EXAMPLE_MCP_AUTH" }}\n')

        result = self.doctor(EXAMPLE_MCP_AUTH="Token mcp7\nx9z2")

        self.assertNotIn("Traceback", result.stderr)
        line = self.assertStatus(result, "Codex MCP connect", "warn")
        self.assertIn("ValueError", line)
        self.assertNotIn("x9z2", result.stdout)
        self.assertNotIn("mcp7", result.stdout)


class CodexPluginTests(DoctorTestCase):
    """The native plugin: `codex app-server` hooks/list answers for trust, as Codex 0.163.0 did live."""

    def install(self, trust: str = "trusted", enabled: bool = True, listed: bool = True, server: str = "",
                name: str = "mezmo", also: str = "") -> None:
        folder = self.home / ".codex/plugins/cache/mezmo" / name / "0.2.0"
        shutil.copytree(REPO / "codex", folder, dirs_exist_ok=True)
        self.write(".codex/config.toml", "".join(f'[plugins."{each}@mezmo"]\nenabled = true\n' for each in (name, also) if each))
        plugin = f"{name}@mezmo"
        key = f"{plugin}:hooks/hooks.json"
        # The second handler of each group is the ledger hook, which governs nothing: untrusted here, it must fail no check.
        hooks = [
            {"key": f"{key}:pre_tool_use:0:0", "eventName": "preToolUse", "pluginId": plugin,
             "command": f'python3 "{folder}/mezmo_governance_hook.py" || {{ exit 2; }}',
             "enabled": enabled, "currentHash": "sha256:aa", "trustStatus": trust},
            {"key": f"{key}:pre_tool_use:0:1", "eventName": "preToolUse", "pluginId": plugin,
             "command": f'python3 "{folder}/mezmo_ledger_hook.py" || true',
             "enabled": True, "currentHash": "sha256:cc", "trustStatus": "untrusted"},
            {"key": f"{key}:post_tool_use:0:0", "eventName": "postToolUse", "pluginId": plugin,
             "command": f'python3 "{folder}/mezmo_governance_hook.py"',
             "enabled": True, "currentHash": "sha256:bb", "trustStatus": "untrusted"},
            {"key": f"{key}:post_tool_use:0:1", "eventName": "postToolUse", "pluginId": plugin,
             "command": f'python3 "{folder}/mezmo_ledger_hook.py" || true',
             "enabled": True, "currentHash": "sha256:dd", "trustStatus": "untrusted"},
        ]
        self.ledger = hooks[1]
        self.fake_codex(hooks if listed else [], server)

    def test_a_trusted_plugin_passes(self) -> None:
        for trust in ("trusted", "managed"):
            with self.subTest(trust=trust):
                self.install(trust)

                result = self.doctor()

                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn("mezmo@mezmo is installed", self.assertStatus(result, "Codex plugin", "ok"))
                self.assertIn(f"hook is {trust}", self.assertStatus(result, "Codex plugin trust", "ok"))
                self.assertStatus(result, "Codex smoke", "ok")
                self.assertNotIn("not installed", result.stdout)
                calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
                self.assertEqual([call[1].get("method") for call in calls], ["initialize", "initialized", "hooks/list"])
                self.assertEqual(calls[0][0], ["app-server"])
                self.calls.unlink()

    def test_the_old_plugin_name_says_how_to_move_without_a_gap_in_governance(self) -> None:
        # Codex keeps the old plugin and its hooks after the rename, at its last version, and says nothing.
        self.install(name="mezmo-governance")

        result = self.doctor()

        line = self.assertStatus(result, "Codex plugin name", "warn")
        self.assertIn("mezmo-governance@mezmo is the plugin's old name and gets no updates", line)
        steps = ("codex plugin marketplace upgrade mezmo", "codex plugin add mezmo@mezmo", "/hooks",
                 "codex plugin remove mezmo-governance@mezmo", "ask Codex to set up Mezmo")
        places = [line.index(step) for step in steps]
        self.assertEqual(places, sorted(places), line)
        self.assertIn("hook is trusted", self.assertStatus(result, "Codex plugin trust", "ok"))

    def test_both_plugin_names_at_once_say_the_hooks_run_twice(self) -> None:
        self.install(also="mezmo-governance")

        line = self.assertStatus(self.doctor(), "Codex plugin name", "warn")

        # An untrusted hook doesn't run, so twice only once both are trusted.
        self.assertIn("once you trust both, every Mezmo hook runs twice", line)
        # The old plugin's ~/.mezmo/bin/mezmo-setup finds nothing once that plugin is gone; setup writes it again.
        remove, setup = (line.index(step) for step in ("codex plugin remove mezmo-governance@mezmo", "ask Codex to set up Mezmo"))
        self.assertLess(remove, setup, line)
        self.assertNotIn("codex plugin add", line)

    def test_the_new_plugin_name_alone_warns_of_nothing(self) -> None:
        self.install()

        self.assertEqual(self.lines(self.doctor(), "Codex plugin name"), [])

    def test_an_untrusted_changed_off_or_missing_hook_fails(self) -> None:
        cases = [
            ({"trust": "untrusted"}, "not trusted, so Codex skips it"),
            ({"trust": "modified"}, "changed since you trusted it"),
            ({"enabled": False}, "turned off in /hooks"),
            ({"listed": False}, "lists no PreToolUse hook"),
        ]
        for kwargs, words in cases:
            with self.subTest(kwargs=kwargs):
                self.install(**kwargs)  # type: ignore[arg-type]

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                line = self.assertStatus(result, "Codex plugin trust", "FAIL")
                self.assertIn(words, line)
                self.assertIn("Fix:", line)

    def test_an_untrusted_plugin_names_the_fix(self) -> None:
        self.install("untrusted")

        line = self.assertStatus(self.doctor(), "Codex plugin trust", "FAIL")

        self.assertIn("Fix: start codex, run /hooks, and trust all six Mezmo hooks", line)

    def test_the_ledger_hook_is_not_the_governance_hook(self) -> None:
        # Both are PreToolUse hooks of the plugin; only the one that runs the governance script checks a call.
        self.install()

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(self.lines(result, "Codex plugin trust")), 1, result.stdout)
        self.assertEqual(len(self.lines(result, "Codex smoke")), 1, result.stdout)
        self.assertNotIn("mezmo_ledger_hook.py", result.stdout)
        self.assertNotIn("is missing", result.stdout)
        # With only the ledger hook listed, no hook checks a call.
        self.fake_codex([self.ledger])

        result = self.doctor()

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("lists no PreToolUse hook", self.assertStatus(result, "Codex plugin trust", "FAIL"))
        self.assertEqual(self.lines(result, "Codex smoke"), [])

    def test_an_unknown_answer_is_info_not_a_pass_or_a_fail(self) -> None:
        cases = [
            ("sys.exit(1)", "codex app-server gave no answer"),
            ("print('not json', flush=True)", "codex app-server gave no answer"),
            (
                "for line in sys.stdin:\n"
                "    print(json.dumps({'id': json.loads(line).get('id'), 'error': {'message': 'unknown method'}}), flush=True)\n",
                "unknown method",
            ),
        ]
        for server, words in cases:
            with self.subTest(server=server):
                self.install(server=server)

                result = self.doctor()

                self.assertEqual(result.returncode, 0, result.stdout)
                line = self.assertStatus(result, "Codex plugin trust", "info")
                self.assertIn("not checked", line)
                self.assertIn(words, line)

    def test_without_codex_on_path_trust_is_info(self) -> None:
        self.install()
        (self.bin / "codex").unlink()

        result = self.doctor()

        self.assertIn("codex is not on PATH", self.assertStatus(result, "Codex plugin trust", "info"))

    def test_without_the_native_plugin_there_is_no_plugin_line(self) -> None:
        self.install()
        self.write(".codex/config.toml", 'model = "x"\n')

        result = self.doctor()

        self.assertEqual(self.lines(result, "Codex plugin"), [])
        self.assertEqual(self.lines(result, "Codex plugin trust"), [])
        self.assertFalse(self.calls.exists())
        self.assertIn("not installed", self.lines(result, "Codex")[1])


class OtherHookAgentTests(DoctorTestCase):
    def test_cursor_needs_fail_closed(self) -> None:
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.cursor/hooks/mezmo_governance_hook.py}"'
        for fail_closed, status in ((True, "ok"), (False, "FAIL")):
            with self.subTest(fail_closed=fail_closed):
                self.write(".cursor/hooks.json", {"version": 1, "hooks": {"preToolUse": [{"command": command, "failClosed": fail_closed}]}})
                result = self.doctor()
                self.assertTrue(self.lines(result, "Cursor hook")[1].startswith(status), result.stdout)
                self.assertStatus(result, "Cursor smoke", "ok")

    def test_a_typo_in_a_group_with_a_fail_closed_fail_stays_a_skip(self) -> None:
        # A hook without failClosed fails, but the doctor still checks everything after it.
        self.agent("cursor-agent", "2026.10.14-941492e")
        self.copy_hook("cursor", ".cursor/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.cursor/hooks/mezmo_governance_hook.py}"'
        self.write(".cursor/hooks.json", {"version": 1, "hooks": {"preToolUse": [{"command": command}]}})

        result = self.doctor("--check", "cursor.cursor-hok")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "cursor-hok", "skip")

    def test_mezmo_governance_hook_must_name_the_agent_it_checks(self) -> None:
        # Another agent's script sends its own tool_namespace, so the Droid rules in Mezmo never match.
        self.agent("droid", "0.244.0")
        self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}" || exit 2'
        self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
        for adapter, status in (("codex", "FAIL"), ("droid", None)):
            with self.subTest(adapter=adapter):
                moved = self.copy_hook(adapter, f"elsewhere/{adapter}/mezmo_governance_hook.py")

                result = self.doctor(MEZMO_GOVERNANCE_HOOK=str(moved))

                self.assertStatus(result, "Droid smoke", "ok")
                script = self.lines(result, "Droid hook script")
                if status is None:
                    self.assertEqual(script, [], result.stdout)
                    self.assertEqual(result.returncode, 0, result.stdout)
                    continue
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertTrue(script and script[0].startswith("FAIL"), result.stdout)
                self.assertIn('AGENT = "codex"', script[0])
                self.assertIn("Droid rules", script[0])
                self.assertIn("MEZMO_GOVERNANCE_HOOK", script[0])

    def test_one_override_for_two_agents_fails_the_one_it_is_not_for(self) -> None:
        # The smoke runs a shared script once; the AGENT check still names each agent.
        self.agent("droid", "0.244.0")
        self.agent("devin-desktop", "1.126.0")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}" || exit 2'
        self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
        self.write(".codeium/windsurf/hooks.json", self.windsurf_config(" || exit 2"))
        moved = self.copy_hook("droid", "elsewhere/mezmo_governance_hook.py")

        result = self.doctor(MEZMO_GOVERNANCE_HOOK=str(moved))

        self.assertEqual(self.lines(result, "Droid hook script"), [], result.stdout)
        script = self.lines(result, "Windsurf hook script")
        self.assertEqual(len(script), 1, result.stdout)
        self.assertTrue(script[0].startswith("FAIL") and 'AGENT = "droid"' in script[0], script)

    def test_a_smoke_id_fails_when_its_script_is_for_another_agent(self) -> None:
        # --check hides the hook script FAIL; the smoke ran that script, so its ok must not pass alone.
        self.agent("droid", "0.244.0")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}" || exit 2'
        self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
        moved = self.copy_hook("codex", "elsewhere/codex/mezmo_governance_hook.py")

        result = self.doctor("--check", "smoke.droid-smoke", MEZMO_GOVERNANCE_HOOK=str(moved))

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertStatus(result, "Droid smoke", "ok")
        self.assertIn("smoke.droid-hook-script failed", self.assertStatus(result, "droid-smoke", "FAIL"))
        # The right script for Droid still passes alone.
        moved = self.copy_hook("droid", "elsewhere/droid/mezmo_governance_hook.py")
        result = self.doctor("--check", "smoke.droid-smoke", MEZMO_GOVERNANCE_HOOK=str(moved))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()], ["ok    Droid smoke"])

    def test_copilot_smoke_id_finds_its_agent(self) -> None:
        # Copilot's smoke says "Copilot CLI", its agent's name (main's da83aa5): its smoke id must reach that
        # agent's lines, or --check smoke.copilot-cli-smoke passes where the full report fails (sd:12829).
        self.agent("copilot", "GitHub Copilot CLI 1.0.95.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        good = json.loads((REPO / "copilot/hooks.example.json").read_text())["hooks"]["preToolUse"][0]
        self.write(".copilot/hooks/mezmo-governance.json",
                   {"version": 1, "disableAllHooks": True, "hooks": {"preToolUse": [good]}})
        self.assertEqual(self.doctor().returncode, 1)
        for check in ("smoke.copilot-cli-smoke", "smoke"):
            with self.subTest(check=check):
                result = self.doctor("--check", check)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("copilot.copilot-hooks", result.stdout)
        # A hook script made for another agent fails Copilot's smoke as it fails Droid's.
        self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [good]}})
        moved = self.copy_hook("codex", "elsewhere/codex/mezmo_governance_hook.py")
        result = self.doctor("--check", "smoke.copilot-cli-smoke", MEZMO_GOVERNANCE_HOOK=str(moved))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("smoke.copilot-cli-hook-script failed", self.assertStatus(result, "copilot-cli-smoke", "FAIL"))

    def test_a_shared_script_smoke_id_fails_for_the_agent_it_is_not_for(self) -> None:
        # The smoke runs the shared script once, as Droid's; Windsurf's smoke id has no line of its own.
        self.agent("droid", "0.244.0")
        self.agent("devin-desktop", "1.126.0")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}" || exit 2'
        self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]})
        self.write(".codeium/windsurf/hooks.json", self.windsurf_config(" || exit 2"))
        moved = self.copy_hook("droid", "elsewhere/mezmo_governance_hook.py")

        result = self.doctor("--check", "smoke.windsurf-smoke", MEZMO_GOVERNANCE_HOOK=str(moved))

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("smoke.windsurf-hook-script", self.assertStatus(result, "windsurf-smoke", "FAIL"))
        self.assertEqual(self.doctor("--check", "smoke.droid-smoke", MEZMO_GOVERNANCE_HOOK=str(moved)).returncode, 0)

    def test_droid_needs_the_guard(self) -> None:
        self.agent("droid", "0.244.0")
        self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}"'
        for suffix, status in ((" || { echo 'failed' >&2; exit 2; }", "ok"), ("", "FAIL")):
            with self.subTest(guard=bool(suffix)):
                self.write(".factory/hooks.json", {"PreToolUse": [{"hooks": [{"type": "command", "command": command + suffix}]}]})
                result = self.doctor()
                self.assertTrue(self.lines(result, "Droid hook")[1].startswith(status), result.stdout)
                self.assertStatus(result, "Droid smoke", "ok")

    def test_droid_reads_hooks_json_over_settings_json_and_obeys_hooks_disabled(self) -> None:
        # Droid 0.244.0 lays hooks.json over the settings.json hooks, one event at a time.
        self.agent("droid", "0.244.0")
        self.copy_hook("droid", ".factory/hooks/mezmo_governance_hook.py")
        mezmo = [{"hooks": [{"type": "command", "command": 'python3 "$HOME/.factory/hooks/mezmo_governance_hook.py" || exit 2'}]}]
        other = [{"hooks": [{"type": "command", "command": "other-hook"}]}]
        cases = [
            ({"settings.json": {"hooks": {"PreToolUse": mezmo}}}, "ok", "in ~/.factory/settings.json"),
            ({"settings.json": {"hooks": {"PreToolUse": mezmo}}, "hooks.json": {"PreToolUse": other}}, None, ""),
            ({"hooks.json": {"PreToolUse": mezmo, "hooksDisabled": True}}, "FAIL", "hooksDisabled turns every hook off"),
            ({"settings.json": {"hooks": {"hooksDisabled": True}}, "hooks.json": {"PreToolUse": mezmo}}, "FAIL", "hooksDisabled"),
            ({"settings.json": {"hooks": {"hooksDisabled": True}}, "hooks.json": {"PreToolUse": mezmo, "hooksDisabled": False}}, "ok", ""),
        ]
        for files, status, words in cases:
            with self.subTest(files=files):
                for name in ("settings.json", "hooks.json"):
                    (self.home / ".factory" / name).unlink(missing_ok=True)
                for name, content in files.items():
                    self.write(f".factory/{name}", content)
                result = self.doctor()
                if status is None:
                    self.assertIn("not installed", self.lines(result, "Droid")[-1])
                    continue
                shown = self.lines(result, "Droid hooks") or self.lines(result, "Droid hook")
                self.assertTrue(shown[0].startswith(status), result.stdout)
                self.assertIn(words, shown[0])

    def windsurf_config(self, suffix: str, events: tuple = ("pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use")) -> dict:
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.codeium/windsurf/hooks/mezmo_governance_hook.py}"'
        return {"hooks": {event: [{"command": command + suffix}] for event in events}}

    def test_windsurf_needs_the_guard(self) -> None:
        self.agent("devin-desktop", "1.126.0")
        self.copy_hook("windsurf", ".codeium/windsurf/hooks/mezmo_governance_hook.py")
        for suffix, status in ((" || { echo 'failed' >&2; exit 2; }", "ok"), ("", "FAIL")):
            with self.subTest(guard=bool(suffix)):
                self.write(".codeium/windsurf/hooks.json", self.windsurf_config(suffix))
                result = self.doctor()
                self.assertTrue(self.lines(result, "Windsurf hook")[1].startswith(status), result.stdout)
                self.assertStatus(result, "Windsurf smoke", "ok")
                self.assertTrue(self.lines(result, "Windsurf")[0].startswith("ok    Windsurf: 1.126.0"), result.stdout)

    def test_windsurf_names_each_action_its_hook_does_not_gate(self) -> None:
        self.agent("devin-desktop", "1.126.0")
        self.copy_hook("windsurf", ".codeium/windsurf/hooks/mezmo_governance_hook.py")
        self.write(".codeium/windsurf/hooks.json", self.windsurf_config(" || exit 2", ("pre_run_command", "pre_read_code")))
        result = self.doctor()
        failed = [line for line in self.lines(result, "Windsurf hook") if line.startswith("FAIL")]
        self.assertEqual(len(failed), 2, result.stdout)
        self.assertIn("no Mezmo hook on pre_write_code", failed[0])
        self.assertIn("no Mezmo hook on pre_mcp_tool_use", failed[1])

    def test_windsurf_without_a_command_hook_is_still_checked(self) -> None:
        self.agent("devin-desktop", "1.126.0")
        self.copy_hook("windsurf", ".codeium/windsurf/hooks/mezmo_governance_hook.py")
        self.write(".codeium/windsurf/hooks.json", self.windsurf_config(" || exit 2", ("pre_read_code",)))
        result = self.doctor()
        failed = [line for line in self.lines(result, "Windsurf hook") if line.startswith("FAIL")]
        self.assertEqual(len(failed), 3, result.stdout)
        self.assertIn("no Mezmo hook on pre_run_command", failed[0])
        self.assertStatus(result, "Windsurf smoke", "ok")

    def test_windsurf_fails_a_hooks_json_windsurf_would_drop(self) -> None:
        # Windsurf 1.126.0 drops the whole file when it fails its check, so no hook in it runs.
        self.agent("devin-desktop", "1.126.0")
        self.copy_hook("windsurf", ".codeium/windsurf/hooks/mezmo_governance_hook.py")
        config = self.windsurf_config(" || exit 2")
        for extra, words in (({"version": 1}, "top-level key version"), ({"hooks": {**config["hooks"], "on_stop": []}}, "event on_stop")):
            with self.subTest(extra=extra):
                self.write(".codeium/windsurf/hooks.json", {**config, **extra})
                result = self.doctor()
                shown = self.lines(result, "Windsurf hooks")
                self.assertTrue(shown[0].startswith("FAIL"), result.stdout)
                self.assertIn(words, shown[0])
                self.assertIn("so every tool call runs ungoverned", shown[0])

    def antigravity_config(self, **spec: Any) -> dict:
        return {**json.loads((REPO / "antigravity/hooks.example.json").read_text()), **spec}

    def test_antigravity_fails_closed_without_a_guard(self) -> None:
        # Antigravity CLI 1.4.0 blocked the tool on a hook exit 1, exit 2, crash, non-JSON output and timeout, live.
        self.agent("agy", "1.4.0")
        self.copy_hook("antigravity", ".gemini/config/hooks/mezmo_governance_hook.py")
        self.write(".gemini/config/hooks.json", self.antigravity_config(other={"PreInvocation": [{"command": "other-hook"}]}))
        result = self.doctor()
        hook = self.lines(result, "Antigravity CLI hook")
        self.assertTrue(hook[0].startswith("ok    Antigravity CLI hook: PreToolUse hook mezmo-governance in ~/.gemini/config/hooks.json"), result.stdout)
        self.assertTrue(hook[1].startswith("ok    Antigravity CLI hook: fails closed"), result.stdout)
        self.assertStatus(result, "Antigravity CLI smoke", "ok")
        self.assertEqual(self.lines(result, "Antigravity CLI hooks"), [])

    def test_antigravity_fails_a_disabled_hook_and_a_file_antigravity_would_drop(self) -> None:
        # Antigravity CLI 1.4.0 skips a named hook with "enabled": false, and drops a file it cannot read whole, live.
        self.agent("agy", "1.4.0")
        self.copy_hook("antigravity", ".gemini/config/hooks/mezmo_governance_hook.py")
        mezmo = self.antigravity_config()["mezmo-governance"]
        cases = [
            ({"mezmo-governance": {**mezmo, "enabled": False}}, '"enabled": false'),
            ({"mezmo-governance": {**mezmo, "ENABLED": False}}, '"enabled": false'),
            ({"other": {"PostToolUse": [{"hooks": [{"command": "x", "timeout": 1.5}]}]}}, "timeout"),
        ]
        for extra, words in cases:
            with self.subTest(extra=extra):
                self.write(".gemini/config/hooks.json", self.antigravity_config(**extra))
                result = self.doctor()
                shown = self.lines(result, "Antigravity CLI hooks")
                self.assertTrue(shown[0].startswith("FAIL"), result.stdout)
                self.assertIn(words, shown[0])
                self.assertIn("so every tool call runs ungoverned", shown[0])

    def test_an_antigravity_handler_outside_a_matcher_group_is_not_installed(self) -> None:
        # Antigravity CLI 1.4.0 ignores a flat handler under PreToolUse: it runs only handlers in a matcher group.
        self.agent("agy", "1.4.0")
        handler = self.antigravity_config()["mezmo-governance"]["PreToolUse"][0]["hooks"][0]
        self.write(".gemini/config/hooks.json", {"mezmo-governance": {"PreToolUse": [handler]}})
        result = self.doctor()
        self.assertIn("not installed", self.lines(result, "Antigravity CLI")[-1])

    def test_an_antigravity_command_that_only_contains_the_hook_name_is_not_ours(self) -> None:
        # A user's own script whose name holds ours, like other agents' handlers, is not the hook.
        sys.path.insert(0, str(DOCTOR.parent))
        import doctor

        for command in ("python3 ~/bin/not_mezmo_governance_hook.py", "python3 ~/.gemini/hooks/mezmo_governance_hook.py.bak"):
            with self.subTest(command=command):
                config = {"mine": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}]}}
                self.assertEqual(doctor.antigravity_hooks(config), [])
        ours = {"mine": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": 'python3 "$HOME/.gemini/hooks/mezmo_governance_hook.py"'}]}]}}
        self.assertEqual(len(doctor.antigravity_hooks(ours)), 1)

    def test_gemini_needs_the_guard(self) -> None:
        self.agent("gemini", "0.64.0")
        self.copy_hook("gemini-cli", ".gemini/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.gemini/hooks/mezmo_governance_hook.py}"'
        for suffix, status in ((" || { echo 'failed' >&2; exit 2; }", "ok"), ("", "FAIL")):
            with self.subTest(guard=bool(suffix)):
                self.write(".gemini/settings.json", {"hooks": {"BeforeTool": [{"matcher": "*", "hooks": [{"type": "command", "command": command + suffix}]}]}})
                result = self.doctor()
                self.assertTrue(self.lines(result, "Gemini CLI hook")[1].startswith(status), result.stdout)
                self.assertStatus(result, "Gemini CLI smoke", "ok")

    def test_gemini_with_the_old_guard_warns(self) -> None:
        self.agent("gemini", "0.64.0")
        self.copy_hook("gemini-cli", ".gemini/hooks/mezmo_governance_hook.py")
        command = 'python3 "${MEZMO_GOVERNANCE_HOOK:-$HOME/.gemini/hooks/mezmo_governance_hook.py}"'
        self.write(".gemini/settings.json", {"hooks": {"BeforeTool": [{"matcher": "*", "hooks": [{"type": "command", "command": command + OLD_GUARD}]}]}})

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("gemini-cli/settings.example.json", self.assertStatus(result, "Gemini CLI guard", "warn"))

    def test_a_disabled_gemini_extension_or_hook_fails(self) -> None:
        self.agent("gemini", "0.64.0")
        shutil.copytree(REPO / "gemini-cli", self.home / ".gemini/extensions/mezmo-governance")
        enablement = ".gemini/extensions/extension-enablement.json"
        # What gemini extensions disable and the /hooks panel wrote, Gemini CLI 0.64.0.
        cases = [
            ({enablement: {"mezmo-governance": {"overrides": [f"!{self.home}/*"]}}}, f"turned off in {self.home}"),
            ({enablement: {"mezmo-governance": {"overrides": [f"{self.home}/*", f"!{self.tmp}/work/*"]}}}, f"turned off in {self.tmp}/work"),
            ({".gemini/settings.json": {"hooksConfig": {"disabled": ["mezmo-governance"]}}}, "hooksConfig.disabled"),
            ({".gemini/settings.json": {"hooksConfig": {"enabled": False}}}, "hooksConfig.enabled"),
        ]
        for files, words in cases:
            with self.subTest(words=words):
                for relative in (enablement, ".gemini/settings.json"):
                    (self.home / relative).unlink(missing_ok=True)
                for relative, content in files.items():
                    self.write(relative, content)

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertTrue(any(line.startswith("FAIL") and words in line for line in self.lines(result, "Gemini CLI hook")), result.stdout)
        self.write(enablement, {"mezmo-governance": {"overrides": [f"!{self.home}/*", f"{self.home}/*"]}})
        (self.home / ".gemini/settings.json").unlink()
        self.assertEqual(self.doctor().returncode, 0)

    def test_copilot_hook_file_checks(self) -> None:
        self.agent("copilot", "GitHub Copilot CLI 1.0.95.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        example = json.loads((REPO / "copilot/hooks.example.json").read_text())
        good = example["hooks"]["preToolUse"][0]
        cases = [
            ({"version": 1, "hooks": {"preToolUse": [good]}}, "Copilot hook", "ok"),
            ({"version": 1, "hooks": {"PreToolUse": [good]}}, "Copilot hook", "FAIL"),
            ({"version": 1, "hooks": {"preToolUse": [{**good, "bash": good["bash"].replace(" preToolUse", "")}]}}, "Copilot hook", "FAIL"),
            ({"version": 1, "disableAllHooks": True, "hooks": {"preToolUse": [good]}}, "Copilot hooks", "FAIL"),
        ]
        for config, subject, status in cases:
            with self.subTest(config=config):
                self.write(".copilot/hooks/mezmo-governance.json", config)
                result = self.doctor()
                self.assertTrue(any(line.startswith(status) for line in self.lines(result, subject)), result.stdout)
        self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [good]}})
        self.assertStatus(self.doctor(), "Copilot CLI smoke", "ok")
        checks = json.loads(self.doctor("--json").stdout)["checks"]
        smoke = [check for check in checks if check["subject"] == "Copilot CLI smoke"]
        self.assertEqual([check["agent"] for check in smoke], ["copilot"], checks)

    def test_copilot_hook_without_the_guard_fails(self) -> None:
        # VS Code Local reads the same file and runs the tool when the hook exits other than 0 or 2.
        self.agent("copilot", "GitHub Copilot CLI 1.0.98.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        good = json.loads((REPO / "copilot/hooks.example.json").read_text())["hooks"]["preToolUse"][0]
        for command, status in ((good["bash"], "ok"), (good["bash"].split(" || ")[0], "FAIL")):
            with self.subTest(status=status):
                self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [{**good, "bash": command}]}})
                lines = self.lines(self.doctor(), "Copilot hook")
                self.assertTrue(any(line.startswith(status) and "exit 2 guard" in line for line in lines), lines)

    def test_copilot_powershell_command_is_checked(self) -> None:
        # Copilot on Windows runs the powershell field; a powershell-only entry is still our hook.
        self.agent("copilot", "GitHub Copilot CLI 1.0.98.")
        self.copy_hook("copilot", ".copilot/hooks/mezmo_governance_hook.py")
        good = json.loads((REPO / "copilot/hooks.example.json").read_text())["hooks"]["preToolUse"][0]
        powershell = good["powershell"]
        cases = [
            ({**good}, "ok", "exit 2 guard"),
            ({**good, "powershell": powershell.split(";")[0]}, "FAIL", "exit 2 guard"),
            ({**good, "powershell": powershell.replace(" preToolUse", "")}, "FAIL", "event name preToolUse"),
            ({key: value for key, value in good.items() if key != "bash"}, "ok", "preToolUse hook in"),
        ]
        for handler, status, words in cases:
            with self.subTest(handler=handler):
                self.write(".copilot/hooks/mezmo-governance.json", {"version": 1, "hooks": {"preToolUse": [handler]}})
                result = self.doctor()
                lines = self.lines(result, "Copilot hook (PowerShell)")
                self.assertTrue(any(line.startswith(status) and words in line for line in lines), lines)
                # Off Windows, Copilot runs the bash field: a handler without one runs no hook here.
                missing = [line for line in self.lines(result, "Copilot hook") if "has no bash command" in line]
                self.assertEqual(bool(missing), "bash" not in handler, result.stdout)

    def test_copilot_home_moves_the_hook_folder(self) -> None:
        self.agent("copilot", "GitHub Copilot CLI 1.0.95.")
        example = json.loads((REPO / "copilot/hooks.example.json").read_text())
        self.write("copilot-home/hooks/mezmo-governance.json", example)

        result = self.doctor(COPILOT_HOME=str(self.home / "copilot-home"))

        lines = self.lines(result, "Copilot hook")
        self.assertTrue(lines and all(line.startswith("ok ") for line in lines), lines)
        self.assertIn("copilot-home", lines[0])

    def install_goose(self, root: Path, hooks: dict | None = None) -> None:
        folder = root / ".agents/plugins/mezmo-governance"
        (folder / "hooks").mkdir(parents=True)
        shutil.copy(REPO / "goose/plugin.json", folder)
        shutil.copy(REPO / "goose/mezmo_governance_hook.py", folder)
        text = json.dumps(hooks) if hooks else (REPO / "goose/hooks/hooks.json").read_text()
        (folder / "hooks/hooks.json").write_text(text)

    def test_goose_plugin_passes_as_shipped(self) -> None:
        self.agent("goose", " 1.54.0")
        self.install_goose(self.home)

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("on_failure", self.lines(result, "Goose plugin")[1])
        self.assertStatus(result, "Goose smoke", "ok")
        self.assertEqual(self.lines(result, "Goose hook copy"), [])

    def test_a_hook_copy_from_an_older_release_warns(self) -> None:
        # An older copy still denies when Mezmo is down, but lacks later fixes, such as the delegate deny.
        self.agent("goose", " 1.54.0")
        self.install_goose(self.home)
        hook = self.home / ".agents/plugins/mezmo-governance/mezmo_governance_hook.py"
        hook.write_text(hook.read_text() + "\n# an older release\n")

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Goose smoke", "ok")
        line = self.assertStatus(result, "Goose hook copy", "warn")
        self.assertIn("differs from this repo", line)
        self.assertIn(f"{shlex.quote(str(REPO / 'mezmo-governance'))} install goose", line)

    def test_goose_without_on_failure_or_with_a_star_matcher_fails(self) -> None:
        self.agent("goose", " 1.54.0")
        shipped = json.loads((REPO / "goose/hooks/hooks.json").read_text())
        handler = dict(shipped["hooks"]["PreToolUse"][0]["hooks"][0])
        no_block = {"hooks": {"PreToolUse": [{"hooks": [{k: v for k, v in handler.items() if k != "on_failure"}]}]}}
        star = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [handler]}]}}
        for hooks, words in ((no_block, "on_failure"), (star, 'matcher "*"')):
            with self.subTest(words=words):
                root = self.tmp / words.replace('"', "").replace(" ", "-").replace("*", "star")
                self.install_goose(root, hooks)
                result = self.doctor(GOOSE_PATH_ROOT=str(root))
                self.assertEqual(result.returncode, 1)
                self.assertTrue(any(line.startswith("FAIL") and words in line for line in self.lines(result, "Goose plugin")), result.stdout)

    def test_a_disabled_goose_plugin_fails(self) -> None:
        # Goose 1.54.0 crates/goose/src/plugins/discovery.rs: settings.json disabledPlugins, config.yaml plugins.<root>.enabled.
        self.agent("goose", " 1.54.0")
        self.install_goose(self.home)
        folder = self.home / ".agents/plugins/mezmo-governance"
        cases = [
            (".config/goose/settings.json", json.dumps({"disabledPlugins": ["mezmo-governance"]}), "disabledPlugins"),
            (".config/goose/config.yaml", f"GOOSE_MODE: auto\nplugins:\n  {folder}:\n    enabled: false\n  /other:\n    enabled: true\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins:\n  '{folder}': {{enabled: false}}\n", "enabled: false"),
            # Quoted keys, and the spellings YAML gives false.
            (".config/goose/config.yaml", f"'plugins':\n  {folder}:\n    \"enabled\": false\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins:\n  {folder}: {{'enabled': False}}\n", "enabled: false"),
            # The whole map in braces, on one line or more.
            (".config/goose/config.yaml", f"plugins: {{{folder}: {{enabled: false}}}}\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins: {{'/other': {{enabled: true}}, \"{folder}\": {{\"enabled\": false}}}}\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins: {{\n  {folder}: {{\n    enabled: false\n  }}\n}}\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins:\n  {folder}: {{\n    enabled: false\n  }}\n", "enabled: false"),
            # A comment after the map's key, after the plugin's, or on its own line changes nothing in YAML.
            (".config/goose/config.yaml", f"plugins: # mine\n  {folder}:\n    enabled: false\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins:\n  {folder}: # mine\n    enabled: false\n", "enabled: false"),
            (".config/goose/config.yaml", f"plugins:\n# mine\n  {folder}:\n  # off\n    enabled: false\n", "enabled: false"),
        ]
        for relative, text, words in cases:
            with self.subTest(text=text):
                shutil.rmtree(self.home / ".config", ignore_errors=True)
                self.write(relative, text)

                result = self.doctor()

                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertTrue(any(line.startswith("FAIL") and words in line for line in self.lines(result, "Goose plugin")), result.stdout)
        self.write(".config/goose/config.yaml",
                   f"plugins: # mine\n  {folder}: # enabled: false\n    # enabled: false\n    enabled: true\n  /other:\n    enabled: false\n")
        self.assertEqual(self.doctor().returncode, 0)
        self.write(".config/goose/config.yaml",
                   f"plugins: {{{folder}: {{enabled: true}}, /other: {{enabled: false}}}}\nother: {{{folder}: {{enabled: false}}}}\n")
        self.assertEqual(self.doctor().returncode, 0)
        # Braces in a comment are no setting; a # inside quotes starts no comment.
        for text, code in (
            (f"plugins:\n  {folder}: # was: {{{folder}: {{enabled: false}}}}\n    enabled: true\n", 0),
            (f"plugins: {{ # {{{folder}: {{enabled: false}}}}\n  {folder}: {{enabled: true}}\n}}\n", 0),
            (f"plugins: {{'/a #1': {{enabled: true}}, {folder}: {{enabled: false}}}}\n", 1),
        ):
            with self.subTest(text=text):
                self.write(".config/goose/config.yaml", text)
                self.assertEqual(self.doctor().returncode, code)

    def test_goose_incomplete_install_fails(self) -> None:
        self.agent("goose", " 1.54.0")
        (self.home / ".agents/plugins/mezmo-governance").mkdir(parents=True)

        result = self.doctor()

        self.assertIn("lacks plugin.json", self.assertStatus(result, "Goose plugin", "FAIL"))


class TypeScriptAgentTests(DoctorTestCase):
    def opencode_folder(self) -> None:
        shutil.copytree(REPO / "opencode", self.home / ".config/opencode/mezmo-governance")

    def test_opencode_2_with_options_and_a_key_file_passes(self) -> None:
        self.agent("opencode", "opencode v2.0.25")
        self.opencode_folder()
        self.write(".config/mezmo/governance-key", CANARY + "\n")
        options = {
            "MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize",
            "MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/governance-key}",
        }
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance", "options": options}]})

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "OpenCode plugin", "ok")
        self.assertEqual([line[:4] for line in self.lines(result, "OpenCode options")], ["ok  ", "ok  "])

    def test_opencode_key_file_named_as_opencode_reads_it_passes(self) -> None:
        # sd:13342 round 18: OpenCode reads {file:} after {env:NAME}, and a relative path from opencode.json's
        # folder; the doctor read both from where it ran, found no file and failed a working setup.
        self.agent("opencode", "opencode v2.0.25")
        self.opencode_folder()
        self.write(".config/mezmo/governance-key", CANARY + "\n")
        for token in ("{file:{env:HOME}/.config/mezmo/governance-key}", "{file:../mezmo/governance-key}"):
            with self.subTest(token=token):
                options = {"MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize",
                           "MEZMO_GOVERNANCE_TOKEN": token}
                self.write(".config/opencode/opencode.json",
                           {"plugins": [{"package": "./mezmo-governance", "options": options}]})
                result = self.doctor()
                self.assertEqual([line[:4] for line in self.lines(result, "OpenCode options")], ["ok  ", "ok  "],
                                 result.stdout)

    def test_opencode_options_from_shell_variables_fail_as_the_service_reads_them(self) -> None:
        # sd:13342 round 23: OpenCode 2.x's background service starts on its own, without the shell's exports
        # (opencode/README.md), so {env:NAME} for such a variable is empty there and the plugin blocks every call.
        # The doctor read the shell's value and said the option was set.
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.write("keys/service", CANARY + "\n")
        for token in ("{env:MY_SERVICE_TOKEN}", "{file:{env:MY_KEYS}/service}"):
            with self.subTest(token=token):
                options = {"MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize",
                           "MEZMO_GOVERNANCE_TOKEN": token}
                self.write(".config/opencode/opencode.json",
                           {"plugins": [{"package": "./mezmo-governance", "options": options}]})
                result = self.doctor(MY_SERVICE_TOKEN=CANARY, MY_KEYS=str(self.home / "keys"))
                self.assertEqual([line[:4] for line in self.lines(result, "OpenCode options")], ["ok  ", "FAIL"],
                                 result.stdout)
                self.assertNotIn(CANARY, result.stdout + result.stderr)

    def test_opencode_set_up_by_setup_follows_the_saved_settings(self) -> None:
        # setup opencode names the plugin without governance options: it reads ~/.mezmo (ledger.ts).
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.set_up_mezmo()
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "OpenCode options", "ok")
        self.assertIn("follows the settings setup saved", line)
        self.assertNotIn("OpenCode read it", result.stdout)
        self.assertStatus(result, "MEZMO_GOVERNANCE_TOKEN", "info")

    def test_opencode_on_saved_settings_ignores_shell_variables_set_for_other_agents(self) -> None:
        # sd:14495: OpenCode's background service sees no shell variable, but the doctor read the shell's
        # MEZMO_GOVERNANCE_URL, set for another agent, as OpenCode's: it then wanted MEZMO_GOVERNANCE_TOKEN too.
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.set_up_mezmo()
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        result = self.doctor(MEZMO_GOVERNANCE_URL="https://api.example.test/governance/workflow/authorize",
                             MEZMO_GOVERNANCE_TOKEN=None)
        self.assertNotIn("OpenCode read it", result.stdout)
        self.assertStatus(result, "MEZMO_GOVERNANCE_TOKEN", "info")
        self.assertIn("follows the settings setup saved", self.assertStatus(result, "OpenCode options", "ok"))

    def test_opencode_with_no_key_to_send_fails_as_the_plugin_blocks(self) -> None:
        # Governance on and no personal access token saved: ledger.ts savedGovernance blocks every call. The
        # doctor resolves the key as the hooks do and fails, never "follows the settings" (sd:13342 round 10).
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.set_up_mezmo(governance=True, pat=None, governance_key=None)
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        line = self.assertStatus(result, "OpenCode options", "FAIL")
        self.assertIn("no personal access token is saved", line)
        self.assertIn("blocks every call", line)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn(CANARY, result.stdout)

    def test_opencode_is_checked_in_the_environment_its_service_reads(self) -> None:
        # Round 16: governance on in production with no token saved there, and MEZMO_MCP_URL in this shell naming
        # dev, where a token is saved: the doctor followed the shell to dev and passed, but OpenCode's background
        # service gets no shell variables, follows the saved URL to production, and blocks every call.
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.set_up_mezmo(governance=True, pat=None, governance_key=None)
        config = self.home / ".mezmo" / "config.json"
        dev = "api.dev.example.test"
        config.write_text(json.dumps({**json.loads(config.read_text()),
                                      "governance": {self.stub.api_host: True, dev: True}}))
        support_settings.save_key(self.home / ".mezmo", "pat", PAT, dev)
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None,
                             MEZMO_MCP_URL="https://mcp.dev.example.test/mcp")
        line = self.assertStatus(result, "OpenCode options", "FAIL")
        # The environment the plugin blocks in (ledger.ts savedGovernance: no key for that host), not this shell's.
        self.assertIn(f"no personal access token is saved for {self.stub.api_host}", line)
        self.assertNotIn(dev, line)
        self.assertIn("blocks every call", line)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_a_malformed_agent_config_fails_that_agent_and_the_doctor_goes_on(self) -> None:
        # The settings check asks each agent which settings it reads; a config it can't parse is that agent's
        # FAIL, never a traceback that ends the report for every agent (sd:13342).
        self.agent("opencode", "opencode v2.5.1")
        self.agent("pi", "1.3.0")
        self.agent("cursor-agent", "2026.10.14")
        for relative in (".config/opencode/opencode.json", ".pi/agent/settings.json"):
            with self.subTest(relative=relative):
                for other in (".config/opencode/opencode.json", ".pi/agent/settings.json"):
                    (self.home / other).unlink(missing_ok=True)
                self.write(relative, "{")
                result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
                self.assertNotIn("Traceback", result.stderr)
                name = "OpenCode" if "opencode" in relative else "Pi"
                line = self.assertStatus(result, f"{name} settings", "FAIL")
                self.assertIn("could not parse", line)
                self.assertEqual(result.returncode, 1, result.stdout)
                # The report went on: the next agents were checked.
                self.assertTrue(self.lines(result, "Cursor"), result.stdout)

    def test_an_unreadable_saved_config_fails_where_the_plugin_follows_it(self) -> None:
        # ledger.ts blocks every call when ~/.mezmo/config.json can't be read (savedGovernance): no ok line.
        self.agent("opencode", "opencode v2.5.1")
        self.opencode_folder()
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance"}]})
        folder = self.home / ".mezmo"
        folder.mkdir(mode=0o700)
        (folder / "config.json").write_text("{")
        result = self.doctor(MEZMO_GOVERNANCE_URL=None, MEZMO_GOVERNANCE_TOKEN=None)
        self.assertIn("can't be read", self.assertStatus(result, "OpenCode options", "FAIL"))
        line = self.assertStatus(result, "saved settings", "FAIL")
        self.assertIn("OpenCode", line)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_opencode_2_problems_fail(self) -> None:
        self.agent("opencode", "opencode v2.0.25")
        self.opencode_folder()
        entry_without_options = {"plugins": ["./mezmo-governance"]}
        missing_file = {"plugins": [{"package": "./mezmo-governance", "options": {
            "MEZMO_GOVERNANCE_URL": "https://api.example.test/authorize",
            "MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/absent}",
        }}]}
        for config, words in ((entry_without_options, "no MEZMO_GOVERNANCE_URL"), (missing_file, "missing or empty")):
            with self.subTest(words=words):
                self.write(".config/opencode/opencode.json", config)
                result = self.doctor()
                self.assertEqual(result.returncode, 1)
                self.assertTrue(any(line.startswith("FAIL") and words in line for line in self.lines(result, "OpenCode options")), result.stdout)

    def test_opencode_1_files_on_2_or_twice_fail(self) -> None:
        self.agent("opencode", "opencode v2.0.25")
        plugins = self.home / ".config/opencode/plugins"
        (plugins / "mezmo-governance").mkdir(parents=True)
        shutil.copy(REPO / "opencode/mezmo-governance.ts", plugins)
        shutil.copy(REPO / "opencode/mezmo-governance/client.ts", plugins / "mezmo-governance")

        result = self.doctor()
        self.assertIn("passes no options", self.assertStatus(result, "OpenCode plugin", "FAIL"))

        self.opencode_folder()
        options = {"MEZMO_GOVERNANCE_URL": "https://api.example.test/a", "MEZMO_GOVERNANCE_TOKEN": "k" * 8}
        self.write(".config/opencode/opencode.json", {"plugins": [{"package": "./mezmo-governance", "options": options}]})
        result = self.doctor()
        self.assertTrue(any("loaded twice" in line for line in self.lines(result, "OpenCode plugin")), result.stdout)

    def test_opencode_1_files_pass_on_1_and_a_stale_client_warns(self) -> None:
        self.agent("opencode", "1.19.0")
        plugins = self.home / ".config/opencode/plugins"
        (plugins / "mezmo-governance").mkdir(parents=True)
        shutil.copy(REPO / "opencode/mezmo-governance.ts", plugins)
        shutil.copy(REPO / "opencode/mezmo-governance/client.ts", plugins / "mezmo-governance")
        shutil.copy(REPO / "opencode/mezmo-governance/client.ts", plugins)

        result = self.doctor()

        statuses = [line[:4] for line in self.lines(result, "OpenCode plugin")]
        self.assertEqual(statuses, ["ok  ", "warn"])
        self.assertTrue(self.lines(result, "OpenCode")[0].startswith("ok    OpenCode: 1.19.0"))

    def test_pi_install_checks(self) -> None:
        self.agent("pi", "1.3.0")
        folder = self.home / ".pi/agent/extensions/mezmo-governance"
        folder.mkdir(parents=True)
        for name in ("mezmo-governance.ts", "client.ts", "package.json"):
            shutil.copy(REPO / "pi" / name, folder)

        result = self.doctor()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertStatus(result, "Pi extension", "ok")

        shutil.copy(REPO / "pi/client.ts", folder.parent)
        (folder / "client.ts").unlink()
        result = self.doctor()
        self.assertEqual([line[:4] for line in self.lines(result, "Pi extension")], ["FAIL", "warn"])

    def test_an_old_pi_warns(self) -> None:
        self.agent("pi", "1.2.0")

        self.assertIn("tested 1.3.0", self.lines(self.doctor(), "Pi")[0])


class ConfigFolderTests(DoctorTestCase):
    def test_each_override_moves_the_folder_the_doctor_reads(self) -> None:
        # A hook written under the moved folder must be found; HOME holds nothing.
        guarded = 'python3 "{}" || exit 2'
        cases = [
            ("claude", "2.1.300", "CLAUDE_CONFIG_DIR", "settings.json", "Claude Code settings",
             lambda hook: {"hooks": {"PreToolUse": [{"hooks": [{**CLAUDE_SETTINGS_HOOK, "command": f'python3 "{hook}"'}]}]}}),
            ("codex", "0.162.1", "CODEX_HOME", "hooks.json", "Codex hook",
             lambda hook: {"hooks": {"PreToolUse": [{"hooks": [{"command": guarded.format(hook)}]}]}}),
            ("gemini", "0.64.0", "GEMINI_CLI_HOME", ".gemini/settings.json", "Gemini CLI hook",
             lambda hook: {"hooks": {"BeforeTool": [{"hooks": [{"command": guarded.format(hook)}]}]}}),
            ("droid", "0.244.0", "FACTORY_HOME_OVERRIDE", ".factory/hooks.json", "Droid hook",
             lambda hook: {"PreToolUse": [{"hooks": [{"command": guarded.format(hook)}]}]}),
        ]
        for binary, version, variable, relative, subject, config in cases:
            with self.subTest(variable=variable):
                folder = self.tmp / variable.lower()
                hook = folder / "mezmo_governance_hook.py"
                hook.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(REPO / "codex" / "mezmo_governance_hook.py", hook)
                shutil.copy(REPO / "codex" / "mezmo_settings.py", folder)
                (folder / relative).parent.mkdir(parents=True, exist_ok=True)
                (folder / relative).write_text(json.dumps(config(hook)))
                self.agent(binary, version)

                result = self.doctor(**{variable: str(folder)})

                self.assertTrue(self.lines(result, subject)[0].startswith("ok"), result.stdout)

    def test_xdg_config_home_moves_opencode_and_pi_dir_moves_pi(self) -> None:
        xdg = self.tmp / "xdg"
        key = xdg / "mezmo" / "governance-key"
        key.parent.mkdir(parents=True)
        key.write_text("not-the-canary\n")
        shutil.copytree(REPO / "opencode", xdg / "opencode" / "mezmo-governance")
        options = {"MEZMO_GOVERNANCE_URL": self.stub.url, "MEZMO_GOVERNANCE_TOKEN": f"{{file:{key}}}"}
        (xdg / "opencode" / "opencode.json").write_text(
            json.dumps({"plugins": [{"package": "./mezmo-governance", "options": options}]})
        )
        self.agent("opencode", "2.0.25")
        pi = self.tmp / "pi-agent"
        pi.mkdir()
        (pi / "settings.json").write_text(json.dumps({"packages": ["npm:other", str(REPO / "pi")]}))
        self.agent("pi", "1.3.0")

        result = self.doctor(XDG_CONFIG_HOME=str(xdg), PI_CODING_AGENT_DIR=str(pi))

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(self.lines(result, "OpenCode plugin")[0].startswith("ok"), result.stdout)
        self.assertIn(f"installed from {REPO / 'pi'}", self.assertStatus(result, "Pi extension", "ok"))

    def test_a_gemini_extension_counts_as_installed(self) -> None:
        shutil.copytree(REPO / "gemini-cli", self.home / ".gemini/extensions/mezmo-governance")
        self.agent("gemini", "0.64.0")

        result = self.doctor()

        self.assertEqual(result.returncode, 0, result.stdout)
        hook = self.lines(result, "Gemini CLI hook")
        self.assertIn("~/.gemini/extensions/mezmo-governance", hook[0])
        self.assertIn("fails closed", hook[1])
        self.assertStatus(result, "Gemini CLI smoke", "ok")


class SmokeTests(DoctorTestCase):
    def install(self, script: str | None = None) -> Path:
        self.agent("claude", "2.1.300 (Claude Code)")
        self.write(".claude/settings.json", {"hooks": {"PreToolUse": [{"hooks": [CLAUDE_SETTINGS_HOOK]}]}})
        path = self.home / ".claude/hooks/mezmo_governance_hook.py"
        if script is not None:
            self.write(".claude/hooks/mezmo_governance_hook.py", script)
        return path

    def test_a_smoke_id_of_a_script_the_doctor_cannot_place_is_not_a_plain_pass(self) -> None:
        # The script denies, but it sets no AGENT: the smoke passed for a hook of unknown agent.
        self.install("import sys; sys.stdin.read(); sys.exit(2)\n")
        self.assertIn("sets no AGENT", self.assertStatus(self.doctor(), "Claude Code hook script", "warn"))

        result = self.doctor("--check", "smoke.claude-code-smoke")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("smoke.claude-code-hook-script warned", self.assertStatus(result, "claude-code-smoke", "warn"))
        data = json.loads(self.doctor("--check", "smoke.claude-code-smoke", "--json").stdout)
        self.assertEqual([(check["id"], check["status"]) for check in data["checks"]], [("smoke.claude-code-smoke", "warn")])

    def test_a_hook_that_lets_the_call_through_fails(self) -> None:
        self.install("import sys; sys.stdin.read()\n")

        result = self.doctor()

        self.assertEqual(result.returncode, 1)
        self.assertIn("did not deny", self.assertStatus(result, "Claude Code smoke", "FAIL"))

    def test_a_missing_hook_script_fails(self) -> None:
        self.install()

        result = self.doctor()

        self.assertIn("is missing", self.assertStatus(result, "Claude Code smoke", "FAIL"))

    def test_the_smoke_test_never_sends_the_real_key_or_url(self) -> None:
        seen = self.tmp / "seen.json"
        self.install(
            "import json, os, sys\n"
            "sys.stdin.read()\n"
            f"open({str(seen)!r}, 'w').write(json.dumps([os.environ['MEZMO_GOVERNANCE_URL'],"
            " os.environ['MEZMO_GOVERNANCE_TOKEN']]))\n"
            "sys.exit(2)\n"
        )

        result = self.doctor()

        self.assertStatus(result, "Claude Code smoke", "ok")
        self.assertEqual(
            json.loads(seen.read_text()),
            ["http://127.0.0.1:9/governance/workflow/authorize", "doctor-smoke"],
        )
        self.assertEqual([request["method"] for request in self.stub.requests], ["GET", "GET"])

    def test_a_smoke_id_fails_when_python3_is_too_old(self) -> None:
        # python3 says 3.8 but runs the hook, which denies; --check hides the python3 FAIL.
        self.install((REPO / "claude-code" / "scripts" / "governance_hook.py").read_text())
        # The hook imports the settings and helpers beside it.
        for module in (REPO / "claude-code" / "scripts").glob("*.py"):
            if module.name != "governance_hook.py":
                shutil.copy(module, self.home / ".claude/hooks")
        (self.bin / "python3").unlink()
        (self.bin / "python3").write_text(f'#!/bin/sh\ncase "$2" in *version_info*) echo 3.8.10; exit 0;; esac\nexec "{sys.executable}" "$@"\n')
        (self.bin / "python3").chmod(0o755)
        self.assertIn("older than 3.9", self.assertStatus(self.doctor(), "python3", "FAIL"))

        result = self.doctor("--check", "smoke.claude-code-smoke")

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertStatus(result, "Claude Code smoke", "ok")
        self.assertIn("smoke.python3 failed", self.assertStatus(result, "claude-code-smoke", "FAIL"))
        data = json.loads(self.doctor("--check", "smoke.claude-code-smoke", "--json").stdout)
        self.assertEqual([(check["id"], check["status"]) for check in data["checks"]], [("smoke.claude-code-smoke", "fail")])
        # The verdict that replaced the smoke's line is still about Claude Code.
        self.assertEqual(data["checks"][0]["agent"], "claude-code")

    def test_an_old_python_fails(self) -> None:
        self.install()
        (self.bin / "python3").unlink()
        (self.bin / "python3").write_text("#!/bin/sh\necho 3.8.10\n")
        (self.bin / "python3").chmod(0o755)

        result = self.doctor()

        self.assertIn("older than 3.9", self.assertStatus(result, "python3", "FAIL"))


# Each shipped config whose PreToolUse command carries a guard; copilot's also has the PowerShell form.
GUARDED_CONFIGS = (
    "codex/hooks.example.json", "codex/hooks/hooks.json", "gemini-cli/hooks/hooks.json", "gemini-cli/settings.example.json",
    "copilot/hooks.example.json", "copilot/hooks/hooks.json", "droid/hooks.example.json", "droid/hooks/hooks.json",
    "windsurf/hooks.example.json",
)


def strings(value: Any) -> list:
    if isinstance(value, str):
        return [value]
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    return [text for item in items for text in strings(item)]


class MwsTests(DoctorTestCase):
    """mws is an extra: never a requirement, checked only when the person chose it."""

    def fabric(self, code: int) -> None:
        path = self.bin / "fabric"
        path.write_text(f"#!/bin/sh\necho \"fabric $*\"\necho 'world: ok'\nexit {code}\n")
        path.chmod(0o755)

    def test_not_chosen_is_not_a_failure_and_runs_nothing(self) -> None:
        self.fabric(1)
        result = self.doctor()
        self.assertEqual(self.assertStatus(result, "mws", "skip"), "skip  mws: not chosen")

    def test_chosen_runs_fabric_doctor(self) -> None:
        self.fabric(0)
        self.assertIn("fabric doctor passed", self.assertStatus(self.doctor("--mws"), "mws", "ok"))
        self.fabric(3)
        line = self.assertStatus(self.doctor("--mws"), "mws", "FAIL")
        self.assertIn("exit 3", line)
        (self.bin / "fabric").unlink()
        self.assertIn("fabric is not on PATH", self.assertStatus(self.doctor("--mws"), "mws", "FAIL"))

    def test_fabrics_last_line_cannot_drive_the_terminal(self) -> None:
        (self.bin / "fabric").write_text("#!/bin/sh\nprintf 'world: \\033[2Jbad\\007\\n'\nexit 3\n")
        (self.bin / "fabric").chmod(0o755)

        line = self.assertStatus(self.doctor("--mws"), "mws", "FAIL")

        self.assertIn("bad", line)
        self.assertTrue(line.isprintable(), repr(line))

    def test_mws_is_a_check_group(self) -> None:
        # PR #55's --check and --json reach PR #56's mws line by its own group and id.
        self.fabric(3)
        result = self.doctor("--mws", "--check", "mws")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()], ["FAIL  mws"])
        answer = json.loads(self.doctor("--mws", "--check", "mws.mws", "--json").stdout)
        self.assertEqual([(check["id"], check["status"]) for check in answer["checks"]], [("mws.mws", "fail")])


class GuardTests(unittest.TestCase):
    def test_the_shipped_guards_pass_and_near_misses_do_not(self) -> None:
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        shipped = [
            text for path in GUARDED_CONFIGS for text in strings(json.loads((REPO / path).read_text(encoding="utf-8")))
            if "exit" in text
        ]
        self.assertEqual(len(shipped), 14, shipped)
        self.assertEqual(sum("$LASTEXITCODE" in text for text in shipped), 2)
        for command in shipped:
            with self.subTest(command=command):
                self.assertTrue(doctor.guarded(command))
        base = 'python3 "$HOME/.codex/hooks/mezmo_governance_hook.py"'
        for suffix in (" || exit 2", " || { exit 2; }", " || { echo 'failed' >&2; exit 2; }", OLD_GUARD):
            with self.subTest(kept=suffix):
                self.assertTrue(doctor.guarded(base + suffix))
        near_misses = (
            "", " || exit 20", " || exit 21", " || exit 2; true", " && exit 2", " | exit 2", " # || exit 2",
            " || echo exit 2", " || { exit 20; }", " || { exit 20; exit 2; }",
            " || { s=$?; [ $s -eq 2 ] || echo 'failed' >&2; exit 20; }",
            "; if ($LASTEXITCODE -ne 0) { exit 20 }", "; if ($LASTEXITCODE -ne 0) { exit 2 }; exit 0",
        )
        for suffix in near_misses:
            with self.subTest(rejected=suffix):
                self.assertFalse(doctor.guarded(base + suffix))


class SourceTests(unittest.TestCase):
    def test_the_doctor_parses_as_python_3_9(self) -> None:
        ast.parse(DOCTOR.read_text(encoding="utf-8"), feature_version=(3, 9))

    def test_each_smoke_names_a_registered_agent(self) -> None:
        # readme_of and script_agent look a smoke's agent up by Agent.name; a name off by a word gives
        # the JSON report agent: null and skips the AGENT-constant check.
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        names = {agent.name for agent in doctor.AGENTS}
        calls = [
            node for node in ast.walk(ast.parse(DOCTOR.read_text(encoding="utf-8")))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Smoke"
        ]
        self.assertGreaterEqual(len(calls), len(doctor.AGENTS), "a Smoke call per agent")
        for call in calls:
            with self.subTest(line=call.lineno):
                self.assertIsInstance(call.args[0], ast.Constant)
                self.assertIn(call.args[0].value, names)

    def test_tested_versions_match_the_readmes(self) -> None:
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        table = (REPO / "docs" / "live-testing.md").read_text(encoding="utf-8")
        for agent in doctor.AGENTS:
            for version in agent.tested:
                with self.subTest(agent=agent.name, version=version):
                    self.assertIn(version, table)
            self.assertTrue((REPO / agent.readme / "README.md").is_file())
        claude = (REPO / "claude-code" / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"Claude Code v{doctor.AGENTS[0].minimum} or later", claude)


class SmokeNameTests(unittest.TestCase):
    def test_every_smoke_names_an_agent(self) -> None:
        # Report.finish and script_agent find a smoke's agent by its name: one that names none goes unchecked.
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        names = {agent.name for agent in doctor.AGENTS if agent.smoked}
        calls = re.findall(r"(?<!class )\bSmoke\((.{0,40})", Path(doctor.__file__).read_text())
        self.assertTrue(calls)
        for call in calls:
            with self.subTest(call=call):
                given = re.match(r'"([^"]+)"', call)
                self.assertIn(given and given.group(1), names)


class OpenCodeOptionTests(unittest.TestCase):
    def test_a_governance_option_given_counts_whatever_its_value(self) -> None:
        # PR2's ledger.ts variablesSet counts an option once it is given, even "" (OpenCode turns a {file:} or
        # {env:} that does not resolve into ""): the plugin then reads the options and blocks. The doctor counted
        # only a non-empty one, so it said the saved settings govern while every call was blocked (sd:14734).
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"):
            for value in ("", "  ", None, "{env:MEZMO_UNSET_FOR_THIS_TEST}", False, 0, "https://api.example.test"):
                with self.subTest(name=name, value=value):
                    self.assertTrue(doctor.opencode_governance_options({name: value}))
        for options in ({}, {"MEZMO_MCP_URL": "https://mcp.example.test/mcp"}, {"mezmo_governance_url": "x"}):
            with self.subTest(options=options):
                self.assertFalse(doctor.opencode_governance_options(options))


class AntigravityProblemTests(unittest.TestCase):
    def test_each_file_antigravity_drops_is_named_and_each_it_keeps_is_not(self) -> None:
        # Each kind of drop was seen live in agy 1.4.0 (agy -p /hooks lists none of the file's hooks);
        # the other cases follow from Go's encoding/json, which matches keys in any case and takes null as unset.
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        def group(**handler: Any) -> dict:
            return {"x": {"PreToolUse": [{"matcher": "*", "hooks": [{"command": "other-hook", **handler}]}]}}

        dropped = [
            ([], "not a JSON object"),
            ({"x": "on"}, "x is not an object"),
            ({"x": {"enabled": "false"}}, '"enabled"'),
            ({"x": {"Enabled": 0}}, '"enabled"'),
            ({"x": {"PreToolUse": {}}}, "PreToolUse is not a list"),
            ({"x": {"stop": "other-hook"}}, "Stop is not a list"),
            ({"x": {"PreToolUse": ["other-hook"]}}, "PreToolUse entry 0 is not an object"),
            ({"x": {"PreToolUse": [{"matcher": 1, "hooks": []}]}}, "matcher"),
            ({"x": {"PreToolUse": [{"hooks": {}}]}}, "PreToolUse entry 0 hooks is not a list"),
            ({"x": {"PreToolUse": [{"hooks": ["other-hook"]}]}}, "PreToolUse entry 0 hook 0 is not an object"),
            (group(timeout=1.5), "timeout"),
            (group(timeout="10"), "timeout"),
            (group(timeout=True), "timeout"),
            (group(command=["other-hook"]), "command"),
            (group(type="Command"), "type"),
            (group(type="prompt"), "prompt"),
            ({"x": {"PreInvocation": [{"command": "other-hook", "timeout": 2.5}]}}, "PreInvocation entry 0 has a timeout"),
        ]
        for config, words in dropped:
            with self.subTest(config=config):
                problem = doctor.antigravity_problem(config)
                self.assertIsNotNone(problem)
                self.assertIn(words, problem)
        kept = [
            None,
            {},
            {"x": None},
            {"x": {"PreToolUse": None, "enabled": None}},
            {"x": {"Notification": "other-hook", "PreToolUse": [{"command": 5}]}},
            {"x": {"PreToolUse": [{"matcher": "(", "hooks": [{"command": "other-hook"}]}]}},
            {"x": {"PreToolUse": [None, {"hooks": [None]}]}},
            group(type="", timeout=10),
            group(type="command", timeout=None),
        ]
        for config in kept:
            with self.subTest(config=config):
                self.assertIsNone(doctor.antigravity_problem(config))


class HandlerMatchTests(unittest.TestCase):
    def test_only_a_command_that_runs_the_script_counts_as_ours(self) -> None:
        sys.path.insert(0, str(DOCTOR.parent))
        self.addCleanup(sys.path.remove, str(DOCTOR.parent))
        import doctor

        ours = [
            'python3 "$HOME/.codex/hooks/mezmo_governance_hook.py" || exit 2',
            'python3 "${MEZMO_GOVERNANCE_HOOK:-/home/me/.factory/hooks/mezmo_governance_hook.py}" || exit 2',
            "python3 mezmo_governance_hook.py",
            'python3 "${extensionPath}${/}mezmo_governance_hook.py"',
        ]
        theirs = [
            "/home/me/bin/not_mezmo_governance_hook.py.wrapper",
            "python3 /home/me/bin/mezmo_governance_hook.py.bak",
        ]
        for command in ours:
            with self.subTest(command=command):
                self.assertEqual(len(doctor.mezmo_handlers([{"hooks": [{"command": command}]}])), 1)
        for command in theirs:
            with self.subTest(command=command):
                self.assertEqual(doctor.mezmo_handlers([{"hooks": [{"command": command}]}]), [])


if __name__ == "__main__":
    unittest.main()
