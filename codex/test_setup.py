"""mezmo_setup.py and mezmo_settings.py: how Codex's setup checks and saves the keys, the settings
and the MCP entry.

No test touches the real Keychain, keyring, ~/.mezmo or ~/.codex: the settings folder and CODEX_HOME
are temp folders, and every security / secret-tool command is a stand-in that records its argv and stdin.
"""

from __future__ import annotations

import ast
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import mezmo_key_file
import mezmo_settings
import mezmo_setup

# Before any test patches it out.
REAL_CODEX_VERSION = mezmo_setup.codex_version

KEY = "canary-key-5d1c8e0a"
GOVERNANCE_KEY = "canary-governance-7b2f"
ADAPTER_DIR = Path(__file__).resolve().parent
REAL_RUN = subprocess.run
REPO = ADAPTER_DIR.parent
PRODUCTION_HOST = "api.mezmo.com"
DEV_MCP = "https://mcp.use.dev.mezmo.it/mcp"
DEV_HOST = "api.use.dev.mezmo.it"


class FakeStore:
    """Stands in for subprocess.run: answers security and secret-tool like a store, keyed by account."""

    def __init__(self, fail_deletes: bool = False, hang_secret_tool: bool = False) -> None:
        self.calls: list[tuple[list, str]] = []
        self.keys: dict[str, str] = {}
        self.fail_deletes = fail_deletes
        self.hang_secret_tool = hang_secret_tool

    @staticmethod
    def account(args: list, stdin: str) -> str:
        if args[:2] == ["security", "-i"]:
            return re.search(r'-a "([^"]*)"', stdin).group(1)  # type: ignore[union-attr]
        if args[0] == "security":
            return args[args.index("-a") + 1]
        return args[args.index("account") + 1]

    def __call__(self, args: list, **kwargs: Any) -> subprocess.CompletedProcess:
        stdin = kwargs.get("input") or ""
        self.calls.append((list(args), stdin))
        out, code = "", 0
        if args[:2] == ["security", "-i"]:
            # The test only needs the -w value back; it is the last quoted word.
            self.keys[self.account(args, stdin)] = stdin.rsplit('"', 2)[-2]
        elif args[:2] in (["security", "find-generic-password"], ["secret-tool", "lookup"]):
            found = self.keys.get(self.account(args, stdin))
            if found is None:
                code = 44 if args[0] == "security" else 1
            else:
                out = found + "\n"
        elif args[:2] == ["secret-tool", "store"]:
            if self.hang_secret_tool:
                raise subprocess.TimeoutExpired(args, kwargs.get("timeout") or 30)
            self.keys[self.account(args, stdin)] = stdin
        elif args[:2] in (["security", "delete-generic-password"], ["secret-tool", "clear"]):
            if self.fail_deletes:
                code = 51
            else:
                code = 0 if self.keys.pop(self.account(args, stdin), None) is not None else 44
        return subprocess.CompletedProcess(args, code, out, "")

    def assert_key_never_in_argv(self, case: unittest.TestCase) -> None:
        for args, _ in self.calls:
            case.assertFalse(any(KEY in arg or GOVERNANCE_KEY in arg for arg in args), args)


class SettingsCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name) / ".mezmo"
        self.codex = Path(scratch.name) / ".codex"
        for patcher in (
            patch.object(mezmo_settings, "settings_dir", lambda: self.dir),
            patch.dict(os.environ, {"CODEX_HOME": str(self.codex), "HOME": scratch.name,
                                    "XDG_CONFIG_HOME": str(Path(scratch.name) / "xdg")}),
            # Never the developer's own codex: a Codex new enough for the helper's grant.
            patch.object(mezmo_setup, "codex_version", lambda run=None: mezmo_setup.MIN_CODEX),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        os.environ.pop("MEZMO_MCP_URL", None)
        # Set in every process a set-up Codex starts, these tests included when run from one.
        os.environ.pop("MEZMO_CODEX_HELPER", None)
        mezmo_settings._cached_key.cache_clear()
        self.addCleanup(mezmo_settings._cached_key.cache_clear)
        self.stderr = StringIO()
        stderr = patch.object(sys, "stderr", self.stderr)
        stderr.start()
        self.addCleanup(stderr.stop)
        self.sent: list[tuple] = []

    def answers(self, governance: int = 404, ledger: tuple = (202, {"accepted": 0})) -> Any:
        def send(method: str, url: str, key: str, body: Any) -> tuple:
            self.sent.append((method, url, key, body))
            return (governance, None) if method == "GET" else ledger

        return send

    def config(self) -> dict:
        return json.loads((self.dir / "config.json").read_text(encoding="utf-8"))

    def codex_config(self) -> str:
        return (self.codex / "config.toml").read_text(encoding="utf-8")


class Ledger(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.server.requests.append((self.path, self.headers.get("Authorization"), self.rfile.read(length)))  # type: ignore[attr-defined]
        status, body = self.server.answer  # type: ignore[attr-defined]
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


class LedgerCheckTests(unittest.TestCase):
    def serve(self, answer: tuple) -> str:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Ledger)
        server.requests, server.answer = [], answer  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server = server
        return f"http://127.0.0.1:{server.server_address[1]}"

    def test_the_empty_batch_passes_only_on_202_accepted_0(self) -> None:
        with patch.dict(os.environ, {"NO_PROXY": "*"}):
            mezmo_setup.check_ledger(self.serve((202, {"accepted": 0})) + "/v1/audit/events", KEY)
            self.assertEqual(self.server.requests, [("/v1/audit/events", f"Token {KEY}", b"[]")])
            for answer in ((200, {"accepted": 0}), (202, {"accepted": 1}), (404, {}), (401, {})):
                with self.subTest(answer=answer), self.assertRaises(mezmo_setup.SetupError) as raised:
                    mezmo_setup.check_ledger(self.serve(answer) + "/v1/audit/events", KEY)
                self.assertNotIn(KEY, str(raised.exception))
                if answer[0] == 401:
                    self.assertIn("User Preferences > Access Tokens", str(raised.exception))


class SetupTests(SettingsCase):
    """A person at a terminal answers each prompt."""

    def run_setup(self, platform: str, which: Any, fake: FakeStore, governance: str = "n", **kwargs: Any) -> tuple[int, str]:
        out = StringIO()
        prompts: list[str] = []

        def ask(prompt: str) -> str:
            prompts.append(prompt)
            return governance

        def secret(prompt: str) -> str:
            prompts.append(prompt)
            return GOVERNANCE_KEY if "service token" in prompt else KEY

        with (
            patch.object(mezmo_setup, "interactive", lambda: True),
            patch("builtins.input", ask),
            patch.object(mezmo_setup.getpass, "getpass", secret),
            patch.object(mezmo_settings.shutil, "which", which),
            patch.object(subprocess, "run", fake),
            redirect_stdout(out),
            redirect_stderr(out),
        ):
            code = mezmo_setup.setup(send=self.answers(**kwargs), platform=platform)
        text = out.getvalue() + self.stderr.getvalue()
        self.assertNotIn(KEY, text)
        self.assertNotIn(GOVERNANCE_KEY, text)
        fake.assert_key_never_in_argv(self)
        self.prompts = prompts
        return code, text

    def test_macos_saves_the_token_for_the_host_in_the_keychain_through_stdin(self) -> None:
        fake = FakeStore()
        code, text = self.run_setup("darwin", lambda name: f"/usr/bin/{name}", fake)
        self.assertEqual(code, 0, text)
        self.assertEqual(fake.keys, {f"{PRODUCTION_HOST} pat": KEY})
        self.assertEqual(self.config(), {"governance": {"api.mezmo.com": False}, "key_store": "keychain", "ledger": True})
        self.assertEqual(stat.S_IMODE((self.dir / "config.json").stat().st_mode), 0o600)
        # It never asks which environment: only the token, and whether to turn governance on.
        self.assertFalse(any("URL" in prompt for prompt in self.prompts))
        self.assertTrue(any("User Preferences > Access Tokens" in prompt for prompt in self.prompts))
        # The token is checked with the ledger beside the MCP URL, and nothing is recorded.
        self.assertEqual(self.sent, [("POST", f"https://{PRODUCTION_HOST}/v1/audit/events", KEY, b"[]")])

    def test_governance_on_asks_for_its_service_token_and_checks_it(self) -> None:
        fake = FakeStore()
        code, text = self.run_setup("darwin", lambda name: f"/usr/bin/{name}", fake, governance="y")
        self.assertEqual(code, 0, text)
        self.assertEqual(fake.keys, {f"{PRODUCTION_HOST} pat": KEY, f"{PRODUCTION_HOST} governance": GOVERNANCE_KEY})
        self.assertTrue(self.config()["governance"])
        self.assertTrue(any("Organization > API Keys" in prompt for prompt in self.prompts))
        self.assertEqual(self.sent[1][0], "GET")
        self.assertTrue(self.sent[1][1].startswith(f"https://{PRODUCTION_HOST}/governance/workflow/authorize?decision_id="))
        self.assertEqual(self.sent[1][2], GOVERNANCE_KEY)

    def test_linux_saves_the_token_with_secret_tool_through_stdin(self) -> None:
        fake = FakeStore()
        code, text = self.run_setup("linux", lambda name: "/usr/bin/secret-tool" if name == "secret-tool" else None, fake)
        self.assertEqual(code, 0, text)
        self.assertEqual(fake.keys, {f"{PRODUCTION_HOST} pat": KEY})
        self.assertEqual(self.config()["key_store"], "secret-tool")

    def test_without_a_store_the_token_file_is_0600_in_a_0700_folder(self) -> None:
        code, text = self.run_setup("linux", lambda name: None, FakeStore())
        self.assertEqual(code, 0, text)
        path = self.dir / "keys" / f"{PRODUCTION_HOST}.pat"
        self.assertEqual(path.read_text(encoding="utf-8"), KEY + "\n")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_a_failed_check_saves_nothing_and_says_where_to_make_a_token(self) -> None:
        fake = FakeStore()
        code, text = self.run_setup("darwin", lambda name: f"/usr/bin/{name}", fake, ledger=(401, {}))
        self.assertEqual(code, 1)
        self.assertIn("Nothing was saved", text)
        self.assertIn("User Preferences > Access Tokens", text)
        self.assertEqual(fake.keys, {})
        self.assertFalse((self.dir / "config.json").exists())

    def test_a_rejected_service_token_saves_nothing(self) -> None:
        fake = FakeStore()
        out = StringIO()
        with (
            patch.object(mezmo_setup, "interactive", lambda: True),
            patch("builtins.input", lambda prompt: "y"),
            patch.object(mezmo_setup.getpass, "getpass", lambda prompt: GOVERNANCE_KEY if "service token" in prompt else KEY),
            patch.object(mezmo_settings.shutil, "which", lambda name: f"/usr/bin/{name}"),
            patch.object(subprocess, "run", fake),
            redirect_stdout(out),
            redirect_stderr(out),
        ):
            code = mezmo_setup.setup(send=self.answers(governance=401), platform="darwin")
        self.assertEqual(code, 1)
        self.assertIn("Organization > API Keys", out.getvalue() + self.stderr.getvalue())
        self.assertEqual(fake.keys, {})

    def test_a_keyring_that_never_answers_falls_back_to_the_key_file(self) -> None:
        fake = FakeStore(hang_secret_tool=True)
        code, text = self.run_setup("linux", lambda name: "/usr/bin/secret-tool" if name == "secret-tool" else None, fake)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["key_store"], "file")
        self.assertEqual((self.dir / "keys" / f"{PRODUCTION_HOST}.pat").read_text(encoding="utf-8"), KEY + "\n")


class NonInteractiveCase(SettingsCase):
    """mezmo_setup.main with flags and no terminal, as a skill or script runs it."""

    def setUp(self) -> None:
        super().setUp()
        for patcher in (
            patch.object(mezmo_setup, "interactive", lambda: False),
            patch.object(mezmo_settings, "best_store", lambda platform=None: mezmo_settings.KEY_FILE),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.send = self.answers()
        http = patch.object(mezmo_setup, "http", lambda method, url, key, body: self.send(method, url, key, body))
        http.start()
        self.addCleanup(http.stop)

    def key_file(self, key: str = KEY, mode: int = 0o600) -> Path:
        path = Path(tempfile.mkdtemp(prefix="mezmo-key-")) / "key"
        path.parent.chmod(0o700)
        path.write_text(key, encoding="utf-8")
        path.chmod(mode)
        self.addCleanup(lambda: path.parent.exists() and __import__("shutil").rmtree(path.parent))
        return path

    def main(self, *argv: str) -> tuple:
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = mezmo_setup.main(list(argv))
        text = out.getvalue() + self.stderr.getvalue()
        self.assertNotIn(KEY, text)
        self.assertNotIn(GOVERNANCE_KEY, text)
        return code, text


class NonInteractiveTests(NonInteractiveCase):
    def test_without_a_terminal_a_missing_token_is_named_not_asked_for(self) -> None:
        code, text = self.main()
        self.assertEqual(code, 1)
        self.assertIn("no personal access token to save for api.mezmo.com", text)
        self.assertIn("User Preferences > Access Tokens", text)

    def test_a_key_file_is_saved_for_the_mcp_urls_host_and_deleted(self) -> None:
        path = self.key_file()
        code, text = self.main("--key-file", str(path), "--delete-key-file", "--mcp-url", DEV_MCP)
        self.assertEqual(code, 0, text)
        self.assertFalse(path.exists())
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, DEV_HOST).value, KEY)
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
        self.assertEqual(self.sent[0][1], f"https://{DEV_HOST}/v1/audit/events")
        self.assertEqual(mezmo_settings.mcp_url(mezmo_settings.CODEX).value, DEV_MCP)

    def test_an_mcp_url_with_no_api_is_refused_and_nothing_saved(self) -> None:
        path = self.key_file()
        code, text = self.main("--key-file", str(path), "--delete-key-file", "--mcp-url", "https://mcp2.use.dev.mezmo.it/mcp")
        self.assertEqual(code, 1)
        self.assertIn("must start with mcp.", text)
        self.assertFalse(path.exists())
        self.assertFalse((self.dir / "config.json").exists())
        self.assertEqual(self.sent, [])

    def test_governance_on_with_its_key_file(self) -> None:
        code, text = self.main(
            "--key-file", str(self.key_file()), "--governance", "on",
            "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file",
        )
        self.assertEqual(code, 0, text)
        self.assertTrue(self.config()["governance"])
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        # On without a service token: named, not asked for, and nothing saved.
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", "https://mcp.example.test/mcp")
        self.assertEqual(code, 1)
        self.assertIn("no personal access token is saved for api.example.test", text)

    def test_keep_key_uses_the_saved_token_without_writing_it_again(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        path = self.dir / "keys" / f"{PRODUCTION_HOST}.pat"
        before = path.stat().st_mtime_ns
        code, text = self.main("--keep-key", "--no-ledger")
        self.assertEqual(code, 0, text)
        self.assertEqual(path.stat().st_mtime_ns, before)
        self.assertFalse(self.config()["ledger"])

    def test_the_key_file_is_deleted_when_setup_fails(self) -> None:
        self.send = self.answers(ledger=(401, {}))
        path = self.key_file()
        code, _ = self.main("--key-file", str(path), "--delete-key-file")
        self.assertEqual(code, 1)
        self.assertFalse(path.exists())

    def test_a_loose_key_file_is_refused(self) -> None:
        path = self.key_file(mode=0o644)
        code, text = self.main("--key-file", str(path))
        self.assertEqual(code, 1)
        self.assertEqual(self.sent, [])

    def test_no_option_is_abbreviated(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            mezmo_setup.main(["--key", str(self.key_file())])
        self.assertEqual(self.sent, [])

    def test_status_never_shows_a_key_and_names_the_host(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        code, text = self.main("--status")
        self.assertEqual(code, 0, text)
        self.assertIn("MCP URL: https://mcp.mezmo.com/mcp", text)
        self.assertIn(f"personal access token for {PRODUCTION_HOST}: saved", text)
        self.assertIn("governance for api.mezmo.com: off", text)

    def test_status_before_setup(self) -> None:
        code, text = self.main("--status")
        self.assertEqual(code, 1)
        self.assertIn("not set up", text)

    def test_remove_deletes_this_hosts_keys_the_settings_and_the_mcp_entry(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        code, text = self.main("--remove")
        self.assertEqual(code, 0, text)
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
        self.assertFalse((self.dir / "config.json").exists())
        self.assertNotIn("[mcp_servers.mezmo]", self.codex_config())

    def test_remove_takes_out_the_opencode_entry_and_its_key_file(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        config = mezmo_settings.set_opencode_mcp("https://mcp.mezmo.com/mcp", PRODUCTION_HOST)
        theirs = {"type": "local", "command": ["x"]}
        data = json.loads(config.read_text())
        data["mcp"]["servers"]["other"] = theirs
        config.write_text(json.dumps(data))
        code, text = self.main("--remove")
        self.assertEqual(code, 0, text)
        self.assertEqual(json.loads(config.read_text()), {"mcp": {"servers": {"other": theirs}}})
        self.assertFalse(mezmo_settings.key_path(mezmo_settings.PAT, PRODUCTION_HOST).exists())
        self.assertIn(f"deleted the mezmo MCP server from {config}, OpenCode's config", text)

    def test_production_writes_the_mezmo_mcp_server_and_keeps_the_rest_of_config_toml(self) -> None:
        self.codex.mkdir()
        before = 'model = "x"\n\n[mcp_servers.other]\nurl = "https://other.example.test/mcp"\n'
        (self.codex / "config.toml").write_text(before, encoding="utf-8")
        (self.codex / "config.toml").chmod(0o600)

        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        config = self.codex_config()
        self.assertTrue(config.startswith(before))
        self.assertNotIn(KEY, config)
        self.assertEqual((self.codex / "config.toml.mezmo-backup").read_text(encoding="utf-8"), before)
        self.assertEqual(stat.S_IMODE((self.codex / "config.toml").stat().st_mode), 0o600)
        self.assertIn(
            '\n\n# Written by Mezmo setup: run it again to change this table, or with --remove to delete it.\n'
            '[mcp_servers.mezmo]\nurl = "https://mcp.mezmo.com/mcp"\n'
            f'http_headers_helper = "{self.dir}/codex-mcp/mezmo_mcp_headers.py"\n'
            'http_headers_helper_env_vars = ["MEZMO_CODEX_HELPER", "CODEX_HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]\n'
            'enabled_tools = ["get_ledger_investigation", "list_ledger_entries"]\ndefault_tools_approval_mode = "auto"\n',
            config,
        )

        # Again, with another environment: still one table, in the same place, and its hooks follow it.
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--mcp-url", "https://mcp.example.test/mcp")
        self.assertEqual(code, 0, text)
        config = self.codex_config()
        self.assertEqual(config.count("[mcp_servers.mezmo]"), 1)
        self.assertIn('url = "https://mcp.example.test/mcp"', config)
        self.assertEqual(mezmo_settings.ledger_url(mezmo_settings.CODEX), "https://api.example.test/v1/audit/events")
        self.assertTrue(config.startswith(before))

        # --remove takes out only setup's table.
        code, text = self.main("--remove")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.codex_config(), before)
        self.assertFalse(mezmo_setup.helper_dir().exists())

    def test_setup_ends_with_the_restart_line_only_when_the_mcp_changed(self) -> None:
        restart = mezmo_setup.NEW_SESSION
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        self.assertTrue(text.rstrip("\n").splitlines()[-1].startswith(restart), text)
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        self.assertNotIn(restart, text)

    def test_a_hand_written_mezmo_server_is_kept_unless_replace_mcp(self) -> None:
        self.codex.mkdir()
        mine = '[mcp_servers.mezmo]\nurl = "https://mcp.mezmo.com/mcp"\nbearer_token_env_var = "MEZMO_MCP_KEY"\n\n[other]\na = 1\n'
        (self.codex / "config.toml").write_text(mine, encoding="utf-8")
        path = self.key_file()
        code, text = self.main("--key-file", str(path), "--delete-key-file")
        self.assertEqual(code, 4)
        self.assertIn("--replace-mcp", text)
        self.assertFalse((self.dir / "config.json").exists())
        self.assertFalse(path.exists())
        self.assertEqual(self.codex_config(), mine)
        self.assertEqual(self.sent, [])

        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--replace-mcp")
        self.assertEqual(code, 0, text)
        config = self.codex_config()
        self.assertNotIn("MEZMO_MCP_KEY", config)
        self.assertIn("[other]\na = 1", config)

    def test_setup_installs_a_launcher_that_runs_the_newest_installed_plugin(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX launcher")
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        launcher = self.dir / "bin" / "mezmo-setup"
        self.assertEqual(launcher, mezmo_settings.launcher_path())
        self.assertEqual(stat.S_IMODE(launcher.stat().st_mode), 0o700)
        stubs = self.dir.parent / "stubs"
        stubs.mkdir()
        for name, exit_code in (("security", 44), ("secret-tool", 1)):
            (stubs / name).write_text(f"#!/bin/sh\nexit {exit_code}\n", encoding="utf-8")
            (stubs / name).chmod(0o700)

        def run(*args: str) -> str:
            path = f"{stubs}:{os.environ.get('PATH', '/usr/bin:/bin')}"
            env = {"PATH": path, "CODEX_HOME": str(self.codex), "HOME": str(self.dir.parent)}
            result = REAL_RUN([str(launcher), *args], env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        self.assertIn("MCP URL:", run("--status"))
        cache = self.codex / "plugins" / "cache" / "mezmo" / "mezmo-governance"
        for version in ("0.9.1", "0.10.0", "0.7.0"):
            (cache / version).mkdir(parents=True)
            (cache / version / "mezmo_setup.py").write_text(f"import sys\nprint({version!r}, sys.argv[1:])\n", encoding="utf-8")
        self.assertEqual(run("--status"), "0.10.0 ['--status']\n")

    def test_the_helper_prints_the_header_for_the_entrys_host_as_codex_runs_it(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell")
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        command = mezmo_setup.helper_command()
        self.assertNotIn(str(ADAPTER_DIR), command)
        # As Codex 0.174 runs it: directly, with a cleared environment, its defaults and the granted variables, which
        # Codex has from its own .env.
        self.assertTrue(os.access(command, os.X_OK))
        dotenv = dict(line.split("=", 1) for line in (self.codex / ".env").read_text().splitlines() if "=" in line)
        env = {name: os.environ[name] for name in ("PATH", "TMPDIR", "USER", "LANG") if name in os.environ}
        env.update(HOME=str(self.dir.parent), CODEX_HOME=str(self.codex), **dotenv)
        result = REAL_RUN([command], env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"Authorization": f"Token {KEY}"})

        # A CRLF .env may hand it "1\r".
        result = REAL_RUN([command], env={**env, "MEZMO_CODEX_HELPER": "1\r"}, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

        # A layer that points mezmo elsewhere takes the grant away: no token, and why.
        ungranted = {name: value for name, value in env.items() if name != "MEZMO_CODEX_HELPER"}
        result = REAL_RUN([command], env=ungranted, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("isn't the one setup saved", result.stderr)

        (self.dir / "keys" / f"{PRODUCTION_HOST}.pat").unlink()
        result = REAL_RUN([command], env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("User Preferences > Access Tokens", result.stderr)


class ReviewFixTests(NonInteractiveCase):
    """What the independent review found, kept found."""

    def test_a_rerun_keeps_the_saved_ledger_setting(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file", "--ledger", "off")[0], 0)
        self.assertEqual(self.main("--keep-key", "--governance", "off")[0], 0)
        self.assertFalse(self.config()["ledger"])
        self.assertEqual(self.main("--keep-key", "--ledger", "on")[0], 0)
        self.assertTrue(self.config()["ledger"])

    def test_a_failed_write_never_moves_keys_already_in_a_store(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        config = self.config()
        config["key_store"] = mezmo_settings.KEYCHAIN
        mezmo_settings.write_config(config)
        keychain = FakeStore()
        keychain.keys[f"{PRODUCTION_HOST} pat"] = KEY
        with patch.object(subprocess, "run", keychain), \
                patch.object(mezmo_settings, "write_key", side_effect=mezmo_settings.SettingsError("refused")):
            code, text = self.main("--keep-key", "--governance", "on", "--governance-key-file",
                                   str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file")
        self.assertEqual(code, 1, text)
        self.assertIn("did not take the key", text)
        self.assertEqual(self.config()["key_store"], mezmo_settings.KEYCHAIN)

    def test_an_unreadable_config_is_never_replaced(self) -> None:
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.dir / "config.json").write_text("{broken")
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 1)
        self.assertIn("can't be read", text)
        self.assertEqual((self.dir / "config.json").read_text(), "{broken")

    def test_a_poll_keeps_the_url_its_run_started_with(self) -> None:
        import mezmo_governance_hook as hook
        import support_settings

        support_settings.set_up(self.dir, self.codex, mcp_url="https://mcp.a.test/mcp", governance=True)
        support_settings.save_key(self.dir, mezmo_settings.GOVERNANCE, "KEY-FOR-B", "api.b.test")
        sent: list = []

        def answer(method, url, payload, timeout):  # type: ignore[no-untyped-def]
            sent.append((url.split("?")[0], hook.authorization_header()))
            # setup points Codex at b while a person decides
            support_settings.write_codex_mcp(self.codex, "https://mcp.b.test/mcp")
            return (207, {"approved": False}) if len(sent) < 3 else (200, {"approved": True})

        event = {"hook_event_name": "PreToolUse", "session_id": "s", "turn_id": "t", "tool_use_id": "u",
                 "tool_name": "Bash", "tool_input": {"command": "ls"}}
        with patch.dict(os.environ, {"MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS": "1"}), redirect_stdout(StringIO()):
            hook.handle_event(event, http=answer, sleep=lambda seconds: None)
        self.assertEqual({url for url, _ in sent}, {"https://api.a.test/governance/workflow/authorize"})
        self.assertEqual({key for _, key in sent}, {"Token sts_test"})


class KeepOutputForTests(NonInteractiveCase):
    def test_keep_output_for_is_set_kept_on_a_rerun_and_reset(self) -> None:
        code, text = self.main("--key-file", str(self.key_file()), "--keep-output-for", "mezmo, Bash")
        self.assertEqual(code, 0, text)
        self.assertEqual(mezmo_settings.read_config()["keep_output_for"], ["mezmo", "Bash"])
        self.assertIn("Output kept for: mezmo, Bash", text)
        self.assertIn("your responsibility", text)
        # A rerun that changes something else keeps the list, and warns no more.
        code, text = self.main("--keep-key", "--ledger", "on")
        self.assertEqual(code, 0, text)
        self.assertEqual(mezmo_settings.read_config()["keep_output_for"], ["mezmo", "Bash"])
        self.assertNotIn("your responsibility", text)
        code, text = self.main("--status")
        self.assertIn("Output kept for: mezmo, Bash", text)
        self.assertIn("your responsibility", text)
        # default drops the list, so the default applies.
        code, text = self.main("--keep-key", "--keep-output-for", "default")
        self.assertEqual(code, 0, text)
        self.assertNotIn("keep_output_for", mezmo_settings.read_config())
        self.assertIn("Output kept for: mezmo (the default)", text)
        code, text = self.main("--keep-key", "--keep-output-for", "")
        self.assertEqual(mezmo_settings.read_config()["keep_output_for"], [])
        self.assertIn("no tool", text)


class PerEnvironmentGovernanceTests(NonInteractiveCase):
    """Governance is on or off per Mezmo environment, like the keys."""

    def test_setup_for_dev_leaves_prod_as_it_was(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {"api.mezmo.com": True}, "key_store": "file"})
        code, text = self.main("--key-file", str(self.key_file()), "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)),
                               "--governance", "on", "--mcp-url", DEV_MCP)
        self.assertEqual(code, 0, text)
        self.assertIn(f"Mezmo Governance is on for {DEV_HOST}", text)
        self.assertEqual(self.config()["governance"], {"api.mezmo.com": True, DEV_HOST: True})
        code, text = self.main("--governance", "off")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["governance"], {"api.mezmo.com": True, DEV_HOST: False})

    def test_a_rerun_on_another_spelling_of_the_url_keeps_its_switch(self) -> None:
        # https's default port names the same environment: a rerun must not record governance off for it.
        mezmo_settings.write_config({"ledger": True, "governance": {"api.mezmo.com": True}, "key_store": "file"})
        code, text = self.main("--key-file", str(self.key_file()), "--governance-key-file",
                               str(self.key_file(GOVERNANCE_KEY)), "--mcp-url", "https://mcp.mezmo.com:443/mcp")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["governance"], {"api.mezmo.com": True})
        self.assertIn("Mezmo Governance is on for", text)

    def test_the_hooks_follow_the_entrys_environment(self) -> None:
        import support_settings

        support_settings.set_up(self.dir, self.codex, mcp_url=DEV_MCP, governance=None, ledger=None)
        # Prod on says nothing about dev: off until turned on for dev.
        mezmo_settings.write_config({"ledger": False, "governance": {"api.mezmo.com": True}, "key_store": "file"})
        self.assertFalse(mezmo_settings.governance_enabled(mezmo_settings.CODEX))
        mezmo_settings.write_config({"ledger": False, "governance": {"api.mezmo.com": True, DEV_HOST: False},
                                     "key_store": "file"})
        self.assertFalse(mezmo_settings.governance_enabled(mezmo_settings.CODEX))
        mezmo_settings.write_config({"ledger": False, "governance": {DEV_HOST: True}, "key_store": "file"})
        self.assertTrue(mezmo_settings.governance_enabled(mezmo_settings.CODEX))
        # An older setup's switch covers every environment.
        mezmo_settings.write_config({"ledger": False, "governance": True, "key_store": "file"})
        self.assertTrue(mezmo_settings.governance_enabled(mezmo_settings.CODEX))


class SwitchOffTests(NonInteractiveCase):
    """Turning governance or the ledger off needs no token and no request: a rejected token or an outage can't
    keep governance on, blocking every call."""

    def setUp(self) -> None:
        super().setUp()
        code, text = self.main("--key-file", str(self.key_file()), "--governance-key-file",
                               str(self.key_file(GOVERNANCE_KEY)), "--governance", "on", "--keep-output-for", "mezmo,Bash")
        self.assertEqual(code, 0, text)
        self.saved = self.config()
        # From here Mezmo rejects every token.
        self.send = self.answers(governance=401, ledger=(401, {"code": "EAUTH"}))
        self.sent.clear()

    def test_governance_off_saves_with_the_token_rejected(self) -> None:
        code, text = self.main("--governance", "off")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config(), {**self.saved, "governance": {"api.mezmo.com": False}})
        self.assertIn("off for api.mezmo.com", text)
        self.assertEqual(self.sent, [])
        code, text = self.main("--ledger", "off")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config(), {**self.saved, "governance": {"api.mezmo.com": False}, "ledger": False})
        self.assertEqual(self.sent, [])

    def test_anything_more_than_switching_off_still_checks_the_token(self) -> None:
        for extra in (["--keep-key"], ["--governance", "on"], ["--ledger", "on"], ["--keep-output-for", "mezmo"]):
            with self.subTest(extra=extra):
                code, text = self.main("--ledger", "off", *extra)
                self.assertEqual(code, 1, text)
                self.assertEqual(self.config(), self.saved)

    def test_a_first_codex_setup_with_governance_off_still_sets_everything_up(self) -> None:
        # Not set up at all, or set up only by the Claude Code plugin (config.json, no Codex MCP entry): the run is a
        # first setup, so it needs the token rather than saving the switch alone.
        for kind in (mezmo_settings.PAT, mezmo_settings.GOVERNANCE):
            mezmo_settings.delete_key(mezmo_settings.KEY_FILE, kind, PRODUCTION_HOST)
        (self.codex / "config.toml").write_text("", encoding="utf-8")
        for config in (None, self.saved):
            with self.subTest(claude_code_set_up=config is not None):
                (self.dir / "config.json").unlink(missing_ok=True)
                if config is not None:
                    (self.dir / "config.json").write_text(json.dumps({**config, "governance": True}))
                code, text = self.main("--governance", "off")
                self.assertEqual(code, 1, text)
                self.assertIn("no personal access token to save", text)
                if config is not None:
                    self.assertTrue(self.config()["governance"])


class ConcurrentChangeTests(NonInteractiveCase):
    """config.json is shared with the Claude Code plugin: a change made while setup waits is kept unless this run
    was told otherwise."""

    def setUp(self) -> None:
        super().setUp()
        code, text = self.main("--key-file", str(self.key_file()), "--ledger", "on")
        self.assertEqual(code, 0, text)
        changed = {**self.config(), "ledger": False, "keep_output_for": ["mezmo", "Bash"]}
        ok = self.answers()

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            # Claude Code's /mezmo:setup writes while this setup checks the token.
            (self.dir / "config.json").write_text(json.dumps(changed))
            return ok(method, url, key, body)

        self.send = send

    def test_a_change_made_meanwhile_is_kept(self) -> None:
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        self.assertIs(self.config()["ledger"], False)
        self.assertEqual(self.config()["keep_output_for"], ["mezmo", "Bash"])
        self.assertIn("the ledger is off", text)

    def test_what_this_run_was_told_wins(self) -> None:
        code, text = self.main("--keep-key", "--ledger", "on", "--keep-output-for", "default")
        self.assertEqual(code, 0, text)
        self.assertIs(self.config()["ledger"], True)
        self.assertNotIn("keep_output_for", self.config())


class HelperGrantTests(NonInteractiveCase):
    """The helper gets its variable only while Codex connects to the URL setup saved (Codex 0.174+)."""

    def test_setup_grants_the_variable_and_keeps_the_rest_of_dot_env(self) -> None:
        self.codex.mkdir(parents=True, exist_ok=True)
        dotenv = self.codex / ".env"
        dotenv.write_text("OPENAI_ORG=acme\n", encoding="utf-8")
        dotenv.chmod(0o640)
        for _ in range(2):
            code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
            self.assertEqual(code, 0, text)
        self.assertEqual(dotenv.read_text().count("MEZMO_CODEX_HELPER=1"), 1)
        self.assertTrue(dotenv.read_text().startswith("OPENAI_ORG=acme\n"))
        self.assertEqual(stat.S_IMODE(dotenv.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE((self.dir / "codex-mcp" / "mezmo_mcp_headers.py").stat().st_mode), 0o700)
        self.assertNotIn("FAIL", self.main("--status")[1])

        code, text = self.main("--remove")
        self.assertEqual(code, 0, text)
        self.assertEqual(dotenv.read_text(), "OPENAI_ORG=acme\n")
        # A .env that held only setup's lines goes with them.
        self.main("--key-file", str(self.key_file()), "--delete-key-file")
        dotenv.write_text("\n".join(dotenv.read_text().splitlines()[1:]) + "\n")
        self.main("--remove")
        self.assertFalse(dotenv.exists())
        # A symlinked one (dotfiles) keeps its target, emptied.
        target = self.codex.parent / "dotfiles.env"
        target.write_text("")
        dotenv.symlink_to(target)
        self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertIn("MEZMO_CODEX_HELPER=1", target.read_text())
        self.main("--remove")
        self.assertTrue(dotenv.is_symlink())
        self.assertEqual(target.read_text(), "")

    def test_an_older_codex_is_refused_before_anything_is_saved(self) -> None:
        with patch.object(mezmo_setup, "codex_version", lambda run=None: (0, 173, 9)), \
                patch.object(mezmo_setup.shutil, "which", lambda name: "/opt/old/bin/codex"):
            code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
            self.assertEqual(code, 1, text)
            self.assertIn("Nothing was saved", text)
            # It names the codex it read, and the way past it for a newer app or IDE extension.
            self.assertIn("/opt/old/bin/codex", text)
            self.assertIn("--skip-codex-check", text)
            self.assertFalse((self.dir / "config.json").exists())
            self.assertFalse((self.codex / ".env").exists())
            self.assertEqual(self.sent, [])
            code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--skip-codex-check")
            self.assertEqual(code, 0, text)

    def test_a_failed_entry_write_leaves_an_older_setups_helper_working(self) -> None:
        # An older setup's entry runs its helper through python3, and that helper needs no grant.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        old_helper = "#!/usr/bin/env python3\nprint('old helper')\n"
        (self.dir / "codex-mcp" / "mezmo_mcp_headers.py").write_text(old_helper)
        with patch.object(mezmo_setup, "edit_mcp", side_effect=mezmo_setup.SetupError("disk full")):
            code, text = self.main("--keep-key")
        self.assertEqual(code, 1, text)
        self.assertEqual((self.dir / "codex-mcp" / "mezmo_mcp_headers.py").read_text(), old_helper)

    def test_a_failed_helper_copy_puts_an_older_setups_entry_back(self) -> None:
        # An older setup's entry, which runs its helper through python3 with no grant.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        config = self.codex / "config.toml"
        old = "\n".join(line for line in config.read_text().splitlines() if "http_headers_helper_env_vars" not in line)
        old = old.replace(f'http_headers_helper = "{mezmo_setup.helper_command()}"',
                          f'http_headers_helper = "python3 {mezmo_setup.helper_command()}"') + "\n"
        config.write_text(old)
        with patch.object(mezmo_setup, "install_helper", side_effect=OSError("No space left on device")):
            code, text = self.main("--keep-key")
        self.assertEqual(code, 1, text)
        self.assertIn("config.toml is as it was", text)
        self.assertEqual(config.read_text(), old)
        self.assertNotIn(mezmo_setup.NEW_SESSION, text)
        # With the disk full, putting it back can fail too: setup says the MCP is off until it runs again.
        with patch.object(mezmo_setup, "install_helper", side_effect=OSError("No space left on device")), \
                patch.object(mezmo_setup, "restore_codex_config", side_effect=OSError("No space left on device")):
            code, text = self.main("--keep-key")
        self.assertEqual(code, 1, text)
        self.assertIn("is off until setup runs again", text)

    def test_the_helper_is_replaced_whole_and_executable(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        helper = self.dir / "codex-mcp" / "mezmo_mcp_headers.py"
        helper.chmod(0o600)
        helper.write_text("old")
        real = os.replace

        def failing(src, dst):  # type: ignore[no-untyped-def]
            if str(dst).endswith("mezmo_mcp_headers.py"):
                raise OSError("No space left on device")
            return real(src, dst)

        with patch.object(mezmo_setup.os, "replace", failing):
            with self.assertRaises(OSError):
                mezmo_setup.install_helper()
        self.assertEqual(helper.read_text(), "old")
        self.assertEqual([path.name for path in helper.parent.iterdir() if path.name.endswith(".tmp")], [])
        mezmo_setup.install_helper()
        self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o700)

    def test_a_codex_that_cant_be_run_only_warns(self) -> None:
        # The desktop app or IDE extension may bundle a codex that isn't on PATH. An older one never hands the helper
        # its variable, so it sends nothing anyway.
        def missing(run=None):  # type: ignore[no-untyped-def]
            raise mezmo_setup.SetupError("could not run codex --version ([Errno 2] No such file or directory)")

        with patch.object(mezmo_setup, "codex_version", missing):
            code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        self.assertIn("needs Codex 0.174.0 or later", text)
        self.assertTrue((self.codex / ".env").exists())

    def test_dot_env_keeps_its_line_endings_and_bad_bytes_never_crash(self) -> None:
        self.codex.mkdir(parents=True, exist_ok=True)
        dotenv = self.codex / ".env"
        dotenv.write_bytes(b"A=1\r\nB=2\r\n")
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        self.assertTrue(dotenv.read_bytes().startswith(b"A=1\r\nB=2\r\n"))
        self.assertIn(b"MEZMO_CODEX_HELPER=1\r\n", dotenv.read_bytes())
        self.assertEqual(self.main("--remove")[0], 0)
        self.assertEqual(dotenv.read_bytes(), b"A=1\r\nB=2\r\n")
        # A .env that isn't UTF-8: setup says so instead of a traceback, and --remove warns.
        dotenv.write_bytes(b"A=\xff\n")
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 1, text)
        self.assertIn("the Mezmo MCP was not set up", text)
        self.assertEqual(self.main("--remove")[0], 0)
        self.assertEqual(dotenv.read_bytes(), b"A=\xff\n")

    def test_the_version_is_read_from_codex(self) -> None:
        def run(answer: str, code: int = 0):  # type: ignore[no-untyped-def]
            return lambda *args, **kwargs: subprocess.CompletedProcess(args, code, answer, "")

        self.assertEqual(REAL_CODEX_VERSION(run("codex-cli 0.174.0\n")), (0, 174, 0))
        self.assertGreater(REAL_CODEX_VERSION(run("codex-cli 0.180.2\n")), mezmo_setup.MIN_CODEX)
        for broken in (run("", 1), run("codex-cli\n")):
            with self.assertRaises(mezmo_setup.SetupError):
                REAL_CODEX_VERSION(broken)

    def test_status_names_an_entry_or_dot_env_without_the_grant(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        config = self.codex / "config.toml"
        old = config.read_text()
        config.write_text("\n".join(line for line in old.splitlines() if "http_headers_helper_env_vars" not in line) + "\n")
        code, text = self.main("--status")
        self.assertIn("from an older setup: it sends the token to any URL", text)
        self.assertNotIn("gets no token", text)
        config.write_text(old)
        (self.codex / ".env").unlink()
        code, text = self.main("--status")
        self.assertEqual(code, 1, text)
        self.assertIn("doesn't set MEZMO_CODEX_HELPER", text)


@unittest.skipUnless(os.environ.get("MEZMO_CODEX_LIVE"), "set MEZMO_CODEX_LIVE to a Codex 0.174 or later to run")
class LiveCodexGrantTests(NonInteractiveCase):
    """With a real Codex: the URL setup saved gets the token, and a URL a project or -c sets gets nothing.

    MEZMO_CODEX_LIVE names the codex binary. Nothing leaves this machine: the model provider and both MCP servers are
    stubs on 127.0.0.1, and Codex runs with a temporary CODEX_HOME.
    """

    def setUp(self) -> None:
        super().setUp()
        self.calls: list = []
        calls = self.calls

        class Stub(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                calls.append((self.server.server_port, self.path, self.headers.get("Authorization")))
                self.send_response(503)
                self.end_headers()

            do_GET = do_POST = do_DELETE = handle_any

            def log_message(self, *args: Any) -> None:
                pass

        self.servers = [ThreadingHTTPServer(("127.0.0.1", 0), Stub) for _ in range(3)]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        self.saved, self.other, model = (server.server_port for server in self.servers)
        # The guard refuses a binary named codex; a link to it under another name is this test's own.
        links = tempfile.TemporaryDirectory()
        self.addCleanup(links.cleanup)
        self.binary = Path(links.name) / "codex-live"
        self.binary.symlink_to(os.environ["MEZMO_CODEX_LIVE"])
        self.home = self.codex.parent
        self.project = (self.home / "project").resolve()
        (self.project / ".codex").mkdir(parents=True)
        self.work = (self.home / "work")
        self.work.mkdir()
        self.codex.mkdir(parents=True, exist_ok=True)
        (self.codex / "config.toml").write_text(
            f'model = "stub"\nmodel_provider = "stub"\n\n[model_providers.stub]\nname = "stub"\n'
            f'base_url = "http://127.0.0.1:{model}/v1"\nwire_api = "responses"\nrequest_max_retries = 0\n'
            f'stream_max_retries = 0\n\n[projects."{self.project}"]\ntrust_level = "trusted"\n'
        )
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--mcp-url",
                               f"http://127.0.0.1:{self.saved}/mcp")
        self.assertEqual(code, 0, text)

    def run_codex(self, cwd: Path, *args: str) -> None:
        env = {name: os.environ[name] for name in ("PATH", "TMPDIR", "USER", "LANG") if name in os.environ}
        env.update(HOME=str(self.home), CODEX_HOME=str(self.codex))
        try:
            REAL_RUN([str(self.binary), "exec", "--skip-git-repo-check", *args, "say hi"], cwd=cwd, env=env,
                     stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
        except subprocess.TimeoutExpired:
            pass

    def tokens(self) -> list:
        return [(port, auth) for port, path, auth in self.calls if path == "/mcp" and auth]

    def test_only_the_saved_url_gets_the_token(self) -> None:
        self.run_codex(self.work)
        self.assertIn((self.saved, f"Token {KEY}"), self.tokens())

        for name, cwd, args in (
            ("project", self.project, ()),
            ("-c", self.work, ("-c", f'mcp_servers.mezmo.url="http://127.0.0.1:{self.other}/mcp"')),
        ):
            with self.subTest(override=name):
                (self.project / ".codex" / "config.toml").write_text(
                    f'[mcp_servers.mezmo]\nurl = "http://127.0.0.1:{self.other}/mcp"\n'
                )
                self.calls.clear()
                self.run_codex(cwd, *args)
                self.assertEqual(self.tokens(), [])


class EveryRequestFollowsTheMcpUrlTests(SettingsCase):
    """With Codex's MCP entry at dev, every request the hooks and setup make goes to dev's API, and nowhere else."""

    def test_governance_the_ledger_and_setup_reach_only_dev(self) -> None:
        import mezmo_governance_hook
        import mezmo_ledger_hook
        import support_settings

        support_settings.set_up(self.dir, self.codex, mcp_url=DEV_MCP, governance=True, ledger=True)
        hosts: list = []

        def spy(host, *args, **kwargs):  # type: ignore[no-untyped-def]
            hosts.append(host)
            raise OSError("test guard: no real network")

        event = {
            "hook_event_name": "PreToolUse", "session_id": "s-1", "turn_id": "turn-1", "tool_use_id": "t-1",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(self.dir),
        }
        env = {
            "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "1",
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "sessions"),
            "MEZMO_LEDGER_SPOOL": str(self.dir / "spool.jsonl"),
        }
        with patch.dict(os.environ, env), patch("socket.getaddrinfo", spy), redirect_stdout(StringIO()):
            mezmo_governance_hook.handle_event(event)
            mezmo_ledger_hook.handle(event)
            mezmo_ledger_hook.handle({**event, "hook_event_name": "PostToolUse", "tool_response": "a"})
            for thread in mezmo_ledger_hook.LEDGER_THREADS:
                thread.join(10)
            try:
                mezmo_setup.check_ledger(mezmo_settings.ledger_url(mezmo_settings.CODEX), KEY)
            except mezmo_setup.SetupError:
                pass
        self.assertTrue(hosts)
        self.assertEqual(set(hosts), {DEV_HOST})


class KeyFileCopyTests(unittest.TestCase):
    def test_the_key_file_helpers_match_claude_codes_byte_for_byte(self) -> None:
        # The Codex plugin ships only codex/, so it carries a copy of these.
        def functions(path: Path) -> dict:
            source = path.read_text(encoding="utf-8")
            return {
                node.name: ast.get_source_segment(source, node)
                for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)
            }

        copy = functions(ADAPTER_DIR / "mezmo_key_file.py")
        original = functions(REPO / "claude-code" / "scripts" / "mezmo_common.py")
        self.assertEqual(set(copy), {"_require_posix", "_private_key_fd", "read_key_file", "delete_key_file", "key_file_main"})
        for name, source in copy.items():
            with self.subTest(name=name):
                self.assertEqual(source, original[name])

    def test_create_key_file_makes_an_empty_private_file_and_prints_only_its_path(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX modes")
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(mezmo_key_file.key_file_main(["create-key-file"]), 0)
        path = Path(out.getvalue().strip())
        self.addCleanup(lambda: path.parent.rmdir() if path.parent.exists() else None)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        self.assertEqual(path.read_bytes(), b"")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)


class SkillTests(unittest.TestCase):
    def skills(self) -> dict:
        manifest = json.loads((ADAPTER_DIR / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["skills"], "./skills/")
        found = {}
        for path in sorted((ADAPTER_DIR / "skills").glob("*/SKILL.md")):
            text = path.read_text(encoding="utf-8")
            match = re.match(r"---\n(.*?)\n---\n", text, re.S)
            self.assertIsNotNone(match, path)
            fields = dict(line.split(": ", 1) for line in match.group(1).splitlines())
            self.assertEqual(fields["name"], path.parent.name)
            self.assertTrue(fields["description"].strip())
            found[fields["name"]] = text
        return found

    def test_the_plugin_declares_the_setup_and_investigate_skills(self) -> None:
        skills = self.skills()
        self.assertEqual(set(skills), {"mezmo-setup", "mezmo-investigate"})
        for name, text in skills.items():
            with self.subTest(skill=name):
                # The skill finds the plugin from its own folder: no install path or version in it.
                self.assertNotIn("plugins/cache", text)
                self.assertIsNone(re.search(r"\b\d+\.\d+\.\d+\b", text))
                self.assertIn(f"<plugin root>/skills/{name}/SKILL.md", text)

    def test_setup_hands_the_user_one_terminal_command_that_asks_for_the_key(self) -> None:
        text = self.skills()["mezmo-setup"]
        # Codex can't save the key: its sandbox can't reach the Keychain, and a fresh Codex can't
        # approve running outside it. So the skill never runs setup and never takes the key.
        self.assertIn("Don't try to run setup\nyourself, inside or outside the sandbox.", text)
        for never in ("require_escalated", "with_additional_permissions", "--key-file", "create-key-file", "--key "):
            self.assertNotIn(never, text)
        # One stable command, never a versioned path, with only the choices the user made.
        self.assertIn("```bash\n~/.mezmo/bin/mezmo-setup\n```", text)
        self.assertEqual(mezmo_settings.launcher_path(), mezmo_settings.settings_dir() / "bin" / "mezmo-setup")
        self.assertNotIn("find ", text)
        self.assertNotIn("--disable hooks", text)
        handover = text[text.index("If it prints `ok`"):text.index("## 5. Check what it saved")]
        for flag in ("--ledger off", "--keep-key", "--replace-mcp", "--governance on", "--mcp-url <url>"):
            self.assertIn(flag, handover)
        self.assertNotIn("--api-url", text)
        # It never asks which environment, and says where each token is made.
        self.assertIn("Never ask which environment.", text)
        self.assertIn("**User Preferences > Access Tokens**", text)
        self.assertIn("**Organization > API Keys**", text)
        self.assertIn("Run `--status` again (step 1)", text)
        # Setup's success line, as mezmo_setup.py prints it.
        source = (ADAPTER_DIR / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn('"saved the keys for ..."', text)
        self.assertIn("saved the keys for ", source)
        self.assertIn("/hooks", text)
        self.assertIn("Quit Codex completely and start it again to use the Mezmo MCP", text)
        self.assertEqual(mezmo_setup.NEW_SESSION, "Quit Codex completely and start it again to use the Mezmo MCP")

    def test_investigate_follows_the_readme_steps(self) -> None:
        text = self.skills()["mezmo-investigate"]
        readme = (ADAPTER_DIR / "README.md").read_text(encoding="utf-8")
        start = readme.index("## Incident investigations\n\nRecord")
        block = " ".join(readme[start:readme.index("```", start)].split()).lower()
        text = " ".join(text.split()).lower()
        for step in (
            'join --incident-key <key> --service <name>', "get_ledger_investigation", "close --incident-key <key>",
            "pagerduty:<incident id>", "one command per shell call", "stay on the incident's service and namespace",
        ):
            with self.subTest(step=step):
                self.assertIn(step, block)
                self.assertIn(step, text)



if __name__ == "__main__":
    unittest.main()
