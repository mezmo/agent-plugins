"""mezmo_setup.py and mezmo_settings.py: how Codex's setup checks and saves the keys, the settings
and the MCP entry.

No test touches the real Keychain, keyring, ~/.mezmo or ~/.codex: the settings folder and CODEX_HOME
are temp folders, and every security / secret-tool command is a stand-in that records its argv and stdin.
"""

from __future__ import annotations

import ast
import contextlib
import inspect
import itertools
import json
import os
import re
import socket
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
from typing import Any, Iterator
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
REAL_HTTP = mezmo_setup.http
REPO = ADAPTER_DIR.parent
PRODUCTION_HOST = "api.mezmo.com"
DEV_MCP = "https://mcp.use.dev.mezmo.it/mcp"
DEV_HOST = "api.use.dev.mezmo.it"
KEY_FILE_STORE = mezmo_settings.KEY_FILE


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
            patch.dict(os.environ, {"CODEX_HOME": str(self.codex), "HOME": scratch.name}),
            # Never the developer's own codex: a Codex new enough for the helper's grant.
            patch.object(mezmo_setup, "codex_version", lambda run=None: mezmo_setup.MIN_CODEX),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        os.environ.pop("MEZMO_MCP_URL", None)
        # Set in every process a set-up Codex starts, these tests included when run from one.
        os.environ.pop("MEZMO_CODEX_HELPER", None)
        os.environ.pop("MEZMO_ACCOUNT", None)
        # A demo bridge's flag and admin key file: each test that needs them sets them.
        os.environ.pop("MEZMO_EXPERIMENTAL", None)
        os.environ.pop("MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE", None)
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
            if method == "GET" and "/v3/auth/" in url:
                return ACCOUNT_ROUTES["/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]]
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


class ConnectAgentEchoTests(unittest.TestCase):
    """Registering the agent prints Mezmo's error code; a code that quotes the token never shows it."""

    def test_a_code_quoting_the_token_never_shows_it(self) -> None:
        for status in (400, 403, 500):
            with self.subTest(status=status):
                calls = []

                def echo(method: str, url: str, key: str, body: Any) -> tuple:
                    calls.append(url)
                    return status, {"code": f"Token {key}", "message": key}

                with self.assertRaises(mezmo_setup.SetupError) as raised:
                    mezmo_setup.connect_agent("https://api.example.test", KEY, echo)
                self.assertTrue(calls)
                self.assertNotIn(KEY, str(raised.exception))


class CutOffReplyTests(unittest.TestCase):
    """sd:12958: http() turns a reply cut short into a SetupError that never quotes the server's bytes."""

    def answer_with(self, reply: bytes) -> str:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)

        def answer() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(reply)
                # Close only the sending side, so the client reads the reply, not a reset.
                connection.shutdown(socket.SHUT_WR)
                connection.settimeout(2.0)
                with contextlib.suppress(OSError):
                    connection.recv(65536)

        threading.Thread(target=answer, daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}/v1/audit/events"

    def test_a_cut_off_reply_is_a_setup_error_named_by_its_type(self) -> None:
        replies = {
            "BadStatusLine": b"server-line-example\r\n\r\n",
            "IncompleteRead": b"HTTP/1.1 202 Accepted\r\nContent-Length: 100\r\n\r\nserver-body-example",
        }
        for name, reply in replies.items():
            with self.subTest(name=name), patch.dict(os.environ, {"NO_PROXY": "*"}):
                url = self.answer_with(reply)
                with self.assertRaises(mezmo_setup.SetupError) as raised:
                    mezmo_setup.http("POST", url, KEY, b"[]")
                self.assertIn(name, str(raised.exception))
                self.assertNotIn("example", str(raised.exception))
                self.assertNotIn(KEY, str(raised.exception))


class UrlTests(unittest.TestCase):
    def test_a_url_that_cannot_be_read_is_a_setup_error(self) -> None:
        # sd:12822: urlparse raises ValueError on an unclosed IPv6 bracket, and .port on a bad port.
        for url in ("https://[::1/x", "https://api.example.test:99999/x", "https://h:abc/x"):
            with self.subTest(url=url):
                self.assertEqual(mezmo_setup.shown_url(url), "(a URL that cannot be read)")
                with self.assertRaisesRegex(mezmo_setup.SetupError, "cannot be read as a URL"):
                    mezmo_setup.check_url(url)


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
            patch.object(mezmo_settings, "terminal", lambda: True),
            patch("builtins.input", ask),
            patch.object(mezmo_settings.getpass, "getpass", secret),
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
        self.assertEqual(self.config(), {"governance": {"api.mezmo.com": False}, "key_store": "keychain", "ledger": True,
                                         "codex_mcp_url": mezmo_settings.PRODUCTION_MCP_URL})
        self.assertEqual(stat.S_IMODE((self.dir / "config.json").stat().st_mode), 0o600)
        # It never asks which environment: only the token, and whether to turn governance on.
        self.assertFalse(any("URL" in prompt for prompt in self.prompts))
        self.assertTrue(any("User Preferences > Access Tokens" in prompt for prompt in self.prompts))
        # LOG-25780: the signup link is experimental, so it is off here.
        self.assertNotIn("account/signup", text)

    def test_with_the_flag_the_signup_link_is_printed_before_the_prompt(self) -> None:
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"}):
            code, text = self.run_setup("darwin", lambda name: f"/usr/bin/{name}", FakeStore())
        self.assertEqual(code, 0, text)
        self.assertIn("https://app.mezmo.com/account/signup?utm_source=codex-plugin", text)
        # The token is checked with the ledger beside the MCP URL, and nothing is recorded.
        self.assertEqual(self.sent, [("POST", f"https://{PRODUCTION_HOST}/v1/audit/events", KEY, b"[]")])

    def test_a_new_token_drops_the_claude_code_plugins_record_of_its_account(self) -> None:
        # Codex doesn't look a token's account up, so the record of the one it replaces would be stale.
        mezmo_settings.write_config({"ledger": True, "key_store": "keychain", "accounts": {
            PRODUCTION_HOST: {"account": "old", "company": ""}, f"{PRODUCTION_HOST}#int": {"account": "int"}}})
        code, text = self.run_setup("darwin", lambda name: f"/usr/bin/{name}", FakeStore())
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["accounts"], {f"{PRODUCTION_HOST}#int": {"account": "int"}})

    def test_a_revoked_service_token_gives_way_to_the_personal_access_token_and_stays_saved(self) -> None:
        import mezmo_governance_hook

        fake = FakeStore()
        fake.keys[f"{PRODUCTION_HOST} governance"] = "canary-older-service-token"
        mezmo_settings.write_config({"key_store": "keychain", "governance": {PRODUCTION_HOST: True}})
        routes = OneKeyGovernanceTests.api(self)

        def revoked(method: str, url: str, key: str, body: Any) -> tuple:
            return (401, None) if method == "GET" and "/authorize" in url else routes(method, url, key, body)

        # Mezmo answers 401 to it; the hook says to run setup with a current personal access token.
        self.assertIn("In a terminal, outside Codex, which governance blocks, run ~/.mezmo/bin/mezmo-setup", inspect.getsource(
            mezmo_governance_hook))
        out = StringIO()
        with (
            patch.object(mezmo_setup, "interactive", lambda: True),
            patch.object(mezmo_settings, "terminal", lambda: True),
            patch("builtins.input", lambda prompt: "y"),
            patch.object(mezmo_settings.getpass, "getpass", lambda prompt: KEY),
            patch.object(mezmo_settings.shutil, "which", lambda name: f"/usr/bin/{name}"),
            patch.object(subprocess, "run", fake),
            redirect_stdout(out),
            redirect_stderr(out),
        ):
            code = mezmo_setup.setup(send=revoked, platform="darwin")
        text = out.getvalue() + self.stderr.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("refused the service token (HTTP 401)", text)
        # The service token stays in the Keychain, and setup offers no removal: neither key is removed unasked.
        self.assertEqual(fake.keys, {f"{PRODUCTION_HOST} pat": KEY,
                                     f"{PRODUCTION_HOST} governance": "canary-older-service-token"})
        with patch.object(subprocess, "run", fake):
            mezmo_settings._cached_key.cache_clear()
            older = mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value
        self.assertEqual(older, "canary-older-service-token")
        self.assertIn("The service token stays saved", text)
        self.assertNotIn("remove it", text)
        self.assertNotIn("canary-older-service-token", text)
        self.assertEqual(self.config()[mezmo_settings.ON_PAT], [PRODUCTION_HOST])
        self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.PAT})
        self.assertTrue(self.config()["governance"][PRODUCTION_HOST])
        # The next governed call sends the personal access token the test call passed with.
        self.assertEqual(self.sent[-1][2], KEY)
        with patch.object(subprocess, "run", fake):
            mezmo_settings._cached_key.cache_clear()
            chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
        self.assertEqual((chosen.kind, chosen.key.value, chosen.problem), (mezmo_settings.PAT, KEY, ""))
        self.assertNotIn(KEY, text)
        fake.assert_key_never_in_argv(self)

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

    def test_a_failed_test_call_keeps_the_older_setups_service_token(self) -> None:
        fake = FakeStore()
        fake.keys[f"{PRODUCTION_HOST} governance"] = "canary-older-service-token"
        mezmo_settings.write_config({"key_store": "keychain"})
        out = StringIO()
        with (
            patch.object(mezmo_setup, "interactive", lambda: True),
            patch.object(mezmo_settings, "terminal", lambda: True),
            patch("builtins.input", lambda prompt: "y"),
            patch.object(mezmo_settings.getpass, "getpass", lambda prompt: KEY),
            patch.object(mezmo_settings.shutil, "which", lambda name: f"/usr/bin/{name}"),
            patch.object(subprocess, "run", fake),
            redirect_stdout(out),
            redirect_stderr(out),
        ):
            code = mezmo_setup.setup(send=OneKeyGovernanceTests.api(
                self, **{"/governance/workflow/authorize": (401, {})}), platform="darwin")
        self.assertEqual(code, 1)
        self.assertIn("Mezmo Governance is off", out.getvalue() + self.stderr.getvalue())
        self.assertEqual(fake.keys[f"{PRODUCTION_HOST} governance"], "canary-older-service-token")

    def test_a_keyring_that_never_answers_falls_back_to_the_key_file(self) -> None:
        fake = FakeStore(hang_secret_tool=True)
        code, text = self.run_setup("linux", lambda name: "/usr/bin/secret-tool" if name == "secret-tool" else None, fake)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["key_store"], "file")
        self.assertEqual((self.dir / "keys" / f"{PRODUCTION_HOST}.pat").read_text(encoding="utf-8"), KEY + "\n")


class HiddenTokenPromptTests(SettingsCase):
    """The personal access token prompt: with stdin redirected, or a terminal whose echo getpass can't
    turn off, no token is read and nothing is sent or saved."""

    def test_no_token_is_read_unless_a_terminal_hides_it(self) -> None:
        import getpass
        import warnings

        class Typed(StringIO):
            def __init__(self, tty: bool) -> None:
                super().__init__(KEY + "\n")
                self.tty = tty

            def isatty(self) -> bool:
                return self.tty

        def falls_back(prompt: str, stream: object = None) -> str:
            # getpass at a terminal whose echo can't be turned off: it warns, then reads stdin as typed, shown.
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
            return sys.stdin.readline()

        for tty in (False, True):
            with self.subTest(tty=tty):
                typed, fake, out = Typed(tty), FakeStore(), StringIO()
                self.sent.clear()
                with (
                    patch.object(sys, "stdin", typed),
                    patch.object(mezmo_settings.getpass, "getpass", falls_back),
                    patch("builtins.input", lambda prompt: "n"),
                    patch.object(mezmo_settings.shutil, "which", lambda name: f"/usr/bin/{name}"),
                    patch.object(subprocess, "run", fake),
                    redirect_stdout(out),
                    redirect_stderr(out),
                ):
                    code = mezmo_setup.setup(send=self.answers(), platform="darwin")
                text = out.getvalue() + self.stderr.getvalue()
                self.assertEqual(code, 1, text)
                self.assertEqual(typed.tell(), 0, "a token was read from stdin")
                self.assertEqual((self.sent, fake.keys), ([], {}))
                self.assertNotIn(KEY, text)
                self.assertFalse((self.dir / "config.json").exists())
                self.assertIn("can't hide a personal access token" if tty else "run this in a terminal, or give --key-file", text)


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
        self.assertNotIn("account/signup", text)
        # LOG-25780: with the flag, the signup link, tagged for Codex, comes before the token page.
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"}):
            code, text = self.main()
        self.assertEqual(code, 1)
        signup = text.index("https://app.mezmo.com/account/signup?utm_source=codex-plugin")
        self.assertLess(signup, text.index("User Preferences > Access Tokens"))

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

    def test_status_never_shows_the_mcp_urls_secret_parts(self) -> None:
        # Status is relayed into the chat: the URL's user name, password, query and fragment stay out.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        url = "https://user:s3cretpw@mcp.mezmo.com/mcp?key=canary#fr4gval"
        with patch.object(mezmo_settings, "mcp_url", return_value=mezmo_settings.Setting(url, "config.toml")):
            code, text = self.main("--status")
        self.assertIn("MCP URL: https://mcp.mezmo.com/mcp (from config.toml)", text)
        for secret in ("s3cretpw", "canary", "fr4gval"):
            self.assertNotIn(secret, text)

    def test_status_before_setup(self) -> None:
        code, text = self.main("--status")
        self.assertEqual(code, 1)
        self.assertIn("not set up", text)
        self.assertIn("User Preferences > Access Tokens", text)
        self.assertNotIn("account/signup", text)
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"}):
            text = self.main("--status")[1]
        signup = text.index("https://app.mezmo.com/account/signup?utm_source=codex-plugin")
        self.assertLess(signup, text.index("User Preferences > Access Tokens"))

    @patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"})
    def test_status_for_a_named_environment_gives_that_environments_signup_link(self) -> None:
        # Setup for another environment wants its token, so status must not send a new user to production.
        dev = "https://mcp.use.dev.mezmo.it/mcp"
        code, text = self.main("--status", "--mcp-url", dev)
        self.assertEqual(code, 1)
        self.assertIn(f"MCP URL: {dev} (from --mcp-url)", text)
        self.assertIn("https://app.use.dev.mezmo.it/account/signup?utm_source=codex-plugin", text)
        self.assertNotIn("app.mezmo.com", text)
        # The way back keeps the environment: the bare command would check the dev token with production. It repeats
        # no URL, as status shows one without the query it may need.
        self.assertIn("run ~/.mezmo/bin/mezmo-setup in a terminal, with the same --mcp-url", text)
        self.assertIn("not set up: run ~/.mezmo/bin/mezmo-setup, with the same --mcp-url\n", text)
        code, text = self.main("--status", "--mcp-url", "https://user:s3cretpw@mcp.use.dev.mezmo.it/mcp?key=canary")
        for secret in ("s3cretpw", "canary"):
            self.assertNotIn(secret, text)
        self.assertNotIn("same --mcp-url", self.main("--status")[1])
        # Set up for production: status for dev still names dev, and what is saved stays as it was.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        before = (self.dir / "config.json").read_bytes()
        code, text = self.main("--status", "--mcp-url", dev)
        self.assertIn("Mezmo API: https://api.use.dev.mezmo.it", text)
        self.assertEqual((self.dir / "config.json").read_bytes(), before)
        code, text = self.main("--status", "--mcp-url", "https://nowhere.example.test/mcp")
        self.assertEqual(code, 1)
        self.assertIn("FAIL: ", text)

    @patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"})
    def test_status_gives_the_signup_link_when_the_key_store_hides_a_missing_token(self) -> None:
        # Inside Codex's sandbox the Keychain and secret-tool say "not found" either way, so the link is conditional.
        dev = "https://mcp.use.dev.mezmo.it/mcp"
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        for store in (mezmo_settings.KEYCHAIN, mezmo_settings.SECRET_TOOL):
            with self.subTest(store=store):
                mezmo_settings.write_config({**self.config(), "key_store": store})
                with patch.object(mezmo_settings, "saved_key", return_value=mezmo_settings.Setting(None, "none")), \
                        patch.object(mezmo_settings, "key_problem", return_value=""):
                    code, text = self.main("--status", "--mcp-url", dev)
                hidden = text.index("can't be checked from here")
                condition = text.index("If none is saved yet:")
                signup = text.index("https://app.use.dev.mezmo.it/account/signup?utm_source=codex-plugin")
                self.assertLess(hidden, condition)
                self.assertLess(condition, signup)
                self.assertEqual(text.count("account/signup"), 1)
                self.assertNotIn("none saved", text)

    def test_remove_deletes_this_hosts_keys_the_settings_and_the_mcp_entry(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        code, text = self.main("--remove")
        self.assertEqual(code, 0, text)
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
        self.assertFalse((self.dir / "config.json").exists())
        self.assertNotIn("[mcp_servers.mezmo]", self.codex_config())

    def test_remove_never_guesses_production_after_the_mcp_entry_is_gone(self) -> None:
        # The replay: setup for dev, a key added to its MCP entry, --remove refuses; the person then deletes the
        # whole table. The rerun deletes dev's tokens (config.json names dev), or, with an older config.json that
        # names none, refuses until --mcp-url names it: production's tokens stay either way.
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                code, text = self.main("--key-file", str(self.key_file()), "--mcp-url", DEV_MCP)
                self.assertEqual(code, 0, text)
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, "fake-pat-0123")
                path = self.codex / "config.toml"
                path.write_text(path.read_text(encoding="utf-8").replace(
                    "[mcp_servers.mezmo]\n", "[mcp_servers.mezmo]\nstartup_timeout_sec = 30\n"), encoding="utf-8")
                code, text = self.main("--remove")
                self.assertEqual(code, 1, text)
                self.assertNotIn("whole table", text)
                self.assertIn("only the settings you added", text)
                # The person deletes setup's whole table instead.
                lines = path.read_text(encoding="utf-8").splitlines()
                start = lines.index(mezmo_setup.MCP_MARKER)
                end = next((i for i in range(start + 2, len(lines)) if lines[i].startswith("[")), len(lines))
                path.write_text("\n".join(lines[:start] + lines[end:]) + "\n", encoding="utf-8")
                if not recorded:
                    config = self.config()
                    config.pop("codex_mcp_url", None)
                    mezmo_settings.write_config(config)
                    code, text = self.main("--remove")
                    self.assertEqual(code, 1, text)
                    self.assertIn("--mcp-url", text)
                    self.assertEqual(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, DEV_HOST), KEY)
                    code, text = self.main("--remove", "--mcp-url", DEV_MCP)
                else:
                    code, text = self.main("--remove")
                self.assertEqual(code, 0, text)
                self.assertIsNone(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, DEV_HOST))
                self.assertEqual(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST),
                                 "fake-pat-0123")
                mezmo_settings.delete_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST)

    def files(self) -> dict:
        """Every file under ~/.mezmo and ~/.codex, with its text: what --remove may change."""
        return {str(path): path.read_bytes() for folder in (self.dir, self.codex) if folder.exists()
                for path in sorted(folder.rglob("*")) if path.is_file()}

    def test_remove_checks_everything_before_it_deletes_anything(self) -> None:
        # Each check --remove makes fails here once: it exits 1, and every key, config.json and config.toml stay.
        code, text = self.main("--key-file", str(self.key_file()), "--mcp-url", DEV_MCP)
        self.assertEqual(code, 0, text)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_setup.OTEL_KIND, mezmo_setup.OTEL_HOST, INGESTION_KEY)
        path = self.codex / "config.toml"
        written = path.read_text(encoding="utf-8")
        config = self.config()
        older = {key: value for key, value in config.items() if key != "codex_mcp_url"}
        no_entry = written[:written.index(mezmo_setup.MCP_MARKER)]
        cases = (
            # (config.toml, config.json, extra argv)
            ("bad --mcp-url, older config.json, no entry", no_entry, older, ("--mcp-url", "https://api.mezmo.com/mcp")),
            ("--mcp-url over http", no_entry, older, ("--mcp-url", "http://mcp.mezmo.com/mcp")),
            ("--mcp-url for another environment", written, config, ("--mcp-url", mezmo_settings.PRODUCTION_MCP_URL)),
            ("bad --mcp-url beside the entry", written, config, ("--mcp-url", "not a url")),
            ("no environment named", no_entry, older, ()),
            ("entry URL unusable", written.replace(f'url = "{DEV_MCP}"', 'url = "not a url"'), config, ()),
            ("recorded URL unusable", no_entry, {**older, "codex_mcp_url": "not a url"}, ()),
            ("line setup can't read", written + "stray\n", config, ()),
            ("setting added in setup's table", written.replace("[mcp_servers.mezmo]\n",
                                                               "[mcp_servers.mezmo]\nstartup_timeout_sec = 30\n"),
             config, ()),
        )
        for name, toml, settings, extra in cases:
            with self.subTest(name):
                path.write_text(toml, encoding="utf-8")
                mezmo_settings.write_config(settings)
                before = self.files()
                code, text = self.main("--remove", *extra)
                self.assertEqual(code, 1, text)
                self.assertIn("Nothing was changed", text)
                self.assertEqual(self.files(), before)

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
            'enabled_tools = ["get_ledger_investigation", "list_ledger_entries", "list_governance_decision", '
            '"get_governance_decision"]\ndefault_tools_approval_mode = "auto"\n',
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
        cache = self.codex / "plugins" / "cache" / "mezmo" / "mezmo"
        for version in ("0.9.1", "0.10.0", "0.7.0"):
            (cache / version).mkdir(parents=True)
            (cache / version / "mezmo_setup.py").write_text(f"import sys\nprint({version!r}, sys.argv[1:])\n", encoding="utf-8")
        self.assertEqual(run("--status"), "0.10.0 ['--status']\n")

    def test_the_skill_tells_a_launcher_for_the_old_plugin_name_from_this_one(self) -> None:
        # The old name's launcher outlives its plugin, so the skill must not hand it over.
        skill = (ADAPTER_DIR / "skills" / "mezmo-setup" / "SKILL.md").read_text(encoding="utf-8")
        (check,) = [line for line in skill.splitlines() if line.endswith("mezmo-setup && echo ok")]
        launcher = mezmo_settings.install_launcher()
        check = check.replace("~/.mezmo/bin/mezmo-setup", str(launcher))

        def ok() -> str:
            return REAL_RUN(["sh", "-c", check], capture_output=True, text=True, timeout=30, check=False).stdout

        self.assertEqual(ok(), "ok\n")
        launcher.chmod(0o600)
        self.assertEqual(ok(), "", "a command that can't run is not ok")
        launcher.chmod(0o700)
        new = launcher.read_text(encoding="utf-8")
        old = new.replace('"mezmo" / "mezmo")', '"mezmo" / "mezmo-governance")')
        self.assertNotEqual(old, new)
        launcher.write_text(old, encoding="utf-8")
        self.assertEqual(ok(), "")
        launcher.unlink()
        self.assertEqual(ok(), "")

    def test_the_plugin_has_the_claude_code_plugins_name(self) -> None:
        root = ADAPTER_DIR.parent
        names = {json.loads((root / path).read_text(encoding="utf-8"))["name"]
                 for path in ("codex/.codex-plugin/plugin.json", "claude-code/.claude-plugin/plugin.json")}
        (listed,) = json.loads((root / ".agents/plugins/marketplace.json").read_text(encoding="utf-8"))["plugins"]
        self.assertEqual(names | {listed["name"]}, {"mezmo"})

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


class PreviewTests(NonInteractiveCase):
    """sd:13381: --preview lists every place setup then writes, from the same functions, and writes nothing."""

    def files(self) -> dict:
        root = self.dir.parent
        return {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}

    def test_every_file_setup_writes_is_in_the_preview_which_writes_nothing(self) -> None:
        self.codex.mkdir()
        (self.codex / "config.toml").write_text('model = "o3"\n', encoding="utf-8")
        before = self.files()
        code, preview = self.main("--preview", "--mcp-url", DEV_MCP)
        self.assertEqual(code, 0, preview)
        self.assertEqual(self.files(), before, "the preview wrote a file")
        self.assertEqual(self.sent, [], "the preview sent a request")
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--mcp-url", DEV_MCP)
        self.assertEqual(code, 0, text)
        written = sorted(str(path) for path, data in self.files().items() if before.get(path) != data)
        self.assertGreaterEqual(len(written), 6, written)
        for path in written:
            self.assertIn(path, preview)
        for part in ("Setup has written nothing yet", "hook PreToolUse: Checking Mezmo Governance",
                     "setup writes none of them", "as the person the token belongs to",
                     "Output kept for: mezmo (the default)", "Governance, only if you turn it on: each tool call",
                     "In an investigation you join, what the agent writes between its calls",
                     f"with only {', '.join(mezmo_setup.MCP_TOOLS)} turned on"):
            with self.subTest(part=part):
                self.assertIn(part, preview)

    def test_the_preview_refuses_every_option_that_writes_or_another_mode(self) -> None:
        # A read-only mode with a writing flag: --remove ran before --preview and deleted the keys.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        key = self.key_file()
        before = self.files()
        # A remove that ran would exit 99, not argparse's 2.
        with patch.object(mezmo_setup, "remove", side_effect=SystemExit(99)):
            for argv in (("--remove",), ("--status",), ("--scan",), ("--json",), ("--delete-key-file",),
                         ("--key-file", str(key), "--delete-key-file"),
                         ("--governance-key-file", str(key), "--delete-key-file")):
                for order in (("--preview", *argv), (*argv, "--preview")):
                    with self.subTest(argv=order), self.assertRaises(SystemExit) as raised, \
                            redirect_stderr(StringIO()), redirect_stdout(StringIO()):
                        mezmo_setup.main(list(order))
                    self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.files(), before)
        self.assertTrue(key.exists())
        # Setup's other inputs, which write nothing themselves, are the preview's too.
        for argv in (("--keep-output-for", "mezmo,Bash"), ("--ledger", "off"), ("--no-ledger",), ("--governance", "on"),
                     ("--keep-key",), ("--replace-mcp",), ("--skip-codex-check",), ("--mcp-url", DEV_MCP)):
            with self.subTest(argv=argv):
                self.assertEqual(self.main("--preview", *argv)[0], 0)
        self.assertEqual(self.files(), before)

    def test_a_preview_url_that_cannot_be_one_fails_plainly(self) -> None:
        for url in ("ftp://mcp.example.test/mcp", "https://[::1", "https://example.test/mcp"):
            with self.subTest(url=url):
                code, text = self.main("--preview", "--mcp-url", url)
                self.assertEqual(code, 1, text)
                self.assertIn("FAIL", text)
                self.assertNotIn("Traceback", text)

    def test_the_preview_lists_what_setup_then_writes_for_every_input(self) -> None:
        # For each input, the files, key entries and output kept the preview names are what setup then writes; a
        # refused keychain falls back to a file.
        for mcp_url, keep, ledger, toml, store in itertools.product(
                (None, DEV_MCP), (None, "mezmo,Bash", ""), ((), ("--ledger", "off")), (False, True),
                (mezmo_settings.KEY_FILE, mezmo_settings.KEYCHAIN, "refused")):
            with self.subTest(mcp_url=mcp_url, keep=keep, ledger=ledger, toml=toml, store=store):
                self.setUp()
                if toml:
                    self.codex.mkdir()
                    (self.codex / "config.toml").write_text('model = "o3"\n', encoding="utf-8")
                keys: list = []
                real_write = mezmo_settings.write_key

                def write_key(where, kind, host, value, real_write=real_write, keys=keys, store=store):  # type: ignore[no-untyped-def]
                    if where != mezmo_settings.KEY_FILE and store == "refused":
                        raise mezmo_settings.SettingsError("the keychain is locked")
                    keys.append(mezmo_settings.key_location(where, kind, host))
                    if where == mezmo_settings.KEY_FILE:
                        real_write(where, kind, host, value)
                best = mezmo_settings.KEY_FILE if store == mezmo_settings.KEY_FILE else mezmo_settings.KEYCHAIN
                given = (("--mcp-url", mcp_url) if mcp_url else ()) + ledger \
                    + (("--keep-output-for", keep) if keep is not None else ())
                with patch.object(mezmo_settings, "best_store", lambda platform=None, best=best: best), \
                        patch.object(mezmo_settings, "write_key", write_key):
                    before = self.files()
                    code, preview = self.main("--preview", *given)
                    self.assertEqual(code, 0, preview)
                    self.assertEqual(self.files(), before, "the preview wrote a file")
                    self.assertEqual(self.sent, [], "the preview sent a request")
                    code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", *given)
                    self.assertEqual(code, 0, text)
                for path, data in self.files().items():
                    if before.get(path) != data:
                        self.assertIn(str(path), preview)
                self.assertEqual(len(keys), 1, keys)
                self.assertIn(keys[0], preview)
                self.assertIn(mezmo_settings.keep_output_line(), preview)

    def test_an_unreadable_hooks_file_is_named_and_the_rest_still_shows(self) -> None:
        broken = self.dir.parent / "hooks.json"
        broken.write_text("{not json", encoding="utf-8")
        self.assertEqual(len(mezmo_setup.plugin_hooks(broken)), 1)
        self.assertIn(f"can't read {broken}", mezmo_setup.plugin_hooks(broken)[0])
        self.assertIn("can't read", mezmo_setup.plugin_hooks(self.dir.parent / "missing.json")[0])

    def written_since(self, before: dict) -> list:
        """Files changed since before, by the path written: a link is written through its target."""
        return sorted(str(path) for path, data in self.files().items()
                      if before.get(path) != data and not path.is_symlink())

    def test_a_switch_only_run_previews_only_its_switch_write(self) -> None:
        # Setup's switch_off writes config.json alone once Codex is set up: the preview says so, not a full install.
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        for argv in (("--governance", "off"), ("--ledger", "off"), ("--governance", "off", "--ledger", "off")):
            with self.subTest(argv=argv):
                before = self.files()
                code, preview = self.main("--preview", *argv)
                self.assertEqual(code, 0, preview)
                self.assertEqual(self.files(), before)
                code, text = self.main(*argv)
                self.assertEqual(code, 0, text)
                written = self.written_since(before)
                # Unchanged when the switch was off already: never any file but config.json.
                self.assertLessEqual(set(written), {str(mezmo_settings.config_path())})
                listed = [line for line in preview.splitlines() if line.startswith("  /")]
                self.assertEqual(len(listed), 1, listed)
                self.assertIn("the keys, the MCP entry, the helper and the launcher stay as they are", listed[0])

    def test_linked_codex_files_are_previewed_where_setup_writes_them(self) -> None:
        # A dotfiles link: write_codex_config and write_grant write the link's target, the backup beside it.
        dotfiles = self.dir.parent / "dotfiles"
        dotfiles.mkdir()
        (dotfiles / "config.toml").write_text('model = "o3"\n', encoding="utf-8")
        (dotfiles / ".env").write_text("OTHER=1\n", encoding="utf-8")
        self.codex.mkdir()
        (self.codex / "config.toml").symlink_to(dotfiles / "config.toml")
        (self.codex / ".env").symlink_to(dotfiles / ".env")
        self.assertEqual(mezmo_settings.codex_env_path(), self.codex / ".env")
        before = self.files()
        code, preview = self.main("--preview")
        self.assertEqual(code, 0, preview)
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file")
        self.assertEqual(code, 0, text)
        written = self.written_since(before)
        self.assertIn(str(dotfiles / "config.toml.mezmo-backup"), written)
        for path in written:
            with self.subTest(path=path):
                self.assertIn(path, preview)

    def test_a_service_tokens_key_file_is_in_the_preview(self) -> None:
        # --governance-key-file saves a second key: the preview names where, even when not told of it.
        before = self.files()
        code, preview = self.main("--preview", "--governance", "on")
        self.assertEqual(code, 0, preview)
        code, text = self.main("--key-file", str(self.key_file()), "--governance", "on",
                               "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file")
        self.assertEqual(code, 0, text)
        governance = str(mezmo_settings.key_path(mezmo_settings.GOVERNANCE, PRODUCTION_HOST))
        self.assertIn(governance, self.written_since(before))
        for path in self.written_since(before):
            with self.subTest(path=path):
                self.assertIn(path, preview)

    def test_hook_records_of_another_shape_leave_the_preview_whole(self) -> None:
        path = self.dir.parent / "hooks.json"
        for hooks in ([], {"PreToolUse": [{"hooks": {"command": "x"}}]}, {"PreToolUse": [{"hooks": ["x", None]}]},
                      {"PreToolUse": [{"hooks": [{"statusMessage": "Checking"}, 7]}]}):
            with self.subTest(hooks=hooks):
                path.write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
                lines = mezmo_setup.plugin_hooks(path)
                self.assertTrue(all(line.startswith("  ") for line in lines), lines)

    def test_an_unreadable_settings_file_fails_the_preview_as_it_fails_setup(self) -> None:
        self.codex.mkdir()
        for name, make in (("config.toml", lambda path: path.mkdir()),
                           ("config.toml", lambda path: path.write_bytes(b"model = \"\xff\"\n")),
                           ("config.json", lambda path: path.write_text("{broken", encoding="utf-8"))):
            with self.subTest(name=name):
                self.setUp()
                self.codex.mkdir(exist_ok=True)
                folder = self.codex if name == "config.toml" else self.dir
                folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                make(folder / name)
                for argv in ((), ("--mcp-url", DEV_MCP)):
                    code, text = self.main("--preview", *argv)
                    self.assertEqual(code, 1, text)
                    self.assertIn("FAIL", text)
                    self.assertIn("Nothing was written", text)
                    self.assertNotIn("Traceback", text)

    def set_up_with_url(self, url: str, governance: object) -> None:
        """Codex set up, then its own mezmo entry's url changed to one that may lead to no Mezmo environment."""
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        path = self.codex / "config.toml"
        path.write_text(re.sub(r'(?m)^url = ".*"$', f'url = "{url}"', self.codex_config()), encoding="utf-8")
        mezmo_settings.write_config({**self.config(), "governance": governance})

    def test_replace_mcp_previews_the_url_setup_then_uses(self) -> None:
        # sd:14257: a server started with a command has no url. Setup replaces it with production's; so does the
        # preview, which names every file setup then writes.
        for entry in ('command = "npx"\n', 'url = ""\n'):
            with self.subTest(entry=entry):
                self.setUp()
                self.codex.mkdir()
                (self.codex / "config.toml").write_text("[mcp_servers.mezmo]\n" + entry, encoding="utf-8")
                before = self.files()
                code, preview = self.main("--preview", "--replace-mcp")
                self.assertEqual(code, 0, preview)
                self.assertEqual(self.files(), before, "the preview wrote a file")
                code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--replace-mcp")
                self.assertEqual(code, 0, text)
                self.assertIn(f'url = "{mezmo_settings.PRODUCTION_MCP_URL}"', self.codex_config())
                self.assertIn(f"table: {mezmo_settings.PRODUCTION_MCP_URL}", preview)
                for path in self.written_since(before):
                    self.assertIn(path, preview)

    def test_the_preview_stops_where_setup_stops_for_a_server_it_did_not_write(self) -> None:
        for entry, given in itertools.product(
                ('command = "npx"', 'url = "https://mcp.mezmo.com/mcp"', 'url = "https://example.test/mcp"'),
                ((), ("--mcp-url", DEV_MCP), ("--governance", "off"), ("--replace-mcp",))):
            with self.subTest(entry=entry, given=given):
                self.setUp()
                self.codex.mkdir()
                (self.codex / "config.toml").write_text(f"[mcp_servers.mezmo]\n{entry}\n", encoding="utf-8")
                before = self.files()
                previewed, preview = self.main("--preview", *given)
                self.assertEqual(self.files(), before, "the preview wrote a file")
                code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", *given)
                self.assertEqual(previewed, code, preview + text)
                if code:
                    self.assertIn("Nothing was written", preview)

    def test_governance_off_with_an_unusable_url_previews_off_for_every_environment(self) -> None:
        # sd:14257: setup's switch-only run needs no URL. With one that leads to no Mezmo environment it turns
        # governance off for every environment: the preview says that, not an error.
        for url in ("https://example.test/mcp", "http://mcp.mezmo.com/mcp", ""):
            with self.subTest(url=url):
                self.setUp()
                self.set_up_with_url(url, {PRODUCTION_HOST: True, DEV_HOST: True})
                before = self.files()
                code, preview = self.main("--preview", "--governance", "off")
                self.assertEqual(code, 0, preview)
                self.assertEqual(self.files(), before, "the preview wrote a file")
                self.assertIn("only Mezmo Governance off for every environment", preview)
                self.assertIn("Governance is off for every environment, as you asked", preview)
                self.assertNotIn("None", preview)
                code, text = self.main("--governance", "off")
                self.assertEqual(code, 0, text)
                self.assertIn("Mezmo Governance is off for every environment", text)
                self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: False, DEV_HOST: False})
                self.assertEqual(self.written_since(before), [str(mezmo_settings.config_path())])

    def test_the_ledger_off_with_an_unusable_url_previews_the_governance_that_stays(self) -> None:
        # Governance on for any environment blocks each call while the URL names none (governance_on_for).
        for governance, shown in (({PRODUCTION_HOST: True}, "Governance stays on, as saved, and blocks each tool call"),
                                  ({PRODUCTION_HOST: False}, "Governance, only if you turn it on")):
            with self.subTest(governance=governance):
                self.setUp()
                self.set_up_with_url("https://example.test/mcp", governance)
                code, preview = self.main("--preview", "--ledger", "off")
                self.assertEqual(code, 0, preview)
                self.assertIn(shown, preview)
                self.assertNotIn("None", preview)
                self.assertEqual(self.main("--ledger", "off")[0], 0)
                self.assertEqual(self.config()["governance"], governance)
                self.assertEqual(mezmo_settings.governance_enabled(mezmo_settings.CODEX), governance[PRODUCTION_HOST])

    def test_the_preview_says_governance_stays_on_when_it_is_saved_on(self) -> None:
        # sd:14257: with no --governance, setup keeps what is saved for this environment, "*" included.
        on, off = "Governance stays on, as saved, unless you turn it off: each tool call", \
            "Governance, only if you turn it on: each tool call"
        for governance, given, shown in (
                ({PRODUCTION_HOST: True}, (), on), ({PRODUCTION_HOST: True}, ("--ledger", "off"), on), (True, (), on),
                ({PRODUCTION_HOST: True}, ("--mcp-url", DEV_MCP), off), ({DEV_HOST: True}, (), off),
                ({PRODUCTION_HOST: False, "*": True}, (), off), ({DEV_HOST: True}, ("--mcp-url", DEV_MCP), on),
                ({PRODUCTION_HOST: True}, ("--governance", "off"), f"Governance is off for {PRODUCTION_HOST}, as you asked")):
            with self.subTest(governance=governance, given=given):
                self.setUp()
                self.set_up_with_url(mezmo_settings.PRODUCTION_MCP_URL, governance)
                code, preview = self.main("--preview", *given)
                self.assertEqual(code, 0, preview)
                self.assertEqual(preview.count(" Governance, ") + preview.count(" Governance stays")
                                 + preview.count(" Governance is off"), 1, preview)
                self.assertIn(shown, preview)

    def test_the_preview_names_the_credential_setup_then_sends(self) -> None:
        # sd:13372 on sd:14195: the named key, else the recorded one, else a saved service token.
        pat, service = mezmo_settings.PAT, mezmo_settings.GOVERNANCE
        rule = "It sends the governance service token if one is saved or given, else the personal access token."
        for recorded, saved, named, shown, sent in (
                (None, (pat, service), None, rule, service), (None, (pat,), None, rule, pat),
                (None, (service,), None, rule, service),
                (pat, (pat, service), None, "It sends the personal access token, as setup recorded.", pat),
                (service, (pat, service), None, "It sends the governance service token, as setup recorded.", service),
                (pat, (service,), None, "If it is no longer saved, setup stops", None),
                (service, (pat,), None, "If it is no longer saved, setup stops", None),
                (service, (pat, service), "pat", "It sends the personal access token, as you chose.", pat),
                (pat, (pat, service), "service-token", "It sends the governance service token, as you chose.", service),
                (None, (pat,), "service-token", "setup stops rather than send the other token", None)):
            with self.subTest(recorded=recorded, saved=saved, named=named):
                self.setUp()
                config = {"ledger": True, "governance": {PRODUCTION_HOST: False}, "key_store": mezmo_settings.KEY_FILE}
                mezmo_settings.write_config(
                    mezmo_settings.with_governance_credential(config, PRODUCTION_HOST, recorded) if recorded else config)
                for kind in saved:
                    mezmo_settings.write_key(mezmo_settings.KEY_FILE, kind, PRODUCTION_HOST,
                                             KEY if kind == pat else GOVERNANCE_KEY)
                given = ("--governance", "on") + (("--governance-credential", named) if named else ())
                code, preview = self.main("--preview", *given)
                self.assertEqual(code, 0, preview)
                self.assertIn(shown, preview)
                # The ledger takes the token, governance answers the lookup (404), the agent and its test call.
                accepts = self.answers()

                def send(method, url, key, body, accepts=accepts):  # type: ignore[no-untyped-def]
                    if method == "POST" and "/governance/" in url:
                        return (201, {}) if url.endswith("/agent") else (200, {"approved": True})
                    return accepts(method, url, key, body)

                self.send = send
                code, text = self.main(*given, "--keep-key")
                self.assertEqual(code, 0 if sent else 1, text)
                self.assertEqual(mezmo_settings.governance_on_for(PRODUCTION_HOST), sent is not None)
                if sent:
                    self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).kind, sent)

    def test_the_preview_refuses_a_credential_with_governance_off_as_setup_does(self) -> None:
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
        argv = ("--governance", "off", "--governance-credential", "pat")
        previewed, preview = self.main("--preview", *argv)
        code, text = self.main(*argv, "--keep-key")
        self.assertEqual((previewed, code), (1, 1), preview + text)
        for said in (preview, text):
            self.assertIn("--governance-credential goes with governance on: add --governance on", said)
        self.assertNotIn("Setup has written nothing yet", preview)

    def test_the_preview_says_a_service_token_can_run_alone(self) -> None:
        code, preview = self.main("--preview")
        self.assertEqual(code, 0, preview)
        self.assertIn("that token, beside the personal access token or alone", preview)
        self.assertIn("with a service token alone, its service account", preview)

    def test_a_switch_only_preview_names_no_check_setup_does_not_make(self) -> None:
        for governance in (True, False):
            with self.subTest(governance=governance):
                self.setUp()
                self.set_up_with_url(mezmo_settings.PRODUCTION_MCP_URL, {PRODUCTION_HOST: governance})
                code, preview = self.main("--preview", "--ledger", "off")
                self.assertEqual(code, 0, preview)
                self.assertNotIn("test call", preview)
                self.assertNotIn("Checking a token", preview)
                self.sent.clear()
                self.assertEqual(self.main("--ledger", "off")[0], 0)
                self.assertEqual(self.sent, [])

    def test_the_preview_takes_every_run_setup_takes(self) -> None:
        # sd:13372: the skill gives the preview setup's own options. Governance, the keys saved or given and the
        # credential named, crossed, before and after a first setup: where setup passes, the preview passes, names
        # every file setup writes and the key governance then sends.
        pat, service = mezmo_settings.PAT, mezmo_settings.GOVERNANCE
        names = {pat: "personal access token", service: "governance service token"}
        passed = 0
        for rerun, was_on, governance, pat_is, service_is, named in itertools.product(
                (False, True), (False, True), (None, "on", "off"), ("saved", "given", "no"), ("saved", "given", "no"),
                (None, "pat", "service-token")):
            if named and service_is == "given":
                continue  # argparse refuses both, in setup and the preview
            with self.subTest(rerun=rerun, was_on=was_on, governance=governance, pat=pat_is, service=service_is,
                              named=named):
                self.setUp()
                accepts = self.answers()

                def send(method, url, key, body, accepts=accepts):  # type: ignore[no-untyped-def]
                    if method == "POST" and "/governance/" in url:
                        return (201, {}) if url.endswith("/agent") else (200, {"approved": True})
                    return accepts(method, url, key, body)

                self.send = send
                if rerun:
                    self.assertEqual(self.main("--key-file", str(self.key_file()), "--delete-key-file")[0], 0)
                    mezmo_settings.key_path(pat, PRODUCTION_HOST).unlink()
                mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: was_on},
                                             "key_store": mezmo_settings.KEY_FILE})
                for kind, where, key in ((pat, pat_is, KEY), (service, service_is, GOVERNANCE_KEY)):
                    if where == "saved":
                        mezmo_settings.write_key(mezmo_settings.KEY_FILE, kind, PRODUCTION_HOST, key)
                mezmo_settings._cached_key.cache_clear()
                given = (("--governance", governance) if governance else ()) \
                    + (("--governance-credential", named) if named else ()) \
                    + (("--key-file", str(self.key_file("sta_" + "c" * 32))) if pat_is == "given" else ()) \
                    + (("--governance-key-file", str(self.key_file("sts_" + "d" * 32))) if service_is == "given" else ())
                before, requests = self.files(), len(self.sent)
                try:
                    previewed, preview = self.main("--preview", *given)
                except SystemExit as stopped:
                    previewed, preview = stopped.code, "argparse refused it"
                self.assertEqual(self.files(), before, "the preview wrote or deleted a file")
                self.assertEqual(len(self.sent), requests, "the preview sent a request")
                code, text = self.main(*given)
                if code:
                    continue
                passed += 1
                self.assertEqual(previewed, 0, preview)
                for path in self.written_since(before):
                    self.assertIn(path, preview)
                mezmo_settings._cached_key.cache_clear()
                sent = mezmo_settings.governance_key(PRODUCTION_HOST).kind
                if mezmo_settings.governance_on_for(PRODUCTION_HOST) and (named or service_is == "given"):
                    self.assertIn(f"It sends the {names[sent]}, as you chose.", preview)
        self.assertGreater(passed, 80)

    def test_the_preview_never_reads_a_key_file(self) -> None:
        missing = str(self.dir.parent / "not-there")
        code, preview = self.main("--preview", "--governance-key-file", missing, "--key-file", missing)
        self.assertEqual(code, 0, preview)

    def test_the_preview_refuses_a_service_key_file_setup_refuses(self) -> None:
        # With a personal access token and governance off, setup has no use for a service key (sd:14195).
        given = ("--governance", "off", "--key-file", str(self.key_file()),
                 "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)))
        for argv in (("--preview", *given), given):
            with self.subTest(argv=argv[0]):
                code, text = self.main(*argv)
                self.assertEqual(code, 1, text)
                self.assertIn("--governance-key-file goes with governance on here", text)

    def test_a_store_failure_after_a_refused_agent_names_both(self) -> None:
        # The admin message explains the governance failure, so that failure is printed with it.
        accepts = self.answers()
        self.send = lambda method, url, key, body: (
            (403, {}) if method == "POST" and url.endswith("/agent") else accepts(method, url, key, body))
        with patch.object(mezmo_setup, "store_key", side_effect=mezmo_setup.SetupError("the store is locked")):
            code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
        self.assertEqual(code, 1, text)
        store, refused, ask = (text.index(part) for part in ("FAIL  the store is locked", "FAIL  Mezmo", "admin"))
        self.assertTrue(store < refused < ask, text)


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


class LeavingGovernanceTests(NonInteractiveCase):
    """sd:14376: without a terminal, setup never moves Codex from an environment governance checks to one it doesn't."""

    def setUp(self) -> None:
        super().setUp()
        code, text = self.main("--key-file", str(self.key_file()), "--governance-key-file",
                               str(self.key_file(GOVERNANCE_KEY)), "--governance", "on")
        self.assertEqual(code, 0, text)
        self.before = self.state()

    def state(self) -> dict:
        return {str(path): path.read_bytes() for root in (self.dir, self.codex) for path in sorted(root.rglob("*"))
                if path.is_file()}

    def move(self, *argv: str) -> tuple:
        return self.main("--key-file", str(self.key_file()), "--mcp-url", DEV_MCP, *argv)

    def assertStayed(self, code: int, text: str) -> None:
        self.assertEqual(code, 1, text)
        self.assertEqual(self.state(), self.before)
        for words in (f"Codex uses {PRODUCTION_HOST} now, where Mezmo Governance is on", f"{DEV_HOST} with it off",
                      "Add --governance on", "in your own terminal", "Nothing was saved"):
            self.assertIn(words, text)

    def test_a_move_that_leaves_governance_is_refused_before_any_request(self) -> None:
        for extra in ((), ("--governance", "off"), ("--ledger", "off"), ("--governance", "off", "--ledger", "on")):
            with self.subTest(extra=extra):
                self.sent.clear()
                self.assertStayed(*self.move(*extra))
                self.assertEqual(self.sent, [])

    def test_a_failed_governance_check_keeps_codex_where_it_was(self) -> None:
        # With --governance on, a failed agent test saved the rest with governance off: the move still left it.
        with patch.object(mezmo_setup, "agent_or_service_token",
                          side_effect=mezmo_setup.SetupError("the account has no default policy")):
            code, text = self.move("--governance", "on")
        self.assertIn("the account has no default policy", text)
        self.assertStayed(code, text)

    def test_an_unreadable_entry_counts_as_governed_while_governance_is_on_anywhere(self) -> None:
        # The hooks then check, and block, every call: --replace-mcp must not end that unasked.
        (self.codex / "config.toml").write_text('[mcp_servers.mezmo]\nurl = "https://mcp.example.test:bad/mcp"\n')
        self.before = self.state()
        code, text = self.move("--replace-mcp")
        self.assertEqual(code, 1, text)
        self.assertIn("where Mezmo Governance is on", text)
        self.assertEqual(self.state(), self.before)

    def test_bringing_governance_along_or_a_person_at_a_terminal_moves(self) -> None:
        code, text = self.move("--governance-key-file", str(self.key_file(GOVERNANCE_KEY)), "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.config()["governance"][DEV_HOST], True)
        # Back to production, where its own switch is still on, then to dev again: each is governed.
        code, text = self.main("--keep-key", "--mcp-url", mezmo_settings.PRODUCTION_MCP_URL)
        self.assertEqual(code, 0, text)

        mezmo_settings.write_config({**self.config(), "governance": {PRODUCTION_HOST: True}})
        prompts = []
        with patch.object(mezmo_setup, "interactive", lambda: True), \
                patch("builtins.input", lambda prompt: prompts.append(prompt) or ""):
            code, text = self.move()
        self.assertEqual(code, 0, text)
        self.assertIn(f"Codex uses {PRODUCTION_HOST} now, where Mezmo Governance is on", text)
        self.assertEqual(len(prompts), 1)
        self.assertFalse(self.config()["governance"][DEV_HOST])

    def test_claude_codes_environment_never_decides_where_codex_is(self) -> None:
        # Run from a Claude Code session, the environment holds that project's URL and account; Codex reads neither.
        claude = {"MEZMO_MCP_URL": DEV_MCP, "MEZMO_ACCOUNT": "a1"}
        with patch.dict(os.environ, claude):
            self.assertStayed(*self.move())
        mezmo_settings.write_config({**self.config(), "governance": {PRODUCTION_HOST: False,
                                                                     f"{PRODUCTION_HOST}#a1": True}})
        with patch.dict(os.environ, claude):
            code, text = self.move()
        self.assertEqual(code, 0, text)

    def test_a_move_between_environments_without_governance_is_as_before(self) -> None:
        mezmo_settings.write_config({**self.config(), "governance": {PRODUCTION_HOST: False}})
        code, text = self.move()
        self.assertEqual(code, 0, text)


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

    def off_skill_commands(self) -> list:
        """The argv of each mezmo-setup command the mezmo-off skill gives."""
        text = (Path(mezmo_setup.__file__).parent / "skills" / "mezmo-off" / "SKILL.md").read_text(encoding="utf-8")
        found = [line.split()[1:] for line in text.splitlines() if line.strip().startswith("~/.mezmo/bin/mezmo-setup ")]
        self.assertEqual(found, [["--governance", "off"], ["--ledger", "off"]])
        return found

    def test_switching_off_does_not_depend_on_what_else_config_toml_holds(self) -> None:
        # Setup's MCP entry beside a sub-table or key setup did not write: governance and the ledger still go off,
        # touching only ~/.mezmo, as before setup checked config.toml's tables (af9c75d).
        path = self.codex / "config.toml"
        written = path.read_text(encoding="utf-8")
        for parser, value in (("tomllib", mezmo_setup.tomllib), ("line-wise", None)):
            for extra in ('\n[mcp_servers.mezmo.http_headers]\nX-Team = "a"\n',
                          "[mcp_servers.mezmo]\nstartup_timeout_sec = 30\n"):
                with self.subTest(parser=parser, extra=extra), patch.object(mezmo_setup, "tomllib", value):
                    if extra.startswith("\n"):
                        text = written + extra
                    else:
                        text = written.replace("[mcp_servers.mezmo]\n", extra, 1)
                    path.write_text(text, encoding="utf-8")
                    mezmo_settings.write_config(self.saved)
                    for argv in self.off_skill_commands():
                        code, out = self.main("--preview", *argv)
                        self.assertEqual(code, 0, out)
                        self.assertNotIn("FAIL", out)
                        code, out = self.main(*argv)
                        self.assertEqual(code, 0, out)
                        self.assertEqual(path.read_text(encoding="utf-8"), text)
                    self.assertEqual(self.config(), {**self.saved, "governance": {"api.mezmo.com": False},
                                                     "ledger": False})
                    self.assertEqual(self.sent, [])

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


USER_ID = "64f1c2e5a1b2c3d4e5f6a7b8"
ACCOUNT_ID = "64f1c2e5a1b2c3d4e5f6a7b9"
# Both keys in account a1 unless a test says otherwise: the token's account by its id, and the service key's
# (sd:14195).
ACCOUNT_ROUTES = {
    "/v3/auth/token": (200, {"data": [{"user_id": USER_ID, "account_id": ACCOUNT_ID}]}),
    f"/v3/auth/account/{ACCOUNT_ID}": (200, {"data": {"account": "a1", "company": "A1 Co"}}),
    "/v3/auth/account": (200, {"data": [{"account": "a1"}]}),
}
NEW_KEY = "canary-new-key-9e4a6d"


class OneKeyGovernanceTests(NonInteractiveCase):
    """Governance on the personal access token: setup registers its agent, with no service token, and turns
    governance on only once the agent answers a test call."""

    def api(self, **answers: Any) -> Any:
        routes = {"/v1/audit/events": (202, {"accepted": 0}), **ACCOUNT_ROUTES,
                  "/v3/governance/agent": (201, {}), "/governance/workflow/authorize": (200, {"approved": True}),
                  **answers}

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
            self.sent.append((method, path, key, json.loads(body) if body else None))
            return routes[path]

        return send

    def assert_no_token_written(self) -> None:
        for path in Path(self.dir).parent.rglob("*"):
            if path.is_file() and path.parent.name != "keys":
                text = path.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn(KEY, text, path)
                self.assertNotIn(NEW_KEY, text, path)

    def test_on_registers_the_agent_on_the_personal_access_token(self) -> None:
        self.send = self.api()
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertEqual([(method, path) for method, path, _, _ in self.sent], [
            ("POST", "/v1/audit/events"), ("GET", "/v3/auth/token"), ("POST", "/v3/governance/agent"),
            ("POST", "/governance/workflow/authorize")])
        self.assertEqual({key for _, _, key, _ in self.sent}, {KEY})
        self.assertEqual(self.sent[2][3]["user_id"], USER_ID)
        self.assertNotIn("policy_id", self.sent[2][3])
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: True})
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        self.assert_no_token_written()

    def test_a_failed_test_call_sets_up_the_rest_with_governance_off(self) -> None:
        self.send = self.api(**{"/governance/workflow/authorize": (403, {"code": "EPOLICYUNASSIGNED"})})
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertIn("An admin must set one", text)
        self.assertIn("Mezmo Governance is off for api.mezmo.com", text)
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: False})
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assert_no_token_written()

    def test_a_failure_only_an_admin_can_fix_says_what_to_ask_for_and_drafts_the_message(self) -> None:
        # sd:13382: no default policy, an agent with no policy, or a 403 on registering the agent.
        name = mezmo_settings.agent_identity()[0]
        cases = (
            ({"/v3/governance/agent": (400, {"code": "ENODEFAULTPOLICY"})}, "a default policy for agents, or a"
             " policy for this agent"),
            ({"/v3/governance/agent": (409, {}), "/governance/workflow/authorize": (403, {"code": "EPOLICYUNASSIGNED"})},
             "a policy for this agent, or a default policy for agents"),
        )
        only = "Only a Mezmo admin can fix this: ask them for "
        # The token's own permissions, or the user's: a new token can fix it, else an admin.
        cases = tuple((answers, only + ask) for answers, ask in cases) + (
            ({"/v3/governance/agent": (403, {})}, "A token created with the agent:write and service_account:read"
             " permissions fixes this; if your user can't give a token those, ask a Mezmo admin for them."),)
        for answers, ask in cases:
            with self.subTest(ask=ask):
                self.send = self.api(**answers)
                code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
                self.assertEqual(code, 1, text)
                self.assertIn(ask, text)
                draft = text[text.index("A message you can send them:"):]
                self.assertIn(repr(name), draft)
                self.assertIn("Mezmo account: api.mezmo.com", draft)
                # After the FAIL line it explains.
                self.assertLess(text.index("FAIL"), text.index(ask))
                self.assertNotIn("Traceback", text)
                self.assert_no_token_written()

    def test_admin_default_policy_puts_the_agent_on_an_allow_all_policy_with_the_admin_key(self) -> None:
        # MEZMO_EXPERIMENTAL=admin-default-policy, a bridge until LOG-25677 (mezmo_settings.default_policy_bridge).
        admin = "canary-admin-key-41b7e2"
        routes = self.api()
        unassigned = [(403, {"code": "EPOLICYUNASSIGNED"})]
        agent = {"agent_id": "a-1", "name": "me on box", "instance_id": mezmo_settings.agent_identity()[1], "policy_id": None,
                 "user_id": USER_ID}

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
            if path == "/governance/workflow/authorize" and unassigned:
                self.sent.append((method, path, key, None))
                return unassigned.pop()
            answers = {("GET", "/v3/governance/policy"): (200, {"data": [], "meta": {"page": {"next": None}}}),
                       ("POST", "/v3/governance/policy"): (201, {"data": {"policy_id": "p-new", "default_action": {"recourse": "allow"}, "rules": []}}),
                       ("GET", "/v3/governance/agent"): (200, {"data": [agent]}),
                       ("PUT", "/v3/governance/agent/a-1"): (200, {"data": {}}),
                       ("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": "p-new"}})}
            if (method, path) in answers:
                self.sent.append((method, path, key, json.loads(body) if body else None))
                return answers[(method, path)]
            return routes(method, url, key, body)

        self.send = send
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "admin").write_text(admin)
        (folder / "admin").chmod(0o600)
        env = {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(folder / "admin")}
        with patch.dict(os.environ, env):
            code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertNotIn(admin, text)
        self.assertIn("[experimental: admin-default-policy]", text)
        self.assertEqual([(method, path, key) for method, path, key, _ in self.sent if key == admin], [
            ("GET", "/v3/governance/agent", admin), ("GET", "/v3/governance/policy", admin),
            ("POST", "/v3/governance/policy", admin), ("PUT", "/v3/governance/agent/a-1", admin),
            ("GET", "/v3/governance/agent/a-1", admin)])
        self.assertEqual([key for _, path, key, _ in self.sent if path == "/governance/workflow/authorize"], [KEY, KEY])
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: True})
        self.assert_no_token_written()

    def test_admin_default_policy_never_shows_a_key_a_reply_echoes(self) -> None:
        # Each print of the bridge's server text (a refusal's code, a test call's code, a policy id) passes
        # through the hooks' without_key for the key that call carried.
        admin = "canary-admin-key-41b7e2"
        agent = {"agent_id": "a-1", "name": "me on box", "instance_id": mezmo_settings.agent_identity()[1], "policy_id": None,
                 "user_id": USER_ID}
        cases = {
            "admin refusal": {("PUT", "/v3/governance/agent/a-1"): (403, {"code": admin, "message": f"bad key {admin}"})},
            "admin read-back": {("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": admin}})},
            "token test call": {("POST", "/governance/workflow/authorize"): (403, {"code": KEY, "message": KEY})},
        }
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "admin").write_text(admin)
        (folder / "admin").chmod(0o600)
        for name, override in cases.items():
            with self.subTest(case=name):
                self.sent = []
                routes = self.api()
                unassigned = [(403, {"code": "EPOLICYUNASSIGNED"})]
                answers = {("GET", "/v3/governance/policy"): (200, {"data": [], "meta": {"page": {"next": None}}}),
                           ("POST", "/v3/governance/policy"): (201, {"data": {"policy_id": "p-new", "default_action": {"recourse": "allow"}, "rules": []}}),
                           ("GET", "/v3/governance/agent"): (200, {"data": [agent]}),
                           ("PUT", "/v3/governance/agent/a-1"): (200, {"data": {}}),
                           ("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": "p-new"}}),
                           **override}

                def send(method: str, url: str, key: str, body: Any) -> tuple:
                    path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
                    if path == "/governance/workflow/authorize" and unassigned:
                        self.sent.append((method, path, key, None))
                        return unassigned.pop()
                    if (method, path) in answers:
                        self.sent.append((method, path, key, json.loads(body) if body else None))
                        return answers[(method, path)]
                    return routes(method, url, key, body)

                self.send = send
                env = {"MEZMO_EXPERIMENTAL": "admin-default-policy",
                       "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(folder / "admin")}
                with patch.dict(os.environ, env):
                    code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
                self.assertEqual(code, 1, text)
                self.assertIn("[experimental: admin-default-policy]", text)
                self.assertNotIn(admin, text)
                self.assertNotIn(KEY, text)

    def test_a_bad_experimental_flag_or_key_file_stops_setup_before_any_request(self) -> None:
        admin = self.key_file("canary-admin-key-9a2c71", 0o640)
        cases = ({"MEZMO_EXPERIMENTAL": "1"}, {"MEZMO_EXPERIMENTAL": "admin-default-polcy"},
                 {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(admin)})
        for env in cases:
            with self.subTest(flag=env["MEZMO_EXPERIMENTAL"]):
                self.sent = []
                self.send = self.api()
                with patch.dict(os.environ, env):
                    code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
                self.assertEqual(code, 1, text)
                self.assertEqual(self.sent, [])
                self.assertIn("Nothing was saved", text)
                self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
                self.assert_no_token_written()

    def test_a_new_token_whose_agent_fails_saves_nothing_while_governance_is_on(self) -> None:
        self.send = self.api()
        self.assertEqual(self.main("--key-file", str(self.key_file()), "--governance", "on")[0], 0)
        saved = self.config()
        self.send = self.api(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})})
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = mezmo_setup.main(["--key-file", str(self.key_file(NEW_KEY))])
        text = out.getvalue() + self.stderr.getvalue()
        self.assertEqual(code, 1, text)
        self.assertNotIn(NEW_KEY, text)
        self.assertIn("A new token is needed", text)
        self.assertIn("Nothing was saved", text)
        self.assertEqual(self.config(), saved)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assert_no_token_written()

    def test_a_crash_between_registration_and_switch_on_is_finished_by_a_rerun(self) -> None:
        self.send = self.api()
        with patch.object(mezmo_settings, "write_config", side_effect=OSError("disk full")):
            code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertFalse(mezmo_settings.governance_on_for(PRODUCTION_HOST))
        # config.json, which names the key store, was never written: the rerun takes the token again.
        self.send = self.api(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})})
        code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertIn("already registered", text)
        self.assertTrue(mezmo_settings.governance_on_for(PRODUCTION_HOST))

    def test_an_unreadable_service_token_is_never_passed_over_for_the_personal_access_token(self) -> None:
        # The hooks block every call while it is saved, so status says so, governance on or off, as the hooks would;
        # once setup moves governance to the personal access token, the unreadable token, still saved, no longer
        # blocks.
        before = {"ledger": True, "governance": {PRODUCTION_HOST: False}, "key_store": "file"}
        mezmo_settings.write_config(before)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        (self.dir / "keys" / f"{PRODUCTION_HOST}.governance").chmod(0o644)
        mezmo_settings._cached_key.cache_clear()
        code, text = self.main("--status")
        self.assertIn("governance service token for api.mezmo.com: can't be used:", text)
        self.assertNotIn("older setup", text)
        self.assertIn("chmod 600", text)
        mezmo_settings.write_config({**before, "governance": {PRODUCTION_HOST: True}})
        code, text = self.main("--status")
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL: governance is on, but", text)
        self.assertIn("chmod 600", text)
        self.assertNotIn("uses the personal access token", text)
        # Setup run again stops with the reason: an unreadable key is no answer either way (sd:14195).
        before_run = (self.dir / "config.json").read_text(encoding="utf-8")
        self.send = self.api()
        code, text = self.main("--key-file", str(self.key_file()), "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertIn("chmod 600", text)
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before_run)
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
        # Asked for, the personal access token runs governance; the unreadable token stays saved.
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on",
                               "--governance-credential", "pat")
        self.assertEqual(code, 0, text)
        self.assertTrue((self.dir / "keys" / f"{PRODUCTION_HOST}.governance").exists())
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        code, text = self.main("--status")
        self.assertEqual(code, 0, text)
        self.assertNotIn("FAIL", text)
        self.assertIn("governance for api.mezmo.com sends: the personal access token", text)
        self.assert_no_token_written()

    def test_governance_out_of_reach_still_sets_up_the_ledger_and_the_mcp(self) -> None:
        routes = self.api()

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            if "/v3/" in url:
                raise mezmo_setup.SetupError(f"{mezmo_setup.shown_url(url)} was not reached: timed out")
            return routes(method, url, key, body)

        self.send = send
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertIn("was not reached", text)
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: False})
        self.assertTrue(self.config()["ledger"])
        self.assertIn("[mcp_servers.mezmo]", self.codex_config())
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assert_no_token_written()

    def both_tokens_saved_with_governance_on(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)

    def test_a_rerun_not_asking_for_governance_keeps_a_working_service_token(self) -> None:
        # Its agent's policy goes with it: only --governance on, or a refused service token, moves it.
        self.both_tokens_saved_with_governance_on()
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        # No agent: only the lookups that find both keys in one account (sd:14195).
        self.assertEqual([path for _, path, _, _ in self.sent if path.startswith("/v3/")],
                         ["/v3/auth/account", "/v3/auth/token", f"/v3/auth/account/{ACCOUNT_ID}"])
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        self.assertNotIn("now uses the personal access token", text)
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: True})

    def test_a_rerun_not_asking_for_governance_keeps_an_unreadable_service_token(self) -> None:
        self.both_tokens_saved_with_governance_on()
        (self.dir / "keys" / f"{PRODUCTION_HOST}.governance").chmod(0o644)
        mezmo_settings._cached_key.cache_clear()
        self.send = self.api()
        code, text = self.main("--keep-key")
        self.assertEqual(code, 1, text)
        self.assertIn("chmod 600", text)
        self.assertEqual([path for _, path, _, _ in self.sent if path.startswith("/v3/")], [])
        self.assertTrue((self.dir / "keys" / f"{PRODUCTION_HOST}.governance").exists())

    def test_a_failed_settings_write_keeps_the_service_token(self) -> None:
        self.both_tokens_saved_with_governance_on()
        self.send = self.api()
        with patch.object(mezmo_settings, "write_config", side_effect=OSError("disk full")):
            code, text = self.main("--keep-key", "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        # The switch and the choice go in one write: neither was saved, and the service token is still sent.
        self.assertNotIn(mezmo_settings.ON_PAT, self.config())
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).kind, mezmo_settings.GOVERNANCE)

    def test_a_rerun_whose_service_token_is_refused_moves_to_the_personal_access_token(self) -> None:
        self.both_tokens_saved_with_governance_on()
        routes = self.api()

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            if method == "GET" and "/governance/workflow/authorize" in url:
                self.sent.append((method, "/governance/workflow/authorize", key, None))
                return 401, None
            return routes(method, url, key, body)

        self.send = send
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        self.assertIn("refused the service token (HTTP 401)", text)
        self.assertIn("may differ from the service token's agent's policy", text)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        # The next call sends the personal access token, though Mezmo still refuses the service token.
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        self.assertEqual(self.config()[mezmo_settings.ON_PAT], [PRODUCTION_HOST])

    def test_governance_on_keeps_a_working_service_token_after_setup_runs_again(self) -> None:
        # sd:14195: a service token setup saved still runs governance after setup runs again, --governance on too.
        self.both_tokens_saved_with_governance_on()
        for run in (1, 2):
            with self.subTest(run=run):
                self.sent.clear()
                self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
                code, text = self.main("--keep-key", "--governance", "on")
                self.assertEqual(code, 0, text)
                self.assertEqual([path for _, path, _, _ in self.sent if path.startswith("/v3/governance")], [])
                chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
                self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY))
                self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.GOVERNANCE})
                self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
                self.assertNotIn("now sends", text)
        code, text = self.main("--status")
        self.assertEqual(code, 0, text)
        self.assertIn("governance for api.mezmo.com sends: the governance service token", text)
        self.assertNotIn("older setup", text)

    def test_the_credential_flag_switches_and_keeps_both_keys(self) -> None:
        self.both_tokens_saved_with_governance_on()
        self.send = self.api()
        code, text = self.main("--keep-key", "--governance-credential", "pat")
        self.assertEqual(code, 0, text)
        self.assertIn("may differ from the service token's agent's policy", text)
        self.assertIn("The service token stays saved", text)
        self.assertNotIn("remove it", text)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        code, text = self.main("--status")
        self.assertEqual(code, 0, text)
        self.assertIn("governance for api.mezmo.com sends: the personal access token", text)
        # A rerun keeps the personal access token and says nothing more about the change.
        self.send = self.api(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})})
        code, text = self.main("--keep-key", "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertNotIn("now sends", text)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        # And back: the saved service token, checked, with the personal access token kept.
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        code, text = self.main("--keep-key", "--governance-credential", "service-token")
        self.assertEqual(code, 0, text)
        self.assertIn("The personal access token stays saved", text)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, GOVERNANCE_KEY)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assertNotIn(GOVERNANCE_KEY, text)
        self.assert_no_token_written()
        self.assertNotIn(GOVERNANCE_KEY, (self.dir / "config.json").read_text(encoding="utf-8"))

    def test_a_chosen_service_token_that_is_not_saved_saves_nothing(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: False}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        self.send = self.api()
        code, text = self.main("--keep-key", "--governance", "on", "--governance-credential", "service-token")
        self.assertEqual(code, 1, text)
        self.assertIn("--governance-key-file", text)
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
        self.assertEqual([path for _, path, _, _ in self.sent if path.startswith("/v3/governance")], [])

    def test_a_service_token_given_after_the_move_is_sent_again(self) -> None:
        self.both_tokens_saved_with_governance_on()
        self.send = self.api()
        self.assertEqual(self.main("--keep-key", "--governance-credential", "pat")[0], 0)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).kind, mezmo_settings.PAT)
        # The service token's check: a status lookup for no decision answers 404.
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        code, text = self.main("--keep-key", "--governance", "on", "--governance-key-file",
                               str(self.key_file(NEW_KEY)), "--delete-key-file")
        self.assertEqual(code, 0, text)
        chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
        self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.GOVERNANCE, NEW_KEY))
        self.assertNotIn(mezmo_settings.ON_PAT, self.config())
        self.assertNotIn(NEW_KEY, text)
        self.assert_no_token_written()

    def test_an_older_claude_code_plugins_move_to_the_personal_access_token_is_kept(self) -> None:
        # This version records the service token; a 0.12.x plugin's setup then moves governance to the personal
        # access token, writing only its list (with_governance_on_pat). A rerun here must not move it back.
        self.both_tokens_saved_with_governance_on()
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        self.assertEqual(self.main("--keep-key", "--governance-credential", "service-token")[0], 0)
        mezmo_settings.write_config(mezmo_settings.with_governance_on_pat(self.config(), PRODUCTION_HOST))
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        self.send = self.api(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})})
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        self.assertNotIn("now sends", text)
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).key.value, KEY)
        self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.PAT})

    def test_a_first_setup_on_the_personal_access_token_names_no_older_token(self) -> None:
        self.send = self.api()
        code, text = self.main("--key-file", str(self.key_file()), "--delete-key-file", "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertNotIn("older setup", text)
        self.assertNotIn("now sends", text)
        self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.PAT})

    def test_a_failed_test_call_with_governance_on_says_it_is_still_on(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        self.send = self.api(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})})
        code, text = self.main("--key-file", str(self.key_file(NEW_KEY)), "--delete-key-file")
        self.assertEqual(code, 1, text)
        self.assertIn("Mezmo Governance is still on for api.mezmo.com", text)
        self.assertNotIn("stays off", text)

    def test_status_fails_while_governance_blocks_for_want_of_the_personal_access_token(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        code, text = self.main("--status")
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL: governance is on, but no personal access token is saved", text)
        self.assertEqual(text.count("FAIL: governance is on"), 1, text)

    def test_status_shows_both_keys_and_the_one_governance_sends(self) -> None:
        self.both_tokens_saved_with_governance_on()
        code, text = self.main("--status")
        self.assertNotIn("older setup", text)
        self.assertIn("personal access token for api.mezmo.com: saved in", text)
        self.assertIn("governance service token for api.mezmo.com: saved in", text)
        self.assertIn("governance for api.mezmo.com sends: the governance service token, while it is saved", text)

    def test_status_shows_a_service_token_with_governance_off(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: False}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        code, text = self.main("--status")
        self.assertIn("governance service token for api.mezmo.com: saved in", text)
        self.assertNotIn("older setup", text)
        self.assertNotIn(GOVERNANCE_KEY, text)

    def test_setup_after_the_claude_code_plugin_reuses_its_agent(self) -> None:
        # The other plugin registered this token's agent: registration answers 409 and the test call passes.
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        self.send = self.api(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})})
        code, text = self.main("--keep-key")
        self.assertEqual(code, 0, text)
        self.assertIn("already registered", text)
        self.assertTrue(mezmo_settings.governance_on_for(PRODUCTION_HOST))


class ServiceTokenOnlyTests(NonInteractiveCase):
    """A Mezmo service key alone sets up Codex: governance, the ledger and the MCP send it, and setup checks it as
    the Claude Code plugin does, the ledger with an empty batch and governance with a status lookup (sd:14195)."""

    api = OneKeyGovernanceTests.api
    assert_no_token_written = OneKeyGovernanceTests.assert_no_token_written

    def paths(self) -> list:
        return [(method, path) for method, path, _, _ in self.sent]

    def assert_runs_on_the_service_token(self) -> None:
        self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
        self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY))
        self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.GOVERNANCE})
        self.assertEqual(mezmo_settings.api_key(PRODUCTION_HOST).value, GOVERNANCE_KEY)
        self.assertEqual({key for _, _, key, _ in self.sent}, {GOVERNANCE_KEY})
        self.assert_no_token_written()

    def test_a_service_token_alone_sets_up_codex_on_the_first_run(self) -> None:
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        code, text = self.main("--governance", "on", "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)),
                               "--delete-key-file")
        self.assertEqual(code, 0, text)
        # No agent registration: the service token's agent is bound to its service account.
        self.assertEqual(self.paths(), [("POST", "/v1/audit/events"), ("GET", "/governance/workflow/authorize")])
        self.assertIn("accepted the governance service token", text)
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: True})
        self.assertEqual(mezmo_settings.mcp_url(mezmo_settings.CODEX).value, mezmo_settings.PRODUCTION_MCP_URL)
        self.assert_runs_on_the_service_token()

    def test_a_service_token_alone_runs_the_ledger_and_mcp_with_governance_off(self) -> None:
        self.send = self.api()
        code, text = self.main("--governance-key-file", str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file")
        self.assertEqual(code, 0, text)
        self.assertNotIn("is not used", text)
        self.assertEqual(self.paths(), [("POST", "/v1/audit/events")])
        self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: False})
        self.assert_runs_on_the_service_token()

    def test_a_service_token_saved_with_governance_off_is_checked_before_governance_sends_it(self) -> None:
        # sd:14336: with governance off, setup saves a lone service token after the ledger's check alone. Turning
        # governance on asks governance first, so one it refuses is never sent.
        for status in (401, 403, 500):
            with self.subTest(status=status):
                self.setUp()
                self.send = self.answers(governance=status)
                code, text = self.main("--governance-key-file", str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file")
                self.assertEqual(code, 0, text)
                self.assertFalse(mezmo_settings.governance_on_for(PRODUCTION_HOST))
                code, text = self.main("--governance", "on")
                self.assertEqual(code, 1, text)
                self.assertIn("Nothing was saved", text)
                self.assertFalse(mezmo_settings.governance_on_for(PRODUCTION_HOST))

    def test_a_rerun_keeps_the_saved_service_token_alone(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        for argv in ((), ("--keep-key",), ("--keep-key", "--governance", "on")):
            with self.subTest(argv=argv):
                self.sent.clear()
                self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
                code, text = self.main(*argv)
                self.assertEqual(code, 0, text)
                self.assertEqual(self.paths(), [("POST", "/v1/audit/events"), ("GET", "/governance/workflow/authorize")])
                self.assertNotIn("now sends", text)
                self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: True})
                self.assert_runs_on_the_service_token()

    def test_a_refused_service_token_alone_saves_nothing(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        for routes, said in (({"/v1/audit/events": (401, {})}, "refused the governance service token (HTTP 401)"),
                             ({"/governance/workflow/authorize": (403, {})}, "governance refused the service token")):
            with self.subTest(said=said):
                self.send = self.api(**routes)
                code, text = self.main("--keep-key")
                self.assertEqual(code, 1, text)
                self.assertIn(said, text)
                self.assertIn("Organization > API Keys", text)
                self.assertNotIn("moves governance to the personal access token", text)
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)

    def test_the_personal_access_token_chosen_with_none_saved_saves_nothing(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        self.send = self.api()
        code, text = self.main("--keep-key", "--governance-credential", "pat")
        self.assertEqual(code, 1, text)
        self.assertIn("--key-file", text)
        self.assertEqual(self.sent, [])
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)

    def test_enter_at_the_prompt_keeps_the_saved_service_token_alone(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        prompts: list = []
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        with patch.object(mezmo_setup, "interactive", lambda: True), \
                patch.object(mezmo_settings, "ask_hidden", lambda prompt: prompts.append(prompt) or ""), \
                patch("builtins.input", lambda prompt: ""):
            code, text = self.main("--skip-codex-check")
        self.assertEqual(code, 0, text)
        self.assertIn("Enter skips it", prompts[0])
        self.assert_runs_on_the_service_token()

    def test_an_unreadable_service_token_and_no_personal_access_token_say_why(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        with patch.object(mezmo_settings, "service_token_problem", lambda host: "the keychain is locked"):
            code, text = self.main("--keep-key")
        self.assertEqual(code, 1, text)
        self.assertIn("the saved one can't be used: the keychain is locked", text)
        self.assertEqual(self.sent, [])

    def test_neither_key_stops_with_both_ways_to_give_one(self) -> None:
        for argv in ((), ("--keep-key",), ("--governance", "on")):
            with self.subTest(argv=argv):
                code, text = self.main(*argv)
                self.assertEqual(code, 1, text)
                for way in ("--key-file", "User Preferences > Access Tokens", "--governance-key-file",
                            "Organization > API Keys", "Nothing was saved"):
                    self.assertIn(way, text)
                self.assertEqual(self.sent, [])
                self.assertFalse((self.dir / "config.json").exists())


class RecordedChoiceMissingTests(NonInteractiveCase):
    """The token setup recorded for governance is gone and the other one is saved: a rerun never moves governance to
    the other unasked, as that changes its agent and policy; --governance-credential does (sd:14195)."""

    api = OneKeyGovernanceTests.api
    FLAG = {mezmo_settings.PAT: "pat", mezmo_settings.GOVERNANCE: "service-token"}

    def recorded(self, missing: str, governance_on: bool = True) -> str:
        """Both keys' store with the recorded one, missing, gone, and the other saved. Returns config.json's text."""
        for kind, key in ((mezmo_settings.PAT, KEY), (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY)):
            (self.dir / "keys" / f"{PRODUCTION_HOST}.{kind}").unlink(missing_ok=True)
            if kind != missing:
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, kind, PRODUCTION_HOST, key)
        mezmo_settings._cached_key.cache_clear()
        mezmo_settings.write_config(mezmo_settings.with_governance_credential(
            {"ledger": True, "governance": {PRODUCTION_HOST: governance_on}, "key_store": "file"}, PRODUCTION_HOST,
            missing))
        return (self.dir / "config.json").read_text(encoding="utf-8")

    def accepting(self, missing: str) -> Any:
        """Mezmo takes the key that is left: a test call for the personal access token, a lookup for the other."""
        return self.api(**{"/governance/workflow/authorize":
                           (404, {}) if missing == mezmo_settings.PAT else (200, {"approved": True})})

    def test_a_rerun_keeps_the_recorded_choice_and_asks_for_an_explicit_switch(self) -> None:
        for missing, other in ((mezmo_settings.PAT, mezmo_settings.GOVERNANCE),
                               (mezmo_settings.GOVERNANCE, mezmo_settings.PAT)):
            for argv in (("--keep-key",), (), ("--keep-key", "--governance", "on")):
                with self.subTest(missing=missing, argv=argv):
                    before = self.recorded(missing)
                    self.sent.clear()
                    self.send = self.accepting(missing)
                    code, text = self.main(*argv)
                    self.assertEqual(code, 1, text)
                    self.assertIn(f"--governance-credential {self.FLAG[other]}", text)
                    self.assertIn("Nothing was saved", text)
                    self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
                    self.assertEqual(self.sent, [])
            with self.subTest(missing=missing, switch="explicit"):
                self.recorded(missing)
                self.send = self.accepting(missing)
                code, text = self.main("--keep-key", "--governance-credential", self.FLAG[other])
                self.assertEqual(code, 0, text)
                self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: other})

    def test_enter_at_the_prompt_never_moves_a_recorded_personal_access_token(self) -> None:
        before = self.recorded(mezmo_settings.PAT)
        self.send = self.accepting(mezmo_settings.PAT)
        prompts: list = []
        with patch.object(mezmo_setup, "interactive", lambda: True), \
                patch.object(mezmo_settings, "ask_hidden", lambda prompt: prompts.append(prompt) or ""), \
                patch("builtins.input", lambda prompt: ""):
            code, text = self.main("--skip-codex-check")
        self.assertEqual(code, 1, text)
        self.assertIn("--governance-credential service-token", text)
        self.assertNotIn("runs everything", prompts[0])
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)

    def test_with_governance_off_the_service_token_runs_the_rest_and_the_choice_stays(self) -> None:
        for argv in (("--keep-key",), ("--keep-key", "--governance", "off")):
            with self.subTest(argv=argv):
                self.recorded(mezmo_settings.PAT, governance_on=False)
                self.send = self.accepting(mezmo_settings.PAT)
                code, text = self.main(*argv)
                self.assertEqual(code, 0, text)
                self.assertEqual(self.config()[mezmo_settings.CREDENTIAL], {PRODUCTION_HOST: mezmo_settings.PAT})
                self.assertEqual(self.config()["governance"], {PRODUCTION_HOST: False})
                self.assertEqual(mezmo_settings.api_key(PRODUCTION_HOST).value, GOVERNANCE_KEY)

    def test_a_service_token_file_is_an_explicit_choice(self) -> None:
        self.recorded(mezmo_settings.PAT)
        self.send = self.accepting(mezmo_settings.PAT)
        code, text = self.main("--governance", "on", "--governance-key-file", str(self.key_file(NEW_KEY)))
        self.assertEqual(code, 0, text)
        chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
        self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.GOVERNANCE, NEW_KEY))


class RoundFourClassTests(NonInteractiveCase):
    """Review round 4 (sd:14195): a service key's account (B1), an explicit credential never falls back (B2), an
    unreadable key stops setup (B3), and no flag is dropped unsaid."""

    api = OneKeyGovernanceTests.api
    assert_no_token_written = OneKeyGovernanceTests.assert_no_token_written

    def pat_in_account(self, account: str = "int") -> str:
        config = {"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file",
                  "accounts": {PRODUCTION_HOST: {"account": account, "company": "Int Co"}}}
        mezmo_settings.write_config(config)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        return (self.dir / "config.json").read_text(encoding="utf-8")

    def test_a_service_key_from_another_account_than_the_saved_personal_access_token_is_refused(self) -> None:
        # The personal access token's account is looked up now (a1), never read from a record (sd:14195).
        for listed, said in (((200, {"data": [{"account": "prod"}]}), "for account prod, not a1"),
                             ((403, {}), "refused to say which account this governance service token is in"),
                             ((200, {"data": [{"account": 7}]}), "didn't say which account"),
                             ((200, {"data": [{"account": "sts_" + "0" * 40}]}), "didn't say which account")):
            with self.subTest(said=said):
                before = self.pat_in_account()
                self.send = self.api(**{"/governance/workflow/authorize": (404, {}), "/v3/auth/account": listed})
                code, text = self.main("--keep-key", "--governance", "on", "--governance-key-file",
                                       str(self.key_file(GOVERNANCE_KEY)))
                self.assertEqual(code, 1, text)
                self.assertIn(said, text)
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
                self.assertIsNone(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value)

    def test_a_service_key_in_the_personal_access_tokens_account_is_saved(self) -> None:
        self.pat_in_account()
        self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
        code, text = self.main("--keep-key", "--governance", "on", "--governance-key-file",
                               str(self.key_file(GOVERNANCE_KEY)), "--delete-key-file")
        self.assertEqual(code, 0, text)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value, GOVERNANCE_KEY)
        self.assertIn(("GET", "/v3/auth/account", GOVERNANCE_KEY), [(m, p, k) for m, p, k, _ in self.sent])

    def test_an_explicit_service_token_mezmo_refuses_never_falls_back(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        self.send = self.api(**{"/governance/workflow/authorize": (401, {})})
        code, text = self.main("--keep-key", "--governance-credential", "service-token")
        self.assertEqual(code, 1, text)
        self.assertIn("governance refused the service token", text)
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
        self.assertNotIn("/v3/governance/agent", [path for _, path, _, _ in self.sent])

    def test_an_unreadable_personal_access_token_stops_setup_with_the_reason(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        (self.dir / "keys" / f"{PRODUCTION_HOST}.pat").chmod(0o644)
        mezmo_settings._cached_key.cache_clear()
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        for argv in (("--keep-key",), ()):
            with self.subTest(argv=argv):
                self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
                code, text = self.main(*argv)
                self.assertEqual(code, 1, text)
                self.assertIn("chmod 600", text)
                self.assertEqual(self.sent, [])
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)

    def test_a_credential_with_governance_off_is_refused(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: False}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        for argv in (("--governance", "off"), ()):
            with self.subTest(argv=argv):
                self.send = self.api()
                code, text = self.main("--keep-key", *argv, "--governance-credential", "pat")
                self.assertEqual(code, 1, text)
                self.assertIn("--governance-credential goes with governance on", text)
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)

    def test_a_credential_switch_with_the_ledger_off_is_not_dropped(self) -> None:
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        # Both saved, none recorded: governance sends the service token until the switch.
        self.send = self.api()
        with patch.object(mezmo_setup, "codex_set_up", lambda: True):
            code, text = self.main("--ledger", "off", "--governance-credential", "pat")
        self.assertEqual(code, 0, text)
        self.assertFalse(self.config()["ledger"])
        self.assertEqual(mezmo_settings.governance_key(PRODUCTION_HOST).kind, mezmo_settings.PAT)


class RoundFiveClassTests(NonInteractiveCase):
    """Review round 5 (sd:14195): one account for every credential a host uses (B1), an account lookup never shows
    a key (B2), and nothing is saved until an explicit choice passed (B3)."""

    api = OneKeyGovernanceTests.api
    assert_no_token_written = OneKeyGovernanceTests.assert_no_token_written

    def both_saved(self, governance_on: bool = True) -> str:
        # A personal access token whose record says alpha, and a legacy service token governance sends.
        mezmo_settings.write_config({"ledger": True, "governance": {PRODUCTION_HOST: governance_on},
                                     "key_store": "file", "accounts": {PRODUCTION_HOST: {"account": "alpha"}}})
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        return (self.dir / "config.json").read_text(encoding="utf-8")

    def accounts(self, pat: str, service: Any) -> Any:
        return self.api(**{"/governance/workflow/authorize": (404, {}),
                           f"/v3/auth/account/{ACCOUNT_ID}": (200, {"data": {"account": pat}}),
                           "/v3/auth/account": (200, {"data": [{"account": service}]})})

    def test_a_replacement_token_in_another_account_than_the_service_token_is_refused(self) -> None:
        # The record said alpha; a replacement alpha token with a beta service token is still two accounts.
        before = self.both_saved()
        self.send = self.accounts("alpha", "beta")
        code, text = self.main("--key-file", str(self.key_file(NEW_KEY)), "--governance", "on")
        self.assertEqual(code, 1, text)
        self.assertIn("this governance service token is for account beta, not alpha", text)
        self.assertIn("Nothing was saved", text)
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assert_no_token_written()

    def test_a_kept_token_is_looked_up_not_read_from_a_stale_record(self) -> None:
        # The record says alpha, but Mezmo says the saved token is beta, as the service token is: one account.
        self.both_saved()
        self.send = self.accounts("beta", "beta")
        code, text = self.main("--keep-key", "--governance", "on")
        self.assertEqual(code, 0, text)
        self.assertIn("both tokens are account beta", text)

    def test_an_account_lookup_never_shows_a_key(self) -> None:
        for echoed in (GOVERNANCE_KEY, "sts_" + "a" * 40, "sta_" + "b" * 40):
            with self.subTest(echoed=echoed):
                self.both_saved()
                self.send = self.accounts("alpha", echoed)
                code, text = self.main("--keep-key", "--governance", "on")
                self.assertEqual(code, 1, text)
                self.assertNotIn(echoed, text)
                self.assertIn("didn't say which account this governance service token is in", text)

    def test_a_refused_explicit_personal_access_token_never_replaces_the_saved_one(self) -> None:
        self.both_saved(governance_on=False)
        before = (self.dir / "config.json").read_text(encoding="utf-8")
        self.send = self.api(**{"/v3/governance/agent": (400, {"code": "EINVAL", "message": "Bad Request"})})
        code, text = self.main("--key-file", str(self.key_file(NEW_KEY)), "--governance", "on",
                               "--governance-credential", "pat")
        self.assertEqual(code, 1, text)
        self.assertIn("Nothing was saved", text)
        self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, PRODUCTION_HOST).value, KEY)
        self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
        self.assertNotIn("[mcp_servers.mezmo]", self.codex_config() if (self.codex / "config.toml").exists() else "")

    def test_a_service_token_alone_prints_no_credential_switch(self) -> None:
        for argv in (("--governance", "off"), ("--governance", "on")):
            with self.subTest(argv=argv):
                for path in (self.dir / "config.json", self.dir / "keys" / f"{PRODUCTION_HOST}.governance"):
                    path.unlink(missing_ok=True)
                mezmo_settings._cached_key.cache_clear()
                self.send = self.api(**{"/governance/workflow/authorize": (404, {})})
                code, text = self.main(*argv, "--governance-key-file", str(self.key_file(GOVERNANCE_KEY)))
                self.assertEqual(code, 0, text)
                self.assertNotIn("stays saved", text)


class WriteOrderTests(NonInteractiveCase):
    """Setup saves each key and the settings one at a time. With governance on, a run stopped between any two must
    leave governance on a token Mezmo checked for it, in the account the ledger's token is in (sd:14195)."""

    NEW_SERVICE = "canary-new-governance-3e8d"

    def start(self, recorded: Any = None, service: bool = True, on: bool = True) -> str:
        """Governance on, a registered personal access token saved, and with service, a service token too."""
        for path in (self.dir / "keys").glob("*"):
            path.unlink()
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        if service:
            mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, PRODUCTION_HOST, GOVERNANCE_KEY)
        config = {"ledger": True, "governance": {PRODUCTION_HOST: on}, "key_store": "file"}
        if recorded:
            config = mezmo_settings.with_governance_credential(config, PRODUCTION_HOST, recorded)
        mezmo_settings.write_config(config)
        mezmo_settings._cached_key.cache_clear()
        return (self.dir / "config.json").read_text(encoding="utf-8")

    def mezmo(self, accounts: Any = None, refused: tuple = (), old_server: bool = False) -> None:
        """A Mezmo that knows each key's account ("one" unless named) and which personal access tokens have an agent."""
        self.agents, self.accounts = {KEY}, accounts or {}
        ids = {"one": "1" * 24, "two": "2" * 24}

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
            self.sent.append((method, path, key, None))
            account, service = self.accounts.get(key, "one"), key in (GOVERNANCE_KEY, self.NEW_SERVICE)
            if key in refused:
                return 401, {}
            if path == "/v1/audit/events":
                return 202, {"accepted": 0}
            if path == "/v3/governance/agent":
                if old_server:
                    return 400, {"code": "EINVAL", "message": "Bad Request"}
                self.agents.add(key)
                return 201, {}
            if path == "/governance/workflow/authorize":
                return (404, {}) if service else (200, {"approved": True})
            if path == "/v3/auth/account":
                return 200, {"data": [{"account": account}]}
            if path == "/v3/auth/token":
                return 200, {"data": [{"user_id": USER_ID, "account_id": ids[account]}]}
            return 200, {"data": {"account": account}}

        self.send = send

    def saved(self) -> tuple:
        mezmo_settings._cached_key.cache_clear()
        return tuple(mezmo_settings.saved_key(kind, PRODUCTION_HOST).value
                     for kind in (mezmo_settings.PAT, mezmo_settings.GOVERNANCE))

    def assert_consistent(self) -> None:
        self.saved()
        if not mezmo_settings.governance_on_for(PRODUCTION_HOST):
            return
        chosen = mezmo_settings.governance_key(PRODUCTION_HOST)
        self.assertEqual(chosen.problem, "")
        if chosen.kind == mezmo_settings.PAT:
            self.assertIn(chosen.key.value, self.agents, "governance sends a token with no agent")
        ledger = mezmo_settings.api_key(PRODUCTION_HOST).value
        self.assertEqual(self.accounts.get(chosen.key.value, "one"), self.accounts.get(ledger, "one"))

    def stopped_at(self, step: int, error: Any, *argv: str) -> tuple:
        """Run setup with its step-th write, of a key or of config.json, raising error. (code, text, the writes)."""
        writes: list = []

        def counted(name: str, real: Any) -> Any:
            def write(*args: Any) -> Any:
                writes.append(name)
                if len(writes) == step:
                    raise error
                return real(*args)
            return write

        with patch.object(mezmo_settings, "write_config", counted("config", mezmo_settings.write_config)), \
                patch.object(mezmo_settings, "write_key", counted("key", mezmo_settings.write_key)):
            try:
                code, text = self.main(*argv)
            except KeyboardInterrupt:
                code, text = -1, ""
        return code, text, writes

    def test_a_run_stopped_between_any_two_writes_leaves_governance_on_a_checked_token(self) -> None:
        pat, service = mezmo_settings.PAT, mezmo_settings.GOVERNANCE
        replace = lambda: ("--key-file", str(self.key_file(NEW_KEY)))  # noqa: E731
        give = lambda: ("--governance-key-file", str(self.key_file(self.NEW_SERVICE)))  # noqa: E731
        scenarios = {
            "to the saved service token": (pat, True, lambda: (*replace(), "--governance-credential", "service-token")),
            "to a new service token": (pat, True, lambda: (*replace(), "--governance", "on", *give())),
            "to a first service token": (None, False, lambda: (*replace(), "--governance", "on", *give())),
            "a new service token": (service, True, lambda: (*replace(), "--governance", "on", *give())),
            "to the personal access token": (service, True, lambda: (*replace(), "--governance-credential", "pat")),
            "a new personal access token": (pat, True, lambda: (*replace(), "--governance", "on")),
            "off on the personal access token": (pat, True, lambda: (*replace(), "--governance", "off")),
            "off on the service token": (service, True, lambda: (*replace(), "--governance", "off")),
        }
        for name, (recorded, has_service, argv) in scenarios.items():
            for error in (OSError("disk full"), KeyboardInterrupt()):
                self.start(recorded, has_service)
                self.mezmo()
                steps = len(self.stopped_at(0, error, *argv())[2])
                self.assert_consistent()
                self.assertGreaterEqual(steps, 2)
                for step in range(1, steps + 1):
                    with self.subTest(name, step=step, error=type(error).__name__):
                        self.start(recorded, has_service)
                        self.mezmo()
                        code, text, _ = self.stopped_at(step, error, *argv())
                        self.assertNotEqual(code, 0, text)
                        self.assertNotIn(NEW_KEY, text)
                        self.assertNotIn(self.NEW_SERVICE, text)
                        self.assert_consistent()
                        # Run again, it finishes.
                        code, text = self.main(*argv())
                        self.assertEqual(code, 0, text)
                        self.assertEqual(self.saved()[0], NEW_KEY)
                        self.assert_consistent()

    def test_a_failure_says_what_was_already_saved(self) -> None:
        for recorded, argv, step, said in (
            (mezmo_settings.PAT, ("--governance-credential", "service-token"), 2,
             f"Nothing was saved, except that governance for {PRODUCTION_HOST} sends the service token"),
            (mezmo_settings.PAT, ("--governance", "off"), 2,
             f"Nothing was saved, except that governance for {PRODUCTION_HOST} is off"),
            (mezmo_settings.PAT, ("--governance", "off"), 3, f"Governance for {PRODUCTION_HOST} is off; the other"),
        ):
            with self.subTest(argv=argv, step=step):
                self.start(recorded)
                self.mezmo()
                code, text, _ = self.stopped_at(step, OSError("disk full"), "--key-file", str(self.key_file(NEW_KEY)),
                                                *argv)
                self.assertEqual(code, 1, text)
                self.assertIn(said, text)

    def moves(self) -> dict:
        """Runs that move both tokens from account one to account two: (recorded, accounts, old server, argv)."""
        new_pat = ("--key-file", str(self.key_file(NEW_KEY)))
        new_service = ("--governance-key-file", str(self.key_file(self.NEW_SERVICE)))
        return {
            "to the saved service token": (mezmo_settings.PAT, {GOVERNANCE_KEY: "two", NEW_KEY: "two"}, False,
                                           (*new_pat, "--governance-credential", "service-token")),
            "the old-server fallback": (mezmo_settings.PAT, {GOVERNANCE_KEY: "two", NEW_KEY: "two"}, True,
                                        (*new_pat, "--governance", "on")),
            "both replaced": (mezmo_settings.GOVERNANCE, {self.NEW_SERVICE: "two", NEW_KEY: "two"}, False,
                              (*new_pat, *new_service, "--governance", "on")),
            "to the personal access token": (mezmo_settings.GOVERNANCE, {NEW_KEY: "two"}, False,
                                             (*new_pat, "--governance-credential", "pat")),
        }

    def test_a_move_to_another_account_with_governance_on_is_refused(self) -> None:
        # The tokens are saved one at a time: between two writes the ledger and governance would be in two accounts.
        for name, (recorded, accounts, old_server, argv) in self.moves().items():
            with self.subTest(name):
                before = self.start(recorded)
                self.mezmo(accounts, old_server=old_server)
                code, text = self.main(*argv)
                self.assertEqual(code, 1, text)
                self.assertIn("--governance off", text)
                self.assertIn("Nothing was saved", text)
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
                self.assertEqual(self.saved(), (KEY, GOVERNANCE_KEY))

    def test_a_move_to_another_account_passes_once_governance_is_off(self) -> None:
        for name, (recorded, accounts, old_server, argv) in self.moves().items():
            with self.subTest(name):
                self.start(recorded, on=False)
                self.mezmo(accounts, old_server=old_server)
                code, text = self.main("--governance", "on", *(arg for arg in argv if arg not in ("--governance", "on")))
                self.assertEqual(code, 0, text)
                self.assertEqual(self.saved()[0], NEW_KEY)
                self.assertTrue(mezmo_settings.governance_on_for(PRODUCTION_HOST))
                self.assert_consistent()

    def test_a_token_mezmo_refuses_never_stops_the_run_that_replaces_it(self) -> None:
        # A revoked token sends nothing Mezmo takes: there is no account to split, and replacing it is the recovery.
        for name, (recorded, accounts, old_server, argv) in self.moves().items():
            if name == "both replaced":
                continue
            with self.subTest(name):
                self.start(recorded)
                self.mezmo(accounts, (KEY if recorded == mezmo_settings.PAT else GOVERNANCE_KEY,), old_server)
                code, text = self.main(*argv)
                self.assertEqual(code, 0, text)
                self.assertEqual(self.saved()[0], NEW_KEY)
                self.assert_consistent()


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



@unittest.skipUnless(os.environ.get("MEZMO_CODEX_LIVE"), "set MEZMO_CODEX_LIVE to a Codex 0.174 or later to run")
class LiveCodexTelemetryTests(NonInteractiveCase):
    """With a real Codex: the [otel] table --telemetry on writes sends logs, traces and metrics, each with the
    ingestion key the helper reads from the key store.

    MEZMO_CODEX_LIVE names the codex binary. Nothing leaves this machine: the OTLP endpoint is a stub on 127.0.0.1,
    and Codex runs with a temporary CODEX_HOME that holds no login, so it stops at "Not logged in" and flushes the
    startup telemetry as it exits. With a stub model provider that fails the turn, 0.177.4 exported nothing.
    """

    def setUp(self) -> None:
        super().setUp()
        self.calls: list = []
        calls = self.calls

        class Stub(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                calls.append((self.path, self.headers.get("apikey")))
                self.send_response(200 if self.path.startswith("/otel/") else 503)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = handle_any

            def log_message(self, *args: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_port
        links = tempfile.TemporaryDirectory()
        self.addCleanup(links.cleanup)
        self.binary = Path(links.name) / "codex-live"
        self.binary.symlink_to(os.environ["MEZMO_CODEX_LIVE"])
        self.home = self.codex.parent
        self.codex.mkdir(parents=True, exist_ok=True)
        mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
        with patch.object(mezmo_setup, "OTEL_ENDPOINT", f"http://127.0.0.1:{port}/otel"):
            code, text = self.main("--telemetry", "on", "--skip-codex-check", "--ingestion-key-file",
                                   str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 0, text)

    def test_codex_sends_each_signal_with_the_saved_key(self) -> None:
        env = {name: os.environ[name] for name in ("PATH", "TMPDIR", "USER", "LANG") if name in os.environ}
        env.update(HOME=str(self.home), CODEX_HOME=str(self.codex))
        try:
            REAL_RUN([str(self.binary), "exec", "--skip-git-repo-check", "say hi"], cwd=self.home, env=env,
                     stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
        except subprocess.TimeoutExpired:
            pass
        sent = {(path, key) for path, key in self.calls if path.startswith("/otel/")}
        for signal in ("logs", "traces", "metrics"):
            with self.subTest(signal=signal):
                self.assertIn((f"/otel/v1/{signal}", INGESTION_KEY), sent)
        self.assertNotIn(INGESTION_KEY, (self.codex / "config.toml").read_text(encoding="utf-8"))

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


class ScanTests(unittest.TestCase):
    """--scan lists what this machine could send to Mezmo (mezmo_scan.py, shared with Claude Code's plugin)."""

    def run_scan(self, *args: str, flags: str = "scan") -> tuple:
        self.err = StringIO()
        folder = Path(tempfile.mkdtemp(prefix="mezmo-scan-"))
        self.addCleanup(__import__("shutil").rmtree, folder, True)
        home, empty = folder / "home", folder / "bin"
        (home / ".aws").mkdir(parents=True)
        empty.mkdir()
        (home / ".aws" / "config").write_text("[default]\n[profile dev]\naws_secret_access_key = canary-aws-secret\n")
        env = {"HOME": str(home), "PATH": str(empty), "AWS_CONFIG_FILE": str(home / ".aws" / "config"),
               "CLOUDSDK_CONFIG": str(home / ".gcloud"), "AZURE_CONFIG_DIR": str(home / ".azure"),
               "MEZMO_EXPERIMENTAL": flags}
        out = StringIO()
        with patch.dict(os.environ, env), redirect_stdout(out), redirect_stderr(self.err):
            code = mezmo_setup.main(["--scan", *args])
        return code, out.getvalue(), sorted(str(path) for path in folder.rglob("*"))

    def test_scan_prints_json_profiles_never_secrets_and_changes_nothing(self) -> None:
        code, out, after = self.run_scan("--json")
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["scan"]["aws"]["profiles"], ["default", "dev"])
        self.assertEqual(result["scan"]["kubernetes"]["status"], "absent")
        self.assertIn({"from": "aws", "source_type": "s3"},
                      [{k: item[k] for k in ("from", "source_type")} for item in result["proposals"]])
        self.assertNotIn("canary-aws-secret", out)
        self.assertEqual(len(after), 4)  # home, home/.aws, its config and the empty bin: nothing written

    def test_scan_prints_a_summary(self) -> None:
        code, out, _ = self.run_scan()
        self.assertEqual(code, 0)
        self.assertIn("read only; nothing was changed", out)

    def test_scan_is_off_unless_mezmo_experimental_names_scan(self) -> None:
        for flags in ("", "admin-policy-apply"):
            with self.subTest(flags=flags), patch.dict(sys.modules, {"mezmo_scan": None}):
                # Off, mezmo_scan is never imported, so no probe can run: importing it here raises.
                code, out, after = self.run_scan("--json", flags=flags)
                self.assertNotEqual(code, 0)
                self.assertEqual(out, "")
                self.assertIn("MEZMO_EXPERIMENTAL=scan", self.err.getvalue())
                self.assertEqual(len(after), 4)

    def test_an_action_that_saves_no_key_never_deletes_a_key_file(self) -> None:
        # --scan (flag on or off), --remove and --status never read a key file, so --delete-key-file must not
        # delete one: they refuse every key file option before anything runs.
        folder = Path(tempfile.mkdtemp(prefix="mezmo-keyfile-"))
        self.addCleanup(__import__("shutil").rmtree, folder, True)
        token = folder / "token"
        for action in (["--scan"], ["--scan", "--json"], ["--remove"], ["--status"]):
            for flags in ("scan", ""):
                for files in (["--key-file", str(token)], ["--governance-key-file", str(token)]):
                    with self.subTest(action=action, flags=flags, files=files[0]):
                        token.write_text("sta_canary\n")
                        token.chmod(0o600)
                        err = StringIO()
                        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": flags}), \
                                patch.object(mezmo_setup, "remove") as removed, \
                                patch.object(mezmo_setup, "status") as shown, \
                                patch.dict(sys.modules, {"mezmo_scan": None}), \
                                redirect_stdout(StringIO()), redirect_stderr(err), self.assertRaises(SystemExit) as ended:
                            mezmo_setup.main([*action, *files, "--delete-key-file"])
                        self.assertEqual(ended.exception.code, 2)
                        self.assertTrue(token.exists(), "the key file was deleted")
                        self.assertIn("take no key file", err.getvalue())
                        removed.assert_not_called()
                        shown.assert_not_called()

    def test_json_needs_scan(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            mezmo_setup.main(["--json"])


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
        self.assertEqual(set(skills), {"mezmo-setup", "mezmo-investigate", "mezmo-off", "mezmo-remove", "mezmo-test"})
        for name, text in skills.items():
            with self.subTest(skill=name):
                # The skill finds the plugin from its own folder: no install path or version in it.
                self.assertNotIn("plugins/cache", text)
                self.assertIsNone(re.search(r"\b\d+\.\d+\.\d+\b", text))
                # A skill that runs a plugin file says where the plugin root is; one that only hands the person
                # ~/.mezmo/bin/mezmo-setup names none.
                if "<plugin root>" in text:
                    self.assertIn(f"<plugin root>/skills/{name}/SKILL.md", text)
                else:
                    self.assertIn("~/.mezmo/bin/mezmo-setup", text)

    def test_the_off_skill_explains_each_line_governance_off_prints(self) -> None:
        # With an MCP URL that leads to no Mezmo environment, off is for every environment, as on Claude Code:
        # the skill must say so, not promise that every other environment keeps its setting.
        skill = (ADAPTER_DIR / "skills" / "mezmo-off" / "SKILL.md").read_text(encoding="utf-8")
        for host in ("api.example.test", None):
            out = StringIO()
            with patch.object(mezmo_settings, "client_api_host", lambda client, host=host: host), \
                    patch.object(mezmo_settings, "write_config", lambda config: None), redirect_stdout(out):
                self.assertEqual(mezmo_setup.switch_off({}, mezmo_setup.Choices(governance=False)), 0)
            line = re.search(r"Mezmo Governance is off for [^(]+?(?= \()", out.getvalue()).group(0)
            with self.subTest(host=host):
                self.assertIn(line.replace("api.example.test", "<host>"), skill)
        self.assertIn("leads to no Mezmo environment", skill)

    def test_only_the_person_starts_off_and_remove(self) -> None:
        # Claude Code's off and remove skills set disable-model-invocation; Codex's equivalent is the skill's
        # agents/openai.yaml policy. Explicit $mezmo-off still works, and the skill hands the person the command.
        for name in ("mezmo-off", "mezmo-remove"):
            with self.subTest(skill=name):
                policy = (ADAPTER_DIR / "skills" / name / "agents" / "openai.yaml").read_text(encoding="utf-8")
                self.assertRegex(policy, r"(?m)^policy:\n  allow_implicit_invocation: false$")
                text = " ".join(self.skills()[name].split())
                self.assertIn("Never run these commands yourself", text)
                self.assertIn("in their own terminal", text)
        self.assertFalse((ADAPTER_DIR / "skills" / "mezmo-test" / "agents" / "openai.yaml").exists())

    def test_every_setup_command_a_skill_names_parses(self) -> None:
        # A skill that names a flag setup lacks hands the person a command that fails at their terminal.
        commands = []
        for name, text in self.skills().items():
            for line in re.findall(r"(?:~/\.mezmo/bin/mezmo-setup|mezmo_setup\.py\")([^`\n]*)", text):
                commands.append((name, line.split("&&", 1)[0].split("#", 1)[0].strip()))
        self.assertGreater(len({name for name, _ in commands}), 3, commands)
        stub = lambda *args, **kwargs: 0  # noqa: E731
        # Every mode is a stub, and HOME and CODEX_HOME are empty folders: no command here reads or writes the
        # developer's own ~/.mezmo or ~/.codex.
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        modes = ("setup", "status", "remove", "preview", "first_pipeline", "telemetry_on", "telemetry_off",
                 "telemetry_preview")
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "scan,first-pipeline", "HOME": scratch.name,
                                                        "CODEX_HOME": str(Path(scratch.name) / ".codex")}))
            stack.enter_context(patch.object(mezmo_settings, "settings_dir", lambda: Path(scratch.name) / ".mezmo"))
            stack.enter_context(patch("mezmo_scan.report", stub))
            for mode in modes:
                stack.enter_context(patch.object(mezmo_setup, mode, stub))
            for name, line in commands:
                values = {"<url>": DEV_MCP, "<path>": "/nonexistent/key", "<list>": "mezmo", "<type>": "http"}
                argv = [values.get(word, word) for word in line.split()]
                with self.subTest(skill=name, command=line), redirect_stderr(StringIO()):
                    self.assertEqual(mezmo_setup.main(argv), 0)
            self.assertEqual(sorted(os.listdir(scratch.name)), [])

    def test_the_closing_offers_only_tries_that_use_the_tools_setup_enables(self) -> None:
        text = " ".join(self.skills()["mezmo-setup"].split())
        step = text[text.index("## 8. Offer a first try"):]
        self.assertIn("the person picks one or none", step)
        self.assertIn(
            "offer a try only when `--status` shows the ledger on and the Codex MCP line shows setup's own entry",
            step)
        self.assertIn("`not set up` or `(not written by setup)`", step)
        self.assertIn("With the ledger off or no MCP entry of setup's, offer none.", step)
        offered = set(re.findall(r"`((?:get|list)_\w+)`", step.split("1. ", 1)[1]))
        # Every tool a try calls is one the MCP entry setup writes turns on; none is a governance tool.
        governance = {"list_governance_decision", "get_governance_decision"}
        self.assertEqual(offered, set(mezmo_setup.MCP_TOOLS) - governance)
        self.assertNotIn("governance_decision", step.split("1. ", 1)[1])

    def test_the_team_view_groups_one_services_entries_by_person_and_agent(self) -> None:
        # sd:13372: list_ledger_entries has no person, user or agent filter (mcp-service
        # crates/mcp-service/src/tools/ledger.rs:46-61), so the agent groups the entries itself.
        text = " ".join(self.skills()["mezmo-setup"].split())
        step = text[text.index("## 8. Offer a first try"):]
        team = step[step.index("1. \"What did my team's agents"):step.index(" 2. ")]
        for part in ("`target`", "`from_time`", "`utc_offset`", "`limit`", "takes no person or agent filter",
                     "group its `entries` by `person.name` and `agent` yourself", "`access` is `write`",
                     "\"Who changed", "`truncated`"):
            with self.subTest(part=part):
                self.assertIn(part, team)

    def test_who_changed_counts_only_the_writes_that_ran(self) -> None:
        # The ledger keeps access=write on a denied or not-run call (mezmo_ledger_hook.py:1114-1123, 1142), and
        # each entry carries an outcome (mcp-service crates/mcp-service/src/tools/ledger.rs:63-76).
        text = " ".join(self.skills()["mezmo-setup"].split())
        step = text[text.index("## 8. Offer a first try"):]
        team = step[step.index("1. \"What did my team's agents"):step.index(" 2. ")]
        for part in ("Give each entry its `outcome`", "`access` is `write` and whose `outcome` is `ran`",
                     "`not_run` (denied, or held and never run) or `failed` as that, with its `decision.status`",
                     "call them \"write-classified calls that ran\", never changes",
                     "an `echo` of a `kubectl` write can count",
                     "Say that something changed only when another source shows it",
                     "`no_result`, `running` or `unconfirmed` as not confirmed"):
            with self.subTest(part=part):
                self.assertIn(part, team)
        self.assertNotIn("keep the entries whose `access` is `write`.", team)
        self.assertNotIn("count as a change", team)
        readme = " ".join((ADAPTER_DIR / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("it lists the write-classified calls that ran: a denied, failed or not-run write shows as that."
                      " None of them proves a change: the ledger classifies a call by its command's words", readme)

    def test_it_previews_what_setup_changes_before_handing_over_the_command(self) -> None:
        # sd:13381: the preview runs in the sandbox, and the person agrees before they run setup.
        text = " ".join(self.skills()["mezmo-setup"].split())
        preview = text.index('python3 "<plugin root>/mezmo_setup.py" --preview')
        self.assertLess(preview, text.index("~/.mezmo/bin/mezmo-setup ```"))
        step = text[preview:text.index("Check that the setup command exists")]
        self.assertIn("It reads only, writes nothing and sends nothing.", step)
        # The inputs the setup command then takes, so the output kept it shows is what that command saves.
        self.assertIn("Give it the same options as the setup command below", step)
        self.assertIn("`--keep-output-for`", step)
        # The token governance then sends is a choice too, and a service key's file chooses one: the skill gives the
        # preview setup's own option, not a stand-in that stops it with governance off.
        self.assertIn("`--governance-credential`", step)
        self.assertIn("`--governance-key-file <path>`, `--keep-key`", step)
        self.assertIn("It never opens the key file.", step)
        self.assertNotIn("takes no key file", step)
        # Without it, the preview stops at a server setup did not write, as setup does.
        self.assertIn("`--replace-mcp`", step)
        self.assertIn("If they say no, stop: nothing was written.", step)

    def test_setup_offers_the_read_only_scan(self) -> None:
        text = " ".join(self.skills()["mezmo-setup"].split())
        step = text[text.index("## 9. Optional: what this machine could send"):]
        self.assertIn('python3 "<plugin root>/mezmo_setup.py" --scan', step)
        self.assertIn("It reads only and changes nothing.", step)
        self.assertIn("Create nothing from them.", step)
        self.assertIn("is unknown, not a no", step)
        self.assertIn("it runs only when `MEZMO_EXPERIMENTAL` names `scan`", " ".join(step.split()))
        self.assertIn("Don't set it yourself.", step)
    def test_the_first_governed_call_is_confirmed_by_mezmos_decision(self) -> None:
        # A local record proves nothing: Codex trusts each hook on its own, so the result recorder can run while the
        # authorize hook is skipped. The skill and the guide read the decision from Mezmo, through the MCP tools
        # setup turns on, and tie it to this run by a check word in the command: the `codex:` prefix is shared by
        # every Codex session.
        import mezmo_governance_hook
        template = "echo mezmo-check-<nonce>"
        reads = ("list_governance_decision", "get_governance_decision")
        self.assertEqual(set(reads) & set(mezmo_setup.MCP_TOOLS), set(reads))
        block = "\n".join(mezmo_setup.mcp_block("https://mcp.example.test/mcp"))
        for read in reads:
            self.assertIn(f'"{read}"', block)
        guide = (ADAPTER_DIR.parent / "docs" / "set-up-mezmo.md").read_text(encoding="utf-8")
        skill = self.skills()["mezmo-setup"]
        for name, text in (("skill", skill), ("guide", guide)):
            with self.subTest(text=name):
                flat = " ".join(text.split())
                self.assertIn("A call that runs is not proof that Mezmo Governance checked it", flat)
                self.assertIn(f"```bash\n{template}\n```", text.replace("   ```", "```").replace("\n   ", "\n"))
                for shown in (*reads, "12 random lowercase letters and digits", "new each time",
                              "up to five pages", "`codex:`",
                              "`meta.nextCursor`", "`arguments.command` is exactly the command you ran, check word and all",
                              "another session's decision has another word", "`evaluation.errors` is empty",
                              "`evaluation.recourse` is `allow` or `deny`", "Mezmo failed closed",
                              "`Policy denied the call.` even when Mezmo's evaluation failed", "ran or was blocked",
                              "whatever the hook's message said", "relay the hook's", "/hooks",
                              "`allow` means Mezmo allowed the call; `deny` means Mezmo blocked it",
                              "Allowed does not mean it ran",
                              "skip them"):
                    self.assertIn(shown, flat)
                self.assertIn("If the pages you read end with a `meta.nextCursor` and hold no match, the decision was "
                              "not found in the pages read: the result is unknown, not a pass.", flat)
                self.assertNotIn("No such decision means", flat)
                self.assertIn("A denied call prints nothing: select the decision by the check word in its "
                              "`arguments.command`, never by output or by a time", flat)
                for local in ("governance-audit.jsonl", "python3 -c", "`pwd`", "two minutes", "date -u"):
                    self.assertNotIn(local, text)
                # An older setup's MCP entry lacks the decision reads: unknown, never a pass, and setup fixes it.
                self.assertIn("unknown, not a pass", flat)
                self.assertIn("an earlier setup turned on only the ledger tools", flat)
        self.assertIn("`tool_namespace` `codex`", " ".join(skill.split()))
        command = template.replace("<nonce>", "k3f9q2x7m1ab")

        def decision(session: str, nonce: str, created_at: str = "2026-12-10T21:00:00Z", errors: tuple = (),
                     recourse: Any = "allow") -> dict:
            payload = mezmo_governance_hook.approval_payload({
                "hook_event_name": "PreToolUse", "session_id": session, "turn_id": "turn-1", "tool_use_id": "t1",
                "tool_name": "Bash", "tool_input": {"command": template.replace("<nonce>", nonce)}})
            return {"request_id": payload["request_id"], "items": payload["items"], "created_at": created_at,
                    "evaluation": {"errors": list(errors), "recourse": recourse}}

        def is_proof(found: dict) -> bool:
            # The texts' rule: agent, the exact command with its check word, and a policy's verdict. A denied call
            # prints nothing and never runs, so no output and no printed time takes part.
            evaluation = found["evaluation"]
            return (found["request_id"].startswith("codex:")
                    and any((item["tool_namespace"], item["tool_name"], item["arguments"].get("command"))
                            == ("codex", "Bash", command) for item in found["items"])
                    and not evaluation["errors"] and evaluation["recourse"] in ("allow", "deny"))

        self.assertTrue(is_proof(decision("s1", "k3f9q2x7m1ab")))
        # A call the policy denied: the hook blocks it before it runs, so nothing is printed. The decision's check
        # word alone finds it, at any time.
        for created_at in ("2026-12-10T21:00:00Z", "2000-01-01T00:00:00Z"):
            with self.subTest(denied_at=created_at):
                self.assertTrue(is_proof(decision("s1", "k3f9q2x7m1ab", created_at, recourse="deny")))
        refused = {
            # Another session ran the same check with its own word: the prefix alone matched it.
            "another session": decision("s2", "p0w8e2r6t4y1"),
            "another check word": decision("s1", "p0w8e2r6t4y1"),
            "failed closed": decision("s1", "k3f9q2x7m1ab", errors=({"message": "timeout"},), recourse="deny"),
            "no verdict": decision("s1", "k3f9q2x7m1ab", recourse=None),
        }
        for case, found in refused.items():
            with self.subTest(refused=case):
                self.assertTrue(found["request_id"].startswith("codex:"))
                self.assertFalse(is_proof(found))

    def test_setup_asks_about_the_account_and_offers_both_paths(self) -> None:
        # The operator's ruling: never assume signup. The question comes before either path and the shared token.
        text = " ".join(self.skills()["mezmo-setup"].split())
        account = text[text.index("**A Mezmo account.**"):text.index("**A personal access token**")]
        question = '"Do you already have a Mezmo account?"'
        self.assertIn("Ask first: " + question, account)
        self.assertIn("Never assume the user needs to sign up, and never skip the question", account)
        existing, new = account.index("An existing account:"), account.index("A new account:")
        self.assertLess(account.index(question), min(existing, new))
        # Setup keeps a saved service token for governance (sd:14195).
        self.assertIn("`governance for <host> sends: the governance service token`", account[existing:new])
        self.assertIn("setup keeps it there", account[existing:new])
        self.assertIn("verify their email", account[new:])
        self.assertIn("ask them for an invite rather than start a new account", account[new:])
        # Setup registers a new agent with no policy of its own: an existing account still meets the stop.
        self.assertNotIn("already has a Governance policy", text)
        self.assertIn("an admin sets one in Mezmo Governance, or assigns the agent a policy if it is already registered",
                      text)
        self.assertIn("This holds for an existing account too.", text)
        # The line the skill points at is the one --status prints.
        status = inspect.getsource(mezmo_setup.status)
        self.assertIn('f"governance for {host} sends: {what}"', status)
        self.assertIn('"the governance service token"', status)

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
        # Phase 1 from no account to a governed call, as in the Set up Mezmo guide.
        self.assertIn("**A Mezmo account.**", text)
        self.assertIn("make the first governed call", text)
        self.assertIn("docs/set-up-mezmo.md", text)
        # The signup link follows the environment the user named.
        self.assertIn("`--status --mcp-url <url>`", text)
        # LOG-25780: no token means the signup link setup prints first, then the token page.
        need = text[text.index("## 3. "):text.index("## 4. ")]
        self.assertIn("signup link", need)
        self.assertLess(need.index("signup link"), need.index("**User Preferences > Access Tokens**"))
        # Governance needs no second token, and setup says who fixes a failed test call.
        for fix in ("default policy", "deactivated", "agent:write", "service_account:read", "instance id"):
            self.assertIn(fix, text)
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


class OldServerTests(NonInteractiveCase):
    """A Mezmo server older than ai-governance-service 9.18.0 has no agents for a personal access token: it
    answers their registration 400 EINVAL. Governance runs there on a saved service token (sd:14191)."""

    HOST = "api.example.test"
    URL = "https://mcp.example.test/mcp"

    def setUp(self) -> None:
        super().setUp()
        self.before = {"ledger": True, "governance": {self.HOST: False}, "key_store": "file", "codex_mcp_url": self.URL}
        mezmo_settings.write_config(self.before)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, self.HOST, KEY)

    def old_server(self, check: int = 404) -> Any:
        """Registration refused, a service token's status lookup answered check. Every request goes to HOST."""
        routes = OneKeyGovernanceTests.api(self, **{
            "/v3/governance/agent": (400, {"code": "EINVAL", "message": "Bad Request"}),
            "/governance/workflow/authorize": (check, {})})

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            self.assertTrue(url.startswith(f"https://{self.HOST}/"), url)
            return routes(method, url, key, body)

        return send

    def test_an_asked_personal_access_token_never_falls_back_on_an_old_server(self) -> None:
        # An explicit --governance-credential never falls back (sd:14195): the old server's refusal stops it.
        mezmo_settings.write_config(self.before)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
        self.send = self.old_server()
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL,
                               "--governance-credential", "pat")
        self.assertEqual(code, 1, text)
        self.assertIn("9.18.0", text)
        self.assertNotIn(mezmo_settings.CREDENTIAL, self.config())
        self.assertFalse(mezmo_settings.governance_on_for(self.HOST))
        self.assertNotIn("/governance/workflow/authorize", [path for _, path, _, _ in self.sent])

    def test_the_fallback_stops_on_an_unreadable_service_token(self) -> None:
        # Round 6 (sd:14195): read as none, the old server's refusal hid the chmod 600 fix that gets it back.
        mezmo_settings.write_config(mezmo_settings.with_governance_on_pat(self.before, self.HOST))
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
        (self.dir / "keys" / f"{self.HOST}.governance").chmod(0o644)
        self.send = self.old_server()
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 1, text)
        # The stop names the fix, not just the read warning.
        self.assertIn("chmod 600", text.partition("FAIL")[2])
        self.assertFalse(mezmo_settings.governance_on_for(self.HOST))

    def test_on_runs_on_the_saved_service_token(self) -> None:
        # The fallback runs only when no credential is named: governance on the personal access token, as recorded.
        for on_pat in (True,):
            with self.subTest(on_pat=on_pat):
                self.sent.clear()
                mezmo_settings.write_config(mezmo_settings.with_governance_on_pat(self.before, self.HOST))
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
                self.send = self.old_server()
                code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
                self.assertEqual(code, 0, text)
                self.assertIn("predates", text)
                self.assertIn("9.18.0", text)
                self.assertNotIn("API URL", text)
                self.assertTrue(mezmo_settings.governance_on_for(self.HOST))
                self.assertFalse(mezmo_settings.governance_on_pat(self.config(), self.HOST))
                chosen = mezmo_settings.governance_key(self.HOST)
                self.assertEqual((chosen.kind, chosen.key.value, chosen.problem),
                                 (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY, ""))
                self.assertEqual([(method, path, key) for method, path, key, _ in self.sent], [
                    ("POST", "/v1/audit/events", KEY), ("GET", "/v3/auth/token", KEY),
                    ("POST", "/v3/governance/agent", KEY), ("GET", "/governance/workflow/authorize", GOVERNANCE_KEY),
                    ("GET", "/v3/auth/account", GOVERNANCE_KEY), ("GET", "/v3/auth/token", KEY),
                    ("GET", f"/v3/auth/account/{ACCOUNT_ID}", KEY)])

    def test_on_with_no_service_token_names_the_cause_and_leaves_governance_off(self) -> None:
        self.send = self.old_server()
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 1, text)
        self.assertIn("9.18.0", text)
        self.assertIn("--governance-key-file", text)
        self.assertNotIn("API URL", text)
        self.assertEqual(self.config(), self.before)
        self.assertFalse(mezmo_settings.governance_on_for(self.HOST))

    def test_on_with_no_service_token_while_on_saves_nothing(self) -> None:
        self.before = {**self.before, "governance": {self.HOST: True}}
        mezmo_settings.write_config(self.before)
        self.send = self.old_server()
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 1, text)
        self.assertIn("9.18.0", text)
        self.assertIn("Nothing was saved", text)
        self.assertEqual(self.config(), self.before)

    def test_on_with_a_refused_service_token_leaves_governance_off(self) -> None:
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
        self.send = self.old_server(check=401)
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 1, text)
        self.assertIn("9.18.0", text)
        self.assertIn("HTTP 401", text)
        self.assertEqual(self.config(), self.before)
        self.assertFalse(mezmo_settings.governance_on_for(self.HOST))

    def test_a_replacement_token_is_never_sent_to_governance_when_a_settings_write_fails(self) -> None:
        # Governance on the saved token, then a replacement: the old server refuses its agent and setup falls back
        # to the service token. Every settings write in turn fails, the earlier ones passing: the hooks must send
        # a checked token, never the replacement the server refused, and the original token must not be lost
        # while governance still sends it.
        real, store = mezmo_settings.write_config, mezmo_setup.store_key
        # 1: the write that stops sending the personal access token; 2: the final settings write; 0: the key save.
        for failing in (1, 0, 2):
            with self.subTest(failing=failing):
                self.before = mezmo_settings.with_governance_on_pat(
                    {"ledger": True, "governance": {self.HOST: True}, "key_store": "file"}, self.HOST)
                mezmo_settings.write_config(self.before)
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, self.HOST, KEY)
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST,
                                         GOVERNANCE_KEY)
                writes: list = []

                def write(data: dict, failing: int = failing) -> None:
                    writes.append(data)
                    if len(writes) == failing:
                        raise OSError("disk full")
                    real(data)

                def save(*args: Any, failing: int = failing) -> str:
                    if failing == 0:
                        raise OSError("keychain locked")
                    return store(*args)

                self.send = self.old_server()
                with patch.object(mezmo_settings, "write_config", write), patch.object(mezmo_setup, "store_key", save):
                    code, text = self.main("--key-file", str(self.key_file(NEW_KEY)), "--delete-key-file",
                                           "--governance", "on", "--mcp-url", self.URL)
                self.assertEqual(code, 1, text)
                self.assertNotIn(NEW_KEY, text)
                if failing != 1:
                    self.assertIn("overnance for api.example.test sends the service token", text)
                mezmo_settings._cached_key.cache_clear()
                chosen = mezmo_settings.governance_key(self.HOST)
                self.assertTrue(mezmo_settings.governance_on_for(self.HOST))
                self.assertIn((chosen.kind, chosen.key.value),
                              {(mezmo_settings.PAT, KEY), (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY)})
                # A rerun finishes on the service token.
                self.send = self.old_server()
                code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
                self.assertEqual(code, 0, text)
                chosen = mezmo_settings.governance_key(self.HOST)
                self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.GOVERNANCE, GOVERNANCE_KEY))
                self.assertFalse(mezmo_settings.governance_on_pat(self.config(), self.HOST))

    def test_settings_unreadable_after_the_check_save_no_key(self) -> None:
        # Settings I/O fails from the service token's check on: config.json reads as unreadable, or is gone, and
        # every write fails. Once it reads again, it still sends the personal access token, so no replacement may
        # be saved.
        for how in ("unreadable", "gone"):
            with self.subTest(how=how):
                self.before = mezmo_settings.with_governance_on_pat(
                    {"ledger": True, "governance": {self.HOST: True}, "key_store": "file"}, self.HOST)
                mezmo_settings.write_config(self.before)
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, self.HOST, KEY)
                mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST,
                                         GOVERNANCE_KEY)
                path = mezmo_settings.config_path()
                saved = path.read_text(encoding="utf-8")
                routes = self.old_server()

                def send(method: str, url: str, key: str, body: Any, how: str = how, routes: Any = routes) -> tuple:
                    if key == GOVERNANCE_KEY:
                        if how == "gone":
                            path.unlink(missing_ok=True)
                        else:
                            path.write_text("{not json", encoding="utf-8")
                    return routes(method, url, key, body)

                def write(data: dict) -> None:
                    raise OSError("disk full")

                self.send = send
                with patch.object(mezmo_settings, "write_config", write):
                    code, text = self.main("--key-file", str(self.key_file(NEW_KEY)), "--delete-key-file",
                                           "--governance", "on", "--mcp-url", self.URL)
                self.assertEqual(code, 1, text)
                self.assertIn("Nothing was saved", text)
                self.assertIn("still sends the personal access token saved before", text)
                path.write_text(saved, encoding="utf-8")
                mezmo_settings._cached_key.cache_clear()
                self.assertEqual(mezmo_settings.saved_key(mezmo_settings.PAT, self.HOST).value, KEY)
                chosen = mezmo_settings.governance_key(self.HOST)
                self.assertEqual((chosen.kind, chosen.key.value), (mezmo_settings.PAT, KEY))

    def test_a_failed_settings_write_after_the_check_saves_nothing_and_a_rerun_finishes(self) -> None:
        # The switch and the drop from governance_on_personal_access_token go in one write.
        self.before = mezmo_settings.with_governance_on_pat(self.before, self.HOST)
        mezmo_settings.write_config(self.before)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
        self.send = self.old_server()
        with patch.object(mezmo_settings, "write_config", side_effect=OSError("disk full")):
            code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 1, text)
        self.assertEqual(self.config(), self.before)
        self.assertFalse(mezmo_settings.governance_on_for(self.HOST))
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL)
        self.assertEqual(code, 0, text)
        self.assertTrue(mezmo_settings.governance_on_for(self.HOST))
        self.assertEqual(mezmo_settings.governance_key(self.HOST).kind, mezmo_settings.GOVERNANCE)

    def test_a_newer_server_still_registers_on_the_personal_access_token(self) -> None:
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.GOVERNANCE, self.HOST, GOVERNANCE_KEY)
        self.send = OneKeyGovernanceTests.api(self)
        code, text = self.main("--keep-key", "--governance", "on", "--mcp-url", self.URL,
                               "--governance-credential", "pat")
        self.assertEqual(code, 0, text)
        self.assertNotIn("predates", text)
        self.assertTrue(mezmo_settings.governance_on_pat(self.config(), self.HOST))
        self.assertEqual(mezmo_settings.governance_key(self.HOST).kind, mezmo_settings.PAT)



PIPELINE, SOURCE, TRANSFORM, SINK, ROUTE = (f"{n}0000000-0000-4000-8000-000000000000" for n in "abcde")
CONSUMER = "f0000000-0000-1000-8000-000000000000"
PIPELINE_KEY = "ingest-canary-0d1e2a3d4b5e"


class PipelineApi(BaseHTTPRequestHandler):
    """A Pipeline API on 127.0.0.1, as Claude Code's first-pipeline tests stub it; it records each request."""

    def answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self.server.requests.append((self.command, self.path.split("?")[0], self.headers.get("Authorization"),  # type: ignore[attr-defined]
                                     json.loads(raw) if raw else None))
        routes = {
            ("POST", "/v3/pipeline"): {"data": {"id": PIPELINE}},
            ("POST", f"/v3/pipeline/{PIPELINE}/source"): {"data": {"id": SOURCE, "gateway_route_id": ROUTE}},
            ("POST", f"/v3/pipeline/{PIPELINE}/transform"): {"data": {"id": TRANSFORM}},
            ("POST", f"/v3/pipeline/{PIPELINE}/sink"): {"data": {"id": SINK}},
            ("GET", f"/v3/pipeline/gateway-route/{ROUTE}"): {"data": {"id": ROUTE, "consumer_id": CONSUMER}},
            ("POST", f"/v3/pipeline/gateway-route/{ROUTE}/access-key"): {"data": {"id": "k1", "key": PIPELINE_KEY}},
            ("POST", f"/v3/pipeline/{PIPELINE}/publish"): {"data": {"id": PIPELINE}},
            ("GET", "/v3/pipeline/metric/health"): {"data": [{"pipeline_id": PIPELINE, "sources": [{"node_id": SOURCE}],
                                                              "transforms": [{"node_id": TRANSFORM}],
                                                              "sinks": [{"node_id": SINK}]}]},
            ("POST", f"/v1/{CONSUMER}"): {},
        }
        found = routes.get((self.command, self.path.split("?")[0]))
        data = json.dumps(found if found is not None else {}).encode()
        self.send_response(200 if found is not None else 404)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = answer

    def log_message(self, *args: Any) -> None:
        pass


class FirstPipelineTests(SettingsCase):
    """Claude Code's first-pipeline, in Codex's setup: the same module, a copy (claude-code's SharedCopyTests)."""

    def serve(self) -> str:
        server = ThreadingHTTPServer(("127.0.0.1", 0), PipelineApi)
        server.requests = []  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server = server
        return f"http://127.0.0.1:{server.server_address[1]}"

    def saved(self, base: str) -> str:
        host = base.split("//", 1)[1]
        mezmo_settings.private_dir()
        mezmo_settings.write_key(KEY_FILE_STORE, mezmo_settings.PAT, host, KEY)
        mezmo_settings.write_config({"key_store": KEY_FILE_STORE, "ledger": True})
        return host

    def run_main(self, *argv: str, flags: str = "first-pipeline") -> tuple:
        out = StringIO()
        import mezmo_pipeline
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": flags, "NO_PROXY": "*"}), \
                patch.object(mezmo_pipeline, "WAIT_SECONDS", 0.0), redirect_stdout(out):
            code = mezmo_setup.main(list(argv))
        return code, out.getvalue() + self.stderr.getvalue()

    def test_the_codex_copy_is_the_claude_code_module(self) -> None:
        self.assertEqual((ADAPTER_DIR / "mezmo_pipeline.py").read_bytes(),
                         (REPO / "claude-code" / "scripts" / "mezmo_pipeline.py").read_bytes())

    def test_it_is_off_unless_mezmo_experimental_names_first_pipeline(self) -> None:
        base = self.serve()
        self.saved(base)
        for flags in ("", "scan"):
            with self.subTest(flags=flags):
                code, out = self.run_main("--first-pipeline", "--source", "http", "--apply", "--mcp-url", base + "/mcp",
                                          flags=flags)
                self.assertNotEqual(code, 0)
                self.assertIn("MEZMO_EXPERIMENTAL=first-pipeline", out)
        self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]

    def test_the_preview_prints_the_calls_and_sends_nothing(self) -> None:
        base = self.serve()
        self.saved(base)
        code, out = self.run_main("--first-pipeline", "--source", "http", "--mcp-url", base + "/mcp")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]
        self.assertIn("Preview: nothing was sent or saved", out)
        self.assertIn(f"POST {base}/v1/<consumer_id>", out)

    def test_apply_builds_it_with_the_saved_token_and_saves_the_sources_key(self) -> None:
        base = self.serve()
        host = self.saved(base)
        code, out = self.run_main("--first-pipeline", "--source", "http", "--apply", "--mcp-url", base + "/mcp")
        self.assertEqual(code, 0, out)
        requests = self.server.requests  # type: ignore[attr-defined]
        self.assertEqual([(method, path) for method, path, _, _ in requests][:2],
                         [("POST", "/v3/pipeline"), ("POST", f"/v3/pipeline/{PIPELINE}/source")])
        self.assertEqual(requests[0][2], f"Token {KEY}")
        self.assertIn(("POST", f"/v1/{CONSUMER}", PIPELINE_KEY), [(m, p, a) for m, p, a, _ in requests])
        mezmo_settings._cached_key.cache_clear()
        self.assertEqual(mezmo_settings.read_key(KEY_FILE_STORE, "pipeline-ingest-" + ROUTE, host), PIPELINE_KEY)
        self.assertNotIn(PIPELINE_KEY, out)
        self.assertNotIn(KEY, out)
        self.assertIn("pipeline health lists", out)

    def test_a_saved_token_no_header_can_carry_is_refused_and_never_shown(self) -> None:
        base = self.serve()
        host = base.split("//", 1)[1]
        bad = "fake-pat-0123\x7fz"
        mezmo_settings.private_dir()
        mezmo_settings.write_config({"key_store": KEY_FILE_STORE, "ledger": True})
        (self.dir / "keys").mkdir(mode=0o700, exist_ok=True)
        path = mezmo_settings.key_path(mezmo_settings.PAT, host)
        path.write_text(bad, encoding="utf-8")
        path.chmod(0o600)
        mezmo_settings._cached_key.cache_clear()
        code, out = self.run_main("--first-pipeline", "--source", "http", "--apply", "--mcp-url", base + "/mcp")
        self.assertEqual(code, 1, out)
        self.assertNotIn("fake-pat-0123", out)
        self.assertIn("HTTP header", out)
        self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]

    def test_the_transport_names_no_header_it_refuses(self) -> None:
        with self.assertRaises(OSError) as raised:
            mezmo_setup.pipeline_send("GET", "http://127.0.0.1:9/", {"Authorization": "Token fake-pat-0123\nX: y"})
        self.assertNotIn("fake-pat-0123", str(raised.exception))

    def test_without_the_module_it_says_what_is_missing(self) -> None:
        out = StringIO()
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "first-pipeline"}), \
                patch.dict(sys.modules, {"mezmo_pipeline": None}), redirect_stdout(out):
            code = mezmo_setup.main(["--first-pipeline", "--source", "http"])
        out = out.getvalue() + self.stderr.getvalue()
        self.assertEqual(code, 1, out)
        self.assertIn("mezmo_pipeline.py is not beside this script", out)

    def test_apply_without_a_saved_token_sends_nothing(self) -> None:
        base = self.serve()
        code, out = self.run_main("--first-pipeline", "--source", "http", "--apply", "--mcp-url", base + "/mcp")
        self.assertEqual(code, 1, out)
        self.assertIn("Nothing was sent", out)
        self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]

    def test_it_takes_no_key_file(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            mezmo_setup.main(["--first-pipeline", "--key-file", "/nonexistent/key"])
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            mezmo_setup.main(["--apply"])


INGESTION_KEY = "ingest-key-0123456789abcdef"
OTHER_CONFIG = 'model = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other"\n'


def otel_table(text: str) -> dict:
    """config.toml's [otel] table: with tomllib, else (Python 3.9 and 3.10) read from the one setup writes, whose
    values are strings, numbers and one-line inline tables, so the telemetry tests run on every supported Python."""
    try:
        import tomllib
    except ImportError:
        lines = text.splitlines()
        if "[otel]" not in lines:
            return {}
        table = {}
        for line in lines[lines.index("[otel]") + 1:]:
            if line.startswith("[") or not line.strip():
                break
            key, value = line.split(" = ", 1)
            table[key] = json.loads(re.sub(r"([A-Za-z_][A-Za-z0-9_-]*) = ", r'"\1": ', value).replace(" }", "}"))
        return table
    return tomllib.loads(text).get("otel", {})


FOREIGN_OTEL = (
    'otel.environment = "prod"\n' + OTHER_CONFIG,
    'otel = { environment = "prod" }\n' + OTHER_CONFIG,
    '"otel".environment = "prod"\n' + OTHER_CONFIG,
    OTHER_CONFIG + '\n[ otel ]\nenvironment = "prod"\n',
    OTHER_CONFIG + '\n[otel.exporter.otlp-http]\nendpoint = "https://collector.example.test/v1/logs"\nprotocol = "json"\n',
)
FOREIGN_MCP = (
    'mcp_servers.mezmo.url = "https://mcp.example.test/mcp"\n' + OTHER_CONFIG,
    'model = "gpt-5"\nmcp_servers = { mezmo = { url = "https://mcp.example.test/mcp" } }\n',
    'model = "gpt-5"\n\n[mcp_servers]\nmezmo = { url = "https://mcp.example.test/mcp" }\n',
    'model = "gpt-5"\n\n[mcp_servers]\nmezmo.url = "https://mcp.example.test/mcp"\n',
    OTHER_CONFIG + '\n[mcp_servers.mezmo.http_headers]\nX-Team = "a"\n',
)
# Look alike, but define neither: setup must take them as they are.
NEITHER = (
    'mcp_servers.another.url = "https://mcp.example.test/mcp"\n' + OTHER_CONFIG,
    OTHER_CONFIG + 'notes = """\n[otel]\nmcp_servers.mezmo.url = 1\n"""\n# otel = 1\notel_extra = 1\n',
    OTHER_CONFIG + 'list = [\n  "[otel]",\n  { otel = 1 },\n]\n',
    OTHER_CONFIG + '\n[profiles.work.otel]\nenvironment = "prod"\n',
)


class TomlFormsTests(NonInteractiveCase):
    """config.toml can define [otel] or [mcp_servers.mezmo] in any TOML form: a table, a dotted key, an inline table,
    a sub-table. Setup edits it line by line, so it must find each form, with tomllib and without (Python 3.9 and
    3.10 have none), and never add a second definition or delete what someone else wrote."""

    def setUp(self) -> None:
        super().setUp()
        mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
        self.codex.mkdir(parents=True, exist_ok=True)

    def parsers(self) -> Iterator[str]:
        for name, value in (("tomllib", mezmo_setup.tomllib), ("line-wise", None)):
            if name == "tomllib" and value is None:
                continue
            with patch.object(mezmo_setup, "tomllib", value):
                yield name

    def write(self, text: str) -> None:
        (self.codex / "config.toml").write_text(text, encoding="utf-8")

    def keys(self) -> list:
        return sorted(path.name for path in (self.dir / "keys").iterdir()) if (self.dir / "keys").exists() else []

    def run_main(self, *argv: str) -> tuple:
        out = StringIO()
        with redirect_stdout(out):
            code = mezmo_setup.main(list(argv))
        return code, out.getvalue() + self.stderr.getvalue()

    def test_the_line_reader_takes_any_text_without_raising(self) -> None:
        # Extremes: unclosed strings and brackets, escapes, empty and huge keys, nesting, stray delimiters.
        import random
        pieces = ['[', ']', '[[', ']]', '{', '}', '"', "'", '"""', "'''", '\\', '=', '.', '#', '\n', ' ', 'otel',
                  'mcp_servers', 'mezmo', 'a' * 5000, '\u00e9', '\x00', '1e999', ',']
        generator = random.Random(14404)
        for _ in range(2000):
            text = "".join(generator.choice(pieces) for _ in range(generator.randint(0, 40)))
            for root, marker in ((mezmo_setup.OTEL_ROOT, mezmo_setup.OTEL_MARKER),
                                 (mezmo_setup.MCP_ROOT, mezmo_setup.MCP_MARKER)):
                found = mezmo_setup.foreign_lines(text, root, marker)
                self.assertTrue(all(1 <= number <= len(text.splitlines()) for number in found), text)

    def test_the_line_reader_names_what_tomllib_names(self) -> None:
        try:
            import tomllib
        except ImportError:
            self.skipTest("needs tomllib (Python 3.11+) to compare with")
        for text in FOREIGN_OTEL + FOREIGN_MCP + NEITHER:
            with self.subTest(text=text):
                data = tomllib.loads(text)
                servers = data.get("mcp_servers")
                self.assertEqual(bool(mezmo_setup.foreign_lines(text, mezmo_setup.OTEL_ROOT, mezmo_setup.OTEL_MARKER)),
                                 "otel" in data)
                self.assertEqual(bool(mezmo_setup.foreign_lines(text, mezmo_setup.MCP_ROOT, mezmo_setup.MCP_MARKER)),
                                 isinstance(servers, dict) and "mezmo" in servers)

    def test_a_server_named_with_a_unicode_escape_is_never_taken_for_setups(self) -> None:
        # [mcp_servers."\U00000061"] is server a: removing setup's entry keeps it whole.
        for parser in self.parsers():
            for name in (r'"\U00000061"', r'"a"', r'"\x61"', r'"é"', r'"\t"'):
                other = f'[mcp_servers.{name}]\nurl = "https://other.example.test/mcp"\n'
                with self.subTest(parser=parser, name=name):
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                    self.write(OTHER_CONFIG)
                    self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                    text = self.codex_config() + other
                    if parser == "tomllib":
                        try:
                            mezmo_setup.tomllib.loads(text)
                        except ValueError:
                            continue  # not TOML on this Python (\x is TOML 1.1): parse_toml refuses it
                    self.write(text)
                    code, out = self.run_main("--remove")
                    self.assertEqual(code, 0, out)
                    self.assertEqual(self.codex_config(), OTHER_CONFIG + "\n" + other)

    def test_a_line_the_reader_cannot_place_stops_every_writer(self) -> None:
        # Not TOML, or a form the line reader can't read: setup changes nothing and deletes no key.
        for parser in self.parsers():
            for bad in (r'[mcp_servers."\U0011FFFF"]', r'[mcp_servers."\q"]', '[mcp_servers.other', 'stray',
                        'x = """open', 'x = [1,'):
                with self.subTest(parser=parser, bad=bad):
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                    self.write(OTHER_CONFIG)
                    self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                    self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                                   str(self.key_file(INGESTION_KEY)))[0], 0)
                    before = self.codex_config() + bad + '\n[mcp_servers.other2]\nurl = "https://other.example.test/mcp"\n'
                    self.write(before)
                    for argv in (("--remove",), ("--telemetry", "off"),
                                 ("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))):
                        code, out = self.run_main(*argv)
                        self.assertEqual(code, 1, (argv, out))
                        self.assertEqual(self.codex_config(), before)
                        self.assertIn(f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}", self.keys())
                        self.assertTrue(mezmo_settings.config_path().exists())
                    for call in (lambda: mezmo_setup.edit_mcp(None), lambda: mezmo_setup.edit_mcp(DEV_MCP, replace=True),
                                 lambda: mezmo_setup.edit_otel(False)):
                        with self.assertRaises(mezmo_setup.SetupError):
                            call()
                        self.assertEqual(self.codex_config(), before)

    def test_a_line_the_reader_cannot_place_never_widens_setups_table(self) -> None:
        # Any line between setup's entry and the next server: removing the entry keeps that server, or stops.
        import random
        pieces = ['[', ']', '[[', ']]', '{', '}', '"', "'", '"""', "'''", '\\', '\\U', '\\u', '00000061', '=', '.',
                  '#', ' ', 'mcp_servers', 'mezmo', 'url', 'é', '1', ',', 'mcp_servers.', '"\\U00000061"',
                  '"\\u0061"', '"\\q"', "'a'"]
        generator = random.Random(144044)
        server = '[mcp_servers.other]\nurl = "https://other.example.test/mcp"\n'
        self.write(OTHER_CONFIG)
        self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
        written = self.codex_config()
        for parser in self.parsers():
            for _ in range(600):
                line = "".join(generator.choice(pieces) for _ in range(generator.randint(1, 12)))
                if generator.random() < 0.5:
                    line = "[" + line + "]"  # most often a header: the line a skip would let the range run past
                text = written + line + "\n" + server
                with self.subTest(parser=parser, line=line):
                    self.write(text)
                    try:
                        mezmo_setup.edit_mcp(None)
                    except mezmo_setup.SetupError:
                        self.assertEqual(self.codex_config(), text)
                        continue
                    # Setup's table ends at the line it could not take for its own: that line stays, and what follows.
                    self.assertTrue(self.codex_config().endswith(line + "\n" + server), self.codex_config())

    def test_telemetry_on_refuses_otel_in_any_form_before_saving_the_key(self) -> None:
        for parser in self.parsers():
            for text in FOREIGN_OTEL:
                with self.subTest(parser=parser, text=text):
                    self.write(text)
                    code, out = self.run_main("--telemetry", "on", "--ingestion-key-file",
                                              str(self.key_file(INGESTION_KEY)))
                    self.assertEqual(code, 1, out)
                    self.assertIn("setup did not write", out)
                    self.assertEqual(self.codex_config(), text)
                    self.assertEqual(self.keys(), [])

    def test_the_mcp_entry_is_refused_in_any_form(self) -> None:
        for parser in self.parsers():
            for text in FOREIGN_MCP:
                with self.subTest(parser=parser, text=text):
                    self.write(text)
                    self.assertIsNotNone(mezmo_setup.mcp_taken())
                    with self.assertRaises(mezmo_setup.SetupError):
                        mezmo_setup.edit_mcp(DEV_MCP)
                    self.assertIsNone(mezmo_setup.edit_mcp(None))
                    self.assertEqual(self.codex_config(), text)
                    if not text.startswith(OTHER_CONFIG):
                        # --replace-mcp replaces tables; a dotted key or inline table stays the person's to remove.
                        with self.assertRaises(mezmo_setup.SetupError):
                            mezmo_setup.edit_mcp(DEV_MCP, replace=True)
                        self.assertEqual(self.codex_config(), text)

    def test_look_alikes_are_neither(self) -> None:
        for parser in self.parsers():
            for text in NEITHER:
                with self.subTest(parser=parser, text=text):
                    self.write(text)
                    self.assertIsNone(mezmo_setup.mcp_taken())
                    code, out = self.run_main("--telemetry", "on", "--ingestion-key-file",
                                              str(self.key_file(INGESTION_KEY)))
                    self.assertEqual(code, 0, out)
                    self.assertTrue(self.codex_config().startswith(text))
                    self.assertEqual(self.run_main("--telemetry", "off")[0], 0)
                    self.assertEqual(self.codex_config(), text)

    def test_off_and_remove_keep_a_sub_table_someone_added_to_setups_otel(self) -> None:
        for parser in self.parsers():
            with self.subTest(parser=parser):
                self.write(OTHER_CONFIG)
                self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                               str(self.key_file(INGESTION_KEY)))[0], 0)
                with (self.codex / "config.toml").open("a", encoding="utf-8") as handle:
                    handle.write('\n[otel.resource]\nservice = "team-a"\n')
                before = self.codex_config()
                for argv in (("--telemetry", "off"), ("--remove",)):
                    code, out = self.run_main(*argv)
                    self.assertEqual(code, 1, out)
                    self.assertIn("line", out)
                    self.assertEqual(self.codex_config(), before)
                    self.assertTrue(mezmo_settings.config_path().exists())
                    self.assertIn(f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}", self.keys())

    def test_remove_keeps_a_sub_table_someone_added_to_setups_mcp_entry(self) -> None:
        for parser in self.parsers():
            with self.subTest(parser=parser):
                self.write(OTHER_CONFIG)
                self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                with (self.codex / "config.toml").open("a", encoding="utf-8") as handle:
                    handle.write('\n[mcp_servers.mezmo.http_headers]\nX-Team = "a"\n')
                before = self.codex_config()
                code, out = self.run_main("--remove")
                self.assertEqual(code, 1, out)
                self.assertEqual(self.codex_config(), before)
                self.assertTrue(mezmo_settings.config_path().exists())
                with self.assertRaises(mezmo_setup.SetupError):
                    mezmo_setup.edit_mcp(None)
                self.assertEqual(self.codex_config(), before)

    def add_inside(self, header: str, line: str) -> None:
        """Put line right under header in config.toml: inside the table setup wrote."""
        text = self.codex_config()
        self.assertIn(header + "\n", text)
        self.write(text.replace(header + "\n", f"{header}\n{line}\n", 1))

    def test_off_and_remove_keep_a_key_someone_added_inside_setups_tables(self) -> None:
        # Setup deletes only the keys it wrote: any other key in its table, plain or dotted, stops it (README).
        for parser in self.parsers():
            for header, line in (("[otel]", 'environment = "dev"'), ("[otel]", 'resource.service = "team-a"'),
                                 ("[mcp_servers.mezmo]", 'startup_timeout_sec = 30'),
                                 ("[mcp_servers.mezmo]", 'http_headers.X-Team = "a"')):
                with self.subTest(parser=parser, line=line):
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                    self.write(OTHER_CONFIG)
                    self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                    self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                                   str(self.key_file(INGESTION_KEY)))[0], 0)
                    self.add_inside(header, line)
                    before = self.codex_config()
                    argvs = (("--telemetry", "off"), ("--remove",)) if header == "[otel]" else (("--remove",),)
                    for argv in argvs:
                        code, out = self.run_main(*argv)
                        self.assertEqual(code, 1, out)
                        self.assertIn(f"(line {before.splitlines().index(line) + 1})", out)
                        self.assertEqual(self.codex_config(), before)
                        self.assertTrue(mezmo_settings.config_path().exists())
                        self.assertIn(f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}", self.keys())
                    if header == "[otel]":
                        with self.assertRaises(mezmo_setup.SetupError):
                            mezmo_setup.telemetry_on(None, True)
                    else:
                        with self.assertRaises(mezmo_setup.SetupError):
                            mezmo_setup.edit_mcp(None)
                        self.assertIn("in or beside the mezmo MCP server it wrote", mezmo_setup.mcp_taken())
                        self.assertIn("with settings setup did not write", mezmo_setup.mcp_status())
                        # Still setup's entry: its grant is checked, and this test wrote none.
                        self.assertIn(mezmo_settings.CODEX_HELPER_GRANT, mezmo_setup.grant_problem())
                    self.assertEqual(self.codex_config(), before)
                    (self.codex / "config.toml.mezmo-backup").unlink(missing_ok=True)

    def test_off_and_remove_keep_a_value_someone_changed_in_setups_tables(self) -> None:
        # A key setup owns with a value other than the one setup writes: plain, inline, or nested inside an inline
        # table. Setup would drop it with the key, so off and remove stop and change nothing.
        exporter = 'exporter = { otlp-http = { endpoint = "https://logs.mezmo.com/otel/v1/logs", protocol = "binary" } }'
        changes = (
            (exporter, exporter.replace('"binary" }', '"binary", headers = { "x-team" = "dev" } }')),
            (exporter, exporter.replace('"binary"', '"json"')),
            ("tool_result = { max_bytes = 0 }", "tool_result = { max_bytes = 0, extra = 1 }"),
            ('default_tools_approval_mode = "auto"', 'default_tools_approval_mode = "prompt"'),
            ('default_tools_approval_mode = "auto"', 'default_tools_approval_mode = { mode = "auto" }'),
            (f'url = "{DEV_MCP}"', f'url = "{DEV_MCP}" # the dev one'),
        )
        for parser in self.parsers():
            for old, new in changes:
                with self.subTest(parser=parser, new=new):
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                    self.write(OTHER_CONFIG)
                    self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                    self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                                   str(self.key_file(INGESTION_KEY)))[0], 0)
                    self.assertIn(old + "\n", self.codex_config())
                    before = self.codex_config().replace(old + "\n", new + "\n")
                    self.write(before)
                    argvs = (("--remove",),) + ((("--telemetry", "off"),) if "mcp" not in old and "url" not in old
                                                and "approval" not in old else ())
                    for argv in argvs:
                        code, out = self.run_main(*argv)
                        self.assertEqual(code, 1, (argv, out))
                        self.assertEqual(self.codex_config(), before)
                        self.assertIn(f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}", self.keys())

    def test_values_setup_wrote_in_an_older_version_stay_setups(self) -> None:
        # The MCP values an older setup wrote (another helper path, fewer granted variables or tools) are setup's.
        for parser in self.parsers():
            with self.subTest(parser=parser):
                mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                self.write(OTHER_CONFIG)
                self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                text = re.sub(r"http_headers_helper_env_vars = \[.*\]", 'http_headers_helper_env_vars = ["CODEX_HOME"]',
                              self.codex_config())
                text = re.sub(r'http_headers_helper = ".*"', 'http_headers_helper = "python3 /old/mezmo_mcp_headers.py"',
                              text)
                self.write(re.sub(r"enabled_tools = \[.*\]", 'enabled_tools = ["list_ledger_entries"]', text))
                self.assertIsNone(mezmo_setup.mcp_taken())
                self.assertEqual(self.run_main("--remove")[0], 0)
                self.assertEqual(self.codex_config(), OTHER_CONFIG)

    def test_the_off_preview_says_where_the_command_stops(self) -> None:
        self.write(OTHER_CONFIG)
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        code, out = self.run_main("--preview", "--telemetry", "off")
        self.assertEqual(code, 0, out)
        self.assertNotIn("stops here", out)
        self.write(self.codex_config().replace("[otel]\n", '[otel]\nenvironment = "dev"\n'))
        code, out = self.run_main("--preview", "--telemetry", "off")
        self.assertEqual(code, 0, out)
        self.assertIn("Setup stops here", out)
        self.assertEqual(self.run_main("--telemetry", "off")[0], 1)

    def test_the_keys_setup_owns_are_the_keys_its_blocks_write(self) -> None:
        for root, block in ((mezmo_setup.MCP_ROOT, mezmo_setup.mcp_block(DEV_MCP)),
                            (mezmo_setup.OTEL_ROOT, mezmo_setup.otel_block())):
            with self.subTest(root=root):
                written = {path[len(root):] for _, path, kind in mezmo_setup.toml_definitions("\n".join(block))
                           if kind == "key"}
                self.assertEqual(written, {(key,) for key in mezmo_setup.SETUP_KEYS[root]})

    def test_off_and_remove_write_no_backup_when_setup_wrote_nothing(self) -> None:
        for parser in self.parsers():
            for argv in (("--telemetry", "off"), ("--remove",)):
                with self.subTest(parser=parser, argv=argv):
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True,
                                                 "codex_mcp_url": mezmo_settings.PRODUCTION_MCP_URL})
                    self.write(OTHER_CONFIG + "\n\n")
                    code, out = self.run_main(*argv)
                    self.assertEqual(code, 0, out)
                    self.assertEqual(self.codex_config(), OTHER_CONFIG + "\n\n")
                    self.assertFalse((self.codex / "config.toml.mezmo-backup").exists(), out)


class TelemetryTests(NonInteractiveCase):
    """--telemetry on writes Codex's [otel] table to send to Mezmo, with the ingestion key in the key store and an
    otel.headers_helper that prints it, so config.toml never holds the key; --telemetry off and --remove undo it."""

    def setUp(self) -> None:
        super().setUp()
        mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True,
                                     "codex_mcp_url": mezmo_settings.PRODUCTION_MCP_URL})
        self.codex.mkdir(parents=True, exist_ok=True)
        (self.codex / "config.toml").write_text(OTHER_CONFIG, encoding="utf-8")

    def run_main(self, *argv: str) -> tuple:
        out = StringIO()
        with redirect_stdout(out):
            code = mezmo_setup.main(list(argv))
        return code, out.getvalue() + self.stderr.getvalue()

    def otel(self) -> dict:
        return otel_table(self.codex_config())

    def test_on_writes_the_otel_table_and_keeps_the_key_out_of_it(self) -> None:
        code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 0, out)
        text = self.codex_config()
        self.assertTrue(text.startswith(OTHER_CONFIG), text)
        self.assertNotIn(INGESTION_KEY, text)
        self.assertNotIn(INGESTION_KEY, out)
        self.assertIn(mezmo_setup.OTEL_MARKER + "\n[otel]\n", text)
        otel = self.otel()
        for key, signal in (("exporter", "logs"), ("trace_exporter", "traces"), ("metrics_exporter", "metrics")):
            with self.subTest(key=key):
                self.assertEqual(otel[key], {"otlp-http": {"endpoint": f"https://logs.mezmo.com/otel/v1/{signal}",
                                                           "protocol": "binary"}})
        # Tool output stays out of telemetry, as the ledger keeps it out by default; prompts are off by default.
        self.assertEqual(otel["tool_result"], {"max_bytes": 0})
        self.assertNotIn("log_user_prompt", otel)
        helper = Path(otel["headers_helper"])
        self.assertTrue(helper.is_absolute())
        self.assertEqual(helper.parent, self.dir / "codex-otel")
        self.assertTrue(os.access(helper, os.X_OK))
        self.assertEqual((self.codex / "config.toml.mezmo-backup").read_text(encoding="utf-8"), OTHER_CONFIG)
        mezmo_settings._cached_key.cache_clear()
        self.assertEqual(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_setup.OTEL_KIND, mezmo_setup.OTEL_HOST),
                         INGESTION_KEY)

    def test_a_stop_after_the_key_is_saved_writes_no_otel_and_a_rerun_finishes(self) -> None:
        def broken(*args: Any) -> None:
            raise OSError("test: disk full")

        with patch.object(mezmo_setup, "install_files", broken):
            code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL", out)
        self.assertIn("disk full", out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)
        # The rerun, with no key file and no terminal, keeps the key the first run saved and finishes.
        code, out = self.run_main("--telemetry", "on")
        self.assertEqual(code, 0, out)
        self.assertEqual(Path(self.otel()["headers_helper"]).parent, self.dir / "codex-otel")

    def test_a_stop_after_the_helper_is_installed_leaves_config_toml_and_a_rerun_finishes(self) -> None:
        def broken(*args: Any) -> None:
            raise OSError("test: read-only file system")

        with patch.object(mezmo_setup, "write_codex_config", broken):
            code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 1, out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)
        code, out = self.run_main("--telemetry", "on")
        self.assertEqual(code, 0, out)
        self.assertIn("headers_helper", self.otel())

    def test_off_stopped_after_the_table_goes_finishes_on_a_rerun(self) -> None:
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)

        def refused(*args: Any) -> bool:
            raise mezmo_settings.SettingsError("test: the store refused")

        with patch.object(mezmo_settings, "delete_key", refused):
            code, out = self.run_main("--telemetry", "off")
        self.assertEqual(code, 1, out)
        self.assertEqual(self.otel(), {})
        code, out = self.run_main("--telemetry", "off")
        self.assertEqual(code, 0, out)
        mezmo_settings._cached_key.cache_clear()
        self.assertIsNone(mezmo_settings.saved_key(mezmo_setup.OTEL_KIND, mezmo_setup.OTEL_HOST).value)
        self.assertFalse((self.dir / "codex-otel").exists())

    def test_remove_keeps_one_backup_of_config_toml_as_it_was(self) -> None:
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
        original = self.codex_config()
        self.assertIn("[mcp_servers.mezmo]", original)
        self.assertIn("[otel]", original)
        code, out = self.run_main("--remove")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)
        backup = self.codex / "config.toml.mezmo-backup"
        self.assertEqual(backup.read_text(encoding="utf-8"), original)
        self.assertIn(str(backup), out)
        self.assertEqual(out.count("deleted the ingestion key"), 1, out)

    def test_a_remove_stopped_at_config_toml_deletes_the_same_tokens_when_run_again(self) -> None:
        # Fail the first or the second config.toml write (disk full), then run --remove until it finishes, and once
        # more: the dev environment's tokens go, production's stay, whatever stopped where.
        real = mezmo_setup.write_private
        for fail_at in (1, 2):
            with self.subTest(fail_at=fail_at):
                mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                (self.codex / "config.toml").write_text(OTHER_CONFIG, encoding="utf-8")
                self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                               str(self.key_file(INGESTION_KEY)))[0], 0)
                self.assertIsNotNone(mezmo_setup.edit_mcp(DEV_MCP))
                for host in (DEV_HOST, PRODUCTION_HOST):
                    mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, host, "fake-pat-0123")
                writes: list = []

                def disk_full(path: Path, text: str) -> None:
                    if Path(path).name == "config.toml":
                        writes.append(path)
                        if len(writes) == fail_at:
                            raise OSError(28, "test: no space left on device")
                    real(path, text)

                with patch.object(mezmo_setup, "write_private", disk_full):
                    code, out = self.run_main("--remove")
                self.assertNotIn("Traceback", out)
                for _ in range(2):
                    code, out = self.run_main("--remove")
                    self.assertEqual(code, 0, out)
                # config.json is gone, so read the store itself.
                self.assertIsNone(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, DEV_HOST))
                self.assertEqual(mezmo_settings.read_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST),
                                 "fake-pat-0123")
                self.assertEqual(self.codex_config(), OTHER_CONFIG)
                mezmo_settings.delete_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST)

    def test_telemetry_edits_keep_unicode_line_separators_in_other_values(self) -> None:
        # U+2028 and U+2029 are not TOML line breaks, nor is a CRLF a reason to rewrite a line: setup's edits leave
        # every other line as it was, byte for byte.
        path = self.codex / "config.toml"
        original = 'note = "a\u2028b\u2029c"\r\n' + OTHER_CONFIG
        path.write_bytes(original.encode("utf-8"))
        code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 0, out)
        self.assertTrue(path.read_bytes().startswith(original.encode("utf-8")), path.read_bytes()[:40])
        self.assertEqual(self.run_main("--telemetry", "off")[0], 0)
        self.assertEqual(path.read_bytes(), original.encode("utf-8"))

    def test_on_names_a_config_toml_it_creates(self) -> None:
        (self.codex / "config.toml").unlink()
        code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 0, out)
        self.assertIn(", a new file", out)
        self.assertNotIn("unchanged", out)

    def test_remove_keeps_config_json_when_the_store_refuses_the_ingestion_key(self) -> None:
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        real = mezmo_settings.delete_key

        def refuse_telemetry(store: str, kind: str, host: str) -> bool:
            if kind == mezmo_setup.OTEL_KIND:
                raise mezmo_settings.SettingsError("test: the store refused")
            return real(store, kind, host)

        with patch.object(mezmo_settings, "delete_key", refuse_telemetry):
            code, out = self.run_main("--remove")
        self.assertEqual(code, 1, out)
        # config.json stays, so running --remove again still knows which store holds the key.
        self.assertTrue(mezmo_settings.config_path().exists())
        code, out = self.run_main("--remove")
        self.assertEqual(code, 0, out)
        mezmo_settings._cached_key.cache_clear()
        self.assertIsNone(mezmo_settings.saved_key(mezmo_setup.OTEL_KIND, mezmo_setup.OTEL_HOST).value)
        self.assertEqual(self.otel(), {})

    def test_the_helper_prints_the_saved_key_as_codex_wants_it(self) -> None:
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        helper = Path(self.otel()["headers_helper"])
        # As Codex runs it: the installed copy, directly, from CODEX_HOME, with the person's environment.
        result = REAL_RUN([str(helper)], cwd=self.codex, capture_output=True, text=True, timeout=30, check=False,
                          env={**os.environ, "HOME": str(self.dir.parent)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"apikey": INGESTION_KEY})

    def test_the_helper_without_a_key_exits_1_and_prints_no_headers(self) -> None:
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        helper = Path(self.otel()["headers_helper"])
        (self.dir / "keys" / f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}").unlink()
        result = REAL_RUN([str(helper)], cwd=self.codex, capture_output=True, text=True, timeout=30, check=False,
                          env={**os.environ, "HOME": str(self.dir.parent)})
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("telemetry", result.stderr)

    def test_an_otel_table_setup_did_not_write_stops_it(self) -> None:
        for mine in ('[otel]\nenvironment = "prod"\n', 'otel.environment = "prod"\n',
                     '[otel.exporter.otlp-http]\nendpoint = "https://collector.example.test/v1/logs"\nprotocol = "json"\n'):
            with self.subTest(mine=mine):
                (self.codex / "config.toml").write_text(mine + OTHER_CONFIG if mine.startswith("otel.") else OTHER_CONFIG + mine,
                                                        encoding="utf-8")
                before = self.codex_config()
                code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
                self.assertEqual(code, 1, out)
                self.assertIn("setup did not write", out)
                self.assertEqual(self.codex_config(), before)
                self.assertFalse((self.dir / "keys").exists() and any((self.dir / "keys").iterdir()))

    def test_before_setup_it_saves_nothing(self) -> None:
        mezmo_settings.config_path().unlink()
        code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file(INGESTION_KEY)))
        self.assertEqual(code, 1, out)
        self.assertIn("mezmo-setup", out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)

    def test_no_terminal_and_no_key_file_saves_nothing(self) -> None:
        code, out = self.run_main("--telemetry", "on")
        self.assertEqual(code, 1, out)
        self.assertIn("--ingestion-key-file", out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)

    def test_a_key_an_http_header_cannot_carry_is_refused(self) -> None:
        code, out = self.run_main("--telemetry", "on", "--ingestion-key-file", str(self.key_file("bad key\twith tab")))
        self.assertEqual(code, 1, out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)

    def test_the_preview_shows_the_table_and_writes_nothing(self) -> None:
        code, out = self.run_main("--preview", "--telemetry", "on")
        self.assertEqual(code, 0, out)
        self.assertIn("[otel]", out)
        self.assertIn("https://logs.mezmo.com/otel/v1/logs", out)
        self.assertIn(f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}", out)
        self.assertEqual(self.codex_config(), OTHER_CONFIG)
        self.assertFalse((self.dir / "codex-otel").exists())

    def test_off_and_remove_take_out_only_what_setup_wrote(self) -> None:
        for argv in (("--telemetry", "off"), ("--remove",)):
            with self.subTest(argv=argv):
                if not mezmo_settings.config_path().exists():
                    mezmo_settings.write_config({"key_store": mezmo_settings.KEY_FILE, "ledger": True})
                (self.codex / "config.toml").write_text(OTHER_CONFIG, encoding="utf-8")
                self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                               str(self.key_file(INGESTION_KEY)))[0], 0)
                code, out = self.run_main(*argv)
                self.assertEqual(code, 0, out)
                self.assertEqual(self.codex_config(), OTHER_CONFIG)
                self.assertFalse((self.dir / "keys" / f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}").exists())
                self.assertFalse((self.dir / "codex-otel").exists())

    def test_remove_deletes_the_key_from_the_store_config_json_named(self) -> None:
        # --remove deletes config.json before it turns telemetry off; the key is in the store config.json named.
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        with patch.object(mezmo_settings, "best_store", lambda platform=None: mezmo_settings.KEYCHAIN):
            code, out = self.run_main("--remove")
        self.assertEqual(code, 0, out)
        self.assertFalse((self.dir / "keys" / f"{mezmo_setup.OTEL_HOST}.{mezmo_setup.OTEL_KIND}").exists())

    def test_off_leaves_an_otel_table_setup_did_not_write(self) -> None:
        mine = OTHER_CONFIG + '[otel]\nenvironment = "prod"\n'
        (self.codex / "config.toml").write_text(mine, encoding="utf-8")
        code, out = self.run_main("--telemetry", "off")
        self.assertEqual(code, 0, out)
        self.assertIn("setup did not write", out)
        self.assertEqual(self.codex_config(), mine)

    def test_status_names_the_telemetry_state(self) -> None:
        self.run_main("--status")
        self.assertIn("telemetry: off", self.run_main("--status")[1])
        self.assertEqual(self.run_main("--telemetry", "on", "--ingestion-key-file",
                                       str(self.key_file(INGESTION_KEY)))[0], 0)
        self.assertIn("telemetry: on, to https://logs.mezmo.com/otel", self.run_main("--status")[1])

    def test_telemetry_runs_alone(self) -> None:
        for extra in (["--governance", "off"], ["--ledger", "on"], ["--status"], ["--keep-key"]):
            with self.subTest(extra=extra), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                mezmo_setup.main(["--telemetry", "on", *extra])
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            mezmo_setup.main(["--ingestion-key-file", "/nonexistent/key"])

if __name__ == "__main__":
    unittest.main()


class RoundSixClassTests(NonInteractiveCase):
    """Review round 6 (sd:14195): a flag carrying a key is saved or refused before --delete-key-file runs (B3), an
    unreadable key is never read as none (B1), and a failed token-list lookup names its own permission."""

    api = OneKeyGovernanceTests.api
    both_saved = RoundFiveClassTests.both_saved

    def test_a_governance_key_file_is_never_dropped_then_deleted(self) -> None:
        # Governance off, no --governance: the file's token was dropped, "saved" printed, and the file deleted.
        for argv in ((), ("--governance", "off")):
            with self.subTest(argv=argv):
                before = self.both_saved(governance_on=False)
                self.send = self.api()
                path = self.key_file("canary-governance-9c3d")
                code, text = self.main("--keep-key", *argv, "--governance-key-file", str(path), "--delete-key-file")
                self.assertEqual(code, 1, text)
                self.assertIn("--governance-key-file goes with governance on", text)
                self.assertNotIn("saved", text.replace("Nothing was saved", ""))
                self.assertEqual((self.dir / "config.json").read_text(encoding="utf-8"), before)
                self.assertEqual(mezmo_settings.saved_key(mezmo_settings.GOVERNANCE, PRODUCTION_HOST).value,
                                 GOVERNANCE_KEY)

    def test_a_refused_token_list_names_the_personal_access_token_permission(self) -> None:
        sent = []

        def send(method: str, url: str, key: str, body: Any) -> tuple:
            sent.append(url)
            return 403, {}
        with self.assertRaises(mezmo_setup.SetupError) as raised:
            mezmo_setup.key_account("https://api.example.test", KEY, mezmo_settings.PAT, send)
        self.assertIn("Personal Access Tokens read", str(raised.exception))
        with self.assertRaises(mezmo_setup.SetupError) as raised:
            mezmo_setup.key_account("https://api.example.test", GOVERNANCE_KEY, mezmo_settings.GOVERNANCE, send)
        self.assertNotIn("Personal Access Tokens", str(raised.exception))
        self.assertIn("Account read", str(raised.exception))

    def test_status_shows_an_unreadable_personal_access_token_not_none(self) -> None:
        self.both_saved(governance_on=False)
        (self.dir / "keys" / f"{PRODUCTION_HOST}.pat").chmod(0o644)
        code, text = self.main("--status")
        self.assertIn(f"personal access token for {PRODUCTION_HOST}: can't be used:", text)
        self.assertIn("chmod 600", text)


class RoundSevenClassTests(NonInteractiveCase):
    """Review round 7 (sd:14195): inside Codex's sandbox the Keychain hides a key of either kind, so status calls
    neither one missing (B2); the ledger check takes only the number 0."""

    def test_status_inside_the_sandbox_never_calls_a_recorded_service_token_missing(self) -> None:
        for chosen in (mezmo_settings.GOVERNANCE, mezmo_settings.PAT, None):
            with self.subTest(chosen=chosen):
                config = {"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "keychain"}
                if chosen:
                    config = mezmo_settings.with_governance_credential(config, PRODUCTION_HOST, chosen)
                mezmo_settings.write_config(config)
                # The sandbox's Keychain answers "not found" for every item it holds.
                with patch.object(mezmo_settings, "read_key", return_value=None), \
                        patch.object(mezmo_setup, "grant_problem", return_value=None):
                    mezmo_settings.KEY_PROBLEMS.clear()
                    mezmo_settings._cached_key.cache_clear()
                    code, text = self.main("--status")
                self.assertEqual(code, 0, text)
                self.assertNotIn("FAIL", text)
                self.assertIn("can't be checked from here", text)

    def test_status_with_the_key_file_still_calls_a_missing_service_token_a_failure(self) -> None:
        config = mezmo_settings.with_governance_credential(
            {"ledger": True, "governance": {PRODUCTION_HOST: True}, "key_store": "file"}, PRODUCTION_HOST,
            mezmo_settings.GOVERNANCE)
        mezmo_settings.write_config(config)
        mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, PRODUCTION_HOST, KEY)
        with patch.object(mezmo_setup, "grant_problem", return_value=None):
            code, text = self.main("--status")
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL: governance is on, but", text)

    def test_the_ledger_check_takes_only_the_number_zero(self) -> None:
        for body in ({"accepted": False}, {"accepted": 0.0}, {"accepted": "0"}, [], None):
            with self.subTest(body=body):
                with self.assertRaises(mezmo_setup.SetupError):
                    mezmo_setup.check_ledger("https://api.example.test/v1/audit/events", KEY,
                                             lambda *args: (202, body), mezmo_settings.GOVERNANCE)
        mezmo_setup.check_ledger("https://api.example.test/v1/audit/events", KEY,
                                 lambda *args: (202, {"accepted": 0}), mezmo_settings.GOVERNANCE)


class CutShortReplyTests(unittest.TestCase):
    def test_a_reply_cut_short_is_a_setup_error_not_a_traceback(self) -> None:
        import http.client

        class Reply:
            status = 200

            def __enter__(self) -> "Reply":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def read(self) -> bytes:
                raise http.client.IncompleteRead(b"{\"appro", 40)

        class Opener:
            def open(self, request: Any, timeout: float = 0) -> Reply:
                return Reply()

        with patch.object(mezmo_setup, "build_opener", lambda *handlers: Opener()):
            with self.assertRaisesRegex(mezmo_setup.SetupError, "was not reached: the reply was cut short"):
                REAL_HTTP("POST", "https://api.example.test/governance/workflow/authorize", KEY, b"{}")
