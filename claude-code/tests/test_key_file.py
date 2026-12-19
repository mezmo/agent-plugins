"""Private token handoff: synthetic values only, no real Claude or HTTP calls."""
import contextlib
import io
import json
import os
import pathlib
import shlex
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import claude_code_otel as otel
import governance_hook as hook
import mezmo_check as check
import mezmo_common as mc
import mezmo_settings as ms
import mezmo_setup as setup
import setup_notice
from test_mezmo_check import FakeTransport


class FakeSend:
    """Mezmo's answer to setup's check, recording each request; error raises instead."""

    def __init__(self, status=202, body='{"accepted": 0}', error=None):
        self.status, self.body, self.error, self.calls = status, body, error, []

    def __call__(self, method, url, headers, body=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": dict(headers)})
        if self.error:
            raise self.error
        # Mezmo's auth API, asked which account a personal access token is.
        if method == "GET" and url.endswith("/v3/auth/token"):
            return 200, '{"data": [{"account_id": "0123456789abcdef01234567"}]}'
        if method == "GET" and url.endswith("/v3/auth/account"):
            return 200, '{"data": [{"account": "a1", "company": "A1 Co"}]}'
        if method == "GET" and "/v3/auth/account/" in url:
            return 200, '{"data": {"account": "a1", "company": "A1 Co"}}'
        return self.status, self.body

KEY = "synthetic-only-token-0123456789"


class KeyFileTests(unittest.TestCase):
    def setUp(self):
        # Named as create-key-file names its folder: --delete-key-file deletes a file only there.
        self.tmp = tempfile.TemporaryDirectory(prefix="mezmo-key-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.path = self.root / "key"
        self.settings = self.root / "settings.json"
        self.write_key()

    def write_key(self, content=KEY):
        self.path.write_text(content)
        self.path.chmod(0o600)

    def capture(self, call):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = call()
        self.assertNotIn(KEY, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def args(self):
        return ["--key-file", str(self.path), "--delete-key-file"]

    def test_create_and_delete_helper(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(mc.key_file_main(["create-key-file"]), 0)
        path = pathlib.Path(out.getvalue().strip())
        try:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(path.read_bytes(), b"")
            self.assertEqual(mc.key_file_main(["delete-key-file", str(path)]), 0)
            self.assertFalse(path.exists())
            self.assertFalse(path.parent.exists())
        finally:
            if path.exists():
                mc.delete_key_file(path)

    def test_windows_refuses_before_a_token_is_written(self):
        # The helpers rely on POSIX-only calls; refuse at create so no token file is left behind.
        with patch.object(mc.os, "name", "nt"):
            code, out, err = self.capture(lambda: mc.key_file_main(["create-key-file"]))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("macOS or Linux", err)
            with self.assertRaisesRegex(ValueError, "macOS or Linux"):
                mc.read_key_file(self.path)

    def test_read_keeps_file_unless_cleanup_requested(self):
        self.write_key(KEY + "\n")
        self.assertEqual(mc.read_key_file(self.path), KEY)
        self.assertTrue(self.path.exists())

    def test_rejects_shared_file_and_directory(self):
        # A folder others can write, where they could swap the file; or a file others can read.
        for target, mode in [(self.path, 0o644), (self.root, 0o775), (self.root, 0o757)]:
            with self.subTest(target=target):
                original = target.stat().st_mode & 0o777
                target.chmod(mode)
                try:
                    with self.assertRaises(ValueError):
                        mc.read_key_file(self.path)
                finally:
                    target.chmod(original)

    def test_takes_a_private_file_in_a_folder_only_this_user_writes_such_as_home(self):
        original = self.root.stat().st_mode & 0o777
        self.root.chmod(0o755)
        try:
            self.assertTrue(mc.read_key_file(self.path))
        finally:
            self.root.chmod(original)

    def test_reads_the_token_from_the_first_clipboard_tool_that_answers(self):
        calls = []

        def run(command, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(command[0])
            # wl-paste fails outside Wayland; xclip answers.
            return subprocess.CompletedProcess(command, 1 if command[0] == "wl-paste" else 0, b"sta_token\n", b"")

        which = lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "xclip") else None  # noqa: E731
        self.assertEqual(mc.read_clipboard(run=run, which=which), "sta_token")
        self.assertEqual(calls, ["wl-paste", "xclip"])

    def test_a_tool_that_hangs_or_fails_is_passed_over_and_said_so(self):
        def run(command, **kwargs):  # type: ignore[no-untyped-def]
            raise subprocess.TimeoutExpired(command, 10)

        with self.assertRaises(ValueError) as raised:
            mc.read_clipboard(run=run, which=lambda name: name)
        self.assertIn("No clipboard tool answered", str(raised.exception))

    def test_managed_from_the_clipboard_never_prints_the_key(self):
        import claude_code_otel
        with patch.object(mc, "read_clipboard", return_value=KEY):
            code, out, err = self.capture(lambda: claude_code_otel.main(["managed", "--from-clipboard"]))
        self.assertNotEqual(code, 0)
        self.assertIn("--output is required", out + err)
        self.assertNotIn(KEY, out + err)

    def test_a_quoted_home_path_is_expanded(self):
        with patch.dict(os.environ, {"HOME": str(self.root)}):
            self.assertEqual(mc.key_file_path("~/key"), self.path)
            self.assertEqual(setup._parser().parse_args(
                ["save-key", "--kind", "pat", "--key-file", "~/key"]).key_file, self.path)

    def test_an_unknown_users_home_is_a_message_not_a_traceback(self):
        import argparse
        with self.assertRaises(argparse.ArgumentTypeError):
            mc.key_file_path("~no-such-user-19b0c90f/key")

    def test_macos_reads_its_own_pbpaste_never_one_earlier_on_path(self):
        self.assertEqual(mc.CLIPBOARD_READERS[0], ("/usr/bin/pbpaste",))
        self.assertNotIn(("pbpaste",), mc.CLIPBOARD_READERS)

    def test_a_clipboard_without_a_token_is_refused_without_quoting_it(self):
        which = lambda name: name if name == "/usr/bin/pbpaste" else None  # noqa: E731
        for held, said in ((b"", "is empty"), (b"! pbpaste > /tmp/key", "doesn't hold a token"),
                           (b"sta_a\nsta_b", "doesn't hold a token"), (b"x" * 20000, "too much"),
                           (b"\xff\xfe", "doesn't hold a token")):
            with self.subTest(held=held[:20]):
                run = lambda command, **kwargs: subprocess.CompletedProcess(command, 0, held, b"")  # noqa: E731
                with self.assertRaises(ValueError) as raised:
                    mc.read_clipboard(run=run, which=which)
                self.assertIn(said, str(raised.exception))
                self.assertNotIn("pbpaste >", str(raised.exception))
        with self.assertRaises(ValueError) as raised:
            mc.read_clipboard(run=run, which=lambda name: None)
        self.assertIn("No clipboard tool was found", str(raised.exception))

    def test_save_key_takes_the_token_from_the_clipboard(self):
        home = self.root / "home"
        home.mkdir()
        token = "sts_" + "0123456789abcdef" * 2 + "01234567"
        # No managed settings of this machine's: only the test's own files count.
        with patch.dict(os.environ, {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"), "MEZMO_ACCOUNT": ""}), \
                patch.object(ms, "best_store", return_value=ms.KEY_FILE), patch.object(mc, "read_clipboard", return_value=token), \
                patch.object(setup_notice, "managed_dir", lambda: home / "managed"):
            code, out, err = self.capture(lambda: setup.main(
                ["save-key", "--kind", ms.GOVERNANCE, "--from-clipboard", "--mcp-url", "https://mcp.example.test/mcp"],
                # Governance's status lookup, then the ledger, which a service token alone runs too (sd:14195).
                send=lambda method, url, *rest: (202, '{"accepted": 0}') if method == "POST" else (404, "{}"),
                cwd=home))
            saved = ms.saved_key(ms.GOVERNANCE, "api.example.test").value
        self.assertEqual(code, 0, err)
        self.assertEqual(saved, token)
        self.assertNotIn(token, out + err)

    def test_the_telemetry_scripts_take_the_key_from_the_clipboard(self):
        import argparse
        parser = argparse.ArgumentParser()
        mc.add_key_arguments(parser, "key")
        ingestion = "0123456789abcdef" * 2
        with patch.object(mc, "read_clipboard", return_value=ingestion):
            self.assertEqual(mc.key_argument(parser.parse_args(["--from-clipboard"])), ingestion)
        # Anything else is refused before it's written or sent, and never quoted.
        for held in ("hunter2-my-password", "0123456789abcdef", "sta_" + "a" * 40, "sts_" + "a" * 40):
            with self.subTest(held=held[:8]), patch.object(mc, "read_clipboard", return_value=held):
                with self.assertRaises(ValueError) as raised:
                    mc.key_argument(parser.parse_args(["--from-clipboard"]))
                self.assertNotIn(held, str(raised.exception))

    def test_rejects_wrong_owner(self):
        with patch.object(mc.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaises(ValueError):
                mc.read_key_file(self.path)

    def test_rejects_symlinks_hardlinks_and_nonregular_files(self):
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaises(ValueError):
            mc.read_key_file(link)
        with self.assertRaises((OSError, ValueError)):
            mc.delete_key_file(link)
        self.assertEqual(self.path.read_text(), KEY)
        link.unlink()
        os.link(self.path, link)
        with self.assertRaises(ValueError):
            mc.read_key_file(link)
        link.unlink()
        link.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            mc.read_key_file(link)

    def test_rejects_parent_symlink(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            mc.read_key_file(alias / "key")

    def test_rejects_empty_multiline_large_and_invalid_utf8_without_echo(self):
        for raw in [b"", (KEY + "\nother").encode(), b"x" * 16385, b"\xff"]:
            self.path.write_bytes(raw)
            with self.assertRaises(ValueError) as caught:
                mc.read_key_file(self.path)
            self.assertNotIn(KEY, str(caught.exception))

    def save(self, kind, send, mcp_url="https://mcp.example.test/mcp"):
        home = self.root / "home"
        home.mkdir(exist_ok=True)
        with patch.dict(os.environ, {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"), "MEZMO_ACCOUNT": ""}), \
                patch.object(ms, "best_store", return_value=ms.KEY_FILE):
            result = self.capture(lambda: setup.main(["save-key", "--kind", kind, *self.args(), "--mcp-url", mcp_url],
                                                     send=send, cwd=home))
            saved = ms.saved_key(kind, ms.api_host(mcp_url)).value
        return result, saved

    def test_save_key_checks_saves_and_cleans_up(self):
        for kind, ok, rejected, where in (
            (ms.PAT, (202, '{"accepted": 0}'), (401, "{}"), "User Preferences > Access Tokens"),
            (ms.GOVERNANCE, (404, "{}"), (401, "{}"), "Organization > API Keys"),
        ):
            with self.subTest(kind=kind):
                # save-key takes only a token of its kind's shape: sta_ or sts_, then 40 hex digits.
                token = ("sta_" if kind == ms.PAT else "sts_") + "0123456789abcdef" * 2 + "01234567"
                self.write_key(token)
                send = FakeSend(*ok)
                (code, out, err), saved = self.save(kind, send)
                self.assertEqual(code, 0, err)
                self.assertEqual(saved, token)
                self.assertNotIn(token, out + err)
                self.assertFalse(self.path.exists())
                self.assertTrue(send.calls[0]["url"].startswith("https://api.example.test/"))
                self.write_key(token)
                (code, out, err), _ = self.save(kind, FakeSend(*rejected), mcp_url="https://mcp.use.dev.mezmo.it/mcp")
                self.assertEqual(code, 1)
                self.assertIn(where, out)
                self.assertFalse(self.path.exists())

    def test_old_runtime_cleans_file_without_reading_or_sending_token(self):
        send = FakeSend()
        with patch.object(mc, "read_key_file", side_effect=ValueError("read token")):
            (code, _, _), _ = self.save(ms.PAT, send)
        self.assertEqual(code, 1)
        self.assertEqual(send.calls, [])
        self.assertFalse(self.path.exists())

    def test_telemetry_and_endpoint_check_file_cleanup(self):
        code, _, err = self.capture(lambda: otel.main(
            ["--settings-file", str(self.settings), "configure", *self.args(), "--no-logs", "--no-metrics"], environ={}))
        self.assertEqual(code, 0, err)
        self.assertFalse(self.path.exists())
        self.write_key()
        transport = FakeTransport()
        code, _, err = self.capture(lambda: check.main(
            [*self.args(), "--signals", "traces", "--check-only"], environ={}, send=transport))
        self.assertEqual(code, 0, err)
        self.assertFalse(self.path.exists())
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(json.loads(transport.calls[0]["body"]), {})

    def test_managed_file_requires_output_and_cleans_on_failure(self):
        for module in [otel]:
            self.write_key()
            code, out, err = self.capture(lambda: module.main(["managed", *self.args()], environ={}))
            self.assertNotEqual(code, 0)
            self.assertIn("--output", err)
            self.assertFalse(self.path.exists())

    def test_managed_output_file_and_cleanup(self):
        for module in [otel]:
            self.write_key()
            target = self.root / (module.__name__ + ".json")
            code, _, err = self.capture(lambda: module.main(
                ["managed", *self.args(), "--output", str(target)], environ={}))
            self.assertEqual(code, 0, err)
            self.assertFalse(self.path.exists())
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_keyfile_governed_payload_contains_no_token(self):
        command = shlex.join(["python3", "mezmo_setup.py", "save-key", "--kind", "pat", *self.args()])
        payload = hook.bash_items({"command": command})
        self.assertNotIn(KEY, json.dumps(payload))
        self.assertIn(str(self.path), json.dumps(payload))

    def test_cleanup_warning_does_not_expose_contents(self):
        self.path.chmod(0o644)
        code, out, err = self.capture(lambda: check.main(
            [*self.args(), "--signals", "traces"], environ={}, send=FakeTransport()))
        self.assertEqual(code, 2)
        self.assertTrue(self.path.exists())
        self.assertIn("couldn't be deleted", err)

    def test_network_failure_cleans_the_private_file(self):
        # A token of the shape save-key takes, so the failure is the network's, not the shape check's.
        self.write_key("sta_" + "0123456789abcdef" * 2 + "01234567")
        send = FakeSend(error=OSError("offline"))
        (code, out, err), saved = self.save(ms.PAT, send)
        self.assertEqual(len(send.calls), 1)
        self.assertIn("offline", out + err)
        self.assertEqual(code, 1)
        self.assertIsNone(saved)
        self.assertFalse(self.path.exists())

    def test_setup_takes_no_key_on_the_command_line(self):
        send = FakeSend()
        with patch.dict(os.environ, {"HOME": str(self.root)}), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit):
            setup.main(["save-key", "--kind", "pat", "--key", KEY, "--key-file", str(self.path)], send=send)
        self.assertEqual(send.calls, [])
        # Parsing did not run an action: the caller still owns cleanup.
        self.assertTrue(self.path.exists())


