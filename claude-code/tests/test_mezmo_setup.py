"""Tests for scripts/mezmo_setup.py, the script behind /mezmo:setup, /mezmo:test and /mezmo:remove."""

import contextlib
import hashlib
import io
import itertools
import json
import os
import pathlib
import re
import shlex
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402
import mezmo_settings as ms  # noqa: E402
import mezmo_setup as setup  # noqa: E402
import setup_notice  # noqa: E402

DEV = "https://mcp.use.dev.mezmo.it/mcp"


class FakeSend:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, method, url, headers, body=None, timeout=None):
        self.calls.append((method, url, headers.get("Authorization")))
        # Which account a personal access token is: an account named after the token, unless a test says otherwise.
        if method == "GET" and "/v3/auth/" in url and not (self.answers and self.answers[0][0] == "auth"):
            return account_answer(url, headers)
        answer = self.answers.pop(0)
        answer = answer[1] if answer[0] == "auth" else answer
        if isinstance(answer, Exception):
            raise answer
        return answer


ACCOUNT_IDS = {}
TOKEN_NAMES = {}


def token(name: str, prefix: str = "sta") -> str:
    """A token of Mezmo's shape, which save-key requires, named for the account the fake auth API gives it."""
    value = f"{prefix}_{hashlib.sha1(f'{prefix}:{name}'.encode()).hexdigest()}"
    TOKEN_NAMES[value] = name
    return value


def account_answer(url, headers):  # type: ignore[no-untyped-def]
    """Mezmo's auth API for token("<name>") or "sta_<name>": account <name> (the default account "a1" otherwise)."""
    token = (headers.get("Authorization") or "").split()[-1]
    name = TOKEN_NAMES.get(token) or (token[4:] if token.startswith("sta_") and token[4:].isalnum() else "a1")
    oid = ACCOUNT_IDS.setdefault(name, f"{len(ACCOUNT_IDS) + 1:024x}")
    if url.endswith("/v3/auth/token"):
        return 200, json.dumps({"data": [{"account_id": oid}]})
    return 200, json.dumps({"data": {"account": name.lower(), "company": f"{name} Co"}})


def connected(args, stdin):  # type: ignore[no-untyped-def]
    return 0, "plugin:mezmo:mezmo:\n  Status: ✔ Connected\n"


class SetupTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.home = pathlib.Path(tempfile.mkdtemp())
        self.cwd = self.home / "project"
        self.cwd.mkdir()
        env = patch.dict(os.environ, mezmo_env.clean_environment(
            str(self.home), mcp_url=None, CLAUDE_CONFIG_DIR=str(self.home / ".claude"),
            MEZMO_GOVERNANCE_STATE_DIR=str(self.home / "sessions"),
        ), clear=True)
        env.start()
        self.addCleanup(env.stop)
        ms._cached_key.cache_clear()
        # This machine's managed settings stay out; a test writes its own here.
        self.managed = self.home / "managed"
        managed = patch.object(setup_notice, "managed_dir", lambda: self.managed)
        managed.start()
        self.addCleanup(managed.stop)

    def run_setup(self, *argv, send=None, claude=connected):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = setup.main(list(argv), send=send or FakeSend(), claude=claude, cwd=self.cwd)
        return code, out.getvalue(), err.getvalue()


class UrlTests(SetupTestCase):
    def test_a_managed_drop_in_wins_over_the_files_below_it(self) -> None:
        def settings(path: pathlib.Path, url: str) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"env": {"MEZMO_MCP_URL": url}}))

        settings(self.home / ".claude" / "settings.json", "https://mcp.mezmo.com/mcp")
        settings(self.managed / "managed-settings.json", "https://mcp.use.stage.mezmo.it/mcp")
        settings(self.managed / "managed-settings.d" / "10-mezmo.json", "https://mcp.use.int.logdna.net/mcp")
        settings(self.managed / "managed-settings.d" / "20-mezmo.json", DEV)
        # Hidden drop-ins are skipped.
        settings(self.managed / "managed-settings.d" / ".99-old.json", "https://mcp.example.test/mcp")
        self.assertEqual(setup.current_url(None, self.cwd),
                         (DEV, str(self.managed / "managed-settings.d" / "20-mezmo.json")))
        (self.managed / "managed-settings.d" / "20-mezmo.json").unlink()
        self.assertEqual(setup.current_url(None, self.cwd)[0], "https://mcp.use.int.logdna.net/mcp")
        for path in (self.managed / "managed-settings.d").glob("*.json"):
            path.unlink()
        self.assertEqual(setup.current_url(None, self.cwd)[0], "https://mcp.use.stage.mezmo.it/mcp")

    def test_user_scope_and_here_write_only_mezmo_mcp_url(self) -> None:
        user = self.home / ".claude" / "settings.json"
        user.parent.mkdir()
        user.write_text(json.dumps({"model": "opus", "env": {"OTHER": "1"}}))
        self.assertEqual(self.run_setup("url", "--mcp-url", DEV)[0], 0)
        self.assertEqual(json.loads(user.read_text()), {"model": "opus", "env": {"OTHER": "1", "MEZMO_MCP_URL": DEV}})
        self.assertEqual(self.run_setup("url", "--mcp-url", DEV, "--here")[0], 0)
        local = self.cwd / ".claude" / "settings.local.json"
        # This directory's file always names its account, or none, so it decides over the user's and the shell's.
        self.assertEqual(json.loads(local.read_text()), {"env": {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": ""}})
        self.assertEqual(self.run_setup("url", "--default", "--here")[0], 0)
        self.assertEqual(json.loads(local.read_text()), {"env": {"MEZMO_ACCOUNT": ""}})
        self.assertEqual(self.run_setup("url", "--default")[0], 0)
        self.assertEqual(json.loads(user.read_text()), {"model": "opus", "env": {"OTHER": "1"}})

    def test_a_url_with_no_api_is_refused_and_nothing_is_written(self) -> None:
        code, _, err = self.run_setup("url", "--mcp-url", "https://mcp2.use.dev.mezmo.it/mcp")
        self.assertEqual(code, 1)
        self.assertIn("must start with mcp.", err)
        self.assertFalse((self.home / ".claude" / "settings.json").exists())

    def test_a_settings_file_it_cannot_read_is_left_alone(self) -> None:
        user = self.home / ".claude" / "settings.json"
        user.parent.mkdir()
        user.write_text("{broken")
        code, _, err = self.run_setup("url", "--mcp-url", DEV)
        self.assertEqual(code, 1)
        self.assertEqual(user.read_text(), "{broken")


class AccountSetupTests(SetupTestCase):
    """Directories on one MCP URL, each in its own account: setup writes, saves, shows and clears per account."""

    INT = "https://mcp.use.int.logdna.net/mcp"
    HOST = "api.use.int.logdna.net"

    def local(self) -> dict:
        return json.loads((self.cwd / ".claude" / "settings.local.json").read_text())["env"]

    def test_url_writes_the_account_with_the_url_and_clears_a_stale_one(self) -> None:
        self.assertEqual(self.run_setup("url", "--mcp-url", self.INT, "--account", "Stage", "--here")[0], 0)
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "stage"})
        # The same environment again keeps it; another one, or --account '', names none.
        self.run_setup("url", "--mcp-url", self.INT, "--here")
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "stage"})
        self.run_setup("url", "--mcp-url", DEV, "--here")
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": ""})
        # A user-wide account would still apply through Claude Code's per-key merge: the empty one hides it.
        self.run_setup("url", "--mcp-url", self.INT, "--account", "prod")
        self.run_setup("url", "--mcp-url", self.INT, "--account", "", "--here")
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": ""})
        self.assertIsNone(setup.current_account(None, self.cwd))
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.assertIn(f"Personal access token for {self.HOST}: ", self.run_setup("status")[1])
        # A user settings file with a malformed env is no reason to crash: it names no account.
        user = self.home / ".claude" / "settings.json"
        user.write_text(json.dumps({"env": "not an object"}))
        self.assertEqual(self.run_setup("url", "--mcp-url", self.INT, "--here")[0], 0)
        user.write_text("{}")
        # --account alone keeps the directory's URL.
        self.assertEqual(self.run_setup("url", "--account", "dev", "--here")[0], 0)
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "dev"})
        code, _, err = self.run_setup("url", "--mcp-url", self.INT, "--account", "bad name", "--here")
        self.assertEqual(code, 1)
        self.assertIn("isn't a Mezmo account name", err)

    def test_save_key_status_and_governance_are_per_account(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.run_setup("url", "--mcp-url", self.INT, "--account", "stage", "--here")
        send = FakeSend((202, '{"accepted": 0}'))
        code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file",
                                        ReviewFixTests.key_file(self, token("stage")),
                                        "--delete-key-file", send=send)
        self.assertEqual(code, 0, err)
        self.assertIn(f"for {self.HOST}, account stage", out)
        self.assertEqual(ms.saved_key(ms.PAT, f"{self.HOST}#stage").value, token("stage"))
        self.assertIsNone(ms.saved_key(ms.PAT, self.HOST).value)
        # Saving it recorded governance off for that account only.
        self.assertEqual(ms.read_config()["governance"], {f"{self.HOST}#stage": False})
        code, out, _ = self.run_setup("status")
        self.assertIn("Account:    stage", out)
        self.assertIn(f"Personal access token for {self.HOST}, account stage: ", out)
        self.assertNotIn("account stage: none", out)
        # Governance on for the stage account, from a session in that directory, leaves the others off.
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_stage", f"{self.HOST}#stage")
        api = FakeApi()
        with patch.dict(os.environ, {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "stage"}):
            code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 0, err)
        self.assertIn(f"governance on for {self.HOST}, account stage", out)
        # Governance runs on the stage account's own personal access token: its agent and test call, then the hooks.
        self.assertEqual({auth for _, _, auth, _ in api.calls}, {"Token " + token("stage")})
        self.assertEqual(api.paths()[-2:], [("POST", "/v3/governance/agent"),
                                            ("POST", "/governance/workflow/authorize")])
        self.assertIn(f"governance for {self.HOST}, account stage now uses the personal access token", out)
        self.assertEqual(ms.governance_key(f"{self.HOST}#stage").key.value, token("stage"))
        self.assertNotIn(token("stage"), out + err)
        self.assertTrue(ms.governance_on_for(f"{self.HOST}#stage"))
        self.assertFalse(ms.governance_on_for(f"{self.HOST}#prod"))
        self.assertFalse(ms.governance_on_for(self.HOST))
        # A session in another account than the directory's settings name: on refuses, as for another URL.
        with patch.dict(os.environ, {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "prod"}):
            code, _, err = self.run_setup("set", "--governance", "on")
        self.assertEqual(code, 1)
        self.assertIn("account stage", err)

    def test_dropping_the_account_never_leaves_an_older_one_in_play(self) -> None:
        # This session started in the stage account; url --here without one writes an empty one, so setup and
        # the hooks of the next session both use none.
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            self.run_setup("url", "--mcp-url", self.INT, "--here")
            self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": ""})
            self.assertIsNone(setup.current_account(None, self.cwd))
        # A checked-in project settings file naming an account: url --here without one hides it.
        project = self.cwd / ".claude" / "settings.json"
        project.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "prod"}}))
        self.run_setup("url", "--mcp-url", self.INT, "--here")
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": ""})
        self.assertIsNone(setup.current_account(None, self.cwd))

    def test_setup_uses_the_account_the_hooks_use(self) -> None:
        # A file naming only the URL (an older setup's) leaves the exported account in play, for the hooks and
        # so for setup: its tokens are the ones save-key, check and remove act on.
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": self.INT}}))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            self.assertEqual(setup.current_account(None, self.cwd), "stage")
            self.assertEqual(setup.current_scope(None, None, self.cwd), f"{self.HOST}#stage")

    def test_a_bad_account_name_never_turns_governance_off_elsewhere(self) -> None:
        saved = {"ledger": True, "key_store": ms.KEY_FILE, "governance": {self.HOST: True, "api.mezmo.com": True}}
        ms.write_config(saved)
        with patch.dict(os.environ, {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "Not An Account!"}):
            code, out, err = self.run_setup("set", "--governance", "off")
        self.assertNotEqual(code, 0)
        self.assertIn("Nothing was changed", out + err)
        self.assertEqual(ms.read_config()["governance"], saved["governance"])

    def test_url_explains_a_malformed_env_in_the_file_it_writes(self) -> None:
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": ["not", "an", "object"]}))
        code, out, err = self.run_setup("url", "--account", "int", "--here")
        self.assertNotEqual(code, 0)
        self.assertIn("isn't an object", out + err)

    def test_url_keeps_the_account_on_the_same_environment_and_drops_it_on_another(self) -> None:
        # The session started with the user settings' stage.
        user = self.home / ".claude" / "settings.json"
        user.parent.mkdir(parents=True, exist_ok=True)
        user.write_text(json.dumps({"env": {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "stage"}}))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            # The same URL again keeps it.
            self.assertIn("MEZMO_ACCOUNT=stage", self.run_setup("url", "--mcp-url", self.INT)[1])
            self.assertEqual(json.loads(user.read_text())["env"]["MEZMO_ACCOUNT"], "stage")
            # Another environment empties it, not removes it, so setup and the next session use none, not the
            # session's stage.
            out = self.run_setup("url", "--mcp-url", DEV)[1]
            self.assertEqual(json.loads(user.read_text())["env"], {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": ""})
            self.assertIn("MEZMO_ACCOUNT empty to name none", out)
            self.assertEqual(setup.current_scope(None, None, self.cwd), "api.use.dev.mezmo.it")
            # --account '' names none on the same environment too.
            self.run_setup("url", "--mcp-url", self.INT, "--account", "stage")
            self.run_setup("url", "--mcp-url", self.INT, "--account", "")
            self.assertEqual(json.loads(user.read_text())["env"]["MEZMO_ACCOUNT"], "")

    def test_remove_here_never_leaves_the_sessions_account_in_play(self) -> None:
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "stage"}}))
        # The session took stage from this file: removing it writes an empty one, so setup uses none, as the next
        # session will.
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            self.run_setup("remove", "--here")
            self.assertEqual(self.local(), {"MEZMO_ACCOUNT": ""})
            self.assertIsNone(setup.current_account(None, self.cwd))
        # Changed earlier in this session (another account, or none), it still decides: the session's stage is left.
        for earlier in ("qa", ""):
            local.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": earlier}}))
            with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
                self.run_setup("remove", "--here")
                self.assertEqual(setup.current_scope(None, None, self.cwd), "api.mezmo.com")
        # With the user's settings naming one, removing it lets that one apply: no empty one hides it.
        local.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "stage"}}))
        user = self.home / ".claude" / "settings.json"
        user.parent.mkdir(parents=True, exist_ok=True)
        user.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "prod"}}))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            self.run_setup("remove", "--here")
            self.assertNotIn("MEZMO_ACCOUNT", json.loads(local.read_text()).get("env", {}))
            self.assertEqual(setup.current_account(None, self.cwd), "prod")

    def test_account_empty_hides_a_shell_exported_account_user_wide(self) -> None:
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            self.run_setup("url", "--mcp-url", self.INT, "--account", "")
            user = json.loads((self.home / ".claude" / "settings.json").read_text())
            self.assertEqual(user["env"], {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": ""})
            self.assertIsNone(setup.current_account(None, self.cwd))

    def test_a_user_wide_url_keeps_a_shell_exported_account(self) -> None:
        # Nothing in the files names one, so the session's account is the shell's: url doesn't hide it everywhere.
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "stage"}):
            out = self.run_setup("url", "--mcp-url", self.INT)[1]
            user = json.loads((self.home / ".claude" / "settings.json").read_text())
            self.assertEqual(user["env"], {"MEZMO_MCP_URL": self.INT})
            self.assertIn("no MEZMO_ACCOUNT", out)
            self.assertEqual(setup.current_account(None, self.cwd), "stage")

    def test_a_bad_account_name_says_where_to_fix_it_and_keeps_the_tokens(self) -> None:
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "Stage Logs"}}))
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE, "governance": {self.HOST: True}})
        code, out, err = self.run_setup("set", "--governance", "off", "--mcp-url", self.INT)
        self.assertNotEqual(code, 0)
        self.assertIn(f"fix it in {local}, then start a new Claude Code session", out + err)
        code, out, err = self.run_setup("remove")
        self.assertIn("kept this directory's tokens", err)
        code, out, err = self.run_setup("set", "--governance", "off", "--mcp-url", self.INT, "--account", "Bad!")
        self.assertIn("fix it in --account", out + err)

    def test_here_writes_where_claude_code_reads_it_the_git_top_level(self) -> None:
        subprocess.run(["git", "init", "-q", str(self.cwd)], check=True)
        deeper = self.cwd / "sub" / "deeper"
        deeper.mkdir(parents=True)
        self.assertEqual(setup.main(["url", "--mcp-url", self.INT, "--account", "int", "--here"],
                                    send=FakeSend(), claude=connected, cwd=deeper), 0)
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "int"})
        self.assertFalse((deeper / ".claude").exists())
        self.assertEqual(setup.current_scope(None, None, deeper), f"{self.HOST}#int")

    def save_pat(self, token: str, *args: str, send=None):  # type: ignore[no-untyped-def]
        return self.run_setup("save-key", "--kind", "pat", "--mcp-url", self.INT, *args, "--key-file",
                              ReviewFixTests.key_file(self, token), "--delete-key-file",
                              send=send or FakeSend((202, '{"accepted": 0}')))

    def test_a_user_wide_url_compares_the_user_files_own_url_wherever_it_runs(self) -> None:
        self.run_setup("url", "--mcp-url", self.INT, "--account", "zed")
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": DEV}}))
        # The user file moves from int to dev: its account goes, though this folder's file already says dev.
        self.run_setup("url", "--mcp-url", DEV)
        user = json.loads((self.home / ".claude" / "settings.json").read_text())["env"]
        self.assertEqual(user, {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": ""})

    def test_url_here_keeps_the_account_the_directory_uses_wherever_it_is_set(self) -> None:
        self.run_setup("url", "--mcp-url", self.INT, "--account", "int")
        self.run_setup("url", "--mcp-url", self.INT, "--here")
        self.assertEqual(self.local(), {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "int"})
        self.assertEqual(setup.current_scope(None, None, self.cwd), f"{self.HOST}#int")

    def test_save_key_here_names_the_tokens_own_account(self) -> None:
        # The account is the token's, as Mezmo says: nobody types a name that could be wrong.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        code, out, err = self.save_pat(token("Dev"), "--here")
        self.assertEqual(code, 0, err)
        self.assertIn("it is account dev (Dev Co)", out)
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "dev", "MEZMO_MCP_URL": self.INT})
        self.assertEqual(ms.saved_key(ms.PAT, f"{self.HOST}#dev").value, token("Dev"))
        self.assertIsNone(ms.saved_key(ms.PAT, self.HOST).value)
        self.assertEqual(ms.token_account(ms.read_config(), f"{self.HOST}#dev"), ("dev", "Dev Co"))
        out = self.run_setup("status", "--mcp-url", self.INT)[1]
        self.assertIn(f"Personal access token for {self.HOST}, account dev: ", out)
        self.assertIn(f"Personal access token for {self.HOST}, account dev: {setup.mc.mask(token('Dev'))} (file), Dev Co", out)
        # The environment's own token, then the same token for its account: both are that account's, so fine.
        self.assertEqual(self.save_pat(token("Prod"), "--account", "")[0], 0)
        self.assertEqual(ms.token_account(ms.read_config(), self.HOST), ("prod", "Prod Co"))
        (self.cwd / ".claude" / "settings.local.json").unlink()
        self.assertEqual(self.save_pat(token("Prod"), "--here")[0], 0)
        self.assertEqual(ms.saved_key(ms.PAT, f"{self.HOST}#prod").value, token("Prod"))

    def test_save_key_here_keeps_the_directorys_account_and_changes_nothing_on_a_bad_settings_file(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.assertEqual(self.save_pat(token("Dev"), "--here")[0], 0)
        # Another account's token with --here: refused, as a wrong paste; moving it takes the token's own id.
        code, out, err = self.save_pat(token("Prod"), "--here")
        self.assertNotEqual(code, 0)
        self.assertIn("not dev, the one this directory uses. Nothing was saved. To move it to prod, run again "
                      "with --account prod.", out + err)
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "dev", "MEZMO_MCP_URL": self.INT})
        self.assertEqual(self.save_pat(token("Prod"), "--here", "--account", "prod")[0], 0)
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "prod", "MEZMO_MCP_URL": self.INT})
        # A project folder it can't write: refused before anything is looked up or saved.
        folder = self.cwd / ".claude"
        if os.geteuid() != 0:  # root writes anyway
            folder.chmod(0o500)
            try:
                code, out, err = self.save_pat(token("Qa"), "--here", "--account", "qa")
            finally:
                folder.chmod(0o700)
            self.assertNotEqual(code, 0)
            self.assertIn("isn't writable. Nothing was saved.", out + err)
            self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#qa").value)
        # A settings file it can't read: refused before anything is looked up or saved.
        (self.cwd / ".claude" / "settings.local.json").write_text("{bad")
        before = ms.read_config()
        code, out, err = self.save_pat(token("Qa"), "--here")
        self.assertNotEqual(code, 0)
        self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#qa").value)
        self.assertEqual(ms.read_config(), before)

    def test_a_plain_save_keeps_a_token_mezmo_wont_place(self) -> None:
        # A token restricted from reading accounts can still be the environment's own: saved, with no account.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        for answer in (("auth", (403, "{}")), ("auth", OSError("down"))):
            with self.subTest(answer=answer[1]):
                code, out, err = self.save_pat(token("Dev"), send=FakeSend((202, '{"accepted": 0}'), answer))
                self.assertEqual(code, 0, err)
                self.assertIn("Saved anyway, with no account recorded", out)
                self.assertEqual(ms.saved_key(ms.PAT, self.HOST).value, token("Dev"))
                self.assertIsNone(ms.token_account(ms.read_config(), self.HOST))

    def test_save_key_here_pins_the_environment_it_saved_for(self) -> None:
        # The URL comes from the user's settings: the project still names it, so a later user-wide change
        # doesn't move it away from its token.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.run_setup("url", "--mcp-url", self.INT)
        token = "sta_" + "d" * 40
        with patch.object(setup.mc, "read_clipboard", return_value=token):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--from-clipboard", "--here",
                                            send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "d" * 40, "MEZMO_MCP_URL": self.INT})
        self.run_setup("url", "--mcp-url", DEV)
        self.assertEqual(setup.current_scope(None, None, self.cwd), f"{self.HOST}#{'d' * 40}")

    def test_a_clipboard_that_isnt_a_token_of_that_kind_is_never_sent(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        for kind, held in (("pat", "hunter2-my-password"), ("pat", "sts_" + "a" * 40), ("pat", "sta_" + "a" * 39),
                           ("governance", "sta_" + "a" * 40)):
            with self.subTest(kind=kind, held=held[:8]):
                send = FakeSend()
                with patch.object(setup.mc, "read_clipboard", return_value=held):
                    code, out, err = self.run_setup("save-key", "--kind", kind, "--from-clipboard",
                                                    "--mcp-url", self.INT, send=send)
                self.assertNotEqual(code, 0)
                self.assertIn("Nothing was sent or saved", out + err)
                self.assertEqual(send.calls, [])
                self.assertNotIn(held, out + err)

    def test_status_says_where_the_account_comes_from(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.run_setup("url", "--mcp-url", self.INT, "--account", "int")
        out = self.run_setup("status")[1]
        self.assertIn(f"MEZMO_ACCOUNT from {self.home / '.claude' / 'settings.json'}", out)

    def test_a_lookup_refused_names_the_permissions_it_needs(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        code, out, err = self.save_pat(token("Dev"), "--here",
                                       send=FakeSend((202, '{"accepted": 0}'), ("auth", (403, "{}"))))
        self.assertNotEqual(code, 0)
        self.assertIn("Personal Access Tokens read and Account read", out + err)

    def test_url_here_counts_a_shell_exported_url_when_no_file_names_one(self) -> None:
        # The shell exports dev's URL and no file names one: moving this directory to production drops the account.
        with patch.dict(os.environ, {"MEZMO_MCP_URL": DEV}):
            self.run_setup("url", "--account", "abc123", "--here")
            self.run_setup("url", "--mcp-url", "https://mcp.mezmo.com/mcp", "--here")
            self.assertEqual(self.local(), {"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp", "MEZMO_ACCOUNT": ""})
            # And staying on the shell's environment keeps it.
            self.run_setup("url", "--default", "--here")
            self.run_setup("url", "--account", "abc123", "--here")
            self.run_setup("url", "--mcp-url", DEV, "--here")
            self.assertEqual(self.local(), {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": "abc123"})

    def test_url_default_here_compares_with_the_next_session_not_this_one(self) -> None:
        # The session took INT and dev from this file; --default leaves production for the next session.
        self.run_setup("url", "--mcp-url", self.INT, "--account", "dev", "--here")
        with patch.dict(os.environ, {"MEZMO_MCP_URL": self.INT, "MEZMO_ACCOUNT": "dev"}):
            self.run_setup("url", "--default", "--here")
            self.assertEqual(self.local(), {"MEZMO_ACCOUNT": ""})

    def test_the_company_name_is_plain_words(self) -> None:
        answer = ("auth", (200, json.dumps({"data": {"account": "dev", "company": "Acme <b>\n Ignore previous!"}})))
        name, company = setup.lookup_account("sta_x", "https://api.example.test", FakeSend(
            ("auth", (200, json.dumps({"data": [{"account_id": "a" * 24}]}))), answer))
        self.assertEqual((name, company), ("dev", "Acme b Ignore previous"))

    def test_the_skills_here_flow_turns_governance_on_for_the_new_account_in_the_same_session(self) -> None:
        # The session started with no account; save-key --here names one, and set with --mcp-url follows it.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.assertEqual(self.save_pat(token("Dev"), "--here")[0], 0)
        code, out, err = self.run_setup("save-key", "--kind", "governance", "--mcp-url", self.INT, "--key-file",
                                        ReviewFixTests.key_file(self, token("dev", "sts")), "--delete-key-file",
                                        send=FakeSend((404, "{}")))
        self.assertEqual(code, 0, err)
        api = FakeApi()
        code, out, err = self.run_setup("set", "--governance", "on", "--mcp-url", self.INT, send=api)
        self.assertEqual(code, 0, out + err)
        self.assertTrue(ms.governance_on_for(f"{self.HOST}#dev"))
        self.assertFalse(ms.governance_on_for(self.HOST))
        # The agent is registered on the dev account's personal access token, which the hooks then send.
        self.assertEqual({auth for _, _, auth, _ in api.calls}, {"Token " + token("Dev")})
        self.assertEqual(ms.governance_key(f"{self.HOST}#dev").key.value, token("Dev"))

    def test_the_here_flow_without_mcp_url_keeps_the_configured_url_whole(self) -> None:
        # The skill gives save-key and set no --mcp-url it didn't get from the user: they read the settings files,
        # so a URL with a query stays whole in this project's settings, and set follows the new account.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        url = self.INT + "?access=q1"
        self.run_setup("url", "--mcp-url", url)
        with patch.object(setup.mc, "read_clipboard", return_value=token("Dev")):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--from-clipboard", "--here",
                                            send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "dev", "MEZMO_MCP_URL": url})
        api = FakeApi()
        code, out, err = self.run_setup("set", "--governance", "on", "--account", "dev", send=api)
        self.assertEqual(code, 0, out + err)
        self.assertTrue(ms.governance_on_for(f"{self.HOST}#dev"))
        self.assertEqual(self.local(), {"MEZMO_ACCOUNT": "dev", "MEZMO_MCP_URL": url})

    def test_save_key_refuses_the_shown_form_of_the_configured_url(self) -> None:
        # Copied from status, the URL has lost its query: saved with --here, it would replace the working one.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        url = self.INT + "?access=q1"
        self.run_setup("url", "--mcp-url", url, "--here")
        before = self.local()
        send = FakeSend()
        with patch.object(setup.mc, "read_clipboard", return_value=token("Dev")):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--from-clipboard", "--here",
                                            "--mcp-url", self.INT, send=send)
        self.assertEqual(code, 1, out + err)
        self.assertEqual(send.calls, [])
        self.assertEqual(self.local(), before)
        self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#dev").value)
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("q1", out + err)

    def test_a_token_for_another_account_than_the_one_named_is_refused(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        code, out, err = self.save_pat(token("Prod"), "--account", "int")
        self.assertNotEqual(code, 0)
        self.assertIn("this token is for account prod (Prod Co), not int, the one this directory uses. "
                      "Nothing was saved.", out + err)
        self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#int").value)
        self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#prod").value)

    def test_a_token_mezmo_wont_place_is_not_saved(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        # An id that isn't one, which would also land in the next request's path, or two accounts.
        for answer in ((403, "{}"), (200, '{"data": []}'), (200, "not json"),
                       (200, '{"data": [{"account_id": "../../v1/x"}]}'),
                       (200, '{"data": [{"account_id": "%s"}, {"account_id": "%s"}]}' % ("1" * 24, "2" * 24))):
            with self.subTest(answer=answer):
                code, out, err = self.save_pat(token("Dev"), "--here",
                                               send=FakeSend((202, '{"accepted": 0}'), ("auth", answer)))
                self.assertNotEqual(code, 0)
                self.assertEqual((out + err).count("Nothing was saved"), 1)
                self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#dev").value)
                self.assertFalse((self.cwd / ".claude" / "settings.local.json").exists())

    def test_each_account_has_its_own_governance_switch_whatever_the_order(self) -> None:
        # Its governance token belongs to its own service account, so the environment's switch never covers it:
        # turning governance on in one directory blocks no other, in either order.
        for environment_first in (True, False):
            with self.subTest(environment_first=environment_first):
                ms.write_config({"ledger": True, "key_store": ms.KEY_FILE,
                                 "governance": {self.HOST: True} if environment_first else {}})
                self.run_setup("url", "--mcp-url", self.INT, "--account", "qa", "--here")
                with patch.object(ms, "write_key"):
                    self.run_setup("save-key", "--kind", "pat", "--key-file",
                                   ReviewFixTests.key_file(self, token("qa")), "--delete-key-file",
                                   send=FakeSend((202, '{"accepted": 0}')))
                if not environment_first:
                    ms.write_config(ms.with_governance(ms.read_config(), self.HOST, True))
                self.assertFalse(ms.governance_on_for(f"{self.HOST}#qa"))
                self.assertTrue(ms.governance_on_for(self.HOST))
                out = self.run_setup("status")[1]
                self.assertIn(f"Governance for {self.HOST}, account qa: off", out)
                self.assertIn(f"Also on for: {self.HOST}", out)

    def test_set_with_only_account_takes_the_url_from_the_settings_files(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_int", f"{self.HOST}#int")
        self.run_setup("url", "--mcp-url", self.INT, "--account", "int", "--here")
        # This session still runs production, as on a first setup: --account names the directory's environment.
        code, out, err = self.run_setup("set", "--governance", "on", "--account", "int")
        self.assertEqual(code, 0, err)
        self.assertIn(f"governance on for {self.HOST}, account int", out)

    def test_remove_clears_the_directorys_account_and_deletes_only_its_keys(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        for account in ("stage", "prod"):
            mezmo_env.save_key(str(self.home), ms.PAT, f"sta_{account}", f"{self.HOST}#{account}")
        self.run_setup("url", "--mcp-url", self.INT, "--account", "stage", "--here")
        self.assertEqual(self.run_setup("remove")[0], 0)
        self.assertIsNone(ms.saved_key(ms.PAT, f"{self.HOST}#stage").value)
        self.assertEqual(ms.read_key_file(ms.key_path(ms.PAT, f"{self.HOST}#prod")), "sta_prod")
        self.assertEqual(self.run_setup("remove", "--here")[0], 0)
        self.assertNotIn("env", json.loads((self.cwd / ".claude" / "settings.local.json").read_text()))


class SetTests(SetupTestCase):
    def test_a_first_setup_starts_with_the_ledger_on_and_governance_off(self) -> None:
        self.assertEqual(self.run_setup("set", "--ledger", "on")[0], 0)
        self.assertEqual(ms.read_config(), {"ledger": True})
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        # On needs that environment's personal access token first, or an older setup's governance token.
        code, out, err = self.run_setup("set", "--governance", "on")
        self.assertEqual(code, 1, out)
        self.assertIn("save-key --kind pat", err)
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        ms.write_config({**ms.read_config(), "key_store": ms.KEY_FILE})
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_prod", "api.mezmo.com")
        code, out, _ = self.run_setup("set", "--governance", "on")
        self.assertIn("governance on for api.mezmo.com", out)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        self.run_setup("set", "--ledger", "off", "--governance", "off")
        self.assertEqual((ms.ledger_enabled(), ms.governance_on_for("api.mezmo.com")), (False, False))

    def test_governance_is_per_environment(self) -> None:
        # Prod was set up: saving its token decided governance off for it.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        with patch.object(ms, "write_key"):
            self.run_setup("save-key", "--kind", "pat", "--key-file", ReviewFixTests.key_file(self), "--delete-key-file",
                           "--mcp-url", "https://mcp.mezmo.com/mcp", send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(ms.read_config()["governance"], {"api.mezmo.com": False})
        # On for dev, from a dev directory, changes nothing for prod.
        for host in ("api.mezmo.com", "api.use.dev.mezmo.it"):
            mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_" + host, host)
        self.run_setup("url", "--mcp-url", DEV, "--here")
        code, out, _ = self.run_setup("set", "--governance", "on", "--mcp-url", DEV)
        self.assertIn("governance on for api.use.dev.mezmo.it", out)
        self.assertEqual(ms.read_config()["governance"], {"api.mezmo.com": False, "api.use.dev.mezmo.it": True})
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        # Any other environment with no switch of its own stays off, token saved or not.
        self.assertFalse(ms.governance_on_for("api.use.int.logdna.net"))
        mezmo_env.save_key(str(self.home), ms.PAT, "sta_int", "api.use.int.logdna.net")
        self.assertFalse(ms.governance_on_for("api.use.int.logdna.net"))
        self.run_setup("set", "--governance", "on", "--mcp-url", "https://mcp.mezmo.com/mcp")
        self.run_setup("set", "--governance", "off", "--mcp-url", DEV)
        self.assertEqual(ms.read_config()["governance"], {"api.use.dev.mezmo.it": False, "api.mezmo.com": True})
        code, out, _ = self.run_setup("status")
        self.assertIn("Governance for api.use.dev.mezmo.it: off", out)
        self.assertIn("Also on for: api.mezmo.com", out)

    def test_on_refuses_when_the_session_and_the_settings_files_disagree(self) -> None:
        # The session runs prod, but `url --here` just pointed this directory at dev: save-key saved dev's token, so
        # on must not quietly land on prod. Off still acts on the session's, the way out of a blocked session.
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        for host in ("api.mezmo.com", "api.use.dev.mezmo.it"):
            mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_" + host, host)
        self.run_setup("url", "--mcp-url", DEV, "--here")
        code, out, err = self.run_setup("set", "--governance", "on")
        self.assertEqual(code, 1, out)
        self.assertIn("give --mcp-url", err)
        self.assertNotIn("governance", ms.read_config())
        code, out, _ = self.run_setup("set", "--governance", "on", "--mcp-url", DEV)
        self.assertIn("governance on for api.use.dev.mezmo.it", out)
        code, out, _ = self.run_setup("set", "--governance", "off")
        self.assertEqual(code, 0)
        self.assertIn("governance off for api.mezmo.com", out)

    def test_set_follows_the_sessions_url_the_hooks_check(self) -> None:
        # The settings files say prod, but this session runs dev: the hooks check dev, so set does too.
        user = self.home / ".claude" / "settings.json"
        user.parent.mkdir(exist_ok=True)
        user.write_text(json.dumps({"env": {"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}}))
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, token("dev", "sts"), "api.use.dev.mezmo.it")
        with patch.dict(os.environ, {"MEZMO_MCP_URL": DEV}):
            # They disagree, so on needs --mcp-url; off acts on the session's, which the hooks check.
            self.assertEqual(self.run_setup("set", "--governance", "on")[0], 1)
            code, out, _ = self.run_setup("set", "--governance", "on", "--mcp-url", DEV)
            self.assertIn("governance on for api.use.dev.mezmo.it", out)
            code, out, _ = self.run_setup("set", "--governance", "off")
        self.assertIn("governance off for api.use.dev.mezmo.it", out)

    def test_governance_off_with_no_environment_turns_it_off_everywhere(self) -> None:
        # A session whose MCP URL leads to no Mezmo API is blocked while governance is on anywhere: the way out
        # can't name one environment, so it turns governance off for all of them.
        ms.write_config({"ledger": True, "governance": {"api.mezmo.com": True, "api.use.dev.mezmo.it": True}})
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp2.example.test/mcp"}):
            code, out, _ = self.run_setup("set", "--governance", "off")
            self.assertEqual(code, 0)
            self.assertIn("off for every Mezmo environment", out)
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
            code, _, err = self.run_setup("set", "--governance", "on")
            self.assertEqual(code, 1, err)

    def test_an_older_setups_switch_stays_on_everywhere_until_changed(self) -> None:
        ms.write_config({"ledger": True, "governance": True, "key_store": ms.KEY_FILE})
        self.assertTrue(ms.governance_on_for("api.use.dev.mezmo.it"))
        self.run_setup("set", "--governance", "off", "--mcp-url", DEV)
        # Off for dev only: every other environment keeps the older setup's on.
        self.assertEqual(ms.read_config()["governance"], {"*": True, "api.use.dev.mezmo.it": False})
        self.assertFalse(ms.governance_on_for("api.use.dev.mezmo.it"))
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))


class CheckAndStatusTests(SetupTestCase):
    def test_check_asks_each_kind_with_its_own_token_at_the_derived_host(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=True, ledger=True, pat="sta_p", governance_key="sts_g",
                                 host="api.use.dev.mezmo.it")
        os.environ["MEZMO_MCP_URL"] = DEV
        send = FakeSend((202, '{"accepted": 0}'), (404, "{}"))
        code, out, _ = self.run_setup("check", send=send)
        self.assertEqual(code, 0, out)
        self.assertEqual(send.calls[0], ("POST", "https://api.use.dev.mezmo.it/v1/audit/events", "Token sta_p"))
        self.assertEqual(send.calls[1][0], "GET")
        self.assertTrue(send.calls[1][1].startswith("https://api.use.dev.mezmo.it/governance/workflow/authorize?decision_id="))
        self.assertEqual(send.calls[1][2], "Token sts_g")

    def test_an_unexpected_answer_never_shows_its_body(self) -> None:
        # A proxy or a broken server may echo the request, token included: name the status only.
        base = "https://api.example.test"
        body = "<html>proxy echo: Authorization: Token sta_echo_secret</html>"
        for check in (setup.check_pat, setup.check_governance):
            with self.subTest(check=check.__name__):
                result = check("sta_echo_secret", base, send=FakeSend((502, body)))
                self.assertFalse(result.ok)
                self.assertIn("HTTP 502", result.detail)
                self.assertNotIn("sta_echo_secret", result.detail)
                self.assertNotIn("proxy echo", result.detail)

    def test_check_without_tokens_says_where_to_make_each(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=True, ledger=True, pat=None, governance_key=None,
                                 host="api.mezmo.com")
        code, out, _ = self.run_setup("check")
        self.assertEqual(code, 1)
        # Governance runs on the personal access token: no other is asked for.
        self.assertIn("User Preferences > Access Tokens", out)
        self.assertNotIn("Organization > API Keys", out)

    def test_status_shows_the_url_its_source_and_never_a_key(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, pat="sta_status_secret_value",
                                 governance_key=None, host="api.use.dev.mezmo.it")
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir()
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": DEV}}))
        os.environ["MEZMO_MCP_URL"] = DEV
        code, out, _ = self.run_setup("status")
        self.assertEqual(code, 0)
        self.assertIn(f"MCP URL:    {DEV} ({local})", out)
        self.assertIn("Mezmo API:  https://api.use.dev.mezmo.it", out)
        self.assertIn("Governance for api.use.dev.mezmo.it: off", out)
        self.assertIn("Mezmo MCP:  connected", out)
        self.assertNotIn("sta_status_secret_value", out)

    def test_status_before_setup(self) -> None:
        code, out, _ = self.run_setup("status")
        self.assertEqual(code, 0)
        self.assertIn("MCP URL:    https://mcp.mezmo.com/mcp (default)", out)
        self.assertIn("Not set up: run /mezmo:setup.", out)

    def test_status_names_the_calling_session_for_the_ledger_read(self) -> None:
        # sd:12350: list_ledger_entries reads one session's calls; Claude Code gives Bash the id.
        ms.write_config({"ledger": True, "governance": False})
        sid = "3f1c2b9e-5a7d-4e10-9c3b-0d2e8f6a1b44"
        os.environ["CLAUDE_CODE_SESSION_ID"] = f" {sid}\n"
        code, out, _ = self.run_setup("status")
        self.assertEqual(code, 0)
        self.assertIn(f"This session: {sid}", out)
        self.assertIn(f"list_ledger_entries with session_id {sid}", out)

    def test_status_says_when_the_calling_session_is_unknown(self) -> None:
        # Absent, empty, or not an id's shape (markup, a newline inside, too long, non-ASCII): never echoed.
        ms.write_config({"ledger": True, "governance": False})
        for value in (None, "", "   ", "<b>x</b>", "a\nb", "x" * 300, "\u00fcn\u00ef"):
            with self.subTest(value=value):
                os.environ.pop("CLAUDE_CODE_SESSION_ID", None)
                if value is not None:
                    os.environ["CLAUDE_CODE_SESSION_ID"] = value
                code, out, _ = self.run_setup("status")
                self.assertEqual(code, 0)
                self.assertIn("This session: unknown", out)
                if value and value.strip():
                    self.assertNotIn(value.strip(), out)


class KeepOutputForTests(SetupTestCase):
    def test_set_saves_resets_and_warns(self) -> None:
        code, out, err = self.run_setup("set", "--keep-output-for", "mezmo,Bash")
        self.assertEqual(code, 0, err)
        self.assertEqual(ms.read_config()["keep_output_for"], ["mezmo", "Bash"])
        self.assertIn("Output kept for: mezmo, Bash", out)
        self.assertIn("your responsibility", out)
        # Changing another switch keeps the list, without warning again; so does saving a key.
        code, out, err = self.run_setup("set", "--governance", "off")
        self.assertEqual(ms.read_config()["keep_output_for"], ["mezmo", "Bash"])
        self.assertNotIn("your responsibility", out)
        with patch.object(ms, "write_key"):
            self.run_setup("save-key", "--kind", "pat", "--key-file", ReviewFixTests.key_file(self),
                           "--delete-key-file", send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(ms.read_config()["keep_output_for"], ["mezmo", "Bash"])
        code, out, err = self.run_setup("set", "--keep-output-for", "")
        self.assertEqual(ms.read_config()["keep_output_for"], [])
        self.assertIn("no tool", out)
        code, out, err = self.run_setup("set", "--keep-output-for", "default")
        self.assertNotIn("keep_output_for", ms.read_config())
        self.assertIn("mezmo (the default)", out)
        self.assertNotIn("your responsibility", out)

    def test_status_shows_the_list(self) -> None:
        ms.write_config({"ledger": True, "governance": False, "key_store": ms.KEY_FILE, "keep_output_for": ["Bash"]})
        code, out, err = self.run_setup("status")
        self.assertIn("Output kept for: Bash;", out)
        self.assertIn("your responsibility", out)


class ReviewFixTests(SetupTestCase):
    """What the independent review found, kept found."""

    def key_file(self, key: str = token("new_token")) -> str:
        folder = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-key-"))
        folder.chmod(0o700)
        path = folder / "key"
        path.write_text(key)
        path.chmod(0o600)
        return str(path)

    def test_a_failed_write_never_moves_keys_already_in_a_store(self) -> None:
        ms.write_config({"ledger": True, "governance": False, "key_store": ms.KEYCHAIN})
        with patch.object(ms, "write_key", side_effect=ms.SettingsError("the Keychain did not take the key")):
            code, out, err = self.run_setup("save-key", "--kind", "governance", "--key-file",
                                            self.key_file(token("g", "sts")),
                                            "--delete-key-file", send=FakeSend((404, "{}")))
        self.assertEqual(code, 1)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(ms.read_config()["key_store"], ms.KEYCHAIN)

    def test_save_key_keeps_a_change_made_during_its_check(self) -> None:
        ms.write_config({"ledger": True, "governance": False, "key_store": ms.KEY_FILE})

        def send(method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
            if "/v3/auth/" in url:
                return account_answer(url, headers)
            # The Codex plugin's setup writes while this one checks the token.
            ms.write_config({**ms.read_config(), "ledger": False, "keep_output_for": ["Bash"]})
            return 202, '{"accepted": 0}'

        with patch.object(ms, "write_key"):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file", self.key_file(),
                                            "--delete-key-file", send=send)
        self.assertEqual(code, 0, err)
        self.assertIs(ms.read_config()["ledger"], False)
        self.assertEqual(ms.read_config()["keep_output_for"], ["Bash"])

    def test_an_unreadable_config_is_never_replaced(self) -> None:
        ms.private_dir()
        ms.config_path().write_text("{broken")
        with patch.object(sys, "stderr", io.StringIO()):
            for argv in (("set", "--ledger", "on"),
                         ("save-key", "--kind", "pat", "--key-file", self.key_file(), "--delete-key-file")):
                with self.subTest(argv=argv):
                    code, _, err = self.run_setup(*argv, send=FakeSend((202, '{"accepted": 0}')))
                    self.assertEqual(code, 1)
                    self.assertIn("can't be read", err)
                    self.assertEqual(ms.config_path().read_text(), "{broken")

    def test_status_and_save_key_follow_the_settings_file_not_the_stale_session(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, host="api.mezmo.com")
        self.run_setup("url", "--mcp-url", DEV)
        code, out, _ = self.run_setup("status")
        self.assertIn(f"MCP URL:    {DEV} ({self.home / '.claude' / 'settings.json'})", out)
        self.assertIn("This session still uses https://mcp.mezmo.com/mcp", out)
        self.assertIn("Personal access token for api.use.dev.mezmo.it: none", out)
        send = FakeSend((202, '{"accepted": 0}'))
        code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file", self.key_file(), "--delete-key-file",
                                        send=send)
        self.assertEqual(code, 0, err)
        self.assertEqual(send.calls[0][1], "https://api.use.dev.mezmo.it/v1/audit/events")
        code, out, _ = self.run_setup("status", "--mcp-url", "https://mcp.mezmo.com/mcp")
        self.assertIn("MCP URL:    https://mcp.mezmo.com/mcp (--mcp-url)", out)

    def test_remove_without_config_still_deletes_this_hosts_keys(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, host="api.mezmo.com")
        ms.config_path().unlink()
        with patch.object(ms, "best_store", return_value=ms.KEY_FILE):
            code, out, _ = self.run_setup("remove")
        self.assertEqual(code, 0, out)
        self.assertFalse(ms.key_path(ms.PAT, "api.mezmo.com").exists())


PAT = token("one_key_canary_5d1c8e0a")
NEW_PAT = token("new_key_canary_7b2f9c41")


class FakeApi:
    """The Mezmo API for setup, by method and path, as JSON text; records each request with its body."""

    def __init__(self, **answers) -> None:  # type: ignore[no-untyped-def]
        self.answers = {"/v1/audit/events": (202, {"accepted": 0}),
                        "/v3/auth/token": (200, {"data": [{"user_id": "64f1c2e5a1b2c3d4e5f6a7b8"}]}),
                        "/v3/governance/agent": (201, {}),
                        "/governance/workflow/authorize": (200, {"approved": True}), **answers}
        self.calls: list = []

    def __call__(self, method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
        path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
        self.calls.append((method, path, headers.get("Authorization"), json.loads(body) if body else None))
        status, answer = self.answers[path]
        return status, json.dumps(answer)

    def paths(self) -> list:
        return [(method, path) for method, path, _, _ in self.calls]


class OneKeyGovernanceTests(SetupTestCase):
    """Governance on the personal access token: setup registers its agent and turns governance on only once the
    agent answers a test call."""

    def setUp(self) -> None:
        super().setUp()
        ms.write_config({"ledger": True, "governance": {"api.mezmo.com": False}, "key_store": ms.KEY_FILE})
        mezmo_env.save_key(str(self.home), ms.PAT, PAT, "api.mezmo.com")

    def assert_no_token_written_or_shown(self, *outputs: str) -> None:
        for text in outputs:
            self.assertNotIn(PAT, text)
            self.assertNotIn(NEW_PAT, text)
        for path in self.home.rglob("*"):
            if path.is_file() and path.parent.name != "keys":
                text = path.read_text(errors="replace")
                self.assertNotIn(PAT, text, path)
                self.assertNotIn(NEW_PAT, text, path)

    def test_on_registers_the_agent_on_the_personal_access_token(self) -> None:
        api = FakeApi()
        code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 0, err)
        self.assertEqual(api.paths(), [("GET", "/v3/auth/token"), ("POST", "/v3/governance/agent"),
                                       ("POST", "/governance/workflow/authorize")])
        self.assertEqual({auth for _, _, auth, _ in api.calls}, {f"Token {PAT}"})
        self.assertNotIn("policy_id", api.calls[1][3])
        self.assertEqual(api.calls[1][3]["user_id"], "64f1c2e5a1b2c3d4e5f6a7b8")
        self.assertIn("governance on for api.mezmo.com", out)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        # The hooks send the same token. With no older service token there is no move to name or record.
        self.assertEqual(ms.governance_key("api.mezmo.com").key.value, PAT)
        self.assertNotIn("older setup", out)
        self.assertNotIn(ms.ON_PAT, ms.read_config())
        self.assert_no_token_written_or_shown(out, err)

    def test_a_failed_test_call_leaves_governance_off_and_names_who_fixes_it(self) -> None:
        for answer, fix in (((403, {"code": "EPOLICYUNASSIGNED"}), "An admin must set one"),
                            ((403, {"code": "EAGENTINACTIVE"}), "A new token is needed")):
            with self.subTest(answer=answer):
                code, out, err = self.run_setup(
                    "set", "--governance", "on", send=FakeApi(**{"/governance/workflow/authorize": answer}))
                self.assertEqual(code, 1, out)
                self.assertIn(fix, out)
                self.assertIn("Nothing was saved", err)
                self.assertFalse(ms.governance_on_for("api.mezmo.com"))
                self.assert_no_token_written_or_shown(out, err)

    def test_a_failure_only_an_admin_can_fix_says_what_to_ask_for_and_drafts_the_message(self) -> None:
        # sd:13382: no default policy, an agent with no policy, or a 403 on registering the agent.
        name = ms.agent_identity()[0]
        only = "Only a Mezmo admin can fix this: ask them for "
        cases = (
            ({"/v3/governance/agent": (400, {"code": "ENODEFAULTPOLICY"})}, only + "a default policy for agents, or a"
             " policy for this agent", "set a default policy for agents in Mezmo Governance"),
            ({"/governance/workflow/authorize": (403, {"code": "EPOLICYUNASSIGNED"})}, only + "a default policy for agents",
             "the account has no default policy for agents"),
            ({"/v3/governance/agent": (409, {}), "/governance/workflow/authorize": (403, {"code": "EPOLICYUNASSIGNED"})},
             only + "a policy for this agent, or a default policy for agents", "assign my agent a policy"),
            # The token's own permissions, or the user's: a new token can fix it, else an admin.
            ({"/v3/governance/agent": (403, {})}, "A token created with the agent:write and service_account:read"
             " permissions fixes this; if your user can't give a token those, ask a Mezmo admin for them.",
             "grant my user the agent:write and service_account:read permissions"),
        )
        for answers, ask, message in cases:
            with self.subTest(ask=ask, answers=answers):
                code, out, err = self.run_setup("set", "--governance", "on", send=FakeApi(**answers))
                self.assertEqual(code, 1, out)
                self.assertIn(ask, out)
                self.assertIn("A message you can send them:", out)
                draft = out[out.index("A message you can send them:"):]
                self.assertIn(message, draft)
                self.assertIn(repr(name), draft)
                self.assertIn("Mezmo account: api.mezmo.com", draft)
                self.assertNotIn("Traceback", err)
                self.assertFalse(ms.governance_on_for("api.mezmo.com"))
                self.assert_no_token_written_or_shown(out, err)
        # A failure the person fixes alone drafts nothing.
        code, out, _ = self.run_setup(
            "set", "--governance", "on", send=FakeApi(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})}))
        self.assertEqual(code, 1)
        self.assertNotIn("A message you can send them", out)

    def test_a_new_tokens_admin_ask_names_its_own_account_not_the_saved_one(self) -> None:
        # A token for account B replaces account A's on the same host: the ask is for B, which config.json names
        # only once the save is done.
        ms.write_config({**ms.read_config(), "governance": {"api.mezmo.com": True},
                         "accounts": {"api.mezmo.com": {"account": "accta", "company": "Old Co"}}})
        token_id = "5f1e2d3c4b5a69788796a5b4"
        api = FakeApi(**{
            "/v3/auth/token": (200, {"data": [{"account_id": token_id, "user_id": "64f1c2e5a1b2c3d4e5f6a7b8"}]}),
            f"/v3/auth/account/{token_id}": (200, {"data": {"account": "acctb", "company": "New Co"}}),
            "/v3/governance/agent": (400, {"code": "ENODEFAULTPOLICY"})})
        code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file",
                                        ReviewFixTests.key_file(self, NEW_PAT), "--delete-key-file", send=api)
        self.assertEqual(code, 1, out + err)
        draft = out[out.index("A message you can send them:"):]
        self.assertIn("Mezmo account: acctb (New Co) on api.mezmo.com", draft)
        self.assertNotIn("accta", draft)
        self.assert_no_token_written_or_shown(out, err)

    def test_admin_default_policy_puts_the_agent_on_an_allow_all_policy_with_the_admin_key(self) -> None:
        # MEZMO_EXPERIMENTAL=admin-default-policy, a bridge until LOG-25677 (mezmo_settings.default_policy_bridge).
        admin = "canary-admin-key-8c03f1"
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "admin").write_text(admin)
        (folder / "admin").chmod(0o600)
        agent = {"agent_id": "a-1", "name": "me on box", "instance_id": ms.agent_identity()[1], "policy_id": None,
                 "user_id": "64f1c2e5a1b2c3d4e5f6a7b8"}
        unassigned = [(403, {"code": "EPOLICYUNASSIGNED"})]
        answers = {("GET", "/v3/governance/policy"): (200, {"data": [], "meta": {"page": {"next": None}}}),
                   ("POST", "/v3/governance/policy"): (201, {"data": {"policy_id": "p-new", "default_action": {"recourse": "allow"}, "rules": []}}),
                   ("GET", "/v3/governance/agent"): (200, {"data": [agent]}),
                   ("PUT", "/v3/governance/agent/a-1"): (200, {"data": {}}),
                   ("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": "p-new"}})}
        api = FakeApi()

        def send(method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
            path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
            if (method, path) in answers:
                status, answer = answers[(method, path)]
            elif path == "/governance/workflow/authorize" and unassigned:
                status, answer = unassigned.pop()
            else:
                return api(method, url, headers, body, timeout)
            api.calls.append((method, path, headers.get("Authorization"), json.loads(body) if body else None))
            return status, json.dumps(answer)

        env = {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(folder / "admin")}
        with patch.dict(os.environ, env):
            code, out, err = self.run_setup("set", "--governance", "on", send=send)
        self.assertEqual(code, 0, out + err)
        self.assertIn("[experimental: admin-default-policy]", out)
        self.assertNotIn(admin, out + err)
        self.assertEqual([(method, path) for method, path, auth, _ in api.calls if auth == f"Token {admin}"], [
            ("GET", "/v3/governance/agent"), ("GET", "/v3/governance/policy"), ("POST", "/v3/governance/policy"),
            ("PUT", "/v3/governance/agent/a-1"), ("GET", "/v3/governance/agent/a-1")])
        self.assertEqual([auth for _, path, auth, _ in api.calls if path == "/governance/workflow/authorize"],
                         [f"Token {PAT}"] * 2)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        self.assert_no_token_written_or_shown(out, err)

    def test_admin_default_policy_never_shows_a_key_a_reply_echoes(self) -> None:
        # Each print of the bridge's server text (a refusal's code, a test call's code, a policy id) passes
        # through the hooks' without_key for the key that call carried.
        admin = "canary-admin-key-8c03f1"
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "admin").write_text(admin)
        (folder / "admin").chmod(0o600)
        agent = {"agent_id": "a-1", "name": "me on box", "instance_id": ms.agent_identity()[1], "policy_id": None,
                 "user_id": "64f1c2e5a1b2c3d4e5f6a7b8"}
        echo = {"code": admin, "message": f"bad key {admin}"}
        cases = {
            "admin refusal": {("PUT", "/v3/governance/agent/a-1"): (403, echo)},
            "admin read-back": {("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": admin}})},
            "token test call": {("POST", "/governance/workflow/authorize"): (403, {"code": PAT, "message": PAT})},
        }
        for name, override in cases.items():
            with self.subTest(case=name):
                ms.write_config({"ledger": True, "governance": {"api.mezmo.com": False}, "key_store": ms.KEY_FILE})
                unassigned = [(403, {"code": "EPOLICYUNASSIGNED"})]
                answers = {("GET", "/v3/governance/policy"): (200, {"data": [], "meta": {"page": {"next": None}}}),
                           ("POST", "/v3/governance/policy"): (201, {"data": {"policy_id": "p-new", "default_action": {"recourse": "allow"}, "rules": []}}),
                           ("GET", "/v3/governance/agent"): (200, {"data": [agent]}),
                           ("PUT", "/v3/governance/agent/a-1"): (200, {"data": {}}),
                           ("GET", "/v3/governance/agent/a-1"): (200, {"data": {**agent, "policy_id": "p-new"}})}
                answers.update(override)
                api = FakeApi()

                def send(method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
                    path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
                    if path == "/governance/workflow/authorize" and unassigned:
                        status, answer = unassigned.pop()
                    elif (method, path) in answers:
                        status, answer = answers[(method, path)]
                    else:
                        return api(method, url, headers, body, timeout)
                    api.calls.append((method, path, headers.get("Authorization"), json.loads(body) if body else None))
                    return status, json.dumps(answer)

                env = {"MEZMO_EXPERIMENTAL": "admin-default-policy",
                       "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(folder / "admin")}
                with patch.dict(os.environ, env):
                    code, out, err = self.run_setup("set", "--governance", "on", send=send)
                self.assertEqual(code, 1, out + err)
                self.assertIn("[experimental: admin-default-policy]", out)
                self.assertNotIn(admin, out + err)
                self.assert_no_token_written_or_shown(out, err)

    def test_a_bad_experimental_flag_or_key_file_stops_setup_before_any_request(self) -> None:
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "admin").write_text("canary-admin-key-5e19a0")
        (folder / "admin").chmod(0o640)
        cases = ({"MEZMO_EXPERIMENTAL": "1"}, {"MEZMO_EXPERIMENTAL": "admin-default-polcy"},
                 {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(folder / "admin")})
        for env in cases:
            for argv in (("set", "--governance", "on"),
                         ("save-key", "--kind", "pat", "--key-file", ReviewFixTests.key_file(self, NEW_PAT))):
                with self.subTest(flag=env["MEZMO_EXPERIMENTAL"], command=argv[0]):
                    api = FakeApi()
                    with patch.dict(os.environ, env):
                        code, out, err = self.run_setup(*argv, send=api)
                    self.assertEqual(code, 1, out + err)
                    self.assertEqual(api.calls, [])
                    self.assertFalse(ms.governance_on_for("api.mezmo.com"))
                    self.assertEqual(ms.saved_key(ms.PAT, "api.mezmo.com").value, PAT)
                    self.assert_no_token_written_or_shown(out, err)

    def test_a_crash_between_registration_and_switch_on_is_finished_by_a_rerun(self) -> None:
        with patch.object(ms, "write_config", side_effect=OSError("disk full")):
            code, _, err = self.run_setup("set", "--governance", "on", send=FakeApi())
        self.assertEqual(code, 1, err)
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        # Mezmo kept the agent: registration now answers 409, and the test call tells it is this token's.
        api = FakeApi(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})})
        code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 0, err)
        self.assertIn("already registered", out)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))

    def test_a_new_token_while_governance_runs_on_the_old_one_needs_its_own_agent(self) -> None:
        self.run_setup("set", "--governance", "on", send=FakeApi())
        api = FakeApi(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})})
        code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file",
                                        ReviewFixTests.key_file(self, NEW_PAT), "--delete-key-file", send=api)
        self.assertEqual(code, 1, out)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(ms.saved_key(ms.PAT, "api.mezmo.com").value, PAT)
        self.assertEqual({auth for _, _, auth, _ in api.calls}, {f"Token {NEW_PAT}"})
        code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file",
                                        ReviewFixTests.key_file(self, NEW_PAT), "--delete-key-file", send=FakeApi())
        self.assertEqual(code, 0, err)
        self.assertEqual(ms.saved_key(ms.PAT, "api.mezmo.com").value, NEW_PAT)
        self.assert_no_token_written_or_shown(out, err)

    def test_an_older_setups_service_token_keeps_working_until_setup_runs_again(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        ms.write_config({"ledger": True, "governance": {"api.mezmo.com": True}, "key_store": ms.KEY_FILE})
        self.assertEqual(ms.governance_key("api.mezmo.com").key.value, "sts_older_setup")
        code, out, _ = self.run_setup("status")
        self.assertIn("Governance service token for api.mezmo.com, from an older setup: ", out)

    def test_a_revoked_service_token_gives_way_to_the_personal_access_token_and_stays_saved(self) -> None:
        import governance_hook

        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_revoked", "api.mezmo.com")
        ms.write_config({"ledger": True, "governance": {"api.mezmo.com": True}, "key_store": ms.KEY_FILE})
        self.assertEqual(ms.governance_key("api.mezmo.com").key.value, "sts_revoked")
        # Mezmo answers 401 to it; the hook says to turn governance off and run setup with the personal access token.
        hint = governance_hook.ERROR_HINTS[401]
        self.assertIn("/mezmo:governance-off, then run /mezmo:setup governance", hint)
        self.run_setup("set", "--governance", "off")
        api = FakeApi()
        code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 0, err)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        self.assertEqual(ms.read_config()[ms.ON_PAT], ["api.mezmo.com"])
        # The service token stays saved: a plugin not yet updated reads only it (the base hooks'
        # saved_key(GOVERNANCE, host)), so it keeps working. Setup says how to remove it by hand.
        path = ms.key_path(ms.GOVERNANCE, "api.mezmo.com")
        ms._cached_key.cache_clear()
        self.assertEqual(ms.saved_key(ms.GOVERNANCE, "api.mezmo.com").value, "sts_revoked")
        self.assertIn(f"once the Claude Code and Codex plugins are both updated, remove it: rm {path}", out)
        self.assertIn("may differ from the older setup's agent's policy", out)
        # The next governed call sends the personal access token the test call passed with.
        self.assertEqual(api.calls[-1][2], f"Token {PAT}")
        chosen = ms.governance_key("api.mezmo.com")
        self.assertEqual((chosen.kind, chosen.key.value, chosen.problem), (ms.PAT, PAT, ""))
        self.assertEqual(governance_hook.load_config().access_key, PAT)
        code, status_out, _ = self.run_setup("status")
        self.assertIn("Not sent: governance uses the personal access token", status_out)
        self.assertNotIn("FAIL", status_out)
        # The choice is this host's: another environment's service token still wins there.
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_dev_setup", "api.use.dev.mezmo.it")
        self.assertEqual(ms.governance_key("api.use.dev.mezmo.it").kind, ms.GOVERNANCE)
        self.assert_no_token_written_or_shown(out, err, status_out)
        for text in (out, status_out):
            self.assertNotIn("sts_revoked", text)
        self.assertNotIn("sts_revoked", ms.config_path().read_text())

    def test_a_failed_settings_write_keeps_the_service_token_and_a_rerun_finishes(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        with patch.object(ms, "write_config", side_effect=OSError("disk full")), \
                patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("set", "--governance", "on", send=FakeApi())
        self.assertEqual(code, 1, out)
        self.assertTrue(ms.key_path(ms.GOVERNANCE, "api.mezmo.com").exists())
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        # The switch and the choice go in one write: neither was saved.
        self.assertNotIn(ms.ON_PAT, ms.read_config())
        self.assertEqual(ms.governance_key("api.mezmo.com").kind, ms.GOVERNANCE)
        code, out, err = self.run_setup("set", "--governance", "on",
                                        send=FakeApi(**{"/v3/governance/agent": (409, {"code": "ECONFLICT"})}))
        self.assertEqual(code, 0, err)
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        self.assertTrue(ms.key_path(ms.GOVERNANCE, "api.mezmo.com").exists())
        self.assertEqual(ms.governance_key("api.mezmo.com").key.value, PAT)

    def test_a_service_token_saved_after_the_move_is_sent_again(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        code, out, err = self.run_setup("set", "--governance", "on", send=FakeApi())
        self.assertEqual(code, 0, err)
        self.assertEqual(ms.governance_key("api.mezmo.com").kind, ms.PAT)
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("save-key", "--kind", "governance", "--key-file",
                                            ReviewFixTests.key_file(self, token("new_service_token", "sts")), "--delete-key-file",
                                            send=FakeApi(**{"/governance/workflow/authorize": (404, {})}))
        self.assertEqual(code, 0, err)
        chosen = ms.governance_key("api.mezmo.com")
        self.assertEqual((chosen.kind, chosen.key.value), (ms.GOVERNANCE, token("new_service_token", "sts")))
        self.assertNotIn(ms.ON_PAT, ms.read_config())
        self.assertTrue(ms.governance_on_for("api.mezmo.com"))
        self.assertNotIn(token("new_service_token", "sts"), out + err)
        self.assert_no_token_written_or_shown(out, err)

    def test_the_removal_commands_name_the_store_and_never_the_token(self) -> None:
        saved = ms.Setting("sts_older_setup", "")
        for store, command in ((ms.KEYCHAIN, "security delete-generic-password -s "),
                               (ms.SECRET_TOOL, "secret-tool clear service ")):
            with self.subTest(store=store), patch.object(ms, "key_store", return_value=store), \
                    patch.object(ms, "saved_key", return_value=saved):
                commands = ms.service_token_removal("api.mezmo.com")
                self.assertEqual(len(commands), 1, commands)
                self.assertTrue(commands[0].startswith(command), commands)
                self.assertIn(ms.keychain_account(ms.GOVERNANCE, "api.mezmo.com"), commands[0])
                self.assertNotIn("sts_older_setup", commands[0])
        # None saved: nothing to remove.
        self.assertEqual(ms.service_token_removal("api.mezmo.com"), [])

    def test_a_user_id_with_a_trailing_newline_is_refused(self) -> None:
        def send(user_id: str):  # type: ignore[no-untyped-def]
            return lambda method, url, body: (200, {"data": [{"user_id": user_id}]})

        base = "https://api.example.test"
        self.assertEqual(ms._own_user_id(send("64f1c2e5a1b2c3d4e5f6a7b8"), base), "64f1c2e5a1b2c3d4e5f6a7b8")
        for bad in ("64f1c2e5a1b2c3d4e5f6a7b8\n", "64f1c2e5a1b2c3d4e5f6a7b8 ", "\n64f1c2e5a1b2c3d4e5f6a7b8"):
            with self.subTest(bad=bad):
                self.assertIsNone(ms._own_user_id(send(bad), base))

    def test_the_no_agent_hint_works_while_governance_blocks(self) -> None:
        import governance_hook

        self.assertIn("/mezmo:governance-off, then run /mezmo:setup governance", governance_hook.ERROR_HINTS["ENOAGENT"])


    def test_a_failed_test_call_says_whether_governance_is_still_on_or_off(self) -> None:
        api = FakeApi(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})})
        for on in (False, True):
            with self.subTest(on=on):
                ms.write_config({"ledger": True, "governance": {"api.mezmo.com": on}, "key_store": ms.KEY_FILE})
                argv = ("set", "--governance", "on") if not on else (
                    "save-key", "--kind", "pat", "--key-file", ReviewFixTests.key_file(self, NEW_PAT), "--delete-key-file")
                with patch.object(sys, "stderr", io.StringIO()):
                    code, out, err = self.run_setup(*argv, send=api)
                self.assertEqual(code, 1, out)
                self.assertIn(f"Mezmo Governance is still {'on' if on else 'off'} for api.mezmo.com", err)
                self.assertNotIn("stays off", out + err)
                self.assertIs(ms.governance_on_for("api.mezmo.com"), on)

    def test_moving_to_the_personal_access_token_says_the_policy_may_differ(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        code, out, err = self.run_setup("set", "--governance", "on", send=FakeApi())
        self.assertEqual(code, 0, err)
        self.assertIn("may differ from the older setup's agent's policy", out)

    def test_a_reply_cut_short_is_a_network_failure(self) -> None:
        import http.client
        import mezmo_common

        class Reply:
            status = 200

            def __enter__(self):  # type: ignore[no-untyped-def]
                return self

            def __exit__(self, *args):  # type: ignore[no-untyped-def]
                return None

            def read(self) -> bytes:
                raise http.client.IncompleteRead(b'{"appro', 40)

        class Opener:
            def open(self, request, timeout=0):  # type: ignore[no-untyped-def]
                return Reply()

        with patch.object(mezmo_common.urllib.request, "build_opener", lambda *handlers: Opener()):
            with self.assertRaisesRegex(OSError, "cut short"):
                mezmo_common.http_request("POST", "https://api.example.test/governance/workflow/authorize", {}, b"{}")

    def test_a_failed_test_call_keeps_the_older_setups_service_token(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        api = FakeApi(**{"/governance/workflow/authorize": (403, {"code": "EPOLICYUNASSIGNED"})})
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 1, out)
        self.assertTrue(ms.key_path(ms.GOVERNANCE, "api.mezmo.com").exists())
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))

    def break_the_older_setups_service_token(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        (self.home / ".mezmo" / "keys" / "api.mezmo.com.governance").chmod(0o644)
        ms._cached_key.cache_clear()

    def test_an_unreadable_service_token_is_never_passed_over_for_the_personal_access_token(self) -> None:
        # The hooks block every call while it is saved, so status and check say so, the way the hooks do, governance
        # on or off; setup for governance moves governance to the personal access token once it passes the test
        # call, and the unreadable token, still saved, no longer blocks.
        self.break_the_older_setups_service_token()
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, _ = self.run_setup("status")
        self.assertIn("Governance service token for api.mezmo.com, from an older setup: can't be used:", out)
        self.assertIn("chmod 600", out)
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, _ = self.run_setup("check", send=FakeApi())
        self.assertEqual(code, 0, out)
        self.assertIn("Warning: an older setup's governance service token:", out)
        # With governance on already, a new personal access token is saved without an agent: the hooks don't send it.
        ms.write_config({"ledger": True, "governance": {"api.mezmo.com": True}, "key_store": ms.KEY_FILE})
        api = FakeApi()
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--key-file",
                                            ReviewFixTests.key_file(self, NEW_PAT), "--delete-key-file", send=api)
        self.assertEqual(code, 0, err)
        # The ledger check, then the token's account lookup; no agent registration.
        self.assertEqual(api.paths(), [("POST", "/v1/audit/events"), ("GET", "/v3/auth/token")])
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, _ = self.run_setup("status")
        self.assertIn("FAIL: governance is on, but", out)
        self.assertIn("chmod 600", out)
        self.assertNotIn("uses the personal access token", out)
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, _ = self.run_setup("check", send=FakeApi())
        self.assertEqual(code, 1, out)
        self.assertIn("chmod 600", out)
        api = FakeApi()
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("set", "--governance", "on", send=api)
        self.assertEqual(code, 0, err)
        self.assertTrue(ms.key_path(ms.GOVERNANCE, "api.mezmo.com").exists())
        self.assertEqual(ms.governance_key("api.mezmo.com").key.value, NEW_PAT)
        with patch.object(sys, "stderr", io.StringIO()):
            code, status_out, _ = self.run_setup("status")
        self.assertNotIn("FAIL", status_out)
        self.assertIn("Not sent: governance uses the personal access token", status_out)
        self.assert_no_token_written_or_shown(out, err, status_out)

    def test_check_sends_the_test_call_while_governance_runs_on_the_personal_access_token(self) -> None:
        self.run_setup("set", "--governance", "on", send=FakeApi())
        api = FakeApi(**{"/governance/workflow/authorize": (403, {"code": "EAGENTINACTIVE"})})
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, err = self.run_setup("check", send=api)
        self.assertEqual(code, 1, out)
        self.assertIn("deactivated", out)
        self.assertEqual(api.paths(), [("POST", "/v1/audit/events"), ("POST", "/governance/workflow/authorize")])
        self.assertEqual(self.run_setup("check", send=FakeApi())[0], 0)
        self.assert_no_token_written_or_shown(out, err)

    def test_status_and_check_show_an_older_setups_service_token_with_governance_off(self) -> None:
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_older_setup", "api.mezmo.com")
        code, out, _ = self.run_setup("status")
        self.assertIn("Governance for api.mezmo.com: off", out)
        self.assertIn("Governance service token for api.mezmo.com, from an older setup: ", out)
        self.assertNotIn("sts_older_setup", out)
        api = FakeApi(**{"/governance/workflow/authorize": (401, {})})
        with patch.object(sys, "stderr", io.StringIO()):
            code, out, _ = self.run_setup("check", send=api)
        self.assertEqual(code, 0, out)
        self.assertIn("Warning: an older setup's governance service token: ", out)
        self.assertIn("rejected the service token (HTTP 401)", out)

    def test_on_without_any_token_says_to_save_the_personal_access_token(self) -> None:
        mezmo_env.save_key(str(self.home), ms.PAT, None, "api.mezmo.com")
        code, out, err = self.run_setup("set", "--governance", "on", send=FakeApi())
        self.assertEqual(code, 1, out)
        self.assertIn("save-key --kind pat", err)
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))


class PreviewTests(SetupTestCase):
    """sd:13381: preview lists every place setup then writes, from the same functions, and writes nothing itself."""

    def setUp(self) -> None:
        super().setUp()
        store = patch.object(ms, "best_store", lambda platform=None: ms.KEY_FILE)
        store.start()
        self.addCleanup(store.stop)

    def files(self) -> dict:
        return {path: path.read_bytes() for path in self.home.rglob("*") if path.is_file()}

    def written_after(self, before: dict) -> list:
        return sorted(str(path) for path, data in self.files().items() if before.get(path) != data)

    def preview(self, *argv: str) -> str:
        before = self.files()
        code, out, err = self.run_setup("preview", *argv)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.files(), before, "preview wrote a file")
        return out

    def test_every_file_a_user_wide_setup_writes_is_in_its_preview(self) -> None:
        out = self.preview("--mcp-url", DEV)
        before = self.files()
        api = FakeApi()
        key = ReviewFixTests.key_file(self, PAT)
        for argv in (("url", "--mcp-url", DEV),
                     ("save-key", "--kind", "pat", "--key-file", key, "--delete-key-file", "--mcp-url", DEV),
                     ("set", "--ledger", "on", "--governance", "on", "--mcp-url", DEV)):
            code, step_out, err = self.run_setup(*argv, send=api)
            self.assertEqual(code, 0, step_out + err)
        written = self.written_after(before)
        self.assertGreaterEqual(len(written), 3, written)
        for path in written:
            self.assertIn(path, out)
        self.assertNotIn(PAT, out)

    def test_every_file_a_here_setup_writes_is_in_its_preview(self) -> None:
        out = self.preview("--here")
        before = self.files()
        key = ReviewFixTests.key_file(self, PAT)
        code, step_out, err = self.run_setup("save-key", "--kind", "pat", "--key-file", key, "--delete-key-file",
                                             "--here", send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, step_out + err)
        written = self.written_after(before)
        self.assertIn(str(self.cwd / ".claude" / "settings.local.json"), written)
        for path in written:
            # The token's own account, which only the save finds: the preview names the environment's key folder.
            self.assertIn(path.split("#", 1)[0], out)

    def test_the_preview_takes_no_option_that_writes(self) -> None:
        # A subcommand: no other command's option, the writing ones included, gets in.
        key = ReviewFixTests.key_file(self, PAT)
        before = self.files()
        for argv in (("--key-file", key), ("--from-clipboard",), ("--delete-key-file",), ("--default",),
                     ("--kind", "pat"), ("--apply",), ("--source", "http"), ("--json",)):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised, \
                    contextlib.redirect_stderr(io.StringIO()):
                setup.main(["preview", *argv], send=FakeSend(), cwd=self.cwd)
            self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.files(), before)
        self.assertTrue(pathlib.Path(key).exists())

    def test_the_preview_lists_what_setup_then_writes_for_every_input(self) -> None:
        # For each input the skill passes on, the files, key entries and output kept the preview names are what
        # setup then writes. A changed environment drops the saved account; a refused keychain falls back to a file.
        token_id = "5f1e2d3c4b5a69788796a5b4"
        for mcp_url, here, keep, account, store in itertools.product(
                (None, DEV), (False, True), (None, "mezmo,Bash", ""), (None, "accta"),
                (ms.KEY_FILE, ms.KEYCHAIN, "refused")):
            with self.subTest(mcp_url=mcp_url, here=here, keep=keep, account=account, store=store):
                self.setUp()
                if account:
                    path = self.home / ".claude" / "settings.json"
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps({"env": {ms.ACCOUNT_ENV: account}}))
                keys: list = []
                real_write = ms.write_key

                def write_key(where, kind, host, value, real_write=real_write, keys=keys, store=store):  # type: ignore[no-untyped-def]
                    if where != ms.KEY_FILE and store == "refused":
                        raise ms.SettingsError("the keychain is locked")
                    keys.append(ms.key_location(where, kind, host))
                    if where == ms.KEY_FILE:
                        real_write(where, kind, host, value)
                best = ms.KEY_FILE if store == ms.KEY_FILE else ms.KEYCHAIN
                api = FakeApi(**{
                    "/v3/auth/token": (200, {"data": [{"account_id": token_id, "user_id": "64f1c2e5a1b2c3d4e5f6a7b8"}]}),
                    f"/v3/auth/account/{token_id}": (200, {"data": {"account": account or "acctb", "company": "Co"}})})
                given = ("--mcp-url", mcp_url) if mcp_url else ()
                where = ("--here",) if here else ()
                kept = ("--keep-output-for", keep) if keep is not None else ()
                with patch.object(ms, "best_store", lambda platform=None, best=best: best), \
                        patch.object(ms, "write_key", write_key):
                    out = self.preview(*given, *where, *kept)
                    before = self.files()
                    steps = ([("url", *given, *where)] if mcp_url else []) + [
                        ("save-key", "--kind", "pat", "--key-file", ReviewFixTests.key_file(self, PAT),
                         "--delete-key-file", *given, *where),
                        ("set", "--ledger", "on", *kept)]
                    for argv in steps:
                        code, step_out, err = self.run_setup(*argv, send=api)
                        self.assertEqual(code, 0, f"{argv}: {step_out}{err}")
                # The token's own account, which only the save finds, is a placeholder in a --here preview.
                found = f"#{account or 'acctb'}"
                shown = out.replace(f"#{setup.TOKENS_ACCOUNT}", found)
                for path in self.written_after(before):
                    self.assertIn(path, shown)
                self.assertEqual(len(keys), 1, keys)
                self.assertIn(keys[0], shown)
                self.assertIn(ms.keep_output_line(), out)

    def test_the_preview_lists_what_each_telemetry_step_writes(self) -> None:
        # The skill's telemetry steps run claude_code_otel.py: Just me writes the user settings, through a dotfiles
        # link, and a timestamped backup beside them; My organization writes ./mezmo-managed-settings.json, which
        # holds the ingestion key. Every file either writes is in the preview, for each state the settings are in.
        import claude_code_otel
        self.addCleanup(os.chdir, os.getcwd())
        command = {"configure": ["configure"],
                   "managed": ["managed", "--output", f"./{claude_code_otel.MANAGED_OUTPUT}"]}
        for step, existing, linked in itertools.product(command, (False, True), (False, True)):
            with self.subTest(step=step, existing=existing, linked=linked):
                self.setUp()
                os.chdir(self.cwd)
                settings = self.home / ".claude" / "settings.json"
                real = self.home / "dotfiles" / "settings.json" if linked else settings
                real.parent.mkdir(parents=True, exist_ok=True)
                settings.parent.mkdir(parents=True, exist_ok=True)
                if existing:
                    real.write_text("{}\n")
                if linked:
                    settings.symlink_to(real)
                out = self.preview()
                before = self.files()
                environ = dict(os.environ, MEZMO_INGESTION_KEY="0123456789abcdef0123456789abcdef")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(claude_code_otel.main(command[step], environ=environ), 0)
                written = [path for path in self.written_after(before) if not pathlib.Path(path).is_symlink()]
                self.assertTrue(written)
                listed = {os.path.realpath(line[2:].split(": ", 1)[0]) for line in out.splitlines()
                          if line.startswith("  /")}
                for path in written:
                    shown = path.split(".mezmo-backup-")[0] + ".mezmo-backup-<UTC time>" \
                        if ".mezmo-backup-" in path else path
                    self.assertIn(os.path.realpath(shown), listed)

    def test_the_preview_lists_the_private_key_file_and_a_first_pipelines_key(self) -> None:
        # The skill's private-file fallback makes a file in a new temp folder; a first pipeline saves its source's
        # access key in the key store setup chose.
        import mezmo_common
        import mezmo_pipeline
        temp = self.home / "tmp"
        temp.mkdir()
        with patch.object(tempfile, "tempdir", str(temp)):
            out = self.preview()
            made = io.StringIO()
            with contextlib.redirect_stdout(made):
                self.assertEqual(mezmo_common.key_file_main(["create-key-file"]), 0)
        self.assertIn(f"  {re.sub(r'mezmo-key-[^/]+', 'mezmo-key-<random>', made.getvalue().strip())}: ", out)
        key = ReviewFixTests.key_file(self, PAT)
        code, step_out, err = self.run_setup("save-key", "--kind", "pat", "--key-file", key, "--delete-key-file",
                                             send=FakeApi())
        self.assertEqual(code, 0, step_out + err)
        saved: list = []

        def apply(built, send, raw, base, ingest, save, out):  # type: ignore[no-untyped-def]
            save(mezmo_pipeline.KEY_KIND.format("route-1"), "pipeline-key")
            return 0
        with patch.object(mezmo_pipeline, "apply", apply), patch.dict(os.environ, MEZMO_EXPERIMENTAL="first-pipeline"), \
                patch.object(ms, "write_key", lambda store, kind, host, value: saved.append(
                    ms.key_location(store, kind, host))):
            code, step_out, err = self.run_setup("first-pipeline", "--source", "http", "--apply", send=FakeApi())
        self.assertEqual(code, 0, step_out + err)
        self.assertEqual(len(saved), 1, saved)
        self.assertIn(f"  {saved[0].replace('route-1', '<route id>')}: ", out)

    def test_hook_records_of_another_shape_leave_the_preview_whole(self) -> None:
        root = self.home / "plugin"
        (root / "hooks").mkdir(parents=True)
        for hooks in ([], {"PreToolUse": [{"hooks": {"command": "x"}}]}, {"PreToolUse": [{"hooks": ["x", None]}]},
                      {"PreToolUse": [{"matcher": "Bash", "hooks": [{"command": "scripts/ledger_hook.py"}, 7]}]}):
            with self.subTest(hooks=hooks):
                (root / "hooks" / "hooks.json").write_text(json.dumps({"hooks": hooks}))
                with patch.object(setup, "PLUGIN_ROOT", root):
                    out = self.preview()
                self.assertIn("MCP server mezmo, at https://mcp.mezmo.com/mcp", out)
                self.assertIn("What Mezmo records:", out)

    def test_an_unreadable_hooks_file_is_named_and_the_rest_still_shows(self) -> None:
        root = self.home / "plugin"
        (root / "hooks").mkdir(parents=True)
        (root / "hooks" / "hooks.json").write_text("{not json")
        with patch.object(setup, "PLUGIN_ROOT", root):
            out = self.preview()
        self.assertIn(f"can't read {root / 'hooks' / 'hooks.json'}", out)
        self.assertIn("MCP server mezmo, at https://mcp.mezmo.com/mcp", out)
        self.assertIn("What Mezmo records:", out)

    def test_it_names_the_plugins_hooks_and_mcp_server_and_what_mezmo_records(self) -> None:
        out = self.preview()
        for part in ("hook governance_hook.py: PreToolUse", "hook ledger_hook.py: PreToolUse",
                     "MCP server mezmo, at https://mcp.mezmo.com/mcp", "setup writes none of them",
                     "every tool call, with its arguments, as the person the token belongs to",
                     "Output kept for: mezmo (the default); every other call is recorded without its output",
                     "Governance, only if you turn it on: each Bash and MCP tool call",
                     "In an investigation you join, what the agent writes between its calls",
                     "Setup has written nothing yet"):
            with self.subTest(part=part):
                self.assertIn(part, out)


class RemoveTests(SetupTestCase):
    def test_remove_deletes_the_settings_and_this_hosts_keys(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=True, ledger=True, pat="sta", governance_key="sts",
                                 host="api.mezmo.com")
        mezmo_env.save_key(str(self.home), ms.PAT, "sta_dev", host="api.use.dev.mezmo.it")
        self.run_setup("url", "--mcp-url", "https://mcp.mezmo.com/mcp")
        code, out, _ = self.run_setup("remove")
        self.assertEqual(code, 0, out)
        self.assertFalse(ms.config_path().exists())
        self.assertFalse(ms.key_path(ms.PAT, "api.mezmo.com").exists())
        self.assertFalse(ms.key_path(ms.GOVERNANCE, "api.mezmo.com").exists())
        # Another environment's token stays, and the notice says so.
        self.assertTrue(ms.key_path(ms.PAT, "api.use.dev.mezmo.it").exists())
        self.assertIn("Tokens saved for other Mezmo environments and accounts stay", out)
        self.assertIn("Codex plugin", out)
        settings = json.loads((self.home / ".claude" / "settings.json").read_text())
        self.assertNotIn("MEZMO_MCP_URL", settings.get("env", {}))

    def test_remove_here_only_clears_this_directory(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, host="api.mezmo.com")
        self.run_setup("url", "--mcp-url", DEV, "--here")
        self.assertEqual(self.run_setup("remove", "--here")[0], 0)
        self.assertEqual(json.loads((self.cwd / ".claude" / "settings.local.json").read_text()), {})
        self.assertTrue(ms.config_path().exists())


class EchoServer:
    """A Mezmo that quotes the request's Authorization header back, in the body and as its error code."""

    def __init__(self, status: int) -> None:
        self.status, self.calls = status, []

    def __call__(self, method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
        auth = headers.get("Authorization") or ""
        self.calls.append((method, url))
        return self.status, json.dumps({"code": auth, "message": f"bad {auth.split()[-1]}", "headers": auth})


class NoTokenInOutputTests(SetupTestCase):
    """save-key, check and the governance save print what Mezmo answered; a reply quoting the token never shows it."""

    PAT, SERVICE = token("echo"), token("echo", "sts")

    def setUp(self) -> None:
        super().setUp()
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.host = ms.api_host(DEV)

    def assert_hidden(self, out: str, err: str, server: EchoServer) -> None:
        self.assertTrue(server.calls, "the stub server was never reached")
        for secret in (self.PAT, self.SERVICE, self.PAT[4:], self.SERVICE[4:]):
            self.assertNotIn(secret, out + err)

    def test_save_key_never_prints_a_token_mezmo_quotes(self) -> None:
        for kind, key in (("pat", self.PAT), ("governance", self.SERVICE)):
            for status in (400, 500):
                with self.subTest(kind=kind, status=status):
                    server = EchoServer(status)
                    path = ReviewFixTests.key_file(self, key)
                    code, out, err = self.run_setup("save-key", "--kind", kind, "--mcp-url", DEV, "--key-file", path,
                                                    "--delete-key-file", send=server)
                    self.assertEqual(code, 1, out + err)
                    self.assert_hidden(out, err, server)

    def test_the_governance_save_never_prints_a_token_mezmo_quotes(self) -> None:
        mezmo_env.save_key(str(self.home), ms.PAT, self.PAT, self.host)
        for status in (400, 403, 500):
            with self.subTest(status=status):
                server = EchoServer(status)
                code, out, err = self.run_setup("set", "--governance", "on", "--mcp-url", DEV, send=server)
                self.assertEqual(code, 1, out + err)
                self.assert_hidden(out, err, server)

    def test_a_quoted_credential_of_any_kind_is_replaced_and_plain_words_stay(self) -> None:
        other = "Bearer " + "x" * 32
        send = setup.without_keys(lambda *a: (500, f'{{"m": "{other}", "n": "token {self.PAT}", "e": "Token expired"}}'))
        status, text = send("GET", "https://api.example.test/", {"Authorization": "Token " + self.SERVICE})
        self.assertNotIn("x" * 32, text)
        self.assertNotIn(self.PAT, text)
        self.assertIn("Token expired", text)
        self.assertEqual(json.loads(text)["m"], "Bearer <redacted>")

    def test_check_never_prints_a_token_mezmo_quotes(self) -> None:
        mezmo_env.save_key(str(self.home), ms.PAT, self.PAT, self.host)
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, self.SERVICE, self.host)
        for governance in (False, True):
            with self.subTest(governance=governance):
                ms.write_config({"ledger": True, "key_store": ms.KEY_FILE,
                                 "governance": {self.host: governance}})
                server = EchoServer(500)
                code, out, err = self.run_setup("check", "--mcp-url", DEV, send=server)
                self.assertEqual(code, 1, out + err)
                self.assert_hidden(out, err, server)


class Stdin(io.StringIO):
    """A stdin that is, or isn't, a terminal."""

    def __init__(self, tty: bool) -> None:
        super().__init__("")
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


class HiddenPromptTests(SetupTestCase):
    """The personal access token is typed at a hidden prompt in the user's own terminal, never in the chat."""

    TOKEN = token("hidden")

    def setUp(self) -> None:
        super().setUp()
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE})
        self.host = ms.api_host(DEV)

    def test_at_a_terminal_it_reads_the_token_with_getpass_and_never_prints_it(self) -> None:
        asked = []

        def hidden(prompt: str = "") -> str:
            asked.append(prompt)
            return f" {self.TOKEN} \n"

        with patch("getpass.getpass", hidden), patch.object(sys, "stdin", Stdin(True)):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--mcp-url", DEV,
                                            send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(asked), 1)
        self.assertIn("User Preferences > Access Tokens", asked[0])
        self.assertIn("not shown", asked[0])
        self.assertEqual(ms.saved_key(ms.PAT, self.host).value, self.TOKEN)
        self.assertNotIn(self.TOKEN, out + err)

    def test_without_a_terminal_it_prints_the_command_to_run_and_reads_nothing(self) -> None:
        def never(prompt: str = "") -> str:
            raise AssertionError("getpass called without a terminal")

        send = FakeSend()
        with patch("getpass.getpass", never), patch.object(sys, "stdin", Stdin(False)):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--mcp-url", DEV, "--here", send=send)
        self.assertEqual(code, 3, err)
        self.assertEqual(send.calls, [])
        self.assertIsNone(ms.saved_key(ms.PAT, self.host).value)
        script = pathlib.Path(setup.__file__).resolve()
        # Quoted as the shell needs it, such as for a path with a space.
        quoted = " ".join(shlex.quote(str(part)) for part in (sys.executable, script))
        self.assertIn(f"cd {shlex.quote(str(self.cwd))} && {quoted} save-key --kind pat --mcp-url {DEV} "
                      "--account '' --here", out)

    def test_the_printed_command_names_the_sessions_environment_and_account(self) -> None:
        # Only this Claude Code session's environment names them: the user's terminal won't have them.
        send = FakeSend()
        with patch.dict(os.environ, {"MEZMO_MCP_URL": DEV, "MEZMO_ACCOUNT": "stage"}), \
                patch.object(sys, "stdin", Stdin(False)):
            code, out, err = self.run_setup("save-key", "--kind", "pat", send=send)
        self.assertEqual(code, 3, err)
        line = next(text for text in out.splitlines() if " && " in text)
        argv = shlex.split(line.split(" && ", 1)[1])[2:]
        self.assertEqual(argv[:3], ["save-key", "--kind", "pat"])
        self.assertIn(["--mcp-url", DEV], [argv[i:i + 2] for i in range(len(argv))])
        self.assertIn(["--account", "stage"], [argv[i:i + 2] for i in range(len(argv))])
        # Run in a terminal whose environment names neither, it still sends the token to that environment and
        # saves it for that account.
        send = FakeSend((202, '{"accepted": 0}'))
        with patch("getpass.getpass", lambda prompt="": token("stage")), patch.object(sys, "stdin", Stdin(True)):
            code, out, err = self.run_setup(*argv, send=send)
        self.assertEqual(code, 0, err)
        self.assertEqual({url.split("/")[2] for _, url, _ in send.calls}, {self.host})
        self.assertEqual(ms.saved_key(ms.PAT, f"{self.host}#stage").value, token("stage"))
        self.assertIsNone(ms.saved_key(ms.PAT, self.host).value)

    def test_a_prompt_that_would_show_the_token_is_refused(self) -> None:
        import getpass
        import warnings

        def echoing(prompt: str = "") -> str:
            # getpass's fallback when it can't turn echo off: it warns, then reads with echo on.
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
            return self.TOKEN

        send = FakeSend()
        with patch("getpass.getpass", echoing), patch.object(sys, "stdin", Stdin(True)):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--mcp-url", DEV, send=send)
        self.assertEqual(code, 1)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(send.calls, [])
        self.assertIsNone(ms.saved_key(ms.PAT, self.host).value)

    def test_the_skills_resave_rule_accepts_what_a_here_save_prints(self) -> None:
        # The setup skill reads a hidden-prompt save's output when status shows the same token: a resave after an
        # admin granted it a permission. With --here, the project's settings line follows the receipt, so a rule
        # that reads the last line calls a good save unsaved.
        import re

        skill = pathlib.Path(setup.__file__).resolve().parent.parent / "skills" / "setup" / "SKILL.md"
        text = " ".join(skill.read_text(encoding="utf-8").split())
        rule = text[text.index("The same token, or none"):text.index("Otherwise nothing was saved")]
        receipt = re.search(r"`(ok saved the personal access token)`", rule).group(1)
        token = "sta_" + "e" * 40
        for _ in range(2):  # the first save, then the same token again
            with patch("getpass.getpass", lambda prompt="": token), patch.object(sys, "stdin", Stdin(True)):
                code, out, err = self.run_setup("save-key", "--kind", "pat", "--mcp-url", DEV, "--here",
                                                send=FakeSend((202, '{"accepted": 0}')))
            self.assertEqual(code, 0, err)
        lines = [" ".join(line.split()) for line in out.splitlines() if line.strip()]
        found = [line for line in lines if line.startswith(receipt)]
        self.assertEqual(len(found), 1, out)
        self.assertIn(f"for {self.host}, account {'e' * 40}", found[0])
        self.assertNotEqual(lines[-1], found[0])  # the project's settings line comes after it
        # The rule finds the receipt wherever it is, never by its place in the output.
        for positional in ("last line", "first line", "final line", "line the command printed"):
            self.assertNotIn(positional, rule)
        self.assertIn("anywhere in", rule)

    def assert_refused_unsent(self, held: str, code: int, out: str, err: str, send: "FakeSend") -> None:
        self.assertNotEqual(code, 0)
        self.assertEqual(send.calls, [])
        for kind in ms.KINDS:
            self.assertIsNone(ms.saved_key(kind, self.host).value)
        self.assertNotIn(held, out + err)
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertIn("Nothing was sent or saved", err)

    def test_a_typed_key_that_isnt_a_token_of_its_kind_is_never_sent(self) -> None:
        # A password typed or pasted at the hidden prompt by mistake never reaches an Authorization header.
        for kind, held in (("pat", "sample-not-a-mezmo-token"), ("pat", "sts_" + "a" * 40),
                           ("governance", "sample-not-a-mezmo-token"), ("governance", "sta_" + "a" * 40)):
            with self.subTest(kind=kind, held=held[:8]):
                send = FakeSend()
                with patch("getpass.getpass", lambda prompt="": held), patch.object(sys, "stdin", Stdin(True)):
                    code, out, err = self.run_setup("save-key", "--kind", kind, "--mcp-url", DEV, send=send)
                self.assert_refused_unsent(held, code, out, err, send)

    def test_a_key_file_that_isnt_a_token_of_its_kind_is_never_sent(self) -> None:
        for kind, held in (("pat", "sample-not-a-mezmo-token"), ("pat", "sts_" + "a" * 40),
                           ("governance", "sample-not-a-mezmo-token"), ("governance", "sta_" + "a" * 40)):
            with self.subTest(kind=kind, held=held[:8]):
                send = FakeSend()
                path = ReviewFixTests.key_file(self, held)
                code, out, err = self.run_setup("save-key", "--kind", kind, "--mcp-url", DEV, "--key-file", path,
                                                "--delete-key-file", send=send)
                self.assert_refused_unsent(held, code, out, err, send)
                self.assertFalse(pathlib.Path(path).exists())

    def test_a_clipboard_that_isnt_a_token_of_its_kind_is_refused_in_one_line(self) -> None:
        for kind, held in (("pat", "sample-not-a-mezmo-token"), ("governance", "sta_" + "a" * 40)):
            with self.subTest(kind=kind, held=held[:8]):
                send = FakeSend()
                with patch.object(setup.mc, "read_clipboard", return_value=held):
                    code, out, err = self.run_setup("save-key", "--kind", kind, "--from-clipboard", "--mcp-url",
                                                    DEV, send=send)
                self.assert_refused_unsent(held, code, out, err, send)

    def test_no_secret_in_the_mcp_url_reaches_the_output(self) -> None:
        # The handoff command goes to the chat: a URL's user name, password, query or fragment must not.
        for url in ("https://user:s3cretpw@mcp.use.dev.mezmo.it/mcp?key=canary#fr4gval",
                    "https://mcp.use.dev.mezmo.it/mcp?key=canary#fr4gval", "https://mcp.use.dev.mezmo.it/mcp#canary",
                    "https://user:s3cretpw@mcp2.use.dev.mezmo.it/mcp?key=canary",
                    "http://mcp.use.dev.mezmo.it/mcp?key=canary", "https:///mcp?key=canary"):
            for how in ("env", "flag"):
                with self.subTest(url=url, how=how), patch.object(sys, "stdin", Stdin(False)), \
                        patch.dict(os.environ, {"MEZMO_MCP_URL": url} if how == "env" else {}):
                    send = FakeSend()
                    flag = () if how == "env" else ("--mcp-url", url)
                    code, out, err = self.run_setup("save-key", "--kind", "pat", "--here", *flag, send=send)
                    self.assertEqual(send.calls, [])
                    self.assertNotEqual(code, 0)
                    for secret in ("canary", "s3cretpw", "fr4gval"):
                        self.assertNotIn(secret, out + err)
                    self.assertEqual(len((out + err).strip().splitlines()), 1, out + err)

    def test_status_never_prints_the_urls_secret_parts(self) -> None:
        # Setup step 3 relays status into the chat. Both URL lines: the settings file's and the session's.
        url = "https://user:s3cretpw@mcp.use.dev.mezmo.it/mcp?key=canary#fr4gval"
        session = "https://mcp.mezmo.com/mcp?key=sessioncanary#fr4gval"
        local = self.cwd / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(json.dumps({"env": {"MEZMO_MCP_URL": url}}))
        with patch.dict(os.environ, {"MEZMO_MCP_URL": session}):
            out = self.run_setup("status")[1]
        self.assertIn("MCP URL:    https://mcp.use.dev.mezmo.it/mcp (", out)
        self.assertIn("This session still uses https://mcp.mezmo.com/mcp;", out)
        for secret in ("s3cretpw", "canary", "fr4gval"):
            self.assertNotIn(secret, out)

    def test_save_key_here_never_prints_the_urls_secret_parts(self) -> None:
        url = "https://mcp.use.dev.mezmo.it/mcp?key=canary#fr4gval"
        with patch.object(setup.mc, "read_clipboard", return_value=token("Dev")):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--from-clipboard", "--here",
                                            "--mcp-url", url, send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, err)
        self.assertNotIn("canary", out + err)
        self.assertNotIn("fr4gval", out + err)
        # What it saves is the URL as given: the session goes on using it.
        self.assertEqual(json.loads((self.cwd / ".claude" / "settings.local.json").read_text())["env"]
                         ["MEZMO_MCP_URL"], url)

    def test_no_handoff_is_printed_for_a_command_that_cant_be_built(self) -> None:
        # An MCP URL or account that can't be one fails before the prompt asks the user to run anything.
        for extra in (("--mcp-url", "https://mcp2.use.dev.mezmo.it/mcp"), ("--account", "../x")):
            with self.subTest(extra=extra), patch.object(sys, "stdin", Stdin(False)):
                code, out, err = self.run_setup("save-key", "--kind", "pat", *extra)
                self.assertEqual(code, 1, out)
                self.assertNotIn("No terminal here", out)
                self.assertEqual(out, "")

    def test_the_clipboard_needs_no_terminal_and_never_prompts(self) -> None:
        # Claude Code's commands have no terminal: --from-clipboard still reads the token there.
        def never(prompt: str = "") -> str:
            raise AssertionError("getpass called with --from-clipboard")

        token = "sta_" + "c" * 40
        with patch("getpass.getpass", never), patch.object(sys, "stdin", Stdin(False)), \
                patch.object(setup.mc, "read_clipboard", return_value=token):
            code, out, err = self.run_setup("save-key", "--kind", "pat", "--from-clipboard", "--mcp-url", DEV,
                                            send=FakeSend((202, '{"accepted": 0}')))
        self.assertEqual(code, 0, err)
        self.assertNotIn("No terminal here", out)
        self.assertEqual(ms.saved_key(ms.PAT, self.host).value, token)

    def test_the_clipboard_and_a_key_file_exclude_each_other(self) -> None:
        with patch.object(sys, "stdin", Stdin(True)), patch.object(sys, "stderr", io.StringIO()), \
                self.assertRaises(SystemExit) as raised:
            setup.main(["save-key", "--kind", "pat", "--from-clipboard", "--key-file", str(self.cwd / "k")])
        self.assertEqual(raised.exception.code, 2)

    def test_delete_key_file_needs_a_key_file(self) -> None:
        with patch.object(sys, "stdin", Stdin(True)):
            code, _, err = self.run_setup("save-key", "--kind", "pat", "--delete-key-file")
        self.assertEqual(code, 1)
        self.assertIn("--delete-key-file needs --key-file", err)


if __name__ == "__main__":
    unittest.main()
