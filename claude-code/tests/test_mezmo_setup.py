"""Tests for scripts/mezmo_setup.py, the script behind /mezmo:setup, /mezmo:test and /mezmo:remove."""

import contextlib
import io
import json
import os
import pathlib
import sys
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
        return self.answers.pop(0)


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
        self.assertEqual(json.loads(local.read_text()), {"env": {"MEZMO_MCP_URL": DEV}})
        self.assertEqual(self.run_setup("url", "--default", "--here")[0], 0)
        self.assertEqual(json.loads(local.read_text()), {})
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


class SetTests(SetupTestCase):
    def test_a_first_setup_starts_with_the_ledger_on_and_governance_off(self) -> None:
        self.assertEqual(self.run_setup("set", "--ledger", "on")[0], 0)
        self.assertEqual(ms.read_config(), {"ledger": True})
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        # On needs that environment's governance token first.
        code, out, err = self.run_setup("set", "--governance", "on")
        self.assertEqual(code, 1, out)
        self.assertIn("save-key --kind governance", err)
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
        mezmo_env.save_key(str(self.home), ms.GOVERNANCE, "sts_dev", "api.use.dev.mezmo.it")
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

    def test_check_without_tokens_says_where_to_make_each(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=True, ledger=True, pat=None, governance_key=None,
                                 host="api.mezmo.com")
        code, out, _ = self.run_setup("check")
        self.assertEqual(code, 1)
        self.assertIn("User Preferences > Access Tokens", out)
        self.assertIn("Organization > API Keys", out)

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

    def key_file(self, key: str = "sta_new_token") -> str:
        folder = pathlib.Path(tempfile.mkdtemp(prefix="mezmo-key-"))
        folder.chmod(0o700)
        path = folder / "key"
        path.write_text(key)
        path.chmod(0o600)
        return str(path)

    def test_a_failed_write_never_moves_keys_already_in_a_store(self) -> None:
        ms.write_config({"ledger": True, "governance": False, "key_store": ms.KEYCHAIN})
        with patch.object(ms, "write_key", side_effect=ms.SettingsError("the Keychain did not take the key")):
            code, out, err = self.run_setup("save-key", "--kind", "governance", "--key-file", self.key_file(),
                                            "--delete-key-file", send=FakeSend((404, "{}")))
        self.assertEqual(code, 1)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(ms.read_config()["key_store"], ms.KEYCHAIN)

    def test_save_key_keeps_a_change_made_during_its_check(self) -> None:
        ms.write_config({"ledger": True, "governance": False, "key_store": ms.KEY_FILE})

        def send(method, url, headers, body=None, timeout=None):  # type: ignore[no-untyped-def]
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
        self.assertIn("Tokens saved for other Mezmo environments stay", out)
        self.assertIn("Codex plugin", out)
        settings = json.loads((self.home / ".claude" / "settings.json").read_text())
        self.assertNotIn("MEZMO_MCP_URL", settings.get("env", {}))

    def test_remove_takes_out_the_opencode_entry_and_its_key_file(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, pat="sta", host="api.mezmo.com")
        self.run_setup("url", "--mcp-url", "https://mcp.mezmo.com/mcp")
        os.environ["XDG_CONFIG_HOME"] = str(self.home / "xdg")
        config = ms.set_opencode_mcp("https://mcp.mezmo.com/mcp", "api.mezmo.com")
        data = json.loads(config.read_text())
        config.write_text(json.dumps({**data, "theme": "dark"}))
        code, out, err = self.run_setup("remove")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(json.loads(config.read_text()), {"theme": "dark"})
        self.assertFalse(ms.key_path(ms.PAT, "api.mezmo.com").exists())
        self.assertIn(f"ok    removed the mezmo MCP server from {config}", out)

    def test_remove_here_only_clears_this_directory(self) -> None:
        mezmo_env.write_settings(str(self.home), governance=False, ledger=True, host="api.mezmo.com")
        self.run_setup("url", "--mcp-url", DEV, "--here")
        self.assertEqual(self.run_setup("remove", "--here")[0], 0)
        self.assertEqual(json.loads((self.cwd / ".claude" / "settings.local.json").read_text()), {})
        self.assertTrue(ms.config_path().exists())


if __name__ == "__main__":
    unittest.main()
