import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import patch

# A hook or helper these tests run must never open a real Mezmo sign-in or touch a real login.
os.environ["MEZMO_AUTO_LOGIN"] = "0"
os.environ.setdefault("MEZMO_OAUTH_DIR", tempfile.mkdtemp(prefix="mezmo-oauth-test-"))

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "setup_notice.py"
HOOKS = Path(__file__).resolve().parent.parent / "hooks" / "hooks.json"
KEY = "sts_notice-test"
NO_KEY = (
    "Mezmo is installed but not signed in and has no service key, so Mezmo Governance, the Mezmo ledger and "
    "Mezmo MCP are off. Run /mezmo:login to sign in, or /plugin configure mezmo@mezmo to add a key, then "
    "/reload-plugins."
)
NO_PLUGIN_KEY = (
    "Mezmo's key comes from your settings, not the plugin's options, so the plugin's Mezmo MCP server can't "
    "connect. Add the key with /plugin configure mezmo@mezmo, then /reload-plugins."
)
OLD_SERVER = (
    "Claude Code has a mezmo MCP server an earlier Mezmo setup added, and the plugin now brings its own, so "
    "their tools are duplicated. Remove the old one: claude mcp remove mezmo -s {scope}"
)


class SetupNoticeTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.config_dir = self.dir / "claude-config"
        self.project = self.dir / "project"
        self.config_dir.mkdir()
        self.project.mkdir()
        self.sessions = 0

    def run_hook(self, options: Optional[Dict[str, str]] = None, stdin: Optional[str] = None,
                 event: str = "UserPromptSubmit", session: Optional[str] = None) -> Any:
        # Built from nothing, so no key or setting of the developer's own reaches the hook.
        env = {
            "CLAUDE_CONFIG_DIR": str(self.config_dir),
            "HOME": str(self.dir / "home"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state"),
            "MEZMO_OAUTH_DIR": str(self.dir / "oauth"),
            # Never a real sign-in from a test. SigningInTests checks it with the launch stubbed.
            "MEZMO_AUTO_LOGIN": "0",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            **(options or {}),
        }
        if session is None:
            self.sessions += 1
            session = f"session-{self.sessions}"
        line = json.dumps({"hook_event_name": event, "session_id": session, "cwd": str(self.project)})
        result = subprocess.run(
            [sys.executable, str(SCRIPT)], input=line if stdin is None else stdin,
            capture_output=True, env=env, text=True, timeout=30, check=False,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return json.loads(result.stdout) if result.stdout.strip() else None

    def keyed(self) -> Dict[str, str]:
        return {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": KEY}

    def write_claude_json(self, data: Any) -> None:
        (self.config_dir / ".claude.json").write_text(json.dumps(data), encoding="utf-8")

    def assert_says(self, output: Any, message: str, event: str = "UserPromptSubmit") -> None:
        self.assertEqual(output, {
            "systemMessage": message,
            "hookSpecificOutput": {"hookEventName": event, "additionalContext": message},
        })

    def test_no_key_says_how_to_add_it_at_startup_and_on_the_next_prompt(self) -> None:
        self.assert_says(self.run_hook(event="SessionStart"), NO_KEY, event="SessionStart")
        self.assert_says(self.run_hook(), NO_KEY)

    def test_each_session_is_told_once(self) -> None:
        self.assert_says(self.run_hook(session="s-1", event="SessionStart"), NO_KEY, event="SessionStart")
        self.assertIsNone(self.run_hook(session="s-1"))
        self.assertIsNone(self.run_hook(session="s-1"))
        self.assert_says(self.run_hook(session="s-2"), NO_KEY)

    def test_governance_turned_off_without_a_key_says_nothing(self) -> None:
        for value in ("false", "0", "off", " NO "):
            with self.subTest(value=value):
                self.assertIsNone(self.run_hook({"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED": value}))

    def test_a_key_with_nothing_missing_says_nothing(self) -> None:
        self.assertIsNone(self.run_hook(self.keyed()))
        # Governance off with a key, as an MCP-only setup saves it, still uses the plugin's server.
        self.assertIsNone(self.run_hook({**self.keyed(), "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED": "false"}))
        # Another server, one in another project, or a project's own .mcp.json aren't setup's leftovers.
        self.write_claude_json({"mcpServers": {"other": {}}, "projects": {"/elsewhere": {"mcpServers": {"mezmo": {}}}}})
        (self.project / ".mcp.json").write_text(json.dumps({"mcpServers": {"mezmo": {}}}))
        self.assertIsNone(self.run_hook(self.keyed()))
        # An unreadable config counts as no old server, and the hook still exits 0.
        (self.config_dir / ".claude.json").write_text("{not json", encoding="utf-8")
        self.assertIsNone(self.run_hook(self.keyed()))

    def test_an_old_mezmo_server_in_user_or_local_scope_is_named_with_how_to_remove_it(self) -> None:
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http"}}})
        self.assert_says(self.run_hook(self.keyed()), OLD_SERVER.format(scope="user"))
        self.write_claude_json({"projects": {str(self.project): {"mcpServers": {"mezmo": {}}}}})
        self.assert_says(self.run_hook(self.keyed()), OLD_SERVER.format(scope="local"))

    def test_without_claude_config_dir_it_reads_the_home_config(self) -> None:
        home = self.dir / "home"
        home.mkdir()
        (home / ".claude.json").write_text(json.dumps({"mcpServers": {"mezmo": {}}}), encoding="utf-8")
        self.assertIsNone(self.run_hook(self.keyed()))
        self.assert_says(self.run_hook({**self.keyed(), "CLAUDE_CONFIG_DIR": ""}), OLD_SERVER.format(scope="user"))

    def test_input_it_cant_read_still_exits_0(self) -> None:
        for stdin in ("", "not json", "[1]", '{"cwd": 5}'):
            with self.subTest(stdin=stdin):
                self.assert_says(self.run_hook(stdin=stdin), NO_KEY, event="SessionStart")

    def test_it_runs_at_startup_and_on_each_prompt(self) -> None:
        hooks = json.loads(HOOKS.read_text(encoding="utf-8"))["hooks"]
        command = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/setup_notice.py"'
        (start,) = hooks["SessionStart"]
        self.assertEqual(start["matcher"], "startup")
        (prompt,) = hooks["UserPromptSubmit"]
        for group in (start, prompt):
            (handler,) = group["hooks"]
            self.assertEqual(handler["command"], command)
            self.assertLessEqual(handler["timeout"], 5)

    def test_a_key_only_in_settings_never_calls_a_working_server_a_duplicate(self) -> None:
        env_key = {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY}
        self.assert_says(self.run_hook(env_key), NO_PLUGIN_KEY)
        # The user's own mezmo server is then the one that works: leave it alone.
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http"}}})
        self.assertIsNone(self.run_hook(env_key))

    def test_a_mezmo_server_for_another_environment_is_not_a_duplicate(self) -> None:
        dev = {**self.keyed(), "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.example-dev.test/mcp"}
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.example-int.test/mcp"}}})
        self.assertIsNone(self.run_hook(dev))
        # The same host as the plugin's server is still a duplicate.
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.example-dev.test/mcp"}}})
        self.assert_says(self.run_hook(dev), OLD_SERVER.format(scope="user"))
        # With no MCP URL set, the plugin's server is production's.
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.mezmo.com/mcp"}}})
        self.assert_says(self.run_hook(self.keyed()), OLD_SERVER.format(scope="user"))

    def test_mezmo_mcp_url_overrides_the_option(self) -> None:
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.example-int.test/mcp"}}})
        options = {**self.keyed(), "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.example-dev.test/mcp"}
        # The directory points the plugin's server at int, so the user's int server duplicates it.
        self.assert_says(self.run_hook({**options, "MEZMO_MCP_URL": "https://mcp.example-int.test/mcp"}),
                         OLD_SERVER.format(scope="user"))
        # And production's MCP URL beside another API is named, whichever sets it.
        other = {**self.keyed(), "CLAUDE_PLUGIN_OPTION_API_URL": "https://api.example.test/",
                 "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.example.test/mcp", "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}
        self.write_claude_json({})
        self.assertIsNotNone(self.run_hook(other))

    def test_an_mcp_key_from_the_environment_connects_without_a_plugin_key(self) -> None:
        settings_key = {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY}
        self.assert_says(self.run_hook(settings_key), NO_PLUGIN_KEY)
        self.assertIsNone(self.run_hook({**settings_key, "MEZMO_MCP_KEY": KEY}))

    def test_a_login_connects_mcp_without_a_plugin_key(self) -> None:
        settings_key = {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "MEZMO_MCP_URL": "https://mcp.example-dev.test/mcp"}
        self.assert_says(self.run_hook(settings_key), NO_PLUGIN_KEY)
        folder = self.dir / "oauth"
        folder.mkdir()
        (folder / "mcp.example-dev.test.json").write_text(json.dumps({
            "access_token": "sto_1", "expires_at": 4102444800, "token_endpoint": "https://id.example-dev.test/token",
            "client_id": "c", "resource": "https://mcp.example-dev.test/mcp",
        }))
        self.assertIsNone(self.run_hook(settings_key))
        # Signed in and nothing else set: governance, the ledger and MCP all have what they need.
        self.assertIsNone(self.run_hook({"MEZMO_MCP_URL": "https://mcp.example-dev.test/mcp"}))

    def test_mcp_turned_off_says_nothing_about_it(self) -> None:
        self.write_claude_json({"mcpServers": {"mezmo": {}}})
        self.assertIsNone(self.run_hook({**self.keyed(), "CLAUDE_PLUGIN_OPTION_MCP_URL": "off"}))
        self.assertIsNone(self.run_hook({"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "CLAUDE_PLUGIN_OPTION_MCP_URL": "off"}))

    def test_another_api_with_productions_mcp_url_says_to_set_it(self) -> None:
        other = {**self.keyed(), "CLAUDE_PLUGIN_OPTION_API_URL": "https://api.example.test/"}
        message = ("Mezmo MCP points at production, but your Mezmo API URL is https://api.example.test. Set that "
                   "environment's MCP URL with /plugin configure mezmo@mezmo, then /reload-plugins.")
        self.assert_says(self.run_hook(other), message)
        self.assert_says(self.run_hook({**other, "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.mezmo.com/mcp"}), message)
        self.assertIsNone(self.run_hook({**other, "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.example.test/mcp"}))
        self.assertIsNone(self.run_hook({**self.keyed(), "CLAUDE_PLUGIN_OPTION_API_URL": "https://api.mezmo.com"}))


class ManifestTests(unittest.TestCase):
    def test_the_plugin_brings_the_mezmo_mcp_server_from_its_options(self) -> None:
        manifest = json.loads((SCRIPT.parent.parent / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["mcpServers"], {"mezmo": {
            "type": "http",
            "url": "${MEZMO_MCP_URL:-${user_config.mcp_url}}",
            "headers": {"Authorization": "Bearer ${MEZMO_MCP_KEY:-${user_config.governance_access_key}}"},
            # A /mezmo:login token, when there is one, takes the header's place.
            "headersHelper": 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_oauth.py" headers',
        }})
        options = manifest["userConfig"]
        self.assertEqual(options["mcp_url"]["default"], "https://mcp.mezmo.com/mcp")
        self.assertNotIn("sensitive", options["mcp_url"])
        self.assertTrue(options["governance_access_key"]["sensitive"])
        # The install dialog says what the key turns on.
        self.assertIn("Mezmo MCP", options["governance_access_key"]["description"])


class NotSignedInTests(unittest.TestCase):
    """With neither a login nor a key, session start says what comes next and opens nothing."""

    def test_it_says_the_first_call_will_sign_in(self) -> None:
        sys.path.insert(0, str(SCRIPT.parent))
        import mezmo_oauth
        import setup_notice

        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        env = {"MEZMO_OAUTH_DIR": scratch.name, "MEZMO_MCP_URL": "https://mcp.example-dev.test/mcp"}
        with patch.object(mezmo_oauth.subprocess, "Popen", side_effect=AssertionError("opened")), \
                patch.object(mezmo_oauth, "offers_login", return_value=True), \
                patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                setup_notice.notice(cwd="/tmp", environ=os.environ),
                setup_notice.NOT_SIGNED_IN.format(host="mcp.example-dev.test"),
            )
            with patch.dict(os.environ, {"MEZMO_AUTO_LOGIN": "0"}):
                self.assertEqual(setup_notice.notice(cwd="/tmp", environ=os.environ), setup_notice.NO_KEY)

    def test_where_no_sign_in_is_offered_yet_it_asks_for_a_key_as_before(self) -> None:
        sys.path.insert(0, str(SCRIPT.parent))
        import mezmo_oauth
        import setup_notice

        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        env = {"MEZMO_OAUTH_DIR": scratch.name, "MEZMO_MCP_URL": "https://mcp.example-prod.test/mcp"}
        with patch.object(mezmo_oauth.subprocess, "Popen", side_effect=AssertionError("opened")), \
                patch.object(mezmo_oauth, "offers_login", return_value=False), \
                patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                setup_notice.notice(cwd="/tmp", environ=os.environ),
                setup_notice.KEY_NEEDED.format(host="mcp.example-prod.test"),
            )


class SavedSettingsTests(unittest.TestCase):
    """Saving an MCP URL opens its sign-in at once, before the restart that applies it."""

    def setUp(self) -> None:
        sys.path.insert(0, str(SCRIPT.parent))
        import mezmo_oauth
        import setup_notice

        self.notice, self.oauth = setup_notice, mezmo_oauth
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.launched: list = []
        offers = patch.object(mezmo_oauth, "offers_login", return_value=True)
        offers.start()
        self.addCleanup(offers.stop)

    def save(self, data: Any) -> str:
        path = self.dir / "settings.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def changed(self, path: str, **extra: str) -> Any:
        env = {"MEZMO_OAUTH_DIR": str(self.dir / "oauth"), "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state"), **extra}
        launch = patch.object(self.oauth.subprocess, "Popen", side_effect=lambda args, **kw: self.launched.append(args))
        with launch, patch.dict(os.environ, env, clear=True):
            return self.notice.on_config_change({"hook_event_name": "ConfigChange", "file_path": path}, os.environ)

    def test_a_saved_mcp_url_opens_its_sign_in_every_time(self) -> None:
        dev = "https://mcp.example-dev.test/mcp"
        path = self.save({"pluginConfigs": {"mezmo@mezmo": {"options": {"mcp_url": dev}}}})
        self.assertEqual(self.changed(path), self.notice.SAVED_SIGNING_IN.format(host="mcp.example-dev.test"))
        # Saving is asking: no hour's wait, unlike the sign-in the plugin opens on its own.
        self.assertIsNotNone(self.changed(path))
        self.assertEqual([args[-1] for args in self.launched], [dev, dev])
        # A folder's MEZMO_MCP_URL counts too.
        folder = self.save({"env": {"MEZMO_MCP_URL": "https://mcp.example-int.test/mcp"}})
        self.assertEqual(self.changed(folder), self.notice.SAVED_SIGNING_IN.format(host="mcp.example-int.test"))

    def test_nothing_opens_with_a_key_without_a_url_or_when_switched_off(self) -> None:
        path = self.save({"pluginConfigs": {"mezmo@mezmo": {"options": {"mcp_url": "https://mcp.example-dev.test/mcp"}}}})
        self.assertIsNone(self.changed(path, CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY="a-key"))
        self.assertIsNone(self.changed(path, MEZMO_AUTO_LOGIN="0"))
        self.assertIsNone(self.changed(self.save({"env": {"OTHER": "1"}})))
        self.assertIsNone(self.changed(path, CLAUDE_PLUGIN_OPTION_GOVERNANCE_ENABLED="false"))
        self.assertIsNone(self.changed(self.save({"env": {"MEZMO_MCP_URL": "off"}})))
        self.assertEqual(self.launched, [])

    def test_a_save_that_leaves_the_mcp_url_as_it_is_opens_nothing(self) -> None:
        # Such as another setting, or "always allow" writing a permission rule to the same file.
        dev = "https://mcp.example-dev.test/mcp"
        path = self.save({"env": {"MEZMO_MCP_URL": dev}, "permissions": {"allow": ["Bash(ls:*)"]}})
        self.assertIsNone(self.changed(path, MEZMO_MCP_URL=dev))
        self.assertEqual(self.launched, [])

    def test_a_session_that_closed_a_sign_in_isnt_asked_again_on_save(self) -> None:
        dev = "https://mcp.example-dev.test/mcp"
        path = self.save({"pluginConfigs": {"mezmo@mezmo": {"options": {"mcp_url": dev}}}})
        with patch.dict(os.environ, {"MEZMO_OAUTH_DIR": str(self.dir / "oauth")}):
            self.oauth.hold_sign_in(dev, "s-1")
        env = {"MEZMO_OAUTH_DIR": str(self.dir / "oauth"), "MEZMO_GOVERNANCE_STATE_DIR": str(self.dir / "state")}
        launch = patch.object(self.oauth.subprocess, "Popen", side_effect=lambda args, **kw: self.launched.append(args))
        with launch, patch.dict(os.environ, env, clear=True):
            event = {"hook_event_name": "ConfigChange", "file_path": path, "session_id": "s-1"}
            self.assertIsNone(self.notice.on_config_change(event, os.environ))
        self.assertEqual(self.launched, [])


class SignedInSinceTests(unittest.TestCase):
    """A session that started without a login hears once that it has one, and how to connect MCP."""

    def test_the_first_prompt_after_signing_in_says_to_reconnect_mcp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        folder = Path(scratch.name)
        env = {
            "CLAUDE_CONFIG_DIR": str(folder / "config"), "HOME": str(folder / "home"),
            "MEZMO_GOVERNANCE_STATE_DIR": str(folder / "state"), "MEZMO_OAUTH_DIR": str(folder / "oauth"),
            "MEZMO_AUTO_LOGIN": "0", "MEZMO_MCP_URL": "https://mcp.example-dev.test/mcp",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }

        def hook(event: str) -> Any:
            line = json.dumps({"hook_event_name": event, "session_id": "s-1", "cwd": str(folder)})
            result = subprocess.run([sys.executable, str(SCRIPT)], input=line, capture_output=True, env=env, text=True, timeout=30, check=True)
            return json.loads(result.stdout)["systemMessage"] if result.stdout.strip() else None

        self.assertIn("not signed in", hook("SessionStart"))
        self.assertIsNone(hook("UserPromptSubmit"))
        (folder / "oauth").mkdir()
        (folder / "oauth" / "mcp.example-dev.test.json").write_text(json.dumps({
            "access_token": "sto_1", "expires_at": 4102444800, "token_endpoint": "https://id.example-dev.test/token",
            "client_id": "c", "resource": "https://mcp.example-dev.test/mcp",
        }))
        self.assertIn("/mcp reconnect all", hook("UserPromptSubmit"))
        self.assertIsNone(hook("UserPromptSubmit"))


if __name__ == "__main__":
    unittest.main()
