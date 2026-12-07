import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "setup_notice.py"
HOOKS = Path(__file__).resolve().parent.parent / "hooks" / "hooks.json"
KEY = "sts_notice-test"
NO_KEY = (
    "Mezmo is installed but has no service key, so Mezmo Governance, the Mezmo ledger and Mezmo MCP are off. "
    "Run /plugin configure mezmo@mezmo to add it, then /reload-plugins."
)
NO_PLUGIN_KEY = (
    "Mezmo's key comes from your settings, not the plugin's options, so the plugin's Mezmo MCP server can't "
    "connect. Add the key with /plugin configure mezmo@mezmo, then /reload-plugins."
)
OVERRIDE = (
    "{names} in your environment override the plugin's saved Mezmo key or URL. If that isn't meant for this "
    "folder, set each to \"\" in the env of its .claude/settings.local.json, or unset it in your shell, then "
    "start a new session."
)
OLD_SERVER = (
    "Claude Code has a mezmo MCP server an earlier Mezmo setup added, and the plugin now brings its own, so "
    "their tools are duplicated. Remove the old one: claude mcp remove mezmo -s {scope}"
)
KEY_MISMATCH = (
    "Mezmo Governance and the Mezmo ledger use {hook}, but Mezmo MCP uses {mcp}, and the two keys "
    "differ, so they act as different service accounts. Make them the same key."
)
PLUGIN_OPTION = "the plugin's service key (/plugin configure mezmo@mezmo)"
OTHER_KEY = "sts_second-q7zx"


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
                         OLD_SERVER.format(scope="user") + " " + OVERRIDE.format(names="MEZMO_MCP_URL"))
        # And production's MCP URL beside another API is named, whichever sets it.
        other = {**self.keyed(), "CLAUDE_PLUGIN_OPTION_API_URL": "https://api.example.test/",
                 "CLAUDE_PLUGIN_OPTION_MCP_URL": "https://mcp.example.test/mcp", "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}
        self.write_claude_json({})
        self.assertIsNotNone(self.run_hook(other))

    def test_an_mcp_key_from_the_environment_connects_without_a_plugin_key(self) -> None:
        settings_key = {"MEZMO_GOVERNANCE_ACCESS_KEY": KEY}
        self.assert_says(self.run_hook(settings_key), NO_PLUGIN_KEY)
        self.assertIsNone(self.run_hook({**settings_key, "MEZMO_MCP_KEY": KEY}))

    def test_each_source_of_the_hook_and_mcp_keys_is_compared(self) -> None:
        env, mcp, option = "sts_env-k3jw", "sts_mcp-v8rd", "sts_opt-x2pn"
        in_env, in_mcp = "the key in MEZMO_GOVERNANCE_ACCESS_KEY", "the key in MEZMO_MCP_KEY"
        # (MEZMO_GOVERNANCE_ACCESS_KEY, MEZMO_MCP_KEY, plugin option) -> notice. The hooks use the
        # environment key, else the option; MCP sends MEZMO_MCP_KEY, else the option.
        rows = [
            ((None, None, None), NO_KEY),
            ((None, None, option), None),
            ((None, mcp, None), NO_KEY),
            ((None, mcp, option), KEY_MISMATCH.format(hook=PLUGIN_OPTION, mcp=in_mcp)),
            ((None, option, option), None),
            ((env, None, None), NO_PLUGIN_KEY),
            ((env, None, option), KEY_MISMATCH.format(hook=in_env, mcp=PLUGIN_OPTION)),
            ((option, None, option), None),
            ((env, mcp, None), KEY_MISMATCH.format(hook=in_env, mcp=in_mcp)),
            ((mcp, mcp, None), None),
            ((env, mcp, option), KEY_MISMATCH.format(hook=in_env, mcp=in_mcp)),
            # Both keys match each other but not the saved one: #52's override notice names them.
            ((mcp, mcp, option), OVERRIDE.format(names="MEZMO_GOVERNANCE_ACCESS_KEY and MEZMO_MCP_KEY")),
            ((option, mcp, option), KEY_MISMATCH.format(hook=in_env, mcp=in_mcp)),
        ]
        names = ("MEZMO_GOVERNANCE_ACCESS_KEY", "MEZMO_MCP_KEY", "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY")
        for values, expected in rows:
            with self.subTest(sources=values):
                output = self.run_hook({name: value for name, value in zip(names, values) if value is not None})
                if expected is None:
                    self.assertIsNone(output)
                else:
                    self.assert_says(output, expected)
                # No key, nor any tail of one, reaches the message.
                for key in (env, mcp, option):
                    self.assertNotIn(key[-4:], json.dumps(output))
        # MEZMO_GOVERNANCE_TOKEN stands in for MEZMO_GOVERNANCE_ACCESS_KEY.
        self.assert_says(self.run_hook({"MEZMO_GOVERNANCE_TOKEN": env, "CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": option}),
                         KEY_MISMATCH.format(hook="the key in MEZMO_GOVERNANCE_TOKEN", mcp=PLUGIN_OPTION))

    def test_matching_or_missing_keys_say_nothing_about_a_mismatch(self) -> None:
        # The same key after the prefix and whitespace clean_key drops is the same service account.
        # The hook sends the last two as another Authorization header, so they are still named.
        overridden = OVERRIDE.format(names="MEZMO_GOVERNANCE_ACCESS_KEY")
        for env_value, expected in ((KEY, None), (f"Token {KEY}", None), (f" Bearer {KEY} ", overridden),
                                    (f"token  {KEY}", overridden)):
            with self.subTest(env=env_value):
                output = self.run_hook({**self.keyed(), "MEZMO_GOVERNANCE_ACCESS_KEY": env_value})
                if expected is None:
                    self.assertIsNone(output)
                else:
                    self.assert_says(output, expected)
        # A blank environment key is no key: the plugin's key runs everything.
        self.assertIsNone(self.run_hook({**self.keyed(), "MEZMO_GOVERNANCE_ACCESS_KEY": "  "}))
        # The placeholder remove leaves is no plugin key either.
        removed = {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "off", "MEZMO_GOVERNANCE_ACCESS_KEY": KEY}
        self.assert_says(self.run_hook(removed), NO_PLUGIN_KEY)

    def test_earlier_notices_still_come_before_a_key_mismatch(self) -> None:
        both = {**self.keyed(), "MEZMO_GOVERNANCE_ACCESS_KEY": OTHER_KEY}
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http"}}})
        overridden = OVERRIDE.format(names="MEZMO_GOVERNANCE_ACCESS_KEY")
        # No mismatch notice comes after the old server's; the overriding variable is still named.
        self.assert_says(self.run_hook(both), OLD_SERVER.format(scope="user") + " " + overridden)
        self.write_claude_json({})
        self.assert_says(self.run_hook({**both, "CLAUDE_PLUGIN_OPTION_MCP_URL": "off"}), overridden)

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

    def test_a_url_that_cannot_be_read_silences_no_other_notice(self) -> None:
        # sd:12822: urlparse raises ValueError on an unclosed IPv6 bracket. The notice read it as a crash
        # and said nothing at all; it reads it as no host and still names an overriding variable.
        shell = {**self.keyed(), "MEZMO_GOVERNANCE_URL": "https://api.example-shell.test/governance/workflow/authorize"}
        for name in ("CLAUDE_PLUGIN_OPTION_API_URL", "CLAUDE_PLUGIN_OPTION_MCP_URL"):
            with self.subTest(name=name):
                self.assert_says(self.run_hook({**shell, name: "https://[::1/x"}),
                                 OVERRIDE.format(names="MEZMO_GOVERNANCE_URL"))

    def test_environment_variables_that_override_the_plugin_are_named_not_shown(self) -> None:
        secret_url = "https://api.example-shell.test/governance/workflow/authorize"
        shell = {**self.keyed(), "MEZMO_GOVERNANCE_TOKEN": "sts_shell-admin-key", "MEZMO_GOVERNANCE_URL": secret_url}
        output = self.run_hook(shell, event="SessionStart")
        # The mismatch notice names the token, so the override notice names only the URL.
        mismatch = KEY_MISMATCH.format(hook="the key in MEZMO_GOVERNANCE_TOKEN", mcp=PLUGIN_OPTION)
        self.assert_says(output, mismatch + " " + OVERRIDE.format(names="MEZMO_GOVERNANCE_URL"),
                         event="SessionStart")
        self.assertNotIn("sts_shell-admin-key", json.dumps(output))
        self.assertNotIn("example-shell", json.dumps(output))
        # The URL alone, left after the token was blanked, still overrides the plugin's API URL.
        self.assert_says(self.run_hook({**shell, "MEZMO_GOVERNANCE_TOKEN": ""}),
                         OVERRIDE.format(names="MEZMO_GOVERNANCE_URL"))

    def test_environment_variables_that_match_the_plugin_or_stand_alone_say_nothing(self) -> None:
        same = {**self.keyed(), "MEZMO_GOVERNANCE_ACCESS_KEY": "Token " + KEY, "MEZMO_MCP_KEY": KEY,
                "MEZMO_LEDGER_URL": " https://api.mezmo.com/v1/audit/events ",
                "MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}
        self.assertIsNone(self.run_hook(same))
        # With no key in the plugin's options, the environment is the configuration, not an override.
        self.assertIsNone(self.run_hook({"MEZMO_GOVERNANCE_ACCESS_KEY": KEY, "MEZMO_MCP_KEY": KEY,
                                         "MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize"}))
        names = ("MEZMO_GOVERNANCE_ACCESS_KEY, MEZMO_LEDGER_KEY, MEZMO_LEDGER_URL and MEZMO_MCP_KEY")
        self.assert_says(self.run_hook({**self.keyed(), "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_other",
                                        "MEZMO_LEDGER_KEY": "sts_other", "MEZMO_MCP_KEY": "sts_other",
                                        "MEZMO_LEDGER_URL": "https://api.example.test/v1/audit/events"}),
                         OVERRIDE.format(names=names))

    def test_each_variable_is_compared_the_way_its_reader_reads_it(self) -> None:
        # The hooks strip whitespace, send `Token <key>` unless the key names its scheme, and post to
        # the URL as given. The MCP server sends "Bearer " plus MEZMO_MCP_KEY as written and connects
        # to MEZMO_MCP_URL as written; only an empty one falls back to the option.
        rows = [
            # (variable, value) -> whether the notice names it as an override.
            ("MEZMO_MCP_KEY", "Bearer " + KEY, True),  # "Bearer Bearer <key>"
            ("MEZMO_MCP_KEY", "Token " + KEY, True),
            ("MEZMO_MCP_KEY", " " + KEY, True),
            ("MEZMO_MCP_KEY", "  ", True),
            ("MEZMO_MCP_KEY", "", False),
            ("MEZMO_MCP_KEY", KEY, False),
            ("MEZMO_MCP_URL", "https://mcp.mezmo.com/mcp/", True),
            ("MEZMO_MCP_URL", " https://mcp.mezmo.com/mcp", True),
            ("MEZMO_GOVERNANCE_URL", "https://api.mezmo.com/governance/workflow/authorize/", True),
            ("MEZMO_GOVERNANCE_URL", " https://api.mezmo.com/governance/workflow/authorize ", False),
            ("MEZMO_LEDGER_URL", "https://api.mezmo.com/v1/audit/events/", True),
            ("MEZMO_LEDGER_KEY", "Bearer " + KEY, True),  # "Bearer <key>", not "Token <key>"
            ("MEZMO_LEDGER_KEY", " Token " + KEY + " ", False),
            ("MEZMO_LEDGER_KEY", " " + KEY + " ", False),
            ("MEZMO_GOVERNANCE_ACCESS_KEY", "Bearer " + KEY, True),
        ]
        for name, value, named in rows:
            with self.subTest(name=name, value=value):
                output = self.run_hook({**self.keyed(), name: value})
                if named:
                    self.assert_says(output, OVERRIDE.format(names=name))
                else:
                    self.assertIsNone(output)


class ManifestTests(unittest.TestCase):
    def test_the_plugin_brings_the_mezmo_mcp_server_from_its_options(self) -> None:
        manifest = json.loads((SCRIPT.parent.parent / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["mcpServers"], {"mezmo": {
            "type": "http",
            "url": "${MEZMO_MCP_URL:-${user_config.mcp_url}}",
            "headers": {"Authorization": "Bearer ${MEZMO_MCP_KEY:-${user_config.governance_access_key}}"},
        }})
        options = manifest["userConfig"]
        self.assertEqual(options["mcp_url"]["default"], "https://mcp.mezmo.com/mcp")
        self.assertNotIn("sensitive", options["mcp_url"])
        self.assertTrue(options["governance_access_key"]["sensitive"])
        # The install dialog says what the key turns on.
        self.assertIn("Mezmo MCP", options["governance_access_key"]["description"])

    def test_the_key_is_the_one_required_option(self) -> None:
        # `claude plugin install` counts required options among the unset ones, and the dialog asks for them.
        manifest = json.loads((SCRIPT.parent.parent / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        required = [name for name, option in manifest["userConfig"].items() if option.get("required") is True]
        self.assertEqual(required, ["governance_access_key"])


if __name__ == "__main__":
    unittest.main()
