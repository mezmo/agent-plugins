import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "setup_notice.py"
HOOKS = Path(__file__).resolve().parent.parent / "hooks" / "hooks.json"
PAT = "sta_notice-test"
NOT_SET_UP = (
    "Mezmo isn't set up, so the Mezmo ledger, Mezmo MCP and Mezmo Governance are off. "
    "Run /mezmo:setup to set it up."
)
OLD_SERVER = (
    "Claude Code has a mezmo MCP server an earlier Mezmo setup added, and the plugin now brings its own, so "
    "their tools are duplicated. Remove the old one: claude mcp remove mezmo -s {scope}"
)


def no_pat(host: str) -> str:
    return (f"Mezmo has no personal access token for {host}, so the Mezmo ledger and Mezmo MCP are off here. "
            "Run /mezmo:setup and paste one in: create one in Mezmo under User Preferences > Access Tokens.")


class SetupNoticeTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.config_dir = self.dir / "claude-config"
        self.project = self.dir / "project"
        self.home = self.dir / "home"
        for folder in (self.config_dir, self.project, self.home):
            folder.mkdir()
        self.sessions = 0

    def set_up(self, *, governance: bool = False, pat: Optional[str] = PAT, governance_key: Optional[str] = None,
               host: str = "api.mezmo.com") -> None:
        mezmo_env.write_settings(str(self.home), governance=governance, ledger=True, pat=pat,
                                 governance_key=governance_key, host=host)

    def run_hook(self, options: Optional[Dict[str, str]] = None, stdin: Optional[str] = None,
                 event: str = "UserPromptSubmit", session: Optional[str] = None) -> Any:
        # Built from nothing, so no key or setting of the developer's own reaches the hook.
        env = {
            "CLAUDE_CONFIG_DIR": str(self.config_dir),
            "HOME": str(self.home),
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

    def write_claude_json(self, data: Any) -> None:
        (self.config_dir / ".claude.json").write_text(json.dumps(data), encoding="utf-8")

    def assert_says(self, output: Any, message: str, event: str = "UserPromptSubmit") -> None:
        self.assertEqual(output, {
            "systemMessage": message,
            "hookSpecificOutput": {"hookEventName": event, "additionalContext": message},
        })

    def test_an_unreadable_personal_access_token_names_its_fix_not_none(self) -> None:
        # Round 6 (sd:14195): the hook reads the key in its own process; an unreadable key is never "none".
        self.set_up()
        (self.home / ".mezmo" / "keys" / "api.mezmo.com.pat").chmod(0o644)
        output = self.run_hook()
        message = output["systemMessage"]
        self.assertIn("chmod 600", message)
        self.assertNotIn("has no personal access token", message)

    def test_not_set_up_says_run_setup_at_startup_and_on_the_next_prompt(self) -> None:
        self.assert_says(self.run_hook(event="SessionStart"), NOT_SET_UP, event="SessionStart")
        self.assert_says(self.run_hook(), NOT_SET_UP)

    def test_a_bad_account_name_says_which_file_sets_it(self) -> None:
        self.set_up(governance=True)
        local = self.project / ".claude" / "settings.local.json"
        local.parent.mkdir(parents=True)
        local.write_text(json.dumps({"env": {"MEZMO_ACCOUNT": "Stage Logs"}}))
        output = self.run_hook({"MEZMO_ACCOUNT": "Stage Logs"})
        self.assertIn("'Stage Logs' isn't a Mezmo account name", output["systemMessage"])
        self.assertIn(f"Fix it in {local}, then start a new session.", output["systemMessage"])
        local.unlink()
        output = self.run_hook({"MEZMO_ACCOUNT": "Stage Logs"})
        self.assertIn("Fix it in your shell environment, then start a new session.", output["systemMessage"])

    def test_a_directory_naming_no_account_where_accounts_are_used_is_told_so(self) -> None:
        self.set_up()
        config = self.home / ".mezmo" / "config.json"
        data = json.loads(config.read_text())
        config.write_text(json.dumps({**data, "accounts": {"api.mezmo.com#int": {"account": "int", "company": ""},
                                                            "api.mezmo.com": {"account": "prod", "company": "Acme"}}}))
        output = self.run_hook()
        self.assertIn("This directory names no Mezmo account, so it uses the token saved for api.mezmo.com, account "
                      "prod (Acme). /mezmo:setup --here gives it its own.", output["systemMessage"])
        # With no record of the environment token's account (saved by Codex, or before), it still says so.
        config.write_text(json.dumps({**data, "accounts": {"api.mezmo.com#int": {"account": "int", "company": ""}}}))
        self.assertIn("This directory names no Mezmo account, so it uses the token saved for api.mezmo.com. "
                      "/mezmo:setup --here gives it its own.", self.run_hook()["systemMessage"])

    def test_the_old_settings_do_not_count_as_set_up(self) -> None:
        old = {"CLAUDE_PLUGIN_OPTION_GOVERNANCE_ACCESS_KEY": "sts_old", "MEZMO_GOVERNANCE_ACCESS_KEY": "sts_old",
               "MEZMO_LEDGER_KEY": "sts_old", "MEZMO_MCP_KEY": "sts_old"}
        self.assert_says(self.run_hook(old), NOT_SET_UP)

    def test_each_session_is_told_once(self) -> None:
        self.assert_says(self.run_hook(session="s-1", event="SessionStart"), NOT_SET_UP, event="SessionStart")
        self.assertIsNone(self.run_hook(session="s-1"))
        self.assertIsNone(self.run_hook(session="s-1"))
        self.assert_says(self.run_hook(session="s-2"), NOT_SET_UP)

    def test_set_up_with_nothing_missing_says_nothing(self) -> None:
        self.set_up()
        self.assertIsNone(self.run_hook())
        # Another server, one in another project, or a project's own .mcp.json aren't setup's leftovers.
        self.write_claude_json({"mcpServers": {"other": {}}, "projects": {"/elsewhere": {"mcpServers": {"mezmo": {}}}}})
        (self.project / ".mcp.json").write_text(json.dumps({"mcpServers": {"mezmo": {}}}))
        self.assertIsNone(self.run_hook())
        # An unreadable config counts as no old server, and the hook still exits 0.
        (self.config_dir / ".claude.json").write_text("{not json", encoding="utf-8")
        self.assertIsNone(self.run_hook())

    def test_no_personal_access_token_says_where_to_make_one(self) -> None:
        self.set_up(pat=None)
        self.assert_says(self.run_hook(), no_pat("api.mezmo.com"))

    def test_a_directory_pointed_at_another_environment_needs_its_token(self) -> None:
        self.set_up()
        url = "https://mcp.use.dev.mezmo.it/mcp"
        settings = self.project / ".claude" / "settings.local.json"
        settings.parent.mkdir()
        settings.write_text(json.dumps({"env": {"MEZMO_MCP_URL": url}}))
        self.assert_says(self.run_hook({"MEZMO_MCP_URL": url}), (
            f"Mezmo: this session uses api.use.dev.mezmo.it (MEZMO_MCP_URL from {settings}). " + no_pat("api.use.dev.mezmo.it")
        ))
        # With dev's token saved, the notice only names the environment.
        self.set_up(host="api.use.dev.mezmo.it")
        self.assert_says(self.run_hook({"MEZMO_MCP_URL": url}),
                         f"Mezmo: this session uses api.use.dev.mezmo.it (MEZMO_MCP_URL from {settings}).")

    def test_an_mcp_url_set_outside_settings_files_says_so(self) -> None:
        self.set_up(host="api.use.dev.mezmo.it")
        self.assert_says(self.run_hook({"MEZMO_MCP_URL": "https://mcp.use.dev.mezmo.it/mcp"}),
                         "Mezmo: this session uses api.use.dev.mezmo.it (MEZMO_MCP_URL from the environment).")

    def test_an_mcp_url_with_no_api_says_calls_are_blocked_when_governance_is_on_elsewhere(self) -> None:
        self.set_up(governance=True)
        message = self.run_hook({"MEZMO_MCP_URL": "https://mcp2.use.dev.mezmo.it/mcp"})["systemMessage"]
        self.assertIn("every Bash and MCP call is blocked", message)
        self.assertIn("/mezmo:governance-off", message)

    def test_an_mcp_url_with_no_api_says_how_to_fix_it(self) -> None:
        self.set_up()
        output = self.run_hook({"MEZMO_MCP_URL": "https://mcp2.use.dev.mezmo.it/mcp"})
        self.assertIn("Mezmo is off in this session", output["systemMessage"])
        self.assertIn("must start with mcp.", output["systemMessage"])

    def test_governance_on_without_a_key_says_calls_are_blocked(self) -> None:
        self.set_up(governance=True, pat=None)
        message = self.run_hook()["systemMessage"]
        self.assertIn("every Bash and MCP call is blocked", message)
        self.assertIn("User Preferences > Access Tokens", message)
        self.assertIn("/mezmo:setup governance", message)
        self.assertEqual(message.count("personal access token"), 1)
        # Governance runs on the personal access token; an older setup's service token works too.
        self.set_up(governance=True)
        self.assertIsNone(self.run_hook())
        self.set_up(governance=True, governance_key="sts_gov")
        self.assertIsNone(self.run_hook())

    def test_an_unreadable_service_token_is_named_not_a_missing_personal_access_token(self) -> None:
        self.set_up(governance=True, governance_key="sts_gov")
        (self.home / ".mezmo" / "keys" / "api.mezmo.com.governance").chmod(0o644)
        message = self.run_hook()["systemMessage"]
        self.assertIn("every Bash and MCP call is blocked", message)
        self.assertIn("chmod 600", message)
        self.assertNotIn("no personal access token", message)

    def test_an_unreadable_config_names_itself(self) -> None:
        self.set_up(governance=True)
        (self.home / ".mezmo" / "config.json").write_text("{broken")
        message = self.run_hook()["systemMessage"]
        self.assertIn("can't read", message)
        self.assertIn("config.json", message)
        self.assertNotIn("no governance service token", message)

    def test_an_old_mezmo_server_in_user_or_local_scope_is_named_with_how_to_remove_it(self) -> None:
        self.set_up()
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http"}}})
        self.assert_says(self.run_hook(), OLD_SERVER.format(scope="user"))
        self.write_claude_json({"projects": {str(self.project): {"mcpServers": {"mezmo": {}}}}})
        self.assert_says(self.run_hook(), OLD_SERVER.format(scope="local"))

    def test_without_claude_config_dir_it_reads_the_home_config(self) -> None:
        self.set_up()
        (self.home / ".claude.json").write_text(json.dumps({"mcpServers": {"mezmo": {}}}), encoding="utf-8")
        self.assertIsNone(self.run_hook())
        self.assert_says(self.run_hook({"CLAUDE_CONFIG_DIR": ""}), OLD_SERVER.format(scope="user"))

    def test_a_mezmo_server_for_another_environment_is_not_a_duplicate(self) -> None:
        self.set_up(host="api.example-dev.test")
        dev = {"MEZMO_MCP_URL": "https://mcp.example-dev.test/mcp"}
        environment = "Mezmo: this session uses api.example-dev.test (MEZMO_MCP_URL from the environment)."
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.example-int.test/mcp"}}})
        self.assert_says(self.run_hook(dev), environment)
        # The same host as the plugin's server is still a duplicate.
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.example-dev.test/mcp"}}})
        self.assert_says(self.run_hook(dev), environment + " " + OLD_SERVER.format(scope="user"))
        # With no MCP URL set, the plugin's server is production's.
        self.set_up()
        self.write_claude_json({"mcpServers": {"mezmo": {"type": "http", "url": "https://mcp.mezmo.com/mcp"}}})
        self.assert_says(self.run_hook(), OLD_SERVER.format(scope="user"))

    def test_input_it_cant_read_still_exits_0(self) -> None:
        for stdin in ("", "not json", "[1]", '{"cwd": 5}'):
            with self.subTest(stdin=stdin):
                self.assert_says(self.run_hook(stdin=stdin), NOT_SET_UP, event="SessionStart")

    def test_it_runs_at_startup_and_on_each_prompt(self) -> None:
        hooks = json.loads(HOOKS.read_text(encoding="utf-8"))["hooks"]
        command = 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/setup_notice.py"'
        (start,) = [group for group in hooks["SessionStart"] if "setup_notice.py" in json.dumps(group)]
        self.assertEqual(start["matcher"], "startup")
        (prompt,) = hooks["UserPromptSubmit"]
        for group in (start, prompt):
            (handler,) = group["hooks"]
            self.assertEqual(handler["command"], command)
            self.assertLessEqual(handler["timeout"], 5)


class ManifestTests(unittest.TestCase):
    def test_the_plugin_brings_the_mezmo_mcp_server_with_no_options(self) -> None:
        manifest = json.loads((SCRIPT.parent.parent / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["mcpServers"], {"mezmo": {
            "type": "http",
            "url": "${MEZMO_MCP_URL:-https://mcp.mezmo.com/mcp}",
            "headersHelper": 'python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mezmo_mcp_headers.py" claude-code',
        }})
        # Only /mezmo:setup sets the plugin up: /plugin configure has nothing to show.
        self.assertNotIn("userConfig", manifest)


if __name__ == "__main__":
    unittest.main()
