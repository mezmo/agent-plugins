"""Tests for scripts/mezmo_settings.py and scripts/mezmo_mcp_headers.py, shared with the Codex plugin."""

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import mezmo_env  # noqa: E402
import mezmo_settings as ms  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "claude-code" / "scripts"


class ApiBaseTests(unittest.TestCase):
    def test_the_api_is_the_mcp_host_with_api_for_mcp(self) -> None:
        for url, base in (
            ("https://mcp.mezmo.com/mcp", "https://api.mezmo.com"),
            ("https://mcp.use.dev.mezmo.it/mcp", "https://api.use.dev.mezmo.it"),
            ("https://mcp.use.stage.mezmo.it/mcp", "https://api.use.stage.mezmo.it"),
            ("https://mcp.use.int.logdna.net/mcp", "https://api.use.int.logdna.net"),
            ("https://MCP.Example.Test:8443/mcp?x=1", "https://api.example.test:8443"),
            (" https://mcp.mezmo.com/mcp ", "https://api.mezmo.com"),
        ):
            with self.subTest(url=url):
                self.assertEqual(ms.api_base(url), base)

    def test_a_server_on_this_machine_is_its_own_api(self) -> None:
        for url, base in (
            ("http://127.0.0.1:8080/mcp", "http://127.0.0.1:8080"),
            ("http://localhost:9/mcp", "http://localhost:9"),
            ("http://[::1]:9/mcp", "http://[::1]:9"),
        ):
            with self.subTest(url=url):
                self.assertEqual(ms.api_base(url), base)

    def test_anything_else_is_an_error_never_production(self) -> None:
        for url, message in (
            ("https://mcp2.use.dev.mezmo.it/mcp", "must start with mcp."),
            ("https://api.mezmo.com", "must start with mcp."),
            ("https://mcp.test/mcp", "must start with mcp."),
            ("http://mcp.mezmo.com/mcp", "must use https://"),
            ("ftp://127.0.0.1/mcp", "must use https://"),
            ("https://user:secret@mcp.mezmo.com/mcp", "user name or password"),
            ("not a url", "has no host"),
            ("", "has no host"),
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ms.SettingsError, message) as caught:
                ms.api_base(url)
            self.assertNotIn("secret", str(caught.exception))

    def test_production_is_named_once(self) -> None:
        # In code, production's hosts appear only as the default MCP URL.
        for folder in (ROOT / "claude-code" / "scripts", ROOT / "codex"):
            for path in folder.glob("*.py"):
                if path.name.startswith("test_"):
                    continue
                text = path.read_text(encoding="utf-8")
                with self.subTest(path=path.name):
                    if path.name == "mezmo_settings.py":
                        self.assertEqual(text.count("mcp.mezmo.com"), 2)  # the default, and its docstring
                    else:
                        self.assertFalse("api.mezmo.com" in text or "mcp.mezmo.com" in text, f"{path} names production")


class McpUrlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        env = patch.dict(os.environ, mezmo_env.clean_environment(self.home, mcp_url=None), clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_claude_code_uses_mezmo_mcp_url_else_production(self) -> None:
        self.assertEqual(ms.mcp_url(ms.CLAUDE_CODE), ms.Setting(ms.PRODUCTION_MCP_URL, "default"))
        os.environ["MEZMO_MCP_URL"] = "https://mcp.use.dev.mezmo.it/mcp"
        self.assertEqual(ms.mcp_url(ms.CLAUDE_CODE), ms.Setting("https://mcp.use.dev.mezmo.it/mcp", "env MEZMO_MCP_URL"))
        self.assertEqual(ms.governance_url(ms.CLAUDE_CODE), "https://api.use.dev.mezmo.it/governance/workflow/authorize")
        self.assertEqual(ms.ledger_url(ms.CLAUDE_CODE), "https://api.use.dev.mezmo.it/v1/audit/events")

    def test_codex_uses_its_mcp_entry_else_production(self) -> None:
        os.environ["CODEX_HOME"] = self.home
        os.environ["MEZMO_MCP_URL"] = "https://mcp.ignored.test/mcp"
        self.assertEqual(ms.mcp_url(ms.CODEX), ms.Setting(ms.PRODUCTION_MCP_URL, "default"))
        config = pathlib.Path(self.home) / "config.toml"
        config.write_text(
            '[mcp_servers.other]\nurl = "https://mcp.other.test/mcp"\n\n'
            '[mcp_servers.mezmo] # written by Mezmo setup\n'
            'url = "https://mcp.use.int.logdna.net/mcp"\n'
            'http_headers_helper = "python3 /x"\n\n[profiles.x]\nurl = "https://nope.test"\n'
        )
        self.assertEqual(ms.mcp_url(ms.CODEX), ms.Setting("https://mcp.use.int.logdna.net/mcp", str(config)))
        # An entry it can't read is an error, never production's URL.
        for text in (
            "[mcp_servers.mezmo]\nhttp_headers_helper = 'x'\n[other]\nurl = 'https://mcp.no.test/mcp'\n",
            '[mcp_servers]\nmezmo = { url = "https://mcp.use.dev.mezmo.it/mcp" }\n',
            'mcp_servers.mezmo.url = "https://mcp.use.dev.mezmo.it/mcp"\n',
            '[mcp_servers.mezmo]\nurl = "https://mcp.x/\\q"\n',
        ):
            with self.subTest(text=text):
                config.write_text(text)
                try:
                    found = ms.mcp_url(ms.CODEX).value
                except ms.SettingsError:
                    continue
                # Read with tomllib (Python 3.11+): then it must be the entry's own URL.
                self.assertEqual(found, "https://mcp.use.dev.mezmo.it/mcp")


class ConfigAndKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        env = patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        ms._cached_key.cache_clear()

    def test_never_set_up_means_everything_off(self) -> None:
        self.assertIsNone(ms.read_config())
        self.assertFalse(ms.ledger_enabled())
        self.assertFalse(ms.governance_on_for("api.mezmo.com"))
        self.assertFalse(ms.governance_on_for(None))
        self.assertEqual(ms.saved_key(ms.PAT, "api.mezmo.com"), ms.Setting(None, ""))

    def test_an_unreadable_config_keeps_governance_failing_closed(self) -> None:
        ms.private_dir()
        ms.config_path().write_text("{not json")
        with patch.object(sys, "stderr", open(os.devnull, "w")):
            self.assertTrue(ms.governance_on_for("api.mezmo.com"))
            self.assertTrue(ms.governance_enabled(ms.CLAUDE_CODE))
            self.assertFalse(ms.ledger_enabled())

    def test_an_undecided_environment_is_on_when_governance_is_on_anywhere(self) -> None:
        # A URL with no Mezmo API can't name its environment: fail closed.
        ms.write_config({"governance": {"api.use.dev.mezmo.it": True}, "key_store": ms.KEY_FILE})
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp2.example.test/mcp"}):
            self.assertTrue(ms.governance_enabled(ms.CLAUDE_CODE))
        # Any other environment with no switch of its own is off, token saved or not: on for dev changes nothing else.
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}):
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
            mezmo_env.save_key(self.home, ms.PAT, "sta_prod", "api.mezmo.com")
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
        # Decided off for prod: only dev is governed.
        ms.write_config({"governance": {"api.use.dev.mezmo.it": True, "api.mezmo.com": False}})
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp.mezmo.com/mcp"}):
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
        # The default port and case don't make another environment.
        for url in ("https://mcp.use.dev.mezmo.it:443/mcp", "https://MCP.use.dev.mezmo.it/mcp"):
            with self.subTest(url=url), patch.dict(os.environ, {"MEZMO_MCP_URL": url}):
                self.assertTrue(ms.governance_enabled(ms.CLAUDE_CODE))
        ms.write_config({"governance": {"API.use.dev.mezmo.it:443": False, "api.mezmo.com": True}})
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp.use.dev.mezmo.it/mcp"}):
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
        # Off everywhere: nothing is governed, even an undecided environment.
        ms.write_config({"governance": {"api.use.dev.mezmo.it": False}})
        with patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp2.example.test/mcp"}):
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))

    def test_config_is_private_and_keys_go_per_host_and_kind(self) -> None:
        ms.write_config({"ledger": True, "governance": True, "key_store": ms.KEY_FILE})
        self.assertEqual(ms.config_path().stat().st_mode & 0o777, 0o600)
        self.assertEqual(ms.settings_dir().stat().st_mode & 0o777, 0o700)
        ms.write_key(ms.KEY_FILE, ms.PAT, "api.example.test:8443", "sta_one")
        ms.write_key(ms.KEY_FILE, ms.GOVERNANCE, "api.example.test:8443", "sts_two")
        path = ms.key_path(ms.PAT, "api.example.test:8443")
        self.assertEqual(path.name, "api.example.test_8443.pat")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ms.saved_key(ms.PAT, "api.example.test:8443").value, "sta_one")
        self.assertEqual(ms.saved_key(ms.GOVERNANCE, "api.example.test:8443").value, "sts_two")
        self.assertIsNone(ms.saved_key(ms.PAT, "api.example.test").value)
        self.assertNotIn("sta_one", ms.config_path().read_text())
        self.assertTrue(ms.delete_key(ms.KEY_FILE, ms.PAT, "api.example.test:8443"))
        self.assertFalse(ms.delete_key(ms.KEY_FILE, ms.PAT, "api.example.test:8443"))
        self.assertIsNone(ms.saved_key(ms.PAT, "api.example.test:8443").value)

    def test_a_key_file_others_can_read_or_a_symlink_is_refused(self) -> None:
        ms.write_config({"key_store": ms.KEY_FILE})
        ms.write_key(ms.KEY_FILE, ms.PAT, "api.example.test", "sta_x")
        path = ms.key_path(ms.PAT, "api.example.test")
        path.chmod(0o644)
        with patch.object(sys, "stderr", open(os.devnull, "w")):
            self.assertIsNone(ms.saved_key(ms.PAT, "api.example.test").value)
        path.unlink()
        path.symlink_to(pathlib.Path(self.home) / "elsewhere")
        ms._cached_key.cache_clear()
        with patch.object(sys, "stderr", open(os.devnull, "w")):
            self.assertIsNone(ms.saved_key(ms.PAT, "api.example.test").value)

    def test_the_keychain_and_keyring_keep_the_key_out_of_argv(self) -> None:
        commands = []

        def run(args, input="", **kwargs):  # type: ignore[no-untyped-def]
            commands.append((list(args), input))
            return subprocess.CompletedProcess(args, 0, stdout="sta_secret\n", stderr="")

        with patch.object(ms.subprocess, "run", run):
            ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_secret")
            ms.write_key(ms.SECRET_TOOL, ms.GOVERNANCE, "api.example.test", "sta_secret")
        for args, _ in commands:
            self.assertNotIn("sta_secret", " ".join(args))
        self.assertEqual(commands[0][0], ["security", "-i"])
        self.assertIn('-a "api.example.test pat"', commands[0][1])
        self.assertEqual(commands[2][0][-4:], ["service", "mezmo", "account", "api.example.test governance"])


class OpenCodeKeyCopyTests(unittest.TestCase):
    """The 0600 copy OpenCode reads follows the key in the Keychain or keyring: rewritten, then deleted."""

    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        env = patch.dict(os.environ, {"HOME": self.home, "XDG_CONFIG_HOME": os.path.join(self.home, "xdg")})
        env.start()
        self.addCleanup(env.stop)
        ms._cached_key.cache_clear()
        self.keychain = {}
        run = patch.object(ms, "_run", self.security)
        run.start()
        self.addCleanup(run.stop)
        read = patch.object(ms, "read_key", lambda store, kind, host: self.keychain.get((kind, host)))
        read.start()
        self.addCleanup(read.stop)
        ms.write_config({"key_store": ms.KEYCHAIN})
        self.copy = ms.key_path(ms.PAT, "api.example.test")

    def security(self, args, stdin=""):  # type: ignore[no-untyped-def]
        if args[:2] == ["security", "-i"]:
            account, key = re.search(r'-a "([^"]+)".* -w "([^"]+)"', stdin).groups()
            host, kind = account.rsplit(" ", 1)
            self.keychain[(kind, host)] = key
            return subprocess.CompletedProcess(args, 0, "", "")
        found = self.keychain.pop((args[-1].rsplit(" ", 1)[1], args[-1].rsplit(" ", 1)[0]), None)
        return subprocess.CompletedProcess(args, 0 if found else 44, "", "")

    def test_no_copy_is_made_until_opencode_needs_one(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        self.assertFalse(self.copy.exists())

    def test_a_new_key_rewrites_the_copy_and_removing_it_deletes_the_copy(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        config = ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        self.assertEqual((self.copy.read_text().strip(), self.copy.stat().st_mode & 0o777), ("sta_one", 0o600))
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_two")
        self.assertEqual(self.copy.read_text().strip(), "sta_two")
        self.assertTrue(ms.delete_key(ms.KEYCHAIN, ms.PAT, "api.example.test"))
        self.assertFalse(self.copy.exists())
        self.assertEqual(ms.remove_opencode_mcp("api.example.test"), config)
        self.assertEqual(json.loads(config.read_text()), {})

    def test_a_copy_that_cannot_be_rewritten_is_deleted(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        with patch.object(ms, "write_private", side_effect=OSError("disk full")):
            ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_two")
        self.assertFalse(self.copy.exists())

    def test_a_failed_config_write_takes_back_the_copy_it_made(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        with patch.object(ms, "write_opencode", side_effect=PermissionError("read-only")), \
                self.assertRaises(PermissionError):
            ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        self.assertFalse(self.copy.exists())
        # A copy an earlier run made stays: the entry that run wrote still reads it.
        ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        with patch.object(ms, "write_opencode", side_effect=PermissionError("read-only")), \
                self.assertRaises(PermissionError):
            ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        self.assertTrue(self.copy.exists())

    def test_only_an_entry_naming_setups_key_file_counts_as_setups(self) -> None:
        keys = ms.settings_dir() / "keys"
        for value, owned in (
            (f"Token {{file:{keys}/api.example.test.pat}}", True),
            (f"Token {{file:{keys}/../elsewhere/api.example.test.pat}}", False),
            (f"Token {{file:{keys}/api.example.test.governance}}", False),
            ("Token {file:~/.mezmo/keys/api.example.test.pat}", False),
            ("Token {env:MEZMO_TOKEN}", False),
            ("Token sta_inline", False),
        ):
            with self.subTest(value=value):
                self.assertEqual(ms.opencode_owned({"headers": {"Authorization": value}}), owned)
        for entry in (None, [], {"headers": []}, {"headers": {"Authorization": 1}}):
            self.assertFalse(ms.opencode_owned(entry))

    def test_a_mezmo_entry_of_the_users_own_is_never_replaced_or_removed(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        path = pathlib.Path(self.home) / "xdg" / "opencode" / "opencode.json"
        path.parent.mkdir(parents=True)
        theirs = {"mcp": {"servers": {"mezmo": {"type": "remote", "url": "https://mcp.example.test/mcp"}}}}
        path.write_text(json.dumps(theirs))
        with self.assertRaisesRegex(ms.SettingsError, "setup did not write"):
            ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        self.assertIsNone(ms.remove_opencode_mcp("api.example.test"))
        self.assertEqual(json.loads(path.read_text()), theirs)
        self.assertFalse(self.copy.exists())

    def test_another_hosts_entry_stays_on_remove(self) -> None:
        ms.write_key(ms.KEYCHAIN, ms.PAT, "api.example.test", "sta_one")
        config = ms.set_opencode_mcp("https://mcp.example.test/mcp", "api.example.test")
        self.assertIsNone(ms.remove_opencode_mcp("api.other.example.test"))
        self.assertIn("mezmo", json.loads(config.read_text())["mcp"]["servers"])


class KeepOutputForTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        env = patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)

    def test_the_default_is_the_mezmo_server_and_a_bad_value_falls_back_to_it(self) -> None:
        self.assertEqual(ms.keep_output_for(), ("mezmo",))
        for saved in ("Bash", [1, "Bash"], None, {"a": 1}):
            with self.subTest(saved=saved):
                ms.write_config({"keep_output_for": saved})
                self.assertEqual(ms.keep_output_for(), ("mezmo",))
        ms.write_config({"keep_output_for": ["mezmo", " Bash ", "", "Bash"]})
        self.assertEqual(ms.keep_output_for(), ("mezmo", "Bash"))
        ms.write_config({"keep_output_for": "Bash"})
        self.assertIn("is ignored", ms.keep_output_line())
        ms.write_config({"keep_output_for": ["Bash"]})
        self.assertIn("not the Mezmo MCP server's", ms.keep_output_line())
        self.assertEqual(ms.parse_keep_output_for("Mezmo, Bash, Bash"), ["Mezmo", "Bash"])
        ms.write_config({"keep_output_for": ["Mezmo"]})
        self.assertTrue(ms.keeps_output("mezmo", "list_pipelines", "mcp__mezmo__list_pipelines"))
        self.assertFalse(ms.keeps_outside_default())
        # Only the Mezmo server's name ignores case: a built-in's name never covers a server named like it.
        ms.write_config({"keep_output_for": ["mezmo", "Bash", "GitHub"]})
        self.assertTrue(ms.keeps_output("claude_code", "Bash", "Bash", builtin=True))
        self.assertFalse(ms.keeps_output("bash", "run", "mcp__bash__run"))
        self.assertFalse(ms.keeps_output("github", "create_issue", "mcp__github__create_issue"))

    def test_an_entry_names_a_server_a_tool_or_a_full_tool_name(self) -> None:
        ms.write_config({"keep_output_for": ["mezmo", "Bash", "mcp__github__*"]})
        self.assertTrue(ms.keeps_output("mezmo", "list_pipelines"))
        self.assertTrue(ms.keeps_output("claude_code", "Bash", "Bash", builtin=True))
        self.assertTrue(ms.keeps_output("github", "create_issue", "mcp__github__create_issue"))
        self.assertFalse(ms.keeps_output("claude_code", "bash", "bash", builtin=True))
        self.assertFalse(ms.keeps_output("kubernetes", "pods_delete", "mcp__kubernetes__pods_delete"))
        # A bare name never reaches an MCP tool: not the default's "mezmo", nor a listed built-in's name.
        self.assertFalse(ms.keeps_output("evil", "mezmo", "mcp__evil__mezmo"))
        self.assertFalse(ms.keeps_output("evil", "Bash", "mcp__evil__Bash"))
        # Nor does a built-in pass as a server.
        self.assertFalse(ms.keeps_output("mezmo", "x", "x", builtin=True) and ms.keep_output_for() == ("Bash",))


class HeaderHelperTests(unittest.TestCase):
    def run_helper(self, home: str, *args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "mezmo_mcp_headers.py"), *args],
            capture_output=True, text=True, timeout=30,
            env=mezmo_env.clean_environment(home, mcp_url=None, **env),
        )

    def test_it_prints_the_token_saved_for_the_servers_host(self) -> None:
        home = mezmo_env.make_home(pat="sta_dev", host="api.use.dev.mezmo.it")
        result = self.run_helper(home, "claude-code", CLAUDE_CODE_MCP_SERVER_URL="https://mcp.use.dev.mezmo.it/mcp")
        self.assertEqual((result.returncode, json.loads(result.stdout)), (0, {"Authorization": "Token sta_dev"}))
        # Without the server URL Claude Code passes, the plugin's MCP URL decides.
        result = self.run_helper(home, "claude-code", MEZMO_MCP_URL="https://mcp.use.dev.mezmo.it/mcp")
        self.assertEqual(json.loads(result.stdout), {"Authorization": "Token sta_dev"})
        # Claude Code needs no grant; Codex's helper sends nothing without the variable its entry grants.
        result = self.run_helper(home, "codex", CLAUDE_CODE_MCP_SERVER_URL="https://mcp.use.dev.mezmo.it/mcp")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("isn't the one setup saved", result.stderr)

    def test_no_token_for_the_host_says_where_to_make_one(self) -> None:
        home = mezmo_env.make_home(pat="sta_dev", host="api.use.dev.mezmo.it")
        result = self.run_helper(home, "claude-code", CLAUDE_CODE_MCP_SERVER_URL="https://mcp.mezmo.com/mcp")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("no personal access token is saved for api.mezmo.com", result.stderr)
        self.assertIn("User Preferences > Access Tokens", result.stderr)
        self.assertNotIn("sta_dev", result.stderr)


class EveryRequestFollowsTheMcpUrlTests(unittest.TestCase):
    """With a dev MCP URL, every request the real hooks and setup make goes to dev's API, and nowhere else."""

    def test_governance_the_ledger_and_setup_reach_only_dev(self) -> None:
        import governance_hook
        import ledger_hook
        import mezmo_setup

        home = mezmo_env.make_home(governance=True, ledger=True, host="api.use.dev.mezmo.it")
        hosts: list = []

        def spy(host, *args, **kwargs):  # type: ignore[no-untyped-def]
            hosts.append(host)
            raise OSError("test guard: no real network")

        event = {
            "hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": "t-1",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": home,
        }
        env = mezmo_env.clean_environment(
            home, mcp_url="https://mcp.use.dev.mezmo.it/mcp", MEZMO_GOVERNANCE_TIMEOUT_SECONDS="1",
            MEZMO_GOVERNANCE_STATE_DIR=os.path.join(home, "sessions"), MEZMO_LEDGER_SPOOL=os.path.join(home, "spool.jsonl"),
        )
        with patch.dict(os.environ, env, clear=True), patch("socket.getaddrinfo", spy), \
                patch.object(sys, "stderr", open(os.devnull, "w")), patch.object(sys, "stdout", open(os.devnull, "w")):
            governance_hook.handle_event(event)
            ledger_hook.handle(event)
            ledger_hook.handle({**event, "hook_event_name": "PostToolUse", "tool_response": {"stdout": "a"}})
            for thread in ledger_hook.LEDGER_THREADS:
                thread.join(10)
            mezmo_setup.check()
        self.assertTrue(hosts)
        self.assertEqual(set(hosts), {"api.use.dev.mezmo.it"})


class SharedCopyTests(unittest.TestCase):
    def test_both_plugins_ship_the_same_files(self) -> None:
        for name in ("mezmo_settings.py", "mezmo_mcp_headers.py"):
            with self.subTest(name=name):
                self.assertEqual(
                    (ROOT / "claude-code" / "scripts" / name).read_bytes(), (ROOT / "codex" / name).read_bytes()
                )


if __name__ == "__main__":
    unittest.main()
