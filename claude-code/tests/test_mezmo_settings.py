"""Tests for scripts/mezmo_settings.py and scripts/mezmo_mcp_headers.py, shared with the Codex plugin."""

import getpass
import io
import json
import os
import pathlib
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
        env = patch.dict(os.environ, {"HOME": self.home, "MEZMO_ACCOUNT": ""})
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

    def test_a_line_break_or_control_character_is_refused_before_any_store_runs(self) -> None:
        # security -i reads one command per line: a newline in a value would start a second command.
        commands = []

        def run(args, input="", **kwargs):  # type: ignore[no-untyped-def]
            commands.append((list(args), input))
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        cases = [
            ("api.example.test", "sta_cut\ndelete-generic-password -s mezmo"),
            ("api.example.test", "sta_cut\rmore"),
            ("api.example.test", "sta_cut\x00more"),
            ("api.example.test", "sta_cut\x1bmore"),
            ("api.example.test", "sta_cut more"),
            ("api.example.test\ndelete-keychain x", "sta_fine"),
        ]
        with patch.object(ms.subprocess, "run", run):
            for store in (ms.KEYCHAIN, ms.SECRET_TOOL, ms.KEY_FILE):
                for host, key in cases:
                    with self.subTest(store=store, host=host, key=key):
                        with self.assertRaises(ms.SettingsError) as caught:
                            ms.write_key(store, ms.PAT, host, key)
                        self.assertNotIn("sta_", str(caught.exception))
        self.assertEqual(commands, [])
        self.assertFalse((ms.settings_dir() / "keys").exists())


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

    def test_the_line_says_what_keeps_output_does_for_mezmos_own_tools(self) -> None:
        # sd:14257: a pattern covers the Mezmo server's tools too, under the name each plugin's calls carry.
        not_kept = "not the Mezmo MCP server's"
        cases = ((["Bash"], False, False, not_kept), (["mcp__github__*"], False, False, not_kept),
                 (["mezmo"], True, True, None), (["Bash", "mcp__*"], True, True, None), (["*"], True, True, None),
                 (["mcp__*mezmo__*"], True, True, None),
                 (["mcp__mezmo__*", "mcp__plugin_mezmo_mezmo__*"], True, True, None),
                 (["mcp__mezmo__*"], False, True, "Claude Code keeps none, Codex keeps all"),
                 (["mcp__plugin_mezmo_mezmo__*"], True, False, "Claude Code keeps all, Codex keeps none"),
                 (["mcp__mezmo__list_*"], False, True, "Claude Code keeps none, Codex keeps only those that match"),
                 (["mcp__mezmo__*", "mcp__plugin_mezmo_mezmo__get_pipeline"], True, True,
                  "Claude Code keeps only those that match, Codex keeps all"),
                 (["*__list_pipelines", "mcp__mezmo__list_*"], True, True,
                  "Claude Code keeps only those that match, Codex keeps only those that match"),
                 (["*__get_pipeline"], True, True,
                  "Claude Code keeps only those that match, Codex keeps only those that match"),
                 (["mcp__plugin_*_pipeline"], True, False,
                  "Claude Code keeps only those that match, Codex keeps none"),
                 (["mcp__mezm[op]__get_*"], False, True,
                  "Claude Code keeps none, Codex keeps only those that match"),
                 (["*__list_ledger_entries"], True, True, "Claude Code keeps only those that match, Codex keeps only those that match"))
        for listed, claude, codex, shown in cases:
            with self.subTest(listed=listed):
                ms.write_config({"keep_output_for": listed})
                tools = ("list_ledger_entries", "get_pipeline", "list_pipelines")
                for prefix, kept in (("mcp__plugin_mezmo_mezmo__", claude), ("mcp__mezmo__", codex)):
                    self.assertEqual(any(ms.keeps_output("mezmo", tool, prefix + tool) for tool in tools), kept)
                line = ms.keep_output_line()
                # The preview's config, not yet saved, reads the same.
                self.assertEqual(ms.keep_output_line({"keep_output_for": listed}), line)
                if shown:
                    self.assertIn(shown, line)
                else:
                    self.assertNotIn("Mezmo MCP server's", line)
                if shown != not_kept:
                    self.assertNotIn(not_kept, line)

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
        self.assertIn("no personal access token or governance service token is saved for api.mezmo.com",
                      result.stderr)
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


USER_ID = "64f1c2e5a1b2c3d4e5f6a7b8"
BASE = "https://api.example.test"
PROBE = {"decision_id": "d-1", "items": []}


class FakeMezmo:
    """Mezmo's answers for connect_agent, by method and path; records each request."""

    def __init__(self, **answers) -> None:  # type: ignore[no-untyped-def]
        self.answers = {"tokens": (200, {"data": [{"user_id": USER_ID, "trailer": "a3f1"}]}),
                        "register": (201, {"agent_id": "a-1"}), "authorize": (200, {"approved": True}),
                        "cancel": (200, {"approved": False}), **answers}
        self.calls: list = []

    def __call__(self, method, url, payload):  # type: ignore[no-untyped-def]
        self.calls.append((method, url, payload))
        step = {("GET", ms.TOKENS_PATH): "tokens", ("POST", ms.AGENT_PATH): "register",
                ("POST", ms.GOVERNANCE_PATH): "authorize", ("DELETE", ms.GOVERNANCE_PATH): "cancel"}
        answer = self.answers[step[(method, url[len(BASE):].split("?")[0])]]
        if isinstance(answer, list):
            # Answers in turn, for a step sent more than once.
            answer = answer.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def steps(self) -> list:
        return [(method, url[len(BASE):]) for method, url, _ in self.calls]


ADMIN_KEY = "admin-key-3f9d6c20"
ALLOW_ALL = {"policy_id": "p-allow", "name": ms.ALLOW_ALL_POLICY, "default_action": {"recourse": "allow"}, "rules": []}
IDENTITY = ("pat on box", "4f0c6a52-6f0e-5d1c-9b55-0d8a1f2b3c4d")
AGENT = {"agent_id": "a-1", "name": "pat on box", "instance_id": IDENTITY[1], "policy_id": None, "user_id": USER_ID,
         "status": "active"}


class FakeAdmin:
    """Mezmo's answers to the admin key's calls, by method and path; records each request and the key it came with."""

    def __init__(self, policies: list = (), agents: list = (AGENT,), **answers) -> None:  # type: ignore[no-untyped-def]
        self.answers = {"policies": (200, {"data": list(policies), "meta": {"page": {"next": None}}}),
                        "create": (201, {"data": {**ALLOW_ALL, "policy_id": "p-new"}}),
                        "agents": (200, {"data": [dict(agent) for agent in agents]}),
                        "assign": (200, {"data": {}}), **answers}
        self.calls: list = []
        self.keys: list = []

    def sender(self, key: str):  # type: ignore[no-untyped-def]
        self.keys.append(key)

        def call(method, url, payload):  # type: ignore[no-untyped-def]
            self.calls.append((method, url[len(BASE):], payload))
            path = url[len(BASE):].split("?")[0]
            step = {("GET", ms.POLICY_PATH): "policies", ("POST", ms.POLICY_PATH): "create",
                    ("GET", ms.AGENT_PATH): "agents"}.get((method, path))
            if step is None and method == "GET" and path.startswith(ms.AGENT_PATH + "/"):
                # The read-back after the assign: by default the agent holds what the PUT sent.
                put = [sent for verb, _, sent in self.calls if verb == "PUT"]
                return self.answers.get("readback") or (200, {"data": {**AGENT, **(put[-1] if put else {})}})
            return self.answers[step or ("assign" if method == "PUT" else "none")]
        return call

    def steps(self) -> list:
        return [(method, path.split("?")[0]) for method, path, _ in self.calls]


class DefaultPolicyBridgeTests(unittest.TestCase):
    """MEZMO_EXPERIMENTAL=admin-default-policy, a bridge until LOG-25677: setup gives the agent an allow-all policy."""

    def setUp(self) -> None:
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        self.key_file = folder / "admin"
        self.key_file.write_text(ADMIN_KEY + "\n")
        self.key_file.chmod(0o600)
        self.env = {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(self.key_file)}

    def connect(self, admin: FakeAdmin, env: dict = None, **answers):  # type: ignore[no-untyped-def]
        answers.setdefault("authorize", [(403, {"code": "EPOLICYUNASSIGNED"}), (200, {"approved": True})])
        mezmo = FakeMezmo(**answers)
        with patch.dict(os.environ, self.env if env is None else env), \
                patch("getpass.getpass", side_effect=AssertionError("asked for a key")), \
                patch.object(sys, "stderr", io.StringIO()) as err:
            result = ms.connect_agent(mezmo, BASE, PROBE, "claude_code", IDENTITY, admin.sender)
        self.assertNotIn(ADMIN_KEY, result.detail + err.getvalue())
        return result, mezmo

    def test_without_the_flag_the_admin_key_is_never_read(self) -> None:
        admin = FakeAdmin()
        for env in ({"MEZMO_EXPERIMENTAL": "", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": str(self.key_file)},
                    {"MEZMO_EXPERIMENTAL": "admin-policy-apply"}):
            with self.subTest(env=env["MEZMO_EXPERIMENTAL"]):
                result, _ = self.connect(admin, env)
                self.assertEqual(result.detail, ms.NO_DEFAULT_POLICY)
        for value in ("1", "admin-default-polcy"):
            with self.subTest(value=value):
                result, _ = self.connect(admin, {**self.env, "MEZMO_EXPERIMENTAL": value})
                self.assertFalse(result.ok)
                self.assertIn("which is no experimental flag", result.detail)
        self.assertEqual(admin.keys, [])

    def test_the_flag_creates_the_allow_all_policy_and_assigns_it(self) -> None:
        admin = FakeAdmin()
        result, mezmo = self.connect(admin)
        self.assertTrue(result.ok, result.detail)
        self.assertTrue(result.detail.startswith("[experimental: admin-default-policy]"), result.detail)
        self.assertEqual(admin.keys, [ADMIN_KEY])
        # The agent is read, and proven the token user's own, before the admin key writes anything.
        self.assertEqual(admin.steps(), [("GET", ms.AGENT_PATH), ("GET", ms.POLICY_PATH), ("POST", ms.POLICY_PATH),
                                         ("PUT", f"{ms.AGENT_PATH}/a-1"), ("GET", f"{ms.AGENT_PATH}/a-1")])
        created = admin.calls[2][2]
        self.assertEqual((created["name"], created["default_action"], created["rules"]),
                         (ms.ALLOW_ALL_POLICY, {"recourse": "allow"}, []))
        self.assertEqual(admin.calls[3][2], {"name": "pat on box", "policy_id": "p-new"})
        # The test call runs again with the personal access token, never the admin key.
        self.assertEqual([step for step in mezmo.steps() if "authorize" in step[1]],
                         [("POST", "/governance/workflow/authorize?response_type=poll")] * 2)

    def test_an_earlier_runs_allow_all_policy_is_reused(self) -> None:
        admin = FakeAdmin(policies=[{"policy_id": "p-other", "name": "Other"}, ALLOW_ALL])
        result, _ = self.connect(admin, register=(409, {"code": "ECONFLICT"}))
        self.assertTrue(result.ok, result.detail)
        self.assertNotIn(("POST", ms.POLICY_PATH), admin.steps())
        self.assertEqual(admin.calls[-2][2], {"name": "pat on box", "policy_id": "p-allow"})

    def test_a_policy_of_that_name_with_rules_is_left_alone(self) -> None:
        admin = FakeAdmin(policies=[{**ALLOW_ALL, "rules": [{"rule_id": "r-1"}]}])
        result, _ = self.connect(admin)
        self.assertFalse(result.ok)
        self.assertIn("leaves it alone", result.detail)
        self.assertEqual(admin.steps(), [("GET", ms.AGENT_PATH), ("GET", ms.POLICY_PATH)])

    def test_another_users_agent_on_the_same_instance_is_never_assigned(self) -> None:
        # An admin key for another account, or another user's agent with this machine's instance id, must not
        # be put on allow-all: the agent must be the personal access token user's own.
        for agents in ([{**AGENT, "user_id": "5e0c1d2f3a4b5c6d7e8f9a0b"}],
                       [{key: value for key, value in AGENT.items() if key != "user_id"}], []):
            with self.subTest(agents=agents):
                admin = FakeAdmin(agents=agents)
                result, _ = self.connect(admin)
                self.assertFalse(result.ok, result.detail)
                self.assertIn("no agent of this personal access token's user", result.detail)
                self.assertEqual([step for step in admin.steps() if step[0] != "GET"], [])

    def test_an_unknown_token_user_sends_no_admin_call(self) -> None:
        admin = FakeAdmin()
        result, _ = self.connect(admin, tokens=(403, {}))
        self.assertFalse(result.ok, result.detail)
        self.assertIn("can't tell whose agent", result.detail)
        self.assertEqual((admin.calls, admin.keys), ([], []))

    def test_a_created_policy_that_is_not_allow_all_is_not_assigned(self) -> None:
        for data in ({**ALLOW_ALL, "policy_id": "p-new", "default_action": {"recourse": "deny"}},
                     {**ALLOW_ALL, "policy_id": "p-new", "rules": [{"rule_id": "r-1"}]},
                     {"policy_id": "p-new", "name": ms.ALLOW_ALL_POLICY}):
            with self.subTest(data=data):
                admin = FakeAdmin(create=(201, {"data": data}))
                result, _ = self.connect(admin)
                self.assertFalse(result.ok, result.detail)
                self.assertIn("p-new", result.detail)
                self.assertIn("not allow-all", result.detail)
                self.assertNotIn("PUT", [method for method, _ in admin.steps()])

    def test_an_agent_given_a_policy_meanwhile_is_not_overwritten(self) -> None:
        admin = FakeAdmin(agents=[{**AGENT, "policy_id": "p-theirs"}])
        result, _ = self.connect(admin)
        self.assertFalse(result.ok)
        self.assertIn("has policy p-theirs by now", result.detail)
        self.assertNotIn("PUT", [method for method, _ in admin.steps()])

    def test_an_agent_record_without_a_policy_id_key_is_not_assigned(self) -> None:
        # ai-governance-service schema/agent.js:139 shows policy_id null until one is assigned; a record that
        # leaves the key out proves nothing, so the agent may hold a policy the PUT would replace.
        record = {key: value for key, value in AGENT.items() if key != "policy_id"}
        admin = FakeAdmin(agents=[record])
        result, mezmo = self.connect(admin)
        self.assertFalse(result.ok, result.detail)
        self.assertIn("shows no policy_id", result.detail)
        self.assertIn("nothing was changed", result.detail)
        self.assertNotIn("PUT", [method for method, _ in admin.steps()])
        self.assertEqual([step for step in mezmo.steps() if step == ("POST", ms.AGENT_PATH)], [("POST", ms.AGENT_PATH)])

    def test_an_agent_record_with_an_unexpected_policy_id_is_not_assigned(self) -> None:
        for value in (0, False, [], {}, 7, True, {"policy_id": "p-theirs"}, ["p-theirs"]):
            with self.subTest(value=value):
                admin = FakeAdmin(agents=[{**AGENT, "policy_id": value}])
                result, _ = self.connect(admin)
                self.assertFalse(result.ok, result.detail)
                self.assertIn("shows no policy_id", result.detail)
                self.assertNotIn("PUT", [method for method, _ in admin.steps()])

    def test_an_agent_record_with_null_or_empty_policy_id_is_assigned(self) -> None:
        for value in (None, ""):
            with self.subTest(value=value):
                admin = FakeAdmin(agents=[{**AGENT, "policy_id": value}])
                result, _ = self.connect(admin)
                self.assertTrue(result.ok, result.detail)
                self.assertEqual([method for method, _ in admin.steps()].count("PUT"), 1)

    def test_a_read_back_without_a_policy_id_is_reported_unknown(self) -> None:
        for back in ({key: value for key, value in AGENT.items() if key != "policy_id"}, {**AGENT, "policy_id": 0},
                     {**AGENT, "policy_id": {"policy_id": "p-new"}}):
            with self.subTest(back=back):
                admin = FakeAdmin(readback=(200, {"data": back}))
                result, mezmo = self.connect(admin)
                self.assertFalse(result.ok, result.detail)
                self.assertIn("which policy it has is unknown", result.detail)
                self.assertNotIn("someone assigned it another policy", result.detail)
                # One PUT, then the read-back: no second PUT and no second test call.
                self.assertEqual(admin.steps()[-2:], [("PUT", f"{ms.AGENT_PATH}/a-1"), ("GET", f"{ms.AGENT_PATH}/a-1")])
                self.assertEqual([method for method, _ in admin.steps()].count("PUT"), 1)
                self.assertEqual(len([step for step in mezmo.steps() if "authorize" in step[1]]), 1)

    def test_a_read_back_with_another_policy_is_reported_not_claimed(self) -> None:
        # Mezmo has no conditional assign: a policy an admin assigns right after the PUT wins, and the read-back
        # is the only place setup sees it. The probe would pass under the admin's policy too.
        admin = FakeAdmin(readback=(200, {"data": {**AGENT, "policy_id": "p-theirs"}}))
        result, _ = self.connect(admin)
        self.assertFalse(result.ok, result.detail)
        self.assertIn("reads back policy p-theirs, not p-new", result.detail)
        self.assertEqual(admin.steps()[-2:], [("PUT", f"{ms.AGENT_PATH}/a-1"), ("GET", f"{ms.AGENT_PATH}/a-1")])

    def test_an_assign_that_cannot_be_read_back_is_not_claimed(self) -> None:
        for answer in ((500, {}), (200, {"data": {**AGENT, "agent_id": "a-2", "policy_id": "p-new"}})):
            with self.subTest(answer=answer):
                admin = FakeAdmin(readback=answer)
                result, _ = self.connect(admin)
                self.assertFalse(result.ok, result.detail)
                self.assertIn("could not be read back", result.detail)

    def test_no_agent_after_enodefaultpolicy_changes_nothing(self) -> None:
        # The admin key can't show an unregistered agent is the token user's, so it writes nothing. Today's
        # service sends no ENODEFAULTPOLICY (ai-governance-service lib/ and routes/ hold none).
        admin = FakeAdmin(agents=[])
        result, mezmo = self.connect(admin, register=[(400, {"code": "ENODEFAULTPOLICY"}), (201, {})],
                                     authorize=(200, {"approved": True}))
        self.assertFalse(result.ok, result.detail)
        self.assertIn("no agent of this personal access token's user", result.detail)
        self.assertEqual(admin.steps(), [("GET", ms.AGENT_PATH)])
        self.assertEqual([step for step in mezmo.steps() if step == ("POST", ms.AGENT_PATH)], [("POST", ms.AGENT_PATH)])

    def test_a_refused_assign_names_the_policy_and_the_key_stays_hidden(self) -> None:
        admin = FakeAdmin(assign=(403, {"code": "EFORBIDDEN", "message": f"bad key {ADMIN_KEY}"}))
        result, _ = self.connect(admin)
        self.assertFalse(result.ok)
        self.assertIn("refused assigning the policy to the agent with the admin key (HTTP 403, EFORBIDDEN)", result.detail)
        self.assertIn("p-new", result.detail)

    def test_a_bad_flag_or_key_file_sends_no_request_with_either_key(self) -> None:
        # Found after registration, the run would stop with an agent already registered for this token.
        self.key_file.chmod(0o640)
        cases = ({**self.env, "MEZMO_EXPERIMENTAL": "1"}, {**self.env, "MEZMO_EXPERIMENTAL": "admin-default-polcy"},
                 self.env)
        for env in cases:
            for authorize in ((200, {"approved": True}), [(403, {"code": "EPOLICYUNASSIGNED"})]):
                with self.subTest(flag=env["MEZMO_EXPERIMENTAL"], authorize=authorize):
                    admin = FakeAdmin()
                    result, mezmo = self.connect(admin, env, authorize=authorize)
                    self.assertFalse(result.ok, result.detail)
                    self.assertEqual((mezmo.calls, admin.calls, admin.keys), ([], [], []))

    def test_a_key_file_group_or_others_may_read_is_refused_before_any_call(self) -> None:
        for mode in (0o640, 0o604):
            with self.subTest(mode=oct(mode)):
                self.key_file.chmod(mode)
                admin = FakeAdmin()
                result, _ = self.connect(admin)
                self.assertFalse(result.ok)
                self.assertIn(f"has mode {mode:o}; run chmod 600 on it", result.detail)
                self.assertEqual(admin.keys, [])

    def bridge_without_a_key_file(self, admin: FakeAdmin, stdin, ask):  # type: ignore[no-untyped-def]
        env = {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": ""}
        request = {"name": "pat on box", "instance_id": IDENTITY[1], "user_id": USER_ID}
        with patch.dict(os.environ, env), patch.object(sys, "stdin", stdin):
            return ms.default_policy_bridge(FakeMezmo(), BASE, PROBE, request, admin.sender, ask=ask)

    def test_with_stdin_redirected_no_key_is_read(self) -> None:
        # getpass with no terminal reads the key from stdin as typed, echoed: the bridge must not ask at all.
        asked: list = []

        def echoing(prompt: str) -> str:
            asked.append(prompt)
            return sys.stdin.readline()
        admin = FakeAdmin()
        result = self.bridge_without_a_key_file(admin, io.StringIO(ADMIN_KEY + "\n"), echoing)
        self.assertFalse(result.ok, result.detail)
        self.assertIn("name a 0600 file holding it in MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE", result.detail)
        self.assertIn("nothing was changed", result.detail)
        self.assertEqual((asked, admin.calls, admin.keys), ([], [], []))

    def test_a_getpass_that_would_echo_reads_no_key(self) -> None:
        # A terminal whose echo can't be turned off: getpass warns (GetPassWarning), then reads the key echoed.
        import warnings

        def falls_back(prompt: str) -> str:
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
            return ADMIN_KEY

        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True
        admin = FakeAdmin()
        result = self.bridge_without_a_key_file(admin, Terminal(), falls_back)
        self.assertFalse(result.ok, result.detail)
        self.assertIn("name a 0600 file holding it in MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE", result.detail)
        self.assertEqual((admin.calls, admin.keys), ([], []))

    def test_with_no_key_file_the_key_is_typed_into_getpass(self) -> None:
        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True
        admin = FakeAdmin()
        env = {"MEZMO_EXPERIMENTAL": "admin-default-policy", "MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE": ""}
        mezmo = FakeMezmo()
        with patch.dict(os.environ, env), patch.object(sys, "stdin", Terminal()):
            result = ms.default_policy_bridge(mezmo, BASE, PROBE, {"name": "pat on box", "instance_id": IDENTITY[1],
                                                                    "user_id": USER_ID},
                                              admin.sender, ask=lambda prompt: f" {ADMIN_KEY} ")
            self.assertTrue(result.ok, result.detail)
            self.assertEqual(admin.keys, [ADMIN_KEY])

            def no_terminal(prompt: str) -> str:
                raise EOFError
            result = ms.default_policy_bridge(mezmo, BASE, PROBE, {"instance_id": "x", "user_id": USER_ID}, admin.sender,
                                              ask=no_terminal)
            self.assertFalse(result.ok)
            self.assertIn("name a 0600 file holding it in MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE", result.detail)


class ExperimentalFlagTests(unittest.TestCase):
    def test_flags_are_off_unless_named_and_unknown_names_are_refused(self) -> None:
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": " admin-default-policy , "}):
            self.assertTrue(ms.experimental("admin-default-policy"))
            self.assertFalse(ms.experimental("admin-policy-apply"))
        for value in ("1", "admin-default-policy,bogus"):
            with self.subTest(value=value), patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": value}):
                with self.assertRaisesRegex(ms.SettingsError, "which is no experimental flag"):
                    ms.experimental("admin-default-policy")
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(any(ms.experimental(flag) for flag in ms.EXPERIMENTAL_FLAGS))

    def test_every_flag_names_the_ticket_that_retires_it(self) -> None:
        for flag, ticket in ms.EXPERIMENTAL_FLAGS.items():
            # A Jira ticket, or for a feature still in trial, the work item that takes it out of experimental.
            self.assertRegex(ticket, r"^([A-Z]+-\d+|sd:\d+)$", flag)

    def test_the_readme_documents_every_flag_with_its_ticket_and_how_to_turn_it_on(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        section = text[text.index("### Experimental demo flags"):]
        section = section[:section.index("\n## ")]
        rows = [[cell.strip() for cell in line.strip("|").split(" | ")]
                for line in section.splitlines() if line.startswith("| `")]
        self.assertEqual({row[0].strip("`"): row[-1] for row in rows}, ms.EXPERIMENTAL_FLAGS)
        self.assertIn("MEZMO_EXPERIMENTAL=scan,signup-link claude", section)


class ConnectAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        # The shell's MEZMO_EXPERIMENTAL and its key file stay out: each bridge test sets its own.
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("MEZMO_EXPERIMENTAL", None)
        os.environ.pop("MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE", None)

    def connect(self, **answers):  # type: ignore[no-untyped-def]
        mezmo = FakeMezmo(**answers)
        return ms.connect_agent(mezmo, BASE, PROBE, "claude_code", IDENTITY), mezmo

    def test_registers_for_the_caller_with_no_policy_then_runs_the_test_call(self) -> None:
        result, mezmo = self.connect()
        self.assertTrue(result.ok, result.detail)
        self.assertIn("registered the agent", result.detail)
        self.assertEqual(mezmo.steps(), [("GET", "/v3/auth/token"), ("POST", "/v3/governance/agent"),
                                         ("POST", "/governance/workflow/authorize?response_type=poll")])
        self.assertEqual(mezmo.calls[1][2], {"name": "pat on box", "runtime_name": "claude_code",
                                             "instance_id": IDENTITY[1], "user_id": USER_ID})
        self.assertEqual(mezmo.calls[2][2], PROBE)

    def test_a_409_whose_test_call_passes_reuses_the_agent(self) -> None:
        # Setup again, or setup in the other plugin: the token already has its agent.
        result, _ = self.connect(register=(409, {"code": "ECONFLICT"}))
        self.assertTrue(result.ok, result.detail)
        self.assertIn("already registered", result.detail)
        # It may be the other plugin's: Mezmo doesn't say, so this names no agent.
        self.assertNotIn(IDENTITY[0], result.detail)
        self.assertIn("Plugins that share a token run as one agent", result.detail)

    def test_a_409_whose_test_call_finds_no_agent_means_the_instance_id_is_taken(self) -> None:
        result, _ = self.connect(register=(409, {"code": "ECONFLICT"}), authorize=(403, {"code": "ENOAGENT"}))
        self.assertFalse(result.ok)
        self.assertIn(f"another active agent already has the instance id {IDENTITY[1]!r}", result.detail)
        self.assertIn("An admin can deactivate it", result.detail)

    def test_an_existing_agent_with_no_policy_is_named_as_such_not_a_missing_default(self) -> None:
        result, _ = self.connect(register=(409, {"code": "ECONFLICT"}), authorize=(403, {"code": "EPOLICYUNASSIGNED"}))
        self.assertFalse(result.ok)
        self.assertIn("the agent already registered for this personal access token has no policy", result.detail)
        self.assertNotEqual(result.detail, ms.NO_DEFAULT_POLICY)
        result, _ = self.connect(authorize=(403, {"code": "EPOLICYUNASSIGNED"}))
        self.assertEqual(result.detail, ms.NO_DEFAULT_POLICY)

    def test_a_new_agent_the_test_call_cant_find_yet_means_run_again(self) -> None:
        result, _ = self.connect(authorize=(403, {"code": "ENOAGENT"}))
        self.assertFalse(result.ok)
        self.assertIn("run setup again in a minute", result.detail)
        self.assertNotIn("instance id", result.detail)

    def test_a_refused_test_call_gives_no_registration_permission_hints(self) -> None:
        for status in (400, 403, 500):
            with self.subTest(status=status):
                result, _ = self.connect(authorize=(status, {"code": "EFORBIDDEN"}))
                self.assertFalse(result.ok)
                self.assertIn("refused the test call", result.detail)
                for hint in ("agent:write", "service_account:read", "access_token:read"):
                    self.assertNotIn(hint, result.detail)
        result, _ = self.connect(register=(403, {"code": "EFORBIDDEN"}))
        self.assertIn("agent:write", result.detail)

    def test_a_deactivated_agent_needs_a_new_token(self) -> None:
        for register in ((201, {}), (409, {"code": "ECONFLICT"})):
            with self.subTest(register=register[0]):
                result, _ = self.connect(register=register, authorize=(403, {"code": "EAGENTINACTIVE"}))
                self.assertFalse(result.ok)
                self.assertIn("was deactivated", result.detail)
                self.assertIn("A new token is needed", result.detail)

    def test_no_policy_on_the_test_call_means_no_default_policy(self) -> None:
        # Today's API (ai-governance-service lib/policy/authorize.js): an agent with policy_id null is EPOLICYUNASSIGNED.
        result, _ = self.connect(authorize=(403, {"code": "EPOLICYUNASSIGNED"}))
        self.assertFalse(result.ok)
        self.assertIn("no default policy", result.detail)
        self.assertIn("An admin must set one", result.detail)
        self.assertNotIn("stays off", result.detail)  # the caller says what state governance is in

    def test_enodefaultpolicy_on_registration_stops_before_the_test_call(self) -> None:
        result, mezmo = self.connect(register=(409, {"code": "ENODEFAULTPOLICY"}))
        self.assertFalse(result.ok)
        self.assertIn("An admin must set one", result.detail)
        self.assertEqual(len(mezmo.calls), 2)

    def test_a_token_without_the_permissions_names_them(self) -> None:
        result, mezmo = self.connect(register=(403, {"code": "EACCESS"}))
        self.assertFalse(result.ok)
        self.assertIn("agent:write or service_account:read", result.detail)
        self.assertEqual(len(mezmo.calls), 2)

    def test_without_the_token_list_it_registers_with_no_user_id(self) -> None:
        # After LOG-25776 the API takes no user_id; until then a 400 says which permission lists it.
        result, mezmo = self.connect(tokens=(403, {"code": "EACCESS"}))
        self.assertTrue(result.ok, result.detail)
        self.assertNotIn("user_id", mezmo.calls[1][2])
        result, _ = self.connect(tokens=(403, {}), register=(400, {"code": "EINVAL"}))
        self.assertFalse(result.ok)
        self.assertIn("access_token:read", result.detail)

    def test_a_server_too_old_for_user_bound_agents_says_so(self) -> None:
        # ai-governance-service before 9.18.0 takes only service_account_id: a body naming user_id fails its
        # schema with 400 EINVAL (sd:14191). The API URL is right, so the message must not blame it.
        result, mezmo = self.connect(register=(400, {"code": "EINVAL", "message": "Bad Request"}))
        self.assertFalse(result.ok)
        self.assertTrue(result.old_server)
        self.assertIn("9.18.0", result.detail)
        self.assertIn("governance service token", result.detail)
        self.assertNotIn("API URL", result.detail)
        self.assertEqual(len(mezmo.calls), 2)
        # Without a user id the 400 can be the newer server's own: its message stays, and no fallback is offered.
        result, _ = self.connect(tokens=(403, {}), register=(400, {"code": "EINVAL"}))
        self.assertFalse(result.old_server)
        for answer in ((400, {"code": "EBADREQUEST"}), (500, {"code": "EINVAL"}), (403, {"code": "EINVAL"})):
            with self.subTest(answer=answer):
                result, _ = self.connect(register=answer)
                self.assertFalse(result.ok)
                self.assertFalse(result.old_server)

    def test_a_failed_token_list_is_unknown_not_a_missing_user_id(self) -> None:
        for status in (401, 500):
            with self.subTest(status=status):
                result, mezmo = self.connect(tokens=(status, {}))
                self.assertFalse(result.ok)
                self.assertIn(f"HTTP {status}", result.detail)
                self.assertEqual(len(mezmo.calls), 1)

    def test_a_test_call_held_for_a_person_passes_and_is_withdrawn(self) -> None:
        for cancel in ((200, {}), OSError("unreachable")):
            with self.subTest(cancel=cancel):
                result, mezmo = self.connect(authorize=(207, {"approved": False, "pending": True}), cancel=cancel)
                self.assertTrue(result.ok, result.detail)
                self.assertEqual(mezmo.steps()[-1], ("DELETE", "/governance/workflow/authorize?decision_id=d-1"))


MACHINE = "0123456789abcdef0123456789abcdef"


class InstanceIdTests(unittest.TestCase):
    """Which agent registered again is the same one: an id that drifts leaves the old agent behind."""

    def identity(self, *args: str, user: str = "pat", host: str = "box.example.test", machine: str = MACHINE) -> tuple:
        with patch("getpass.getuser", return_value=user), patch("socket.gethostname", return_value=host), \
                patch.object(ms, "machine_id", return_value=machine):
            return ms.agent_identity(*(args or ("Claude Code", "claude_code")))

    def test_the_formula_never_changes(self) -> None:
        # Hardcoded: a new value here means every registered agent would get a new id.
        self.assertEqual(self.identity(), ("Claude Code for pat on box", "2a91c3c1-ec0f-5ad5-82e9-3479c532687f"))
        self.assertEqual(self.identity("LangChain", "langchain", "billing"), ("billing for pat on box", "db24a0b7-b711-5b7e-831b-ee270b9a2076"))

    def test_client_app_user_and_machine_each_give_another_id(self) -> None:
        ids = [self.identity()[1], self.identity("Codex", "codex")[1], self.identity("x", "claude_code", "app")[1],
               self.identity(user="sam")[1], self.identity(machine="f" * 32)[1]]
        self.assertEqual(len(set(ids)), len(ids))
        # Neighbouring parts can't run together.
        self.assertNotEqual(self.identity("x", "ab", "c")[1], self.identity("x", "a", "bc")[1])

    def test_an_app_name_in_another_casing_or_spacing_is_the_same_app(self) -> None:
        first = self.identity("LangChain", "langchain", "Caf\u00e9 Agent")
        for app in ("caf\u00e9 agent", "CAF\u00c9 AGENT", "Cafe\u0301  Agent "):
            with self.subTest(app=app):
                self.assertEqual(self.identity("LangChain", "langchain", app)[1], first[1])
        self.assertNotEqual(self.identity("LangChain", "langchain", "Caf\u00e9-Agent")[1], first[1])
        # Only the id: the name people read keeps its casing.
        self.assertEqual(first[0], "Caf\u00e9 Agent for pat on box")

    def test_casing_joins_machines_but_not_users(self) -> None:
        self.assertEqual(self.identity(machine="1A2B")[1], self.identity(machine="1a2b")[1])
        self.assertEqual(self.identity(machine="", host="BOX")[1], self.identity(machine="", host="box")[1])
        self.assertNotEqual(self.identity(user="Pat")[1], self.identity()[1])

    def test_a_new_host_name_keeps_the_id_unless_there_is_no_machine_id(self) -> None:
        self.assertEqual(self.identity()[1], self.identity(host="renamed")[1])
        self.assertEqual(self.identity(machine="")[1], self.identity(machine="", host="box.other.test")[1])
        self.assertNotEqual(self.identity(machine="")[1], self.identity(machine="", host="renamed")[1])

    def test_a_user_name_that_is_no_utf_8_still_gets_an_id(self) -> None:
        self.assertRegex(self.identity(user="p\udce9")[1], r"^[0-9a-f-]{36}$")

    def test_the_machine_id_is_never_sent_or_shown(self) -> None:
        mezmo = FakeMezmo()
        identity = self.identity()
        result = ms.connect_agent(mezmo, BASE, PROBE, "claude_code", identity)
        self.assertTrue(result.ok, result.detail)
        self.assertNotIn(MACHINE, f"{identity} {mezmo.calls} {result.detail}")

    def test_linux_reads_the_first_usable_file(self) -> None:
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        first, second = folder / "dbus", folder / "etc"
        with patch.object(ms, "MACHINE_ID_FILES", (str(first), str(second))):
            self.assertEqual(ms.machine_id("linux"), "")
            second.write_text(MACHINE + "\n")
            self.assertEqual(ms.machine_id("linux"), MACHINE)
            for unusable in ("", "uninitialized\n", "0" * 32, "\u00e9" * 32):
                with self.subTest(unusable=unusable):
                    first.write_text(unusable, encoding="utf-8")
                    self.assertEqual(ms.machine_id("linux"), MACHINE)
            first.write_text("f" * 32)
            self.assertEqual(ms.machine_id("linux"), "f" * 32)

    def test_macos_reads_the_platform_uuid(self) -> None:
        platform_uuid = "1A2B3C4D-0000-1111-2222-333344445555"
        shown = ('+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000227>\n    {\n      "IOPlatformSerialNumber" = "SERIAL"\n'
                 f'      "IOPlatformUUID" = "{platform_uuid}"\n    }}\n')
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, shown, "")):
            self.assertEqual(ms.machine_id("darwin"), platform_uuid)
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "denied")):
            self.assertEqual(ms.machine_id("darwin"), "")
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("ioreg", 5)):
            with patch("subprocess.run", side_effect=error):
                self.assertEqual(ms.machine_id("darwin"), "")

    def test_another_system_has_none(self) -> None:
        self.assertEqual(ms.machine_id("win32"), "")


class AccountIdTests(unittest.TestCase):
    def test_a_malformed_account_id_is_no_account_not_a_crash(self) -> None:
        # Round 6 (sd:14195): an unhashable value once crashed the set before the type check.
        good = "64f1c2e5a1b2c3d4e5f6a7b9"
        for ids in ([["x"]], [{"a": 1}], [good, ["x"]], [None], [7], [good, good.upper()], []):
            with self.subTest(ids=ids):
                body = {"data": [{"account_id": value} for value in ids]}
                self.assertIsNone(ms.token_account_id(200, body))
        self.assertEqual(ms.token_account_id(200, {"data": [{"account_id": good}, {"account_id": good}]}), good)


class CredentialChoiceTests(unittest.TestCase):
    """The governance credential is a per-host choice setup records; both keys stay usable (sd:14195)."""

    def choose(self, home: str, config: dict) -> tuple:
        with patch.dict(os.environ, {"HOME": home}):
            ms._cached_key.cache_clear()
            ms.write_config({"governance": {mezmo_env.API_HOST: True}, "key_store": ms.KEY_FILE, **config})
            chosen = ms.governance_key(mezmo_env.API_HOST)
            return chosen.kind, chosen.key.value, bool(chosen.problem)

    def test_the_recorded_credential_is_sent_whatever_else_is_saved(self) -> None:
        home = mezmo_env.make_home(pat="sta_one", governance_key="sts_one")
        on = ms.with_governance_credential({}, mezmo_env.API_HOST, ms.PAT)
        self.assertEqual(self.choose(home, on), (ms.PAT, "sta_one", False))
        service = ms.with_governance_credential(on, mezmo_env.API_HOST, ms.GOVERNANCE)
        self.assertEqual(self.choose(home, service), (ms.GOVERNANCE, "sts_one", False))
        # No choice recorded: the service token wins while it is saved, as before.
        self.assertEqual(self.choose(home, {}), (ms.GOVERNANCE, "sts_one", False))
        # An older setup's list alone still reads as the personal access token.
        self.assertEqual(self.choose(home, {ms.ON_PAT: [mezmo_env.API_HOST]}), (ms.PAT, "sta_one", False))
        # Another host's choice changes nothing here.
        other = ms.with_governance_credential({}, "api.other.example.test", ms.PAT)
        self.assertEqual(self.choose(home, other), (ms.GOVERNANCE, "sts_one", False))

    def test_a_chosen_key_that_is_missing_blocks_and_never_gives_way_to_the_other(self) -> None:
        home = mezmo_env.make_home(pat="sta_one", governance_key=None)
        service = ms.with_governance_credential({}, mezmo_env.API_HOST, ms.GOVERNANCE)
        kind, value, problem = self.choose(home, service)
        self.assertEqual((kind, value, problem), (ms.GOVERNANCE, None, True))
        home = mezmo_env.make_home(pat=None, governance_key="sts_one")
        kind, value, problem = self.choose(home, ms.with_governance_credential({}, mezmo_env.API_HOST, ms.PAT))
        self.assertEqual((kind, value, problem), (ms.PAT, None, True))

    def test_the_choice_keeps_the_older_list_in_step(self) -> None:
        # A 0.12.x plugin reads only governance_on_personal_access_token: it must send the same key.
        config = {ms.ON_PAT: ["api.other.example.test"]}
        config = ms.with_governance_credential(config, mezmo_env.API_HOST, ms.PAT)
        self.assertEqual(config[ms.ON_PAT], ["api.example.test", "api.other.example.test"])
        config = ms.with_governance_credential(config, mezmo_env.API_HOST, ms.GOVERNANCE)
        self.assertEqual(config[ms.ON_PAT], ["api.other.example.test"])
        self.assertEqual(config[ms.CREDENTIAL], {mezmo_env.API_HOST: ms.GOVERNANCE})
        self.assertEqual(ms.governance_credential(config, "api.other.example.test"), ms.PAT)

    def test_an_older_plugins_later_change_to_its_list_wins_over_the_recorded_choice(self) -> None:
        # A 0.12.x setup changes only governance_on_personal_access_token (with_governance_on_pat is its code), so a
        # list that disagrees with governance_credential is the newer answer: both plugins send the same token.
        host, other = mezmo_env.API_HOST, "api.other.example.test"
        for recorded, on_pat, kinds in ((ms.GOVERNANCE, True, (ms.PAT, ms.PAT)), (ms.PAT, False, (ms.GOVERNANCE, ms.PAT)),
                                        (ms.PAT, True, (ms.PAT, ms.PAT)), (None, True, (ms.PAT, ms.PAT)),
                                        (None, False, (ms.GOVERNANCE, ms.PAT))):
            # kinds: what 0.12.x sends with a service token saved, then with none: its list, else a saved service token.
            for service, sent in zip(("sts_one", None), kinds):
                with self.subTest(recorded=recorded, on_pat=on_pat, service=service):
                    config = ms.with_governance_credential({}, other, ms.GOVERNANCE)
                    if recorded:
                        config = ms.with_governance_credential(config, host, recorded)
                    config = ms.with_governance_on_pat(config, host, on_pat)
                    home = mezmo_env.make_home(pat="sta_one", governance_key=service)
                    self.assertEqual(self.choose(home, config)[0], sent)
                    self.assertEqual(ms.governance_credential(config, other), ms.GOVERNANCE)
                    # The next choice this version records puts the two in step again.
                    config = ms.with_governance_credential(config, host, ms.GOVERNANCE)
                    self.assertEqual(ms.governance_credential(config, host), ms.GOVERNANCE)
                    self.assertFalse(ms.governance_on_pat(config, host))

    def test_a_malformed_choice_reads_as_none_recorded(self) -> None:
        # A hand-edited or damaged config.json: anything but a host mapped to a key kind is no choice.
        host = mezmo_env.API_HOST
        for chosen in (None, [], "pat", 0, float("inf"), {host: None}, {host: "PAT"}, {host: ["pat"]},
                       {host: {"kind": "pat"}}, {1: "pat"}, {None: "pat"}, {"": "pat"}, {host + "x": "pat"},
                       {"x" * 10000: "pat"}):
            with self.subTest(chosen=chosen):
                self.assertIsNone(ms.governance_credential({ms.CREDENTIAL: chosen}, host))
                # Recording a choice over it keeps only well-formed entries for other hosts.
                written = ms.with_governance_credential({ms.CREDENTIAL: chosen}, host, ms.GOVERNANCE)
                self.assertEqual(ms.governance_credential(written, host), ms.GOVERNANCE)
        for config in (None, {}, {"unreadable": True}, {ms.ON_PAT: "api.example.test"}, {ms.ON_PAT: [None, 3]}):
            with self.subTest(config=config):
                self.assertIsNone(ms.governance_credential(config, host))

    def test_the_ledger_and_mcp_send_the_personal_access_token_else_the_service_token(self) -> None:
        for pat, service, sent in (("sta_one", "sts_one", "sta_one"), (None, "sts_one", "sts_one"),
                                   ("sta_one", None, "sta_one"), (None, None, None)):
            with self.subTest(pat=pat, service=service):
                home = mezmo_env.make_home(pat=pat, governance_key=service)
                with patch.dict(os.environ, {"HOME": home}):
                    ms._cached_key.cache_clear()
                    self.assertEqual(ms.api_key(mezmo_env.API_HOST).value, sent)
                    # Per host: another host's keys are never sent here.
                    self.assertIsNone(ms.api_key("api.other.example.test").value)


    def test_an_unreadable_service_token_is_named_where_the_ledger_and_mcp_would_send_it(self) -> None:
        # Advisory folded into round 4 (sd:14195): api_key never drops the read error for the missing PAT one.
        home = mezmo_env.make_home(pat=None, governance_key="sts_unreadable")
        host = mezmo_env.API_HOST
        with patch.dict(os.environ, {"HOME": home}), patch.object(ms, "warn", lambda message: None):
            ms.key_path(ms.GOVERNANCE, host).chmod(0o644)
            ms._cached_key.cache_clear()
            ms.KEY_PROBLEMS.clear()
            self.assertIsNone(ms.api_key(host).value)
            self.assertEqual(ms.api_key_kind(host), ms.GOVERNANCE)
            self.assertIn("chmod 600", ms.api_key_problem(host))
        ms._cached_key.cache_clear()

    def test_an_account_is_a_string_shaped_like_no_key(self) -> None:
        # Round 5 (sd:14195): str() made 7, True or a list an account; a key echoed back is never one.
        for value in (7, True, ["int"], {"a": 1}, None, "sts_" + "0" * 40, "sta_x", "STS_x", "0123456789abcdef0123x"):
            with self.subTest(value=value):
                self.assertIsNone(ms.account_value(value))
                self.assertIsNone(ms.listed_account(200, {"data": [{"account": value}]}))
        self.assertEqual(ms.account_value("Stage_1"), "stage_1")
        self.assertEqual(ms.token_account_id(200, {"data": [{"account_id": "a" * 24}]}), "a" * 24)
        for body in ({"data": [{"account_id": 7}]}, {"data": [{"account_id": "../x"}]}, {"data": []},
                     {"data": [{"account_id": "a" * 24}, {"account_id": "b" * 24}]}):
            with self.subTest(body=body):
                self.assertIsNone(ms.token_account_id(200, body))

    def test_an_unreadable_config_is_named_where_the_ledger_and_mcp_would_say_no_key(self) -> None:
        home = mezmo_env.make_home(pat="sta_one", governance_key=None)
        with patch.dict(os.environ, {"HOME": home}), patch.object(ms, "warn", lambda message: None):
            ms.config_path().write_text("{not json", encoding="utf-8")
            ms._cached_key.cache_clear()
            self.assertIn("config.json can't be read", ms.api_key_problem(mezmo_env.API_HOST))
        ms._cached_key.cache_clear()

    def test_a_service_key_account_is_the_one_listed_or_unknown(self) -> None:
        self.assertEqual(ms.listed_account(200, {"data": [{"account": "Int"}]}), "int")
        for status, body in ((403, {}), (200, {"data": []}), (200, {"data": [{"account": "a"}, {"account": "b"}]}),
                             (200, {"data": [{"account": "../x"}]}), (200, None), (None, None), (200, {"data": {}})):
            with self.subTest(status=status, body=body):
                self.assertIsNone(ms.listed_account(status, body))
        self.assertEqual(ms.service_account_problem("int", "int", "x"), "")
        self.assertEqual(ms.service_account_problem(None, None, "x"), "")
        self.assertIn("didn't say", ms.service_account_problem(None, "int", "x"))
        self.assertIn("for account prod, not int", ms.service_account_problem("prod", "int", "x"))

class GovernanceKeyTests(unittest.TestCase):
    def test_an_older_setups_service_token_wins_else_the_personal_access_token(self) -> None:
        home = mezmo_env.make_home(pat="sta_one", governance_key="sts_old")
        with patch.dict(os.environ, {"HOME": home}):
            self.assertEqual(ms.governance_key(mezmo_env.API_HOST).key.value, "sts_old")
            mezmo_env.save_key(home, ms.GOVERNANCE, None)
            self.assertEqual(ms.governance_key(mezmo_env.API_HOST).key.value, "sta_one")
            mezmo_env.save_key(home, ms.PAT, None)
            self.assertIsNone(ms.governance_key(mezmo_env.API_HOST).key.value)

    def test_a_service_token_that_cant_be_read_blocks_with_its_reason(self) -> None:
        # Quietly sending the personal access token instead would hide an older setup's broken key.
        home = mezmo_env.make_home(pat="sta_one", governance_key="sts_old")
        (pathlib.Path(home) / ".mezmo" / "keys" / f"{mezmo_env.API_HOST}.governance").chmod(0o644)
        with patch.dict(os.environ, {"HOME": home}), patch.object(sys, "stderr", io.StringIO()):
            ms._cached_key.cache_clear()
            self.assertIsNone(ms.governance_key(mezmo_env.API_HOST).key.value)
            chosen = ms.governance_key(mezmo_env.API_HOST)
            self.assertEqual(chosen.kind, ms.GOVERNANCE)
            self.assertIn("chmod 600", chosen.problem)


class EndedAccountTests(unittest.TestCase):
    """LOG-25781: Governance's answer for an ended trial turns governance off for that host only, once."""

    HOST = "api.example.test"

    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        env = patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        ms.write_config({"governance": {self.HOST: True, "api.use.dev.mezmo.it": True}, "ledger": True,
                         "key_store": ms.KEY_FILE})

    def test_only_eaccount_and_402_mean_the_account_ended(self) -> None:
        # The bodies auth-provider-service and ai-governance-service send, which the gateway passes on.
        for status, body, ended in (
            (401, {"code": "EACCOUNT", "status": 401, "message": "Unauthorized"}, True),
            (402, {"code": "EPAYMENTREQUIRED", "status": 402, "message": "Payment Required"}, True),
            # What the API gateway answers for a free plan, measured 2026-12-31.
            (402, {"code": "EAUTH", "status": 401, "message": "Unauthorized"}, True),
            # Not Mezmo's answer: a proxy's HTML page or an empty body reaches the hooks as {}.
            (402, {}, False),
            (402, {"code": "EOTHER", "status": 402}, False),
            (402, "<html>Payment Required</html>", False),
            (402, {"code": ["EPAYMENTREQUIRED"]}, False),
            (401, {"code": "EAUTH", "status": 401, "message": "Unauthorized"}, False),
            (401, {"code": "EINVAL", "message": "Unauthorized"}, False),
            (401, {}, False),
            (403, {"code": "EACCOUNT"}, False),
            (500, {"code": "EACCOUNT"}, False),
            (200, {"approved": True}, False),
        ):
            with self.subTest(status=status, body=body):
                self.assertIs(ms.account_ended(status, body), ended)

    def test_a_watched_request_names_the_host_it_went_to(self) -> None:
        answers = iter([(200, {"approved": True}), (401, {"code": "EACCOUNT", "message": "Unauthorized"})])
        watched = ms.watching_for_ended_account(lambda method, url, payload, timeout: next(answers))
        url = "https://api.example.test/governance/workflow/authorize"
        self.assertEqual(watched("POST", url, {}, 1.0), (200, {"approved": True}))
        with self.assertRaises(ms.AccountEnded) as caught:
            watched("GET", url + "?decision_id=x", None, 1.0)
        self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.host),
                         (401, "EACCOUNT", self.HOST))
        self.assertNotIn("trial", str(caught.exception))

    def test_turns_off_that_host_only(self) -> None:
        self.assertTrue(ms.end_governance(self.HOST))
        config = ms.read_config()
        self.assertEqual(config["governance"], {self.HOST: False, "api.use.dev.mezmo.it": True})
        self.assertEqual((config["ledger"], config["key_store"]), (True, ms.KEY_FILE))
        self.assertFalse(ms.governance_on_for(self.HOST))
        self.assertTrue(ms.governance_on_for("api.use.dev.mezmo.it"))

    def test_an_older_switch_for_every_host_stays_on_for_the_others(self) -> None:
        ms.write_config({"governance": True, "key_store": ms.KEY_FILE})
        self.assertTrue(ms.end_governance(self.HOST))
        self.assertEqual(ms.read_config()["governance"], {"*": True, self.HOST: False})
        self.assertFalse(ms.governance_on_for(self.HOST))
        self.assertTrue(ms.governance_on_for("api.other.test"))

    def test_already_off_writes_nothing(self) -> None:
        ms.end_governance(self.HOST)
        before = ms.config_path().stat().st_mtime_ns
        self.assertFalse(ms.end_governance(self.HOST))
        self.assertEqual(ms.config_path().stat().st_mtime_ns, before)

    def test_an_unreadable_config_is_left_as_it_is(self) -> None:
        ms.config_path().write_text("{not json")
        with open(os.devnull, "w") as quiet, patch.object(sys, "stderr", quiet), self.assertRaises(OSError):
            ms.end_governance(self.HOST)
        self.assertEqual(ms.config_path().read_text(), "{not json")

    def test_a_failed_write_leaves_governance_on(self) -> None:
        with patch.object(os, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            ms.end_governance(self.HOST)
        self.assertTrue(ms.governance_on_for(self.HOST))
        self.assertEqual([p.name for p in ms.settings_dir().iterdir() if p.name.endswith(".tmp")], [])

    def test_a_lock_held_elsewhere_gives_up_and_changes_nothing(self) -> None:
        import fcntl

        with open(ms.settings_dir() / "config.json.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with patch.object(ms, "CONFIG_LOCK_SECONDS", 0.05), self.assertRaises(OSError):
                ms.end_governance(self.HOST)
        self.assertTrue(ms.governance_on_for(self.HOST))

    def test_hooks_at_the_same_time_turn_it_off_once(self) -> None:
        code = (f"import sys; sys.path.insert(0, {str(SCRIPTS)!r}); import mezmo_settings as ms; "
                f"print(ms.end_governance({self.HOST!r}))")
        runs = [subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "HOME": self.home},
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(6)]
        results = [run.communicate(timeout=60) for run in runs]
        self.assertEqual(sorted(out.strip() for out, _ in results), ["False"] * 5 + ["True"], results)
        self.assertEqual(ms.read_config()["governance"], {self.HOST: False, "api.use.dev.mezmo.it": True})


class AccountTests(unittest.TestCase):
    """One Mezmo environment, several accounts: each directory names its account and gets only its own token."""

    HOST = "api.use.int.logdna.net"
    URL = "https://mcp.use.int.logdna.net/mcp"

    def setUp(self) -> None:
        self.home = mezmo_env.make_home(governance=False, ledger=True, pat=None, governance_key=None, host=self.HOST)
        env = patch.dict(os.environ, mezmo_env.clean_environment(self.home, mcp_url=self.URL), clear=True)
        env.start()
        self.addCleanup(env.stop)
        ms._cached_key.cache_clear()
        for account in ("dev", "stage", "int", "prod"):
            mezmo_env.save_key(self.home, ms.PAT, f"sta_{account}", ms.key_scope(self.HOST, account))

    def run_helper(self, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "mezmo_mcp_headers.py"), "claude-code"], capture_output=True, text=True,
            timeout=30, env=mezmo_env.clean_environment(self.home, mcp_url=self.URL, **env),
        )

    def test_four_directories_on_one_url_each_get_their_own_accounts_token(self) -> None:
        for account in ("dev", "stage", "int", "prod"):
            with self.subTest(account=account):
                with patch.dict(os.environ, {"MEZMO_ACCOUNT": account}):
                    self.assertEqual(ms.key_for(ms.PAT, ms.CLAUDE_CODE).value, f"sta_{account}")
                result = self.run_helper(MEZMO_ACCOUNT=account)
                self.assertEqual(json.loads(result.stdout), {"Authorization": f"Token sta_{account}"})

    def test_an_account_never_falls_back_to_the_hosts_token_or_another_accounts(self) -> None:
        mezmo_env.save_key(self.home, ms.PAT, "sta_host", self.HOST)
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "qa"}):
            self.assertIsNone(ms.key_for(ms.PAT, ms.CLAUDE_CODE).value)
        result = self.run_helper(MEZMO_ACCOUNT="qa")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn(f"{self.HOST}, account qa", result.stderr)
        # No account named: the host's own token, as before accounts.
        self.assertEqual(json.loads(self.run_helper().stdout), {"Authorization": "Token sta_host"})

    def test_a_bad_account_name_sends_nothing(self) -> None:
        for name in ("has space", "a/b", "../x", "-dash", "x" * 65):
            with self.subTest(name=name):
                result = self.run_helper(MEZMO_ACCOUNT=name)
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertIn("isn't a Mezmo account name", result.stderr)

    def test_the_ledger_and_governance_hooks_use_the_accounts_own_tokens(self) -> None:
        import governance_hook
        import ledger

        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE, "governance": {f"{self.HOST}#prod": True}})
        mezmo_env.save_key(self.home, ms.GOVERNANCE, "sts_prod", ms.key_scope(self.HOST, "prod"))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "prod"}):
            ms._cached_key.cache_clear()
            self.assertEqual(ledger.load_ledger_config().key, "sta_prod")
            self.assertEqual(governance_hook.load_config().access_key, "sts_prod")
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "dev"}):
            self.assertEqual(ledger.load_ledger_config().key, "sta_dev")
            self.assertIsNone(governance_hook.load_config())

    def test_an_ended_account_turns_off_only_its_own_switch(self) -> None:
        import governance_hook

        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE,
                         "governance": {f"{self.HOST}#prod": True, f"{self.HOST}#dev": True}})
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "prod"}):
            governance_hook.ended_account_reason(ms.AccountEnded(401, "EACCOUNT", self.HOST))
            self.assertFalse(ms.governance_enabled(ms.CLAUDE_CODE))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "dev"}):
            self.assertTrue(ms.governance_enabled(ms.CLAUDE_CODE))

    def test_names_and_scopes(self) -> None:
        self.assertEqual(ms.key_scope(self.HOST), self.HOST)
        self.assertEqual(ms.key_scope(self.HOST, "int"), f"{self.HOST}#int")
        self.assertEqual(ms.check_account(" INT "), "int")
        self.assertIsNone(ms.check_account(""))
        self.assertEqual(ms.scope_label(f"{self.HOST}#int"), f"{self.HOST}, account int")
        self.assertEqual(ms.governance_host("API.mezmo.com:443#Int"), "api.mezmo.com#int")
        self.assertEqual(ms.keychain_account(ms.PAT, f"{self.HOST}#int"), f"{self.HOST}#int pat")
        # Codex names no account: its directories have no settings of their own.
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "int"}):
            self.assertIsNone(ms.account_name(ms.CODEX))

    def test_governance_on_the_personal_access_token_sends_only_the_accounts_own(self) -> None:
        # Governance runs on the personal access token: a directory naming an account sends that account's, never
        # the host's own or another account's, and a move to the token is per account too.
        import governance_hook

        mezmo_env.save_key(self.home, ms.PAT, "sta_host", self.HOST)
        config = {"ledger": True, "key_store": ms.KEY_FILE,
                  "governance": {f"{self.HOST}#prod": True, f"{self.HOST}#qa": True}}
        ms.write_config(ms.with_governance_on_pat(config, f"{self.HOST}#prod"))
        self.assertTrue(ms.governance_on_pat(ms.read_config(), f"{self.HOST}#prod"))
        self.assertFalse(ms.governance_on_pat(ms.read_config(), self.HOST))
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "prod"}):
            chosen = ms.governance_key(f"{self.HOST}#prod")
            self.assertEqual((chosen.kind, chosen.key.value, chosen.problem), (ms.PAT, "sta_prod", ""))
            self.assertEqual(governance_hook.load_config().access_key, "sta_prod")
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "qa"}):
            chosen = ms.governance_key(f"{self.HOST}#qa")
            self.assertIsNone(chosen.key.value)
            self.assertIn(f"{self.HOST}, account qa", chosen.problem)
            with self.assertRaises(governance_hook.HookContractError) as raised:
                governance_hook.load_config()
            self.assertIn(f"{self.HOST}, account qa", str(raised.exception))
            self.assertNotIn("sta_host", str(raised.exception))

    def test_governance_is_per_account(self) -> None:
        ms.write_config({"ledger": True, "key_store": ms.KEY_FILE, "governance": {f"{self.HOST}#prod": True}})
        for account, on in (("prod", True), ("dev", False), (None, False)):
            with self.subTest(account=account), patch.dict(os.environ, {"MEZMO_ACCOUNT": account or ""}):
                self.assertIs(ms.governance_enabled(ms.CLAUDE_CODE), on)
        with patch.dict(os.environ, {"MEZMO_ACCOUNT": "bad name"}):
            # A name that can't be one can't say which account: fail closed while governance is on anywhere.
            self.assertTrue(ms.governance_enabled(ms.CLAUDE_CODE))


class SignupLinkTests(unittest.TestCase):
    """LOG-25780: with no token, setup gives the token page; with the signup-link flag, the signup link, tagged
    with its source, comes first."""

    def test_the_signup_link_is_the_web_app_beside_the_mcp_url_with_the_source_tag(self) -> None:
        for agent, url, link in (
            (ms.CLAUDE_CODE, "https://mcp.mezmo.com/mcp", "https://app.mezmo.com/account/signup?utm_source=claude-code-plugin"),
            (ms.CODEX, "https://mcp.mezmo.com/mcp", "https://app.mezmo.com/account/signup?utm_source=codex-plugin"),
            (ms.CODEX, "https://mcp.use.dev.mezmo.it/mcp", "https://app.use.dev.mezmo.it/account/signup?utm_source=codex-plugin"),
            (ms.CLAUDE_CODE, "https://MCP.Example.Test:8443/mcp?x=1",
             "https://app.example.test:8443/account/signup?utm_source=claude-code-plugin"),
            (ms.CLAUDE_CODE, "http://127.0.0.1:8080/mcp", "http://127.0.0.1:8080/account/signup?utm_source=claude-code-plugin"),
        ):
            with self.subTest(agent=agent, url=url):
                self.assertEqual(ms.signup_url(agent, url), link)

    def test_no_token_steps_give_signup_first_then_the_token_page_then_come_back(self) -> None:
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"}):
            lines = ms.no_token_steps(ms.CODEX, "https://mcp.mezmo.com/mcp", "run setup again")
        text = "\n".join(lines)
        signup = text.index("https://app.mezmo.com/account/signup?utm_source=codex-plugin")
        token = text.index("User Preferences > Access Tokens")
        back = text.index("run setup again")
        self.assertLess(signup, token)
        self.assertLess(token, back)
        self.assertIn("sign in at https://app.mezmo.com", text)
        self.assertIn("[experimental: signup-link]", lines[0])
        self.assertTrue(all("\n" not in line for line in lines))

    def test_an_mcp_url_with_no_web_app_falls_back_to_the_token_page_alone(self) -> None:
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup-link"}):
            lines = ms.no_token_steps(ms.CLAUDE_CODE, "https://mcp2.example.test/mcp", "run /mezmo:setup again")
        text = "\n".join(lines)
        self.assertNotIn("signup", text)
        self.assertIn("User Preferences > Access Tokens", text)
        self.assertIn("run /mezmo:setup again", text)
        with self.assertRaises(ms.SettingsError):
            ms.signup_url(ms.CLAUDE_CODE, "https://mcp2.example.test/mcp")

    def test_the_signup_link_is_off_unless_the_flag_names_it(self) -> None:
        # The link leads to no signup form until the web app has one (LOG-25777).
        for flags in ("", "scan"):
            with self.subTest(flags=flags), patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": flags}):
                self.assertEqual(
                    ms.no_token_steps(ms.CODEX, "https://mcp.mezmo.com/mcp", "run setup again"),
                    ["Create one in Mezmo under User Preferences > Access Tokens, then run setup again."])

    def test_a_misspelt_flag_is_named_beside_the_token_page(self) -> None:
        with patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "signup"}):
            text = "\n".join(ms.no_token_steps(ms.CODEX, "https://mcp.mezmo.com/mcp", "run setup again"))
        self.assertIn("User Preferences > Access Tokens", text)
        self.assertIn("MEZMO_EXPERIMENTAL names 'signup'", text)
        self.assertNotIn("account/signup", text)


class SharedCopyTests(unittest.TestCase):
    def test_both_plugins_ship_the_same_files(self) -> None:
        for name in ("mezmo_settings.py", "mezmo_mcp_headers.py", "mezmo_scan.py"):
            with self.subTest(name=name):
                self.assertEqual(
                    (ROOT / "claude-code" / "scripts" / name).read_bytes(), (ROOT / "codex" / name).read_bytes()
                )


if __name__ == "__main__":
    unittest.main()
