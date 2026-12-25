"""`./mezmo-governance setup <agent>` for the agents other than Claude Code and Codex.

Each test runs the launcher's main in this process with a scratch HOME, a fake token typed at a stand-in for
getpass, and a local stand-in for Mezmo (test_agent_ledger.StandIn): nothing reaches a real key store or Mezmo.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import re
import shlex
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from unittest import mock

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import mezmo_governance_cli as cli  # noqa: E402
from test_agent_ledger import CALLS, StandIn  # noqa: E402

import mezmo_settings  # noqa: E402  (codex/, which the launcher put on sys.path)
import mezmo_setup  # noqa: E402

# The real one: SetupTests stand in for subprocess.run, and the TypeScript plugins run under node.
REAL_RUN = subprocess.run
# One tool call through the Pi extension or the OpenCode 2.x plugin, as the agent makes it; prints whether it was
# blocked. argv: agent, the plugin's file, its opencode.json options as JSON.
PLUGIN_CALL = """
const [agent, path, optionsJson] = process.argv.slice(1);
const plugin = (await import(new URL(`file://${path}`).href)).default;
let blocked = null;
if (agent === "pi") {
  const handlers = new Map();
  plugin({ on: (name, handler) => handlers.set(name, handler) });
  const ctx = { sessionManager: { getSessionId: () => "sess-1" } };
  const event = { toolName: "bash", toolCallId: "call-1", input: { command: "ls" } };
  const result = await handlers.get("tool_call")(event, ctx);
  blocked = result && result.block ? result.reason : null;
  if (!blocked) await handlers.get("tool_result")({ ...event, content: [{ type: "text", text: "ok" }] }, ctx);
} else {
  const hooks = new Map();
  await plugin.setup({ options: JSON.parse(optionsJson), tool: { hook: async (name, cb) => { hooks.set(name, cb); } } });
  const event = { tool: "bash", sessionID: "sess-1", id: "call-1", input: { command: "ls" } };
  try { await hooks.get("execute.before")(event); } catch (error) { blocked = error.message; }
  if (!blocked) {
    await hooks.get("execute.after")({ ...event, status: "completed", result: { output: "ok", metadata: { exit: 0 } } });
  }
}
console.log(JSON.stringify({ blocked }));
"""


def node_strips_types() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    version = REAL_RUN([node, "--version"], capture_output=True, text=True, check=False).stdout
    major, minor = (int(part) for part in version.lstrip("v").split(".")[:2])
    return (major, minor) >= (22, 18)


FAKE_TOKEN = "sts_fake-setup-token-0001"
OLD_TOKEN = "sts_fake-older-token-0002"
LEDGER_NAMES = ("mezmo_agent_ledger.py", "mezmo_ledger_hook.py", "mezmo_settings.py")
# Where each Python hook goes, under HOME: the Ledger files go beside it.
HOOK_FOLDERS = {
    "cursor": ".cursor/hooks",
    "copilot": ".copilot/hooks",
    "antigravity": ".gemini/config/hooks",
    "windsurf": ".codeium/windsurf/hooks",
    "droid": ".factory/hooks",
    "goose": ".agents/plugins/mezmo-governance",
}
MCP_FILES = {
    "cursor": ".cursor/mcp.json",
    "windsurf": ".config/devin/mcp_config.json",
    "copilot": ".copilot/mcp-config.json",
    "droid": ".factory/mcp.json",
    "opencode": ".config/opencode/opencode.json",
    "goose": ".config/goose/config.yaml",
}
ENV_REFERENCES = {
    "cursor": "Token ${env:MEZMO_MCP_TOKEN}",
    "windsurf": "Token ${env:MEZMO_MCP_TOKEN}",
    "copilot": "Token ${MEZMO_MCP_TOKEN}",
    "droid": "Token ${MEZMO_MCP_TOKEN}",
    "opencode": "Token {env:MEZMO_MCP_TOKEN}",
    "goose": "Token ${MEZMO_MCP_TOKEN}",
}


def reference(agent: str, url: str) -> str:
    """The Authorization setup writes for url: the agent's form, with the variable named for url's environment."""
    return ENV_REFERENCES[agent].replace("MEZMO_MCP_TOKEN", cli.agent_setup.agent_mcp.token_env(url))


def tree(root: Path) -> Dict[str, bytes]:
    """Every file under root, by relative path, with its bytes."""
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


# Every variable a path setup resolves can come from: HOME (POSIX), USERPROFILE (Windows' ~), APPDATA (Goose on
# Windows), LOCALAPPDATA and XDG_CONFIG_HOME. Each points into the test's own folder, so no test reaches a real
# config on any system (sd:13342 round 10).
HOME_VARIABLES = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")


def isolated_env(home: Path) -> Dict[str, str]:
    """The process environment for a test whose home is HOME: no Mezmo settings, no agent's config override, and
    every home variable inside HOME."""
    dropped = {"HOMEDRIVE", "HOMEPATH", *HOME_VARIABLES, *cli.doctor.CONFIG_OVERRIDES}
    env = {key: value for key, value in os.environ.items() if not key.startswith("MEZMO_") and key not in dropped}
    env.update({"HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home / "AppData" / "Roaming"),
                "LOCALAPPDATA": str(home / "AppData" / "Local"), "XDG_CONFIG_HOME": str(home / ".config")})
    return env


class SetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.home = self.scratch / "home"
        self.home.mkdir()
        self.server = StandIn()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = f"127.0.0.1:{self.server.server_address[1]}"
        self.url = f"http://{self.host}/mcp"
        patcher = mock.patch.dict(os.environ, isolated_env(self.home), clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.typed: List[str] = []
        self.answers: List[str] = []
        self.prompts: List[str] = []
        self.patch(mezmo_settings, "terminal", lambda: True)
        self.patch(mezmo_settings.getpass, "getpass", self.getpass)
        self.patch(builtins, "input", self.input)
        # No test reaches this machine's Keychain or keyring: a test that wants a store stands in for it.
        self.patch(subprocess, "run", mock.Mock(side_effect=AssertionError("setup ran a key store")))
        self.patch(mezmo_settings, "best_store", lambda platform=None: mezmo_settings.KEY_FILE)
        mezmo_settings._cached_key.cache_clear()

    def patch(self, target: object, name: str, value: object) -> None:
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def getpass(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.typed.pop(0)

    def input(self, prompt: str = "") -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    def setup(self, agent: str, *options: str) -> tuple:
        """(exit code, stdout, stderr) of ./mezmo-governance setup AGENT --mcp-url URL OPTIONS."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["setup", agent, "--mcp-url", self.url, *options])
        return code, out.getvalue(), err.getvalue()

    def config(self) -> dict:
        return json.loads((self.home / ".mezmo" / "config.json").read_text())

    def save(self, config: dict, key: Optional[str] = None) -> None:
        mezmo = self.home / ".mezmo"
        (mezmo / "keys").mkdir(parents=True, mode=0o700, exist_ok=True)
        (mezmo / "config.json").write_text(json.dumps(config))
        if key is not None:
            path = mezmo / "keys" / f"{self.host.replace(':', '_')}.pat"
            path.write_text(key + "\n")
            path.chmod(0o600)

    def key_file(self) -> Path:
        return self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.pat"

    def test_setup_names_what_the_agent_sends_before_it_turns_the_ledger_on(self) -> None:
        # The notice said only Claude Code and Codex send to the Ledger (round 11); setup cursor turns it on.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        text = " ".join(err.split())
        self.assertIn("Ledger (Cursor)", text)
        self.assertIn(f"setup cursor --mcp-url {self.url} --governance off --ledger off", text)
        self.assertNotIn("Ledger (Claude Code, Codex)", text)

    def test_a_comment_after_gooses_header_keeps_the_entry_setups(self) -> None:
        # A comment after the quoted header made setup read the entry as the person's own and refuse it.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("goose", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        config = self.home / MCP_FILES["goose"]
        lines = config.read_text().splitlines()
        self.assertEqual(sum("Authorization:" in line for line in lines), 1)
        config.write_text("\n".join(line + "  # mine" if "Authorization:" in line else line for line in lines) + "\n")
        code, out, err = self.setup("goose", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        # The same values in single quotes, each with a comment after it.
        config.write_text("\n".join(re.sub(r"^(\s*(?:uri|Authorization): )\"?(.*?)\"?(?:\s+#.*)?$", r"\1'\2'  # it's mine", line)
                                    for line in lines) + "\n")
        self.assertEqual(config.read_text().count("'  # it's mine"), 2, config.read_text())
        code, out, err = self.setup("goose", "--governance", "off")
        self.assertEqual(code, 0, out + err)

    def test_a_ledger_record_that_is_not_text_is_a_failure_not_a_crash(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / cli.agent_setup.LEDGER_RECORD).write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(OSError, "can't be read as JSON"):
                cli.agent_setup.ledger_record(Path(folder))

    def test_a_hook_kept_elsewhere_is_refused_before_any_write(self) -> None:
        # MEZMO_GOVERNANCE_HOOK runs a script setup does not install: without the Ledger files beside it, that
        # hook reads no saved setting and blocks every call after a setup that said ok.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        before = tree(self.home)
        elsewhere = self.home / "custom" / cli.HOOK_FILE
        with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_HOOK": str(elsewhere)}):
            code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertIn(str(elsewhere), err)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(tree(self.home), before)
        installed = self.home / HOOK_FOLDERS["cursor"] / cli.HOOK_FILE
        with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_HOOK": str(installed)}):
            code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)

    def test_setup_goose_writes_the_mcp_entry_under_the_configured_goose_root(self) -> None:
        # Round 14 (sd:14418): with GOOSE_PATH_ROOT set, install goose put the plugin under that root and the doctor
        # read config.yaml there, but setup goose wrote the MCP entry under ~/.config/goose, which Goose never reads.
        root = self.home / "goose-root"
        os.environ["GOOSE_PATH_ROOT"] = str(root)
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("goose", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertTrue((root / HOOK_FOLDERS["goose"] / cli.HOOK_FILE).is_file(), out)
        config = root / "config" / "config.yaml"
        self.assertTrue(config.is_file(), out)
        self.assertIn(self.url, config.read_text())
        self.assertFalse((self.home / MCP_FILES["goose"]).exists())
        self.assertIn(str(config), out)
        # The doctor reads that same file for a disabled plugin.
        folder = cli.doctor.goose_dir()
        config.write_text(config.read_text() + f"plugins:\n  {folder}:\n    enabled: false\n")
        self.assertTrue(any("enabled: false" in found for found in cli.doctor.goose_disabled(folder)))

    def test_an_entry_naming_the_persons_own_variable_or_key_file_is_left_alone(self) -> None:
        # Round 15: any MEZMO_MCP_TOKEN* name, or any file under ~/.mezmo/keys for OpenCode, read as setup's, so
        # a dev entry of the person's with MEZMO_MCP_TOKEN_BACKUP got production's URL and Authorization.
        dev = "https://mcp.dev.example.test/mcp"
        # Each subtest's home differs: the key file's path goes in at the time of the write.
        entries = {
            "cursor": json.dumps({"mcpServers": {"mezmo": {
                "url": dev, "headers": {"Authorization": "Token ${env:MEZMO_MCP_TOKEN_BACKUP}"}}}}, indent=2),
            "goose": ("extensions:\n  mezmo:\n    name: mezmo\n    type: streamable_http\n"
                      f'    uri: "{dev}"\n    headers:\n      Authorization: "Token ${{MEZMO_MCP_TOKEN_BACKUP}}"\n'
                      "    env_keys: [MEZMO_MCP_TOKEN_BACKUP]\n    enabled: true\n"),
            "opencode": json.dumps({"mcp": {"servers": {"mezmo": {
                "type": "remote", "url": dev, "headers": {"Authorization": "Token {file:CUSTOM}"}}}}}, indent=2),
        }
        stand_in = cli.Installer(lambda: None, list, list, "")
        for agent, text in entries.items():
            with self.subTest(agent=agent):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save({"key_store": "file"}, FAKE_TOKEN)
                custom = self.home / ".mezmo" / "keys" / "custom.pat"
                custom.write_text("sts_fake-custom-token-0006\n")
                custom.chmod(0o600)
                path = self.home / MCP_FILES[agent]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text.replace("CUSTOM", str(custom)))
                before = tree(self.home)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn("setup did not write", err)
                self.assertEqual(tree(self.home), before)

    def test_opencode_moves_to_another_environment_whole_or_not_at_all(self) -> None:
        # Round 17: with the token in the Keychain setup writes no OpenCode MCP entry, so the production entry
        # opencode/README.md has the person add stayed while Governance and the Ledger moved to dev. Plugin
        # options naming another environment's Governance split it the same way. Refused before any write.
        # Round 18: the key file named as OpenCode reads it (doctor.opencode_file), as opencode/README.md writes
        # it with ~/, or with {env:HOME} or relative to opencode.json's folder: checked as written, none was found.
        stand_in = cli.Installer(lambda: None, list, list, "")
        entry = {"mcp": {"servers": {"mezmo": {"type": "remote", "url": "https://mcp.mezmo.com/mcp",
                                               "headers": {"Authorization": "Token {env:MEZMO_MCP_TOKEN}"}}}}}
        file_store = {"key_store": mezmo_settings.KEY_FILE}
        cases = {
            "keychain named": ({"key_store": mezmo_settings.KEYCHAIN}, entry),
            "keychain answers": ({}, entry),
            "plugin options": (file_store, None),
            "plugin options ~/": (file_store, "{file:~/.config/mezmo/governance-key}"),
            "plugin options {env:HOME}": (file_store, "{file:{env:HOME}/.config/mezmo/governance-key}"),
            "plugin options relative": (file_store, "{file:../mezmo/governance-key}"),
        }
        for name, (config, opencode) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save(config)
                # A service key file an earlier `install opencode` wrote, which its options name.
                key_file = self.home / ".config" / "mezmo" / "governance-key"
                key_file.parent.mkdir(parents=True, exist_ok=True)
                key_file.write_text("sts_fake-service-token-0007\n")
                key_file.chmod(0o600)
                if not isinstance(opencode, dict):
                    opencode = {"plugins": [{"package": "./mezmo-governance", "options": {
                        "MEZMO_GOVERNANCE_URL": "https://api.mezmo.com/governance/workflow/authorize",
                        "MEZMO_GOVERNANCE_TOKEN": opencode or f"{{file:{key_file}}}"}}]}
                path = self.home / MCP_FILES["opencode"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(opencode, indent=2))
                before = tree(self.home)
                self.typed.append(FAKE_TOKEN)
                with mock.patch.object(mezmo_setup, "store_key", mock.Mock(return_value=mezmo_settings.KEYCHAIN)):
                    code, out, err = self.setup("opencode", "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn("Nothing was saved", err)
                self.assertIn(self.url, err)
                self.assertEqual(tree(self.home), before)
                self.assertNotIn(FAKE_TOKEN, out + err)

    def test_opencode_options_token_must_be_the_ledger_tokens_account(self) -> None:
        # Kept plugin options send governance with their own token, the Ledger gets the saved one: two accounts would
        # split this agent's tool calls, as for a saved service token (sd:14195). A kept token with the Ledger off adds none.
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": cli.Installer(lambda: None, list, list, "")})
        same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts"))
        self.patch(mezmo_setup, "same_account", same)
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True, exist_ok=True)
        (self.home / "service").write_text("Token sts_fake-service-token-0009\n")
        for token, ledger, checked in (("{file:~/service}", "on", True), ("sts_fake-service-token-0009", "on", True),
                                       (FAKE_TOKEN, "on", False), ("{file:~/service}", "off", False)):
            with self.subTest(token=token, ledger=ledger):
                same.reset_mock()
                self.save({"key_store": mezmo_settings.KEY_FILE}, FAKE_TOKEN)
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": f"http://{self.host}/governance/workflow/authorize",
                    "MEZMO_GOVERNANCE_TOKEN": token}}]}))
                before = tree(self.home)
                code, out, err = self.setup("opencode", "--governance", "off", "--ledger", ledger)
                self.assertEqual(code, 1 if checked else 0, out + err)
                self.assertEqual(same.call_count, 1 if checked else 0)
                if checked:
                    self.assertEqual(same.call_args.args[1:3], (FAKE_TOKEN, "sts_fake-service-token-0009"))
                    self.assertIn("in two accounts", err)
                    self.assertIn("MEZMO_GOVERNANCE_TOKEN", err)
                    self.assertEqual(tree(self.home), before)

    def test_any_agents_setup_checks_opencodes_own_token(self) -> None:
        # The saved token and the Ledger switch are shared: another agent's setup that replaces the token, or turns
        # the Ledger on, splits OpenCode's calls just the same. A new token is checked with the Ledger off too: it
        # is saved before the switch, and a later run can turn the Ledger on.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in, "cursor": stand_in})
        same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts"))
        self.patch(mezmo_setup, "same_account", same)
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True, exist_ok=True)
        elsewhere = "https://mcp.mezmo.com/mcp"
        for agent, saved, ledger, recorded, refused in (
                ("cursor", None, "on", self.url, True), ("cursor", FAKE_TOKEN, "on", self.url, True),
                ("cursor", None, "off", self.url, True), ("opencode", None, "off", self.url, True),
                ("cursor", FAKE_TOKEN, "off", self.url, False), ("cursor", None, "on", elsewhere, False),
                ("cursor", None, "on", None, False)):
            with self.subTest(agent=agent, saved=bool(saved), ledger=ledger, recorded=recorded):
                mezmo_settings._cached_key.cache_clear()
                shutil.rmtree(self.home)
                path.parent.mkdir(parents=True)
                urls = {"opencode": recorded} if recorded else {}
                self.save({"key_store": mezmo_settings.KEY_FILE, "agent_mcp_urls": urls}, saved)
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": f"http://{self.host}/governance/workflow/authorize",
                    "MEZMO_GOVERNANCE_TOKEN": "sts_fake-service-token-0009"}}]}))
                before = tree(self.home)
                self.typed[:] = [] if saved else [FAKE_TOKEN]
                code, out, err = self.setup(agent, "--governance", "off", "--ledger", ledger)
                self.assertEqual(code, 1 if refused else 0, out + err)
                if refused:
                    self.assertIn("in two accounts", err)
                    self.assertEqual(tree(self.home), before)

    def test_turning_the_ledger_on_from_another_host_checks_opencodes_account(self) -> None:
        # The switch is one for every host: setting up Cursor elsewhere also starts OpenCode's Ledger, whose token
        # must be in the account OpenCode's own governance token is in. Asked at OpenCode's host, with its tokens.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "cursor": stand_in})
        same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts"))
        self.patch(mezmo_setup, "same_account", same)
        path = self.home / MCP_FILES["opencode"]
        for before, ledger, key, refused in ((False, "on", True, True), (True, "on", True, False),
                                             (False, "off", True, False), (False, "on", False, False)):
            with self.subTest(before=before, ledger=ledger, key=key):
                mezmo_settings._cached_key.cache_clear()
                shutil.rmtree(self.home)
                path.parent.mkdir(parents=True)
                self.save({"key_store": mezmo_settings.KEY_FILE, "ledger": before,
                           "agent_mcp_urls": {"opencode": "https://mcp.dev.example.test/mcp"}}, FAKE_TOKEN)
                if key:
                    kept = self.key_file().with_name("api.dev.example.test.pat")
                    kept.write_text("fake-opencode-ledger-token-0010\n")
                    kept.chmod(0o600)
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": "https://api.dev.example.test/governance/workflow/authorize",
                    "MEZMO_GOVERNANCE_TOKEN": "sts_fake-service-token-0009"}}]}))
                held = tree(self.home)
                same.reset_mock()
                code, out, err = self.setup("cursor", "--governance", "off", "--ledger", ledger)
                self.assertEqual(code, 1 if refused else 0, out + err)
                if refused:
                    self.assertIn("in two accounts", err)
                    self.assertEqual(tree(self.home), held)
                    self.assertEqual(same.call_args.args[:2],
                                     ("https://api.dev.example.test", "fake-opencode-ledger-token-0010"))
                else:
                    same.assert_not_called()

    def test_the_account_check_reads_the_service_token_the_ledger_falls_back_to(self) -> None:
        # With no personal access token saved at its host, OpenCode's Ledger sends the saved service token.
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "cursor": cli.Installer(lambda: None, list, list, "")})
        path = self.home / MCP_FILES["opencode"]
        for theirs, refused in (("beta", True), ("alpha", False)):
            with self.subTest(theirs=theirs):
                mezmo_settings._cached_key.cache_clear()
                shutil.rmtree(self.home)
                path.parent.mkdir(parents=True)
                self.save({"key_store": mezmo_settings.KEY_FILE, "ledger": False,
                           "agent_mcp_urls": {"opencode": "https://mcp.dev.example.test/mcp"}}, FAKE_TOKEN)
                kept = self.key_file().with_name(f"api.dev.example.test.{mezmo_settings.GOVERNANCE}")
                kept.write_text("sts_fake-saved-service-0011\n")
                kept.chmod(0o600)
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": "https://api.dev.example.test/governance/workflow/authorize",
                    "MEZMO_GOVERNANCE_TOKEN": "sts_fake-service-token-0009"}}]}))
                accounts = {"sts_fake-saved-service-0011": "alpha", "sts_fake-service-token-0009": theirs}
                asked = mock.Mock(side_effect=lambda url, key, kind, send: accounts[key])
                self.patch(mezmo_setup, "key_account", asked)
                held = tree(self.home)
                code, out, err = self.setup("cursor", "--governance", "off", "--ledger", "on")
                self.assertEqual(code, 1 if refused else 0, out + err)
                self.assertEqual({call.args[2] for call in asked.call_args_list}, {mezmo_settings.GOVERNANCE})
                self.assertNotIn("sts_fake", out + err)
                if refused:
                    self.assertEqual(tree(self.home), held)

    def test_the_account_check_asks_for_a_personal_token_as_one(self) -> None:
        # The README gives an agent its own personal access token: asked about as a service token, one that sees
        # more than one account was refused, and the message named the wrong kind of token.
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": cli.Installer(lambda: None, list, list, "")})
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True)
        for theirs, refused in (("alpha", False), ("beta", True)):
            with self.subTest(theirs=theirs):
                self.save({"key_store": mezmo_settings.KEY_FILE}, FAKE_TOKEN)
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": f"http://{self.host}/governance/workflow/authorize",
                    "MEZMO_GOVERNANCE_TOKEN": "sta_fake-own-token-0012"}}]}))
                asked = mock.Mock(side_effect=lambda url, key, kind, send: theirs if key.startswith("sta_fake-own")
                                  else "alpha")
                self.patch(mezmo_setup, "key_account", asked)
                before = tree(self.home)
                code, out, err = self.setup("opencode", "--governance", "off", "--ledger", "on")
                self.assertEqual(code, 1 if refused else 0, out + err)
                self.assertEqual({call.args[2] for call in asked.call_args_list}, {mezmo_settings.PAT})
                if refused:
                    self.assertIn("two accounts", err)
                    self.assertEqual(tree(self.home), before)

    def test_the_account_check_reads_the_token_saved_with_the_default_port(self) -> None:
        # Keys are saved under the host as written, so :443 has its own: OpenCode's Ledger sends that one, and the
        # check took Cursor's, which matched OpenCode's option, and passed.
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "cursor": cli.Installer(lambda: None, list, list, "")})
        self.patch(mezmo_setup, "check_ledger", mock.Mock(return_value=None))
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True)
        self.save({"key_store": mezmo_settings.KEY_FILE, "ledger": False,
                   "agent_mcp_urls": {"opencode": "https://mcp.dev.example.test:443/mcp"}})
        for host, token in (("api.dev.example.test", FAKE_TOKEN), ("api.dev.example.test:443", OLD_TOKEN)):
            mezmo_settings.write_key(mezmo_settings.KEY_FILE, mezmo_settings.PAT, host, token)
        path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
            "MEZMO_GOVERNANCE_URL": "https://api.dev.example.test/governance/workflow/authorize",
            "MEZMO_GOVERNANCE_TOKEN": FAKE_TOKEN}}]}))
        same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts"))
        self.patch(mezmo_setup, "same_account", same)
        held = tree(self.home)
        self.url = "https://mcp.dev.example.test/mcp"
        code, out, err = self.setup("cursor", "--governance", "off", "--ledger", "on")
        self.assertEqual(code, 1, out + err)
        self.assertEqual(same.call_args.args[1:3], (OLD_TOKEN, FAKE_TOKEN))
        self.assertEqual(tree(self.home), held)

    def test_opencodes_own_token_goes_to_no_other_host(self) -> None:
        # The account check sends the token it asks about: OpenCode's production token must not go to the host
        # another agent is set up for, though OpenCode was recorded there.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "cursor": stand_in})
        self.save({"key_store": mezmo_settings.KEY_FILE, "agent_mcp_urls": {"opencode": self.url}}, FAKE_TOKEN)
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
            "MEZMO_GOVERNANCE_URL": "https://api.mezmo.com/governance/workflow/authorize",
            "MEZMO_GOVERNANCE_TOKEN": "sts_fake-service-token-0009"}}]}))
        code, out, err = self.setup("cursor", "--governance", "off", "--ledger", "on")
        sent = [r["authorization"] or "" for r in self.server.requests]
        self.assertTrue(sent)
        self.assertEqual([a for a in sent if "sts_fake-service-token-0009" in a], [])
        self.assertEqual(code, 0, out + err)

    def test_opencode_options_with_no_usable_token_are_refused(self) -> None:
        # sd:14503: options that set either variable take over from the saved settings (ledger.ts variablesSet),
        # so options with no usable token left the plugin blocking every call after a setup that said ok. Unless
        # install drops them (install's own key file gone), setup refuses before any write.
        stand_in = cli.Installer(lambda: None, list, list, "")
        governance = "GOVERNANCE"  # this run's own environment, filled in below
        self.patch(mezmo_setup, "same_account", mock.Mock(return_value="alpha"))
        cases = {
            "URL alone": ({"MEZMO_GOVERNANCE_URL": governance}, False),
            "token alone": ({"MEZMO_GOVERNANCE_TOKEN": "sts_fake-option-token-0008"}, False),
            "custom file missing": ({"MEZMO_GOVERNANCE_URL": governance,
                                     "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/missing}"}, False),
            "custom file empty": ({"MEZMO_GOVERNANCE_URL": governance,
                                   "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/empty}"}, False),
            "file not text": ({"MEZMO_GOVERNANCE_URL": governance,
                               "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/binary}"}, False),
            "custom file there": ({"MEZMO_GOVERNANCE_URL": governance,
                                   "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/service}"}, True),
            "install's file missing": ({"MEZMO_GOVERNANCE_URL": governance,
                                        "MEZMO_GOVERNANCE_TOKEN": "{file:~/.config/mezmo/governance-key}"}, True),
            # Round 23: OpenCode 2.x's service starts without the shell's exports (opencode/README.md), so these
            # read as empty there, though this shell has them.
            "token from a shell variable": ({"MEZMO_GOVERNANCE_URL": governance,
                                             "MEZMO_GOVERNANCE_TOKEN": "{env:MY_SERVICE_TOKEN}"}, False),
            "file under a shell variable": ({"MEZMO_GOVERNANCE_URL": governance,
                                             "MEZMO_GOVERNANCE_TOKEN": "{file:{env:MY_KEYS}/service}"}, False),
            "URL from a file": ({"MEZMO_GOVERNANCE_URL": "{file:~/keys/url}",
                                 "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/service}"}, True),
            "URL file missing": ({"MEZMO_GOVERNANCE_URL": "{file:~/keys/missing}",
                                  "MEZMO_GOVERNANCE_TOKEN": "{file:~/keys/service}"}, False),
            "file under HOME": ({"MEZMO_GOVERNANCE_URL": governance,
                                 "MEZMO_GOVERNANCE_TOKEN": "{file:{env:HOME}/keys/service}"}, True),
        }
        for name, (options, ok) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                shell = {"MY_SERVICE_TOKEN": "sts_fake-shell-token-0012", "MY_KEYS": str(self.home / "keys")}
                # Started and stopped by hand: TestCase.enterContext needs Python 3.11, and 3.9 is supported.
                environment = mock.patch.dict(os.environ, shell)
                environment.start()
                self.addCleanup(environment.stop)
                self.save({"key_store": mezmo_settings.KEY_FILE})
                (self.home / "keys").mkdir()
                (self.home / "keys" / "empty").write_text("")
                (self.home / "keys" / "binary").write_bytes(b"\xff\xfe")
                (self.home / "keys" / "service").write_text("sts_fake-service-token-0009\n")
                (self.home / "keys" / "url").write_text(f"http://{self.host}/governance/workflow/authorize\n")
                path = self.home / MCP_FILES["opencode"]
                path.parent.mkdir(parents=True, exist_ok=True)
                options = {name: value.replace(governance, f"http://{self.host}/governance/workflow/authorize")
                           for name, value in options.items()}
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": options}]}))
                before = tree(self.home)
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("opencode", "--governance", "off")
                if ok:
                    self.assertEqual(code, 0, out + err)
                    continue
                self.assertEqual(code, 1, out + err)
                self.assertIn(str(path), err)
                self.assertIn("Nothing was saved or changed.", err)
                self.assertEqual(tree(self.home), before)
                self.assertNotIn("sts_fake-option-token-0008", out + err)
                self.assertNotIn("sts_fake-shell-token-0012", out + err)

    def test_opencode_urls_the_plugin_refuses_stop_setup_and_show_no_password(self) -> None:
        # opencode/mezmo-governance/client.ts refuses http to another machine and a URL with a login in it, on every
        # call, after a setup that said ok. No message quotes what a mistyped URL holds.
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": cli.Installer(lambda: None, list, list, "")})
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True, exist_ok=True)
        host, governance = "api.mezmo.com", "/governance/workflow/authorize"
        for url, why in ((f"http://{host}{governance}", "https"), (f"https://user:CANARY@{host}{governance}", "password"),
                         (f"https:/user:CANARY@{host}{governance}", "")):
            with self.subTest(url=url):
                path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": {
                    "MEZMO_GOVERNANCE_URL": url, "MEZMO_GOVERNANCE_TOKEN": "sts_fake-option-token-0008"}}]}))
                said = cli.agent_setup.opencode_split(mezmo_settings.PRODUCTION_MCP_URL, host, mezmo_settings.KEY_FILE)
                self.assertIsNotNone(said)
                self.assertIn(why, said)
                self.assertNotIn("CANARY", said)
        # An MCP entry that is no URL at all: any JSON value may stand there.
        for entry in ("https:/user:CANARY@mcp.mezmo.com/mcp", {"url": "https://user:CANARY@mcp.mezmo.com/mcp"}):
            with self.subTest(entry=entry):
                path.write_text(json.dumps({"mcp": {"servers": {"mezmo": {"type": "remote", "url": entry}}}}))
                self.assertIsNotNone(cli.agent_setup.agent_mcp.entry_url("opencode"))
                said = cli.agent_setup.opencode_split(mezmo_settings.PRODUCTION_MCP_URL, host, None)
                self.assertIsNotNone(said)
                self.assertNotIn("CANARY", said)

    def test_opencode_options_naming_a_variable_the_service_lacks_are_refused(self) -> None:
        # Options of {env:MEZMO_GOVERNANCE_*} resolve to "" in OpenCode's background service, which never has those
        # variables (doctor.OPENCODE_SERVICE_VARIABLES), whether or not this shell exports them. ledger.ts counts an
        # option given whatever its value and the client blocks the empty URL, so every call was blocked after a
        # setup that said ok. Setup refuses before any write, naming the option.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
        self.save({"key_store": mezmo_settings.KEY_FILE})
        path = self.home / MCP_FILES["opencode"]
        path.parent.mkdir(parents=True, exist_ok=True)
        options = {"MEZMO_GOVERNANCE_URL": "{env:MEZMO_GOVERNANCE_URL}",
                   "MEZMO_GOVERNANCE_TOKEN": "{env:MEZMO_GOVERNANCE_TOKEN}"}
        path.write_text(json.dumps({"plugins": [{"package": "./mezmo-governance", "options": options}]}))
        for shell in ("unset", "empty", "exported"):
            with self.subTest(shell=shell):
                environment = mock.patch.dict(os.environ)
                environment.start()
                self.addCleanup(environment.stop)
                for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"):
                    os.environ.pop(name, None)
                    if shell != "unset":
                        os.environ[name] = "" if shell == "empty" else f"http://{self.host}/exported"
                before = tree(self.home)
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("opencode", "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn("lacks MEZMO_GOVERNANCE_URL", err)
                self.assertIn("service lacks", err)
                self.assertIn("Nothing was saved or changed.", err)
                self.assertEqual(tree(self.home), before)
                self.assertNotIn(FAKE_TOKEN, out + err)

    def test_every_mcp_entry_setup_wrote_moves_with_the_environment(self) -> None:
        # Round 17, the class: an environment switch moves the hooks (config.json) and the MCP entry together.
        # Each agent's production entry, in setup's own form, follows setup to another environment.
        stand_in = cli.Installer(lambda: None, list, list, "")
        production = "https://mcp.mezmo.com/mcp"
        for agent in MCP_FILES:
            with self.subTest(agent=agent):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save({"key_store": mezmo_settings.KEY_FILE}, FAKE_TOKEN)
                agent_mcp = cli.agent_setup.agent_mcp
                auth = agent_mcp.file_auth("api.mezmo.com") if agent == "opencode" else None
                agent_mcp.set_agent_mcp(agent, production, auth)
                self.assertIn(production, (self.home / MCP_FILES[agent]).read_text())
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 0, out + err)
                text = (self.home / MCP_FILES[agent]).read_text()
                self.assertIn(self.url, text)
                self.assertNotIn(production, text)
                self.assertEqual(self.config()["agent_mcp_urls"][agent], self.url)

    def test_setup_for_another_host_keeps_no_header_of_the_persons(self) -> None:
        # Review blocker B1 (sd:14734), the repro: a production entry holds the person's X-Api-Key beside setup's
        # Authorization; setup --mcp-url for another host refused nothing and sent that key there, in all six
        # agents' configs. Now it stops before the first write, names the header and never its value.
        stand_in = cli.Installer(lambda: None, list, list, "")
        production = "https://mcp.mezmo.com/mcp"
        fake = "sts_fake-production-api-key-0099"
        for agent in MCP_FILES:
            with self.subTest(agent=agent):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save({"key_store": mezmo_settings.KEY_FILE}, FAKE_TOKEN)
                agent_mcp = cli.agent_setup.agent_mcp
                auth = agent_mcp.file_auth("api.mezmo.com") if agent == "opencode" else None
                agent_mcp.set_agent_mcp(agent, production, auth)
                path = self.home / MCP_FILES[agent]
                text = path.read_text()
                if agent == "goose":
                    line = next(line for line in text.splitlines() if line.strip().startswith("Authorization:"))
                    indent = " " * (len(line) - len(line.lstrip()))
                    path.write_text(text.replace(line + "\n", f'{line}\n{indent}X-Api-Key: "{fake}"\n'))
                else:
                    data = json.loads(text)
                    agent_mcp._servers(data, agent_mcp.mcp_agent(agent).servers)["mezmo"]["headers"]["X-Api-Key"] = fake
                    path.write_text(json.dumps(data))
                before = tree(self.home)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn("X-Api-Key", err)
                self.assertIn("Nothing was saved or changed.", err)
                self.assertNotIn(fake, out + err)
                self.assertEqual(tree(self.home), before)

    def test_a_malformed_url_in_an_agents_entry_is_refused_cleanly(self) -> None:
        # Round 16 advisory: an existing mezmo entry whose URL a URL parser refuses (an unclosed IPv6 bracket)
        # raised ValueError through setup: a traceback, not a refusal. Now exit 1, nothing written, no traceback.
        # A host NFKC refuses (a fullwidth colon) too: the parser's own message quotes the URL's password.
        for bad in ("https://[mcp.dev.example.test/mcp", "https://user:FAKE_SECRET@mcp.dev.example.test\uff1a443/mcp"):
            self.check_malformed_url(bad)

    def check_malformed_url(self, bad: str) -> None:
        entries = {
            "cursor": json.dumps({"mcpServers": {"mezmo": {
                "url": bad, "headers": {"Authorization": "Token ${env:MEZMO_MCP_TOKEN_MCP_DEV_EXAMPLE_TEST}"}}}}),
            "goose": ("extensions:\n  mezmo:\n    name: mezmo\n    type: streamable_http\n"
                      f'    uri: "{bad}"\n    headers:\n'
                      '      Authorization: "Token ${MEZMO_MCP_TOKEN_MCP_DEV_EXAMPLE_TEST}"\n    enabled: true\n'),
            "opencode": json.dumps({"mcp": {"servers": {"mezmo": {
                "type": "remote", "url": bad,
                "headers": {"Authorization": "Token {env:MEZMO_MCP_TOKEN_MCP_DEV_EXAMPLE_TEST}"}}}}}),
        }
        stand_in = cli.Installer(lambda: None, list, list, "")
        for agent, text in entries.items():
            with self.subTest(agent=agent, url=bad):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save({"key_store": "file"}, FAKE_TOKEN)
                path = self.home / MCP_FILES[agent]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                before = tree(self.home)
                try:
                    code, out, err = self.setup(agent, "--governance", "off")
                except ValueError as error:
                    self.fail(f"setup {agent} raised {error!r}")
                self.assertEqual(code, 1, out + err)
                self.assertIn("can't be read", err)
                self.assertNotIn("FAKE_SECRET", out + err)
                self.assertEqual(tree(self.home), before)

    # --- each agent ---------------------------------------------------------------------------------

    def test_each_agent_is_set_up(self) -> None:
        # Pi's and OpenCode's installs run their binaries: stand in for both, installed.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": stand_in, "opencode": stand_in})
        for agent in ("cursor", "copilot", "antigravity", "opencode", "windsurf", "goose", "droid", "pi"):
            with self.subTest(agent=agent):
                self.save({"key_store": "file"}, FAKE_TOKEN)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 0, out + err)
                config = self.config()
                self.assertIs(config["ledger"], True)
                self.assertEqual(config["key_store"], "file")
                if agent in HOOK_FOLDERS:
                    folder = self.home / HOOK_FOLDERS[agent]
                    for name in (cli.HOOK_FILE, *LEDGER_NAMES):
                        self.assertTrue((folder / name).is_file(), f"{folder / name} missing:\n{out}")
                if agent == "opencode":
                    # The key store is a file: the header names it, and no variable is needed (round 6).
                    text = (self.home / MCP_FILES[agent]).read_text()
                    self.assertIn(f"Token {{file:{self.key_file()}}}", text)
                    self.assertIn(self.url, text)
                    self.assertNotIn("export MEZMO_MCP_TOKEN", out)
                elif agent in MCP_FILES:
                    text = (self.home / MCP_FILES[agent]).read_text()
                    self.assertIn(reference(agent, self.url), text)
                    self.assertIn(self.url, text)
                    self.assertIn("MEZMO_MCP_TOKEN", out)
                else:
                    self.assertIn("no Mezmo MCP entry", out)
                self.assertNotIn("export MEZMO_GOVERNANCE_URL", out)
                # Every agent records in the Ledger now, Pi and OpenCode through ledger.ts.
                self.assertNotIn("does not record in the Ledger", out)
                if agent in ("opencode", "pi"):
                    self.assertIn("records in the Ledger with the saved token", out)

    def test_a_manual_pi_copy_without_ledger_ts_is_named(self) -> None:
        # Pi loads a copy under extensions/ as it is: setup says what to copy, not that it records.
        stand_in = cli.Installer(lambda: "manual", list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": stand_in})
        folder = self.home / ".pi" / "agent" / "extensions" / "mezmo-governance"
        folder.mkdir(parents=True)
        (folder / "mezmo-governance.ts").write_text("// a copy\n")
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("pi", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIn(f"copy pi/mezmo-governance.ts, pi/client.ts, pi/ledger.ts into {folder} again", out)
        self.assertNotIn("records in the Ledger with the saved token", out)
        # A copy with this release's ledger.ts beside an older extension: that one never loads it.
        for name in ("client.ts", "ledger.ts"):
            shutil.copy(TOOLS.parent / "pi" / name, folder / name)
        code, out, err = self.setup("pi", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIn(f"into {folder} again", out)
        # This release's copy: nothing to do.
        shutil.copy(TOOLS.parent / "pi" / "mezmo-governance.ts", folder / "mezmo-governance.ts")
        code, out, err = self.setup("pi", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("again", out)

    def test_preview_writes_nothing(self) -> None:
        before = tree(self.home)
        code, out, err = self.setup("cursor", "--preview")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(tree(self.home), before)
        self.assertEqual(self.prompts, [])
        for path in (".mezmo/config.json", ".cursor/mcp.json", *(f".cursor/hooks/{name}" for name in LEDGER_NAMES)):
            self.assertIn(str(self.home / path), out)
        self.assertIn("would add the Mezmo hook entries to ~/.cursor/hooks.json", out)
        # Every key-store write, with the store's name: the Keychain or keyring here, or the key file.
        self.assertRegex(out, rf"(Keychain|keyring|secret-tool|{self.host.replace(':', '_')}\.pat).*personal access")
        self.assertEqual(self.server.requests, [])

    def test_uninstall_deletes_the_ledger_files(self) -> None:
        self.save({"key_store": "file"}, FAKE_TOKEN)
        self.assertEqual(self.setup("cursor", "--governance", "off")[0], 0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["uninstall", "cursor"]), 0)
        folder = self.home / HOOK_FOLDERS["cursor"]
        self.assertEqual([name for name in LEDGER_NAMES if (folder / name).exists()], [])

    def test_a_token_given_with_its_scheme_is_saved_without_it(self) -> None:
        # The MCP entries say `Token ${MEZMO_MCP_TOKEN}`: a saved scheme would send `Token Token <key>`.
        for scheme in ("Token ", "Bearer ", "bearer "):
            with self.subTest(scheme=scheme, how="typed"):
                shutil.rmtree(self.home)
                self.home.mkdir()
                self.typed.append(scheme + FAKE_TOKEN)
                code, out, err = self.setup("cursor", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                self.assertEqual(self.key_file().read_text().strip(), FAKE_TOKEN)
            with self.subTest(scheme=scheme, how="saved"):
                shutil.rmtree(self.home)
                self.home.mkdir()
                # Saved again without its scheme, it is the same token: its account record stays.
                accounts = {self.host: {"account": "a" * 24}}
                self.save({"key_store": "file", "accounts": accounts}, scheme + OLD_TOKEN)
                mezmo_settings._cached_key.cache_clear()
                code, out, err = self.setup("cursor", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN)
                self.assertEqual(self.config()["accounts"], accounts)
        self.assertEqual({request["authorization"] for request in self.server.requests},
                         {f"Token {FAKE_TOKEN}", f"Token {OLD_TOKEN}"})

    def test_no_output_names_a_url_secret(self) -> None:
        # A user, password, query or fragment in the MCP URL, given as the option or the variable setup reads:
        # refused before any prompt, in text and --json, naming only the scheme and host.
        secret = "https://u7x9:p4ss9w@mcp.example.test/mcp?q8k=v6z#f7z2"
        for agent in cli.agent_setup.AGENTS:
            for where in ("option", "variable"):
                for as_json in ((), ("--json",)):
                    with self.subTest(agent=agent, where=where, json=bool(as_json)):
                        args = ["setup", agent, *(("--mcp-url", secret) if where == "option" else ()), *as_json]
                        env = {"MEZMO_MCP_URL": secret} if where == "variable" else {}
                        out, err = io.StringIO(), io.StringIO()
                        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), \
                                contextlib.redirect_stderr(err):
                            code = cli.main(args)
                        self.assertEqual(code, 2, out.getvalue() + err.getvalue())
                        shown = out.getvalue() + err.getvalue()
                        for part in ("u7x9", "p4ss9w", "q8k", "v6z", "f7z2"):
                            self.assertNotIn(part, shown)
                        self.assertIn("mcp.example.test", shown)
        self.assertEqual(self.prompts, [])
        self.assertEqual(tree(self.home), {})

    def test_an_empty_mcp_url_is_refused_not_read_as_production(self) -> None:
        # `--mcp-url "$DEV_MCP_URL"` with the variable empty, or MEZMO_MCP_URL="": refused before any prompt or
        # request, never production in its place (sd:13342 round 5).
        for args, env in ((["--mcp-url", ""], {}), (["--mcp-url=  "], {}), ([], {"MEZMO_MCP_URL": ""})):
            for as_json in ((), ("--json",)):
                with self.subTest(args=args, env=env, json=bool(as_json)):
                    out, err = io.StringIO(), io.StringIO()
                    with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), \
                            contextlib.redirect_stderr(err):
                        code = cli.main(["setup", "cursor", *args, *as_json])
                    shown = out.getvalue() + err.getvalue()
                    self.assertEqual(code, 2, shown)
                    self.assertIn("empty", shown)
                    self.assertNotIn("mcp.mezmo.com", shown)
        self.assertEqual(self.prompts, [])
        self.assertEqual(self.server.requests, [])
        self.assertEqual(tree(self.home), {})

    def test_an_option_given_twice_is_refused_before_any_retry_names_it(self) -> None:
        # The retry line quotes every word given, while setup reads the last of a repeated option: a first
        # --mcp-url holding a secret was never checked, yet went into nextStep (sd:13342 round 4).
        secret = "https://mcp.example.test/mcp?q8k=v6z"
        for twice in (["--mcp-url", secret, "--mcp-url", "https://mcp.example.test/mcp"],
                      [f"--mcp-url={secret}", "--mcp-url=https://mcp.example.test/mcp"],
                      ["--governance", "on", "--governance", "off"], ["--preview", "--preview"]):
            for as_json in ((), ("--json",)):
                with self.subTest(twice=twice, json=bool(as_json)):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = cli.main(["setup", "cursor", *twice, *as_json])
                    shown = out.getvalue() + err.getvalue()
                    self.assertEqual(code, 2, shown)
                    self.assertIn("once", shown)
                    for part in ("q8k", "v6z"):
                        self.assertNotIn(part, shown)
        self.assertEqual(self.prompts, [])
        self.assertEqual(tree(self.home), {})

    # --- the TypeScript plugins after setup (sd:13342 round 2, class B) ----------------------------

    def plugin_call(self, agent: str) -> Optional[str]:
        """Run one bash call through the plugin setup set up, as the agent would; the reason it was blocked, or
        None. OpenCode gets the options its opencode.json entry holds, a {file:} reference read as OpenCode does:
        the file's text, or nothing when it is missing."""
        options: dict = {}
        if agent == "opencode":
            path = self.home / ".config" / "opencode" / "mezmo-governance" / "index.ts"
            data = json.loads((self.home / ".config" / "opencode" / "opencode.json").read_text())
            entry = next(item for item in data["plugins"] if isinstance(item, dict))
            for name, value in entry.get("options", {}).items():
                found = re.fullmatch(r"\{file:(.+)\}", str(value))
                key = Path(os.path.expanduser(found.group(1))) if found else None
                options[name] = (key.read_text().strip() if key.is_file() else "") if key else value
        else:
            path = TOOLS.parent / "pi" / "mezmo-governance.ts"
        # A clean environment, as OpenCode's service and an app started from the Dock get: no MEZMO_MCP_URL, so the
        # plugin must find the environment setup used in what setup saved (sd:13342 round 5).
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.home),
               "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.scratch / "audit.jsonl")}
        result = REAL_RUN(["node", "--input-type=module", "-e", PLUGIN_CALL, agent, str(path), json.dumps(options)],
                          capture_output=True, text=True, env=env, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout.strip().splitlines()[-1])["blocked"]

    def test_each_typescript_plugin_runs_a_call_after_setup(self) -> None:
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": stand_in})
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        # Registration is codex/mezmo_setup.py's, tested there: here only what the plugin does after it.
        self.patch(mezmo_setup, "connect_agent", mock.Mock(return_value=None))
        for agent in ("opencode", "pi"):
            for governance in ("off", "on"):
                with self.subTest(agent=agent, governance=governance):
                    shutil.rmtree(self.home)
                    self.home.mkdir()
                    self.server.requests.clear()
                    self.server.approved = True
                    self.typed.append(FAKE_TOKEN)
                    code, out, err = self.setup(agent, "--governance", governance)
                    self.assertEqual(code, 0, out + err)
                    # The URL the plugin's ledger.ts reads (agent_mcp_urls) is the one setup just saved.
                    self.assertEqual(self.config()["agent_mcp_urls"][agent], self.url)
                    self.server.requests.clear()
                    self.assertIsNone(self.plugin_call(agent))
                    asked = [r for r in self.server.requests if "/governance/workflow/authorize" in r["path"]]
                    events = [event for r in self.server.requests if r["path"].startswith("/v1/audit/events")
                              for event in r["body"]]
                    self.assertEqual([e["event"] for e in events],
                                     ["agent.tool_call.started", "agent.tool_call.ran"])
                    self.assertEqual({e["application"]["name"] for e in events}, {f"mezmo-{agent}-plugin"})
                    if governance == "off":
                        self.assertEqual(asked, [])
                        self.assertFalse(any("decision_id" in e["extra"] for e in events))
                    else:
                        self.assertEqual(mezmo_setup.connect_agent.call_args.args[4], (cli.AGENTS[agent].name, agent))
                        self.assertEqual([r["authorization"] for r in asked], [f"Token {FAKE_TOKEN}"])
                        self.assertTrue(all("decision_id" in e["extra"] for e in events))
                        # A policy that denies: the call is blocked, as Mezmo decided.
                        self.server.approved = False
                        self.assertIn("denied", self.plugin_call(agent) or "")
                        # A saved key that can't be read blocks, naming no key.
                        self.key_file().chmod(0o644)
                        self.server.approved = True
                        blocked = self.plugin_call(agent) or ""
                        self.assertIn("can't be read", blocked)
                        self.assertIn("chmod 600", blocked)
                        self.assertNotIn(FAKE_TOKEN, blocked)

    def test_a_second_agent_set_up_for_another_environment_moves_no_other(self) -> None:
        # setup cursor on one environment with governance on, then setup pi on another with it off: each reads
        # the URL setup saved for it, with no MEZMO_MCP_URL, so Cursor stays governed (sd:13342 round 6).
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": stand_in})
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        self.patch(mezmo_setup, "connect_agent", mock.Mock(return_value=None))
        other = StandIn()
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        self.server.approved = True
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "on")
        self.assertEqual(code, 0, out + err)
        self.typed.append(FAKE_TOKEN)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["setup", "pi", "--mcp-url", f"http://127.0.0.1:{other.server_address[1]}/mcp",
                             "--governance", "off"])
        self.assertEqual(code, 0, out.getvalue() + err.getvalue())
        self.server.requests.clear()
        other.requests.clear()
        pre_argv, pre, _, _ = CALLS["cursor"]
        hook = cli.doctor.cursor_dir() / "hooks" / "mezmo_governance_hook.py"
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.home),
               "MEZMO_GOVERNANCE_AUDIT_LOG": str(self.scratch / "audit.jsonl")}
        result = REAL_RUN([sys.executable, str(hook), *pre_argv], input=json.dumps(pre), capture_output=True,
                          text=True, env=env, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        asked = [r for r in self.server.requests if "/governance/workflow/authorize" in r["path"]]
        self.assertEqual(len(asked), 1, result.stdout + result.stderr)
        self.assertEqual(other.requests, [])
        # Pi follows its own: governance off there, its events go there, and Cursor's environment hears nothing.
        self.server.requests.clear()
        self.assertIsNone(self.plugin_call("pi"))
        self.assertEqual(self.server.requests, [])
        self.assertEqual([r for r in other.requests if "/governance/" in r["path"]], [])
        self.assertTrue(any(r["path"].startswith("/v1/audit/events") for r in other.requests))

    def opencode_mcp_header(self) -> Optional[str]:
        """The Authorization OpenCode's background service sends for the mezmo MCP entry, resolved as OpenCode
        does with no shell variables: {file:} is the file's text, {env:} is empty. None with no entry."""
        path = self.home / MCP_FILES["opencode"]
        data = json.loads(path.read_text()) if path.is_file() else {}
        entry = data.get("mcp", {}).get("servers", {}).get("mezmo")
        if entry is None:
            return None
        value = entry["headers"]["Authorization"]
        value = re.sub(r"\{file:(.+?)\}", lambda m: Path(m.group(1)).read_text().strip(), value)
        return re.sub(r"\{env:[^}]+\}", "", value)

    def test_opencode_mcp_reaches_mezmo_from_its_service_or_is_not_written(self) -> None:
        # OpenCode 2.x's background service sees no shell variables: an {env:} header sends no token (round 6).
        # A key file setup saved, mode 0600, is named with {file:}; any other store writes no entry, and setup
        # says why and how to add it.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("opencode", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.opencode_mcp_header(), f"Token {FAKE_TOKEN}")
        self.assertEqual(self.key_file().stat().st_mode & 0o777, 0o600)
        self.assertNotIn(FAKE_TOKEN, (self.home / MCP_FILES["opencode"]).read_text())
        self.assertNotIn(FAKE_TOKEN, out + err)
        # A key file others may read is never named: OpenCode would send it, but setup says why it can't.
        self.key_file().chmod(0o644)
        auth, why = cli.agent_setup.agent_mcp.opencode_auth(self.host, mezmo_settings.KEY_FILE)
        self.assertIsNone(auth)
        self.assertIn("chmod 600", why or "")
        for store in (mezmo_settings.KEYCHAIN, mezmo_settings.SECRET_TOOL):
            with self.subTest(store=store):
                shutil.rmtree(self.home)
                self.home.mkdir()
                mezmo_settings._cached_key.cache_clear()
                self.typed.append(FAKE_TOKEN)
                with mock.patch.object(mezmo_setup, "store_key", mock.Mock(return_value=store)):
                    code, out, err = self.setup("opencode", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                self.assertIsNone(self.opencode_mcp_header())
                self.assertIn("no Mezmo MCP entry for OpenCode", out)
                self.assertIn("sees no shell variables", out)
                self.assertIn("opencode run --standalone", out)
                self.assertNotIn(FAKE_TOKEN, out + err)

    def test_setup_prints_no_command_that_puts_a_token_on_a_command_line(self) -> None:
        # install's own next step for OpenCode writes the key with printf '<service account token>': setup
        # omits that option, and no line it prints may put a token on a command line (round 6).
        installers = {"pi": cli.Installer(lambda: None, list, list, "")}
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, **installers})
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        self.patch(cli.shutil, "which", lambda name, *args, **kwargs: f"/usr/bin/{name}")
        for agent in ("opencode", "pi"):
            with self.subTest(agent=agent):
                shutil.rmtree(self.home)
                self.home.mkdir()
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 0, out + err)
                for line in (out + err).splitlines():
                    self.assertNotRegex(line, r"printf|echo |token>'|<[a-z ]*token>", line)

    def test_two_agents_on_two_environments_each_send_their_own_token(self) -> None:
        # setup cursor on one environment, then setup copilot on another, and the person follows both printed
        # export lines in one shell startup file: each MCP header must read its own environment's token, never
        # the other's (sd:13342 round 7). Cursor's entry starts in the older one-name form: a rerun takes it as
        # setup's own and renames it.
        other = StandIn()
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        second = f"http://127.0.0.1:{other.server_address[1]}/mcp"
        cursor = self.home / MCP_FILES["cursor"]
        cursor.parent.mkdir(parents=True)
        cursor.write_text(json.dumps({"mcpServers": {"mezmo": {"url": self.url, "headers": {
            "Authorization": "Token ${env:MEZMO_MCP_TOKEN}"}}}}))
        exports = []
        for agent, url, token in (("cursor", self.url, FAKE_TOKEN), ("copilot", second, OLD_TOKEN)):
            self.typed.append(token)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["setup", agent, "--mcp-url", url, "--governance", "off"])
            self.assertEqual(code, 0, out.getvalue() + err.getvalue())
            exports += [line.strip() for line in out.getvalue().splitlines() if line.strip().startswith("export ")]
        self.assertEqual(len(exports), 2, exports)
        # Both lines in one startup file, as the person was told; then each header as its agent expands it.
        script = "\n".join(exports) + "\nenv"
        shell = REAL_RUN(["sh", "-c", script], capture_output=True, text=True, timeout=60, check=False,
                         env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.home)})
        self.assertEqual(shell.returncode, 0, shell.stderr)
        variables = dict(line.split("=", 1) for line in shell.stdout.splitlines() if "=" in line)
        for agent, token in (("cursor", FAKE_TOKEN), ("copilot", OLD_TOKEN)):
            data = json.loads((self.home / MCP_FILES[agent]).read_text())
            header = data["mcpServers"]["mezmo"]["headers"]["Authorization"]
            name = re.fullmatch(r"Token \$\{(?:env:)?([A-Z0-9_]+)\}", header)
            self.assertIsNotNone(name, header)
            self.assertEqual(variables.get(name.group(1)), token, (agent, header, exports))
        self.assertEqual(cli.agent_setup.agent_mcp.token_env("https://mcp.mezmo.com/mcp"), "MEZMO_MCP_TOKEN")
        self.assertRegex(cli.agent_setup.agent_mcp.token_env("https://user@mcp.use.dev.example.test:8443/mcp"),
                         r"^MEZMO_MCP_TOKEN_MCP_USE_DEV_EXAMPLE_TEST_8443_[0-9A-F]{8}$")

    def test_install_refreshes_the_ledger_copies_setup_wrote(self) -> None:
        # The README's upgrade path is pull, then install: setup's copies of the Ledger files must follow the hook.
        self.server.approved = True
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        folder = cli.agent_setup.hook_folder("cursor")
        copy = folder / "mezmo_settings.py"
        old = b"# an older release\n"
        copy.write_bytes(old)
        record = cli.agent_setup.ledger_record(folder)
        cli.agent_setup._write_record(folder, {**record, copy.name: cli.agent_setup._digest(old)})
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["install", "cursor"]), 0, shown.getvalue())
        self.assertEqual(copy.read_bytes(), (cli.REPO / "codex" / "mezmo_settings.py").read_bytes())
        copy.unlink()  # a copy deleted by hand comes back too
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["install", "cursor"]), 0, shown.getvalue())
        self.assertEqual(copy.read_bytes(), (cli.REPO / "codex" / "mezmo_settings.py").read_bytes())

    def test_setup_cursor_is_no_consent_for_pi_or_opencode(self) -> None:
        # setup cursor turns the Ledger on; Pi and OpenCode, installed but never set up, send no tool call to the
        # Ledger and read no saved governance: they do what they did before setup (sd:13342 round 7).
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        self.server.approved = True
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        os.environ["MEZMO_GOVERNANCE_URL"] = f"http://{self.host}/governance/workflow/authorize"
        try:
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                self.assertEqual(cli.main(["install", "opencode"]), 0, shown.getvalue())
        finally:
            del os.environ["MEZMO_GOVERNANCE_URL"]
        self.server.requests.clear()
        for agent in ("pi", "opencode"):
            with self.subTest(agent=agent):
                blocked = self.plugin_call(agent) or ""
                # No variables, or an install's key file not there yet: blocked, as before setup.
                self.assertIn("MEZMO_GOVERNANCE_", blocked)
                self.assertEqual(self.server.requests, [])

    def test_opencode_installed_with_another_governance_url_then_set_up_runs_a_call(self) -> None:
        # install opencode with a dev, EU or mock MEZMO_GOVERNANCE_URL writes that URL and a {file:} token whose
        # file is not there; setup then drops both, never the token alone: a URL with no token is the variables'
        # path, and the plugin would block every call (sd:13342 round 3).
        if not node_strips_types():
            self.skipTest("needs node 22.18 or later")
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        self.patch(mezmo_setup, "connect_agent", mock.Mock(return_value=None))
        config = self.home / ".config" / "opencode" / "opencode.json"
        for governance in ("off", "on"):
            with self.subTest(governance=governance):
                shutil.rmtree(self.home)
                self.home.mkdir()
                self.server.approved = True
                os.environ["MEZMO_GOVERNANCE_URL"] = f"http://{self.host}/governance/workflow/authorize"
                try:
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(cli.main(["install", "opencode"]), 0, out.getvalue())
                finally:
                    del os.environ["MEZMO_GOVERNANCE_URL"]
                written = json.loads(config.read_text())["plugins"][0]["options"]
                self.assertEqual(set(written), {"MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"})
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("opencode", "--governance", governance)
                self.assertEqual(code, 0, out + err)
                self.assertNotIn("options", json.loads(config.read_text())["plugins"][0])
                self.server.requests.clear()
                self.assertIsNone(self.plugin_call("opencode"))
                asked = [r for r in self.server.requests if "/governance/workflow/authorize" in r["path"]]
                expected = [] if governance == "off" else [f"Token {FAKE_TOKEN}"]
                self.assertEqual([r["authorization"] for r in asked], expected)

    def test_install_options_in_another_spelling_go_when_their_key_file_is_not_there(self) -> None:
        # Round 18: opencode/README.md names install's key file as {file:~/.config/mezmo/governance-key}; setup
        # matched only install's absolute spelling, so those options stayed with no file to read, and the plugin
        # read an empty key and blocked every call. Each spelling OpenCode reads as that file now goes.
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        config = self.home / ".config" / "opencode" / "opencode.json"
        for token in ("{file:~/.config/mezmo/governance-key}", "{file:{env:HOME}/.config/mezmo/governance-key}",
                      "{file:../mezmo/governance-key}"):
            with self.subTest(token=token):
                shutil.rmtree(self.home)
                self.home.mkdir()
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(cli.main(["install", "opencode"]), 0, out.getvalue())
                data = json.loads(config.read_text())
                data["plugins"][0]["options"]["MEZMO_GOVERNANCE_TOKEN"] = token
                config.write_text(json.dumps(data, indent=2))
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("opencode", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                self.assertNotIn("options", json.loads(config.read_text())["plugins"][0])

    def test_install_options_go_from_every_entry_of_the_plugin(self) -> None:
        # setup read only the first mezmo-governance entry's options (sd:14734 advisory): with the stale ones on a
        # later entry it saw nothing to drop, and that entry's plugin read an install key file that is not there.
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        config = self.home / ".config" / "opencode" / "opencode.json"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["install", "opencode"]), 0, out.getvalue())
        data = json.loads(config.read_text())
        stale = data["plugins"][0]
        self.assertEqual(set(stale["options"]), {"MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"})
        data["plugins"] = [{key: value for key, value in stale.items() if key != "options"}, stale]
        config.write_text(json.dumps(data, indent=2))
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("opencode", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(["options" in item for item in json.loads(config.read_text())["plugins"]], [False, False])

    def test_an_opencode_entry_naming_setups_key_file_another_way_moves_with_the_environment(self) -> None:
        # Round 18: an entry whose header names setup's key file as OpenCode reads it, with ~/ or {env:HOME},
        # read as the person's own file, so setup refused to move it with the environment.
        stand_in = cli.Installer(lambda: None, list, list, "")
        production = "https://mcp.mezmo.com/mcp"
        agent_mcp = cli.agent_setup.agent_mcp
        for prefix in ("~/", "{env:HOME}/"):
            with self.subTest(prefix=prefix):
                self.setUp()
                self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "opencode": stand_in})
                self.save({"key_store": mezmo_settings.KEY_FILE}, FAKE_TOKEN)
                key = mezmo_settings.key_path(mezmo_settings.PAT, "api.mezmo.com")
                agent_mcp.set_agent_mcp("opencode", production,
                                        f"Token {{file:{prefix}{key.relative_to(self.home)}}}")
                code, out, err = self.setup("opencode", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                text = (self.home / MCP_FILES["opencode"]).read_text()
                self.assertIn(self.url, text)
                self.assertNotIn(production, text)

    # --- files setup did not write (sd:13342 round 2, class A) --------------------------------------

    def test_a_helper_setup_did_not_write_stays(self) -> None:
        # Each of the three files beside each Python hook: setup refuses before any write and names it, and
        # uninstall keeps it.
        for agent, relative in HOOK_FOLDERS.items():
            for name in LEDGER_NAMES:
                with self.subTest(agent=agent, name=name):
                    shutil.rmtree(self.home)
                    self.home.mkdir()
                    folder = self.home / relative
                    folder.mkdir(parents=True)
                    (folder / name).write_text("# the person's own file\n")
                    self.save({"key_store": "file"}, FAKE_TOKEN)
                    before = tree(self.home)
                    code, out, err = self.setup(agent, "--governance", "off")
                    self.assertEqual(code, 1, out + err)
                    self.assertIn(str(folder / name), err)
                    self.assertEqual(tree(self.home), before)
                    with contextlib.redirect_stdout(io.StringIO()) as shown:
                        cli.main(["uninstall", agent])
                    self.assertEqual((folder / name).read_text(), "# the person's own file\n")
                    self.assertIn(name, shown.getvalue())

    def test_an_agent_config_naming_a_key_twice_is_not_rewritten(self) -> None:
        # The files install merges into, as setup runs it: json.loads keeps the last of two keys.
        stand_in = cli.Installer(lambda: None, list, list, "")
        self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": stand_in})
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        for agent, relative in (("cursor", ".cursor/hooks.json"), ("opencode", ".config/opencode/opencode.json")):
            with self.subTest(agent=agent):
                path = self.home / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                text = '{"theme": "dark", "theme": "light", "plugins": []}'
                path.write_text(text)
                self.save({"key_store": "file"}, FAKE_TOKEN)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn("twice", out + err)
                self.assertEqual(path.read_text(), text)

    def test_a_copy_changed_since_setup_stays_and_an_upgrade_replaces_setups_own(self) -> None:
        source = self.scratch / "release" / "mezmo_settings.py"
        source.parent.mkdir()
        source.write_text("# release 1\n")
        sources = (*cli.agent_setup.LEDGER_SOURCES[:2], source)
        self.patch(cli.agent_setup, "LEDGER_SOURCES", sources)
        self.save({"key_store": "file"}, FAKE_TOKEN)
        self.assertEqual(self.setup("cursor", "--governance", "off")[0], 0)
        copy = self.home / HOOK_FOLDERS["cursor"] / "mezmo_settings.py"
        # The next release: setup's own copy of release 1 is replaced.
        source.write_text("# release 2\n")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(copy.read_text(), "# release 2\n")
        # A copy the person changed is not.
        copy.write_text("# release 2, changed\n")
        source.write_text("# release 3\n")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertEqual(copy.read_text(), "# release 2, changed\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["uninstall", "cursor"]), 0)
        self.assertEqual(copy.read_text(), "# release 2, changed\n")
        self.assertFalse((copy.parent / "mezmo_agent_ledger.py").exists())

    def test_an_unreadable_saved_token_is_replaced_only_when_asked(self) -> None:
        # A key file others can read: the store can't be read, yet a token is saved there.
        self.save({"key_store": "file"}, OLD_TOKEN)
        self.key_file().chmod(0o644)
        self.answers.append("")
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN)
        self.assertIn("Replace it? [y/N]", " ".join(self.prompts))
        self.assertIn("chmod 600", err)

        self.patch(mezmo_settings, "terminal", lambda: False)
        mezmo_settings._cached_key.cache_clear()
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN)

    # --- the token -------------------------------------------------------------------------------------

    def test_the_token_never_reaches_argv_output_or_a_config_file(self) -> None:
        # secret-tool, stood in for: the token may go only to its stdin.
        calls: List[tuple] = []

        def run(args: list, **kwargs: object) -> subprocess.CompletedProcess:
            calls.append((list(args), kwargs.get("input")))
            found = args[:2] == ["secret-tool", "lookup"] and any(c[0][:2] == ["secret-tool", "store"] for c in calls)
            return subprocess.CompletedProcess(args, 0 if found or args[1] == "store" else 1,
                                               FAKE_TOKEN if found else "", "")

        popen = mock.Mock(side_effect=AssertionError("setup started a process"))
        self.patch(subprocess, "run", run)
        self.patch(subprocess, "Popen", popen)
        self.save({"key_store": "secret-tool"})
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIn(("secret-tool", FAKE_TOKEN), [(args[0], given) for args, given in calls if args[1] == "store"])
        for args, _ in calls:
            self.assertNotIn(FAKE_TOKEN, " ".join(args))
        self.assertNotIn(FAKE_TOKEN, out + err)
        self.assertIn("secret-tool lookup", out)
        files = tree(self.home)
        self.assertTrue(files)
        for name, data in files.items():
            self.assertNotIn(FAKE_TOKEN.encode(), data, name)
        self.assertEqual([request["authorization"] for request in self.server.requests],
                         [f"Token {FAKE_TOKEN}"])

    def test_the_token_is_read_only_at_the_hidden_prompt(self) -> None:
        for option in ("--key", f"--key={FAKE_TOKEN}", "--key-file", "--token"):
            with self.subTest(option=option):
                code, out, err = self.setup("cursor", option, FAKE_TOKEN)
                self.assertEqual(code, 2)
                self.assertNotIn(FAKE_TOKEN, out + err)
        self.assertEqual(tree(self.home), {})

    def test_setup_without_terminal_writes_nothing(self) -> None:
        self.patch(mezmo_settings, "terminal", lambda: False)
        code, out, err = self.setup("cursor")
        self.assertEqual(code, 1)
        self.assertIn("run this in a terminal", err)
        self.assertEqual(tree(self.home), {})

    def test_existing_key_kept_unless_asked(self) -> None:
        self.save({"key_store": "file"}, OLD_TOKEN)
        self.answers.append("")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN)
        self.assertFalse(any("hidden" in prompt for prompt in self.prompts), self.prompts)
        self.assertIn("Replace it? [y/N]", " ".join(self.prompts))

        self.answers.append("y")
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.key_file().read_text().strip(), FAKE_TOKEN)

    def test_a_replaced_token_drops_the_old_tokens_account_record(self) -> None:
        # Claude Code's setup recorded which account the saved token is in; Claude Code shows that record as the
        # owner of whatever token is saved, so a new token must not inherit it (codex/mezmo_setup.py does the same).
        other = "other.example.test#" + "b" * 24
        accounts = {self.host: {"account": "a" * 24}, other: {"account": "b" * 24}}
        self.save({"key_store": "file", "accounts": accounts}, OLD_TOKEN)
        self.answers.append("")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.config()["accounts"], accounts)

        self.answers.append("y")
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.key_file().read_text().strip(), FAKE_TOKEN)
        self.assertEqual(self.config()["accounts"], {other: {"account": "b" * 24}})

    def test_existing_key_kept_without_a_terminal(self) -> None:
        self.save({"key_store": "file"}, OLD_TOKEN)
        self.patch(mezmo_settings, "terminal", lambda: False)
        self.answers.append("y")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN)
        self.assertEqual(self.prompts, [])

    # --- refusals -----------------------------------------------------------------------------------

    def test_refused_check_writes_nothing(self) -> None:
        self.server.ledger_status = 401
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "on")
        self.assertEqual(code, 1)
        self.assertIn("Nothing was saved or changed", err)
        self.assertNotIn(FAKE_TOKEN, out + err)
        self.assertEqual(tree(self.home), {})

    def test_a_refusal_after_the_checks_leaves_every_file_as_it_was(self) -> None:
        # Every write comes after every check: a person's own production mezmo MCP server, a hooks.json the
        # install can't read, or a Goose extension setup did not write is refused before the token prompt, so
        # ~/.mezmo and the agent's files stay byte for byte (sd:13342 round 8). Before, setup cursor for dev saved
        # the dev environment and installed the hook, then refused the MCP server: production calls went to dev.
        # Round 9: with no store named, a keyring that does not answer falls back to a key file, so OpenCode's
        # entry is checked too; a missing Pi refuses while the install is planned.
        own = {"mcpServers": {"mezmo": {"url": mezmo_settings.PRODUCTION_MCP_URL,
                                        "headers": {"Authorization": "Token my-own"}}}}
        own_opencode = {"mcp": {"servers": {"mezmo": {"url": mezmo_settings.PRODUCTION_MCP_URL,
                                                      "headers": {"Authorization": "Token my-own"}}}}}
        keyring = {"best_store": mezmo_settings.KEYCHAIN}
        stand_in = cli.Installer(lambda: None, list, list, "")
        cases = {
            "own MCP server": ("cursor", ".cursor/mcp.json", json.dumps(own), {}),
            "hooks.json not JSON": ("cursor", ".cursor/hooks.json", "{not json", {}),
            "own Goose extension": ("goose", ".config/goose/config.yaml",
                                    "extensions:\n  mezmo:\n    uri: https://mcp.mezmo.com/mcp\n", {}),
            "OpenCode, keyring to file": ("opencode", ".config/opencode/opencode.json", json.dumps(own_opencode),
                                          {**keyring, "installer": stand_in}),
            "Pi not on PATH": ("pi", ".pi/agent/settings.json", "{}", {"which": None}),
        }
        for name, (agent, relative, text, case) in cases.items():
            with self.subTest(case=name):
                shutil.rmtree(self.home)
                self.home.mkdir()
                # A production setup ran before: its config.json and key stay as they are.
                saved = {"ledger": True, "governance": {"api.mezmo.com": True},
                         "agent_mcp_urls": {"copilot": mezmo_settings.PRODUCTION_MCP_URL}}
                self.save(saved if "best_store" in case else {**saved, "key_store": "file"})
                production = self.home / ".mezmo" / "keys" / "api.mezmo.com.pat"
                production.write_text(OLD_TOKEN + "\n")
                production.chmod(0o600)
                path = self.home / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
                before = tree(self.home)
                self.prompts.clear()
                self.typed[:] = [FAKE_TOKEN]
                with contextlib.ExitStack() as stack:
                    if "best_store" in case:
                        stack.enter_context(mock.patch.object(
                            mezmo_settings, "best_store", lambda platform=None, store=case["best_store"]: store))
                    if "installer" in case:
                        stack.enter_context(mock.patch.object(
                            cli, "INSTALLERS", {**cli.INSTALLERS, agent: case["installer"]}))
                    if "which" in case:
                        real = cli.shutil.which
                        stack.enter_context(mock.patch.object(
                            cli.shutil, "which", lambda name, *a, **k: None if name == agent else real(name, *a, **k)))
                    code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertEqual(tree(self.home), before)
                self.assertIn("Nothing was saved or changed", err)
                self.assertEqual(self.prompts, [], out + err)

    def test_setting_up_an_agent_keeps_the_ledger_off_that_codex_setup_turned_off(self) -> None:
        # setup codex --no-ledger, then setup cursor: the shared switch stays off, so Codex
        # (codex/mezmo_ledger_hook.py) and Claude Code (claude-code/scripts/ledger.py) don't start sending again;
        # only --ledger or --no-ledger changes it (sd:13342 round 9).
        # As setup codex --no-ledger leaves it (codex/mezmo_setup.py writes "ledger": false); running Codex's
        # setup here would reach for this machine's keychain.
        self.save({"key_store": "file", "ledger": False, "governance": {self.host: False}}, FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIs(self.config()["ledger"], False)
        self.assertIn("the Ledger stays off as saved", out)
        self.assertIn("--ledger on", out)
        code, out, err = self.setup("cursor", "--ledger", "on")
        self.assertEqual(code, 0, out + err)
        self.assertIs(self.config()["ledger"], True)
        code, out, err = self.setup("cursor", "--no-ledger")
        self.assertEqual(code, 0, out + err)
        self.assertIs(self.config()["ledger"], False)
        self.assertEqual(self.setup("cursor", "--ledger", "on", "--no-ledger")[0], 2)

    def test_refused_registration_writes_nothing(self) -> None:
        self.typed.append(FAKE_TOKEN)
        refuse = mock.Mock(side_effect=mezmo_setup.SetupError("Mezmo refused the agent (HTTP 403)"))
        self.patch(mezmo_setup, "connect_agent", refuse)
        code, out, err = self.setup("cursor", "--governance", "on")
        self.assertEqual(code, 1)
        refuse.assert_called_once()
        self.assertIn("Mezmo refused the agent", err)
        self.assertEqual(tree(self.home), {})

    def test_setup_registers_the_agent_it_sets_up(self) -> None:
        # As `register <agent>` does: policies are matched by Runtime Name, so Cursor registered as codex gets none.
        # Both paths: governance turned on now, and already on, where the kept token's agent is checked again.
        self.patch(mezmo_settings, "instance_id", lambda runtime, app="": f"id of {runtime}")
        # The test call writes a session: the hook read its default folder from HOME when it was first imported.
        os.environ["MEZMO_GOVERNANCE_STATE_DIR"] = str(self.scratch / "sessions")
        for name in HOOK_FOLDERS:
            for path in ("turned on", "already on"):
                with self.subTest(agent=name, governance=path):
                    connect = mock.Mock(return_value=mezmo_settings.AgentCheck(True, "registered"))
                    self.patch(mezmo_settings, "connect_agent", connect)
                    self.save({"key_store": "file", "governance": {self.host: path == "already on"}}, FAKE_TOKEN)
                    code, out, err = self.setup(name, "--governance", "on")
                    self.assertEqual(code, 0, out + err)
                    agent = cli.AGENTS[name]
                    self.assertEqual(connect.call_args.args[3:5],
                                     (agent.namespace, mezmo_settings.agent_identity(agent.name, agent.namespace)))

    def test_a_token_that_already_runs_an_agent_warns_that_the_policy_is_shared(self) -> None:
        # Mezmo answers 409 for a token that runs an agent, and decides every call sent with it by that agent's
        # policy: setup goose with Cursor's token said only ok. Both paths: governance turned on now, and already on.
        self.patch(mezmo_settings, "instance_id", lambda runtime, app="": f"id of {runtime}")
        os.environ["MEZMO_GOVERNANCE_STATE_DIR"] = str(self.scratch / "sessions")

        def mezmo(conflict: bool) -> Callable:
            def send(method: str, url: str, token: str, body: Optional[bytes] = None) -> tuple:
                if url.endswith(mezmo_settings.AGENT_PATH):
                    return (409 if conflict else 201), {}
                if mezmo_settings.GOVERNANCE_PATH in url:
                    return 200, {"approved": True}
                return (202, {"accepted": 0}) if url.endswith(mezmo_settings.LEDGER_PATH) else (200, {})
            return send

        for conflict in (True, False):
            for on in (False, True):
                with self.subTest(conflict=conflict, already_on=on):
                    shutil.rmtree(self.home, True)
                    self.save({"key_store": "file", "governance": {self.host: on}}, FAKE_TOKEN)
                    self.patch(mezmo_setup, "http", mezmo(conflict))
                    code, out, err = self.setup("goose", "--governance", "on")
                    self.assertEqual(code, 0, out + err)
                    warned = [line for line in err.splitlines() if line.startswith("warn  ") and "Goose" in line]
                    self.assertEqual(len(warned), 1 if conflict else 0, out + err)
                    if conflict:
                        self.assertIn("that agent's policy", warned[0])

    def test_a_failure_after_mezmo_registered_the_agent_says_it_did(self) -> None:
        # Setup said "Nothing was saved or changed", while the token already ran the new agent in Mezmo.
        self.patch(mezmo_settings, "instance_id", lambda runtime, app="": f"id of {runtime}")
        os.environ["MEZMO_GOVERNANCE_STATE_DIR"] = str(self.scratch / "sessions")
        for registered, answer in ((201, 503), (201, None), (503, 503)):
            with self.subTest(registered=registered, answer=answer):
                shutil.rmtree(self.home, True)
                self.save({"key_store": "file"}, FAKE_TOKEN)

                def send(method: str, url: str, token: str, body: Optional[bytes] = None) -> tuple:
                    if url.endswith(mezmo_settings.AGENT_PATH):
                        return registered, {}
                    if mezmo_settings.GOVERNANCE_PATH in url:
                        if answer is None:
                            raise mezmo_setup.SetupError("no answer")
                        return answer, {}
                    return (202, {"accepted": 0}) if url.endswith(mezmo_settings.LEDGER_PATH) else (200, {})

                self.patch(mezmo_setup, "http", send)
                before = tree(self.home)
                code, out, err = self.setup("goose", "--governance", "on")
                self.assertEqual(code, 1, out + err)
                self.assertEqual("ok    Mezmo registered Goose for this token" in out, registered == 201, out + err)
                self.assertIn("Nothing was saved or changed on this computer", err)
                self.assertEqual(tree(self.home), before)

    def test_uninstall_forgets_the_agent_so_the_settings_can_be_removed(self) -> None:
        # Codex's --remove and /mezmo:remove stop while config.json names an agent: uninstall takes it out.
        for agent in ("cursor", "droid"):
            self.save({"key_store": "file"} if agent == "cursor" else self.config(), FAKE_TOKEN)
            code, out, err = self.setup(agent, "--governance", "off")
            self.assertEqual(code, 0, out + err)
        self.assertEqual(mezmo_settings.other_agents(self.config()), ["cursor", "droid"])
        before = self.config()
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["uninstall", "cursor", "--dry-run"]), 0, shown.getvalue())
            self.assertEqual(self.config(), before)
            self.assertEqual(cli.main(["uninstall", "cursor"]), 0, shown.getvalue())
        self.assertEqual(self.config(), {**before, "agent_mcp_urls": {"droid": before["agent_mcp_urls"]["droid"]}})
        # The hook was already deleted by hand: the record still goes.
        shutil.rmtree(self.home / ".factory")
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["uninstall", "droid"]), 0, shown.getvalue())
        self.assertEqual(mezmo_settings.other_agents(self.config()), [])

    def test_uninstall_names_the_mcp_entry_it_leaves(self) -> None:
        # It said nothing, and the agent went on sending the token to the Mezmo MCP.
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        for agent in ("cursor", "goose", "opencode"):
            with self.subTest(agent=agent):
                self.save({"key_store": "file"}, FAKE_TOKEN)
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 0, out + err)
                path = cli.agent_setup.agent_mcp.config_path(cli.agent_setup.agent_mcp.mcp_agent(agent))
                before = path.read_text()
                for _ in range(2):  # The second finds nothing installed, and the entry is still there.
                    with contextlib.redirect_stdout(io.StringIO()) as shown:
                        self.assertEqual(cli.main(["uninstall", agent]), 0, shown.getvalue())
                    self.assertIn(f"note  {agent}: the mezmo MCP entry stays in {cli.shown(path)}", shown.getvalue())
                if agent != "opencode":  # Its plugin entry, in the same file, goes.
                    self.assertEqual(path.read_text(), before)
                path.unlink()
                with contextlib.redirect_stdout(io.StringIO()) as shown:
                    self.assertEqual(cli.main(["uninstall", agent]), 0, shown.getvalue())
                self.assertNotIn("MCP entry", shown.getvalue())

    def test_uninstall_keeps_the_settings_of_an_agent_it_leaves_installed(self) -> None:
        # A Pi extension copied by hand, which uninstall doesn't delete, blocked every call without its saved URL.
        config = {"key_store": "file", "agent_mcp_urls": {"pi": self.url}}
        self.save(config, FAKE_TOKEN)
        folder = cli.doctor.pi_dir() / "extensions" / "mezmo-governance"
        folder.mkdir(parents=True)
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["uninstall", "pi"]), 1, shown.getvalue())
        self.assertIn("extensions/mezmo-governance", shown.getvalue())
        self.assertEqual(self.config()["agent_mcp_urls"], {"pi": self.url})
        folder.rmdir()
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["uninstall", "pi"]), 0, shown.getvalue())
        self.assertEqual(self.config()["agent_mcp_urls"], {})

    def test_one_governance_variable_alone_stops_setup_before_any_write(self) -> None:
        # The hook keeps to the variables once either is set, so it blocks every call with the other one missing,
        # governance on or off, while setup said it was done.
        names = ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN")
        values = {names[0]: "https://api.mezmo.com/governance/workflow/authorize", names[1]: "sts_fake"}
        self.save({"key_store": "file"}, FAKE_TOKEN)
        before = tree(self.home)
        for name, other in (names, names[::-1]):
            with self.subTest(only=name), mock.patch.dict(os.environ, {name: values[name], other: " "}):
                code, out, err = self.setup("cursor", "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn(f"{name} is set and {other} is not", err)
                self.assertIn("Nothing was saved", err)
                self.assertNotIn("sts_fake", out + err)
                self.assertEqual(tree(self.home), before)
        with mock.patch.dict(os.environ, values):
            code, out, err = self.setup("cursor", "--governance", "off")
            self.assertEqual(code, 0, out + err)

    def test_the_shells_variables_do_not_stop_setup_opencode(self) -> None:
        # OpenCode's service sees none of the shell's variables, so its plugin follows the saved settings.
        self.patch(cli.doctor, "binary_version", lambda path: (2, 5, 1))
        self.save({"key_store": "file"}, FAKE_TOKEN)
        shell = {"MEZMO_GOVERNANCE_TOKEN": "sts_fake", "MEZMO_MCP_URL": "https://mcp.dev.example.test/mcp"}
        with mock.patch.dict(os.environ, shell):
            code, out, err = self.setup("opencode", "--governance", "off")
        self.assertEqual(code, 0, out + err)

    def test_another_environment_in_mezmo_mcp_url_stops_setup_before_any_write(self) -> None:
        # The hook follows the variable before what setup records: governance went on for --mcp-url's environment,
        # and every call ran unchecked in the variable's.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        before = tree(self.home)
        with mock.patch.dict(os.environ, {"MEZMO_MCP_URL": "https://mcp.dev.example.test/mcp"}):
            code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertIn("MEZMO_MCP_URL", err)
        self.assertIn("api.dev.example.test", err)
        self.assertIn("Nothing was saved", err)
        self.assertEqual(tree(self.home), before)
        self.assertEqual(self.server.requests, [])
        with mock.patch.dict(os.environ, {"MEZMO_MCP_URL": self.url}):
            code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)

    def test_a_bad_experimental_flag_stops_setup_before_any_request(self) -> None:
        # Found after the Ledger check, it said "nothing was sent" of a token Mezmo already had.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        before = tree(self.home)
        with mock.patch.dict(os.environ, {"MEZMO_EXPERIMENTAL": "typo"}):
            code, out, err = self.setup("cursor", "--governance", "on")
        self.assertEqual(code, 1, out + err)
        self.assertIn("MEZMO_EXPERIMENTAL", err)
        self.assertEqual(self.server.requests, [])
        self.assertEqual(tree(self.home), before)

    def test_an_antigravity_event_in_another_case_is_not_added_again(self) -> None:
        # Antigravity reads its keys in any case, so a second PostToolUse replaced the person's own handlers.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("antigravity", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        path = self.home / ".gemini/config/hooks.json"
        config = {name: {("postToolUse" if event == "PostToolUse" else event): value for event, value in spec.items()}
                  for name, spec in json.loads(path.read_text()).items()}
        self.assertIn("postToolUse", json.dumps(config))
        path.write_text(json.dumps(config))
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["install", "antigravity"]), 0, shown.getvalue())
        self.assertEqual(json.loads(path.read_text()), config)

    def test_an_antigravity_event_without_the_mezmo_handler_gets_it(self) -> None:
        # The event's key alone counted as installed, so the Ledger never got an ending.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("antigravity", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        path = self.home / ".gemini/config/hooks.json"
        whole = json.loads(path.read_text())["mezmo-governance"]
        own = {"matcher": "*", "hooks": [{"type": "command", "command": "true"}]}
        for key, value in (("PostToolUse", []), ("PostToolUse", None), ("postToolUse", [own])):
            with self.subTest(key=key, value=value):
                path.write_text(json.dumps({"mezmo-governance": {"PreToolUse": whole["PreToolUse"], key: value}}))
                for _ in range(2):  # The second run changes nothing.
                    with contextlib.redirect_stdout(io.StringIO()) as shown:
                        self.assertEqual(cli.main(["install", "antigravity"]), 0, shown.getvalue())
                    self.assertEqual(json.loads(path.read_text())["mezmo-governance"],
                                     {"PreToolUse": whole["PreToolUse"], key: (value or []) + whole["PostToolUse"]})

    def test_a_malformed_file_beside_the_hook_stops_setup_before_any_write(self) -> None:
        # Setup reads these after it installs, to see whether the agent's hooks are off: broken JSON there stopped it
        # with the token and settings saved and no MCP entry.
        self.patch(mezmo_setup, "connect_agent", mock.Mock(return_value=None))
        for agent, file in (("copilot", ".copilot/hooks/other.json"), ("goose", ".config/goose/settings.json")):
            with self.subTest(agent=agent):
                shutil.rmtree(self.home, True)
                path = self.home / file
                path.parent.mkdir(parents=True)
                path.write_text("{broken")
                before = tree(self.home)
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup(agent, "--governance", "on")
                self.assertEqual(code, 1, out + err)
                self.assertIn(path.name, err)
                self.assertIn("Nothing was saved or changed", err)
                self.assertEqual(tree(self.home), before)
                # With both off no hook is needed, so the file doesn't matter.
                self.typed[:] = [FAKE_TOKEN]
                code, out, err = self.setup(agent, "--governance", "off", "--ledger", "off")
                self.assertEqual(code, 0, out + err)

    def test_hooks_the_agent_turned_off_fail_setup(self) -> None:
        # The agent then runs no hook at all, while setup said governance is on. Both ways round: turned off before
        # the first setup (Antigravity's switch is in the hook's own entry, so only after it), and after it.
        # It stops before Mezmo registers the token's agent, which can't be undone, and before any write.
        connect = mock.Mock(return_value=None)
        self.patch(mezmo_setup, "connect_agent", connect)
        self.patch(cli.agent_setup, "check_governance_key", connect)
        for agent, file, change in (
                ("droid", ".factory/hooks.json", lambda data: {**data, "hooksDisabled": True}),
                ("droid", ".factory/settings.json", lambda data: {**data, "hooks": {"hooksDisabled": True}}),
                ("copilot", ".copilot/hooks/mezmo-governance.json", lambda data: {**data, "disableAllHooks": True}),
                ("goose", ".config/goose/settings.json",
                 lambda data: {**data, "disabledPlugins": [cli.doctor.goose_dir().name]}),
                ("antigravity", ".gemini/config/hooks.json",
                 lambda data: {name: {**spec, "enabled": False} for name, spec in data.items()})):
            for first in (True, False) if agent != "antigravity" else (False,):
                with self.subTest(agent=agent, file=file, before_first_setup=first):
                    shutil.rmtree(self.home, True)
                    self.save({"key_store": "file"}, FAKE_TOKEN)
                    if not first:
                        code, out, err = self.setup(agent, "--governance", "on")
                        self.assertEqual(code, 0, out + err)
                    path = self.home / file
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps(change(json.loads(path.read_text()) if path.is_file() else {})))
                    before = tree(self.home)
                    connect.reset_mock()
                    code, out, err = self.setup(agent, "--governance", "on")
                    self.assertEqual(code, 1, out + err)
                    self.assertIn("every tool call runs ungoverned", err)
                    self.assertIn(path.name, err)
                    self.assertIn("Nothing was saved or changed", err)
                    connect.assert_not_called()
                    self.assertEqual(tree(self.home), before)
                    if not first:
                        # Governance is one switch for every agent there: turning it off never waits for this one.
                        code, out, err = self.setup(agent, "--governance", "off")
                        self.assertEqual(code, 1, out + err)
                        self.assertIs(self.config()["governance"][self.host], False)
                    # Turning both off stays possible: no hook is needed for that.
                    code, out, err = self.setup(agent, "--governance", "off", "--ledger", "off")
                    self.assertEqual(code, 0, out + err)

    def test_a_hooks_file_antigravity_drops_stops_a_rerun(self) -> None:
        # With the Mezmo hook already in it, setup said governance was on, while Antigravity ran no hook at all.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("antigravity", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        path = self.home / ".gemini/config/hooks.json"
        other = {"PostToolUse": [{"hooks": [{"command": "x", "timeout": 1.5}]}]}
        path.write_text(json.dumps({**json.loads(path.read_text()), "other": other}))
        before = tree(self.home)
        code, out, err = self.setup("antigravity", "--governance", "off")
        self.assertEqual(code, 1, out + err)
        self.assertIn("timeout", err)
        self.assertEqual(tree(self.home), before)

    def test_setup_lists_the_tools_whose_output_goes_to_the_ledger(self) -> None:
        # The list is shared, so one saved with Codex's setup applies to this agent too: shown before the token
        # is asked for, with the warning Codex's setup gives for tools outside the default.
        for saved, ledger, words, warned in (
                (["*"], "on", "Output kept for: *", True), (None, "on", "Output kept for: mezmo (the default)", False),
                (["*"], "off", None, False)):
            with self.subTest(saved=saved, ledger=ledger):
                shutil.rmtree(self.home, True)
                self.save({"key_store": "file", **({"keep_output_for": saved} if saved else {})}, FAKE_TOKEN)
                code, out, err = self.setup("cursor", "--governance", "off", "--ledger", ledger)
                self.assertEqual(code, 0, out + err)
                self.assertEqual(mezmo_settings.KEEP_OUTPUT_WARNING in err, warned)
                if words is None:
                    self.assertNotIn("Output kept for", out)
                else:
                    self.assertIn(words, out)
                    self.assertLess(out.index(words), out.index("keeping the personal access token"))

    def test_a_mistyped_url_shows_no_secret(self) -> None:
        # A URL given without --mcp-url, and one whose missing slash moves the password out of the host.
        for args in (["https://mcp.example.test/mcp?token=CANARY"], ["-https://u:CANARY@mcp.example.test/mcp"],
                     ["--CANARY"], ["--mcp-url", "https:/user:CANARY@mcp.example.test/mcp"],
                     ["--mcp-url", "https:user:CANARY@mcp.example.test/mcp"]):
            for as_json in ([], ["--json"]):
                with self.subTest(args=args, as_json=as_json):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = cli.main(["setup", "cursor", *args, *as_json])
                    self.assertEqual(code, 2, out.getvalue() + err.getvalue())
                    self.assertNotIn("CANARY", out.getvalue() + err.getvalue())

    def test_hooks_that_are_no_object_stop_setup_before_it_saves(self) -> None:
        # The merge would crash on them after the token and settings were saved.
        for name, file in (("cursor", ".cursor/hooks.json"), ("windsurf", ".codeium/windsurf/hooks.json"),
                           ("copilot", ".copilot/hooks/mezmo-governance.json")):
            for hooks in ([], None, "x"):
                with self.subTest(agent=name, hooks=hooks):
                    shutil.rmtree(self.home, True)
                    path = self.home / file
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps({"hooks": hooks}))
                    before = tree(self.home)
                    self.typed[:] = [FAKE_TOKEN]
                    code, out, err = self.setup(name, "--governance", "off")
                    self.assertEqual(code, 1, out + err)
                    self.assertIn("Nothing was saved or changed", err)
                    self.assertEqual(tree(self.home), before)

    def test_governance_on_registers_then_saves(self) -> None:
        self.typed.append(FAKE_TOKEN)
        connect = mock.Mock(return_value=None)
        self.patch(mezmo_setup, "connect_agent", connect)
        code, out, err = self.setup("cursor", "--governance", "on")
        self.assertEqual(code, 0, out + err)
        connect.assert_called_once()
        config = self.config()
        self.assertIs(config["governance"][self.host], True)
        self.assertEqual(self.key_file().read_text().strip(), FAKE_TOKEN)

    def setup_saved(self, agent: str, *options: str) -> tuple:
        """(exit code, stdout, stderr) of setup AGENT OPTIONS with no --mcp-url and no MEZMO_MCP_URL."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["setup", agent, *options])
        return code, out.getvalue(), err.getvalue()

    def save_dev_cursor(self, governance: bool) -> None:
        # Cursor set up on this environment (the stand-in, a dev setup), production governed by another setup.
        self.save({"key_store": "file", "governance": {self.host: governance, "api.mezmo.com": True},
                   "agent_mcp_urls": {"cursor": self.url}}, FAKE_TOKEN)

    def test_governance_off_acts_only_where_the_run_names_the_environment(self) -> None:
        # Round 12: the advice named `setup codex --governance off`, which acts on Codex's environment, maybe
        # production. Without --mcp-url setup keeps governance on and prints a command that names this one;
        # running exactly that command turns it off here and leaves production as it was.
        self.save_dev_cursor(True)
        connect = mock.Mock(return_value=None)
        self.patch(mezmo_setup, "connect_agent", connect)
        code, out, err = self.setup_saved("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIs(self.config()["governance"][self.host], True)
        self.assertNotIn("setup codex", out + err)
        # Governance stays on: the kept token's agent is checked, as for any run that leaves it on (round 14).
        connect.assert_called_once()
        connect.reset_mock()
        found = re.search(r"`(\./mezmo-governance setup cursor [^`]*)`", out)
        self.assertIsNotNone(found, out)
        printed = shlex.split(found.group(1))
        self.assertEqual(printed[:3], ["./mezmo-governance", "setup", "cursor"])
        self.assertIn(self.url, printed)
        out2, err2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            code = cli.main(printed[1:])
        self.assertEqual(code, 0, out2.getvalue() + err2.getvalue())
        config = self.config()
        self.assertIs(config["governance"][self.host], False)
        self.assertIs(config["governance"]["api.mezmo.com"], True)
        self.assertEqual(config["agent_mcp_urls"], {"cursor": self.url})
        connect.assert_not_called()

    def test_each_printed_command_keeps_a_dev_set_up_agent_in_its_environment(self) -> None:
        # Round 12: `setup pi --ledger off` (pi/README.md) read no MCP URL and moved the agent to production.
        # With neither --mcp-url nor MEZMO_MCP_URL, setup uses the environment saved for the agent: each command
        # the READMEs, the notice and setup's own notes print for a set-up agent keeps it there.
        for options in ([], ["--ledger", "off"], ["--ledger", "on"], ["--no-ledger"], ["--governance", "off"],
                        ["--preview"]):
            with self.subTest(options=options):
                self.setUp()
                self.save_dev_cursor(False)
                code, out, err = self.setup_saved("cursor", *options)
                self.assertEqual(code, 0, out + err)
                self.assertNotIn("api.mezmo.com", out)
                config = self.config()
                self.assertEqual(config["agent_mcp_urls"], {"cursor": self.url})
                self.assertEqual(config["governance"], {self.host: False, "api.mezmo.com": True})
                # Only this environment's saved token is offered for replacing; no token is asked for.
                self.assertEqual([prompt for prompt in self.prompts if "api.mezmo.com" in prompt
                                  or "hidden" in prompt], [])

    def test_a_config_naming_a_key_twice_is_refused_before_any_write(self) -> None:
        # Round 13: json.loads kept the last agent_mcp_urls, and setup rewrote config.json without Cursor's URL.
        self.save({"key_store": "file"}, FAKE_TOKEN)
        path = self.home / ".mezmo" / "config.json"
        text = ('{"key_store": "file", "agent_mcp_urls": {"cursor": "%s"},'
                ' "agent_mcp_urls": {"droid": "%s"}}' % (self.url, self.url))
        path.write_text(text)
        for agent in ("cursor", "droid"):
            with self.subTest(agent=agent):
                code, out, err = self.setup(agent, "--governance", "off")
                self.assertEqual(code, 1, out + err)
                self.assertIn('the key "agent_mcp_urls" appears twice', err)
                self.assertEqual(path.read_text(), text)
                self.assertFalse((self.home / ".cursor").exists())
        # The hooks read it as unreadable: governance fails closed, the Ledger sends nothing.
        with contextlib.redirect_stderr(io.StringIO()) as warned:
            self.assertEqual(mezmo_settings.read_config(), {"unreadable": True})
        self.assertIn("appears twice", warned.getvalue())

    def test_a_switch_takes_no_value(self) -> None:
        # Round 12: --preview=no and --no-ledger=false read as the bare flag; setup refuses them.
        for option in ("--preview=no", "--no-ledger=false", "--no-ledger="):
            with self.subTest(option=option):
                self.save({"key_store": "file"}, FAKE_TOKEN)
                code, out, err = self.setup("cursor", option)
                self.assertEqual(code, 2, out + err)
                self.assertIn("takes no value", err)
                self.assertEqual(self.config(), {"key_store": "file"})

    def test_a_new_token_for_a_governed_host_is_registered_first(self) -> None:
        # Governance on the personal access token: the new one must have its agent before it replaces the old.
        for refused in (False, True):
            with self.subTest(refused=refused):
                self.setUp()
                self.save({"key_store": "file", "governance": {self.host: True}}, OLD_TOKEN)
                connect = mock.Mock(side_effect=mezmo_setup.SetupError("Mezmo refused the agent") if refused else None)
                self.patch(mezmo_setup, "connect_agent", connect)
                self.answers.append("y")
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("cursor")
                connect.assert_called_once()
                self.assertEqual(connect.call_args.args[1], FAKE_TOKEN)
                self.assertEqual(code, 1 if refused else 0, out + err)
                self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN if refused else FAKE_TOKEN)

    def test_a_new_token_beside_a_service_token_must_be_its_account(self) -> None:
        # Governance on a saved service token: a token from another account would get this one's records.
        for other in (False, True):
            with self.subTest(other_account=other):
                self.setUp()
                self.save({"key_store": "file", "governance": {self.host: True}}, OLD_TOKEN)
                service = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.governance"
                service.write_text("sts_fake-service-token-0003\n")
                service.chmod(0o600)
                # Mezmo takes the service token: a poll for a made-up decision is 404 (round 14's check).
                self.server.poll_answer = None
                mezmo_settings._cached_key.cache_clear()
                same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts")
                                 if other else None, return_value="acct")
                connect = mock.Mock(return_value=None)
                self.patch(mezmo_setup, "same_account", same)
                self.patch(mezmo_setup, "connect_agent", connect)
                self.answers.append("y")
                self.typed.append(FAKE_TOKEN)
                code, out, err = self.setup("cursor")
                same.assert_called_once()
                self.assertEqual(same.call_args.args[1:3], (FAKE_TOKEN, "sts_fake-service-token-0003"))
                connect.assert_not_called()
                self.assertEqual(code, 1 if other else 0, out + err)
                self.assertEqual(self.key_file().read_text().strip(), OLD_TOKEN if other else FAKE_TOKEN)

    def test_no_failed_write_leaves_governance_and_the_ledger_on_two_accounts(self) -> None:
        # sd:14448: setup --governance off with a new account's token saved the token before it turned governance
        # off, so a failed config.json write left governance on the service token (account A) and the Ledger on
        # the new token (account B). Now governance goes off first, as Codex's setup does (turn_off_first): at
        # each write that fails, governance is off or the saved token is the old one, and a rerun finishes.
        service_key = "sts_fake-service-token-0010"
        for failing in ("first config write", "token write", "second config write"):
            with self.subTest(failing=failing):
                self.setUp()
                self.save({"key_store": "file", "governance": {self.host: True}}, OLD_TOKEN)
                service = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.governance"
                service.write_text(service_key + "\n")
                service.chmod(0o600)
                mezmo_settings._cached_key.cache_clear()
                writes, write_config, store_key = [], mezmo_settings.write_config, mezmo_setup.store_key

                def failing_write(config: dict, *args: Any, **kwargs: Any) -> Any:
                    writes.append(config)
                    if {1: "first config write", 2: "second config write"}.get(len(writes)) == failing:
                        raise OSError(28, "No space left on device")
                    return write_config(config, *args, **kwargs)

                def failing_store(*args: Any, **kwargs: Any) -> Any:
                    if failing == "token write":
                        raise OSError(28, "No space left on device")
                    return store_key(*args, **kwargs)

                with mock.patch.object(mezmo_settings, "write_config", failing_write), \
                        mock.patch.object(mezmo_setup, "store_key", failing_store):
                    self.answers.append("y")
                    self.typed.append(FAKE_TOKEN)
                    code, out, err = self.setup("cursor", "--governance", "off")
                self.assertEqual(code, 1, out + err)
                on = mezmo_settings.governance_decided(self.config(), self.host) is True
                saved = self.key_file().read_text().strip()
                self.assertFalse(on and saved != OLD_TOKEN,
                                 f"governance {on} service-A ledger {saved}: {out + err}")
                # The rerun finishes: governance off, whichever token it keeps.
                self.answers.append("")
                code, out, err = self.setup("cursor", "--governance", "off")
                self.assertEqual(code, 0, out + err)
                self.assertIsNot(mezmo_settings.governance_decided(self.config(), self.host), True)

    def test_a_kept_token_beside_a_service_token_must_be_its_account(self) -> None:
        # sd:14448: the account check ran only for a new token, so a rerun that kept a token a failed run had saved
        # beside governance's service token checked nothing: governance on account A, the Ledger on B.
        for other in (False, True):
            with self.subTest(other_account=other):
                self.setUp()
                self.save({"key_store": "file", "governance": {self.host: True}}, OLD_TOKEN)
                service = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.governance"
                service.write_text("sts_fake-service-token-0011\n")
                service.chmod(0o600)
                self.server.poll_answer = None
                mezmo_settings._cached_key.cache_clear()
                same = mock.Mock(side_effect=mezmo_setup.SetupError("the two tokens are in two accounts")
                                 if other else None, return_value="acct")
                self.patch(mezmo_setup, "same_account", same)
                self.answers.append("")
                before = tree(self.home)
                code, out, err = self.setup("cursor")
                self.assertEqual(same.call_count, 1, f"retry {code} account checks {same.call_count}")
                self.assertEqual(same.call_args.args[1:3], (OLD_TOKEN, "sts_fake-service-token-0011"))
                self.assertEqual(code, 1 if other else 0, out + err)
                if other:
                    self.assertIn("Nothing was saved or changed", err)
                    self.assertEqual(tree(self.home), before)

    def test_turning_the_ledger_off_never_needs_the_ledger_up(self) -> None:
        # sd:13342 round 24: setup --ledger off checked the token with the Ledger first, so with the Ledger down
        # (503) it stopped before it saved the switch: recording could not be turned off. A Ledger left off, as
        # saved, is the same. Governance's own checks still run. Round 25: a run that saves a new token still
        # checks it, with Governance off too: a typo replaced the shared token unchecked. With the Ledger down
        # that run changes nothing.
        cases = {
            # name: (flags, saved, new token, Ledger status, exit code)
            "--no-ledger, kept token": (("--no-ledger",), {}, None, 503, 0),
            "saved off, kept token": ((), {"ledger": False}, None, 503, 0),
            "--no-ledger, governance on": (("--no-ledger",), {"governance": {"HOST": True},
                                                              "governance_credential": {"HOST": "pat"}}, None, 503, 0),
            "--ledger off, new token, Ledger up": (("--ledger", "off"), {}, FAKE_TOKEN, 202, 0),
            "--ledger off, new token, Ledger down": (("--ledger", "off"), {}, FAKE_TOKEN, 503, 1),
            "--ledger off, typo": (("--ledger", "off"), {}, "sts_fake-typo-token-0013", 202, 1),
        }
        for name, (flags, saved, new, status, exit_code) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                config = {key: ({self.host: value["HOST"]} if isinstance(value, dict) else value)
                          for key, value in saved.items()}
                self.save({"key_store": "file", **config}, OLD_TOKEN)
                self.server.ledger_status = status
                self.server.refused_keys = {"sts_fake-typo-token-0013"}
                connect = mock.Mock(return_value=None)
                self.patch(mezmo_setup, "connect_agent", connect)
                self.answers.append("y" if new else "")
                if new:
                    self.typed.append(new)
                before = tree(self.home)
                code, out, err = self.setup("cursor", *flags)
                ledger = [r for r in self.server.requests if r["path"].startswith("/v1/audit/events")]
                saved_key = self.key_file().read_text().strip()
                self.assertEqual(code, exit_code, f"exit {code} key {saved_key}: {out + err}")
                if exit_code:
                    self.assertIn("Nothing was saved or changed on this computer.", err)
                    self.assertEqual(tree(self.home), before)
                    self.assertNotIn(str(new), out + err)
                    continue
                self.assertIs(self.config()["ledger"], False)
                # A kept token is never sent to the Ledger; a new one is checked there before it is saved.
                self.assertEqual(len(ledger), 1 if new else 0)
                self.assertEqual(saved_key, new or OLD_TOKEN)
                self.assertEqual(connect.call_count, int("governance" in saved))

    def test_turning_governance_off_never_needs_governance_up(self) -> None:
        # Round 24's class: a step that turns a feature off must not first need that feature's service. With
        # Governance down (503), --governance off sends it nothing and turns it off.
        self.save({"key_store": "file", "governance": {self.host: True},
                   "governance_credential": {self.host: "pat"}}, OLD_TOKEN)
        self.server.governance_status = 503
        self.answers.append("")
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 0, out + err)
        self.assertIsNot(mezmo_settings.governance_decided(self.config(), self.host), True)
        self.assertEqual([r for r in self.server.requests if "/governance/" in r["path"]], [])

    def test_governance_on_a_service_token_it_cannot_send_is_no_success(self) -> None:
        # Governance on, sending the service token: one that is not saved, or can't be read, blocks every
        # governed call, so setup must not end ok, whether it keeps the token or replaces it (sd:13342 round 4).
        for case in ("chosen and missing", "unreadable"):
            for replace in (False, True):
                with self.subTest(case=case, replace=replace):
                    self.setUp()
                    config = {"key_store": "file", "governance": {self.host: True}}
                    if case == "chosen and missing":
                        config["governance_credential"] = {self.host: "governance"}
                    self.save(config, OLD_TOKEN)
                    if case == "unreadable":
                        service = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.governance"
                        service.write_text("sts_fake-service-token-0004\n")
                        service.chmod(0o644)
                    mezmo_settings._cached_key.cache_clear()
                    connect, same = mock.Mock(return_value=None), mock.Mock(return_value="acct")
                    self.patch(mezmo_setup, "connect_agent", connect)
                    self.patch(mezmo_setup, "same_account", same)
                    self.answers.append("y" if replace else "")
                    if replace:
                        self.typed.append(FAKE_TOKEN)
                    before = tree(self.home)
                    code, out, err = self.setup("cursor")
                    self.assertEqual(code, 1, out + err)
                    self.assertIn("governance service token", err)
                    self.assertNotIn("sts_fake-service-token-0004", out + err)
                    self.assertEqual(tree(self.home), before)
                    connect.assert_not_called()

    def test_governance_kept_on_checks_the_kept_credentials_it_will_send(self) -> None:
        # Round 14: with governance on and the personal access token kept, setup checked nothing governance
        # sends: a revoked service token, or a token whose agent is gone, ended ok and the hooks then blocked
        # every call. Now the key the hooks send is checked, kept or new, before any write.
        service_key = "sts_fake-service-token-0005"
        for credential in ("service token", "personal access token"):
            for revoked in (True, False):
                with self.subTest(credential=credential, revoked=revoked):
                    self.setUp()
                    config = {"key_store": "file", "governance": {self.host: True}}
                    if credential == "service token":
                        self.save(config, OLD_TOKEN)
                        service = self.home / ".mezmo" / "keys" / f"{self.host.replace(':', '_')}.governance"
                        service.write_text(service_key + "\n")
                        service.chmod(0o600)
                        self.server.poll_answer = None
                        if revoked:
                            self.server.refused_keys = {service_key}
                    else:
                        self.save({**config, "governance_credential": {self.host: "pat"}}, OLD_TOKEN)
                    mezmo_settings._cached_key.cache_clear()
                    connect = mock.Mock(side_effect=mezmo_setup.SetupError("Mezmo refused the agent")
                                        if revoked else None)
                    same = mock.Mock(return_value="acct")
                    self.patch(mezmo_setup, "connect_agent", connect)
                    self.patch(mezmo_setup, "same_account", same)
                    # Pi as the finding ran it; the stand-in installs nothing, so no pi is needed on PATH.
                    self.patch(cli, "INSTALLERS", {**cli.INSTALLERS, "pi": cli.Installer(lambda: "manual", list,
                                                                                          list, "")})
                    self.answers.append("")
                    before = tree(self.home)
                    code, out, err = self.setup("pi", "--governance", "on")
                    self.assertEqual(code, 1 if revoked else 0, out + err)
                    self.assertNotIn(service_key, out + err)
                    if revoked:
                        self.assertEqual(tree(self.home), before)
                        self.assertIn("Nothing was saved or changed", err)
                    probes = [r for r in self.server.requests if "/governance/" in r["path"]]
                    if credential == "service token":
                        connect.assert_not_called()
                        self.assertEqual(len(probes), 1, self.server.requests)
                        self.assertIn(service_key, probes[0]["authorization"])
                        if revoked:
                            self.assertIn("governance service token", err)
                    else:
                        connect.assert_called_once()
                        self.assertEqual(connect.call_args.args[1], OLD_TOKEN)
                    # The kept token beside the service token is checked as a new one is (sd:14448).
                    self.assertEqual(same.call_count, int(credential == "service token" and not revoked))

    def test_an_old_server_names_a_command_setup_takes(self) -> None:
        # Round 15 advisory: a server that predates agents for the token got Codex's advice, --governance-key-file,
        # which setup <agent> refuses. The printed command parses, runs, and keeps governance off there.
        for was_on in (False, True):
            with self.subTest(was_on=was_on):
                self.setUp()
                config = {"key_store": "file"}
                if was_on:
                    config.update(governance={self.host: True}, governance_credential={self.host: "pat"})
                self.save(config, FAKE_TOKEN)
                self.patch(mezmo_setup, "connect_agent",
                           mock.Mock(side_effect=mezmo_setup.OldServer(mezmo_settings.OLD_SERVER)))
                self.answers.append("")
                before = tree(self.home)
                # The Ledger choice typed stays in the printed command: without it, a retry turned recording on.
                code, out, err = self.setup("cursor", "--governance", "on", "--no-ledger")
                self.assertEqual(code, 1, out + err)
                self.assertEqual(tree(self.home), before)
                self.assertNotIn("--governance-key-file", err)
                found = re.search(r"`(\./mezmo-governance setup cursor [^`]*)`", err)
                self.assertIsNotNone(found, err)
                printed = shlex.split(found.group(1))
                options = cli.agent_setup.parse(printed[3:])
                self.assertEqual((options.mcp_url, options.governance, options.ledger), (self.url, False, False))
                self.answers.append("")
                out2, err2 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                    code = cli.main(printed[1:])
                self.assertEqual(code, 0, out2.getvalue() + err2.getvalue())
                self.assertIs(self.config().get("governance", {}).get(self.host, False), False)
                self.assertIs(self.config()["ledger"], False)

    def test_the_notice_s_command_keeps_the_options_given(self) -> None:
        # Without --mcp-url, a first setup for another environment that pasted it set up production instead.
        _, _, err = self.setup("cursor", "--governance", "on", "--preview")
        line = next(line for line in err.splitlines() if line.startswith("    ./mezmo-governance"))
        self.assertEqual(cli.agent_setup.parse(shlex.split(line)[3:]),
                         cli.agent_setup.Options(False, True, self.url, False))

    def test_the_test_call_names_the_agent_set_up(self) -> None:
        # Setup and register build it with Codex's hook: Mezmo got a codex_hook call from Cursor. The table in
        # docs/protocol.md says what each agent's own plugin sends.
        # The test call writes a session: the hook read its default folder from HOME when it was first imported.
        os.environ["MEZMO_GOVERNANCE_STATE_DIR"] = str(self.scratch / "sessions")
        rows = re.findall(r"^\| [^|]+ \| `(\w+)`,[^|]* \| `(\w+)` \|", (cli.REPO / "docs/protocol.md").read_text(), re.M)
        runtimes = [agent.namespace for agent in cli.AGENTS.values()] + [name for _, name in cli.SDK_RUNTIMES.values()]
        self.assertEqual(sorted(name for name, _ in rows), sorted(runtimes))
        for runtime, kind in rows:
            with self.subTest(runtime=runtime):
                sent: list = []

                def send(method: str, url: str, payload: Optional[dict]) -> tuple:
                    if mezmo_settings.GOVERNANCE_PATH in url:
                        sent.append(payload)
                        return 200, {"approved": True}
                    return (201 if method == "POST" else 200), {}

                probe = cli.doctor.probe_payload()
                result = mezmo_settings.connect_agent(send, "https://api.example.test", probe, runtime, ("n", "i"))
                self.assertTrue(result.ok, result.detail)
                self.assertEqual((sent[0]["origin"]["kind"], sent[0]["request_id"].split(":")[0]), (kind, runtime))
                self.assertEqual(sent[0]["decision_id"], probe["decision_id"])

    def test_unreadable_settings_are_refused_before_any_write(self) -> None:
        mezmo = self.home / ".mezmo"
        mezmo.mkdir(mode=0o700)
        (mezmo / "config.json").write_text("{bad")
        before = tree(self.home)
        self.typed.append(FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1)
        self.assertIn("can't be read", err)
        self.assertEqual(tree(self.home), before)
        self.assertEqual([r for r in self.server.requests], [])

    def test_governance_question_defaults_to_no(self) -> None:
        self.typed.append(FAKE_TOKEN)
        connect = mock.Mock(return_value=None)
        self.patch(mezmo_setup, "connect_agent", connect)
        code, out, err = self.setup("cursor")
        self.assertEqual(code, 0, out + err)
        self.assertIn("[y/N]", " ".join(self.prompts))
        connect.assert_not_called()
        self.assertNotIn(self.host, self.config().get("governance", {}))

    # --- the MCP entry --------------------------------------------------------------------------------

    def test_mcp_entry_refuses_foreign_entry(self) -> None:
        mcp = self.home / ".cursor" / "mcp.json"
        mcp.parent.mkdir(parents=True)
        mine = {"mcpServers": {"mezmo": {"url": "https://example.test/mcp",
                                         "headers": {"Authorization": "Token my-own"}}}}
        mcp.write_text(json.dumps(mine))
        self.save({"key_store": "file"}, FAKE_TOKEN)
        code, out, err = self.setup("cursor", "--governance", "off")
        self.assertEqual(code, 1)
        self.assertIn("setup did not write", err)
        self.assertEqual(json.loads(mcp.read_text()), mine)


class McpEntryTests(unittest.TestCase):
    """tools/agent_mcp.py for each agent: the entry names MEZMO_MCP_TOKEN, keeps every other key, and is the
    only one setup replaces."""

    URL = "https://mcp.example.test/mcp"

    def setUp(self) -> None:
        self.home = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.home, True)
        patcher = mock.patch.dict(os.environ, isolated_env(self.home), clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_path_setup_resolves_is_under_the_test_home(self) -> None:
        # HOME alone left Windows' home (USERPROFILE) and Goose's APPDATA on the real profile (round 11).
        import types

        agent_setup, agent_mcp = cli.agent_setup, cli.agent_setup.agent_mcp
        for name in HOME_VARIABLES:
            self.assertTrue(Path(os.environ[name]).is_relative_to(self.home), name)
        paths = {"settings": mezmo_settings.settings_dir()}
        paths.update({f"{agent} hook": agent_setup.hook_folder(agent) for agent in agent_setup.AGENTS
                      if agent_setup.hook_folder(agent) is not None})
        paths.update({f"{agent.name} MCP": agent.config() for agent in agent_mcp.MCP_AGENTS})
        paths.update({"pi": cli.doctor.pi_dir(), "opencode": cli.doctor.opencode_dir()})
        # Goose's Windows folder, read through APPDATA: os.name stands in as "nt" for agent_mcp alone.
        with mock.patch.object(agent_mcp, "os", types.SimpleNamespace(name="nt", environ=os.environ)):
            paths["goose MCP on Windows"] = agent_mcp._goose()
        # A configured Goose root under the home: the plugin and the MCP entry both move there (round 14).
        with mock.patch.dict(os.environ, {"GOOSE_PATH_ROOT": str(self.home / "goose-root")}):
            paths["goose hook under GOOSE_PATH_ROOT"] = agent_setup.hook_folder("goose")
            paths["goose MCP under GOOSE_PATH_ROOT"] = agent_mcp.mcp_agent("goose").config()
            self.assertEqual(paths["goose MCP under GOOSE_PATH_ROOT"],
                             self.home / "goose-root" / "config" / "config.yaml")
            self.assertTrue(paths["goose hook under GOOSE_PATH_ROOT"].is_relative_to(self.home / "goose-root"))
        self.assertGreaterEqual(len(paths), 17)
        for what, path in paths.items():
            with self.subTest(path=what):
                self.assertTrue(Path(os.path.abspath(path)).is_relative_to(self.home), f"{what}: {path}")

    def test_entries_hold_only_the_env_reference(self) -> None:
        for agent, relative in MCP_FILES.items():
            with self.subTest(agent=agent):
                path = self.home / relative
                self.assertEqual(cli.agent_setup.agent_mcp.set_agent_mcp(agent, self.URL), path)
                text = path.read_text()
                self.assertIn(reference(agent, self.URL), text)
                self.assertEqual(text.count("Authorization"), 1)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertIsNone(cli.agent_setup.agent_mcp.set_agent_mcp(agent, self.URL))

    def test_a_rerun_changes_only_the_url_and_keeps_the_persons_fields(self) -> None:
        mcp = cli.agent_setup.agent_mcp
        moved = "https://mcp.dev.example.test/mcp"
        for agent, relative in MCP_FILES.items():
            if agent == "goose":
                continue
            with self.subTest(agent=agent):
                path = self.home / relative
                spec = mcp.mcp_agent(agent)
                mcp.set_agent_mcp(agent, self.URL)
                data = json.loads(path.read_text())
                entry = mcp._servers(data, spec.servers)["mezmo"]
                entry["timeout"] = 99
                entry["disabled"] = True
                path.write_text(json.dumps(data))
                self.assertEqual(mcp.set_agent_mcp(agent, moved), path)
                after = mcp._servers(json.loads(path.read_text()), spec.servers)["mezmo"]
                self.assertEqual((after["timeout"], after["disabled"]), (99, True))
                self.assertEqual(after[spec.url_key], moved)
                # The variable follows the environment: a rerun for another one names that one's.
                self.assertEqual(after["headers"]["Authorization"], reference(agent, moved))
                # A header of the person's stays while the host does (test_a_move_to_another_host_...).
                data = json.loads(path.read_text())
                mcp._servers(data, spec.servers)["mezmo"]["headers"]["X-Extra"] = "kept"
                path.write_text(json.dumps(data))
                self.assertEqual(mcp.set_agent_mcp(agent, "https://mcp.dev.example.test/v2/mcp"), path)
                after = mcp._servers(json.loads(path.read_text()), spec.servers)["mezmo"]
                self.assertEqual(after["headers"]["X-Extra"], "kept")

    def test_a_goose_rerun_keeps_a_disabled_extension_off(self) -> None:
        mcp = cli.agent_setup.agent_mcp
        path = self.home / MCP_FILES["goose"]
        mcp.set_agent_mcp("goose", self.URL)
        text = path.read_text().replace("enabled: true", "enabled: false  # off for now").replace(
            "timeout: 300", "timeout: 42")
        path.write_text(text)
        self.assertEqual(mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp"), path)
        after = path.read_text()
        self.assertIn("enabled: false  # off for now", after)
        self.assertIn("timeout: 42", after)
        self.assertIn('uri: "https://mcp.dev.example.test/mcp"', after)
        self.assertNotIn(self.URL, after)
        self.assertIsNone(mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp"))

    def test_two_hosts_that_read_alike_get_two_token_variables(self) -> None:
        # mcp.use.dev and mcp.use-dev fold to one readable name: the hash of the exact host keeps them apart, so
        # one environment's token never reaches the other; a rerun takes either older name as setup's own and
        # renames it (sd:13342 round 9).
        mcp = cli.agent_setup.agent_mcp
        dot, dash = "https://mcp.use.dev.example.test/mcp", "https://mcp.use-dev.example.test/mcp"
        self.assertNotEqual(mcp.token_env(dot), mcp.token_env(dash))
        self.assertEqual(mcp.token_env(dot), mcp.token_env("https://Someone@MCP.use.dev.example.test/mcp"))
        self.assertEqual(mcp.token_env(mezmo_settings.PRODUCTION_MCP_URL), "MEZMO_MCP_TOKEN")
        for older in ("MEZMO_MCP_TOKEN", "MEZMO_MCP_TOKEN_MCP_USE_DEV_EXAMPLE_TEST"):
            for agent, relative in MCP_FILES.items():
                if agent == "goose":
                    continue
                with self.subTest(older=older, agent=agent):
                    path = self.home / relative
                    mcp.set_agent_mcp(agent, dash)
                    variable = mcp.token_env(dash)
                    path.write_text(path.read_text().replace(variable, older))
                    self.assertEqual(mcp.set_agent_mcp(agent, dash), path)
                    self.assertIn(variable, path.read_text())
                    self.assertNotIn(older + "}", path.read_text())
        path = self.home / MCP_FILES["goose"]
        mcp.set_agent_mcp("goose", dash)
        path.write_text(path.read_text().replace(mcp.token_env(dash), "MEZMO_MCP_TOKEN_MCP_USE_DEV_EXAMPLE_TEST"))
        self.assertEqual(mcp.set_agent_mcp("goose", dash), path)
        self.assertEqual(path.read_text().count(mcp.token_env(dash)), 2)

    def test_each_name_and_key_file_setup_wrote_still_counts_as_its_own(self) -> None:
        # Round 15: setup owns an entry only by a name it generates for the entry's own host; every form an
        # earlier version wrote is still one: MEZMO_MCP_TOKEN, the name without its hash, with it, and OpenCode's
        # key file with and without the default port.
        mcp = cli.agent_setup.agent_mcp
        dev = "https://mcp.dev.example.test/mcp"
        current = mcp.token_env(dev)
        for older in ("MEZMO_MCP_TOKEN", current[:-9], current):
            for agent, relative in MCP_FILES.items():
                with self.subTest(older=older, agent=agent):
                    path = self.home / relative
                    mcp.set_agent_mcp(agent, dev)
                    path.write_text(path.read_text().replace(current, older))
                    mcp.set_agent_mcp(agent, mezmo_settings.PRODUCTION_MCP_URL)
                    self.assertIn(mezmo_settings.PRODUCTION_MCP_URL, path.read_text())
                    path.unlink()
        ported = "https://mcp.dev.example.test:443/mcp"
        path = self.home / MCP_FILES["opencode"]
        host = mezmo_settings.api_host(ported)  # keeps the default port the URL writes
        mcp.set_agent_mcp("opencode", ported, f"Token {{file:{mezmo_settings.key_path('pat', host)}}}")
        self.assertEqual(mcp.set_agent_mcp("opencode", dev, mcp.file_auth("api.dev.example.test")), path)
        path.unlink()
        # A name for another host, or a file under the keys folder setup never names, is the person's.
        for auth in ("Token ${env:MEZMO_MCP_TOKEN_MCP_OTHER_EXAMPLE_TEST}", "Token ${env:MEZMO_MCP_TOKEN_BACKUP}"):
            with self.subTest(auth=auth):
                cursor = self.home / MCP_FILES["cursor"]
                cursor.write_text(json.dumps({"mcpServers": {"mezmo": {"url": dev, "headers": {"Authorization": auth}}}}))
                with self.assertRaises(mezmo_settings.SettingsError):
                    mcp.set_agent_mcp("cursor", dev)

    def test_a_rerun_renames_only_setups_token_reference(self) -> None:
        # A rerun for another environment renames setup's Authorization reference and the matching env_keys
        # element; a field of the person's that names a similar variable stays as it was (sd:13342 round 8).
        mcp = cli.agent_setup.agent_mcp
        dev = "https://mcp.dev.example.test/mcp"
        for agent, relative in MCP_FILES.items():
            with self.subTest(agent=agent):
                path = self.home / relative
                mcp.set_agent_mcp(agent, self.URL)
                text = path.read_text()
                if agent == "goose":
                    # Fields of the person's beside the headers: a header of theirs would stop a move to another
                    # host (test_a_move_to_another_host_...).
                    keys = next(line for line in text.splitlines() if line.strip().startswith("env_keys:"))
                    pad = " " * (len(keys) - len(keys.lstrip()))
                    text = text.replace(keys + "\n", f'{pad}note: "MY_MEZMO_MCP_TOKEN_BACKUP"\n'
                                                      f'{pad}other: "MEZMO_MCP_TOKEN_BACKUP"\n{keys}\n', 1)
                    text = text.replace(keys + "\n", f"{keys}\n{pad}  - MEZMO_MCP_TOKEN_BACKUP\n", 1)
                    path.write_text(text)
                    self.assertEqual(mcp.set_agent_mcp(agent, dev), path)
                    after = path.read_text()
                    variable = mcp.token_env(dev)
                    self.assertIn('note: "MY_MEZMO_MCP_TOKEN_BACKUP"', after)
                    self.assertIn('other: "MEZMO_MCP_TOKEN_BACKUP"', after)
                    self.assertIn("- MEZMO_MCP_TOKEN_BACKUP\n", after)
                    self.assertIn(f'Authorization: "Token ${{{variable}}}"', after)
                    self.assertIn(f"- {json.dumps(variable)}\n", after)
                    self.assertNotIn('- "MEZMO_MCP_TOKEN"', after)
                else:
                    data = json.loads(text)
                    entry = data
                    for key in mcp.mcp_agent(agent).servers:
                        entry = entry[key]
                    entry = entry["mezmo"]
                    entry["other"] = "MY_MEZMO_MCP_TOKEN_BACKUP"
                    entry["note"] = "MEZMO_MCP_TOKEN_BACKUP"
                    path.write_text(json.dumps(data))
                    mcp.set_agent_mcp(agent, dev)
                    after = json.loads(path.read_text())
                    for key in mcp.mcp_agent(agent).servers:
                        after = after[key]
                    self.assertEqual(after["mezmo"]["other"], "MY_MEZMO_MCP_TOKEN_BACKUP")
                    self.assertEqual(after["mezmo"]["note"], "MEZMO_MCP_TOKEN_BACKUP")
                    self.assertEqual(after["mezmo"]["headers"]["Authorization"], reference(agent, dev))

    def with_header(self, agent: str, name: str, value: str) -> None:
        """Add the person's header NAME: VALUE to setup's mezmo entry for AGENT, beside its Authorization."""
        mcp = cli.agent_setup.agent_mcp
        path = self.home / MCP_FILES[agent]
        text = path.read_text()
        if agent == "goose":
            line = next(line for line in text.splitlines() if line.strip().startswith("Authorization:"))
            indent = " " * (len(line) - len(line.lstrip()))
            path.write_text(text.replace(line + "\n", f"{line}\n{indent}{name}: {json.dumps(value)}\n"))
            return
        data = json.loads(text)
        mcp._servers(data, mcp.mcp_agent(agent).servers)["mezmo"]["headers"][name] = value
        path.write_text(json.dumps(data))

    def test_a_move_to_another_host_refuses_the_persons_headers(self) -> None:
        # Review blocker B1 (sd:14734): a rerun for another host kept every header beside setup's Authorization,
        # so a production X-Api-Key went to the dev host. Each writer refuses, names the header, never its value,
        # and changes nothing; the person reviews it.
        mcp = cli.agent_setup.agent_mcp
        moves = {
            "another host": "https://mcp.dev.example.test/mcp",
            "another port": "https://mcp.example.test:8443/mcp",
            "a user part, another host": "https://someone@mcp.dev.example.test/mcp",
        }
        for agent, relative in MCP_FILES.items():
            for why, moved in moves.items():
                with self.subTest(agent=agent, move=why):
                    path = self.home / relative
                    mcp.set_agent_mcp(agent, self.URL)
                    self.with_header(agent, "X-Api-Key", "sts_fake-production-key-0099")
                    before = path.read_bytes()
                    with self.assertRaises(mezmo_settings.SettingsError) as raised:
                        mcp.set_agent_mcp(agent, moved)
                    said = str(raised.exception)
                    self.assertIn("X-Api-Key", said)
                    self.assertIn("mcp.example.test", said)
                    self.assertNotIn("sts_fake-production-key-0099", said)
                    self.assertNotIn("someone", said)
                    self.assertIn("nothing was changed", said)
                    self.assertEqual(path.read_bytes(), before)
                    path.unlink()

    def test_a_move_to_another_host_refuses_the_persons_credential_fields(self) -> None:
        # B1's class (sd:14734 ruling 3): a credential stored for one host beside the headers, such as Cursor's
        # auth or OpenCode's oauth client secret, or values Goose expands into headers (envs), moved with the URL.
        # Each format refuses, names the field, never its value; a field turned off (oauth: false) is no credential.
        mcp = cli.agent_setup.agent_mcp
        fake = "sts_fake-production-secret-0098"
        json_fields = {
            "auth": {"CLIENT_ID": "client-1", "CLIENT_SECRET": fake},
            "oauth": {"clientId": "client-1", "clientSecret": fake},
            "env": {"API_KEY": fake},
            "envs": {"API_KEY": fake},
        }
        yaml_fields = {
            "envs": f"envs:\n{{pad}}  API_KEY: {json.dumps(fake)}\n",
            "oauth": f"oauth:\n{{pad}}  client_secret: {json.dumps(fake)}\n",
            "auth": f"auth: {json.dumps(fake)}\n",
        }
        dev = "https://mcp.dev.example.test/mcp"
        for agent, relative in MCP_FILES.items():
            fields = yaml_fields if agent == "goose" else json_fields
            for field, value in fields.items():
                with self.subTest(agent=agent, field=field):
                    path = self.home / relative
                    mcp.set_agent_mcp(agent, self.URL)
                    if agent == "goose":
                        text = path.read_text()
                        line = next(line for line in text.splitlines() if line.strip().startswith("uri:"))
                        pad = " " * (len(line) - len(line.lstrip()))
                        path.write_text(text.replace(line + "\n", f"{line}\n{pad}" + value.format(pad=pad)))
                    else:
                        data = json.loads(path.read_text())
                        mcp._servers(data, mcp.mcp_agent(agent).servers)["mezmo"][field] = value
                        path.write_text(json.dumps(data))
                    before = path.read_bytes()
                    with self.assertRaises(mezmo_settings.SettingsError) as raised:
                        mcp.set_agent_mcp(agent, dev)
                    said = str(raised.exception)
                    self.assertIn(json.dumps(field), said)
                    self.assertNotIn(fake, said)
                    self.assertEqual(path.read_bytes(), before)
                    # The same host keeps it.
                    self.assertEqual(mcp.set_agent_mcp(agent, "https://mcp.example.test/v2/mcp"), path)
                    self.assertIn(fake, path.read_text())
                    path.unlink()
        for agent, relative in MCP_FILES.items():
            with self.subTest(agent=agent, field="oauth: false"):
                path = self.home / relative
                mcp.set_agent_mcp(agent, self.URL)
                if agent == "goose":
                    text = path.read_text()
                    line = next(line for line in text.splitlines() if line.strip().startswith("uri:"))
                    pad = " " * (len(line) - len(line.lstrip()))
                    path.write_text(text.replace(line + "\n", f"{line}\n{pad}oauth: false\n{pad}envs: {{}}\n"))
                else:
                    data = json.loads(path.read_text())
                    mcp._servers(data, mcp.mcp_agent(agent).servers)["mezmo"].update(oauth=False, env={})
                    path.write_text(json.dumps(data))
                self.assertEqual(mcp.set_agent_mcp(agent, dev), path)
                path.unlink()

    def goose_entry(self, *lines: str) -> Path:
        """Write a Goose config whose mezmo entry is LINES, each indented under it; return the file."""
        path = self.home / MCP_FILES["goose"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("extensions:\n  mezmo:\n" + "".join(f"    {line}\n" for line in lines))
        return path

    def test_goose_ownership_reads_only_the_entrys_own_authorization_header(self) -> None:
        # Lead review of sd:14734, finding 2, repro 1: the Authorization was read by a scan of every line, so a
        # description holding "Authorization: Token ${MEZMO_MCP_TOKEN}" made a production Bearer header setup's,
        # and a move to dev kept it. Only headers.Authorization counts; this entry is the person's.
        mcp = cli.agent_setup.agent_mcp
        path = self.goose_entry(
            "name: mezmo", "type: streamable_http", f'uri: "{self.URL}"',
            "headers:", '  Authorization: "Bearer PROD_CANARY"',
            "description: |", "  Authorization: Token ${MEZMO_MCP_TOKEN}", "  uri: https://mcp.dev.example.test/mcp",
            "env_keys:", "  - MEZMO_MCP_TOKEN", "enabled: true")
        before = path.read_bytes()
        with self.assertRaises(mezmo_settings.SettingsError) as raised:
            mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp")
        self.assertIn("did not write", str(raised.exception))
        self.assertNotIn("PROD_CANARY", str(raised.exception))
        self.assertEqual(path.read_bytes(), before)

    def test_goose_reads_only_the_entrys_own_uri(self) -> None:
        # Finding 2, repro 2: a header named uri holding the dev URL was read as the entry's URL, so a move to dev
        # looked like the same host and kept X-Api-Key. The entry's own uri is the production one: refused.
        mcp = cli.agent_setup.agent_mcp
        dev = "https://mcp.dev.example.test/mcp"
        path = self.goose_entry(
            "name: mezmo", "type: streamable_http", f'uri: "{self.URL}"',
            "headers:", '  Authorization: "Token ${MEZMO_MCP_TOKEN}"', f'  uri: "{dev}"',
            '  X-Api-Key: "sts_fake-production-key-0097"',
            "env_keys:", "  - MEZMO_MCP_TOKEN", "enabled: true")
        before = path.read_bytes()
        with self.assertRaises(mezmo_settings.SettingsError) as raised:
            mcp.set_agent_mcp("goose", dev)
        said = str(raised.exception)
        self.assertIn("X-Api-Key", said)
        self.assertIn("mcp.example.test", said)
        self.assertNotIn("sts_fake-production-key-0097", said)
        self.assertEqual(path.read_bytes(), before)

    def test_goose_rename_touches_only_the_header_and_env_keys(self) -> None:
        # The rename scan: a description that quotes setup's header or an env_keys line stays as written; only
        # headers.Authorization and the env_keys element are renamed for the new host.
        mcp = cli.agent_setup.agent_mcp
        dev = "https://mcp.dev.example.test/mcp"
        path = self.goose_entry(
            "name: mezmo", "type: streamable_http", f'uri: "{self.URL}"',
            "description: |", '  Authorization: "Token ${MEZMO_MCP_TOKEN}"', "  env_keys: [MEZMO_MCP_TOKEN]",
            "  - MEZMO_MCP_TOKEN",
            "headers:", '  Authorization: "Token ${MEZMO_MCP_TOKEN}"',
            "env_keys:", "  - MEZMO_MCP_TOKEN", "enabled: true")
        self.assertEqual(mcp.set_agent_mcp("goose", dev), path)
        after = path.read_text()
        variable = mcp.token_env(dev)
        self.assertIn('      Authorization: "Token ${MEZMO_MCP_TOKEN}"\n      env_keys: [MEZMO_MCP_TOKEN]\n'
                      "      - MEZMO_MCP_TOKEN\n", after)
        self.assertIn(f'    headers:\n      Authorization: "Token ${{{variable}}}"\n', after)
        self.assertIn(f"    env_keys:\n      - {variable}\n", after)
        self.assertIn(f'uri: "{dev}"', after)

    def test_a_goose_env_keys_list_with_no_end_on_its_line_is_refused(self) -> None:
        # Its closing bracket was missing or on a later line: setup crashed with an IndexError.
        mcp = cli.agent_setup.agent_mcp
        for rest in ((), ("    ]",)):
            with self.subTest(rest=rest):
                path = self.goose_entry(
                    "name: mezmo", "type: streamable_http", f'uri: "{self.URL}"',
                    "headers:", '  Authorization: "Token ${MEZMO_MCP_TOKEN}"',
                    "env_keys: [MEZMO_MCP_TOKEN", *rest, "enabled: true")
                before = path.read_bytes()
                with self.assertRaisesRegex(mezmo_settings.SettingsError, "env_keys"):
                    mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp")
                self.assertEqual(path.read_bytes(), before)

    def test_goose_entry_setup_cant_read_with_confidence_is_refused(self) -> None:
        # Ambiguous YAML is refused, never guessed: a field given twice, a headers mapping with a nested block,
        # a uri that is a mapping.
        mcp = cli.agent_setup.agent_mcp
        own = ['headers:', '  Authorization: "Token ${MEZMO_MCP_TOKEN}"']
        cases = {
            "uri twice": [f'uri: "{self.URL}"', 'uri: "https://mcp.dev.example.test/mcp"', *own],
            "headers twice": [f'uri: "{self.URL}"', *own, "headers:", '  X-Api-Key: "k"'],
            "nested header": [f'uri: "{self.URL}"', *own, "  X-Api-Key:", '    value: "k"'],
            "uri mapping": ["uri:", f'  url: "{self.URL}"', *own],
        }
        for why, lines in cases.items():
            with self.subTest(case=why):
                path = self.goose_entry("name: mezmo", *lines, "enabled: true")
                before = path.read_bytes()
                with self.assertRaises(mezmo_settings.SettingsError):
                    mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp")
                self.assertEqual(path.read_bytes(), before)

    def test_the_same_host_keeps_the_persons_headers(self) -> None:
        # The rule's other half: a new path, or the default port written out, is the same host.
        mcp = cli.agent_setup.agent_mcp
        for agent, relative in MCP_FILES.items():
            for moved in ("https://mcp.example.test/v2/mcp", "https://MCP.example.test:443/mcp"):
                with self.subTest(agent=agent, url=moved):
                    path = self.home / relative
                    mcp.set_agent_mcp(agent, self.URL)
                    self.with_header(agent, "X-Api-Key", "sts_fake-production-key-0099")
                    self.assertEqual(mcp.set_agent_mcp(agent, moved), path)
                    after = path.read_text()
                    self.assertIn("sts_fake-production-key-0099", after)
                    self.assertIn(moved, after)
                    path.unlink()

    def test_a_move_with_only_setups_header_goes_ahead(self) -> None:
        # No header of the person's: nothing to review, the entry moves (test_every_mcp_entry_setup_wrote_...).
        mcp = cli.agent_setup.agent_mcp
        dev = "https://mcp.dev.example.test/mcp"
        for agent, relative in MCP_FILES.items():
            with self.subTest(agent=agent):
                path = self.home / relative
                mcp.set_agent_mcp(agent, self.URL)
                self.assertEqual(mcp.set_agent_mcp(agent, dev), path)
                self.assertIn(dev, path.read_text())

    def test_goose_headers_it_cant_read_stop_a_move_to_another_host(self) -> None:
        # Headers written in flow style, or a line under them that is not a plain key, can't be read: as for a
        # header of the person's, a move to another host is refused, not taken as no headers.
        mcp = cli.agent_setup.agent_mcp
        path = self.home / MCP_FILES["goose"]
        mcp.set_agent_mcp("goose", self.URL)
        text = path.read_text()
        line = next(line for line in text.splitlines() if line.strip().startswith("Authorization:"))
        indent = " " * (len(line) - len(line.lstrip()))
        path.write_text(text.replace(line + "\n", f"{line}\n{indent}- odd\n"))
        before = path.read_bytes()
        with self.assertRaises(mezmo_settings.SettingsError):
            mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp")
        self.assertEqual(path.read_bytes(), before)

    def test_a_goose_rerun_replaces_a_folded_uri_whole(self) -> None:
        # A uri the person folded onto the next lines: a rerun replaces its continuation lines too, or they would
        # stay under the new one-line value and Goose could not read the file (sd:13342 round 4 advisory).
        mcp = cli.agent_setup.agent_mcp
        path = self.home / MCP_FILES["goose"]
        mcp.set_agent_mcp("goose", self.URL)
        line = next(line for line in path.read_text().splitlines() if line.strip().startswith("uri:"))
        indent = " " * (len(line) - len(line.lstrip()))
        for folded in (f"{indent}uri: >-\n{indent}  {self.URL}\n\n",
                       f"{indent}uri:\n{indent}  {self.URL}\n",
                       f"{indent}uri: |\n{indent}  # text, not a comment\n{indent}  {self.URL}\n"):
            with self.subTest(folded=folded):
                path.write_text(path.read_text().replace(line + "\n", folded))
                self.assertEqual(mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp"), path)
                after = path.read_text()
                self.assertNotIn(self.URL, after)
                self.assertIn(f'{indent}uri: "https://mcp.dev.example.test/mcp"\n', after)
                lines = after.splitlines()
                at = next(i for i, text in enumerate(lines) if text.strip().startswith("uri:"))
                following = next(text for text in lines[at + 1:] if text.strip())
                self.assertLessEqual(len(following) - len(following.lstrip()), len(indent), after)
                self.assertNotIn("# text, not a comment", after)
                mcp.set_agent_mcp("goose", self.URL)
                line = next(text for text in path.read_text().splitlines() if text.strip().startswith("uri:"))

    def test_a_goose_rerun_keeps_a_comment_below_a_one_line_uri(self) -> None:
        mcp = cli.agent_setup.agent_mcp
        path = self.home / MCP_FILES["goose"]
        mcp.set_agent_mcp("goose", self.URL)
        line = next(line for line in path.read_text().splitlines() if line.strip().startswith("uri:"))
        indent = " " * (len(line) - len(line.lstrip()))
        path.write_text(path.read_text().replace(line + "\n", f"{line}\n{indent}  # the person's note\n"))
        self.assertEqual(mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp"), path)
        self.assertIn(f"{indent}  # the person's note\n", path.read_text())

    def test_a_goose_config_with_two_mezmo_entries_is_not_rewritten(self) -> None:
        # Only the second was updated, and the first, which may hold a token, stayed.
        path = self.home / MCP_FILES["goose"]
        path.parent.mkdir(parents=True, exist_ok=True)
        self.assertEqual(cli.agent_setup.agent_mcp.set_agent_mcp("goose", self.URL), path)
        head, entry = path.read_text().split("\n", 1)
        text = f"{head}\n{entry}{entry}"
        path.write_text(text)
        with self.assertRaisesRegex(cli.agent_setup.agent_mcp.SettingsError, "nothing was changed"):
            cli.agent_setup.agent_mcp.set_agent_mcp("goose", "https://mcp.dev.example.test/mcp")
        self.assertEqual(path.read_text(), text)

    def test_a_config_naming_a_key_twice_is_not_rewritten(self) -> None:
        # json.loads keeps the last of two keys: a rewrite would drop the first and what it holds.
        for agent, relative in MCP_FILES.items():
            if agent == "goose":
                continue
            keys = cli.agent_setup.agent_mcp.mcp_agent(agent).servers
            for where in ("top", "servers"):
                with self.subTest(agent=agent, where=where):
                    path = self.home / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    first = json.dumps({"existing": {"url": "https://example.test/first"}})
                    second = json.dumps({"other": {"url": "https://example.test/second"}})
                    if where == "top":
                        inner = f'{{"{keys[-1]}": {first}, "{keys[-1]}": {second}}}'
                    else:
                        inner = f'{{"{keys[-1]}": {{"a": {{"url": "x"}}, "a": {{"url": "y"}}}}}}'
                    for key in reversed(keys[:-1]):
                        inner = f'{{"{key}": {inner}}}'
                    path.write_text(inner)
                    with self.assertRaisesRegex(cli.agent_setup.agent_mcp.SettingsError, "twice"):
                        cli.agent_setup.agent_mcp.set_agent_mcp(agent, self.URL)
                    self.assertEqual(path.read_text(), inner)

    def test_other_servers_stay(self) -> None:
        for agent, relative in MCP_FILES.items():
            if agent == "goose":
                continue
            with self.subTest(agent=agent):
                path = self.home / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                keys = cli.agent_setup.agent_mcp.mcp_agent(agent).servers
                data: dict = {"theme": "dark"}
                inner = data
                for key in keys:
                    inner[key] = {}
                    inner = inner[key]
                inner["other"] = {"url": "https://example.test/other"}
                path.write_text(json.dumps(data))
                cli.agent_setup.agent_mcp.set_agent_mcp(agent, self.URL)
                after = json.loads(path.read_text())
                self.assertEqual(after["theme"], "dark")
                servers = after
                for key in keys:
                    servers = servers[key]
                self.assertEqual(sorted(servers), ["mezmo", "other"])

    def test_goose_keeps_its_other_extensions(self) -> None:
        path = self.home / MCP_FILES["goose"]
        path.parent.mkdir(parents=True)
        path.write_text("GOOSE_MODEL: example\nextensions:\n  developer:\n    enabled: true\n    type: builtin\n")
        cli.agent_setup.agent_mcp.set_agent_mcp("goose", self.URL)
        text = path.read_text()
        self.assertIn("GOOSE_MODEL: example", text)
        self.assertIn("  developer:\n    enabled: true", text)
        self.assertIn("env_keys", text)

    def test_unreadable_file_is_left_alone(self) -> None:
        path = self.home / MCP_FILES["cursor"]
        path.parent.mkdir(parents=True)
        path.write_text("{ // a comment\n}")
        with self.assertRaises(cli.agent_setup.mezmo_settings.SettingsError):
            cli.agent_setup.agent_mcp.set_agent_mcp("cursor", self.URL)
        self.assertEqual(path.read_text(), "{ // a comment\n}")

    def test_no_instruction_puts_the_token_on_a_command_line(self) -> None:
        # launchctl setenv takes the value as an argument, and hands it to every app started after it.
        mcp = cli.agent_setup.agent_mcp
        for platform in ("darwin", "linux"):
            for store in mezmo_settings.KEY_STORES:
                with self.subTest(platform=platform, store=store), mock.patch.object(sys, "platform", platform):
                    lines = mcp.token_lines("api.example.test", store)
                    self.assertFalse([line for line in lines if "launchctl" in line], lines)
                    commands = [line.strip() for line in lines if "$(" in line]
                    self.assertTrue(commands)
                    self.assertTrue(all(line.startswith(f"export {mcp.MCP_TOKEN_ENV}=") for line in commands), commands)

    def test_no_entry_for_antigravity_or_pi(self) -> None:
        for agent in ("antigravity", "pi"):
            with self.subTest(agent=agent):
                self.assertIsNone(cli.agent_setup.agent_mcp.mcp_agent(agent))
                with self.assertRaises(cli.agent_setup.mezmo_settings.SettingsError):
                    cli.agent_setup.agent_mcp.set_agent_mcp(agent, self.URL)


if __name__ == "__main__":
    unittest.main()
