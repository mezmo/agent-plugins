"""./mezmo-governance, run as a user runs it: temp config folders, fake agents on PATH.

The fake claude, gemini and pi write what the real CLIs wrote in a temp
folder on 2026-10-15 (Claude Code 2.1.300, Gemini CLI 0.64.0, Pi 1.2.0),
including what each leaves behind after an uninstall.
"""

from __future__ import annotations

import ast
import contextlib
import getpass
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import warnings
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent
WRAPPER = REPO / "mezmo-governance"
# The launcher as every printed step names it: absolute, so it runs from any folder.
LAUNCHER = shlex.quote(str(WRAPPER))
CANARY = "canary-key-5d1c8e40"
ADMIN = "admin-key-9b27f6d3"
# Test stand-ins: a key read from a key file, and a key-shaped run of 32 hex a server sends back.
FILE_KEY = "file-key-3e9a07c5b1"
HEX_KEY = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
sys.path.insert(0, str(TOOLS))
import mock_governance  # noqa: E402
# Mezmo setup's files under a temporary HOME, as the plugin tests write them.
sys.path.insert(0, str(REPO / "codex"))
import support_settings  # noqa: E402
import mezmo_governance_cli as cli  # noqa: E402
from test_setup_output import command_problem  # noqa: E402
AGENTS = ("claude-code", "codex", "cursor", "gemini-cli", "copilot", "goose", "opencode", "pi", "droid", "windsurf", "antigravity")
VERSIONS = {
    "claude": "2.1.300 (Claude Code)",
    "codex": "codex-cli 0.162.1",
    "cursor-agent": "2026.10.14-abc1234",
    "gemini": "0.64.0",
    "copilot": "GitHub Copilot CLI 1.0.95",
    "goose": "1.54.0",
    "opencode": "2.0.25",
    "pi": "1.3.0",
    "droid": "0.244.0",
    # What devin-desktop --version printed, as Windsurf 1.126.0 lays it out.
    "devin-desktop": "1.126.0\n0b186d6e13a1a48a46430c51fe414dd0747d46f6\narm64",
    "agy": "1.4.0",
}

FAKE_CLI = r'''
import json, os, shutil, sys
from pathlib import Path

args = sys.argv[1:]
name = Path(sys.argv[0]).name
if args == ["--version"]:
    print(VERSION)
    sys.exit(0)
with open(os.environ["FAKE_CLI_LOG"], "a") as log:
    log.write(json.dumps([name] + args) + "\n")
# A real agent CLI can stop to ask a question; the installer gives it nothing to read the answer from.
if not os.path.samestat(os.fstat(0), os.stat(os.devnull)):
    sys.exit(f"fake {name}: stdin is not /dev/null")


def load(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


if name == "claude":
    root = Path(os.environ["CLAUDE_CONFIG_DIR"])
    settings, registry = root / "settings.json", root / "plugins" / "installed_plugins.json"
    known = root / "plugins" / "known_marketplaces.json"
    data, plugins, markets = load(settings), load(registry), load(known)
    plugins.setdefault("version", 2)
    plugins.setdefault("plugins", {})
    if args[:2] == ["plugin", "install"]:
        if "--marketplace" in args:
            source = args[args.index("--marketplace") + 1]
            markets["mezmo"] = {"source": {"source": "directory", "path": source}}
            data.setdefault("extraKnownMarketplaces", {})["mezmo"] = markets["mezmo"]
        plugin = args[2].split("@")[0]
        market = Path(markets["mezmo"]["source"]["path"])
        listed = json.loads((market / ".claude-plugin" / "marketplace.json").read_text())["plugins"]
        if plugin not in [entry["name"] for entry in listed]:
            sys.exit(f"fake claude: plugin {plugin} not found in marketplace mezmo")
        folder = root / "plugins" / "cache" / "mezmo" / plugin / "0.2.0"
        shutil.copytree(market / "claude-code", folder, dirs_exist_ok=True)
        plugins["plugins"][f"{plugin}@mezmo"] = [{"scope": "user", "installPath": str(folder)}]
        data.setdefault("enabledPlugins", {})[f"{plugin}@mezmo"] = True
    elif args[:2] == ["plugin", "uninstall"]:
        plugins["plugins"].pop(args[2])
        data.setdefault("enabledPlugins", {}).pop(args[2], None)
    elif args[:3] == ["plugin", "marketplace", "remove"]:
        markets.pop(args[3])
        data.setdefault("extraKnownMarketplaces", {}).pop(args[3], None)
    else:
        sys.exit(f"fake claude: {args}")
    save(settings, data)
    save(registry, plugins)
    save(known, markets)
elif name == "gemini":
    root = Path(os.environ.get("GEMINI_CLI_HOME") or os.environ["HOME"]) / ".gemini"
    target = root / "extensions" / "mezmo-governance"
    if args[:2] == ["extensions", "install"]:
        # Gemini asks to trust the folder and waits, even on /dev/null. On a "y" it trusts the
        # folder, and --consent then trusts the current folder too, unasked.
        if os.environ.get("GEMINI_CLI_TRUST_WORKSPACE") != "true":
            sys.exit("fake gemini: waits for an answer to 'Do you trust the files in this folder?'")
        shutil.copytree(args[2], target)
    elif args[:2] == ["extensions", "uninstall"]:
        shutil.rmtree(target)
    else:
        sys.exit(f"fake gemini: {args}")
elif name == "pi":
    root = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path(os.environ["HOME"]) / ".pi" / "agent")
    settings = load(root / "settings.json")
    relative = os.path.relpath(args[1], root)
    packages = settings.get("packages", [])
    if args[0] == "install" and relative not in packages:
        settings["packages"] = packages + [relative]
    elif args[0] == "remove":
        settings["packages"] = [entry for entry in packages if entry != relative]
    save(root / "settings.json", settings)
'''

# A config each agent already had, with an entry of the user's own.
ORIGINALS = {
    "claude-code": {"claude/settings.json": {"theme": "dark"}},
    "codex": {"codex/hooks.json": {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-hook"}]}]}}},
    "cursor": {"home/.cursor/hooks.json": {"version": 1, "hooks": {"preToolUse": [{"command": "other-hook"}]}}},
    "gemini-cli": {"gemini/.gemini/settings.json": {"ui": {"theme": "x"}}},
    "copilot": {"copilot/hooks/other.json": {"version": 1, "hooks": {}}},
    "goose": {"goose/.agents/plugins/other/plugin.json": {"name": "other"}},
    "opencode": {"xdg/opencode/opencode.json": {"plugins": ["other-plugin"], "theme": "x"}},
    "pi": {"pi/settings.json": {"packages": ["npm:other"]}},
    "droid": {"factory/.factory/hooks.json": {"PreToolUse": [{"matcher": "Execute", "hooks": [{"type": "command", "command": "other-hook"}]}]}},
    "windsurf": {"home/.codeium/windsurf/hooks.json": {"hooks": {"pre_run_command": [{"command": "other-hook", "show_output": True}]}}},
    "antigravity": {"home/.gemini/config/hooks.json": {"other": {"PreInvocation": [{"type": "command", "command": "other-hook", "timeout": 10}]}}},
}
# What the real CLI leaves behind after uninstall, beyond the user's own files.
LEFTOVERS = {
    "claude-code": ("claude/plugins/installed_plugins.json", "claude/plugins/known_marketplaces.json", "claude/plugins/cache/"),
}


# What install copies beside Codex's governance hook: the ledger hook, the investigation CLI, and the setup command
# with every module it imports (mezmo_scan.py for --scan).
CODEX_COPIES = ("mezmo_ledger_hook.py", "mezmo_inventory.py", "mezmo_settings.py", "mezmo_setup.py",
                "mezmo_key_file.py", "mezmo_mcp_headers.py", "mezmo_scan.py")


class CliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.tmp / "home").mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        # smoke runs the OpenCode and Pi plugins with node, as make test-pi does.
        (self.bin / "node").symlink_to(shutil.which("node") or "node-is-not-on-PATH")
        for binary, version in VERSIONS.items():
            self.fake(binary, version)
        self.log = self.tmp / "cli.log"
        # Every agent's folder override points into the temp folder. The developer's ledger settings stay out:
        # with them, a hook that denies would post a made-up event to the real ledger. MEZMO_EXPERIMENTAL and its
        # key file stay out too: each test that needs the flag sets it.
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("MEZMO_GOVERNANCE_", "MEZMO_LEDGER_", "MEZMO_MCP_", "MEZMO_CODEX_", "MEZMO_ACCOUNT",
                                   "MEZMO_EXPERIMENTAL"))
            and key.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
            # The harness running the tests sets its own signal; each test sets the one it checks.
            and key not in ("CLAUDECODE", "GEMINI_CLI", "CURSOR_AGENT", "AGENT", "GOOSE_TERMINAL", "COPILOT_AGENT_PROMPT")
        }
        self.env.update(
            {
                "HOME": str(self.tmp / "home"),
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "NO_PROXY": "*",
                "FAKE_CLI_LOG": str(self.log),
                "CLAUDE_CONFIG_DIR": str(self.tmp / "claude"),
                "CODEX_HOME": str(self.tmp / "codex"),
                "GEMINI_CLI_HOME": str(self.tmp / "gemini"),
                "COPILOT_HOME": str(self.tmp / "copilot"),
                "GOOSE_PATH_ROOT": str(self.tmp / "goose"),
                "XDG_CONFIG_HOME": str(self.tmp / "xdg"),
                "PI_CODING_AGENT_DIR": str(self.tmp / "pi"),
                "FACTORY_HOME_OVERRIDE": str(self.tmp / "factory"),
                "MEZMO_GOVERNANCE_TOKEN": CANARY,
                "MEZMO_INVENTORY_SYNC": "off",
            }
        )

    def fake(self, binary: str, version: str) -> None:
        path = self.bin / binary
        path.write_text(f"#!{sys.executable}\nVERSION = {version!r}\n{FAKE_CLI}")
        path.chmod(0o755)

    def newer_codex(self) -> str:
        """A PATH whose codex is new enough for setup's grant (the fakes here report the tested 0.162.1)."""
        newer = self.tmp / "newer-codex"
        newer.mkdir(exist_ok=True)
        (newer / "codex").write_text("#!/bin/sh\necho 'codex-cli 0.174.0'\n")
        (newer / "codex").chmod(0o755)
        return f"{newer}:{self.env['PATH']}"

    def cli(self, *args: str, stdin: str = "y\n", **env: str) -> subprocess.CompletedProcess:
        result = subprocess.run(
            [str(WRAPPER), *args],
            input=stdin,
            env={**self.env, **env},
            cwd=self.tmp,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        return result

    def write(self, files: dict) -> None:
        for relative, content in files.items():
            path = self.tmp / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(content, indent=2))

    def files(self) -> dict:
        found = {}
        for path in self.tmp.rglob("*"):
            relative = path.relative_to(self.tmp).as_posix()
            # Apple's Python 3.9 caches bytecode under ~/Library.
            skipped = relative.startswith(("bin/", "home/Library/")) or relative == "cli.log"
            if path.is_file() and not skipped:
                found[relative] = path.read_bytes()
        return found

    def status(self, agent: str) -> str:
        lines = [line for line in self.cli("agents").stdout.splitlines() if line.startswith(agent + " ")]
        self.assertEqual(len(lines), 1)
        return lines[0]


class InstallTests(CliTestCase):
    def test_old_claude_install_does_not_change_configuration(self) -> None:
        self.fake("claude", "2.1.212 (Claude Code)")
        before = self.files()
        result = self.cli("install", "claude-code")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("2.1.295+", result.stdout)
        self.assertIn(str(self.bin / "claude"), result.stdout)
        self.assertIn("2.1.212", result.stdout)
        self.assertEqual(self.files(), before)
        self.assertFalse(self.log.exists())

    def test_each_agent_installs_once_and_uninstalls_to_the_original(self) -> None:
        for agent in AGENTS:
            with self.subTest(agent=agent):
                shutil.rmtree(self.tmp / "home")
                for folder in ("claude", "codex", "gemini", "copilot", "goose", "xdg", "pi", "factory"):
                    shutil.rmtree(self.tmp / folder, ignore_errors=True)
                (self.tmp / "home").mkdir()
                self.write(ORIGINALS[agent])
                original = self.files()

                first = self.cli("install", agent)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                self.assertIn("installed: yes", self.status(agent))
                installed = self.files()

                again = self.cli("install", agent)
                self.assertEqual(again.returncode, 0, again.stdout)
                self.assertIn(f"{agent}: already installed, nothing to change", again.stdout)
                self.assertEqual(self.files(), installed)

                gone = self.cli("uninstall", agent)
                self.assertEqual(gone.returncode, 0, gone.stdout + gone.stderr)
                self.assertIn("installed: no", self.status(agent))
                after = self.files()
                backups = {name for name in after if ".mezmo-backup-" in name}
                for name, content in original.items():
                    self.assertIn(name, after, gone.stdout)
                    self.assertEqual(json.loads(after[name]), json.loads(content), f"{name}:\n{gone.stdout}")
                extra = {
                    name for name in set(after) - set(original) - backups
                    if not name.startswith(LEFTOVERS.get(agent, ()))
                }
                self.assertEqual(extra, set(), gone.stdout)
                # The install's backup of each user config equals the original, and its path was printed.
                (name,) = original
                copies = sorted(b for b in backups if b.startswith(name + ".mezmo-backup-"))
                edited = {"claude-code", "codex", "cursor", "opencode", "pi", "droid", "windsurf", "antigravity"}
                self.assertEqual(bool(copies), agent in edited, sorted(backups))
                if copies:
                    self.assertEqual(after[copies[0]], original[name])
                    self.assertRegex(first.stdout, rf"backup: \S*{Path(copies[0]).name}\n")

    def test_the_codex_readme_copies_what_install_copies(self) -> None:
        # The manual way must leave the same files: a hand-copied setup without mezmo_scan.py fails --scan.
        text = (REPO / "codex" / "README.md").read_text(encoding="utf-8")
        start = text.index("mkdir -p ~/.codex/hooks\n")
        block = text[start:text.index("~/.codex/hooks/\n", start)]
        copied = set(re.findall(r"codex/([\w.]+\.py)", block))
        self.assertEqual(copied, set(CODEX_COPIES) | {"mezmo_governance_hook.py"})

    def test_install_over_an_older_install_replaces_each_stale_copied_file(self) -> None:
        # A user reinstalls to get a fix, such as a new deny in the hook; a stale copy keeps the old hook running.
        copied = {
            "codex": (
                "codex/hooks/mezmo_governance_hook.py", "codex/hooks/mezmo_ledger_hook.py",
                "codex/hooks/mezmo_settings.py", "codex/hooks/mezmo_setup.py", "codex/hooks/mezmo_key_file.py",
                "codex/hooks/mezmo_mcp_headers.py", "codex/hooks/mezmo_scan.py", "codex/hooks/mezmo_inventory.py",
            ),
            "cursor": ("home/.cursor/hooks/mezmo_governance_hook.py", "home/.cursor/hooks/mezmo_inventory.py"),
            "copilot": ("copilot/hooks/mezmo_governance_hook.py", "copilot/hooks/mezmo_inventory.py", "copilot/hooks/mezmo-governance.json"),
            "goose": tuple(
                f"goose/.agents/plugins/mezmo-governance/{name}" for name in
                ("plugin.json", "mezmo_governance_hook.py", "mezmo_inventory.py", "hooks/hooks.json")
            ),
            "opencode": ("xdg/opencode/mezmo-governance/index.ts", "xdg/opencode/mezmo-governance/mezmo-governance/client.ts"),
            "droid": ("factory/.factory/hooks/mezmo_governance_hook.py", "factory/.factory/hooks/mezmo_inventory.py"),
            "windsurf": ("home/.codeium/windsurf/hooks/mezmo_governance_hook.py", "home/.codeium/windsurf/hooks/mezmo_inventory.py"),
            "antigravity": ("home/.gemini/config/hooks/mezmo_governance_hook.py", "home/.gemini/config/hooks/mezmo_inventory.py"),
        }
        for agent, names in copied.items():
            with self.subTest(agent=agent):
                first = self.cli("install", agent)
                self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
                fresh = self.files()
                for name in names:
                    path = self.tmp / name
                    if path.name == "mezmo-governance.json":
                        # Copilot's config may hold the user's own handlers too, so an older release differs in Mezmo's handler.
                        older = json.loads(path.read_text())
                        older["hooks"]["preToolUse"][0]["bash"] = older["hooks"]["preToolUse"][0]["bash"].split(" || ")[0]
                        path.write_text(json.dumps(older))
                    elif path.suffix == ".json":
                        path.write_text(json.dumps({**json.loads(path.read_text()), "older": True}))
                    else:
                        path.write_bytes(path.read_bytes() + b"\n// an older release\n")

                result = self.cli("install", agent)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("nothing to change", result.stdout)
                for name in names:
                    now = (self.tmp / name).read_bytes()
                    if name.endswith(".json"):
                        # A rewritten config keeps the layout it had.
                        now, fresh[name] = json.loads(now), json.loads(fresh[name])
                    self.assertEqual(now, fresh[name], f"{name}:\n{result.stdout}")
                    self.assertRegex(result.stdout, rf"update \S*{re.escape(name.split('/', 1)[1])}")
                again = self.cli("install", agent)
                self.assertIn(f"{agent}: already installed, nothing to change", again.stdout)
                self.assertFalse(list(self.tmp.rglob("*.mezmo-partial")))

    def test_reinstall_copies_back_a_deleted_hook_script(self) -> None:
        # The config still runs the hook, so the agent blocks every call until the script is back.
        scripts = (
            ("codex", "codex/hooks/mezmo_governance_hook.py"),
            # Codex runs the ledger script from its own handler; without it no call is recorded.
            ("codex", "codex/hooks/mezmo_ledger_hook.py"),
            ("cursor", "home/.cursor/hooks/mezmo_governance_hook.py"),
            ("droid", "factory/.factory/hooks/mezmo_governance_hook.py"),
            ("windsurf", "home/.codeium/windsurf/hooks/mezmo_governance_hook.py"),
            ("antigravity", "home/.gemini/config/hooks/mezmo_governance_hook.py"),
        )
        for agent, name in scripts:
            with self.subTest(agent=agent, name=name):
                self.assertEqual(self.cli("install", agent).returncode, 0)
                installed = self.files()
                (self.tmp / name).unlink()

                result = self.cli("install", agent)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("nothing to change", result.stdout)
                self.assertEqual(self.files(), installed)

    def test_uninstall_keeps_a_users_handler_that_only_names_the_script(self) -> None:
        # The user's own command names mezmo_governance_hook.py, but install never wrote it.
        wrapper = "/home/me/bin/not_mezmo_governance_hook.py.wrapper"
        nested = {"matcher": "*", "hooks": [{"type": "command", "command": wrapper}]}
        configs = {
            "codex": ("codex/hooks.json", lambda config: config["hooks"]["PreToolUse"].append(nested)),
            "cursor": ("home/.cursor/hooks.json", lambda config: config["hooks"]["preToolUse"].append({"command": wrapper})),
            "windsurf": ("home/.codeium/windsurf/hooks.json", lambda config: config["hooks"]["pre_run_command"].append({"command": wrapper})),
            "droid": ("factory/.factory/hooks.json", lambda config: config["PreToolUse"].append(nested)),
            "antigravity": ("home/.gemini/config/hooks.json", lambda config: config.update(wrapper={"PreToolUse": [nested]})),
        }
        for agent, (name, add) in configs.items():
            with self.subTest(agent=agent):
                self.assertEqual(self.cli("install", agent).returncode, 0)
                path = self.tmp / name
                config = json.loads(path.read_text())
                add(config)
                path.write_text(json.dumps(config, indent=2))

                result = self.cli("uninstall", agent)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(path.is_file(), f"uninstall deleted {name} with the user's handler in it")
                self.assertIn(wrapper, path.read_text(), result.stdout)
                self.assertNotIn("MEZMO_GOVERNANCE_HOOK:-", path.read_text())
        # An older release wrote another guard after ||, or none; uninstall still removes its handlers.
        self.write(ORIGINALS["codex"])
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        config = json.loads(path.read_text())
        pre = config["hooks"]["PreToolUse"][1]["hooks"][0]
        pre["command"] = pre["command"].split(" || ")[0] + " || { echo 'Mezmo Governance hook failed; blocking' >&2; exit 2; }"
        path.write_text(json.dumps(config, indent=2))
        self.assertEqual(self.cli("uninstall", "codex").returncode, 0)
        self.assertEqual(json.loads(path.read_text()), ORIGINALS["codex"]["codex/hooks.json"])

    def test_cursor_uninstall_keeps_a_hooks_json_the_user_had(self) -> None:
        # Cursor's own hooks.json can hold only its version; install cannot tell that file from one it wrote.
        self.write({"home/.cursor/hooks.json": {"version": 1}})
        self.assertEqual(self.cli("install", "cursor").returncode, 0)

        result = self.cli("uninstall", "cursor")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        path = self.tmp / "home/.cursor/hooks.json"
        self.assertTrue(path.is_file(), result.stdout)
        self.assertEqual(json.loads(path.read_text()), {"version": 1})
        self.assertIn("installed: no", self.status("cursor"))

    def test_install_and_uninstall_keep_the_users_json_formatting(self) -> None:
        # Each user writes a different indent and line ending, non-ASCII text and no final newline.
        texts = {}
        for agent, indent, newline in (("codex", "    ", "\n"), ("cursor", "\t", "\n"), ("opencode", " ", "\r\n")):
            ((name, content),) = ORIGINALS[agent].items()
            texts[name] = json.dumps({"note": "café", **content}, indent=indent, ensure_ascii=False).replace("\n", newline)
            (self.tmp / name).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp / name).write_bytes(texts[name].encode("utf-8"))
        result = self.cli("install", "codex", "cursor", "opencode")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name, text in texts.items():
            installed = (self.tmp / name).read_bytes().decode("utf-8")
            self.assertTrue(installed.startswith(text.split("\n")[0] + "\n" + text.split("\n")[1] + "\n"), installed)
            self.assertFalse(installed.endswith("\n"), name)
        result = self.cli("uninstall", "codex", "cursor", "opencode")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name, text in texts.items():
            self.assertEqual((self.tmp / name).read_bytes().decode("utf-8"), text, name)

    def test_a_rewritten_config_keeps_its_symlink_and_its_mode(self) -> None:
        # A dotfiles user links hooks.json from a repository and keeps opencode.json, which names the key file, 0600.
        target = self.tmp / "dotfiles/hooks.json"
        self.write({"dotfiles/hooks.json": ORIGINALS["codex"]["codex/hooks.json"], **ORIGINALS["opencode"]})
        (self.tmp / "codex").mkdir()
        (self.tmp / "codex/hooks.json").symlink_to(target)
        opencode = self.tmp / "xdg/opencode/opencode.json"
        opencode.chmod(0o600)
        for verb in ("install", "uninstall"):
            with self.subTest(verb=verb):
                result = self.cli(verb, "codex", "opencode")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue((self.tmp / "codex/hooks.json").is_symlink())
                self.assertEqual(os.readlink(self.tmp / "codex/hooks.json"), str(target))
                self.assertEqual(oct(opencode.stat().st_mode & 0o777), oct(0o600))
        self.assertEqual(json.loads(target.read_text()), ORIGINALS["codex"]["codex/hooks.json"])
        self.assertFalse(list(self.tmp.rglob("*.mezmo-partial")))

    def test_codex_uninstall_keeps_the_place_of_later_hook_groups(self) -> None:
        # Codex keys hook trust by group index (hooks.state."<file>:pre_tool_use:<group>:<handler>").
        self.write(ORIGINALS["codex"])
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        later = {"matcher": "Edit", "hooks": [{"type": "command", "command": "later-hook"}]}
        config = json.loads(path.read_text())
        config["hooks"]["PreToolUse"].append(later)
        path.write_text(json.dumps(config, indent=2))
        result = self.cli("uninstall", "codex")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        hooks = json.loads(path.read_text())["hooks"]
        self.assertEqual(hooks["PreToolUse"], ORIGINALS["codex"]["codex/hooks.json"]["hooks"]["PreToolUse"] + [{"hooks": []}, later])
        self.assertNotIn("PostToolUse", hooks)

    def test_codex_uninstall_refuses_to_move_a_hand_merged_users_handler(self) -> None:
        # The user moved the Mezmo handlers into their own group, ahead of their handler:
        # removing them would move other-hook from handler 2 to 0 and Codex would drop its trust.
        self.write({**ORIGINALS["codex"], **ORIGINALS["cursor"]})
        self.assertEqual(self.cli("install", "codex", "cursor").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        config = json.loads(path.read_text())
        mezmo = config["hooks"]["PreToolUse"].pop()["hooks"]
        config["hooks"]["PreToolUse"][0]["hooks"][:0] = mezmo
        path.write_text(json.dumps(config, indent=2))
        before = {name: content for name, content in self.files().items() if name.startswith("codex/")}
        result = self.cli("uninstall", "codex", "cursor")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL  codex:", result.stdout)
        self.assertIn("PreToolUse group 0 handler 2 (other-hook)", result.stdout)
        self.assertIn("/hooks", result.stdout)
        # Finishing by hand means deleting the handlers of both scripts.
        self.assertIn("delete each handler that runs mezmo_governance_hook.py or mezmo_ledger_hook.py from", result.stdout)
        self.assertIn("to delete the hook scripts,", result.stdout)
        self.assertEqual({name: content for name, content in self.files().items() if name.startswith("codex/")}, before)
        self.assertIn("installed: yes", self.status("codex"))
        # A refused agent does not stop the others in the same run.
        self.assertIn("installed: no", self.status("cursor"))

    def older_codex(self, root: str) -> dict:
        """Leave what a release before the ledger installed: hooks.json without the ledger handlers, and no ledger script."""
        path = self.tmp / root / "hooks.json"
        config = json.loads(path.read_text())
        for event, groups in list(config["hooks"].items()):
            for group in groups:
                newer = ("mezmo_ledger_hook.py", "mezmo_inventory.py")
                group["hooks"] = [handler for handler in group["hooks"] if not any(name in handler["command"] for name in newer)]
            # Stop and SessionStart run only newer hooks, so a release before the ledger had neither.
            if not any(group["hooks"] for group in groups):
                del config["hooks"][event]
        path.write_text(json.dumps(config, indent=2))
        (self.tmp / root / "hooks/mezmo_ledger_hook.py").unlink()
        return config

    def test_codex_install_over_an_older_install_adds_the_ledger_handlers_and_moves_no_handler(self) -> None:
        # Codex keys hook trust by group and handler index, so the governance hook the user trusted keeps its place.
        own = {"command": "own-hook", "type": "command"}
        later = {"hooks": [{"command": "later-hook", "type": "command"}], "matcher": "Edit"}
        for root, env, folder in (("codex", {}, f"{self.tmp}/codex"), ("home/.codex", {"CODEX_HOME": ""}, "$HOME/.codex")):
            with self.subTest(root=root):
                self.write({f"{root}/hooks.json": ORIGINALS["codex"]["codex/hooks.json"]})
                self.assertEqual(self.cli("install", "codex", **env).returncode, 0)
                path = self.tmp / root / "hooks.json"
                older = self.older_codex(root)
                # The user's own handler after Mezmo's in its group, and a group of theirs after it.
                older["hooks"]["PreToolUse"][1]["hooks"].append(own)
                older["hooks"]["PreToolUse"].append(later)
                path.write_text(json.dumps(older, indent=2))

                result = self.cli("install", "codex", **env)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"copy codex/mezmo_ledger_hook\.py to \S*/hooks/mezmo_ledger_hook\.py\n")
                self.assertRegex(result.stdout, r"backup: \S*hooks\.json\.mezmo-backup-\S+\n      add the Mezmo ledger hook entries to \S*hooks\.json\n")
                self.assertIn("next: Start codex, run /hooks, and trust the seven Mezmo hook entries", result.stdout)
                script = self.tmp / root / "hooks/mezmo_ledger_hook.py"
                self.assertEqual(script.read_bytes(), (REPO / "codex/mezmo_ledger_hook.py").read_bytes())
                now = json.loads(path.read_text())
                self.assertEqual(list(now["hooks"]), list(older["hooks"]) + ["Stop", "SessionStart"])
                self.assertEqual(now["hooks"]["Stop"], [{"hooks": [{"command": f'python3 "{folder}/hooks/mezmo_ledger_hook.py" || true',
                                                                     "timeout": 15, "type": "command",
                                                                     "statusMessage": "Recording the turn's end in the Mezmo Ledger"}]}])
                self.assertEqual(now["hooks"]["SessionStart"], [{"matcher": "compact", "hooks": [{
                    "command": f'python3 "{folder}/hooks/mezmo_ledger_hook.py" || true', "timeout": 10, "type": "command",
                    "statusMessage": "Listing the Mezmo Ledger's numbered calls"}]}, {"matcher": "startup|resume", "hooks": [{
                        "command": f'python3 "{folder}/hooks/mezmo_inventory.py" codex || true', "timeout": 5, "type": "command",
                        "statusMessage": "Listing MCP servers for Mezmo Governance"}]}])
                for event, groups in older["hooks"].items():
                    self.assertEqual(len(now["hooks"][event]), len(groups), event)
                    for g, group in enumerate(groups):
                        kept = now["hooks"][event][g]["hooks"][:len(group["hooks"])]
                        self.assertEqual(kept, group["hooks"], f"{event} group {g}")
                command = f'python3 "{folder}/hooks/mezmo_ledger_hook.py" || true'
                pre, post = now["hooks"]["PreToolUse"], now["hooks"]["PostToolUse"]
                self.assertEqual(pre[1]["hooks"][2:], [{"command": command, "timeout": 10, "type": "command",
                                                            "statusMessage": "Recording the call in the Mezmo Ledger"}])
                self.assertEqual(post[0]["hooks"][1:], [{"command": command, "timeout": 15, "type": "command",
                                                            "statusMessage": "Recording the result in the Mezmo Ledger"}])
                self.assertEqual((pre[0], pre[2]), (older["hooks"]["PreToolUse"][0], later))
                installed = self.files()

                again = self.cli("install", "codex", **env)

                self.assertIn("codex: already installed, nothing to change", again.stdout)
                self.assertEqual(self.files(), installed)

    def test_install_over_a_release_before_the_inventory_adds_only_its_entry(self) -> None:
        self.write({name: value for files in ORIGINALS.values() for name, value in files.items()})
        configs = {
            "codex": "codex/hooks.json", "cursor": "home/.cursor/hooks.json", "copilot": "copilot/hooks/mezmo-governance.json",
            "goose": "goose/.agents/plugins/mezmo-governance/hooks/hooks.json", "droid": "factory/.factory/hooks.json",
            "windsurf": "home/.codeium/windsurf/hooks.json", "antigravity": "home/.gemini/config/hooks.json",
        }

        def without_inventory(value: Any) -> Any:
            if isinstance(value, dict):
                left = {key: without_inventory(item) for key, item in value.items()}
                return {key: item for key, item in left.items() if item != [] or value[key] == []}
            if isinstance(value, list):
                return [without_inventory(item) for item in value if "mezmo_inventory.py" not in json.dumps(item)]
            return value

        for agent, name in configs.items():
            with self.subTest(agent=agent):
                self.assertEqual(self.cli("install", agent).returncode, 0)
                path = self.tmp / name
                fresh = json.loads(path.read_text())
                older = without_inventory(fresh)
                self.assertNotEqual(older, fresh)
                path.write_text(json.dumps(older, indent=2))
                for script in path.parent.parent.rglob("mezmo_inventory.py"):
                    script.unlink()
                self.assertIn("installed: yes", self.status(agent))

                result = self.cli("install", agent)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(path.read_text()), fresh)
                self.assertTrue(list(path.parent.parent.rglob("mezmo_inventory.py")))
                self.assertIn(f"{agent}: already installed, nothing to change", self.cli("install", agent).stdout)

    def test_droid_leaves_the_inventory_out_rather_than_hide_the_users_session_hooks(self) -> None:
        own = [{"matcher": "", "hooks": [{"type": "command", "command": "other-hook"}]}]
        self.write({"factory/.factory/settings.json": {"hooks": {"SessionStart": own}}, "factory/.factory/hooks.json": {"Notification": own}})
        for _ in range(2):
            result = self.cli("install", "droid")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("warn  droid:", result.stdout)
            self.assertEqual(list(json.loads((self.tmp / "factory/.factory/hooks.json").read_text())), ["Notification", "PreToolUse", "PostToolUse"])

    def test_codex_install_adds_the_whole_group_to_an_event_without_the_governance_hook(self) -> None:
        # The ledger handler joins the governance handler's group; an event with no such group gets the example's.
        self.write(ORIGINALS["codex"])
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        fresh = json.loads(path.read_text())
        older = self.older_codex("codex")
        del older["hooks"]["PostToolUse"]
        path.write_text(json.dumps(older, indent=2))

        result = self.cli("install", "codex")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("add the Mezmo hook entries to", result.stdout)
        self.assertEqual(json.loads(path.read_text()), fresh)
        self.assertIn("codex: already installed, nothing to change", self.cli("install", "codex").stdout)

    def test_codex_install_adds_no_second_ledger_handler_to_an_event_that_runs_only_the_ledger_hook(self) -> None:
        # The user took the governance handler out of PostToolUse and kept the ledger's: only the governance one comes back.
        self.write(ORIGINALS["codex"])
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        config = json.loads(path.read_text())
        group = config["hooks"]["PostToolUse"][0]
        governance, ledger = group["hooks"]
        group["hooks"] = [ledger]
        path.write_text(json.dumps(config, indent=2))

        result = self.cli("install", "codex")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        now = json.loads(path.read_text())
        self.assertEqual(now["hooks"]["PreToolUse"], config["hooks"]["PreToolUse"])
        self.assertEqual(now["hooks"]["PostToolUse"], [group, {**group, "hooks": [governance]}])
        installed = self.files()
        self.assertIn("codex: already installed, nothing to change", self.cli("install", "codex").stdout)
        self.assertEqual(self.files(), installed)

    def test_codex_uninstall_takes_out_the_ledger_handlers_and_the_ledger_script(self) -> None:
        # The user moved both Mezmo handlers into their own group, after their handler: nothing of theirs moves.
        self.write(ORIGINALS["codex"])
        original = self.files()
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        path = self.tmp / "codex/hooks.json"
        config = json.loads(path.read_text())
        mezmo = config["hooks"]["PreToolUse"].pop()["hooks"]
        # An older release may write the ledger command with another guard after ||, or none.
        mezmo[1]["command"] = mezmo[1]["command"].split(" || ")[0]
        config["hooks"]["PreToolUse"][0]["hooks"] += mezmo
        path.write_text(json.dumps(config, indent=2))

        result = self.cli("uninstall", "codex")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"delete \S*/codex/hooks/mezmo_governance_hook\.py\n")
        self.assertRegex(result.stdout, r"delete \S*/codex/hooks/mezmo_ledger_hook\.py\n")
        after = {name: content for name, content in self.files().items() if ".mezmo-backup-" not in name}
        self.assertEqual(sorted(after), sorted(original))
        self.assertEqual(json.loads(after["codex/hooks.json"]), json.loads(original["codex/hooks.json"]))
        self.assertFalse((self.tmp / "codex/hooks").exists())

    def test_codex_install_and_uninstall_delete_a_script_an_older_release_copied(self) -> None:
        # An older release copied an investigation CLI beside the hooks; this one ships none.
        self.write(ORIGINALS["codex"])
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        retired = self.tmp / "codex/hooks/ledger_investigation.py"
        for command in ("install", "uninstall"):
            with self.subTest(command=command):
                retired.write_text("# an older release's CLI\n")

                result = self.cli(command, "codex")

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"delete \S*/codex/hooks/ledger_investigation\.py\n")
                self.assertFalse(retired.exists())
        self.assertFalse((self.tmp / "codex/hooks").exists())

    def test_the_ledger_command_counts_as_one_install_wrote(self) -> None:
        # Uninstall knows a handler by its command up to the guard, so || true is a guard like any other.
        sys.path.insert(0, str(TOOLS))
        self.addCleanup(sys.path.remove, str(TOOLS))
        import mezmo_governance_cli as cli

        home = self.tmp / "home"
        raw = 'python3 "$HOME/.codex/hooks/mezmo_ledger_hook.py" || true'
        self.assertEqual(cli.head(raw), 'python3 "$HOME/.codex/hooks/mezmo_ledger_hook.py"')
        with mock.patch.dict(os.environ, self.env, clear=True):
            heads = cli.written("codex", self.tmp / "codex", home / ".codex")
            example = json.loads((REPO / "codex/hooks.example.json").read_text())
        moved = f'python3 "{self.tmp}/codex/hooks/mezmo_ledger_hook.py"'
        self.assertLessEqual({cli.head(raw), moved}, heads)
        self.assertEqual(len(heads), 6, heads)
        ledger = {"command": moved + " || true", "timeout": 10, "type": "command"}
        user = {"command": "python3 /home/me/bin/mezmo_ledger_hook.py || true", "type": "command"}
        self.assertTrue(cli.runs_hook(ledger, "command", heads))
        self.assertFalse(cli.runs_hook(user, "command", heads), "a user's command that only names the script is not ours")
        # As installed, the ledger handler is last in its group: taking both out moves nothing.
        self.assertEqual(cli.without_hook(example, "command", heads), {})
        self.assertEqual(cli.moved_handlers(example, "command", heads), [])
        governance = example["hooks"]["PreToolUse"][0]["hooks"][0]
        config = {"hooks": {"PreToolUse": [{"hooks": [user, governance, ledger], "matcher": ".*"}]}}
        self.assertEqual(cli.without_hook(config, "command", heads), {"hooks": {"PreToolUse": [{"hooks": [user], "matcher": ".*"}]}})
        self.assertEqual(cli.moved_handlers(config, "command", heads), [])
        # Only a handler of the user's after ours would move.
        config = {"hooks": {"PreToolUse": [{"hooks": [governance, ledger, user], "matcher": ".*"}]}}
        self.assertEqual(cli.moved_handlers(config, "command", heads), [f"PreToolUse group 0 handler 2 ({user['command']})"])

    def test_the_older_mezmo_governance_plugin_is_replaced_not_doubled(self) -> None:
        folder = self.tmp / "claude/plugins/cache/mezmo/mezmo-governance/0.2.0"
        self.write(
            {
                "claude/plugins/installed_plugins.json": {"version": 2, "plugins": {"mezmo-governance@mezmo": [{"scope": "user", "installPath": str(folder)}]}},
                "claude/plugins/known_marketplaces.json": {"mezmo": {"source": {"source": "directory", "path": str(REPO)}}},
                "claude/settings.json": {"enabledPlugins": {"mezmo-governance@mezmo": True}},
            }
        )

        result = self.cli("install", "claude-code")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        registry = json.loads((self.tmp / "claude/plugins/installed_plugins.json").read_text())
        self.assertEqual(list(registry["plugins"]), ["mezmo@mezmo"])
        self.assertIn("installed: yes", self.status("claude-code"))

    def test_copilot_reinstall_without_the_script_keeps_the_users_handlers(self) -> None:
        # The hook script is gone, and the user added a handler of their own to mezmo-governance.json.
        self.assertEqual(self.cli("install", "copilot").returncode, 0)
        config = self.tmp / "copilot/hooks/mezmo-governance.json"
        own = {"type": "command", "bash": "other-hook", "timeoutSec": 5}
        edited = json.loads(config.read_text())
        edited["hooks"]["preToolUse"].insert(0, own)
        edited["hooks"]["sessionStart"].insert(0, own)
        config.write_text(json.dumps(edited, indent=2))
        (self.tmp / "copilot/hooks/mezmo_governance_hook.py").unlink()

        result = self.cli("install", "copilot")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(config.read_text()), edited)
        self.assertTrue((self.tmp / "copilot/hooks/mezmo_governance_hook.py").is_file())
        self.assertIn("installed: yes", self.status("copilot"))
        # An older file's handler is replaced, the user's stay, and the file is backed up first.
        older = json.loads(config.read_text())
        older["hooks"]["preToolUse"][1]["bash"] = older["hooks"]["preToolUse"][1]["bash"].split(" || ")[0]
        config.write_text(json.dumps(older, indent=2))
        result = self.cli("install", "copilot")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(config.read_text()), edited)
        (backup,) = self.tmp.glob("copilot/hooks/mezmo-governance.json.mezmo-backup-*")
        self.assertEqual(json.loads(backup.read_text()), older)
        self.assertIn(f"backup: {backup}", result.stdout)
        # Uninstall takes out Mezmo's handlers and keeps the user's.
        result = self.cli("uninstall", "copilot")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(config.read_text()), {"version": 1, "hooks": {"preToolUse": [own], "sessionStart": [own]}})
        self.assertFalse((self.tmp / "copilot/hooks/mezmo_governance_hook.py").exists())

    def test_reinstalling_copilot_adds_the_guard_to_a_file_without_it(self) -> None:
        # An older file lacks the guard, and VS Code Local runs the tool when the hook crashes.
        self.assertEqual(self.cli("install", "copilot").returncode, 0)
        config = self.tmp / "copilot/hooks/mezmo-governance.json"
        older = json.loads(config.read_text())
        pre = older["hooks"]["preToolUse"][0]
        pre["bash"] = pre["bash"].split(" || ")[0]
        config.write_text(json.dumps(older))

        result = self.cli("install", "copilot")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        command = json.loads(config.read_text())["hooks"]["preToolUse"][0]["bash"]
        self.assertTrue(command.endswith("exit 2; }"), command)

    def test_the_installed_files_are_what_each_readme_installs(self) -> None:
        result = self.cli("install", "--all")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        codex = json.loads((self.tmp / "codex/hooks.json").read_text())
        command = codex["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn(f'{self.tmp}/codex/hooks/mezmo_governance_hook.py', command)
        self.assertTrue(command.endswith("exit 2; }"), command)
        self.assertTrue((self.tmp / "codex/hooks/mezmo_governance_hook.py").is_file())
        # Codex gets a second script, the ledger hook: the last handler of the same group, for both events.
        for event, timeout, name in (("PreToolUse", 10, "call"), ("PostToolUse", 15, "result")):
            (group,) = codex["hooks"][event]
            self.assertEqual(len(group["hooks"]), 2, event)
            ledger = {"command": f'python3 "{self.tmp}/codex/hooks/mezmo_ledger_hook.py" || true', "timeout": timeout, "type": "command",
                      "statusMessage": f"Recording the {name} in the Mezmo Ledger"}
            self.assertEqual(group["hooks"][1], ledger)
        # Beside it, the settings loader and the setup command, and nothing else.
        self.assertEqual(sorted(path.name for path in (self.tmp / "codex/hooks").iterdir()),
                         sorted(set(CODEX_COPIES) | {"mezmo_governance_hook.py"}))
        for name in CODEX_COPIES:
            self.assertEqual((self.tmp / "codex/hooks" / name).read_bytes(), (REPO / "codex" / name).read_bytes())
        self.assertIn("next: Start codex, run /hooks, and trust the seven Mezmo hook entries", result.stdout)
        # No other agent has a ledger script.
        self.assertEqual([path for path in self.tmp.rglob("mezmo_ledger_hook.py") if "codex" not in path.parts], [])
        cursor = json.loads((self.tmp / "home/.cursor/hooks.json").read_text())
        self.assertEqual(cursor, json.loads((REPO / "cursor/hooks.example.json").read_text()))
        droid = json.loads((self.tmp / "factory/.factory/hooks.json").read_text())
        command = droid["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn(f'{self.tmp}/factory/.factory/hooks/mezmo_governance_hook.py', command)
        self.assertTrue(command.endswith("exit 2; }"), command)
        self.assertNotIn("hooks", droid)
        self.assertTrue((self.tmp / "factory/.factory/hooks/mezmo_governance_hook.py").is_file())
        windsurf = json.loads((self.tmp / "home/.codeium/windsurf/hooks.json").read_text())
        self.assertEqual(windsurf, json.loads((REPO / "windsurf/hooks.example.json").read_text()))
        self.assertTrue((self.tmp / "home/.codeium/windsurf/hooks/mezmo_governance_hook.py").is_file())
        antigravity = json.loads((self.tmp / "home/.gemini/config/hooks.json").read_text())
        self.assertEqual(antigravity, json.loads((REPO / "antigravity/hooks.example.json").read_text()))
        self.assertTrue((self.tmp / "home/.gemini/config/hooks/mezmo_governance_hook.py").is_file())
        copilot = (self.tmp / "copilot/hooks/mezmo-governance.json").read_text()
        self.assertIn(f"{self.tmp}/copilot/hooks/mezmo_governance_hook.py", copilot)
        self.assertNotIn("$HOME", copilot)
        opencode = json.loads((self.tmp / "xdg/opencode/opencode.json").read_text())
        options = opencode["plugins"][0]["options"]
        self.assertEqual(options["MEZMO_GOVERNANCE_TOKEN"], f"{{file:{self.tmp}/xdg/mezmo/governance-key}}")
        self.assertTrue((self.tmp / "xdg/opencode/mezmo-governance/index.ts").is_file())
        self.assertFalse((self.tmp / "xdg/opencode/mezmo-governance/test").exists())
        self.assertFalse((self.tmp / "xdg/mezmo/governance-key").exists())
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertIn(["claude", "plugin", "install", "mezmo", "--marketplace", str(REPO), "-s", "user"], calls)
        self.assertIn(["gemini", "extensions", "install", str(REPO / "gemini-cli"), "--consent", "--skip-settings"], calls)
        self.assertIn(["pi", "install", str(REPO / "pi")], calls)
        self.assertIn("LangChain: langchain/README.md", result.stdout)
        self.assertIn("Mastra: mastra/README.md", result.stdout)
        self.assertIn("/hooks", result.stdout)

    def test_gemini_install_asks_nothing_and_trusts_no_folder(self) -> None:
        # A user at a terminal would answer "y", and Gemini would then trust this folder too.
        result = self.cli("install", "gemini-cli", stdin="y\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.tmp / "gemini/.gemini/extensions/mezmo-governance/hooks/hooks.json").is_file())
        self.assertFalse((self.tmp / "gemini/.gemini/trustedFolders.json").exists())
        self.assertNotIn("trust", result.stdout)

    def test_without_overrides_the_folders_are_under_home(self) -> None:
        env = {key: "" for key in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "COPILOT_HOME",
                                   "GOOSE_PATH_ROOT", "XDG_CONFIG_HOME", "PI_CODING_AGENT_DIR", "FACTORY_HOME_OVERRIDE")}
        result = self.cli("install", "codex", "copilot", "goose", "opencode", "droid", "--dry-run", **env)
        self.assertIn("~/.factory/hooks.json", result.stdout)
        self.assertIn("~/.codex/hooks.json", result.stdout)
        self.assertIn("~/.copilot/hooks/mezmo-governance.json", result.stdout)
        self.assertIn("~/.agents/plugins/mezmo-governance/hooks/hooks.json", result.stdout)
        self.assertIn("~/.config/opencode/opencode.json", result.stdout)

    def test_dry_run_changes_nothing(self) -> None:
        for agent, files in ORIGINALS.items():
            self.write(files)
        before = self.files()
        result = self.cli("install", "--all", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("would add the Mezmo hook entries to", result.stdout)
        self.assertIn("would back up", result.stdout)
        self.assertEqual(self.files(), before)
        self.assertFalse(self.log.exists())

        self.cli("install", "--all")
        installed = self.files()
        result = self.cli("uninstall", "--all", "--dry-run")
        self.assertIn("would remove the Mezmo hook entries from", result.stdout)
        self.assertEqual(self.files(), installed)

    def test_install_all_picks_agents_whose_binary_is_found(self) -> None:
        for binary in ("claude", "gemini", "pi", "copilot", "goose", "opencode", "droid", "devin-desktop", "agy"):
            (self.bin / binary).unlink()
        result = self.cli("install", "--all", "--dry-run")
        planned = [line.split()[1].rstrip(":") for line in result.stdout.splitlines() if line.startswith("plan")]
        self.assertEqual(planned, ["codex", "cursor"])

    def test_a_stop_between_steps_is_finished_or_undone_by_the_next_run(self) -> None:
        sys.path.insert(0, str(TOOLS))
        self.addCleanup(sys.path.remove, str(TOOLS))
        import mezmo_governance_cli as cli

        for agent in AGENTS:
            for verb in ("install", "uninstall"):
                with mock.patch.dict(os.environ, self.env, clear=True):
                    if verb == "uninstall":
                        self.cli("install", agent)
                    steps = getattr(cli.INSTALLERS[agent], verb)()
                for stop in range(1, len(steps)):
                    with self.subTest(agent=agent, verb=verb, stop=stop):
                        if verb == "uninstall":
                            self.cli("install", agent)
                        with mock.patch.dict(os.environ, self.env, clear=True):
                            if verb == "install":
                                self.cli("uninstall", agent)
                            for step in getattr(cli.INSTALLERS[agent], verb)()[:stop]:
                                step.run()
                        rerun = self.cli(verb, agent)
                        self.assertEqual(rerun.returncode, 0, rerun.stdout + rerun.stderr)
                        want = "installed: yes" if verb == "install" else "installed: no"
                        self.assertIn(want, self.status(agent))
                self.cli("uninstall", agent)

    def test_a_manual_readme_install_counts_as_installed(self) -> None:
        # What each README's manual steps leave behind; install must not add a second hook.
        gemini = json.loads((REPO / "gemini-cli/settings.example.json").read_text())
        codex = json.loads((REPO / "codex/hooks.example.json").read_text())
        droid = json.loads((REPO / "droid/hooks.example.json").read_text())
        windsurf = json.loads((REPO / "windsurf/hooks.example.json").read_text())
        antigravity = json.loads((REPO / "antigravity/hooks.example.json").read_text())
        self.write({"gemini/.gemini/settings.json": gemini, "codex/hooks.json": codex, "factory/.factory/hooks.json": droid,
                    "home/.codeium/windsurf/hooks.json": windsurf, "home/.gemini/config/hooks.json": antigravity})
        shutil.copytree(REPO / "pi", self.tmp / "pi/extensions/mezmo-governance")
        # Each README's first step copies the hook script and the inventory's; Codex's copies the ledger script and setup's files beside it.
        for adapter, folder in (("codex", "codex"), ("droid", "factory/.factory"), ("windsurf", "home/.codeium/windsurf"),
                                ("antigravity", "home/.gemini/config")):
            (self.tmp / folder / "hooks").mkdir(parents=True, exist_ok=True)
            for name in ("mezmo_governance_hook.py", "mezmo_inventory.py"):
                shutil.copy2(REPO / adapter / name, self.tmp / folder / "hooks")
        for name in CODEX_COPIES:
            shutil.copy2(REPO / "codex" / name, self.tmp / "codex/hooks")
        before = self.files()
        result = self.cli("install", "gemini-cli", "codex", "pi", "droid", "windsurf", "antigravity")
        self.assertEqual(result.returncode, 0, result.stdout)
        for agent in ("gemini-cli", "codex", "pi", "droid", "windsurf", "antigravity"):
            self.assertIn(f"ok    {agent}: already installed, nothing to change", result.stdout)
        self.assertEqual(self.files(), before)
        self.assertFalse(self.log.exists())

    def test_a_config_it_cannot_read_is_left_alone(self) -> None:
        path = self.tmp / "codex/hooks.json"
        path.parent.mkdir(parents=True)
        path.write_text("{not json")
        result = self.cli("install", "codex")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  codex: could not parse", result.stdout)
        self.assertEqual(path.read_text(), "{not json")

    def test_opencode_install_warns_that_it_keeps_a_local_mock_url(self) -> None:
        # opencode.json keeps the URL, so a mock's URL outlives the mock.
        mock_url = "http://127.0.0.1:8787/governance/workflow/authorize"
        result = self.cli("install", "opencode", "--dry-run", MEZMO_GOVERNANCE_URL=mock_url)
        self.assertIn("warn  opencode: MEZMO_GOVERNANCE_URL http://127.0.0.1:8787/governance/workflow/authorize is a local mock", result.stdout)
        result = self.cli("install", "opencode", MEZMO_GOVERNANCE_URL=mock_url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        doctor = self.cli("doctor", "opencode", MEZMO_GOVERNANCE_URL=mock_url)
        self.assertIn("ok    OpenCode options: MEZMO_GOVERNANCE_URL is set (local mock)", doctor.stdout)
        result = self.cli("install", "opencode", "--dry-run", MEZMO_GOVERNANCE_URL="https://api.example.test/governance/workflow/authorize")
        self.assertNotIn("warn", result.stdout)

    def test_opencode_reinstall_keeps_the_users_entry_options(self) -> None:
        # The plugin folder is gone but opencode.json names it, with an EU URL, a key file of the user's and a timeout.
        own = {
            "package": "./mezmo-governance",
            "options": {
                "MEZMO_GOVERNANCE_URL": "https://api.eu.example.test/governance/workflow/authorize",
                "MEZMO_GOVERNANCE_TOKEN": "{file:/srv/keys/mezmo}",
                "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": 30,
            },
        }
        self.write({"xdg/opencode/opencode.json": {"plugins": ["other-plugin", own]}})

        result = self.cli("install", "opencode")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.tmp / "xdg/opencode/mezmo-governance/index.ts").is_file())
        plugins = json.loads((self.tmp / "xdg/opencode/opencode.json").read_text())["plugins"]
        self.assertEqual(plugins, ["other-plugin", own])
        self.assertIn("URL https://api.eu.example.test/", result.stdout)
        # An entry without options gets each one install would write.
        self.write({"xdg/opencode/opencode.json": {"plugins": ["./mezmo-governance"]}})
        shutil.rmtree(self.tmp / "xdg/opencode/mezmo-governance")
        self.assertEqual(self.cli("install", "opencode").returncode, 0)
        (entry,) = json.loads((self.tmp / "xdg/opencode/opencode.json").read_text())["plugins"]
        self.assertEqual(sorted(entry["options"]), ["MEZMO_GOVERNANCE_TOKEN", "MEZMO_GOVERNANCE_URL"])

    def test_opencode_1_is_refused(self) -> None:
        self.fake("opencode", "1.19.0")
        result = self.cli("install", "opencode")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Install on 1.x", result.stdout)
        self.assertFalse((self.tmp / "xdg").exists())

    def test_droid_install_refuses_to_hide_hooks_droid_reads_elsewhere(self) -> None:
        # Droid reads hooks/hooks.json only while hooks.json is absent, and settings.json hooks
        # only for events hooks.json lacks (Droid 0.244.0; its docs: only while hooks.json is absent).
        own = [{"hooks": [{"type": "command", "command": "other-hook"}]}]
        cases = [
            ({"factory/.factory/hooks/hooks.json": {"PostToolUse": own}}, "hooks/hooks.json only while"),
            ({"factory/.factory/settings.json": {"hooks": {"PreToolUse": own}}}, "has PreToolUse hooks"),
            ({"factory/.factory/settings.json": {"hooks": {"Stop": own}}}, "has Stop hooks"),
            ({"factory/.factory/settings.json": {"hooks": {"PostToolUse": own}}, "factory/.factory/hooks.json": {"Stop": own}},
             "has PostToolUse hooks"),
        ]
        for files, words in cases:
            with self.subTest(files=sorted(files)):
                shutil.rmtree(self.tmp / "factory", ignore_errors=True)
                self.write(files)
                before = self.files()
                result = self.cli("install", "droid")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(words, result.stdout)
                self.assertIn("Nothing changed.", result.stdout)
                self.assertEqual(self.files(), before)
        # Hooks for an event hooks.json already has, or for one install leaves alone, stay as Droid reads them.
        shutil.rmtree(self.tmp / "factory")
        self.write({"factory/.factory/settings.json": {"hooks": {"Stop": own, "hooksDisabled": False}}, "factory/.factory/hooks.json": {"Notification": own}})
        result = self.cli("install", "droid")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_droid_uninstall_keeps_the_users_other_hooks_settings(self) -> None:
        own = [{"matcher": "Execute", "hooks": [{"type": "command", "command": "other-hook"}]}]
        original = {"showHookOutput": True, "PreToolUse": own}
        self.write({"factory/.factory/hooks.json": original})
        self.assertEqual(self.cli("install", "droid").returncode, 0)
        installed = json.loads((self.tmp / "factory/.factory/hooks.json").read_text())
        self.assertEqual(list(installed), ["showHookOutput", "PreToolUse", "PostToolUse", "SessionStart"])
        self.assertEqual(installed["PreToolUse"][0], own[0])
        result = self.cli("uninstall", "droid")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.tmp / "factory/.factory/hooks.json").read_text()), original)
        self.assertFalse((self.tmp / "factory/.factory/hooks").exists())

    def test_windsurf_install_refuses_a_file_windsurf_would_drop(self) -> None:
        # Windsurf 1.126.0 drops the whole hooks.json when it fails its check, so every hook in it stops.
        own = [{"command": "other-hook"}]
        cases = [
            ([own], "is not a JSON object"),
            ({"hooks": {"pre_run_command": own}, "version": 1}, "top-level key version"),
            ({"hooks": own}, '"hooks" is not an object'),
            ({"hooks": {"pre_tool_use": own}}, "event pre_tool_use"),
            ({"hooks": {"pre_run_command": {"command": "other-hook"}}}, "pre_run_command is not a list"),
            ({"hooks": {"pre_run_command": [{"show_output": True}]}}, "pre_run_command entry 0"),
            ({"hooks": {"pre_run_command": [{"command": ""}]}}, "pre_run_command entry 0"),
            ({"hooks": {"pre_run_command": ["other-hook"]}}, "pre_run_command entry 0"),
        ]
        for config, words in cases:
            with self.subTest(config=config):
                shutil.rmtree(self.tmp / "home/.codeium", ignore_errors=True)
                self.write({"home/.codeium/windsurf/hooks.json": config})
                before = self.files()
                result = self.cli("install", "windsurf")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(words, result.stdout)
                self.assertIn("Nothing changed.", result.stdout)
                self.assertEqual(self.files(), before)
        # An entry with only a powershell command, and an event install does not touch, pass the check.
        shutil.rmtree(self.tmp / "home/.codeium")
        self.write({"home/.codeium/windsurf/hooks.json": {"hooks": {"pre_user_prompt": [{"powershell": "other-hook"}]}}})
        result = self.cli("install", "windsurf")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_windsurf_install_refuses_on_windows(self) -> None:
        # Windsurf runs the bash guard with PowerShell on Windows, which cannot parse it, so the action would run.
        sys.path.insert(0, str(TOOLS))
        self.addCleanup(sys.path.remove, str(TOOLS))
        import mezmo_governance_cli as cli

        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(cli.sys, "platform", "win32"):
            with self.assertRaisesRegex(cli.Failure, "Windows is not supported") as caught:
                cli.INSTALLERS["windsurf"].install()
        self.assertIn("Nothing changed", str(caught.exception))
        self.assertFalse((self.tmp / "home/.codeium").exists())

    def test_windsurf_reinstall_adds_each_missing_mezmo_entry(self) -> None:
        # Each pre_* event gates its own action; one Mezmo entry does not cover the others.
        path = self.tmp / "home/.codeium/windsurf/hooks.json"
        example = json.loads((REPO / "windsurf/hooks.example.json").read_text())
        self.assertEqual(self.cli("install", "windsurf").returncode, 0)
        for kept in ("pre_run_command", "pre_mcp_tool_use"):
            with self.subTest(kept=kept):
                path.write_text(json.dumps({"hooks": {kept: example["hooks"][kept]}}))
                result = self.cli("install", "windsurf")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("nothing to change", result.stdout)
                self.assertEqual(json.loads(path.read_text())["hooks"].keys(), example["hooks"].keys())
                self.assertIn("installed: yes", self.status("windsurf"))

    def test_windsurf_install_and_uninstall_keep_the_users_own_entries(self) -> None:
        own = {"command": "other-hook", "show_output": True}
        original = {"hooks": {"pre_run_command": [own], "post_cascade_response": [{"command": "log-it"}]}}
        self.write({"home/.codeium/windsurf/hooks.json": original})
        self.assertEqual(self.cli("install", "windsurf").returncode, 0)
        installed = json.loads((self.tmp / "home/.codeium/windsurf/hooks.json").read_text())["hooks"]
        self.assertEqual(installed["pre_run_command"][0], own)
        self.assertIn("mezmo_governance_hook.py", installed["pre_run_command"][1]["command"])
        self.assertEqual(installed["post_cascade_response"], [{"command": "log-it"}])
        result = self.cli("uninstall", "windsurf")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.tmp / "home/.codeium/windsurf/hooks.json").read_text()), original)
        self.assertFalse((self.tmp / "home/.codeium/windsurf/hooks").exists())

    def test_antigravity_install_refuses_a_file_antigravity_would_drop_or_a_name_it_would_take(self) -> None:
        # Antigravity CLI 1.4.0 drops a hooks.json it cannot read whole, so every hook in it stops (live).
        own = [{"matcher": "*", "hooks": [{"command": "other-hook"}]}]
        cases = [
            ({"other": {"PreToolUse": [{"hooks": [{"command": "other-hook", "timeout": 1.5}]}]}}, "timeout"),
            ({"other": {"enabled": "yes", "PreToolUse": own}}, '"enabled"'),
            ({"mezmo-governance": {"PreToolUse": own}}, "already has a hook named mezmo-governance"),
        ]
        for config, words in cases:
            with self.subTest(config=config):
                shutil.rmtree(self.tmp / "home/.gemini", ignore_errors=True)
                self.write({"home/.gemini/config/hooks.json": config})
                before = self.files()
                result = self.cli("install", "antigravity")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(words, result.stdout)
                self.assertIn("Nothing changed.", result.stdout)
                self.assertEqual(self.files(), before)

    def test_antigravity_install_and_uninstall_keep_the_users_own_hooks(self) -> None:
        own = {"matcher": "run_command", "hooks": [{"type": "command", "command": "other-hook", "timeout": 5}]}
        original = {"lint": {"enabled": True, "PreToolUse": [own]}, "off": {"enabled": False, "Stop": [{"command": "x"}]}}
        self.write({"home/.gemini/config/hooks.json": original})
        self.assertEqual(self.cli("install", "antigravity").returncode, 0)
        installed = json.loads((self.tmp / "home/.gemini/config/hooks.json").read_text())
        self.assertEqual(list(installed), ["lint", "off", "mezmo-governance"])
        self.assertEqual({name: installed[name] for name in ("lint", "off")}, original)
        result = self.cli("uninstall", "antigravity")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.tmp / "home/.gemini/config/hooks.json").read_text()), original)
        self.assertFalse((self.tmp / "home/.gemini/config/hooks").exists())

    def test_antigravity_uninstall_takes_the_hook_out_of_a_hook_the_user_renamed(self) -> None:
        # The README's manual step adds the entry by hand; a user may have put it under another name, next to their own handler.
        example = json.loads((REPO / "antigravity/hooks.example.json").read_text())["mezmo-governance"]
        own = {"type": "command", "command": "other-hook"}
        mine = {"gate": {**example, "PreToolUse": [{"matcher": "*", "hooks": [own, *example["PreToolUse"][0]["hooks"]]}]}}
        self.write({"home/.gemini/config/hooks.json": mine})
        self.assertIn("installed: yes", self.status("antigravity"))
        result = self.cli("uninstall", "antigravity")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.tmp / "home/.gemini/config/hooks.json").read_text()),
                         {"gate": {"PreToolUse": [{"matcher": "*", "hooks": [own]}]}})
        self.assertIn("installed: no", self.status("antigravity"))


class CommandTests(CliTestCase):
    def test_help_lists_every_command_and_agent(self) -> None:
        for args in ((), ("help",), ("-h",), ("--help",)):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 0)
                for word in ("agents", "install", "uninstall", "doctor", "mock", "smoke", "policy show", "policy apply", "--agent NAME|ID", "smoke [agent...] [--live]", "--json",
                             "MEZMO_GOVERNANCE_ADMIN_KEY", *AGENTS, "CODEX_HOME", "FACTORY_HOME_OVERRIDE"):
                    self.assertIn(word, result.stdout)

    def test_an_unknown_agent_or_command_exits_2_with_help(self) -> None:
        for args in (("install", "nope"), ("smoke", "nope"), ("frobnicate",), ("install",), ("install", "--force", "codex")):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage: ./mezmo-governance", result.stderr)
        self.assertIn("unknown agent: nope", self.cli("install", "nope").stderr)

    def test_a_usage_stop_says_what_to_do_and_json_gives_one_object(self) -> None:
        result = self.cli("install", "nope")
        self.assertIn(f"next  {LAUNCHER} help", result.stderr)
        result = self.cli("install", "nope", "--json")
        self.assertEqual(result.returncode, 2)
        stop = json.loads(result.stdout)
        self.assertEqual((stop["ok"], stop["command"], stop["who"]), (False, "install", "you"))
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} help")
        self.assertIn("unknown agent: nope", stop["userMessage"])

    def test_install_json_still_shows_the_trust_notice_on_stderr(self) -> None:
        result = self.cli("install", "opencode", "--dry-run", "--json")
        self.assertIn("Before this changes anything", result.stderr)
        self.assertNotIn("Before this changes anything", result.stdout)
        json.loads(result.stdout)

    def test_every_next_step_the_cli_prints_is_a_command_line(self) -> None:
        stops = [cli.json_default(verb) for verb in (*cli.FLAGS, "policy")]
        stops.append(cli.policy_stop(cli.Failure("x")))
        with mock.patch.dict(os.environ, {cli.ADMIN_KEY: ""}), mock.patch.object(sys.stdin, "isatty", lambda: False):
            with self.assertRaises(cli.Failure) as caught:
                cli.admin_key()
        stops.append(cli.policy_stop(caught.exception))
        for stop in stops:
            with self.subTest(next_step=stop.next_step):
                self.assertIsNone(command_problem(stop.next_step))

    def one_object(self, stdout: str) -> dict:
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 1, stdout)
        return json.loads(lines[0])

    def test_help_under_json_gives_one_object_with_the_text_on_stderr(self) -> None:
        for args in (("help", "--json"), ("--json", "help"), ("--json",), ("--help", "--json")):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.one_object(result.stdout), {"ok": True, "command": "help"})
                self.assertIn("Usage: ./mezmo-governance", result.stderr)

    def test_mock_under_json_gives_one_object(self) -> None:
        # A bad option is a stop; Ctrl-C ends a running mock with ok.
        result = self.cli("mock", "--port", "x", "--json")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        stop = self.one_object(result.stdout)
        self.assertEqual((stop["ok"], stop["command"], stop["who"]), (False, "mock", "you"))
        self.assertIn("its error is on stderr", stop["failed"])
        self.assertIn("invalid int value", result.stderr)
        self.assertIsNone(command_problem(stop["nextStep"]))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        process = subprocess.Popen(
            [str(WRAPPER), "mock", "--port", str(port), "--json"], env=self.env, cwd=self.tmp, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        # The mock's banner goes to stderr; once it is there, the mock serves.
        self.assertIn("Mock Mezmo Governance on", process.stderr.readline())
        os.killpg(process.pid, signal.SIGINT)
        stdout, stderr = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertEqual(self.one_object(stdout), {"ok": True, "command": "mock"})

    def test_ctrl_c_under_json_gives_one_stop_object(self) -> None:
        # A server that takes the connection and never answers: the command waits until Ctrl-C.
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(60)
            url = f"http://127.0.0.1:{server.getsockname()[1]}/v3/governance"
            process = subprocess.Popen(
                [str(WRAPPER), "policy", "show", "--json", "--url", url], env={**self.env, "MEZMO_GOVERNANCE_ADMIN_KEY": ADMIN},
                cwd=self.tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True,
            )
            self.addCleanup(lambda: process.poll() is None and process.kill())
            connection, _ = server.accept()
            with connection:
                os.killpg(process.pid, signal.SIGINT)
                stdout, stderr = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 130, stdout + stderr)
        stop = self.one_object(stdout)
        self.assertEqual((stop["ok"], stop["command"], stop["who"]), (False, "policy show", "you"))
        self.assertIn("Ctrl-C", stop["failed"])
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} policy show --url {url}")
        self.assertIsNone(command_problem(stop["nextStep"]))
        self.assertNotIn("Traceback", stderr)

    def test_json_gives_one_object_on_stdout_for_every_command(self) -> None:
        # Progress goes to stderr; stdout is the one object, a stop or ok, whatever the command does.
        no_key = {"MEZMO_GOVERNANCE_URL": "", "MEZMO_GOVERNANCE_TOKEN": ""}
        cases = [
            (("smoke", "--live"), no_key, 1, "set MEZMO_GOVERNANCE_URL in this shell"),
            (("doctor", "gemini-cli"), no_key, 1, "MEZMO_GOVERNANCE_URL: not set"),
            (("setup", "codex"), no_key, None, None),
            (("agents",), {}, 0, None),
            (("install", "codex", "--dry-run"), {}, 0, None),
            (("uninstall", "codex"), {}, 0, None),
        ]
        for args, env, code, words in cases:
            with self.subTest(args=args):
                result = self.cli(*args, "--json", stdin="", **env)
                if code is not None:
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                lines = result.stdout.splitlines()
                self.assertEqual(len(lines), 1, result.stdout)
                answer = json.loads(lines[0])
                self.assertEqual(answer["ok"], result.returncode == 0, answer)
                self.assertEqual(answer["command"], args[0] if args[0] not in ("setup",) else "setup codex")
                if result.returncode:
                    for field in ("failed", "needs", "who", "nextStep", "userMessage"):
                        self.assertTrue(answer[field], (field, answer))
                if words:
                    self.assertIn(words, answer["failed"])

    def test_install_and_setup_show_what_leaves_the_machine_first(self) -> None:
        result = self.cli("install", "codex", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("what leaves this machine and why", result.stderr)
        self.assertIn("full arguments go to Mezmo", result.stderr)
        self.assertNotIn("what leaves this machine", self.cli("status").stderr)

    def test_agents_shows_binary_version_install_and_fail_closed(self) -> None:
        (self.bin / "goose").unlink()
        self.cli("install", "codex", "pi")
        # Trusted in /hooks; the fake codex lists no hooks, so the saved hash goes unchecked.
        (self.tmp / "codex/config.toml").write_text(f'[hooks.state."{self.tmp}/codex/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "sha256:00"\n')
        lines = self.cli("status").stdout.splitlines()[: len(AGENTS)]
        self.assertEqual([line.split()[0] for line in lines], list(AGENTS))
        self.assertIn("codex 0.162.1", lines[1])
        self.assertIn("installed: yes", lines[1])
        self.assertIn("fails closed: yes", lines[1])
        self.assertIn("goose not found", lines[5])
        self.assertIn("installed: no", lines[5])
        self.assertIn("fails closed: n/a", lines[7])

    def test_agents_marks_the_harness_it_runs_in_one_signal_each(self) -> None:
        signals = (
            ({"CLAUDECODE": "1"}, "claude-code"),
            ({"GEMINI_CLI": "1"}, "gemini-cli"),
            ({"CURSOR_AGENT": "1"}, "cursor"),
            ({"AGENT": "goose"}, "goose"),
            ({"GOOSE_TERMINAL": "1"}, "goose"),
            ({"COPILOT_AGENT_PROMPT": "fix the build"}, "copilot"),
        )
        for env, name in signals:
            with self.subTest(env=env):
                lines = self.cli("agents", **env).stdout.splitlines()
                marked = [line.split()[0] for line in lines if line.endswith("running here")]
                self.assertEqual(marked, [name])
                self.assertEqual(lines[-1], f"running in: {name}")

    def test_agents_asks_when_no_or_a_loose_signal_names_the_harness(self) -> None:
        # A value other than the documented one is no signal: AGENT=goose-like or CLAUDECODE=0.
        for env in ({}, {"CLAUDECODE": "0"}, {"AGENT": "goose2"}, {"GEMINI_CLI": "true\n"}, {"CLAUDE_PLUGIN_ROOT": "/x"}):
            with self.subTest(env=env):
                lines = self.cli("agents", **env).stdout.splitlines()
                self.assertFalse([line for line in lines if line.endswith("running here")])
                self.assertTrue(lines[-1].startswith("running in: unknown"), lines[-1])
                self.assertIn("which agent", lines[-1])

    def test_agents_asks_when_two_harnesses_claim_the_session(self) -> None:
        lines = self.cli("agents", CLAUDECODE="1", GEMINI_CLI="1").stdout.splitlines()
        self.assertFalse([line for line in lines if line.endswith("running here")])
        self.assertIn("claude-code, gemini-cli", lines[-1])
        self.assertIn("which agent", lines[-1])

    def test_agents_json_names_the_harness_it_runs_in(self) -> None:
        # One object: main's schema and agents, this branch's running_in, ok and command.
        result = self.cli("agents", "codex", "--json", CLAUDECODE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        answer = self.one_object(result.stdout)
        self.assertEqual((answer["ok"], answer["command"], answer["schema"]), (True, "agents", 1))
        self.assertEqual(answer["running_in"], "claude-code")
        self.assertEqual([entry["agent"] for entry in answer["agents"]], ["codex"])
        self.assertIn("running in: claude-code", result.stderr)
        self.assertIsNone(self.one_object(self.cli("agents", "codex", "--json").stdout)["running_in"])

    def test_agents_says_a_disabled_install_does_not_fail_closed(self) -> None:
        self.cli("install", "claude-code")
        settings = self.tmp / "claude/settings.json"
        settings.write_text(json.dumps({**json.loads(settings.read_text()), "enabledPlugins": {"mezmo-governance@mezmo": False}}))
        line = self.status("claude-code")
        self.assertIn("installed: yes", line)
        self.assertIn("fails closed: no", line)
        self.assertIn("problems: 1", line)

    def agents_json(self, *args: str) -> dict:
        result = self.cli(*args, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], 1)
        return {entry["agent"]: entry for entry in report["agents"]}

    def test_agents_json_has_the_same_values_as_the_lines(self) -> None:
        (self.bin / "goose").unlink()
        self.cli("install", "codex", "pi")
        (self.tmp / "codex/config.toml").write_text(f'[hooks.state."{self.tmp}/codex/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "sha256:00"\n')
        agents = self.agents_json("agents")
        self.assertEqual(list(agents), list(AGENTS))
        self.assertEqual(agents, self.agents_json("status"))
        codex = agents["codex"]
        self.assertEqual(codex["name"], "Codex")
        self.assertEqual(codex["version"], "0.162.1")
        self.assertEqual(codex["path"], str(self.bin / "codex"))
        self.assertIs(codex["installed"], True)
        self.assertIn("hooks.json", codex["installed_at"])
        self.assertIs(codex["fails_closed"], True)
        self.assertEqual(codex["problems"], 0)
        self.assertIsNone(codex["error"])
        goose = agents["goose"]
        self.assertIsNone(goose["path"])
        self.assertIsNone(goose["version"])
        self.assertIs(goose["installed"], False)
        self.assertIsNone(goose["fails_closed"])
        self.assertIs(agents["pi"]["installed"], True)
        self.assertIsNone(agents["pi"]["fails_closed"])
        only = self.agents_json("agents", "codex")
        self.assertEqual(list(only), ["codex"])

    def test_agents_json_says_a_disabled_install_does_not_fail_closed(self) -> None:
        self.cli("install", "claude-code")
        settings = self.tmp / "claude/settings.json"
        settings.write_text(json.dumps({**json.loads(settings.read_text()), "enabledPlugins": {"mezmo-governance@mezmo": False}}))
        claude = self.agents_json("agents", "claude-code")["claude-code"]
        self.assertIs(claude["installed"], True)
        self.assertIs(claude["fails_closed"], False)
        self.assertEqual(claude["problems"], 1)

    def test_doctor_json_tags_each_check_with_its_agent(self) -> None:
        self.cli("install", "codex")
        result = self.cli("doctor", "codex", "--json", MEZMO_GOVERNANCE_URL="http://127.0.0.1:9/governance/workflow/authorize")
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], 1)
        self.assertEqual(result.returncode, 0 if report["ok"] else 1)
        smoke = [check for check in report["checks"] if check["subject"] == "Codex smoke"]
        self.assertEqual(len(smoke), 1, report)
        self.assertEqual(smoke[0]["status"], "ok")
        self.assertEqual(smoke[0]["agent"], "codex")
        self.assertLessEqual({check["agent"] for check in report["checks"]}, {"codex", None})
        self.assertIn(None, {check["agent"] for check in report["checks"]})

    def test_doctor_json_fails_with_lowercase_statuses(self) -> None:
        # A bad URL in the variables the other agents read is a failure whatever is installed.
        result = self.cli("doctor", "codex", "--json", MEZMO_GOVERNANCE_URL="http://api.example.test/governance/workflow/authorize")
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(report["ok"])
        statuses = {check["status"] for check in report["checks"]}
        self.assertIn("fail", statuses)
        self.assertEqual(statuses, {status.lower() for status in statuses})

    def test_json_on_other_commands_gives_the_ok_or_stop_object(self) -> None:
        # --json on a command other than agents, status and doctor is PR #60's global stop object:
        # the same exit code as without it, one object with ok and command, and no schema or payload.
        for args in (("install", "codex"), ("smoke",)):
            with self.subTest(args=args):
                plain = self.cli(*args).returncode
                result = self.cli(*args, "--json")
                self.assertEqual(result.returncode, plain, result.stdout + result.stderr)
                answer = self.one_object(result.stdout)
                self.assertEqual((answer["ok"], answer["command"]), (plain == 0, args[0]))
                self.assertNotIn("schema", answer)

    def test_doctor_checks_only_the_named_agents(self) -> None:
        self.cli("install", "codex")
        result = self.cli("doctor", "codex", MEZMO_GOVERNANCE_URL="http://127.0.0.1:9/governance/workflow/authorize")
        self.assertIn("Codex hook", result.stdout)
        self.assertNotIn("Claude Code", result.stdout)
        self.assertIn("ok    Codex smoke", result.stdout)

    def test_doctor_check_keeps_the_named_agents(self) -> None:
        self.cli("install", "codex")
        url = "http://127.0.0.1:9/governance/workflow/authorize"
        result = self.cli("doctor", "codex", "--check", "smoke", "--json", MEZMO_GOVERNANCE_URL=url)
        # The install leaves the hook untrusted, so Codex skips it: the smoke group fails as the full report
        # does, naming that line, though the smoke ran the script by hand and it denied.
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual({check["group"] for check in data["checks"]}, {"smoke"})
        self.assertIn("smoke.codex-smoke", [check["id"] for check in data["checks"]])
        (group,) = [check for check in data["checks"] if check["id"] == "smoke.smoke"]
        self.assertEqual(group["status"], "fail")
        self.assertIn("codex.codex-trust failed", group["detail"])
        # --check=ID works too, and a group outside the named agents is refused.
        only = self.cli("doctor", "codex", "--check=codex", MEZMO_GOVERNANCE_URL=url)
        self.assertIn("  Codex hook", only.stdout)
        self.assertNotIn("Codex smoke", only.stdout)
        self.assertNotIn("libraries", only.stdout)
        for args in (("doctor", "codex", "--check", "cursor"), ("doctor", "--check"), ("doctor", "--check", "nope")):
            with self.subTest(args=args):
                refused = self.cli(*args)
                self.assertEqual(refused.returncode, 2, refused.stdout)
                self.assertIn("doctor:", refused.stderr)

    def test_doctor_list_checks_follows_the_named_agents(self) -> None:
        result = self.cli("doctor", "codex", "--list-checks")
        self.assertEqual(result.returncode, 0, result.stderr)
        groups = [line.split()[0] for line in result.stdout.splitlines()]
        self.assertEqual(groups, ["settings", "mezmo", "codex", "mws", "smoke", "forms", "libraries"])

    def test_doctor_json_holds_the_stop_and_the_lines_shown(self) -> None:
        # PR #56's one object per command keeps PR #55's checks list for the doctor.
        # Gemini CLI reads the shell's settings, so with them unset they fail.
        result = self.cli("doctor", "gemini-cli", "--check", "settings", "--json",
                          MEZMO_GOVERNANCE_URL="", MEZMO_GOVERNANCE_TOKEN="")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        (line,) = result.stdout.splitlines()
        answer = json.loads(line)
        self.assertEqual((answer["ok"], answer["command"]), (False, "doctor"))
        self.assertIn("MEZMO_GOVERNANCE_URL: not set", answer["failed"])
        self.assertEqual({check["group"] for check in answer["checks"]}, {"settings"})
        self.assertIn(("settings.mezmo-governance-url", "fail"),
                      [(check["id"], check["status"]) for check in answer["checks"]])

    def test_setup_is_for_codex_and_runs_its_setup_script(self) -> None:
        for args in (("setup",), ("setup", "cursor"), ("setup", "codex", "cursor"), ("setup", "codex", "--force")):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("Usage: ./mezmo-governance", result.stderr)
        # Options go to mezmo_setup.py as they are, once each is known and has its value.
        for args in (("setup", "codex", "--mcp-url"), ("setup", "codex", "--status=yes"), ("setup", "codex", "--key", "x")):
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args).returncode, 2)
        for options in (["--keep-output-for", "mezmo,Bash", "--keep-key"], ["--ledger=off", "--status"], ["--skip-codex-check"]):
            with self.subTest(options=options):
                import mezmo_governance_cli as cli
                self.assertEqual(cli.setup_args(["codex", *options]), options)
        # --remove touches only the temp HOME and CODEX_HOME: config.json names the file store, and the keys
        # are this MCP URL's.
        home = self.tmp / "home"
        support_settings.set_up(home / ".mezmo", self.tmp / "codex", governance=True, ledger=True)
        mezmo = home / ".mezmo"
        result = self.cli("setup", "codex", "--status")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"MCP URL: {support_settings.MCP_URL}", result.stdout)
        self.assertIn("governance for api.example.test: on", result.stdout)
        self.assertNotIn("sta_test", result.stdout)
        result = self.cli("setup", "codex", "--remove")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("deleted the pat key for api.example.test", result.stdout)
        self.assertEqual(sorted(path.name for path in (mezmo / "keys").iterdir()), [])
        self.assertFalse((mezmo / "config.json").exists())
        # The test's MCP entry has no setup marker, so --remove left it.
        self.assertIn("left the mezmo MCP server", result.stdout)
        (self.tmp / "codex/config.toml").unlink()
        # Without a terminal or a key file there is no token to save: nothing is saved, and no host is called.
        result = self.cli("setup", "codex", "--mcp-url", "https://mcp.example.test/mcp", stdin="",
                          PATH=self.newer_codex())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Nothing was saved", result.stderr)
        self.assertIn("User Preferences > Access Tokens", result.stderr)
        self.assertFalse((mezmo / "config.json").exists())

    def test_setup_codex_json_names_the_failing_stage(self) -> None:
        # Nothing saved and no terminal: the stop is the setup's own FAIL line, not a generic one.
        result = self.cli("setup", "codex", "--json", stdin="", PATH=self.newer_codex())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop = self.one_object(result.stdout)
        self.assertIn("no personal access token to save", stop["failed"])
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} setup codex")

    def test_setup_codex_json_does_not_wait_on_a_key_path_that_is_not_a_file(self) -> None:
        # The setup refuses a pipe at once; reading it here first for masking must not wait for a writer.
        pipe = self.tmp / "pipe"
        os.mkfifo(pipe, 0o600)
        code = "import sys; sys.path.insert(0, sys.argv[1]); import mezmo_governance_cli as cli; print(cli.key_in(sys.argv[2]))"
        try:
            result = subprocess.run([sys.executable, "-c", code, str(REPO / "tools"), str(pipe)],
                                    capture_output=True, text=True, timeout=10, check=False)
        except subprocess.TimeoutExpired:
            self.fail("key_in waited on a pipe")
        self.assertEqual((result.stdout, result.returncode), ("None\n", 0), result.stderr)

    def test_setup_codex_json_after_the_key_is_saved_does_not_ask_for_it_again(self) -> None:
        stop = self.setup_fails_after_the_save()
        self.assertNotIn("ask for the personal access token", stop["needs"])
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} setup codex --keep-key")
        self.assertIsNone(command_problem(stop["nextStep"]))

    def test_setup_codex_retry_after_the_save_keeps_the_ledger_off(self) -> None:
        # Without --no-ledger the retry would save the ledger as on, and send tool calls after the opt-out.
        stop = self.setup_fails_after_the_save("--no-ledger")
        self.assertIs(json.loads((self.tmp / "home/.mezmo/config.json").read_text())["ledger"], False)
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} setup codex --no-ledger --keep-key")
        self.assertIsNone(command_problem(stop["nextStep"]))

    def test_setup_codex_retry_before_the_save_keeps_the_options_given(self) -> None:
        result = self.cli("setup", "codex", "--no-ledger", "--json", stdin="", PATH=self.newer_codex())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop = self.one_object(result.stdout)
        self.assertIn("no personal access token to save", stop["failed"])
        self.assertEqual(stop["nextStep"], f"{LAUNCHER} setup codex --no-ledger")
        self.assertIsNone(command_problem(stop["nextStep"]))

    def test_setup_codex_takes_the_replace_mcp_its_fail_line_names(self) -> None:
        # codex/mezmo_setup.py's FAIL for a hand-written mezmo MCP says to run setup again with --replace-mcp.
        source = (REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn("run setup again with --replace-mcp", source)
        result = self.cli("setup", "codex", "--replace-mcp", "--json", stdin="", PATH=self.newer_codex())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop = self.one_object(result.stdout)
        self.assertIn("no personal access token to save", stop["failed"])
        self.assertTrue(stop["nextStep"].endswith("setup codex --replace-mcp"), stop["nextStep"])

    def test_every_retry_keeps_the_options_that_change_what_the_command_does(self) -> None:
        url = "http://example.test/v3/governance/api"
        saved = ("saved the keys for api.example.test in a protected file, and the settings in x\n"
                 "FAIL  the Mezmo MCP was not set up: could not write config.toml. The keys and settings are saved.\n")
        unsaved = "FAIL  no personal access token is saved for api.example.test, so there is none to keep. Nothing was saved.\n"
        # The token was saved before the governance token's store failed: the retry keeps it too.
        token_only = ("FAIL  the file store did not take the key (x). Only the personal access token was saved;"
                      " the settings are unchanged.\n")
        cases = [
            # Only --keep-key is the retry's own: kept once the key is saved, dropped so a run can ask for it.
            (cli.setup_stop(saved, ["--no-ledger", "--keep-key"]), "setup codex --no-ledger --keep-key"),
            (cli.setup_stop(saved, ["--no-ledger"]), "setup codex --no-ledger --keep-key"),
            (cli.setup_stop(unsaved, ["--keep-key", "--no-ledger"]), "setup codex --no-ledger"),
            (cli.setup_stop(token_only, ["--no-ledger"]), "setup codex --no-ledger --keep-key"),
            (cli.setup_stop("FAIL  could not remove the key\n", ["--remove"]), "setup codex --remove"),
            (cli.json_default("setup", ["codex", "--no-ledger"]), "setup codex --no-ledger"),
            (cli.json_default("doctor", ["codex", "--mws", "--check", "G5"]), "doctor codex --mws --check G5"),
            (cli.json_default("smoke", ["codex", "--live"]), "doctor codex"),
            (cli.json_default("status", ["codex"]), "doctor codex"),
            (cli.json_default("install", ["codex", "--dry-run"]), "install codex --dry-run"),
            (cli.json_default("policy", ["apply", "claude-code", "--url", url, "--agent", "a1"]),
             f"policy show --url {url} --agent a1"),
            (cli.policy_stop(cli.Failure("x"), cli.policy_show_line(url, None)), f"policy show --url {url}"),
        ]
        for stop, retry in cases:
            with self.subTest(retry=retry):
                self.assertEqual(stop.next_step, f"{LAUNCHER} {retry}")
                self.assertIsNone(command_problem(stop.next_step))
        self.assertNotIn("ask for the personal access token", cases[4][0].need)
        # The FAIL the token-only case reads is the one codex/mezmo_setup.py prints.
        source = (REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn('saved.append("the personal access token")', source)
        self.assertIn('f"Only {saved[0]} was saved', source)

    def test_an_interactive_setup_stop_names_the_fail_after_a_prompt(self) -> None:
        # input() writes its prompt to stdout with no newline, so the FAIL that follows shares its line.
        taken = ("Mezmo API URL [https://api.mezmo.com]: FAIL  /h/.codex/config.toml already has mezmo. Nothing"
                 " was saved. Remove it, or run setup again with --replace-mcp to replace it\n")
        refused = "Mezmo API URL [https://api.mezmo.com]: Mezmo MCP URL (blank to skip the MCP): FAIL  bad URL. Nothing was saved.\n"
        for output, words in ((taken, "run setup again with --replace-mcp"), (refused, "bad URL")):
            with self.subTest(words=words):
                stop = cli.setup_stop(output, [])
                self.assertTrue(stop.failed.startswith(output.split("FAIL  ")[1].split(".")[0]), stop.failed)
                self.assertIn(words, stop.failed)
                # The person is at a terminal already: a retry there fails again until the cause is fixed.
                self.assertNotIn("plain terminal", stop.need)
                self.assertIn("the cause the FAIL line names fixed", stop.need)
        # With no terminal to ask at, the retry still asks for one.
        stop = cli.setup_stop("FAIL  no personal access token to save for api.mezmo.com: create one in Mezmo under User"
                              " Preferences > Access Tokens, then run this in a terminal or give --key-file."
                              " Nothing was saved.\n", [])
        self.assertEqual(stop.need, cli.ASK_FOR_KEY)
        source = (REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn('f"' + cli.NO_KEY_TO_ASK + "{host}: ", source)

    def test_a_retry_after_only_the_token_was_saved_asks_for_the_governance_token_again(self) -> None:
        # Setup saved the personal access token, then the governance token's store failed. --delete-key-file
        # deleted both files: the retry keeps the saved token and takes the governance token again, never an
        # older saved one.
        output = ("FAIL  the file store did not take the key (x). Only the personal access token was saved;"
                  " the settings are unchanged.\n")
        given = ["--governance", "on", "--key-file", "/tmp/pat", "--governance-key-file", "/tmp/gov", "--delete-key-file"]
        stop = cli.setup_stop(output, given)
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --governance on --governance-key-file FILE"
                                         " --delete-key-file --keep-key")
        self.assertIn("the personal access token is saved", stop.need)
        self.assertIn("the governance service token is not", stop.need)
        self.assertIn("--governance-key-file", stop.need)
        self.assertIsNone(command_problem(stop.next_step))
        # Typed at a prompt, the token has no file to name: the retry asks again at a terminal.
        stop = cli.setup_stop(output, ["--governance", "on", "--key-file", "/tmp/pat", "--delete-key-file"])
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --governance on --keep-key")
        self.assertIn("--governance-key-file", stop.need)
        self.assertIsNone(command_problem(stop.next_step))

    def test_a_keep_key_retry_keeps_the_new_governance_token(self) -> None:
        # --keep-key keeps only the personal access token: a retry that dropped --governance-key-file would
        # quietly reuse an older saved governance token, or have none. A failure that saved nothing, and Ctrl-C
        # (built the same way), keep the file, or name it FILE when setup deleted it.
        gov = ["--governance", "on", "--governance-key-file", "/tmp/gov"]
        refused = "FAIL  Mezmo Governance did not accept the service token (HTTP 401). Nothing was saved.\n"
        cases = (
            (cli.setup_stop(refused, ["--keep-key", *gov]).next_step,
             "--governance on --governance-key-file /tmp/gov --keep-key"),
            (cli.json_default("setup", ["codex", "--keep-key", *gov]).next_step,
             "--governance on --governance-key-file /tmp/gov --keep-key"),
            (cli.setup_line(["--keep-key", *gov, "--delete-key-file"], True),
             "--governance on --governance-key-file FILE --delete-key-file --keep-key"),
        )
        for line, tail in cases:
            with self.subTest(tail=tail):
                self.assertEqual(line, f"{LAUNCHER} setup codex {tail}")
                self.assertIsNone(command_problem(line))
        # Once this run saved both keys, the retry still names the service token, the choice this run made.
        saved = "saved the keys for api.example.test in /h/.mezmo/config.json\nFAIL  the Mezmo MCP was not set up: x\n"
        self.assertEqual(cli.setup_stop(saved, ["--keep-key", *gov]).next_step,
                         f"{LAUNCHER} setup codex --governance on --governance-key-file /tmp/gov --keep-key")

    def test_a_retry_after_the_mcp_step_keeps_the_governance_key_file(self) -> None:
        # The keys and settings were saved, then the MCP step failed. The retry names the service token, the choice
        # this run made.
        saved = "saved the keys for api.example.test in /h/.mezmo/config.json\nFAIL  the Mezmo MCP was not set up: x\n"
        given = ["--governance", "on", "--key-file", "/tmp/pat", "--governance-key-file", "/tmp/gov"]
        stop = cli.setup_stop(saved, given)
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --governance on --governance-key-file /tmp/gov"
                                         " --keep-key")
        self.assertIsNone(command_problem(stop.next_step))
        # Deleted with --delete-key-file: the retry names FILE, and the need says to write it again.
        stop = cli.setup_stop(saved, [*given, "--delete-key-file"])
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --governance on --governance-key-file FILE"
                                         " --delete-key-file --keep-key")
        self.assertIn("FILE", stop.need)
        self.assertIsNone(command_problem(stop.next_step))

    def test_no_retry_names_a_key_file_setup_deleted(self) -> None:
        # --delete-key-file deletes the files on failure too. Each retry keeps a saved key with --keep-key and
        # names the option of a key not saved with FILE, for the person to write again: never the deleted path,
        # and never a bare run, which off a terminal would take an older saved key.
        pat, gov = ["--key-file", "/tmp/pat"], ["--governance-key-file", "/tmp/gov"]
        token_only = "FAIL  x. Only the personal access token was saved; the settings are unchanged.\n"
        no_key = "FAIL  no personal access token is saved for api.example.test, so there is none to keep\n"
        before_save = "FAIL  Mezmo did not accept the personal access token (HTTP 401). Nothing was saved.\n"
        saved = "saved the keys for api.example.test in /h/.mezmo/config.json\nFAIL  the Mezmo MCP was not set up: x\n"
        cases = (
            (cli.setup_stop(token_only, [*pat, *gov, "--delete-key-file"]),
             "--governance-key-file FILE --delete-key-file --keep-key"),
            (cli.setup_stop(no_key, ["--keep-key", *gov, "--delete-key-file"]),
             "--governance-key-file FILE --delete-key-file"),
            (cli.setup_stop(before_save, [*pat, *gov, "--delete-key-file"]),
             "--key-file FILE --governance-key-file FILE --delete-key-file"),
            (cli.setup_stop(before_save, ["--key-file=/tmp/pat", "--delete-key-file"]), "--key-file FILE --delete-key-file"),
            (cli.setup_stop("", [*pat, "--delete-key-file"]), "--key-file FILE --delete-key-file"),
            (cli.setup_stop(saved, [*pat, *gov, "--delete-key-file"]),
             "--governance-key-file FILE --delete-key-file --keep-key"),
            # Without --delete-key-file the files are still there: the retry names them.
            (cli.setup_stop(before_save, [*pat, *gov]), "--key-file /tmp/pat --governance-key-file /tmp/gov"),
        )
        for stop, tail in cases:
            with self.subTest(tail=tail):
                self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex {tail}")
                self.assertIsNone(command_problem(stop.next_step))
                if "FILE" in tail:
                    self.assertIn("FILE", stop.need)

    def test_a_retry_after_the_keys_were_saved_and_the_settings_were_not_keeps_them(self) -> None:
        # Both keys were stored, then config.json could not be written. The retry keeps the saved personal access
        # token and names the service token again, as FILE since --delete-key-file deleted it: no choice was
        # recorded, or an older one still is, so the retry makes it. A run that only turned a switch off
        # gave no key file: it runs as given.
        output = "FAIL  could not save /h/.mezmo/config.json: [Errno 28] No space left. The previous settings are unchanged.\n"
        given = ["--governance", "on", "--key-file", "/tmp/pat", "--governance-key-file", "/tmp/gov", "--delete-key-file"]
        stop = cli.setup_stop(output, given)
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --governance on --governance-key-file FILE"
                                         " --delete-key-file --keep-key")
        self.assertIn("the keys are saved", stop.need)
        self.assertIn("FILE", stop.need)
        stop = cli.setup_stop(output, ["--no-ledger"])
        self.assertEqual(stop.next_step, f"{LAUNCHER} setup codex --no-ledger")
        source = (REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn(cli.SETTINGS_UNSAVED, source)

    def test_a_retry_before_the_save_keeps_an_explicit_keep_key(self) -> None:
        # Governance refused the saved key: the retry keeps it, not asking for a new one the user did not choose.
        refused = "FAIL  governance answered HTTP 503. Nothing was saved.\n"
        unsaved = ("FAIL  no personal access token is saved for api.example.test, so there is none to keep; create one"
                   " in Mezmo under User Preferences > Access Tokens. Nothing was saved.\n")
        cases = [
            (cli.setup_stop(refused, ["--keep-key", "--no-ledger"]), "setup codex --no-ledger --keep-key"),
            (cli.json_default("setup", ["codex", "--keep-key"]), "setup codex --keep-key"),
            # The one pre-save failure that drops it: no key is saved, so the run must ask for one.
            (cli.setup_stop(unsaved, ["--keep-key", "--no-ledger"]), "setup codex --no-ledger"),
        ]
        for stop, retry in cases:
            with self.subTest(retry=retry):
                self.assertEqual(stop.next_step.split(" ", 1)[1], retry)
                self.assertEqual("ask for the personal access token" in stop.need, "--keep-key" not in retry)
        # The FAIL the retry reads is the one codex/mezmo_setup.py raises.
        source = (REPO / "codex" / "mezmo_setup.py").read_text(encoding="utf-8")
        self.assertIn(cli.NO_KEY_TO_KEEP[len("FAIL  "):], source)

    def test_policy_key_step_keeps_the_url(self) -> None:
        url = "http://127.0.0.1:9/v3/governance/api"
        result = self.cli("policy", "show", "--url", url, "--json", stdin="")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop = self.one_object(result.stdout)
        self.assertEqual(stop["nextStep"], f"read -rs {cli.ADMIN_KEY} && export {cli.ADMIN_KEY}"
                                           f" && {LAUNCHER} policy show --url {url}")
        self.assertIsNone(command_problem(stop["nextStep"]))

    def test_mock_ctrl_c_step_keeps_the_mock_options(self) -> None:
        with mock.patch.object(cli, "run_json", return_value=0) as run:
            self.assertEqual(cli.main(["mock", "--port", "0", "--deny", "Bash", "--json"]), 0)
        self.assertEqual(run.call_args.args[3], f"{LAUNCHER} mock --port 0 --deny Bash")

    def test_setup_ctrl_c_step_names_no_key_file_setup_deleted(self) -> None:
        # Ctrl-C ends the child too, whose finally block deletes the files: the retry names FILE, and the
        # need says to write the keys to new files. A run without --delete-key-file keeps its paths.
        given = ["--governance", "on", "--key-file", "/tmp/pat", "--governance-key-file", "/tmp/gov", "--delete-key-file"]
        with mock.patch.object(cli, "run_json", return_value=0) as run:
            self.assertEqual(cli.main(["setup", "codex", *given, "--json"]), 0)
        again = run.call_args.args[3]
        self.assertEqual(again, f"{LAUNCHER} setup codex --governance on --key-file FILE --governance-key-file FILE"
                                " --delete-key-file")
        for path in ("/tmp/pat", "/tmp/gov"):
            self.assertNotIn(path, again)
        with mock.patch.object(cli, "run_json", return_value=0) as run:
            cli.main(["setup", "codex", "--key-file", "/tmp/pat", "--no-ledger", "--json"])
        self.assertEqual(run.call_args.args[3], f"{LAUNCHER} setup codex --key-file /tmp/pat --no-ledger")

        def interrupt() -> int:
            raise KeyboardInterrupt

        with mock.patch.object(cli.setup_output, "emit_stop") as emit:
            self.assertEqual(cli.run_json("setup codex", interrupt, cli.json_default("setup"), again), 130)
        stop = emit.call_args.args[0]
        self.assertEqual(stop.next_step, again)
        self.assertIn("Ctrl-C", stop.failed)
        self.assertIn("FILE", stop.need)
        self.assertIsNone(command_problem(stop.next_step))

    def setup_fails_after_the_save(self, *flags: str) -> dict:
        class Mezmo(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # governance: a made-up decision is unknown, so the key is accepted
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # the ledger takes an empty batch
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = b'{"accepted": 0}'
                self.send_response(202)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Mezmo)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        # Set up as a run before left it: the token saved in the file store for the MCP URL's host, so the
        # run never reads this machine's Keychain.
        support_settings.set_up(self.tmp / "home/.mezmo", self.tmp / "codex", governance=False, ledger=True,
                                mcp_url=f"http://127.0.0.1:{server.server_port}/mcp", pat="saved-key-41f0")
        # The MCP table as setup writes it, so the run may change it.
        config = self.tmp / "codex/config.toml"
        import mezmo_setup  # beside support_settings

        config.write_text(f"{mezmo_setup.MCP_MARKER}\n{config.read_text(encoding='utf-8')}", encoding="utf-8")
        # A file where the MCP helper's folder goes: the MCP step after the save fails.
        (self.tmp / "home/.mezmo/codex-mcp").write_text("")
        result = self.cli("setup", "codex", *flags, "--keep-key", "--json", stdin="",
                          PATH=self.newer_codex())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("saved the keys for", result.stderr)
        stop = self.one_object(result.stdout)
        self.assertIn("the Mezmo MCP was not set up", stop["failed"])
        return stop

    def test_mock_prints_the_export_lines(self) -> None:
        process = subprocess.Popen(
            [str(WRAPPER), "mock", "--port", "0", "--deny", "Bash"],
            env=self.env, stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(process.wait)
        self.addCleanup(process.terminate)
        lines = [process.stdout.readline() for _ in range(4)]
        process.stdout.close()
        self.assertIn("export MEZMO_GOVERNANCE_URL=http://127.0.0.1:", lines[1])
        self.assertIn("export MEZMO_GOVERNANCE_TOKEN=local-test", lines[2])
        self.assertIn("deny: ['Bash']", lines[3])


class SmokeTests(CliTestCase):
    def test_each_installed_hook_denies_one_call_and_approves_one(self) -> None:
        self.assertEqual(self.cli("install", "--all").returncode, 0)
        result = self.cli("smoke")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for agent in AGENTS:
            lines = [line for line in result.stdout.splitlines() if line.startswith(f"ok    {agent}:")]
            self.assertEqual([("denied" in line, "approved" in line) for line in lines], [(True, False), (False, True)], agent)
        self.assertIn("ok    opencode: bash was denied by the mock (", result.stdout)
        self.assertIn("/xdg/opencode/mezmo-governance/index.ts)", result.stdout)
        self.assertIn(f"ok    pi: bash was denied by the mock ({REPO}/pi/mezmo-governance.ts)", result.stdout)

    def test_without_node_the_typescript_plugins_fail_not_pass(self) -> None:
        self.cli("install", "opencode")
        (self.bin / "node").unlink()
        # /usr/bin or /bin may have a node of their own (CI agents often do), so link
        # their other commands into one folder and search that in their place.
        system = self.tmp / "system-bin"
        system.mkdir()
        for folder in (Path("/usr/bin"), Path("/bin")):
            for entry in folder.iterdir():
                link = system / entry.name
                if entry.name != "node" and not link.exists() and not link.is_symlink():
                    link.symlink_to(entry)
        result = self.cli("smoke", "opencode", PATH=f"{self.bin}:{system}")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  opencode: node is not on PATH", result.stdout)

    def test_a_hook_that_lets_every_call_through_fails(self) -> None:
        self.cli("install", "codex")
        (self.tmp / "codex/hooks/mezmo_governance_hook.py").write_text("import sys; sys.stdin.read()\n")
        result = self.cli("smoke", "codex")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  codex: Bash should be denied", result.stdout)

    def test_a_hook_that_fails_closed_without_asking_fails(self) -> None:
        # Denying everything is not a pass: the denied call must reach the mock.
        self.cli("install", "codex")
        (self.tmp / "codex/hooks/mezmo_governance_hook.py").write_text("import sys; sys.exit(2)\n")
        result = self.cli("smoke", "codex")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  codex: Bash should be denied", result.stdout)
        self.assertIn("FAIL  codex: Read should be approved", result.stdout)

    def test_no_smoke_hands_the_hook_the_users_ledger_settings(self) -> None:
        # With them, the call the mock denies would be posted to the real ledger as a call that did not run.
        self.cli("install", "codex")
        seen = self.tmp / "seen.jsonl"
        (self.tmp / "codex/hooks/mezmo_governance_hook.py").write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "config = json.loads((Path(os.environ['HOME']) / '.mezmo' / 'config.json').read_text())\n"
            f"with open({str(seen)!r}, 'a') as log:\n"
            "    ledger = {name: value for name, value in os.environ.items() if name.startswith('MEZMO_LEDGER_')}\n"
            "    log.write(json.dumps({'ledger': ledger, 'config': config, 'home': os.environ['HOME'], 'codex': os.environ['CODEX_HOME']}) + '\\n')\n"
            "sys.exit(2)\n"
        )
        ledger = {"MEZMO_LEDGER_KEY": "key", "MEZMO_LEDGER_URL": "https://ledger.example.test/v1/audit/events"}
        for args, env in ((("smoke", "codex"), {}), (("smoke", "--live", "codex"), {"MEZMO_GOVERNANCE_URL": doctor_unreachable()})):
            with self.subTest(args=args):
                seen.unlink(missing_ok=True)

                self.cli(*args, **ledger, **env)

                runs = [json.loads(line) for line in seen.read_text().splitlines()]
                self.assertTrue(runs)
                # Only the smoke's own: a retry file in its scratch folder, and a stand-in home with the ledger off.
                for run in runs:
                    self.assertEqual(sorted(run["ledger"]), ["MEZMO_LEDGER_SPOOL"])
                    self.assertIn("mezmo-governance-smoke-", run["ledger"]["MEZMO_LEDGER_SPOOL"])
                    self.assertEqual(run["config"], {"governance": True, "ledger": False, "key_store": "file"})
                    for name in ("home", "codex"):
                        self.assertIn("mezmo-governance-smoke-", run[name])
                self.assertFalse((self.tmp / "home/.mezmo").exists())

    def test_codex_hooks_run_as_codex_runs_them_and_uninstall_removes_what_it_installed(self) -> None:
        self.write(ORIGINALS["codex"])
        original = self.files()
        self.assertEqual(self.cli("install", "codex").returncode, 0)
        smoke = self.cli("smoke", "codex")
        self.assertEqual(smoke.returncode, 0, smoke.stdout + smoke.stderr)
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler(["Bash"], []))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        # Outside the temp folder self.files() reads: the audit log and the events the ledger could not send.
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch)
        env = {key: value for key, value in self.env.items() if key not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")}
        env.update(
            {
                "MEZMO_GOVERNANCE_AUDIT_LOG": str(scratch / "audit.jsonl"),
                "MEZMO_GOVERNANCE_STATE_DIR": str(scratch / "state"),
                "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": "10",
                # The ledger is on, so a deny loads the ledger script and sends to the mock's ledger.
                "MEZMO_LEDGER_SPOOL": str(scratch / "ledger-spool.jsonl"),
                # Setup's files, with governance and the ledger on, pointed at the mock: a server on this machine
                # is its own Mezmo API.
                **support_settings.set_up_home(scratch / "home", mcp_url=f"http://127.0.0.1:{server.server_port}/mcp", ledger=True),
            }
        )
        call = {"session_id": "smoke", "tool_input": {"command": "echo hi"}, "tool_name": "Bash", "tool_use_id": "smoke-1", "turn_id": "turn-1"}
        events = (("PreToolUse", call), ("PostToolUse", {**call, "tool_response": "hi\n"}))
        config = json.loads((self.tmp / "codex/hooks.json").read_text())
        ran = 0
        for name, event in events:
            for handler in [handler for group in config["hooks"][name] for handler in group["hooks"] if "mezmo_" in handler["command"]]:
                with self.subTest(event=name, command=handler["command"]):
                    result = subprocess.run(
                        ["sh", "-c", handler["command"]], input=json.dumps({**event, "hook_event_name": name}),
                        cwd=self.tmp, env=env, capture_output=True, text=True, timeout=60, check=False,
                    )
                    ran += 1
                    said = result.stdout + result.stderr
                    if "mezmo_ledger_hook.py" in handler["command"]:
                        self.assertEqual(result.returncode, 0, said)
                    elif name == "PreToolUse":
                        self.assertIn("mock policy", said)
        self.assertEqual(ran, 4)

        gone = self.cli("uninstall", "codex")

        self.assertEqual(gone.returncode, 0, gone.stdout + gone.stderr)
        # TODO: each script imports the other, so Python leaves a __pycache__ folder beside them, which
        # uninstall does not remove yet. Once it does, stop passing over it here.
        after = {
            name: content for name, content in self.files().items()
            if ".mezmo-backup-" not in name and "__pycache__" not in name
        }
        self.assertEqual(sorted(after), sorted(original))
        self.assertEqual(json.loads(after["codex/hooks.json"]), json.loads(original["codex/hooks.json"]))

    def test_smoke_with_nothing_installed_fails(self) -> None:
        result = self.cli("smoke")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no installed hook", result.stdout)

    def test_status_and_smoke_read_a_cursor_hook_without_fail_closed(self) -> None:
        # fail_closed passes stops= to the reporter; status and smoke pass a Quiet one.
        self.assertEqual(self.cli("install", "cursor").returncode, 0)
        path = self.tmp / "home/.cursor/hooks.json"
        config = json.loads(path.read_text())
        for entry in config["hooks"]["preToolUse"]:
            entry.pop("failClosed", None)
        path.write_text(json.dumps(config))
        for args in (("status", "cursor"), ("smoke", "cursor")):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("TypeError", result.stdout + result.stderr)
                self.assertIn("cursor", result.stdout)
        self.assertIn("fails closed: no", self.status("cursor"))


class ReporterTests(unittest.TestCase):
    """Every reporter takes every keyword any check passes to line()."""

    @staticmethod
    def keywords() -> set:
        import ast

        found = set()
        for source in (TOOLS / "doctor.py", TOOLS / "mezmo_governance_cli.py"):
            for node in ast.walk(ast.parse(source.read_text())):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "line":
                    found |= {keyword.arg for keyword in node.keywords if keyword.arg}
        return found

    @staticmethod
    def reporters() -> list:
        found = [cli.doctor.Report]
        pending = [cli.doctor.Report]
        while pending:
            for child in pending.pop().__subclasses__():
                found.append(child)
                pending.append(child)
        return found

    def test_every_reporter_takes_every_line_keyword(self) -> None:
        keywords = self.keywords()
        self.assertTrue({"stops", "stopped"} <= keywords, keywords)
        reporters = self.reporters()
        self.assertIn(cli.Quiet, reporters)
        values = {"stops": False, "stopped": True, "fix": "a fix"}
        for reporter in reporters:
            for keyword in sorted(keywords):
                with self.subTest(reporter=reporter.__name__, keyword=keyword):
                    report = reporter()
                    with mock.patch("builtins.print"):
                        report.line("FAIL", "subject", "detail", **{keyword: values.get(keyword, "")})
                    self.assertTrue(report.failed)


class LiveSmokeTests(CliTestCase):
    """smoke --live, pointed at a mock port in place of Mezmo."""

    def setUp(self) -> None:
        super().setUp()
        # The mock denies Codex's shell tool and holds Claude Code's for approval.
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler(["codex:Bash", "Shell"], ["claude_code:Bash"]))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.env["MEZMO_GOVERNANCE_URL"] = f"http://127.0.0.1:{server.server_port}{mock_governance.PATH}"
        self.env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"] = "1"
        self.env["MEZMO_GOVERNANCE_POLL_INTERVAL_SECONDS"] = "1"

    def test_each_call_is_reported_as_the_policy_decided(self) -> None:
        self.cli("install", "claude-code", "codex")
        result = self.cli("smoke", "--live")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("live  claude-code: Bash pending approval (", result.stdout)
        self.assertIn("live  codex: Bash denied: mock policy: codex:Bash is denied (", result.stdout)
        # Neither sends a read-only tool, so each gets the shell call only.
        self.assertNotIn("apply_patch", result.stdout)
        self.assertNotIn("claude-code: Read", result.stdout)
        self.assertNotIn("mock  Mezmo stand-in", result.stdout)
        self.assertNotIn("FAIL", result.stdout)
        # The smoke calls stay out of the user's audit log.
        self.assertFalse((self.tmp / "home/.mezmo").exists())

    def test_windsurf_sends_a_command_and_a_file_read(self) -> None:
        # A Windsurf event names its action, so the read call is a pre_read_code event, not a renamed tool.
        self.cli("install", "windsurf")
        result = self.cli("smoke", "--live", "windsurf")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("live  windsurf: run_command allowed (", result.stdout)
        self.assertIn("live  windsurf: read_code allowed (", result.stdout)

    def test_antigravity_sends_a_command_and_a_file_read(self) -> None:
        # An Antigravity event holds the tool in toolCall, so the read call renames toolCall.name.
        self.cli("install", "antigravity")
        result = self.cli("smoke", "--live", "antigravity")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("live  antigravity: run_command allowed (", result.stdout)
        self.assertIn("live  antigravity: view_file allowed (", result.stdout)

    def test_opencode_gets_its_opencode_json_options(self) -> None:
        # OpenCode passes the plugin its options, with {file:...} read; the shell's variables lose to them.
        self.cli("install", "opencode")
        key = self.tmp / "xdg/mezmo/governance-key"
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text("from-the-key-file\n")
        path = self.tmp / "xdg/opencode/opencode.json"
        config = json.loads(path.read_text())
        config["plugins"][0]["options"]["MEZMO_GOVERNANCE_URL"] = self.env["MEZMO_GOVERNANCE_URL"]
        path.write_text(json.dumps(config))
        result = self.cli("smoke", "--live", "opencode", MEZMO_GOVERNANCE_URL=doctor_unreachable())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("live  opencode: shell allowed (", result.stdout)
        self.assertIn("live  opencode: read allowed (", result.stdout)
        # The mock smoke still sends the plugin to its own mock, never to the URL in opencode.json.
        config["plugins"][0]["options"]["MEZMO_GOVERNANCE_URL"] = doctor_unreachable()
        path.write_text(json.dumps(config))
        result = self.cli("smoke", "opencode")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_call_that_reaches_no_decision_exits_1(self) -> None:
        self.cli("install", "codex")
        result = self.cli("smoke", "--live", MEZMO_GOVERNANCE_URL=doctor_unreachable())
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL  codex: Bash reached no decision: ", result.stdout)
        self.assertIn("unavailable", result.stdout)

    def test_url_and_token_are_required(self) -> None:
        self.cli("install", "codex")
        for name in ("MEZMO_GOVERNANCE_URL", "MEZMO_GOVERNANCE_TOKEN"):
            with self.subTest(name=name):
                result = self.cli("smoke", "--live", **{name: ""})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"FAIL  smoke --live: set {name}", result.stdout)
                self.assertNotIn("live  codex", result.stdout)

    def test_a_held_call_waits_15_seconds_unless_the_user_set_a_limit(self) -> None:
        import mezmo_governance_cli as cli

        scratch = self.tmp / "scratch"
        base = {"MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize", "MEZMO_GOVERNANCE_TOKEN": CANARY,
                "MEZMO_GOVERNANCE_AUDIT_LOG": "/somewhere/audit.jsonl",
                "MEZMO_LEDGER_URL": "https://ledger.example.test/v1/audit/events"}
        for limit, want in (("", "15"), ("40", "40")):
            with self.subTest(limit=limit), mock.patch.dict(os.environ, {**base, "MEZMO_GOVERNANCE_TIMEOUT_SECONDS": limit}):
                env = cli.live_env(scratch)
                self.assertEqual(env["MEZMO_GOVERNANCE_TIMEOUT_SECONDS"], want)
                self.assertEqual(env["MEZMO_GOVERNANCE_AUDIT_LOG"], str(scratch / "audit.jsonl"))
                self.assertEqual(env["MEZMO_GOVERNANCE_TOKEN"], CANARY)
                # A live smoke asks Mezmo for a decision; it records nothing in the ledger: the user's ledger settings
                # are replaced by a retry file in the scratch folder.
                self.assertEqual({name: value for name, value in env.items() if name.startswith("MEZMO_LEDGER_")}, cli.smoke_ledger(scratch))
                # The Claude Code and Codex hooks get a stand-in home: governance on for the same URL, the ledger off.
                self.assertEqual(env["MEZMO_MCP_URL"], "https://mcp.example.test/mcp")
                self.assertEqual(env["HOME"], str(scratch / "home"))
                config = json.loads((scratch / "home/.mezmo/config.json").read_text())
                self.assertEqual((config["governance"], config["ledger"]), (True, False))
                self.assertIn('url = "https://mcp.example.test/mcp"', (scratch / "home/.codex/config.toml").read_text())

    def test_a_url_setup_could_not_derive_is_refused(self) -> None:
        import mezmo_governance_cli as cli

        for url in ("https://example.test/governance/workflow/authorize", "https://api.example.test/v1/authorize"):
            with self.subTest(url=url), mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": url, "MEZMO_GOVERNANCE_TOKEN": CANARY}):
                with self.assertRaises(cli.Failure) as raised:
                    cli.live_env(self.tmp / "scratch")
                self.assertIn("only follow a URL Mezmo setup derives", str(raised.exception))
        # Checking only other agents, a URL they accept is fine, and no stand-in home is made.
        url = "https://api.mezmo.com/governance/workflow/authorize?response_type=poll"
        with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": url, "MEZMO_GOVERNANCE_TOKEN": CANARY}):
            env = cli.live_env(self.tmp / "scratch", ["cursor"])
            self.assertEqual(env["MEZMO_GOVERNANCE_URL"], url)
            self.assertFalse((self.tmp / "scratch" / "home").exists())
            for names in (["cursor", "codex"], ["claude-code"], None):
                with self.subTest(names=names), self.assertRaises(cli.Failure):
                    cli.live_env(self.tmp / "scratch", names)


    def test_a_live_deny_sends_the_codex_ledger_nowhere_real(self) -> None:
        # The real Codex hook under live_env, against the denying mock. A spy notes each URL the ledger posts to.
        import mezmo_governance_cli as cli

        log = self.tmp / "ledger-urls.txt"
        spy = (
            "import sys; sys.path.insert(0, sys.argv[1]); import mezmo_ledger_hook as ledger\n"
            "real = ledger.post_ledger_events\n"
            "def spy(**kwargs):\n"
            "    open(sys.argv[2], 'a').write(kwargs['url'] + '\\n')\n"
            "    return real(**kwargs)\n"
            "ledger.post_ledger_events = spy\n"
            "import mezmo_governance_hook\n"
            "sys.exit(mezmo_governance_hook.main())\n"
        )
        event = {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_use_id": "c1", "tool_name": "Bash",
                 "tool_input": {"command": "ls"}}
        user = {**self.env, "MEZMO_LEDGER_URL": "https://ledger.example.invalid/v1/audit/events"}
        with mock.patch.dict(os.environ, user, clear=True):
            env = cli.live_env(self.tmp / "scratch")
        result = subprocess.run([sys.executable, "-c", spy, str(REPO / "codex"), str(log)], input=json.dumps(event), env=env,
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertIn("mock policy: codex:Bash is denied", result.stdout, result.stderr)
        # The stand-in home has the ledger off, so nothing is posted anywhere.
        self.assertFalse(log.exists())
        self.assertFalse((self.tmp / "home/.mezmo").exists())


def doctor_unreachable() -> str:
    # Nothing listens on port 9.
    return "http://127.0.0.1:9/governance/workflow/authorize"


class KeyTests(CliTestCase):
    def test_the_key_is_in_no_file_and_no_output(self) -> None:
        # self.cli asserts the canary is in no output.
        for args in (("install", "--all"), ("agents",), ("doctor",), ("smoke",), ("uninstall", "--all")):
            self.cli(*args)
            leaked = [name for name, content in self.files().items() if CANARY.encode() in content]
            self.assertEqual(leaked, [], args)

    def test_setup_json_masks_what_its_child_prints(self) -> None:
        # Under --json the setup's output goes on to stderr, which the agent reads: a FAIL that quotes
        # the shell's token or the key file's key shows neither (sd:13537).
        fake = self.tmp / "fake-repo"
        (fake / "codex").mkdir(parents=True)
        (fake / "codex" / "mezmo_setup.py").write_text(
            "import os, sys\n"
            "key = open(sys.argv[sys.argv.index('--key-file') + 1]).read().strip()\n"
            "print('ok    read the key file')\n"
            "print(f\"FAIL  Mezmo refused Token {key} and {os.environ['MEZMO_GOVERNANCE_TOKEN']}\")\n"
            "sys.stdout.write('a prompt with no newline: ')\n"
            "sys.exit(1)\n"
        )
        key_file = self.tmp / "pat"
        key_file.write_text(FILE_KEY + "\n")
        script = (
            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1])\n"
            "import mezmo_governance_cli as cli\n"
            "cli.REPO = Path(sys.argv[2])\n"
            "sys.exit(cli.main(['setup', 'codex', '--key-file', sys.argv[3], '--json']))\n"
        )
        result = subprocess.run([sys.executable, "-c", script, str(TOOLS), str(fake), str(key_file)],
                                env=self.env, capture_output=True, text=True, timeout=60, check=False)
        said = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, said)
        self.assertNotIn(FILE_KEY, said)
        self.assertNotIn(CANARY, said)
        self.assertIn("FAIL  Mezmo refused Token *** and ***", result.stderr)
        self.assertIn("a prompt with no newline: ", result.stderr)
        self.assertIn("Mezmo refused Token *** and ***", json.loads(result.stdout)["failed"])

    def test_a_file_key_in_opencode_options_is_masked_from_every_line(self) -> None:
        # smoke reads each {file:...} in opencode.json as OpenCode does; a plugin's reply that echoes
        # that key must not show it (sd:13537).
        key = self.tmp / "xdg/mezmo/governance-key"
        key.parent.mkdir(parents=True)
        key.write_text(FILE_KEY + "\n")
        self.write({"xdg/opencode/opencode.json": {"plugins": [{"package": "/x/mezmo-governance", "options": {
            "MEZMO_GOVERNANCE_TOKEN": f"{{file:{key}}}"}}]}})
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.tmp / "xdg")}):
            options = cli.plugin_options("opencode", {}, True)
        self.assertEqual(options["MEZMO_GOVERNANCE_TOKEN"], FILE_KEY)
        self.assertEqual(cli.setup_output.one_line(f"denied: Token {FILE_KEY}"), "denied: Token ***")


def flat(tool: dict, recourse: str, namespace: dict = None) -> dict:
    """A rule as the policy API returns it."""
    definition = {"recourse": recourse, "tool": tool, **({"namespace": namespace} if namespace else {})}
    return mock_governance.compiled(definition)


class RuntimeNameTests(unittest.TestCase):
    def test_a_runtime_name_matches_in_snake_case_or_as_the_folder_name(self) -> None:
        policies = [{"policy_id": "p1"}, {"policy_id": "p2"}]
        other = {"name": "other", "runtime_name": "codex", "policy_id": "p2"}
        for runtime in ("claude_code", "claude-code"):
            with self.subTest(runtime=runtime):
                record = {"name": "mine", "runtime_name": runtime, "policy_id": "p1"}
                self.assertEqual(cli.assigned("claude-code", [record, other], policies, None), ([policies[0]], ""))
        self.assertEqual(cli.assigned("claude-code", [other], policies, None),
                         ([], "no Mezmo agent has Runtime Name claude_code; pass --agent <name or agent_id>"))


class ServerTextTests(unittest.TestCase):
    """Server and hook text in a printed line: masked before any cut, safe before print (sd:13537)."""

    def test_a_failed_apply_prints_its_failure_safe(self) -> None:
        record = {"agent_id": "a1", "name": "a", "runtime_name": "claude-code", "policy_id": "p1"}
        policy = {"policy_id": "p1", "name": "p", "rules": []}
        failure = cli.Failure(f"write the draft: Mezmo said {HEX_KEY}\nok    forged\x1b[2J")
        out = io.StringIO()
        with mock.patch.object(cli, "write_rules", side_effect=failure), contextlib.redirect_stdout(out):
            code = cli.policy_apply("https://example.test/v3/governance", "k" * 12, [record], [policy], record,
                                    ["claude-code"], True)
        self.assertEqual(code, 1)
        self.assertNotIn(HEX_KEY, out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\nok    forged", out.getvalue())
        self.assertIn("FAIL  p: write the draft: Mezmo said ****\\nok    forged\\x1b[2J", out.getvalue())

    def test_a_hook_reply_is_masked_before_its_cut(self) -> None:
        # The cut at 200 characters would leave a kept key's prefix that the line's mask no longer matches.
        key = "cut-key-8e41b07a5c93"
        cli.setup_output.keep_secret(key)
        said = "x" * 190 + key
        for text, want in ((cli.DENIED + said, "denied"), (said, "error")):
            with self.subTest(want=want):
                outcome, detail = cli.live_outcome(subprocess.CompletedProcess([], 2, text, ""))
                self.assertEqual(outcome, want)
                self.assertNotIn(key[:6], cli.setup_output.mask(detail))
                self.assertTrue(detail.endswith("***"), detail)
        self.assertEqual(cli.hook_detail(said), "x" * 190 + "***")


class StarterDraftInterruptTests(unittest.TestCase):
    """policy apply's starter-rule draft: Ctrl-C before it holds the rules deletes the draft (sd:12994)."""

    def run_write(self, fail_on: str) -> list:
        calls: list = []
        draft = {"draft_id": "d1", "base_revision_id": "r1", "name": "p", "rules": [], "description": "d",
                 "default_action": {"recourse": "deny"}, "hitl_approval_channels": []}

        def api(what: str, key: str, method: str, url: str, body: object = None) -> tuple:
            calls.append((method, urlsplit(url).path))
            if method == fail_on:
                raise KeyboardInterrupt
            if method == "POST":
                return 201, {"data": draft}
            if method == "PUT":
                draft.update(body)  # the reply shows the written draft: no read-back
            return 200, {"data": draft}
        policy = {"policy_id": "p1", "revision_id": "r1", "name": "p", "rules": []}
        with mock.patch.object(cli, "api", api), self.assertRaises(KeyboardInterrupt):
            cli.write_rules("https://example.test/v3/governance", "k" * 12, policy, [], "SHOW")
        return calls

    def test_ctrl_c_during_the_write_deletes_the_draft_and_goes_on(self) -> None:
        calls = self.run_write("PUT")
        self.assertEqual(calls[-1], ("DELETE", "/v3/governance/policy/p1/draft/d1"))

class SyncTests(CliTestCase):
    """sync, which runs each plugin's own mezmo_inventory.py."""

    def test_it_runs_the_agents_inventory_and_says_what_it_printed(self) -> None:
        governance = mock_governance.governance_state()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], governance))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        env = {"MEZMO_GOVERNANCE_URL": f"http://127.0.0.1:{server.server_port}{mock_governance.PATH}",
               "MEZMO_GOVERNANCE_TOKEN": "cursor-token", "MEZMO_INVENTORY_SYNC": ""}
        config = Path(self.env["HOME"]) / ".cursor" / "mcp.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"mcpServers": {"local": {"command": "/no/such/program"}}}), encoding="utf-8")
        refused = self.cli("sync", "cursor", "--json", **env)
        self.assertEqual(refused.returncode, 1, refused.stderr)
        stop = json.loads(refused.stdout)
        self.assertIn("HTTP 404", stop["failed"])
        self.assertTrue(stop["nextStep"].endswith("mezmo-governance sync cursor"), stop["nextStep"])
        self.assertEqual(self.cli("register", "cursor", **env).returncode, 0)
        done = self.cli("sync", "cursor", **env)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Mezmo has this agent's MCP servers", done.stdout)
        self.assertIn("local: stdio, couldn't be started", done.stdout)

    def test_register_syncs_once_and_the_first_session_does_not_repeat_it(self) -> None:
        calls: list = []

        class Handler(mock_governance.make_handler([], [], mock_governance.governance_state())):  # type: ignore[misc]
            def do_POST(self) -> None:  # noqa: N802
                if self.path.endswith("/inventory"):
                    calls.append(self.path)
                super().do_POST()

        for file in ("home/.cursor/mcp.json", "gemini/.gemini/settings.json", "copilot/mcp-config.json", "factory/.factory/mcp.json",
                     "home/.codeium/windsurf/mcp_config.json", "home/.gemini/config/mcp_config.json", "goose/config/config.yaml"):
            path = self.tmp / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("extensions:\n  local:\n    type: stdio\n    enabled: true\n    cmd: /no/such/program\n" if path.suffix == ".yaml"
                            else json.dumps({"mcpServers": {"local": {"command": "/no/such/program"}}}), encoding="utf-8")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        env = {"MEZMO_GOVERNANCE_URL": f"http://127.0.0.1:{server.server_port}{mock_governance.PATH}", "MEZMO_INVENTORY_SYNC": ""}
        for name in cli.AGENTS:
            if name in ("claude-code", "codex"):
                continue
            with self.subTest(name=name):
                calls.clear()
                one = {**env, "MEZMO_GOVERNANCE_TOKEN": f"{name}-token"}
                result = self.cli("register", name, "--json", **one)
                self.assertEqual((result.returncode, json.loads(result.stdout)["ok"]), (0, True), result.stderr)
                script = REPO / name / "mezmo_inventory.py"
                self.assertEqual(len(calls), int(script.is_file()))
                self.assertEqual("Mezmo has this agent's MCP servers" in result.stderr, script.is_file())
                if script.is_file():
                    subprocess.run([sys.executable, str(script), name, "--run", "--cwd", str(self.tmp)], env={**self.env, **one},
                                   timeout=60, check=True)
                    self.assertEqual(len(calls), 1)

    def test_an_agent_with_no_command_for_it_is_refused(self) -> None:
        for words, said in ((["claude-code"], "type /mezmo:sync"), (["pi"], "when a session starts"),
                            (["opencode"], "when a session starts"), (["mastra"], "see mastra/README.md"),
                            ([], "name one agent"), (["cursor", "goose"], "name one agent"), (["cursor", "--all"], "unknown option")):
            with self.subTest(words=words):
                result = self.cli("sync", *words)
                self.assertEqual(result.returncode, 2)
                self.assertIn(said, result.stderr)


class RegisterTests(CliTestCase):
    """register, for every plugin whose own setup does not register its agent."""

    def setUp(self) -> None:
        super().setUp()
        self.governance = mock_governance.governance_state()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], self.governance))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.env["MEZMO_GOVERNANCE_URL"] = f"http://127.0.0.1:{server.server_port}{mock_governance.PATH}"

    def register(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        result = self.cli("register", *args, **env)
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        return result

    def registered(self) -> list:
        return [agent for agent in self.governance["agents"] if agent.get("instance_id")]

    def test_every_other_agent_registers_with_its_own_runtime_name(self) -> None:
        names = [name for name in cli.AGENTS if name not in ("claude-code", "codex")]
        for name in names:
            result = self.register(name, MEZMO_GOVERNANCE_TOKEN=f"{name}-token")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("registered the agent", result.stdout)
        for name in cli.SDK_RUNTIMES:
            result = self.register(name, "--name", f"{name}-app", MEZMO_GOVERNANCE_TOKEN=f"{name}-token")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        found = self.registered()
        self.assertEqual([agent["runtime_name"] for agent in found],
                         [cli.AGENTS[name].namespace for name in names] + [runtime for _, runtime in cli.SDK_RUNTIMES.values()])
        self.assertEqual(len({agent["instance_id"] for agent in found}), len(names) + len(cli.SDK_RUNTIMES))
        for agent in found:
            self.assertEqual(uuid.UUID(agent["instance_id"]).version, 5)
        self.assertTrue(found[0]["name"].startswith("Cursor for "), found[0]["name"])
        self.assertTrue(found[len(names)]["name"].startswith("langchain-app for "), found[len(names)]["name"])
        self.assertEqual({agent["user_id"] for agent in found}, {mock_governance.USER_ID})

    def test_the_library_runtime_names_are_what_their_clients_send(self) -> None:
        clients = {"langchain": "mezmo_governance/client.py", "openai-agents": "mezmo_governance_openai_agents/client.py",
                   "claude-agent-sdk": "typescript/client.ts", "mastra": "client.ts", "strands": "mezmo_strands/client.py"}
        self.assertEqual(set(clients), set(cli.SDK_RUNTIMES))
        for name, client in clients.items():
            with self.subTest(name=name):
                self.assertIn(f'AGENT = "{cli.SDK_RUNTIMES[name][1]}"', (REPO / name / client).read_text(encoding="utf-8"))

    def test_a_rerun_finds_the_same_agent(self) -> None:
        self.assertEqual(self.register("cursor").returncode, 0)
        result = self.register("cursor")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("already registered for this personal access token", result.stdout)
        self.assertEqual(len(self.registered()), 1)

    def test_another_agents_token_is_refused_though_this_agent_exists(self) -> None:
        # The test call passes, under Goose's policy: exiting 0 would leave Cursor governed by it.
        self.assertEqual(self.register("cursor", MEZMO_GOVERNANCE_TOKEN="cursor-token").returncode, 0)
        self.assertEqual(self.register("goose", MEZMO_GOVERNANCE_TOKEN="goose-token").returncode, 0)
        result = self.register("cursor", "--json", MEZMO_GOVERNANCE_TOKEN="goose-token")
        self.assertEqual(result.returncode, 1, result.stdout)
        stop = json.loads(result.stdout)
        self.assertIn("already runs another agent, Goose for ", stop["failed"])
        self.assertIn("cursor's own personal access token", stop["needs"])
        self.assertTrue(stop["nextStep"].endswith("mezmo-governance register cursor"), stop["nextStep"])
        self.assertEqual(self.register("cursor", MEZMO_GOVERNANCE_TOKEN="cursor-token").returncode, 0)

    def test_a_conflict_it_cannot_settle_is_unresolved_not_ok(self) -> None:
        self.assertEqual(self.register("cursor").returncode, 0)
        other = {"decision_id": "another call", "agent": {"instance_id": self.registered()[0]["instance_id"]}}
        for answer, why in (((403, {"code": "EACCESS"}), "HTTP 403"), ((500, {}), "HTTP 500"), ((200, {"data": None}), "doesn't show"),
                            ((200, {"data": []}), "doesn't show"), ((200, {"data": [other, None]}), "doesn't show")):
            with self.subTest(answer=answer):
                self.governance["raw"][("GET", mock_governance.API + "/workflow")] = answer
                result = self.register("cursor")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("unresolved", result.stdout)
                self.assertIn(why, result.stdout)
                self.assertIn("workflow:read", result.stdout)
                self.assertNotIn("ok    cursor", result.stdout)

    def test_two_apps_on_one_library_are_two_agents_and_one_name_is_one(self) -> None:
        for args in (("langchain", "--name", "billing"), ("langchain", "--name=support"), ("mastra", "--name", "billing"),
                     ("langchain", "--name", "Billing")):
            token = " ".join(args).replace("=", " ").lower().replace(" ", "-")
            self.assertEqual(self.register(*args, MEZMO_GOVERNANCE_TOKEN=token).returncode, 0, args)
        self.assertEqual(len({agent["instance_id"] for agent in self.registered()}), 3)
        self.assertEqual(len(self.registered()), 3)

    def test_no_default_policy_names_this_agent_to_the_admin(self) -> None:
        self.governance["raw"][("POST", mock_governance.API + "/agent")] = (409, {"code": "ENODEFAULTPOLICY"})
        result = self.register("cursor")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no default policy", result.stdout)
        self.assertRegex(result.stdout, r"'Cursor for .*' \(instance id [0-9a-f-]{36};")
        self.assertIn("then run register again", result.stdout)
        self.assertIn("I'll run register again after", result.stdout)
        self.assertNotIn("run setup again", result.stdout)

    def test_missing_settings_send_nothing(self) -> None:
        for env in ({"MEZMO_GOVERNANCE_URL": ""}, {"MEZMO_GOVERNANCE_TOKEN": ""}, {"MEZMO_GOVERNANCE_TOKEN": "two words"}):
            with self.subTest(env=env):
                self.assertEqual(self.register("cursor", **env).returncode, 1)
        self.assertEqual(self.governance["calls"], [])

    def test_wrong_words_are_usage_errors(self) -> None:
        for args, text in (((), "name one agent"), (("cursor", "goose"), "name one agent"), (("claude-code",), "own setup"),
                           (("codex",), "own setup"), (("langchain",), "--name"), (("nope",), "unknown agent"),
                           (("langchain", "--name"), "needs a value"),
                           (("cursor", "--name", "x"), "is for a library's app"),
                           (("langchain", "--name", "--dry-run"), "does not start with -"),
                           (("langchain", "--name=-x"), "does not start with -"), (("cursor", "--all"), "unknown option")):
            with self.subTest(args=args):
                result = self.register(*args)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(text, result.stderr)
        self.assertEqual(self.governance["calls"], [])


class PolicyTests(CliTestCase):
    """policy show and apply against the mock's in-memory agent and policy."""

    def setUp(self) -> None:
        super().setUp()
        self.governance = mock_governance.governance_state()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_governance.make_handler([], [], self.governance))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}/v3/governance"
        self.env["MEZMO_GOVERNANCE_ADMIN_KEY"] = ADMIN
        (self.mock_policy,) = self.governance["policies"]
        (self.seeded,) = self.mock_policy["rules"]

    def policy(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        result = self.cli("policy", *args, "--url", self.base, stdin="", **env)
        self.assertNotIn(ADMIN, result.stdout + result.stderr)
        return result

    def register(self, *runtimes: str) -> None:
        for runtime in runtimes:
            self.governance["agents"].append(
                {"agent_id": mock_governance.object_id(), "name": f"{runtime} on example.test", "runtime_name": runtime,
                 "policy_id": self.mock_policy["policy_id"]}
            )

    def writes(self) -> list:
        return [(method, path) for method, path, _, _ in self.governance["calls"] if method != "GET"]

    def accept(self) -> None:
        """Accept each open draft, as a person does in Mezmo: policy apply stops before this step."""
        for policy in self.governance["policies"]:
            if policy["draft"]:
                self.call("PATCH", f"/policy/{policy['policy_id']}", {"draft_id": policy["draft"]})

    def test_show_prints_server_text_with_keys_and_control_characters_hidden(self) -> None:
        # Names, messages and ids come from the server: a key-shaped run there is hidden, and a line
        # break or escape cannot forge a line or move the cursor (sd:13537).
        self.cli("install", "claude-code")
        forged = f"{HEX_KEY}\nok    forged\x1b[2J"
        self.governance["agents"].append({"agent_id": mock_governance.object_id(), "name": f"agent {forged}",
                                          "runtime_name": "claude-code", "policy_id": self.mock_policy["policy_id"]})
        self.mock_policy["name"] = f"policy {forged}"
        self.mock_policy["default_action"] = {**self.mock_policy["default_action"], "error_message": f"held {forged}"}
        rule = flat({"op": "eq", "value": f"tool {forged}"}, "deny", {"op": "eq", "value": f"space {forged}"})
        rule["definition"]["error_message"] = f"denied {forged}"
        self.policy_rules([rule])
        result = self.policy("show")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(HEX_KEY, result.stdout)
        self.assertNotIn("\x1b", result.stdout)
        self.assertNotIn("\nok    forged", result.stdout)
        self.assertIn("  rule     deny space ****\\nok    forged\\x1b[2J tool eq tool ****", result.stdout)

    def test_show_prints_agents_rules_default_and_coverage(self) -> None:
        self.cli("install", "claude-code", "codex")
        result = self.policy("show")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        policy_id = self.mock_policy["policy_id"]
        self.assertIn(f"agent   Claude Code on example.test  runtime claude_code  policy {policy_id}", result.stdout)
        self.assertIn(f"policy  Mock policy ({policy_id})", result.stdout)
        self.assertIn(f"  rule     allow doctor tool eq probe: - (rule_id {self.seeded['rule_id']})", result.stdout)
        self.assertIn("  default  approval_required: No rule in this policy covers this request.", result.stdout)
        # Claude Code sends no read-only tool, so only its shell tool needs a rule.
        self.assertIn("cover   claude-code in Mock policy: shell Bash not covered\n", result.stdout)
        # Mezmo has one agent, so every installed agent, which sends its token, gets its policy.
        self.assertIn("cover   codex in Mock policy: shell Bash not covered\n", result.stdout)
        self.assertNotIn("cursor", result.stdout)
        self.assertEqual(self.writes(), [])

    def test_a_rule_covers_by_tool_eq_or_in_with_no_or_the_agents_namespace(self) -> None:
        self.cli("install", "claude-code")
        cases = (
            (flat({"op": "in", "value": ["Bash", "Shell"]}, "deny"), "shell Bash covered (deny"),
            (flat({"op": "eq", "value": "Bash"}, "deny", {"op": "eq", "value": "claude_code"}), "shell Bash covered (deny"),
            (flat({"op": "eq", "value": "Bash"}, "deny", {"op": "in", "value": ["codex", "claude_code"]}), "shell Bash covered (deny"),
            (flat({"op": "eq", "value": "Bash"}, "deny", {"op": "eq", "value": "codex"}), "shell Bash not covered"),
            (flat({"op": "neq", "value": "Read"}, "deny"), "shell Bash covered (deny"),
            (flat({"op": "nin", "value": ["Read"]}, "deny"), "shell Bash covered (deny"),
            (flat({"op": "neq", "value": "Bash"}, "deny"), "shell Bash not covered"),
            (flat({"op": "eq", "value": "Bash"}, "deny", {"op": "neq", "value": "claude_code"}), "shell Bash not covered"),
            (flat({"op": "eq", "value": "Bash"}, "deny", {"op": "nin", "value": ["codex"]}), "shell Bash covered (deny"),
            ({**flat({"op": "eq", "value": "Bash"}, "deny"), "definition": {"recourse": "deny", "tool": {"op": "eq", "value": "Bash"},
              "args": [{"field": "command", "op": "eq", "value": "rm"}]}}, "shell Bash not covered"),
        )
        for rule, want in cases:
            with self.subTest(rule=rule["definition"]):
                self.policy_rules([rule])
                result = self.policy("show")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(want, result.stdout)

    def test_coverage_is_the_most_restrictive_matching_rule(self) -> None:
        # Mezmo decides from every matching rule, deny over approval_required over allow, in no list order.
        self.cli("install", "claude-code")
        allow = flat({"op": "eq", "value": "Bash"}, "allow")
        held = flat({"op": "nin", "value": ["Read"]}, "approval_required")
        deny = flat({"op": "in", "value": ["Bash", "Shell"]}, "deny")
        for rules, want in (([allow, held], f"approval_required, rule_id {held['rule_id']}"), ([allow, held, deny], f"deny, rule_id {deny['rule_id']}")):
            with self.subTest(rules=len(rules)):
                self.policy_rules(rules)
                result = self.policy("show")
                self.assertIn(f"shell Bash covered ({want})", result.stdout)

    def test_coverage_reads_the_recourse_from_the_rule_definition(self) -> None:
        # A rule wrapper need not repeat the recourse: the definition holds it, as a revision's rules do.
        self.cli("install", "claude-code")
        deny = flat({"op": "eq", "value": "Bash"}, "deny")
        del deny["recourse"]
        self.policy_rules([deny])
        result = self.policy("show")
        self.assertIn(f"shell Bash covered (deny, rule_id {deny['rule_id']})", result.stdout)

    def policy_rules(self, rules: list) -> None:
        self.mock_policy["rules"] = [self.seeded, *rules]

    def test_apply_without_yes_prints_the_plan_and_changes_nothing(self) -> None:
        self.cli("install", "claude-code", "cursor", "copilot")
        self.register("cursor", "copilot")
        before = json.dumps(self.governance["policies"])
        result = self.policy("apply")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"policy  Mock policy ({self.mock_policy['policy_id']}) for claude-code, cursor, copilot:", result.stdout)
        self.assertIn(f"  keep     allow doctor tool eq probe: - (rule_id {self.seeded['rule_id']})", result.stdout)
        for space, tool in (("claude_code", "Bash"), ("cursor", "Shell"), ("copilot", "bash")):
            self.assertIn(f"  would add deny in {space} tool in {tool}: Shell blocked by Mezmo policy", result.stdout)
        self.assertIn("  would add allow in cursor tool in Read: -", result.stdout)
        self.assertIn("  would add allow in copilot tool in view: -", result.stdout)
        self.assertIn("--yes", result.stdout)
        self.assertEqual(json.dumps(self.governance["policies"]), before)
        self.assertEqual(self.writes(), [])

    def test_apply_yes_stops_at_the_draft_and_never_publishes(self) -> None:
        # LOG-25744: an agent may write a draft, never publish one; a person accepts it in Mezmo.
        self.cli("install", "claude-code")
        before = (self.mock_policy["revision_id"], json.dumps(self.mock_policy["rules"]))
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("PATCH", [method for method, _ in self.writes()])
        self.assertEqual((self.mock_policy["revision_id"], json.dumps(self.mock_policy["rules"])), before)
        draft = self.mock_policy["draft"]
        self.assertTrue(draft)
        self.assertIn({"op": "in", "value": ["Bash"]}, [rule["definition"]["tool"] for rule in self.governance["drafts"][draft]["rules"]])
        self.assertIn(f"draft {draft} holds them, unpublished: accept it in Mezmo", result.stdout)
        # A second run stops on the open draft and writes nothing more.
        self.governance["calls"].clear()
        again = self.policy("apply", "--yes")
        self.assertEqual(again.returncode, 1, again.stdout)
        self.assertIn(f"draft {draft} is already open", again.stdout)
        self.assertEqual(self.writes(), [])

    def test_the_publish_flag_accepts_the_draft_apply_writes(self) -> None:
        # MEZMO_EXPERIMENTAL=admin-policy-apply (MEZMOPM-24): apply publishes, as before LOG-25744, for a demo.
        self.cli("install", "claude-code")
        self.env["MEZMO_EXPERIMENTAL"] = "admin-policy-apply"
        # The flag takes its key only from a private file, never from MEZMO_GOVERNANCE_ADMIN_KEY.
        folder = self.tmp / "flag-key"
        folder.mkdir(mode=0o700)
        (folder / "admin").write_text(ADMIN + "\n")
        (folder / "admin").chmod(0o600)
        self.env["MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE"] = str(folder / "admin")
        before = self.mock_policy["revision_id"]
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([method for method, _ in self.writes()], ["POST", "PUT", "PATCH"])
        self.assertIsNone(self.mock_policy["draft"])
        self.assertNotEqual(self.mock_policy["revision_id"], before)
        self.assertIn({"op": "in", "value": ["Bash"]}, [rule["definition"]["tool"] for rule in self.mock_policy["rules"]])
        self.assertIn("accepted [experimental: admin-policy-apply]", result.stdout)
        self.assertNotIn(ADMIN, result.stdout + result.stderr)

    def test_the_publish_flag_never_shows_a_key_a_refusal_echoes(self) -> None:
        # policy_apply prints a write's Failure, which quotes the reply's message: the admin key's mask covers it.
        self.cli("install", "claude-code")
        self.env["MEZMO_EXPERIMENTAL"] = "admin-policy-apply"
        folder = self.tmp / "flag-key"
        folder.mkdir(mode=0o700)
        (folder / "admin").write_text(ADMIN + "\n")
        (folder / "admin").chmod(0o600)
        self.env["MEZMO_EXPERIMENTAL_ADMIN_KEY_FILE"] = str(folder / "admin")
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        for method, path in (("PATCH", root), ("POST", f"{root}/draft")):
            with self.subTest(method=method):
                self.governance["raw"] = {(method, path): (409, {"code": "ECONFLICT", "message": f"bad key {ADMIN}"})}
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("bad key ***", result.stdout)
                self.assertNotIn(ADMIN, result.stdout + result.stderr)

    def test_apply_yes_writes_through_a_draft_and_keeps_every_rule(self) -> None:
        self.cli("install", "claude-code")
        kept = flat({"op": "eq", "value": "Write"}, "approval_required")
        self.policy_rules([kept])
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        draft = self.governance["calls"][3][1].rsplit("/", 1)[1]
        self.assertEqual(self.writes(), [("POST", f"{root}/draft"), ("PUT", f"{root}/draft/{draft}")])
        self.accept()
        self.assertIsNone(self.mock_policy["draft"])
        self.assertEqual(self.mock_policy["description"], "A stand-in for trying policy show and apply")
        rules = self.mock_policy["rules"]
        self.assertEqual([rule["rule_id"] for rule in rules[:2]], [self.seeded["rule_id"], kept["rule_id"]])
        self.assertEqual([rule["definition"] for rule in rules[:2]], [self.seeded["definition"], kept["definition"]])
        self.assertEqual(
            [rule["definition"] for rule in rules[2:]],
            [
                {"recourse": "deny", "tool": {"op": "in", "value": ["Bash"]}, "namespace": {"op": "in", "value": ["claude_code"]},
                 "code": "FORBIDDEN_TOOL", "error_message": "Shell blocked by Mezmo policy"},
            ],
        )
        self.assertIn("  add      deny in claude_code tool in Bash: Shell blocked by Mezmo policy", result.stdout)
        self.assertIn(f"ok    Mock policy: 1 rule added, 2 kept; draft {draft} holds them, unpublished", result.stdout)
        # A second run finds Bash covered and opens no draft.
        self.governance["calls"].clear()
        again = self.policy("apply", "--yes")
        self.assertEqual(again.returncode, 0, again.stdout)
        self.assertIn("nothing to add", again.stdout)
        self.assertEqual(self.writes(), [])

    def test_starter_rules_pair_each_tool_with_only_the_namespaces_that_use_it(self) -> None:
        # One rule of every tool in every namespace would also allow Pi's read in copilot, and Copilot's view in pi.
        self.cli("install", "claude-code", "copilot", "pi")
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.accept()
        deny = {"recourse": "deny", "code": "FORBIDDEN_TOOL", "error_message": "Shell blocked by Mezmo policy"}
        self.assertEqual(
            [rule["definition"] for rule in self.mock_policy["rules"][1:]],
            [
                {**deny, "tool": {"op": "in", "value": ["Bash"]}, "namespace": {"op": "in", "value": ["claude_code"]}},
                {**deny, "tool": {"op": "in", "value": ["bash"]}, "namespace": {"op": "in", "value": ["copilot", "pi"]}},
                {"recourse": "allow", "tool": {"op": "in", "value": ["view"]}, "namespace": {"op": "in", "value": ["copilot"]}},
                {"recourse": "allow", "tool": {"op": "in", "value": ["read"]}, "namespace": {"op": "in", "value": ["pi"]}},
            ],
        )
        show = self.policy("show")
        self.assertNotIn("not covered", show.stdout)

    def test_starter_rules_name_the_agents_namespaces_and_never_allow_codex_edits(self) -> None:
        # Codex's apply_patch writes files, so no allow rule may name it; each rule names only its agents' namespaces.
        self.cli("install", "claude-code", "codex")
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.accept()
        self.assertNotIn("apply_patch", result.stdout)
        self.assertEqual(
            [rule["definition"] for rule in self.mock_policy["rules"][1:]],
            [
                {"recourse": "deny", "tool": {"op": "in", "value": ["Bash"]}, "namespace": {"op": "in", "value": ["claude_code", "codex"]},
                 "code": "FORBIDDEN_TOOL", "error_message": "Shell blocked by Mezmo policy"},
            ],
        )
        self.assertIn("  add      deny in claude_code, codex tool in Bash: Shell blocked by Mezmo policy", result.stdout)
        show = self.policy("show")
        self.assertIn("cover   codex in Mock policy: shell Bash covered (deny", show.stdout)
        self.assertNotIn("apply_patch", show.stdout)
        # The rules cover each tool only in the namespaces they name.
        self.assertNotIn("not covered", show.stdout)

    def test_a_draft_write_keeps_the_approver_and_channels_it_leaves_out(self) -> None:
        # Mezmo's draft PUT keeps an omitted approver_role_id and hitl_approval_channels, and clears an omitted description.
        self.mock_policy.update(approver_role_id="role-1", hitl_approval_channels=["channel-1"])
        root = f"/policy/{self.mock_policy['policy_id']}"
        draft = self.call("POST", f"{root}/draft", {})["data"]
        self.assertEqual((draft["approver_role_id"], draft["hitl_approval_channels"]), ("role-1", ["channel-1"]))
        written = self.call("PUT", f"{root}/draft/{draft['draft_id']}", {"name": "x", "default_action": {"recourse": "deny"}, "rules": []})["data"]
        self.assertEqual((written["approver_role_id"], written["hitl_approval_channels"], written["description"]), ("role-1", ["channel-1"], None))
        self.call("PUT", f"{root}/draft/{draft['draft_id']}", {"name": "x", "default_action": {"recourse": "deny"}, "approver_role_id": "role-2"})
        self.call("PATCH", root, {"draft_id": draft["draft_id"]})
        self.assertEqual((self.mock_policy["approver_role_id"], self.mock_policy["hitl_approval_channels"]), ("role-2", ["channel-1"]))

    def test_with_one_mezmo_agent_apply_covers_every_installed_agent(self) -> None:
        # Live setup on 2026-10-16: one Mezmo agent, runtime claude-code, and Codex sends its token.
        self.cli("install", "codex")
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.accept()
        self.assertIn(f"policy  Mock policy ({self.mock_policy['policy_id']}) for codex:", result.stdout)
        tools = [rule["definition"]["tool"]["value"] for rule in self.mock_policy["rules"][1:]]
        self.assertEqual(tools, [["Bash"]])

    def test_with_several_mezmo_agents_runtime_name_picks_unless_agent_is_given(self) -> None:
        self.cli("install", "codex")
        other = {**json.loads(json.dumps(self.mock_policy)), "policy_id": mock_governance.object_id(), "name": "Other policy"}
        self.governance["policies"].append(other)
        self.governance["agents"].append({"agent_id": mock_governance.object_id(), "name": "Cursor on example.test",
                                          "runtime_name": "cursor", "policy_id": other["policy_id"]})
        result = self.policy("show")
        self.assertIn("cover   codex: no Mezmo agent has Runtime Name codex; pass --agent", result.stdout)
        result = self.policy("apply")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL  codex: no Mezmo agent has Runtime Name codex; pass --agent", result.stdout)
        claude = self.governance["agents"][0]
        for chosen, policy in ((claude["name"], "Mock policy"), (claude["agent_id"], "Mock policy"), ("Cursor on example.test", "Other policy")):
            with self.subTest(agent=chosen):
                result = self.policy("show", "--agent", chosen)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"cover   codex in {policy}: shell Bash not covered", result.stdout)
        result = self.policy("apply", "--agent", "Cursor on example.test", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIsNone(self.mock_policy["draft"])
        self.accept()
        self.assertEqual(len(other["rules"]), 2)
        self.assertEqual(self.mock_policy["rules"], [self.seeded])
        result = self.policy("show", "--agent", "nobody")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL  policy show: no Mezmo agent has the name or agent_id nobody", result.stdout)
        self.assertEqual(self.cli("policy", "show", "--agent").returncode, 2)

    def test_apply_skips_a_tool_a_rule_already_covers(self) -> None:
        self.cli("install", "claude-code")
        self.policy_rules([flat({"op": "eq", "value": "Bash"}, "allow", {"op": "eq", "value": "claude_code"})])
        result = self.policy("apply")
        self.assertIn("nothing to add", result.stdout)
        self.assertNotIn("would add", result.stdout)

    def test_apply_takes_named_agents_and_refuses_unknown_ones(self) -> None:
        self.register("codex")
        result = self.policy("apply", "codex")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("would add deny in codex tool in Bash", result.stdout)
        self.assertNotIn("would add allow", result.stdout)
        for args in (("apply", "nope"), ("show", "codex"), ("apply", "--force"), ("frob",), ()):
            with self.subTest(args=args):
                result = self.cli("policy", *args)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("Usage: ./mezmo-governance", result.stderr)

    def test_an_open_draft_stops_apply_and_is_left_alone(self) -> None:
        # A run stopped after the draft opened, or after it was written, leaves the draft open.
        self.cli("install", "claude-code")
        for stop in ("POST", "PUT"):
            with self.subTest(stop=stop):
                draft = self.open_draft(write=stop == "PUT")
                self.governance["calls"].clear()
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"draft {draft} is already open on this policy; finish or delete it in Mezmo", result.stdout)
                self.assertEqual(self.writes(), [])
                self.assertEqual(self.mock_policy["draft"], draft)
                self.assertIn(draft, self.policy("show").stdout)
                # Deleting it in Mezmo lets the next run finish.
                self.call("DELETE", f"/policy/{self.mock_policy['policy_id']}/draft/{draft}")
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.accept()
        # The seeded rule plus the Bash deny.
        self.assertEqual(len(self.mock_policy["rules"]), 2)

    def test_mezmo_handing_back_an_existing_draft_stops_apply(self) -> None:
        # The policy read showed no draft, but the draft call returned one (200, not 201).
        self.cli("install", "claude-code")
        draft = self.open_draft()
        self.mock_policy["draft"] = None
        self.governance["calls"].clear()
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"Mezmo handed back draft {draft}, which was already open; finish or delete it in Mezmo", result.stdout)
        self.assertEqual([method for method, _ in self.writes()], ["POST"])
        self.assertIn(draft, self.governance["drafts"])

    def test_a_failed_write_deletes_the_draft(self) -> None:
        self.cli("install", "claude-code")
        for method, step, calls in (("PUT", "write the draft", ["POST", "PUT", "DELETE"]),):
            with self.subTest(method=method):
                self.governance["calls"].clear()
                self.governance["fail"] = {method: 400}
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"FAIL  Mock policy: {step}: HTTP 400 EMOCK: mock: {method} set to fail; deleted the draft", result.stdout)
                self.assertEqual([m for m, _ in self.writes()], calls)
                self.assertEqual(self.mock_policy["rules"], [self.seeded])
                self.assertIsNone(self.mock_policy["draft"])
                self.assertEqual(self.governance["drafts"], {})

    def test_a_write_reply_of_another_shape_deletes_the_draft(self) -> None:
        # A gateway's 200 names the open draft with rules that are no list: a mismatch, never a crash.
        self.cli("install", "claude-code")
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"

        def reply(state: dict) -> None:
            draft = state["policies"][0]["draft"]
            state["raw"][("PUT", f"{root}/draft/{draft}")] = (200, {"data": {"draft_id": draft, "rules": 1}})
        self.governance["on"][("POST", f"{root}/draft")] = reply
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("left unpublished", result.stdout)
        self.assertIn("deleted the draft. The published policy is unchanged", result.stdout)
        self.assertIsNone(self.mock_policy["draft"])

    def test_a_write_answered_200_without_landing_is_never_published(self) -> None:
        # A gateway answers the draft PUT 200 and never forwards it: the draft lacks the starter rules.
        self.cli("install", "claude-code")
        self.governance["fail"] = {"PUT": 200}
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("does not hold the reviewed rules, so it is left unpublished", result.stdout)
        self.assertIn("deleted the draft. The published policy is unchanged", result.stdout)
        self.assertEqual([m for m, _ in self.writes()], ["POST", "PUT", "DELETE"])
        self.assertEqual(self.mock_policy["rules"], [self.seeded])

    def test_a_write_that_landed_behind_an_odd_200_is_confirmed_by_the_read_back(self) -> None:
        self.cli("install", "claude-code")
        self.governance["land"] = {"PUT": 200}
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.accept()
        self.assertEqual(len(self.mock_policy["rules"]), 2)

    def test_a_json_stop_masks_the_admin_key_a_reply_echoes(self) -> None:
        # A server that echoes the Authorization header in its error, the key at the 300-character cut.
        class Echo(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                data = json.dumps({"message": "x" * 240 + "bad " + str(self.headers.get("Authorization"))}).encode()
                self.send_response(500)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/v3/governance"
        for json_flag in (("--json",), ()):
            with self.subTest(json=bool(json_flag)):
                result = self.cli("policy", "show", "--url", url, *json_flag, stdin="")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn(ADMIN[:6], result.stdout + result.stderr)
                if json_flag:
                    self.assertIn("HTTP 500", json.loads(result.stdout)["failed"])

    def test_json_apply_failures_are_one_object(self) -> None:
        # A failed write, and an agent no policy covers, print FAIL lines, not a Failure: --json still
        # gives one object on stdout, with the plan on stderr.
        self.cli("install", "claude-code")
        self.governance["fail"] = {"PUT": 400}
        result = self.policy("apply", "--yes", "--json")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop, = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual((stop["ok"], stop["command"]), (False, "policy apply"))
        self.assertIn("write the draft: HTTP 400", stop["failed"])
        self.assertIn("policy  Mock policy", result.stderr)
        self.governance["fail"] = {}
        self.governance["agents"].clear()
        result = self.policy("apply", "codex", "--json")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        stop, = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertIn("codex", stop["failed"])

    def test_a_delete_is_reported_by_the_read_back_not_the_reply(self) -> None:
        self.cli("install", "claude-code")
        for table, done in (("land", "deleted the draft"), ("fail", "is still open; delete it in Mezmo")):
            with self.subTest(table=table):
                self.governance["calls"].clear()
                self.governance["fail"] = {"PUT": 400}
                self.governance[table]["DELETE"] = 502
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"{done}. The published policy is unchanged", result.stdout)
                self.governance["fail"] = {}
                self.governance["drafts"].clear()
                self.mock_policy["draft"] = None

    def test_a_draft_open_a_gateway_answers_502_is_unknown(self) -> None:
        self.cli("install", "claude-code")
        for table in ("land", "fail"):
            with self.subTest(table=table):
                self.governance[table] = {"POST": 502}
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("open a draft: HTTP 502", result.stdout)
                self.assertIn("its result is unknown", result.stdout)
                self.governance["fail"] = {}
                self.governance["drafts"].clear()
                self.mock_policy["draft"] = None

    def test_apply_writes_only_to_the_policy_of_the_agents_runtime(self) -> None:
        self.cli("install", "claude-code")
        other = {**json.loads(json.dumps(self.mock_policy)), "policy_id": mock_governance.object_id(), "name": "Codex policy"}
        self.governance["policies"].append(other)
        self.governance["agents"].append({"agent_id": mock_governance.object_id(), "name": "Codex", "runtime_name": "codex",
                                          "policy_id": other["policy_id"]})
        before = json.dumps(other)
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.accept()
        self.assertNotIn("Codex policy", result.stdout)
        self.assertEqual(json.dumps(other), before)
        # The seeded rule plus the Bash deny.
        self.assertEqual(len(self.mock_policy["rules"]), 2)

    def test_a_draft_it_cannot_delete_is_named(self) -> None:
        self.cli("install", "claude-code")
        self.governance["fail"] = {"PUT": 400, "DELETE": 500}
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 1, result.stdout)
        (draft,) = self.governance["drafts"]
        self.assertIn(f"draft {draft} is still open; delete it in Mezmo", result.stdout)
        self.assertEqual(self.mock_policy["rules"], [self.seeded])

    def test_a_failed_read_is_a_failure_not_an_empty_policy(self) -> None:
        self.cli("install", "claude-code")
        self.governance["fail"] = {"GET": 500}
        for action in ("show", "apply"):
            with self.subTest(action=action):
                result = self.policy(action)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"FAIL  policy {action}: read agents: HTTP 500", result.stdout)
                self.assertNotIn("not covered", result.stdout)
        result = self.cli("policy", "show", "--url", "http://127.0.0.1:9/v3/governance")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("got no answer", result.stdout)

    def test_every_policy_page_is_read(self) -> None:
        # Mezmo returns at most 50 policies a page.
        for number in range(60):
            self.governance["policies"].append({**self.mock_policy, "policy_id": mock_governance.object_id(), "name": f"extra {number}"})
        result = self.policy("show")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.count("\npolicy  "), 61)
        self.assertIn("extra 59", result.stdout)

    def test_a_page_link_it_cannot_follow_fails(self) -> None:
        import mezmo_governance_cli as cli

        for pages, words in (
            ([{"meta": {"page": {"next": "/v3/governance/policy?limit=50&after=a"}}, "data": [{}]}] * 2,
             "/policy repeats an earlier cursor"),
            ([{"meta": {"page": {"next": "/v3/governance/policy?page=2"}}, "data": [{}]}], "/policy has no usable after"),
            # urlparse raises ValueError on a bracket it cannot close: the list is unknown, not a crash.
            ([{"meta": {"page": {"next": "http://[::1/v3/governance/policy?after=a"}}, "data": [{}]}], "cannot be read"),
            ([{"meta": {"page": {"next": 7}}, "data": [{}]}], "meta.page is malformed"),
            ([{"meta": {"page": {"next": ""}}, "data": [{}]}], "meta.page is malformed"),
            ([{"meta": {"page": []}, "data": [{}]}], "meta.page is malformed"),
            ([{"meta": 1, "data": [{}]}], "meta.page is malformed"),
            ([{"meta": {"page": {"next": None}}, "data": None}], "data is not a list"),
            ([{"data": {"a": 1}}], "data is not a list"),
            ([{}], "data is not a list"),
        ):
            with self.subTest(words=words), mock.patch.object(cli, "api", side_effect=[(200, page) for page in pages]):
                with self.assertRaisesRegex(cli.Failure, words):
                    cli.listed("https://example.test/v3/governance", ADMIN, "/policy", "read policies")

    def test_no_list_is_read_past_listed(self) -> None:
        # as_list turns a malformed page into an empty one; listed checks each page instead.
        source = (REPO / "tools" / "mezmo_governance_cli.py").read_text(encoding="utf-8")
        reads = [
            f"line {node.lineno}" for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "as_list"
            and '"data"' in (ast.get_source_segment(source, node) or "")
        ]
        self.assertEqual(reads, [], "read a Mezmo list with listed()")

    def test_a_page_error_never_names_the_link_or_cursor(self) -> None:
        # A server's next link can carry a signed query, userinfo or fragment, and a cursor is opaque: an
        # error from listed, and the rules wrapper's Refused, name the path only.
        import mezmo_governance_cli as cli

        sig, cursor = "example-sensitive-signature", "example-opaque-cursor"
        for link in (f"https://api.example.test/v3/governance/hitl/channel?sig={sig}",
                     f"https://user:{sig}@api.example.test/v3/governance/hitl/channel",
                     f"/v3/governance/hitl/channel#{sig}",
                     f"/v3/governance/hitl/channel?after={cursor}&sig={sig}"):
            pages = [(200, {"meta": {"page": {"next": link}}, "data": [{}]})] * 2
            for call in ("listed", "wrapper"):
                with self.subTest(link=link, call=call), mock.patch.object(cli, "api", side_effect=pages):
                    if call == "listed":
                        with self.assertRaises(cli.Failure) as caught:
                            cli.listed("https://example.test/v3/governance", ADMIN, "/hitl/channel",
                                       "read approval channels")
                    else:
                        with self.assertRaises(cli.policy_rules.Refused) as caught:
                            cli.rules_http("https://example.test/v3/governance", ADMIN).listed(
                                "/hitl/channel", "read approval channels")
                    text = str(caught.exception)
                    self.assertIn("read approval channels: the next page link for /hitl/channel", text)
                    self.assertNotIn(sig, text)
                    self.assertNotIn(cursor, text)

    def test_a_policy_or_agent_of_another_shape_stops_show_and_apply(self) -> None:
        self.cli("install", "claude-code")
        for kind, change, field in (("policies", {"rules": ["x"]}, "data[0].rules[0]"), ("policies", {"rules": None}, "data[0].rules"),
                                    ("policies", {"default_action": "deny"}, "data[0].default_action"),
                                    ("agents", {"policy_id": ["p"]}, "data[0].policy_id")):
            for action in ("show", "apply"):
                with self.subTest(change=change, action=action):
                    self.setUp()
                    self.cli("install", "claude-code")
                    self.governance[kind][0].update(change)
                    result = self.policy(action, "--yes") if action == "apply" else self.policy(action)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertIn(field, result.stdout)
                    self.assertEqual(self.writes(), [])

    def test_a_draft_reply_without_its_description_keeps_the_policys(self) -> None:
        # Mezmo clears a description the write leaves out: an opened draft whose reply leaves it out is no
        # proof the policy has none, so the write carries the policy's own.
        self.cli("install", "claude-code")
        self.mock_policy["description"] = "Guards the shell"
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"

        def partial(state: dict) -> None:
            (draft,) = state["drafts"].values()
            draft.pop("description")
        self.governance["on"][("POST", f"{root}/draft")] = partial
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        puts = [body for method, _, _, body in self.governance["calls"] if method == "PUT"]
        self.assertEqual(puts[0].get("description"), "Guards the shell")
        self.assertEqual(self.mock_policy["description"], "Guards the shell")

    def test_a_draft_write_error_quoting_the_key_is_masked(self) -> None:
        # policy apply --yes prints a policy's FAIL line in text mode: a server's error text that quotes the
        # key must reach it masked, as it does in a --json stop.
        for method in ("PUT",):
            with self.subTest(method=method):
                self.setUp()
                self.cli("install", "claude-code")
                root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"

                def quoting(state: dict, method: str = method, root: str = root) -> None:
                    (draft_id,) = state["drafts"]
                    path = f"{root}/draft/{draft_id}" if method == "PUT" else root
                    state["raw"][(method, path)] = (400, {"code": "EINVAL", "message": f"bad key {ADMIN}"})
                self.governance["on"][("POST", f"{root}/draft")] = quoting
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("bad key ***", result.stdout)

    def test_text_mode_masks_server_text_in_every_policy_line(self) -> None:
        # policy show and apply print names, rules and stops a server sent: each line is masked in
        # text mode as a --json run masks it on stderr, whatever path printed it.
        self.cli("install", "claude-code")
        self.mock_policy["name"] = f"named {ADMIN}"
        for args in (("show",), ("apply",), ("apply", "--yes")):
            with self.subTest(args=args):
                result = self.policy(*args)
                self.assertIn("named ***", result.stdout)

    def test_a_draft_without_its_description_on_a_later_revision_is_not_written(self) -> None:
        # The list's description is the draft's only when the draft opened on the revision the list read: on a
        # later one, the description may have changed since, so the write would replace it unseen.
        self.cli("install", "claude-code")
        self.mock_policy["description"] = "Guards the shell"
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"

        def later(state: dict) -> None:
            (draft,) = state["drafts"].values()
            draft.pop("description")
            draft["base_revision_id"] = "later-revision"
        self.governance["on"][("POST", f"{root}/draft")] = later
        result = self.policy("apply", "--yes")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual([method for method, _, _, _ in self.governance["calls"] if method == "PUT"], [])
        self.assertIn(f"{root}/draft/", result.stdout)
        self.assertIn("nothing was written", result.stdout)

    def test_a_draft_whose_rules_are_not_a_list_is_deleted_never_written(self) -> None:
        # A draft with no rules list would be written back with the starter rules alone: every kept rule gone.
        self.cli("install", "claude-code")
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        for rules in (None, 1, ["x"]):
            with self.subTest(rules=rules):
                self.governance["calls"].clear()
                self.governance["raw"] = {("POST", f"{root}/draft"): (201, {"data": {"draft_id": "d1", "name": "Mock policy", "rules": rules}})}
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("data.rules", result.stdout)
                self.assertEqual([method for method, _ in self.writes()], ["POST", "DELETE"])

    def test_a_draft_reply_without_its_default_or_name_is_deleted_never_written(self) -> None:
        # The write sends the draft's default action and name: one the reply leaves out is unknown, so a write
        # would replace the policy's unseen.
        self.cli("install", "claude-code")
        root = f"/v3/governance/policy/{self.mock_policy['policy_id']}"
        whole = {"draft_id": "d1", "name": "Mock policy", "rules": [], "default_action": {"recourse": "deny"}}
        for field in ("default_action", "name"):
            with self.subTest(field=field):
                self.governance["calls"].clear()
                draft = {key: value for key, value in whole.items() if key != field}
                self.governance["raw"] = {("POST", f"{root}/draft"): (201, {"data": draft})}
                result = self.policy("apply", "--yes")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(field, result.stdout)
                self.assertEqual([method for method, _ in self.writes()], ["POST", "DELETE"])

    def test_the_admin_key_is_sent_and_never_the_hook_token(self) -> None:
        self.cli("install", "claude-code")
        self.policy("apply", "--yes")
        self.assertEqual({auth for _, _, auth, _ in self.governance["calls"]}, {f"Token {ADMIN}"})
        self.governance["calls"].clear()
        result = self.policy("show", MEZMO_GOVERNANCE_ADMIN_KEY="")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("set MEZMO_GOVERNANCE_ADMIN_KEY", result.stdout)
        self.assertIn("never MEZMO_GOVERNANCE_TOKEN", result.stdout)
        self.assertEqual(self.governance["calls"], [])

    def test_a_rules_file_that_does_not_read_is_yours_to_fix_and_sends_nothing(self) -> None:
        # A bad or missing rules file is fixed on this machine, not by a Mezmo admin, and no request goes out.
        bad = Path(self.tmp) / "rules.json"
        bad.write_text("not json", encoding="utf-8")
        for path in (bad, Path(self.tmp) / "missing.json"):
            result = self.policy("apply", "--rules", str(path), "--json")
            self.assertEqual(result.returncode, 1, result.stdout)
            stop = json.loads(result.stdout)
            self.assertEqual((stop["ok"], stop["command"], stop["who"]), (False, "policy apply", "you"), stop)
            self.assertIn("rules", stop["failed"])
        self.assertEqual(self.governance["calls"], [])

    def test_a_stop_names_what_failed_what_is_needed_and_who_gives_it(self) -> None:
        result = self.policy("show", MEZMO_GOVERNANCE_ADMIN_KEY="")
        self.assertIn("need  MEZMO_GOVERNANCE_ADMIN_KEY set, in a plain terminal", result.stdout)
        self.assertIn("who   a Mezmo account owner or admin", result.stdout)
        self.assertIn("next  read -rs MEZMO_GOVERNANCE_ADMIN_KEY && export MEZMO_GOVERNANCE_ADMIN_KEY && ",
                      result.stdout)
        result = self.policy("show", "--json", MEZMO_GOVERNANCE_ADMIN_KEY="")
        self.assertEqual(result.returncode, 1, result.stdout)
        stop = json.loads(result.stdout)
        self.assertEqual((stop["ok"], stop["command"], stop["who"]), (False, "policy show", "a Mezmo account owner or admin"))
        self.assertIsNone(command_problem(stop["nextStep"]))
        self.assertTrue(stop["userMessage"].endswith("(a Mezmo account owner or admin)."), stop["userMessage"])

    def test_a_terminal_is_asked_for_the_key(self) -> None:
        import mezmo_governance_cli as cli

        with mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_ADMIN_KEY": ""}), mock.patch.object(cli.sys, "stdin") as stdin, \
                mock.patch.object(getpass, "getpass", return_value=" typed-key \n") as asked:
            stdin.isatty.return_value = True
            self.assertEqual(cli.admin_key(), "typed-key")
        self.assertIn("MEZMO_GOVERNANCE_ADMIN_KEY", asked.call_args[0][0])

    def test_the_base_url_comes_from_url_then_the_hook_url_then_the_default(self) -> None:
        import mezmo_governance_cli as cli

        cases = (
            ("https://example.test/v3/governance/", {}, "https://example.test/v3/governance"),
            (None, {"MEZMO_GOVERNANCE_URL": "https://api.example.test/governance/workflow/authorize"}, "https://api.example.test/v3/governance"),
            (None, {"MEZMO_GOVERNANCE_URL": "http://127.0.0.1:8787/governance/workflow/authorize"}, "http://127.0.0.1:8787/v3/governance"),
            (None, {}, "https://api.mezmo.com/v3/governance"),
        )
        for url, env, want in cases:
            with self.subTest(url=url, env=env), mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": "", **env}):
                self.assertEqual(cli.policy_base(url), want)
        for url, env, said in (
            ("http://example.test/v3/governance", {}, "uses http"),
            (None, {"MEZMO_GOVERNANCE_URL": "https://api.example.test/other"}, "pass --url"),
            # sd:12822: a URL urlparse cannot read is a Failure line, not a traceback.
            (None, {"MEZMO_GOVERNANCE_URL": "https://[::1/governance/workflow/authorize"}, "cannot be read"),
            ("https://[::1/v3/governance", {}, "cannot be read"),
            ("https://example.test:99999/v3/governance", {}, "cannot be read"),
        ):
            with self.subTest(url=url, env=env), mock.patch.dict(os.environ, {"MEZMO_GOVERNANCE_URL": "", **env}):
                with self.assertRaisesRegex(cli.Failure, said):
                    cli.policy_base(url)

    def open_draft(self, write: bool = False) -> str:
        root = f"/policy/{self.mock_policy['policy_id']}"
        draft = self.call("POST", f"{root}/draft", {})["data"]["draft_id"]
        if write:
            self.call("PUT", f"{root}/draft/{draft}", {"name": "x", "default_action": {"recourse": "deny"}, "rules": []})
        return draft

    def call(self, method: str, path: str, body: dict = None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        request = Request(self.base + path, data=data, method=method, headers={"Authorization": f"Token {ADMIN}", "Content-Type": "application/json"})
        with build_opener(ProxyHandler({})).open(request, timeout=10) as response:
            raw = response.read()
        return json.loads(raw) if raw else {}


class ManifestTests(unittest.TestCase):
    def test_each_agents_namespace_is_the_one_its_adapter_sends(self) -> None:
        import doctor

        for agent in doctor.AGENTS:
            with self.subTest(agent=agent.readme):
                sources = [
                    *(REPO / agent.readme).glob("mezmo_governance_hook.py"),
                    *(REPO / agent.readme).glob("scripts/governance_hook.py"),
                    *(REPO / agent.readme).glob("**/client.ts"),
                ]
                found = {
                    match.group(1)
                    for path in sources if "node_modules" not in path.parts
                    for match in re.finditer(r'^(?:export const )?AGENT = "([^"]+)"', path.read_text(), re.M)
                }
                self.assertEqual(found, {agent.namespace})

    def test_each_native_plugin_points_at_its_own_adapter_and_hook(self) -> None:
        # marketplace, plugin manifest, hook config, and the example's hook path the plugin swaps out.
        cases = (
            (".factory-plugin/marketplace.json", ".factory-plugin/plugin.json", "droid",
             {'${MEZMO_GOVERNANCE_HOOK:-$HOME/.factory/hooks/mezmo_governance_hook.py}': "${DROID_PLUGIN_ROOT}/mezmo_governance_hook.py",
              "$HOME/.factory/hooks/mezmo_inventory.py": "${DROID_PLUGIN_ROOT}/mezmo_inventory.py"}),
            (".agents/plugins/marketplace.json", ".codex-plugin/plugin.json", "codex",
             {'${MEZMO_GOVERNANCE_HOOK:-$HOME/.codex/hooks/mezmo_governance_hook.py}': "${PLUGIN_ROOT}/mezmo_governance_hook.py",
              "$HOME/.codex/hooks/mezmo_inventory.py": "${PLUGIN_ROOT}/mezmo_inventory.py",
              "$HOME/.codex/hooks/mezmo_ledger_hook.py": "${PLUGIN_ROOT}/mezmo_ledger_hook.py"}),
            (".github/plugin/marketplace.json", "plugin.json", "copilot",
             {'${MEZMO_GOVERNANCE_HOOK:-$HOME/.copilot/hooks/mezmo_governance_hook.py}': "${PLUGIN_ROOT}/mezmo_governance_hook.py",
              r'python3 \"$HOME/.copilot/hooks/mezmo_inventory.py': r'python3 \"${PLUGIN_ROOT}/mezmo_inventory.py',
              "$HOME/.copilot/hooks/mezmo_inventory.py": "$env:PLUGIN_ROOT/mezmo_inventory.py",
              "$HOME/.copilot/hooks/mezmo_governance_hook.py": "$env:PLUGIN_ROOT/mezmo_governance_hook.py"}),
        )
        for marketplace, manifest, adapter, swaps in cases:
            # Codex's plugin does more than governance, so it has the Claude Code plugin's name.
            name = "mezmo" if adapter == "codex" else "mezmo-governance"
            with self.subTest(adapter=adapter):
                market = json.loads((REPO / marketplace).read_text())
                (entry,) = market["plugins"]
                self.assertEqual((market["name"], entry["name"], entry["source"]), ("mezmo", name, f"./{adapter}"))
                root = REPO / entry["source"]
                self.assertEqual(json.loads((root / manifest).read_text())["name"], name)
                self.assertTrue((root / "mezmo_governance_hook.py").is_file())
                text = (root / "hooks.example.json").read_text()
                for old, new in swaps.items():
                    text = text.replace(old, new)
                plugin, example = json.loads((root / "hooks/hooks.json").read_text()), json.loads(text)
                # Droid's hooks.json holds the events at its top level, with no "hooks" key.
                self.assertEqual(plugin.get("hooks", plugin), example.get("hooks", example))


class WrapperTests(CliTestCase):
    def test_it_runs_from_another_folder_and_passes_the_arguments(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        result = subprocess.run(
            ["sh", str(WRAPPER), "install", "nope"], cwd=elsewhere, env=self.env,
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown agent: nope", result.stderr)
        result = subprocess.run(
            [str(WRAPPER), "agents"], cwd=elsewhere, env=self.env, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("claude-code "), result.stdout)

    def test_only_an_old_python_exits_1_with_the_fix(self) -> None:
        # The fallbacks are absolute paths that exist on this machine, so a copy points them elsewhere.
        text = WRAPPER.read_text()
        fallbacks = ("/opt/homebrew/bin/python3", "/usr/local/bin/python3")
        for path in fallbacks:
            self.assertEqual(text.count(path), 1, path)
            text = text.replace(path, str(self.tmp / "missing" / "python3"))
        copy = self.tmp / "wrapper" / "mezmo-governance"
        copy.parent.mkdir()
        copy.write_text(text)
        old = self.tmp / "old-bin"
        old.mkdir()
        (old / "dirname").symlink_to(shutil.which("dirname"))
        # Python 3.8 runs the check and exits 1; anything else it is asked means the wrapper ran it.
        (old / "python3").write_text('#!/bin/sh\n[ "$1" = -c ] && exit 1\necho "ran with 3.8"\n')
        (old / "python3").chmod(0o755)
        result = subprocess.run(
            ["/bin/sh", str(copy), "agents"], env={"PATH": str(old), "HOME": str(self.tmp / "home")},
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "mezmo-governance needs Python 3.9 or later; on macOS run: brew install python\n")

    def test_the_wrapper_is_short_posix_sh_and_executable(self) -> None:
        self.assertTrue(os.access(WRAPPER, os.X_OK))
        self.assertTrue(WRAPPER.read_text().startswith("#!/bin/sh\n"))
        self.assertLessEqual(len(WRAPPER.read_text().splitlines()), 25)
        self.assertEqual(subprocess.run(["sh", "-n", str(WRAPPER)], check=False).returncode, 0)


class RecordingServerCase(CliTestCase):
    """A server that records each request's path and answers 500."""

    def setUp(self) -> None:
        super().setUp()
        self.hits: list = []
        hits = self.hits

        class Record(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hits.append(self.path)
                self.send_response(500)
                self.end_headers()

            do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

            def log_message(self, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Record)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.host = f"127.0.0.1:{server.server_port}"


class UrlSecretTests(RecordingServerCase):
    """Every URL the CLI or the doctor takes: one with a user, password, query or fragment is
    refused before any request, and no output names more of it than its scheme and host."""

    def secret_urls(self, path: str) -> list:
        return [f"http://user:sekrit@{self.host}{path}", f"http://sekrit@{self.host}{path}",
                f"http://{self.host}{path}?key=sekrit", f"http://{self.host}{path}#sekrit",
                f"https://user:sekrit@api.example.test{path}"]

    def assert_refused(self, result: subprocess.CompletedProcess, url: str) -> None:
        said = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, said)
        self.assertNotIn("sekrit", said)
        parts = urlsplit(url)
        self.assertIn(f"{parts.scheme}://{parts.hostname}", said)
        self.assertEqual(self.hits, [])

    def test_a_policy_url_with_a_secret_is_refused_before_any_request(self) -> None:
        rules = self.tmp / "rules.json"
        rules.write_text("{}")
        verbs = (("show",), ("apply", "claude-code", "--yes"), ("apply", "--rules", str(rules)))
        for verb in verbs:
            for url in self.secret_urls("/v3/governance"):
                for json_flag in ((), ("--json",)):
                    with self.subTest(verb=verb, url=url, json=bool(json_flag)):
                        result = self.cli("policy", *verb, "--url", url, *json_flag, stdin="",
                                          MEZMO_GOVERNANCE_ADMIN_KEY=ADMIN)
                        self.assert_refused(result, url)

    def test_a_setup_mcp_url_with_a_secret_is_refused_before_setup_starts(self) -> None:
        # setup codex refuses the URL itself, but a retry or Ctrl-C line built from argv would copy it.
        for url in self.secret_urls("/mcp") + ["https://example.test/mcp?token=example-only"]:
            for form in (("--mcp-url", url), (f"--mcp-url={url}",)):
                for json_flag in ((), ("--json",)):
                    with self.subTest(url=url, form=form[0][:10], json=bool(json_flag)):
                        result = self.cli("setup", "codex", *form, "--keep-key", *json_flag, stdin="")
                        self.assert_refused(result, url)
                        self.assertNotIn("example-only", result.stdout + result.stderr)

    def test_a_url_variable_with_a_secret_is_refused_by_every_verb_that_reads_it(self) -> None:
        # setup codex is not here: it reads no URL variable, only the MCP URL Codex keeps.
        verbs = (("install", "--dry-run", "claude-code"), ("doctor",), ("smoke",), ("policy", "show"))
        paths = {"MEZMO_GOVERNANCE_URL": "/governance/workflow/authorize", "MEZMO_LEDGER_URL": "/v1/audit/events"}
        for name, path in paths.items():
            for url in self.secret_urls(path):
                for verb in verbs:
                    with self.subTest(name=name, url=url, verb=verb):
                        result = self.cli(*verb, stdin="", MEZMO_GOVERNANCE_ADMIN_KEY=ADMIN, **{name: url})
                        self.assert_refused(result, url)
                        self.assertIn(name, result.stdout + result.stderr)

    def test_a_url_variable_never_stops_a_verb_that_reads_none(self) -> None:
        # agents, status and uninstall read no URL: a bad one set for another tool must not stop them.
        verbs = (("agents",), ("status",), ("uninstall", "--dry-run", "claude-code"))
        paths = {"MEZMO_GOVERNANCE_URL": "/governance/workflow/authorize", "MEZMO_LEDGER_URL": "/v1/audit/events"}
        for name, path in paths.items():
            for url in self.secret_urls(path):
                for verb in verbs:
                    with self.subTest(name=name, url=url, verb=verb):
                        result = self.cli(*verb, stdin="", **{name: url})
                        said = result.stdout + result.stderr
                        self.assertEqual(result.returncode, 0, said)
                        self.assertNotIn("sekrit", said)
                        self.assertNotIn("query or fragment", said)
                        self.assertEqual(self.hits, [])

    def test_the_doctor_on_its_own_fails_such_a_url_and_sends_nothing(self) -> None:
        import doctor

        for url in self.secret_urls("/governance/workflow/authorize"):
            with self.subTest(url=url):
                self.assertEqual(doctor.url_problem(url), doctor.URL_SECRET)
                result = subprocess.run([sys.executable, str(TOOLS / "doctor.py")], stdin=subprocess.DEVNULL,
                                        env={**self.env, "MEZMO_GOVERNANCE_URL": url}, cwd=self.tmp,
                                        capture_output=True, text=True, timeout=120, check=False)
                said = [line for line in (result.stdout + result.stderr).splitlines() if "MEZMO_GOVERNANCE_URL" in line]
                self.assertNotIn("sekrit", result.stdout + result.stderr)
                self.assertTrue(any(doctor.URL_SECRET in line for line in said), said)
                self.assertEqual(self.hits, [])
        for url in ("https://api.mezmo.com/v3/governance", f"http://{self.host}/v1/audit/events"):
            with self.subTest(url=url):
                self.assertIsNone(doctor.url_problem(url))



class KeyTextTests(RecordingServerCase):
    """The admin key, the one key the policy commands send: one holding whitespace or a control
    character is refused before any request, and an exception from building a request is printed by
    its type only, since its text can quote the header, key and all."""

    # Each piece is long enough to be a key's: none may reach the output, escaped or whole. No
    # environment holds a NUL, so \\x01 stands for the control characters.
    BAD_KEYS = ("dummy-one-piece\ndummy-two-piece", "dummy-one-piece\r\ndummy-two-piece",
                "dummy-one-piece\tdummy-two-piece", "dummy-one-piece dummy-two-piece",
                "dummy-one-piece\x01dummy-two-piece", "dummy-one-piece\x7fdummy-two-piece")

    def test_a_policy_admin_key_with_whitespace_or_a_control_character_is_refused_before_any_request(self) -> None:
        rules = self.tmp / "rules.json"
        rules.write_text("{}")
        verbs = (("show",), ("apply", "claude-code", "--yes"), ("apply", "--rules", str(rules)))
        for verb in verbs:
            for key in self.BAD_KEYS:
                for json_flag in ((), ("--json",)):
                    with self.subTest(verb=verb, key=key, json=bool(json_flag)):
                        result = self.cli("policy", *verb, "--url", f"http://{self.host}/v3/governance",
                                          *json_flag, stdin="", MEZMO_GOVERNANCE_ADMIN_KEY=key)
                        said = result.stdout + result.stderr
                        self.assertNotEqual(result.returncode, 0, said)
                        self.assertNotIn("piece", said)
                        self.assertIn("whitespace or a control character", said)
                        self.assertEqual(self.hits, [])

    def test_a_key_with_a_prefix_still_goes(self) -> None:
        result = self.cli("policy", "show", "--url", f"http://{self.host}/v3/governance", stdin="",
                          MEZMO_GOVERNANCE_ADMIN_KEY="Token " + ADMIN)
        self.assertNotIn("whitespace", result.stdout + result.stderr)
        self.assertNotEqual(self.hits, [])

    def test_an_exception_from_building_a_request_is_named_by_its_type_only(self) -> None:
        for key in self.BAD_KEYS[:2]:
            with self.subTest(key=key):
                with self.assertRaises(cli.Failure) as caught:
                    cli.api("list the agents", key, "GET", f"http://{self.host}/v3/governance/agent")
                self.assertIn("(ValueError)", str(caught.exception))
                self.assertNotIn("piece", str(caught.exception))


class Typed(io.StringIO):
    """stdin holding the admin key as a person would type it: a terminal or a redirect."""

    def __init__(self, tty: bool) -> None:
        super().__init__(ADMIN + "\n")
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


def falls_back(prompt: str, stream: object = None) -> str:
    """getpass at a terminal whose echo can't be turned off: it warns, then reads stdin as typed, shown."""
    warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
    return sys.stdin.readline()


class HiddenKeyPromptTests(RecordingServerCase):
    """Each admin key prompt, the policy commands' and the admin-policy-apply flag's: with stdin
    redirected, or a terminal whose echo getpass can't turn off, no key is read and nothing is sent."""

    def run_policy(self, stdin: Typed, verb: tuple, **env: str) -> tuple:
        url = f"http://{self.host}/v3/governance"
        clean = {name: value for name, value in os.environ.items() if not name.startswith("MEZMO_")}
        out = io.StringIO()
        with mock.patch.dict(os.environ, {**clean, **env}, clear=True), mock.patch.object(sys, "stdin", stdin), \
                mock.patch.object(getpass, "getpass", falls_back), redirect_stdout(out), redirect_stderr(out):
            code = cli.main(["policy", *verb, "--url", url])
        return code, out.getvalue()

    def test_no_admin_key_is_read_unless_a_terminal_hides_it(self) -> None:
        rules = self.tmp / "rules.json"
        rules.write_text("{}")
        cases = ((("show",), {}), (("apply", "claude-code", "--yes"), {}),
                 (("apply", "--rules", str(rules)), {"MEZMO_EXPERIMENTAL": "admin-policy-apply"}))
        for verb, env in cases:
            for tty in (False, True):
                with self.subTest(verb=verb, tty=tty):
                    typed = Typed(tty)
                    self.hits.clear()
                    code, said = self.run_policy(typed, verb, **env)
                    self.assertNotEqual(code, 0, said)
                    self.assertEqual(typed.tell(), 0, "a key was read from stdin")
                    self.assertEqual(self.hits, [])
                    self.assertNotIn(ADMIN, said)


if __name__ == "__main__":
    unittest.main()
