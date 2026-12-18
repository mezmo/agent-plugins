"""The launchers and the Python entry point that `mzm onboard` runs.

mzm onboard (mezmo/cli) runs `python3 <copy>/tools/mezmo_governance_cli.py` by that path. It reads
`agents --json` (schema 1) and runs `install` and `uninstall`. These tests fail when the file moves or
the JSON changes shape, and when `./mezmo` or `./mezmo-governance` stops running a command.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "tools" / "mezmo_governance_cli.py"
LAUNCHERS = ("mezmo", "mezmo-governance")
# What mzm reads today: the top-level keys of `agents --json`, and the keys of each agent.
DOCUMENT_KEYS = {"agents", "command", "ok", "running_in", "schema"}
AGENT_KEYS = {"agent", "binary", "error", "fails_closed", "installed", "installed_at", "name", "path", "problems", "version"}


class LauncherCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mezmo-launchers-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "home").mkdir()
        (self.tmp / "elsewhere").mkdir()
        # No agent on PATH, none of their variables, an empty HOME: both runs see the same machine.
        self.env = {"HOME": str(self.tmp / "home"), "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}

    def run_command(self, command: list, cwd: Path) -> subprocess.CompletedProcess:
        return subprocess.run(command, cwd=cwd, env=self.env, capture_output=True, text=True, timeout=120, check=False)


class MzmEntryPointTests(LauncherCase):
    def test_the_python_file_stays_at_its_path(self) -> None:
        self.assertTrue(CLI.is_file(), f"mzm onboard runs {CLI}")

    def test_agents_json_keeps_schema_1_and_its_keys(self) -> None:
        # As mzm runs it: the interpreter on the file, from the copy's root.
        result = self.run_command([sys.executable, str(CLI), "agents", "--json"], REPO)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["schema"], 1)
        self.assertEqual(set(document), DOCUMENT_KEYS)
        self.assertTrue(document["agents"])
        for entry in document["agents"]:
            self.assertEqual(set(entry), AGENT_KEYS, entry.get("agent"))


class LauncherTests(LauncherCase):
    def test_both_launchers_exist_and_are_executable(self) -> None:
        for name in LAUNCHERS:
            self.assertTrue(os.access(REPO / name, os.X_OK), name)

    def test_both_launchers_print_the_same_help_and_agents_json(self) -> None:
        for args in (["help"], ["agents", "--json"]):
            results = {name: self.run_command([str(REPO / name), *args], REPO) for name in LAUNCHERS}
            for name, result in results.items():
                self.assertEqual(result.returncode, 0, f"{name} {args}: {result.stderr}")
            self.assertEqual(results["mezmo"].stdout, results["mezmo-governance"].stdout, args)
            self.assertEqual(results["mezmo"].stderr, results["mezmo-governance"].stderr, args)

    def test_the_launchers_give_the_python_file_the_same_json(self) -> None:
        direct = self.run_command([sys.executable, str(CLI), "agents", "--json"], REPO).stdout
        for name in LAUNCHERS:
            self.assertEqual(self.run_command([str(REPO / name), "agents", "--json"], REPO).stdout, direct, name)

    def test_both_launchers_run_from_another_folder_and_by_a_symlink(self) -> None:
        for name in LAUNCHERS:
            from_elsewhere = self.run_command([str(REPO / name), "agents", "--json"], self.tmp / "elsewhere")
            self.assertEqual(from_elsewhere.returncode, 0, f"{name}: {from_elsewhere.stderr}")
            self.assertEqual(json.loads(from_elsewhere.stdout)["schema"], 1, name)
            # A link to the launcher is not supported by the old script either: the link must sit in the repo root.
            link = REPO / f".test-link-{name}"
            link.symlink_to(REPO / name)
            self.addCleanup(link.unlink)
            linked = self.run_command([str(link), "agents", "--json"], self.tmp / "elsewhere")
            self.assertEqual(linked.returncode, 0, f"{name} by link: {linked.stderr}")
            self.assertEqual(json.loads(linked.stdout)["schema"], 1, name)

    def test_the_help_names_the_new_command(self) -> None:
        self.assertIn("Usage: ./mezmo <command>", self.run_command([str(REPO / "mezmo"), "help"], REPO).stdout)

    def test_the_old_name_is_a_short_alias_that_runs_the_new_launcher(self) -> None:
        text = (REPO / "mezmo-governance").read_text()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertLessEqual(len(text.splitlines()), 8)
        self.assertIn('"$here/mezmo"', text)


if __name__ == "__main__":
    unittest.main()
