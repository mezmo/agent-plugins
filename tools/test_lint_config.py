"""The ruff lint leg stays wired up: its rules, its baseline and its targets.

These tests read ruff.toml and the Makefile as text, so `make test` runs
them on a machine without ruff.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUFF_TOML = ROOT / "ruff.toml"
MAKEFILE = ROOT / "Makefile"


def makefile_rule(name):
    """The prerequisites and recipe of Makefile target `name`, or None."""
    text = MAKEFILE.read_text()
    match = re.search(rf"^{re.escape(name)}:(.*)\n((?:\t.*\n)*)", text, re.M)
    return match and (match.group(1).split(), match.group(2))


def toml_section(text, name):
    """The lines of TOML table `[name]`, up to the next table header."""
    match = re.search(rf"^\[{re.escape(name)}\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    return match.group(1) if match else ""


class RuffConfigTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(RUFF_TOML.is_file(), "ruff.toml is missing")
        self.text = RUFF_TOML.read_text()

    def test_targets_the_hook_floor(self):
        self.assertRegex(self.text, r'(?m)^target-version = "py39"$')

    def test_selects_defaults_and_blind_except_rules(self):
        match = re.search(r"(?ms)^select = \[(.*?)\]", toml_section(self.text, "lint"))
        self.assertIsNotNone(match, "[lint] has no select list")
        select = re.findall(r'"([A-Z0-9]+)"', match.group(1))
        for code in ("E4", "E7", "E9", "F", "BLE001", "S110"):
            self.assertIn(code, select)

    def test_ignores_nothing_repo_wide(self):
        lint = toml_section(self.text, "lint")
        self.assertNotRegex(lint, r"(?m)^(extend-)?ignore\b", "ignore per file")

    def test_baseline_names_files_and_exact_codes(self):
        section = toml_section(self.text, "lint.per-file-ignores")
        entries = re.findall(r'(?m)^"([^"]+)" = \[(.*)\]$', section)
        self.assertTrue(entries, "[lint.per-file-ignores] is empty or missing")
        for path, codes in entries:
            self.assertTrue((ROOT / path).is_file(), f"{path} is not a file")
            names = re.findall(r'"([^"]*)"', codes)
            self.assertTrue(names, f"{path} lists no codes")
            for code in names:
                self.assertRegex(code, r"^[A-Z]+[0-9]+$", f"{path}: {code}")


class MakefileTest(unittest.TestCase):
    def test_lint_runs_ruff(self):
        rule = makefile_rule("lint")
        self.assertIsNotNone(rule, "Makefile has no lint target")
        self.assertIn("$(RUFF) check .", rule[1])

    def test_check_runs_lint_and_test(self):
        rule = makefile_rule("check")
        self.assertIsNotNone(rule, "Makefile has no check target")
        self.assertEqual(rule[0], ["lint", "test"])


if __name__ == "__main__":
    unittest.main()
