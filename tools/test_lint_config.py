"""The lint leg: `make check` runs ruff with the repo's own rule set.

Reads the files as text, so it needs neither ruff nor tomllib (3.11+).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REQUIRED_RULES = {"E4", "E7", "E9", "F", "BLE001", "S110"}


def make_rule(name: str) -> tuple[list[str], list[str]]:
    """The prerequisites and recipe lines of one Makefile rule."""
    lines = (REPO / "Makefile").read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        match = re.fullmatch(rf"{re.escape(name)}:(.*)", line)
        if match:
            recipe = []
            for body in lines[index + 1:]:
                if not body.startswith("\t"):
                    break
                recipe.append(body.strip())
            return match.group(1).split(), recipe
    raise AssertionError(f"Makefile has no {name!r} rule")


class LintConfigTest(unittest.TestCase):
    def test_ruff_selects_the_required_rules(self) -> None:
        text = (REPO / "ruff.toml").read_text(encoding="utf-8")
        match = re.search(r"^select\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL)
        if match is None:
            self.fail("ruff.toml sets no select list")
        rules = set(re.findall(r'"([A-Z]+[0-9]*)"', match.group(1)))
        self.assertLessEqual(REQUIRED_RULES, rules)

    def test_check_runs_lint_and_test(self) -> None:
        prerequisites, _ = make_rule("check")
        self.assertIn("lint", prerequisites)
        self.assertIn("test", prerequisites)

    def test_lint_runs_ruff_on_the_whole_repo(self) -> None:
        _, recipe = make_rule("lint")
        self.assertTrue(
            any(re.search(r"ruff\)? check\b.* \.$", line, re.IGNORECASE) for line in recipe),
            recipe,
        )


if __name__ == "__main__":
    unittest.main()
