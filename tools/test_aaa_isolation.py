"""Runs first: no tools test may touch the developer's own ~/.mezmo, ~/.codex, ~/.claude or key stores.

It installs the Codex tests' guard (codex/support_settings.py): such a touch is refused, and the run exits 1
at the end even when the code under test caught the refusal.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "codex"))

import support_settings  # noqa: E402


class GuardTests(unittest.TestCase):
    def test_the_guard_is_on(self) -> None:
        self.assertTrue(getattr(sys, "_mezmo_test_guard", False))
        self.assertIsInstance(support_settings.VIOLATIONS, list)
