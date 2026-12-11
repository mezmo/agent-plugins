"""Runs first: no tools test may touch the developer's own ~/.mezmo, ~/.codex, ~/.claude or key stores.

It installs the Codex tests' guard (codex/support_settings.py): such a touch is refused, and the run exits 1
at the end even when the code under test caught the refusal.
"""

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "codex"))

import support_settings  # noqa: E402


class GuardTests(unittest.TestCase):
    def test_the_guard_is_on(self) -> None:
        self.assertTrue(getattr(sys, "_mezmo_test_guard", False))
        self.assertIsInstance(support_settings.VIOLATIONS, list)

    def test_a_child_process_reaches_only_the_stand_in_key_store(self) -> None:
        name = next((name for name in ("security", "secret-tool") if shutil.which(name)), None)
        if name is None:
            self.skipTest("no key store command on PATH")
        before = support_settings.STORE_CALLS.read_text() if support_settings.STORE_CALLS.exists() else ""
        result = subprocess.run(["sh", "-c", f"{name} find-generic-password"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(support_settings.store_calls()[-1], f"{name} find-generic-password")
        support_settings.STORE_CALLS.write_text(before)
