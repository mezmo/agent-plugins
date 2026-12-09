"""Tests for Codex's copy of ledger_investigation.py.

The Claude Code plugin's tests cover the CLI itself. Here: the copy matches it byte for byte.
"""

from __future__ import annotations

import unittest
from pathlib import Path

ADAPTER_DIR = Path(__file__).resolve().parent
CLI_PATH = ADAPTER_DIR / "ledger_investigation.py"
CLAUDE_CODE_CLI_PATH = ADAPTER_DIR.parent / "claude-code" / "scripts" / "ledger_investigation.py"


class LedgerInvestigationTests(unittest.TestCase):
    def test_the_copy_matches_the_claude_code_cli(self) -> None:
        if not CLAUDE_CODE_CLI_PATH.is_file():
            self.skipTest("the Claude Code plugin is not checked out next to this one")
        self.assertEqual(CLI_PATH.read_bytes(), CLAUDE_CODE_CLI_PATH.read_bytes())


if __name__ == "__main__":
    unittest.main()
