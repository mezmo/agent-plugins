"""README.md's "What each agent gets" tables keep a column for every adapter.

An adapter is a top-level folder whose code sends tool calls to Mezmo Governance. A new one must get a column, so
the table cannot fall behind the repository. The tests read files as text only.
"""

import os
import re
import unittest
from pathlib import Path
from typing import Dict, List, Set, Tuple

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"
SECTION = "## What each agent gets"
# Not adapters: the command line, the example apps and the docs.
NOT_ADAPTERS = {"tools", "examples", "docs"}
# What a governance client names: the token variable, or the endpoint Claude Code and Codex build from saved settings.
GOVERNANCE_MARKS = ("MEZMO_GOVERNANCE_TOKEN", "workflow/authorize")
SKIPPED_DIRS = {"node_modules", ".venv", "venv", "__pycache__", "tests", "test", "dist", "build"}
LAST_ROW = "Install method"  # its cells name an install, not yes, partial, no or n/a


def governance_folders() -> Set[str]:
    found = set()
    for folder in sorted(REPO.iterdir()):
        if not folder.is_dir() or folder.name.startswith(".") or folder.name in NOT_ADAPTERS:
            continue
        for root, dirs, files in os.walk(folder):
            dirs[:] = [name for name in dirs if name not in SKIPPED_DIRS and not name.startswith(".")]
            for name in files:
                if not name.endswith((".py", ".ts")) or name.startswith("test_") or ".test." in name:
                    continue
                text = (Path(root) / name).read_text(encoding="utf-8", errors="replace")
                if any(mark in text for mark in GOVERNANCE_MARKS):
                    found.add(folder.name)
                    break
            if folder.name in found:
                break
    return found


def section_text() -> str:
    text = README.read_text(encoding="utf-8")
    start = text.index(SECTION)
    end = text.index("\n## ", start + len(SECTION))
    return text[start:end]


def cells(line: str) -> List[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def tables(section: str) -> List[Tuple[List[str], Dict[str, List[str]]]]:
    """Each table: its header cells, and each feature row's cells by feature."""
    found = []
    lines = section.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("| Feature |"):
            continue
        header = cells(line)
        rows = {}
        for row in lines[index + 2:]:
            if not row.startswith("|"):
                break
            parts = cells(row)
            rows[parts[0]] = parts
        found.append((header, rows))
    return found


class FeatureMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.section = section_text()
        self.tables = tables(self.section)

    def test_every_adapter_with_a_governance_hook_is_a_column(self) -> None:
        adapters = governance_folders()
        # The scan must find the known adapters, or it proves nothing.
        self.assertLessEqual({"claude-code", "codex", "cursor", "langchain", "strands"}, adapters)
        columns = [link for header, _ in self.tables for cell in header[1:]
                   for link in re.findall(r"\]\(([a-z0-9-]+)/\)", cell)]
        self.assertEqual(len(columns), len(set(columns)), f"a column appears twice: {columns}")
        self.assertEqual(set(columns), adapters,
                         "each adapter folder with a governance hook needs a column in README.md's feature table")

    def test_the_tables_share_their_rows_and_every_row_fills_each_column(self) -> None:
        self.assertEqual(len(self.tables), 2)
        features = [list(rows) for _, rows in self.tables]
        self.assertEqual(features[0], features[1])
        self.assertEqual(features[0][-1], LAST_ROW)
        for header, rows in self.tables:
            for feature, parts in rows.items():
                self.assertEqual(len(parts), len(header), feature)

    def test_every_partial_or_no_names_a_note_below(self) -> None:
        notes = {int(number) for number in re.findall(r"(?m)^(\d+)\. ", self.section)}
        for _, rows in self.tables:
            for feature, parts in rows.items():
                if feature == LAST_ROW:
                    continue
                for cell in parts[1:]:
                    with self.subTest(feature=feature, cell=cell):
                        self.assertRegex(cell, r"^(yes|partial|no|n/a)\b")
                        named = {int(number) for number in re.findall(r"\((\d+)\)", cell)}
                        if not cell.startswith("yes"):
                            self.assertTrue(named, "a partial, no or n/a cell needs a note")
                        self.assertLessEqual(named, notes)


if __name__ == "__main__":
    unittest.main()
