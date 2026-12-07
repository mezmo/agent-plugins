"""Runs last: no test touched the developer's own files or key stores, even where the code caught it."""

import unittest

from test_aaa_isolation import VIOLATIONS


class NothingTouchedTheRealHomeTests(unittest.TestCase):
    def test_no_test_reached_the_developers_files_or_key_stores(self) -> None:
        self.assertEqual(VIOLATIONS, [])
