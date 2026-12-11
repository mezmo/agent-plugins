"""Runs last: no test touched the developer's own files or key stores, even where the code caught it."""

import unittest

from test_aaa_isolation import VIOLATIONS, store_calls


class NothingTouchedTheRealHomeTests(unittest.TestCase):
    def test_no_test_reached_the_developers_files_or_key_stores(self) -> None:
        self.assertEqual(VIOLATIONS, [])

    def test_no_child_process_ran_a_key_store_command(self) -> None:
        self.assertEqual(store_calls(), [])
