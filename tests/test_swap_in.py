"""Tests for swap_in: a result file that another program holds for a moment on Windows."""
import importlib
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "plugins/censor/scripts"


class SwapIn(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = os.path.join(folder.name, "out.json")
        for target, name, value in ((sys, "path", [str(SCRIPTS)] + sys.path), (sys, "dont_write_bytecode", True)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def writers(self):
        for name, function in (("coverage", "write_json"), ("scan_results", "write"), ("check_evidence", "write_json")):
            yield name, getattr(importlib.import_module(name), function)

    def held(self, times):
        """os.replace that is refused so many times, and works after that."""
        real, calls = os.replace, []

        def replace(a, b):
            calls.append(a)
            if len(calls) <= times:
                raise PermissionError(13, "held")
            return real(a, b)
        return mock.patch("os.replace", replace), calls

    def test_a_file_that_is_held_for_a_moment(self):
        for name, write in self.writers():
            with self.subTest(name), mock.patch("time.sleep"):
                patch, calls = self.held(2)
                with patch:
                    write(self.out, {"a": 1})
                self.assertEqual(len(calls), 3)
                self.assertTrue(os.path.getsize(self.out))
                os.remove(self.out)

    def test_a_file_that_stays_held_is_an_error(self):
        for name, write in self.writers():
            with self.subTest(name), mock.patch("time.sleep") as sleep:
                patch, _ = self.held(1000)
                with patch, self.assertRaises(PermissionError):
                    write(self.out, {"a": 1})
                self.assertLess(sum(c.args[0] for c in sleep.call_args_list), 5)
                self.assertEqual(os.listdir(os.path.dirname(self.out)), [])


if __name__ == "__main__":
    unittest.main()
