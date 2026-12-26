"""Tests for check_fixtures.py. The reports are written by hand, so semgrep is not needed."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_fixtures  # noqa: E402

GOOD = "// ruleid: a\nbad();\n// ok: a (a remark, with a comma)\nfine();\n"


class Fixtures(unittest.TestCase):
    def check(self, text=GOOD, hits=((2, "a"),), rules=None, scanned=("t.php",), errors=()):
        report = {"errors": list(errors), "paths": {"scanned": list(scanned)}, "results": [
            {"path": "t.php", "start": {"line": line}, "check_id": "rules." + rule} for line, rule in hits]}
        return "\n".join(check_fixtures.problems(rules or {"r.yml": ["a"]}, {"t.php": text}, report))

    def test_all_fits(self):
        self.assertEqual(self.check(), "")

    def test_what_does_not_fit(self):
        self.assertIn("t.php:2 a: marked ruleid, but not hit", self.check(hits=()))
        self.assertIn("t.php:4 a: marked ok, but hit", self.check(hits=((2, "a"), (4, "a"))))
        self.assertIn("t.php:9 a: hit, but not marked", self.check(hits=((2, "a"), (9, "a"))))
        self.assertIn("b: hit, but not marked", self.check(hits=((2, "a"), (2, "b"))))
        self.assertIn("t.php was not scanned", self.check(scanned=()))
        self.assertIn("t.php has no marks", self.check("bad();\n", hits=()))
        self.assertIn("semgrep reports an error: broken", self.check(errors=[{"message": "broken"}]))

    def test_every_rule_needs_both_marks(self):
        said = self.check(rules={"r.yml": ["a"], "new.yml": ["b"], "empty.yml": []})
        self.assertIn("b (new.yml) has no line marked ruleid", said)
        self.assertIn("b (new.yml) has no line marked ok", said)
        self.assertIn("empty.yml holds no rules", said)
        self.assertIn("a (r.yml) has no line marked ok", self.check("# ruleid: a\nbad\n"))

    def test_rules_are_found_however_they_are_written(self):
        text = ("rules:\n  - id: a\n    severity: ERROR\n  - severity: ERROR  # why\n    id: b   # a remark\n"
                "  - id: 'c'\n  -\n    id: \"d\"\n    message: >-\n      the id: of a user\n")
        self.assertEqual(check_fixtures.RULE.findall(text), ["a", "b", "c", "d"])

    def test_marks(self):
        self.assertIn("old: there is no such rule", self.check(GOOD + "// ok: old\nx();\n"))
        self.assertEqual(check_fixtures.marks_in("# ruleid: a, b\n  // ok: c\nx\n"),
                         {(3, "a"): "ruleid", (3, "b"): "ruleid", (3, "c"): "ok"})
        self.assertIn("marked ruleid, but not hit", self.check(GOOD + "// ruleid: a\n"))
        self.assertIn("there is no such rule", self.check(GOOD + "// ok:\nx();\n"))


if __name__ == "__main__":
    unittest.main()
