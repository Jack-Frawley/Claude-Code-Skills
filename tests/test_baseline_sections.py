"""Does the bundled baseline have every section that the plugin cites, and is every rule in RULES.md?"""
import pathlib
import re
import unittest

PLUGIN = pathlib.Path(__file__).resolve().parent.parent / "plugins" / "censor"
RULE = re.compile(r"^  - id: ([\w-]+)$(.*?)(?=^  - id: |\Z)", re.M | re.S)
CITED = re.compile(r"§\s?(\d+[a-z]?)")


def text(path):
    return (PLUGIN / path).read_text(encoding="utf-8")


class Sections(unittest.TestCase):
    def setUp(self):
        self.sections = set(re.findall(r"^## (\d+[a-z]?)\. ", text("SECURITY_BASELINE.md"), re.M))
        self.rules = {rule: body for f in sorted((PLUGIN / "rules").glob("*.yml"))
                      for rule, body in RULE.findall(f.read_text(encoding="utf-8"))}

    def test_every_cited_section_exists(self):
        files = [f for folder in ("rules", "references", "scripts", "docs", "templates") for f in (PLUGIN / folder).rglob("*")
                 if f.suffix in (".yml", ".md", ".sh", ".py", ".ps1", ".php")] + [PLUGIN / "SKILL.md"]
        cited = {(f.relative_to(PLUGIN).as_posix(), n) for f in files for n in CITED.findall(f.read_text(encoding="utf-8"))}
        self.assertGreater(len(cited), 30)
        self.assertEqual(sorted(c for c in cited if c[1] not in self.sections), [])

    def test_references_within_the_baseline(self):
        named = set(re.findall(r"\bsections? (\d+[a-z]?)\b(?!\.\d)", re.sub(r"(RFC \d+|WSTG|1\.0) section \S+", "", text("SECURITY_BASELINE.md"))))
        self.assertEqual(sorted(named - self.sections), [])

    def test_the_catalog_agrees_with_the_rules(self):
        rows = dict(re.findall(r"^\| `([\w-]+)` \| ([^|]*§[^|]*) \|", text("rules/RULES.md"), re.M))
        self.assertGreater(len(self.rules), 50)
        self.assertEqual(sorted(set(self.rules) ^ set(rows)), [])
        for rule, body in self.rules.items():
            with self.subTest(rule=rule):
                section, = re.findall(r'baseline: "§(\d+[a-z]?)"', body)
                self.assertIn(section, CITED.findall(rows[rule]))


if __name__ == "__main__":
    unittest.main()
