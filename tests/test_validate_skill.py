import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from validate_skill import parse_frontmatter  # noqa: E402


class ParseFrontmatterTest(unittest.TestCase):
    def test_quoted_values_are_unquoted(self):
        fm = parse_frontmatter('---\nname: "audit"\ndescription: \'short\'\n---\n')
        self.assertEqual(fm, {"name": "audit", "description": "short"})

    def test_quoted_empty_name_is_empty(self):
        fm = parse_frontmatter('---\nname: ""\n---\n')
        self.assertEqual(fm["name"], "")

    def test_plain_values_unchanged(self):
        fm = parse_frontmatter("---\nname: smart-contract-audit\n---\n")
        self.assertEqual(fm["name"], "smart-contract-audit")

    def test_multi_line_values_are_joined(self):
        expected = "Audit contracts. Use for: DeFi reviews."
        for first_line in (">", ">-", "|", "Audit contracts."):
            rest = "" if first_line == "Audit contracts." else "  Audit contracts.\n"
            with self.subTest(first_line=first_line):
                fm = parse_frontmatter(
                    f"---\nname: audit\ndescription: {first_line}\n{rest}"
                    "  Use for: DeFi reviews.\nversion: 1.0.0\n---\n"
                )
                self.assertEqual(
                    fm,
                    {"name": "audit", "description": expected, "version": "1.0.0"},
                )

    def test_quoted_value_wrapped_over_two_lines(self):
        fm = parse_frontmatter('---\ndescription: "Audit\n  contracts"\n---\n')
        self.assertEqual(fm, {"description": "Audit contracts"})


if __name__ == "__main__":
    unittest.main()
