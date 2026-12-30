#!/usr/bin/env python3
"""test_antivirus_definition.py -- pins the three products/status definitions in content/definitions/antivirus.yaml to
the rows the plugin writes: three declared columns with the row kind as the discriminator, the width of an av_product
and an av_status row, so a result-set column matcher binds; the four-field status row is left out; and a partial answer
counts as unresolved. tests/unit/server/test_result_set_matcher.cpp runs the matcher over the same definitions.

Runnable standalone: `python3 tests/test_antivirus_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "antivirus.yaml"
PARSERS = REPO_ROOT / "agents" / "plugins" / "antivirus" / "src" / "antivirus_parsers.hpp"

COLUMNS = {
    "security.antivirus.products": ["row_kind", "name", "state"],
    "security.antivirus.defender_status": ["row_kind", "value", "detail"],
    "security.antivirus.xprotect_status": ["row_kind", "value", "detail"],
}


class ProtectionDefinitions(unittest.TestCase):
    def setUp(self):
        docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
        self.results = {d["metadata"]["id"]: d["spec"]["result"] for d in docs if d["metadata"]["id"] in COLUMNS}

    def test_columns_and_flags(self):
        for definition, names in COLUMNS.items():
            with self.subTest(definition):
                result = self.results[definition]
                self.assertEqual([c["name"] for c in result["columns"]], names)
                self.assertIs(result["columns"][0]["discriminator"], True)
                self.assertIs(result["partialWhenConstrained"], True)

    def test_schema_rows_are_as_wide_as_the_columns(self):
        source = PARSERS.read_text(encoding="utf-8")
        for row in ("av_product", "av_status"):
            with self.subTest(row):
                written = re.search(r'return ("' + row + r'\|".*?);\n', source)
                self.assertIsNotNone(written, row + " formatter not found")
                # one `|` per cell boundary across the literals of the row
                self.assertEqual(1 + "".join(re.findall(r'"([^"]*)"', written.group(1))).count("|"), 3)


if __name__ == "__main__":
    unittest.main()
