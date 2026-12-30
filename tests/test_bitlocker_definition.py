#!/usr/bin/env python3
"""test_bitlocker_definition.py -- pins security.encryption.state's result columns in
content/definitions/bitlocker.yaml to the rows the plugin writes: the row kind is column 0 (declared as the row
discriminator, so the server splits every field), then volume, state, method. Without it the key/value split
leaves two cells and a column matcher reads no row.

Runnable standalone: `python3 tests/test_bitlocker_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "bitlocker.yaml"
SOURCES = REPO_ROOT / "agents" / "plugins" / "bitlocker" / "src"


class EncryptionDefinition(unittest.TestCase):
    def setUp(self):
        (doc,) = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
        self.result = doc["spec"]["result"]

    def test_columns_match_the_rows(self):
        columns = self.result["columns"]
        self.assertEqual([c["name"] for c in columns], ["row_kind", "volume", "state", "method"])
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual(columns[0]["values"], ["status", "encryption"])
        for name in ("bitlocker_linux_parsers.hpp", "bitlocker_macos_apfs.hpp"):
            row = re.search(r'return ("encryption\|".*?);\n', (SOURCES / name).read_text(encoding="utf-8"))
            self.assertIsNotNone(row, name)
            # one `|` per cell boundary across the literals of the row
            self.assertEqual(1 + "".join(re.findall(r'"([^"]*)"', row.group(1))).count("|"), len(columns), name)
        windows = re.search(r'std::string row = "encryption\|".*?return row;',
                            (SOURCES / "bitlocker_windows_wmi.hpp").read_text(encoding="utf-8"), re.DOTALL)
        self.assertIsNotNone(windows, "Windows row not found")
        self.assertEqual(1 + len(re.findall(r"[\"'][a-z]*\|[\"']", windows.group(0))), len(columns))

    def test_a_partial_answer_is_unresolved(self):
        self.assertIs(self.result["partialWhenConstrained"], True)


if __name__ == "__main__":
    unittest.main()
