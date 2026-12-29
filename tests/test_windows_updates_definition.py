#!/usr/bin/env python3
"""test_windows_updates_definition.py -- pins device.windows_updates.installed's result columns in
content/definitions/windows_updates.yaml to the five cells format_installed_row writes: the kind first (declared as
the row discriminator), then identifier, description, install_date and source. Without the leading column the server
matcher and the dashboard do not bind a five-cell row to its columns.

Runnable standalone: `python3 tests/test_windows_updates_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "windows_updates.yaml"
PARSERS = REPO_ROOT / "agents" / "plugins" / "windows_updates" / "src" / "windows_updates_parsers.hpp"


def installed():
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    (found,) = [d for d in docs if d["metadata"]["id"] == "device.windows_updates.installed"]
    return found["spec"]["result"]


class InstalledDefinition(unittest.TestCase):
    def test_columns_match_the_row(self):
        columns = installed()["columns"]
        self.assertEqual([c["name"] for c in columns],
                         ["row_kind", "identifier", "description", "install_date", "source"])
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual(columns[0]["values"], ["update", "package", "status"])
        row = re.search(r'format_installed_row\(const InstalledRow& r\) \{\s*return std::format\("([^"]*)"',
                        PARSERS.read_text(encoding="utf-8"))
        self.assertIsNotNone(row, "format_installed_row not found")
        self.assertEqual(row.group(1), "|".join(["{}"] * len(columns)))

    def test_a_partial_answer_is_reported_as_unresolved(self):
        self.assertIs(installed().get("partialWhenConstrained"), True)


if __name__ == "__main__":
    unittest.main()
