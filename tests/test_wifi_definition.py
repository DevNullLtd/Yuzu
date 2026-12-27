#!/usr/bin/env python3
"""test_wifi_definition.py -- pins device.wifi.connected's result columns in content/definitions/wifi.yaml to the row
format_connected_row writes: the `connected` key is column 0 (declared as the row discriminator), then the seven
cells. Without the leading column every value binds one position off.

Runnable standalone: `python3 tests/test_wifi_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "wifi.yaml"
PARSERS = REPO_ROOT / "agents" / "plugins" / "wifi" / "src" / "wifi_parsers.hpp"


class ConnectedDefinition(unittest.TestCase):
    def test_columns_match_the_row(self):
        docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
        (connected,) = [d for d in docs if d["metadata"]["id"] == "device.wifi.connected"]
        columns = connected["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns],
                         ["row_kind", "ssid", "signal", "security", "bssid", "interface_or_channel", "channel",
                          "noise_dbm"])
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual(columns[0]["values"], ["connected"])
        status = re.search(r'return "connected\|" \+ std::string\{state\} \+ "\|" \+ std::string\{text\} \+ "([^"]*)";',
                           PARSERS.read_text(encoding="utf-8"))
        self.assertIsNotNone(status, "format_connected_status not found")
        # key, state and text, then the cells of the literal tail
        self.assertEqual(3 + status.group(1).count("|"), len(columns))
        row = re.search(r"format_connected_row\(const WifiConnectedRow& r\) \{.*?return (\"connected.*?);\n\}",
                        PARSERS.read_text(encoding="utf-8"), re.DOTALL)
        self.assertIsNotNone(row, "format_connected_row not found")
        # one `|` per cell boundary across the literals of the observation row
        self.assertEqual(1 + "".join(re.findall(r'"([^"]*)"', row.group(1))).count("|"), len(columns))

    def test_both_actions_report_a_partial_answer_as_unresolved(self):
        docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
        self.assertEqual({d["metadata"]["id"]: d["spec"]["result"].get("partialWhenConstrained") for d in docs},
                         {"device.wifi.list_networks": True, "device.wifi.connected": True})


if __name__ == "__main__":
    unittest.main()
