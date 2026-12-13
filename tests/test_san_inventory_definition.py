#!/usr/bin/env python3
"""test_san_inventory_definition.py -- pins the definition YAML contract of the two san_inventory
actions against the literals below, so a gather block, a renamed or reordered result column, a
changed platform set or a column that names a credential fails here rather than only in a dashboard
or in the regenerate-to-pass plugin_doc_gen gate. It compares the YAML with the literals below; it
does not read the C++. A missing YAML file fails: there is no existence guard.

Runnable standalone: `python3 tests/test_san_inventory_definition.py` (how meson runs it; a bare
pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "san_inventory.yaml"

ALL_OSES = ["windows", "linux", "darwin"]

# action -> (definition id, result columns). row_kind first (status, then the action's own row
# kind), then the action row in wire order.
EXPECTED = {
    "fc_hba": (
        "crossplatform.san.fc_hba",
        ["row_kind", "port_wwn", "node_wwn", "model", "driver", "source", "speed", "state"],
    ),
    "iscsi": (
        "crossplatform.san.iscsi",
        ["row_kind", "initiator_name", "target", "portal", "source", "state"],
    ),
}


def _definitions() -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    return {d["metadata"]["id"]: d for d in docs}


def _columns(action: str) -> list:
    return _definitions()[EXPECTED[action][0]]["spec"]["result"]["columns"]


class SanInventoryDefinitions(unittest.TestCase):
    def test_identity_platforms_and_on_demand_contract(self):
        self.assertEqual(sorted(_definitions()), sorted(i for i, _ in EXPECTED.values()))
        for action, (definition_id, _) in EXPECTED.items():
            with self.subTest(action=action):
                spec = _definitions()[definition_id]["spec"]
                self.assertEqual(spec["execution"]["plugin"], "san_inventory")
                self.assertEqual(spec["execution"]["action"], action)
                self.assertEqual(spec["platforms"], ALL_OSES)
                self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
                self.assertNotIn("gather", spec)

    def test_row_kind_leads_and_the_columns_match_the_wire_row(self):
        for action, (_, expected) in EXPECTED.items():
            with self.subTest(action=action):
                self.assertEqual([c["name"] for c in _columns(action)], expected)
                self.assertEqual(_columns(action)[0]["values"], ["status", action])

    def test_every_column_is_declared_on_all_three_oses(self):
        for action in EXPECTED:
            for column in _columns(action):
                with self.subTest(action=action, column=column["name"]):
                    self.assertEqual(column["platforms"], ALL_OSES)

    def test_no_column_names_a_credential(self):
        for action in EXPECTED:
            for column in _columns(action):
                for word in ("chap", "secret", "password", "credential"):
                    with self.subTest(action=action, column=column["name"], word=word):
                        self.assertNotIn(word, column["name"].lower())


if __name__ == "__main__":
    unittest.main()
