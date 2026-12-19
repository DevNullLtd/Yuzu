#!/usr/bin/env python3
"""test_imprint_definition.py -- pins the definition YAML contract of imprint.configure against the
literals below, so a renamed parameter, a re-ordered result column, a changed platform set, an
approval mode that disagrees with the catalogue row, or a default that drifts from the plugin's
fails here rather than only in a dashboard or in the regenerate-to-pass plugin_doc_gen gate. It
compares the YAML with the literals below and with the plugin source; it does not run the plugin.
A missing YAML file fails: there is no existence guard.

Runnable standalone: `python3 tests/test_imprint_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "imprint.yaml"
FRAGMENT = (
    REPO_ROOT / "server" / "core" / "src" / "capability_decls" / "plugin_action_catalogue_imprint.hpp"
)
BUDGET = REPO_ROOT / "agents" / "plugins" / "imprint" / "src" / "imprint_budget.hpp"

ALL_OSES = ["windows", "linux", "darwin"]
DEFINITION_ID = "crossplatform.imprint.configure"
PARAMETERS = ["enabled", "tags_enabled", "budget_bytes", "free_disk_floor_bytes", "excluded_dirs"]
LIST_PATTERN = r"^\s*\[[\s\S]*\]\s*$"
BOOL_PATTERN = "^(true|false)$"
BYTES_PATTERN = "^[0-9]+$"
COLUMNS = ["row_kind", "name", "value"]


def _definitions() -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    return {d["metadata"]["id"]: d for d in docs}


def _spec() -> dict:
    return _definitions()[DEFINITION_ID]["spec"]


class ImprintDefinition(unittest.TestCase):
    def test_one_definition_naming_the_plugin_and_action(self):
        self.assertEqual(sorted(_definitions()), [DEFINITION_ID])
        spec = _spec()
        self.assertEqual(spec["execution"]["plugin"], "imprint")
        self.assertEqual(spec["execution"]["action"], "configure")
        self.assertEqual(spec["platforms"], ALL_OSES)
        self.assertEqual(spec["type"], "action")

    def test_the_five_parameters_and_their_patterns(self):
        props = _spec()["parameters"]["properties"]
        self.assertEqual(list(props), PARAMETERS)
        for name in PARAMETERS:
            with self.subTest(parameter=name):
                if name == "excluded_dirs":
                    want = LIST_PATTERN
                elif name.endswith("_enabled") or name == "enabled":
                    want = BOOL_PATTERN
                else:
                    want = BYTES_PATTERN
                self.assertEqual(props[name]["validation"]["pattern"], want)
                self.assertEqual(props[name]["type"], "string")

    def test_result_columns_match_the_wire_row(self):
        columns = _spec()["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], COLUMNS)
        self.assertEqual(columns[0]["values"], ["setting", "indexing", "store"])
        for column in columns:
            with self.subTest(column=column["name"]):
                self.assertEqual(column["platforms"], ALL_OSES)

    def test_the_approval_mode_matches_the_catalogue_gate(self):
        # role-gated <-> ExecuteGate::AdminOrApproval (tests/test_capability_gate_consistency.py).
        self.assertEqual(_spec()["approval"]["mode"], "role-gated")
        self.assertIn("ExecuteGate::AdminOrApproval", FRAGMENT.read_text(encoding="utf-8"))

    def test_the_documented_defaults_are_the_plugins(self):
        budget = BUDGET.read_text(encoding="utf-8")
        text = _definitions()[DEFINITION_ID]["spec"]["parameters"]["properties"]
        gib = 1 << 30
        for name, constant, value in (
            ("budget_bytes", "kDefaultBudgetBytes", 4 * gib),
            ("free_disk_floor_bytes", "kDefaultFreeDiskFloorBytes", gib),
        ):
            with self.subTest(parameter=name):
                self.assertIn(str(value), text[name]["description"])
                self.assertRegex(budget, rf"{constant}\s*=\s*{value // gib}\s*\*\s*kGiB|{constant}\s*=\s*{value}")
        self.assertIn(str(64 << 20), _definitions()[DEFINITION_ID]["metadata"]["description"])

    def test_no_text_names_an_earlier_build(self):
        raw = DEFINITION.read_text(encoding="utf-8").lower()
        # cutover-ok: the phrases this test rejects, not text describing an earlier build
        for phrase in ("previously", "no longer", "legacy", "used to", "older agent"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, raw)


if __name__ == "__main__":
    unittest.main()
