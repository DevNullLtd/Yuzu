#!/usr/bin/env python3
"""test_components_definition.py -- ties the C++ row grammar of the components
plugin (component_scan.hpp format_component_row:
`comp|<java|native|python|node>|<name>|<version>|<version_source>|<path>|<size>|<mtime>|<anchor_app>`) to the
definitions YAML that ships it (one per action: java, native, python and node), so a reordered or renamed result column fails here rather than only in a
dashboard.

Runnable standalone: `python3 tests/test_components_definition.py` (how meson runs it).
"""
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "components.yaml"

# The status row (`status|java|<level>|<tokens>`) reuses the first four columns. The server decoder
# keeps field 0 as the row's discriminator (row_kind), so it must lead.
ACTIONS = ("java", "native", "python", "node")
EXPECTED_COLUMNS = [
    "row_kind", "kind", "name", "version", "version_source", "path", "size", "mtime", "anchor_app",
]


def _definitions() -> list:
    return [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]


def _definition(action: str) -> dict:
    (d,) = [d for d in _definitions() if d["spec"]["execution"]["action"] == action]
    return d


class ComponentInventoryDefinitionColumns(unittest.TestCase):
    def test_one_definition_per_action(self):
        defs = _definitions()
        self.assertEqual(len(defs), len(ACTIONS))
        for action in ACTIONS:
            d = _definition(action)
            self.assertEqual(d["metadata"]["id"], f"crossplatform.components.{action}")
            self.assertEqual(d["spec"]["execution"]["plugin"], "components")
            # Two optional parameters: the root read in place of the machine roots, and the resume cursor.
            self.assertEqual(list(d["spec"]["parameters"]["properties"]), ["root", "cursor"], action)
            self.assertNotIn("required", d["spec"]["parameters"], action)
            # python and node have no Windows leg yet (planned, #8440): their definitions stay off Windows.
            want = ["darwin", "linux", "windows"] if action in ("java", "native") else ["darwin", "linux"]
            self.assertEqual(d["spec"]["platforms"], want, action)

    def test_the_root_parameter_names_every_refusal_and_is_bounded(self):
        for action in ACTIONS:
            root = _definition(action)["spec"]["parameters"]["properties"]["root"]
            self.assertEqual(root["type"], "string", action)
            self.assertEqual(root["validation"]["maxLength"], 4096, action)
            text = " ".join(root["description"].split())
            for needle in ("root_invalid", "root_refused", "root_link", "root_not_found",
                           "root_not_directory", "root_unreadable", "other_device", "machine roots"):
                self.assertIn(needle, text, f"{action}: {needle}")

    def test_the_cursor_parameter_is_bounded_and_names_its_refusals(self):
        for action in ACTIONS:
            cursor = _definition(action)["spec"]["parameters"]["properties"]["cursor"]
            self.assertEqual(cursor["type"], "string", action)
            # The agent refuses a token past its own cap (65,408 bytes) before reading it.
            self.assertEqual(cursor["validation"]["maxLength"], 65536, action)
            text = " ".join(cursor["description"].split())
            for needle in ("bad_cursor", "walk_in_progress", "device_busy", "cursor row", "43 seconds"):
                self.assertIn(needle, text, f"{action}: {needle}")

    def test_no_text_says_the_machine_roots_are_the_only_ones(self):
        raw = DEFINITION.read_text(encoding="utf-8")
        text = " ".join(raw.split())
        self.assertNotIn("per-user locations are not read", text)
        self.assertNotIn("per-user installs are not read", text)
        self.assertNotIn("machine-wide roots only", text)

    def test_row_kind_leads_and_the_columns_match_the_wire_row(self):
        for action in ACTIONS:
            names = [c["name"] for c in _definition(action)["spec"]["result"]["columns"]]
            self.assertEqual(names, EXPECTED_COLUMNS, action)

    def test_row_kind_values_are_the_status_row_comp_and_the_pass_rows(self):
        for action in ACTIONS:
            col = _definition(action)["spec"]["result"]["columns"][0]
            self.assertEqual(col["values"], ["status", "comp", "gap", "gaps_dropped", "coverage", "cursor"], action)
            text = " ".join(col["description"].split())
            for needle in ("gap|<path>|<cause>", "gaps_dropped|<count>", "coverage|<complete or partial>",
                           "cursor|<token>", "not_a_snapshot"):
                self.assertIn(needle, text, f"{action}: {needle}")

    def test_native_row_grammar_and_closed_version_sources(self):
        cols = {c["name"]: c for c in _definition("native")["spec"]["result"]["columns"]}
        self.assertEqual(cols["kind"]["example"], "native")
        # The server's closed version_source set (installed_software_v3.hpp) already holds all five.
        self.assertEqual(cols["version_source"]["values"], ["filename", "elf", "macho", "pe", "unreadable"])
        self.assertEqual(cols["version_source"]["example"], "filename")
        self.assertEqual(_definition("java")["spec"]["result"]["columns"][4]["values"],
                         ["filename", "pom", "manifest", "unreadable"])

    def test_python_and_node_closed_version_sources(self):
        # Both sets sit inside the server's closed comp vocabulary (inventory_blob_v3.hpp
        # kV3VersionSources), which already holds metadata and package_json.
        server = {"filename", "pom", "manifest", "metadata", "package_json", "pe", "elf", "macho", "unreadable"}
        want = {"python": ["metadata", "filename", "unreadable"], "node": ["package_json", "unreadable"]}
        for action, values in want.items():
            cols = {c["name"]: c for c in _definition(action)["spec"]["result"]["columns"]}
            self.assertEqual(cols["version_source"]["values"], values, action)
            self.assertLessEqual(set(values), server, action)
            self.assertEqual(cols["kind"]["example"], action)
            self.assertIn(cols["version_source"]["example"], values)

    def test_python_and_node_ship_enabled(self):
        for action in ("python", "node"):
            text = " ".join(_definition(action)["metadata"]["description"].split())
            self.assertNotIn("kill-switch", text, action)
            self.assertNotIn("switched off", text, action)
            self.assertIn("ships enabled", text, action)

    def test_scan_carries_no_kill_switch_text(self):
        text = " ".join(_definition("java")["metadata"]["description"].split())
        self.assertNotIn("kill-switch", text)
        self.assertNotIn("switched off", text)

    def test_native_definition_states_the_on_by_default_contract_and_the_bounds(self):
        d = _definition("native")
        text = " ".join(d["metadata"]["description"].split())
        for needle in ("on by default", "switches it off", "/api/v1/plugin-config/components/kill-switch",
                       "action=native", "5,000 rows", "package_tree_skipped", "/usr/local/lib"):
            self.assertIn(needle, text)
        self.assertNotIn("switched off until", text)


if __name__ == "__main__":
    unittest.main()
