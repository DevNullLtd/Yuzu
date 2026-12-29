#!/usr/bin/env python3
"""test_processes_definition.py -- pins the shipped `crossplatform.process.detail` definition
(content/definitions/processes.yaml) to the rows the plugin writes: the column names are
`kDetailColumns` of agents/plugins/processes/src/processes_detail_rows.hpp, in order, and `row_kind`
opts in to the every-pipe split of the server's result-set matcher.

tests/unit/server/test_result_set_matcher.cpp keeps its own copy of the schema (the server test
binary has no YAML loader); its column names are pinned here too.

Runnable standalone: `python3 tests/test_processes_definition.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFINITIONS = ROOT / "content" / "definitions"
SRC = ROOT / "agents" / "plugins" / "processes" / "src"
ROWS_HEADER = SRC / "processes_detail_rows.hpp"
OPEN_FILES_ROWS_HEADER = SRC / "processes_open_files_rows.hpp"
MATCHER_TEST = ROOT / "tests" / "unit" / "server" / "test_result_set_matcher.cpp"
DETAIL_ID = "crossplatform.process.detail"
HASHED_ID = "crossplatform.process.list_hashed"
TREE_ID = "crossplatform.process.list_tree"
OPEN_FILES_ID = "crossplatform.process.open_files"


def _definition(definition_id: str) -> dict:
    text = (DEFINITIONS / "processes.yaml").read_text(encoding="utf-8")
    matches = [d for d in yaml.safe_load_all(text) if d and d["metadata"]["id"] == definition_id]
    assert len(matches) == 1, f"expected exactly one {definition_id}, found {len(matches)}"
    return matches[0]


def _columns() -> list:
    return _definition(DETAIL_ID)["spec"]["result"]["columns"]


class ProcessDetailDefinition(unittest.TestCase):
    def test_runs_the_processes_plugins_detail_action(self):
        execution = _definition(DETAIL_ID)["spec"]["execution"]
        self.assertEqual((execution["plugin"], execution["action"]), ("processes", "detail"))

    def test_columns_are_the_wire_columns_in_order(self):
        header = ROWS_HEADER.read_text(encoding="utf-8")
        array = re.search(r"kDetailColumns\{(.*?)\};", header, re.S)
        self.assertIsNotNone(array, "kDetailColumns not found in the rows header")
        wire = re.findall(r'"([a-z0-9_]+)"', array.group(1))
        self.assertTrue(wire)
        self.assertEqual([c["name"] for c in _columns()], wire)

    def test_the_server_tests_copies_of_the_schemas_have_the_same_columns(self):
        source = MATCHER_TEST.read_text(encoding="utf-8")
        for definition_id, constant in (
            (DETAIL_ID, "kProcessDetailSchema"),
            ("crossplatform.process.connections", "kConnectionsSchema"),
            (HASHED_ID, "kListHashedSchema"),
            (TREE_ID, "kListTreeSchema"),
            ("crossplatform.process.list", "kListSchema"),
            ("crossplatform.process.query", "kQuerySchema"),
        ):
            with self.subTest(definition_id):
                schema = re.search(constant + r" =(.*?);\n", source, re.S)
                self.assertIsNotNone(schema, f"{constant} not found in the matcher test")
                declared = _definition(definition_id)["spec"]["result"]["columns"]
                self.assertEqual(re.findall(r'"name":"([a-z0-9_]+)"', schema.group(1)),
                                 [c["name"] for c in declared])

    def test_row_kind_opts_in_to_the_every_pipe_split(self):
        # Without it a `processes` row is key + remainder to the matcher and never has the
        # declared width, so every column matcher on this instruction matches nothing.
        columns = _columns()
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual([c["name"] for c in columns if "discriminator" in c], ["row_kind"])

    def test_row_kind_values_are_the_wire_row_kinds(self):
        self.assertEqual(_columns()[0]["values"], ["process", "summary"])

    def test_opts_in_to_partial_when_constrained(self):
        # A device that could not rule a process out must not count as not running it.
        for definition_id in (
            DETAIL_ID,
            "crossplatform.process.list",
            "crossplatform.process.query",
            HASHED_ID,
            TREE_ID,
            OPEN_FILES_ID,
        ):
            with self.subTest(definition_id):
                result = _definition(definition_id)["spec"]["result"]
                self.assertIs(result.get("partialWhenConstrained"), True)

    def test_the_not_listed_answer_is_spelled_by_the_plugin_and_stated_in_the_docs(self):
        filters = (ROOT / "agents" / "plugins" / "processes" / "src" / "processes_filters.hpp")
        header = filters.read_text(encoding="utf-8")
        self.assertIn('"error|not_listed|"', header)
        self.assertIn('"processes:not_listed:"', header)
        listed = _definition("crossplatform.process.list")["metadata"]["description"]
        self.assertIn("error|not_listed|", listed)
        query = _definition("crossplatform.process.query")["spec"]["result"]["columns"]
        row_kind = next(c for c in query if c["name"] == "row_kind")
        self.assertIn("error|not_listed|", row_kind["description"])
        readme = (ROOT / "agents" / "plugins" / "processes" / "README.md").read_text(encoding="utf-8")
        status = readme[readme.index("### Result status"):readme.index("### Where the data goes")]
        self.assertIn("processes:not_listed:", status)
        self.assertIn("not_listed", status)

    def test_parameters_are_the_filters_each_action_takes(self):
        def parameters(definition_id):
            return sorted(_definition(definition_id)["spec"]["parameters"]["properties"])
        self.assertEqual(parameters(DETAIL_ID), ["min_age", "name", "pid", "user"])
        self.assertEqual(parameters("crossplatform.process.list"), ["name", "pid"])
        # The four filters kHashedFilters accepts, for both hashed actions.
        for definition_id in (HASHED_ID, TREE_ID):
            self.assertEqual(parameters(definition_id), ["name", "path", "pid", "sha256"])

    def test_the_hashed_actions_are_declared_with_the_columns_their_rows_have(self):
        for definition_id, action, columns in (
            (HASHED_ID, "list_hashed", ["row_kind", "pid", "name", "sha256", "path"]),
            (TREE_ID, "list_tree", ["row_kind", "pid", "ppid", "name", "sha256", "path"]),
        ):
            with self.subTest(definition_id):
                spec = _definition(definition_id)["spec"]
                self.assertEqual(
                    (spec["execution"]["plugin"], spec["execution"]["action"]), ("processes", action))
                declared = spec["result"]["columns"]
                self.assertEqual([c["name"] for c in declared], columns)
                # Without the discriminator a `processes` row is key + remainder to the matcher.
                self.assertEqual([c["name"] for c in declared if c.get("discriminator")], ["row_kind"])
                self.assertEqual(declared[0]["values"], ["proc"])

    def test_list_and_query_are_declared_with_the_columns_their_rows_have(self):
        for definition_id, action, values in (
            ("crossplatform.process.list", "list", ["proc"]),
            ("crossplatform.process.query", "query", ["found", "proc"]),
        ):
            with self.subTest(definition_id):
                spec = _definition(definition_id)["spec"]
                self.assertEqual(
                    (spec["execution"]["plugin"], spec["execution"]["action"]), ("processes", action))
                declared = spec["result"]["columns"]
                self.assertEqual([c["name"] for c in declared], ["row_kind", "pid", "name"])
                self.assertEqual([c["name"] for c in declared if c.get("discriminator")], ["row_kind"])
                self.assertEqual(declared[0]["values"], values)

    def test_open_files_columns_are_the_wire_columns_in_order(self):
        header = OPEN_FILES_ROWS_HEADER.read_text(encoding="utf-8")
        array = re.search(r"kOpenFilesColumns\{(.*?)\};", header, re.S)
        self.assertIsNotNone(array, "kOpenFilesColumns not found in the open_files rows header")
        wire = re.findall(r'"([a-z0-9_]+)"', array.group(1))
        self.assertTrue(wire)
        spec = _definition(OPEN_FILES_ID)["spec"]
        self.assertEqual((spec["execution"]["plugin"], spec["execution"]["action"]),
                         ("processes", "open_files"))
        columns = spec["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], wire)
        # The same opt-in as detail: without the discriminator no column matcher sees the width.
        self.assertEqual([c["name"] for c in columns if c.get("discriminator")], ["row_kind"])
        self.assertEqual(columns[0]["values"], ["descriptor", "summary"])

    def test_open_files_parameters_are_the_filters_the_plugin_takes(self):
        filters = (SRC / "processes_filters.hpp").read_text(encoding="utf-8")
        accepted = re.search(r"kOpenFilesFilters\{(.*?)\};", filters, re.S)
        self.assertIsNotNone(accepted)
        properties = _definition(OPEN_FILES_ID)["spec"]["parameters"]["properties"]
        self.assertEqual(sorted(properties), sorted(re.findall(r'"([a-z0-9_]+)"', accepted.group(1))))
        self.assertEqual(properties["sha256"]["validation"]["pattern"], "^[0-9A-Fa-f]{64}$")
        kinds = re.search(r"kKindValues\{(.*?)\};", filters, re.S)
        self.assertEqual(properties["kind"]["validation"]["enum"], re.findall(r'"([a-z]+)"', kinds.group(1)))

    def test_open_files_sha256_column_names_every_cause_a_hash_cell_can_carry(self):
        # The cell is `hash_unavailable:<cause>`, the cause being a descriptor hash outcome (every
        # one but `ok`), the budget's `skipped`, or the cause of a bounded call that did not complete.
        shared = ROOT / "agents" / "shared"
        hash_header = (shared / "open_descriptors_hash.hpp").read_text(encoding="utf-8")
        outcomes = re.search(r"descriptor_hash_cause\(.*?\n\}", hash_header, re.S)
        self.assertIsNotNone(outcomes, "descriptor_hash_cause not found")
        causes = set(re.findall(r'case \w+: return "(\w+)";', outcomes.group(0))) - {"ok"}
        status_header = (ROOT / "agents" / "core" / "include" / "yuzu" / "agent" /
                         "bounded_status.hpp").read_text(encoding="utf-8")
        bounded = re.search(r"bounded_cause\(.*?\n\}", status_header, re.S)
        self.assertIsNotNone(bounded, "bounded_cause not found")
        causes |= set(re.findall(r'return "(\w+)";', bounded.group(0)))
        budget = (shared / "helper_budget.hpp").read_text(encoding="utf-8")
        skipped = re.search(r'kHashUnavailableSkipped = "hash_unavailable:(\w+)"', budget)
        self.assertIsNotNone(skipped, "kHashUnavailableSkipped not found")
        causes.add(skipped.group(1))
        self.assertGreaterEqual(len(causes), 24)
        column = next(c for c in _definition(OPEN_FILES_ID)["spec"]["result"]["columns"]
                      if c["name"] == "sha256")
        named = re.search(r"hash_unavailable:<cause> where <cause> is one of ([a-z_, ]+)\.",
                          column["description"])
        self.assertIsNotNone(named, "the sha256 column does not list its causes")
        self.assertEqual(set(named.group(1).split(", ")), causes)

    def test_the_user_filter_is_bounded_where_the_plugin_bounds_it(self):
        filters = (ROOT / "agents" / "plugins" / "processes" / "src" / "processes_filters.hpp").read_text(
            encoding="utf-8")
        bound = re.search(r"kMaxUserFilterBytes\s*=\s*(\d+)", filters)
        self.assertIsNotNone(bound)
        user = _definition(DETAIL_ID)["spec"]["parameters"]["properties"]["user"]
        self.assertEqual(user["validation"]["maxLength"], int(bound.group(1)))

    def test_connection_contract_matches_native_samples(self):
        spec = _definition("crossplatform.process.connections")["spec"]
        self.assertEqual(spec["execution"]["action"], "connections")
        self.assertEqual(spec["execution"]["plugin"], "processes")
        self.assertTrue(spec["result"]["partialWhenConstrained"])
        self.assertEqual(spec["parameters"]["properties"]["window_ms"]["validation"],
                         {"minimum": 0, "maximum": 5000})
        columns = [c["name"] for c in spec["result"]["columns"]]
        self.assertIs(spec["result"]["columns"][0]["discriminator"], True)
        self.assertEqual(columns, ("event source observed_ms proto local_addr local_port remote_addr "
                                   "remote_port state pid identity start_token process_name ppid owner_id "
                                   "process_path sha256 coverage").split())
        for os_name in ("windows", "linux", "macos"):
            sample = SRC.parent / "docs" / "samples" / (os_name + ".txt")
            rows = sample.read_text(encoding="utf-8").split("== action=connections ")[1].splitlines()
            self.assertGreaterEqual(len(rows), 3)
            for line in rows[1:]:
                if line.startswith("[result_status]"):
                    break
                row = dict(zip(columns, line.split("|"), strict=True))
                self.assertEqual(row["event"], "observed")
                self.assertEqual(row["coverage"], "snapshot+partial")
                self.assertEqual(row["identity"], "stable")
                self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")

    def test_the_process_software_set_holds_it(self):
        text = (DEFINITIONS / "process_software_set.yaml").read_text(encoding="utf-8")
        contents = yaml.safe_load(text)["metadata"]["contents"]
        for definition_id in (DETAIL_ID, HASHED_ID, TREE_ID, OPEN_FILES_ID, "crossplatform.process.connections"):
            self.assertIn(definition_id, contents["instructionDefinitions"])


if __name__ == "__main__":
    unittest.main()
