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
ROWS = REPO_ROOT / "agents" / "plugins" / "imprint" / "src" / "imprint_rows.hpp"
RESPONSE_STORE_HPP = REPO_ROOT / "server" / "core" / "src" / "response_store.hpp"
RESPONSE_STORE_CPP = REPO_ROOT / "server" / "core" / "src" / "response_store.cpp"
SERVER_HPP = REPO_ROOT / "server" / "core" / "include" / "yuzu" / "server" / "server.hpp"

ALL_OSES = ["windows", "linux", "darwin"]
DEFINITION_ID = "crossplatform.imprint.configure"
FIND_ID = "crossplatform.imprint.find"
MAX_SIZES = 64
STATUS_ID = "crossplatform.imprint.status"
PARAMETERS = ["enabled", "tags_enabled", "budget_bytes", "free_disk_floor_bytes", "excluded_dirs"]
LIST_PATTERN = r"^\s*\[[\s\S]*\]\s*$"
BOOL_PATTERN = "^(true|false)$"
BYTES_PATTERN = "^[0-9]+$"
COLUMNS = ["row_kind", "name", "value"]
FIND_COLUMNS = ["row_kind"] + [f"field_{n}" for n in range(1, 11)]
FIND_ROW_KINDS = ["match", "unverified", "resume", "volume", "gap", "volumes_dropped", "gaps_dropped", "not_indexed",
                  "coverage", "find"]
MAX_DIGESTS = 64


def _definitions() -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    return {d["metadata"]["id"]: d for d in docs}


def _spec() -> dict:
    return _definitions()[DEFINITION_ID]["spec"]


class ImprintDefinition(unittest.TestCase):
    def test_one_definition_naming_the_plugin_and_action(self):
        self.assertEqual(sorted(_definitions()), [DEFINITION_ID, FIND_ID, STATUS_ID])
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

    def test_find_names_the_plugin_action_and_the_catalogue_gate(self):
        spec = _definitions()[FIND_ID]["spec"]
        self.assertEqual(spec["execution"]["plugin"], "imprint")
        self.assertEqual(spec["execution"]["action"], "find")
        self.assertEqual(spec["platforms"], ALL_OSES)
        self.assertEqual(spec["type"], "question")
        self.assertEqual(spec["approval"]["mode"], "role-gated")
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["imprint"])

    def test_find_digests_parameter_is_bounded_by_the_plugins_cap(self):
        spec = _definitions()[FIND_ID]["spec"]
        self.assertEqual(spec["parameters"]["required"], ["digests"])
        props = spec["parameters"]["properties"]
        self.assertEqual(list(props), ["digests", "after", "sizes", "rehash"])
        header = (REPO_ROOT / "agents" / "plugins" / "imprint" / "src" / "imprint_find.hpp").read_text(encoding="utf-8")
        self.assertRegex(header, rf"kMaxDigests\s*=\s*{MAX_DIGESTS}\b")
        validation = props["digests"]["validation"]
        self.assertEqual(validation["minLength"], 64)
        self.assertEqual(validation["maxLength"], MAX_DIGESTS * 64)
        after = props["after"]["validation"]
        self.assertEqual(after["pattern"], r"^[0-9]+\.[0-9]+$")
        self.assertNotIn("after", spec["parameters"]["required"])
        sizes = props["sizes"]["validation"]
        self.assertRegex(header, rf"kMaxSizes\s*=\s*{MAX_SIZES}\b")
        self.assertEqual(sizes["pattern"], r"^[0-9]+(,[0-9]+)*$")
        self.assertGreaterEqual(sizes["maxLength"], MAX_SIZES * 20 - 1)  # 64 numbers of up to 19 digits
        self.assertNotIn("sizes", spec["parameters"]["required"])
        self.assertEqual(props["rehash"]["validation"]["pattern"], "^(true|false)$")
        self.assertNotIn("rehash", spec["parameters"]["required"])

    def test_find_result_columns_cover_every_row_the_plugin_writes(self):
        columns = _definitions()[FIND_ID]["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], FIND_COLUMNS)
        self.assertEqual(columns[0]["values"], FIND_ROW_KINDS)
        self.assertTrue(columns[0]["discriminator"])
        for column in columns:
            with self.subTest(column=column["name"]):
                self.assertEqual(column["platforms"], ALL_OSES)

    def test_status_takes_no_parameter_and_needs_no_approval(self):
        spec = _definitions()[STATUS_ID]["spec"]
        self.assertEqual(spec["execution"]["plugin"], "imprint")
        self.assertEqual(spec["execution"]["action"], "status")
        self.assertEqual(spec["platforms"], ALL_OSES)
        self.assertEqual(spec["type"], "question")
        self.assertNotIn("parameters", spec)
        # auto <-> ExecuteGate::None: the catalogue row for status is the one with no gate
        self.assertEqual(spec["approval"]["mode"], "auto")
        fragment = FRAGMENT.read_text(encoding="utf-8")
        status_row = fragment[fragment.index('.action = "status"'):]
        self.assertIn("ExecuteGate::None", status_row.split("},")[0])

    def test_status_result_columns_cover_every_row_the_plugin_writes(self):
        columns = _definitions()[STATUS_ID]["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], ["row_kind"] + [f"field_{n}" for n in range(1, 7)])
        self.assertEqual(
            columns[0]["values"],
            ["indexing", "store", "baseline", "tags", "notify", "exclusion", "exclusions_dropped", "volume", "volumes_dropped", "gap",
             "gaps_dropped", "not_indexed", "coverage", "status"],
        )
        rows = (REPO_ROOT / "agents" / "plugins" / "imprint" / "src" / "imprint_rows.hpp").read_text(encoding="utf-8")
        for kind in columns[0]["values"][:7]:
            self.assertIn(kind + "|", rows)
        # every baseline note the agent can report is named in the definition
        notes = re.findall(r"return \"(\\w+)\";", (REPO_ROOT / "agents" / "plugins" / "imprint" / "src" /
                                                    "imprint_baseline.hpp").read_text(encoding="utf-8"))
        text = DEFINITION.read_text(encoding="utf-8")
        for note in notes:
            if note in {"starting", "running", "off", "store_dir_unnamed", "fs_scope_unavailable",
                        "plan_unreadable", "plan_partial", "store_error"}:
                self.assertIn(note, text)

    def test_the_not_indexed_row_is_in_both_answers_and_both_descriptions(self):
        rows = (REPO_ROOT / "agents" / "plugins" / "imprint" / "src" / "imprint_rows.hpp").read_text(encoding="utf-8")
        self.assertIn('"not_indexed|other_streams"', rows)
        for definition_id in (FIND_ID, STATUS_ID):
            with self.subTest(definition=definition_id):
                definition = _definitions()[definition_id]
                self.assertIn("not_indexed", definition["metadata"]["description"])
                self.assertIn("not_indexed", definition["spec"]["result"]["columns"][0]["values"])

    def test_no_text_names_an_earlier_build(self):
        raw = DEFINITION.read_text(encoding="utf-8").lower()
        # cutover-ok: the phrases this test rejects, not text describing an earlier build
        for phrase in ("previously", "no longer", "legacy", "used to", "older agent"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, raw)


def _cap_of(path: Path, pattern: str, name: str) -> int:
    """The integer a source line gives `name` (a product of integer literals): no match fails by name."""
    found = re.search(pattern, path.read_text(encoding="utf-8"))
    if not found:
        raise AssertionError(f"{name}: no line of {path.name} matches {pattern!r}")
    value = 1
    for factor in found.group(1).split("*"):
        literal = re.fullmatch(r"\s*(\d+)(?:ull|ul|u|l)?\s*", factor, re.IGNORECASE)
        if not literal:
            raise AssertionError(f"{name}: {found.group(1)!r} in {path.name} is not a product of integer literals")
        value *= int(literal.group(1))
    return value


class ImprintStoredRowCaps(unittest.TestCase):
    """The plugin sizes its answer to the server's stored-row caps, so a cap that moves on one side fails here."""

    def test_the_rows_per_agent_cap_is_the_servers_default_and_the_server_setting(self):
        plugin = _cap_of(ROWS, r"kStoreRowsPerAgent\s*=\s*([^;]+);", "kStoreRowsPerAgent")
        self.assertEqual(
            plugin, _cap_of(RESPONSE_STORE_HPP, r"kDefaultResponseMaxRowsPerAgent\s*=\s*([^;]+);",
                            "kDefaultResponseMaxRowsPerAgent"))
        self.assertEqual(
            plugin, _cap_of(SERVER_HPP, r"\bint\s+response_max_rows_per_agent\s*\{([^}]+)\}",
                            "response_max_rows_per_agent"))

    def test_the_bytes_per_row_cap_is_the_servers_ingest_cap(self):
        self.assertEqual(
            _cap_of(ROWS, r"kStoreBytesPerRow\s*=\s*([^;]+);", "kStoreBytesPerRow"),
            _cap_of(RESPONSE_STORE_CPP, r"\bkMaxIngestBytes\s*=\s*([^;]+);", "kMaxIngestBytes"))

    def test_a_line_that_does_not_match_fails_by_name(self):
        with self.assertRaisesRegex(AssertionError, "kNoSuchCap"):
            _cap_of(ROWS, r"kNoSuchCap\s*=\s*([^;]+);", "kNoSuchCap")


if __name__ == "__main__":
    unittest.main()
