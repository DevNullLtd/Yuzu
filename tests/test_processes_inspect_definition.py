#!/usr/bin/env python3
"""test_processes_inspect_definition.py -- pins the definition YAML's result columns (the
row_kind-first, field_1..field_4 name sequence and the row_kind enum) to the row layout
processes_inspect_parsers.hpp emits, the parameter contract (required pid and facet, the
closed facet enum, the pid and start_time patterns) and the never-disclosed wording, so a
reordered or renamed column or a widened parameter fails here rather than only in a dashboard.
It compares the YAML with the literals below, except the facet enum, which it compares with the
`kFacetNames` initializer in processes_inspect_parsers.hpp (the one list the plugin parses
against), so a facet added to the C++ alone fails here; it reads nothing else from the C++.

Runnable standalone: `python3 tests/test_processes_inspect_definition.py` (how meson runs it;
a bare pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content/definitions/process_introspect.yaml"
LISTING = REPO_ROOT / "content" / "definitions" / "processes.yaml"
MATCHER_TEST = REPO_ROOT / "tests" / "unit" / "server" / "test_result_set_matcher.cpp"
PARSERS = (REPO_ROOT / "agents" / "plugins" / "processes" / "src"
           / "processes_inspect_parsers.hpp")

LEGS = PARSERS.with_name("processes_inspect_legs.hpp")

EXPECTED_COLUMNS = ["row_kind"] + [f"field_{i}" for i in range(1, 5)]
ROW_KINDS = ["status", "target", "limit", "sigmask", "cap", "seccomp", "oom", "sched"]


def _facets_from_header() -> list:
    """The names in `kFacetNames{...}`; an empty capture is a failure, never a vacuous pass."""
    m = re.search(r"kFacetNames\s*\{([^}]*)\}", PARSERS.read_text(encoding="utf-8"))
    assert m, "kFacetNames initializer not found in processes_inspect_parsers.hpp"
    names = re.findall(r'"([a-z_]+)"', m.group(1))
    assert names, "kFacetNames initializer holds no facet names"
    return names


def _definition() -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    assert len(docs) == 1, "the definition file defines exactly one action (inspect)"
    return docs[0]


class ProcessesInspectDefinitionColumns(unittest.TestCase):
    def test_row_kind_leads_and_the_columns_match_the_wire_row(self):
        names = [c["name"] for c in _definition()["spec"]["result"]["columns"]]
        self.assertEqual(names, EXPECTED_COLUMNS)

    def test_row_kind_values_are_the_shapes_the_plugin_emits_today(self):
        row_kind = _definition()["spec"]["result"]["columns"][0]
        self.assertEqual(row_kind["values"], ROW_KINDS)


    def test_a_degraded_answer_is_not_a_clean_non_member(self):
        self.assertIs(_definition()["spec"]["result"].get("partialWhenConstrained"), True)
        self.assertRegex(MATCHER_TEST.read_text(encoding="utf-8"),
                         r'kInspectSchema =\s*R"\(\{"partialWhenConstrained":true,')

    def test_row_kind_is_the_row_discriminator(self):
        self.assertIs(_definition()["spec"]["result"]["columns"][0].get("discriminator"), True)

    def test_the_server_tests_copy_of_the_schema_has_the_same_columns(self):
        schema = re.search(r"kInspectSchema =(.*?);\n", MATCHER_TEST.read_text(encoding="utf-8"),
                           re.S)
        self.assertIsNotNone(schema, "kInspectSchema not found in the matcher test")
        self.assertEqual(re.findall(r'"name":"([a-z0-9_]+)"', schema.group(1)),
                         [c["name"] for c in _definition()["spec"]["result"]["columns"]])


class ProcessesInspectDefinitionParameters(unittest.TestCase):
    def _params(self) -> dict:
        return _definition()["spec"]["parameters"]

    def test_pid_and_facet_are_required_and_start_time_is_optional(self):
        self.assertEqual(self._params()["required"], ["pid", "facet"])
        self.assertEqual(sorted(self._params()["properties"]), ["facet", "pid", "start_time"])

    def test_facet_enum_is_kfacetnames(self):
        self.assertEqual(self._params()["properties"]["facet"]["validation"]["enum"],
                         _facets_from_header())

    def test_pid_and_start_time_patterns(self):
        props = self._params()["properties"]
        pid = re.compile(props["pid"]["validation"]["pattern"])
        for ok in ("1", "9", "10", "4242", "99999999", "123456789", "999999999", "1000000000",
                   "1999999999", "2147483647"):
            self.assertTrue(pid.fullmatch(ok), ok)
        for bad in ("", "0", "01", "-1", "1 ", "abc", "12345678901",
                    "2147483648", "2999999999", "3999999999", "9999999999"):
            self.assertFalse(pid.fullmatch(bad), bad)
            # the server matches unanchored (RE2 PartialMatch): a dropped outer group would
            # let `^a|b$` match a longer string on one arm only, so search must refuse too
            self.assertFalse(pid.search(bad), bad)
        # Exactness at every arm edge: for each prefix of INT32_MAX padded to ten digits with
        # 0s and with 9s, the values one either side must be accepted iff 1..INT32_MAX.
        max_pid, digits = 2147483647, str(2147483647)
        for pad in "09":
            for cut in range(len(digits) + 1):
                edge = int((digits[:cut] + pad * len(digits))[:len(digits)])
                for n in (edge - 1, edge, edge + 1):
                    if n < 0:
                        continue
                    with self.subTest(n=n):
                        self.assertEqual(bool(pid.fullmatch(str(n))), 1 <= n <= max_pid, n)
                        self.assertEqual(bool(pid.search(str(n))), 1 <= n <= max_pid, n)
        st = re.compile(props["start_time"]["validation"]["pattern"])
        for ok in ("", "0123abcd.1", "0123abcd.18446744073709551615"):
            self.assertTrue(st.fullmatch(ok), ok)
        for bad in ("0123ABCD.1", "0123abcd", "0123abc.1", "0123abcd.", "0123abcd.1|x",
                    "0123abcd.123456789012345678901", "zz"):
            self.assertFalse(st.fullmatch(bad), bad)

    def test_start_time_description_names_the_target_row_as_the_source(self):
        text = " ".join(self._params()["properties"]["start_time"]["description"].split())
        self.assertIn("field 2 of the `target` row", text)
        self.assertIn("no other plugin or action emits it", text)


class ProcessesInspectDefinitionContract(unittest.TestCase):
    def test_identity_platforms_gather_approval_and_compatibility_are_pinned(self):
        doc = _definition()
        spec = doc["spec"]
        self.assertEqual(doc["metadata"]["id"], "crossplatform.process_introspect.inspect")
        self.assertEqual(spec["execution"]["plugin"], "processes")
        self.assertEqual(spec["execution"]["action"], "inspect")
        self.assertEqual(spec["platforms"], ["windows", "linux", "darwin"])
        self.assertEqual(spec["execution"]["concurrency"], "per-device")
        self.assertEqual(spec["gather"]["ttlSeconds"], 300)
        # auto <-> ExecuteGate::None, and the roles of the process listing
        listing = next(d for d in yaml.safe_load_all(LISTING.read_text(encoding="utf-8"))
                       if d and d["metadata"]["id"] == "crossplatform.process.list")["spec"]
        self.assertEqual(spec["approval"]["mode"], listing["approval"]["mode"])
        self.assertEqual(spec["permissions"]["executeRoles"],
                         listing["permissions"]["executeRoles"])
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["processes"])
        self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
        self.assertEqual(doc["status"]["phase"], "active")

    def test_every_cited_status_token_uses_a_prefix_of_the_legs_header(self):
        prefixes = re.findall(r'k(?:Mac|Win)?Tok = "([a-z:_]+)"', LEGS.read_text(encoding="utf-8"))
        self.assertEqual(prefixes, ["linux:processes:inspect:", "macos:processes:inspect:",
                                    "windows:processes:inspect:"])
        cited = re.findall(r"\b(?:linux|macos|windows):[a-z_]+:[a-z_:]+",
                           DEFINITION.read_text(encoding="utf-8"))
        self.assertTrue(cited)
        for token in cited:
            with self.subTest(token=token):
                self.assertTrue(token.startswith(tuple(prefixes)), token)

    def test_description_states_one_process_and_never_disclosed_and_no_gate(self):
        metadata = _definition()["metadata"]
        text = " ".join(metadata["description"].lower().split())
        for phrase in (
            "one process on one device", "file or memory contents", "environment values",
            "socket payloads", "command-line arguments",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for phrase in ("forensics", "approval", "off until enabled", "default-off", "tier"):
            with self.subTest(absent=phrase):
                self.assertNotIn(phrase, text)
        self.assertNotIn("forensics", metadata["tags"])


if __name__ == "__main__":
    unittest.main()
