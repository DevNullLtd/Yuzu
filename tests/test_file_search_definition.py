#!/usr/bin/env python3
"""test_file_search_definition.py -- pins the definition YAML to the plugin: the row_kind-first
field_1..field_6 columns and the row_kind enum (each of the ten kinds a slice emits must also be a
`"<kind>|"` row prefix in the headers that format it; the planned-leg `status` row is gone with the
last planned leg), the root (the POSIX and the Windows forms), pattern, kinds, cursor, version and product grammar with
its bounds read from the headers that enforce them, the approval mode against the catalogue fragment's
gate, and the never-disclosed wording.

Runnable standalone: `python3 tests/test_file_search_definition.py` (how meson runs it; a bare
pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "file_search.yaml"
FRAGMENT = (REPO_ROOT / "server" / "core" / "src" / "capability_decls"
            / "plugin_action_catalogue_file_search.hpp")
PLUGIN_SRC = REPO_ROOT / "agents" / "plugins" / "file_search" / "src"
SHARED = REPO_ROOT / "agents" / "shared"
ROW_HEADERS = [PLUGIN_SRC / "file_search_rows.hpp", PLUGIN_SRC / "file_search_extents.hpp",
               SHARED / "file_search_coverage.hpp", SHARED / "file_search_names.hpp"]

EXPECTED_COLUMNS = ["row_kind"] + [f"field_{i}" for i in range(1, 7)]
# The ten row kinds of a slice, in the order the plugin documents them (`version` follows `extents` and is
# written only with a version or product filter). Every leg ships (Linux, macOS and Windows), so there is no
# planned-leg `status` row any more.
SLICE_ROW_KINDS = ["match", "extents", "version", "volume", "gap", "gaps_dropped", "volumes_dropped",
                   "coverage", "cursor", "search"]
ROW_KINDS = SLICE_ROW_KINDS
KINDS_ENUM = ["files", "directories", "both"]


def _int_constant(path: Path, name: str) -> int:
    """The value of `name = <digits>` or `name = <a> * <b>` (digit separators allowed) in `path`;
    a missing constant is a failure, never a vacuous pass."""
    m = re.search(rf"\b{name}\s*=\s*([0-9']+)(?:\s*\*\s*([0-9']+))?\s*;", path.read_text(encoding="utf-8"))
    assert m, f"{name} not found in {path.name}"
    value = int(m.group(1).replace("'", ""))
    if m.group(2):
        value *= int(m.group(2).replace("'", ""))
    return value


def _definition(index: int = 0) -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    assert [d["spec"]["execution"]["action"] for d in docs] == ["search", "package_files"], \
        "file_search.yaml defines exactly two actions, search then package_files"
    return docs[index]


class FileSearchDefinitionColumns(unittest.TestCase):
    def test_row_kind_leads_and_the_columns_match_the_wire_row(self):
        names = [c["name"] for c in _definition()["spec"]["result"]["columns"]]
        self.assertEqual(names, EXPECTED_COLUMNS)

    def test_row_kind_values_are_the_shapes_the_plugin_emits_today(self):
        row_kind = _definition()["spec"]["result"]["columns"][0]
        self.assertEqual(row_kind["values"], ROW_KINDS)
        self.assertNotIn("status", row_kind["values"])  # the planned-leg row is gone
        self.assertNotIn("status:", row_kind["description"])

    def test_every_slice_row_kind_is_a_row_prefix_in_the_headers(self):
        text = "\n".join(p.read_text(encoding="utf-8") for p in ROW_HEADERS)
        for kind in SLICE_ROW_KINDS:
            with self.subTest(kind=kind):
                self.assertRegex(text, rf'"{kind}\|"', f"no `\"{kind}|\"` row prefix in the row headers")

    def test_every_column_describes_the_kinds_it_serves(self):
        # A column whose description names no row kind of the slice is a dead column.
        columns = _definition()["spec"]["result"]["columns"]
        for col in columns[1:]:
            with self.subTest(column=col["name"]):
                self.assertTrue(any(f"{k}:" in col["description"] for k in SLICE_ROW_KINDS),
                                col["name"])


class FileSearchDefinitionParameters(unittest.TestCase):
    def _params(self) -> dict:
        return _definition()["spec"]["parameters"]

    def test_root_and_pattern_are_required_and_the_rest_are_optional(self):
        self.assertEqual(self._params()["required"], ["root", "pattern"])
        self.assertEqual(sorted(self._params()["properties"]),
                         ["cursor", "kinds", "pattern", "product", "root", "version"])

    def test_kinds_enum_and_default(self):
        kinds = self._params()["properties"]["kinds"]
        self.assertEqual(kinds["validation"]["enum"], KINDS_ENUM)
        self.assertEqual(kinds["default"], "files")

    def test_bounds_equal_the_ones_the_agent_enforces(self):
        props = self._params()["properties"]
        self.assertEqual(props["root"]["validation"]["maxLength"],
                         _int_constant(PLUGIN_SRC / "file_search_rows.hpp", "kMaxRootBytes"))
        self.assertEqual(props["pattern"]["validation"]["maxLength"],
                         _int_constant(SHARED / "file_search_query.hpp", "kMaxPatternBytes"))
        # The filters' bounds are the grammar's own, in the query header.
        self.assertEqual(props["version"]["validation"]["maxLength"],
                         _int_constant(SHARED / "file_search_query.hpp", "kMaxVersionFilterBytes"))
        self.assertEqual(props["product"]["validation"]["maxLength"],
                         _int_constant(SHARED / "file_search_query.hpp", "kMaxProductFilterBytes"))
        # The longest cursor accepted is the fs1 token plus the volume prefix around it.
        request = (PLUGIN_SRC / "file_search_request.hpp").read_text(encoding="utf-8")
        m = re.search(r"kMaxRequestCursorBytes\s*=\s*fsr::kMaxCursorTokenBytes\s*\+\s*(\d+)\s*;", request)
        self.assertTrue(m, "kMaxRequestCursorBytes initializer not found in file_search_request.hpp")
        self.assertEqual(props["cursor"]["validation"]["maxLength"],
                         _int_constant(SHARED / "file_search_cursor.hpp", "kMaxCursorTokenBytes")
                         + int(m.group(1)))
        # The server refuses an instruction parameter value over kMaxParamValueLen on every execute
        # surface, so a cursor the definition admits must be one a client can pass back.
        self.assertLessEqual(props["cursor"]["validation"]["maxLength"],
                             _int_constant(REPO_ROOT / "server" / "core" / "src" / "bundle_service.hpp",
                                           "kMaxParamValueLen"))

    def test_root_pattern_is_an_absolute_path_prefix_in_either_form(self):
        root = re.compile(self._params()["properties"]["root"]["validation"]["pattern"])
        for ok in ("/", "/home", "/srv/data/", "/Users/x", "/x", "C:\\x", "c:\\", "C:/x",
                   "\\\\?\\Volume{0f1e2d3c-1111-2222-3333-44445555aabb}\\",
                   "\\\\?\\volume{0f1e2d3c-1111-2222-3333-44445555aabb}\\dir",
                   # the agent takes the prefix in any case (file_search_win_rules.hpp, starts_icase)
                   "\\\\?\\VOLUME{0f1e2d3c-1111-2222-3333-44445555aabb}\\",
                   "\\\\?\\vOlUmE{0f1e2d3c-1111-2222-3333-44445555aabb}\\dir"):
            self.assertTrue(root.search(ok), ok)
        # the all-volumes token and the label spelling of the rows (a volume with no letter included)
        for ok in ("*", "/C:", "/C:/Windows", "/c:/dir", "/Volume{0f1e2d3c-1111-2222-3333-44445555aabb}/dir"):
            self.assertTrue(root.search(ok), ok)
        for bad in ("", "home", "./x", "../x", " /x", "C:", "C:x", "\\foo", "relative\\dir",
                    "**", "*x", "x*", "* ", "*/"):
            self.assertFalse(root.search(bad), bad)

    def test_the_all_volumes_root_is_the_token_the_agent_reads_and_its_limits_are_stated(self):
        token = re.search(r'kAllVolumesRoot\s*=\s*"([^"]+)"', (SHARED / "file_search_volume_plan.hpp")
                          .read_text(encoding="utf-8"))
        self.assertTrue(token, "kAllVolumesRoot not found in file_search_volume_plan.hpp")
        self.assertEqual(token.group(1), "*")
        root = " ".join(self._params()["properties"]["root"]["description"].split())
        description = " ".join(_definition()["metadata"]["description"].split())
        budget = re.search(r"kVolumeDiscoveryDeadline\{([0-9']+)\}",
                           (PLUGIN_SRC / "file_search_win.cpp").read_text(encoding="utf-8"))
        self.assertTrue(budget, "kVolumeDiscoveryDeadline not found in file_search_win.cpp")
        seconds = int(budget.group(1).replace("'", "")) // 1000
        for text in (root, description):
            self.assertIn(f"{seconds} second budget", text)
            self.assertIn("mount_table_unreadable", text)
        for phrase in ("* alone", "volume_unreadable", "snapshot", "firmlinks_only", "overlay mounted at /"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, description)

    def test_the_product_filter_is_a_pattern_with_the_agents_bounds(self):
        text = " ".join(self._params()["properties"]["product"]["description"].split())
        stars = _int_constant(SHARED / "file_search_query.hpp", "kMaxStars")
        over = _int_constant(SHARED / "binary_version.hpp", "kMaxProductNameBytes")
        self.assertIn(f"At most {stars} *", text)
        self.assertIn(f"over {over} bytes", text)
        self.assertIn("version_unreadable", text)
        self.assertNotIn("for equality", text)  # a pattern, not an equality test

    def test_the_volume_reasons_named_are_the_coverage_tokens(self):
        coverage = (SHARED / "file_search_coverage.hpp").read_text(encoding="utf-8")
        reasons = _definition()["spec"]["result"]["columns"][4]["description"]
        for token in ("volume_unreadable", "snapshot", "firmlinks_only"):
            with self.subTest(token=token):
                self.assertIn(f'return "{token}";', coverage)
                self.assertIn(token, reasons)

    def test_root_description_names_the_root_tokens(self):
        text = " ".join(self._params()["properties"]["root"]["description"].split())
        for token in ("root_is_link", "root_not_found", "root_not_a_directory", "root_unc", "root_device_path"):
            with self.subTest(token=token):
                self.assertIn(token, text)


class FileSearchDefinitionContract(unittest.TestCase):
    def test_identity_platforms_gather_approval_and_compatibility_are_pinned(self):
        doc = _definition()
        spec = doc["spec"]
        self.assertEqual(doc["metadata"]["id"], "crossplatform.file_search.search")
        self.assertEqual(spec["execution"]["plugin"], "file_search")
        self.assertEqual(spec["execution"]["action"], "search")
        self.assertEqual(spec["platforms"], ["windows", "linux", "darwin"])
        for column in spec["result"]["columns"]:
            self.assertEqual(column["platforms"], ["windows", "linux", "darwin"], column["name"])
        self.assertEqual(spec["execution"]["concurrency"], "per-device")
        self.assertEqual(spec["gather"]["ttlSeconds"], 300)
        self.assertEqual(spec["permissions"]["executeRoles"], ["admin"])
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["file_search"])
        self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
        self.assertEqual(doc["status"]["phase"], "active")

    def test_approval_mode_matches_the_catalogue_gate(self):
        fragment = FRAGMENT.read_text(encoding="utf-8")
        gates = re.findall(r"\.execute_gate\s*=\s*ExecuteGate::(\w+)\s*,", fragment)
        # role-gated <-> ExecuteGate::AdminOrApproval (test_capability_gate_consistency.py maps it)
        self.assertEqual(gates, ["AdminOrApproval", "AdminOrApproval"])
        for index in (0, 1):
            self.assertEqual(_definition(index)["spec"]["approval"]["mode"], "role-gated")

    def test_description_states_the_never_disclosed_wording(self):
        text = " ".join(_definition()["metadata"]["description"].lower().split())
        for phrase in (
            "names, types, sizes, times and extents", "only when a version or product filter is present",
            "never signature-checked", "no file content is returned or hashed", "on by default",
            "forensics:read", "not a snapshot",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)


class PackageFilesDefinition(unittest.TestCase):
    KINDS = ["package", "match", "extents", "volume", "gap", "gaps_dropped", "files", "coverage", "search"]
    HEADER = PLUGIN_SRC / "file_search_package.hpp"

    def test_identity_platforms_approval_and_compatibility_are_pinned(self):
        doc = _definition(1)
        spec = doc["spec"]
        self.assertEqual(doc["metadata"]["id"], "crossplatform.file_search.package_files")
        self.assertEqual(spec["execution"]["plugin"], "file_search")
        self.assertEqual(spec["type"], "question")
        self.assertEqual(spec["platforms"], ["windows", "linux", "darwin"])
        self.assertEqual(spec["execution"]["concurrency"], "per-device")
        self.assertEqual(spec["permissions"]["executeRoles"], ["admin"])
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["file_search"])
        self.assertEqual(doc["status"]["phase"], "active")

    def test_parameters_and_their_bounds_are_the_agent_s(self):
        params = _definition(1)["spec"]["parameters"]
        self.assertEqual(params["required"], ["package"])
        props = params["properties"]
        self.assertEqual(sorted(props), ["list", "offset", "package"])
        self.assertEqual(props["package"]["validation"]["maxLength"],
                         _int_constant(self.HEADER, "kMaxPackageNameBytes"))
        offset = re.compile(props["offset"]["validation"]["pattern"])
        self.assertTrue(offset.search("") and offset.search("120"))
        self.assertFalse(offset.search("-1") or offset.search("1x"))
        # The digest's grammar is the agent's to refuse (bad_list). A schema pattern for an optional
        # digest cannot be satisfied by the UAT runner's synthesised values (test_instructions_runner_params.py).
        self.assertEqual(props["list"]["validation"], {"maxLength": 16})

    def test_columns_row_kinds_and_their_prefixes(self):
        columns = _definition(1)["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], ["row_kind"] + [f"field_{i}" for i in range(1, 9)])
        self.assertEqual(columns[0]["values"], self.KINDS)
        text = "\n".join(p.read_text(encoding="utf-8") for p in ROW_HEADERS + [self.HEADER])
        for kind in self.KINDS:
            with self.subTest(kind=kind):
                self.assertRegex(text, rf'"{kind}\|', f"no `\"{kind}|\"` row prefix in the row headers")
        for col in columns[1:]:
            with self.subTest(column=col["name"]):
                self.assertTrue(any(f"{k}:" in col["description"] for k in self.KINDS), col["name"])

    def test_the_request_refusal_tokens_are_named(self):
        header = self.HEADER.read_text(encoding="utf-8")
        reason = _definition(1)["spec"]["result"]["columns"][2]["description"]
        tokens = re.findall(r'std::unexpected\("(\w+)"\)', header)
        self.assertGreaterEqual(len(tokens), 5)
        for token in tokens + ["list_changed", "no_package_database", "unsupported"]:
            with self.subTest(token=token):
                self.assertIn(token, reason)

    def test_description_states_the_never_disclosed_wording(self):
        text = " ".join(_definition(1)["metadata"]["description"].lower().split())
        for phrase in (
            "names, types, sizes, times and extents", "opened and never read", "no file content is read or hashed",
            "linux only", "on by default", "forensics:read", "not a snapshot", "an approval for each call",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
