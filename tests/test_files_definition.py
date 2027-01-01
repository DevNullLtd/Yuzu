#!/usr/bin/env python3
"""test_files_definition.py -- pins content/definitions/files.yaml (and the search_dir definition in
t2_capabilities.yaml) to the plugin. The `search` and `package_files` definitions: the row_kind-first
field_1..field_6 columns and the row_kind enum (each of the ten kinds a slice emits must also be a
`"<kind>|"` row prefix in the headers that format it; the planned-leg `status` row is gone with the
last planned leg), the root (the POSIX and the Windows forms), pattern, kinds, cursor, version and product grammar with
its bounds read from the headers that enforce them, the approval mode against the catalogue fragment's
gate, and the never-disclosed wording. The find_by_hash definition: its parameters, the search row
columns and its limits. The search_dir definition: the same walk with kinds defaulting to directories,
so its columns, parameters and bounds are compared with the search definition's, and it alone sets
partialWhenConstrained.

Runnable standalone: `python3 tests/test_files_definition.py` (how meson runs it; a bare
pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "files.yaml"
FRAGMENT = (REPO_ROOT / "server" / "core" / "src" / "capability_decls"
            / "plugin_action_catalogue_files.hpp")
PLUGIN_SRC = REPO_ROOT / "agents" / "plugins" / "files" / "src"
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


# The files.yaml definitions in order: the two search actions, then the actions on one path.
FILE_ACTIONS = ["search", "package_files", "exists", "list_dir", "file_hash", "read", "create_temp",
                "create_temp_dir", "get_acl", "get_signature", "find_by_hash", "get_version_info"]
SEARCH_DIR_DEFINITION = REPO_ROOT / "content" / "definitions" / "t2_capabilities.yaml"


def _docs(path: Path = DEFINITION) -> list:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def _definition(index: int = 0) -> dict:
    docs = _docs()
    assert [d["spec"]["execution"]["action"] for d in docs] == FILE_ACTIONS, \
        "files.yaml defines these actions, search then package_files first"
    return docs[index]


def _by_id(definition_id: str, path: Path = DEFINITION) -> dict:
    matches = [d for d in _docs(path) if d["metadata"]["id"] == definition_id]
    assert len(matches) == 1, f"expected exactly one {definition_id}, found {len(matches)}"
    return matches[0]


def _find_by_hash() -> dict:
    return _by_id("crossplatform.files.find_by_hash")


def _search_dir() -> dict:
    return _by_id("crossplatform.files.search_dir", SEARCH_DIR_DEFINITION)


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

    def test_search_and_package_files_declare_row_kind_as_the_discriminator(self):
        # Both sit on a plugin whose other rows are key|value: without the flag a result-set
        # matcher splits their rows into key and remainder and no column ever matches.
        for index in (0, 1):
            columns = _definition(index)["spec"]["result"]["columns"]
            with self.subTest(action=FILE_ACTIONS[index]):
                self.assertEqual([c["name"] for c in columns if c.get("discriminator") is True], ["row_kind"])
                self.assertEqual(columns[0]["name"], "row_kind")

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
                         ["base_dir", "cursor", "kinds", "max_depth", "pattern", "product", "regex", "root",
                          "version"])

    def test_kinds_enum_and_default(self):
        kinds = self._params()["properties"]["kinds"]
        self.assertEqual(kinds["validation"]["enum"], KINDS_ENUM)
        self.assertEqual(kinds["default"], "files")

    def test_bounds_equal_the_ones_the_agent_enforces(self):
        props = self._params()["properties"]
        self.assertEqual(props["root"]["validation"]["maxLength"],
                         _int_constant(PLUGIN_SRC / "file_search_rows.hpp", "kMaxRootBytes"))
        self.assertEqual(props["pattern"]["validation"]["maxLength"],
                         _int_constant(SHARED / "file_search_regex.hpp", "kMaxPatternBytes"))
        self.assertEqual(props["regex"]["validation"]["enum"], ["true", "false"])
        self.assertEqual(props["regex"]["default"], "false")
        self.assertEqual(props["max_depth"]["validation"]["minimum"], 1)
        self.assertEqual(props["max_depth"]["validation"]["maximum"],
                         _int_constant(SHARED / "file_search_position.hpp", "kMaxPositionDepth"))
        self.assertEqual(props["base_dir"]["validation"]["maxLength"],
                         _int_constant(PLUGIN_SRC / "file_search_rows.hpp", "kMaxRootBytes"))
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
        self.assertEqual(doc["metadata"]["id"], "crossplatform.files.search")
        self.assertEqual(spec["execution"]["plugin"], "files")
        self.assertEqual(spec["execution"]["action"], "search")
        self.assertEqual(spec["platforms"], ["windows", "linux", "darwin"])
        for column in spec["result"]["columns"]:
            self.assertEqual(column["platforms"], ["windows", "linux", "darwin"], column["name"])
        self.assertEqual(spec["execution"]["concurrency"], "per-device")
        self.assertEqual(spec["gather"]["ttlSeconds"], 300)
        self.assertEqual(spec["permissions"]["executeRoles"], ["admin"])
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["files"])
        self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
        self.assertEqual(doc["status"]["phase"], "active")

    def test_approval_mode_matches_the_catalogue_gate(self):
        fragment = FRAGMENT.read_text(encoding="utf-8")
        gates = dict(re.findall(
            r'\.action\s*=\s*"(\w+)",[^}]*?\.execute_gate\s*=\s*ExecuteGate::(\w+)\s*,', fragment))
        self.assertEqual((gates["search"], gates["package_files"]), ("AdminOrApproval", "AdminOrApproval"))
        # role-gated <-> ExecuteGate::AdminOrApproval (test_capability_gate_consistency.py maps it)
        for index, action in enumerate(FILE_ACTIONS):
            mode = "role-gated" if gates[action] == "AdminOrApproval" else "auto"
            self.assertEqual(_definition(index)["spec"]["approval"]["mode"], mode, action)

    def test_description_states_the_never_disclosed_wording(self):
        text = " ".join(_definition()["metadata"]["description"].lower().split())
        for phrase in (
            "names, types, sizes, times and extents", "only when a version or product filter is present",
            "never signature-checked", "no file content is returned or hashed", "on by default",
            "response:read", "not a snapshot",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)


class PackageFilesDefinition(unittest.TestCase):
    KINDS = ["package", "match", "extents", "volume", "gap", "gaps_dropped", "files", "coverage", "search"]
    HEADER = PLUGIN_SRC / "file_search_package.hpp"

    def test_identity_platforms_approval_and_compatibility_are_pinned(self):
        doc = _definition(1)
        spec = doc["spec"]
        self.assertEqual(doc["metadata"]["id"], "crossplatform.files.package_files")
        self.assertEqual(spec["execution"]["plugin"], "files")
        self.assertEqual(spec["type"], "question")
        self.assertEqual(spec["platforms"], ["windows", "linux", "darwin"])
        self.assertEqual(spec["execution"]["concurrency"], "per-device")
        self.assertEqual(spec["permissions"]["executeRoles"], ["admin"])
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["files"])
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
            "linux only", "on by default", "response:read", "not a snapshot", "an approval for each call",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)


class FindByHashDefinition(unittest.TestCase):
    ROW_KINDS = ["match", "extents", "volume", "gap", "gaps_dropped", "volumes_dropped", "coverage",
                 "cursor", "search"]

    def test_runs_the_files_plugins_find_by_hash_action(self):
        execution = _find_by_hash()["spec"]["execution"]
        self.assertEqual(execution["plugin"], "files")
        self.assertEqual(execution["action"], "find_by_hash")

    def test_parameters_and_their_bounds_are_the_agent_s(self):
        params = _find_by_hash()["spec"]["parameters"]
        self.assertEqual(params["required"], ["root", "sha256"])
        props = params["properties"]
        self.assertEqual(sorted(props), ["cursor", "pattern", "root", "sha256"])
        search = _definition()["spec"]["parameters"]["properties"]
        for name in ("root", "pattern", "cursor"):
            with self.subTest(parameter=name):
                self.assertEqual(props[name]["validation"], search[name]["validation"])
        self.assertEqual(props["sha256"]["validation"], {"minLength": 64, "maxLength": 64})
        header = (PLUGIN_SRC / "file_search_request.hpp").read_text(encoding="utf-8")
        self.assertIn("query.sha256.size() != 64", header)
        self.assertIn('return "bad_sha256";', header)

    def test_the_columns_are_the_search_rows_and_row_kind_is_the_discriminator(self):
        columns = _find_by_hash()["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], EXPECTED_COLUMNS)
        self.assertEqual(columns[0]["values"], self.ROW_KINDS)
        # `discriminator: true` makes the server's result-set matcher split the rows on every pipe
        # (bind_declared_columns stores `row_discriminator`); it is on the first column only.
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual([c["name"] for c in columns if "discriminator" in c], ["row_kind"])

    def test_the_limits_and_gap_causes_stated_are_the_agent_s(self):
        doc = _find_by_hash()
        text = " ".join(doc["metadata"]["description"].split())
        legs = (PLUGIN_SRC / "file_search_legs.hpp").read_text(encoding="utf-8")
        cap = re.search(r"kSearchDigestMaxBytes\s*=\s*std::uint64_t\{(\d+)\}\s*<<\s*30", legs)
        limit = re.search(r"kSearchDigestLimit\{(\d+)\}", legs)
        self.assertTrue(cap and limit, "digest limits not found in file_search_legs.hpp")
        self.assertIn(f"over {cap.group(1)} GiB", text)
        self.assertIn(f"within {limit.group(1)} seconds", text)
        causes = doc["spec"]["result"]["columns"][2]["description"]
        tokens = (SHARED / "file_search_position.hpp").read_text(encoding="utf-8")
        for token in ("hash_unreadable", "hash_too_large", "hash_timed_out", "hash_busy", "reserved", "slice_cut"):
            with self.subTest(token=token):
                self.assertIn(f'return "{token}";', tokens)
                self.assertIn(token, causes)

    def test_does_not_opt_in_to_partial_when_constrained(self):
        # find_by_hash stays disclosure only (recorded owner ruling): a partly searched device
        # with no match is a plain non-member of a result set. Opting it in is a decision.
        self.assertNotIn("partialWhenConstrained", _find_by_hash()["spec"]["result"])


class SearchDirDefinition(unittest.TestCase):
    """search_dir is the search walk with kinds defaulting to directories."""

    def test_identity_and_approval_are_pinned(self):
        doc = _search_dir()
        self.assertEqual(doc["spec"]["execution"]["plugin"], "files")
        self.assertEqual(doc["spec"]["execution"]["action"], "search_dir")
        self.assertEqual(doc["metadata"]["version"], "1.0.0")
        self.assertEqual(doc["spec"]["platforms"], ["windows", "linux", "darwin"])
        self.assertEqual(doc["spec"]["approval"]["mode"], "role-gated")
        gates = dict(re.findall(r'\.action\s*=\s*"(\w+)",[^}]*?\.execute_gate\s*=\s*ExecuteGate::(\w+)\s*,',
                                FRAGMENT.read_text(encoding="utf-8")))
        self.assertEqual(gates["search_dir"], "AdminOrApproval")

    def test_parameters_are_the_search_s_with_no_header_filter(self):
        params = _search_dir()["spec"]["parameters"]
        search = _definition()["spec"]["parameters"]["properties"]
        self.assertEqual(params["required"], ["root", "pattern"])
        props = params["properties"]
        self.assertEqual(sorted(props),
                         ["base_dir", "cursor", "kinds", "max_depth", "pattern", "regex", "root"])
        for name, prop in props.items():
            with self.subTest(parameter=name):
                self.assertEqual(prop["validation"], search[name]["validation"])
        self.assertEqual(props["kinds"]["default"], "directories")

    def test_the_columns_are_the_search_rows_without_the_version_row(self):
        columns = _search_dir()["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], EXPECTED_COLUMNS)
        self.assertEqual(columns[0]["values"], [k for k in ROW_KINDS if k != "version"])
        self.assertIs(columns[0]["discriminator"], True)
        self.assertEqual([c["name"] for c in columns if "discriminator" in c], ["row_kind"])

    def test_a_constrained_answer_is_counted_in_agents_failed(self):
        # The server reads only a boolean true here (result_set_matcher.cpp, bind_declared_columns):
        # a device whose CONSTRAINED answer satisfies no column matcher is then counted in the
        # set's agents_failed instead of being a clean non-member. The agent answers CONSTRAINED for a
        # slice that did not search everything (file_search_execute.hpp, report_status).
        self.assertIs(_search_dir()["spec"]["result"]["partialWhenConstrained"], True)


class PathActionDefinitions(unittest.TestCase):
    def test_list_dir_columns_are_the_wire_row_after_its_tag(self):
        columns = _by_id("crossplatform.files.list_dir")["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], ["entry_name", "entry_type", "entry_size"])
        source = (PLUGIN_SRC / "files_actions.cpp").read_text(encoding="utf-8")
        self.assertIn('std::format("entry|{}|{}|{}", yuzu::filesystem::acl::row_field(entry_name), '
                      "entry_type, entry_size)", source)

    def test_no_definition_states_a_forensics_read_requirement(self):
        for doc in _docs() + [_search_dir()]:
            with self.subTest(definition=doc["metadata"]["id"]):
                self.assertNotIn("forensics", yaml.safe_dump(doc).lower())


if __name__ == "__main__":
    unittest.main()
