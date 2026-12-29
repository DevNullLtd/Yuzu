#!/usr/bin/env python3
"""test_certificates_definition.py -- pins the `security.certificates.discover`, `security.certificates.scan` and
`security.certificates.walk` definitions to the plugin that answers them (ADR-3010; the scan definition shares
discover's result columns and filters, takes its one keystore password by reference (ADR-3011), and states the window,
tiers, depth and unsupported formats the code holds; the walk definition states the bounds of certificates_walk.hpp):
the row_kind-first field_1..field_N columns against the row shapes
agents/shared/cert_rows.hpp documents and writes, the thirteen row kinds, every parameter and its bound
against the header that enforces it (the convenience table is read from cert_filter.hpp, so a parameter
added there without a definition entry fails here), the approval mode against the catalogue gate, the
wording that must not drift, and the roadmap acceptance that nothing shipped under content/ seeds a result
set from the certificates plugin (the plugin's stored rows are in the Forensics read tier, which a
result-set membership read never serves).

Runnable standalone: `python3 tests/test_certificates_definition.py` (how meson runs it; a bare
pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTENT = REPO_ROOT / "content"
DEFINITION = CONTENT / "definitions" / "certificates.yaml"
FRAGMENT = (REPO_ROOT / "server" / "core" / "src" / "capability_decls"
            / "plugin_action_catalogue_certificates.hpp")
SHARED = REPO_ROOT / "agents" / "shared"
PLUGIN_SRC = REPO_ROOT / "agents" / "plugins" / "certificates" / "src"
PROTOCOLS_MODEL = PLUGIN_SRC / "protocols_model.hpp"
PROTOCOLS_LEGS = PLUGIN_SRC / "protocols_legs.hpp"
PROTOCOLS_ACTION = PLUGIN_SRC / "protocols_action.hpp"
CERT_ROWS = SHARED / "cert_rows.hpp"
CERT_COVERAGE = SHARED / "cert_coverage.hpp"
CERT_FILTER = SHARED / "cert_filter.hpp"
CERT_OBJECT = SHARED / "cert_object.hpp"
DISCOVER = PLUGIN_SRC / "certificates_discover.hpp"
CURSOR = PLUGIN_SRC / "certificates_cursor.hpp"
GOVERNOR = PLUGIN_SRC / "certificates_governor.hpp"
CONTAINED = PLUGIN_SRC / "certificates_contained.hpp"
BUNDLE_SERVICE = REPO_ROOT / "server" / "core" / "src" / "bundle_service.hpp"
README = REPO_ROOT / "agents" / "plugins" / "certificates" / "README.md"

DISCOVER_ID = "security.certificates.discover"
LOGIN_ID = "security.certificates.login_keychain"
PROTOCOLS_ID = "security.certificates.protocols"
SCAN_ID = "security.certificates.scan"
WALK_ID = "security.certificates.walk"
DELETE_ID = "security.certificates.delete"
DELETE = PLUGIN_SRC / "certificates_delete.hpp"
LINUX_PLAN = PLUGIN_SRC / "certificates_discover_linux_plan.hpp"
SECRET_PARAM = "keystore_secret_ref"  # the one parameter of scan that names a keystore password (a reference)
SCAN = PLUGIN_SRC / "certificates_scan.hpp"
WALK = PLUGIN_SRC / "certificates_walk.hpp"
ALL_OS = ["windows", "linux", "darwin"]
# The window of an RFC 3339 UTC instant (YYYY-MM-DDTHH:MM:SSZ): certificates_discover.hpp parse_as_of
# takes either this or up to twelve digits, and spells the 20 as a literal.
AS_OF_MAX_LENGTH = 20
# A count parameter is at most nine digits: cert_filter.hpp `v.size() <= 9`.
COUNT_MAX = 999_999_999


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _int_constant(path: Path, name: str) -> int:
    """The value of `name = <digits>` or `name = <a> * <b>` (digit separators allowed) in `path`;
    a missing constant is a failure, never a vacuous pass."""
    m = re.search(rf"\b{name}\s*=\s*([0-9']+)(?:\s*\*\s*([0-9']+))?\s*;", _text(path))
    assert m, f"{name} not found in {path.name}"
    value = int(m.group(1).replace("'", ""))
    if m.group(2):
        value *= int(m.group(2).replace("'", ""))
    return value


def _definitions() -> list:
    docs = [d for d in yaml.safe_load_all(_text(DEFINITION)) if d]
    assert [d["metadata"]["id"] for d in docs] == [
        DELETE_ID, DISCOVER_ID, LOGIN_ID, PROTOCOLS_ID, SCAN_ID, WALK_ID], (
        "certificates.yaml defines delete, discover, login_keychain, protocols, scan, walk")
    return docs


def _definition() -> dict:
    return _definitions()[1]


def _login_definition() -> dict:
    return _definitions()[2]


def _protocols() -> dict:
    return _definitions()[3]


def _delete_definition() -> dict:
    return _definitions()[0]


def _scan_definition() -> dict:
    return _definitions()[4]


def _walk_definition() -> dict:
    return _definitions()[5]


def _row_shapes() -> dict:
    """{row kind: [column names after the kind]} from the ROW SHAPES block of cert_rows.hpp's banner."""
    shapes = {}
    for m in re.finditer(r"^ \*   (\w+)((?:\|[^|\n]+)*)\s*$", _text(CERT_ROWS), re.M):
        shapes[m.group(1)] = [c for c in m.group(2).split("|") if c]
    assert shapes, "no row shapes found in the cert_rows.hpp banner"
    return shapes


def _row_kinds() -> list:
    m = re.search(r"kRowKinds\s*=\s*\{\{?([^}]*)\}\}?\s*;", _text(CERT_ROWS))
    assert m, "kRowKinds not found in cert_rows.hpp"
    return re.findall(r'"(\w+)"', m.group(1))


def _convenience() -> list:
    """[(parameter, rewrite)] from the kConvenience table of cert_filter.hpp."""
    m = re.search(r"kConvenience\[\]\s*=\s*\{(.*?)\n\};", _text(CERT_FILTER), re.S)
    assert m, "kConvenience not found in cert_filter.hpp"
    rows = re.findall(r'\{"(\w+)",\s*"[^"]+",\s*Op::\w+,\s*Rewrite::(\w+)\}', m.group(1))
    assert rows, "no kConvenience rows parsed"
    return rows


def _source_kinds() -> list:
    m = re.search(r"kSourceKinds\s*=\s*\{\{?([^}]*)\}\}?\s*;", _text(DISCOVER))
    assert m, "kSourceKinds not found in certificates_discover.hpp"
    return re.findall(r'"(\w+)"', m.group(1))


def _coverage_reasons() -> list:
    m = re.search(r"kReasons\s*=\s*\{\{?([^}]*)\}\}?\s*;", _text(CERT_COVERAGE))
    assert m, "kReasons not found in cert_coverage.hpp"
    return re.findall(r'"(\w+)"', m.group(1))


def _eku_names() -> list:
    m = re.search(r"kEkuNames\[\]\s*=\s*\{(.*?)\n\};", _text(CERT_FILTER), re.S)
    assert m, "kEkuNames not found in cert_filter.hpp"
    return re.findall(r'\{"(\w+)",\s*"[0-9.]+"\}', m.group(1))


def _key_table() -> list:
    """[(key, type, where, meaning)] from kKeyTable in cert_rows.hpp, spelled as the README table spells them."""
    m = re.search(r"kKeyTable\[\]\s*=\s*\{(.*?)\n\};", _text(CERT_ROWS), re.S)
    assert m, "kKeyTable not found in cert_rows.hpp"
    rows = re.findall(r'\{"([^"]+)",\s*FieldType::(\w+),\s*KeyWhere::(\w+),\s*"([^"]*)"\}', m.group(1))
    assert len(rows) > 100, "kKeyTable parsed to too few rows"
    types = {"text": "text", "integer": "int", "time": "time", "oid": "oid", "bytes": "bytes", "boolean": "bool"}
    where = {"field": "`field` row", "prop": "`prop` row", "occ_column": "`occ` column", "object": "the object"}
    return [(k, types[ty], where[w], d.replace("|", "\\|")) for k, ty, w, d in rows]


def _words(text: str) -> str:
    return " ".join(text.lower().split())


class CertificatesDiscoverColumns(unittest.TestCase):
    def test_row_kind_leads_and_the_columns_are_the_widest_row(self):
        shapes = _row_shapes()
        widest = max(len(cols) for cols in shapes.values())
        names = [c["name"] for c in _definition()["spec"]["result"]["columns"]]
        self.assertEqual(names, ["row_kind"] + [f"field_{i}" for i in range(1, widest + 1)])

    def test_row_kind_values_are_the_thirteen_shapes_cert_rows_writes(self):
        kinds = _row_kinds()
        self.assertEqual(len(kinds), 13)
        row_kind = _definition()["spec"]["result"]["columns"][0]
        self.assertEqual(row_kind["values"], kinds)
        self.assertEqual(sorted(_row_shapes()), sorted(kinds), "the banner documents every kind and no other")

    def test_every_row_kind_is_written_by_cert_rows(self):
        text = _text(CERT_ROWS)
        for kind in _row_kinds():
            with self.subTest(kind=kind):
                if kind == "discover":  # the one trailer builder takes its kind; the driver names it
                    self.assertIn("std::string row(kind);", text)
                    self.assertIn('std::string_view trailer_kind = "discover";', _text(DISCOVER), "the driver does not name the discover trailer")
                    self.assertIn("trailer_row(kind,", _text(DISCOVER), "the driver does not write the trailer from its kind")
                    continue
                self.assertRegex(text, rf'std::string row = "{kind}"', f"no writer starts a `{kind}` row")

    def test_each_column_names_every_kind_that_fills_it(self):
        columns = {c["name"]: c for c in _definition()["spec"]["result"]["columns"]}
        for kind, cols in _row_shapes().items():
            for i in range(1, len(cols) + 1):
                with self.subTest(kind=kind, field=i):
                    self.assertRegex(columns[f"field_{i}"]["description"], rf"(?<![\w]){kind}(?![\w])",
                                     f"field_{i} does not describe {kind}")

    def test_every_column_is_on_every_os(self):
        for column in _definition()["spec"]["result"]["columns"]:
            with self.subTest(column=column["name"]):
                self.assertEqual(column["platforms"], ALL_OS)


class CertificatesDiscoverParameters(unittest.TestCase):
    def _params(self) -> dict:
        return _definition()["spec"]["parameters"]

    def test_the_parameters_are_the_four_fixed_ones_and_the_convenience_table(self):
        convenience = [name for name, _ in _convenience()]
        self.assertEqual(len(convenience), 16, "the description says sixteen convenience parameters")
        self.assertEqual(sorted(self._params()["properties"]),
                         sorted(["source_kinds", "where", "as_of", "cursor"] + convenience))
        self.assertNotIn("required", self._params())

    def test_no_parameter_has_a_default(self):
        # An absent parameter is not sent; a default would put a predicate (or a cursor) in every request.
        for name, prop in self._params()["properties"].items():
            with self.subTest(parameter=name):
                self.assertNotIn("default", prop)

    def test_bounds_equal_the_ones_the_agent_enforces(self):
        props = self._params()["properties"]
        self.assertEqual(props["where"]["validation"]["maxLength"], _int_constant(CERT_FILTER, "kMaxWhereBytes"))
        self.assertEqual(props["cursor"]["validation"]["maxLength"], _int_constant(CURSOR, "kMaxCursorBytes"))
        self.assertEqual(props["as_of"]["validation"]["maxLength"], AS_OF_MAX_LENGTH)
        self.assertIn("text.size() != 20", _text(DISCOVER), "the as_of length literal moved")
        # A cursor the definition admits must be one a client can pass back through every execute surface.
        self.assertLessEqual(props["cursor"]["validation"]["maxLength"],
                             _int_constant(BUNDLE_SERVICE, "kMaxParamValueLen"))
        value_cap = _int_constant(CERT_FILTER, "kMaxPredicateValueBytes")
        for name, rewrite in _convenience():
            prop = props[name]
            with self.subTest(parameter=name):
                if rewrite in ("count", "count_plus_one"):
                    self.assertEqual(prop["type"], "int32")
                    self.assertEqual(prop["validation"], {"minimum": 0, "maximum": COUNT_MAX})
                elif rewrite in ("boolean", "kind", "key_present"):
                    self.assertEqual(prop["type"], "string")
                    self.assertIn("enum", prop["validation"])
                else:
                    self.assertEqual(prop["type"], "string")
                    self.assertEqual(prop["validation"]["maxLength"], value_cap)
        self.assertIn("v.size() <= 9", _text(CERT_FILTER), "the count digit bound moved")

    def test_enums_are_the_spellings_the_table_accepts(self):
        props = self._params()["properties"]
        filt = _text(CERT_FILTER)
        self.assertEqual(props["ca"]["validation"]["enum"], ["true", "false"])
        self.assertEqual(props["self_signed"]["validation"]["enum"], ["true", "false"])
        names = re.search(r"kKindNames\s*=\s*\{([^}]*)\}", _text(CERT_OBJECT))
        self.assertTrue(names, "kKindNames not found in cert_object.hpp")
        self.assertEqual(props["kind"]["validation"]["enum"], re.findall(r'"([^"]+)"', names.group(1)))
        self.assertIn("kind_from_name(ascii_lower(v))", filt)
        self.assertEqual(props["key_present"]["validation"]["enum"], ["true", "false", "present", "none", "unknown"])
        for spelling in ("true", "present", "false", "none", "unknown"):
            with self.subTest(spelling=spelling):
                self.assertIn(f'l == "{spelling}"', filt)

    def test_descriptions_name_the_closed_vocabularies(self):
        props = self._params()["properties"]
        kinds = _words(props["source_kinds"]["description"])
        for kind in _source_kinds():
            with self.subTest(source_kind=kind):
                self.assertIn(kind, kinds)
        eku = _words(props["eku"]["description"])
        for name in _eku_names():
            with self.subTest(eku=name):
                self.assertIn(name, eku)
        where = _words(props["where"]["description"])
        for token in ("too_many_predicates", "unknown_operator", "unknown_key", "bad_predicate", "bad_escape",
                      "bad_value", "operator_not_for_type", "where_too_long"):
            with self.subTest(token=token):
                self.assertIn(token, where)
                self.assertIn(token, _text(CERT_FILTER))
        for token in ("bad_source_kinds", "as_of_required"):
            with self.subTest(token=token):
                self.assertIn(token, _words(props["source_kinds"]["description"] + props["as_of"]["description"]))
                self.assertIn(token, _text(DISCOVER))
        self.assertIn("bad_cursor", _words(props["cursor"]["description"]))

    def test_as_of_is_demanded_where_the_agent_demands_it(self):
        text = _words(self._params()["properties"]["as_of"]["description"])
        for token in ("expires_within_days", "age_over_days", "x509.age_days", "x509.expires_in_days"):
            with self.subTest(token=token):
                self.assertIn(token, text)
        self.assertIn('p.key == "x509.age_days" || p.key == "x509.expires_in_days"', _text(DISCOVER))


class CertificatesDiscoverContract(unittest.TestCase):
    def test_identity_platforms_gather_and_compatibility_are_pinned(self):
        doc = _definition()
        spec = doc["spec"]
        self.assertEqual(spec["execution"], {"plugin": "certificates", "action": "discover",
                                             "concurrency": "per-device"})
        self.assertEqual(spec["platforms"], ALL_OS)
        self.assertEqual(spec["gather"]["ttlSeconds"], 300)
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["certificates"])
        self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
        self.assertEqual(doc["status"]["phase"], "active")
        self.assertEqual(spec["permissions"]["executeRoles"], ["endpoint-admin", "endpoint-operator", "security-admin"])

    def test_the_six_definitions_are_the_six_actions_in_order(self):
        docs = _definitions()
        self.assertEqual([d["spec"]["execution"]["action"] for d in docs],
                         ["delete", "discover", "login_keychain", "protocols", "scan", "walk"])
        self.assertEqual(docs[0]["spec"]["approval"]["mode"], "role-gated")

    def test_approval_mode_matches_the_catalogue_gate(self):
        fragment = _text(FRAGMENT)
        row = re.search(r'\.action = "discover",(.*?)\n    \},', fragment, re.S)
        self.assertTrue(row, "no discover row in the certificates fragment")
        gate = re.search(r"\.execute_gate\s*=\s*ExecuteGate::(\w+)\s*,", row.group(1))
        self.assertTrue(gate, "the discover row has no .execute_gate")
        # auto <-> ExecuteGate::None (test_capability_gate_consistency.py maps it)
        self.assertEqual(gate.group(1), "None")
        self.assertEqual(_definition()["spec"]["approval"]["mode"], "auto")
        self.assertIn("DispatchClass::ReadOnly", row.group(1))
        self.assertIn("StoredRowTier::ForensicsRead", row.group(1))

    def test_description_states_the_wording_that_must_not_drift(self):
        text = _words(_definition()["metadata"]["description"])
        for phrase in (
            "no private key is parsed or returned", "a secret key packet in a public key block or a binary keyring means no object from that file",
            "read-only", "one call is one slice",
            "a slice is not a snapshot", "coverage row", "join on id and occ_id", "on by default",
            "forensics:read", "personal data", "profile_hive_not_loaded",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        self.assertIn("profile_hive_not_loaded", _coverage_reasons())
        # What must not be claimed: a complete or exhaustive answer, and any export of a key.
        # nor that no private key is opened: a keyring file that holds a secret packet is read and refused
        for phrase in ("no entry is skipped", "exhaustive", "export the key", "snapshot of the device",
                       "no private key is opened", "no key material is returned"):
            with self.subTest(forbidden=phrase):
                self.assertNotIn(phrase, text)


def _expr(path: Path, name: str) -> int:
    """The value of `name = <a> * <b> * ...` (digit separators and u/z suffixes allowed) in `path`."""
    m = re.search(rf"\b{name}\s*(?:\{{|=)\s*((?:[0-9']+[uUzZ]*)(?:\s*\*\s*[0-9']+[uUzZ]*)*)\s*[;}}]", _text(path))
    assert m, f"{name} not found in {path.name}"
    value = 1
    for factor in re.findall(r"[0-9']+", m.group(1)):
        value *= int(factor.replace("'", ""))
    return value


def _declared_reasons() -> list:
    """The (identifier, token) pairs of protocols_model.hpp's `reason` and `bounded_reason` namespaces, in order."""
    text = _text(PROTOCOLS_MODEL)
    out = []
    for ns in ("reason", "bounded_reason"):
        m = re.search(rf"namespace {ns} \{{(.*?)\}} // namespace {ns}", text, re.S)
        assert m, f"namespace {ns} not found in protocols_model.hpp"
        out += re.findall(r'inline constexpr Reason (\w+) = "(\w+)";', m.group(1))
    return out


def _reason_table() -> list:
    """The reasons a protocols source ends with: the declared constants of protocols_model.hpp, in order."""
    names = [ident for ident, _ in _declared_reasons()]
    assert len(names) > 30, "protocols_model.hpp declares too few reasons"
    return names


def _resolve_table() -> list:
    m = re.search(r"kResolveTokens\s*=\s*\{(.*?)\};", _text(PROTOCOLS_MODEL), re.S)
    assert m, "kResolveTokens not found in protocols_model.hpp"
    names = re.findall(r"token\(Resolve::(\w+)\)", m.group(1))
    assert len(names) == 10, "kResolveTokens parsed to the wrong count"
    return names


def _enum_tokens(enum: str) -> list:
    """The tokens of protocols_model.hpp's `token(<enum>)` switch, in the enum's order."""
    m = re.search(rf"constexpr std::string_view token\({enum} \w+\) \{{(.*?)\n\}}", _text(PROTOCOLS_MODEL), re.S)
    assert m, f"token({enum}) not found in protocols_model.hpp"
    out = re.findall(rf'case {enum}::\w+:\s*return "(\w+)";', m.group(1))
    assert out, f"token({enum}) has no cases"
    return out


def _source_kinds_of_specs() -> list:
    """The source kinds protocols_legs.hpp gives a SourceSpec: the literals of its `spec_of(..., "<kind>")` calls."""
    kinds = []
    for kind in re.findall(r'spec_of\([^;]*?,\s*"(\w+)"\);', _text(PROTOCOLS_LEGS)):
        if kind not in kinds:
            kinds.append(kind)
    assert kinds, "no spec_of call found in protocols_legs.hpp"
    return kinds


def _trailer_statuses() -> list:
    """The first literal of every `trailer("<status>", ...)` call of the one driver and the protocols action."""
    found = []
    for path in (DISCOVER, PROTOCOLS_ACTION):
        for status in re.findall(r'\btrailer\(\s*"(\w+)"', _text(path)):
            if status not in found:
                found.append(status)
    return found


def _coverage_state_tokens() -> list:
    m = re.search(r"kCoverageStateTokens\s*=\s*\{([^}]*)\}", _text(CERT_COVERAGE))
    assert m, "kCoverageStateTokens not found in cert_coverage.hpp"
    return re.findall(r'"(\w+)"', m.group(1))


def _struct_shape(doc_marker: str) -> list:
    """The column names of a row shape documented as `kind|a|b|c` on the line before the struct that holds it."""
    m = re.search(rf"/// `({doc_marker}(?:\|\w+)+)`", _text(PROTOCOLS_MODEL))
    assert m, f"no row shape for {doc_marker} in protocols_model.hpp"
    return m.group(1).split("|")[1:]


class CertificatesProtocolsDefinition(unittest.TestCase):
    """The `security.certificates.protocols` definition pinned to the code that answers it."""

    def test_columns_are_the_widest_row_and_row_kind_lists_the_five_kinds(self):
        proto, binding = _struct_shape("proto"), _struct_shape("binding")
        self.assertEqual(len(proto), 9)
        self.assertEqual(len(binding), 12)
        names = [c["name"] for c in _protocols()["spec"]["result"]["columns"]]
        self.assertEqual(names, ["row_kind"] + [f"field_{i}" for i in range(1, len(binding) + 1)])
        row_kind = _protocols()["spec"]["result"]["columns"][0]
        self.assertEqual(row_kind["values"], ["proto", "binding", "coverage", "cursor", "protocols"])
        # every kind is written by the code: the two models' formatters, the shared coverage and cursor rows, the trailer
        model, action = _text(PROTOCOLS_MODEL), _text(PROTOCOLS_ACTION)
        self.assertIn('std::string r = "proto|"', model)
        self.assertIn('std::string r = "binding|"', model)
        self.assertIn('std::string row = "coverage"', _text(CERT_ROWS))
        self.assertIn('std::string row = "cursor"', _text(CERT_ROWS))
        self.assertIn('out.trailer_kind = "protocols";', action)

    def test_each_column_names_every_kind_that_fills_it(self):
        columns = {c["name"]: c for c in _protocols()["spec"]["result"]["columns"]}
        widths = {"proto": 9, "binding": 12, "coverage": 5, "cursor": 1, "protocols": 8}
        for kind, width in widths.items():
            for i in range(1, width + 1):
                with self.subTest(kind=kind, field=i):
                    self.assertRegex(columns[f"field_{i}"]["description"], rf"(?<![\w]){kind}(?![\w])",
                                     f"field_{i} does not describe {kind}")
        for column in columns.values():
            self.assertEqual(column["platforms"], ALL_OS)

    def test_the_binding_shape_is_the_one_the_resolver_fills(self):
        binding = _struct_shape("binding")
        self.assertEqual(binding[-3:], ["cert_id", "resolve", "use"])
        columns = {c["name"]: c for c in _protocols()["spec"]["result"]["columns"]}
        self.assertIn("cert_id", columns["field_10"]["description"])
        self.assertIn("resolve token", columns["field_11"]["description"])
        self.assertIn("use", columns["field_12"]["description"])

    def test_every_number_in_the_description_is_a_header_constant(self):
        text = _words(_protocols()["metadata"]["description"])
        work = _expr(PROTOCOLS_ACTION, "kProtocolsSliceWork")
        rows = _expr(PROTOCOLS_LEGS, "kMaxSourceRows")
        value = _expr(PROTOCOLS_MODEL, "kMaxProtoValueBytes")
        obj = _expr(CERT_ROWS, "kMaxObjectBytes")
        slice_bytes = _expr(CERT_ROWS, "kSliceBytes")
        for phrase in (f"{work} seconds", f"{rows} rows", f"{value // 1024} kib", f"{obj // 1048576} mib",
                       f"{slice_bytes // 1048576} mib"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_the_parameters_are_the_three_the_plugin_reads_and_their_bounds_are_the_headers(self):
        params = _protocols()["spec"]["parameters"]["properties"]
        self.assertEqual(list(params), ["family", "implementation", "cursor"])
        self.assertEqual(params["family"]["validation"]["enum"], ["all"] + _enum_tokens("Family"))
        self.assertEqual(params["implementation"]["validation"]["maxLength"],
                         _expr(PROTOCOLS_ACTION, "kMaxImplementationBytes"))
        # the parameter is NAMED `cursor`: the server erases it from approvals and records by that key name
        self.assertEqual(params["cursor"]["validation"]["maxLength"], _expr(PROTOCOLS_ACTION, "kMaxProtocolsCursorBytes"))
        self.assertIn('inline constexpr std::string_view kUnretainedInstructionParamKeys[] = {"cursor", "digests"}',
                      _text(REPO_ROOT / "server" / "core" / "src" / "sensitive_instruction_params.hpp"))
        for name in params:
            self.assertNotIn("default", params[name], "no parameter has a default")
        for token in ("bad_family", "unknown_implementation", "no_source_here"):
            self.assertIn(token, _text(PROTOCOLS_ACTION) + _text(PROTOCOLS_MODEL))
        self.assertIn("bad_cursor", _text(DISCOVER))  # the cursor check is the driver's

    def test_the_reason_and_resolve_tables_are_the_headers(self):
        columns = {c["name"]: c for c in _protocols()["spec"]["result"]["columns"]}
        reasons = _reason_table()
        self.assertEqual(len(reasons), len(set(reasons)), "protocols_model.hpp declares a reason twice")
        listed = re.search(r'"-": (.*?)\. protocols:', columns["field_4"]["description"])
        self.assertTrue(listed, "field_4 lists no reasons")
        text = listed.group(1).replace(" or ", ", ")
        self.assertEqual([t.strip() for t in text.split(",")], reasons)
        resolve = re.search(r"resolve token: (.*?)\. unreadable", columns["field_11"]["description"])
        self.assertTrue(resolve, "field_11 lists no resolve tokens")
        self.assertEqual([t.strip() for t in resolve.group(1).replace(" or ", ", ").split(",")], _resolve_table())

    def test_each_closed_vocabulary_in_the_column_text_is_the_header_enum(self):
        columns = {c["name"]: c["description"] for c in _protocols()["spec"]["result"]["columns"]}

        def after(column: str, lead: str) -> str:
            """The text of `column` from `lead` to the end of its sentence group (the next `. ` or `: `)."""
            text = columns[column]
            at = text.find(lead)
            self.assertGreaterEqual(at, 0, f"{column} does not say {lead!r}")
            return text[at + len(lead):]

        def listed(column: str, lead: str, close: str = ")") -> list:
            """`a, b or c` read after `lead`, up to `close`."""
            m = re.match(rf"([\w ,]+?){re.escape(close)}", after(column, lead))
            self.assertTrue(m, f"{column}: no list after {lead!r}")
            return [t.strip() for t in m.group(1).replace(" or ", ", ").split(",")]

        def in_order(column: str, lead: str, tokens: list) -> None:
            """Each token is named in the sentence after `lead`, in the enum's order (prose between them is allowed)."""
            sentence = re.match(r"[^.]*(?:\.[^ ][^.]*)*", after(column, lead)).group(0)
            at = 0
            for token in tokens:
                hit = re.compile(rf"\b{re.escape(token)}\b").search(sentence, at)
                self.assertTrue(hit, f"{column}: {token!r} is not named after {lead!r}, in order")
                at = hit.end()

        cases = [
            ("family", listed("field_1", "the family ("), _enum_tokens("Family")),
            ("role", listed("field_3", "the role of the setting or service ("), _enum_tokens("Role")),
            ("coverage state", listed("field_3", "coverage: the state ("), _coverage_state_tokens()),
            ("reference kind", listed("field_8", "the reference kind ("), _enum_tokens("RefKind")),
            ("source kind", listed("field_2", "coverage: the source kind ("), _source_kinds_of_specs()),
            ("trailer status", listed("field_1", "protocols: the status, ", "."), _trailer_statuses()),
        ]
        for name, in_text, in_header in cases:
            with self.subTest(vocabulary=name):
                # an enum is spelled in its order; the source kinds and the statuses are found in the code in the order
                # the code meets them, so those two are compared as sets
                if name in ("source kind", "trailer status"):
                    self.assertEqual(sorted(in_text), sorted(in_header))
                else:
                    self.assertEqual(in_text, in_header)
        with self.subTest(vocabulary="status reasons"):
            # the reasons a protocols trailer carries: each is a quoted token some code emits, and every internal_error
            # reason the one driver, the contained runner and the protocols request check write is listed
            stated = [t for t in re.match(r"([\w ,]+?),? whose trailer", after("field_2", 'protocols: the reason, or "-" (')
                                          .replace(" or ", ", ")).group(1).split(",")]
            stated = [t.strip() for t in stated if t.strip()]
            emitters = "\n".join(_text(p) for p in (DISCOVER, PROTOCOLS_ACTION, GOVERNOR, CONTAINED))
            for token in stated:
                self.assertIn(f'"{token}"', emitters, f"field_2 lists {token!r}, which no code emits")
            written = set(re.findall(r'"internal_error",\s*"(\w+)"', emitters))
            self.assertTrue(written, "no internal_error reason found in the sources")
            self.assertLessEqual(written, set(stated), "an internal_error reason the code writes is not listed in field_2")
        with self.subTest(vocabulary="origin"):
            in_order("field_4", "proto: the origin (", _enum_tokens("Origin"))
        with self.subTest(vocabulary="use"):
            in_order("field_12", "binding: the use, ", _enum_tokens("Use"))

    def test_every_reason_constant_is_in_the_table(self):
        declared = _declared_reasons()
        self.assertGreater(len(declared), 30)
        shared = _coverage_reasons()
        for ident, value in declared:
            with self.subTest(reason=ident):
                self.assertEqual(ident, value, "a reason constant is spelled as its token")
                self.assertIn(ident, shared, "a protocols reason is a token of the one shared table")

    def test_the_readme_tables_and_numbers_are_the_headers(self):
        readme = _text(README)
        section = readme[readme.index("### Protocols coverage and limits"):readme.index("### Diagrams")]

        def first_column(table_heading: str) -> list:
            rows = section[section.index(table_heading):]
            out = []
            for line in rows.splitlines()[2:]:
                if not line.startswith("|"):
                    break
                out.append(line.split("|")[1].strip().strip("`"))
            return out
        self.assertEqual(first_column("| Reason |"), _reason_table())
        self.assertEqual(first_column("| Token |"), _resolve_table())
        work = _expr(PROTOCOLS_ACTION, "kProtocolsSliceWork")
        rows = _expr(PROTOCOLS_LEGS, "kMaxSourceRows")
        value = _expr(PROTOCOLS_MODEL, "kMaxProtoValueBytes")
        obj = _expr(CERT_ROWS, "kMaxObjectBytes")
        slice_bytes = _expr(CERT_ROWS, "kSliceBytes")
        oversize = _expr(PROTOCOLS_LEGS, "kMaxOversizeReads")
        files = _expr(PROTOCOLS_LEGS, "kMaxSourceFiles")
        memo = _expr(PROTOCOLS_ACTION, "kMaxResolveMemo")
        config = _expr(PROTOCOLS_LEGS, "kMaxConfigBytes")
        text = " ".join(section.split())
        for phrase in (f"{work} seconds", f"{slice_bytes // 1048576} MiB", f"{rows} rows", f"{value // 1024} KiB",
                       f"{obj // 1048576} MiB", f"at most {memo} certificate references", f"at most {files} files",
                       f"at most four configuration files over {config // 1048576} MiB"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        self.assertEqual(oversize, 4, "the README says four oversize reads")

    def test_the_readme_source_table_names_every_source_of_every_plan(self):
        legs = _text(PROTOCOLS_LEGS)
        ids = set(re.findall(r'(?:file_source|unsupported_source|crypto_policies_source)\("((?:win|linux|mac)\.\w+)"', legs))
        ids |= set(re.findall(r'(?:registry_source)\("((?:win)\.\w+(?:\.\w+)?)"', legs))
        ids |= set(re.findall(r'schannel_algorithms\("(win\.[\w.]+)"', legs))
        ids |= {"win.schannel.protocols", "win.schannel.suite_order", "win.httpsys", "win.iis", "win.rdp", "win.sqlserver"}
        self.assertGreater(len(ids), 35)
        readme = _text(README)
        section = readme[readme.index("### Protocols sources"):readme.index("### Protocols coverage and limits")]
        for source in sorted(ids):
            short = source.split(".", 1)[1]
            with self.subTest(source=source):
                # a source is named in full, or by its suffix inside a row that names its family prefix (win.schannel.*)
                self.assertTrue(f"`{source}`" in section or f"`.{short.split('.')[-1]}`" in section, source)

    def test_identity_platforms_gather_and_compatibility_are_pinned(self):
        doc = _protocols()
        spec = doc["spec"]
        self.assertEqual(spec["execution"], {"plugin": "certificates", "action": "protocols",
                                             "concurrency": "per-device"})
        self.assertEqual(spec["platforms"], ALL_OS)
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["certificates"])
        self.assertEqual(spec["type"], "question")
        self.assertEqual(doc["status"]["phase"], "active")

    def test_approval_mode_matches_the_catalogue_gate(self):
        row = re.search(r'\.action = "protocols",(.*?)\n    \},', _text(FRAGMENT), re.S)
        self.assertTrue(row, "no protocols row in the certificates fragment")
        gate = re.search(r"\.execute_gate\s*=\s*ExecuteGate::(\w+)\s*,", row.group(1))
        self.assertTrue(gate and gate.group(1) == "None")
        self.assertEqual(_protocols()["spec"]["approval"]["mode"], "auto")
        for needle in ("DispatchClass::ReadOnly", "Mutability::None", "StoredRowTier::ForensicsRead", "RiskTier::Low"):
            self.assertIn(needle, row.group(1))
        self.assertNotIn("continuation_param", row.group(1).replace("NO continuation_param", ""))

    def test_description_states_the_wording_that_must_not_drift(self):
        text = _words(_protocols()["metadata"]["description"])
        for phrase in (
            "never a claim about the whole device", "read-only", "one call is one slice", "a slice is not a snapshot",
            "coverage row", "join on cert_id", "link_not_followed", "on by default", "forensics:read",
            "personal data", "does not make the answer partial", "a private key",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for phrase in ("no entry is skipped", "exhaustive", "export the key", "snapshot of the device",
                       "every protocol"):
            with self.subTest(forbidden=phrase):
                self.assertNotIn(phrase, text)


def _product(path: Path, name: str) -> int:
    """The value of `name = a * b * ...;` (digit separators and u/ull suffixes allowed) in `path`."""
    m = re.search(rf"\b{name}\s*=\s*([0-9'uUlL]+(?:\s*\*\s*[0-9'uUlL]+)*)\s*;", _text(path))
    assert m, f"{name} not found in {path.name}"
    value = 1
    for term in m.group(1).split("*"):
        value *= int(re.sub(r"[uUlL']", "", term))
    return value


def _constant_list(path: Path, name: str) -> list:
    """The string literals of `name = {...};` (an array of views) in `path`."""
    m = re.search(rf"\b{name}\s*=\s*\{{\{{?([^;]*?)\}}\}}?\s*;", _text(path), re.S)
    assert m, f"{name} not found in {path.name}"
    return re.findall(r'"([^"]*)"', m.group(1))


def _root_specs(name: str) -> list:
    m = re.search(rf"\b{name}\s*=\s*\{{\{{(.*?)\}}\}}\s*;", _text(SCAN), re.S)
    assert m, f"{name} not found in certificates_scan.hpp"
    return [(p, int(d)) for p, d in re.findall(r'\{"([^"]+)",\s*(\d+)\}', m.group(1))]


NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}


class CertificatesLoginKeychainDefinition(unittest.TestCase):
    """The login_keychain definition: discover's rows and filters over one source read in a user's session, so
    macOS only, with the session parameter of a session action and the rows the agent writes around the plugin's."""

    def test_it_is_discovers_rows_and_filters_read_in_a_users_session(self):
        login, disc = _login_definition(), _definition()
        self.assertEqual(login["spec"]["execution"],
                         {"plugin": "certificates", "action": "login_keychain", "concurrency": "per-device"})
        self.assertEqual(login["spec"]["platforms"], ["darwin"])
        self.assertEqual(login["spec"]["type"], "question")
        self.assertEqual(login["spec"]["approval"]["mode"], "auto")
        self.assertEqual(login["spec"]["compatibility"]["requiredPlugins"], ["certificates"])
        self.assertEqual(login["status"]["phase"], "active")
        params = login["spec"]["parameters"]["properties"]
        dparams = disc["spec"]["parameters"]["properties"]
        self.assertEqual(sorted(params), sorted([*dparams, "session_user"]))
        self.assertEqual(next(iter(params)), "source_kinds")
        self.assertEqual(params["session_user"]["maxLength"], 256)
        for name, prop in params.items():
            if name not in ("source_kinds", "cursor", "session_user"):
                self.assertEqual(prop, dparams[name], name)
        self.assertEqual(params["cursor"]["validation"], dparams["cursor"]["validation"])

    def test_the_row_kinds_add_the_agents_three_and_drop_gap(self):
        columns = _login_definition()["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], [c["name"] for c in _definition()["spec"]["result"]["columns"]])
        self.assertEqual(sorted(columns[0]["values"]),
                         sorted([k for k in _row_kinds() if k != "gap"] + ["user", "session", "status"]))
        for column in columns:
            self.assertEqual(column["platforms"], ["darwin"], column["name"])
        for kind in ("user", "session", "status"):
            self.assertIn(f"{kind}:", columns[1]["description"])

    def test_the_bounds_it_states_are_the_ones_the_header_holds(self):
        header = _text(PLUGIN_SRC / "certificates_login_keychain.hpp")
        self.assertIn("kLoginSliceBytes = 896u * 1024;", header)
        desc = _login_definition()["metadata"]["description"]
        for phrase in ("896 KiB", "60 seconds", "status|not_reachable", "mac:login"):
            self.assertIn(phrase, desc)

    def test_approval_mode_matches_the_catalogue_gate(self):
        row = re.search(r'\.action = "login_keychain",(.*?)\n    \},', _text(FRAGMENT), re.S)
        self.assertTrue(row, "no login_keychain row in the certificates fragment")
        self.assertIn("ExecuteGate::None", row.group(1))
        self.assertIn("DispatchClass::ReadOnly", row.group(1))
        self.assertIn("StoredRowTier::ForensicsRead", row.group(1))


class CertificatesScanDefinition(unittest.TestCase):
    """The scan definition: the same rows, filters and cursor as discover over a different plan, one parameter that
    names a keystore password by reference and none that carries one, and every bound it states pinned to the
    constant the agent enforces."""

    def test_it_is_the_same_rows_and_filters_with_its_own_action_gate_and_vocabulary(self):
        scan, disc = _scan_definition(), _definition()
        self.assertEqual(scan["spec"]["execution"], {"plugin": "certificates", "action": "scan", "concurrency": "per-device"})
        self.assertEqual(scan["spec"]["result"]["columns"], disc["spec"]["result"]["columns"])
        self.assertEqual(sorted(scan["spec"]["parameters"]["properties"]),
                         sorted([*disc["spec"]["parameters"]["properties"], SECRET_PARAM]))
        # the instruction runner synthesises the first property: it stays source_kinds
        self.assertEqual(next(iter(scan["spec"]["parameters"]["properties"])), "source_kinds")
        for name, prop in scan["spec"]["parameters"]["properties"].items():
            if name not in ("source_kinds", "cursor", SECRET_PARAM):
                self.assertEqual(prop, disc["spec"]["parameters"]["properties"][name], name)
        self.assertEqual(scan["spec"]["platforms"], ALL_OS)
        self.assertEqual(scan["spec"]["type"], "question")
        self.assertEqual(scan["spec"]["gather"]["ttlSeconds"], 300)
        self.assertEqual(scan["status"]["phase"], "active")

    def test_the_one_secret_parameter_is_a_reference_and_no_parameter_carries_a_password(self):
        # ADR-3010 D10c, ADR-3011 checklist 7: exactly one scan parameter names a secret, it is a reference (a key,
        # never a value), and discover has none. No parameter is a path, a host or a URL for the secret to go to.
        pattern = re.compile(r"pass|secret|credential|token|pin$|key_?file", re.I)
        scan_props = _scan_definition()["spec"]["parameters"]["properties"]
        self.assertEqual([n for n in scan_props if pattern.search(n)], [SECRET_PARAM])
        self.assertEqual([n for n in _definition()["spec"]["parameters"]["properties"] if pattern.search(n)], [])
        prop = scan_props[SECRET_PARAM]
        self.assertEqual(prop["type"], "string")
        self.assertEqual(prop["validation"]["maxLength"], 128)
        text = _words(prop["description"])
        for phrase in ("reference", "never a value", "tries it first", "pluginsecret:read", "secret_not_delivered",
                       "bad_cursor", "plugin-config/certificates/<key>/secret"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for name in scan_props:
            with self.subTest(parameter=name):
                self.assertNotRegex(name, re.compile(r"(^|_)(path|file|dir|host|url|uri|address|destination)(_|$)", re.I))

    def test_the_approval_card_names_the_roots_the_formats_and_the_password_trial(self):
        # 9572: an approver agrees to what the action does, so the one line the card shows says where it reads,
        # what it reads and that a keystore password is tried.
        card = _words(_scan_definition()["spec"]["readablePayload"])
        for phrase in ("machine and per-user roots", "pem, der, pkcs#7, pkcs#12, jks, jceks", "ssh and openpgp",
                       "keystore passwords tried", "${keystore_secret_ref}", "the java default",
                       "${source_kinds}", "${where}"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, card)

    def test_the_reference_description_says_why_a_secret_is_not_delivered_and_what_the_server_checks(self):
        # 9745: secret_not_delivered gives no cause by itself, and the server checks only that the value is a
        # well-formed key: a password is never to be typed into the field.
        text = _words(_scan_definition()["spec"]["parameters"]["properties"][SECRET_PARAM]["description"])
        for phrase in ("secret_not_delivered", "three usual causes", "is mistyped", "no secret is configured",
                       "not directly connected", "before anything is stored", "recorded as the reference",
                       "never type a password here"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_the_source_kind_is_the_one_the_agent_has_and_the_others_are_refused(self):
        kinds = _constant_list(SCAN.parent / "certificates_discover.hpp", "kScanSourceKinds")
        self.assertEqual(kinds, ["file"])
        text = _words(_scan_definition()["spec"]["parameters"]["properties"]["source_kinds"]["description"])
        self.assertIn("file", text)
        self.assertIn("bad_source_kinds", text)
        for kind in _source_kinds():
            self.assertIn(kind, text)  # named as refused
        self.assertIn("bad_cursor", _words(_scan_definition()["spec"]["parameters"]["properties"]["cursor"]["description"]))

    def test_every_source_kind_the_agent_emits_is_named_where_the_kinds_are_listed(self):
        # `file` is the source kind of every scan row: it has to be in each list of kinds, not only in the request
        # vocabulary, or a reader of a coverage row or an `occ` row is told a kind that never comes
        kinds = _source_kinds() + _constant_list(DISCOVER, "kScanSourceKinds")
        self.assertIn("file", kinds)
        meaning = next(m for k, _, _, m in _key_table() if k == "occ.source_kind")
        for definition in (_definition(), _scan_definition()):
            columns = {c["name"]: c for c in definition["spec"]["result"]["columns"]}
            coverage = re.search(r"coverage: the source kind \(([^)]*)\)", columns["field_2"]["description"])
            self.assertTrue(coverage, definition["metadata"]["id"])
            for kind in kinds:
                with self.subTest(definition=definition["metadata"]["id"], kind=kind):
                    self.assertRegex(coverage.group(1), rf"(?<!\w){kind}(?!\w)")
        for kind in kinds:
            with self.subTest(key_table=kind):
                self.assertRegex(meaning, rf"(?<!\w){kind}(?!\w)")

    def test_every_windows_root_name_is_in_the_description(self):
        text = _words(_scan_definition()["metadata"]["description"])
        for path, _ in _root_specs("kWindowsProgramFilesRoots"):
            with self.subTest(root=path):
                self.assertIn(path.split("/")[0].lower(), text)

    def test_approval_mode_matches_the_catalogue_gate(self):
        row = re.search(r'\.action = "scan",(.*?)\n    \},', _text(FRAGMENT), re.S)
        self.assertTrue(row, "no scan row in the certificates fragment")
        self.assertIn("ExecuteGate::AdminOrApproval", row.group(1))
        self.assertIn('.securable = "Security"', row.group(1))
        self.assertIn("authz::Operation::Read", row.group(1))
        self.assertNotIn(".continuation_param", row.group(1))  # an approval covers one dispatch: roadmap L5
        # the reference parameter: its YAML name, the catalogue's secret parameter and escalation key, and the agent's
        # constant are one name, and a dispatch that names it is judged under PluginSecret (ADR-3011 D5)
        self.assertIn(SECRET_PARAM, _scan_definition()["spec"]["parameters"]["properties"])
        self.assertIn(f'.param_escalation_key = "{SECRET_PARAM}"', row.group(1))
        self.assertIn(f'.secret_param = "{SECRET_PARAM}"', row.group(1))
        self.assertIn('.param_escalation_securable = "PluginSecret"', row.group(1))
        self.assertIn(f'kKeystoreSecretParam = "{SECRET_PARAM}"', _text(SCAN))
        self.assertIn("DispatchClass::ReadOnly", row.group(1))
        self.assertIn("StoredRowTier::ForensicsRead", row.group(1))
        self.assertEqual(_scan_definition()["spec"]["approval"]["mode"], "role-gated")

    def test_description_states_the_wording_that_must_not_drift(self):
        text = _words(_scan_definition()["metadata"]["description"])
        for phrase in (
            "no private key is parsed or returned", "are held in a wiping type and zeroed when their owner is destroyed",
            "are freed, not wiped",
            "keystore_secret_ref", "a reference and never a value", "operator_password", "pluginsecret:read",
            "does not say whether another candidate would also have opened it",
            "read-only", "one call is one slice",
            "a slice is not a snapshot", "coverage row", "join on id and occ_id", "on by default", "forensics:read",
            "personal data", "user_dir_unmeasured", "format_unsupported", "legacy_cipher_unavailable",
            "keystore_locked", "kdf_over_bound", "store_changed_during_read", "ks.opened_with", "never the password",
            "never opened", "owner_or_link_refused", "owns it and it has one link",
            "a key comment, an option value and a known_hosts host name are never reported",
            "a secret key packet in a public key block or a binary keyring means no object from that file",
            "its x.509 blobs are format_unsupported", "that any other root of any os meets is read the same way",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for token in ("user_dir_unmeasured", "format_unsupported", "legacy_cipher_unavailable", "keystore_locked",
                      "kdf_over_bound", "store_changed_during_read", "owner_or_link_refused"):
            with self.subTest(reason=token):
                self.assertIn(token, _coverage_reasons())
        # what the code does not do: it reads a key-bearing file into memory while it parses it, so it never "opens
        # no private key" and never "holds no secret"
        for phrase in ("exhaustive", "no entry is skipped", "export the key", "snapshot of the device",
                       "no private key is opened", "holds no secret", "no key material is returned",
                       "no secret is fetched", "no password parameter", "changeit only"):
            with self.subTest(forbidden=phrase):
                self.assertNotIn(phrase, text)

    def test_the_window_tiers_depth_and_unsupported_formats_are_the_constants_the_agent_holds(self):
        text = _words(_scan_definition()["metadata"]["description"])
        discover = _text(DISCOVER)
        window = _product(PLUGIN_SRC / "certificates_discover.hpp", "kFileWindowBytes")
        self.assertIn(f"{window // (1024 * 1024)} mib", text)
        self.assertIn(f"{_product(PLUGIN_SRC / 'certificates_discover.hpp', 'kSniffBytes') // 1024} kib", text)
        self.assertIn(f"{_int_constant(SHARED / 'cert_budget.hpp', 'kMaxCertsPerSource'):,} certificates", text)
        self.assertIn(f"at most {_int_constant(SCAN, 'kMaxScanUsers')})", text)
        # each tier 1 spelling inside the sentence that lists them, never anywhere in the text: a bare token such as
        # `ks` or `der` matches elsewhere in the description and would pass whatever the list said
        listing = re.search(r"\(the extensions (.*?) and the names (.*?)\)", text)
        self.assertTrue(listing, "the sentence that lists the tier 1 extensions and names is gone")
        listed_extensions = re.findall(r"[a-z0-9]+", listing.group(1))
        listed_names = re.findall(r"[a-z0-9._]+", listing.group(2))
        for ext in _constant_list(SCAN, "kTier1Extensions"):
            self.assertIn(ext.lstrip("."), listed_extensions, ext)
        for name in _constant_list(SCAN, "kTier1Names"):
            self.assertIn(name, listed_names, name)
        for ext in _constant_list(SCAN, "kUnsupportedExtensions"):
            self.assertIn(ext.lstrip(".") if ext != ".kdb" else "kdb", text.replace("ibm kdb", "ibm kdb kdb"), ext)
        self.assertIn("cert8", text)
        self.assertIn("sst", text)
        for path, depth in _root_specs("kLinuxRoots"):
            if path in ("/etc", "/usr/local/etc"):
                self.assertIn(f"{path} to {NUMBER_WORDS[depth]} levels", text, path)
        for tier2 in _constant_list(SCAN, "kTier2Extensions"):
            self.assertTrue(tier2.startswith("."))
        self.assertIn("kScanSourceKinds", discover)

    def test_the_readme_states_the_constants_the_agent_holds(self):
        text = _text(README)
        start = text.index("### Scan locations and formats")
        end = text.index("### Diagrams")
        scan = " ".join(text[start:end].split())
        disc = PLUGIN_SRC / "certificates_discover.hpp"
        self.assertIn(f"{_product(disc, 'kFileWindowBytes') // (1024 * 1024)} MiB", scan)
        self.assertIn(f"{_product(disc, 'kSniffBytes') // 1024} KiB", scan)
        self.assertIn(f"{_product(SHARED / 'cert_budget.hpp', 'kMaxCertsPerSource'):,} certificates", scan)
        self.assertIn(f"at most {_int_constant(SCAN, 'kMaxScanUsers')} users", scan)
        self.assertIn(f"{_product(SHARED / 'cert_budget.hpp', 'kKdfMaxIterations'):,} iterations", scan)
        self.assertIn(f"{_product(SHARED / 'cert_budget.hpp', 'kKdfMaxTotalIterations'):,} iteration units", scan)
        self.assertIn(f"{_int_constant(SHARED / 'cert_budget.hpp', 'kKdfMaxEncryptedSafes')} encrypted safes", scan)
        for ext in _constant_list(SCAN, "kTier1Extensions") + _constant_list(SCAN, "kTier2Extensions"):
            self.assertIn(f"`{ext}`", scan, ext)
        for name in _constant_list(SCAN, "kTier1Names"):
            self.assertIn(f"`{name}`", scan, name)
        for path, depth in _root_specs("kLinuxRoots") + _root_specs("kMacosRoots"):
            self.assertIn(f"`{path}` {depth}", scan, path)
        for path, depth in _root_specs("kLinuxUserRoots") + _root_specs("kLinuxUserKeyRoots"):
            self.assertIn(f"`~/{path}` {depth}", scan, path)
        for reason in ("keystore_locked", "format_unsupported", "kdf_over_bound", "user_dir_unmeasured",
                       "legacy_cipher_unavailable", "store_changed_during_read", "owner_or_link_refused"):
            self.assertIn(reason, scan)
            self.assertIn(reason, _coverage_reasons())
        for fmt in ("NSS `cert8.db`", "BCFKS", "IBM KDB", "BouncyCastle UBER", "`.sst`"):
            self.assertIn(fmt, scan)
        self.assertIn("`PUT /api/v1/plugin-config/certificates/kill-switch?action=scan", scan)
        self.assertIn("AdminOrApproval", scan)
        # the keystore password is read by reference (ADR-3010 D10c, ADR-3011): the reference, the escalation, the token,
        # the refusal when nothing is delivered and the route that configures the secret are stated
        for phrase in (SECRET_PARAM, "PluginSecret:Read", "operator_password", "secret_not_delivered",
                       "PUT /api/v1/plugin-config/certificates/<key>/secret", "never a value"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, scan)
        for forbidden in ("No password parameter exists", "no secret is fetched", "later change on the secret plane"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, scan)


class CertificatesWalkDefinition(unittest.TestCase):
    """The walk definition: discover's rows and filters over the stages of certificates_walk.hpp, its own gate and
    vocabulary and cursor bound, and every bound it states read from the header that enforces it (never seeded from
    the value under test)."""

    def test_it_is_the_same_rows_and_filters_with_its_own_action_gate_and_vocabulary(self):
        walk, disc = _walk_definition(), _definition()
        self.assertEqual(walk["spec"]["execution"], {"plugin": "certificates", "action": "walk", "concurrency": "per-device"})
        self.assertEqual(sorted(walk["spec"]["parameters"]["properties"]), sorted(disc["spec"]["parameters"]["properties"]))
        for name, prop in walk["spec"]["parameters"]["properties"].items():
            if name not in ("source_kinds", "cursor"):
                self.assertEqual(prop, disc["spec"]["parameters"]["properties"][name], name)
        # the columns are discover's, except the one sentence that lists the kinds a coverage row can carry
        wcols, dcols = walk["spec"]["result"]["columns"], disc["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in wcols], [c["name"] for c in dcols])
        for w, d in zip(wcols, dcols):
            if w["name"] != "field_2":
                self.assertEqual(w, d, w["name"])
        self.assertEqual(walk["spec"]["platforms"], ALL_OS)
        self.assertEqual(walk["spec"]["type"], "question")
        self.assertEqual(walk["spec"]["gather"]["ttlSeconds"], 300)
        self.assertEqual(walk["status"]["phase"], "active")

    def test_no_parameter_carries_a_password_or_a_secret(self):
        for name in _walk_definition()["spec"]["parameters"]["properties"]:
            with self.subTest(parameter=name):
                self.assertNotRegex(name, re.compile(r"pass|secret|credential|token|pin$|key_?file", re.I))
        self.assertNotIn("yuzu_ctx_get_secret", _text(WALK))

    def test_the_vocabulary_and_the_cursor_bound_are_the_header_constants(self):
        kinds = _constant_list(WALK, "kWalkSourceKinds")
        self.assertEqual(kinds, _source_kinds() + _constant_list(DISCOVER, "kScanSourceKinds") + ["disk"])
        props = _walk_definition()["spec"]["parameters"]["properties"]
        text = _words(props["source_kinds"]["description"])
        for kind in kinds:
            self.assertRegex(text, rf"(?<!\w){kind}(?!\w)")
        self.assertIn("bad_source_kinds", text)
        self.assertEqual(props["cursor"]["validation"]["maxLength"], _int_constant(WALK, "kWalkMaxCursorBytes"))
        self.assertIn("bad_cursor", _words(props["cursor"]["description"]))
        # every kind the walk emits is named where the kinds are listed
        columns = {c["name"]: c for c in _walk_definition()["spec"]["result"]["columns"]}
        coverage = re.search(r"coverage: the source kind \(([^)]*)\)", columns["field_2"]["description"])
        self.assertTrue(coverage)
        meaning = next(m for k, _, _, m in _key_table() if k == "occ.source_kind")
        for kind in kinds:
            with self.subTest(kind=kind):
                self.assertRegex(coverage.group(1), rf"(?<!\w){kind}(?!\w)")
                self.assertRegex(meaning, rf"(?<!\w){kind}(?!\w)")

    def test_approval_mode_matches_the_catalogue_gate(self):
        row = re.search(r'\.action = "walk",(.*?)\n    \},', _text(FRAGMENT), re.S)
        self.assertTrue(row, "no walk row in the certificates fragment")
        self.assertIn("ExecuteGate::AdminOrApproval", row.group(1))
        self.assertIn('.continuation_param = "cursor"', row.group(1))  # the second declaring row (roadmap PR 5)
        self.assertIn("DispatchClass::ReadOnly", row.group(1))
        self.assertIn("StoredRowTier::ForensicsRead", row.group(1))
        self.assertEqual(_walk_definition()["spec"]["approval"]["mode"], "role-gated")

    def test_description_states_the_wording_that_must_not_drift(self):
        text = _words(_walk_definition()["metadata"]["description"])
        for phrase in (
            "no private key is parsed or returned", "are held in a wiping type and zeroed when their owner is destroyed",
            "are freed, not wiped",
            "no secret is fetched", "read-only", "one call is one slice", "a slice is not a snapshot", "coverage row",
            "join on id and occ_id", "on by default", "forensics:read", "personal data", "never opened",
            "then the disks", "is not followed and is not reported", "a gap row names the directory", "a path rule", "one walk runs at a time", "answers busy with the cursor it was given",
            "action_in_progress or device_busy",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for phrase in ("exhaustive", "no entry is skipped", "export the key", "snapshot of the device", "every file",
                       "no private key is opened", "holds no secret", "no key material is returned", "complete walk"):
            with self.subTest(forbidden=phrase):
                self.assertNotIn(phrase, text)

    def test_every_reason_it_names_is_in_the_closed_table_and_every_mount_reason_is_named(self):
        text = _words(_walk_definition()["metadata"]["description"])
        reasons = set(_coverage_reasons()) | set(_constant_list(CERT_COVERAGE, "kCoverageStateTokens"))
        for token in sorted(set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", text))):
            if token in ("occ_id", "opened_with", "source_kinds"):  # a column, a property and a parameter, not reasons
                continue
            if token in ("device_busy", "action_in_progress"):  # the trailer's admission reasons (certificates_governor.hpp)
                continue
            if token in _constant_list(SCAN, "kTier1Names"):  # a file name the scan rule reads, not a reason
                continue
            with self.subTest(token=token):
                self.assertIn(token, reasons)
        for token in ("network_mount", "fstype_not_allowed", "private_namespace", "duplicate_mount", "behind_network_mount",
                      "snapshot", "firmlinks_only", "user_dir_unmeasured", "reparse_point_not_read", "walk_budget", "no_progress",
                      "deadline_exceeded"):
            with self.subTest(named=token):
                self.assertIn(token, text)
        # the container and data-volume scope the walk shares with the file search's plan
        for phrase in ("the overlay mounted at / when every layer it names is a local directory",
                       "the part of it that no firmlink names is not walked", "one apfs container as one unit"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_the_bounds_it_states_are_the_constants_the_agent_holds(self):
        text = _words(_walk_definition()["metadata"]["description"])
        self.assertIn(f"{_int_constant(WALK, 'kWalkDiskDepth')} directory levels", text)
        walker = _text(SHARED / "fs_walk.hpp")
        entries = int(re.search(r"max_dir_entries\{([0-9']+)\}", walker).group(1).replace("'", ""))
        self.assertIn(f"over {entries:,} entries", text)
        budget = re.search(r"kWalkActionBudget\{(\d+)\}", _text(WALK))
        self.assertTrue(budget, "kWalkActionBudget not found in certificates_walk.hpp")
        self.assertIn(f"after {int(budget.group(1))} seconds", text)
        self.assertIn(f"{NUMBER_WORDS[_int_constant(CURSOR, 'kMaxReadTries')]} tries", text)
        window = _product(DISCOVER, "kFileWindowBytes")
        self.assertIn(f"{window // (1024 * 1024)} mib", text)
        self.assertIn(f"{_product(DISCOVER, 'kSniffBytes') // 1024} kib", text)
        self.assertIn(f"{_int_constant(SHARED / 'cert_budget.hpp', 'kMaxCertsPerSource'):,} certificates", text)
        listing = re.search(r"\(the extensions (.*?) and the names (.*?)\)", text)
        self.assertTrue(listing, "the sentence that lists the tier 1 extensions and names is gone")
        for ext in _constant_list(SCAN, "kTier1Extensions"):
            self.assertIn(ext.lstrip("."), re.findall(r"[a-z0-9]+", listing.group(1)), ext)
        for name in _constant_list(SCAN, "kTier1Names"):
            self.assertIn(name, re.findall(r"[a-z0-9._]+", listing.group(2)), name)


class CertificatesWalkReadme(unittest.TestCase):
    """The README's closed reason list is the header's, and its walk section states what the code holds."""

    def _walk_section(self) -> str:
        text = _text(README)
        start = text.index("### Walk: stages, disks and limits")
        end = text.index("### Diagrams")
        return " ".join(text[start:end].split())

    def test_the_closed_reason_list_is_the_header_table_element_for_element(self):
        coverage = next(line for line in _text(README).splitlines() if line.startswith("- **Coverage rows.**"))
        listing = coverage[coverage.index("The reasons are a closed set:"):coverage.index("`-` means none")]
        named = [word for word in re.findall(r"`(\w+)`", listing) if word not in ("scan", "walk")]  # the actions it names
        self.assertEqual(named, _coverage_reasons())

    def test_the_walk_section_states_the_constants_the_agent_holds(self):
        section = self._walk_section()
        self.assertIn(f"{_int_constant(WALK, 'kWalkDiskDepth')} directory levels", section)
        self.assertIn(f"{_int_constant(WALK, 'kMaxWalkPathBytes')} bytes", section)
        walker = _text(SHARED / "fs_walk.hpp")
        entries = int(re.search(r"max_dir_entries\{([0-9']+)\}", walker).group(1).replace("'", ""))
        self.assertIn(f"{entries:,} entries", section)
        budget = int(re.search(r"kWalkActionBudget\{(\d+)\}", _text(WALK)).group(1))
        self.assertIn(f"{budget} second", section)
        listing = int(re.search(r"kListDeadline\{(\d+)\}", _text(DISCOVER)).group(1))
        read = int(re.search(r"kFileReadDeadline\{(\d+)\}", _text(DISCOVER)).group(1))
        self.assertIn(f"list deadline ({listing} seconds)", section)
        self.assertIn(f"read deadline ({read})", section)
        self.assertLessEqual(listing + read, budget)
        self.assertIn(f"{_product(DISCOVER, 'kSniffBytes') // 1024} KiB", section)
        for reason in ("network_mount", "fstype_not_allowed", "private_namespace", "duplicate_mount", "behind_network_mount",
                       "snapshot", "firmlinks_only", "user_dir_unmeasured", "reparse_point_not_read", "root_is_link", "walk_budget",
                       "no_progress", "deadline_exceeded", "unreadable_file", "read_failed"):
            with self.subTest(reason=reason):
                self.assertIn(reason, section)
                self.assertIn(reason, _coverage_reasons() + _constant_list(CERT_COVERAGE, "kCoverageStateTokens"))
        for source in ("walk:user_directories", "walk:volumes", "walk:mounts", "walk:disks", "walk:profiles"):
            self.assertIn(source, section)
        self.assertIn("`PUT /api/v1/plugin-config/certificates/kill-switch?action=walk", section)
        self.assertIn("AdminOrApproval", section)
        self.assertIn("continuation parameter", section)
        self.assertIn("#8502", section)
        self.assertNotIn("yuzu_ctx_get_secret", section)

    def test_the_walk_section_makes_none_of_the_claims_the_code_does_not_hold(self):
        section = self._walk_section().lower()
        for phrase in ("exhaustive", "no entry is skipped", "every file", "snapshot of the device", "complete walk"):
            with self.subTest(forbidden=phrase):
                self.assertNotIn(phrase, section)
        for phrase in ("in the order met", "is not a snapshot", "named in a `gap` row with `no_progress`", "more than one chunk",
                       "reported by each stage that reads it"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section)


class CertificatesReadmeKeyTable(unittest.TestCase):
    def test_the_readme_key_table_is_the_key_table_of_the_header(self):
        lines = _text(README).splitlines()
        start = lines.index("| Key | Type | Read from | Meaning |") + 2
        got = []
        for line in lines[start:]:
            if not line.startswith("| `"):
                break
            cells = re.match(r"\| `([^`]+)` \| (\S+) \| (.+?) \| (.*) \|$", line)
            self.assertTrue(cells, line)
            got.append(cells.groups())
        self.assertEqual(got, _key_table(), "regenerate the README key table from kKeyTable (cert_rows.hpp)")

    def test_every_dynamic_key_family_is_named_in_the_readme(self):
        text = _text(README)
        for family in ("ext.<oid>", "ext.<oid>.critical", "name.<subject|issuer>.<oid>", "win.prop.<id>"):
            with self.subTest(family=family):
                self.assertIn(family, text)
        prefixes = re.search(r"kDynamicKeyPrefixes\[\]\s*=\s*\{(.*?)\};", _text(CERT_ROWS), re.S)
        self.assertEqual(re.findall(r'"([^"]+)"', prefixes.group(1)),
                         ["x509.ext.aia.", "x509.ext.sia.", "win.prop.", "ext.", "name."])


def _walk_keys(node, path=()):
    """Yield (path, key) for every mapping key in a parsed YAML document."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield path, str(k)
            yield from _walk_keys(v, path + (str(k),))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_keys(v, path + (str(i),))


def _walk_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_strings(v)


RESULT_SET_KEY = re.compile(r"result[_-]?set", re.I)


def seeds_result_set_from_certificates(doc: dict) -> bool:
    """True when one parsed document both names a result set (any mapping key spelled result_set,
    resultSet or result-set, at any depth) and the certificates plugin (the plugin name as a string
    value, or a security.certificates. definition id)."""
    if not any(RESULT_SET_KEY.search(key) for _, key in _walk_keys(doc)):
        return False
    return any(s == "certificates" or s.startswith("security.certificates.") for s in _walk_strings(doc))


class CertificatesChartNeedsForensicsRead(unittest.TestCase):
    """9410: the issuer chart reads stored certificates results, which are served only with a global
    Forensics:Read. The discover definition owns the chart and the demo pack ships it, so both say so."""

    def test_the_discover_definition_and_the_demo_pack_state_the_requirement(self):
        discover = _definition()
        self.assertEqual(discover["metadata"]["id"], DISCOVER_ID)
        chart = discover["spec"]["visualization"]
        self.assertEqual(chart["type"], "pie", "the discover definition carries the chart")
        pack = next(d for d in yaml.safe_load_all(_text(CONTENT / "packs" / "visualization-demo-pack.yaml")) if d)
        for label, text in (("discover definition", discover["metadata"]["description"]),
                            ("demo pack", pack["metadata"]["description"])):
            with self.subTest(source=label):
                words = _words(text)
                self.assertIn("global forensics:read", words)
                self.assertIn("sees that chart empty", words)

    def test_the_chart_counts_the_issuer_column_of_the_cert_rows(self):
        columns = [c["name"] for c in _definition()["spec"]["result"]["columns"]]
        chart = _definition()["spec"]["visualization"]
        shape = _row_shapes()["cert"]
        # field 0 is the row kind, field N the Nth column after it: the issuer is the column the cert row names `issuer`
        self.assertEqual(chart["whereField"], 0)
        self.assertEqual(chart["whereEquals"], "cert")
        self.assertEqual(columns[chart["labelField"]], f"field_{shape.index('issuer') + 1}")
        self.assertEqual(chart["processor"], "single_series")

    def test_the_sets_and_the_demo_pack_reference_definitions_that_exist(self):
        ids = {d["metadata"]["id"] for d in _definitions()}
        for rel in ("definitions/security_response_set.yaml", "definitions/visualization_demo_set.yaml",
                    "packs/visualization-demo-pack.yaml"):
            text = _text(CONTENT / rel)
            for ref in re.findall(r"security\.certificates\.\w+", text):
                with self.subTest(file=rel, ref=ref):
                    self.assertIn(ref, ids)


class CertificatesNeverSeedsAResultSet(unittest.TestCase):
    """Roadmap PR 2 acceptance: no shipped definition, set or pack uses `certificates` as a result-set
    source. A result set cannot be built from a Forensics-tier plugin (RESULT_SET_SOURCE_NOT_SUPPORTED), and
    every certificates row is in that tier."""

    def test_nothing_under_content_seeds_a_result_set_from_certificates(self):
        files = sorted(p for root in ("definitions", "packs") for p in (CONTENT / root).rglob("*.yaml"))
        self.assertGreater(len(files), 50, "the content walk found too few files to mean anything")
        seen_certificates = False
        for path in files:
            for doc in (d for d in yaml.safe_load_all(_text(path)) if isinstance(d, dict)):
                if any(s == "certificates" or s.startswith("security.certificates.") for s in _walk_strings(doc)):
                    seen_certificates = True
                with self.subTest(file=path.name, id=(doc.get("metadata") or {}).get("id")):
                    self.assertFalse(seeds_result_set_from_certificates(doc))
        self.assertTrue(seen_certificates, "the walk never saw a certificates reference: it is looking at nothing")

    def test_the_detector_flags_the_bad_shapes_and_passes_the_good_ones(self):
        bad = (
            {"spec": {"resultSet": {"source": "security.certificates.discover"}}},
            {"spec": {"execution": {"plugin": "certificates"}, "from_result_set": "x"}},
            {"steps": [{"result-set": {"definition": "security.certificates.discover"}}]},
        )
        for doc in bad:
            self.assertTrue(seeds_result_set_from_certificates(doc), doc)
        good = (
            {"spec": {"execution": {"plugin": "certificates"}}},
            {"contents": {"instructionDefinitions": ["security.certificates.delete"]}},
            {"spec": {"resultSet": {"source": "device.os_info.os_name"}}},
        )
        for doc in good:
            self.assertFalse(seeds_result_set_from_certificates(doc), doc)


class CertificatesShipOn(unittest.TestCase):
    """ADR-3010 D1/D11/D12: every certificates action is on by default, with no kill-switch seed.

    A default-off seed is one `seed_kill_switch_default_off("<plugin>", ...)` or `seed_default_off_row("<plugin>",
    ...)` call in the server sources; a certificates action that gains one ships unreachable until an operator
    enables it, which nothing else would notice.
    """

    ACTIONS = ("delete", "discover", "login_keychain", "protocols", "scan", "walk")

    def test_no_default_off_seed_names_certificates(self):
        seeds = []
        for src in sorted((REPO_ROOT / "server" / "core" / "src").glob("*.cpp")):
            if src.name == "plugin_config_store.cpp":  # defines the two functions
                continue
            text = src.read_text(encoding="utf-8")
            for m in re.finditer(r'seed_(?:kill_switch_default_off|default_off_row)\(\s*"([A-Za-z0-9_]+)"', text):
                seeds.append((src.name, m.group(1)))
        self.assertTrue(seeds, "no default-off seed call found: this tripwire's pattern is stale")
        self.assertEqual([s for s in seeds if s[1] == "certificates"], [])

    def test_the_enablement_units_carry_all_six_certificates_actions(self):
        text = (REPO_ROOT / "server" / "core" / "src" / "enablement_units.hpp").read_text(encoding="utf-8")
        found = re.findall(r'\{"certificates",\s*"([a-z_]+)"', text)
        self.assertEqual(sorted(found), sorted(self.ACTIONS))


WIN_READ_HPP = REPO_ROOT / "agents" / "core" / "include" / "yuzu" / "agent" / "win_cert_store_read.hpp"
WIN_READ_CPP = REPO_ROOT / "agents" / "core" / "src" / "win_cert_store_read.cpp"


def _code(path):
    """The file with // comments removed (a best-effort lexical pin, like the other tripwires here)."""
    return re.sub(r"//[^\n]*", "", path.read_text(encoding="utf-8"))


class WindowsFindPins(unittest.TestCase):
    """ADR-3008 D3/D5/D6: the Windows thumbprint find, whose body cannot run off Windows.

    The Windows-only case of test_win_cert_store_read.cpp sees none of these three, so a change that
    broke one would stay green on the Mac and Linux legs.
    """

    def test_the_export_has_no_default_argument_and_no_std_function(self):
        text = _code(WIN_READ_HPP)
        m = re.search(r"YUZU_EXPORT\s+CertStoreFind\s+read_cert_store_item_by_sha1\s*\(([^;]*)\)\s*;", text)
        self.assertIsNotNone(m, "the export's declaration was not found")
        self.assertNotIn("=", m.group(1), "a default argument on the find export")
        self.assertNotIn("std::function", m.group(1), "a std::function on the find export")

    def test_the_find_opens_the_store_read_only_and_existing_only(self):
        text = _code(WIN_READ_CPP)
        m = re.search(r"CertStoreFind\s+find_by_sha1_raw\s*\(.*?\n\}\n", text, re.S)
        self.assertIsNotNone(m, "find_by_sha1_raw was not found")
        body = m.group(0)
        self.assertIn("CertOpenStore(", body)
        self.assertIn("CERT_STORE_READONLY_FLAG", body)
        self.assertIn("CERT_STORE_OPEN_EXISTING_FLAG", body)

    def test_the_worker_owns_its_arguments_by_value(self):
        text = _code(WIN_READ_CPP)
        m = re.search(r'"cert_store_find"\s*,\s*\[([^\]]*)\]', text)
        self.assertIsNotNone(m, "the find's worker lambda was not found")
        captures = m.group(1)
        self.assertNotIn("&", captures, "the worker captures by reference: the caller's frame may be gone")
        self.assertNotEqual(captures.strip(), "=", "a default capture hides what the worker holds")


# status -> the reasons a delete call ends with under it: the closed vocabulary of certificates_delete.hpp
# (`kDeleteReasons`) and certificates_governor.hpp (the two busy reasons), and the one internal_error reason.
DELETE_STATUS_REASONS = {
    "ok": [],
    "refused": ["no_deletable_occurrence", "lookup_incomplete", "not_a_certificate", "multiple_objects",
                "other_content", "place_unreadable", "place_changed", "deadline_exceeded"],
    "failed": ["delete_failed", "delete_unverified", "still_present", "capture_orphaned"],
    "invalid": ["bad_occurrence"],
    "busy": ["action_in_progress", "device_busy"],
    "internal_error": ["action_failed"],
}


def _delete_reasons() -> list:
    m = re.search(r"kDeleteReasons\s*=\s*\{\{?([^}]*)\}\}?\s*;", _text(DELETE))
    assert m, "kDeleteReasons not found in certificates_delete.hpp"
    return re.findall(r'"(\w+)"', m.group(1))


def _linux_trust_roots() -> list:
    m = re.search(r"kLinuxTrustRoots\s*=\s*\{\{?([^}]*)\}\}?\s*;", _text(LINUX_PLAN))
    assert m, "kLinuxTrustRoots not found in certificates_discover_linux_plan.hpp"
    return re.findall(r'"([^"]+)"', m.group(1))


class CertificatesDeleteDefinition(unittest.TestCase):
    """`security.certificates.delete` takes one occurrence id and states the closed answers certificates_delete.hpp gives."""

    def test_identity_and_execution(self):
        spec = _delete_definition()["spec"]
        self.assertEqual(spec["type"], "action")
        self.assertEqual(spec["platforms"], ALL_OS)
        self.assertEqual(spec["execution"], {"plugin": "certificates", "action": "delete", "concurrency": "per-device"})
        self.assertEqual(spec["compatibility"]["requiredPlugins"], ["certificates"])
        self.assertEqual(spec["gather"]["ttlSeconds"], 60)
        self.assertEqual(_delete_definition()["status"]["phase"], "active")

    def test_the_only_parameter_is_the_occurrence_id_a_discover_row_carries(self):
        params = _delete_definition()["spec"]["parameters"]
        self.assertEqual(params["required"], ["occurrence"])
        self.assertEqual(list(params["properties"]), ["occurrence"])
        occurrence = params["properties"]["occurrence"]
        self.assertEqual(occurrence["type"], "string")
        self.assertEqual(occurrence["validation"], {"pattern": "^[0-9a-f]{32}$", "maxLength": 32})
        self.assertNotIn("default", occurrence)
        self.assertIn("occ_id", occurrence["description"])
        # the shape the plugin accepts: sc::occ_id is 32 lowercase hex digits, and the request parse refuses any other
        self.assertIn("bad_occurrence", _text(DELETE))
        self.assertEqual(_delete_definition()["spec"]["readablePayload"], "Delete certificate occurrence ${occurrence}")

    def test_approval_is_role_gated_like_the_catalogue_row(self):
        fragment = _text(FRAGMENT)
        row = re.search(r'\.action = "delete",(.*?)\n    \},', fragment, re.S)
        self.assertTrue(row, "no delete row in the certificates fragment")
        self.assertRegex(row.group(1), r"\.execute_gate\s*=\s*ExecuteGate::AdminOrApproval\s*,")
        self.assertIn("DispatchClass::Destructive", row.group(1))
        spec = _delete_definition()["spec"]
        self.assertEqual(spec["approval"]["mode"], "role-gated")
        self.assertEqual(spec["permissions"]["executeRoles"], ["endpoint-admin", "security-admin"])

    def test_the_closed_reasons_are_the_ones_the_code_has(self):
        self.assertEqual(sorted(_delete_reasons()),
                         sorted(r for reasons in DELETE_STATUS_REASONS.values() for r in reasons
                                if r not in ("action_in_progress", "device_busy", "action_failed")))
        governor = _text(GOVERNOR)
        for reason in ("action_in_progress", "device_busy"):
            self.assertIn(f'"{reason}"', governor)
        self.assertIn('"action_failed"', _text(CONTAINED))

    def test_every_status_and_reason_is_stated_under_its_status(self):
        text = _words(_delete_definition()["metadata"]["description"])
        markers = {"ok": "ok: ", "refused": "refused, with nothing changed:", "failed": "failed: ",
                   "invalid": "invalid: ", "busy": "busy: ", "internal_error": "internal_error: "}
        starts = {s: text.find(m) for s, m in markers.items()}
        for status, at in starts.items():
            self.assertGreaterEqual(at, 0, f"the description does not state the status {status}")
        order = sorted(starts, key=starts.get)
        self.assertEqual(order, list(markers), "the statuses are stated in the order ok, refused, failed, invalid, busy, internal_error")
        for i, status in enumerate(order):
            end = starts[order[i + 1]] if i + 1 < len(order) else len(text)
            segment = text[starts[status]:end]
            for reason in DELETE_STATUS_REASONS[status]:
                with self.subTest(status=status, reason=reason):
                    self.assertRegex(segment, rf"(?<![\w]){reason}(?![\w])")
        trailer = {c["name"]: c for c in _delete_definition()["spec"]["result"]["columns"]}
        for status in DELETE_STATUS_REASONS:
            with self.subTest(status=status):
                self.assertIn(status, trailer["field_1"]["description"])
        for reason in (r for rs in DELETE_STATUS_REASONS.values() for r in rs):
            with self.subTest(reason=reason):
                self.assertIn(reason, trailer["field_2"]["description"])

    def test_the_status_literals_are_the_ones_the_code_writes(self):
        found = set(re.findall(r'(?:finish\(|\{)\s*"(ok|refused|failed|invalid|busy|internal_error)"', _text(DELETE)))
        self.assertEqual(found, {"ok", "refused", "failed", "invalid", "busy"})
        self.assertIn("internal_error", _text(CONTAINED))

    def test_the_linux_places_are_the_thirteen_trust_roots(self):
        roots = _linux_trust_roots()
        self.assertEqual(len(roots), 13)
        description = _delete_definition()["metadata"]["description"]
        for root in roots:
            with self.subTest(root=root):
                self.assertEqual(len(re.findall(rf"{re.escape(root)}(?![\w/-])", description)), 1)

    def test_the_trailer_is_the_one_row_on_every_os(self):
        columns = _delete_definition()["spec"]["result"]["columns"]
        self.assertEqual([c["name"] for c in columns], ["row_kind"] + [f"field_{i}" for i in range(1, 9)])
        self.assertEqual(columns[0]["values"], ["delete"])
        for column in columns:
            with self.subTest(column=column["name"]):
                self.assertEqual(column["platforms"], ALL_OS)
        self.assertIn('"delete"', _text(DELETE))

    def test_the_readme_states_the_same_reasons_under_the_same_statuses(self):
        text = _text(README)
        line = next(l for l in text.splitlines() if l.startswith("- **Delete reasons.**"))
        listed = re.findall(r"`(\w+)`", line[:line.index("; the `busy` answer")])
        self.assertEqual(listed, _delete_reasons(), "the README list is the header's kDeleteReasons, in order")
        section = text[text.index("### Delete answers"):text.index("### Diagrams")]
        table = {}
        for status, reasons in re.findall(r"^\| `(\w+)` \| ((?:`[\w-]+`(?:, )?)+) \|", section, re.M):
            table.setdefault(status, []).extend(re.findall(r"`([\w-]+)`", reasons))
        expected = {s: (r or ["-"]) for s, r in DELETE_STATUS_REASONS.items()}
        self.assertEqual(table, expected)

    def test_the_description_states_what_is_and_is_not_removed(self):
        text = _words(_delete_definition()["metadata"]["description"])
        for phrase in ("only when it holds that one certificate and nothing else", "is not in a place delete acts on",
                       "the plugin has no restore action", "nothing a discover call kept is used",
                       "believed only when a read of the keychain does not find the certificate"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        for gone in ("thumbprint", "sha-1", "store=root", "defaults to my"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, text)


WIN_DELETE_HPP = REPO_ROOT / "agents" / "core" / "include" / "yuzu" / "agent" / "win_cert_store_delete.hpp"
WIN_DELETE_CPP = REPO_ROOT / "agents" / "core" / "src" / "win_cert_store_delete.cpp"


class WindowsDeletePins(unittest.TestCase):
    """ADR-3008 D3/D5/D6: the Windows store delete, whose body cannot run off Windows.

    The Windows-only case of test_win_cert_store_delete.cpp sees none of these three on the Mac and Linux legs.
    """

    def test_the_export_has_no_default_argument_and_no_std_function(self):
        text = _code(WIN_DELETE_HPP)
        m = re.search(r"YUZU_EXPORT\s+CertStoreDelete\s+delete_cert_store_item\s*\(([^;]*)\)\s*;", text)
        self.assertIsNotNone(m, "the export's declaration was not found")
        self.assertNotIn("=", m.group(1), "a default argument on the delete export")
        self.assertNotIn("std::function", m.group(1), "a std::function on the delete export")

    def test_the_delete_opens_the_store_existing_only(self):
        text = _code(WIN_DELETE_CPP)
        m = re.search(r"CertStoreDelete\s+delete_raw\s*\(.*?\n\}\n", text, re.S)
        self.assertIsNotNone(m, "delete_raw was not found")
        body = m.group(0)
        self.assertIn("CertOpenStore(", body)
        self.assertIn("CERT_STORE_OPEN_EXISTING_FLAG", body)
        self.assertNotIn("CERT_STORE_CREATE_NEW_FLAG", body)

    def test_the_worker_owns_its_arguments_by_value(self):
        text = _code(WIN_DELETE_CPP)
        m = re.search(r'"cert_store_delete"\s*,\s*\[([^\]]*)\]', text)
        self.assertIsNotNone(m, "the delete's worker lambda was not found")
        captures = m.group(1)
        self.assertNotIn("&", captures, "the worker captures by reference: the caller's frame may be gone")
        self.assertNotEqual(captures.strip(), "=", "a default capture hides what the worker holds")


if __name__ == "__main__":
    unittest.main()
