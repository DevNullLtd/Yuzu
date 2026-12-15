#!/usr/bin/env python3
"""PR 1.1 outbound REST engine: the request-seam lexical gate (one definition, one file).

The engine's pure leaf code (position encoders, strict JSON, the registry, the definition model,
the request renderer and the Retry-After reader; the response evaluator comes later) must stay
neutral and pure: no vendor names, no transport, store or secret types, no logging. This gate is
lexical, so it is a floor under the unit tests, not a proof.

Checks live in PR 1.1a (1 and 5 extended to the 1.1b and 1.1c-1 files):
  1. purity: 1.1 files include no `httplib.h`, `pg/`, `*_store.hpp`, `secret_codec`,
     `secure_buffer` or `outbound_transport`.
  5. no `spdlog` include or `spdlog::` in any 1.1 file.
  7. neutrality floor: no vendor name, vendor path or vendor parameter token anywhere (comments
     and string literals included) in an `outbound_*` file under server/core/src or a test file
     named `test_outbound_*` / `outbound_*` under tests/unit/server. Exact word list, scope and
     allow-list below; tests ARE in scope (core code and tests in 1.1 use neutral names only).
 10. the routed row for the outbound REST engine exists in
     `.claude/routed-concerns-security-posture.md` and cites `docs/outbound-delivery-contract.md`.
Live from PR 1.1b:
  9. every test title named in a `kRows*` contract-row table of a 1.1 header exists as a
     `TEST_CASE` title in a `tests/unit/server/test_outbound_*.cpp` file.
Checks 2 and 3 have no target yet (PR 1.1c-1 adds no file that includes the transport header or an
outbound store): they are functions with a synthetic mutant (a self-test input that must fail) so
a target-less check cannot rot. Later PRs make them live and extend ONE_ONE_FILES.

The self-test mutates synthetic in-memory inputs only; the real-tree tests run the live checks
over the tree this file sits in.
"""
import os
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# --- scope and word list (check 7) -----------------------------------------------------------
# Scope: files directly in these directories whose name matches the prefix. Not covered: this
# file (it holds the list), content/ and the 1.11 contract suite (vendor-shaped recordings live
# there, not under these globs).
CHECK7_SCOPE = (
    ("server/core/src", "outbound_"),
    ("tests/unit/server", "test_outbound_"),
    ("tests/unit/server", "outbound_"),
)

# Names: word-bounded on both sides, case-insensitive. The space in "microsoft graph" matches any
# run of whitespace within one line; a name split across a line break is not matched.
VENDOR_NAMES = (
    "servicenow", "service-now", "salesforce", "stripe", "zendesk", "okta", "jira", "atlassian",
    "microsoft graph", "msgraph", "github", "gitlab", "pagerduty", "twilio", "datadog", "splunk",
    "sendgrid", "hubspot", "workday", "freshdesk", "opsgenie",
)  # fmt: skip
# Vendor path and parameter tokens: plain case-insensitive substrings.
VENDOR_TOKENS = (
    "hooks.slack.com", "sysparm_", "/api/now", "sys_id", "/services/data", "sobjects",
)  # fmt: skip
# Not listed on purpose: bare `slack` (it is also an ordinary word, as in "scheduling slack") and
# the generic word `vendor`.

# Allow-list: (file, listed word) exact, so a new word in the same file still fails.
ALLOW = {
    ("server/core/src/outbound_http_client.hpp", "microsoft graph"),  # :49 "One Microsoft Graph page"
}

_WORD_RE = []
for _n in VENDOR_NAMES:
    _pat = r"\b" + re.escape(_n).replace(r"\ ", r"\s+") + r"\b"
    _WORD_RE.append((_n, re.compile(_pat, re.IGNORECASE)))
for _t in VENDOR_TOKENS:
    _WORD_RE.append((_t, re.compile(re.escape(_t), re.IGNORECASE)))


def in_check7_scope(rel):
    d, _, name = rel.rpartition("/")
    return any(d == sd and name.startswith(pre) for sd, pre in CHECK7_SCOPE)


def read_scope(root, scope):
    """{relative posix path: text} for every file matching `scope` under `root`."""
    out = {}
    for sd, pre in scope:
        base = pathlib.Path(root) / sd
        if not base.is_dir():
            continue
        for e in sorted(os.scandir(base), key=lambda x: x.name):
            if e.is_file() and e.name.startswith(pre):
                out[f"{sd}/{e.name}"] = pathlib.Path(e.path).read_text(
                    encoding="utf-8", errors="replace")
    return out


def check7(files, allow=ALLOW):
    """Hits as sorted (path, line number, listed word) for every in-scope file in `files`."""
    hits = []
    for rel, text in files.items():
        if not in_check7_scope(rel):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for word, rx in _WORD_RE:
                if rx.search(line) and (rel, word) not in allow:
                    hits.append((rel, n, word))
    return sorted(hits)


# --- purity and logging (checks 1 and 5) -----------------------------------------------------
# "1.1 files": every file the 1.1 PRs create that these two checks cover; extended per PR.
ONE_ONE_FILES = (
    "server/core/src/outbound_encoders.hpp",
    "server/core/src/outbound_strict_json.hpp",
    "server/core/src/outbound_strict_json.cpp",
    "server/core/src/outbound_registry.hpp",
    "server/core/src/outbound_request_definition.hpp",
    "server/core/src/outbound_request_definition.cpp",
    "tests/unit/server/test_outbound_encoders.cpp",
    "tests/unit/server/test_outbound_strict_json.cpp",
    "tests/unit/server/test_outbound_registry.cpp",
    "tests/unit/server/test_outbound_definition_validate.cpp",
    "server/core/src/outbound_render.hpp",
    "server/core/src/outbound_render.cpp",
    "server/core/src/outbound_retry_after.hpp",
    "server/core/src/outbound_retry_after.cpp",
    "tests/unit/server/outbound_sweep_support.hpp",
    "tests/unit/server/test_outbound_render.cpp",
    "tests/unit/server/test_outbound_retry_after.cpp",
)

_INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', re.MULTILINE)


def _forbidden_include(path):
    return (
        "httplib.h" in path
        or re.search(r"(^|/)pg/", path) is not None
        or path.endswith("_store.hpp")
        or "secret_codec" in path
        or "secure_buffer" in path
        or "outbound_transport" in path
    )


def check1(files):
    """(path, include) for every forbidden include in a 1.1 file."""
    return sorted(
        (rel, inc)
        for rel, text in files.items()
        for inc in _INCLUDE_RE.findall(text)
        if _forbidden_include(inc)
    )


def check5(files):
    """Paths of 1.1 files holding a spdlog include or `spdlog::`."""
    return sorted(
        rel
        for rel, text in files.items()
        if "spdlog::" in text or any("spdlog" in inc for inc in _INCLUDE_RE.findall(text))
    )


# --- the routed row (check 10) ---------------------------------------------------------------
ROUTED_FILE = ".claude/routed-concerns-security-posture.md"
ROUTED_DOC = "docs/outbound-delivery-contract.md"
ROW_TITLE = "Outbound REST engine"


def check10(routed_text, doc_exists):
    """Problems with the routed row: absent, not three populated columns, not citing the
    contract doc in its Doc column, or the doc missing."""
    rows = [ln for ln in routed_text.splitlines()
            if ln.startswith("|") and ROW_TITLE in ln.split("|")[1]]
    if not rows:
        return ["no routed row titled " + repr(ROW_TITLE)]
    problems = []
    for ln in rows:
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) != 3 or not all(cells):
            problems.append("row does not have three populated columns")
        elif f"`{ROUTED_DOC}`" not in cells[1]:
            problems.append("the Doc column does not cite " + ROUTED_DOC)
    if not doc_exists:
        problems.append(ROUTED_DOC + " does not exist")
    return problems


# --- contract rows (check 9) -----------------------------------------------------------------
_ROWS_RE = re.compile(r"\bkRows\w*\s*\[\s*\]\s*=\s*\{(.*?)\n\s*\};", re.DOTALL)
_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_TEST_CASE_RE = re.compile(r'\bTEST_CASE\(\s*"((?:[^"\\]|\\.)*)"')


def check9(src_files, test_files):
    """(file, name) for every string literal in an initialiser of the form `kRows...[] = { ... };`
    whose closing `};` starts a line (other forms, such as a std::array, are not matched) that is
    not a TEST_CASE title in `test_files`. Every string literal in the initialiser is checked,
    not only test names."""
    titles = {t for text in test_files.values() for t in _TEST_CASE_RE.findall(text)}
    return sorted(
        (rel, name)
        for rel, text in src_files.items()
        for body in _ROWS_RE.findall(text)
        for name in _STR_RE.findall(body)
        if name not in titles
    )


# --- checks with no target yet: mutant only --------------------------------------------------
_TRANSPORT_INCLUDERS = frozenset({
    "server/core/src/outbound_prepare.hpp",
    "server/core/src/outbound_credential_injection.hpp",
})


def check2(files):
    """Only outbound_prepare.hpp and outbound_credential_injection.hpp include
    outbound_transport.hpp (the transport header itself aside)."""
    return sorted(
        rel
        for rel, text in files.items()
        if rel != "server/core/src/outbound_transport.hpp"
        and rel not in _TRANSPORT_INCLUDERS
        and any(i.endswith("outbound_transport.hpp") for i in _INCLUDE_RE.findall(text))
    )


def check3(files):
    """No outbound_*_store.hpp include from a file whose own name does not start `outbound_`
    (or `test_outbound_`)."""
    return sorted(
        rel
        for rel, text in files.items()
        if not re.match(r"(test_)?outbound_", rel.rpartition("/")[2])
        and any(re.search(r"(^|/)outbound_\w+_store\.hpp$", i) for i in _INCLUDE_RE.findall(text))
    )


# --- the live run ----------------------------------------------------------------------------
def real_check7_hits(root=ROOT):
    return check7(read_scope(root, CHECK7_SCOPE))


def read_files(root, rels):
    return {
        r: (pathlib.Path(root) / r).read_text(encoding="utf-8", errors="replace") for r in rels
    }


class Check7RealTree(unittest.TestCase):
    """T-GATE7 against the tree this file sits in."""

    def test_scope_is_not_empty(self):
        files = read_scope(ROOT, CHECK7_SCOPE)
        for must in ("server/core/src/outbound_encoders.hpp",
                     "tests/unit/server/test_outbound_encoders.cpp"):
            self.assertIn(must, files)

    def test_no_vendor_names_in_outbound_files(self):
        hits = real_check7_hits()
        listing = "\n".join(f"  {p}:{n}: {w}" for p, n, w in hits)
        self.assertEqual([], hits, f"{len(hits)} neutrality-floor hits:\n{listing}")


class Check1And5RealTree(unittest.TestCase):
    def setUp(self):
        self.files = read_files(ROOT, ONE_ONE_FILES)

    def test_purity(self):
        self.assertEqual([], check1(self.files))

    def test_no_spdlog(self):
        self.assertEqual([], check5(self.files))


class Check9RealTree(unittest.TestCase):
    """Every contract-row test title in the 1.1 headers is a real TEST_CASE title."""

    def test_row_titles_are_real_test_cases(self):
        src = {rel: text for rel, text in read_files(ROOT, ONE_ONE_FILES).items()
               if rel.startswith("server/core/src/")}
        tests = read_scope(ROOT, (("tests/unit/server", "test_outbound_"),))
        tables = [b for text in src.values() for b in _ROWS_RE.findall(text)]
        # not vacuous: the definition header holds three tables, the render header two and the
        # Retry-After header one
        self.assertGreaterEqual(len(tables), 6)
        self.assertEqual([], check9(src, tests))


class Check7Mutants(unittest.TestCase):
    """Each synthetic input below must fail (or, where stated, pass)."""

    SRC = "server/core/src/outbound_x.hpp"

    def test_every_listed_word_fails(self):
        for word in VENDOR_NAMES:
            text = "// talks to " + word.replace(" ", "  ") + " today\n"
            self.assertTrue(check7({self.SRC: text}), word)
        for tok in VENDOR_TOKENS:
            self.assertTrue(check7({self.SRC: f'const char* k = "a{tok}b";\n'}), tok)

    def test_every_scope_glob_is_covered(self):
        for sd, pre in CHECK7_SCOPE:
            for ext in (".hpp", ".cpp", ".md"):
                self.assertTrue(check7({f"{sd}/{pre}new{ext}": "stripe\n"}), (sd, pre, ext))

    def test_case_insensitive_and_whole_text(self):
        self.assertTrue(check7({self.SRC: "// STRIPE\n"}))
        self.assertTrue(check7({self.SRC: 'auto s = "StRiPe";\n'}))
        self.assertTrue(check7({self.SRC: "int a;\n/* GitHub */\n"}))
        self.assertEqual([(self.SRC, 2, "github")], check7({self.SRC: "int a;\n/* GitHub */\n"}))

    def test_names_need_word_boundaries_tokens_do_not(self):
        for ok in ("stripes", "x_okta", "jirafe", "githubs", "workdays"):
            self.assertEqual([], check7({self.SRC: ok + "\n"}), ok)
        self.assertTrue(check7({self.SRC: "xsys_idx\n"}))

    def test_slack_and_vendor_alone_pass(self):
        self.assertEqual([], check7({self.SRC: "// scheduling slack, kSchedSlack, vendor\n"}))

    def test_outside_scope_passes(self):
        for rel in ("server/core/src/other.hpp", "server/core/src/sub/outbound_x.hpp",
                    "tests/unit/server/other_outbound_x.cpp", "tests/unit/test_outbound_x.cpp",
                    "tests/test_outbound_seam_lexical.py", "content/outbound_x.json",
                    "agents/shared/outbound_x.hpp"):
            self.assertEqual([], check7({rel: "stripe sys_id\n"}), rel)

    def test_allow_list_is_exact_file_and_word(self):
        f = "server/core/src/outbound_http_client.hpp"
        self.assertEqual([], check7({f: "/// One Microsoft Graph page\n"}))
        self.assertEqual([], check7({f: "/// One microsoft  graph page\n"}))
        self.assertEqual([(f, 2, "stripe")], check7({f: "/// One Microsoft Graph page\nstripe\n"}))
        # the same word in any other file still fails
        self.assertTrue(check7({self.SRC: "/// One Microsoft Graph page\n"}))

    def test_real_http_client_file_is_clean_apart_from_the_allow_list(self):
        rel = "server/core/src/outbound_http_client.hpp"
        if (ROOT / rel).is_file():
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            self.assertEqual([], check7({rel: text}))
            self.assertTrue(check7({rel: text}, allow=set()))


class Check10(unittest.TestCase):
    GOOD = ("| **Outbound REST engine: encoders.** A rule. | `docs/outbound-delivery-contract.md` "
            "| `security-guardian` on `x.hpp` |\n")

    def test_real_row_exists_and_cites_the_doc(self):
        text = (ROOT / ROUTED_FILE).read_text(encoding="utf-8")
        self.assertEqual([], check10(text, (ROOT / ROUTED_DOC).is_file()))

    def test_mutants_fail(self):
        self.assertEqual([], check10("| a | b | c |\n" + self.GOOD, True))
        self.assertTrue(check10("| a | b | c |\n", True))  # no row
        self.assertTrue(check10(self.GOOD.replace("docs/outbound-delivery-contract.md", "docs/x.md"), True))
        self.assertTrue(check10(self.GOOD.replace("`security-guardian` on `x.hpp`", " "), True))
        self.assertTrue(check10(self.GOOD, False))  # doc missing
        # the doc cited only in the title cell does not count
        self.assertTrue(check10(
            "| **Outbound REST engine** `docs/outbound-delivery-contract.md` | `docs/x.md` | `a` |\n",
            True))


class Check1And5Mutants(unittest.TestCase):
    SRC = "server/core/src/outbound_x.hpp"

    def test_forbidden_includes_fail(self):
        for inc in ("<httplib.h>", '"httplib.h"', "<pg/conn.hpp>", '"outbound_registry_store.hpp"',
                    '"secret_codec.hpp"', '"yuzu/secure_buffer.hpp"', '"outbound_transport.hpp"'):
            self.assertTrue(check1({self.SRC: f"#include {inc}\n"}), inc)
        self.assertTrue(check1({self.SRC: "  #  include <httplib.h>\n"}))

    def test_allowed_includes_pass(self):
        ok = '#include <array>\n#include <yuzu/log_token.hpp>\n#include "outbound_url_policy.hpp"\n'
        self.assertEqual([], check1({self.SRC: ok}))
        # a comment is not an include
        self.assertEqual([], check1({self.SRC: "// #include <httplib.h>\n"}))

    def test_spdlog_fails(self):
        self.assertTrue(check5({self.SRC: "#include <spdlog/spdlog.h>\n"}))
        self.assertTrue(check5({self.SRC: "void f() { spdlog::info(1); }\n"}))
        self.assertEqual([], check5({self.SRC: "int logging_is_not_here;\n"}))


class TargetlessMutants(unittest.TestCase):
    def test_check2_transport_include_outside_the_two_files_fails(self):
        inc = '#include "outbound_transport.hpp"\n'
        self.assertTrue(check2({"server/core/src/outbound_render.cpp": inc}))
        self.assertEqual([], check2({"server/core/src/outbound_prepare.hpp": inc}))
        self.assertEqual(
            [], check2({"server/core/src/outbound_credential_injection.hpp": inc}))
        self.assertEqual([], check2({"server/core/src/outbound_x.hpp": '#include <array>\n'}))

    def test_check3_store_include_outside_outbound_fails(self):
        inc = '#include "outbound_queue_store.hpp"\n'
        self.assertTrue(check3({"server/core/src/webhook_store.cpp": inc}))
        self.assertEqual([], check3({"server/core/src/outbound_enqueue.cpp": inc}))
        self.assertEqual([], check3({"tests/unit/server/test_outbound_queue.cpp": inc}))

    def test_check9_row_naming_a_missing_test_fails(self):
        rows = ('inline constexpr ContractRow kRowsX[] = {\n'
                '    {1, "pos exists", "neg exists"},\n'
                '    {2, "pos exists", "neg missing"},\n'
                '};\n')
        tests = {"tests/unit/server/test_outbound_x.cpp":
                 'TEST_CASE("pos exists", "[a]") {}\nTEST_CASE( "neg exists", "[a]") {}\n'}
        self.assertEqual([("server/core/src/outbound_x.hpp", "neg missing")],
                         check9({"server/core/src/outbound_x.hpp": rows}, tests))
        self.assertEqual([], check9({"server/core/src/outbound_x.hpp": "int x;\n"}, tests))


if __name__ == "__main__":
    unittest.main()
