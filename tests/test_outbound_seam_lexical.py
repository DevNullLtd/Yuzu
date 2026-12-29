#!/usr/bin/env python3
"""PR 1.1 outbound REST engine: the request-seam lexical gate (one definition, one file).

The engine's leaf code (position encoders, strict JSON, the registry, the definition model, the
request renderer, the Retry-After reader, the response evaluator, the transport adapter and the
credential injector) must stay neutral and pure: no vendor names, no store or secret types, no
logging, and no transport include except in the two adapter headers. This gate is lexical, so it is
a floor under the unit tests, not a proof.

Checks live in PR 1.1a (1 and 5 extended to the 1.1b, 1.1c-1 and 1.1c-2 files):
  1. purity: 1.1 files include no `httplib.h`, `pg/`, `*_store.hpp`, `secret_codec`,
     `secure_buffer` or `outbound_transport`; the two adapter headers (`outbound_prepare.hpp` and
     `outbound_credential_injection.hpp`) may include `outbound_transport.hpp` and nothing else of
     that list.
  2. (live from PR 1.1c-2) no 1.1 file other than those two headers includes
     `outbound_transport.hpp`. The transport's own files and its tests are not 1.1 files.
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
Live from PR 1.2:
 11. no `server/core/src/outbound_*` file except `outbound_strict_json.cpp` holds `json::parse(`
     or `sax_parse(` (comments stripped), so one parser reads every vendor body and pack.
 12. `outbound_pack.{hpp,cpp}` construct no `json_pointer`; `parse_pack_pointer` builds them all.
 13. `server.cpp` calls `load_packs(kBundledOutboundPacks)` and the failure branch sets
     `startup_failed_`. A source scan only; it does not prove behaviour.
Live from PR 1.1c-2:
  6. every header name in the brace list of `forbidden_header` in `outbound_transport.cpp` (the
     names the transport owns) is also reserved by the registry (`kReservedHeaders` or the
     `Proxy-` prefix), so a definition cannot set a header the transport refuses.
Live from PR 1.6:
 16. the sender's wiring in `server.cpp`: made after the request store, its members declared after
     the enqueue service, its thread under the job's assertion and leader gate, and the thread joined
     before the sender and the stores are reset. A source scan; it does not prove behaviour. Check 14
     also requires the connection store's destination-mismatch sink to be wired.
Live from PR 1.7:
 16 (extended). the audit reconciler's thread is wired the same way (declared, started under
     `lifecycle_mu_` with the same recheck, under its own job's assertion and leader gate) and joined
     before the sender thread, the sender and the stores.
 17. `outbound_sender.cpp` starts a thread only inside `WorkerGroup`, whose destructor and
     `join_all` join every thread; it never detaches one. So the one join of the sender thread in
     `server.cpp` covers every worker `run()` started. A source scan; it does not prove behaviour.
Live from PR 1.10:
 15 (extended), 16 (extended). the retention instance (`outbound_request_retention_`) is declared
     and made after the request store, and reset after the preflight thread is joined and before
     the request store. A source scan; it does not prove behaviour. The retention gate
     (tests/test_outbound_retention_lexical.py) checks the job block itself.
Check 3 has no target yet (no file includes an outbound store): it is a function with a synthetic
mutant (a self-test input that must fail) so a target-less check cannot rot. A later PR makes it
live and extends ONE_ONE_FILES.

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
    "server/core/src/outbound_outcome_rules.hpp",
    "server/core/src/outbound_outcome_rules.cpp",
    "server/core/src/outbound_prepare.hpp",
    "server/core/src/outbound_credential_injection.hpp",
    "tests/unit/server/test_outbound_outcome_rules.cpp",
    "tests/unit/server/test_outbound_extraction.cpp",
    "tests/unit/server/test_outbound_prepare.cpp",
    "tests/unit/server/test_outbound_injection.cpp",
    "tests/unit/server/test_outbound_injection_freed.cpp",
    "server/core/src/outbound_pack.hpp",
    "server/core/src/outbound_pack.cpp",
    "tests/unit/server/outbound_header_names.hpp",
    "tests/unit/server/test_outbound_pack.cpp",
    "server/core/src/outbound_connection.hpp",
    "server/core/src/outbound_connection.cpp",
    "tests/unit/server/outbound_connection_support.hpp",
    "tests/unit/server/test_outbound_connection.cpp",
    "server/core/src/outbound_sha256.hpp",
    "server/core/src/outbound_request.hpp",
    "server/core/src/outbound_request.cpp",
    "tests/unit/server/outbound_request_support.hpp",
    "tests/unit/server/test_outbound_request.cpp",
)

# The only two 1.1 files that may include outbound_transport.hpp (checks 1 and 2).
_TRANSPORT_INCLUDERS = frozenset({
    "server/core/src/outbound_prepare.hpp",
    "server/core/src/outbound_credential_injection.hpp",
})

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
    """(path, include) for every forbidden include in a 1.1 file. The two files in
    _TRANSPORT_INCLUDERS may include outbound_transport.hpp (exactly that file name); every other
    forbidden include is still refused in them."""
    return sorted(
        (rel, inc)
        for rel, text in files.items()
        for inc in _INCLUDE_RE.findall(text)
        if _forbidden_include(inc)
        and not (rel in _TRANSPORT_INCLUDERS and inc.rpartition("/")[2] == "outbound_transport.hpp")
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


# --- the transport's header names against the registry (check 6) ----------------------------------
TRANSPORT_CPP = "server/core/src/outbound_transport.cpp"
REGISTRY_HPP = "server/core/src/outbound_registry.hpp"
_STR_OR_COMMENT_RE = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
_FORBIDDEN_FN_RE = re.compile(
    r"\bbool\s+forbidden_header\s*\([^)]*\)\s*noexcept\s*\{(.*?)\n\}", re.DOTALL)
_BRACE_LIST_RE = re.compile(r"\{([^{}]*)\}")
_RESERVED_LIST_RE = re.compile(r"\bkReservedHeaders\s*\{(.*?)\}", re.DOTALL)


def _strip_comments(text):
    """`text` with comments blanked; string literals kept."""
    return _STR_OR_COMMENT_RE.sub(
        lambda m: m.group(0) if m.group(0).startswith('"') else " ", text)


def _literals(text):
    return [m for m in _STR_RE.findall(text)]


def transport_header_names(transport_text):
    """The names in the brace list of `forbidden_header`, or None when the function or its list is
    not found."""
    fn = _FORBIDDEN_FN_RE.search(_strip_comments(transport_text))
    if fn is None:
        return None
    lst = _BRACE_LIST_RE.search(fn.group(1))
    return None if lst is None else _literals(lst.group(1))


def reserved_header_names(registry_text):
    """The names in `kReservedHeaders`, or None when the list is not found."""
    m = _RESERVED_LIST_RE.search(_strip_comments(registry_text))
    return None if m is None else _literals(m.group(1))


def check6(transport_text, registry_text):
    """Problems: the function or the registry list not found, no names, or a name the transport
    refuses that the registry does not reserve (compared without regard to letter case; any name
    starting `Proxy-` is reserved)."""
    names = transport_header_names(transport_text)
    reserved = reserved_header_names(registry_text)
    if names is None:
        return ["forbidden_header (or its list of names) not found in the transport source"]
    if reserved is None:
        return ["kReservedHeaders not found in the registry"]
    if not names:
        return ["forbidden_header lists no names"]
    lowered = {r.lower() for r in reserved}
    return [
        f"{n!r} is refused by the transport but not reserved by the registry"
        for n in names
        if n.lower() not in lowered and not n.lower().startswith("proxy-")
    ]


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


# --- check 2: the transport header has two includers among the 1.1 files -----------------------
def check2(files):
    """Only outbound_prepare.hpp and outbound_credential_injection.hpp include
    outbound_transport.hpp (the transport header itself aside). `files` are 1.1 files."""
    return sorted(
        rel
        for rel, text in files.items()
        if rel != "server/core/src/outbound_transport.hpp"
        and rel not in _TRANSPORT_INCLUDERS
        and any(i.endswith("outbound_transport.hpp") for i in _INCLUDE_RE.findall(text))
    )


# --- check 3: who may include an outbound store -----------------------------------------------
# The two files outside the engine that wire and probe the connection store.
STORE_INCLUDERS = ("server/core/src/health_routes.cpp", "server/core/src/server.cpp")
def check3(files):
    """No outbound_*_store.hpp include from a file whose own name does not start `outbound_`
    (or `test_outbound_`)."""
    return sorted(
        rel
        for rel, text in files.items()
        if not re.match(r"(test_)?outbound_", rel.rpartition("/")[2])
        and any(re.search(r"(^|/)outbound_\w+_store\.hpp$", i) for i in _INCLUDE_RE.findall(text))
    )


# --- one parser (check 11) --------------------------------------------------------------------
_PARSE_RE = re.compile(r"json::parse\s*\(|sax_parse\s*\(", re.IGNORECASE)
STRICT_JSON_CPP = "server/core/src/outbound_strict_json.cpp"


def check11(files):
    """Paths of `server/core/src/outbound_*` files, the strict parser aside, that hold
    `json::parse(` or `sax_parse(` outside comments."""
    return sorted(
        rel
        for rel, text in files.items()
        if rel != STRICT_JSON_CPP and _PARSE_RE.search(_strip_comments(text))
    )


# --- no pointer built by the pack parser (check 12) -------------------------------------------
PACK_FILES = ("server/core/src/outbound_pack.hpp", "server/core/src/outbound_pack.cpp")
_POINTER_CTOR_RE = re.compile(r"json_pointer\s*[({]")


def check12(files):
    """Paths of pack files that construct a `json_pointer`, comments aside."""
    return sorted(
        rel for rel, text in files.items() if _POINTER_CTOR_RE.search(_strip_comments(text))
    )


# --- the boot hook (check 13) -----------------------------------------------------------------
SERVER_CPP = "server/core/src/server.cpp"
_BOOT_CALL_RE = re.compile(r"\bload_packs\s*\(\s*kBundledOutboundPacks\s*\)")
_FAIL_BRANCH_RE = re.compile(r"if\s*\(\s*!\s*(\w+)\s*\)\s*\{(.*?)\n\s*\}", re.DOTALL)


def check13(server_text):
    """Problems with the boot hook: no `load_packs(kBundledOutboundPacks)` call, or no
    `if (!<result>) { ... startup_failed_ = true; ... }` after it."""
    code = _strip_comments(server_text)
    call = _BOOT_CALL_RE.search(code)
    if call is None:
        return ["server.cpp does not call load_packs(kBundledOutboundPacks)"]
    assigned = re.search(r"(\w+)\s*=\s*[\w:]*$", code[:call.start()].rstrip())
    if assigned is None:
        return ["the result of load_packs is not kept"]
    name = assigned.group(1)
    for branch in _FAIL_BRANCH_RE.finditer(code, call.end()):
        if branch.group(1) == name:
            if re.search(r"\bstartup_failed_\s*=\s*true\s*;", branch.group(2)):
                return []
            return ["the failure branch does not set startup_failed_"]
    return ["no failure branch for the result of load_packs"]


# --- the connection codec's wiring (check 14) ------------------------------------------------
_ENROL_RE = re.compile(r"\bkek_enrolled_codecs\s*\(\s*\)\s*const\s*\{(.*?)\n    \}", re.DOTALL)
_CODEC = "outbound_secret_codec_"


def check14(server_text):
    """Problems with the connection store's wiring in server.cpp: its codec not enrolled in
    kek_enrolled_codecs(), `init` not called after the store is made, the codec not reset before
    `auth_key_provider_.reset()`, the destination-mismatch sink not set, or its throttle key or row
    without the column. A source scan: it says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []
    enrolled = _ENROL_RE.search(code)
    if enrolled is None or f"out.push_back({_CODEC}.get())" not in enrolled.group(1):
        problems.append(_CODEC + " is not in kek_enrolled_codecs()")
    if not re.search(r"\boutbound_connection_store_->set_binding_mismatch_sink\s*\(\s*\[", code):
        problems.append("the destination-mismatch sink is not wired")
    if not re.search(r'"mismatch:"\s*\+\s*std::string\s*\{\s*column\s*\}', code):
        problems.append("the destination-mismatch throttle key does not carry the column")
    if not re.search(r'column="\s*\+\s*std::string\s*\{\s*column\s*\}', code):
        problems.append("the destination-mismatch row does not name the column")
    made = re.search(r"make_unique\s*<\s*outbound::OutboundConnectionStore\s*>", code)
    init = re.search(r"\b" + _CODEC + r"->init\s*\(", code)
    if made is None or init is None or init.start() < made.start():
        problems.append(_CODEC + "->init() is not called after the store is made")
    reset = re.search(r"\b" + _CODEC + r"\.reset\s*\(\s*\)", code)
    provider = re.search(r"\bauth_key_provider_\.reset\s*\(\s*\)", code)
    if reset is None or provider is None or provider.start() < reset.start():
        problems.append(_CODEC + " is not reset before auth_key_provider_")
    return problems


# --- the request store's wiring and teardown order (check 15) --------------------------------
def check15(server_text):
    """Problems with the request store and enqueue service in server.cpp: the service not made
    after the request store, the members not declared after the connection store, or the
    teardown not in the order service, backend, request store, connection store. A source scan:
    it says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def first(pattern):
        found = re.search(pattern, code)
        return None if found is None else found.start()

    made_store = first(r"make_unique\s*<\s*outbound::OutboundRequestStore\s*>")
    made_service = first(r"make_unique\s*<\s*outbound::OutboundEnqueueService\s*>")
    if made_store is None or made_service is None or made_service < made_store:
        problems.append("the enqueue service is not made after the request store")
    declared = [
        first(r"unique_ptr\s*<\s*outbound::" + name + r"\s*>\s*" + member + r"\s*;")
        for name, member in (
            ("OutboundConnectionStore", "outbound_connection_store_"),
            ("OutboundRequestStore", "outbound_request_store_"),
            ("StoreSubmitBackend", "outbound_submit_backend_"),
            ("OutboundEnqueueService", "outbound_enqueue_service_"),
        )
    ]
    if None in declared or declared != sorted(declared):
        problems.append("the request members are not declared after the connection store")
    resets = [first(r"\b" + m + r"\.reset\s*\(\s*\)") for m in (
        "outbound_enqueue_service_", "outbound_submit_backend_", "outbound_request_store_",
        "outbound_connection_store_")]
    if None in resets or resets != sorted(resets):
        problems.append("the request stores are not reset before the connection store")
    # The retention (PR 1.10) borrows the request store: made and declared after it, reset
    # before it. Its place among the other members is not fixed.
    made_retention = first(r"make_unique\s*<\s*outbound::OutboundRequestRetention\s*>")
    if made_store is None or made_retention is None or made_retention < made_store:
        problems.append("the retention is not made after the request store")
    declared_retention = first(r"unique_ptr\s*<\s*outbound::OutboundRequestRetention\s*>\s*"
                               r"outbound_request_retention_\s*;")
    if declared_retention is None or declared[1] is None or declared_retention < declared[1]:
        problems.append("the retention is not declared after the request store")
    retention_reset = first(r"\boutbound_request_retention_\.reset\s*\(\s*\)")
    if retention_reset is None or resets[2] is None or retention_reset > resets[2]:
        problems.append("the retention is not reset before the request store")
    return problems


# --- the credential test's wiring and teardown order (check 16b) -------------------------------
def check16b(server_text):
    """Problems with the test of a staged credential in server.cpp: not made after the connection
    store, not declared after it, made with the sender's transport or without one of its own,
    without the stop flag, or not reset after the web listener's join and before the connection
    store (request handlers use it until that join, and it borrows the store). A source scan: it
    says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def first(pattern):
        found = re.search(pattern, code)
        return None if found is None else found.start()

    store = first(r"make_unique\s*<\s*outbound::OutboundConnectionStore\s*>")
    made = re.search(r"make_unique\s*<\s*outbound::CredentialTrial\s*>\s*\((.*?)\}\s*\}\s*\)\s*;",
                     code, re.S)
    if store is None or made is None or made.start() < store:
        problems.append("the credential test is not made after the connection store")
    body = made.group(1) if made else ""
    if not re.search(r"\.transport\s*=\s*std::make_unique\s*<\s*outbound::HttplibOutboundTransport\s*>",
                     body) or "outbound_transport_" in body:
        problems.append("the credential test does not have a transport of its own")
    if not re.search(r"\.stopping\s*=.*\bstop_requested_\s*\.\s*load", body, re.S):
        problems.append("the credential test does not read the stop flag")
    declared = [first(r"unique_ptr\s*<\s*outbound::" + name + r"\s*>\s*" + member + r"\s*;")
                for name, member in (("OutboundConnectionStore", "outbound_connection_store_"),
                                     ("CredentialTrial", "outbound_credential_trial_"))]
    if None in declared or declared != sorted(declared):
        problems.append("the credential test is not declared after the connection store")
    order = [first(r"\bweb_thread_\.join\s*\(\s*\)"),
             first(r"\boutbound_credential_trial_\.reset\s*\(\s*\)"),
             first(r"\boutbound_connection_store_\.reset\s*\(\s*\)")]
    if None in order or order != sorted(order):
        problems.append("the credential test is not reset after the web listener's join and before "
                        "the connection store")
    return problems


# --- the sender's wiring and the join-before-store order (check 16) --------------------------
def check16(server_text):
    """Problems with the outbound sender in server.cpp: the sender not made after the request
    store, its members not declared after the enqueue service, its thread not started under the
    job's gate and assertion, or the teardown not in the order thread join, sender reset, request
    store reset, connection store reset (the sender borrows both stores, so its thread is joined
    before either goes). A source scan: it says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def first(pattern):
        found = re.search(pattern, code)
        return None if found is None else found.start()

    made_store = first(r"make_unique\s*<\s*outbound::OutboundRequestStore\s*>")
    made_sender = first(r"make_unique\s*<\s*outbound::OutboundSender\s*>")
    if made_store is None or made_sender is None or made_sender < made_store:
        problems.append("the sender is not made after the request store")
    declared = [
        first(r"unique_ptr\s*<\s*outbound::" + name + r"\s*>\s*" + member + r"\s*;")
        for name, member in (
            ("OutboundEnqueueService", "outbound_enqueue_service_"),
            ("HttplibOutboundTransport", "outbound_transport_"),
            ("OutboundSender", "outbound_sender_"),
        )
    ]
    if None in declared or declared != sorted(declared):
        problems.append("the sender members are not declared after the enqueue service")
    if first(r"\bstd::thread\s+outbound_sender_thread_\s*;") is None:
        problems.append("outbound_sender_thread_ is not declared")
    if first(r"\bstd::thread\s+outbound_reconcile_thread_\s*;") is None:
        problems.append("outbound_reconcile_thread_ is not declared")
    if first(r'YUZU_ASSERT_BACKGROUND_JOB\s*\(\s*"outbound_request\.audit_reconcile"\s*\)') is None:
        problems.append("the reconciler thread does not assert its background job")
    if first(r'leader_gate_permits\s*<\s*background_job_class\s*\(\s*'
             r'"outbound_request\.audit_reconcile"\s*\)\s*>') is None:
        problems.append("the reconciler is not behind the leader gate")
    if first(r"std::lock_guard\s*<\s*std::mutex\s*>\s*\w+\s*\(\s*lifecycle_mu_\s*\)\s*;"
             r"\s*if\s*\(\s*outbound_reconciler_\s*&&\s*!\s*teardown_complete_\s*&&\s*!\s*"
             r"stop_requested_\s*\.\s*load\s*\([^)]*\)\s*\)\s*\{\s*outbound_reconcile_thread_"
             r"\s*=\s*std::thread") is None:
        problems.append("the reconciler thread is not started under lifecycle_mu_ with the "
                        "teardown_complete_/stop_requested_ recheck")
    if first(r'YUZU_ASSERT_BACKGROUND_JOB\s*\(\s*"outbound_request\.deliver"\s*\)') is None:
        problems.append("the sender thread does not assert its background job")
    if first(r'leader_gate_permits\s*<\s*background_job_class\s*\(\s*"outbound_request\.deliver"'
             r'\s*\)\s*>') is None:
        problems.append("the sender thread is not behind the leader gate")
    # The start holds lifecycle_mu_, reads the sender pointer under it (stop() resets it under
    # that mutex) and rechecks teardown_complete_/stop_requested_ right before it, as the
    # hardened late threads in run() do (a SIGTERM during boot must not leave a joinable thread
    # that stop() never joins).
    if first(r"std::lock_guard\s*<\s*std::mutex\s*>\s*\w+\s*\(\s*lifecycle_mu_\s*\)\s*;"
             r"\s*if\s*\(\s*outbound_sender_\s*&&\s*!\s*teardown_complete_\s*&&\s*!\s*stop_requested_"
             r"\s*\.\s*load"
             r"\s*\([^)]*\)\s*\)\s*\{\s*outbound_sender_thread_\s*=\s*std::thread") is None:
        problems.append("the sender thread is not started under lifecycle_mu_ with the "
                        "teardown_complete_/stop_requested_ recheck")
    cleared = first(r"\boutbound_connection_store_\s*->\s*set_binding_mismatch_sink\s*\(\s*\{\s*\}"
                    r"\s*\)")
    if cleared is None or cleared > (first(r"\boutbound_connection_store_\.reset\s*\(\s*\)") or 0):
        problems.append("stop() does not clear the binding-mismatch sink before the store is reset")
    order = [
        first(r"\boutbound_reconcile_thread_\.join\s*\(\s*\)"),
        first(r"\boutbound_sender_thread_\.join\s*\(\s*\)"),
        first(r"\boutbound_sender_\.reset\s*\(\s*\)"),
        first(r"\boutbound_reconciler_\.reset\s*\(\s*\)"),
        first(r"\boutbound_enqueue_service_\.reset\s*\(\s*\)"),
        first(r"\boutbound_request_store_\.reset\s*\(\s*\)"),
        first(r"\boutbound_connection_store_\.reset\s*\(\s*\)"),
    ]
    if None in order or order != sorted(order):
        problems.append("the sender thread is not joined before the sender and the stores are reset")
    # PR 1.10: the retention runs on the preflight thread, so it is reset after that thread is
    # joined and before the request store it borrows.
    joined = first(r"\bpreflight_runner_thread_\.join\s*\(\s*\)")
    store_reset = first(r"\boutbound_request_store_\.reset\s*\(\s*\)")
    if joined is None or store_reset is None or not any(
            joined < m.start() < store_reset
            for m in re.finditer(r"\boutbound_request_retention_\.reset\s*\(\s*\)", code)):
        problems.append("the retention is not reset after the preflight thread is joined and "
                        "before the request store")
    return problems


# --- the worker pool joins every thread it starts (check 17) ----------------------------------
SENDER_CPP = "server/core/src/outbound_sender.cpp"


def check17(sender_text):
    """Problems with the sender's worker threads in outbound_sender.cpp: a thread started anywhere
    but in the WorkerGroup class, a WorkerGroup whose destructor or join_all does not join, a
    detach, or run() that does not start its workers through a WorkerGroup. A source scan: it says
    nothing about what runs."""
    code = _strip_comments(sender_text)
    problems = []
    group = re.search(r"\bclass\s+WorkerGroup\b\s*\{", code)
    if group is None:
        return ["outbound_sender.cpp has no WorkerGroup class"]
    # the class body: from its opening brace to the matching close
    depth, i = 0, group.end() - 1
    while i < len(code):
        depth += code[i] == "{"
        depth -= code[i] == "}"
        if depth == 0:
            break
        i += 1
    body = code[group.end() - 1:i + 1]
    outside = code[:group.start()] + code[i + 1:]
    if re.search(r"\bstd::thread\b(?!\s*>)", outside) and re.search(
            r"\bstd::thread\s*(\w+\s*)?[({]", outside):
        problems.append("a thread is started outside WorkerGroup")
    if re.search(r"\.\s*detach\s*\(", code):
        problems.append("a thread is detached")
    if not re.search(r"~WorkerGroup\s*\(\s*\)\s*\{\s*join_all\s*\(\s*\)\s*;\s*\}", body):
        problems.append("the WorkerGroup destructor does not join")
    if not re.search(r"void\s+join_all\s*\(\s*\)\s*noexcept\s*\{[^}]*\.\s*join\s*\(\s*\)", body,
                     re.S):
        problems.append("WorkerGroup::join_all does not join")
    if not re.search(r"void\s+OutboundSender::run\s*\(\s*\)\s*\{[^}]*\bWorkerGroup\s+\w+\s*;"
                     r"[^}]*\.\s*start\s*\(", code, re.S):
        problems.append("run() does not start its workers through a WorkerGroup")
    return problems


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


class Check2RealTree(unittest.TestCase):
    """Only the two adapter headers include the transport header, among the 1.1 files."""

    def test_only_the_two_adapter_headers_include_the_transport(self):
        files = read_files(ROOT, ONE_ONE_FILES)
        self.assertEqual([], check2(files))

    def test_the_two_adapter_headers_are_real_includers(self):
        # not vacuous: the two files are in scope and each does include the transport header
        files = read_files(ROOT, ONE_ONE_FILES)
        for rel in sorted(_TRANSPORT_INCLUDERS):
            self.assertIn(rel, files)
            self.assertTrue(
                any(i.endswith("outbound_transport.hpp") for i in _INCLUDE_RE.findall(files[rel])),
                rel)


class Check3And14RealTree(unittest.TestCase):
    def test_only_the_two_wiring_files_include_an_outbound_store(self):
        files = {}
        for p in sorted((ROOT / "server/core/src").rglob("*")):
            if p.suffix in (".cpp", ".hpp"):
                files[p.relative_to(ROOT).as_posix()] = p.read_text(
                    encoding="utf-8", errors="replace")
        # equality, so it is not vacuous: both allowed files do include the store header
        self.assertEqual(sorted(STORE_INCLUDERS), check3(files))

    def test_the_connection_codec_is_wired(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check14(text))


class Check14Mutants(unittest.TestCase):
    GOOD = """
    x = std::make_unique<outbound::OutboundConnectionStore>(*p, *outbound_secret_codec_, *c);
    auto r = outbound_secret_codec_->init(lease.get());
    outbound_secret_codec_.reset();
    auth_key_provider_.reset();
    [[nodiscard]] std::vector<pg::SecretCodec*> kek_enrolled_codecs() const {
        out.push_back(outbound_secret_codec_.get());
    }
    outbound_connection_store_->set_binding_mismatch_sink([&](int) {});
    admit("mismatch:" + std::string{column} + ":" + id);
    detail = "not sealed column=" + std::string{column};
"""

    def test_check14(self):
        self.assertEqual([], check14(self.GOOD))
        for old, new in (
                ("out.push_back(outbound_secret_codec_.get());", ""),
                ("outbound_connection_store_->set_binding_mismatch_sink([&](int) {});", ""),
                ('"mismatch:" + std::string{column} + ":" + id', '"mismatch:" + id'),
                ('"not sealed column=" + std::string{column}', '"not sealed"'),
                ("auto r = outbound_secret_codec_->init(lease.get());", ""),
                ("outbound_secret_codec_.reset();\n", ""),
                ("    outbound_secret_codec_.reset();\n    auth_key_provider_.reset();",
                 "    auth_key_provider_.reset();\n    outbound_secret_codec_.reset();")):
            self.assertIn(old, self.GOOD)
            self.assertTrue(check14(self.GOOD.replace(old, new)), old)


class Check15(unittest.TestCase):
    GOOD = """
    std::unique_ptr<outbound::OutboundConnectionStore> outbound_connection_store_;
    std::unique_ptr<outbound::OutboundRequestStore> outbound_request_store_;
    std::unique_ptr<outbound::StoreSubmitBackend> outbound_submit_backend_;
    std::unique_ptr<outbound::OutboundEnqueueService> outbound_enqueue_service_;
    std::unique_ptr<outbound::OutboundRequestRetention> outbound_request_retention_;
    a = std::make_unique<outbound::OutboundRequestStore>(*p);
    b = std::make_unique<outbound::OutboundEnqueueService>(*x);
    c = std::make_unique<outbound::OutboundRequestRetention>(*p, *a);
    outbound_enqueue_service_.reset();
    outbound_submit_backend_.reset();
    outbound_request_retention_.reset();
    outbound_request_store_.reset();
    outbound_connection_store_.reset();
"""

    def test_the_request_wiring_is_in_order_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check15(text))

    def test_check15_mutants(self):
        self.assertEqual([], check15(self.GOOD))
        swap = lambda a, b: self.GOOD.replace(a, "@@").replace(b, a).replace("@@", b)
        service_before_store = self.GOOD.replace(
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);\n    "
            "b = std::make_unique<outbound::OutboundEnqueueService>(*x);",
            "b = std::make_unique<outbound::OutboundEnqueueService>(*x);\n    "
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);")
        self.assertTrue(check15(service_before_store))
        self.assertTrue(check15(swap("outbound_request_store_.reset();",
                                     "outbound_connection_store_.reset();")))
        self.assertTrue(check15(swap("outbound_enqueue_service_.reset();",
                                     "outbound_submit_backend_.reset();")))
        self.assertTrue(check15(self.GOOD.replace("    outbound_request_store_.reset();\n", "")))
        self.assertTrue(check15(swap(
            "std::unique_ptr<outbound::OutboundRequestStore> outbound_request_store_;",
            "std::unique_ptr<outbound::OutboundConnectionStore> outbound_connection_store_;")))
        # the retention: made before the store, declared before it, reset after it, never reset
        self.assertTrue(check15(self.GOOD.replace(
            "c = std::make_unique<outbound::OutboundRequestRetention>(*p, *a);\n    ", "").replace(
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);",
            "c = std::make_unique<outbound::OutboundRequestRetention>(*p, *a);\n    "
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);")))
        self.assertTrue(check15(self.GOOD.replace(
            "    std::unique_ptr<outbound::OutboundRequestRetention> outbound_request_retention_;\n", "").replace(
            "    std::unique_ptr<outbound::OutboundRequestStore> outbound_request_store_;\n",
            "    std::unique_ptr<outbound::OutboundRequestRetention> outbound_request_retention_;\n"
            "    std::unique_ptr<outbound::OutboundRequestStore> outbound_request_store_;\n")))
        self.assertTrue(check15(swap("outbound_request_retention_.reset();",
                                     "outbound_request_store_.reset();")))
        self.assertTrue(check15(self.GOOD.replace("    outbound_request_retention_.reset();\n", "")))
        self.assertTrue(check15(self.GOOD.replace(
            "    std::unique_ptr<outbound::OutboundRequestRetention> outbound_request_retention_;\n", "")))
        self.assertTrue(check15(""))


class Check16(unittest.TestCase):
    GOOD = """
    std::unique_ptr<outbound::OutboundEnqueueService> outbound_enqueue_service_;
    std::unique_ptr<outbound::HttplibOutboundTransport> outbound_transport_;
    std::unique_ptr<outbound::OutboundSender> outbound_sender_;
    std::thread outbound_sender_thread_;
    std::thread outbound_reconcile_thread_;
    a = std::make_unique<outbound::OutboundRequestStore>(*p);
    b = std::make_unique<outbound::OutboundSender>(deps);
    std::lock_guard<std::mutex> life(lifecycle_mu_);
    if (outbound_sender_ && !teardown_complete_ && !stop_requested_.load(std::memory_order_acquire)) {
        outbound_sender_thread_ = std::thread([this]() {});
    }
    std::lock_guard<std::mutex> life(lifecycle_mu_);
    if (outbound_reconciler_ && !teardown_complete_ && !stop_requested_.load(std::memory_order_acquire)) {
        outbound_reconcile_thread_ = std::thread([this]() {});
    }
    YUZU_ASSERT_BACKGROUND_JOB("outbound_request.deliver");
    YUZU_ASSERT_BACKGROUND_JOB("outbound_request.audit_reconcile");
    if (leader_gate_permits<background_job_class("outbound_request.deliver")>(e)) {}
    if (leader_gate_permits<background_job_class("outbound_request.audit_reconcile")>(e)) {}
    preflight_runner_thread_.join();
    outbound_reconcile_thread_.join();
    outbound_sender_thread_.join();
    outbound_sender_.reset();
    outbound_reconciler_.reset();
    outbound_enqueue_service_.reset();
    outbound_request_retention_.reset();
    outbound_request_store_.reset();
    outbound_connection_store_->set_binding_mismatch_sink({});
    outbound_connection_store_.reset();
"""

    def test_the_sender_wiring_is_in_order_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check16(text))

    def test_check16_mutants(self):
        self.assertEqual([], check16(self.GOOD))
        swap = lambda a, b: self.GOOD.replace(a, "@@").replace(b, a).replace("@@", b)
        sender_before_store = self.GOOD.replace(
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);\n    "
            "b = std::make_unique<outbound::OutboundSender>(deps);",
            "b = std::make_unique<outbound::OutboundSender>(deps);\n    "
            "a = std::make_unique<outbound::OutboundRequestStore>(*p);")
        self.assertTrue(check16(sender_before_store))
        # the join after the sender reset, and after the store reset
        self.assertTrue(check16(swap("outbound_sender_thread_.join();",
                                     "outbound_sender_.reset();")))
        self.assertTrue(check16(swap("outbound_sender_thread_.join();",
                                     "outbound_request_store_.reset();")))
        self.assertTrue(check16(self.GOOD.replace("    outbound_sender_thread_.join();\n", "")))
        # the reconciler's thread: not joined, joined late, no assertion, no leader gate, no recheck
        self.assertTrue(check16(self.GOOD.replace("    outbound_reconcile_thread_.join();\n", "")))
        self.assertTrue(check16(swap("outbound_reconcile_thread_.join();",
                                     "outbound_sender_.reset();")))
        self.assertTrue(check16(self.GOOD.replace(
            'YUZU_ASSERT_BACKGROUND_JOB("outbound_request.audit_reconcile");', "")))
        self.assertTrue(check16(self.GOOD.replace(
            'leader_gate_permits<background_job_class("outbound_request.audit_reconcile")>(e)',
            "true")))
        self.assertTrue(check16(self.GOOD.replace(
            "if (outbound_reconciler_ && !teardown_complete_ && "
            "!stop_requested_.load(std::memory_order_acquire))", "if (outbound_reconciler_)")))
        self.assertTrue(check16(self.GOOD.replace("    std::thread outbound_reconcile_thread_;\n", "")))
        self.assertTrue(check16(self.GOOD.replace(
            'YUZU_ASSERT_BACKGROUND_JOB("outbound_request.deliver");', "")))
        self.assertTrue(check16(self.GOOD.replace(
            'leader_gate_permits<background_job_class("outbound_request.deliver")>(e)', "true")))
        self.assertTrue(check16(swap(
            "std::unique_ptr<outbound::OutboundEnqueueService> outbound_enqueue_service_;",
            "std::unique_ptr<outbound::OutboundSender> outbound_sender_;")))
        # the start without the lock, and without the recheck
        self.assertTrue(check16(self.GOOD.replace(
            "    std::lock_guard<std::mutex> life(lifecycle_mu_);\n", "")))
        self.assertTrue(check16(self.GOOD.replace(
            "!teardown_complete_ && !stop_requested_.load(std::memory_order_acquire)", "true")))
        # the sender pointer tested before the lock instead of under it
        self.assertTrue(check16(self.GOOD.replace(
            "    std::lock_guard<std::mutex> life(lifecycle_mu_);\n    if (outbound_sender_ && ",
            "    if (outbound_sender_) {}\n    std::lock_guard<std::mutex> life(lifecycle_mu_);\n    if (")))
        self.assertTrue(check16(self.GOOD.replace(
            "    outbound_connection_store_->set_binding_mismatch_sink({});\n", "")))
        # the retention: never reset, reset after the store, reset before the preflight join,
        # the preflight thread never joined
        self.assertTrue(check16(self.GOOD.replace("    outbound_request_retention_.reset();\n", "")))
        self.assertTrue(check16(swap("outbound_request_retention_.reset();",
                                     "outbound_request_store_.reset();")))
        self.assertTrue(check16(swap("outbound_request_retention_.reset();",
                                     "preflight_runner_thread_.join();")))
        self.assertTrue(check16(self.GOOD.replace("    preflight_runner_thread_.join();\n", "")))
        self.assertTrue(check16(""))


class Check16b(unittest.TestCase):
    GOOD = """
    std::unique_ptr<outbound::OutboundConnectionStore> outbound_connection_store_;
    std::unique_ptr<outbound::CredentialTrial> outbound_credential_trial_;
    a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);
    b = std::make_unique<outbound::CredentialTrial>(outbound::CredentialTrial::Config{
        .open = f,
        .transport = std::make_unique<outbound::HttplibOutboundTransport>(x, nullptr),
        .stopping = [this] { return stop_requested_.load(std::memory_order_acquire); }});
    web_thread_.join();
    outbound_credential_trial_.reset();
    outbound_connection_store_.reset();
"""

    def test_the_credential_test_wiring_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check16b(text))

    def test_check16b_mutants(self):
        self.assertEqual([], check16b(self.GOOD))
        made = self.GOOD[self.GOOD.index("    b = "):self.GOOD.index("    web_thread_")]
        store = "    a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);\n"
        member = "    std::unique_ptr<outbound::CredentialTrial> outbound_credential_trial_;\n"
        reset = "    outbound_credential_trial_.reset();\n"
        for old, new in (
                (store + made, made + store),
                ("std::make_unique<outbound::HttplibOutboundTransport>(x, nullptr)",
                 "std::move(outbound_transport_)"),
                ("return stop_requested_.load(std::memory_order_acquire);", "return false;"),
                (member, ""),
                (reset, ""),
                ("    web_thread_.join();\n" + reset, reset + "    web_thread_.join();\n"),
                (reset + "    outbound_connection_store_.reset();\n",
                 "    outbound_connection_store_.reset();\n" + reset)):
            self.assertIn(old, self.GOOD)
            self.assertTrue(check16b(self.GOOD.replace(old, new)), old)
        self.assertTrue(check16b(""))


class Check17(unittest.TestCase):
    GOOD = """
    class WorkerGroup {
    public:
        ~WorkerGroup() { join_all(); }
        void start(std::function<void()> fn) { threads_.emplace_back(std::move(fn)); }
        void join_all() noexcept {
            for (auto& t : threads_) {
                if (t.joinable())
                    t.join();
            }
        }
    private:
        std::vector<std::thread> threads_;
    };
    void OutboundSender::run() {
        WorkerGroup group;
        group.start([this] { worker_loop(false); });
        worker_loop(true);
        group.join_all();
    }
"""

    def test_the_real_sender_joins_every_worker(self):
        text = (ROOT / SENDER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check17(text))

    def test_check17_mutants(self):
        self.assertEqual([], check17(self.GOOD))
        self.assertTrue(check17(self.GOOD.replace("~WorkerGroup() { join_all(); }",
                                                  "~WorkerGroup() {}")))
        self.assertTrue(check17(self.GOOD.replace("t.join();", "t.detach();")))
        self.assertTrue(check17(self.GOOD.replace("t.join();", ";")))
        self.assertTrue(check17(self.GOOD.replace("WorkerGroup group;", "")))
        self.assertTrue(check17(self.GOOD + "\nvoid f() { std::thread t([] {}); }\n"))
        self.assertTrue(check17(self.GOOD.replace("class WorkerGroup", "class Other")))
        self.assertTrue(check17(""))


class Check6RealTree(unittest.TestCase):
    """Every header the transport refuses is reserved by the registry."""

    def test_transport_names_are_reserved(self):
        transport = (ROOT / TRANSPORT_CPP).read_text(encoding="utf-8", errors="replace")
        registry = (ROOT / REGISTRY_HPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check6(transport, registry))

    def test_the_six_names_are_found(self):
        # not vacuous: the gate reads the real list, which holds the six names the transport owns
        transport = (ROOT / TRANSPORT_CPP).read_text(encoding="utf-8", errors="replace")
        names = transport_header_names(transport)
        self.assertIsNotNone(names)
        self.assertGreaterEqual(len(names), 6)
        for must in ("Expect", "Accept-Encoding", "Host", "Content-Length", "Transfer-Encoding",
                     "Connection"):
            self.assertIn(must, names)
        reserved = reserved_header_names(
            (ROOT / REGISTRY_HPP).read_text(encoding="utf-8", errors="replace"))
        self.assertGreaterEqual(len(reserved), 18)


class Check11To13RealTree(unittest.TestCase):
    def test_one_parser(self):
        files = read_scope(ROOT, (("server/core/src", "outbound_"),))
        self.assertIn(STRICT_JSON_CPP, files)
        self.assertEqual([], check11(files))
        # not vacuous: the strict parser does hold the SAX call the rule keeps out of the others
        self.assertTrue(_PARSE_RE.search(_strip_comments(files[STRICT_JSON_CPP])))

    def test_pack_files_build_no_pointer(self):
        self.assertEqual([], check12(read_files(ROOT, PACK_FILES)))

    def test_boot_hook(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check13(text))


class Check11To13Mutants(unittest.TestCase):
    SRC = "server/core/src/outbound_x.cpp"
    HOOK = """
        auto packs = outbound::load_packs(kBundledOutboundPacks);
        if (!packs) {
            spdlog::error("bad {}", 1);
            startup_failed_ = true;
        } else {
            spdlog::info("ok");
        }
"""

    def test_check11(self):
        for text in ("auto j = nlohmann::json::parse(body);\n", "json::sax_parse(b, &s);\n",
                     "x = Json::parse (b);\n"):
            self.assertEqual([self.SRC], check11({self.SRC: text}), text)
        self.assertEqual([], check11({self.SRC: "// json::parse( in a comment\nint a;\n"}))
        self.assertEqual([], check11({STRICT_JSON_CPP: "json::sax_parse(b, &s);\n"}))
        self.assertEqual([], check11({self.SRC: "auto r = parse_strict(b, n);\n"}))

    def test_check12(self):
        for text in ("json::json_pointer{\"/a\"};\n", "Json::json_pointer(t);\n"):
            self.assertTrue(check12({PACK_FILES[1]: text}), text)
        self.assertEqual([], check12({PACK_FILES[1]: "// json_pointer(\nPackPointer p;\n"}))

    def test_check13(self):
        self.assertEqual([], check13(self.HOOK))
        self.assertTrue(check13(""))
        self.assertTrue(check13(self.HOOK.replace("load_packs", "other")))
        self.assertTrue(check13(self.HOOK.replace("startup_failed_ = true;", "")))
        self.assertTrue(check13(self.HOOK.replace("if (!packs)", "if (packs)")))
        self.assertTrue(check13(self.HOOK.replace("kBundledOutboundPacks", "none")))


class Check9RealTree(unittest.TestCase):
    """Every contract-row test title in the 1.1 headers is a real TEST_CASE title."""

    def test_row_titles_are_real_test_cases(self):
        src = {rel: text for rel, text in read_files(ROOT, ONE_ONE_FILES).items()
               if rel.startswith("server/core/src/")}
        tests = read_scope(ROOT, (("tests/unit/server", "test_outbound_"),))
        tables = [b for text in src.values() for b in _ROWS_RE.findall(text)]
        # not vacuous: the definition header holds three tables, the render header two, the
        # Retry-After header one, the evaluator two and the injector one
        self.assertGreaterEqual(len(tables), 9)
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

    def test_the_two_adapter_headers_may_include_the_transport_and_nothing_else_forbidden(self):
        transport = '#include "outbound_transport.hpp"\n'
        for rel in sorted(_TRANSPORT_INCLUDERS):
            self.assertEqual([], check1({rel: transport}), rel)
            # still refused in them: httplib, a `pg/` header, a store, a secret type, and a
            # transport-named file that is not the transport header
            for inc in ("<httplib.h>", '"outbound_queue_store.hpp"', '"yuzu/secure_buffer.hpp"',
                        '"secret_codec.hpp"', "<pg/conn.hpp>", '"outbound_transport_x.hpp"',
                        '"outbound_transport.cpp"'):
                self.assertTrue(check1({rel: f"#include {inc}\n"}), (rel, inc))
        # any other 1.1 file is still refused the transport header
        for rel in ("server/core/src/outbound_render.hpp", "server/core/src/outbound_outcome_rules.hpp",
                    "tests/unit/server/test_outbound_prepare.cpp"):
            self.assertTrue(check1({rel: transport}), rel)

    def test_spdlog_fails(self):
        self.assertTrue(check5({self.SRC: "#include <spdlog/spdlog.h>\n"}))
        self.assertTrue(check5({self.SRC: "void f() { spdlog::info(1); }\n"}))
        self.assertEqual([], check5({self.SRC: "int logging_is_not_here;\n"}))


class Check2Mutants(unittest.TestCase):
    def test_check2_transport_include_outside_the_two_files_fails(self):
        inc = '#include "outbound_transport.hpp"\n'
        self.assertTrue(check2({"server/core/src/outbound_render.cpp": inc}))
        self.assertEqual([], check2({"server/core/src/outbound_prepare.hpp": inc}))
        self.assertEqual(
            [], check2({"server/core/src/outbound_credential_injection.hpp": inc}))
        self.assertEqual([], check2({"server/core/src/outbound_x.hpp": '#include <array>\n'}))

    def test_check2_each_other_kind_of_file_fails(self):
        inc = '#include "outbound_transport.hpp"\n'
        for rel in ("server/core/src/outbound_outcome_rules.hpp",
                    "server/core/src/outbound_outcome_rules.cpp",
                    "server/core/src/outbound_request_definition.hpp",
                    "tests/unit/server/test_outbound_prepare.cpp",
                    "tests/unit/server/test_outbound_injection.cpp"):
            self.assertEqual([rel], check2({rel: inc}), rel)
        # a path form of the include still counts, and a comment does not
        self.assertTrue(check2({"server/core/src/outbound_render.hpp":
                                '#include "../../../server/core/src/outbound_transport.hpp"\n'}))
        self.assertEqual([], check2({"server/core/src/outbound_render.hpp":
                                     '// #include "outbound_transport.hpp"\n'}))
        # both includers together are fine; a third file is the only finding
        both = {"server/core/src/outbound_prepare.hpp": inc,
                "server/core/src/outbound_credential_injection.hpp": inc,
                "server/core/src/outbound_prepare.cpp": inc}
        self.assertEqual(["server/core/src/outbound_prepare.cpp"], check2(both))


class Check6Mutants(unittest.TestCase):
    TRANSPORT = """
namespace {
/// Request headers the transport owns.
[[nodiscard]] bool forbidden_header(std::string_view name) noexcept {
    for (const std::string_view f : {"Expect", "Accept-Encoding", "Host"})
        if (ascii_iequals(name, f))
            return true;
    return false;
}
}
"""
    REGISTRY = """
inline constexpr std::array<std::string_view, 4> kReservedHeaders{"Host", "Expect",
                                                                  "Accept-Encoding", "Via"};
"""

    def test_good_input_passes(self):
        self.assertEqual([], check6(self.TRANSPORT, self.REGISTRY))
        self.assertEqual(["Expect", "Accept-Encoding", "Host"],
                         transport_header_names(self.TRANSPORT))

    def test_a_transport_name_the_registry_lacks_fails(self):
        self.assertTrue(check6(self.TRANSPORT.replace('"Host"', '"X-Owned"'), self.REGISTRY))
        self.assertTrue(check6(self.TRANSPORT, self.REGISTRY.replace('"Expect",', "")))
        self.assertTrue(check6(self.TRANSPORT, self.REGISTRY.replace('"Accept-Encoding"', '"Accept"')))

    def test_letter_case_and_the_proxy_prefix(self):
        self.assertEqual([], check6(self.TRANSPORT.replace('"Host"', '"hOsT"'), self.REGISTRY))
        self.assertEqual([], check6(self.TRANSPORT.replace('"Host"', '"Proxy-Foo"'), self.REGISTRY))
        self.assertTrue(check6(self.TRANSPORT.replace('"Host"', '"Proxies"'), self.REGISTRY))

    def test_a_missing_function_or_list_or_names_fails(self):
        self.assertTrue(check6(self.TRANSPORT.replace("forbidden_header", "other_function"),
                               self.REGISTRY))
        self.assertTrue(check6(self.TRANSPORT.replace(
            '{"Expect", "Accept-Encoding", "Host"}', "kNone"), self.REGISTRY))
        self.assertTrue(check6(self.TRANSPORT.replace('"Expect", "Accept-Encoding", "Host"', ""),
                               self.REGISTRY))
        self.assertTrue(check6(self.TRANSPORT, "int x;"))
        self.assertTrue(check6("", self.REGISTRY))

    def test_a_comment_is_not_a_name(self):
        self.assertEqual(
            [], check6(self.TRANSPORT.replace(
                'for (const std::string_view f :',
                '// {"X-Owned"}\n    /* "Y-Owned" */ for (const std::string_view f :'),
                self.REGISTRY))
        # a name only in a comment of the registry is not reserved
        self.assertTrue(check6(self.TRANSPORT, self.REGISTRY.replace(
            '"Host", ', '/* "Host" */ ')))


class TargetlessMutants(unittest.TestCase):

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
