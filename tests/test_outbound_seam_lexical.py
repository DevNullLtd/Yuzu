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
Live from the pack store PR:
 20. the pack store's wiring in `server.cpp`: made once, after the packs are loaded and before the
     connection store; the start refused (`startup_failed_ = true`) both when it is not open and
     when `record_shipped_packs(*outbound_pack_store_, kBundledOutboundPacks,
     yuzu::kFullVersionString, metrics_)` returns false; that call made once; the member declared;
     reset in `stop()` after the web listener's join and before the pool. Its two reads: the
     `outbound_pack_reads` value made once with a `list` and a `get` closure, each of which answers
     `PackReadError::StoreUnavailable` for a null `outbound_pack_store_` before it calls the
     store; `OutboundPackRoutes` registered once with `.auth_fn = auth_fn`, `.perm_fn = perm_fn` and
     `.reads = outbound_pack_reads`; and
     `tool_deps.outbound_pack_reads = outbound_pack_reads;` assigned once. The import's wiring in
     the same registration: `.audit_fn = audit_fn`, `.step_up_fn = step_up_fn` and
     `.write_gate = WriteGate{resolve_session_fn, cfg_.csrf_trusted_origins}` once each; an
     `.admin_fn` whose whole body is `return revocation_source::decide_admin(session,
     auth_db_.get(), rbac_store_.get(), RbacAdminSurface::kRest, is_write);`; a
     `.service_scope_denied_fn` closure; and an `.import_fn` whose whole body refuses a null
     `outbound_pack_store_` with `PackImportError::StoreUnavailable` and otherwise returns
     `outbound_pack_store_->import_pack(checked, account, yuzu::kFullVersionString)`. A source scan;
     it does not prove behaviour.
 21. among production sources only `server.cpp`, `health_routes.cpp` / `health_routes.hpp` and the
     store's own two files include `outbound_pack_store.hpp`: the store is a record, nothing sends
     from it.
21b. the pack store's `look_up` makes one database call: the key and the digest are read in one
     snapshot, so another server's commit is seen by both or by neither.
21c. the pack store's `import_pack` sets `commit_sent = true;` right before its one commit, and its
     catch answers OutcomeUnknown when that is set: a fault after the commit was sent is an unknown
     outcome. One C++ case of the pack store raises there; this source scan keeps the order.
 23. the import handler in `outbound_pack_routes.cpp` builds the answer of a stored pack (the view,
     the success row, the body, `Location`) inside its one try block, whose catch answers
     OutcomeUnknown through `refuse`. A source scan.
 24. the definition catalogue holds only shipped packs: among production sources a
     `DefinitionCatalogue` is constructed in `server.cpp` once, from `std::move(*packs)` where
     `packs` is the one `auto packs = outbound::load_packs(kBundledOutboundPacks);` (no mention of
     the pack store or its reads between that call and the construction, no other write to
     `packs` or to `outbound_catalogue_`), and in `outbound_resolution_service.cpp` once, empty;
     `load_packs(` is called nowhere else outside its own two files; and the class has no member
     that changes it. A stored or imported pack therefore cannot reach the catalogue that
     connections, sends and the replay preview look in. `*packs` appears once (the move that builds
     the catalogue), and no production file names the class through an alias, a typedef or an
     optional, variant or any. A source scan; it does not prove behaviour.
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
Live from the stricter address check:
 22. the address rules of an outbound connection in `server.cpp`: ONE `AddressRules` object, made
     before the connection store from the `--oidc-nat64-prefix` parse (a failed parse sets
     `startup_failed_` in the else branch), held in `outbound_address_rules_`, and handed to the
     sender's transport, the credential test's transport and the connection routes, and nowhere
     else: every `.address_rules` assignment is that member, none is null. The rules and the CRL
     source environment take the SAME own-address reader: one `make_own_addresses_fn` call, made
     before the rules, with exactly the four listen options (`listen_address`,
     `management_address`, `web_address`, `gateway_upstream_address`); `.own_addresses` is that
     reader and `make_system_egress_env` takes it as its first argument. Neither
     `server_own_addresses.hpp` nor `server_own_addresses.cpp` holds a name lookup in code
     (`bounded_resolve`, `bounded_resolver.hpp`, `getaddrinfo`, `gethostbyname`). A source scan;
     it does not prove behaviour.
Live from PR 1.10:
 15 (extended), 16 (extended). the retention instance (`outbound_request_retention_`) is declared
     and made after the request store, and reset after the preflight thread is joined and before
     the request store. A source scan; it does not prove behaviour. The retention gate
     (tests/test_outbound_retention_lexical.py) checks the job block itself.
Live from PR 3.5:
 16b. the credential test's wiring in `server.cpp`: made exactly once, after the connection store,
     with a transport of its own, no `.policy`, `.url_scheme` or `.deadline`, a stop flag read by its
     own `.stopping` lambda, and reset after the web listener's join and before the connection
     store, judged inside the function that resets it.
 16c. `outbound_credential_trial.{hpp,cpp}`: never names `OAuthTokenSource`, starts no thread and
     sleeps never, calls `call_token_endpoint(` once, and logs through one spdlog call whose
     arguments are the format literal, the connection id and the fixed result.
Live from the TLS trust settings (3.3a):
 18. every outbound send path carries the connection's TLS settings: the sender's one
     `to_prepared_request(` call is followed by `.request.tls = snapshot.spec.tls`, and each of its
     sends is of `prepared_->request`; `call_token_endpoint` sets `request->tls = tls` before its
     one send, and both of its callers (the token source and the credential test) pass
     `token_endpoint_tls(<the connection's spec>)`; the files that send, that construct a
     `PreparedRequest` and that call `to_prepared_request(` are the known ones, so a new send path
     fails here until it is classified; the replay preview prepares a request for display only and
     has no transport.
 19. the batch wiring in `server.cpp`: the runner `outbound_batch_fn` is handed to the REST route
     (`.batch_fn = outbound_batch_fn`) and to the MCP ports (`submit_batch = outbound_batch_fn`)
     once each; the MCP ports also get `batch_room`; and the runner's own ports and the MCP ports
     each get a `stopping` lambda whose whole body is one `return stop_requested_.load(<one plain
     argument>);`, once each, so a batch and its approval gate both stop when the server does. A
     source scan; it does not prove behaviour.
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
    "server/core/src/outbound_conditions.hpp",
    "server/core/src/outbound_conditions.cpp",
    "tests/unit/server/test_outbound_conditions.cpp",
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


# --- the address rules of an outbound connection (check 22) -----------------------------------
_RULES_MAKE_RE = re.compile(r"\bmake_(?:shared|unique)\s*<\s*(?:const\s+)?(?:\w+\s*::\s*)*AddressRules\s*>")
_RULES_NEW_RE = re.compile(r"\bnew\s+(?:\w+\s*::\s*)*AddressRules\b")
_RULES_ASSIGN_RE = re.compile(r"\.\s*address_rules\s*=\s*([^,}\n]*)")
_RULES_MEMBER = "outbound_address_rules_"
_RULES_IF_RE = re.compile(
    r"\bif\s*\(\s*auto\s+(\w+)\s*=\s*(?:\w+\s*::\s*)*parse_nat64_prefix_list\s*\(\s*"
    r"cfg_\s*\.\s*oidc_nat64_prefixes\s*\)\s*\)\s*\{")
_TRANSPORT_MAKE_RE = re.compile(r"\bmake_unique\s*<\s*outbound::HttplibOutboundTransport\s*>\s*\(")
_OWN_READER = "own_addresses"
_OWN_MAKE_RE = re.compile(r"\bmake_own_addresses_fn\s*\(")
_OWN_DECL_RE = re.compile(r"\bconst\s+auto\s+" + _OWN_READER
                          + r"\s*=\s*(?:\w+\s*::\s*)*make_own_addresses_fn\s*\(")
_OWN_ASSIGN_RE = re.compile(r"\.\s*own_addresses\s*=\s*([^,}\n]*)")
_EGRESS_ENV_RE = re.compile(r"\bmake_system_egress_env\s*\(")
_LISTEN_OPTIONS = ["gateway_upstream_address", "listen_address", "management_address", "web_address"]


def check22(server_text):
    """Problems with the address rules of an outbound connection in server.cpp: not one object made
    once, not made before the connection store, not built from the `--oidc-nat64-prefix` parse
    with a failed parse refusing the start, not held in `outbound_address_rules_`, not handed to
    each of the two transports and to the connection routes, a third transport, an
    `.address_rules` set to anything but that member (null included), or an own-address reader that
    is not ONE `make_own_addresses_fn` call over exactly the four listen options, made before the
    rules, given to both the rules and `make_system_egress_env`. A source scan: it says nothing
    about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def first(pattern):
        found = re.search(pattern, code)
        return None if found is None else found.start()

    makes = list(_RULES_MAKE_RE.finditer(code))
    if len(makes) != 1 or _RULES_NEW_RE.search(code):
        problems.append("the address rules are not made exactly once, with make_shared")
    made = makes[0] if makes else None
    store = first(r"make_unique\s*<\s*outbound::OutboundConnectionStore\s*>")
    if made is None or store is None or made.start() > store:
        problems.append("the address rules are not made before the connection store")
    parsed = False
    if made is not None:
        ifs = list(_RULES_IF_RE.finditer(code, 0, made.start()))
        if ifs:
            found = ifs[-1]
            close = _closing(code, found.end() - 1)
            body = code[found.end():close] if close >= 0 else ""
            tail = code[close + 1:] if close >= 0 else ""
            other = re.match(r"\s*else\s*\{", tail)
            refused = False
            if other:
                end = _closing(tail, other.end() - 1)
                refused = bool(re.search(r"\bstartup_failed_\s*=\s*true\s*;",
                                         tail[other.end():end if end >= 0 else len(tail)]))
            uses = re.search(r"\bnat64_prefixes\s*=\s*std::move\s*\(\s*\*\s*" + found.group(1)
                             + r"\s*\)", body)
            parsed = close > made.start() and refused and bool(uses)
    if not parsed:
        problems.append("the address rules are not built from the --oidc-nat64-prefix parse, or a "
                        "failed parse does not refuse the start")
    if first(r"\bshared_ptr\s*<\s*const\s+(?:\w+\s*::\s*)*AddressRules\s*>\s*" + _RULES_MEMBER
             + r"\s*;") is None:
        problems.append("outbound_address_rules_ is not declared as a shared_ptr<const AddressRules>")
    assigns = [m.group(1).strip() for m in _RULES_ASSIGN_RE.finditer(code)]
    if assigns != [_RULES_MEMBER] * 3:
        problems.append("the address rules are not given three times, each as outbound_address_rules_")
    transports = list(_TRANSPORT_MAKE_RE.finditer(code))
    if len(transports) != 2:
        problems.append("server.cpp does not make exactly two outbound transports")
    for m in transports:
        close = _closing(code, m.end() - 1)
        args = code[m.end():close if close >= 0 else len(code)]
        if not re.search(r"TransportConfig\s*\{\s*\.\s*address_rules\s*=\s*" + _RULES_MEMBER
                         + r"\s*\}", args):
            problems.append("an outbound transport is not made with the address rules")
    routes = re.search(r"\bOutboundConnectionRoutes::Deps\s*\{", code)
    if routes is None:
        problems.append("the connection routes are not wired")
    else:
        end = _closing(code, routes.end() - 1)
        if not re.search(r"\.\s*address_rules\s*=\s*" + _RULES_MEMBER + r"\s*,",
                         code[routes.end():end if end >= 0 else len(code)]):
            problems.append("the connection routes do not get the address rules")
    problems += _own_reader_problems(code, made.start() if made else None)
    return problems


def _own_reader_problems(code, rules_at):
    """The part of check 22 about the own-address reader: made once over the four listen options,
    before the rules, and the one reader given to the rules and to the CRL source environment."""
    problems = []
    makes = list(_OWN_MAKE_RE.finditer(code))
    decl = _OWN_DECL_RE.search(code)
    if len(makes) != 1 or decl is None or decl.end() != makes[0].end():
        problems.append("the own-address reader is not made exactly once, as `const auto "
                        + _OWN_READER + " = make_own_addresses_fn(...)`")
    else:
        close = _closing(code, makes[0].end() - 1)
        args = code[makes[0].end():close if close >= 0 else len(code)]
        named = sorted(re.findall(r"\bcfg_\s*\.\s*(\w+)", args))
        rest = re.sub(r"\bcfg_\s*\.\s*\w+", "", args)
        if close < 0 or named != _LISTEN_OPTIONS or not re.fullmatch(r"[\s{},]*", rest):
            problems.append("the own-address reader does not take exactly the four listen options "
                            "(listen_address, management_address, web_address, "
                            "gateway_upstream_address), each once")
        if rules_at is None or makes[0].start() > rules_at:
            problems.append("the own-address reader is not made before the address rules")
    assigns = [m.group(1).strip() for m in _OWN_ASSIGN_RE.finditer(code)]
    if assigns != [_OWN_READER]:
        problems.append("the address rules do not take the one own-address reader as `.own_addresses`")
    envs = list(_EGRESS_ENV_RE.finditer(code))
    if len(envs) != 1:
        problems.append("make_system_egress_env is not called exactly once")
    else:
        close = _closing(code, envs[0].end() - 1)
        args = _top_level_args(code[envs[0].end():close if close >= 0 else len(code)])
        if close < 0 or not args or args[0] != _OWN_READER:
            problems.append("make_system_egress_env does not take the one own-address reader first")
    return problems


OWN_ADDRESSES_HPP = "server/core/src/server_own_addresses.hpp"
OWN_ADDRESSES_CPP = "server/core/src/server_own_addresses.cpp"
_NAME_LOOKUP_RE = re.compile(
    r"\bbounded_resolve\b|\bbounded_resolver\.hpp\b|\bgetaddrinfo\b|\bgethostbyname2?\b")


def check22_no_lookup(hpp_text, cpp_text):
    """Problems with the own-address files: either one holds a name lookup in code (comments
    stripped): `bounded_resolve`, `bounded_resolver.hpp`, `getaddrinfo`, `gethostbyname`. The rule
    is that no name is looked up. A source scan, best effort: a lookup reached through another
    name or an alias is not seen, and it says nothing about what runs."""
    problems = []
    for name, text in ((OWN_ADDRESSES_HPP, hpp_text), (OWN_ADDRESSES_CPP, cpp_text)):
        found = _NAME_LOOKUP_RE.search(_strip_comments(text))
        if found:
            problems.append(name + ": names a name lookup, " + found.group(0))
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


# --- the pack store's wiring (check 20) -------------------------------------------------------
_PACK_STORE_MAKE_RE = re.compile(r"\bmake_unique\s*<\s*outbound::OutboundPackStore\s*>")
_PACK_STORE_DECL_RE = re.compile(
    r"std::unique_ptr\s*<\s*outbound::OutboundPackStore\s*>\s*outbound_pack_store_\s*;")
_PACK_STORE_RESET_RE = re.compile(r"\boutbound_pack_store_\s*\.\s*reset\s*\(\s*\)")
_PACK_STORE_OPEN_RE = re.compile(
    r"if\s*\(\s*!\s*outbound_pack_store_\s*->\s*is_open\s*\(\s*\)\s*\)\s*\{(.*?)\n\s*\}",
    re.DOTALL)
_RECORD_CALL_RE = re.compile(r"\brecord_shipped_packs\s*\(")
_RECORD_BRANCH_RE = re.compile(
    r"if\s*\(\s*!\s*(?:outbound\s*::\s*)?record_shipped_packs\s*\(\s*\*\s*outbound_pack_store_"
    r"\s*,\s*kBundledOutboundPacks\s*,\s*yuzu\s*::\s*kFullVersionString\s*,\s*metrics_\s*\)"
    r"\s*\)\s*\{(.*?)\n\s*\}", re.DOTALL)
_STARTUP_FAILED_RE = re.compile(r"\bstartup_failed_\s*=\s*true\s*;")
_PACK_READS_RE = re.compile(r"\boutbound::PackReads\s+outbound_pack_reads\s*\{")
_PACK_ROUTES_CALL_RE = re.compile(r"\boutbound_pack_routes_\s*->\s*register_routes\s*\(")
_PACK_READS_TO_ROUTES_RE = re.compile(r"\.\s*reads\s*=\s*outbound_pack_reads\s*[,}]")
_PACK_ROUTES_AUTH_RE = re.compile(r"\.\s*auth_fn\s*=\s*auth_fn\s*[,}]")
_PACK_ROUTES_PERM_RE = re.compile(r"\.\s*perm_fn\s*=\s*perm_fn\s*[,}]")
_PACK_READS_TO_TOOLS_RE = re.compile(
    r"\btool_deps\s*\.\s*outbound_pack_reads\s*=\s*outbound_pack_reads\s*;")
_PACK_READ_REFUSES_RE = re.compile(
    r"if\s*\(\s*!\s*outbound_pack_store_\s*\)\s*return\s+std\s*::\s*unexpected\s*\(\s*"
    r"outbound\s*::\s*PackReadError\s*::\s*StoreUnavailable\s*\)\s*;")


def _closure_body(code, start):
    """The body of the lambda whose capture list opens at `code[start]`, or None."""
    if start >= len(code) or code[start] != "[":
        return None
    cap_end = _closing(code, start)
    brace = code.find("{", cap_end) if cap_end >= 0 else -1
    if brace < 0 or ";" in code[cap_end + 1:brace]:
        return None
    end = _closing(code, brace)
    return code[brace + 1:end] if end >= 0 else None


def _pack_reads_problems(code):
    """Problems with the pack reads: not made once as `outbound_pack_reads`, a `list` or `get`
    closure that does not refuse a null store with StoreUnavailable before it calls the store, the
    routes not registered once with the reads, or the tools not handed them once."""
    problems = []
    made = list(_PACK_READS_RE.finditer(code))
    end = _closing(code, made[0].end() - 1) if len(made) == 1 else -1
    if end < 0:
        problems.append("the pack reads are not made exactly once, as outbound_pack_reads")
    else:
        body = code[made[0].end():end]
        for member in ("list", "get"):
            starts = [m.end() for m in re.finditer(r"\.\s*" + member + r"\s*=\s*(?=\[)", body)]
            closure = _closure_body(body, starts[0]) if len(starts) == 1 else None
            refuses = _PACK_READ_REFUSES_RE.search(closure) if closure is not None else None
            call = (re.search(r"\boutbound_pack_store_\s*->\s*" + member + r"\s*\(", closure)
                    if closure is not None else None)
            if refuses is None or call is None or refuses.start() > call.start():
                problems.append("the pack reads' " + member + " closure does not refuse a null "
                                "outbound_pack_store_ with StoreUnavailable before it calls the "
                                "store")
    routes = list(_PACK_ROUTES_CALL_RE.finditer(code))
    routes_end = _closing(code, routes[0].end() - 1) if len(routes) == 1 else -1
    if routes_end < 0 or len(_PACK_READS_TO_ROUTES_RE.findall(
            code[routes[0].end():routes_end])) != 1:
        problems.append("OutboundPackRoutes is not registered exactly once with "
                        ".reads = outbound_pack_reads")
    for gate_re, gate in ((_PACK_ROUTES_AUTH_RE, ".auth_fn = auth_fn"),
                          (_PACK_ROUTES_PERM_RE, ".perm_fn = perm_fn")):
        if routes_end < 0 or len(gate_re.findall(code[routes[0].end():routes_end])) != 1:
            problems.append("OutboundPackRoutes is not registered exactly once with " + gate)
    if len(_PACK_READS_TO_TOOLS_RE.findall(code)) != 1:
        problems.append("tool_deps.outbound_pack_reads is not assigned outbound_pack_reads exactly "
                        "once")
    return problems


_PACK_ROUTES_AUDIT_RE = re.compile(r"\.\s*audit_fn\s*=\s*audit_fn\s*[,}]")
_PACK_ROUTES_STEP_UP_RE = re.compile(r"\.\s*step_up_fn\s*=\s*step_up_fn\s*[,}]")
_PACK_ROUTES_WRITE_GATE_RE = re.compile(
    r"\.\s*write_gate\s*=\s*WriteGate\s*\{\s*resolve_session_fn\s*,\s*cfg_\s*\.\s*"
    r"csrf_trusted_origins\s*\}\s*[,}]")
_PACK_ROUTES_SCOPE_RE = re.compile(r"\.\s*service_scope_denied_fn\s*=\s*(?=\[)")
_PACK_ROUTES_ADMIN_RE = re.compile(r"\.\s*admin_fn\s*=\s*(?=\[)")
_PACK_ROUTES_IMPORT_RE = re.compile(r"\.\s*import_fn\s*=\s*(?=\[)")
_PACK_ADMIN_HEADER_RE = re.compile(
    r"\[\s*this\s*\]\s*\(\s*const\s+auth\s*::\s*Session\s*&\s*session\s*,\s*bool\s+is_write"
    r"\s*\)")
_PACK_ADMIN_BODY_RE = re.compile(
    r"return\s+revocation_source\s*::\s*decide_admin\s*\(\s*session\s*,\s*auth_db_\s*\.\s*get"
    r"\s*\(\s*\)\s*,\s*rbac_store_\s*\.\s*get\s*\(\s*\)\s*,\s*RbacAdminSurface\s*::\s*kRest"
    r"\s*,\s*is_write\s*\)\s*;")
_PACK_IMPORT_HEADER_RE = re.compile(
    r"\[\s*this\s*\]\s*\(\s*const\s+outbound\s*::\s*CheckedPackImport\s*&\s*checked\s*,\s*const"
    r"\s+std\s*::\s*string\s*&\s*account\s*\)\s*->\s*std\s*::\s*expected\s*<\s*outbound\s*::"
    r"\s*PackImportResult\s*,\s*outbound\s*::\s*PackImportFault\s*>")
_PACK_IMPORT_REFUSES_RE = re.compile(
    r"if\s*\(\s*!\s*outbound_pack_store_\s*\)\s*return\s+std\s*::\s*unexpected\s*\(\s*outbound"
    r"\s*::\s*PackImportFault\s*\{\s*\.\s*code\s*=\s*outbound\s*::\s*PackImportError\s*::"
    r"\s*StoreUnavailable\s*\}\s*\)\s*;")
_PACK_IMPORT_CALL_RE = re.compile(
    r"return\s+outbound_pack_store_\s*->\s*import_pack\s*\(\s*checked\s*,\s*account\s*,\s*yuzu"
    r"\s*::\s*kFullVersionString\s*\)\s*;")


def _closure_parts(code, start):
    """(header, body) of the lambda whose capture list opens at `code[start]`: the text from the
    capture list to the body's brace, and the body. None when it is not a lambda."""
    if start >= len(code) or code[start] != "[":
        return None
    cap_end = _closing(code, start)
    brace = code.find("{", cap_end) if cap_end >= 0 else -1
    if brace < 0 or ";" in code[cap_end + 1:brace]:
        return None
    end = _closing(code, brace)
    return (code[start:brace].strip(), code[brace + 1:end]) if end >= 0 else None


def _pack_import_problems(code):
    """Problems with the import's wiring in the one registration of OutboundPackRoutes: the audit
    function, the step-up function or the same-site gate not the server's own, the service-scope
    counter closure missing, an administrator closure that is not exactly the shared decision for
    the REST surface, or an import closure that does not refuse a null `outbound_pack_store_` with
    StoreUnavailable and otherwise return the store's import with the build version."""
    routes = list(_PACK_ROUTES_CALL_RE.finditer(code))
    end = _closing(code, routes[0].end() - 1) if len(routes) == 1 else -1
    if end < 0:
        return ["OutboundPackRoutes is not registered exactly once"]
    call = code[routes[0].end():end]
    problems = []
    for pattern, what in ((_PACK_ROUTES_AUDIT_RE, ".audit_fn = audit_fn"),
                          (_PACK_ROUTES_STEP_UP_RE, ".step_up_fn = step_up_fn"),
                          (_PACK_ROUTES_WRITE_GATE_RE,
                           ".write_gate = WriteGate{resolve_session_fn, cfg_.csrf_trusted_origins}")):
        if len(pattern.findall(call)) != 1:
            problems.append("OutboundPackRoutes is not registered exactly once with " + what)
    if len(_PACK_ROUTES_SCOPE_RE.findall(call)) != 1:
        problems.append("OutboundPackRoutes is not registered exactly once with a "
                        ".service_scope_denied_fn closure")
    for pattern, what, header_re, body_res, meaning in (
            (_PACK_ROUTES_ADMIN_RE, ".admin_fn", _PACK_ADMIN_HEADER_RE, (_PACK_ADMIN_BODY_RE,),
             "the shared administrator decision for the REST surface"),
            (_PACK_ROUTES_IMPORT_RE, ".import_fn", _PACK_IMPORT_HEADER_RE,
             (_PACK_IMPORT_REFUSES_RE, _PACK_IMPORT_CALL_RE),
             "the null-store refusal and the store's import with the build version")):
        starts = [m.end() for m in pattern.finditer(call)]
        parts = _closure_parts(call, starts[0]) if len(starts) == 1 else None
        if parts is None or not header_re.fullmatch(parts[0]):
            problems.append("OutboundPackRoutes is not given exactly one " + what
                            + " closure of the expected shape")
        elif not re.fullmatch(r"\s*".join(b.pattern for b in body_res), parts[1].strip()):
            problems.append("the " + what + " closure of OutboundPackRoutes is not exactly "
                            + meaning)
    return problems


def check20(server_text):
    """Problems with the pack store's wiring in server.cpp: not made exactly once, not made after
    the packs are loaded and before the connection store, the start not refused when the store is
    not open or when `record_shipped_packs(*outbound_pack_store_, kBundledOutboundPacks,
    yuzu::kFullVersionString, metrics_)` returns false, that call not made exactly once, the member
    not declared, or the store not reset exactly once, in the function that resets it, after the
    web listener's join and before the pool, and the import's wiring in the one registration of
    OutboundPackRoutes (see `_pack_import_problems`). A source scan: it says nothing about what
    runs."""
    code = _strip_comments(server_text)
    problems = []
    makes = list(_PACK_STORE_MAKE_RE.finditer(code))
    loaded = _BOOT_CALL_RE.search(code)
    connection = re.search(r"\bmake_unique\s*<\s*outbound::OutboundConnectionStore\s*>", code)
    if len(makes) != 1:
        problems.append("the pack store is not made exactly once, with make_unique")
    elif loaded is None or connection is None or not (
            loaded.start() < makes[0].start() < connection.start()):
        problems.append("the pack store is not made after the packs are loaded and before the "
                        "connection store")
    opened = list(_PACK_STORE_OPEN_RE.finditer(code))
    if len(opened) != 1 or not _STARTUP_FAILED_RE.search(opened[0].group(1)):
        problems.append("the start is not refused when the pack store is not open")
    calls = list(_RECORD_CALL_RE.finditer(code))
    branches = list(_RECORD_BRANCH_RE.finditer(code))
    if len(calls) != 1:
        problems.append("record_shipped_packs is not called exactly once")
    if len(branches) != 1 or not _STARTUP_FAILED_RE.search(branches[0].group(1)):
        problems.append("the start is not refused when record_shipped_packs returns false, with "
                        "the shipped packs, the build version and the metrics registry")
    if len(_PACK_STORE_DECL_RE.findall(code)) != 1:
        problems.append("the member outbound_pack_store_ is not declared")
    resets = [m.start() for m in _PACK_STORE_RESET_RE.finditer(code)]
    fn = _enclosing_function(code, resets[0]) if len(resets) == 1 else None
    order = []
    if fn is not None:
        region = code[fn[0]:fn[1]]
        for pattern in (r"\bweb_thread_\s*\.\s*join\s*\(\s*\)",
                        _PACK_STORE_RESET_RE.pattern,
                        r"\bpg_pool_\s*\.\s*reset\s*\(\s*\)"):
            found = re.search(pattern, region)
            order.append(None if found is None else found.start())
    if fn is None or None in order or order != sorted(order):
        problems.append("the pack store is not reset exactly once, after the web listener's join "
                        "and before the pool")
    return problems + _pack_reads_problems(code) + _pack_import_problems(code)


# --- who includes the pack store (check 21) ---------------------------------------------------
PACK_STORE_HEADER = "outbound_pack_store.hpp"
PACK_STORE_INCLUDERS = frozenset({
    "server/core/src/server.cpp",
    "server/core/src/health_routes.cpp",
    "server/core/src/health_routes.hpp",
    "server/core/src/outbound_pack_store.hpp",
    "server/core/src/outbound_pack_store.cpp",
})


def check21(files):
    """Production files that include outbound_pack_store.hpp and are not one of
    PACK_STORE_INCLUDERS. `files` maps relative paths to text (production sources only)."""
    return sorted(
        rel
        for rel, text in files.items()
        if rel not in PACK_STORE_INCLUDERS
        and any(i.rpartition("/")[2] == PACK_STORE_HEADER for i in _INCLUDE_RE.findall(text))
    )


_LOOK_UP_RE = re.compile(r"\blook_up\s*\(\s*PGconn\b[^;{}]*\)\s*\{(.*?)\n\}", re.DOTALL)
_DB_CALL_RE = re.compile(r"\b(?:exec_params|exec|PQexec\w*|PQsend\w*)\s*\(")


def check21b(store_text):
    """Problems with the pack store's look-up: not defined exactly once, or its body does not make
    exactly one database call. A source scan: it does not read the SQL, and
    it does not see a read moved to another function or a call that a loop makes twice."""
    bodies = _LOOK_UP_RE.findall(_strip_comments(store_text))
    if len(bodies) != 1:
        return ["look_up is not defined exactly once"]
    calls = len(_DB_CALL_RE.findall(bodies[0]))
    return [] if calls == 1 else [f"look_up makes {calls} database calls, not one"]


def check21c(store_text):
    """Problems with how `import_pack` treats a commit whose answer may be lost: the commit is
    called once; `commit_sent = true;` comes right before it; and the catch arm
    returns OutcomeUnknown when it is set. One C++ case raises after the commit. A source
    scan: it does not prove what runs."""
    code = _strip_comments(store_text)
    at = code.find("OutboundPackStore::import_pack(")
    end = code.find("bool record_shipped_packs(", at + 1)
    if at < 0 or end < 0:
        return ["import_pack is not found in the pack store"]
    body = code[at:end]
    problems = []
    if len(re.findall(r"\btxn\s*\.\s*commit\s*\(", body)) != 1:
        problems.append("import_pack does not call txn.commit() exactly once")
    if not re.search(r"\bcommit_sent\s*=\s*true\s*;\s*if\s*\(\s*txn\s*\.\s*commit\s*\(\s*\)\s*\)",
                     body):
        problems.append("commit_sent is not set to true right before the commit")
    arm = re.search(r"\bif\s*\(\s*commit_sent\s*\)(.*?)return\s+unavailable\s*\(\s*e\s*\.\s*what",
                    body, re.DOTALL)
    if arm is None or not re.search(r"\breturn\b[^;]*\bOutcomeUnknown\b", arm.group(1)):
        problems.append("the catch arm does not answer OutcomeUnknown when commit_sent is set")
    return problems


def check23(routes_text):
    """Problems with the import handler's try block: the store call, the view of the answer, the
    success row and the body of the answer are all inside it, and its catch answers OutcomeUnknown.
    A fault while the answer of a stored pack is built is then an unknown outcome, never a 500
    from the server's own handler. A source scan."""
    code = _strip_comments(routes_text)
    opens = list(re.finditer(r"\btry\s*\{", code))
    if len(opens) != 1:
        return ["outbound_pack_routes.cpp does not have exactly one try block"]
    caught = re.search(r"\}\s*catch\s*\(\s*const\s+std::exception\s*&\s*\w*\s*\)\s*\{",
                       code[opens[0].end():])
    if caught is None:
        return ["the try block has no catch of std::exception"]
    inside = code[opens[0].end():opens[0].end() + caught.start()]
    after = code[opens[0].end() + caught.end():]
    problems = []
    for what in ("deps_.import_fn(", "pack_import_view(", '"success"', "ok_json(", "res.set_content(",
                 "res.set_header(\"Location\""):
        if what not in inside:
            problems.append(f"{what} is not inside the try block of the import handler")
    if not re.search(r"\brefuse\s*\(\s*ob\s*::\s*PackImportFault\s*\{\s*ob\s*::\s*PackImportError\s*"
                     r"::\s*OutcomeUnknown", after):
        problems.append("the catch does not answer OutcomeUnknown through refuse")
    return problems


# --- the definition catalogue holds only shipped packs (check 24) --------------------------------
# Production files that may build a DefinitionCatalogue, and how many times: the server's one, from
# the shipped packs, and the empty one the resolution service answers with before it has a
# catalogue. The class's own explicit constructor and a forward or class declaration are not builds.
CATALOGUE_BUILDERS = {
    SERVER_CPP: 1,
    "server/core/src/outbound_resolution_service.cpp": 1,
}
# The files that define load_packs; every other production file is a caller, and only the server may be.
LOAD_PACKS_OWN_FILES = frozenset({
    "server/core/src/outbound_pack.hpp",
    "server/core/src/outbound_pack.cpp",
})
_CATALOGUE_DECL_RE = re.compile(r"\bexplicit\s+DefinitionCatalogue\s*\(|\bclass\s+DefinitionCatalogue\b")
_CATALOGUE_BUILT_RE = re.compile(
    r"\bmake_(?:unique|shared)\s*<[^;{}]*?\bDefinitionCatalogue\s*>"
    r"|\bnew\s+(?:\w+\s*::\s*)*DefinitionCatalogue\b"
    r"|\bDefinitionCatalogue\s*[{(]"
    r"|\bDefinitionCatalogue\s+\w+\s*[{(]")
_CATALOGUE_EMPTY_RE = re.compile(
    r"\bstatic\s+const\s+DefinitionCatalogue\s+\w+\s*\{\s*std\s*::\s*vector\s*<\s*Pack\s*>\s*\{\s*\}"
    r"\s*\}\s*;")
_CATALOGUE_SERVER_MAKE_RE = re.compile(
    r"\boutbound_catalogue_\s*=\s*std\s*::\s*make_unique\s*<\s*const\s+outbound\s*::\s*"
    r"DefinitionCatalogue\s*>\s*\(\s*std\s*::\s*move\s*\(\s*\*\s*packs\s*\)\s*\)\s*;")
_PACKS_DECL_RE = re.compile(
    r"\bauto\s+packs\s*=\s*outbound\s*::\s*load_packs\s*\(\s*kBundledOutboundPacks\s*\)\s*;")
_PACKS_WRITE_RE = re.compile(r"\bpacks\s*=(?!=)")
_PACKS_MUTATOR_RE = re.compile(
    r"\bpacks\s*(?:->|\.)\s*(?:push_back|emplace_back|emplace|insert|erase|assign|swap|clear|resize"
    r"|at|front|back|data|operator)\b|\bpacks\s*\[")
# The one dereference of `packs` is the move that builds the catalogue: any other (a reference, a
# parenthesised call, an argument to another function) is a way to add to the packs.
_PACKS_DEREF_RE = re.compile(r"\*\s*packs\b")
# A name for the class or a wrapper that can be filled later, in any production file: the build
# count above sees neither `using Cat = ...; Cat c{...}` nor `std::optional<...> c; c.emplace(...)`.
_CATALOGUE_ALIAS_RE = re.compile(
    r"\busing\s+\w+\s*=\s*(?:const\s+)?(?:\w+\s*::\s*)*DefinitionCatalogue\b"
    r"|\btypedef\b[^;]*\bDefinitionCatalogue\b"
    r"|\b(?:optional|variant|any)\s*<[\w:\s,]*\bDefinitionCatalogue\b")
_CATALOGUE_WRITE_RE = re.compile(r"\boutbound_catalogue_\s*=(?!=)")
_CATALOGUE_TOUCH_RE = re.compile(
    r"\boutbound_catalogue_\s*\.\s*(?:swap|release)\s*\(|\boutbound_catalogue_\s*\.\s*reset\s*\(\s*"
    r"[^\s)]|\bconst_cast\s*<[^>]*DefinitionCatalogue")
_STORE_TO_CATALOGUE_RE = re.compile(
    r"\boutbound_pack_store_\b|\boutbound_pack_reads\b|\bPackReads\b|\bStoredPack|\bimport_pack\b"
    r"|\bimport_fn\b|\bparse_pack\b|\bPackImport")
_LOAD_PACKS_CALL_RE = re.compile(r"\bload_packs\s*\(")
_MEMBER_DECL_RE = re.compile(r"(\w+)\s*\(([^()]*)\)\s*([^;{]*)[;{]")
_CATALOGUE_MEMBERS = frozenset({"DefinitionCatalogue", "find", "find_pack"})


def _catalogue_class_problems(header_text):
    """Problems with the class: not defined exactly once, a member other than its constructor,
    `find` and `find_pack`, a lookup that is not const, or any `mutable` or `friend`."""
    code = _strip_comments(header_text)
    found = list(re.finditer(r"\bclass\s+DefinitionCatalogue\s*\{", code))
    if len(found) != 1:
        return ["DefinitionCatalogue is not defined exactly once in outbound_pack.hpp"]
    end = _closing(code, found[0].end() - 1)
    if end < 0:
        return ["the DefinitionCatalogue class is not closed"]
    body = code[found[0].end():end]
    problems = []
    if re.search(r"\b(?:mutable|friend)\b", body):
        problems.append("DefinitionCatalogue has a mutable member or a friend")
    names = []
    for m in _MEMBER_DECL_RE.finditer(body):
        name, trailer = m.group(1), m.group(3)
        if name == "packs_":
            continue  # the constructor's initialiser
        names.append(name)
        if name not in _CATALOGUE_MEMBERS:
            problems.append(f"DefinitionCatalogue has a member function {name}")
        elif name != "DefinitionCatalogue" and not re.search(r"\bconst\b", trailer):
            problems.append(f"DefinitionCatalogue::{name} is not const")
    if sorted(names) != sorted(_CATALOGUE_MEMBERS):
        problems.append("DefinitionCatalogue does not have exactly its constructor, find and "
                        "find_pack")
    return problems


def check24(files):
    """Problems with what can reach the definition catalogue, over production sources (`files` maps
    relative paths to text): a `DefinitionCatalogue` built in a file or a number of times that
    CATALOGUE_BUILDERS does not list; the server's one not built from `std::move(*packs)` of the one
    `auto packs = outbound::load_packs(kBundledOutboundPacks);`; the pack store, its reads or the
    import named between that call and the build; `packs` or `outbound_catalogue_` written again or
    changed; the empty one not empty; `load_packs(` called from another file; or a member that can
    change the class. A source scan: it does not prove what runs, and it does not see `packs`
    changed through `packs.value()` or by a function that takes it."""
    problems = []
    for rel, text in sorted(files.items()):
        code = _CATALOGUE_DECL_RE.sub("@", _strip_comments(text))
        built = len(_CATALOGUE_BUILT_RE.findall(code))
        if built != CATALOGUE_BUILDERS.get(rel, 0):
            problems.append(f"{rel} builds a DefinitionCatalogue {built} time(s); "
                            f"{CATALOGUE_BUILDERS.get(rel, 0)} allowed")
        if rel not in LOAD_PACKS_OWN_FILES and rel != SERVER_CPP and _LOAD_PACKS_CALL_RE.search(code):
            problems.append(f"{rel} calls load_packs")
        if re.search(r"\bconst_cast\s*<[^>]*DefinitionCatalogue", code):
            problems.append(f"{rel} casts the catalogue's constness away")
        if _CATALOGUE_ALIAS_RE.search(code):
            problems.append(f"{rel} names the catalogue through an alias, a typedef or an "
                            f"optional, variant or any")
    server = files.get(SERVER_CPP)
    if server is None:
        return problems + ["server.cpp is not among the files"]
    code = _strip_comments(server)
    if len(_LOAD_PACKS_CALL_RE.findall(code)) != 1:
        problems.append("server.cpp does not call load_packs exactly once")
    decls = list(_PACKS_DECL_RE.finditer(code))
    makes = list(_CATALOGUE_SERVER_MAKE_RE.finditer(code))
    if len(decls) != 1:
        problems.append("server.cpp does not hold exactly one "
                        "`auto packs = outbound::load_packs(kBundledOutboundPacks);`")
    if len(makes) != 1:
        problems.append("the server's catalogue is not built exactly once, from "
                        "std::move(*packs)")
    if len(decls) == 1 and len(makes) == 1:
        if not decls[0].end() <= makes[0].start():
            problems.append("the server's catalogue is built before the packs are loaded")
        else:
            between = code[decls[0].end():makes[0].start()]
            fed = _STORE_TO_CATALOGUE_RE.search(between)
            if fed:
                problems.append(f"{fed.group(0)} is named between the load of the shipped packs "
                                f"and the build of the catalogue")
    if len(_PACKS_WRITE_RE.findall(code)) != 1 or _PACKS_MUTATOR_RE.search(code):
        problems.append("`packs` is written or changed other than by its one declaration")
    if len(_PACKS_DEREF_RE.findall(code)) != 1:
        problems.append("`*packs` does not appear exactly once, in the move that builds the "
                        "catalogue")
    if len(_CATALOGUE_WRITE_RE.findall(code)) != 1 or _CATALOGUE_TOUCH_RE.search(code):
        problems.append("outbound_catalogue_ is written or changed other than by its one build")
    resolution = files.get("server/core/src/outbound_resolution_service.cpp")
    if resolution is not None and len(_CATALOGUE_EMPTY_RE.findall(_strip_comments(resolution))) != 1:
        problems.append("the resolution service's catalogue is not exactly one empty one")
    header = files.get("server/core/src/outbound_pack.hpp")
    if header is None:
        problems.append("outbound_pack.hpp is not among the files")
    else:
        problems += _catalogue_class_problems(header)
    return problems


# --- the credential test's wiring and teardown order (check 16b) -------------------------------
_LITERAL_OR_BRACE_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:\\.|[^\\\'])\'|[{}]')
_TRIAL_NAME = r"(?:\w+\s*::\s*)*CredentialTrial"
_TRIAL_MAKE_RE = re.compile(r"\bmake_(?:unique|shared)\s*<\s*" + _TRIAL_NAME + r"\s*>\s*\(")
_TRIAL_NEW_RE = re.compile(r"\bnew\s+" + _TRIAL_NAME + r"\b")
_TRIAL_SEAMS_RE = re.compile(r"\.\s*(policy|url_scheme|deadline|now)\s*=(?!=)")
# The whole body of the stop lambda: one return of one load call, whose argument holds none of
# `; & | , ? ( ) [ ] { }`, so nothing can be combined with the load or follow it.
_STOP_LAMBDA_RE = re.compile(
    r"\s*return\s+stop_requested_\s*\.\s*load\s*\(\s*[^;&|,?()\[\]{}]*\)\s*;\s*")
_FUNCTION_HEADER_RE = re.compile(
    r"\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?(?:final\s*)?(?:->\s*[\w:<>&*\s]+)?$")


def _closing(code, start):
    """The index of the bracket that closes the one at `code[start]` (one of ( [ {), skipping
    string and character literals; -1 when there is none."""
    close = {"(": ")", "[": "]", "{": "}"}[code[start]]
    depth, i, n = 0, start, len(code)
    while i < n:
        c = code[i]
        if c in "\"'":
            lit = _LITERAL_OR_BRACE_RE.match(code, i)
            if lit:
                i = lit.end()
                continue
        elif c == code[start]:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _enclosing_function(code, pos):
    """(start, end) of the outermost function body that holds `code[pos]`: the outermost enclosing
    block whose header ends in `)` (a type or namespace block does not), or None."""
    stack = []
    for m in _LITERAL_OR_BRACE_RE.finditer(code, 0, pos):
        if m.group(0) == "{":
            stack.append(m.start())
        elif m.group(0) == "}" and stack:
            stack.pop()
    for start in stack:
        edge = max(code.rfind(ch, 0, start) for ch in ";{}")
        if _FUNCTION_HEADER_RE.search(code[edge + 1:start].rstrip()):
            end = _closing(code, start)
            return (start, end if end >= 0 else len(code))
    return None


def check16b(server_text):
    """Problems with the test of a staged credential in server.cpp: not made exactly once, not made
    after the connection store, not declared after it, made with the sender's transport or without
    one of its own, built with a test seam (`.policy`, `.url_scheme`, `.deadline`, `.now`), without
    a stop flag read by its own `.stopping` lambda (the whole lambda body must be one `return
    stop_requested_.load(<one plain argument>);`, so the flag cannot be combined with anything),
    or not reset after the web listener's join and before
    the connection store, judged inside the one function that resets it (request handlers use it
    until that join, and it borrows the store). A source scan: it says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def first(pattern):
        found = re.search(pattern, code)
        return None if found is None else found.start()

    store = first(r"make_unique\s*<\s*outbound::OutboundConnectionStore\s*>")
    makes = list(_TRIAL_MAKE_RE.finditer(code))
    if len(makes) != 1 or _TRIAL_NEW_RE.search(code):
        problems.append("the credential test is not made exactly once, with make_unique")
    made = makes[0] if makes else None
    if store is None or made is None or made.start() < store:
        problems.append("the credential test is not made after the connection store")
    body = ""
    if made is not None:
        close = _closing(code, made.end() - 1)
        body = code[made.end():close if close >= 0 else len(code)]
    if not re.search(r"\.transport\s*=\s*std::make_unique\s*<\s*outbound::HttplibOutboundTransport\s*>",
                     body) or "outbound_transport_" in body:
        problems.append("the credential test does not have a transport of its own")
    seams = sorted({m.group(1) for m in _TRIAL_SEAMS_RE.finditer(body)})
    if seams:
        problems.append("the credential test is built with a test seam: " + ", ".join(seams))
    stops = list(re.finditer(r"\.\s*stopping\s*=\s*", body))
    stop_ok = False
    if len(stops) == 1:
        at = stops[0].end()
        if at < len(body) and body[at] == "[":
            cap_end = _closing(body, at)
            brace = body.find("{", cap_end) if cap_end >= 0 else -1
            gap = body[cap_end + 1:brace] if brace >= 0 else ";"
            if brace >= 0 and ";" not in gap and "{" not in gap:
                end = _closing(body, brace)
                lam = body[brace + 1:end] if end >= 0 else ""
                stop_ok = bool(_STOP_LAMBDA_RE.fullmatch(lam))
    if not stop_ok:
        problems.append("the credential test does not read the stop flag in its own .stopping "
                        "lambda")
    declared = [first(r"unique_ptr\s*<\s*outbound::" + name + r"\s*>\s*" + member + r"\s*;")
                for name, member in (("OutboundConnectionStore", "outbound_connection_store_"),
                                     ("CredentialTrial", "outbound_credential_trial_"))]
    if None in declared or declared != sorted(declared):
        problems.append("the credential test is not declared after the connection store")
    resets = [m.start() for m in re.finditer(r"\boutbound_credential_trial_\s*\.\s*reset\s*\(\s*\)",
                                             code)]
    fn = _enclosing_function(code, resets[0]) if len(resets) == 1 else None
    order = []
    if fn is not None:
        region = code[fn[0]:fn[1]]
        for pattern in (r"\bweb_thread_\s*\.\s*join\s*\(\s*\)",
                        r"\boutbound_credential_trial_\s*\.\s*reset\s*\(\s*\)",
                        r"\boutbound_connection_store_\s*\.\s*reset\s*\(\s*\)"):
            found = re.search(pattern, region)
            order.append(None if found is None else found.start())
    if fn is None or None in order or order != sorted(order):
        problems.append("the credential test is not reset after the web listener's join and before "
                        "the connection store, in the function that resets it")
    return problems


# --- the credential test module itself (check 16c) ---------------------------------------------
TRIAL_HPP = "server/core/src/outbound_credential_trial.hpp"
TRIAL_CPP = "server/core/src/outbound_credential_trial.cpp"
_TRIAL_THREAD_RE = re.compile(
    r"\bstd\s*::\s*(?:thread|jthread|async)\b|\bdetach\s*\(|\bsleep_for\b|\bsleep_until\b"
    r"|\busleep\b|\bnanosleep\b|\bpthread_create\b|#\s*include\s*<\s*(?:thread|future)\s*>")
_TRIAL_LOG_CALL_RE = re.compile(r"\blog_finished\s*\(")
# The second argument of log_finished: exactly the forms the code uses, `out.result` or one
# `connection_error_name` call on a named ConnectionError value, with nothing after it.
_TRIAL_RESULT_ARG_RE = re.compile(
    r"out\s*\.\s*result"
    r"|connection_error_name\s*\(\s*(?:\w+\s*::\s*)*ConnectionError\s*::\s*\w+\s*\)")
# Any other way of writing output from the module.
_TRIAL_OUTPUT_RE = re.compile(
    r"\bSPDLOG_\w+|\bfmt\s*::\s*print(?:ln)?\b|\bstd\s*::\s*(?:print|println|cerr|cout|clog)\b"
    r"|\b(?:printf|fprintf|vprintf|vfprintf|dprintf|puts|fputs|perror)\s*\(")


def _top_level_args(text):
    """The comma-separated arguments of `text` (the inside of a call), split outside brackets and
    string literals."""
    args, depth, cur, i = [], 0, [], 0
    while i < len(text):
        c = text[i]
        if c in "\"'":
            lit = _LITERAL_OR_BRACE_RE.match(text, i)
            if lit:
                cur.append(lit.group(0))
                i = lit.end()
                continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    args.append("".join(cur).strip())
    return args


def check16c(hpp_text, cpp_text):
    """Problems with outbound_credential_trial.{hpp,cpp} (comments removed): it names
    `OAuthTokenSource`; it starts a thread, sleeps or detaches; the .cpp does not call
    `call_token_endpoint(` exactly once (the .hpp never); it writes output in any form but the one
    spdlog call (an SPDLOG_ macro, fmt::print, std::print, printf and its relatives, std::cerr,
    std::cout, std::clog); its logging is not exactly one spdlog call whose arguments are the
    format literal, `id` and `result`, reached only through `log_finished(id, X)`, where X is
    `out.result` or one `connection_error_name(ConnectionError::<name>)` call and nothing else.
    A source scan, best effort: a name spelled through an alias or a macro, or a stream reached
    some other way, is not seen, and it says nothing about what runs."""
    problems = []
    hpp, cpp = _strip_comments(hpp_text), _strip_comments(cpp_text)
    for name, code in ((TRIAL_HPP, hpp), (TRIAL_CPP, cpp)):
        if re.search(r"\bOAuthTokenSource\b", code):
            problems.append(name + ": names OAuthTokenSource")
        if _TRIAL_THREAD_RE.search(code):
            problems.append(name + ": starts a thread or sleeps")
    if re.search(r"\bcall_token_endpoint\s*\(", hpp):
        problems.append(TRIAL_HPP + ": calls call_token_endpoint")
    if len(re.findall(r"\bcall_token_endpoint\s*\(", cpp)) != 1:
        problems.append(TRIAL_CPP + ": does not call call_token_endpoint( exactly once")
    if re.search(r"\bspdlog\b", hpp) or _TRIAL_OUTPUT_RE.search(hpp):
        problems.append(TRIAL_HPP + ": logs")
    if _TRIAL_OUTPUT_RE.search(cpp):
        problems.append(TRIAL_CPP + ": writes output other than the one spdlog call")
    logs = list(re.finditer(r"\bspdlog\s*::\s*\w+\s*\(", cpp))
    if len(logs) != 1:
        problems.append(TRIAL_CPP + ": does not have exactly one spdlog call")
    else:
        close = _closing(cpp, logs[0].end() - 1)
        args = _top_level_args(cpp[logs[0].end():close if close >= 0 else len(cpp)])
        if len(args) != 3 or not args[0].startswith('"') or args[1:] != ["id", "result"] \
                or args[0].count("{}") != 2:
            problems.append(TRIAL_CPP + ": the log call is not (format literal, id, result)")
    calls = [m for m in _TRIAL_LOG_CALL_RE.finditer(cpp)
             if not cpp[:m.start()].rstrip().endswith("void")]
    if not calls:
        problems.append(TRIAL_CPP + ": log_finished is never called")
    for m in calls:
        close = _closing(cpp, m.end() - 1)
        args = _top_level_args(cpp[m.end():close if close >= 0 else len(cpp)])
        if len(args) != 2 or args[0] != "id" or not _TRIAL_RESULT_ARG_RE.fullmatch(args[1]):
            problems.append(TRIAL_CPP + ": a log_finished call is not (id, the fixed result)")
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


# --- every send path carries the TLS settings (check 18) -------------------------------------
TOKEN_CPP = "server/core/src/outbound_token.cpp"
PREVIEW_CPP = "server/core/src/outbound_replay_preview.cpp"
PREPARE_HPP = "server/core/src/outbound_prepare.hpp"
_SEND_RE = re.compile(r"(?:\.|->)\s*send\s*\(")
_MAKE_PREPARED_RE = re.compile(r"\bto_prepared_request\s*\(")
_CONSTRUCT_PREPARED_RE = re.compile(r"\bPreparedRequest\s*(?:\w+\s*)?\{")
# The transport's own files and the httplib helper are not send paths of a request the engine
# prepares.
CHECK18_SKIP = ("outbound_transport.hpp", "outbound_transport.cpp", "outbound_http_client.hpp")
CHECK18_SENDING = {SENDER_CPP, TOKEN_CPP}
CHECK18_CONSTRUCTING = {PREPARE_HPP, TOKEN_CPP}
CHECK18_PREPARING = {SENDER_CPP, PREVIEW_CPP, PREPARE_HPP}


def check18(files):
    """Problems with the send paths of `files` ({repo-relative path: text} of every
    `server/core/src/outbound_*` source): a file that sends, constructs a `PreparedRequest` or
    calls `to_prepared_request(` and is not one of the known ones; a `to_prepared_request(` call in
    the sender not followed by `.request.tls = snapshot.spec.tls`; a send in the sender that is not
    of `prepared_->request`; `call_token_endpoint` not setting `request->tls = tls` before its send;
    the token source or the credential test not passing `token_endpoint_tls(` of the connection's
    spec; the replay preview naming a transport. A source scan, best effort: a send reached through
    an alias or another name is not seen, and it says nothing about what runs."""
    problems = []
    code = {rel: _strip_comments(text) for rel, text in files.items()
            if rel.rsplit("/", 1)[-1] not in CHECK18_SKIP}
    for rel, c in sorted(code.items()):
        if _SEND_RE.search(c) and rel not in CHECK18_SENDING:
            problems.append(rel + ": sends and is not a classified send path")
        if _CONSTRUCT_PREPARED_RE.search(c) and rel not in CHECK18_CONSTRUCTING:
            problems.append(rel + ": constructs a PreparedRequest and is not classified")
        if _MAKE_PREPARED_RE.search(c) and rel not in CHECK18_PREPARING:
            problems.append(rel + ": calls to_prepared_request( and is not classified")
    for rel in sorted(CHECK18_SENDING | {PREVIEW_CPP, TRIAL_CPP}):
        if rel not in code:
            problems.append(rel + ": not found")

    sender = code.get(SENDER_CPP, "")
    calls = list(_MAKE_PREPARED_RE.finditer(sender))
    if not calls:
        problems.append(SENDER_CPP + ": no to_prepared_request( call")
    for m in calls:
        after = sender[m.end():m.end() + 800]
        if not re.search(r"\b\w+\s*->\s*request\s*\.\s*tls\s*=\s*snapshot\s*\.\s*spec\s*\.\s*tls\s*;",
                         after):
            problems.append(SENDER_CPP + ": a to_prepared_request( call is not followed by "
                            "request.tls = snapshot.spec.tls")
    sends = list(_SEND_RE.finditer(sender))
    if len(sends) != 2:
        problems.append(SENDER_CPP + ": expected two sends, found " + str(len(sends)))
    for m in sends:
        if not re.match(r"\s*prepared_\s*->\s*request\s*,", sender[m.end():]):
            problems.append(SENDER_CPP + ": a send is not of prepared_->request")

    token = code.get(TOKEN_CPP, "")
    at = re.search(r"\bTokenCall\s+call_token_endpoint\s*\(", token)
    body = token[at.start():] if at else ""
    set_at = re.search(r"\brequest\s*->\s*tls\s*=\s*tls\s*;", body)
    send_at = _SEND_RE.search(body)
    if at is None or set_at is None or send_at is None or set_at.start() > send_at.start():
        problems.append(TOKEN_CPP + ": call_token_endpoint does not set request->tls = tls "
                        "before its send")
    fetch_at = token.find("OAuthTokenSource::fetch(")
    if fetch_at < 0 or not re.search(
            r"\bcall_token_endpoint\s*\([^;]*\btoken_endpoint_tls\s*\(\s*snapshot\s*\.\s*spec\s*\)",
            token[fetch_at:]):
        problems.append(TOKEN_CPP + ": the token source does not pass "
                        "token_endpoint_tls(snapshot.spec)")
    trial = code.get(TRIAL_CPP, "")
    if not re.search(r"\bcall_token_endpoint\s*\([^;]*\btoken_endpoint_tls\s*\(\s*"
                     r"next\s*->\s*connection\s*\.\s*spec\s*\)", trial):
        problems.append(TRIAL_CPP + ": the credential test does not pass "
                        "token_endpoint_tls(next->connection.spec)")
    preview = code.get(PREVIEW_CPP, "")
    if re.search(r"\btransport\b|\bOutboundTransport\b", preview):
        problems.append(PREVIEW_CPP + ": names a transport")
    return problems


def read_outbound_sources(root=ROOT):
    base = pathlib.Path(root) / "server/core/src"
    return {
        "server/core/src/" + e.name: e.read_text(encoding="utf-8", errors="replace")
        for e in sorted(base.iterdir(), key=lambda x: x.name)
        if e.is_file() and e.name.startswith("outbound_") and e.suffix in (".cpp", ".hpp")
    }


class Check18(unittest.TestCase):
    """Every send path of the engine carries the connection's TLS settings."""

    def setUp(self):
        self.real = read_outbound_sources()

    def bad(self, rel, old, new, count=1):
        self.assertIn(old, self.real[rel], rel + ": anchor " + repr(old))
        files = dict(self.real)
        files[rel] = files[rel].replace(old, new, count)
        return check18(files)

    def test_the_real_send_paths_are_classified(self):
        self.assertEqual([], check18(self.real))

    def test_the_gate_is_not_vacuous(self):
        sender = _strip_comments(self.real[SENDER_CPP])
        self.assertEqual(1, len(_MAKE_PREPARED_RE.findall(sender)))
        self.assertEqual(2, len(_SEND_RE.findall(sender)))
        self.assertEqual(1, len(_SEND_RE.findall(_strip_comments(self.real[TOKEN_CPP]))))
        for rel in CHECK18_SENDING | {PREVIEW_CPP, TRIAL_CPP, PREPARE_HPP}:
            self.assertIn(rel, self.real)

    def test_a_comment_satisfies_nothing(self):
        self.assertTrue(self.bad(SENDER_CPP, "made->request.tls = snapshot.spec.tls;",
                                 "// made->request.tls = snapshot.spec.tls;"))
        self.assertTrue(self.bad(TOKEN_CPP, "request->tls = tls;", "// request->tls = tls;"))
        self.assertEqual([], self.bad(TOKEN_CPP, "TokenCall call_token_endpoint(",
                                      "// transport.send(*x, d); PreparedRequest r{};\n"
                                      "TokenCall call_token_endpoint("))

    def test_the_sender_must_set_the_settings_where_it_prepares(self):
        self.assertTrue(self.bad(SENDER_CPP, "made->request.tls = snapshot.spec.tls;", ""))
        self.assertTrue(self.bad(SENDER_CPP, "made->request.tls = snapshot.spec.tls;",
                                 "made->request.tls = std::nullopt;"))
        self.assertTrue(self.bad(SENDER_CPP, "made->request.tls = snapshot.spec.tls;",
                                 "made->request.tls = rec_.tls;"))
        # a second preparation with no assignment of its own
        self.assertTrue(self.bad(
            SENDER_CPP, "made->request.tls = snapshot.spec.tls;",
            "made->request.tls = snapshot.spec.tls;\n}\nvoid g() {\n"
            "auto other = to_prepared_request(std::move(*rendered), \"https\", hp, policy);\n"
            "other.reset();\nvoid h() {"))

    def test_the_sender_must_send_what_it_prepared(self):
        self.assertTrue(self.bad(SENDER_CPP, "deps_.transport.send(prepared_->request,",
                                 "deps_.transport.send(other_request,"))
        self.assertTrue(self.bad(SENDER_CPP, "deps_.transport.send(prepared_->request,",
                                 "deps_.transport.send(PreparedRequest{},"))
        self.assertTrue(self.bad(SENDER_CPP, "wipe_.arm(&prepared_->request);",
                                 "wipe_.arm(&prepared_->request);\n"
                                 "deps_.transport.send(prepared_->request, d);"))

    def test_the_token_call_must_set_the_settings_before_it_sends(self):
        self.assertTrue(self.bad(TOKEN_CPP, "request->tls = tls;", ""))
        self.assertTrue(self.bad(TOKEN_CPP, "request->tls = tls;", "request->tls = std::nullopt;"))
        self.assertTrue(self.bad(
            TOKEN_CPP, "    request->tls = tls;\n    SendResult sent = transport.send(*request, "
            "Deadline{SteadyClock::now() + deadline});",
            "    SendResult sent = transport.send(*request, Deadline{SteadyClock::now() + "
            "deadline});\n    request->tls = tls;"))

    def test_both_callers_must_pass_the_endpoint_settings(self):
        self.assertTrue(self.bad(TOKEN_CPP, "token_endpoint_tls(snapshot.spec)",
                                 "snapshot.spec.tls"))
        self.assertTrue(self.bad(TOKEN_CPP, "token_endpoint_tls(snapshot.spec)", "std::nullopt"))
        self.assertTrue(self.bad(TRIAL_CPP, "token_endpoint_tls(next->connection.spec)",
                                 "next->connection.spec.tls"))
        self.assertTrue(self.bad(TRIAL_CPP, "token_endpoint_tls(next->connection.spec)",
                                 "std::nullopt"))

    def test_a_new_send_path_is_refused_until_it_is_classified(self):
        files = dict(self.real)
        files["server/core/src/outbound_new_path.cpp"] = "void f() { transport.send(r, d); }\n"
        self.assertTrue(check18(files))
        files = dict(self.real)
        files["server/core/src/outbound_new_path.cpp"] = "void f() { PreparedRequest r{}; }\n"
        self.assertTrue(check18(files))
        files = dict(self.real)
        files["server/core/src/outbound_new_path.cpp"] = "void f() { to_prepared_request(a, b); }\n"
        self.assertTrue(check18(files))
        # the transport's own files and the httplib helper are not send paths of this kind
        files = dict(self.real)
        files["server/core/src/outbound_transport.cpp"] = "void f() { client.send(r); }\n"
        files["server/core/src/outbound_http_client.hpp"] = "void f() { client.send(r); }\n"
        self.assertEqual([], check18(files))

    def test_the_preview_prepares_for_display_and_has_no_transport(self):
        self.assertTrue(self.bad(PREVIEW_CPP, "to_prepared_request(",
                                 "transport.send(), to_prepared_request("))
        self.assertTrue(self.bad(PREVIEW_CPP, "to_prepared_request(",
                                 "OutboundTransport* t; to_prepared_request("))

    def test_a_missing_file_is_a_problem(self):
        files = dict(self.real)
        del files[PREVIEW_CPP]
        self.assertTrue(check18(files))
        self.assertTrue(check18({}))


# --- the batch wiring in server.cpp (check 19) ---------------------------------------------------
_BATCH_FN_DEF_RE = re.compile(r"\bBatchFn\s+outbound_batch_fn\s*=")


def _stop_lambda_at(code, at):
    """True when `code[at:]` starts a lambda `[...] { return stop_requested_.load(<plain>); }`
    whose whole body is that one statement."""
    if at >= len(code) or code[at] != "[":
        return False
    cap_end = _closing(code, at)
    brace = code.find("{", cap_end) if cap_end >= 0 else -1
    if brace < 0 or ";" in code[cap_end + 1:brace] or "{" in code[cap_end + 1:brace]:
        return False
    end = _closing(code, brace)
    return end >= 0 and bool(_STOP_LAMBDA_RE.fullmatch(code[brace + 1:end]))


def check19(server_text):
    """Problems with the batch wiring in server.cpp: the runner not handed once to the REST route
    and once to the MCP ports, no `batch_room` on the MCP ports, or a `stopping` port (the runner's
    own `ports.stopping`, inside `outbound_batch_fn`, and the MCP ports' `stopping`) missing, made
    twice, or reading anything but the stop flag as the whole body of its lambda. A source scan:
    it says nothing about what runs."""
    code = _strip_comments(server_text)
    problems = []

    def count(pattern):
        return len(re.findall(pattern, code))

    if count(r"\.\s*batch_fn\s*=\s*outbound_batch_fn\s*[,}]") != 1:
        problems.append("the REST route is not handed outbound_batch_fn exactly once")
    if count(r"\boutbound_request_ports\s*\.\s*submit_batch\s*=\s*outbound_batch_fn\s*;") != 1:
        problems.append("the MCP ports are not handed outbound_batch_fn exactly once")
    if count(r"\boutbound_request_ports\s*\.\s*batch_room\s*=") != 1:
        problems.append("the MCP ports do not get batch_room exactly once")
    defs = list(_BATCH_FN_DEF_RE.finditer(code))
    runs = [m.start() for m in re.finditer(r"\brun_batch\s*\(", code)]
    ports = list(re.finditer(r"(?<![\w])ports\s*\.\s*stopping\s*=\s*", code))
    inside = False
    if len(defs) == 1 and len(ports) == 1:
        after = [r for r in runs if r > defs[0].end()]
        inside = bool(after) and defs[0].end() < ports[0].start() < after[0]
    if not inside or not _stop_lambda_at(code, ports[0].end()):
        problems.append("the batch runner's ports do not read the stop flag in their own "
                        "stopping lambda, once, inside outbound_batch_fn")
    mcp = list(re.finditer(r"\boutbound_request_ports\s*\.\s*stopping\s*=\s*", code))
    if len(mcp) != 1 or not _stop_lambda_at(code, mcp[0].end()):
        problems.append("the MCP ports do not read the stop flag in their own stopping lambda, "
                        "once")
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


class Check20(unittest.TestCase):
    GOOD = """
    std::unique_ptr<outbound::OutboundPackStore> outbound_pack_store_;
    auto packs = outbound::load_packs(kBundledOutboundPacks);
    if (pg_pool_ && !startup_failed_) {
        outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);
        if (!outbound_pack_store_->is_open()) {
            spdlog::error("x");
            startup_failed_ = true;
        } else if (!outbound::record_shipped_packs(*outbound_pack_store_, kBundledOutboundPacks,
                                                   yuzu::kFullVersionString, metrics_)) {
            spdlog::error("y");
            startup_failed_ = true;
        }
    }
    c = std::make_unique<outbound::OutboundConnectionStore>(*p);
    const outbound::PackReads outbound_pack_reads{
        .list = [this]() -> std::expected<outbound::StoredPackList, outbound::PackReadError> {
            if (!outbound_pack_store_)
                return std::unexpected(outbound::PackReadError::StoreUnavailable);
            return outbound_pack_store_->list();
        },
        .get = [this](std::int64_t id)
            -> std::expected<outbound::StoredPack, outbound::PackReadError> {
            if (!outbound_pack_store_)
                return std::unexpected(outbound::PackReadError::StoreUnavailable);
            return outbound_pack_store_->get(id);
        }};
    outbound_pack_routes_->register_routes(
        *web_server_,
        OutboundPackRoutes::Deps{
            .auth_fn = auth_fn,
            .perm_fn = perm_fn,
            .reads = outbound_pack_reads,
            .audit_fn = audit_fn,
            .admin_fn =
                [this](const auth::Session& session, bool is_write) {
                    return revocation_source::decide_admin(session, auth_db_.get(),
                                                           rbac_store_.get(),
                                                           RbacAdminSurface::kRest, is_write);
                },
            .write_gate = WriteGate{resolve_session_fn, cfg_.csrf_trusted_origins},
            .step_up_fn = step_up_fn,
            .service_scope_denied_fn =
                [this](const std::string& permission) {
                    metrics_.counter("x", {{"permission", permission}}).increment();
                },
            .import_fn = [this](const outbound::CheckedPackImport& checked,
                                const std::string& account)
                -> std::expected<outbound::PackImportResult, outbound::PackImportFault> {
                if (!outbound_pack_store_)
                    return std::unexpected(outbound::PackImportFault{
                        .code = outbound::PackImportError::StoreUnavailable});
                return outbound_pack_store_->import_pack(checked, account,
                                                         yuzu::kFullVersionString);
            }});
    tool_deps.outbound_pack_reads = outbound_pack_reads;
    void ServerImpl::stop() {
        web_thread_.join();
        outbound_connection_store_.reset();
        outbound_pack_store_.reset();
        pg_pool_.reset();
    }
"""

    def test_the_pack_store_wiring_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check20(text))

    def test_check20_mutants(self):
        self.assertEqual([], check20(self.GOOD))
        g = self.GOOD
        swap = lambda a, b: g.replace(a, "@@").replace(b, a).replace("@@", b)
        for old, new in (
                # not made, made twice, made before the packs load, made after the connection store
                ("outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);",
                 ""),
                ("outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);",
                 "outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);"
                 "\n        outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>"
                 "(*pg_pool_);"),
                # an open failure that does not refuse
                ("            spdlog::error(\"x\");\n            startup_failed_ = true;\n",
                 "            spdlog::error(\"x\");\n"),
                # a record failure that does not refuse
                ("            spdlog::error(\"y\");\n            startup_failed_ = true;\n",
                 "            spdlog::error(\"y\");\n"),
                # the open test gone
                ("if (!outbound_pack_store_->is_open())", "if (false)"),
                # the record call with other arguments, negation dropped, or made twice
                ("kBundledOutboundPacks,\n                                                   "
                 "yuzu::kFullVersionString", "kBundledOutboundPacks,\n"
                 "                                                   \"\""),
                ("else if (!outbound::record_shipped_packs", "else if (outbound::record_shipped_packs"),
                ("yuzu::kFullVersionString, metrics_)", "yuzu::kFullVersionString, other_)"),
                ("    c = std::make_unique", "    record_shipped_packs(a);\n    c = std::make_unique"),
                # no member, no reset, reset twice
                ("    std::unique_ptr<outbound::OutboundPackStore> outbound_pack_store_;\n", ""),
                ("        outbound_pack_store_.reset();\n", ""),
                ("        outbound_pack_store_.reset();\n",
                 "        outbound_pack_store_.reset();\n        outbound_pack_store_.reset();\n"),
                # no join, no pool reset
                ("        web_thread_.join();\n", ""),
                ("        pg_pool_.reset();\n", "")):
            self.assertIn(old, g)
            self.assertTrue(check20(g.replace(old, new)), old)
        # order: before the join, after the pool, made before the packs load, after the connection
        self.assertTrue(check20(swap("web_thread_.join();", "outbound_pack_store_.reset();")))
        self.assertTrue(check20(swap("outbound_pack_store_.reset();", "pg_pool_.reset();")))
        load = "    auto packs = outbound::load_packs(kBundledOutboundPacks);\n"
        self.assertIn(load, g)
        self.assertTrue(check20(g.replace(load, "").replace(
            "    void ServerImpl::stop()", load + "    void ServerImpl::stop()")))
        self.assertTrue(check20(g.replace(load, "")))
        made = "outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);"
        late = g.replace(made, "").replace(
            "    void ServerImpl::stop()",
            "    " + made + "\n    void ServerImpl::stop()")
        self.assertTrue(check20(late))
        # a comment is not code
        self.assertTrue(check20(g.replace("        outbound_pack_store_.reset();\n",
                                          "        // outbound_pack_store_.reset();\n")))
        self.assertTrue(check20(""))

    def test_check20_pack_reads_mutants(self):
        g = self.GOOD
        refusal = ("            if (!outbound_pack_store_)\n"
                   "                return std::unexpected(outbound::PackReadError::"
                   "StoreUnavailable);\n")
        self.assertEqual(2, g.count(refusal))
        first = g.index(refusal)
        second = g.index(refusal, first + 1)
        without_list = g[:first] + g[first + len(refusal):]
        without_get = g[:second] + g[second + len(refusal):]
        reads_start = g.index("    const outbound::PackReads outbound_pack_reads{")
        reads_end = g.index("    outbound_pack_routes_->register_routes(")
        block = g[reads_start:reads_end]
        routes = "    outbound_pack_routes_->register_routes("
        routes_start = g.index(routes)
        routes_end = g.index("    tool_deps.outbound_pack_reads")
        routes_call = g[routes_start:routes_end]
        tools = "    tool_deps.outbound_pack_reads = outbound_pack_reads;\n"
        other = "std::unexpected(outbound::PackReadError::NotFound)"
        late_call = refusal.replace("if (!outbound_pack_store_)\n", "if (false)\n")
        for what, text in (
                # the reads not made, made twice, or named differently
                ("no reads", g.replace(block, "")),
                ("reads twice", g.replace(block, block + block)),
                ("reads renamed", g.replace("outbound::PackReads outbound_pack_reads{",
                                            "outbound::PackReads pack_reads{")),
                # a closure that does not refuse a null store, or refuses with another answer
                ("list unguarded", without_list),
                ("get unguarded", without_get),
                ("list refuses otherwise", g.replace(refusal, refusal.replace(
                    "std::unexpected(outbound::PackReadError::StoreUnavailable)", other), 1)),
                ("get refuses otherwise", g[:second] + refusal.replace(
                    "std::unexpected(outbound::PackReadError::StoreUnavailable)", other) +
                    g[second + len(refusal):]),
                ("list guard that never holds", g[:first] + late_call + g[first + len(refusal):]),
                ("list guard after the call", g[:first] + g[first + len(refusal):].replace(
                    "            return outbound_pack_store_->list();\n",
                    "            return outbound_pack_store_->list();\n" + refusal, 1)),
                ("get guard after the call", without_get.replace(
                    "            return outbound_pack_store_->get(id);\n",
                    "            return outbound_pack_store_->get(id);\n" + refusal, 1)),
                # the routes not registered, registered twice, or not given the reads
                ("no routes", g.replace(routes_call, "")),
                ("routes twice", g.replace(routes_call, routes_call + routes_call)),
                ("routes without the reads", g.replace(".reads = outbound_pack_reads", ".reads = {}")),
                ("routes another reads", g.replace(".reads = outbound_pack_reads",
                                                   ".reads = other_reads")),
                # the routes not given the session gate or the permission gate of the server
                ("routes without the session gate", g.replace(".auth_fn = auth_fn",
                                                              ".auth_fn = {}")),
                ("routes another session gate", g.replace(".auth_fn = auth_fn",
                                                          ".auth_fn = other_auth_fn")),
                ("routes without the permission gate", g.replace(".perm_fn = perm_fn",
                                                                 ".perm_fn = {}")),
                ("routes another permission gate", g.replace(".perm_fn = perm_fn",
                                                             ".perm_fn = draw_perm_fn")),
                # the tools not handed the reads, handed them twice, or handed something else
                ("no tools", g.replace(tools, "")),
                ("tools twice", g.replace(tools, tools + tools)),
                ("tools another reads", g.replace(
                    "tool_deps.outbound_pack_reads = outbound_pack_reads;",
                    "tool_deps.outbound_pack_reads = {};")),
        ):
            self.assertNotEqual(g, text, what)
            self.assertTrue(check20(text), what)
            # the fault is found by the pack reads' own check, not by another one
            self.assertTrue(_pack_reads_problems(_strip_comments(text)), what)
        # a comment is not code
        self.assertTrue(check20(g.replace(tools, "    // " + tools)))


    def test_check20_pack_import_mutants(self):
        g = self.GOOD
        self.assertEqual([], _pack_import_problems(_strip_comments(g)))
        refuses = ("                if (!outbound_pack_store_)\n"
                   "                    return std::unexpected(outbound::PackImportFault{\n"
                   "                        .code = outbound::PackImportError::StoreUnavailable});\n")
        call = ("                return outbound_pack_store_->import_pack(checked, account,\n"
                "                                                         yuzu::kFullVersionString);\n")
        self.assertIn(refuses, g)
        self.assertIn(call, g)
        admin_call = ("                    return revocation_source::decide_admin(session, "
                      "auth_db_.get(),\n"
                      "                                                           rbac_store_.get(),\n"
                      "                                                           "
                      "RbacAdminSurface::kRest, is_write);\n")
        self.assertIn(admin_call, g)
        import_start = g.index("            .import_fn = [this]")
        import_end = g.index("            }});", import_start) + len("            }")
        admin_start = g.index("            .admin_fn =")
        admin_end = g.index("            .write_gate")
        scope_start = g.index("            .service_scope_denied_fn =")
        scope_end = g.index("            .import_fn = [this]")
        for what, text in (
                # the audit function, step-up function and same-site gate
                ("no audit", g.replace("            .audit_fn = audit_fn,\n", "")),
                ("another audit", g.replace(".audit_fn = audit_fn", ".audit_fn = other_audit")),
                ("empty audit", g.replace(".audit_fn = audit_fn", ".audit_fn = {}")),
                ("audit twice", g.replace("            .audit_fn = audit_fn,\n",
                                          "            .audit_fn = audit_fn,\n"
                                          "            .audit_fn = audit_fn,\n")),
                ("no step-up", g.replace("            .step_up_fn = step_up_fn,\n", "")),
                ("another step-up", g.replace(".step_up_fn = step_up_fn",
                                              ".step_up_fn = other_step_up")),
                ("no same-site gate", g.replace(
                    "            .write_gate = WriteGate{resolve_session_fn, "
                    "cfg_.csrf_trusted_origins},\n", "")),
                ("another session resolver", g.replace("WriteGate{resolve_session_fn,",
                                                       "WriteGate{other_resolver,")),
                ("no trusted origins", g.replace("WriteGate{resolve_session_fn, "
                                                 "cfg_.csrf_trusted_origins}",
                                                 "WriteGate{resolve_session_fn, {}}")),
                ("no scope counter", g[:scope_start] + g[scope_end:]),
                # the administrator closure
                ("no administrator gate", g[:admin_start] + g[admin_end:]),
                ("administrator gate for MCP", g.replace("RbacAdminSurface::kRest, is_write",
                                                         "RbacAdminSurface::kMcp, is_write")),
                ("administrator gate always a read", g.replace(
                    "RbacAdminSurface::kRest, is_write", "RbacAdminSurface::kRest, false")),
                ("administrator gate without the store", g.replace("auth_db_.get(),",
                                                                   "nullptr,")),
                ("administrator gate without the roles", g.replace("rbac_store_.get(),",
                                                                   "nullptr,")),
                ("administrator gate answers no call", g.replace(
                    admin_call, "                    return revocation_source::AdminDecision{};\n")),
                ("administrator gate with a side step", g.replace(
                    admin_call, "                    skip_check();\n" + admin_call)),
                ("administrator gate with a branch before", g.replace(
                    admin_call, "                    if (open_door_) return {};\n" + admin_call)),
                ("administrator closure takes no write flag", g.replace(
                    "[this](const auth::Session& session, bool is_write)",
                    "[this](const auth::Session& session)")),
                # the import closure
                ("no import", g.replace(g[import_start:import_end], "            .import_fn = {}")),
                ("import unguarded", g.replace(refuses, "")),
                ("import guard answers another fault", g.replace(
                    "outbound::PackImportError::StoreUnavailable",
                    "outbound::PackImportError::CheckFailed")),
                ("import guard never holds", g.replace("if (!outbound_pack_store_)\n"
                                                        "                    return std::unexpected"
                                                        "(outbound::PackImportFault{",
                                                        "if (false)\n"
                                                        "                    return std::unexpected"
                                                        "(outbound::PackImportFault{")),
                ("import guard after the call", g.replace(refuses + call, call + refuses)),
                ("import without the build version", g.replace("account,\n"
                                                                "                                   "
                                                                "                      "
                                                                "yuzu::kFullVersionString)",
                                                                "account, \"\")")),
                ("import another account", g.replace("import_pack(checked, account,",
                                                     "import_pack(checked, \"x\",")),
                ("import another file", g.replace("import_pack(checked, account,",
                                                  "import_pack(other, account,")),
                ("import with a side step", g.replace(call, "                audit_nothing();\n" + call)),
                ("import closure of another shape", g.replace(
                    "const outbound::CheckedPackImport& checked,",
                    "const outbound::CheckedPackImport& other,")),
                ("no routes", g.replace("outbound_pack_routes_->register_routes(",
                                        "outbound_pack_routes_->other(")),
        ):
            self.assertNotEqual(g, text, what)
            self.assertTrue(_pack_import_problems(_strip_comments(text)), what)
            self.assertTrue(check20(text), what)
        # a comment is not code
        self.assertTrue(check20(g.replace(refuses, "".join(
            "// " + line for line in refuses.splitlines(True)))))


class Check21(unittest.TestCase):
    INC = '#include "outbound_pack_store.hpp"\n'

    def test_the_real_includers(self):
        files = {}
        for p in sorted((ROOT / "server/core/src").rglob("*")):
            if p.suffix in (".cpp", ".hpp"):
                files[p.relative_to(ROOT).as_posix()] = p.read_text(
                    encoding="utf-8", errors="replace")
        self.assertEqual([], check21(files))
        # not vacuous: the server's own wiring file includes it
        self.assertIn(self.INC.strip(), files[SERVER_CPP])

    def test_check21_mutants(self):
        self.assertEqual([], check21({"server/core/src/server.cpp": self.INC,
                                      "server/core/src/health_routes.cpp": self.INC}))
        for rel in ("server/core/src/outbound_sender.cpp",
                    "server/core/src/outbound_request_store.cpp",
                    "server/core/src/webhook_store.cpp",
                    "server/core/src/mcp_server.cpp",
                    "server/core/src/outbound_pack_store_extra.cpp",
                    "agents/core/src/agent.cpp"):
            self.assertEqual([rel], check21({rel: self.INC}), rel)
        # a path prefix does not hide it; a commented include is not one
        self.assertEqual(["server/core/src/rest_api_v1.cpp"], check21(
            {"server/core/src/rest_api_v1.cpp": '#include "server/core/src/outbound_pack_store.hpp"\n'}))
        self.assertEqual([], check21({"server/core/src/rest_api_v1.cpp": "// " + self.INC}))

    def test_the_look_up_is_one_statement(self):
        text = (ROOT / "server/core/src/outbound_pack_store.cpp").read_text(encoding="utf-8")
        self.assertEqual([], check21b(text))
        call = "    const pg::PgResult res = pg::exec_params("
        head = "std::optional<Look> look_up("
        at = text.index(call, text.index(head))
        self.assertTrue(check21b(text[:at] + "    pg::exec_params(conn, a, b);\n" + text[at:]))
        self.assertTrue(check21b(text[:at] + "    PQexec(conn, a);\n" + text[at:]))
        self.assertTrue(check21b(text[:at] + text[at:].replace("exec_params(", "other(", 1)))
        self.assertTrue(check21b(""))


class Check21c(unittest.TestCase):
    def store(self):
        return (ROOT / "server/core/src/outbound_pack_store.cpp").read_text(encoding="utf-8")

    def test_the_real_store(self):
        text = self.store()
        self.assertEqual([], check21c(text))
        self.assertIn("commit_sent = true;", text)  # not vacuous

    def test_mutants(self):
        text = self.store()
        flag = "        commit_sent = true;\n"
        arm = "        if (commit_sent) {"
        self.assertIn(flag, text)
        self.assertIn(arm, text)
        for what, mutated in (
                ("the flag is never set", text.replace(flag, "")),
                ("the flag is set after the commit",
                 text.replace(flag + "        if (txn.commit()) {",
                              "        if (txn.commit()) {\n" + flag.strip())),
                ("the flag is set far from the commit",
                 text.replace(flag, "        commit_sent = true;\n        touch();\n")),
                ("the arm is gone", text.replace(arm, "        if (false) {")),
                ("the arm answers nothing stored",
                 text.replace("            return import_fault(Error::OutcomeUnknown);\n        }\n"
                              "        return unavailable(e.what());",
                              "            return import_fault(Error::StoreUnavailable);\n        }\n"
                              "        return unavailable(e.what());")),
                ("the arm builds the answer and does not return it",
                 text.replace("            return import_fault(Error::OutcomeUnknown);\n        }\n"
                              "        return unavailable(e.what());",
                              "            (void)import_fault(Error::OutcomeUnknown);\n        }\n"
                              "        return unavailable(e.what());")),
                ("a second commit", text.replace("        commit_sent = true;\n",
                                                  "        (void)txn.commit();\n"
                                                  "        commit_sent = true;\n"))):
            with self.subTest(what):
                self.assertNotEqual(text, mutated, what)
                self.assertTrue(check21c(mutated), what)
        self.assertTrue(check21c(""))


class Check23(unittest.TestCase):
    def routes(self):
        return (ROOT / "server/core/src/outbound_pack_routes.cpp").read_text(encoding="utf-8")

    def test_the_real_routes(self):
        self.assertEqual([], check23(self.routes()))

    def test_mutants(self):
        text = self.routes()
        for what, mutated in (
                ("no try", text.replace("        try {\n            const auto stored",
                                        "        {\n            const auto stored")),
                ("the view is built outside",
                 text.replace("auto data = ob::pack_import_view(*stored);",
                              "auto data = other_view(*stored);")),
                ("the success row is written outside",
                 text.replace('"success",\n', '"done",\n')),
                ("the body is set outside",
                 text.replace('res.set_content(std::move(body), "application/json");',
                              "(void)body;")),
                ("the catch answers another error",
                 text.replace("refuse(ob::PackImportFault{ob::PackImportError::OutcomeUnknown});",
                              "refuse(ob::PackImportFault{ob::PackImportError::StoreUnavailable});")),
                ("the catch does not refuse",
                 text.replace("refuse(ob::PackImportFault{ob::PackImportError::OutcomeUnknown});",
                              "(void)0;"))):
            with self.subTest(what):
                self.assertNotEqual(text, mutated, what)
                self.assertTrue(check23(mutated), what)
        self.assertTrue(check23(""))


class Check24(unittest.TestCase):
    SERVER = """
    auto packs = outbound::load_packs(kBundledOutboundPacks);
    if (!packs) {
        startup_failed_ = true;
    } else {
        spdlog::info("{} packs", packs->size());
        outbound_catalogue_ =
            std::make_unique<const outbound::DefinitionCatalogue>(std::move(*packs));
    }
    std::unique_ptr<const outbound::DefinitionCatalogue> outbound_catalogue_;
    outbound_pack_store_ = std::make_unique<outbound::OutboundPackStore>(*pg_pool_);
"""
    RESOLUTION = """
const DefinitionCatalogue& StoreResolutionBackend::catalogue() const {
    static const DefinitionCatalogue kNone{std::vector<Pack>{}};
    return catalogue_ != nullptr ? *catalogue_ : kNone;
}
"""
    HEADER = """
/// The loaded packs.
class DefinitionCatalogue {
public:
    explicit DefinitionCatalogue(std::vector<Pack> packs) noexcept : packs_(std::move(packs)) {}
    [[nodiscard]] const RequestDefinition* find(std::string_view pack,
                                                std::string_view id) const noexcept;
    [[nodiscard]] const Pack* find_pack(std::string_view name) const noexcept;

private:
    std::vector<Pack> packs_;
};
[[nodiscard]] std::expected<std::vector<Pack>, PackLoadFault>
load_packs(std::span<const std::pair<std::string, std::string>> embedded);
"""
    SOURCE = """
const Pack* DefinitionCatalogue::find_pack(std::string_view name) const noexcept { return nullptr; }
std::expected<std::vector<Pack>, PackLoadFault>
load_packs(std::span<const std::pair<std::string, std::string>> embedded) { return {}; }
"""
    OTHER = """
class DefinitionCatalogue;
void f(const outbound::DefinitionCatalogue& catalogue, const DefinitionCatalogue* other);
std::unique_ptr<const outbound::DefinitionCatalogue> member_;
"""

    def files(self, over=None):
        out = {SERVER_CPP: self.SERVER,
               "server/core/src/outbound_resolution_service.cpp": self.RESOLUTION,
               "server/core/src/outbound_pack.hpp": self.HEADER,
               "server/core/src/outbound_pack.cpp": self.SOURCE,
               "server/core/src/mcp_server.cpp": self.OTHER}
        out.update(over or {})
        return out

    def test_the_real_tree(self):
        files = {}
        for p in sorted((ROOT / "server/core/src").rglob("*")):
            if p.suffix in (".cpp", ".hpp"):
                files[p.relative_to(ROOT).as_posix()] = p.read_text(
                    encoding="utf-8", errors="replace")
        self.assertEqual([], check24(files))
        # not vacuous: the builders and the class are in the tree
        self.assertIn("outbound_catalogue_ =", files[SERVER_CPP])
        self.assertIn("class DefinitionCatalogue", files["server/core/src/outbound_pack.hpp"])

    def test_the_good_input_passes(self):
        self.assertEqual([], check24(self.files()))

    def test_a_build_outside_the_two_is_found(self):
        other = "server/core/src/mcp_server.cpp"
        for what, line in (
                ("make_unique", "auto c = std::make_unique<outbound::DefinitionCatalogue>(std::move(v));"),
                ("make_unique const", "auto c = std::make_unique<const DefinitionCatalogue>(v);"),
                ("make_shared", "auto c = std::make_shared<outbound::DefinitionCatalogue>(v);"),
                ("a variable", "outbound::DefinitionCatalogue c{std::move(v)};"),
                ("a variable in parentheses", "DefinitionCatalogue c(std::move(v));"),
                ("a temporary", "use(outbound::DefinitionCatalogue(std::move(v)));"),
                ("a braced temporary", "use(DefinitionCatalogue{std::move(v)});"),
                ("new", "auto* c = new outbound::DefinitionCatalogue(std::move(v));"),
                ("a static", "static const DefinitionCatalogue kNone{std::vector<Pack>{}};")):
            with self.subTest(what):
                found = check24(self.files({other: self.OTHER + line + "\n"}))
                self.assertTrue(any(other in p and "builds a DefinitionCatalogue" in p
                                    for p in found), found)
        # a comment, a declaration, a parameter and a member are not builds
        self.assertEqual([], check24(self.files({
            "server/core/src/mcp_server.cpp":
                self.OTHER + "// auto c = DefinitionCatalogue{std::move(v)};\n"
                "/* new DefinitionCatalogue(v) */\n"})))

    def test_an_alias_or_a_wrapper_of_the_class_is_found(self):
        other = "server/core/src/mcp_server.cpp"
        for what, line in (
                ("using", "using Cat = outbound::DefinitionCatalogue;"),
                ("using const", "using Cat = const DefinitionCatalogue;"),
                ("typedef", "typedef outbound::DefinitionCatalogue Cat;"),
                ("optional", "std::optional<outbound::DefinitionCatalogue> c;"),
                ("optional const", "std::optional<const DefinitionCatalogue> c;"),
                ("variant", "std::variant<int, DefinitionCatalogue> c;"),
                ("any", "std::any<DefinitionCatalogue> c;")):
            with self.subTest(what):
                found = check24(self.files({other: self.OTHER + line + "\n"}))
                self.assertTrue(any(other in p and "through an alias" in p for p in found), found)
        # a parameter, a pointer member and a comment are not aliases
        self.assertEqual([], check24(self.files({
            other: self.OTHER + "// using Cat = DefinitionCatalogue;\n"})))

    def test_the_servers_own_build_must_be_the_one_from_the_shipped_packs(self):
        g = self.SERVER
        make = ("        outbound_catalogue_ =\n"
                "            std::make_unique<const outbound::DefinitionCatalogue>(std::move(*packs));\n")
        self.assertIn(make, g)
        for what, text in (
                ("no build", g.replace(make, "")),
                ("built twice", g.replace(make, make + make)),
                ("built from another vector", g.replace("std::move(*packs)", "std::move(*stored)")),
                ("built from a copy", g.replace("std::move(*packs)", "*packs")),
                ("built from the store", g.replace(
                    "std::move(*packs)", "std::move(outbound_pack_store_->list()->packs)")),
                ("built before the load", "    outbound_catalogue_ = std::make_unique<const "
                 "outbound::DefinitionCatalogue>(std::move(*packs));\n" + g.replace(make, "")),
                ("no load", g.replace("auto packs = outbound::load_packs(kBundledOutboundPacks);",
                                      "auto packs = outbound::other_packs();")),
                ("load of other bytes", g.replace("load_packs(kBundledOutboundPacks)",
                                                  "load_packs(stored_packs)")),
                ("load twice", g.replace("    if (!packs) {", "    auto more = "
                                          "outbound::load_packs(kBundledOutboundPacks);\n"
                                          "    if (!packs) {")),
                ("packs declared twice", g.replace("    if (!packs) {", "    auto packs = "
                                                    "outbound::load_packs(kBundledOutboundPacks);\n"
                                                    "    if (!packs) {")),
                ("packs replaced", g.replace("    if (!packs) {", "    packs = other;\n"
                                              "    if (!packs) {")),
                ("a pack pushed", g.replace(make, "        packs->push_back(x);\n" + make)),
                ("a pack pushed through a dereference",
                 g.replace(make, "        (*packs).push_back(extra());\n" + make)),
                ("a reference to the packs",
                 g.replace(make, "        auto& v = *packs;\n        v.push_back(extra());\n" + make)),
                ("the packs passed on", g.replace(make, "        add_stored(*packs);\n" + make)),
                ("a pack replaced through at",
                 g.replace(make, "        packs->at(0) = other();\n" + make)),
                ("a pack replaced through an index",
                 g.replace(make, "        (*packs)[0] = other();\n" + make)),
                ("a pack replaced through the operator",
                 g.replace(make, "        packs->operator[](0) = other();\n" + make)),
                ("the store read between", g.replace(make, "        const auto stored = "
                                                      "outbound_pack_store_->list();\n" + make)),
                ("the reads between", g.replace(make, "        const auto stored = "
                                                 "outbound_pack_reads.list();\n" + make)),
                ("an import between", g.replace(make, "        import_fn(x, y);\n" + make)),
                ("a parse between", g.replace(make, "        auto extra = parse_pack(bytes);\n"
                                              + make)),
                ("the catalogue replaced", g + "    outbound_catalogue_ = other_catalogue;\n"),
                ("the catalogue reset with a new one", g + "    outbound_catalogue_.reset(new "
                 "outbound::DefinitionCatalogue(v));\n"),
                ("the catalogue swapped", g + "    outbound_catalogue_.swap(other);\n"),
                ("the constness cast away", g + "    const_cast<outbound::DefinitionCatalogue&>("
                 "*outbound_catalogue_);\n"),
        ):
            with self.subTest(what):
                self.assertNotEqual(g, text, what)
                self.assertTrue(check24(self.files({SERVER_CPP: text})), what)
        # no server.cpp among the files
        files = self.files()
        del files[SERVER_CPP]
        self.assertTrue(check24(files))
        # a reset with no argument is a teardown, not a change; a comment is not code
        self.assertEqual([], check24(self.files({SERVER_CPP: g + "    outbound_catalogue_.reset();\n"})))
        self.assertTrue(check24(self.files({SERVER_CPP: g.replace(
            make, "        // " + make.strip() + "\n")})))

    def test_load_packs_has_no_other_caller(self):
        for rel in ("server/core/src/mcp_server.cpp", "server/core/src/outbound_pack_store.cpp",
                    "server/core/src/outbound_pack_admin.cpp"):
            with self.subTest(rel):
                found = check24(self.files({rel: "auto x = load_packs(stored);\n"}))
                self.assertTrue(any(rel in p and "calls load_packs" in p for p in found), found)
        # its own two files are not callers
        self.assertEqual([], check24(self.files()))

    def test_the_resolution_service_catalogue_is_empty(self):
        r = self.RESOLUTION
        for what, text in (
                ("filled", r.replace("std::vector<Pack>{}", "std::move(packs)")),
                ("filled in place", r.replace("std::vector<Pack>{}", "std::vector<Pack>{one}")),
                ("built twice", r + "static const DefinitionCatalogue kOther{std::vector<Pack>{}};\n"),
                ("built from a variable", r.replace("kNone{std::vector<Pack>{}}",
                                                    "kNone(std::move(loaded))")),
                ("not built", r.replace("    static const DefinitionCatalogue kNone{"
                                        "std::vector<Pack>{}};\n", "")),
        ):
            with self.subTest(what):
                self.assertNotEqual(r, text, what)
                self.assertTrue(check24(self.files(
                    {"server/core/src/outbound_resolution_service.cpp": text})), what)

    def test_the_class_has_no_member_that_changes_it(self):
        h = self.HEADER
        find_line = "    [[nodiscard]] const Pack* find_pack(std::string_view name) const noexcept;\n"
        self.assertIn(find_line, h)
        for what, text in (
                ("an add", h.replace(find_line, find_line + "    void add(Pack pack);\n")),
                ("an add with a body", h.replace(find_line, find_line + "    void add(Pack p) "
                                                 "{ packs_.push_back(std::move(p)); }\n")),
                ("a replace", h.replace(find_line, find_line + "    void replace(std::vector<Pack> v) "
                                        "noexcept;\n")),
                ("find not const", h.replace("std::string_view id) const noexcept;",
                                             "std::string_view id) noexcept;")),
                ("find_pack not const", h.replace("std::string_view name) const noexcept;",
                                                  "std::string_view name) noexcept;")),
                ("a second constructor", h.replace(find_line, find_line +
                                                   "    DefinitionCatalogue() = default;\n")),
                ("mutable data", h.replace("    std::vector<Pack> packs_;",
                                           "    mutable std::vector<Pack> packs_;")),
                ("a friend", h.replace("private:", "    friend void load_into(DefinitionCatalogue&);"
                                                    "\nprivate:")),
                ("no class", ""),
                ("two classes", h + h),
        ):
            with self.subTest(what):
                self.assertNotEqual(h, text, what)
                self.assertTrue(check24(self.files({"server/core/src/outbound_pack.hpp": text})),
                                what)


class Check16b(unittest.TestCase):
    GOOD = """
struct Impl {
    std::unique_ptr<outbound::OutboundConnectionStore> outbound_connection_store_;
    std::unique_ptr<outbound::CredentialTrial> outbound_credential_trial_;
    void start() {
        a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);
        b = std::make_unique<outbound::CredentialTrial>(outbound::CredentialTrial::Config{
            .open = f,
            .transport = std::make_unique<outbound::HttplibOutboundTransport>(x, nullptr),
            .stopping = [this] { return stop_requested_.load(std::memory_order_acquire); }});
    }
    void stop() noexcept override {
        if (web_thread_.joinable()) {
            web_thread_.join();
        }
        outbound_credential_trial_.reset();
        outbound_connection_store_.reset();
    }
};
"""

    def test_the_credential_test_wiring_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check16b(text))

    def test_the_stop_function_is_found_in_the_real_tree(self):
        # not vacuous: the order is judged inside the function that resets the trial
        code = _strip_comments((ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace"))
        at = re.search(r"\boutbound_credential_trial_\s*\.\s*reset\s*\(\s*\)", code).start()
        start, end = _enclosing_function(code, at)
        header = code[:start].rstrip()
        self.assertTrue(header.endswith("override") or header.endswith(")"), header[-40:])
        self.assertIn("web_thread_", code[start:end])
        self.assertIn("outbound_connection_store_.reset", code[start:end])

    def test_check16b_mutants(self):
        self.assertEqual([], check16b(self.GOOD))
        made = self.GOOD[self.GOOD.index("        b = "):self.GOOD.index("    }\n    void stop")]
        store = "        a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);\n"
        member = "    std::unique_ptr<outbound::CredentialTrial> outbound_credential_trial_;\n"
        reset = "        outbound_credential_trial_.reset();\n"
        join = ("        if (web_thread_.joinable()) {\n            web_thread_.join();\n"
                "        }\n")
        stop_flag = "return stop_requested_.load(std::memory_order_acquire);"
        for old, new in (
                (store + made, made + store),
                ("std::make_unique<outbound::HttplibOutboundTransport>(x, nullptr)",
                 "std::move(outbound_transport_)"),
                (stop_flag, "return false;"),
                (stop_flag, "return false && stop_requested_.load(std::memory_order_acquire);"),
                (member, ""),
                (reset, ""),
                (join + reset, reset + join),
                (reset + "        outbound_connection_store_.reset();\n",
                 "        outbound_connection_store_.reset();\n" + reset)):
            self.assertIn(old, self.GOOD)
            self.assertTrue(check16b(self.GOOD.replace(old, new)), old)
        self.assertTrue(check16b(""))

    def test_check16b_test_seams_are_refused(self):
        for seam in (".policy = DestinationPolicy{},", ".url_scheme = \"http\",",
                     ".deadline = std::chrono::milliseconds{1},",
                     ".now = [] { return Clock::time_point{}; },"):
            got = check16b(self.GOOD.replace("            .open = f,\n",
                                             "            .open = f,\n            " + seam + "\n"))
            name = seam.split("=")[0].strip(" .")
            self.assertIn("the credential test is built with a test seam: " + name, got, seam)

    def test_check16b_stop_lambda_is_the_whole_body(self):
        flag = "return stop_requested_.load(std::memory_order_acquire);"
        self.assertIn(flag, self.GOOD)
        want = "the credential test does not read the stop flag in its own .stopping lambda"
        for body in ("return stop_requested_.load(std::memory_order_acquire) && (false);",
                     "return stop_requested_.load(std::memory_order_acquire), (false);",
                     "return stop_requested_.load(std::memory_order_acquire) ? false : true;",
                     "return stop_requested_.load(std::memory_order_acquire) || true;",
                     "return stop_requested_.load(std::memory_order_acquire) & 0;",
                     "return stop_requested_.load(g() ? a : b);",
                     "return stop_requested_.load(std::memory_order_acquire); return false;",
                     "return stop_requested_.load(std::memory_order_acquire) + 0;"):
            self.assertIn(want, check16b(self.GOOD.replace(flag, body)), body)
        # the forms it does take
        for body in ("return stop_requested_.load(std::memory_order_acquire);",
                     "return stop_requested_ . load( std::memory_order_seq_cst ) ;",
                     "return stop_requested_.load();"):
            self.assertEqual([], check16b(self.GOOD.replace(flag, body)), body)

    def test_check16b_every_construction_counts(self):
        again = self.GOOD.replace(
            "    }\n    void stop",
            "        c = std::make_unique<yuzu::server::outbound::CredentialTrial>(\n"
            "            outbound::CredentialTrial::Config{.open = f, .policy = p});\n"
            "    }\n    void stop")
        self.assertTrue(check16b(again))
        # a qualified spelling of the one construction is still found, and judged
        qualified = self.GOOD.replace("make_unique<outbound::CredentialTrial>",
                                      "make_unique<yuzu::server::outbound::CredentialTrial>")
        self.assertEqual([], check16b(qualified))
        self.assertTrue(check16b(qualified.replace("            .open = f,\n",
                                                   "            .open = f,\n            .policy = p,\n")))
        self.assertTrue(check16b(self.GOOD.replace(
            "b = std::make_unique<outbound::CredentialTrial>(",
            "b = std::make_unique<outbound::CredentialTrial>(), c = new outbound::CredentialTrial(")))

    def test_check16b_stop_flag_is_read_by_its_own_lambda(self):
        # a lambda that returns false, then an unrelated read of the flag
        other = self.GOOD.replace(
            ".stopping = [this] { return stop_requested_.load(std::memory_order_acquire); }",
            ".stopping = [] { return false; },\n"
            "            .now = [this] { return stop_stamp(stop_requested_.load()); }")
        self.assertTrue(check16b(other))
        self.assertTrue(check16b(self.GOOD.replace(".stopping = ", ".stopped = ")))

    def test_check16b_order_is_judged_in_the_function_that_resets(self):
        # an earlier function joins first: the first join in the file is not the one that counts
        early = "void other() { web_thread_.join(); }\n"
        wrong = self.GOOD.replace("        if (web_thread_.joinable()) {\n"
                                  "            web_thread_.join();\n        }\n", "")
        self.assertEqual([], check16b(self.GOOD))
        self.assertTrue(check16b(early + wrong))
        self.assertTrue(check16b(wrong + "void later() { web_thread_.join(); }\n"))
        self.assertEqual([], check16b(early + self.GOOD))


class Check16c(unittest.TestCase):
    """The test module's own gate: outbound_credential_trial.{hpp,cpp}."""

    def setUp(self):
        self.hpp = (ROOT / TRIAL_HPP).read_text(encoding="utf-8", errors="replace")
        self.cpp = (ROOT / TRIAL_CPP).read_text(encoding="utf-8", errors="replace")

    def test_the_trial_module_in_the_real_tree(self):
        self.assertEqual([], check16c(self.hpp, self.cpp))

    def test_the_gate_is_not_vacuous(self):
        code = _strip_comments(self.cpp)
        self.assertEqual(1, len(re.findall(r"\bcall_token_endpoint\s*\(", code)))
        self.assertEqual(1, len(re.findall(r"\bspdlog\s*::", code)))
        self.assertGreaterEqual(len(re.findall(r"\blog_finished\s*\(", code)), 3)

    def bad(self, hpp=None, cpp=None):
        return check16c(self.hpp if hpp is None else hpp, self.cpp if cpp is None else cpp)

    def test_comments_satisfy_and_trip_nothing(self):
        text = "// OAuthTokenSource std::thread sleep_for call_token_endpoint( spdlog::info(x)\n"
        self.assertEqual([], self.bad(self.hpp + text, self.cpp + text + "/* detach( */\n"))

    def test_check16c_mutants(self):
        for what, hpp, cpp in (
                ("names the token source", self.hpp + "\nclass OAuthTokenSource;\n", None),
                ("names the token source in the cpp", None,
                 self.cpp + "\nvoid a(OAuthTokenSource& s);\n"),
                ("a thread", None, self.cpp + "\nvoid b() { std::thread t([] {}); }\n"),
                ("a thread include", self.hpp + "\n#include <thread>\n", None),
                ("a sleep", None, self.cpp + "\nvoid c() { std::this_thread::sleep_for(x); }\n"),
                ("a detach", None, self.cpp + "\nvoid d(std::thread& t) { t.detach(); }\n"),
                ("a second token call", None,
                 self.cpp + "\nvoid e() { (void)call_token_endpoint(t, o, s, p, c, d); }\n"),
                ("the token call in the header", self.hpp + "\ninline void f() { call_token_endpoint(); }\n",
                 None),
                ("no token call", None,
                 re.sub(r"\bcall_token_endpoint\s*\(", "other_call(", self.cpp)),
                ("a second log line", None,
                 self.cpp + "\nvoid g() { spdlog::warn(\"x {}\", 1); }\n"),
                ("logging in the header", self.hpp + "\n#include <spdlog/spdlog.h>\n", None),
                ("a log argument", None,
                 re.sub(r"spdlog::info\s*\([^;]*\);",
                        'spdlog::info("{} {} {}", id, result, call.note->status_class);',
                        self.cpp)),
                ("the log arguments swapped", None,
                 re.sub(r"spdlog::info\s*\([^;]*\);", 'spdlog::info("{} {}", result, id);',
                        self.cpp)),
                ("a note in the log line", None,
                 self.cpp + "\nvoid h() { log_finished(id, call.note->status_class); }\n"),
                ("another id in the log line", None,
                 self.cpp + "\nvoid i() { log_finished(0, out.result); }\n")):
            got = self.bad(hpp, cpp)
            self.assertTrue(got, what)

    def test_check16c_log_result_is_one_of_the_two_forms(self):
        want = TRIAL_CPP + ": a log_finished call is not (id, the fixed result)"
        for arg in ("connection_error_name(ConnectionError::TestBusy)"
                    " + std::string(call.note->status_class)",
                    "connection_error_name(ConnectionError::TestBusy) + \" x\"",
                    "std::string{out.result} + \" \" + std::string{out.status_class}",
                    "out.result + std::string(call.note->status_class)",
                    "out.result_extra",
                    "out.status_class",
                    "connection_error_name(call.error)",
                    "connection_error_name(ConnectionError::TestBusy).data()",
                    "connection_error_name(f(ConnectionError::TestBusy))",
                    "connection_error_name(ConnectionError::TestBusy)"
                    ", connection_error_name(ConnectionError::TestBusy)",
                    "call.note->status_class"):
            got = self.bad(None, self.cpp + "\nvoid j() { log_finished(id, " + arg + "); }\n")
            self.assertIn(want, got, arg)
        for arg in ("out.result", "out . result",
                    "connection_error_name(ConnectionError::TestBusy)",
                    "connection_error_name( yuzu::server::outbound::ConnectionError::TestBusy )"):
            got = self.bad(None, self.cpp + "\nvoid j() { log_finished(id, " + arg + "); }\n")
            self.assertEqual([], got, arg)

    def test_check16c_other_output_is_refused(self):
        want_cpp = TRIAL_CPP + ": writes output other than the one spdlog call"
        for call in ('SPDLOG_INFO("x {}", id);', 'SPDLOG_LOGGER_WARN(l, "x");',
                     'fmt::print("x {}", id);', 'fmt::println("x");', 'std::print("x");',
                     'std::println("x");', 'printf("x");', 'fprintf(stderr, "x");',
                     'std::fprintf(stderr, "x");', 'puts("x");', 'perror("x");',
                     'std::cerr << id;', 'std::cout << id;', 'std::clog << id;'):
            got = self.bad(None, self.cpp + "\nvoid k(std::int64_t id) { " + call + " }\n")
            self.assertIn(want_cpp, got, call)
            got = self.bad(self.hpp + "\ninline void k(std::int64_t id) { " + call + " }\n", None)
            self.assertIn(TRIAL_HPP + ": logs", got, call)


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


class Check19(unittest.TestCase):
    GOOD = """
void start() {
    const OutboundRequestRoutes::BatchFn outbound_batch_fn =
        [this](const outbound::BatchArguments& batch, std::chrono::seconds ttl,
               const outbound::BatchCaller& caller) {
            outbound::BatchPorts ports;
            if (auto* service = outbound_enqueue_service_.get()) {
                ports.submit = [service](const outbound::SubmitRequest& r) { return service->submit(r); };
                ports.now = [] { return std::chrono::steady_clock::now(); };
                // stop() waits a bounded time for the web workers.
                ports.stopping = [this] {
                    return stop_requested_.load(std::memory_order_acquire);
                };
            }
            return outbound::run_batch(batch, ttl, caller, ports);
        };
    routes->register_routes(Deps{
        .perm_fn = perm_fn,
        .batch_fn = outbound_batch_fn,
        .service = s});
}
void wire_mcp() {
    tool_deps.outbound_request_ports.submit_batch = outbound_batch_fn;
    tool_deps.outbound_request_ports.stopping = [this] {
        return stop_requested_.load(std::memory_order_acquire);
    };
    tool_deps.outbound_request_ports.batch_room =
        [this](std::string_view s, std::int64_t b, std::int64_t r) { return room(s, b, r); };
}
"""
    FLAG = "return stop_requested_.load(std::memory_order_acquire);"

    def test_the_batch_wiring_in_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check19(text))

    def test_the_gate_is_not_vacuous_in_the_real_tree(self):
        code = _strip_comments((ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace"))
        for needle, times in ((".batch_fn = outbound_batch_fn", 1),
                              ("submit_batch = outbound_batch_fn", 1),
                              ("outbound_request_ports.batch_room", 1),
                              ("outbound_request_ports.stopping = [this]", 1),
                              # the runner's own ports and the MCP ports both end in it
                              ("ports.stopping = [this]", 2)):
            self.assertEqual(times, code.count(needle), needle)

    def test_check19_good_input_has_no_problems(self):
        self.assertEqual([], check19(self.GOOD))

    def test_check19_mutants(self):
        for old, new in (
                (".batch_fn = outbound_batch_fn,", ".batch_fn = nullptr,"),
                (".batch_fn = outbound_batch_fn,",
                 ".batch_fn = outbound_batch_fn, .batch_fn = outbound_batch_fn,"),
                ("submit_batch = outbound_batch_fn;", "submit_batch = nullptr;"),
                ("tool_deps.outbound_request_ports.batch_room =",
                 "tool_deps.outbound_request_ports.batch_rooms ="),
                ("ports.stopping = [this] {", "ports.stopped = [this] {"),
                ("                ports.stopping = [this] {\n"
                 "                    " + self.FLAG + "\n                };\n", ""),
                ("tool_deps.outbound_request_ports.stopping = [this] {",
                 "tool_deps.outbound_request_ports.stopped = [this] {"),
                ("    tool_deps.outbound_request_ports.stopping = [this] {\n"
                 "        " + self.FLAG + "\n    };\n", ""),
        ):
            self.assertIn(old, self.GOOD, old)
            self.assertTrue(check19(self.GOOD.replace(old, new)), old)
        self.assertTrue(check19(""))

    def test_check19_both_stop_lambdas_are_the_whole_body(self):
        for body in ("return false;",
                     "return stop_requested_.load(std::memory_order_acquire) && false;",
                     "return stop_requested_.load(std::memory_order_acquire) || true;",
                     "return stop_requested_.load(std::memory_order_acquire); return false;",
                     "return !stop_requested_.load(std::memory_order_acquire);",
                     "return other_flag_.load(std::memory_order_acquire);"):
            bad = self.GOOD.replace(self.FLAG, body)
            self.assertEqual(2, len(check19(bad)), body)
            one = self.GOOD.replace(self.FLAG, body, 1)
            self.assertEqual(1, len(check19(one)), body)

    def test_check19_a_second_stopping_port_of_either_kind_counts(self):
        self.assertTrue(check19(self.GOOD.replace(
            "ports.now = [] {",
            "ports.stopping = [this] { " + self.FLAG + " };\n ports.now = [] {")))
        self.assertTrue(check19(self.GOOD.replace(
            "    tool_deps.outbound_request_ports.batch_room =",
            "    tool_deps.outbound_request_ports.stopping = [this] { " + self.FLAG + " };\n"
            "    tool_deps.outbound_request_ports.batch_room =")))

    def test_check19_the_runner_ports_must_sit_inside_the_runner(self):
        outside = self.GOOD.replace(
            "                ports.stopping = [this] {\n"
            "                    " + self.FLAG + "\n                };\n", "").replace(
            "void wire_mcp() {",
            "void wire_mcp() {\n    ports.stopping = [this] { " + self.FLAG + " };")
        self.assertTrue(check19(outside))

    def test_check19_comments_satisfy_nothing(self):
        self.assertTrue(check19(self.GOOD.replace(
            "submit_batch = outbound_batch_fn;", "// submit_batch = outbound_batch_fn;")))
        self.assertTrue(check19(self.GOOD.replace(
            "    tool_deps.outbound_request_ports.stopping = [this] {\n        " + self.FLAG
            + "\n    };\n",
            "    // tool_deps.outbound_request_ports.stopping = [this] { " + self.FLAG + " };\n")))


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


class Check22(unittest.TestCase):
    GOOD = """
struct Impl {
    std::shared_ptr<const AddressRules> outbound_address_rules_;
    void start() {
        const auto own_addresses = net::make_own_addresses_fn(
            {cfg_.listen_address, cfg_.management_address, cfg_.web_address,
             cfg_.gateway_upstream_address});
        if (!startup_failed_) {
            if (auto prefixes = oidc::egress::parse_nat64_prefix_list(cfg_.oidc_nat64_prefixes)) {
                outbound_address_rules_ = std::make_shared<const AddressRules>(AddressRules{
                    .nat64_prefixes = std::move(*prefixes), .own_addresses = own_addresses});
            } else {
                spdlog::error("no");
                startup_failed_ = true;
            }
        }
        a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);
        b = std::make_unique<outbound::CredentialTrial>(outbound::CredentialTrial::Config{
            .transport = std::make_unique<outbound::HttplibOutboundTransport>(
                outbound::TransportConfig{.address_rules = outbound_address_rules_},
                net::LookupFn{}, {}, nullptr)});
        t = std::make_unique<outbound::HttplibOutboundTransport>(
            outbound::TransportConfig{.address_rules = outbound_address_rules_}, net::LookupFn{},
            {}, &metrics_);
        r->register_routes(*w, OutboundConnectionRoutes::Deps{
                                   .store = s,
                                   .address_rules = outbound_address_rules_,
                                   .health_fn = h});
        auto egress_env =
            revocation_source::make_system_egress_env(own_addresses, std::move(nat64));
    }
};
"""

    def test_the_real_tree(self):
        text = (ROOT / SERVER_CPP).read_text(encoding="utf-8", errors="replace")
        self.assertEqual([], check22(text))

    def test_good_input_passes(self):
        self.assertEqual([], check22(self.GOOD))

    def test_mutants(self):
        """Each broken text raises the problem named for it, not just some problem."""
        rules_if = "if (auto prefixes = oidc::egress::parse_nat64_prefix_list(cfg_.oidc_nat64_prefixes)) {"
        transport = "outbound::TransportConfig{.address_rules = outbound_address_rules_}"
        store = "        a = std::make_unique<outbound::OutboundConnectionStore>(*p, *c, *d);\n"
        reader = ("        const auto own_addresses = net::make_own_addresses_fn(\n"
                  "            {cfg_.listen_address, cfg_.management_address, cfg_.web_address,\n"
                  "             cfg_.gateway_upstream_address});\n")
        routes = ".address_rules = outbound_address_rules_,\n                                   .health_fn"
        once = "not made exactly once, with make_shared"
        before_store = "not made before the connection store"
        parse = "not built from the --oidc-nat64-prefix parse"
        sent = "an outbound transport is not made with the address rules"
        three = "not given three times"
        not_routes = "the connection routes do not get the address rules"
        two = "does not make exactly two outbound transports"
        member = "outbound_address_rules_ is not declared"
        one_reader = "the own-address reader is not made exactly once"
        four = "does not take exactly the four listen options"
        before_rules = "the own-address reader is not made before the address rules"
        takes = "the address rules do not take the one own-address reader"
        env_once = "make_system_egress_env is not called exactly once"
        env_first = "make_system_egress_env does not take the one own-address reader first"
        for old, new, problem in (
                # a second object, or none
                (store, "        o = std::make_shared<const AddressRules>(AddressRules{});\n" + store,
                 once),
                ("std::make_shared<const AddressRules>(AddressRules{", "AddressRules{", once),
                # made after the connection store
                (store, "", before_store),
                # a failed parse does not refuse the start
                ("                startup_failed_ = true;\n", "                (void)0;\n", parse),
                ("            } else {\n                spdlog::error(\"no\");\n"
                 "                startup_failed_ = true;\n            }\n", "            }\n", parse),
                # not built from the declared prefixes
                (".nat64_prefixes = std::move(*prefixes)", ".nat64_prefixes = {}", parse),
                (rules_if, "if (auto prefixes = parse_other(cfg_.oidc_nat64_prefixes)) {", parse),
                # a place that does not receive it, or gets null
                (transport, "outbound::TransportConfig{}", sent),
                ("outbound::TransportConfig{.address_rules = outbound_address_rules_},\n"
                 "                net::LookupFn", "outbound::TransportConfig{.address_rules = nullptr},\n"
                 "                net::LookupFn", sent),
                ("outbound::TransportConfig{.address_rules = outbound_address_rules_},\n"
                 "                net::LookupFn", "outbound::TransportConfig{.address_rules = nullptr},\n"
                 "                net::LookupFn", three),
                (routes, ".health_fn", not_routes),
                (routes, ".address_rules = nullptr,\n                                   .health_fn", three),
                (routes, ".address_rules = {},\n                                   .health_fn", three),
                # a third transport
                ("        r->register_routes",
                 "        u = std::make_unique<outbound::HttplibOutboundTransport>(\n"
                 "            outbound::TransportConfig{.address_rules = outbound_address_rules_});\n"
                 "        r->register_routes", two),
                # not held in the member
                ("    std::shared_ptr<const AddressRules> outbound_address_rules_;\n", "", member),
                # the own-address reader: a second one, none, or one with another list of options
                (reader, reader + reader.replace("auto own_addresses", "auto other_addresses"), one_reader),
                (reader, "", one_reader),
                (reader, reader.replace("const auto own_addresses = ", "auto own = "), one_reader),
                ("cfg_.listen_address, cfg_.management_address", "cfg_.management_address", four),
                ("             cfg_.gateway_upstream_address});", "             cfg_.web_address});", four),
                ("cfg_.listen_address, cfg_.management_address",
                 "cfg_.listen_address, cfg_.management_address, cfg_.https_port", four),
                ("cfg_.listen_address, cfg_.management_address", "cfg_.listen_address, \"0.0.0.0\"", four),
                ("cfg_.listen_address, cfg_.management_address", "cfg_.listen_address, cfg_.web_port", four),
                # the rules take something else
                (".own_addresses = own_addresses", ".own_addresses = {}", takes),
                (".own_addresses = own_addresses",
                 ".own_addresses = net::make_own_addresses_fn({cfg_.listen_address})", takes),
                # the CRL source environment takes something else, or is made twice
                ("make_system_egress_env(own_addresses, std::move(nat64))",
                 "make_system_egress_env({cfg_.listen_address}, std::move(nat64))", env_first),
                ("make_system_egress_env(own_addresses, std::move(nat64))",
                 "make_system_egress_env(net::OwnAddressesFn{}, std::move(nat64))", env_first),
                ("        auto egress_env =\n            revocation_source::make_system_egress_env"
                 "(own_addresses, std::move(nat64));\n", "", env_once),
                ("        auto egress_env =",
                 "        auto second = revocation_source::make_system_egress_env(own_addresses);\n"
                 "        auto egress_env =", env_once),
        ):
            self.assertIn(old, self.GOOD, old)
            found = check22(self.GOOD.replace(old, new, 1))
            self.assertTrue(any(problem in f for f in found), (old, problem, found))
        # the reader made after the rules
        late = self.GOOD.replace(reader, "").replace(store, reader + store)
        self.assertTrue(any(before_rules in f for f in check22(late)), check22(late))
        # the rules made after the connection store
        early = self.GOOD.replace(store, "").replace("        if (!startup_failed_) {",
                                                      store + "        if (!startup_failed_) {")
        self.assertTrue(any(before_store in f for f in check22(early)))
        self.assertTrue(check22(""))

    def test_a_good_text_raises_nothing_for_either_order_of_options(self):
        text = self.GOOD.replace(
            "{cfg_.listen_address, cfg_.management_address, cfg_.web_address,\n"
            "             cfg_.gateway_upstream_address}",
            "{cfg_.gateway_upstream_address, cfg_.web_address, cfg_.management_address,\n"
            "             cfg_.listen_address}")
        self.assertEqual([], check22(text))

    def test_a_comment_is_not_wiring(self):
        text = self.GOOD.replace("startup_failed_ = true;", "// startup_failed_ = true;")
        self.assertTrue(any("not built from the --oidc-nat64-prefix parse" in f for f in check22(text)))
        text = self.GOOD.replace(
            "        const auto own_addresses", "        // const auto own_addresses = net::make_own_addresses_fn(x);\n"
            "        const auto own_addresses")
        self.assertEqual([], check22(text))
        text = self.GOOD.replace("make_system_egress_env(own_addresses, std::move(nat64))",
                                 "make_system_egress_env({cfg_.listen_address})"
                                 " /* make_system_egress_env(own_addresses) */")
        self.assertTrue(any("does not take the one own-address reader first" in f
                            for f in check22(text)))


class Check22NoLookup(unittest.TestCase):
    TOKENS = ("bounded_resolve", "bounded_resolver.hpp", "getaddrinfo", "gethostbyname")

    def setUp(self):
        self.hpp = (ROOT / OWN_ADDRESSES_HPP).read_text(encoding="utf-8", errors="replace")
        self.cpp = (ROOT / OWN_ADDRESSES_CPP).read_text(encoding="utf-8", errors="replace")

    def test_the_real_tree(self):
        self.assertEqual([], check22_no_lookup(self.hpp, self.cpp))

    def test_each_token_in_code_is_caught_in_either_file(self):
        for token in self.TOKENS:
            planted = "void f() { " + token + "(); }\n"
            got = check22_no_lookup(self.hpp + planted, self.cpp)
            self.assertEqual(1, len(got), (token, got))
            self.assertIn(OWN_ADDRESSES_HPP, got[0])
            self.assertIn(token, got[0])
            got = check22_no_lookup(self.hpp, self.cpp + planted)
            self.assertEqual(1, len(got), (token, got))
            self.assertIn(OWN_ADDRESSES_CPP, got[0])

    def test_an_include_of_the_resolver_header_is_caught(self):
        got = check22_no_lookup('#include "bounded_resolver.hpp"\n' + self.hpp, self.cpp)
        self.assertEqual(1, len(got), got)

    def test_a_token_in_a_comment_is_not_caught(self):
        for token in self.TOKENS:
            line = "// " + token + " is never called here\n"
            block = "/* " + token + " */\n"
            self.assertEqual([], check22_no_lookup(self.hpp + line + block, self.cpp + line + block),
                             token)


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
