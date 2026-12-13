#!/usr/bin/env python3
"""Tripwire (#7858): a group role row the store refuses to create confers no authority.

`management_group_roles` rows are read in two different ways:

  * AUTHORITY reads turn a row into permissions or device visibility
    (`ManagementGroupStore::get_assignments_for_principal`, the one input of the scoped resolver, and
    `ManagementGroupStore::get_visible_agents`, the permission-agnostic visibility join). Each MUST append
    `authority_role_filter_sql(...)`, the ONE producer of the predicate that drops a row whose role is on
    `kRefusedGroupScopedRoles` (the same list `assign_role` refuses from).
  * LISTING and WRITE statements (`get_group_roles_checked`, the group delete's grant read, `assign_role`,
    `unassign_role`, the access review export) MUST NOT: a leftover row stays visible and removable.

This gate, over comment-stripped source text:

  1. Every live string literal under server/core/src that names the table is accounted for in a CLOSED
     table: an authority reader (must call the helper), a listing or write statement (must not), the
     table's DDL, or a non-SQL mention. An occurrence in a function that is not in the table fails with
     "classify this read", so a new reader has to choose.
  2. `authority_role_filter_sql` is defined once, called exactly twice, in management_group_store.cpp
     only, and its output is built from `kRefusedGroupScopedRoles` behind a static_assert that every
     entry is [A-Za-z0-9_].
  3. `kRefusedGroupScopedRoles` is defined once, and no role name on it (nor "ITServiceOwner", which
     must stay on it) is spelled anywhere else in management_group_store.cpp: each appears exactly once,
     inside the list's initializer (a second copy of the list would drift). Whether every seeded role is
     classified is the C++ test's job (test_group_role_authority_filter.cpp), not this gate's.
  4. The public `ManagementGroupStore::get_group_roles_checked()` returns EVERY row, a leftover one
     included (it is the unfiltered, fail-closed listing; `get_group_roles()` is its fail-soft wrapper,
     for fixtures only). Its C++ callers are a CLOSED, named allow-list, each a LISTING
     (display only: the rows are rendered, never turned into permissions or device visibility). A new
     caller fails with "classify this caller": it must be added to LISTING_CALLERS as display only, or
     it must decide authority through the filtered readers instead. The deleted `group_owner_admits`
     was exactly such a caller (rows to authority). A production caller of the fail-soft
     `get_group_roles()` is refused too: a degraded store would read as an empty group.

GREP LIMIT: best-effort source text. It cannot see a branch that never runs or a statement assembled from
fragments held in another function. The behaviour tests (test_management_group_store.cpp,
test_rbac_store.cpp) are the real gate; this one stops a future reader of the table being added without
the choice being made.

Usage: python3 -I tests/test_group_role_authority_filter_lexical.py [--selftest]
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cpp_lex_helper as lexh  # noqa: E402  (tests run under `python3 -I`, so the path is explicit)

REPO_ROOT = os.path.dirname(HERE)
SRC = os.path.join("server", "core", "src")
STORE_CPP = os.path.join(SRC, "management_group_store.cpp")
GRANT_OWNER_CPP = os.path.join(SRC, "access_review_grant_owner.cpp")
SERVER_CPP = os.path.join(SRC, "server.cpp")

HELPER = "authority_role_filter_sql"
LIST_NAME = "kRefusedGroupScopedRoles"

# Member functions of ManagementGroupStore that read or write the table, by role.
AUTHORITY = {"get_assignments_for_principal", "get_visible_agents"}
LISTING_OR_WRITE = {
    "get_group_roles_checked",
    "delete_group_recording_grants",
    "assign_role",
    "unassign_role",
}
# Files other than the store that name the table inside a live string literal, and why.
OTHER_FILES = {
    # LISTING: the access review export reads every row, with its group name, in one statement.
    GRANT_OWNER_CPP: "listing",
    # NOT a read: the table name is an argument of the legacy SQLite probe.
    SERVER_CPP: "table_name_argument",
}

# C++ callers of the unfiltered `get_group_roles_checked()`, by file, with the exact number of call sites.
# Every one is a LISTING: it renders the rows for an operator and decides nothing from them.
GET_GROUP_ROLES = "get_group_roles_checked"
FAIL_SOFT_GET_GROUP_ROLES = "get_group_roles"
LISTING_CALLERS = {
    # GET /api/v1/management-groups/{id}/roles
    os.path.join(SRC, "rest_api_v1.cpp"): 1,
    # MCP list_management_group_roles
    os.path.join(SRC, "mcp_server.cpp"): 1,
}
# The store defines the method (and may name it in its own members); a caller there is not a surface.
GET_GROUP_ROLES_HOME = (STORE_CPP, os.path.join(SRC, "management_group_store.hpp"))

TABLE_RE = re.compile(r"\bmanagement_group_roles\b")
DEF_RE = re.compile(r"^(?:[^\s#/][^\n]*?[\s>&*])?ManagementGroupStore::(\w+)\(", re.M)
DDL_RE = re.compile(r"(?:CREATE\s+TABLE|\bON)\s+management_group_roles\b", re.I)


def read(rel: str) -> str:
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def load_sources() -> dict[str, str]:
    out: dict[str, str] = {}
    src_dir = os.path.join(REPO_ROOT, SRC)
    for root, _dirs, files in os.walk(src_dir):
        for name in files:
            if not name.endswith((".cpp", ".hpp")):
                continue
            rel = os.path.relpath(os.path.join(root, name), REPO_ROOT)
            out[rel] = read(rel)
    return out


def member_spans(live: str) -> list[tuple[str, int, int]]:
    """(function name, start, end) for each column-0 `ManagementGroupStore::name(` definition."""
    starts = [(m.group(1), m.start()) for m in DEF_RE.finditer(live)]
    spans = []
    for i, (name, start) in enumerate(starts):
        end = starts[i + 1][1] if i + 1 < len(starts) else len(live)
        spans.append((name, start, end))
    return spans


def problems(sources: dict[str, str]) -> list[str]:
    out: list[str] = []
    # Lex only the files that can matter (a raw-text prefilter: comment-only mentions are dropped by
    # the lexer afterwards). Lexing every file of the server tree would cost minutes of CPU.
    needles = ("management_group_roles", HELPER, LIST_NAME, FAIL_SOFT_GET_GROUP_ROLES)
    lives = {rel: lexh.live_text(text) for rel, text in sources.items()
             if any(n in text for n in needles)}

    store = lives.get(STORE_CPP)
    if store is None:
        return [f"{STORE_CPP}: missing"]
    spans = member_spans(store)

    # 1. Closed table of readers.
    for rel, live in sorted(lives.items()):
        for m in TABLE_RE.finditer(live):
            if rel == STORE_CPP:
                enclosing = [s for s in spans if s[1] <= m.start() < s[2]]
                if not enclosing:
                    # Outside every member function: only the DDL may name the table here.
                    line_start = live.rfind("\n", 0, m.start()) + 1
                    stmt = live[max(0, line_start - 40) : m.end() + 1]
                    if not DDL_RE.search(stmt):
                        out.append(f"{rel}: management_group_roles named outside a member function and "
                                   "not as DDL: classify this read")
                    continue
                name, start, end = enclosing[0]
                body = live[start:end]
                calls = len(re.findall(r"\b" + HELPER + r"\s*\(", body))
                if name in AUTHORITY:
                    if calls != 1:
                        out.append(f"{rel}: authority reader {name} must call {HELPER}() exactly once "
                                   f"(found {calls})")
                elif name in LISTING_OR_WRITE:
                    if calls != 0:
                        out.append(f"{rel}: listing/write statement {name} must NOT call {HELPER}() "
                                   "(a leftover row would vanish from the list and could not be removed)")
                else:
                    out.append(f"{rel}: {name} names management_group_roles but is not in the closed "
                               "table: classify this read (authority must filter, listing must not)")
            elif rel in OTHER_FILES:
                if OTHER_FILES[rel] == "listing" and HELPER in live:
                    out.append(f"{rel}: a listing read must not use {HELPER}")
            else:
                out.append(f"{rel}: names management_group_roles in a string literal and is not in the "
                           "closed table: classify this read")

    # 2. The helper: one definition, two calls, one file, built from the list.
    defs = 0
    calls_total = 0
    for rel, live in lives.items():
        n_all = len(re.findall(r"\b" + HELPER + r"\b", live))
        if n_all and rel != STORE_CPP:
            out.append(f"{rel}: {HELPER} named outside {STORE_CPP}")
    defs = len(re.findall(r"\bstd::string\s+" + HELPER + r"\s*\(", store))
    calls_total = len(re.findall(r"\b" + HELPER + r"\s*\(", store)) - defs
    if defs != 1:
        out.append(f"{STORE_CPP}: {HELPER} must be defined exactly once (found {defs})")
    if calls_total != 2:
        out.append(f"{STORE_CPP}: {HELPER} must be called exactly twice (found {calls_total})")
    m = re.search(r"\bstd::string\s+" + HELPER + r"\s*\([^)]*\)\s*\{", store)
    if m:
        # The definition body: up to the next column-0 closing brace.
        end = store.find("\n}", m.end())
        body = store[m.start() : end if end > 0 else len(store)]
        if LIST_NAME not in body:
            out.append(f"{STORE_CPP}: {HELPER} is not built from {LIST_NAME}")
        if 'COLLATE \\"C\\"' not in body and 'COLLATE "C"' not in body:
            out.append(f"{STORE_CPP}: {HELPER} must compare with COLLATE \"C\" (exact bytes)")
    if not re.search(r"static_assert\([^;]*" + LIST_NAME, store):
        out.append(f"{STORE_CPP}: no static_assert over {LIST_NAME} (every entry [A-Za-z0-9_])")

    # 3. One list.
    list_defs = sum(len(re.findall(r"\b" + LIST_NAME + r"\s*=", live)) for live in lives.values())
    if list_defs != 1:
        out.append(f"{LIST_NAME} must be defined exactly once in {SRC} (found {list_defs})")
    for rel, live in lives.items():
        if rel != STORE_CPP and re.search(r"\b" + LIST_NAME + r"\b", live):
            out.append(f"{rel}: {LIST_NAME} named outside {STORE_CPP} (a second consumer or copy)")
    init = re.search(r"\b" + LIST_NAME + r"\s*=\s*\{([^}]*)\}", store)
    listed = re.findall(r'"(\w+)"', init.group(1)) if init else []
    if "ITServiceOwner" not in listed:
        out.append(f"{STORE_CPP}: \"ITServiceOwner\" must be on {LIST_NAME}")
    for name in listed:
        n = store.count(f'"{name}"')
        if n != 1:
            out.append(f"{STORE_CPP}: the literal \"{name}\" must appear inside the {LIST_NAME} "
                       f"initializer only (found {n} occurrences in the file)")

    # 4. Closed allow-list of C++ callers of the unfiltered listing.
    caller_re = re.compile(r"\b" + GET_GROUP_ROLES + r"\b")
    fail_soft_re = re.compile(r"\b" + FAIL_SOFT_GET_GROUP_ROLES + r"\b")
    for rel, live in sorted(lives.items()):
        if rel in GET_GROUP_ROLES_HOME:
            continue
        if fail_soft_re.search(live):
            out.append(f"{rel}: calls the fail-soft {FAIL_SOFT_GET_GROUP_ROLES}() (a degraded store reads as "
                       f"an empty group): use {GET_GROUP_ROLES}()")
        n = len(caller_re.findall(live))
        if not n:
            continue
        if rel not in LISTING_CALLERS:
            out.append(f"{rel}: calls {GET_GROUP_ROLES}() (the UNFILTERED listing) and is not in the closed "
                       "allow-list: classify this caller as LISTING (display only, add it to "
                       "LISTING_CALLERS) or use the authority filter (get_assignments_for_principal / "
                       "get_visible_agents) instead")
        elif n != LISTING_CALLERS[rel]:
            out.append(f"{rel}: {n} call(s) of {GET_GROUP_ROLES}(), the allow-list names "
                       f"{LISTING_CALLERS[rel]}: classify the new caller as LISTING (display only) or "
                       "use the authority filter")
    for rel in LISTING_CALLERS:
        if rel in lives and not caller_re.search(lives[rel]):
            out.append(f"{rel}: listed in LISTING_CALLERS but no longer calls {GET_GROUP_ROLES}(): "
                       "update the allow-list")
    return out


def selftest() -> int:
    base = load_sources()
    if problems(base):
        print("selftest: the unmodified tree must be clean first:")
        for p in problems(base):
            print("  " + p)
        return 1

    store = base[STORE_CPP]
    failures: list[str] = []

    def expect_caught(label: str, mutated: dict[str, str], needle: str) -> None:
        got = problems(mutated)
        if not any(needle in p for p in got):
            failures.append(f"{label}: not caught (wanted a problem containing {needle!r}; got {got})")

    def with_store(new_store: str) -> dict[str, str]:
        d = dict(base)
        d[STORE_CPP] = new_store
        return d

    # An authority reader loses its filter.
    i = store.find(HELPER + "(", store.find("get_visible_agents(const"))
    j = store.find(")", i)
    mutated = store[:i] + '""' + store[j + 1 :]
    expect_caught("get_visible_agents unfiltered", with_store(mutated), "get_visible_agents must call")

    # A listing read gains the filter.
    k = store.find("ManagementGroupStore::get_group_roles_checked(")
    k2 = store.find("ORDER BY role_name", k)
    mutated = store[:k2] + "\" + " + HELPER + "(\"role_name\") + \"" + store[k2:]
    expect_caught("get_group_roles_checked filtered", with_store(mutated),
                  "get_group_roles_checked must NOT call")

    # A new, unclassified reader.
    extra = ('\nstd::vector<std::string> ManagementGroupStore::new_reader() const {\n'
             '    return run("SELECT 1 FROM management_group_store.management_group_roles");\n}\n')
    expect_caught("unclassified reader", with_store(store + extra), "new_reader")

    # A second copy of the list.
    expect_caught(
        "second list",
        with_store(store + '\nconstexpr std::array<std::string_view, 1> kRefusedGroupScopedRoles = {"X"};\n'),
        "defined exactly once",
    )

    # A second spelling of a refused role name: the first one on the list, and a later one.
    for name in ("ITServiceOwner", "ForensicsAnalyst"):
        expect_caught(
            f"role name copy ({name})",
            with_store(store + f'\nconstexpr const char* kCopy = "{name}";\n'),
            "initializer only",
        )

    # ITServiceOwner leaves the list.
    expect_caught(
        "ITServiceOwner dropped",
        with_store(store.replace('"ITServiceOwner"', '"SomethingElse"')),
        "must be on",
    )

    # A third call of the helper.
    expect_caught(
        "third call",
        with_store(store + "\nvoid f() { auto s = " + HELPER + "(\"x\"); }\n"),
        "called exactly twice",
    )

    # The static_assert disappears.
    expect_caught("no static_assert", with_store(re.sub(r"static_assert\([^;]*" + LIST_NAME + r"[^;]*;", "", store)),
                  "no static_assert")

    # The collation is dropped.
    expect_caught("no collate", with_store(store.replace('COLLATE', 'COLLATEX')), "COLLATE")

    # Another file reads the table.
    other = dict(base)
    other[os.path.join(SRC, "new_reader.cpp")] = 'const char* q = "SELECT * FROM management_group_roles";\n'
    expect_caught("reader in another file", other, "new_reader.cpp")

    # A listing file starts using the helper.
    other = dict(base)
    other[GRANT_OWNER_CPP] = base[GRANT_OWNER_CPP] + "\nstd::string x = " + HELPER + "(\"r.role_name\");\n"
    expect_caught("helper outside the store", other, "named outside")

    # A new caller of the unfiltered listing in a file that is not on the allow-list.
    other = dict(base)
    other[os.path.join(SRC, "new_caller.cpp")] = "void f(Store& s) { auto r = s.get_group_roles_checked(g); }\n"
    expect_caught("unlisted get_group_roles_checked caller", other,
                  "new_caller.cpp: calls get_group_roles_checked")

    # A production caller of the fail-soft wrapper.
    other = dict(base)
    other[os.path.join(SRC, "new_caller.cpp")] = "void f(Store& s) { auto r = s.get_group_roles(g); }\n"
    expect_caught("fail-soft get_group_roles caller", other, "calls the fail-soft get_group_roles()")

    # A second call site in an allow-listed file.
    other = dict(base)
    rest = os.path.join(SRC, "rest_api_v1.cpp")
    other[rest] = base[rest] + "\nvoid g(Store& s) { auto r = s.get_group_roles_checked(g); }\n"
    expect_caught("extra get_group_roles_checked call", other, "call(s) of get_group_roles_checked")

    # An allow-listed caller stops calling it (the list went stale).
    other = dict(base)
    other[rest] = re.sub(r"\bget_group_roles_checked\b", "get_group_roles_x", base[rest])
    expect_caught("stale allow-list entry", other, "no longer calls get_group_roles_checked")

    if failures:
        print("selftest FAILED:")
        for f in failures:
            print("  " + f)
        return 1
    print("selftest: every mutation was caught")
    return 0


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    found = problems(load_sources())
    if found:
        print("group role authority filter tripwire FAILED:")
        for p in found:
            print("  " + p)
        return 1
    print("group role authority filter tripwire: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
