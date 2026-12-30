#!/usr/bin/env python3
"""Lexical gate: whose outbound requests a read returns.

A caller holding `OutboundRequest:Read` reads the requests they submitted; a caller who also holds
`OutboundRequestAll:Read` reads every submitter's. The scope is decided by ONE resolver
(`resolve_request_read_scope`, outbound_request_visibility.cpp), wired once in server.cpp and given
to both the REST routes and the MCP tools, and it is applied inside the store's own statements.

What it reads: every .hpp and .cpp file under server/core/src (checks 1 and 4 flag a call of
`RequestReadScope::all(` or of the resolver in any of them), and checks 2 to 7 read the files they
name. Comments are dropped and string literals are kept: every check below runs on tokens, so a
comment satisfies nothing and trips nothing. A source scan: it says nothing about what runs. The behavioural proof is
test_outbound_request_visibility.cpp, the store, REST and MCP tests, and the mutation suite
tests/unit/server/mutants/outbound_read_scope_mutants.py.

  1. `RequestReadScope::all(` is called from exactly the frozen sites below, by file and count: the
     resolver (once) and the resolution service's five reads, all behind `OutboundRequest:Write`
     (the record, the attempts, the replay's own check, and the head read by the service's `run`
     before and after its change). server.cpp calls it nowhere.
     A new site is a decision to show every submitter's requests, so it is added here on purpose.
  2. The scope type has no default constructor and no default scope: its constructor is private and
     takes an argument, and `get`, `list`, `head_of` and `attempts_for` of the request store take a
     `RequestReadScope` that has no default argument.
  3. The store applies the scope in SQL. The statement of `get`, `list` and `head_of` holds
     `($N::text IS NULL OR [r.]submitter = $N)` with one N, and the statement of `list` holds it
     before `ORDER BY`, so it narrows the rows before the order and the limit. The statement of
     `attempts_for` holds `($N::text IS NULL OR EXISTS (SELECT 1 FROM <request table> r WHERE
     r.id = $1::uuid AND r.submitter = $N))` with one N. Each of the four binds
     `scope.submitter()`.
  4. One resolver, one wiring. server.cpp calls `resolve_request_read_scope` once, in the closure
     `outbound_read_scope_fn`; that closure is the value of `read_scope_fn` in the deps of the
     request routes AND in the deps of the resolution routes (once in each, so one cannot carry
     both), and of `outbound_request_ports.read_scope`; no other file calls the resolver, and the
     resolver reads
     the one pair `"OutboundRequestAll"`, `"Read"` through `probe_permission_for_read_tier`, which
     writes no audit row, and through no other probe.
  5. Order of the REST reads: in the request routes, the read gate runs `auth_fn`, `perm_fn`, the
     readiness check and then `read_scope_fn`, and each of the two reads takes the gate's scope
     before its store closure. In the MCP tools, `read_scope_of` looks the session up and calls
     `read_scope`, and each of
     `list_outbound_requests` and `get_outbound_request` calls `read_scope_of` before `ports.list`
     or `ports.get`.
  6. The three reads that cover every submitter's requests name `OutboundRequestAll`: the panel
     fragment, the REST health route and the MCP health tool each hold the string once (twice for
     the MCP tool, which checks the tier and the permission) and never `"OutboundRequest"`.
  7. The securable exists on all three catalogues: the topology floor entry, the seed array of
     rbac_store.cpp and the `kRbacSecurables` mirror of mcp_server.cpp.
  8. A public method of the request store that returns a `RequestRecord` or a `ListPage` takes a
     `RequestReadScope`. The two that do not are frozen: `claim_next` (the sender's own claim) and
     `list_by_state` (the held-request list of the administrator panel), and `list_by_state` is
     called from one place, the panel closure in server.cpp. A new unscoped read, or a new caller
     of `list_by_state`, is added here on purpose.
  9. The preview reads under the caller's scope, end to end. The REST preview route decides the
     scope with `read_scope_fn` before it calls `preview_fn` and passes it (`*scope`); both
     `preview` closures of server.cpp (REST and MCP) pass their `scope` parameter to the service;
     the MCP preview handler calls the ports' `read_scope` for the session it checked, answers an
     undecided scope as `ResolutionError::Unavailable` (the REST twin's answer), all before
     `outbound_preview_fn`, and passes `*scope`; `ResolutionService::preview`, the internal `build` and
     `StoreResolutionBackend::record_with_variables_of` and `StoreResolutionBackend::head_of` never
     call `RequestReadScope::all(`, and pass the scope they were given on. The preview reads the
     head of the request with that scope (`head_of(id, scope)`) before any other read of the
     request, so another submitter's request answers as an unknown id before any state of it is
     told; the head is never read with `all()` for a person. The replay's own call of `build` and
     the two head reads of `run` are `all()` sites of check 1 that stay in the service. The get route reads the attempts of a request only after
     its scoped read, with the scope it resolved for that read (`*scope`).
 10. `set_confirmed_check_hook_for_test` is a test seam: no file under server/core/src names it
     except its own declaration in rbac_store.hpp.

Each check has a planted-bad case in the self-test, which mutates synthetic in-memory copies of the
real files only; the real-tree test runs the live checks over the tree this file sits in.
"""
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
RETENTION_GATE = "tests/test_outbound_retention_lexical.py"

SCOPE_HPP = SRC + "outbound_request_read_scope.hpp"
VIS_HPP = SRC + "outbound_request_visibility.hpp"
VIS_CPP = SRC + "outbound_request_visibility.cpp"
STORE_HPP = SRC + "outbound_request_store.hpp"
STORE_CPP = SRC + "outbound_request_store.cpp"
ROUTES_CPP = SRC + "outbound_request_routes.cpp"
MCP_CPP = SRC + "mcp_tools_outbound.cpp"
SERVER_CPP = SRC + "server.cpp"
PANEL_CPP = SRC + "outbound_panel_routes.cpp"
CONN_CPP = SRC + "outbound_connection_routes.cpp"
FLOOR_HPP = SRC + "authz_topology_floor.hpp"
RBAC_CPP = SRC + "rbac_store.cpp"
MCPSRV_CPP = SRC + "mcp_server.cpp"
RESOLUTION_CPP = SRC + "outbound_resolution_service.cpp"
RESOLUTION_ROUTES_CPP = SRC + "outbound_resolution_routes.cpp"
RBAC_HPP = SRC + "rbac_store.hpp"
HOOK_SEAM = "set_confirmed_check_hook_for_test"

ALL_SITES = {VIS_CPP: 1, RESOLUTION_CPP: 5}
UNSCOPED_RETURNERS = ("claim_next", "list_by_state")
LIST_BY_STATE_CALLERS = {SERVER_CPP: 1}
SECURABLE = "OutboundRequestAll"
OWN_SECURABLE = "OutboundRequest"
RESOLVER = "resolve_request_read_scope"
SCOPE_LAMBDA = "outbound_read_scope_fn"
HEALTH_HANDLER = "handle_list_outbound_connection_health"
REST_HEALTH_PATH = "/api/v1/outbound/connections/health"
PANEL_PATH = "/fragments/settings/outbound"
PREDICATE_RE = re.compile(r"\(\$(\d+)::text IS NULL OR (?:r\.)?submitter = \$(\d+)\)")
# The attempts of a request are narrowed through the request they belong to.
ATTEMPTS_PREDICATE_RE = re.compile(
    r"\(\$(\d+)::text IS NULL OR EXISTS \(SELECT 1 FROM [\w.]+ r WHERE "
    r"r\.id = \$1::uuid AND r\.submitter = \$(\d+)\)\)")
# function -> (the scope goes before ORDER BY and LIMIT, the predicate)
SCOPED_STORE_FNS = {
    "OutboundRequestStore::get": (False, PREDICATE_RE),
    "OutboundRequestStore::list": (True, PREDICATE_RE),
    "OutboundRequestStore::head_of": (False, PREDICATE_RE),
    "OutboundRequestStore::attempts_for": (False, ATTEMPTS_PREDICATE_RE),
}
SCOPED_STORE_READS = ("get", "list", "head_of", "attempts_for")
DEPS_WIRED = ("OutboundRequestRoutes::Deps", "OutboundResolutionRoutes::Deps")


def _load_retention_gate(root=ROOT):
    spec = importlib.util.spec_from_file_location("outbound_retention_gate_for_read_scope",
                                                  pathlib.Path(root) / RETENTION_GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load_retention_gate()
base, match_close, str_groups = G.base, G.match_close, G.str_groups
_TOKEN_CACHE = {}


def tokenize(text):
    """The retention gate's tokens, kept per text: server.cpp is large and the self-test reads it
    many times."""
    got = _TOKEN_CACHE.get(text)
    if got is None:
        got = _TOKEN_CACHE[text] = G.tokenize(text)
    return got


def method_body(toks, qualified):
    """(open, close) token indices of the brace body of the definition of `qualified`, or None."""
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == qualified and i + 1 < len(toks) and toks[i + 1].text == "(":
            j = match_close(toks, i + 1) + 1
            while j < len(toks) and toks[j].text not in ("{", ";"):
                j += 1
            if j < len(toks) and toks[j].text == "{":
                return j, match_close(toks, j)
    return None


def ids(toks, lo, hi):
    return [(i, t.text) for i, t in enumerate(toks[lo:hi], lo) if t.kind == "id"]


def strs(toks, lo, hi):
    return [t.text for t in toks[lo:hi] if t.kind == "str"]


def first_index(toks, lo, hi, text):
    """Index of the first id token in [lo, hi) whose last name part is `text`, or None."""
    for i in range(lo, hi):
        if toks[i].kind == "id" and base(toks[i].text) == text:
            return i
    return None


def call_index(toks, lo, hi, text):
    """Index of the first call `text(` in [lo, hi), or None. A name in a capture list is no call."""
    for i in range(lo, min(hi, len(toks) - 1)):
        if toks[i].kind == "id" and base(toks[i].text) == text and toks[i + 1].text == "(":
            return i
    return None


# --- check 1 -----------------------------------------------------------------------------------
def check1(files):
    probs = []
    seen = {}
    for rel, text in files.items():
        if not (rel.startswith(SRC) and rel.endswith((".hpp", ".cpp"))):
            continue
        if "RequestReadScope::all" not in text:
            continue
        toks = tokenize(text)
        n = sum(1 for i, t in enumerate(toks)
                if t.kind == "id" and t.text.endswith("RequestReadScope::all")
                and i + 1 < len(toks) and toks[i + 1].text == "(")
        if n:
            seen[rel] = n
    for rel in sorted(set(seen) | set(ALL_SITES)):
        if seen.get(rel, 0) != ALL_SITES.get(rel, 0):
            probs.append(f"{rel}: RequestReadScope::all( is called {seen.get(rel, 0)} time(s), "
                         f"the frozen count is {ALL_SITES.get(rel, 0)}")
    return probs


# --- check 2 -----------------------------------------------------------------------------------
def check2(files):
    probs = []
    toks = tokenize(files[SCOPE_HPP])
    texts = [t.text for t in toks]
    if "private" not in texts:
        probs.append(f"{SCOPE_HPP}: RequestReadScope has no private section")
    else:
        after = texts[texts.index("private"):]
        ctor = [i for i in range(len(after) - 3)
                if after[i] == "explicit" and after[i + 1] == "RequestReadScope"
                and after[i + 2] == "("]
        if not ctor:
            probs.append(f"{SCOPE_HPP}: the constructor is not a private explicit one")
        elif after[ctor[0] + 3] == ")":
            probs.append(f"{SCOPE_HPP}: the private constructor takes no argument")
    for i in range(len(texts) - 2):
        if texts[i] == "RequestReadScope" and texts[i + 1] == "(" and texts[i + 2] == ")":
            probs.append(f"{SCOPE_HPP}: RequestReadScope has a default constructor")
    for i in range(len(texts) - 2):
        if texts[i] == "=" and texts[i + 1] == "default":
            probs.append(f"{SCOPE_HPP}: a defaulted member makes a default scope possible")
    # The store's three reads take a scope, with no default argument.
    stoks = tokenize(files[STORE_HPP])
    for name in SCOPED_STORE_READS:
        found = False
        for i, t in enumerate(stoks):
            if t.kind == "id" and t.text == name and i + 1 < len(stoks) and stoks[i + 1].text == "(":
                close = match_close(stoks, i + 1)
                args = [x.text for x in stoks[i + 2:close]]
                if "RequestReadScope" in args:
                    found = True
                    at = args.index("RequestReadScope")
                    rest = args[at:]
                    stop = rest.index(",") if "," in rest else len(rest)
                    if "=" in rest[:stop]:
                        probs.append(f"{STORE_HPP}: {name} gives its scope a default argument")
        if not found:
            probs.append(f"{STORE_HPP}: {name} does not take a RequestReadScope")
    return probs


# --- check 3 -----------------------------------------------------------------------------------
def check3(files):
    probs = []
    toks = tokenize(files[STORE_CPP])
    for fn, (before_order, predicate_re) in SCOPED_STORE_FNS.items():
        span = method_body(toks, fn)
        if span is None:
            probs.append(f"{STORE_CPP}: {fn} is not defined")
            continue
        lo, hi = span
        sql = "".join(strs(toks, lo, hi))
        matches = [m for m in predicate_re.finditer(sql)]
        if len(matches) != 1:
            probs.append(f"{STORE_CPP}: {fn} holds {len(matches)} submitter predicate(s), want 1")
        else:
            m = matches[0]
            if m.group(1) != m.group(2):
                probs.append(f"{STORE_CPP}: {fn} tests parameter ${m.group(1)} for NULL and "
                             f"compares ${m.group(2)}")
            order = sql.find("ORDER BY")
            if before_order and order != -1 and m.start() > order:
                probs.append(f"{STORE_CPP}: {fn} applies the scope after ORDER BY")
            limit = sql.find("LIMIT")
            if before_order and limit != -1 and m.start() > limit:
                probs.append(f"{STORE_CPP}: {fn} applies the scope after LIMIT")
        if first_index(toks, lo, hi, "submitter") is None:
            probs.append(f"{STORE_CPP}: {fn} does not bind scope.submitter()")
    return probs


# --- check 4 -----------------------------------------------------------------------------------
def deps_wiring_count(toks, deps_name):
    """How many times `.read_scope_fn = outbound_read_scope_fn` sits inside the braces of the
    `deps_name{...}` initializer, or None when there is no such initializer."""
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == deps_name and i + 1 < len(toks) and toks[i + 1].text == "{":
            close = match_close(toks, i + 1)
            texts = [x.text for x in toks[i + 2:close]]
            return sum(1 for j in range(len(texts) - 3)
                       if texts[j:j + 4] == [".", "read_scope_fn", "=", SCOPE_LAMBDA])
    return None


def check4(files):
    probs = []
    for rel, text in files.items():
        if not (rel.startswith(SRC) and rel.endswith((".hpp", ".cpp"))):
            continue
        if RESOLVER not in text:
            continue
        toks = tokenize(text)
        calls = [i for i, t in enumerate(toks)
                 if t.kind == "id" and base(t.text) == RESOLVER and i + 1 < len(toks)
                 and toks[i + 1].text == "("]
        if rel == SERVER_CPP:
            if len(calls) != 1:
                probs.append(f"{rel}: {len(calls)} call(s) of {RESOLVER}, want 1")
            else:
                lam = [i for i, t in enumerate(toks) if t.kind == "id" and t.text == SCOPE_LAMBDA]
                if not lam or not any(calls[0] > i and calls[0] - i < 40 for i in lam):
                    probs.append(f"{rel}: the call of {RESOLVER} is not in {SCOPE_LAMBDA}")
            text_ns = re.sub(r"\s+", "", "".join(t.text for t in toks))
            for deps_name in DEPS_WIRED:
                wired = deps_wiring_count(toks, deps_name)
                if wired is None:
                    probs.append(f"{rel}: the {deps_name} initializer was not found")
                elif wired != 1:
                    probs.append(f"{rel}: {deps_name} wires read_scope_fn to {SCOPE_LAMBDA} "
                                 f"{wired} time(s), want 1")
            if f"outbound_request_ports.read_scope={SCOPE_LAMBDA};" not in text_ns:
                probs.append(f"{rel}: the MCP ports' read_scope is not {SCOPE_LAMBDA}")
        elif rel == VIS_CPP:
            span = method_body(toks, RESOLVER)
            if span is None:
                probs.append(f"{rel}: the body of {RESOLVER} was not found")
            else:
                lo, hi = span
                literals = strs(toks, lo, hi)
                if SECURABLE not in literals or "Read" not in literals:
                    probs.append(f"{rel}: the resolver does not read {SECURABLE}:Read")
                if first_index(toks, lo, hi, "probe_permission_for_read_tier") is None:
                    probs.append(f"{rel}: the resolver does not use "
                                 "probe_permission_for_read_tier")
                for other in ("probe_permission_unavailable_aware", "probe_permission",
                              "require_permission"):
                    if first_index(toks, lo, hi, other) is not None:
                        probs.append(f"{rel}: the resolver uses {other}, which can write an audit "
                                     "row for the check")
        elif rel != VIS_HPP and calls:
            probs.append(f"{rel}: calls {RESOLVER}; only server.cpp wires it")
    return probs


# --- check 5 -----------------------------------------------------------------------------------
def check5(files):
    probs = []
    toks = tokenize(files[ROUTES_CPP])
    # The read gate: auth_fn, perm_fn, ready, read_scope_fn, in that order.
    gate = None
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == "read_gate" and toks[i + 1].text == "=":
            j = i + 2
            while j < len(toks) and toks[j].text != "{":
                j += 1
            gate = (j, match_close(toks, j))
            break
    if gate is None:
        probs.append(f"{ROUTES_CPP}: the read_gate closure was not found")
    else:
        names = [base(t) for _i, t in ids(toks, *gate)]
        order = [n for n in names if n in ("auth_fn", "perm_fn", "ready", "read_scope_fn")]
        want = ["auth_fn", "perm_fn", "ready", "read_scope_fn"]
        if order != want:
            probs.append(f"{ROUTES_CPP}: the read gate runs {order}, want {want}")
    # Each read takes the gate's scope before its store closure.
    for path, store_fns in (('/api/v1/outbound/requests', ("list_fn",)),
                            (r'/api/v1/outbound/requests/([0-9A-Za-z-]{1,64})', ("get_fn",))):
        spans = [i for i, t in enumerate(toks)
                 if t.kind == "str" and t.text == path
                 and i >= 2 and toks[i - 1].text == "(" and base(toks[i - 2].text) == "Get"]
        if len(spans) != 1:
            probs.append(f"{ROUTES_CPP}: {len(spans)} GET route(s) for {path}, want 1")
            continue
        close = match_close(toks, spans[0] - 1)
        gate_at = call_index(toks, spans[0], close, "read_gate")
        for fn in store_fns:
            use = call_index(toks, spans[0], close, fn)
            if gate_at is None or use is None or gate_at > use:
                probs.append(f"{ROUTES_CPP}: the GET {path} does not run read_gate before {fn}")
        if "get_fn" in store_fns:
            # The attempts are read only for a request the scoped read returned, with that scope.
            attempts_at = call_index(toks, spans[0], close, "attempts_fn")
            get_at = call_index(toks, spans[0], close, "get_fn")
            if attempts_at is None or get_at is None or attempts_at < get_at:
                probs.append(f"{ROUTES_CPP}: the GET {path} does not read the attempts after its "
                             "scoped read of the request")
            elif last_arg(toks, attempts_at + 1) != ["*", "scope"]:
                probs.append(f"{ROUTES_CPP}: the GET {path} does not read the attempts with the "
                             "scope it resolved (*scope)")
    # MCP.
    mtoks = tokenize(files[MCP_CPP])
    span = method_body(mtoks, "read_scope_of")
    if span is None:
        probs.append(f"{MCP_CPP}: read_scope_of is not defined")
    elif first_index(mtoks, span[0], span[1], "read_scope") is None:
        probs.append(f"{MCP_CPP}: read_scope_of does not call the ports' read_scope")
    for handler, port in (("handle_list_outbound_requests", "list"),
                          ("handle_get_outbound_request", "get")):
        span = method_body(mtoks, handler)
        if span is None:
            probs.append(f"{MCP_CPP}: {handler} is not defined")
            continue
        lo, hi = span
        scope_at = first_index(mtoks, lo, hi, "read_scope_of")
        port_at = None
        for i in range(lo, hi):
            if (mtoks[i].kind == "id" and mtoks[i].text == "ports" and
                    mtoks[i + 1].text == "." and mtoks[i + 2].text == port and
                    mtoks[i + 3].text == "("):
                port_at = i
                break
        if scope_at is None or port_at is None or scope_at > port_at:
            probs.append(f"{MCP_CPP}: {handler} does not call read_scope_of before ports.{port}")
    return probs


# --- check 6 -----------------------------------------------------------------------------------
def count_str(toks, lo, hi, text):
    return sum(1 for t in toks[lo:hi] if t.kind == "str" and t.text == text)


def check6(files):
    probs = []
    for rel, want in ((PANEL_CPP, 1), (CONN_CPP, 1)):
        toks = tokenize(files[rel])
        path = PANEL_PATH if rel == PANEL_CPP else REST_HEALTH_PATH
        at = [i for i, t in enumerate(toks) if t.kind == "str" and t.text == path]
        if len(at) != 1:
            probs.append(f"{rel}: {len(at)} route(s) for {path}, want 1")
            continue
        close = match_close(toks, at[0] - 1)
        n_all = count_str(toks, at[0], close, SECURABLE)
        n_own = count_str(toks, at[0], close, OWN_SECURABLE)
        if n_all != want:
            probs.append(f"{rel}: {n_all} gate(s) on {SECURABLE}, want {want}")
        if n_own:
            probs.append(f"{rel}: the route names {OWN_SECURABLE}: its counts and rows cover "
                         "every submitter")
    toks = tokenize(files[MCP_CPP])
    span = method_body(toks, HEALTH_HANDLER)
    if span is None:
        probs.append(f"{MCP_CPP}: {HEALTH_HANDLER} is not defined")
    else:
        n_all = count_str(toks, *span, SECURABLE)
        n_own = count_str(toks, *span, OWN_SECURABLE)
        if n_all != 2:
            probs.append(f"{MCP_CPP}: {HEALTH_HANDLER} names {SECURABLE} {n_all} time(s), want 2")
        if n_own:
            probs.append(f"{MCP_CPP}: {HEALTH_HANDLER} names {OWN_SECURABLE}")
    return probs


# --- check 7 -----------------------------------------------------------------------------------
def check7(files):
    probs = []
    toks = tokenize(files[FLOOR_HPP])
    texts = [t.text for t in toks]
    found = any(texts[i:i + 5] == ["{", SECURABLE, ",", "Read", "}"]
                for i in range(len(texts) - 4))
    if not found:
        probs.append(f"{FLOOR_HPP}: no topology floor entry for {SECURABLE}:Read")
    for rel in (RBAC_CPP, MCPSRV_CPP):
        toks = tokenize(files[rel])
        if count_str(toks, 0, len(toks), SECURABLE) != 1:
            probs.append(f"{rel}: {SECURABLE} is not named exactly once as a securable")
    return probs


# --- check 8 -----------------------------------------------------------------------------------
def check8(files):
    probs = []
    toks = tokenize(files[STORE_HPP])
    for i, t in enumerate(toks):
        if not (t.kind == "id" and i + 1 < len(toks) and toks[i + 1].text == "("):
            continue
        start = i
        while start > 0 and toks[start - 1].text not in (";", "{", "}", ":"):
            start -= 1
        if any(x.text == "(" for x in toks[start:i]):
            continue  # not the name of a declaration: a call or a nested expression
        returns = [base(x.text) for x in toks[start:i]
                   if x.kind == "id" and base(x.text) in ("RequestRecord", "ListPage")]
        if not returns:
            continue
        close = match_close(toks, i + 1)
        takes_scope = any(x.kind == "id" and base(x.text) == "RequestReadScope"
                          for x in toks[i + 2:close])
        if not takes_scope and base(t.text) not in UNSCOPED_RETURNERS:
            probs.append(f"{STORE_HPP}: {base(t.text)} returns a {returns[0]} and takes no "
                         "RequestReadScope")
    seen = {}
    for rel, text in files.items():
        if not (rel.startswith(SRC) and rel.endswith((".hpp", ".cpp"))):
            continue
        if rel in (STORE_HPP, STORE_CPP) or "list_by_state" not in text:
            continue
        ftoks = tokenize(text)
        n = sum(1 for i, x in enumerate(ftoks)
                if x.kind == "id" and base(x.text) == "list_by_state"
                and i + 1 < len(ftoks) and ftoks[i + 1].text == "(")
        if n:
            seen[rel] = n
    for rel in sorted(set(seen) | set(LIST_BY_STATE_CALLERS)):
        if seen.get(rel, 0) != LIST_BY_STATE_CALLERS.get(rel, 0):
            probs.append(f"{rel}: list_by_state( is called {seen.get(rel, 0)} time(s), the frozen "
                         f"count is {LIST_BY_STATE_CALLERS.get(rel, 0)}")
    return probs


# --- check 9 -----------------------------------------------------------------------------------
def last_arg(toks, open_at):
    """The texts of the last top-level argument of the call whose `(` is toks[open_at]."""
    close = match_close(toks, open_at)
    depth, start = 0, open_at + 1
    for j in range(open_at + 1, close):
        t = toks[j]
        if t.kind == "op" and t.text in G._OPEN:
            depth += 1
        elif t.kind == "op" and t.text in G._CLOSE:
            depth -= 1
        elif t.kind == "op" and t.text == "," and depth == 0:
            start = j + 1
    return [x.text for x in toks[start:close]]


def uses_all(toks, lo, hi):
    return any(t.kind == "id" and t.text.endswith("RequestReadScope::all") for t in toks[lo:hi])


def check9(files):
    probs = []
    # The service: the preview and the reads under it are scoped and never all().
    toks = tokenize(files[RESOLUTION_CPP])
    for fn in ("ResolutionService::preview", "build",
               "StoreResolutionBackend::record_with_variables_of",
               "StoreResolutionBackend::head_of"):
        span = method_body(toks, fn)
        if span is None:
            probs.append(f"{RESOLUTION_CPP}: {fn} is not defined")
            continue
        if uses_all(toks, *span):
            probs.append(f"{RESOLUTION_CPP}: {fn} uses RequestReadScope::all(), so the preview is "
                         "not read under the caller's scope")
    span = method_body(toks, "ResolutionService::preview")
    if span is not None:
        at = call_index(toks, *span, "build")
        if at is None or last_arg(toks, at + 1) != ["scope"]:
            probs.append(f"{RESOLUTION_CPP}: ResolutionService::preview does not pass its scope "
                         "to build")
    if span is not None:
        # The scoped head is the first read of the request: nothing of it is told before it.
        head_at = call_index(toks, *span, "head_of")
        if head_at is None or last_arg(toks, head_at + 1) != ["scope"]:
            probs.append(f"{RESOLUTION_CPP}: ResolutionService::preview does not read the head "
                         "of the request with its scope")
        else:
            for name in ("payload_dropped", "record_with_variables_of", "attempts_for",
                         "connection_of", "record_of", "open_check_refusal",
                         "dead_duplicate_refusal", "build"):
                at = call_index(toks, *span, name)
                if at is not None and at < head_at:
                    probs.append(f"{RESOLUTION_CPP}: ResolutionService::preview calls {name} "
                                 "before its scoped head_of")
    span = method_body(toks, "StoreResolutionBackend::head_of")
    if span is not None:
        at = call_index(toks, *span, "head_of")
        if at is None or last_arg(toks, at + 1) != ["scope"]:
            probs.append(f"{RESOLUTION_CPP}: StoreResolutionBackend::head_of does not read with "
                         "its scope")
    span = method_body(toks, "build")
    if span is not None:
        at = call_index(toks, *span, "record_with_variables_of")
        if at is None or last_arg(toks, at + 1) != ["scope"]:
            probs.append(f"{RESOLUTION_CPP}: build does not read the record with its scope")
    span = method_body(toks, "StoreResolutionBackend::record_with_variables_of")
    if span is not None:
        at = call_index(toks, *span, "get")
        if at is None or "scope" not in [x.text for x in toks[at + 2:match_close(toks, at + 1)]]:
            probs.append(f"{RESOLUTION_CPP}: record_with_variables_of does not read with its scope")

    # server.cpp: the two preview closures (REST, MCP) hand their scope parameter on.
    stoks = tokenize(files[SERVER_CPP])
    calls = [i for i, t in enumerate(stoks)
             if t.kind == "id" and t.text == "preview" and i >= 2 and stoks[i + 1].text == "("
             and stoks[i - 1].text == "->" and stoks[i - 2].text == "outbound_resolution_service_"]
    if len(calls) != 2:
        probs.append(f"{SERVER_CPP}: {len(calls)} call(s) of the resolution service's preview, "
                     "want 2 (REST and MCP)")
    for at in calls:
        if last_arg(stoks, at + 1) != ["scope"]:
            probs.append(f"{SERVER_CPP}: a preview closure does not pass its scope parameter to "
                         "the service")
        head = [x.text for x in stoks[max(0, at - 60):at]]
        if not any(h.endswith("RequestReadScope") for h in head) or "scope" not in head:
            probs.append(f"{SERVER_CPP}: a preview closure does not take the caller's scope")

    # The MCP handler decides the scope, then asks the service with it.
    mtoks = tokenize(files[MCP_CPP])
    span = method_body(mtoks, "handle_preview_outbound_request")
    if span is None:
        probs.append(f"{MCP_CPP}: handle_preview_outbound_request is not defined")
    else:
        scope_at = call_index(mtoks, *span, "read_scope")
        use_at = call_index(mtoks, *span, "outbound_preview_fn")
        refuse_at = first_index(mtoks, *span, "Unavailable")
        if scope_at is None or use_at is None or scope_at > use_at:
            probs.append(f"{MCP_CPP}: the preview handler does not call read_scope before "
                         "outbound_preview_fn")
        elif refuse_at is None or not scope_at < refuse_at < use_at:
            probs.append(f"{MCP_CPP}: the preview handler does not answer an undecided scope as "
                         "Unavailable before outbound_preview_fn")
        elif last_arg(mtoks, use_at + 1) != ["*", "scope"]:
            probs.append(f"{MCP_CPP}: the preview handler does not pass the resolver's scope "
                         "(*scope) to outbound_preview_fn")

    # The REST route does the same, after its gates.
    rtoks = tokenize(files[RESOLUTION_ROUTES_CPP])
    spans = [i for i, t in enumerate(rtoks)
             if t.kind == "str" and t.text.endswith("/preview") and i >= 2
             and rtoks[i - 1].text == "(" and base(rtoks[i - 2].text) == "Get"]
    if len(spans) != 1:
        probs.append(f"{RESOLUTION_ROUTES_CPP}: {len(spans)} GET preview route(s), want 1")
    else:
        close = match_close(rtoks, spans[0] - 1)
        scope_at = call_index(rtoks, spans[0], close, "read_scope_fn")
        use_at = call_index(rtoks, spans[0], close, "preview_fn")
        if scope_at is None or use_at is None or scope_at > use_at:
            probs.append(f"{RESOLUTION_ROUTES_CPP}: the preview route does not call read_scope_fn "
                         "before preview_fn")
        elif last_arg(rtoks, use_at + 1) != ["*", "scope"]:
            probs.append(f"{RESOLUTION_ROUTES_CPP}: the preview route does not pass the resolver's "
                         "scope (*scope) to preview_fn")
    return probs


# --- check 10 ----------------------------------------------------------------------------------
def check10(files):
    probs = []
    for rel, text in files.items():
        if not (rel.startswith(SRC) and rel.endswith((".hpp", ".cpp"))) or HOOK_SEAM not in text:
            continue
        toks = tokenize(text)
        n = sum(1 for t in toks if t.kind == "id" and base(t.text) == HOOK_SEAM)
        if rel == RBAC_HPP:
            if n != 1:
                probs.append(f"{rel}: {HOOK_SEAM} is named {n} time(s), want its one declaration")
        elif n:
            probs.append(f"{rel}: names {HOOK_SEAM}, a test seam; only its declaration in "
                         f"{RBAC_HPP} may")
    if HOOK_SEAM not in files[RBAC_HPP]:
        probs.append(f"{RBAC_HPP}: the declaration of {HOOK_SEAM} was not found")
    return probs


def problems(files):
    out = []
    for check in (check1, check2, check3, check4, check5, check6, check7, check8, check9,
                  check10):
        out += check(files)
    return out


GATE_FILES = (SCOPE_HPP, VIS_HPP, VIS_CPP, STORE_HPP, STORE_CPP, ROUTES_CPP, MCP_CPP, SERVER_CPP,
              PANEL_CPP, CONN_CPP, FLOOR_HPP, RBAC_CPP, MCPSRV_CPP, RESOLUTION_CPP,
              RESOLUTION_ROUTES_CPP, RBAC_HPP)


def read_real(root=ROOT):
    root = pathlib.Path(root)
    rels = sorted(str(p.relative_to(root)) for p in (root / SRC).glob("*")
                  if p.name.endswith((".hpp", ".cpp")))
    for rel in GATE_FILES:
        if rel not in rels:
            rels.append(rel)
    return {rel: (root / rel).read_text(encoding="utf-8", errors="replace") for rel in rels}


class RealTree(unittest.TestCase):
    def test_the_tree_passes(self):
        probs = problems(read_real())
        self.assertEqual(probs, [], "\n".join(probs))

    def test_the_files_the_gate_reads_exist(self):
        for rel in GATE_FILES + (RETENTION_GATE,):
            self.assertTrue((ROOT / rel).is_file(), f"{rel} is missing")

    def test_the_gate_reads_real_things(self):
        files = read_real()
        self.assertIsNotNone(method_body(tokenize(files[STORE_CPP]), "OutboundRequestStore::get"))
        self.assertIsNotNone(method_body(tokenize(files[MCP_CPP]), "read_scope_of"))
        self.assertIsNotNone(method_body(tokenize(files[MCP_CPP]), HEALTH_HANDLER))
        sites = 0
        for rel, text in files.items():
            sites += text.count("RequestReadScope::all(")
        self.assertGreaterEqual(sites, 4)


def replace_once(text, old, new):
    assert text.count(old) == 1, f"{old!r} found {text.count(old)} times"
    return text.replace(old, new)


def replace_last(text, old, new):
    at = text.rindex(old)
    return text[:at] + new + text[at + len(old):]


class SelfTest(unittest.TestCase):
    """Each planted fault in a copy of the real text must be flagged, or the gate is decorative."""

    @classmethod
    def setUpClass(cls):
        cls.real = read_real()

    def mutate(self, name, fn):
        files = dict(self.real)
        before = files[name]
        files[name] = fn(before)
        self.assertNotEqual(before, files[name], "the mutation did not change the text")
        return problems(files)

    def flagged(self, got, needle):
        self.assertTrue(any(needle in g for g in got), f"{needle!r} not flagged: {got}")

    def test_the_real_tree_is_clean_before_mutating(self):
        self.assertEqual(problems(self.real), [])

    # check 1
    def test_a_new_all_site_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\nvoid f() { auto s = RequestReadScope::all(); }\n")
        self.flagged(got, "is called 1 time(s), the frozen count is 0")

    def test_a_removed_all_site_is_flagged(self):
        got = self.mutate(RESOLUTION_CPP, lambda t: t.replace("RequestReadScope::all()", "scope_x", 1))
        self.flagged(got, "the frozen count is 5")

    def test_an_all_site_in_server_cpp_is_flagged(self):
        got = self.mutate(SERVER_CPP, lambda t: t + "\nvoid f() { auto s = RequestReadScope::all(); }\n")
        self.flagged(got, f"{SERVER_CPP}: RequestReadScope::all( is called 1 time(s), the frozen "
                          "count is 0")

    def test_an_all_site_in_a_comment_is_not_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\n// RequestReadScope::all()\n")
        self.assertEqual(got, [])

    # check 2
    def test_a_default_scope_is_flagged(self):
        got = self.mutate(SCOPE_HPP, lambda t: replace_once(
            t, "private:\n", "public:\n    RequestReadScope() = default;\nprivate:\n"))
        self.flagged(got, "default constructor")

    def test_a_default_scope_argument_is_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "head_of(std::string_view id,\n                                              const RequestReadScope& scope) const;",
            "head_of(std::string_view id,\n                                              const RequestReadScope& scope = "
            "RequestReadScope::all()) const;"))
        self.flagged(got, "head_of gives its scope a default argument")

    def test_an_attempts_read_with_a_default_scope_is_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "attempts_for(std::string_view id,\n"
               "                                                                    "
               "const RequestReadScope& scope) const;",
            "attempts_for(std::string_view id,\n"
            "                                                                    "
            "const RequestReadScope& scope = RequestReadScope::all()) const;"))
        self.flagged(got, "attempts_for gives its scope a default argument")

    def test_an_attempts_read_without_a_scope_is_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "attempts_for(std::string_view id,\n"
               "                                                                    "
               "const RequestReadScope& scope) const;",
            "attempts_for(std::string_view id) const;"))
        self.flagged(got, "attempts_for does not take a RequestReadScope")

    def test_a_store_read_without_a_scope_is_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "list(const RequestReadScope& scope, const ListFilter& filter,",
            "list(const ListFilter& filter,"))
        self.flagged(got, "list does not take a RequestReadScope")

    # check 3
    def test_a_dropped_predicate_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, " AND ($2::text IS NULL OR r.submitter = $2)", ""))
        self.flagged(got, "OutboundRequestStore::get holds 0 submitter predicate(s)")
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, "\"($6::text IS NULL OR submitter = $6) \"", "\"\""))
        self.flagged(got, "OutboundRequestStore::list holds 0 submitter predicate(s)")
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, "\"($2::text IS NULL OR submitter = $2)\"", "\"true\""))
        self.flagged(got, "OutboundRequestStore::head_of holds 0 submitter predicate(s)")

    def test_a_dropped_attempts_predicate_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, '"r.submitter = $2)) ORDER BY attempt_no, send_intent_at"',
            '"true)) ORDER BY attempt_no, send_intent_at"'))
        self.flagged(got, "OutboundRequestStore::attempts_for holds 0 submitter predicate(s)")

    def test_an_attempts_predicate_on_another_parameter_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, '"r.submitter = $2)) ORDER BY attempt_no, send_intent_at"',
            '"r.submitter = $1)) ORDER BY attempt_no, send_intent_at"'))
        self.flagged(got, "OutboundRequestStore::attempts_for tests parameter $2 for NULL and "
                          "compares $1")

    def test_attempts_that_do_not_bind_the_scope_are_flagged(self):
        def unbind(t):
            at = t.index("OutboundRequestStore::attempts_for(")
            end = t.index("\n}\n", at)
            body = replace_once(t[at:end], "std::string{id}, scope.submitter()}",
                                "std::string{id}, std::nullopt}")
            return t[:at] + body + t[end:]
        got = self.mutate(STORE_CPP, unbind)
        self.flagged(got, "OutboundRequestStore::attempts_for does not bind scope.submitter()")

    def test_a_scope_applied_after_the_order_is_flagged(self):
        def move(t):
            t = replace_once(t, " AND \"\n        \"($6::text IS NULL OR submitter = $6) \"\n        \"ORDER BY",
                             " \"\n        \"ORDER BY")
            return replace_once(t, "\"LIMIT $5::bigint\";",
                                "\"LIMIT $5::bigint AND ($6::text IS NULL OR submitter = $6)\";")
        got = self.mutate(STORE_CPP, move)
        self.flagged(got, "after ORDER BY")

    def test_a_mismatched_parameter_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_once(
            t, "($2::text IS NULL OR r.submitter = $2)", "($2::text IS NULL OR r.submitter = $1)"))
        self.flagged(got, "tests parameter $2 for NULL and compares $1")

    # check 4
    def test_a_second_resolver_call_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\nvoid f() { resolve_request_read_scope(a, r, u); }\n")
        self.flagged(got, "calls resolve_request_read_scope; only server.cpp wires it")

    def test_a_server_that_does_not_wire_the_closure_is_flagged(self):
        got = self.mutate(SERVER_CPP, lambda t: t.replace(
            ".read_scope_fn = outbound_read_scope_fn,", ".read_scope_fn = nullptr,", 1))
        self.flagged(got, "OutboundRequestRoutes::Deps wires read_scope_fn to "
                          "outbound_read_scope_fn 0 time(s), want 1")
        got = self.mutate(SERVER_CPP, lambda t: replace_last(
            t, ".read_scope_fn = outbound_read_scope_fn,", ".read_scope_fn = nullptr,"))
        self.flagged(got, "OutboundResolutionRoutes::Deps wires read_scope_fn to "
                          "outbound_read_scope_fn 0 time(s), want 1")

    def test_both_wirings_on_one_routes_deps_are_flagged(self):
        wiring = ".read_scope_fn = outbound_read_scope_fn,"

        def both_on_the_first(t):
            # The count stays 2, but the resolution routes' deps lose theirs.
            t = replace_last(t, wiring, "")
            return t.replace(wiring, wiring + "\n" + wiring, 1)
        got = self.mutate(SERVER_CPP, both_on_the_first)
        self.flagged(got, "OutboundRequestRoutes::Deps wires read_scope_fn to "
                          "outbound_read_scope_fn 2 time(s), want 1")
        self.flagged(got, "OutboundResolutionRoutes::Deps wires read_scope_fn to "
                          "outbound_read_scope_fn 0 time(s), want 1")
        got = self.mutate(SERVER_CPP, lambda t: replace_once(
            t, "tool_deps.outbound_request_ports.read_scope = outbound_read_scope_fn;",
            "tool_deps.outbound_request_ports.read_scope = nullptr;"))
        self.flagged(got, "MCP ports' read_scope is not outbound_read_scope_fn")

    def test_a_resolver_reading_another_securable_is_flagged(self):
        got = self.mutate(VIS_CPP, lambda t: replace_once(
            t, '"OutboundRequestAll"', '"OutboundRequest"'))
        self.flagged(got, "does not read OutboundRequestAll:Read")

    def test_a_resolver_on_the_plain_probe_is_flagged(self):
        got = self.mutate(VIS_CPP, lambda t: t.replace(
            "probe_permission_for_read_tier", "probe_permission"))
        self.flagged(got, "does not use probe_permission_for_read_tier")
        self.flagged(got, "the resolver uses probe_permission, which can write an audit row")

    def test_a_resolver_on_the_auditing_probe_is_flagged(self):
        got = self.mutate(VIS_CPP, lambda t: t.replace(
            "probe_permission_for_read_tier", "probe_permission_unavailable_aware"))
        self.flagged(got, "does not use probe_permission_for_read_tier")
        self.flagged(got, "the resolver uses probe_permission_unavailable_aware, which can write")

    # check 5
    def test_a_read_gate_out_of_order_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, "        if (!ready(res, true))\n            return std::nullopt;\n        auto scope",
            "        auto scope"))
        self.flagged(got, "the read gate runs")

    def test_a_route_that_skips_the_gate_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, "const auto scope = read_gate(req, res);\n        if (!scope)\n            return;\n        const auto bad",
            "const std::optional<ob::RequestReadScope> scope = ob::RequestReadScope::all();\n        const auto bad"))
        self.flagged(got, "does not run read_gate before list_fn")

    def test_an_mcp_handler_reading_before_the_scope_is_flagged(self):
        got = self.mutate(MCP_CPP, lambda t: replace_once(
            t, "    const auto scope = read_scope_of(ctx);\n    if (!scope)\n        return;\n    const auto found = ports.get(id, *scope);",
            "    const auto found = ports.get(id, outbound::RequestReadScope::all());\n"
            "    const auto scope = read_scope_of(ctx);\n    if (!scope)\n        return;"))
        self.flagged(got, "does not call read_scope_of before ports.get")

    def test_the_attempts_read_without_the_gates_scope_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, "deps_.attempts_fn(id, *scope)", "deps_.attempts_fn(id, ob::RequestReadScope::own(id))"))
        self.flagged(got, "does not read the attempts with the scope it resolved (*scope)")

    def test_the_attempts_read_before_the_scoped_read_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, "const auto found = deps_.get_fn(id, *scope);",
            "const auto early = deps_.attempts_fn(id, *scope);\n"
            "                 const auto found = deps_.get_fn(id, *scope);"))
        self.flagged(got, "does not read the attempts after its scoped read of the request")

    # check 6
    def test_a_health_gate_on_the_own_read_is_flagged(self):
        got = self.mutate(PANEL_CPP, lambda t: replace_once(
            t, '"OutboundRequestAll"', '"OutboundRequest"'))
        self.flagged(got, "0 gate(s) on OutboundRequestAll")
        got = self.mutate(CONN_CPP, lambda t: replace_once(
            t, '"OutboundRequestAll"', '"OutboundRequest"'))
        self.flagged(got, "0 gate(s) on OutboundRequestAll")
        got = self.mutate(MCP_CPP, lambda t: replace_once(
            t, 'tier_admitted(ctx, "OutboundRequestAll", "Read")',
            'tier_admitted(ctx, "OutboundRequest", "Read")'))
        self.flagged(got, "names OutboundRequestAll 1 time(s), want 2")

    # check 7
    def test_a_missing_catalogue_entry_is_flagged(self):
        got = self.mutate(FLOOR_HPP, lambda t: replace_once(
            t, '    {"OutboundRequestAll", "Read"},\n', ""))
        self.flagged(got, "no topology floor entry")
        got = self.mutate(RBAC_CPP, lambda t: replace_once(t, '"OutboundRequestAll"', '"OutboundRequestAl"'))
        self.flagged(got, "is not named exactly once as a securable")
        got = self.mutate(MCPSRV_CPP, lambda t: replace_once(t, '"OutboundRequestAll"', '"OutboundRequestAl"'))
        self.flagged(got, "is not named exactly once as a securable")

    # check 9
    def test_a_preview_of_the_service_that_reads_all_is_flagged(self):
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "std::nullopt, *dropped, scope);", "std::nullopt, *dropped, RequestReadScope::all());"))
        self.flagged(got, "ResolutionService::preview uses RequestReadScope::all()")
        self.flagged(got, "ResolutionService::preview does not pass its scope to build")
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "requests_.get(id, scope, true)", "requests_.get(id, RequestReadScope::all(), true)"))
        self.flagged(got, "StoreResolutionBackend::record_with_variables_of uses "
                          "RequestReadScope::all()")
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "backend.record_with_variables_of(id, scope)",
            "backend.record_with_variables_of(id, RequestReadScope::all())"))
        self.flagged(got, "build uses RequestReadScope::all()")

    def test_a_preview_that_reads_the_head_with_all_is_flagged(self):
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "backend_.head_of(id, scope)", "backend_.head_of(id, RequestReadScope::all())"))
        self.flagged(got, "ResolutionService::preview uses RequestReadScope::all()")
        self.flagged(got, "ResolutionService::preview does not read the head of the request with "
                          "its scope")
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "return requests_.head_of(id, scope);",
            "return requests_.head_of(id, RequestReadScope::all());"))
        self.flagged(got, "StoreResolutionBackend::head_of uses RequestReadScope::all()")
        self.flagged(got, "StoreResolutionBackend::head_of does not read with its scope")

    def test_a_preview_that_reads_the_request_before_its_scoped_head_is_flagged(self):
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "const auto head = backend_.head_of(id, scope);",
            "const auto early = backend_.payload_dropped(id);\n"
            "    const auto head = backend_.head_of(id, scope);"))
        self.flagged(got, "ResolutionService::preview calls payload_dropped before its scoped "
                          "head_of")

    def test_a_preview_of_the_service_that_drops_the_scope_is_flagged(self):
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "std::nullopt, *dropped, scope);", "std::nullopt, *dropped, other_scope);"))
        self.flagged(got, "ResolutionService::preview does not pass its scope to build")
        got = self.mutate(RESOLUTION_CPP, lambda t: replace_once(
            t, "requests_.get(id, scope, true)", "requests_.get(id, other, true)"))
        self.flagged(got, "record_with_variables_of does not read with its scope")

    def test_a_server_preview_closure_with_a_scope_of_its_own_is_flagged(self):
        own = "outbound::RequestReadScope::own(actor.principal)"
        got = self.mutate(SERVER_CPP, lambda t: t.replace(
            "outbound_resolution_service_->preview(actor, id, scope)",
            f"outbound_resolution_service_->preview(actor, id, {own})", 1))
        self.flagged(got, "a preview closure does not pass its scope parameter to the service")
        got = self.mutate(SERVER_CPP, lambda t: replace_last(
            t, "outbound_resolution_service_->preview(actor, id, scope)",
            f"outbound_resolution_service_->preview(actor, id, {own})"))
        self.flagged(got, "a preview closure does not pass its scope parameter to the service")

    def test_a_second_server_preview_call_is_flagged(self):
        got = self.mutate(SERVER_CPP, lambda t: t + "\nvoid f() { outbound_resolution_service_->"
                                                  "preview(actor, id, scope); }\n")
        self.flagged(got, "3 call(s) of the resolution service's preview, want 2")

    def test_an_mcp_preview_that_passes_its_own_scope_is_flagged(self):
        got = self.mutate(MCP_CPP, lambda t: replace_once(
            t, "split->id, *scope);", "split->id, outbound::RequestReadScope::own(session->username));"))
        self.flagged(got, "the preview handler does not pass the resolver's scope (*scope)")

    def test_an_mcp_preview_that_skips_the_resolver_is_flagged(self):
        got = self.mutate(MCP_CPP, lambda t: replace_once(
            t, "const auto scope = deps->outbound_request_ports.read_scope(ctx.req, session->username);",
            "const std::optional<outbound::RequestReadScope> scope = std::nullopt;"))
        self.flagged(got, "the preview handler does not call read_scope before "
                          "outbound_preview_fn")

    def test_an_mcp_preview_that_does_not_answer_an_undecided_scope_is_flagged(self):
        got = self.mutate(MCP_CPP, lambda t: replace_once(
            t, "outbound::ResolutionError::Unavailable,", "outbound::ResolutionError::NotFound,"))
        self.flagged(got, "the preview handler does not answer an undecided scope as Unavailable "
                          "before outbound_preview_fn")

    def test_a_rest_preview_that_passes_its_own_scope_is_flagged(self):
        got = self.mutate(RESOLUTION_ROUTES_CPP, lambda t: replace_once(
            t, "id, *scope);", "id, ob::RequestReadScope::own(session->username));"))
        self.flagged(got, "the preview route does not pass the resolver's scope (*scope)")

    def test_a_rest_preview_that_skips_the_resolver_is_flagged(self):
        got = self.mutate(RESOLUTION_ROUTES_CPP, lambda t: replace_once(
            t, "deps_.read_scope_fn(req, session->username);",
            "std::expected<ob::RequestReadScope, ob::RequestError>{\n"
            "                ob::RequestReadScope::own(session->username)};"))
        self.flagged(got, "the preview route does not call read_scope_fn before preview_fn")

    # check 10
    def test_a_use_of_the_hook_seam_outside_its_declaration_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\nvoid f(RbacStore& r) { r."
                                                  "set_confirmed_check_hook_for_test(nullptr); }\n")
        self.flagged(got, f"{ROUTES_CPP}: names set_confirmed_check_hook_for_test, a test seam")
        got = self.mutate(SERVER_CPP, lambda t: t + "\nvoid f(RbacStore& r) { r."
                                                  "set_confirmed_check_hook_for_test(nullptr); }\n")
        self.flagged(got, f"{SERVER_CPP}: names set_confirmed_check_hook_for_test, a test seam")

    def test_the_hook_seam_in_a_comment_is_not_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\n// set_confirmed_check_hook_for_test\n")
        self.assertEqual(got, [])

    def test_a_second_hook_seam_declaration_is_flagged(self):
        got = self.mutate(RBAC_HPP, lambda t: t + "\nvoid set_confirmed_check_hook_for_test(int);\n")
        self.flagged(got, "set_confirmed_check_hook_for_test is named 2 time(s)")

    def test_a_missing_hook_seam_declaration_is_flagged(self):
        got = self.mutate(RBAC_HPP, lambda t: t.replace(
            "set_confirmed_check_hook_for_test", "set_hook_for_test"))
        self.flagged(got, "the declaration of set_confirmed_check_hook_for_test was not found")

    # check 8
    def test_a_new_unscoped_store_read_is_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "    [[nodiscard]] Result<QueueCounts> count_queue() const;",
            "    [[nodiscard]] Result<RequestRecord> get_any(std::string_view id) const;\n"
            "    [[nodiscard]] Result<QueueCounts> count_queue() const;"))
        self.flagged(got, "get_any returns a RequestRecord and takes no RequestReadScope")
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "    [[nodiscard]] Result<QueueCounts> count_queue() const;",
            "    [[nodiscard]] Result<ListPage> list_all(std::size_t limit) const;\n"
            "    [[nodiscard]] Result<QueueCounts> count_queue() const;"))
        self.flagged(got, "list_all returns a ListPage and takes no RequestReadScope")

    def test_a_scoped_store_read_is_not_flagged(self):
        got = self.mutate(STORE_HPP, lambda t: replace_once(
            t, "    [[nodiscard]] Result<QueueCounts> count_queue() const;",
            "    [[nodiscard]] Result<RequestRecord> get_other(std::string_view id,\n"
            "                                                  const RequestReadScope& scope) const;\n"
            "    [[nodiscard]] Result<QueueCounts> count_queue() const;"))
        self.assertEqual(got, [])

    def test_a_new_list_by_state_caller_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + "\nvoid f() { store.list_by_state(s, 1); }\n")
        self.flagged(got, f"{ROUTES_CPP}: list_by_state( is called 1 time(s), the frozen count is 0")

    def test_a_removed_list_by_state_caller_is_flagged(self):
        got = self.mutate(SERVER_CPP, lambda t: replace_once(
            t, "outbound_request_store_->list_by_state(", "outbound_request_store_->list_held("))
        self.flagged(got, f"{SERVER_CPP}: list_by_state( is called 0 time(s), the frozen count is 1")


if __name__ == "__main__":
    unittest.main()
