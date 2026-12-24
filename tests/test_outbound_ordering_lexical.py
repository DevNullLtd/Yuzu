#!/usr/bin/env python3
"""PR 2.3 lexical gate: the ordering key of the outbound request store keeps its one spelling of
the blocking states, its claim predicate, its prune rule and its silence about the key's value.

What it reads: server/core/src/outbound_request_store.{hpp,cpp} (the blocking-state constant, the
claim, the read of `blocked_by`, the two expressions and the frozen migration texts) and every
server/core/src/outbound_*.{hpp,cpp} plus mcp_tools_outbound.cpp (check 1's count and check 4's
scan). Comments are dropped and string literals are kept: every check below runs on tokens, so a
comment satisfies nothing and trips nothing. A source scan: it says nothing about what runs; the
behavioural proof is test_outbound_request_store_ordering.cpp and the property test
test_outbound_ordering_property.cpp.

  1. `kOrderingBlockingStatesSql` is the one live spelling of the blocking states. It is defined
     once in outbound_request_store.hpp as `'pending','sending','retry_wait','needs_resolution',
     'dead'`; the only other string literal of an outbound_* file that lists those five states is
     migration 5's frozen copy, `kFrozenOrderingBlockingStatesSqlV5`, in outbound_request_store.cpp;
     the claim (`claim_next`) and the read of `blocked_by` (`get`) use the constant by name.
  2. The claim's inner SELECT holds the ordering predicate: `r.ordering_key IS NULL OR NOT EXISTS`
     over the same connection, submitter and ordering key, an earlier position
     (`h.ordering_seq < r.ordering_seq`, strictly) and a state in the blocking list, between the
     inner `SELECT r.id` and its `ORDER BY`.
  3. The prune expression does not let a keyed `dead` request through: `kPrunableAtSql` and
     `kPayloadDroppableAtSql` list the four ended states that never hold a key, and name `dead`
     once, only as `(state = 'dead' AND ordering_key IS NULL)`. The frozen copies migrations 3 and 4
     applied are unchanged byte for byte. Migrations 3, 4 and 5 each build from their own frozen
     copies only and name no live constant (`kPrunableAtSql`, `kPayloadDroppableAtSql`,
     `kOrderingBlockingStatesSql`, `kCountsTowardCapSql`), and each of migration 5's four frozen
     copies equals its live constant byte for byte today.
  4. No audit detail or log line formats the ordering key's value: in the arguments of a log call
     (`spdlog::`), an audit write or a format call, the name `ordering_key` appears only as a
     condition (`? :`) or as `.has_value()`.

  5. The ordering sequence is created with `CACHE 1` in migration 5, and `schema_sound` probes that
     the sequence's `seqcache` is 1: a later position is a later commit only while the sequence
     hands out one number at a time.

  6. The keyed position is never a bare `nextval`: the enqueue's insert takes `GREATEST(nextval(
     'outbound_request_store.request_ordering_seq'), (SELECT COALESCE(max(ordering_seq), 0) + 1
     FROM outbound_request_store.request))`, and that is the only `nextval` in `enqueue`, so a
     sequence left behind the stored positions while the server serves cannot hand out a position
     at or below a stored one.

Each check has a planted-bad case in the self-test, which mutates synthetic in-memory copies of
the real files only; the real-tree test runs the live checks over the tree this file sits in. The
mutation suite is tests/unit/server/mutants/outbound_ordering_mutants.py, which imports this file
to judge its lexical mutants.
"""
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
STORE_HPP = SRC + "outbound_request_store.hpp"
STORE_CPP = SRC + "outbound_request_store.cpp"
MCP_CPP = SRC + "mcp_tools_outbound.cpp"
RETENTION_GATE = "tests/test_outbound_retention_lexical.py"

BLOCKING_CONST = "kOrderingBlockingStatesSql"
BLOCKING_STATES = {"pending", "sending", "retry_wait", "needs_resolution", "dead"}
PRUNABLE = "kPrunableAtSql"
DROPPABLE = "kPayloadDroppableAtSql"
FROZEN_V3 = "kFrozenPrunableAtSqlV3"
FROZEN_V4 = "kFrozenPayloadDroppableAtSqlV4"
COUNTS_CONST = "kCountsTowardCapSql"
FROZEN_V5 = ("kFrozenPrunableAtSqlV5", "kFrozenPayloadDroppableAtSqlV5",
             "kFrozenOrderingBlockingStatesSqlV5", "kFrozenCountsTowardCapSqlV5")
# Migration 5's frozen copy of each live constant it was built from, and the file that defines it.
V5_PAIRS = (("kFrozenPrunableAtSqlV5", PRUNABLE), ("kFrozenPayloadDroppableAtSqlV5", DROPPABLE),
            ("kFrozenOrderingBlockingStatesSqlV5", BLOCKING_CONST),
            ("kFrozenCountsTowardCapSqlV5", COUNTS_CONST))
LIVE_CONSTS = (PRUNABLE, DROPPABLE, BLOCKING_CONST, COUNTS_CONST)
# The four ended states a request can be pruned or dropped in whatever its ordering key.
UNKEYED_ENDED = {"delivered", "cancelled", "expired", "abandoned"}
DEAD_UNKEYED = r"\(\s*state\s*=\s*'dead'\s+AND\s+ordering_key\s+IS\s+NULL\s*\)"
# The texts migrations 3 and 4 applied, byte for byte: `dead` was an ended state whatever the key.
CANON_V3 = (
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
CANON_V4 = (
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
# Names that take a log line or an audit detail in the outbound files.
KEY_NAMES = {"ordering_key"}


def _load_retention_gate(root=ROOT):
    spec = importlib.util.spec_from_file_location("outbound_retention_gate_for_ordering",
                                                  pathlib.Path(root) / RETENTION_GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load_retention_gate()
tokenize, base, match_close, str_groups, const_defs, Values = (
    G.tokenize, G.base, G.match_close, G.str_groups, G.const_defs, G.Values)


def nospace(s):
    return re.sub(r"\s+", "", s)


def is_scanned(rel):
    name = rel.rsplit("/", 1)[-1]
    return rel.startswith(SRC) and (
        (name.startswith("outbound_") and name.endswith((".hpp", ".cpp"))) or rel == MCP_CPP)


def method_body(toks, qualified):
    """(open, close) token indices of the brace body of the definition of `qualified`
    (`Class::name`, spelled whole), or None. A call is not a definition: it has no class name."""
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == qualified and i + 1 < len(toks) and toks[i + 1].text == "(":
            j = match_close(toks, i + 1) + 1
            while j < len(toks) and toks[j].text not in ("{", ";"):
                j += 1
            if j < len(toks) and toks[j].text == "{":
                return j, match_close(toks, j)
    return None


def body_text(toks, body):
    """The string literals of a body joined, with the blocking constant put in as `<BLOCKING>`."""
    parts = []
    for t in toks[body[0]:body[1]]:
        if t.kind == "str":
            parts.append(t.text)
        elif t.kind == "id" and base(t.text) == BLOCKING_CONST:
            parts.append("<BLOCKING>")
    return "".join(parts)


def uses_name(toks, body, name):
    return any(t.kind == "id" and base(t.text) == name for t in toks[body[0]:body[1]])


def quoted_set(text):
    return set(re.findall(r"'([a-z_]+)'", text))


# --- check 1: one spelling of the blocking states ------------------------------------------------
def blocking_spellings(files):
    """[(file, text)] of every string literal run in a scanned file that lists exactly the five
    blocking states, as an `IN (...)` list or as a bare list."""
    found = []
    for rel in sorted(files):
        if not is_scanned(rel):
            continue
        for _, text in str_groups(tokenize(files[rel])):
            lists = re.findall(r"\bIN\s*\(([^)]*)\)", text)
            if not lists and re.fullmatch(r"[\s,'a-z_]+", text):
                lists = [text]
            found += [(rel, lst) for lst in lists if quoted_set(lst) == BLOCKING_STATES
                      and len(re.findall(r"'[a-z_]+'", lst)) == len(BLOCKING_STATES)]
    return found


def check1(files):
    probs = []
    hpp = tokenize(files[STORE_HPP])
    defs, _ = const_defs(hpp)
    text = Values(defs).string_of(defs.get(BLOCKING_CONST, []))
    if text is None:
        probs.append(f"{STORE_HPP}: no {BLOCKING_CONST} string constant")
    elif nospace(text) != "'pending','sending','retry_wait','needs_resolution','dead'":
        probs.append(f"{STORE_HPP}: {BLOCKING_CONST} is not the five blocking states "
                     "'pending','sending','retry_wait','needs_resolution','dead'")
    spellings = blocking_spellings(files)
    if sorted(rel for rel, _ in spellings) != sorted([STORE_HPP, STORE_CPP]):
        where = ", ".join(rel for rel, _ in spellings) or "nowhere"
        probs.append(f"the blocking states are spelled {len(spellings)} time(s) ({where}); the one "
                     f"live spelling is {BLOCKING_CONST} in {STORE_HPP}, and the only other is "
                     f"migration 5's frozen copy {FROZEN_V5[2]} in {STORE_CPP}")
    cpp = tokenize(files[STORE_CPP])
    for qualified, label in (("OutboundRequestStore::claim_next", "the claim"),
                             ("OutboundRequestStore::get", "the read of blocked_by")):
        body = method_body(cpp, qualified)
        if body is None:
            probs.append(f"{STORE_CPP}: no {qualified}() definition")
        elif not uses_name(cpp, body, BLOCKING_CONST):
            probs.append(f"{STORE_CPP}: {label} ({qualified}) does not use {BLOCKING_CONST}")
    return probs


# --- check 2: the claim predicate -----------------------------------------------------------------
def check2(files):
    cpp = tokenize(files[STORE_CPP])
    body = method_body(cpp, "OutboundRequestStore::claim_next")
    if body is None:
        return [f"{STORE_CPP}: no OutboundRequestStore::claim_next() definition"]
    sql = nospace(body_text(cpp, body))
    start = sql.find("r.ordering_keyISNULLORNOTEXISTS(SELECT1FROM")
    inner = sql.find("SELECTr.idFROM")
    order = sql.find("ORDERBY", start if start >= 0 else 0)
    limit = sql.find("LIMIT1", start if start >= 0 else 0)
    if start < 0 or not 0 <= inner < start < order <= limit:
        return [f"{STORE_CPP}: the claim's inner SELECT has no `r.ordering_key IS NULL OR NOT "
                "EXISTS (SELECT 1 FROM ... h WHERE ...)` predicate between `SELECT r.id` and "
                "its ORDER BY"]
    predicate = sql[start:order]
    probs = []
    for needle, what in (
            ("h.connection_id=r.connection_id", "the same connection"),
            ("h.submitter=r.submitter", "the same submitter"),
            ("h.ordering_key=r.ordering_key", "the same ordering key"),
            ("h.stateIN(<BLOCKING>)", "a state in the blocking list")):
        if needle not in predicate:
            probs.append(f"{STORE_CPP}: the claim's ordering predicate does not require {what} "
                         f"(`{needle}`)")
    if not re.search(r"h\.ordering_seq<(?!=)r\.ordering_seq", predicate):
        probs.append(f"{STORE_CPP}: the claim's ordering predicate does not compare "
                     "`h.ordering_seq < r.ordering_seq` (strictly earlier)")
    return probs


# --- check 3: the prune expression and the frozen copies ------------------------------------------
def expression_problems(values, name):
    expr = values.string_of(values.defs.get(name, []))
    if expr is None:
        return [f"{STORE_HPP}: no {name} string constant"]
    probs = []
    m = re.search(r"\bstate\s+IN\s*\(([^)]*)\)", expr, re.I)
    listed = quoted_set(m.group(1)) if m else None
    if listed != UNKEYED_ENDED:
        probs.append(f"{STORE_HPP}: {name} must list exactly the four ended states "
                     f"{sorted(UNKEYED_ENDED)} in its state list; `dead` is not one of them")
    if len(re.findall(r"'dead'", expr)) != 1 or not re.search(DEAD_UNKEYED, expr, re.I):
        probs.append(f"{STORE_HPP}: {name} must name `dead` once, as (state = 'dead' AND "
                     "ordering_key IS NULL): a keyed dead request holds its key and is never "
                     "selected")
    return probs


def frozen_problems(values, rel, name, canon):
    text = values.string_of(values.defs.get(name, []))
    if text is None:
        return [f"{rel}: no {name} string constant"]
    if text != canon:
        return [f"{rel}: {name} is not the text migration applied, byte for byte; a frozen copy "
                "is never edited"]
    return []


def builds_from_frozen(toks, fn, frozen_names, live_names):
    body = method_body(toks, fn)
    if body is None:
        return [f"{STORE_CPP}: no {fn}() function"]
    probs = []
    for name in frozen_names:
        if not uses_name(toks, body, name):
            probs.append(f"{STORE_CPP}: {fn}() does not build from {name}")
    for name in live_names:
        if uses_name(toks, body, name):
            probs.append(f"{STORE_CPP}: {fn}() names the live {name}; a migration reads its own "
                         "frozen copy")
    return probs


def frozen_equals_live(hvalues, cvalues):
    """Each of migration 5's frozen copies (in the .cpp) equals the live constant (in the .hpp)
    byte for byte today. They are equal until a new migration recreates the index."""
    probs = []
    for frozen, live in V5_PAIRS:
        old = cvalues.string_of(cvalues.defs.get(frozen, []))
        new = hvalues.string_of(hvalues.defs.get(live, []))
        if old is None:
            probs.append(f"{STORE_CPP}: no {frozen} string constant")
        elif new is None:
            probs.append(f"{STORE_HPP}: no {live} string constant")
        elif old != new:
            probs.append(f"{STORE_CPP}: {frozen} is not equal to {live} byte for byte; the copy "
                         "is pinned to the constant until a new migration recreates the index")
    return probs


def check3(files):
    hpp = tokenize(files[STORE_HPP])
    hdefs, htypes = const_defs(hpp)
    hvalues = Values(hdefs, htypes)
    cpp = tokenize(files[STORE_CPP])
    cdefs, ctypes = const_defs(cpp)
    cvalues = Values(cdefs, ctypes)
    probs = expression_problems(hvalues, PRUNABLE) + expression_problems(hvalues, DROPPABLE)
    probs += frozen_problems(cvalues, STORE_CPP, FROZEN_V3, CANON_V3)
    probs += frozen_problems(cvalues, STORE_CPP, FROZEN_V4, CANON_V4)
    probs += builds_from_frozen(cpp, "migration_v3_sql", [FROZEN_V3], list(LIVE_CONSTS))
    probs += builds_from_frozen(cpp, "migration_v4_sql", [FROZEN_V4], list(LIVE_CONSTS))
    probs += builds_from_frozen(cpp, "migration_v5_sql", list(FROZEN_V5), list(LIVE_CONSTS))
    probs += frozen_equals_live(hvalues, cvalues)
    return probs


# --- check 4: the key's value is never formatted --------------------------------------------------
def is_sink(name):
    b = base(name).lower()
    return (name.startswith("spdlog::") or name in ("std::format", "fmt::format")
            or b in ("write", "format") or "audit" in b or "detail" in b)


def check4(files):
    probs = []
    for rel in sorted(files):
        if not is_scanned(rel) or not rel.endswith(".cpp"):
            continue
        toks = tokenize(files[rel])
        for i, t in enumerate(toks):
            if t.kind != "id" or not is_sink(t.text) or i + 1 >= len(toks) or toks[i + 1].text != "(":
                continue
            close = match_close(toks, i + 1)
            for j in range(i + 2, close):
                a = toks[j]
                if a.kind != "id" or base(a.text) not in KEY_NAMES:
                    continue
                nxt = toks[j + 1].text if j + 1 < len(toks) else ""
                nxt2 = toks[j + 2].text if j + 2 < len(toks) else ""
                if nxt == "?" or (nxt == "." and nxt2 == "has_value"):
                    continue
                probs.append(f"{rel}: `{a.text}` is an argument of {t.text}(...): the ordering key's "
                             "value must not reach a log line or an audit detail")
    return probs


# --- check 5: the sequence hands out one number at a time ------------------------------------------
def check5(files):
    toks = tokenize(files[STORE_CPP])
    probs = []
    for fn, want, what in (
            ("migration_v5_sql", "CREATESEQUENCErequest_ordering_seqCACHE1;",
             "creates the ordering sequence with CACHE 1"),
            ("schema_sound", "s.seqcache=1", "probes that the ordering sequence's seqcache is 1")):
        body = method_body(toks, fn)
        if body is None:
            probs.append(f"{STORE_CPP}: no {fn}() function")
            continue
        text = nospace("".join(t.text for t in toks[body[0]:body[1]] if t.kind == "str"))
        if want not in text:
            probs.append(f"{STORE_CPP}: {fn}() no longer {what}")
    return probs


# --- check 6: the keyed position is guarded by the highest stored one ------------------------------
GUARDED_POSITION = ("GREATEST(nextval('outbound_request_store.request_ordering_seq'),"
                    "(SELECTCOALESCE(max(ordering_seq),0)+1FROMoutbound_request_store.request))")


def check6(files):
    toks = tokenize(files[STORE_CPP])
    body = method_body(toks, "OutboundRequestStore::enqueue")
    if body is None:
        return [f"{STORE_CPP}: no OutboundRequestStore::enqueue() function"]
    text = nospace("".join(t.text for t in toks[body[0]:body[1]] if t.kind == "str"))
    probs = []
    if GUARDED_POSITION not in text:
        probs.append(f"{STORE_CPP}: enqueue() no longer takes the keyed position as GREATEST of the "
                     "sequence's next number and one more than the highest stored position")
    if text.count("nextval(") != 1:
        probs.append(f"{STORE_CPP}: enqueue() names nextval( {text.count('nextval(')} time(s): the "
                     "keyed position takes the sequence only inside the guard, once")
    return probs


def problems(files):
    out = []
    for check in (check1, check2, check3, check4, check5, check6):
        out += check(files)
    return out


def read_real(root=ROOT):
    root = pathlib.Path(root)
    rels = sorted(str(p.relative_to(root)) for p in (root / SRC).glob("*")
                  if is_scanned(str(p.relative_to(root))))
    for rel in (STORE_HPP, STORE_CPP, MCP_CPP):
        if rel not in rels:
            rels.append(rel)
    return {rel: (root / rel).read_text(encoding="utf-8", errors="replace") for rel in rels}


class RealTree(unittest.TestCase):
    def test_the_tree_passes(self):
        probs = problems(read_real())
        self.assertEqual(probs, [], "\n".join(probs))

    def test_the_files_the_gate_reads_exist(self):
        for rel in (STORE_HPP, STORE_CPP, MCP_CPP, RETENTION_GATE,
                    SRC + "outbound_enqueue_service.cpp"):
            self.assertTrue((ROOT / rel).is_file(), f"{rel} is missing")

    def test_the_gate_reads_real_things(self):
        files = read_real()
        self.assertEqual(sorted(rel for rel, _ in blocking_spellings(files)), [STORE_CPP, STORE_HPP])
        cpp = tokenize(files[STORE_CPP])
        for fn in ("OutboundRequestStore::claim_next", "OutboundRequestStore::get",
                   "migration_v3_sql", "migration_v4_sql", "migration_v5_sql"):
            self.assertIsNotNone(method_body(cpp, fn), fn)
        # The scan of check 4 reaches the audit write that names the key only as a condition.
        enq = tokenize(files[SRC + "outbound_enqueue_service.cpp"])
        self.assertTrue(any(t.kind == "id" and t.text == "ordering_key" for t in enq))
        self.assertTrue(any(is_sink(t.text) for t in enq if t.kind == "id"))


def replace_after(text, anchor, old, new):
    """`text` with the first `old` after the first `anchor` replaced by `new`."""
    at = text.index(anchor)
    pos = text.index(old, at)
    return text[:pos] + new + text[pos + len(old):]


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
    def test_a_second_spelling_of_the_blocking_states_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t.replace(
            "constexpr std::string_view kFrozenPrunableAtSqlV3 =",
            "constexpr std::string_view kOther = \"state IN ('pending','sending','retry_wait',"
            "'needs_resolution','dead')\";\nconstexpr std::string_view kFrozenPrunableAtSqlV3 =",
            1))
        self.flagged(got, "spelled 3 time(s)")
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "kFrozenOrderingBlockingStatesSqlV5 =", "\"'pending','sending','retry_wait',"
            "'needs_resolution','dead'\"", "\"'pending'\""))
        self.flagged(got, "spelled 1 time(s)")

    def test_a_changed_blocking_list_is_flagged(self):
        for old, new in (("'needs_resolution','dead'\";", "'needs_resolution'\";"),
                         ("'pending','sending','retry_wait'", "'pending','sending'")):
            got = self.mutate(STORE_HPP, lambda t, o=old, n=new: replace_after(
                t, "kOrderingBlockingStatesSql =", o, n))
            self.flagged(got, "five blocking states")

    def test_the_claim_not_using_the_constant_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::claim_next(", "std::string{kOrderingBlockingStatesSql}",
            "std::string{\"'pending','sending'\"}"))
        self.flagged(got, "the claim (OutboundRequestStore::claim_next) does not use")

    def test_the_blocked_by_read_not_using_the_constant_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::get(", "std::string{kOrderingBlockingStatesSql}",
            "std::string{\"'pending'\"}"))
        self.flagged(got, "the read of blocked_by")

    def test_migration_five_not_building_from_its_frozen_copies_is_flagged(self):
        for frozen, old in (("kFrozenOrderingBlockingStatesSqlV5",
                             "sql += kFrozenOrderingBlockingStatesSqlV5;"),
                            ("kFrozenCountsTowardCapSqlV5", "sql += kFrozenCountsTowardCapSqlV5;")):
            got = self.mutate(STORE_CPP, lambda t, o=old: replace_after(
                t, "std::string migration_v5_sql()", o, "sql += \"'pending'\";"))
            self.flagged(got, f"migration_v5_sql() does not build from {frozen}")

    def test_migration_five_reading_a_live_constant_is_flagged(self):
        for live, old, new in (
                (BLOCKING_CONST, "sql += kFrozenOrderingBlockingStatesSqlV5;",
                 "sql += kOrderingBlockingStatesSql;"),
                (COUNTS_CONST, "sql += kFrozenCountsTowardCapSqlV5;",
                 "sql += kCountsTowardCapSql;")):
            got = self.mutate(STORE_CPP, lambda t, o=old, n=new: replace_after(
                t, "std::string migration_v5_sql()", o, n))
            self.flagged(got, f"migration_v5_sql() names the live {live}")

    def test_migration_three_or_four_reading_a_live_constant_is_flagged(self):
        for fn, live in (("migration_v3_sql", BLOCKING_CONST), ("migration_v4_sql", COUNTS_CONST)):
            got = self.mutate(STORE_CPP, lambda t, f=fn, n=live: replace_after(
                t, "std::string " + f + "()", "std::string sql;", "std::string sql{" + n + "};"))
            self.flagged(got, f"{fn}() names the live {live}")

    def test_a_frozen_copy_that_drifted_from_its_constant_is_flagged(self):
        # The constant changed and the copy did not (the case a later edit makes).
        got = self.mutate(STORE_HPP, lambda t: replace_after(
            t, "kCountsTowardCapSql =", "ordering_key IS NOT NULL", "ordering_key IS NULL"))
        self.flagged(got, "kFrozenCountsTowardCapSqlV5 is not equal to kCountsTowardCapSql")
        # The copy changed and the constant did not.
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "kFrozenCountsTowardCapSqlV5 =", "ordering_key IS NOT NULL", "ordering_key IS NULL"))
        self.flagged(got, "kFrozenCountsTowardCapSqlV5 is not equal to kCountsTowardCapSql")
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "kFrozenOrderingBlockingStatesSqlV5 =", "'needs_resolution','dead'",
            "'needs_resolution'"))
        self.flagged(got, "kFrozenOrderingBlockingStatesSqlV5 is not equal to "
                          "kOrderingBlockingStatesSql")
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "kFrozenPrunableAtSqlV5 =", "AND NOT audit_owed", "AND audit_owed"))
        self.flagged(got, "kFrozenPrunableAtSqlV5 is not equal to kPrunableAtSql")

    # check 5
    def test_a_cached_ordering_sequence_is_flagged(self):
        for old, new in (("CREATE SEQUENCE request_ordering_seq CACHE 1;",
                          "CREATE SEQUENCE request_ordering_seq;"),
                         ("CREATE SEQUENCE request_ordering_seq CACHE 1;",
                          "CREATE SEQUENCE request_ordering_seq CACHE 20;")):
            got = self.mutate(STORE_CPP, lambda t, o=old, n=new: t.replace(o, n, 1))
            self.flagged(got, "migration_v5_sql() no longer creates the ordering sequence")

    # check 6
    def test_a_bare_nextval_position_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t.replace(
            '"(SELECT COALESCE(max(ordering_seq), 0) + 1 FROM outbound_request_store.request)) "',
            '"0) "', 1))
        self.flagged(got, "enqueue() no longer takes the keyed position as GREATEST")
        got = self.mutate(STORE_CPP, lambda t: t.replace(
            '"GREATEST(nextval(\'outbound_request_store.request_ordering_seq\'), "',
            '"(nextval(\'outbound_request_store.request_ordering_seq\'), "', 1))
        self.flagged(got, "enqueue() no longer takes the keyed position as GREATEST")

    def test_a_second_nextval_in_enqueue_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t.replace(
            "CASE WHEN ordering_seq IS NULL THEN NULL ELSE ",
            "CASE WHEN ordering_seq IS NULL THEN NULL ELSE nextval('x') + ", 1))
        self.flagged(got, "names nextval(")

    def test_a_schema_check_without_the_cache_probe_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t.replace("s.seqcache = 1", "s.seqcache > 0", 1))
        self.flagged(got, "schema_sound() no longer probes")

    def test_a_spelling_only_in_a_comment_is_not_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t.replace(
            "constexpr std::string_view kFrozenPrunableAtSqlV3 =",
            "// the list is 'pending','sending','retry_wait','needs_resolution','dead'\n"
            "constexpr std::string_view kFrozenPrunableAtSqlV3 =", 1))
        self.assertEqual(got, [])

    # check 2
    def test_a_missing_ordering_predicate_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::claim_next(", "r.ordering_key IS NULL OR NOT EXISTS",
            "r.ordering_key IS NULL OR EXISTS"))
        self.flagged(got, "no `r.ordering_key IS NULL OR NOT EXISTS")

    def test_a_non_strict_position_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::claim_next(", "h.ordering_seq < r.ordering_seq",
            "h.ordering_seq <= r.ordering_seq"))
        self.flagged(got, "strictly earlier")

    def test_a_scope_without_the_submitter_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::claim_next(", "h.submitter = r.submitter AND ", ""))
        self.flagged(got, "the same submitter")

    def test_a_scope_without_the_connection_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "OutboundRequestStore::claim_next(", "h.connection_id = r.connection_id AND ", ""))
        self.flagged(got, "the same connection")

    # check 3
    def test_a_keyed_dead_request_let_through_the_prune_is_flagged(self):
        for const in (PRUNABLE, DROPPABLE):
            got = self.mutate(STORE_HPP, lambda t, c=const: replace_after(
                t, c + " =", "(state = 'dead' AND ordering_key IS NULL)",
                "(state = 'dead' AND ordering_key IS NOT NULL)"))
            self.flagged(got, "`dead` once")
            got = self.mutate(STORE_HPP, lambda t, c=const: replace_after(
                t, c + " =", "(state = 'dead' AND ordering_key IS NULL)", "state = 'dead'"))
            self.flagged(got, "`dead` once")

    def test_dead_in_the_state_list_is_flagged(self):
        for const in (PRUNABLE, DROPPABLE):
            got = self.mutate(STORE_HPP, lambda t, c=const: replace_after(
                t, c + " =", "('delivered','cancelled'", "('delivered','dead','cancelled'"))
            self.flagged(got, "four ended states")

    def test_a_changed_frozen_copy_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, FROZEN_V3 + " =", "('delivered','dead','cancelled'", "('delivered','cancelled'"))
        self.flagged(got, f"{FROZEN_V3} is not the text migration applied")
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, FROZEN_V4 + " =", "AND payload_dropped_at IS NULL", "AND payload_dropped_at IS NULL "
            "AND ordering_key IS NULL"))
        self.flagged(got, f"{FROZEN_V4} is not the text migration applied")

    def test_a_migration_built_from_the_live_constant_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, "std::string migration_v3_sql()", "const std::string prunable{kFrozenPrunableAtSqlV3};",
            "const std::string prunable{kPrunableAtSql};"))
        self.flagged(got, "migration_v3_sql() names the live kPrunableAtSql")
        self.flagged(got, "does not build from kFrozenPrunableAtSqlV3")

    # check 4
    def test_the_key_in_an_audit_detail_is_flagged(self):
        got = self.mutate(SRC + "outbound_enqueue_service.cpp", lambda t: t.replace(
            '" ordered=" + (request.ordering_key ? "true" : "false")',
            '" ordered=" + request.ordering_key.value_or("")', 1))
        self.flagged(got, "must not reach a log line or an audit detail")

    def test_the_key_in_a_log_line_is_flagged(self):
        got = self.mutate(SRC + "outbound_enqueue_service.cpp", lambda t: t.replace(
            'spdlog::warn("outbound_enqueue_service: the audit sink threw");',
            'spdlog::warn("outbound_enqueue_service: the audit sink threw for {}", '
            '*request.ordering_key);', 1))
        self.flagged(got, "must not reach a log line or an audit detail")

    def test_the_key_in_a_log_line_of_the_store_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t + '\nvoid f() { spdlog::error("{}", '
                                                    'req.ordering_key); }\n')
        self.flagged(got, "must not reach a log line")

    def test_the_key_as_a_condition_or_presence_is_not_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t + '\nvoid f() { spdlog::error("{} {}", '
                                                    'req.ordering_key ? 1 : 0, '
                                                    'req.ordering_key.has_value()); }\n')
        self.assertEqual(got, [])

    def test_the_key_in_a_comment_is_not_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: t + '\n// spdlog::error("{}", req.ordering_key);\n')
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
