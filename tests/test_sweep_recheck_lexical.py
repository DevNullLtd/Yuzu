#!/usr/bin/env python3
"""Pin: two capped sweeps repeat their selection condition in the OUTER statement (#11004).

`ResultSetStore::gc_sweep` (result_set_store.cpp) and
`ExecutionTracker::reconcile_stale_concurrency_claims` (execution_tracker.cpp) each pick up to a cap
of rows in a subselect and then change them in an outer DELETE or UPDATE. Under READ COMMITTED an
outer statement that had to wait for a row's lock re-checks only its OWN WHERE clause on the new row
version, not the subselect's. Without the repeated condition a set that was pinned or used, or a
claim that was renewed or released normally, while the statement waited can be deleted or
overwritten anyway. The repeat is written `AND (<condition>) IS TRUE` so it stays a row filter and
is never turned into an index condition on the outer scan.

This gate pins, on code with comments removed and adjacent string literals joined:

  A. each function holds exactly ONE statement of the named shape;
  B. that statement carries the repeated condition AFTER its subselect has closed (in the outer
     WHERE), as a parenthesised AND of exactly the conjuncts listed in TARGETS, followed by
     `IS TRUE`;
  C. the subselect's own WHERE (from its WHERE up to its LIMIT, ORDER BY or closing parenthesis,
     whichever comes first) is an AND of exactly the same conjuncts, so a condition added to or
     removed from only one of the two is a finding.

Fails closed: a missing file, function or statement, or a subselect WHERE that cannot be
extracted, is a finding.

WHAT THIS DOES NOT PROVE (a lexical gate is not a SQL parser): a condition that is present but
wrong in a way the conjunct comparison still accepts, or a statement built at run time from pieces
this gate does not join, passes or is missed. The behavioural tests (the blocked-writer cases in
test_result_set_store.cpp and test_execution_tracker.cpp) are the real control where the planner
produces the defect. The claims cases in test_execution_tracker.cpp were seen to pass without the
repeat on PostgreSQL 18.4 (and to fail without it on 16.10), which is why this source check
exists; the result-set case in test_result_set_store.cpp was seen to fail without the repeat on
both versions.

Usage: python3 -I tests/test_sweep_recheck_lexical.py
Self-test: python3 -I tests/test_sweep_recheck_lexical.py --selftest
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC = "server/core/src/"

# key -> (file, function header regex, statement prefix, expected conjuncts of the repeat)
TARGETS = {
    "result_set_gc": (
        SRC + "result_set_store.cpp",
        r"int\s+ResultSetStore::gc_sweep\s*\(\s*\)\s*\{",
        "DELETE FROM result_set_store.result_sets",
        frozenset({"pinned = false", "ttl_at < $1::bigint"}),
    ),
    "stale_claims": (
        SRC + "execution_tracker.cpp",
        r"int\s+ExecutionTracker::reconcile_stale_concurrency_claims\s*\(\s*int64_t\s+now\s*\)\s*\{",
        "UPDATE execution_tracker.concurrency_claims SET released_at",
        frozenset({"released_at is null", "expires_at < $1"}),
    ),
}


def squash(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


def function_text(text: str, header: str):
    """The function from its header to the next line that starts with a closing brace."""
    hits = list(re.finditer(header, text))
    if len(hits) != 1:
        return None
    rest = text[hits[0].start():]
    end = re.search(r"^\}", rest, re.M)
    return rest if end is None else rest[:end.end()]


def statements(func: str, prefix: str):
    """Every string literal in the function that begins with `prefix`. After lexing, a joined
    literal run is one `"..."` token and the SQL under test holds no quote character, so the next
    quote ends it."""
    out = []
    for m in re.finditer(r'"' + re.escape(prefix), func):
        end = func.find('"', m.start() + 1)
        out.append(squash(func[m.start() + 1:end] if end > 0 else func[m.start() + 1:]))
    return out


def subselect_span(sql: str):
    """(index just after the `(` of the `IN (` subselect, index just past the parenthesis that
    closes it), or None."""
    m = re.search(r"\bIN\s*\(", sql)
    if not m:
        return None
    depth = 0
    for j in range(m.end() - 1, len(sql)):
        if sql[j] == "(":
            depth += 1
        elif sql[j] == ")":
            depth -= 1
            if depth == 0:
                return m.end(), j + 1
    return None


def subselect_conjuncts(inner: str):
    """The AND-separated conjuncts of the subselect's WHERE, up to its LIMIT or ORDER BY or the end
    of its text; None if it has no WHERE."""
    m = re.search(r"\bWHERE\b(.*?)(?=\bLIMIT\b|\bORDER\s+BY\b|$)", inner, re.I | re.S)
    if not m or not squash(m.group(1)):
        return None
    return frozenset(squash(c).lower() for c in re.split(r"\bAND\b", m.group(1), flags=re.I))


def check_target(key, files):
    rel, header, prefix, expected = TARGETS[key]
    if rel not in files:
        return ["%s: %s not found" % (key, rel)]
    func = function_text(lexh.lex(files[rel], keep_strings=True), header)
    if func is None:
        return ["%s: could not find exactly one definition of the function in %s" % (key, rel)]
    found = statements(func, prefix)
    if len(found) != 1:
        return ["%s: expected exactly one statement starting with %r, found %d"
                % (key, prefix, len(found))]
    sql = found[0]
    span = subselect_span(sql)
    if span is None:
        return ["%s: the statement has no closed `IN (` subselect" % key]
    tail = sql[span[1]:]
    m = re.search(r"\bAND\s*\(([^()]*)\)\s*IS\s+TRUE\b", tail, re.I)
    if not m:
        return ["%s: the outer statement does not repeat the condition as `AND (...) IS TRUE` "
                "after the subselect closes" % key]
    got = frozenset(squash(c).lower() for c in re.split(r"\bAND\b", m.group(1), flags=re.I))
    want = frozenset(c.lower() for c in expected)
    if got != want:
        return ["%s: the repeated condition's conjuncts are %s, expected %s"
                % (key, sorted(got), sorted(want))]
    inner = subselect_conjuncts(sql[span[0]:span[1] - 1])
    if inner is None:
        return ["%s: could not extract the WHERE of the subselect" % key]
    if inner != want:
        return ["%s: the subselect's WHERE conjuncts are %s, expected %s"
                % (key, sorted(inner), sorted(want))]
    return []


def check(files):
    fails = []
    for key in TARGETS:
        fails += check_target(key, files)
    return fails


def load():
    return {rel: (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for rel in {t[0] for t in TARGETS.values()} if (ROOT / rel).is_file()}


def selftest():
    """Mutate the real sources in memory; every mutation must make `check` fail."""
    base = load()
    got = check(base)
    if got:
        print("baseline is not clean:\n" + "\n".join(got))
        return 1
    failures = []
    count = 0

    def mutate(label, rel, *pairs, expect=None):
        """`expect`, when given, must appear in a finding: the mutation is caught by that check."""
        nonlocal count
        count += 1
        text = base[rel]
        for old, new in pairs:
            if text.count(old) != 1:
                failures.append("selftest cannot find exactly one %r for %s" % (old, label))
                return
            text = text.replace(old, new)
        files = dict(base)
        files[rel] = text
        found = check(files)
        if not found:
            failures.append("mutation not caught: " + label)
        elif expect and not any(expect in f for f in found):
            failures.append("mutation not caught by the expected check (%r): %s: %s"
                            % (expect, label, found))

    # result_set_store.cpp
    rs = SRC + "result_set_store.cpp"
    rs_repeat = '"AND (pinned = false AND ttl_at < $1::bigint) IS TRUE RETURNING id"'
    rs_sub = '"WHERE pinned = false AND ttl_at < $1::bigint "'
    mutate("result_set: repeat removed", rs, (rs_repeat, '"RETURNING id"'))
    mutate("result_set: pinned conjunct removed", rs,
           (rs_repeat, '"AND (ttl_at < $1::bigint) IS TRUE RETURNING id"'))
    mutate("result_set: ttl conjunct removed", rs,
           (rs_repeat, '"AND (pinned = false) IS TRUE RETURNING id"'))
    mutate("result_set: IS TRUE removed", rs,
           (rs_repeat, '"AND (pinned = false AND ttl_at < $1::bigint) RETURNING id"'))
    mutate("result_set: repeat moved inside the subselect", rs,
           (rs_repeat, '"RETURNING id"'),
           (rs_sub, '"WHERE pinned = false AND ttl_at < $1::bigint '
                    'AND (pinned = false AND ttl_at < $1::bigint) IS TRUE "'))
    mutate("result_set: condition added to the subselect only", rs,
           (rs_sub, '"WHERE pinned = false AND ttl_at < $1::bigint AND id > 0 "'),
           expect="subselect's WHERE conjuncts")
    mutate("result_set: condition removed from the subselect only", rs,
           (rs_sub, '"WHERE pinned = false "'), expect="subselect's WHERE conjuncts")
    mutate("result_set: repeat only in a comment", rs,
           (rs_repeat, '"RETURNING id" /* AND (pinned = false AND ttl_at < $1::bigint) IS TRUE */'))
    mutate("result_set: a second statement", rs,
           ("int ResultSetStore::gc_sweep() {",
            'int ResultSetStore::gc_sweep() { auto q = "DELETE FROM result_set_store.result_sets '
            'WHERE id IN (SELECT 1)";'))
    mutate("result_set: function renamed", rs,
           ("int ResultSetStore::gc_sweep() {", "int ResultSetStore::gc_sweep_renamed() {"))

    # execution_tracker.cpp
    et = SRC + "execution_tracker.cpp"
    et_repeat = '"AND (released_at IS NULL AND expires_at < $1) IS TRUE "'
    et_sub = '"  WHERE released_at IS NULL AND expires_at < $1 LIMIT $2::integer) "'
    mutate("tracker: repeat removed", et, (et_repeat, '""'))
    mutate("tracker: released_at conjunct removed", et,
           (et_repeat, '"AND (expires_at < $1) IS TRUE "'))
    mutate("tracker: expires_at conjunct removed", et,
           (et_repeat, '"AND (released_at IS NULL) IS TRUE "'))
    mutate("tracker: IS TRUE removed", et,
           (et_repeat, '"AND (released_at IS NULL AND expires_at < $1) "'))
    mutate("tracker: repeat moved inside the subselect", et,
           (et_repeat, '""'),
           (et_sub, '"  WHERE released_at IS NULL AND expires_at < $1 AND (released_at IS NULL '
                    'AND expires_at < $1) IS TRUE LIMIT $2::integer) "'))
    mutate("tracker: condition added to the subselect only", et,
           (et_sub, '"  WHERE released_at IS NULL AND expires_at < $1 AND expires_at > 0 '
                    'LIMIT $2::integer) "'),
           expect="subselect's WHERE conjuncts")
    mutate("tracker: condition removed from the subselect only", et,
           (et_sub, '"  WHERE released_at IS NULL LIMIT $2::integer) "'),
           expect="subselect's WHERE conjuncts")
    mutate("tracker: repeat only in a comment", et,
           (et_repeat, '"" /* AND (released_at IS NULL AND expires_at < $1) IS TRUE */'))
    mutate("tracker: a second statement", et,
           ("int ExecutionTracker::reconcile_stale_concurrency_claims(int64_t now) {",
            "int ExecutionTracker::reconcile_stale_concurrency_claims(int64_t now) { "
            'auto q = "UPDATE execution_tracker.concurrency_claims SET released_at=1";'))
    mutate("tracker: function renamed", et,
           ("int ExecutionTracker::reconcile_stale_concurrency_claims(int64_t now) {",
            "int ExecutionTracker::reconcile_stale_concurrency_claims_x(int64_t now) {"))

    # a missing file is a finding
    count += 1
    if not check({k: v for k, v in base.items() if k != rs}):
        failures.append("mutation not caught: result_set_store.cpp missing")

    if failures:
        print("\n".join(failures))
        return 1
    print("OK: %d mutations caught" % count)
    return 0


def main():
    if "--selftest" in sys.argv:
        return selftest()
    fails = check(load())
    if fails:
        print("\n".join("FAIL: " + f for f in fails))
        return 1
    print("OK: the result-set sweep and the stale-claim release repeat their condition in the "
          "outer statement")
    return 0


if __name__ == "__main__":
    sys.exit(main())
