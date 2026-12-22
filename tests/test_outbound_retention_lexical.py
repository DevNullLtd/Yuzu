#!/usr/bin/env python3
"""PR 1.10 lexical gate: the outbound request retention (row prune, dedup tombstone, clock guard).

What it reads: server/core/src/outbound_request_retention.{hpp,cpp} (the two guarded passes),
outbound_request_store.{hpp,cpp} (the prune expression, the migration, the key lookup) and
server.cpp (the background job). Comments are dropped and string literals are kept: every check
below runs on tokens, so a comment satisfies nothing and trips nothing. A source scan: it says
nothing about what runs; the behavioural proof is test_outbound_request_retention.cpp and the
store tests.

  1. No hand-written delete. No string literal in a server/core/src/outbound_* file holds
     `DELETE FROM` or `TRUNCATE` of the `request`, `attempt` or `dedup_tombstone` table: every row
     leaves through the two statements the shared helper (pg::run_clock_guarded_prune) builds, plus
     the foreign key's cascade and the row trigger.
  2. The two call sites. outbound_request_retention.cpp builds exactly two ClockGuardedPruneSpec
     initialisers (the request pass and the tombstone pass), by designated initialisers, and:
     the window and the cap are the named constants (kRowRetentionMs / kRowPruneCapPerPass and
     kTombstoneRetentionMs / kTombstonePruneCapPerPass) with their decided values; the missing
     anchor policy is Decline on both; the two passes have six distinct retention_meta keys and two
     distinct advisory-lock keys, neither the enqueue nor the claim lock; the step floor and the
     implausibility bound are one day, never the window; the minimum plausible reading is
     2000-01-01; the reading is Postgres `now()` in SQL; neither pass sets an optional hook, a
     cutoff alignment or a lock wait (the trigger replaces the hook); the file calls the helper;
     kPruneDrainPasses is 12; and no file of the retention or the store names a process clock.
  3. The one expression. kPrunableAtSql (outbound_request_store.hpp) lists exactly the five
     terminal states and both audit flags, equals the pinned text below, and is the text of both
     halves of the `CREATE INDEX request_prune_idx` statement of migration 3 (which names the
     constant, not a second copy). Changing it (the ordered-delivery PR must, to keep a blocking
     `dead` head) means changing this gate on purpose.
  4. `static_assert(kTombstoneRetention... >= kMaxDedupWindow)` is present, so a later raise of the
     pack format's receiver dedup limit forces a change here.
  5. server.cpp calls the two passes only inside the preflight thread's lambda, under
     `YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune")`, behind a
     `stop_requested_` check; no other file under server/core/src calls them; and the instance is
     reset after the preflight thread is joined and before the request store.
  6. The key lookup that answers from the tombstone is ONE statement: no string literal reads
     dedup_tombstone without also reading `request` and holding `UNION ALL`, and one does. Two
     statements would let a prune that commits between them hide the key.

The self-test mutates synthetic in-memory inputs only (it needs no real tree); the real-tree test
runs the live checks over the tree this file sits in. The mutation suite
(tests/unit/server/mutants/outbound_retention_mutants.py) imports the token helpers below.
"""
import collections
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
RETENTION_HPP = SRC + "outbound_request_retention.hpp"
RETENTION_CPP = SRC + "outbound_request_retention.cpp"
STORE_HPP = SRC + "outbound_request_store.hpp"
STORE_CPP = SRC + "outbound_request_store.cpp"
SERVER_CPP = SRC + "server.cpp"
RETENTION_FILES = (RETENTION_HPP, RETENTION_CPP)

JOB_NAME = "outbound_request_store.run_retention_prune"
PASS_NAMES = ("run_request_pass", "run_tombstone_pass")
OUTBOUND_TABLES = ("request", "attempt", "dedup_tombstone")
MIGRATION_FN = "migration_v3_sql"
PRUNABLE = "kPrunableAtSql"

DAY_MS = 86_400_000
WINDOW_MS = 30 * DAY_MS
MIN_PLAUSIBLE_MS = 946_684_800_000  # 2000-01-01T00:00:00Z
DRAIN_PASSES = 12
TERMINAL_STATES = {"delivered", "dead", "cancelled", "expired", "abandoned"}
# The pinned text of kPrunableAtSql (whitespace is ignored in the comparison).
CANON_EXPR = (
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
PROCESS_CLOCKS = {
    "system_clock", "steady_clock", "high_resolution_clock", "file_clock", "utc_clock",
    "clock_gettime", "gettimeofday", "localtime", "gmtime", "time_t", "ftime", "time",
}
CHRONO_MS = {"milliseconds": 1, "seconds": 1000, "minutes": 60_000, "hours": 3_600_000,
             "days": 86_400_000}

# What each pass must hold: the target, the timestamp, the named constants and the meta keys.
SPECS = {
    "outbound_request_store.request": dict(
        label="the request pass", ts=None, window="kRowRetentionMs",
        cap="kRowPruneCapPerPass", cap_value=1000, anchor="request_prune_anchor",
        settled="request_prune_settled", facts="request_prune_facts",
        lock="outbound_request_store:retention_request"),
    "outbound_request_store.dedup_tombstone": dict(
        label="the tombstone pass", ts="pruned_at_ms", window="kTombstoneRetentionMs",
        cap="kTombstonePruneCapPerPass", cap_value=5000, anchor="tombstone_prune_anchor",
        settled="tombstone_prune_settled", facts="tombstone_prune_facts",
        lock="outbound_request_store:retention_tombstone"),
}
META_TABLE = "outbound_request_store.retention_meta"
OTHER_LOCKS = ("outbound_request_store:enqueue", "outbound_request_store:claim")


# --- tokens ------------------------------------------------------------------------------------
Tok = collections.namedtuple("Tok", "kind text pos end")

_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)|(?P<cm>//[^\n]*|/\*.*?\*/)"
    r'|(?P<raw>(?:u8|[uUL])?R"(?P<d>[^()\\\s]{0,16})\((?P<rb>.*?)\)(?P=d)")'
    r'|(?P<str>(?:u8|[uUL])?"(?:[^"\\\n]|\\.)*")'
    r"|(?P<chr>(?:u8|[uUL])?'(?:[^'\\\n]|\\.)+')"
    r"|(?P<num>\d(?:\w|'(?=\w))*)"
    r"|(?P<id>[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)"
    r"|(?P<op>>=|<=|==|!=|->|&&|\|\||.)", re.S)
_ESC = {"n": "\n", "t": "\t"}
_OPEN = {"(", "[", "{"}
_CLOSE = {")", "]", "}"}


def tokenize(text):
    """Tokens of C++ `text` without whitespace and comments. Kinds: str (text = the unescaped
    contents, raw strings as written), chr, num, id (qualified names kept whole), op. `pos` and
    `end` are offsets in `text`. A digit separator belongs to its number."""
    out = []
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind in ("ws", "cm"):
            continue
        s = m.group()
        if kind == "raw":
            out.append(Tok("str", m.group("rb"), m.start(), m.end()))
        elif kind == "str":
            body = s[s.index('"') + 1:-1]
            body = re.sub(r"\\(.)", lambda e: _ESC.get(e.group(1), e.group(1)), body, flags=re.S)
            out.append(Tok("str", body, m.start(), m.end()))
        else:
            out.append(Tok(kind, s, m.start(), m.end()))
    return out


def match_close(toks, i):
    """Index of the token closing the bracket at toks[i] (len(toks) when unclosed)."""
    depth = 0
    for j in range(i, len(toks)):
        t = toks[j]
        if t.kind == "op":
            if t.text in _OPEN:
                depth += 1
            elif t.text in _CLOSE:
                depth -= 1
                if depth == 0:
                    return j
    return len(toks)


def enclosing_open(toks, i):
    """Index of the `{` that encloses toks[i], or None at file scope."""
    depth = 0
    for j in range(i - 1, -1, -1):
        t = toks[j]
        if t.kind == "op":
            if t.text == "}":
                depth += 1
            elif t.text == "{":
                if depth == 0:
                    return j
                depth -= 1
    return None


def base(name):
    return name.split("::")[-1]


def str_groups(toks):
    """Each run of adjacent string literals, as (first token index, joined text)."""
    out, run = [], None
    for i, t in enumerate(toks):
        if t.kind == "str":
            if run is None:
                run = [i, []]
            run[1].append(t.text)
        elif run is not None:
            out.append((run[0], "".join(run[1])))
            run = None
    if run is not None:
        out.append((run[0], "".join(run[1])))
    return out


def nospace(s):
    return re.sub(r"\s+", "", s)


# --- constants and values ----------------------------------------------------------------------
_INT_TYPES = {"int", "long", "int32_t", "int64_t", "uint32_t", "uint64_t", "size_t", "unsigned"}


def const_defs(toks):
    """({name: value tokens}, {name: declared type's last name}) for every `kName = value;`,
    `kName[] = value;` and `kName{value}`."""
    defs, types = {}, {}
    for i, t in enumerate(toks):
        if t.kind != "id" or "::" in t.text or not re.match(r"k[A-Z]", t.text):
            continue
        if i and toks[i - 1].text == ".":
            continue
        j = i + 1
        if j + 1 < len(toks) and toks[j].text == "[" and toks[j + 1].text == "]":
            j += 2
        if j >= len(toks):
            continue
        if toks[j].text == "=":
            end, depth = j + 1, 0
            while end < len(toks):
                x = toks[end]
                if x.kind == "op":
                    if x.text in _OPEN:
                        depth += 1
                    elif x.text in _CLOSE:
                        if depth == 0:
                            break
                        depth -= 1
                    elif x.text == ";" and depth == 0:
                        break
                end += 1
            value = toks[j + 1:end]
        elif toks[j].text == "{":
            value = toks[j + 1:match_close(toks, j)]
        else:
            continue
        if value and t.text not in defs:
            defs[t.text] = value
            types[t.text] = base(toks[i - 1].text) if i and toks[i - 1].kind == "id" else ""
    return defs, types


class Values:
    """Reads strings and integers out of token lists, following named constants. A std::chrono
    duration reads as its count of milliseconds, and `.count()` of a milliseconds constant is that
    count."""

    def __init__(self, defs, types=None):
        self.defs = defs
        self.types = types or {}
        self._busy = set()

    def string_of(self, toks):
        """The literals and string constants of `toks` joined, or None when there are none."""
        parts = []
        for t in toks:
            if t.kind == "str":
                parts.append(t.text)
            elif t.kind == "id" and base(t.text) in self.defs and base(t.text) not in self._busy:
                self._busy.add(base(t.text))
                try:
                    inner = self.string_of(self.defs[base(t.text)])
                finally:
                    self._busy.discard(base(t.text))
                if inner is not None:
                    parts.append(inner)
        return "".join(parts) if parts else None

    def int_of(self, toks):
        p = _IntParser(toks, self)
        v = p.expr()
        if p.i != len(toks):
            raise ValueError("trailing tokens in an integer expression")
        return v

    def named_int(self, name):
        if name in self._busy or name not in self.defs:
            raise ValueError(f"no integer constant {name}")
        self._busy.add(name)
        try:
            return self.int_of(self.defs[name])
        finally:
            self._busy.discard(name)


def _num(text):
    s = text.replace("'", "")
    s = re.sub(r"[uUlL]+$", "", s)
    try:
        return int(s, 0)
    except ValueError:
        return int(s, 10)


class _IntParser:
    def __init__(self, toks, values):
        self.toks, self.values, self.i = toks, values, 0

    def peek(self, k=0):
        return self.toks[self.i + k].text if self.i + k < len(self.toks) else None

    def take(self):
        if self.i >= len(self.toks):
            raise ValueError("expression ends early")
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, text):
        if self.take().text != text:
            raise ValueError(f"expected {text}")

    def expr(self):
        v = self.term()
        while self.peek() in ("+", "-"):
            v = v + self.term() if self.take().text == "+" else v - self.term()
        return v

    def term(self):
        v = self.unary()
        while self.peek() in ("*", "/"):
            if self.take().text == "*":
                v *= self.unary()
            else:
                v //= self.unary()
        return v

    def unary(self):
        if self.peek() == "-":
            self.take()
            return -self.unary()
        if self.peek() == "+":
            self.take()
        return self.primary()

    def primary(self):
        t = self.take()
        if t.kind == "num":
            return _num(t.text)
        if t.kind == "op" and t.text == "(":
            v = self.expr()
            self.expect(")")
            return v
        if t.kind == "id":
            b = base(t.text)
            if b == "static_cast":
                self.expect("<")
                depth = 1
                while depth:
                    x = self.take().text
                    depth += (x == "<") - (x == ">")
                self.expect("(")
                v = self.expr()
                self.expect(")")
                return v
            if (b in _INT_TYPES or b in CHRONO_MS) and self.peek() in ("(", "{"):
                close = ")" if self.take().text == "(" else "}"
                v = self.expr()
                self.expect(close)
                return v * CHRONO_MS.get(b, 1)
            v = self.values.named_int(b)
            if self.peek() == "." and self.peek(1) == "count" and self.peek(2) == "(":
                if self.values.types.get(b) != "milliseconds":
                    raise ValueError(f"{b}.count() is not a count of milliseconds")
                for _ in range(4):
                    self.take()
            return v
        raise ValueError(f"unexpected token {t.text!r}")


# --- the specs ---------------------------------------------------------------------------------
def spec_blocks(toks):
    """One dict per `ClockGuardedPruneSpec [name] [=] { ... }` initialiser: `fields` maps each
    designated field to its value tokens, `bad` lists initialisers that are not designated,
    `open` and `close` are the brace token indices."""
    blocks = []
    for i, t in enumerate(toks):
        if t.kind != "id" or base(t.text) != "ClockGuardedPruneSpec":
            continue
        j = i + 1
        if j < len(toks) and toks[j].kind == "id":
            j += 1
        if j < len(toks) and toks[j].text == "=":
            j += 1
        if j >= len(toks) or toks[j].text != "{":
            continue
        close = match_close(toks, j)
        fields, bad, k = {}, [], j + 1
        while k < close:
            depth, e = 0, k
            while e < close:
                x = toks[e]
                if x.kind == "op":
                    if x.text in _OPEN:
                        depth += 1
                    elif x.text in _CLOSE:
                        depth -= 1
                    elif x.text == "," and depth == 0:
                        break
                e += 1
            part = toks[k:e]
            if part:
                if (len(part) >= 3 and part[0].text == "." and part[1].kind == "id"
                        and part[2].text == "="):
                    fields[part[1].text] = part[3:]
                else:
                    bad.append("".join(x.text for x in part)[:40])
            k = e + 1
        blocks.append(dict(fields=fields, bad=bad, open=j, close=close, index=i))
    return blocks


def _single_id(toks):
    return base(toks[0].text) if len(toks) == 1 and toks[0].kind == "id" else None


def spec_problems(retention_cpp, values):
    """Check 2 over the tokens of outbound_request_retention.cpp."""
    found = []
    rel = RETENTION_CPP
    blocks = spec_blocks(retention_cpp)
    if len(blocks) != 2:
        return [f"{rel}: expected exactly two ClockGuardedPruneSpec initialisers (the request pass "
                f"and the tombstone pass), found {len(blocks)}"]
    by_target = {}
    for b in blocks:
        b["target"] = values.string_of(b["fields"].get("target_table", [])) or ""
        by_target.setdefault(b["target"], []).append(b)
        for part in b["bad"]:
            found.append(f"{rel}: a spec initialiser is not designated ({part}); name every field")
    for target in SPECS:
        if len(by_target.get(target, [])) != 1:
            found.append(f"{rel}: expected one spec with .target_table = \"{target}\", found "
                         f"{len(by_target.get(target, []))}")
    if found:
        return found

    def need(label, b, name):
        v = b["fields"].get(name)
        if not v:
            found.append(f"{rel}: {label} has no .{name}")
        return v

    def int_field(label, b, name):
        v = need(label, b, name)
        if not v:
            return None
        try:
            return values.int_of(v)
        except ValueError as e:
            found.append(f"{rel}: {label} .{name} is not an integer expression of named "
                         f"constants ({e})")
            return None

    def str_field(label, b, name):
        v = need(label, b, name)
        return None if not v else values.string_of(v)

    texts = {}
    for target, want in SPECS.items():
        b = by_target[target][0]
        label = want["label"]
        ts = str_field(label, b, "ts_column")
        wanted_ts = CANON_EXPR if want["ts"] is None else want["ts"]
        if ts is None or nospace(ts) != nospace(wanted_ts):
            found.append(f"{rel}: {label} .ts_column is not "
                         + (PRUNABLE if want["ts"] is None else want["ts"]))
        if str_field(label, b, "meta_table") != META_TABLE:
            found.append(f"{rel}: {label} .meta_table is not {META_TABLE}")
        for field in ("anchor", "settled", "facts"):
            if str_field(label, b, field + "_key") != want[field]:
                found.append(f"{rel}: {label} .{field}_key is not \"{want[field]}\"")
        lock = str_field(label, b, "advisory_lock_key")
        if lock is None or f"'{want['lock']}'" not in lock:
            found.append(f"{rel}: {label} .advisory_lock_key does not name '{want['lock']}'")
        elif any(f"'{o}'" in lock for o in OTHER_LOCKS):
            found.append(f"{rel}: {label} shares the enqueue or the claim advisory lock")
        texts[target] = (lock, [str_field(label, b, k + "_key") for k in
                                ("anchor", "settled", "facts")],
                         str_field(label, b, "now_expr"))
        now = texts[target][2]
        if now is None or "now()" not in nospace(now).lower() or "1000" not in nospace(now):
            found.append(f"{rel}: {label} .now_expr is not the database clock in milliseconds")
        win = need(label, b, "retention_window")
        if win and _single_id(win) != want["window"]:
            found.append(f"{rel}: {label} .retention_window is not {want['window']}")
        window = int_field(label, b, "retention_window")
        if window is not None and window != WINDOW_MS:
            found.append(f"{rel}: {label} window is {window} ms, not 30 days")
        cap = need(label, b, "cap_per_pass")
        if cap and _single_id(cap) != want["cap"]:
            found.append(f"{rel}: {label} .cap_per_pass is not {want['cap']}")
        capv = int_field(label, b, "cap_per_pass")
        if capv is not None and capv != want["cap_value"]:
            found.append(f"{rel}: {label} cap is {capv}, not {want['cap_value']}")
        for field in ("big_step_floor", "implausibility_bound"):
            v = int_field(label, b, field)
            if v is not None and (v != DAY_MS or v == window):
                found.append(f"{rel}: {label} .{field} is {v} ms: it must be one day and never "
                             "the window (not scaled, not copied)")
        v = int_field(label, b, "min_plausible_reading")
        if v is not None and v != MIN_PLAUSIBLE_MS:
            found.append(f"{rel}: {label} .min_plausible_reading is not 2000-01-01 (946684800000)")
        ma = need(label, b, "missing_anchor")
        if ma and _single_id(ma) != "Decline":
            found.append(f"{rel}: {label} .missing_anchor is not MissingAnchorPolicy::Decline")
        for field in ("after_delete_sql", "every_pass_sql"):
            if field in b["fields"] and (values.string_of(b["fields"][field]) or "").strip():
                found.append(f"{rel}: {label} sets .{field}; the row trigger replaces the hook")
        for field in ("cutoff_align", "lock_timeout_ms"):
            if field in b["fields"]:
                try:
                    if values.int_of(b["fields"][field]) != 0:
                        found.append(f"{rel}: {label} sets .{field} to a non-zero value")
                except ValueError:
                    found.append(f"{rel}: {label} .{field} is not a plain integer")
    if len(texts) == 2:
        (la, ka, na), (lb, kb, nb) = texts.values()
        if la is not None and la == lb:
            found.append(f"{rel}: the two passes share one advisory lock key")
        keys = ka + kb
        if len(set(keys)) != len(keys):
            found.append(f"{rel}: the two passes share a retention_meta key")
        if na != nb:
            found.append(f"{rel}: the two passes read different clocks (.now_expr differs)")
    return found


# --- the expression and the migration ----------------------------------------------------------
def function_body(toks, name):
    """(open, close) token indices of the brace body of the function `name`, or None."""
    for i, t in enumerate(toks):
        if t.kind == "id" and base(t.text) == name and i + 1 < len(toks) \
                and toks[i + 1].text == "(":
            close = match_close(toks, i + 1)
            j = close + 1
            while j < len(toks) and toks[j].text not in ("{", ";"):
                j += 1
            if j < len(toks) and toks[j].text == "{":
                return j, match_close(toks, j)
    return None


def index_statement(toks, expr):
    """The SQL of the `CREATE INDEX request_prune_idx` statement of migration 3 with kPrunableAtSql
    (and a local alias of it) put in as `expr`, or None when the statement is not in the body of
    migration_v3_sql."""
    body = function_body(toks, MIGRATION_FN)
    if body is None:
        return None
    lo, hi = body
    names = {PRUNABLE}
    for i in range(lo + 2, hi):
        if base(toks[i].text) == PRUNABLE and toks[i].kind == "id" and toks[i - 1].text in (
                "{", "=", "(") and toks[i - 2].kind == "id":
            names.add(toks[i - 2].text)
    start = next((i for i in range(lo, hi) if toks[i].kind == "str"
                  and re.search(r"CREATE\s+INDEX\s+request_prune_idx", toks[i].text)), None)
    if start is None:
        return None
    parts, i = [], start
    while i < hi and not (toks[i].kind == "op" and toks[i].text == ";"):
        if toks[i].kind == "str":
            parts.append(toks[i].text)
        elif toks[i].kind == "id" and base(toks[i].text) in names:
            parts.append(expr)
        i += 1
    return "".join(parts)


def expression_problems(values, store_cpp_toks):
    found = []
    expr = values.string_of(values.defs.get(PRUNABLE, []))
    if expr is None:
        return [f"{STORE_HPP}: no {PRUNABLE} string constant"]
    m = re.search(r"\bstate\s+IN\s*\(([^)]*)\)", expr, re.I)
    if not m or set(re.findall(r"'([^']*)'", m.group(1))) != TERMINAL_STATES:
        found.append(f"{STORE_HPP}: {PRUNABLE} must list exactly the five terminal states "
                     f"{sorted(TERMINAL_STATES)}")
    for flag in ("audit_owed", "submit_audit_owed"):
        if not re.search(r"\bAND\s+NOT\s+" + flag + r"\b", expr, re.I):
            found.append(f"{STORE_HPP}: {PRUNABLE} does not exclude a row with {flag} set")
    if not re.search(r"\bupdated_at\b", expr):
        found.append(f"{STORE_HPP}: {PRUNABLE} is not dated by updated_at")
    if nospace(expr) != nospace(CANON_EXPR):
        found.append(f"{STORE_HPP}: {PRUNABLE} differs from the pinned text; changing it "
                     "(ordered delivery must, for a blocking dead head) means changing this gate")
    sql = index_statement(store_cpp_toks, expr)
    ns = re.escape(nospace(expr))
    if sql is None or not re.fullmatch(
            r"CREATEINDEXrequest_prune_idxONrequest\(+" + ns + r"\)+WHERE\(*" + ns
            + r"\)*ISNOTNULL;?", nospace(sql)):
        found.append(f"{STORE_CPP}: {MIGRATION_FN}() has no `CREATE INDEX request_prune_idx ON "
                     f"request ((expr)) WHERE (expr) IS NOT NULL` whose two expressions are "
                     f"{PRUNABLE}")
    return found


def static_assert_problems(toks_by_file):
    for toks in toks_by_file:
        for i, t in enumerate(toks):
            if t.kind == "id" and base(t.text) == "static_assert" and i + 1 < len(toks) \
                    and toks[i + 1].text == "(":
                inner = toks[i + 2:match_close(toks, i + 1)]
                names = [(k, base(x.text)) for k, x in enumerate(inner) if x.kind == "id"]
                tomb = [k for k, n in names if n.startswith("kTombstoneRetention")]
                mx = [k for k, n in names if n == "kMaxDedupWindow"]
                ops = [(k, x.text) for k, x in enumerate(inner) if x.text in (">=", "<=")]
                if tomb and mx and ops:
                    k, op = ops[0]
                    if (op == ">=" and tomb[0] < mx[0]) or (op == "<=" and mx[0] < tomb[0]):
                        return []
    return [f"{RETENTION_HPP}: no static_assert(kTombstoneRetention... >= kMaxDedupWindow)"]


# --- server.cpp --------------------------------------------------------------------------------
def call_indices(toks, names):
    return [i for i, t in enumerate(toks) if t.kind == "id" and base(t.text) in names
            and i + 1 < len(toks) and toks[i + 1].text == "("]


def member_call(toks, member, method):
    """Indices of `member . method (` in toks."""
    return [i for i in range(len(toks) - 3)
            if toks[i].text == member and toks[i + 1].text in (".", "->")
            and toks[i + 2].text == method and toks[i + 3].text == "("]


def server_block(toks):
    """The retention block of the preflight thread: a dict with `assert_idx`, `scope` (the try
    body's brace indices), `header` (the first token of the condition before it) and `lam` (the
    thread lambda's brace indices), or a string saying what is wrong."""
    asserts = [i for i, t in enumerate(toks)
               if t.kind == "id" and t.text == "YUZU_ASSERT_BACKGROUND_JOB" and i + 2 < len(toks)
               and toks[i + 1].text == "(" and toks[i + 2].kind == "str"
               and toks[i + 2].text == JOB_NAME]
    if len(asserts) != 1:
        return (f"server.cpp: expected exactly one YUZU_ASSERT_BACKGROUND_JOB(\"{JOB_NAME}\"), "
                f"found {len(asserts)}")
    a = asserts[0]
    scope_open = enclosing_open(toks, a)
    if scope_open is None:
        return "server.cpp: the retention job assertion is not inside a block"
    scope_close = match_close(toks, scope_open)
    hdr_open = scope_open
    if scope_open and toks[scope_open - 1].text == "try":
        hdr_open = enclosing_open(toks, scope_open)
        if hdr_open is None:
            return "server.cpp: the retention try block is not inside a block"
    s = hdr_open
    while s > 0 and toks[s - 1].text not in (";", "{", "}"):
        s -= 1
    lam = None
    for i in range(len(toks) - 4):
        if (toks[i].text == "preflight_runner_thread_" and toks[i + 1].text == "="
                and toks[i + 2].text == "std::thread" and toks[i + 3].text == "("):
            j = i + 4
            while j < len(toks) and toks[j].text != "{":
                j += 1
            lam = (j, match_close(toks, j))
    if lam is None:
        return "server.cpp: no `preflight_runner_thread_ = std::thread(` lambda"
    if not lam[0] < a < lam[1]:
        return "server.cpp: the retention job is not in the preflight thread's lambda"
    return dict(assert_idx=a, scope=(scope_open, scope_close), header=s, lam=lam)


def server_problems(server_toks, other_srcs):
    found = []
    block = server_block(server_toks)
    if isinstance(block, str):
        found.append(block)
    calls = call_indices(server_toks, PASS_NAMES)
    seen = {base(server_toks[c].text) for c in calls}
    for name in PASS_NAMES:
        if name not in seen:
            found.append(f"server.cpp: {name}() is never called")
    if not isinstance(block, str):
        lo, hi = block["scope"]
        for c in calls:
            n = base(server_toks[c].text)
            if not lo < c < hi:
                found.append(f"server.cpp: {n}() is called outside the "
                             f"YUZU_ASSERT_BACKGROUND_JOB(\"{JOB_NAME}\") block")
            elif not any(server_toks[k].text == "stop_requested_"
                         for k in range(block["header"], c)):
                found.append(f"server.cpp: {n}() is not behind a stop_requested_ check")
    joins = member_call(server_toks, "preflight_runner_thread_", "join")
    resets = member_call(server_toks, "outbound_request_retention_", "reset")
    stores = member_call(server_toks, "outbound_request_store_", "reset")
    if not joins or not stores or not any(joins[0] < r < stores[-1] for r in resets):
        found.append("server.cpp: outbound_request_retention_ is not reset after the preflight "
                     "thread is joined and before outbound_request_store_")
    for rel, toks in sorted(other_srcs.items()):
        if call_indices(toks, PASS_NAMES):
            found.append(f"{rel}: calls a retention pass; only server.cpp's job block may")
    return found


# --- the whole gate ----------------------------------------------------------------------------
_DELETE_RE = re.compile(
    r'\b(?:DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+(?:ONLY\s+)?(?:"?\w+"?\s*\.\s*)?"?('
    + "|".join(OUTBOUND_TABLES) + r')"?\b', re.I)
_FROM_TOMB_RE = re.compile(r"\bFROM\s+(?:\w+\s*\.\s*)?dedup_tombstone\b", re.I)
_FROM_REQ_RE = re.compile(r"\bFROM\s+(?:\w+\s*\.\s*)?request\b", re.I)


def is_outbound_src(rel):
    d, _, name = rel.rpartition("/")
    return d + "/" == SRC and name.startswith("outbound_") and name.endswith((".cpp", ".hpp"))


def problems(srcs):
    """Every finding over `srcs` ({repo-relative path: text})."""
    found = []
    cache = {}

    def toks(rel):
        if rel not in cache:
            cache[rel] = tokenize(srcs[rel])
        return cache[rel]

    # 1. no hand-written delete of the three tables
    for rel in sorted(srcs):
        if is_outbound_src(rel):
            for _, text in str_groups(toks(rel)):
                m = _DELETE_RE.search(text)
                if m:
                    found.append(f"{rel}: a hand-written DELETE or TRUNCATE of {m.group(1)}; rows "
                                 "leave only through the two guarded passes, the cascade and "
                                 "the trigger")
    need = (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP)
    missing = [rel for rel in need if rel not in srcs]
    found += [f"{rel}: missing" for rel in missing]
    if missing:
        return found
    defs, types = {}, {}
    for rel in (STORE_HPP, RETENTION_HPP, RETENTION_CPP):
        d, t = const_defs(toks(rel))
        for k, v in d.items():
            if k not in defs:
                defs[k], types[k] = v, t[k]
    values = Values(defs, types)
    # 2. the two call sites
    found += spec_problems(toks(RETENTION_CPP), values)
    if not call_indices(toks(RETENTION_CPP), {"run_clock_guarded_prune"}):
        found.append(f"{RETENTION_CPP}: does not call pg::run_clock_guarded_prune")
    try:
        if values.named_int("kPruneDrainPasses") != DRAIN_PASSES:
            found.append(f"{RETENTION_HPP}: kPruneDrainPasses is not {DRAIN_PASSES}")
    except ValueError:
        found.append(f"{RETENTION_HPP}: no kPruneDrainPasses constant")
    for rel in RETENTION_FILES + (STORE_HPP, STORE_CPP):
        for t in toks(rel):
            if t.kind == "id" and PROCESS_CLOCKS & set(t.text.split("::")):
                found.append(f"{rel}: names a process clock ({t.text}); every time here is "
                             "Postgres now() in SQL")
    # 3. the expression and the migration index
    found += expression_problems(values, toks(STORE_CPP))
    # 4. the dedup limit tie
    found += static_assert_problems([toks(RETENTION_HPP), toks(RETENTION_CPP)])
    # 5. server.cpp
    others = {}
    for rel, text in srcs.items():
        if (rel.startswith(SRC) and rel not in (SERVER_CPP,) + RETENTION_FILES
                and rel.endswith((".cpp", ".hpp")) and any(n in text for n in PASS_NAMES)):
            others[rel] = toks(rel)
    found += server_problems(toks(SERVER_CPP), others)
    # 6. the key lookup is one statement
    whole = False
    for _, text in str_groups(toks(STORE_CPP)):
        if _FROM_TOMB_RE.search(text):
            if _FROM_REQ_RE.search(text) and re.search(r"\bUNION\s+ALL\b", text, re.I):
                whole = True
            else:
                found.append(f"{STORE_CPP}: a statement reads dedup_tombstone without the request "
                             "table and UNION ALL; the lookup must be one statement")
    if not whole:
        found.append(f"{STORE_CPP}: no single statement reads the request table UNION ALL "
                     "dedup_tombstone")
    return found


def sources(root=ROOT):
    root = pathlib.Path(root)
    out = {}
    for ext in ("*.cpp", "*.hpp"):
        for p in sorted((root / SRC).glob(ext)):
            out[SRC + p.name] = p.read_text(encoding="utf-8", errors="replace")
    return out


# --- synthetic inputs for the self-test ---------------------------------------------------------
GOOD_STORE_HPP = '''#pragma once
namespace yuzu::server::outbound {
/// The one prune expression.
inline constexpr const char* kPrunableAtSql =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
}
'''

GOOD_STORE_CPP = '''#include "outbound_request_store.hpp"
namespace yuzu::server::outbound {
namespace {
constexpr const char* kEnqueueLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:enqueue', 0))";
// DELETE FROM request is only a comment here
std::string migration_v3_sql() {
    const std::string prunable{kPrunableAtSql};
    std::string sql;
    sql += "ALTER TABLE attempt ADD CONSTRAINT attempt_request_id_fkey "
           "FOREIGN KEY (request_id) REFERENCES request(id) ON DELETE CASCADE;";
    sql += "CREATE INDEX request_prune_idx ON request ((" + prunable + ")) WHERE (" + prunable +
           ") IS NOT NULL;";
    return sql;
}
constexpr const char* kKeyLookupSql =
    "SELECT id, state, payload_digest FROM ("
    "SELECT 0 AS source, id::text AS id, state, encode(payload_digest, 'hex') AS payload_digest "
    "FROM outbound_request_store.request "
    "WHERE namespace_key = decode($1, 'hex') AND caller_key = $2 "
    "UNION ALL "
    "SELECT 1, request_id::text, state, encode(payload_digest, 'hex') "
    "FROM outbound_request_store.dedup_tombstone "
    "WHERE namespace_key = decode($1, 'hex') AND caller_key = $2"
    ") first_request ORDER BY source LIMIT 1";
}
}
'''

GOOD_RET_HPP = '''#pragma once
namespace yuzu::server::outbound {
inline constexpr std::chrono::milliseconds kRowRetention{std::chrono::hours{24 * 30}};
inline constexpr std::chrono::milliseconds kTombstoneRetention{std::chrono::hours{24 * 30}};
inline constexpr std::int64_t kRowRetentionMs = kRowRetention.count();
inline constexpr std::int64_t kTombstoneRetentionMs = kTombstoneRetention.count();
static_assert(kTombstoneRetention >= kMaxDedupWindow);
inline constexpr std::int64_t kRowPruneCapPerPass = 1000;
inline constexpr std::int64_t kTombstonePruneCapPerPass = 5000;
inline constexpr int kPruneDrainPasses = 12;
class OutboundRequestRetention {
public:
    int run_request_pass();
    int run_tombstone_pass();
};
}
'''

GOOD_RET_CPP = '''#include "outbound_request_retention.hpp"
namespace yuzu::server::outbound {
namespace {
constexpr const char* kRequestTable = "outbound_request_store.request";
constexpr const char* kTombstoneTable = "outbound_request_store.dedup_tombstone";
constexpr const char* kMetaTable = "outbound_request_store.retention_meta";
constexpr const char* kNowMsExpr = "(EXTRACT(EPOCH FROM now())*1000)::bigint";
constexpr std::int64_t kBigStepFloorMs = 86'400'000;
constexpr std::int64_t kImplausibilityBoundMs = 86'400'000;
constexpr std::int64_t kMinPlausibleReadingMs = 946'684'800'000;
pg::ClockGuardedPruneSpec request_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = "outbound_request_store.request",
        .target_table = kRequestTable,
        .ts_column = kPrunableAtSql,
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "request_prune_anchor",
        .settled_key = "request_prune_settled",
        .facts_key = "request_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_request', 0)",
        .retention_window = kRowRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kRowPruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
    };
}
pg::ClockGuardedPruneSpec tombstone_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = "outbound_request_store.dedup_tombstone",
        .target_table = kTombstoneTable,
        .ts_column = "pruned_at_ms",
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "tombstone_prune_anchor",
        .settled_key = "tombstone_prune_settled",
        .facts_key = "tombstone_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_tombstone', 0)",
        .retention_window = kTombstoneRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kTombstonePruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
    };
}
}
int OutboundRequestRetention::run_request_pass() {
    return pg::run_clock_guarded_prune(pool_, request_spec(), kPassTimeout).deleted;
}
int OutboundRequestRetention::run_tombstone_pass() {
    return pg::run_clock_guarded_prune(pool_, tombstone_spec(), kPassTimeout).deleted;
}
}
'''

GOOD_SERVER_CPP = '''
namespace yuzu::server {
class ServerImpl {
    preflight_runner_thread_ = std::thread([this]() {
        for (;;) {
            constexpr int kEveryNTicks = 60;
            if (outbound_request_retention_ && !stop_requested_.load(std::memory_order_acquire) &&
                tick % kEveryNTicks == 1) {
                try {
                    YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune");
                    for (int d = 0; d < outbound::kPruneDrainPasses &&
                                    !stop_requested_.load(std::memory_order_acquire); ++d) {
                        if (outbound_request_retention_->run_request_pass() <= 0)
                            break;
                    }
                    for (int d = 0; d < outbound::kPruneDrainPasses &&
                                    !stop_requested_.load(std::memory_order_acquire); ++d) {
                        if (outbound_request_retention_->run_tombstone_pass() <= 0)
                            break;
                    }
                } catch (const std::exception& e) {
                    spdlog::error("outbound retention threw ({})", e.what());
                }
            }
        }
    });
    void stop() {
        if (preflight_runner_thread_.joinable()) {
            preflight_runner_thread_.join();
        }
        outbound_enqueue_service_.reset();
        outbound_request_retention_.reset();
        outbound_request_store_.reset();
    }
};
}
'''

GOOD_OTHER = "int unrelated() { return 0; }\n"
OTHER = SRC + "outbound_other.cpp"


def good_srcs():
    return {
        STORE_HPP: GOOD_STORE_HPP, STORE_CPP: GOOD_STORE_CPP, RETENTION_HPP: GOOD_RET_HPP,
        RETENTION_CPP: GOOD_RET_CPP, SERVER_CPP: GOOD_SERVER_CPP, OTHER: GOOD_OTHER,
    }


class RealTree(unittest.TestCase):
    def test_tree_has_no_problems(self):
        self.assertEqual(problems(sources()), [])

    def test_the_files_the_gate_reads_exist(self):
        srcs = sources()
        for rel in (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP):
            self.assertIn(rel, srcs)

    def test_the_gate_reads_real_values(self):
        # not vacuous: the constants and both specs resolve on the real tree
        srcs = sources()
        defs, types = {}, {}
        for rel in (STORE_HPP, RETENTION_HPP, RETENTION_CPP):
            d, t = const_defs(tokenize(srcs[rel]))
            defs.update(d)
            types.update(t)
        values = Values(defs, types)
        self.assertEqual(values.named_int("kRowRetentionMs"), WINDOW_MS)
        self.assertEqual(values.named_int("kTombstonePruneCapPerPass"), 5000)
        self.assertEqual(len(spec_blocks(tokenize(srcs[RETENTION_CPP]))), 2)
        self.assertIn("CASE WHEN", values.string_of(defs[PRUNABLE]))


class SelfTest(unittest.TestCase):
    """Each mutation of the synthetic good tree must produce a finding the good tree lacks."""

    def setUp(self):
        self.good = good_srcs()
        self.assertEqual(problems(self.good), [])

    def mutated(self, rel, old, new, count=1):
        text = self.good[rel]
        self.assertEqual(text.count(old), count, (rel, old))
        m = dict(self.good)
        m[rel] = text.replace(old, new)
        return problems(m)

    def check(self, rel, old, new, count=1):
        self.assertTrue(self.mutated(rel, old, new, count), (rel, old, new))

    def quiet(self, rel, old, new, count=1):
        self.assertEqual(self.mutated(rel, old, new, count), [], (rel, old, new))

    # 1
    def test_a_handwritten_delete_is_caught(self):
        for stmt in ("DELETE FROM outbound_request_store.request WHERE id = $1",
                     "DELETE FROM request", "delete from attempt where true",
                     "DELETE FROM outbound_request_store.dedup_tombstone",
                     "TRUNCATE outbound_request_store.dedup_tombstone", "TRUNCATE TABLE request"):
            m = dict(self.good)
            m[OTHER] = f'const char* k = "{stmt}";\n'
            self.assertTrue(problems(m), stmt)
        m = dict(self.good)  # split over two literals
        m[OTHER] = 'const char* k = "DELETE FROM outbound_request_store."\n"attempt";\n'
        self.assertTrue(problems(m))

    def test_other_deletes_and_comments_are_not(self):
        m = dict(self.good)
        m[OTHER] = ('const char* k = "DELETE FROM outbound_connection_store.connection_definition '
                    'WHERE id = $1";\n// DELETE FROM request\n')
        self.assertEqual(problems(m), [])
        m[SRC + "other_store.cpp"] = 'const char* k = "DELETE FROM request";\n'
        self.assertEqual(problems(m), [])  # outside the outbound_* scope

    # 2
    def test_missing_anchor_policy(self):
        old = ".missing_anchor = pg::MissingAnchorPolicy::Decline,"
        proceed = old.replace("Decline", "Proceed")
        parts = GOOD_RET_CPP.split(old)
        self.assertEqual(len(parts), 3)
        for text in (parts[0] + proceed + parts[1] + old + parts[2],
                     parts[0] + old + parts[1] + proceed + parts[2]):
            m = dict(self.good)
            m[RETENTION_CPP] = text
            self.assertTrue(problems(m))

    def test_windows_caps_and_thresholds(self):
        rc, rh = RETENTION_CPP, RETENTION_HPP
        self.check(rc, ".retention_window = kRowRetentionMs,", ".retention_window = kTombstoneRetentionMs,")
        self.check(rc, ".retention_window = kTombstoneRetentionMs,", ".retention_window = kRowRetentionMs,")
        self.check(rc, ".retention_window = kRowRetentionMs,", ".retention_window = 2'592'000'000,")
        self.check(rh, "kRowRetention{std::chrono::hours{24 * 30}}", "kRowRetention{std::chrono::hours{24}}")
        self.check(rh, "kTombstoneRetention{std::chrono::hours{24 * 30}}",
                   "kTombstoneRetention{std::chrono::hours{24 * 29}}")
        self.check(rh, "kRowRetentionMs = kRowRetention.count()", "kRowRetentionMs = 86'400'000")
        self.check(rc, ".cap_per_pass = kRowPruneCapPerPass,", ".cap_per_pass = 1000,")
        self.check(rc, ".cap_per_pass = kTombstonePruneCapPerPass,", ".cap_per_pass = kRowPruneCapPerPass,")
        self.check(rh, "kRowPruneCapPerPass = 1000", "kRowPruneCapPerPass = 100000")
        self.check(rc, "kImplausibilityBoundMs = 86'400'000", "kImplausibilityBoundMs = 7 * 86'400'000")
        self.check(rc, "kBigStepFloorMs = 86'400'000", "kBigStepFloorMs = 2'592'000'000")
        self.check(rc, "kMinPlausibleReadingMs = 946'684'800'000", "kMinPlausibleReadingMs = 0")
        self.check(rh, "kPruneDrainPasses = 12", "kPruneDrainPasses = 120")

    def test_each_pass_alone_is_pinned(self):
        rc = RETENTION_CPP
        text = GOOD_RET_CPP
        i = text.index("pg::ClockGuardedPruneSpec tombstone_spec()")
        for old, new in ((".big_step_floor = kBigStepFloorMs,", ".big_step_floor = kRowRetentionMs,"),
                         (".implausibility_bound = kImplausibilityBoundMs,",
                          ".implausibility_bound = kRowRetentionMs,"),
                         (".retention_window = kTombstoneRetentionMs,", ".retention_window = kRowRetentionMs,")):
            m = dict(self.good)
            m[rc] = text[:i] + text[i:].replace(old, new)
            self.assertTrue(problems(m), old)
            if old.startswith(".retention_window"):
                continue
            m[rc] = text[:i].replace(old, new) + text[i:]
            self.assertTrue(problems(m), old)

    def test_keys_and_locks(self):
        rc = RETENTION_CPP
        self.check(rc, '.anchor_key = "tombstone_prune_anchor"', '.anchor_key = "request_prune_anchor"')
        self.check(rc, '.facts_key = "request_prune_facts"', '.facts_key = "request_prune_settled"')
        self.check(rc, '.settled_key = "tombstone_prune_settled"', '.settled_key = "tombstone_prune_other"')
        self.check(rc, "retention_tombstone", "retention_request")
        self.check(rc, "outbound_request_store:retention_request", "outbound_request_store:enqueue")
        self.check(rc, "outbound_request_store:retention_tombstone", "outbound_request_store:claim")
        self.check(rc, 'kMetaTable = "outbound_request_store.retention_meta"',
                   'kMetaTable = "outbound_request_store.other_meta"')

    def test_clock_and_hooks(self):
        rc = RETENTION_CPP
        self.check(rc, '"(EXTRACT(EPOCH FROM now())*1000)::bigint"', '"(EXTRACT(EPOCH FROM now()))::bigint"')
        self.check(rc, '"(EXTRACT(EPOCH FROM now())*1000)::bigint"', '"1000000"')
        tail = ".missing_anchor = pg::MissingAnchorPolicy::Decline,\n    };\n}\n}\nint "
        self.assertEqual(GOOD_RET_CPP.count(tail), 1)
        for extra in (".after_delete_sql = \"DELETE FROM x WHERE a < $1\",",
                      ".every_pass_sql = \"UPDATE x SET y = $1\",", ".cutoff_align = 5,",
                      ".lock_timeout_ms = 100,"):
            self.check(rc, tail, extra + "\n        " + tail)
        for extra in (".cutoff_align = 0,", ".lock_timeout_ms = 0,", '.after_delete_sql = "",'):
            self.quiet(rc, tail, extra + "\n        " + tail)
        self.check(rc, '.ts_column = "pruned_at_ms",', '.ts_column = "created_at_ms",')
        self.check(rc, ".ts_column = kPrunableAtSql,", '.ts_column = "updated_at",')
        self.check(rc, ".target_table = kTombstoneTable,", ".target_table = kRequestTable,")

    def test_spec_shape(self):
        rc = RETENTION_CPP
        self.check(rc, '.store_label = "outbound_request_store.request",', '"outbound_request_store.request",')
        m = dict(self.good)
        m[rc] = GOOD_RET_CPP + 'pg::ClockGuardedPruneSpec third{ .target_table = "x" };\n'
        self.assertTrue(problems(m))
        m[rc] = GOOD_RET_CPP.replace("pg::run_clock_guarded_prune(", "other::run(")
        self.assertTrue(problems(m))

    def test_no_process_clock(self):
        for fn in ("std::chrono::system_clock::now()", "std::chrono::steady_clock::now()",
                   "std::time(nullptr)", "clock_gettime(0, &t)"):
            for rel in (RETENTION_CPP, RETENTION_HPP, STORE_CPP, STORE_HPP):
                m = dict(self.good)
                m[rel] = self.good[rel] + f"\nauto t = {fn};\n"
                self.assertTrue(problems(m), (rel, fn))
        m = dict(self.good)
        m[RETENTION_CPP] = self.good[RETENTION_CPP] + "\n// system_clock in a comment\n"
        self.assertEqual(problems(m), [])

    # 3
    def test_the_expression(self):
        sh = STORE_HPP
        self.check(sh, "state IN ('delivered','dead','cancelled','expired','abandoned') \"\n    \"AND NOT audit_owed",
                   "true \"\n    \"AND NOT audit_owed")
        self.check(sh, "'dead',", "")
        self.check(sh, "'abandoned')", "'abandoned','pending')")
        self.check(sh, "AND NOT audit_owed ", "")
        self.check(sh, "AND NOT submit_audit_owed ", "")
        self.check(sh, "updated_at AT TIME ZONE", "created_at AT TIME ZONE")
        self.check(sh, "* 1000)::bigint END", "* 1)::bigint END")

    def test_the_index_is_built_from_the_expression(self):
        sc = STORE_CPP
        self.check(sc, '")) WHERE (" + prunable +\n           ") IS NOT NULL;"', '"))" +\n           ";"')
        self.check(sc, '")) WHERE ("', '")) WHERE (state = \'delivered\' OR "')
        self.check(sc, "request_prune_idx", "request_old_idx")
        self.check(sc, "const std::string prunable{kPrunableAtSql};", "const std::string prunable{\"true\"};")
        self.check(sc, "std::string migration_v3_sql()", "std::string migration_v4_sql()")
        # the constant named directly instead of through a local copy is read too
        m = dict(self.good)
        m[sc] = self.good[sc].replace("const std::string prunable{kPrunableAtSql};\n", "") \
            .replace("prunable", "kPrunableAtSql")
        self.assertEqual(problems(m), [])
        # the expression written out in the migration instead of named: not the constant
        m[sc] = self.good[sc].replace("const std::string prunable{kPrunableAtSql};",
                                      'const std::string prunable{"' + CANON_EXPR + '"};')
        self.assertTrue(problems(m))

    # 4
    def test_the_dedup_limit_tie(self):
        rh = RETENTION_HPP
        self.check(rh, "static_assert(kTombstoneRetention >= kMaxDedupWindow);", "static_assert(true);")
        self.check(rh, "kTombstoneRetention >= kMaxDedupWindow", "kTombstoneRetention <= kMaxDedupWindow")
        self.check(rh, "static_assert(", "// static_assert(")
        self.quiet(rh, "kTombstoneRetention >= kMaxDedupWindow", "kMaxDedupWindow <= kTombstoneRetention")

    # 5
    def test_the_job_block(self):
        ss = SERVER_CPP
        self.check(ss, 'YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune");', "")
        self.check(ss, '"outbound_request_store.run_retention_prune"', '"outbound_request_store.other"')
        self.check(ss, 'YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune");',
                   '// YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune");')
        m = dict(self.good)  # every stop check gone
        m[ss] = GOOD_SERVER_CPP.replace("!stop_requested_.load(std::memory_order_acquire)", "true")
        self.assertTrue(problems(m))
        m[ss] = GOOD_SERVER_CPP.replace(  # only the loop checks gone: the gate still stands
            "&&\n                                    !stop_requested_.load(std::memory_order_acquire); ++d)",
            "; ++d)")
        self.assertEqual(problems(m), [])
        self.check(ss, "} catch (const std::exception& e) {",
                   "} catch (const std::exception& e) {\n outbound_request_retention_->run_request_pass();")
        self.check(ss, "outbound_request_retention_->run_tombstone_pass() <= 0", "true")
        self.check(ss, "preflight_runner_thread_ = std::thread(", "other_thread_ = std::thread(")

    def test_the_reset_order(self):
        ss = SERVER_CPP
        self.check(ss, "        outbound_request_retention_.reset();\n        outbound_request_store_.reset();",
                   "        outbound_request_store_.reset();\n        outbound_request_retention_.reset();")
        self.check(ss, "        outbound_request_retention_.reset();\n", "")
        self.check(ss, "preflight_runner_thread_.join();", "")
        self.check(ss, "        if (preflight_runner_thread_.joinable()) {\n            preflight_runner_thread_.join();\n        }\n        outbound_enqueue_service_.reset();\n        outbound_request_retention_.reset();",
                   "        outbound_request_retention_.reset();\n        if (preflight_runner_thread_.joinable()) {\n            preflight_runner_thread_.join();\n        }\n        outbound_enqueue_service_.reset();")

    def test_no_other_caller(self):
        m = dict(self.good)
        m[SRC + "other_service.cpp"] = "void f(Retention& r) { r.run_request_pass(); }\n"
        self.assertTrue(problems(m))
        m[SRC + "other_service.cpp"] = "// r.run_request_pass();\n"
        self.assertEqual(problems(m), [])

    # 6
    def test_the_lookup_is_one_statement(self):
        sc = STORE_CPP
        self.check(sc, '"UNION ALL "', '"; "')
        self.check(sc, '"UNION ALL "', '"UNION "')
        self.check(sc, "FROM outbound_request_store.request ", "FROM outbound_request_store.other ")
        m = dict(self.good)
        m[sc] = self.good[sc].replace('"UNION ALL "', '""; constexpr const char* kSecond ="')
        self.assertTrue(problems(m))
        m[sc] = self.good[sc] + 'constexpr const char* kSecond = "SELECT 1 FROM outbound_request_store.dedup_tombstone";\n'
        self.assertTrue(problems(m))

    def test_missing_files_fail(self):
        for rel in (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP):
            m = dict(self.good)
            m.pop(rel)
            self.assertIn(f"{rel}: missing", problems(m))


class Helpers(unittest.TestCase):
    def test_tokenizer_reads_separators_raw_strings_and_comments(self):
        toks = tokenize("constexpr auto kA = 1'000'000LL; // c\n/* x */ auto s = R\"x(a)\"b)x\"; 'c'")
        self.assertEqual([t.text for t in toks if t.kind == "num"], ["1'000'000LL"])
        self.assertEqual([t.text for t in toks if t.kind == "str"], ['a)"b'])
        self.assertNotIn("c", [t.text for t in toks if t.kind == "id"])

    def test_integer_expressions(self):
        defs, types = const_defs(tokenize(
            "constexpr auto kD = 24LL * 60 * 60 * 1000; constexpr long kW = static_cast<long>(30 * kD);"
            "constexpr int kN{7}; inline constexpr std::chrono::milliseconds kR{std::chrono::hours{2}};"
            "constexpr std::int64_t kRM = kR.count(); constexpr std::chrono::hours kH{1};"
            "constexpr auto kHM = kH.count();"))
        v = Values(defs, types)
        self.assertEqual(v.named_int("kD"), 86_400_000)
        self.assertEqual(v.named_int("kW"), 30 * 86_400_000)
        self.assertEqual(v.named_int("kN"), 7)
        self.assertEqual(v.named_int("kRM"), 2 * 3_600_000)
        with self.assertRaises(ValueError):
            v.named_int("kHM")  # a count of hours is not milliseconds
        with self.assertRaises(ValueError):
            v.named_int("kMissing")


if __name__ == "__main__":
    unittest.main()
