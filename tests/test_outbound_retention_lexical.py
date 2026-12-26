#!/usr/bin/env python3
"""Lexical gate for the outbound request retention: the payload drop,
the row prune, the dedup tombstone prune and the clock guard under all three.

What it reads: server/core/src/outbound_request_retention.{hpp,cpp} (the three guarded passes),
outbound_request_store.{hpp,cpp} (the two timestamp expressions, the migrations, the key lookup) and
server.cpp (the background job). Comments are dropped and string literals are kept: every check
below runs on tokens, so a comment satisfies nothing and trips nothing. A source scan: it says
nothing about what runs; the behavioural proof is test_outbound_request_retention.cpp and the
store tests.

  1. No hand-written delete or payload write. No string literal in a server/core/src/outbound_*
     file holds `DELETE FROM` or `TRUNCATE` of the `request`, `attempt` or `dedup_tombstone` table,
     and none assigns `variables` or `payload_dropped_at` (an UPDATE of either) except the one SET
     text the payload pass hands to the helper: every row leaves through the statements the shared
     helper (pg::run_clock_guarded_prune) builds, plus the foreign key's cascade and the row
     trigger, and a payload is emptied only by the payload pass.
  2. The three call sites. outbound_request_retention.cpp builds exactly three ClockGuardedPruneSpec
     initialisers (the payload pass, the request pass and the tombstone pass), by designated
     initialisers, told apart by `.store_label`, and: the window and the cap are the named constants
     (kPayloadRetentionMs / kPayloadDropCapPerPass, kRowRetentionMs / kRowPruneCapPerPass and
     kTombstoneRetentionMs / kTombstonePruneCapPerPass) with their decided values (30, 180 and 30
     days; 1000, 1000 and 5000 rows); the payload and the request pass name the request table and
     the tombstone pass the tombstone table; the payload pass sets `.update_set_sql` to the pinned
     SET text and neither of the other two sets it (a set `update_set_sql` turns the capped
     statement into an UPDATE); the missing anchor policy is Decline on all three; the three passes
     have nine distinct retention_meta keys and three distinct advisory-lock keys, none the enqueue
     or the claim lock; the step floor and the implausibility bound are one day, never the window;
     the minimum plausible reading is 2000-01-01; the reading is Postgres `now()` in SQL; no pass
     sets an optional hook, a cutoff alignment or a lock wait (the trigger replaces the hook); the
     file calls the helper; kPruneDrainPasses is 240, kPruneDrainBudget five minutes and
     kPayloadOverdueAfter 31 days; and no file of the retention or the store names a process
     clock.
  3. The two expressions. kPrunableAtSql and kPayloadDroppableAtSql (outbound_request_store.hpp)
     each list the four ended states that never hold an ordering key (`delivered`, `cancelled`,
     `expired`, `abandoned`), name `dead` once, only as `(state = 'dead' AND ordering_key IS NULL)`
     (a `dead` request that carries an ordering key blocks its key and is never selected), and equal
     the pinned texts below (the first also excludes both owed audit flags, the second only a
     payload already dropped). Each migration builds its partial index from a frozen literal copy
     of its expression, never from the constant: migrations 3 and 4 from the copies they applied
     (pinned here to those old texts, which listed `dead` unconditionally), migration 5, which
     recreated both indexes for the ordering key, from copies that equal the constants today.
     Changing a constant means a new migration and a change to this gate on purpose. Migration 4
     also adds the `payload_dropped_at` column and the `request_payload_drop_needs_end` CHECK that
     only an ended state may carry it; migration 5 adds the ordering key, its sequence number and
     sequence, their CHECKs and indexes, and recreates the per-submitter queue index from the text
     of the queue cap.
  4. `static_assert(kTombstoneRetention... >= kMaxDedupWindow)` is present, so a later raise of the
     pack format's receiver dedup limit forces a change here; so is
     `static_assert(kRowRetention >= kPayloadRetention)`.
  5. server.cpp calls the three passes, once each, only inside the preflight thread's lambda, under
     `YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune")`, behind a
     `stop_requested_` check, in the order payload, request, tombstone; no other file under
     server/core/src calls them; and the instance is reset after the preflight thread is joined and
     before the request store. Each of the three drains is one `for` loop whose condition holds, in
     this order, `drain < kPruneDrainPasses`, `!stop_requested_.load(...)` and
     `!outbound::drain_budget_spent(std::chrono::steady_clock::now() - <start>)`, with <start> the
     `const auto` of `std::chrono::steady_clock::now()` set just before that loop; its body breaks
     exactly on `<result> != <its own cap>` (kPayloadDropCapPerPass, kRowPruneCapPerPass,
     kTombstonePruneCapPerPass), where <result> is what the pass call returned and the loop has
     no other `break`. The request loop is followed directly by one
     `outbound_request_retention_->finish_request_drain();`, and the retention file reads the
     store's depth gauges in that function only, so they are read once per drain. drain_budget_spent
     compares the elapsed time with kPruneDrainBudget. The clock is read in server.cpp only: no
     retention or store file names one.
  6. The key lookup that answers from the tombstone is ONE statement: no string literal reads
     dedup_tombstone without also reading `request` and holding `UNION ALL`, and one does. Two
     statements would let a prune that commits between them hide the key.
  7. The shared helper's capped delete repeats the age test outside the subselect
     (server/core/src/pg/pg_retention_guard.cpp, read for this one check). The statement's tail is
     `<subselect LIMIT><row_lock>)<outer_cutoff> RETURNING 1`, and `outer_cutoff` is empty in update
     mode and ` AND ((<ts_column>) < $1::bigint) IS TRUE` otherwise. A request that an operator
     replays while the delete waits for its row is `pending` again, and its timestamp is NULL; the
     repeat is what keeps it on the PostgreSQL minors that plan the delete as a Tid Scan and do not
     test the ctid match again. Only PostgreSQL 16.10 and 17.6 were seen to delete the row without
     the repeat, so a run on a newer server cannot tell the text from its absence: this check can.
     The repeat ends in `IS TRUE` so that it stays a filter on the row and is not taken as an index
     condition on the outer table; the bare comparison, and `IS NOT FALSE`, are refused.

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
GUARD_CPP = SRC + "pg/pg_retention_guard.cpp"
RETENTION_FILES = (RETENTION_HPP, RETENTION_CPP)

JOB_NAME = "outbound_request_store.run_retention_prune"
PASS_NAMES = ("run_payload_pass", "run_request_pass", "run_tombstone_pass")  # the drain order
OUTBOUND_TABLES = ("request", "attempt", "dedup_tombstone")
V3_FN, V4_FN, V5_FN = "migration_v3_sql", "migration_v4_sql", "migration_v5_sql"
PRUNABLE = "kPrunableAtSql"
DROPPABLE = "kPayloadDroppableAtSql"
FROZEN_V3 = "kFrozenPrunableAtSqlV3"
FROZEN_V4 = "kFrozenPayloadDroppableAtSqlV4"
FROZEN_V5_PRUNABLE = "kFrozenPrunableAtSqlV5"
FROZEN_V5_DROPPABLE = "kFrozenPayloadDroppableAtSqlV5"

DAY_MS = 86_400_000
PAYLOAD_WINDOW_MS = 30 * DAY_MS
ROW_WINDOW_MS = 180 * DAY_MS
TOMBSTONE_WINDOW_MS = 30 * DAY_MS
MIN_PLAUSIBLE_MS = 946_684_800_000  # 2000-01-01T00:00:00Z
DRAIN_PASSES = 240
DRAIN_BUDGET_MS = 5 * 60_000
PAYLOAD_OVERDUE_MS = 31 * DAY_MS
# The cap each pass's drain loop compares its result with, by the pass it calls.
DRAIN_CAPS = {"run_payload_pass": "kPayloadDropCapPerPass",
              "run_request_pass": "kRowPruneCapPerPass",
              "run_tombstone_pass": "kTombstonePruneCapPerPass"}
TERMINAL_STATES = {"delivered", "dead", "cancelled", "expired", "abandoned"}
# The four ended states a request can be pruned or dropped in whatever its ordering key; `dead` is
# selected only without a key.
UNKEYED_ENDED_STATES = {"delivered", "cancelled", "expired", "abandoned"}
DEAD_UNKEYED = r"\(\s*state\s*=\s*'dead'\s+AND\s+ordering_key\s+IS\s+NULL\s*\)"
# The pinned texts of kPrunableAtSql and kPayloadDroppableAtSql (whitespace is ignored in the
# comparison).
CANON_EXPR = (
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
CANON_PAYLOAD_EXPR = (
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
# The texts migrations 3 and 4 applied: `dead` was an ended state whatever its ordering key (there
# was none). The frozen copies in those migrations must stay equal to these.
CANON_V3_EXPR = (
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
CANON_V4_EXPR = (
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END")
# The one SET list of the payload pass. It leaves updated_at alone (the evidence window keeps
# counting from the end of the request) and stamps the drop (which nulls CANON_PAYLOAD_EXPR).
CANON_SET = "variables = ''::bytea, payload_dropped_at = now()"
PROCESS_CLOCKS = {
    "system_clock", "steady_clock", "high_resolution_clock", "file_clock", "utc_clock",
    "clock_gettime", "gettimeofday", "localtime", "gmtime", "time_t", "ftime", "time",
}
CHRONO_MS = {"milliseconds": 1, "seconds": 1000, "minutes": 60_000, "hours": 3_600_000,
             "days": 86_400_000}

REQUEST_TABLE = "outbound_request_store.request"
TOMBSTONE_TABLE = "outbound_request_store.dedup_tombstone"
# What each pass must hold, by its `.store_label`: the target, the timestamp, the named constants
# and the meta keys. `update` is true for the one pass that changes rows instead of deleting them.
SPECS = {
    "outbound_request_store.payload": dict(
        label="the payload pass", table=REQUEST_TABLE, ts=CANON_PAYLOAD_EXPR, ts_name=DROPPABLE,
        window="kPayloadRetentionMs", window_ms=PAYLOAD_WINDOW_MS, cap="kPayloadDropCapPerPass",
        cap_value=1000, anchor="payload_prune_anchor", settled="payload_prune_settled",
        facts="payload_prune_facts", lock="outbound_request_store:retention_payload",
        update=True),
    "outbound_request_store.request": dict(
        label="the request pass", table=REQUEST_TABLE, ts=CANON_EXPR, ts_name=PRUNABLE,
        window="kRowRetentionMs", window_ms=ROW_WINDOW_MS, cap="kRowPruneCapPerPass",
        cap_value=1000, anchor="request_prune_anchor", settled="request_prune_settled",
        facts="request_prune_facts", lock="outbound_request_store:retention_request",
        update=False),
    "outbound_request_store.dedup_tombstone": dict(
        label="the tombstone pass", table=TOMBSTONE_TABLE, ts="pruned_at_ms",
        ts_name="pruned_at_ms", window="kTombstoneRetentionMs", window_ms=TOMBSTONE_WINDOW_MS,
        cap="kTombstonePruneCapPerPass", cap_value=5000, anchor="tombstone_prune_anchor",
        settled="tombstone_prune_settled", facts="tombstone_prune_facts",
        lock="outbound_request_store:retention_tombstone", update=False),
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
    if len(blocks) != len(SPECS):
        return [f"{rel}: expected exactly {len(SPECS)} ClockGuardedPruneSpec initialisers (the "
                f"payload pass, the request pass and the tombstone pass), found {len(blocks)}"]
    by_label = {}
    for b in blocks:
        b["store_label"] = values.string_of(b["fields"].get("store_label", [])) or ""
        by_label.setdefault(b["store_label"], []).append(b)
        for part in b["bad"]:
            found.append(f"{rel}: a spec initialiser is not designated ({part}); name every field")
    for store_label in SPECS:
        if len(by_label.get(store_label, [])) != 1:
            found.append(f"{rel}: expected one spec with .store_label = \"{store_label}\", found "
                         f"{len(by_label.get(store_label, []))}")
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
    for store_label, want in SPECS.items():
        b = by_label[store_label][0]
        label = want["label"]
        table = str_field(label, b, "target_table")
        if table != want["table"]:
            found.append(f"{rel}: {label} .target_table is not {want['table']}")
        ts = str_field(label, b, "ts_column")
        if ts is None or nospace(ts) != nospace(want["ts"]):
            found.append(f"{rel}: {label} .ts_column is not {want['ts_name']}")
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
        texts[store_label] = (lock, [str_field(label, b, k + "_key") for k in
                                     ("anchor", "settled", "facts")],
                              str_field(label, b, "now_expr"))
        now = texts[store_label][2]
        if now is None or "now()" not in nospace(now).lower() or "1000" not in nospace(now):
            found.append(f"{rel}: {label} .now_expr is not the database clock in milliseconds")
        win = need(label, b, "retention_window")
        if win and _single_id(win) != want["window"]:
            found.append(f"{rel}: {label} .retention_window is not {want['window']}")
        window = int_field(label, b, "retention_window")
        if window is not None and window != want["window_ms"]:
            found.append(f"{rel}: {label} window is {window} ms, not {want['window_ms']}")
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
                found.append(f"{rel}: {label} sets .{field}; no pass uses an optional statement "
                             "slot (the trigger replaces the hook)")
        for field in ("cutoff_align", "lock_timeout_ms"):
            if field in b["fields"]:
                try:
                    if values.int_of(b["fields"][field]) != 0:
                        found.append(f"{rel}: {label} sets .{field} to a non-zero value")
                except ValueError:
                    found.append(f"{rel}: {label} .{field} is not a plain integer")
        # a set update_set_sql turns the capped DELETE into an UPDATE: only the payload pass, and
        # only with the one pinned SET list
        if want["update"]:
            sql = str_field(label, b, "update_set_sql")
            if sql is None or nospace(sql) != nospace(CANON_SET):
                found.append(f"{rel}: {label} .update_set_sql is not the pinned SET text "
                             f"({CANON_SET})")
        elif "update_set_sql" in b["fields"]:
            sql = values.string_of(b["fields"]["update_set_sql"])
            if sql is None or sql.strip():
                found.append(f"{rel}: {label} sets .update_set_sql; only the payload pass changes "
                             "rows instead of deleting them")
    # the three passes are told apart by their own lock, keys and clock
    lock_texts = [t[0] for t in texts.values()]
    if None not in lock_texts and len(set(lock_texts)) != len(lock_texts):
        found.append(f"{rel}: two passes share one advisory lock key")
    keys = [k for t in texts.values() for k in t[1]]
    if len(set(keys)) != len(keys):
        found.append(f"{rel}: two passes share a retention_meta key")
    if len({t[2] for t in texts.values()}) != 1:
        found.append(f"{rel}: the passes read different clocks (.now_expr differs)")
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


def index_statement(toks, fn, frozen, index, expr):
    """The SQL of the `CREATE INDEX <index>` statement in the body of `fn` with the frozen constant
    `frozen` (and a local alias of it) put in as `expr`, or None when the statement is not in the
    body of `fn`."""
    body = function_body(toks, fn)
    if body is None:
        return None
    lo, hi = body
    names = {frozen}
    for i in range(lo + 2, hi):
        if base(toks[i].text) == frozen and toks[i].kind == "id" and toks[i - 1].text in (
                "{", "=", "(") and toks[i - 2].kind == "id":
            names.add(toks[i - 2].text)
    start = next((i for i in range(lo, hi) if toks[i].kind == "str"
                  and re.search(r"CREATE\s+INDEX\s+" + index + r"\b", toks[i].text)), None)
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


def _states_of(expr):
    m = re.search(r"\bstate\s+IN\s*\(([^)]*)\)", expr, re.I)
    return set(re.findall(r"'([^']*)'", m.group(1))) if m else None


def one_expression_problems(values, name, canon, flags, forbidden):
    """The findings on the string constant `name`: the four ended states that never hold an
    ordering key, `dead` only without a key, `flags` (regex lines the expression must hold),
    nothing in `forbidden`, dated by updated_at, equal to `canon`. Returns (findings, the expression
    text or None)."""
    found = []
    expr = values.string_of(values.defs.get(name, []))
    if expr is None:
        return [f"{STORE_HPP}: no {name} string constant"], None
    if _states_of(expr) != UNKEYED_ENDED_STATES:
        found.append(f"{STORE_HPP}: {name} must list exactly the four ended states "
                     f"{sorted(UNKEYED_ENDED_STATES)} in its state list; `dead` is not one of "
                     "them")
    if len(re.findall(r"'dead'", expr)) != 1 or not re.search(DEAD_UNKEYED, expr, re.I):
        found.append(f"{STORE_HPP}: {name} must name `dead` once, as (state = 'dead' AND "
                     "ordering_key IS NULL): a dead request that carries an ordering key blocks "
                     "its key and is never selected")
    for pattern, what in flags:
        if not re.search(pattern, expr, re.I):
            found.append(f"{STORE_HPP}: {name} {what}")
    for flag in forbidden:
        if re.search(r"\b" + flag + r"\b", expr):
            found.append(f"{STORE_HPP}: {name} must not name {flag}")
    if not re.search(r"\bupdated_at\b", expr):
        found.append(f"{STORE_HPP}: {name} is not dated by updated_at")
    if nospace(expr) != nospace(canon):
        found.append(f"{STORE_HPP}: {name} differs from the pinned text; changing it "
                     "means a new migration and changing this gate on purpose")
    return found, expr


def migration_index_problems(toks, store_values, fn, frozen, live, index, expected_text):
    """The migration `fn` builds `index` from the frozen literal `frozen`, which equals
    `expected_text` (the text the migration applied: for migrations 3 and 4 the pinned old text,
    for migration 5 the live constant's text today), and never names the live constant `live`."""
    found = []
    body = function_body(toks, fn)
    if body is None:
        return [f"{STORE_CPP}: no {fn}() function"]
    if any(t.kind == "id" and base(t.text) == live for t in toks[body[0]:body[1]]):
        found.append(f"{STORE_CPP}: {fn}() names {live}; a migration reads its own frozen copy "
                     f"({frozen}), so a later change to the constant cannot change its hash")
    frozen_text = store_values.string_of(store_values.defs.get(frozen, []))
    if frozen_text is None:
        return found + [f"{STORE_CPP}: no {frozen} string constant"]
    if expected_text is not None and nospace(frozen_text) != nospace(expected_text):
        found.append(f"{STORE_CPP}: {frozen} differs from the text it must hold ({live} today, "
                     "or the text the migration applied); a frozen copy changes only with a new "
                     "migration that recreates the index")
    sql = index_statement(toks, fn, frozen, index, frozen_text)
    ns = re.escape(nospace(frozen_text))
    if sql is None or not re.fullmatch(
            r"CREATEINDEX" + index + r"ONrequest\(+" + ns + r"\)+WHERE\(*" + ns
            + r"\)*ISNOTNULL;?", nospace(sql)):
        found.append(f"{STORE_CPP}: {fn}() has no `CREATE INDEX {index} ON request ((expr)) WHERE "
                     f"(expr) IS NOT NULL` whose two expressions are {frozen}")
    return found


def migration_v4_problems(toks):
    """Migration 4 adds the column and the CHECK that only an ended state may carry it."""
    body = function_body(toks, V4_FN)
    if body is None:
        return [f"{STORE_CPP}: no {V4_FN}() function"]
    sql = nospace("".join(t.text for t in toks[body[0]:body[1]] if t.kind == "str"))
    found = []
    if "ALTERTABLErequestADDCOLUMNpayload_dropped_atTIMESTAMPTZ;" not in sql:
        found.append(f"{STORE_CPP}: {V4_FN}() does not add request.payload_dropped_at "
                     "TIMESTAMPTZ")
    m = re.search(r"ADDCONSTRAINTrequest_payload_drop_needs_endCHECK\(payload_dropped_atISNULLOR"
                  r"stateIN\(([^)]*)\)\)", sql)
    if not m or set(re.findall(r"'([^']*)'", m.group(1))) != TERMINAL_STATES:
        found.append(f"{STORE_CPP}: {V4_FN}() has no CHECK request_payload_drop_needs_end "
                     "(payload_dropped_at IS NULL OR state IN the five terminal states)")
    return found


def migration_v5_problems(toks):
    """Migration 5 adds the ordering key, its sequence number and sequence, their CHECKs and
    indexes, and recreates the per-submitter queue index from the text of the queue cap. The claim
    index takes its state list from the frozen copy kFrozenOrderingBlockingStatesSqlV5 and the
    queue index its predicate from kFrozenCountsTowardCapSqlV5, not from the live constants."""
    body = function_body(toks, V5_FN)
    if body is None:
        return [f"{STORE_CPP}: no {V5_FN}() function"]
    sql = nospace("".join(t.text for t in toks[body[0]:body[1]] if t.kind == "str"))
    names = {t.text for t in toks[body[0]:body[1]] if t.kind == "id"}
    found = []
    for want, what in (
            ("CREATESEQUENCErequest_ordering_seqCACHE1;", "the sequence request_ordering_seq with CACHE 1"),
            ("ALTERTABLErequestADDCOLUMNordering_keyTEXTCHECK(ordering_keyISNULLORordering_key~"
             "'^[A-Za-z0-9._:-]{1,128}$');", "request.ordering_key TEXT with the caller key's "
             "charset and length CHECK"),
            ("ALTERTABLErequestADDCOLUMNordering_seqBIGINT;", "request.ordering_seq BIGINT"),
            ("ALTERSEQUENCErequest_ordering_seqOWNEDBYrequest.ordering_seq;",
             "the sequence owned by request.ordering_seq"),
            ("ALTERTABLErequestADDCONSTRAINTrequest_ordering_seq_with_keyCHECK("
             "(ordering_keyISNULL)=(ordering_seqISNULL));",
             "the CHECK that a key and its sequence number come together"),
            ("CREATEUNIQUEINDEXrequest_ordering_seq_idxONrequest(ordering_seq)WHEREordering_seq"
             "ISNOTNULL;", "the unique index on the sequence number"),
            ("CREATEINDEXrequest_ordering_block_idxONrequest(connection_id,submitter,"
             "ordering_key,ordering_seq)WHEREordering_keyISNOTNULLANDstateIN();",
             "the partial claim index on the blocking states"),
            ("DROPINDEXIFEXISTSrequest_prune_idx;", "the drop of the old prune index"),
            ("DROPINDEXIFEXISTSrequest_payload_drop_idx;",
             "the drop of the old payload-drop index"),
            ("DROPINDEXIFEXISTSrequest_submitter_queue_idx;",
             "the drop of the old per-submitter queue index"),
            ("CREATEINDEXrequest_submitter_queue_idxONrequest(submitter)WHERE;",
             "the per-submitter queue index")):
        if want not in sql:
            found.append(f"{STORE_CPP}: {V5_FN}() does not have {what}")
    for ident, what in (("kFrozenOrderingBlockingStatesSqlV5", "the claim index's state list"),
                        ("kFrozenCountsTowardCapSqlV5", "the per-submitter queue index's predicate")):
        if ident not in names:
            found.append(f"{STORE_CPP}: {V5_FN}() does not take {what} from its frozen copy "
                         f"{ident}")
    return found


def expression_problems(values, store_values, store_cpp_toks):
    found, prunable = one_expression_problems(
        values, PRUNABLE, CANON_EXPR,
        [(r"\bAND\s+NOT\s+audit_owed\b", "does not exclude a row with audit_owed set"),
         (r"\bAND\s+NOT\s+submit_audit_owed\b",
          "does not exclude a row with submit_audit_owed set")], [])
    more, droppable = one_expression_problems(
        values, DROPPABLE, CANON_PAYLOAD_EXPR,
        [(r"\bAND\s+payload_dropped_at\s+IS\s+NULL\b",
          "does not exclude a request whose payload is already dropped")],
        ["audit_owed", "submit_audit_owed"])
    found += more
    # migrations 3 and 4: the frozen copies are the texts they applied, not the constants' texts
    found += migration_index_problems(store_cpp_toks, store_values, V3_FN, FROZEN_V3, PRUNABLE,
                                      "request_prune_idx", CANON_V3_EXPR)
    found += migration_index_problems(store_cpp_toks, store_values, V4_FN, FROZEN_V4, DROPPABLE,
                                      "request_payload_drop_idx", CANON_V4_EXPR)
    # migration 5: copies that equal the constants today
    found += migration_index_problems(store_cpp_toks, store_values, V5_FN, FROZEN_V5_PRUNABLE,
                                      PRUNABLE, "request_prune_idx", prunable)
    found += migration_index_problems(store_cpp_toks, store_values, V5_FN, FROZEN_V5_DROPPABLE,
                                      DROPPABLE, "request_payload_drop_idx", droppable)
    found += migration_v4_problems(store_cpp_toks)
    found += migration_v5_problems(store_cpp_toks)
    return found


def _assert_holds(toks_by_file, greater, lesser):
    """True when some static_assert states `greater... >= lesser` (or `lesser <= greater...`), the
    names compared by prefix for `greater` and exactly for `lesser`."""
    for toks in toks_by_file:
        for i, t in enumerate(toks):
            if t.kind == "id" and base(t.text) == "static_assert" and i + 1 < len(toks) \
                    and toks[i + 1].text == "(":
                inner = toks[i + 2:match_close(toks, i + 1)]
                names = [(k, base(x.text)) for k, x in enumerate(inner) if x.kind == "id"]
                big = [k for k, n in names if n.startswith(greater)]
                small = [k for k, n in names if n == lesser]
                ops = [(k, x.text) for k, x in enumerate(inner) if x.text in (">=", "<=")]
                if big and small and ops:
                    k, op = ops[0]
                    if (op == ">=" and big[0] < small[0]) or (op == "<=" and small[0] < big[0]):
                        return True
    return False


def static_assert_problems(toks_by_file):
    found = []
    if not _assert_holds(toks_by_file, "kTombstoneRetention", "kMaxDedupWindow"):
        found.append(f"{RETENTION_HPP}: no static_assert(kTombstoneRetention... >= "
                     "kMaxDedupWindow)")
    if not _assert_holds(toks_by_file, "kRowRetention", "kPayloadRetention"):
        found.append(f"{RETENTION_HPP}: no static_assert(kRowRetention >= kPayloadRetention)")
    return found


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


def _drain_loop_problems(toks, call):
    """Findings for the `for` loop that holds the pass call at toks[call]."""
    name = base(toks[call].text)
    who = f"server.cpp: the drain of {name}()"
    body = enclosing_open(toks, call)
    if not body or toks[body - 1].text != ")":
        return [f"{who} is not the body of a for loop"]
    depth, k = 0, body - 1
    while k >= 0:
        if toks[k].text == ")":
            depth += 1
        elif toks[k].text == "(":
            depth -= 1
            if depth == 0:
                break
        k -= 1
    if k < 1 or toks[k - 1].text != "for":
        return [f"{who} is not the body of a for loop"]
    f = k - 1
    header = toks[k + 1:body - 1]
    ids = [base(t.text) for t in header if t.kind == "id"]
    found = []
    if "kPruneDrainPasses" not in ids:
        found.append(f"{who} is not bounded by kPruneDrainPasses")
    if "stop_requested_" not in ids or ("kPruneDrainPasses" in ids
                                         and ids.index("stop_requested_")
                                         < ids.index("kPruneDrainPasses")):
        found.append(f"{who} has no stop_requested_ check after the statement count")
    spent = [i for i, t in enumerate(header)
             if t.kind == "id" and base(t.text) == "drain_budget_spent"
             and i + 1 < len(header) and header[i + 1].text == "(" and i and header[i - 1].text == "!"]
    # The start is a `const auto <name> = std::chrono::steady_clock::now();` just before the loop.
    start = None
    if (f >= 6 and toks[f - 1].text == ";" and toks[f - 2].text == ")" and toks[f - 3].text == "("
            and toks[f - 4].kind == "id" and toks[f - 4].text.split("::")[-2:] == ["steady_clock", "now"]
            and toks[f - 5].text == "=" and toks[f - 6].kind == "id"):
        start = toks[f - 6].text
    if len(spent) != 1:
        found.append(f"{who} has no `!drain_budget_spent(...)` condition")
    else:
        close = match_close(header, spent[0] + 1)
        args = header[spent[0] + 2:close]
        clock = any(t.kind == "id" and t.text.split("::")[-2:] == ["steady_clock", "now"]
                    for t in args)
        if not clock or start is None or not any(t.kind == "id" and t.text == start for t in args):
            found.append(f"{who} does not pass drain_budget_spent the time since the "
                         "steady_clock reading taken just before the loop")
        if "stop_requested_" in ids and ids.index("drain_budget_spent") < ids.index(
                "stop_requested_"):
            found.append(f"{who} checks the budget before the stop request")
    found += _drain_header_problems(header, who)
    found += _drain_break_problems(toks, call, body, who, name)
    return found


def _split_top_level(part, sep):
    """`part` cut at every top-level token `sep` (brackets are not entered)."""
    pieces, cur, depth = [], [], 0
    for t in part:
        if t.kind == "op" and t.text in _OPEN:
            depth += 1
        elif t.kind == "op" and t.text in _CLOSE:
            depth -= 1
        if depth == 0 and t.kind == "op" and t.text == sep:
            pieces.append(cur)
            cur = []
        else:
            cur.append(t)
    pieces.append(cur)
    return pieces


def _drain_header_problems(header, who):
    """The loop header is `int <v> = 0; <v> < kPruneDrainPasses && !stop_requested_.load(...) &&
    !drain_budget_spent(...); ++<v>`: the operators, the joins and the increment are pinned, not
    only the names."""
    shape = f"{who} does not have the header `int <i> = 0; <i> < kPruneDrainPasses && "
    shape += "!stop_requested_.load(...) && !drain_budget_spent(...); ++<i>`"
    parts = _split_top_level(header, ";")
    if len(parts) != 3:
        return [shape]
    init, cond, inc = ([t.text for t in p] for p in parts)
    if len(init) != 4 or init[0] != "int" or init[2:] != ["=", "0"] \
            or not re.fullmatch(r"[A-Za-z_]\w*", init[1]):
        return [f"{who} does not start its counter at 0 (`int <i> = 0`)"]
    var = init[1]
    if inc != ["+", "+", var]:
        return [f"{who} does not end its header with `++{var}`"]
    terms = _split_top_level(parts[1], "&&")
    if len(terms) != 3 or any(t.kind == "op" and t.text == "||" for t in parts[1]):
        return [f"{who} does not join its three conditions with `&&`"]
    count, stop, spent = ([t.text for t in term] for term in terms)
    if len(count) != 3 or count[0] != var or count[1] != "<" or base(count[2]) != "kPruneDrainPasses":
        return [f"{who} does not test `{var} < kPruneDrainPasses`"]
    if len(stop) < 2 or stop[0] != "!" or base(stop[1]) != "stop_requested_":
        return [f"{who} does not test `!stop_requested_`"]
    if len(spent) < 2 or spent[0] != "!" or base(spent[1]) != "drain_budget_spent":
        return [f"{who} does not test `!drain_budget_spent(...)`"]
    return []


def _drain_break_problems(toks, call, body, who, name):
    """The loop's one `break` is `if (<result> != <its own cap>) break;`, where <result> is what
    the pass call returned: the variable it was assigned to, or the call itself."""
    cap = DRAIN_CAPS[name]
    want = f"{who} does not break exactly on `<result> != {cap}`"
    close_body = match_close(toks, body)
    inner = toks[body + 1:close_body]
    breaks = [i for i, t in enumerate(inner) if t.kind == "id" and t.text == "break"]
    if len(breaks) != 1:
        return [want]
    # What the call returned: `<var> = <object> -> <pass> (` names a variable; a call used in the
    # condition names itself.
    eq = call - 1
    while eq > body and (toks[eq].kind == "id" or toks[eq].text in ("->", ".")):
        eq -= 1
    if toks[eq].text == "=" and eq - 1 > body and toks[eq - 1].kind == "id":
        result = [toks[eq - 1].text]
    else:
        start = call
        while start - 1 > body and (toks[start - 1].kind == "id" or toks[start - 1].text in ("->", ".")):
            start -= 1
        result = [t.text for t in toks[start:call + 1]] + ["(", ")"]
    b = breaks[0]
    # `if ( <cond> ) break ;`
    if b < 1 or inner[b - 1].text != ")" or b + 1 >= len(inner) or inner[b + 1].text != ";":
        return [want]
    depth, k = 0, b - 1
    while k >= 0:
        if inner[k].text == ")":
            depth += 1
        elif inner[k].text == "(":
            depth -= 1
            if depth == 0:
                break
        k -= 1
    if k < 1 or inner[k - 1].text != "if":
        return [want]
    cond = inner[k + 1:b - 1]
    texts = [t.text for t in cond]
    if (len(cond) != len(result) + 2 or texts[:len(result)] != result
            or texts[len(result)] != "!=" or cond[-1].kind != "id" or base(cond[-1].text) != cap):
        return [want]
    return []


def _gauge_refresh_problems(toks):
    """The store's depth gauges are read in finish_request_drain() and nowhere else in the
    retention file: a pass that read them would read them after every statement of a drain."""
    body = function_body(toks, "finish_request_drain")
    if body is None:
        return [f"{RETENTION_CPP}: no finish_request_drain() function"]
    reads = [i for i, t in enumerate(toks) if t.kind == "id" and base(t.text) == "refresh_depth_gauges"
             and i + 1 < len(toks) and toks[i + 1].text == "("]
    found = []
    if not any(body[0] < i < body[1] for i in reads):
        found.append(f"{RETENTION_CPP}: finish_request_drain() does not read the depth gauges")
    if any(not body[0] < i < body[1] for i in reads):
        found.append(f"{RETENTION_CPP}: the depth gauges are read outside finish_request_drain(); "
                     "a pass would read them after each statement of a drain")
    return found


def _drain_budget_problems(toks):
    body = function_body(toks, "drain_budget_spent")
    if body is None:
        return [f"{RETENTION_HPP}: no drain_budget_spent() function"]
    inner = toks[body[0]:body[1]]
    if not (any(t.kind == "id" and base(t.text) == "kPruneDrainBudget" for t in inner)
            and any(t.text == ">=" for t in inner)):
        return [f"{RETENTION_HPP}: drain_budget_spent() does not compare the elapsed time "
                ">= kPruneDrainBudget"]
    return []


def _finish_drain_problems(toks, calls):
    """The request drain ends with ONE `outbound_request_retention_->finish_request_drain();`, the
    statement right after the closing brace of the request loop: the store's depth gauges are read
    once per drain, not after each statement."""
    who = "server.cpp: the request drain"
    req = [c for c in calls if base(toks[c].text) == "run_request_pass"]
    fin = member_call(toks, "outbound_request_retention_", "finish_request_drain")
    if len(req) != 1:
        return []  # reported by the call-count check
    if len(fin) != 1:
        return [f"{who} is not followed by exactly one finish_request_drain() call "
                f"(found {len(fin)})"]
    body = enclosing_open(toks, req[0])
    if body is None or fin[0] != match_close(toks, body) + 1:
        return [f"{who} is not followed directly by the finish_request_drain() call"]
    return []


def server_problems(server_toks, other_srcs):
    found = []
    block = server_block(server_toks)
    if isinstance(block, str):
        found.append(block)
    calls = call_indices(server_toks, PASS_NAMES)
    called = [base(server_toks[c].text) for c in calls]
    for name in PASS_NAMES:
        if name not in called:
            found.append(f"server.cpp: {name}() is never called")
        elif called.count(name) > 1:
            found.append(f"server.cpp: {name}() is called {called.count(name)} times; the drain "
                         "of each pass is one loop")
    first = [called.index(n) for n in PASS_NAMES if n in called]
    if len(first) == len(PASS_NAMES) and first != sorted(first):
        found.append("server.cpp: the drains are not in the order payload, request, tombstone "
                     f"(found {', '.join(dict.fromkeys(called))})")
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
    for c in calls:
        if base(server_toks[c].text) in DRAIN_CAPS:
            found += _drain_loop_problems(server_toks, c)
    found += _finish_drain_problems(server_toks, calls)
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


def _overdue_problems(store_toks):
    """The overdue gauge's count is built from the live payload expression (the index's own text)
    and bound with kPayloadOverdueAfterMs."""
    body = function_body(store_toks, "payload_overdue_count_sql")
    if body is None:
        return [f"{STORE_CPP}: no payload_overdue_count_sql() function"]
    inner = store_toks[body[0]:body[1]]
    text = nospace("".join(t.text for t in inner if t.kind == "str"))
    found = []
    if not any(t.kind == "id" and base(t.text) == DROPPABLE for t in inner):
        found.append(f"{STORE_CPP}: payload_overdue_count_sql() does not use {DROPPABLE}")
    for need in ("ISNOTNULL", "<(EXTRACT(EPOCHFROMnow())*1000)::bigint-$1::bigint",
                 "octet_length(variables)>0"):
        if need not in text:
            found.append(f"{STORE_CPP}: payload_overdue_count_sql() lacks `{need}`")
    if sum(1 for t in store_toks if t.kind == "id" and base(t.text) == "kPayloadOverdueAfterMs") != 1:
        found.append(f"{STORE_CPP}: the overdue count is not bound with kPayloadOverdueAfterMs "
                     "exactly once")
    return found


def _render(toks):
    """String literals as written, identifiers as `<name>` and member dots; every other operator
    is dropped, so the text does not move with spacing, line breaks or the `+` between pieces."""
    out = []
    for t in toks:
        if t.kind == "str":
            out.append(t.text)
        elif t.kind == "id":
            out.append("<" + t.text + ">")
        elif t.kind == "op" and t.text == ".":
            out.append(".")
    return "".join(out)


def _render_exact(toks):
    """Like `_render`, but every operator and number is kept, so a negation, a comparison or a
    swapped branch changes the text. Spacing and line breaks still do not."""
    out = []
    for t in toks:
        if t.kind == "str":
            out.append(repr(t.text))
        elif t.kind == "id":
            out.append("<" + t.text + ">")
        else:
            out.append(t.text)
    return "".join(out)


def _initialiser(toks, name):
    """The tokens of `name = <initialiser>;` (up to the `;` outside any bracket), or None."""
    for i, t in enumerate(toks):
        if (t.kind == "id" and t.text == name and i + 1 < len(toks)
                and toks[i + 1].kind == "op" and toks[i + 1].text == "="):
            depth = 0
            for j in range(i + 2, len(toks)):
                u = toks[j]
                if u.kind != "op":
                    continue
                if u.text in _OPEN:
                    depth += 1
                elif u.text in _CLOSE:
                    depth -= 1
                elif u.text == ";" and depth == 0:
                    return toks[i + 2:j]
    return None


CAPPED_HEAD = " WHERE ctid IN (SELECT ctid FROM "
CAPPED_TAIL = " < $1::bigint LIMIT $2::integer<row_lock>)<outer_cutoff> RETURNING 1"
OUTER_CUTOFF = ("<update_mode>?<std::string>{}:" + repr(" AND ((") + "+<q>(<spec>.<ts_column>)+"
                + repr(") < $1::bigint) IS TRUE"))


def guard_delete_problems(toks):
    """The helper's capped statement ends with the outer repeat of the cutoff, and the repeat is
    the text above in delete mode and empty in update mode. The repeat's initialiser is compared
    with every operator kept, so a negated or swapped condition is a finding."""
    heads = [i for i, t in enumerate(toks) if t.kind == "str" and t.text == CAPPED_HEAD]
    if len(heads) != 1:
        return [f"{GUARD_CPP}: {len(heads)} capped statements found, expected exactly one"]
    depth = 0
    for j in range(heads[0] - 1, -1, -1):
        t = toks[j]
        if t.kind == "op":
            if t.text == ")":
                depth += 1
            elif t.text == "(":
                if depth == 0:
                    break
                depth -= 1
    else:
        return [f"{GUARD_CPP}: the capped statement is not inside a call"]
    statement = _render(toks[j + 1:match_close(toks, j)])
    found = []
    if not statement.endswith(CAPPED_TAIL):
        found.append(f"{GUARD_CPP}: the capped statement does not end with the subselect's LIMIT, "
                     "the row lock, the closing parenthesis, outer_cutoff and RETURNING 1; the "
                     "delete must repeat the age test outside the subselect")
    init = _initialiser(toks, "outer_cutoff")
    if init is None or _render_exact(init) != OUTER_CUTOFF:
        found.append(f"{GUARD_CPP}: outer_cutoff is not empty in update mode and ` AND ((<ts>) < "
                     "$1::bigint) IS TRUE` otherwise")
    return found


# --- the whole gate ----------------------------------------------------------------------------
_DELETE_RE = re.compile(
    r'\b(?:DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+(?:ONLY\s+)?(?:"?\w+"?\s*\.\s*)?"?('
    + "|".join(OUTBOUND_TABLES) + r')"?\b', re.I)
_PAYLOAD_WRITE_RE = re.compile(r"(?<![\w.])(variables|payload_dropped_at)\s*=(?!=)", re.I)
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

    # 1. no hand-written delete of the three tables, no write of a payload but the pinned SET
    for rel in sorted(srcs):
        if is_outbound_src(rel):
            for _, text in str_groups(toks(rel)):
                m = _DELETE_RE.search(text)
                if m:
                    found.append(f"{rel}: a hand-written DELETE or TRUNCATE of {m.group(1)}; rows "
                                 "leave only through the guarded passes, the cascade and "
                                 "the trigger")
                m = _PAYLOAD_WRITE_RE.search(text)
                if m and not (rel == RETENTION_CPP and nospace(text) == nospace(CANON_SET)):
                    found.append(f"{rel}: a string literal assigns {m.group(1)}; a payload is "
                                 "emptied only by the payload pass's one update_set_sql text")
    need = (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP, GUARD_CPP)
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
    # 2. the three call sites
    found += spec_problems(toks(RETENTION_CPP), values)
    if not call_indices(toks(RETENTION_CPP), {"run_clock_guarded_prune"}):
        found.append(f"{RETENTION_CPP}: does not call pg::run_clock_guarded_prune")
    for name, want in (("kPruneDrainPasses", DRAIN_PASSES), ("kPruneDrainBudget", DRAIN_BUDGET_MS),
                       ("kPayloadOverdueAfter", PAYLOAD_OVERDUE_MS)):
        try:
            if values.named_int(name) != want:
                found.append(f"{RETENTION_HPP}: {name} is not {want}")
        except ValueError:
            found.append(f"{RETENTION_HPP}: no {name} constant")
    found += _drain_budget_problems(toks(RETENTION_HPP))
    found += _gauge_refresh_problems(toks(RETENTION_CPP))
    found += _overdue_problems(toks(STORE_CPP))
    for rel in RETENTION_FILES + (STORE_HPP, STORE_CPP):
        for t in toks(rel):
            if t.kind == "id" and PROCESS_CLOCKS & set(t.text.split("::")):
                found.append(f"{rel}: names a process clock ({t.text}); every time here is "
                             "Postgres now() in SQL")
    # 3. the two expressions and the migrations
    store_defs, store_types = const_defs(toks(STORE_CPP))
    found += expression_problems(values, Values(store_defs, store_types), toks(STORE_CPP))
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
    # 7. the helper's capped delete repeats the cutoff outside the subselect
    found += guard_delete_problems(toks(GUARD_CPP))
    return found


def sources(root=ROOT):
    root = pathlib.Path(root)
    out = {}
    for ext in ("*.cpp", "*.hpp"):
        for p in sorted((root / SRC).glob(ext)):
            out[SRC + p.name] = p.read_text(encoding="utf-8", errors="replace")
    guard = root / GUARD_CPP
    if guard.is_file():
        out[GUARD_CPP] = guard.read_text(encoding="utf-8", errors="replace")
    return out


# --- synthetic inputs for the self-test ---------------------------------------------------------
GOOD_STORE_HPP = """#pragma once
namespace yuzu::server::outbound {
/// The blocking states.
inline constexpr const char* kOrderingBlockingStatesSql =
    "'pending','sending','retry_wait','needs_resolution','dead'";
inline constexpr const char* kCountsTowardCapSql =
    "state IN ('pending','sending','retry_wait','needs_resolution') "
    "OR (state = 'dead' AND ordering_key IS NOT NULL)";
/// The prune expression.
inline constexpr const char* kPrunableAtSql =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
/// The payload-drop expression.
inline constexpr const char* kPayloadDroppableAtSql =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
}
"""

GOOD_STORE_CPP = """#include "outbound_request_store.hpp"
namespace yuzu::server::outbound {
namespace {
constexpr const char* kEnqueueLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:enqueue', 0))";
// DELETE FROM request is only a comment here
constexpr std::string_view kFrozenPrunableAtSqlV3 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr std::string_view kFrozenPayloadDroppableAtSqlV4 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr std::string_view kFrozenPrunableAtSqlV5 =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr std::string_view kFrozenPayloadDroppableAtSqlV5 =
    "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') "
    "OR (state = 'dead' AND ordering_key IS NULL)) "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr std::string_view kFrozenOrderingBlockingStatesSqlV5 =
    "'pending','sending','retry_wait','needs_resolution','dead'";
constexpr std::string_view kFrozenCountsTowardCapSqlV5 =
    "state IN ('pending','sending','retry_wait','needs_resolution') "
    "OR (state = 'dead' AND ordering_key IS NOT NULL)";
std::string migration_v3_sql() {
    const std::string prunable{kFrozenPrunableAtSqlV3};
    std::string sql;
    sql += "ALTER TABLE attempt ADD CONSTRAINT attempt_request_id_fkey "
           "FOREIGN KEY (request_id) REFERENCES request(id) ON DELETE CASCADE;";
    sql += "CREATE INDEX request_prune_idx ON request ((" + prunable + ")) WHERE (" + prunable +
           ") IS NOT NULL;";
    return sql;
}
std::string migration_v4_sql() {
    const std::string droppable{kFrozenPayloadDroppableAtSqlV4};
    std::string sql;
    sql += "ALTER TABLE request ADD COLUMN payload_dropped_at TIMESTAMPTZ;"
           "ALTER TABLE request ADD CONSTRAINT request_payload_drop_needs_end CHECK "
           "(payload_dropped_at IS NULL OR state IN "
           "('delivered','dead','cancelled','expired','abandoned'));";
    sql += "CREATE INDEX request_payload_drop_idx ON request ((" + droppable + ")) WHERE (" +
           droppable + ") IS NOT NULL;";
    return sql;
}
std::string migration_v5_sql() {
    const std::string prunable{kFrozenPrunableAtSqlV5};
    const std::string droppable{kFrozenPayloadDroppableAtSqlV5};
    std::string sql;
    sql += "CREATE SEQUENCE request_ordering_seq CACHE 1;"
           "ALTER TABLE request ADD COLUMN ordering_key TEXT "
           "CHECK (ordering_key IS NULL OR ordering_key ~ '^[A-Za-z0-9._:-]{1,128}$');"
           "ALTER TABLE request ADD COLUMN ordering_seq BIGINT;"
           "ALTER SEQUENCE request_ordering_seq OWNED BY request.ordering_seq;"
           "ALTER TABLE request ADD CONSTRAINT request_ordering_seq_with_key "
           "CHECK ((ordering_key IS NULL) = (ordering_seq IS NULL));"
           "CREATE UNIQUE INDEX request_ordering_seq_idx ON request (ordering_seq) "
           "WHERE ordering_seq IS NOT NULL;"
           "CREATE INDEX request_ordering_block_idx ON request "
           "(connection_id, submitter, ordering_key, ordering_seq) "
           "WHERE ordering_key IS NOT NULL AND state IN (";
    sql += kFrozenOrderingBlockingStatesSqlV5;
    sql += ");";
    sql += "DROP INDEX IF EXISTS request_prune_idx;"
           "CREATE INDEX request_prune_idx ON request ((" +
           prunable + ")) WHERE (" + prunable + ") IS NOT NULL;";
    sql += "DROP INDEX IF EXISTS request_payload_drop_idx;"
           "CREATE INDEX request_payload_drop_idx ON request ((" +
           droppable + ")) WHERE (" + droppable + ") IS NOT NULL;";
    sql += "DROP INDEX IF EXISTS request_submitter_queue_idx;"
           "CREATE INDEX request_submitter_queue_idx ON request (submitter) WHERE ";
    sql += kFrozenCountsTowardCapSqlV5;
    sql += ";";
    return sql;
}
std::string payload_overdue_count_sql() {
    const std::string expr{kPayloadDroppableAtSql};
    return "SELECT count(*) FROM outbound_request_store.request"
           " WHERE (" + expr +
           ") IS NOT NULL AND (" + expr +
           ") < (EXTRACT(EPOCH FROM now()) * 1000)::bigint - $1::bigint AND "
           "octet_length(variables) > 0";
}
void refresh() {
    run(payload_overdue_count_sql(), std::to_string(kPayloadOverdueAfterMs));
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
"""

GOOD_RET_HPP = """#pragma once
namespace yuzu::server::outbound {
inline constexpr std::chrono::milliseconds kPayloadRetention{std::chrono::hours{24 * 30}};
inline constexpr std::chrono::milliseconds kRowRetention{std::chrono::hours{24 * 180}};
inline constexpr std::chrono::milliseconds kTombstoneRetention{std::chrono::hours{24 * 30}};
inline constexpr std::chrono::milliseconds kPayloadOverdueAfter{std::chrono::hours{24 * 31}};
inline constexpr std::int64_t kPayloadRetentionMs = kPayloadRetention.count();
inline constexpr std::int64_t kRowRetentionMs = kRowRetention.count();
inline constexpr std::int64_t kTombstoneRetentionMs = kTombstoneRetention.count();
static_assert(kTombstoneRetention >= kMaxDedupWindow);
static_assert(kRowRetention >= kPayloadRetention);
inline constexpr std::int64_t kPayloadDropCapPerPass = 1000;
inline constexpr std::int64_t kRowPruneCapPerPass = 1000;
inline constexpr std::int64_t kTombstonePruneCapPerPass = 5000;
inline constexpr int kPruneDrainPasses = 240;
inline constexpr std::chrono::milliseconds kPruneDrainBudget{std::chrono::minutes{5}};
[[nodiscard]] constexpr bool drain_budget_spent(std::chrono::nanoseconds elapsed) noexcept {
    return elapsed >= kPruneDrainBudget;
}
class OutboundRequestRetention {
public:
    int run_payload_pass();
    int run_request_pass();
    int run_tombstone_pass();
};
}
"""

GOOD_RET_CPP = """#include "outbound_request_retention.hpp"
namespace yuzu::server::outbound {
namespace {
constexpr const char* kRequestTable = "outbound_request_store.request";
constexpr const char* kTombstoneTable = "outbound_request_store.dedup_tombstone";
constexpr const char* kMetaTable = "outbound_request_store.retention_meta";
constexpr const char* kNowMsExpr = "(EXTRACT(EPOCH FROM now())*1000)::bigint";
constexpr const char* kPayloadDropSetSql = "variables = ''::bytea, payload_dropped_at = now()";
constexpr std::int64_t kBigStepFloorMs = 86'400'000;
constexpr std::int64_t kImplausibilityBoundMs = 86'400'000;
constexpr std::int64_t kMinPlausibleReadingMs = 946'684'800'000;
pg::ClockGuardedPruneSpec payload_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = "outbound_request_store.payload",
        .target_table = kRequestTable,
        .ts_column = kPayloadDroppableAtSql,
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "payload_prune_anchor",
        .settled_key = "payload_prune_settled",
        .facts_key = "payload_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_payload', 0)",
        .retention_window = kPayloadRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kPayloadDropCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
        .update_set_sql = kPayloadDropSetSql,
    };
}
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
int OutboundRequestRetention::run_payload_pass() {
    return pg::run_clock_guarded_prune(pool_, payload_spec(), kPassTimeout).deleted;
}
int OutboundRequestRetention::run_request_pass() {
    return pg::run_clock_guarded_prune(pool_, request_spec(), kPassTimeout).deleted;
}
int OutboundRequestRetention::run_tombstone_pass() {
    return pg::run_clock_guarded_prune(pool_, tombstone_spec(), kPassTimeout).deleted;
}
void OutboundRequestRetention::finish_request_drain() {
    if (request_rows_deleted_.exchange(false, std::memory_order_acq_rel))
        store_.refresh_depth_gauges();
}
}
"""

GOOD_SERVER_CPP = """
namespace yuzu::server {
class ServerImpl {
    preflight_runner_thread_ = std::thread([this]() {
        for (;;) {
            constexpr int kEveryNTicks = 60;
            if (outbound_request_retention_ && !stop_requested_.load(std::memory_order_acquire) &&
                tick % kEveryNTicks == 1) {
                try {
                    YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune");
                    const auto payload_drain_start = std::chrono::steady_clock::now();
                    for (int d = 0; d < outbound::kPruneDrainPasses &&
                                    !stop_requested_.load(std::memory_order_acquire) &&
                                    !outbound::drain_budget_spent(std::chrono::steady_clock::now() -
                                                                  payload_drain_start);
                         ++d) {
                        const int dropped = outbound_request_retention_->run_payload_pass();
                        if (dropped < 0)
                            spdlog::warn("outbound payload pass did not run");
                        if (dropped != outbound::kPayloadDropCapPerPass)
                            break;
                    }
                    const auto request_drain_start = std::chrono::steady_clock::now();
                    for (int d = 0; d < outbound::kPruneDrainPasses &&
                                    !stop_requested_.load(std::memory_order_acquire) &&
                                    !outbound::drain_budget_spent(std::chrono::steady_clock::now() -
                                                                  request_drain_start);
                         ++d) {
                        const int pruned = outbound_request_retention_->run_request_pass();
                        if (pruned < 0)
                            spdlog::warn("outbound request pass did not run");
                        if (pruned != outbound::kRowPruneCapPerPass)
                            break;
                    }
                    outbound_request_retention_->finish_request_drain();
                    const auto tombstone_drain_start = std::chrono::steady_clock::now();
                    for (int d = 0; d < outbound::kPruneDrainPasses &&
                                    !stop_requested_.load(std::memory_order_acquire) &&
                                    !outbound::drain_budget_spent(std::chrono::steady_clock::now() -
                                                                  tombstone_drain_start);
                         ++d) {
                        const int pruned = outbound_request_retention_->run_tombstone_pass();
                        if (pruned < 0)
                            spdlog::warn("outbound tombstone pass did not run");
                        if (pruned != outbound::kTombstonePruneCapPerPass)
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
"""

GOOD_OTHER = "int unrelated() { return 0; }\n"
GOOD_GUARD_CPP = """namespace yuzu::server::pg {
ClockGuardedPruneOutcome run_clock_guarded_prune(PgPool& pool, const ClockGuardedPruneSpec& spec) {
    const bool update_mode = !spec.update_set_sql.empty();
    // DELETE FROM request is only a comment here
    const std::string verb =
        update_mode ? "UPDATE " + q(spec.target_table) + " SET " + q(spec.update_set_sql)
                    : "DELETE FROM " + q(spec.target_table);
    const char* const row_lock = update_mode ? " FOR UPDATE SKIP LOCKED" : "";
    const std::string outer_cutoff =
        update_mode ? std::string{} : " AND ((" + q(spec.ts_column) + ") < $1::bigint) IS TRUE";
    pg::PgResult del = pg::exec_params(
        conn,
        (verb + " WHERE ctid IN (SELECT ctid FROM " + q(spec.target_table) + " WHERE " +
         q(spec.ts_column) + " < $1::bigint LIMIT $2::integer" + row_lock + ")" + outer_cutoff +
         " RETURNING 1")
            .c_str(),
        std::vector<std::string>{std::to_string(cutoff), std::to_string(spec.cap_per_pass)});
    return out;
}
}
"""
OTHER = SRC + "outbound_other.cpp"


def good_srcs():
    return {
        STORE_HPP: GOOD_STORE_HPP, STORE_CPP: GOOD_STORE_CPP, RETENTION_HPP: GOOD_RET_HPP,
        RETENTION_CPP: GOOD_RET_CPP, SERVER_CPP: GOOD_SERVER_CPP, OTHER: GOOD_OTHER,
        GUARD_CPP: GOOD_GUARD_CPP,
    }


def in_spec(text, fn, old, new):
    """`text` with `old` replaced by `new` inside the spec function `fn` only (once)."""
    head = f"pg::ClockGuardedPruneSpec {fn}()"
    i = text.index(head)
    j = text.find("pg::ClockGuardedPruneSpec ", i + len(head))
    j = len(text) if j < 0 else j
    seg = text[i:j]
    assert seg.count(old) == 1, (fn, old)
    return text[:i] + seg.replace(old, new) + text[j:]


class RealTree(unittest.TestCase):
    def test_tree_has_no_problems(self):
        self.assertEqual(problems(sources()), [])

    def test_the_files_the_gate_reads_exist(self):
        srcs = sources()
        for rel in (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP, GUARD_CPP):
            self.assertIn(rel, srcs)

    def test_the_gate_reads_real_values(self):
        # not vacuous: the constants, the three specs and the frozen copies resolve on the real tree
        srcs = sources()
        defs, types = {}, {}
        for rel in (STORE_HPP, RETENTION_HPP, RETENTION_CPP):
            d, t = const_defs(tokenize(srcs[rel]))
            defs.update(d)
            types.update(t)
        values = Values(defs, types)
        self.assertEqual(values.named_int("kPayloadRetentionMs"), PAYLOAD_WINDOW_MS)
        self.assertEqual(values.named_int("kRowRetentionMs"), ROW_WINDOW_MS)
        self.assertEqual(values.named_int("kTombstoneRetentionMs"), TOMBSTONE_WINDOW_MS)
        self.assertEqual(values.named_int("kPayloadDropCapPerPass"), 1000)
        self.assertEqual(values.named_int("kTombstonePruneCapPerPass"), 5000)
        blocks = spec_blocks(tokenize(srcs[RETENTION_CPP]))
        self.assertEqual(len(blocks), 3)
        self.assertEqual(sorted(values.string_of(b["fields"]["store_label"]) for b in blocks),
                         sorted(SPECS))
        self.assertEqual(nospace(values.string_of(defs[PRUNABLE])), nospace(CANON_EXPR))
        self.assertEqual(nospace(values.string_of(defs[DROPPABLE])), nospace(CANON_PAYLOAD_EXPR))
        self.assertEqual(nospace(values.string_of(defs["kPayloadDropSetSql"])), nospace(CANON_SET))
        store_defs, _ = const_defs(tokenize(srcs[STORE_CPP]))
        # migrations 3 and 4 hold the texts they applied; migration 5 holds the constants' texts
        for frozen, pinned in ((FROZEN_V3, CANON_V3_EXPR), (FROZEN_V4, CANON_V4_EXPR),
                               (FROZEN_V5_PRUNABLE, CANON_EXPR),
                               (FROZEN_V5_DROPPABLE, CANON_PAYLOAD_EXPR)):
            self.assertEqual(nospace(Values(store_defs).string_of(store_defs[frozen])),
                             nospace(pinned))
        for frozen, live in ((FROZEN_V5_PRUNABLE, PRUNABLE), (FROZEN_V5_DROPPABLE, DROPPABLE)):
            self.assertEqual(nospace(Values(store_defs).string_of(store_defs[frozen])),
                             nospace(values.string_of(defs[live])))
        self.assertIsNotNone(function_body(tokenize(srcs[STORE_CPP]), V4_FN))
        self.assertIsNotNone(function_body(tokenize(srcs[STORE_CPP]), V5_FN))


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

    def spec_check(self, fn, old, new):
        m = dict(self.good)
        m[RETENTION_CPP] = in_spec(GOOD_RET_CPP, fn, old, new)
        self.assertTrue(problems(m), (fn, old, new))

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

    def test_a_handwritten_payload_write_is_caught(self):
        for stmt in ("UPDATE outbound_request_store.request SET variables = ''::bytea WHERE id = $1",
                     "UPDATE request SET variables=$1", "UPDATE request SET payload_dropped_at = now()",
                     "UPDATE request SET state = $2, variables = ''",
                     "UPDATE request SET updated_at = now(), Variables = ''::bytea"):
            for rel in (OTHER, STORE_CPP, RETENTION_CPP):
                m = dict(self.good)
                m[rel] = self.good.get(rel, "") + f'\nconst char* kMore = "{stmt}";\n'
                self.assertTrue(problems(m), (rel, stmt))
        # the pinned SET text is the one literal allowed, and only in the retention file
        m = dict(self.good)
        m[OTHER] = f'const char* k = "{CANON_SET}";\n'
        self.assertTrue(problems(m))

    def test_reads_and_checks_of_the_payload_are_not_writes(self):
        m = dict(self.good)
        m[OTHER] = ('const char* k = "SELECT variables FROM request WHERE payload_dropped_at IS '
                    'NULL";\nconst char* c = "payload_dropped_at IS NULL OR state IN (1)";\n'
                    'const char* i = "INSERT INTO request (id, variables) VALUES ($1, $2)";\n'
                    '// UPDATE request SET variables = 1\n')
        self.assertEqual(problems(m), [])

    # 2
    def test_missing_anchor_policy(self):
        old = ".missing_anchor = pg::MissingAnchorPolicy::Decline,"
        proceed = old.replace("Decline", "Proceed")
        parts = GOOD_RET_CPP.split(old)
        self.assertEqual(len(parts), 4)
        for k in range(3):  # each pass alone
            text = "".join(parts[i] + (proceed if i == k else old) for i in range(3)) + parts[3]
            m = dict(self.good)
            m[RETENTION_CPP] = text
            self.assertTrue(problems(m), k)

    def test_windows_caps_and_thresholds(self):
        rc, rh = RETENTION_CPP, RETENTION_HPP
        self.check(rc, ".retention_window = kRowRetentionMs,", ".retention_window = kTombstoneRetentionMs,")
        self.check(rc, ".retention_window = kTombstoneRetentionMs,", ".retention_window = kRowRetentionMs,")
        self.check(rc, ".retention_window = kPayloadRetentionMs,", ".retention_window = kRowRetentionMs,")
        self.check(rc, ".retention_window = kRowRetentionMs,", ".retention_window = kPayloadRetentionMs,")
        self.check(rc, ".retention_window = kRowRetentionMs,", ".retention_window = 15'552'000'000,")
        self.check(rc, ".retention_window = kPayloadRetentionMs,", ".retention_window = 2'592'000'000,")
        self.check(rh, "kPayloadRetention{std::chrono::hours{24 * 30}}",
                   "kPayloadRetention{std::chrono::hours{24}}")
        self.check(rh, "kRowRetention{std::chrono::hours{24 * 180}}",
                   "kRowRetention{std::chrono::hours{24 * 30}}")
        self.check(rh, "kRowRetention{std::chrono::hours{24 * 180}}",
                   "kRowRetention{std::chrono::hours{24 * 179}}")
        self.check(rh, "kTombstoneRetention{std::chrono::hours{24 * 30}}",
                   "kTombstoneRetention{std::chrono::hours{24 * 29}}")
        self.check(rh, "kRowRetentionMs = kRowRetention.count()", "kRowRetentionMs = 86'400'000")
        self.check(rc, ".cap_per_pass = kRowPruneCapPerPass,", ".cap_per_pass = 1000,")
        self.check(rc, ".cap_per_pass = kPayloadDropCapPerPass,", ".cap_per_pass = kRowPruneCapPerPass,")
        self.check(rc, ".cap_per_pass = kTombstonePruneCapPerPass,", ".cap_per_pass = kRowPruneCapPerPass,")
        self.check(rh, "kRowPruneCapPerPass = 1000", "kRowPruneCapPerPass = 100000")
        self.check(rh, "kPayloadDropCapPerPass = 1000", "kPayloadDropCapPerPass = 5000")
        self.check(rc, "kImplausibilityBoundMs = 86'400'000", "kImplausibilityBoundMs = 7 * 86'400'000")
        self.check(rc, "kBigStepFloorMs = 86'400'000", "kBigStepFloorMs = 2'592'000'000")
        self.check(rc, "kMinPlausibleReadingMs = 946'684'800'000", "kMinPlausibleReadingMs = 0")
        self.check(rh, "kPruneDrainPasses = 240", "kPruneDrainPasses = 12")
        self.check(rh, "kPruneDrainPasses = 240", "kPruneDrainPasses = 2400")
        self.check(rh, "kPruneDrainBudget{std::chrono::minutes{5}}",
                   "kPruneDrainBudget{std::chrono::hours{5}}")
        self.check(rh, "kPayloadOverdueAfter{std::chrono::hours{24 * 31}}",
                   "kPayloadOverdueAfter{std::chrono::hours{24 * 30}}")

    def test_each_pass_alone_is_pinned(self):
        for fn in ("payload_spec", "request_spec", "tombstone_spec"):
            for old, new in ((".big_step_floor = kBigStepFloorMs,", ".big_step_floor = kRowRetentionMs,"),
                             (".implausibility_bound = kImplausibilityBoundMs,",
                              ".implausibility_bound = kRowRetentionMs,"),
                             (".min_plausible_reading = kMinPlausibleReadingMs,",
                              ".min_plausible_reading = 0,"),
                             (".now_expr = kNowMsExpr,", '.now_expr = "now()",')):
                self.spec_check(fn, old, new)

    def test_keys_and_locks(self):
        rc = RETENTION_CPP
        self.check(rc, '.anchor_key = "tombstone_prune_anchor"', '.anchor_key = "request_prune_anchor"')
        self.check(rc, '.anchor_key = "payload_prune_anchor"', '.anchor_key = "request_prune_anchor"')
        self.check(rc, '.facts_key = "request_prune_facts"', '.facts_key = "request_prune_settled"')
        self.check(rc, '.facts_key = "payload_prune_facts"', '.facts_key = "payload_prune_settled"')
        self.check(rc, '.settled_key = "tombstone_prune_settled"', '.settled_key = "tombstone_prune_other"')
        self.check(rc, "retention_tombstone", "retention_request")
        self.check(rc, "retention_payload", "retention_request")
        self.check(rc, "retention_payload", "retention_tombstone")
        self.check(rc, "outbound_request_store:retention_request", "outbound_request_store:enqueue")
        self.check(rc, "outbound_request_store:retention_payload", "outbound_request_store:claim")
        self.check(rc, "outbound_request_store:retention_tombstone", "outbound_request_store:claim")
        self.check(rc, 'kMetaTable = "outbound_request_store.retention_meta"',
                   'kMetaTable = "outbound_request_store.other_meta"')

    def test_targets_and_labels(self):
        rc = RETENTION_CPP
        self.check(rc, ".target_table = kTombstoneTable,", ".target_table = kRequestTable,")
        self.spec_check("payload_spec", ".target_table = kRequestTable,", ".target_table = kTombstoneTable,")
        self.spec_check("request_spec", ".target_table = kRequestTable,", ".target_table = kTombstoneTable,")
        self.spec_check("payload_spec", '.store_label = "outbound_request_store.payload",',
                        '.store_label = "outbound_request_store.request",')

    def test_clock_and_hooks(self):
        rc = RETENTION_CPP
        self.check(rc, '"(EXTRACT(EPOCH FROM now())*1000)::bigint"', '"(EXTRACT(EPOCH FROM now()))::bigint"')
        self.check(rc, '"(EXTRACT(EPOCH FROM now())*1000)::bigint"', '"1000000"')
        for fn in ("payload_spec", "request_spec", "tombstone_spec"):
            tail = ".missing_anchor = pg::MissingAnchorPolicy::Decline,"
            for extra in (".after_delete_sql = \"DELETE FROM x WHERE a < $1\",",
                          ".every_pass_sql = \"UPDATE x SET y = $1\",", ".cutoff_align = 5,",
                          ".lock_timeout_ms = 100,"):
                self.spec_check(fn, tail, tail + "\n        " + extra)
            for extra in (".cutoff_align = 0,", ".lock_timeout_ms = 0,", '.after_delete_sql = "",'):
                m = dict(self.good)
                m[rc] = in_spec(GOOD_RET_CPP, fn, tail, tail + "\n        " + extra)
                self.assertEqual(problems(m), [], (fn, extra))
        self.check(rc, '.ts_column = "pruned_at_ms",', '.ts_column = "created_at_ms",')
        self.check(rc, ".ts_column = kPrunableAtSql,", '.ts_column = "updated_at",')
        self.check(rc, ".ts_column = kPrunableAtSql,", ".ts_column = kPayloadDroppableAtSql,")
        self.check(rc, ".ts_column = kPayloadDroppableAtSql,", ".ts_column = kPrunableAtSql,")
        self.check(rc, ".ts_column = kPayloadDroppableAtSql,", '.ts_column = "updated_at",')

    def test_update_mode_is_the_payload_pass_alone(self):
        rc = RETENTION_CPP
        # the payload pass without its SET, with another SET, with the SET touching updated_at
        self.check(rc, "        .update_set_sql = kPayloadDropSetSql,\n", "")
        self.check(rc, "        .update_set_sql = kPayloadDropSetSql,\n", "        .update_set_sql = {},\n")
        self.check(rc, "variables = ''::bytea, payload_dropped_at = now()",
                   "variables = ''::bytea, payload_dropped_at = now(), updated_at = now()")
        self.check(rc, "variables = ''::bytea, payload_dropped_at = now()",
                   "payload_dropped_at = now()")
        self.check(rc, "variables = ''::bytea, payload_dropped_at = now()",
                   "variables = ''::bytea, payload_dropped_at = now(), caller_key = NULL")
        self.check(rc, "variables = ''::bytea, payload_dropped_at = now()",
                   "variables = ''::bytea")
        self.check(rc, "variables = ''::bytea, payload_dropped_at = now()",
                   "variables = NULL, payload_dropped_at = now()")
        # the other two passes with any update_set_sql: their DELETE would become an UPDATE
        for fn in ("request_spec", "tombstone_spec"):
            tail = ".missing_anchor = pg::MissingAnchorPolicy::Decline,"
            for extra in (".update_set_sql = kPayloadDropSetSql,",
                          '.update_set_sql = "payload_dropped_at = now()",',
                          ".update_set_sql = kSomethingElse,"):
                self.spec_check(fn, tail, tail + "\n        " + extra)
            m = dict(self.good)
            m[rc] = in_spec(GOOD_RET_CPP, fn, tail, tail + '\n        .update_set_sql = "",')
            self.assertEqual(problems(m), [], fn)

    def test_spec_shape(self):
        rc = RETENTION_CPP
        self.check(rc, '.store_label = "outbound_request_store.request",', '"outbound_request_store.request",')
        for extra in ('pg::ClockGuardedPruneSpec third{ .target_table = "x" };\n',
                      "pg::ClockGuardedPruneSpec fourth{ .store_label = \"outbound_request_store.fourth\" };\n"):
            m = dict(self.good)
            m[rc] = GOOD_RET_CPP + extra
            self.assertTrue(problems(m), extra)
        m = dict(self.good)  # a pass removed
        i = GOOD_RET_CPP.index("pg::ClockGuardedPruneSpec payload_spec()")
        j = GOOD_RET_CPP.index("pg::ClockGuardedPruneSpec request_spec()")
        m[rc] = GOOD_RET_CPP[:i] + GOOD_RET_CPP[j:]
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
    def test_the_prune_expression(self):
        sh = STORE_HPP
        keyless_dead = "OR (state = 'dead' AND ordering_key IS NULL)) \"\n    \"AND NOT audit_owed"
        self.assertEqual(GOOD_STORE_HPP.count(keyless_dead), 1)
        # the state list and the dead clause
        self.check(sh, "CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') \"\n"
                       "    \"OR (state = 'dead' AND ordering_key IS NULL)) \"\n    \"AND NOT audit_owed",
                   "CASE WHEN true \"\n    \"AND NOT audit_owed")
        self.check(sh, "'delivered','cancelled'", "'delivered','dead','cancelled'", 2)  # dead for any key
        self.check(sh, "OR (state = 'dead' AND ordering_key IS NULL)) ", "OR state = 'dead') ", 2)
        self.check(sh, "OR (state = 'dead' AND ordering_key IS NULL)) ",
                   "OR (state = 'dead' AND ordering_key IS NOT NULL)) ", 2)  # the wrong way round
        self.check(sh, "OR (state = 'dead' AND ordering_key IS NULL)) ", ") ", 2)  # dead never ends
        self.check(sh, "OR (state = 'dead' AND ordering_key IS NULL)) ",
                   "OR (state = 'dead' AND ordering_key IS NULL) OR state = 'dead') ", 2)
        self.check(sh, "'cancelled',", "", 2)
        self.check(sh, "'abandoned')", "'abandoned','pending')", 2)
        self.check(sh, "AND NOT audit_owed ", "")
        self.check(sh, "AND NOT submit_audit_owed ", "")
        self.check(sh, "updated_at AT TIME ZONE", "created_at AT TIME ZONE", 2)
        self.check(sh, "* 1000)::bigint END", "* 1)::bigint END", 2)

    def test_the_payload_expression(self):
        sh = STORE_HPP
        m = dict(self.good)
        text = GOOD_STORE_HPP
        i = text.index("kPayloadDroppableAtSql")

        def edit(old, new):
            seg = text[i:]
            self.assertEqual(seg.count(old), 1, old)
            m[sh] = text[:i] + seg.replace(old, new)
            self.assertTrue(problems(m), (old, new))
        edit("CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') \"\n"
             "    \"OR (state = 'dead' AND ordering_key IS NULL)) \"\n    \"AND payload",
             "CASE WHEN true \"\n    \"AND payload")
        edit("'delivered','cancelled'", "'delivered','dead','cancelled'")  # dead for any key
        edit("OR (state = 'dead' AND ordering_key IS NULL)) ", "OR state = 'dead') ")
        edit("OR (state = 'dead' AND ordering_key IS NULL)) ",
             "OR (state = 'dead' AND ordering_key IS NOT NULL)) ")
        edit("OR (state = 'dead' AND ordering_key IS NULL)) ", ") ")
        edit("'cancelled',", "")
        edit("'abandoned')", "'abandoned','pending')")
        edit("AND payload_dropped_at IS NULL ", "")  # a dropped request would be selected again
        edit("AND payload_dropped_at IS NULL ", "AND NOT audit_owed ")
        edit("AND payload_dropped_at IS NULL ", "AND payload_dropped_at IS NULL AND NOT audit_owed ")
        edit("AND payload_dropped_at IS NULL ", "AND payload_dropped_at IS NULL AND NOT submit_audit_owed ")
        edit("updated_at AT TIME ZONE", "created_at AT TIME ZONE")
        edit("* 1000)::bigint END", "* 1)::bigint END")
        edit("payload_dropped_at IS NULL", "payload_dropped_at IS NOT NULL")

    def test_the_index_is_built_from_the_frozen_copy(self):
        sc = STORE_CPP

        def in_fn(fn, old, new, text=GOOD_STORE_CPP):
            i = text.index(f"std::string {fn}()")
            j = text.find("\nstd::string ", i + 1)
            j = j if j >= 0 else text.index("\nconstexpr const char* kKeyLookupSql")
            seg = text[i:j]
            self.assertEqual(seg.count(old), 1, (fn, old))
            return text[:i] + seg.replace(old, new) + text[j:]

        for fn, frozen, live, idx, alias in (
                ("migration_v3_sql", FROZEN_V3, PRUNABLE, "request_prune_idx", "prunable"),
                ("migration_v4_sql", FROZEN_V4, DROPPABLE, "request_payload_drop_idx", "droppable")):
            edits = (
                # the index loses its partial predicate, or half of it
                (") IS NOT NULL;", ");"),
                ('")) WHERE ("', '")) WHERE (state = \'delivered\' OR "'),
                # its name moves
                (idx + " ON", idx.replace("_idx", "_old_idx") + " ON"),
                # it is built from the live constant, from nothing, or beside it
                (f"const std::string {alias}{{{frozen}}};", f"const std::string {alias}{{{live}}};"),
                (f"const std::string {alias}{{{frozen}}};", f'const std::string {alias}{{"true"}};'),
                (f"const std::string {alias}{{{frozen}}};",
                 f"const std::string {alias}{{{frozen}}}; auto live = {live};"),
            )
            for old, new in edits:
                m = dict(self.good)
                m[sc] = in_fn(fn, old, new)
                self.assertTrue(problems(m), (fn, old, new))
            m = dict(self.good)  # the migration function itself gone
            m[sc] = GOOD_STORE_CPP.replace(f"std::string {fn}()", f"std::string {fn}_gone()")
            self.assertTrue(problems(m), fn)
        # the frozen copy drifting from the constant (until a new migration recreates the index)
        for frozen, old, new in (
                (FROZEN_V3, "AND NOT audit_owed AND NOT submit_audit_owed ", "AND NOT audit_owed "),
                (FROZEN_V4, "AND payload_dropped_at IS NULL \"", "AND payload_dropped_at IS NULL AND true \""),
                # a copy that no longer says what the migration applied (3 and 4: the old text,
                # with `dead` unconditionally an ended state) or what the constant says (5)
                (FROZEN_V3, "('delivered','dead','cancelled'", "('delivered','cancelled'"),
                (FROZEN_V4, "('delivered','dead','cancelled'", "('delivered','cancelled'"),
                (FROZEN_V5_PRUNABLE, "AND NOT audit_owed AND NOT submit_audit_owed ", "AND NOT audit_owed "),
                (FROZEN_V5_PRUNABLE, "OR (state = 'dead' AND ordering_key IS NULL)", "OR state = 'dead'"),
                (FROZEN_V5_DROPPABLE, "AND payload_dropped_at IS NULL \"", "AND payload_dropped_at IS NULL AND true \""),
                (FROZEN_V5_DROPPABLE, "OR (state = 'dead' AND ordering_key IS NULL)", "OR state = 'dead'")):
            text = GOOD_STORE_CPP
            i = text.index(f"std::string_view {frozen} =")
            seg = text[i:]
            self.assertEqual(seg.count(old) >= 1, True)
            m = dict(self.good)
            m[sc] = text[:i] + seg.replace(old, new, 1)
            self.assertTrue(problems(m), frozen)
        # the constant named directly instead of through a local copy is read too
        m = dict(self.good)
        m[sc] = GOOD_STORE_CPP.replace("const std::string prunable{kFrozenPrunableAtSqlV3};\n", "") \
            .replace("prunable", "kFrozenPrunableAtSqlV3")
        self.assertEqual(problems(m), [])
        # the expression written out in the migration instead of named: not the frozen constant
        m[sc] = GOOD_STORE_CPP.replace("const std::string prunable{kFrozenPrunableAtSqlV3};",
                                       'const std::string prunable{"' + CANON_EXPR + '"};')
        self.assertTrue(problems(m))

    def test_migration_five_builds_its_indexes_from_the_frozen_copies(self):
        sc = STORE_CPP
        for frozen, live, idx, alias in (
                (FROZEN_V5_PRUNABLE, PRUNABLE, "request_prune_idx", "prunable"),
                (FROZEN_V5_DROPPABLE, DROPPABLE, "request_payload_drop_idx", "droppable")):
            block = (f'    sql += "DROP INDEX IF EXISTS {idx};"\n'
                     f'           "CREATE INDEX {idx} ON request ((" +\n'
                     f'           {alias} + ")) WHERE (" + {alias} + ") IS NOT NULL;";\n')
            self.assertEqual(GOOD_STORE_CPP.count(block), 1, idx)
            for old, new in (
                    (f'{alias} + ")) WHERE (" + {alias} + ") IS NOT NULL;"', f'{alias} + "));"'),
                    (f'{alias} + ")) WHERE (" + {alias} + ") IS NOT NULL;"',
                     f'{alias} + ")) WHERE (" + {alias} + ") IS NOT NULL OR true;"'),
                    (f"CREATE INDEX {idx} ON", f"CREATE INDEX {idx}_old ON"),
                    (f"CREATE INDEX {idx} ON", f"CREATE INDEX {idx}_old ON request (x);"
                                               f"CREATE INDEX {idx} ON"),
                    (f'{alias} + ")) WHERE (" + {alias}', f'std::string{{{live}}} + ")) WHERE (" + {alias}')):
                m = dict(self.good)
                m[sc] = GOOD_STORE_CPP.replace(block, block.replace(old, new))
                self.assertNotEqual(m[sc], GOOD_STORE_CPP)
                self.assertTrue(problems(m), (idx, old, new))
            for old, new in (
                    (f"const std::string {alias}{{{frozen}}};", f"const std::string {alias}{{{live}}};"),
                    (f"const std::string {alias}{{{frozen}}};", f'const std::string {alias}{{"true"}};')):
                m = dict(self.good)
                m[sc] = GOOD_STORE_CPP.replace(old, new)
                self.assertNotEqual(m[sc], GOOD_STORE_CPP)
                self.assertTrue(problems(m), (alias, old, new))

    def test_migration_five_adds_the_ordering_key_and_its_indexes(self):
        sc = STORE_CPP
        for old, new in (
                ("CREATE SEQUENCE request_ordering_seq CACHE 1;", ""),
                ("CREATE SEQUENCE request_ordering_seq CACHE 1;", "CREATE SEQUENCE request_ordering_seq;"),
                ("CREATE SEQUENCE request_ordering_seq CACHE 1;", "CREATE SEQUENCE request_ordering_seq CACHE 20;"),
                ("ADD COLUMN ordering_key TEXT ", "ADD COLUMN ordering_key BYTEA "),
                ("ordering_key ~ '^[A-Za-z0-9._:-]{1,128}$'", "ordering_key ~ '^.*$'"),
                ("ordering_key ~ '^[A-Za-z0-9._:-]{1,128}$'", "ordering_key ~ '^[A-Za-z0-9._:-]{1,256}$'"),
                ("ALTER TABLE request ADD COLUMN ordering_seq BIGINT;", ""),
                ("ALTER SEQUENCE request_ordering_seq OWNED BY request.ordering_seq;", ""),
                ("OWNED BY request.ordering_seq", "OWNED BY request.ordering_key"),
                ("ADD COLUMN ordering_seq BIGINT", "ADD COLUMN ordering_seq INTEGER"),
                ("request_ordering_seq_with_key", "request_ordering_seq_ok"),
                ("CHECK ((ordering_key IS NULL) = (ordering_seq IS NULL))", "CHECK (true)"),
                ("CREATE UNIQUE INDEX request_ordering_seq_idx", "CREATE INDEX request_ordering_seq_idx"),
                ("ON request (ordering_seq) ", "ON request (id) "),
                ("(connection_id, submitter, ordering_key, ordering_seq)", "(connection_id, ordering_key, ordering_seq)"),
                ("(connection_id, submitter, ordering_key, ordering_seq)", "(ordering_key, ordering_seq)"),
                ("WHERE ordering_key IS NOT NULL AND state IN (", "WHERE state IN ("),
                ("    sql += kFrozenOrderingBlockingStatesSqlV5;\n", '    sql += "\'pending\'";\n'),
                ("DROP INDEX IF EXISTS request_prune_idx;", ""),
                ("DROP INDEX IF EXISTS request_payload_drop_idx;", ""),
                ("DROP INDEX IF EXISTS request_submitter_queue_idx;", ""),
                ("CREATE INDEX request_submitter_queue_idx ON request (submitter) WHERE ",
                 "CREATE INDEX request_submitter_queue_idx ON request (submitter) WHERE true OR "),
                ("    sql += kFrozenCountsTowardCapSqlV5;\n", '    sql += "state = \'pending\'";\n')):
            m = dict(self.good)
            self.assertEqual(GOOD_STORE_CPP.count(old), 1, old)
            m[sc] = GOOD_STORE_CPP.replace(old, new)
            self.assertTrue(problems(m), (old, new))
        m = dict(self.good)  # the migration function itself gone
        m[sc] = GOOD_STORE_CPP.replace("std::string migration_v5_sql()", "std::string migration_v5_gone()")
        self.assertTrue(problems(m))

    def test_migration_four_adds_the_column_and_the_check(self):
        sc = STORE_CPP
        add_col = "ALTER TABLE request ADD COLUMN payload_dropped_at TIMESTAMPTZ;"
        self.check(sc, add_col, "")
        self.check(sc, "ADD COLUMN payload_dropped_at TIMESTAMPTZ", "ADD COLUMN payload_dropped_at TEXT")
        self.check(sc, "request_payload_drop_needs_end", "request_payload_drop_ok")
        self.check(sc, '"ALTER TABLE request ADD CONSTRAINT request_payload_drop_needs_end CHECK "\n'
                       '           "(payload_dropped_at IS NULL OR state IN "\n'
                       '           "(\'delivered\',\'dead\',\'cancelled\',\'expired\',\'abandoned\'));";',
                   '"";')
        self.check(sc, "(payload_dropped_at IS NULL OR state IN ", "(state IN ")
        self.check(sc, "(payload_dropped_at IS NULL OR state IN \"\n           \"('delivered','dead',",
                   "(payload_dropped_at IS NULL OR state IN \"\n           \"('delivered',")
        self.check(sc, "('delivered','dead','cancelled','expired','abandoned'));\";",
                   "('delivered','dead','cancelled','expired','abandoned','pending'));\";")

    # 4
    def test_the_dedup_limit_tie(self):
        rh = RETENTION_HPP
        self.check(rh, "static_assert(kTombstoneRetention >= kMaxDedupWindow);", "static_assert(true);")
        self.check(rh, "kTombstoneRetention >= kMaxDedupWindow", "kTombstoneRetention <= kMaxDedupWindow")
        self.check(rh, "static_assert(kTombstoneRetention >= kMaxDedupWindow);",
                   "// static_assert(kTombstoneRetention >= kMaxDedupWindow);")
        self.quiet(rh, "kTombstoneRetention >= kMaxDedupWindow", "kMaxDedupWindow <= kTombstoneRetention")

    def test_the_payload_is_dropped_no_later_than_the_row_is_deleted(self):
        rh = RETENTION_HPP
        self.check(rh, "static_assert(kRowRetention >= kPayloadRetention);", "static_assert(true);")
        self.check(rh, "kRowRetention >= kPayloadRetention", "kRowRetention <= kPayloadRetention")
        self.check(rh, "static_assert(kRowRetention >= kPayloadRetention);", "")
        self.quiet(rh, "kRowRetention >= kPayloadRetention", "kPayloadRetention <= kRowRetention")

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
        m[ss] = GOOD_SERVER_CPP.replace(  # the loops' own stop checks gone: the loop shape is pinned
            "!stop_requested_.load(std::memory_order_acquire) &&\n"
            "                                    !outbound::drain_budget_spent",
            "!outbound::drain_budget_spent")
        self.assertTrue(problems(m))
        self.check(ss, "} catch (const std::exception& e) {",
                   "} catch (const std::exception& e) {\n outbound_request_retention_->run_request_pass();")
        self.check(ss, "} catch (const std::exception& e) {",
                   "} catch (const std::exception& e) {\n outbound_request_retention_->run_payload_pass();")
        self.check(ss, "if (pruned != outbound::kTombstonePruneCapPerPass)", "if (true)")
        self.check(ss, "if (dropped != outbound::kPayloadDropCapPerPass)", "if (true)")
        self.check(ss, "preflight_runner_thread_ = std::thread(", "other_thread_ = std::thread(")

    # 5 (the drain loops)
    def test_each_drain_loop_is_pinned(self):
        ss = SERVER_CPP
        for name, cap in (("payload", "kPayloadDropCapPerPass"), ("request", "kRowPruneCapPerPass"),
                          ("tombstone", "kTombstonePruneCapPerPass")):
            start = f"{name}_drain_start"
            budget = (f"&&\n                                    !outbound::drain_budget_spent("
                      f"std::chrono::steady_clock::now() -\n"
                      f"                                                                  {start})")
            self.assertEqual(GOOD_SERVER_CPP.count(budget), 1, name)
            self.check(ss, budget, "")  # the budget check removed
            self.check(ss, budget, "&& true")
            self.check(ss, "std::chrono::steady_clock::now() -\n"
                       f"                                                                  {start}",
                       f"std::chrono::nanoseconds{{0}} - {start}")  # no clock read in the test
            self.check(ss, f"const auto {start} = std::chrono::steady_clock::now();",
                       f"const auto {start} = 0;")  # a start that is not a clock reading
            self.check(ss, f"const auto {start} = std::chrono::steady_clock::now();", "")
            var = {"payload": "dropped", "request": "pruned", "tombstone": "pruned"}[name]
            cond = f"if ({var} != outbound::{cap})"
            self.check(ss, cond, f"if ({var} <= 0)")
            self.check(ss, cond, f"if ({var} != 1000)")
            # the break pinned to its own result and cap (the loop's one `break`)
            self.check(ss, cond, f"if ({var} == outbound::{cap})")  # != turned into ==
            self.check(ss, cond, f"if ({var} >= outbound::{cap})")
            self.check(ss, cond, f"if ({var} != outbound::kPruneDrainPasses)")  # another constant
            self.check(ss, cond, f"if (!{var})")
            self.check(ss, cond, f"if (outbound::{cap} != {var})")  # reversed operands
            self.check(ss, cond, f"if (dropped_other != outbound::{cap})")  # not its own result
            self.check(ss, f"{cond}\n                            break;", "")  # no break at all
            self.check(ss, f"{cond}\n                            break;", "break;")  # unconditional
            self.check(ss, f"{cond}\n                            break;",
                       f"{cond}\n                            break;\n                        if (true)\n"
                       "                            break;")  # a second break
            self.check(ss, f"{cond}\n                            break;",
                       f"{cond} {{ }}\n                        break;")  # the condition guards nothing
            # every other loop's cap is wrong for this loop
            for other_name, other_cap in (("payload", "kPayloadDropCapPerPass"),
                                          ("request", "kRowPruneCapPerPass"),
                                          ("tombstone", "kTombstonePruneCapPerPass")):
                if other_cap != cap:
                    self.check(ss, cond, f"if ({var} != outbound::{other_cap})")
        # the budget before the stop request
        m = dict(self.good)
        m[ss] = GOOD_SERVER_CPP.replace(
            "!stop_requested_.load(std::memory_order_acquire) &&\n"
            "                                    !outbound::drain_budget_spent(std::chrono::steady_clock::now() -\n"
            "                                                                  payload_drain_start)",
            "!outbound::drain_budget_spent(std::chrono::steady_clock::now() -\n"
            "                                                                  payload_drain_start) &&\n"
            "                                    !stop_requested_.load(std::memory_order_acquire)")
        self.assertNotEqual(m[ss], GOOD_SERVER_CPP)
        self.assertTrue(problems(m))
        m[ss] = GOOD_SERVER_CPP.replace("d < outbound::kPruneDrainPasses &&", "d < 1000 &&", 1)
        self.assertTrue(problems(m))

    def test_each_drain_loop_header_pins_its_operators_and_its_increment(self):
        ss = SERVER_CPP
        text = GOOD_SERVER_CPP
        stop = "!stop_requested_.load(std::memory_order_acquire)"
        heads = [m.start() for m in re.finditer(r"for \(int d = 0; ", text)]
        self.assertEqual(len(heads), 3)
        edits = (
            ("d < outbound::kPruneDrainPasses", "d > outbound::kPruneDrainPasses"),
            ("d < outbound::kPruneDrainPasses", "d <= outbound::kPruneDrainPasses"),
            ("d < outbound::kPruneDrainPasses &&\n                                    " + stop,
             "d < outbound::kPruneDrainPasses ||\n                                    " + stop),
            (stop + " &&", stop[1:] + " &&"),  # the `!` of the stop check gone
            ("++d) {", ") {"),  # no increment
            ("++d) {", "d++) {"),
            ("for (int d = 0; ", "for (int d = 100000; "),
            ("for (int d = 0; ", "for (int d = 1; "),
            ("for (int d = 0; ", "for (long d = 0; "),
        )
        for old, new in edits:
            for n, head in enumerate(heads):
                end = text.index("{", head)
                segment = text[head:end + 1]
                self.assertEqual(segment.count(old.split("\n")[0]), 1, (n, old))
                if old not in segment:
                    self.fail(f"{old!r} not in loop {n}")
                m = dict(self.good)
                m[ss] = text[:head] + segment.replace(old, new) + text[end + 1:]
                self.assertNotEqual(m[ss], text)
                self.assertTrue(problems(m), (n, old, new))
        # the one without `!` on the budget check
        m = dict(self.good)
        m[ss] = text.replace("&&\n                                    !outbound::drain_budget_spent",
                             "&&\n                                    outbound::drain_budget_spent", 1)
        self.assertNotEqual(m[ss], text)
        self.assertTrue(problems(m))
        # the unchanged text, and a loop counter with another name, stay clean
        self.assertEqual(problems(self.good), [])
        m = dict(self.good)
        loop = text[heads[0]:text.index("{", heads[0]) + 1]
        m[ss] = text.replace(loop, loop.replace("int d = 0", "int drain = 0")
                             .replace("d < outbound", "drain < outbound").replace("++d", "++drain"))
        self.assertNotEqual(m[ss], text)
        self.assertEqual(problems(m), [])

    def test_the_break_may_test_the_call_itself(self):
        # a loop whose break tests the pass call in the condition is the same loop
        ss = SERVER_CPP
        text = GOOD_SERVER_CPP.replace(
            "const int dropped = outbound_request_retention_->run_payload_pass();\n"
            "                        if (dropped < 0)\n"
            '                            spdlog::warn("outbound payload pass did not run");\n'
            "                        if (dropped != outbound::kPayloadDropCapPerPass)",
            "if (outbound_request_retention_->run_payload_pass() != outbound::kPayloadDropCapPerPass)")
        self.assertNotEqual(text, GOOD_SERVER_CPP)
        m = dict(self.good)
        m[ss] = text
        self.assertEqual(problems(m), [])
        m[ss] = text.replace("run_payload_pass() != outbound::kPayloadDropCapPerPass",
                             "run_payload_pass() == outbound::kPayloadDropCapPerPass")
        self.assertTrue(problems(m))

    def test_the_request_drain_ends_with_one_gauge_read(self):
        ss = SERVER_CPP
        call = "                    outbound_request_retention_->finish_request_drain();\n"
        self.assertEqual(GOOD_SERVER_CPP.count(call), 1)
        self.check(ss, call, "")  # never called
        self.check(ss, call, call + call)  # called twice
        # called inside the loop (after each statement), before the loop's closing brace
        m = dict(self.good)
        text = GOOD_SERVER_CPP.replace(call, "")
        brk = "if (pruned != outbound::kRowPruneCapPerPass)\n                            break;\n"
        self.assertEqual(text.count(brk), 1)
        m[ss] = text.replace(brk, brk + "outbound_request_retention_->finish_request_drain();\n")
        self.assertTrue(problems(m))
        # called after the tombstone drain instead
        m[ss] = text.replace(
            "                } catch (const std::exception& e) {",
            call + "                } catch (const std::exception& e) {")
        self.assertTrue(problems(m))

    def test_the_gauges_are_read_in_finish_request_drain_only(self):
        rc = RETENTION_CPP
        read = "store_.refresh_depth_gauges();"
        self.check(rc, read, "")  # finish_request_drain reads nothing
        # a pass that reads the gauges itself (after each statement of a drain)
        self.check(rc, "return pg::run_clock_guarded_prune(pool_, request_spec(), kPassTimeout).deleted;",
                   "store_.refresh_depth_gauges();\n    return pg::run_clock_guarded_prune(pool_, "
                   "request_spec(), kPassTimeout).deleted;")
        self.check(rc, "void OutboundRequestRetention::finish_request_drain() {",
                   "void OutboundRequestRetention::other() {")  # the function is gone

    def test_the_budget_test_and_the_overdue_count(self):
        rh = RETENTION_HPP
        self.check(rh, "return elapsed >= kPruneDrainBudget;", "return false;")
        self.check(rh, "return elapsed >= kPruneDrainBudget;", "return elapsed >= std::chrono::hours{5};")
        sc = STORE_CPP
        self.check(sc, "octet_length(variables) > 0", "true")
        self.check(sc, "octet_length(variables) > 0", "octet_length(variables) >= 0")
        self.check(sc, ") IS NOT NULL AND (", ") AND (")
        self.check(sc, "const std::string expr{kPayloadDroppableAtSql};", 'const std::string expr{"state = 1"};')
        self.check(sc, "std::to_string(kPayloadOverdueAfterMs)", "std::to_string(0)")
        self.check(sc, "- $1::bigint", "- 0::bigint")

    def test_the_drain_order(self):
        ss = SERVER_CPP
        names = ("payload", "request", "tombstone")
        for order in ((1, 0, 2), (0, 2, 1), (2, 1, 0), (1, 2, 0), (2, 0, 1)):
            text = GOOD_SERVER_CPP
            for slot, k in enumerate(order):  # rename the three calls through placeholders
                text = text.replace(f"run_{names[slot]}_pass()", f"run_@{names[k]}@_pass()", 1)
            m = dict(self.good)
            m[ss] = text.replace("@", "")
            self.assertTrue(problems(m), order)
        m = dict(self.good)  # the payload drain missing
        m[ss] = GOOD_SERVER_CPP.replace("run_payload_pass()", "run_request_pass()")
        self.assertTrue(problems(m))

    def test_the_reset_order(self):
        ss = SERVER_CPP
        self.check(ss, "        outbound_request_retention_.reset();\n        outbound_request_store_.reset();",
                   "        outbound_request_store_.reset();\n        outbound_request_retention_.reset();")
        self.check(ss, "        outbound_request_retention_.reset();\n", "")
        self.check(ss, "preflight_runner_thread_.join();", "")
        self.check(ss, "        if (preflight_runner_thread_.joinable()) {\n            preflight_runner_thread_.join();\n        }\n        outbound_enqueue_service_.reset();\n        outbound_request_retention_.reset();",
                   "        outbound_request_retention_.reset();\n        if (preflight_runner_thread_.joinable()) {\n            preflight_runner_thread_.join();\n        }\n        outbound_enqueue_service_.reset();")

    def test_no_other_caller(self):
        for call in ("run_request_pass", "run_payload_pass", "run_tombstone_pass"):
            m = dict(self.good)
            m[SRC + "other_service.cpp"] = f"void f(Retention& r) {{ r.{call}(); }}\n"
            self.assertTrue(problems(m), call)
            m[SRC + "other_service.cpp"] = f"// r.{call}();\n"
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

    # 7
    def test_the_delete_repeats_the_cutoff_outside_the_subselect(self):
        gc = GUARD_CPP
        # the text as it was before the repeat: the same statement without outer_cutoff
        old_text = GOOD_GUARD_CPP.replace(' + ")" + outer_cutoff +\n         " RETURNING 1")',
                                          ' + ")" +\n         " RETURNING 1")')
        old_text = old_text.replace(
            '    const std::string outer_cutoff =\n'
            '        update_mode ? std::string{} : " AND ((" + q(spec.ts_column) + ") < $1::bigint) IS TRUE";\n', "")
        self.assertNotEqual(old_text, GOOD_GUARD_CPP)
        self.assertNotIn("outer_cutoff", old_text)
        m = dict(self.good)
        m[gc] = old_text
        self.assertTrue(problems(m), "the statement without the repeat must be a finding")
        # the pieces, one at a time
        self.check(gc, '")" + outer_cutoff +', '")" +')  # the repeat is declared but not used
        self.check(gc, '" AND (("', '" AND NOT (("')
        self.check(gc, '") < $1::bigint) IS TRUE";', '") < $2::bigint) IS TRUE";')
        self.check(gc, '") < $1::bigint) IS TRUE";', '") <= $1::bigint) IS TRUE";')
        self.check(gc, '" AND ((" + q(spec.ts_column)', '" AND ((" + q(spec.target_table)')
        self.check(gc, 'update_mode ? std::string{} : " AND (("', 'false ? std::string{} : " AND (("')
        self.check(gc, 'update_mode ? std::string{} : " AND (("',
                   '" AND (" ? std::string{} : " AND (("')
        self.check(gc, 'update_mode ? std::string{} : " AND (("',
                   'update_mode ? " AND ((" : std::string{}; "')
        # the condition negated or spelled differently, the branches swapped
        self.check(gc, 'update_mode ? std::string{} : " AND (("',
                   '!update_mode ? std::string{} : " AND (("')
        self.check(gc, 'update_mode ? std::string{} : " AND (("',
                   'update_mode == false ? std::string{} : " AND (("')
        self.check(gc, 'update_mode ? std::string{} : " AND (("',
                   'update_mode ? " AND ((" : std::string{} + "')
        # the form without `IS TRUE` (the bare comparison, which the planner may take as an index
        # condition) is refused, and so is any other tail
        self.check(gc, '") < $1::bigint) IS TRUE";', '") < $1::bigint)";')
        bare = GOOD_GUARD_CPP.replace('" AND ((" + q(spec.ts_column) + ") < $1::bigint) IS TRUE"',
                                      '" AND (" + q(spec.ts_column) + ") < $1::bigint"')
        self.assertNotEqual(bare, GOOD_GUARD_CPP)
        self.assertNotIn("IS TRUE", bare)
        m = dict(self.good)
        m[gc] = bare
        self.assertTrue(problems(m), "the repeat without IS TRUE must be a finding")
        self.check(gc, '") < $1::bigint) IS TRUE";', '") < $1::bigint) IS NOT FALSE";')
        self.check(gc, '") < $1::bigint) IS TRUE";', '") < $1::bigint) IS NOT TRUE";')
        self.check(gc, '") < $1::bigint) IS TRUE";', '") < $1::bigint) IS FALSE";')
        self.check(gc, '" RETURNING 1")', '" RETURNING 1 ")')
        self.check(gc, '" WHERE ctid IN (SELECT ctid FROM "', '" WHERE ctid = ANY (SELECT ctid FROM "')
        # a second capped statement is not accepted, and neither is none
        m = dict(self.good)
        m[gc] = GOOD_GUARD_CPP + 'const char* k = " WHERE ctid IN (SELECT ctid FROM ";\n'
        self.assertTrue(problems(m))
        # layout and the `+` between pieces are not part of the check
        m[gc] = GOOD_GUARD_CPP.replace('+ ")" + outer_cutoff +\n', '+ ")" +\n    outer_cutoff\n    +')
        self.assertEqual(problems(m), [])
        # the initialiser over other line breaks is still the good one
        m[gc] = GOOD_GUARD_CPP.replace(
            'update_mode ? std::string{} : " AND (("',
            'update_mode\n            ? std::string{}\n            : " AND (("', 1)
        self.assertNotEqual(m[gc], GOOD_GUARD_CPP)
        self.assertEqual(problems(m), [])

    def test_missing_files_fail(self):
        for rel in (RETENTION_HPP, RETENTION_CPP, STORE_HPP, STORE_CPP, SERVER_CPP, GUARD_CPP):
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
