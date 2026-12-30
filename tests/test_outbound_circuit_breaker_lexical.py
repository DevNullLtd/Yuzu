#!/usr/bin/env python3
"""PR 2.2 lexical gate: the outbound per-connection circuit breaker.

What it reads: server/core/src/outbound_circuit_breaker.{hpp,cpp} (the breaker) and
docs/outbound-circuit-breaker.md (the operator page). Comments are dropped and string literals are
kept: every check below runs on tokens, so a comment satisfies nothing and trips nothing. A source
scan: it says nothing about what runs; the behavioural proof is test_outbound_circuit_breaker.cpp.

  a. The breaker is a pure leaf. Neither file includes an HTTP client, a Postgres header, a store
     header, spdlog, the secret codec or the transport, and neither calls a clock: `now` is always
     passed in. (The `steady_clock` type may be named; reading it may not.)
  b. The decided defaults: five consecutive failures, a 300 s window, a 30 s base open time, a 240 s
     cap, the trial lease is the claim lease (`kClaimTtl`) and a 5 s half-open defer; the config
     struct has exactly those six members; the table is bounded at 4096.
  f. Metric names, types, HELP text and label sets match the operator page: four metrics, each
     described once, ASCII HELP, closed label sets (`to`: open, half_open, closed; `signal`:
     failure, success, neutral; `state`: open, half_open; none for the deferred counter), every one
     pre-seeded in `seed_metrics`; no label names a connection, pack or definition. The audit
     action names appear only in the doc (the breaker writes no audit row; the sender does), and
     the doc lists exactly `outbound.request.circuit_opened` and `outbound.request.circuit_closed`.
  g. (breaker files) No global, static or thread-local breaker state: the instance is owned by
     whoever constructs it (the sender's dependencies), never by a namespace-scope object. The
     only `static` in the files are constants and `seed_metrics`.
  h. No `std::thread`, `detach`, `sleep` or other thread start in the breaker files.

Sender wiring (outbound_sender.{hpp,cpp}; the names are the sender's own functions):
  c. `before_send` calls `admit_circuit` once, after `pacer_.wait_needed(` and before the connection
     read, `open_credential(`, `kIntentAction` and `record_send_intent(`; `admit_circuit` is the
     only caller of the breaker's `admit` (once); `send_and_settle` notes the result twice:
     `note_circuit(breaker_signal(..., mapped.throttled))` after `map_result(`, and
     `note_circuit(BreakerSignal::Failure)` in the transport-throw catch; `note_circuit` is the
     only caller of `resolve`.
  d. No breaker call between `record_send_intent(` and `transport.send(`.
  e. `excluded_connections` is the only caller of `append_open` (once), passes its fence's epoch
     (`f.epoch`), refreshes the gauge after that call and returns the list it filled. `claim_loop`
     and `duplicate_pass` each call it once with the fence they read (`*f`), before `claim_next(`
     and `next_duplicate_look(`, which get that same fence and that same list.
  f. (sender half) the metric and audit names the sender writes are exactly the breaker's four and
     two, and `seed_metrics` seeds the breaker's metrics before its own.
  g. (sender half) `SenderDeps` holds the breaker as a `shared_ptr` member; the sender declares no
     breaker at namespace scope.
  i. `worker_loop` empties the breaker (`circuit->clear(`) in the branch taken when the replica is
     not the leader, and refreshes the gauge after it.
  j. `send_and_settle` hands the claim's own attempt number to the result table
     (`in.attempt_no = rec_.attempt_no;`), so the backoff grows with it. (The sender test proves
     the delays; this pins the text the mutation suite patches.)

The self-test mutates synthetic in-memory inputs only (it needs no real tree); the real-tree test
runs the live checks over the tree this file sits in.
"""
import collections
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
BREAKER_HPP = SRC + "outbound_circuit_breaker.hpp"
BREAKER_CPP = SRC + "outbound_circuit_breaker.cpp"
BREAKER_FILES = (BREAKER_HPP, BREAKER_CPP)
SENDER_HPP = SRC + "outbound_sender.hpp"
SENDER_CPP = SRC + "outbound_sender.cpp"
DOC = "docs/outbound-circuit-breaker.md"

CONFIG_STRUCT = "CircuitBreakerConfig"
BREAKER_CLASS = "OutboundCircuitBreaker"
# member -> (declared type's last name, initialiser text)
CONFIG_DEFAULTS = {
    "failure_threshold": ("size_t", "5"),
    "failure_window": ("seconds", "300"),
    "open_base": ("seconds", "30"),
    "open_cap": ("seconds", "240"),
    "trial_lease": ("seconds", "kClaimTtl"),
    "half_open_defer": ("seconds", "5"),
}
MAX_TRACKED = "4096"

# constant -> (metric name, type, label key or None, label values)
METRICS = {
    "kTransitionsMetric": ("yuzu_server_outbound_circuit_transitions_total", "counter", "to",
                           ("closed", "half_open", "open")),
    "kSignalsMetric": ("yuzu_server_outbound_circuit_signals_total", "counter", "signal",
                       ("failure", "neutral", "success")),
    "kDeferredMetric": ("yuzu_server_outbound_circuit_deferred_total", "counter", None, ()),
    "kConnectionsMetric": ("yuzu_server_outbound_circuit_connections", "gauge", "state",
                           ("half_open", "open")),
}
METRIC_PREFIX = "yuzu_server_outbound_circuit_"
AUDIT_ACTIONS = {"outbound.request.circuit_opened", "outbound.request.circuit_closed"}

FORBIDDEN_INCLUDES = (r"(^|/)httplib\.h$", r"(^|/)pg/", r"_store\.hpp$", r"spdlog",
                      r"secret_codec", r"outbound_transport", r"^thread$")
FORBIDDEN_NAMESPACES = ("httplib", "spdlog", "pg")
CLOCK_TYPES = {"system_clock", "high_resolution_clock", "file_clock", "utc_clock", "tai_clock",
               "gps_clock"}
CLOCK_CALLS = {"clock_gettime", "gettimeofday", "time", "localtime", "gmtime", "ftime"}
THREAD_NAMES = {"thread", "jthread", "detach", "sleep", "sleep_for", "sleep_until", "usleep",
                "nanosleep", "this_thread", "async", "packaged_task", "pthread_create",
                "condition_variable", "condition_variable_any"}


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
    contents, raw strings as written), chr, num, id (qualified names kept whole), op."""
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


def strip_comments(text):
    """`text` with every comment replaced by blanks (newlines kept), strings untouched."""
    out, last = [], 0
    for m in _TOKEN_RE.finditer(text):
        if m.lastgroup == "cm":
            out.append(text[last:m.start()])
            out.append(re.sub(r"[^\n]", " ", m.group()))
            last = m.end()
    out.append(text[last:])
    return "".join(out)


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


def at_namespace_scope(toks, i):
    """True when toks[i] sits in file scope or only in (possibly anonymous) namespace bodies."""
    j = enclosing_open(toks, i)
    while j is not None:
        named = j >= 2 and toks[j - 2].text == "namespace" and toks[j - 1].kind == "id"
        anonymous = j >= 1 and toks[j - 1].text == "namespace"
        if not (named or anonymous):
            return False
        j = enclosing_open(toks, j)
    return True


def in_parameter_list(toks, i):
    """True when toks[i] sits inside an unclosed `(` of its own statement (a parameter)."""
    depth = 0
    for j in range(i - 1, -1, -1):
        t = toks[j]
        if t.kind != "op":
            continue
        if t.text == ")":
            depth += 1
        elif t.text == "(":
            if depth == 0:
                return True
            depth -= 1
        elif t.text in (";", "{", "}") and depth == 0:
            return False
    return False


def base(name):
    return name.split("::")[-1]


def split_args(toks, open_idx):
    """The top-level comma-separated token lists inside the bracket at toks[open_idx]."""
    close = match_close(toks, open_idx)
    args, cur, depth = [], [], 0
    for t in toks[open_idx + 1:close]:
        if t.kind == "op" and t.text in _OPEN:
            depth += 1
        elif t.kind == "op" and t.text in _CLOSE:
            depth -= 1
        if depth == 0 and t.kind == "op" and t.text == ",":
            args.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        args.append(cur)
    return args


def texts(toks):
    return [t.text for t in toks]


# --- check a: a pure leaf ----------------------------------------------------------------------
def check_pure_leaf(rel, text, toks):
    out = []
    for inc in re.findall(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', strip_comments(text),
                          re.M):
        for pat in FORBIDDEN_INCLUDES:
            if re.search(pat, inc):
                out.append(f"{rel}: includes {inc} (the breaker stays free of I/O, stores, "
                           f"logging, secrets and the transport)")
    for i, t in enumerate(toks):
        if t.kind != "id":
            continue
        nxt = toks[i + 1].text if i + 1 < len(toks) else ""
        b = base(t.text)
        if "::" in t.text and t.text.split("::")[0] in FORBIDDEN_NAMESPACES:
            out.append(f"{rel}: uses {t.text}")
        if b == "now" and nxt == "(":
            out.append(f"{rel}: calls {t.text}() (the breaker takes `now` as an argument)")
        elif b in CLOCK_TYPES:
            out.append(f"{rel}: names the process clock {t.text}")
        elif b in CLOCK_CALLS and nxt == "(":
            out.append(f"{rel}: calls {t.text}() (a process clock)")
    return out


# --- check b: the decided defaults -------------------------------------------------------------
def config_members(toks):
    """({member: (type last name, initialiser text)}, member count) of CircuitBreakerConfig,
    or (None, 0) when the struct is absent."""
    for i, t in enumerate(toks):
        if t.text == "struct" and i + 2 < len(toks) and toks[i + 1].text == CONFIG_STRUCT \
                and toks[i + 2].text == "{":
            close = match_close(toks, i + 2)
            members, count, k = {}, 0, i + 3
            while k < close:
                if toks[k].kind == "op" and toks[k].text in _OPEN:
                    k = match_close(toks, k) + 1
                    continue
                if toks[k].kind == "id" and k + 1 < close and toks[k + 1].text in ("=", "{") \
                        and k >= 1 and toks[k - 1].kind == "id":
                    if toks[k + 1].text == "=":
                        end = next(j for j in range(k + 2, close + 1)
                                   if toks[j].text == ";" or j == close)
                        init = "".join(texts(toks[k + 2:end]))
                    else:
                        end = match_close(toks, k + 1)
                        init = "".join(texts(toks[k + 2:end]))
                    members.setdefault(toks[k].text, []).append((base(toks[k - 1].text), init))
                    count += 1
                    k = end
                k += 1
            return members, count
    return None, 0


def check_defaults(rel, toks):
    out = []
    members, count = config_members(toks)
    if members is None:
        return [f"{rel}: struct {CONFIG_STRUCT} not found"]
    for name, want in CONFIG_DEFAULTS.items():
        got = members.get(name, [])
        if len(got) != 1:
            out.append(f"{rel}: {CONFIG_STRUCT}::{name} declared {len(got)} times, want 1")
        elif got[0] != want:
            out.append(f"{rel}: {CONFIG_STRUCT}::{name} is {got[0]}, want {want}")
    if count != len(CONFIG_DEFAULTS):
        out.append(f"{rel}: {CONFIG_STRUCT} has {count} initialised members, want "
                   f"{len(CONFIG_DEFAULTS)} (a new knob needs this gate changed on purpose)")
    hits = [i for i, t in enumerate(toks) if t.text == "kMaxTracked" and i + 2 < len(toks)
            and toks[i + 1].text == "="]
    if len(hits) != 1 or toks[hits[0] + 2].text != MAX_TRACKED:
        out.append(f"{rel}: kMaxTracked is not exactly {MAX_TRACKED}")
    return out


# --- check f: metric and audit names -----------------------------------------------------------
def named_strings(toks):
    """{constant name: string} for every `kName = "text"`."""
    return {toks[i].text: toks[i + 2].text for i in range(len(toks) - 2)
            if toks[i].kind == "id" and re.match(r"k[A-Z]\w*Metric$", toks[i].text)
            and toks[i + 1].text == "=" and toks[i + 2].kind == "str"}


def check_metrics_cpp(rel, toks):
    out = []
    consts = named_strings(toks)
    for const, (name, _t, _k, _v) in METRICS.items():
        if consts.get(const) != name:
            out.append(f"{rel}: {const} is {consts.get(const)!r}, want {name!r}")
    for extra in sorted(set(consts) - set(METRICS)):
        out.append(f"{rel}: unexpected metric constant {extra}")
    lits = [t.text for t in toks if t.kind == "str" and METRIC_PREFIX in t.text]
    want_names = sorted(v[0] for v in METRICS.values())
    if sorted(lits) != want_names:
        out.append(f"{rel}: the metric name literals are {sorted(lits)}, want each of "
                   f"{want_names} exactly once")
    if any(t.kind == "str" and "outbound.request." in t.text for t in toks):
        out.append(f"{rel}: holds an audit action name (the sender writes audit rows, not the breaker)")
    # describe(const, HELP, type): once per metric, ASCII HELP, the right type
    described = {}
    for i, t in enumerate(toks):
        if t.kind == "id" and base(t.text) == "describe" and i + 1 < len(toks) \
                and toks[i + 1].text == "(":
            args = split_args(toks, i + 1)
            if len(args) != 3 or len(args[0]) != 1 or args[0][0].kind != "id" \
                    or any(a.kind != "str" for a in args[1]) or len(args[2]) != 1 \
                    or args[2][0].kind != "str":
                out.append(f"{rel}: a describe() call is not (constant, HELP literal, type literal)")
                continue
            help_text = "".join(a.text for a in args[1])
            if not help_text or not help_text.isascii():
                out.append(f"{rel}: HELP of {args[0][0].text} is empty or not ASCII")
            described.setdefault(args[0][0].text, []).append(args[2][0].text)
    for const, (_n, mtype, _k, _v) in METRICS.items():
        if described.get(const) != [mtype]:
            out.append(f"{rel}: {const} is described as {described.get(const)}, want [{mtype!r}] once")
    # pre-seeded label sets: `for (const char* var : {...})` and the counter/gauge calls
    loops = {}
    for i, t in enumerate(toks):
        if t.text == "for" and i + 1 < len(toks) and toks[i + 1].text == "(":
            close = match_close(toks, i + 1)
            inner = toks[i + 2:close]
            colon = [k for k, x in enumerate(inner) if x.kind == "op" and x.text == ":"]
            if colon and colon[0] + 1 < len(inner) and inner[colon[0] + 1].text == "{" \
                    and colon[0] >= 1 and inner[colon[0] - 1].kind == "id":
                var = inner[colon[0] - 1].text
                vals = [x.text for x in inner[colon[0] + 2:] if x.kind == "str"]
                loops.setdefault(var, []).append(sorted(vals))
    for const, (_n, _t, key, values) in METRICS.items():
        if key and loops.get(key) != [sorted(values)]:
            out.append(f"{rel}: the `{key}` label set is {loops.get(key)}, want {[sorted(values)]} "
                       f"(closed, pre-seeded)")
    for extra in sorted(set(loops) - {m[2] for m in METRICS.values() if m[2]}):
        out.append(f"{rel}: unexpected pre-seed loop over `{extra}`")
    calls = {}
    for i, t in enumerate(toks):
        if t.kind == "id" and base(t.text) in ("counter", "gauge") and i + 1 < len(toks) \
                and toks[i + 1].text == "(":
            args = split_args(toks, i + 1)
            if args and len(args[0]) == 1 and args[0][0].text in METRICS:
                labels = None
                if len(args) > 1:
                    a = args[1]
                    shape = [x.text if x.kind == "op" else x.kind for x in a]
                    if shape == ["{", "{", "str", ",", "id", "}", "}"]:
                        labels = (a[2].text, a[4].text)
                    else:
                        labels = ("?", "?")
                calls.setdefault(args[0][0].text, []).append((base(t.text), labels))
    for const, (_n, mtype, key, _v) in METRICS.items():
        want = [(mtype, (key, key) if key else None)]
        if calls.get(const) != want:
            out.append(f"{rel}: {const} is seeded by {calls.get(const)}, want {want} "
                       f"(one pre-seed, the label key and its loop variable the same word)")
    return out


def check_metrics_doc(rel, text):
    out = []
    names = set(re.findall(METRIC_PREFIX + r"\w+", text))
    want = {v[0] for v in METRICS.values()}
    if names != want:
        out.append(f"{rel}: metric names are {sorted(names)}, want {sorted(want)}")
    for const, (name, mtype, key, values) in METRICS.items():
        rows = [ln for ln in text.splitlines() if ln.startswith("| `" + name)]
        if len(rows) != 1:
            out.append(f"{rel}: {len(rows)} table rows for {name}, want 1")
            continue
        row = rows[0]
        head = re.match(r"\| `([^`]+)`", row).group(1)
        want_head = name + ("{" + key + "}" if key else "")
        if head != want_head:
            out.append(f"{rel}: row is `{head}`, want `{want_head}`")
        if f"| {mtype} |" not in row:
            out.append(f"{rel}: row of {name} does not say {mtype}")
        for v in values:
            if f"`{v}`" not in row:
                out.append(f"{rel}: row of {name} omits the label value `{v}`")
    for m in re.finditer(METRIC_PREFIX + r"\w+\{([^}]*)\}", text):
        if m.group(1) not in {"to", "signal", "state"}:
            out.append(f"{rel}: label set {{{m.group(1)}}} is not a closed set of the page")
    actions = set(re.findall(r"outbound\.request\.circuit_\w+", text))
    if actions != AUDIT_ACTIONS:
        out.append(f"{rel}: audit actions are {sorted(actions)}, want {sorted(AUDIT_ACTIONS)}")
    return out


# --- check g (breaker files): no global breaker state ------------------------------------------
def check_no_global_state(rel, toks):
    out = []
    for i, t in enumerate(toks):
        if t.text in ("thread_local", "extern"):
            out.append(f"{rel}: `{t.text}` (breaker state is owned by its constructor's caller)")
        elif t.text == "static":
            nxt = toks[i + 1].text if i + 1 < len(toks) else ""
            after = toks[i + 2].text if i + 2 < len(toks) else ""
            if not (nxt == "constexpr" or (nxt == "void" and after == "seed_metrics")):
                out.append(f"{rel}: a `static` that is not a constant or seed_metrics")
        elif t.kind == "id" and t.text == BREAKER_CLASS and at_namespace_scope(toks, i):
            prev = toks[i - 1].text if i else ""
            if prev not in ("class", "struct") and not in_parameter_list(toks, i):
                out.append(f"{rel}: {BREAKER_CLASS} declared at namespace scope (a global "
                           f"instance or a type alias of one)")
    return out


# --- check h: no thread start ------------------------------------------------------------------
def check_no_threads(rel, text, toks):
    out = []
    for i, t in enumerate(toks):
        if t.kind == "id" and base(t.text) in THREAD_NAMES:
            out.append(f"{rel}: names {t.text} (the breaker starts no thread and never sleeps)")
        elif t.kind == "id" and "this_thread" in t.text:
            out.append(f"{rel}: names {t.text}")
    return out


# --- sender wiring: checks c, d, e, f and g (sender half) ---------------------------------------
BREAKER_NAMES = {"permit_", "breaker_signal"}


def function_body(toks, name):
    """(open, close) token indexes of the `{ ... }` of the first definition of a function called
    `name` (a qualified name counts by its last part), or None. A call is not a definition."""
    for i, t in enumerate(toks[:-1]):
        if t.kind != "id" or base(t.text) != name or toks[i + 1].text != "(":
            continue
        j = match_close(toks, i + 1) + 1
        while j < len(toks) and toks[j].text in ("const", "noexcept", "override", "final"):
            j += 1
        if j < len(toks) and toks[j].text == "{":
            return j, match_close(toks, j)
    return None


def calls(toks, lo, hi, name):
    """Indexes in [lo, hi) of calls of `name` (the identifier followed by an open parenthesis)."""
    return [i for i in range(lo, hi - 1)
            if toks[i].kind == "id" and base(toks[i].text) == name and toks[i + 1].text == "("]


def names(toks, lo, hi, name):
    return [i for i in range(lo, hi) if toks[i].kind == "id" and base(toks[i].text) == name]


def member_calls(toks, lo, hi, obj, name):
    """Indexes of `obj.name(` or `obj->name(` inside [lo, hi)."""
    return [i for i in range(lo + 2, hi - 1)
            if toks[i].kind == "id" and toks[i].text == name and toks[i + 1].text == "("
            and toks[i - 1].text in (".", "->") and toks[i - 2].text == obj]


def is_breaker_name(text):
    return "circuit" in text.lower() or text in BREAKER_NAMES


def check_sender_cpp(rel, toks):
    out = []
    fn = {}
    for name in ("before_send", "send_and_settle", "admit_circuit", "note_circuit", "claim_loop",
                 "excluded_connections", "duplicate_pass", "seed_metrics", "worker_loop"):
        body = function_body(toks, name)
        if body is None:
            out.append(f"{rel}: no definition of {name}")
        fn[name] = body
    if None in fn.values():
        return out

    # c. the admission
    lo, hi = fn["before_send"]
    admits = calls(toks, lo, hi, "admit_circuit")
    pacer = [i for i in range(lo + 2, hi) if toks[i].text == "wait_needed"
             and toks[i - 1].text == "." and toks[i - 2].text == "pacer_"]
    if len(admits) != 1:
        out.append(f"{rel}: before_send calls admit_circuit {len(admits)} times, want 1")
    elif not pacer:
        out.append(f"{rel}: before_send has no pacer_.wait_needed( to order the admission after")
    else:
        if admits[0] < pacer[0]:
            out.append(f"{rel}: the circuit admission is before the pacer check")
        for later in ("connection", "open_credential", "kIntentAction", "record_send_intent"):
            hits = names(toks, lo, hi, later)
            if not hits:
                out.append(f"{rel}: before_send has no `{later}` to order the admission before")
            elif hits[0] < admits[0]:
                out.append(f"{rel}: `{later}` comes before the circuit admission in before_send")
    lo_a, hi_a = fn["admit_circuit"]
    if len(member_calls(toks, 0, len(toks), "circuit", "admit")) != 1 or \
            len(member_calls(toks, lo_a, hi_a, "circuit", "admit")) != 1:
        out.append(f"{rel}: the breaker's admit is not called exactly once, in admit_circuit")
    if len(member_calls(toks, 0, len(toks), "permit_", "resolve")) != 1 or \
            len(member_calls(toks, *fn["note_circuit"], "permit_", "resolve")) != 1:
        out.append(f"{rel}: the permit's resolve is not called exactly once, in note_circuit")

    # c. the two records
    lo_s, hi_s = fn["send_and_settle"]
    notes = calls(toks, lo_s, hi_s, "note_circuit")
    sends = [i for i in range(lo_s + 2, hi_s) if toks[i].text == "send"
             and toks[i - 1].text == "." and toks[i - 2].text == "transport"
             and toks[i + 1].text == "("]
    maps = calls(toks, lo_s, hi_s, "map_result")
    if len(notes) != 2:
        out.append(f"{rel}: send_and_settle calls note_circuit {len(notes)} times, want 2")
    if len(sends) != 1 or len(maps) != 1:
        out.append(f"{rel}: send_and_settle must hold one transport.send( and one map_result(")
    if len(notes) == 2 and len(sends) == 1 and len(maps) == 1:
        catch = next((i for i in range(sends[0], hi_s) if toks[i].text == "catch"), None)
        if catch is None:
            out.append(f"{rel}: no catch after transport.send(")
        else:
            c_open = next((i for i in range(catch, hi_s) if toks[i].text == "{"), hi_s)
            c_close = match_close(toks, c_open)
            in_catch = [i for i in notes if c_open < i < c_close]
            after_map = [i for i in notes if i > maps[0]]
            if len(in_catch) != 1:
                out.append(f"{rel}: the transport-throw catch does not note the result once")
            else:
                args = texts(toks[in_catch[0] + 2:match_close(toks, in_catch[0] + 1)])
                if args != ["BreakerSignal::Failure"]:
                    out.append(f"{rel}: the transport-throw catch notes {args}, want a Failure")
            if len(after_map) != 1:
                out.append(f"{rel}: no note_circuit after map_result( (exactly one)")
            else:
                close = match_close(toks, after_map[0] + 1)
                arg = texts(toks[after_map[0] + 2:close])
                if "breaker_signal" not in arg:
                    out.append(f"{rel}: the result is not noted through breaker_signal")
                tail = ["mapped", ".", "throttled"]
                if not any(arg[k:k + 3] == tail for k in range(len(arg))):
                    out.append(f"{rel}: breaker_signal is not given mapped.throttled")

    # d. nothing of the breaker between the intent insert and the send
    intents = calls(toks, *fn["before_send"], "record_send_intent")
    if len(intents) != 1 or len(sends) != 1:
        out.append(f"{rel}: want one record_send_intent( in before_send and one transport.send(")
    else:
        between = list(range(intents[0], fn["before_send"][1])) + \
            list(range(fn["send_and_settle"][0], sends[0]))
        for i in between:
            if toks[i].kind == "id" and is_breaker_name(toks[i].text):
                out.append(f"{rel}: `{toks[i].text}` between record_send_intent( and "
                           f"transport.send(")

    # e. the claim feed, and the look's
    lo_x, hi_x = fn["excluded_connections"]
    feeds = member_calls(toks, lo_x, hi_x, "circuit", "append_open")
    if len(feeds) != 1 or len(calls(toks, 0, len(toks), "append_open")) != 1:
        out.append(f"{rel}: excluded_connections must be the one caller of append_open, once")
    else:
        fed = split_args(toks, feeds[0] + 1)
        if len(fed) != 3 or texts(fed[1]) != ["f", ".", "epoch"]:
            out.append(f"{rel}: append_open is not given the caller's fence epoch (f.epoch)")
        returned = [i for i in range(feeds[0], hi_x - 2) if toks[i].text == "return"]
        if not fed or len(returned) != 1 or \
                [toks[returned[0] + 1].text] != texts(fed[0]) or \
                toks[returned[0] + 2].text != ";":
            out.append(f"{rel}: excluded_connections does not return the list append_open fills")
        if not any(i > feeds[0] for i in calls(toks, lo_x, hi_x, "refresh_circuit_gauge")):
            out.append(f"{rel}: excluded_connections does not refresh the gauge when append_open "
                       f"emptied the table")
    for name, reader, at in (("claim_loop", "claim_next", 2),
                             ("duplicate_pass", "next_duplicate_look", 1)):
        lo_c, hi_c = fn[name]
        lists = calls(toks, lo_c, hi_c, "excluded_connections")
        reads = calls(toks, lo_c, hi_c, reader)
        if len(lists) != 1 or len(reads) != 1:
            out.append(f"{rel}: {name} must call excluded_connections once and {reader} once")
            continue
        if lists[0] > reads[0]:
            out.append(f"{rel}: {name} calls {reader} before it has the list of connections to "
                       f"leave out")
        asked = split_args(toks, lists[0] + 1)
        given = split_args(toks, reads[0] + 1)
        held = toks[lists[0] - 2].text if toks[lists[0] - 1].text == "=" else None
        if held is None or len(given) <= at or texts(given[at]) != [held]:
            out.append(f"{rel}: the list excluded_connections gives {name} is not the one {reader} "
                       f"is given")
        if not asked or not given or texts(asked[0]) != ["*", "f"] or \
                texts(given[0]) != ["*", "f"]:
            out.append(f"{rel}: {name} does not give excluded_connections and {reader} the one "
                       f"fence it read (*f)")

    # f. (sender half) names, and the seed call first
    metric_names = {m[0] for m in METRICS.values()}
    metrics_seen = {t.text for t in toks if t.kind == "str" and t.text.startswith(METRIC_PREFIX)}
    if metrics_seen != metric_names:
        out.append(f"{rel}: circuit metric names {sorted(metrics_seen)}, want "
                   f"{sorted(metric_names)}")
    actions_seen = {t.text for t in toks if t.kind == "str" and "circuit_" in t.text
                    and t.text.startswith("outbound.request.")}
    if actions_seen != AUDIT_ACTIONS:
        out.append(f"{rel}: circuit audit actions {sorted(actions_seen)}, want "
                   f"{sorted(AUDIT_ACTIONS)}")
    lo_m, hi_m = fn["seed_metrics"]
    seeds = [i for i in range(lo_m, hi_m - 1)
             if toks[i].kind == "id" and toks[i].text == f"{BREAKER_CLASS}::seed_metrics"
             and toks[i + 1].text == "("]
    firsts = [i for i in range(lo_m, hi_m - 1) if toks[i].text == "describe"]
    if len(seeds) != 1:
        out.append(f"{rel}: seed_metrics calls {BREAKER_CLASS}::seed_metrics {len(seeds)} times")
    elif firsts and firsts[0] < seeds[0]:
        out.append(f"{rel}: seed_metrics describes its own series before the breaker's")

    # g. (sender half) no breaker at namespace scope
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == BREAKER_CLASS and at_namespace_scope(toks, i):
            prev = toks[i - 1].text if i else ""
            nxt = toks[i + 1].text if i + 1 < len(toks) else ""
            if prev not in ("class", "struct") and nxt != "::" and not in_parameter_list(toks, i):
                out.append(f"{rel}: {BREAKER_CLASS} declared at namespace scope (a global "
                           f"instance)")

    # i. leadership loss empties the breaker
    lo_w, hi_w = fn["worker_loop"]
    leaders = names(toks, lo_w, hi_w, "leader_ok")
    clears = member_calls(toks, lo_w, hi_w, "circuit", "clear")
    refreshes = calls(toks, lo_w, hi_w, "refresh_circuit_gauge")
    elses = [i for i in range(lo_w, hi_w) if toks[i].text == "else" and leaders and i > leaders[0]]
    if len(clears) != 1:
        out.append(f"{rel}: worker_loop calls circuit->clear( {len(clears)} times, want 1")
    elif not elses or clears[0] < elses[0]:
        out.append(f"{rel}: the breaker is not emptied in the branch for a replica that is not "
                   f"the leader")
    elif not [i for i in refreshes if i > clears[0]]:
        out.append(f"{rel}: the gauge is not refreshed after the breaker is emptied")

    # j. the claim's attempt number reaches the result table
    want = ["in", ".", "attempt_no", "=", "rec_", ".", "attempt_no", ";"]
    body = texts(toks[lo_s:hi_s])
    if not any(body[k:k + len(want)] == want for k in range(len(body))):
        out.append(f"{rel}: send_and_settle does not set in.attempt_no from rec_.attempt_no")

    return out


def check_sender_hpp(rel, toks):
    """g (sender half): SenderDeps holds the breaker as a shared_ptr member."""
    for i, t in enumerate(toks):
        if t.text == "SenderDeps" and i and toks[i - 1].text == "struct":
            j = next((k for k in range(i, len(toks)) if toks[k].text == "{"), None)
            if j is None:
                break
            body = texts(toks[j:match_close(toks, j)])
            want = ["std::shared_ptr", "<", BREAKER_CLASS, ">", "circuit"]
            if any(body[k:k + 5] == want for k in range(len(body))):
                return []
            return [f"{rel}: SenderDeps holds no `shared_ptr<{BREAKER_CLASS}> circuit` member"]
    return [f"{rel}: no struct SenderDeps"]


def check_sender_wiring(srcs):
    out = []
    for rel, check in ((SENDER_CPP, check_sender_cpp), (SENDER_HPP, check_sender_hpp)):
        if rel not in srcs:
            out.append(f"{rel}: missing")
        else:
            out += check(rel, tokenize(srcs[rel]))
    return out


# --- the gate ----------------------------------------------------------------------------------
def problems(srcs):
    """Every finding over `srcs` ({repo-relative path: text}); [] when clean."""
    out = []
    toks = {}
    for rel in BREAKER_FILES:
        if rel not in srcs:
            out.append(f"{rel}: missing")
            continue
        toks[rel] = tokenize(srcs[rel])
        out += check_pure_leaf(rel, srcs[rel], toks[rel])
        out += check_no_global_state(rel, toks[rel])
        out += check_no_threads(rel, srcs[rel], toks[rel])
    if BREAKER_HPP in toks:
        out += check_defaults(BREAKER_HPP, toks[BREAKER_HPP])
    if BREAKER_CPP in toks:
        out += check_metrics_cpp(BREAKER_CPP, toks[BREAKER_CPP])
    if BREAKER_HPP in toks:
        h = toks[BREAKER_HPP]
        if any(t.kind == "str" and (METRIC_PREFIX in t.text or "outbound.request." in t.text)
               for t in h):
            out.append(f"{BREAKER_HPP}: holds a metric or audit name (they live in the .cpp)")
    if DOC not in srcs:
        out.append(f"{DOC}: missing")
    else:
        out += check_metrics_doc(DOC, srcs[DOC])
    out += check_sender_wiring(srcs)
    return out


def sources():
    srcs = {}
    for rel in (*BREAKER_FILES, DOC, SENDER_HPP, SENDER_CPP):
        p = ROOT / rel
        if p.is_file():
            srcs[rel] = p.read_text(encoding="utf-8", errors="replace")
    return srcs


# --- synthetic good tree for the self-test ----------------------------------------------------
GOOD_HPP = '''#pragma once
// A breaker. Calls now() or std::thread only in this comment, and system_clock too.
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "outbound_request.hpp"
#include "outbound_send_outcome.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

struct CircuitBreakerConfig {
    std::size_t failure_threshold = 5;
    std::chrono::seconds failure_window{300};
    std::chrono::seconds open_base{30};
    std::chrono::seconds open_cap{240};
    std::chrono::seconds trial_lease = kClaimTtl;
    std::chrono::seconds half_open_defer{5};
};

enum class CircuitState : std::uint8_t { Closed, Open, HalfOpen };

class OutboundCircuitBreaker;

class CircuitPermit {
public:
    void release() noexcept;
private:
    friend class OutboundCircuitBreaker;
    OutboundCircuitBreaker* owner_ = nullptr;
};

class OutboundCircuitBreaker {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxTracked = 4096;
    explicit OutboundCircuitBreaker(CircuitBreakerConfig config = {}, yuzu::MetricsRegistry* m = nullptr);
    void admit(Clock::time_point now) noexcept;
    static void seed_metrics(yuzu::MetricsRegistry& metrics);
private:
    mutable std::mutex mutex_;
    std::unordered_map<std::int64_t, int> entries_;
};

} // namespace yuzu::server::outbound
'''

GOOD_CPP = '''#include "outbound_circuit_breaker.hpp"

#include <yuzu/metrics.hpp>

#include <algorithm>
#include <string>

namespace yuzu::server::outbound {
namespace {
constexpr const char* kTransitionsMetric = "yuzu_server_outbound_circuit_transitions_total";
constexpr const char* kSignalsMetric = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kDeferredMetric = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kConnectionsMetric = "yuzu_server_outbound_circuit_connections";
// Not a call: steady_clock::now() and std::this_thread::sleep_for are named in this comment only.
} // namespace

void OutboundCircuitBreaker::admit(Clock::time_point now) noexcept {
    const auto later = now + std::chrono::seconds{1};
    (void)later;
}

void OutboundCircuitBreaker::seed_metrics(yuzu::MetricsRegistry& m) {
    m.describe(kTransitionsMetric, "Outbound circuit breaker transitions, by the state entered",
               "counter");
    m.describe(kSignalsMetric, "Outbound send results counted by the circuit breaker, by signal",
               "counter");
    m.describe(kDeferredMetric,
               "Outbound claims given back unsent because the connection's circuit is open",
               "counter");
    m.describe(kConnectionsMetric,
               "Outbound connections with an open or half-open circuit now, on this replica",
               "gauge");
    for (const char* to : {"open", "half_open", "closed"})
        m.counter(kTransitionsMetric, {{"to", to}});
    for (const char* signal : {"failure", "success", "neutral"})
        m.counter(kSignalsMetric, {{"signal", signal}});
    m.counter(kDeferredMetric);
    for (const char* state : {"open", "half_open"})
        m.gauge(kConnectionsMetric, {{"state", state}});
}

} // namespace yuzu::server::outbound
'''

GOOD_DOC = '''# Outbound circuit breaker

| Metric | Type | Meaning |
|---|---|---|
| `yuzu_server_outbound_circuit_transitions_total{to}` | counter | `to` is `open`, `half_open` or `closed` |
| `yuzu_server_outbound_circuit_signals_total{signal}` | counter | `signal` is `failure`, `success` or `neutral` |
| `yuzu_server_outbound_circuit_deferred_total` | counter | Claims given back unsent |
| `yuzu_server_outbound_circuit_connections{state}` | gauge | `state` is `open` or `half_open` |

| Action | When |
|---|---|
| `outbound.request.circuit_opened` | the breaker opened |
| `outbound.request.circuit_closed` | a test succeeded and the breaker closed |
'''


GOOD_SENDER_HPP = '''#pragma once
#include <memory>
#include "outbound_circuit_breaker.hpp"
namespace yuzu::server::outbound {
struct SenderDeps {
    SenderBackend& backend;
    std::size_t workers = 4;
    std::shared_ptr<OutboundCircuitBreaker> circuit = std::make_shared<OutboundCircuitBreaker>();
};
}
'''

GOOD_SENDER_CPP = '''#include "outbound_sender.hpp"
namespace yuzu::server::outbound {
namespace {
constexpr const char* kCircuitTransitionsMetric = "yuzu_server_outbound_circuit_transitions_total";
constexpr const char* kCircuitSignalsMetric = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kCircuitDeferredMetric = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kCircuitConnectionsMetric = "yuzu_server_outbound_circuit_connections";
constexpr const char* kCircuitOpenedAction = "outbound.request.circuit_opened";
constexpr const char* kCircuitClosedAction = "outbound.request.circuit_closed";
static_assert(OutboundCircuitBreaker::kMaxTracked >= kMaxConnections);
void refresh_circuit_gauge(const OutboundCircuitBreaker& breaker, yuzu::MetricsRegistry* m) noexcept {
    // admit_circuit( and note_circuit( and now() in a comment satisfy nothing
    (void)breaker;
}
class AttemptRun {
public:
    void run() {
        if (before_send() == BeforeSend::Stop)
            return;
        send_and_settle();
    }
private:
    [[nodiscard]] bool admit_circuit() {
        if (!deps_.circuit)
            return true;
        auto admission = deps_.circuit->admit(CircuitKey{rec_.connection_id, 1}, now());
        permit_ = std::move(admission.permit);
        return true;
    }
    void note_circuit(BreakerSignal signal) noexcept {
        circuit_transition_ = permit_.resolve(signal, now());
    }
    void report_circuit() noexcept { circuit_transition_ = CircuitTransition{}; }
    BeforeSend before_send() {
        if (const auto wait = pacer_.wait_needed(rec_.connection_id, now()); wait > 0ms) {
            release_paced(wait);
            return BeforeSend::Stop;
        }
        if (!admit_circuit())
            return BeforeSend::Stop;
        const auto connection = deps_.backend.connection(rec_.connection_id);
        auto got = deps_.backend.open_credential(snapshot);
        audit(kIntentAction, "attempted", base_detail());
        const auto intent = deps_.backend.record_send_intent(rec_.id, token_, *f);
        return BeforeSend::Proceed;
    }
    void send_and_settle() {
        SendResult result;
        try {
            result = deps_.transport.send(prepared_->request, Deadline{now() + kSendDeadline});
        } catch (...) {
            note_circuit(BreakerSignal::Failure);
            settle_with(exception_result());
            report_circuit();
            return;
        }
        try {
            in.attempt_no = rec_.attempt_no;
            const MappedResult mapped = map_result(in, jitter_);
            note_circuit(breaker_signal(result.core.outcome, result.core.reason,
                                        result.core.status, mapped.throttled));
        } catch (...) {
        }
        report_circuit();
    }
};
}
void OutboundSender::seed_metrics() {
    OutboundCircuitBreaker::seed_metrics(*m);
    m->describe(kRefusedMetric, "x", "counter");
}
void OutboundSender::worker_loop(bool with_housekeeping) {
    while (!stopping()) {
        try {
            if (deps_.leader_ok && deps_.leader_ok()) {
                attempted = with_housekeeping ? tick() : work();
            } else if (deps_.circuit) {
                (void)deps_.circuit->clear();
                refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
            }
        } catch (...) {
        }
    }
}
std::size_t OutboundSender::claim_loop() {
    const std::vector<std::int64_t> excluded = excluded_connections(*f, claimed_at);
    const auto claimed = deps_.backend.claim_next(*f, kClaimTtl, excluded);
    return 0;
}
std::vector<std::int64_t> OutboundSender::excluded_connections(const LeaderFence& f, Time at) {
    std::vector<std::int64_t> excluded;
    if (deps_.circuit) {
        if (deps_.circuit->append_open(excluded, f.epoch, at).cleared)
            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
    }
    return excluded;
}
void OutboundSender::duplicate_pass() {
    const std::vector<std::int64_t> excluded = excluded_connections(*f, started);
    const auto next = deps_.backend.next_duplicate_look(*f, excluded);
}
}
'''


def good_srcs():
    return {BREAKER_HPP: GOOD_HPP, BREAKER_CPP: GOOD_CPP, DOC: GOOD_DOC,
            SENDER_HPP: GOOD_SENDER_HPP, SENDER_CPP: GOOD_SENDER_CPP}


class RealTree(unittest.TestCase):
    def test_tree_has_no_problems(self):
        self.assertEqual(problems(sources()), [])

    def test_the_files_the_gate_reads_exist(self):
        srcs = sources()
        for rel in (*BREAKER_FILES, DOC, SENDER_HPP, SENDER_CPP):
            self.assertIn(rel, srcs)

    def test_the_gate_reads_real_values(self):
        # not vacuous: the defaults, the four metric constants and the label loops resolve
        srcs = sources()
        members, count = config_members(tokenize(srcs[BREAKER_HPP]))
        self.assertEqual(count, 6)
        self.assertEqual(members["open_cap"], [("seconds", "240")])
        self.assertEqual(members["trial_lease"], [("seconds", "kClaimTtl")])
        consts = named_strings(tokenize(srcs[BREAKER_CPP]))
        self.assertEqual(set(consts), set(METRICS))
        self.assertEqual(len(re.findall(r"^\| `yuzu_server_outbound_circuit_", srcs[DOC], re.M)), 4)
        # the sender wiring resolves: every function the checks anchor on is found
        toks = tokenize(srcs[SENDER_CPP])
        for name in ("before_send", "send_and_settle", "admit_circuit", "note_circuit",
                     "claim_loop", "excluded_connections", "duplicate_pass", "seed_metrics",
                     "worker_loop"):
            self.assertIsNotNone(function_body(toks, name), name)
        lo, hi = function_body(toks, "send_and_settle")
        self.assertEqual(len(calls(toks, lo, hi, "note_circuit")), 2)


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

    def appended(self, rel, extra):
        m = dict(self.good)
        m[rel] = self.good[rel] + extra
        return problems(m)

    # a
    def test_forbidden_includes(self):
        for inc in ("<httplib.h>", '"httplib.h"', "<pg/connection.hpp>", '"pg/pool.hpp"',
                    '"outbound_request_store.hpp"', '"webhook_store.hpp"', "<spdlog/spdlog.h>",
                    '"secret_codec.hpp"', '"outbound_transport.hpp"', "<thread>"):
            for rel in BREAKER_FILES:
                m = dict(self.good)
                m[rel] = f"#include {inc}\n" + self.good[rel]
                self.assertTrue(problems(m), (rel, inc))
        # a commented include and an allowed one are quiet
        m = dict(self.good)
        m[BREAKER_CPP] = "// #include <httplib.h>\n#include <vector>\n" + self.good[BREAKER_CPP]
        self.assertEqual(problems(m), [])

    def test_namespaces_of_forbidden_libraries(self):
        for use in ("spdlog::info(\"x\");", "httplib::Server s;", "pg::Pool p;"):
            self.assertTrue(self.appended(BREAKER_CPP, f"void f() {{ {use} }}\n"), use)

    def test_clock_reads(self):
        for fn in ("std::chrono::steady_clock::now()", "std::chrono::system_clock::now()",
                   "Clock::now()", "std::chrono::high_resolution_clock::now()", "now()",
                   "std::time(nullptr)", "clock_gettime(0, &t)", "gettimeofday(&tv, nullptr)"):
            for rel in BREAKER_FILES:
                self.assertTrue(self.appended(rel, f"\nauto t = {fn};\n"), (rel, fn))
        self.assertTrue(self.appended(BREAKER_CPP, "\nusing C = std::chrono::system_clock;\n"))

    def test_the_clock_type_and_a_parameter_named_now_are_fine(self):
        self.assertEqual(self.appended(BREAKER_CPP, "\nvoid g(OutboundCircuitBreaker::Clock::time_point now);\n"
                                       "std::chrono::steady_clock::time_point tp;\n"), [])
        self.assertEqual(self.appended(BREAKER_CPP, "\n// system_clock::now() in a comment\n"), [])

    # b
    def test_every_default_is_pinned(self):
        h = BREAKER_HPP
        self.check(h, "failure_threshold = 5;", "failure_threshold = 4;")
        self.check(h, "failure_threshold = 5;", "failure_threshold = 6;")
        self.check(h, "failure_window{300}", "failure_window{301}")
        self.check(h, "failure_window{300}", "failure_window{60}")
        self.check(h, "open_base{30}", "open_base{31}")
        self.check(h, "open_cap{240}", "open_cap{300}")
        self.check(h, "open_cap{240}", "open_cap{239}")
        self.check(h, "trial_lease = kClaimTtl;", "trial_lease{120};")
        self.check(h, "trial_lease = kClaimTtl;", "trial_lease = kOther;")
        self.check(h, "half_open_defer{5}", "half_open_defer{4}")
        self.check(h, "std::chrono::seconds half_open_defer{5}", "std::chrono::milliseconds half_open_defer{5}")
        self.check(h, "kMaxTracked = 4096", "kMaxTracked = 8192")

    def test_equivalent_spellings_are_quiet(self):
        self.quiet(BREAKER_HPP, "failure_threshold = 5;", "failure_threshold{5};")
        self.quiet(BREAKER_HPP, "open_cap{240}", "open_cap = 240;")

    def test_a_new_knob_or_a_missing_member_is_caught(self):
        self.check(BREAKER_HPP, "    std::chrono::seconds half_open_defer{5};\n",
                   "    std::chrono::seconds half_open_defer{5};\n    int extra = 1;\n")
        self.check(BREAKER_HPP, "    std::chrono::seconds open_base{30};\n", "")
        self.check(BREAKER_HPP, "struct CircuitBreakerConfig {", "struct OtherConfig {")

    # f
    def test_metric_names_and_literals(self):
        c = BREAKER_CPP
        self.check(c, "yuzu_server_outbound_circuit_transitions_total\";", "yuzu_server_outbound_circuit_changes_total\";")
        self.check(c, "yuzu_server_outbound_circuit_connections\";", "yuzu_server_outbound_circuit_connection\";")
        self.check(c, "kDeferredMetric = ", "kOtherMetric = ")
        self.assertTrue(self.appended(c, 'const char* kExtra = "yuzu_server_outbound_circuit_extra";\n'))
        self.assertTrue(self.appended(c, 'constexpr const char* kExtraMetric = "other_metric";\n'))
        self.check(BREAKER_HPP, "#pragma once\n",
                   '#pragma once\nconstexpr const char* kN = "yuzu_server_outbound_circuit_x";\n')

    def test_describe_calls(self):
        c = BREAKER_CPP
        self.check(c, '"counter");\n    m.describe(kSignalsMetric', '"gauge");\n    m.describe(kSignalsMetric')
        self.check(c, '"gauge");', '"counter");')
        self.check(c, "on this replica", "on this réplica")
        self.check(c, '"Outbound circuit breaker transitions, by the state entered"', '""')
        m = dict(self.good)
        m[c] = self.good[c].replace(
            '    m.describe(kDeferredMetric,\n               "Outbound claims given back unsent because the connection\'s circuit is open",\n               "counter");\n', "")
        self.assertNotEqual(m[c], self.good[c])
        self.assertTrue(problems(m))
        self.assertTrue(self.appended(c, "void g(yuzu::MetricsRegistry& m) { m.describe(kDeferredMetric, \"again\", \"counter\"); }\n"))

    def test_label_sets_are_closed(self):
        c = BREAKER_CPP
        self.check(c, '{"open", "half_open", "closed"}', '{"open", "half_open"}')
        self.check(c, '{"open", "half_open", "closed"}', '{"open", "half_open", "closed", "unknown"}')
        self.check(c, '{"failure", "success", "neutral"}', '{"failure", "success"}')
        self.check(c, '{"failure", "success", "neutral"}', '{"failure", "success", "neutral", "other"}')
        self.check(c, '{"open", "half_open"})\n        m.gauge', '{"open", "half_open", "closed"})\n        m.gauge')
        self.check(c, '{{"to", to}}', '{{"connection", to}}')
        self.check(c, '{{"signal", signal}}', '{{"pack", signal}}')
        self.check(c, '{{"state", state}}', '{{"definition", state}}')
        self.check(c, "m.counter(kDeferredMetric);", 'm.counter(kDeferredMetric, {{"connection", "1"}});')
        self.check(c, "m.counter(kDeferredMetric);", "")
        self.check(c, "m.gauge(kConnectionsMetric,", "m.counter(kConnectionsMetric,")
        self.check(c, "m.counter(kSignalsMetric, {{\"signal\", signal}});", "m.counter(kSignalsMetric);")
        self.check(c, "for (const char* to : ", "for (const char* t : ")

    def test_audit_names_are_not_in_the_breaker(self):
        self.assertTrue(self.appended(BREAKER_CPP, 'const char* kA = "outbound.request.circuit_opened";\n'))
        self.assertTrue(self.appended(BREAKER_HPP, 'const char* kA = "outbound.request.circuit_closed";\n'))

    def test_doc_names_rows_and_audit_actions(self):
        d = DOC
        self.check(d, "circuit_transitions_total{to}", "circuit_transitions_total{connection}")
        self.check(d, "circuit_signals_total{signal}", "circuit_signals_total")
        self.check(d, "circuit_deferred_total` |", "circuit_deferred_total{to}` |")
        self.check(d, "circuit_connections{state}` | gauge", "circuit_connections{state}` | counter")
        self.check(d, "`half_open` or `closed`", "`half_open`")
        self.check(d, "`failure`, `success` or `neutral`", "`failure` or `success`")
        self.check(d, "`outbound.request.circuit_opened`", "`outbound.request.circuit_tripped`")
        self.check(d, "| `outbound.request.circuit_closed` | a test succeeded and the breaker closed |\n", "")
        self.assertTrue(self.appended(d, "| `yuzu_server_outbound_circuit_extra` | counter | x |\n"))
        self.assertTrue(self.appended(d, "Also `outbound.request.circuit_reset`.\n"))
        self.check(d, "| `yuzu_server_outbound_circuit_deferred_total` | counter | Claims given back unsent |\n", "")

    # g
    def test_no_global_state(self):
        for extra in ("\nstatic OutboundCircuitBreaker g_breaker;\n", "\nOutboundCircuitBreaker g_breaker;\n",
                      "\ninline OutboundCircuitBreaker g_b{};\n",
                      "\nstd::unique_ptr<OutboundCircuitBreaker> g_p;\n",
                      "\nthread_local int g_t = 0;\n", "\nextern int g_e;\n",
                      "\nvoid f() { static int count = 0; ++count; }\n",
                      "\nstatic int g_n = 0;\n"):
            self.assertTrue(self.appended(BREAKER_CPP, extra), extra)
        self.assertTrue(self.mutated(BREAKER_HPP, "    mutable std::mutex mutex_;\n",
                                     "    static std::mutex mutex_;\n"))

    def test_constants_and_members_are_not_global_state(self):
        self.assertEqual(self.appended(BREAKER_CPP, "\nconstexpr int kLocal = 1;\nstatic constexpr int kS = 2;\n"), [])
        self.assertEqual(self.appended(BREAKER_CPP, "\nvoid f(OutboundCircuitBreaker& b) { (void)&b; }\n"), [])
        self.assertEqual(self.appended(BREAKER_CPP, "\n// static OutboundCircuitBreaker g;\n"), [])

    # h
    def test_no_thread_start(self):
        for extra in ("std::thread t([] {});", "std::jthread t([] {});", "t.detach();",
                      "std::this_thread::sleep_for(std::chrono::seconds{1});", "sleep_for(x);",
                      "usleep(10);", "auto f = std::async([] {});", "std::condition_variable cv;"):
            for rel in BREAKER_FILES:
                self.assertTrue(self.appended(rel, f"\nvoid h() {{ {extra} }}\n"), (rel, extra))
        self.assertEqual(self.appended(BREAKER_CPP, "\n// std::thread and detach and sleep in a comment\n"), [])

    def test_missing_files_fail(self):
        for rel in (BREAKER_HPP, BREAKER_CPP, DOC, SENDER_HPP, SENDER_CPP):
            m = dict(self.good)
            m.pop(rel)
            self.assertIn(f"{rel}: missing", problems(m))

    # c
    def test_admission_position(self):
        c = SENDER_CPP
        admit = "        if (!admit_circuit())\n            return BeforeSend::Stop;\n"
        pacer_if = "        if (const auto wait = pacer_.wait_needed("
        removed = self.good[c].replace(admit, "")
        self.check(c, admit, "")
        # before the pacer check
        m = dict(self.good)
        m[c] = removed.replace(pacer_if, admit + pacer_if)
        self.assertTrue(problems(m))
        # after the connection read, the credential open or the intent
        for anchor in ("        const auto connection =", "        auto got =",
                       "        audit(kIntentAction", "        const auto intent ="):
            line_end = removed.index("\n", removed.index(anchor)) + 1
            m = dict(self.good)
            m[c] = removed[:line_end] + admit + removed[line_end:]
            self.assertTrue(problems(m), anchor)
        # twice
        self.check(c, "        if (!admit_circuit())", "        if (!admit_circuit() || !admit_circuit())")

    def test_admit_is_called_once_in_admit_circuit(self):
        c = SENDER_CPP
        self.check(c, "deps_.circuit->admit(",
                   "deps_.circuit->admit(CircuitKey{1, 1}, now()); deps_.circuit->admit(")
        self.assertTrue(self.appended(c, "\nvoid f() { deps_.circuit->admit(CircuitKey{}, t); }\n"))
        self.check(c, "permit_.resolve(", "permit_.release(")
        self.assertTrue(self.appended(c, "\nvoid g() { permit_.resolve(s, t); }\n"))

    def test_records(self):
        c = SENDER_CPP
        # the transport-throw catch must note a Failure
        self.check(c, "            note_circuit(BreakerSignal::Failure);\n", "")
        self.check(c, "note_circuit(BreakerSignal::Failure)", "note_circuit(BreakerSignal::Success)")
        # the result must be noted through breaker_signal with mapped.throttled
        self.check(c, "result.core.status, mapped.throttled)", "result.core.status, false)")
        self.check(c, "result.core.status, mapped.throttled)", "result.core.status, mapped.pacer_hold > 0s)")
        self.check(c, "note_circuit(breaker_signal(", "note_circuit(")
        # after map_result, not before
        text = self.good[c]
        note = ("            note_circuit(breaker_signal(result.core.outcome, result.core.reason,\n"
                "                                        result.core.status, mapped.throttled));\n")
        mapped = "            const MappedResult mapped = map_result(in, jitter_);\n"
        m = dict(self.good)
        m[c] = text.replace(note, "").replace(mapped, note + mapped)
        self.assertTrue(problems(m))
        # a third record
        self.check(c, "        report_circuit();\n    }\n};", "        note_circuit(BreakerSignal::Neutral);\n        report_circuit();\n    }\n};")
        # a comment satisfies nothing
        self.check(c, "            note_circuit(BreakerSignal::Failure);\n", "            // note_circuit(BreakerSignal::Failure);\n")

    # d
    def test_no_breaker_call_between_intent_and_send(self):
        c = SENDER_CPP
        text = self.good[c]
        intent = "        const auto intent = deps_.backend.record_send_intent(rec_.id, token_, *f);\n"
        for extra in ("        note_circuit(BreakerSignal::Neutral);\n", "        admit_circuit();\n",
                      "        deps_.circuit->counts();\n", "        auto p = std::move(permit_);\n",
                      "        breaker_signal(a, b, 0, false);\n"):
            m = dict(self.good)
            m[c] = text.replace(intent, intent + extra)
            self.assertTrue(problems(m), extra)
        # and at the top of send_and_settle, before the send
        m = dict(self.good)
        m[c] = text.replace("        SendResult result;\n", "        permit_.release();\n        SendResult result;\n")
        self.assertTrue(problems(m))
        # a comment between them is not a call
        m = dict(self.good)
        m[c] = text.replace(intent, intent + "        // admit_circuit() note_circuit() circuit\n")
        self.assertEqual(problems(m), [])

    # e
    def test_claim_feed(self):
        c = SENDER_CPP
        feed = ("    if (deps_.circuit) {\n"
                "        if (deps_.circuit->append_open(excluded, f.epoch, at).cleared)\n"
                "            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);\n"
                "    }\n")
        call = "append_open(excluded, f.epoch, at)"
        self.check(c, feed, "")
        self.check(c, "    return excluded;\n", "    return {};\n")
        self.check(c, call, "append_open(other, f.epoch, at)")
        # the epoch the claim runs under
        self.check(c, call, "append_open(excluded, at)")
        self.check(c, call, "append_open(excluded, 0, at)")
        self.check(c, call, "append_open(excluded, g.epoch, at)")
        self.check(c, "            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);\n    }\n"
                      "    return excluded", "    }\n    return excluded")
        # a second caller has its own idea of the list
        self.assertTrue(self.appended(
            c, "\nvoid g() { deps_.circuit->append_open(excluded, f.epoch, at); }\n"))

    def test_the_claim_and_the_look_use_the_one_list(self):
        c = SENDER_CPP
        text = self.good[c]
        for when, read in (
                ("claimed_at", "    const auto claimed = deps_.backend.claim_next(*f, kClaimTtl, "
                               "excluded);\n"),
                ("started", "    const auto next = deps_.backend.next_duplicate_look(*f, "
                            "excluded);\n")):
            ask = ("    const std::vector<std::int64_t> excluded = excluded_connections(*f, "
                   f"{when});\n")
            self.check(c, ask, "")
            self.check(c, ask, ask.replace("(*f,", "(*g,"))
            self.check(c, ask, ask.replace("excluded =", "other ="))
            self.check(c, read, read.replace("(*f,", "(*g,"))
            self.check(c, read, read.replace("excluded)", "std::vector<std::int64_t>{})"))
            m = dict(self.good)
            m[c] = text.replace(ask + read, read + ask)
            self.assertNotEqual(m[c], text)
            self.assertTrue(problems(m))

    # f (sender half)
    def test_sender_names_and_seed_order(self):
        c = SENDER_CPP
        self.check(c, '"yuzu_server_outbound_circuit_deferred_total"', '"yuzu_server_outbound_circuit_skipped_total"')
        self.assertTrue(self.appended(c, '\nconstexpr const char* kX = "yuzu_server_outbound_circuit_extra";\n'))
        self.check(c, '"outbound.request.circuit_closed"', '"outbound.request.circuit_shut"')
        self.assertTrue(self.appended(c, '\nconstexpr const char* kY = "outbound.request.circuit_reset";\n'))
        self.check(c, "    OutboundCircuitBreaker::seed_metrics(*m);\n", "")
        self.check(c, "    OutboundCircuitBreaker::seed_metrics(*m);\n    m->describe(kRefusedMetric, \"x\", \"counter\");\n",
                   "    m->describe(kRefusedMetric, \"x\", \"counter\");\n    OutboundCircuitBreaker::seed_metrics(*m);\n")

    # g (sender half)
    def test_sender_owns_the_breaker(self):
        h, c = SENDER_HPP, SENDER_CPP
        self.check(h, "    std::shared_ptr<OutboundCircuitBreaker> circuit = std::make_shared<OutboundCircuitBreaker>();\n", "")
        self.check(h, "std::shared_ptr<OutboundCircuitBreaker> circuit", "OutboundCircuitBreaker* circuit")
        self.check(h, "std::shared_ptr<OutboundCircuitBreaker> circuit", "std::shared_ptr<OutboundCircuitBreaker> breaker")
        for extra in ("\nOutboundCircuitBreaker g_breaker;\n", "\nstatic OutboundCircuitBreaker g_b;\n",
                      "\nstd::shared_ptr<OutboundCircuitBreaker> g_p;\n"):
            self.assertTrue(self.appended(c, extra), extra)
        # a parameter, a scope-qualified constant and a class member are not global state
        self.assertEqual(self.appended(c, "\nvoid f(const OutboundCircuitBreaker& b) { (void)&b; }\n"), [])
        self.assertEqual(self.appended(c, "\nconstexpr auto kM = OutboundCircuitBreaker::kMaxTracked;\n"), [])

    # i, j
    def test_leadership_loss_clears_the_breaker(self):
        c = SENDER_CPP
        self.check(c, "                (void)deps_.circuit->clear();\n", "")
        self.check(c, "                refresh_circuit_gauge(*deps_.circuit, deps_.metrics);\n", "")
        # cleared in the leader branch instead of the other one
        text = self.good[c]
        m = dict(self.good)
        m[c] = text.replace("                (void)deps_.circuit->clear();\n", "").replace(
            "                attempted = with_housekeeping ? tick() : work();\n",
            "                attempted = with_housekeeping ? tick() : work();\n"
            "                (void)deps_.circuit->clear();\n")
        self.assertTrue(problems(m))

    def test_the_attempt_number_is_the_claims(self):
        c = SENDER_CPP
        self.check(c, "in.attempt_no = rec_.attempt_no;", "in.attempt_no = 1;")
        self.check(c, "in.attempt_no = rec_.attempt_no;", "in.attempt_no = rec_.attempt_no + 1;")
        self.check(c, "            in.attempt_no = rec_.attempt_no;\n", "")
        self.check(c, "in.attempt_no = rec_.attempt_no;", "// in.attempt_no = rec_.attempt_no;")

    def test_a_sender_function_that_is_gone_is_a_finding(self):
        for name in ("before_send", "send_and_settle", "admit_circuit", "note_circuit", "claim_loop",
                     "excluded_connections", "duplicate_pass", "worker_loop"):
            m = dict(self.good)
            m[SENDER_CPP] = (self.good[SENDER_CPP].replace(f"{name}()", f"{name}_renamed()")
                             .replace(f"{name}(const LeaderFence& f",
                                      f"{name}_renamed(const LeaderFence& f")
                             .replace(f"{name}(BreakerSignal signal)",
                                      f"{name}_renamed(BreakerSignal signal)")
                             .replace(f"{name}(bool with_housekeeping)",
                                      f"{name}_renamed(bool with_housekeeping)"))
            self.assertTrue(problems(m), name)


class Helpers(unittest.TestCase):
    def test_tokenizer_reads_raw_strings_and_comments(self):
        toks = tokenize("constexpr auto kA = 1'000LL; // c\n/* x */ auto s = R\"x(a)\"b)x\"; 'c'")
        self.assertEqual([t.text for t in toks if t.kind == "num"], ["1'000LL"])
        self.assertEqual([t.text for t in toks if t.kind == "str"], ['a)"b'])
        self.assertNotIn("c", [t.text for t in toks if t.kind == "id"])

    def test_qualified_names_stay_whole(self):
        toks = tokenize("auto t = std::chrono::steady_clock::now();")
        self.assertIn("std::chrono::steady_clock::now", [t.text for t in toks if t.kind == "id"])

    def test_strip_comments_keeps_strings_and_lines(self):
        s = strip_comments('#include <a> // x\n/* y\n z */ const char* k = "// not a comment";\n')
        self.assertIn('"// not a comment"', s)
        self.assertEqual(s.count("\n"), 3)
        self.assertNotIn("y", s.replace("const", "").replace("const char", ""))

    def test_namespace_scope(self):
        toks = tokenize("namespace a::b { namespace { int x; } class C { int y; }; void f() { int z; } }")
        by = {t.text: i for i, t in enumerate(toks)}
        self.assertTrue(at_namespace_scope(toks, by["x"]))
        self.assertFalse(at_namespace_scope(toks, by["y"]))
        self.assertFalse(at_namespace_scope(toks, by["z"]))

    def test_split_args(self):
        toks = tokenize("f(a, g(b, c), {1, 2}, \"s\")")
        args = split_args(toks, 1)
        self.assertEqual(len(args), 4)
        self.assertEqual([t.text for t in args[2]], ["{", "1", ",", "2", "}"])


if __name__ == "__main__":
    unittest.main()
