#!/usr/bin/env python3
"""#7658 drift guard for the Registry mechanism's verification stats surface and its fleet export.

The Registry mechanism (agents/core/src/spark_registry.cpp, Windows-only) surfaces eight
path-verification values on `SparkMechanismStats::registry_verify` (`SparkRegistryVerifyStats`,
agents/core/src/spark_mechanism.hpp), and the agent heartbeat (agents/core/src/spark_heartbeat.hpp)
exports them as a closed set of eight tags (seven counts and one MAX lane gauge) that the server
(server/core/src/spark_registry_verify_fleet_tags.hpp, spark_count_set_fleet_tags.hpp,
agent_registry.cpp, server.cpp) rolls up per os. This gate pins the mechanism side (the `stats()`
fill and the engagement latch) and the export side (names, containment, publication, ASCII).

spark_registry.cpp's mechanism body is `#ifdef _WIN32`, so nothing below is compiled on Linux or
macOS: every check here is TEXT matching, on comment-stripped code (tests/cpp_lex_helper.py,
`code_only`), with no build. A check that reads a helper or heartbeat header is scoped to the
function or wrapper it is about (`function_span`), never to end of file or a whole-file count, so
a later closed set that adds its own functions to the same headers cannot trip it.

  R1   The eight tag constants in spark_heartbeat.hpp equal the table's tags (seven count rows,
       then the MAX row), in the same order; every gauge follows the name rule; both meta gauge
       names are the pinned ones.
  R2   The Registry `stats()` body fills the seven counts as `.X_total = X_.load(` with the SAME
       name on both sides (a swapped pair is caught), reads the lane as
       `verify_lane_.active_workers()`, and the returned struct ends with `.registry_verify = rv`.
       Every initialiser is EXACTLY `.name = atomic_.load(std::memory_order_relaxed)` (the lane: the
       one cast form), so no trailing arithmetic or wrapper survives; the engaged block holds only
       the one `rv = SparkRegistryVerifyStats{...};` assignment, with nothing between the `rv`
       declaration, that block and the `return`. The `SparkRegistryVerifyStats` struct keeps its
       eight fields in wire order.
  R3   That body takes no lock and never calls `debug_counters()`, a `*_for_test` export or reads
       `watches_`: SparkEngine::stats_by_type() holds the engine's mu_ across this call.
  R4   The fill sits behind `path_verify_ms_.load(...) > 0 && registry_engaged_.load(`.
  R5   `registry_engaged_.store(true` appears once, inside `commit_locked`, directly after the
       `!w.wait` return; the latch is never reset (no store(false), exchange, compare_exchange or
       assignment). Every use of `registry_engaged_` is enumerated: its declaration (initialiser
       false or absent), `.load(` and the one `.store(true, std::memory_order_relaxed);`; a store of
       anything else, another member call or a `{true}` initialiser is a problem.
  R7   agent_registry.cpp builds its keys from the two tables, accumulates through
       `accumulate_spark_count_max_set` (measured and rejected over N + M, the bounded parse on the
       row's own ceiling) and publishes through `publish_spark_count_max_set`, whose body clears
       `_reporting` first and sets it LAST, with the MAX set between the counts and `_rejected`;
       server.cpp describes both tables and both meta gauges with their own HELP and as type
       "gauge". The accumulate step's MAX comparison (`>`), `reporting` / `rejected` increments and
       count loop are pinned as text, and the accumulate call is an unconditional statement of the
       per-snapshot loop (no `if`/`else`/`while` around it).
  R8   docs/user-manual/metrics.md carries a table row for every tag of the closed set and for every
       gauge (seven count gauges, the lane MAX gauge, both meta gauges), and the heading the lane
       alert's `runbook_url` anchors to ("### Spark Registry verification fleet gauges (#7658)"
       exists and is that anchor). A removed or renamed row, a renamed heading and a runbook_url
       that no longer names the heading's anchor are each a problem.
  R9   The alert allowlist. No rule (alert or record) in docs/prometheus/yuzu-alerts.yml or
       deploy/grafana/yuzu-alerts.yml reads a Registry export gauge (`yuzu_fleet_agents_spark_registry_`
       counts and meta gauges, `yuzu_fleet_spark_registry_` MAX gauges) except the ONE allowlisted
       entry: YuzuSparkRegistryVerifyLaneSaturated, which reads only the lane MAX gauge. Comments and
       annotations do not count as reads (the check reads each rule's `expr` only); a second rule, a
       count gauge in the allowlisted expression, a missing allowlisted rule and any read in the
       Grafana copy are each a problem. The recogniser is stdlib-only and reads each rule item's
       keys in ANY order; an item it cannot classify (no alert/record, no expr, a flow mapping) and
       any `expr:` key it did not reach are problems, never skipped.
  R10  Vacuity: 7 + 1 table rows and 8 constants are found.
  R11  Two contained calls after the legacy per-mechanism loop in the order File, Registry, each in
       its OWN `spark_emit_set_contained` wrapper with its own `by_type.find`; in the Registry
       emitter the presence row is assigned once and LAST, and the set is exactly the eight tags.
  R12  The table header and the count-set helper are 7-bit ASCII and the table is in the HELP
       ASCII gate's `help_tables` list.
  R13  spark_heartbeat.hpp has no bare `std::min(` / `std::max(` (windows.h without NOMINMAX).
  R14  Frozen value domains: the lane row is (16, 2) in the table; the agent sends the lane as a
       plain decimal (not saturated), the six counts saturated, and the witness as "1" or "0";
       kSparkRegistryVerifyPresenceIndex is 0 (and its static_assert stands); each count local is
       built from its own field and each row is assigned from its own local (R11).

  R15  The lane cap, the server's MAX ceiling and the alert threshold agree: `kRegVerifyLaneCap`
       (parsed from spark_registry.cpp) is at most the lane row's ceiling in the server table (a
       cap above the ceiling makes every honest agent's MAX a rejected value, so the alert would
       be silent exactly while the lane saturates), and the threshold of
       YuzuSparkRegistryVerifyLaneSaturated (`>= N` on its expression) equals `kRegVerifyLaneCap`.

Not covered lexically (covered by the C++ tests, which this gate does not replace): which os bucket
an agent lands in (`srv_os[net_os]`) and the roll-up's behaviour end to end, in
tests/unit/server/test_agent_health_store.cpp ("REAL AgentHealthStore: registry verify lane MAX
keeps the largest valid value; ..." and "... registry verify version skew ..."); the accumulate and
publish semantics beyond the statements pinned here (`tally` rules, the throw-at-every-operation
order), in tests/unit/server/test_spark_fleet_tags.cpp ("count set MAX: the accumulate step", "...
the ordered publisher, happy path", "... a throw at every operation ...").

Not here, on purpose: R6 (the chain gauge mirror) and the chain set arrive with their own commits.

Stated limits: text matching only. A rename defeats a check until the check is updated. It proves
no compile and no behaviour on Windows, and shows the SHAPE of each fill, not that any counter
increment ever executes.

Each check has an in-memory mutation self-test that must produce ITS OWN diagnostic.

Usage: python3 tests/test_spark_registry_export_lexical.py
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG_CPP = ROOT / "agents" / "core" / "src" / "spark_registry.cpp"
MECH_HPP = ROOT / "agents" / "core" / "src" / "spark_mechanism.hpp"
HB_HPP = ROOT / "agents" / "core" / "src" / "spark_heartbeat.hpp"
TABLE_HPP = ROOT / "server" / "core" / "src" / "spark_registry_verify_fleet_tags.hpp"
HELPER_HPP = ROOT / "server" / "core" / "src" / "spark_count_set_fleet_tags.hpp"
REGISTRY_CPP = ROOT / "server" / "core" / "src" / "agent_registry.cpp"
SERVER_CPP = ROOT / "server" / "core" / "src" / "server.cpp"
ASCII_SH = ROOT / "scripts" / "ci" / "check-metrics-help-ascii.sh"
METRICS_MD = ROOT / "docs" / "user-manual" / "metrics.md"
TABLE_REL = "server/core/src/spark_registry_verify_fleet_tags.hpp"

# The closed set, in wire row order (row 0 is the presence witness, row 7 the MAX lane gauge).
CONSTANTS = (
    "kSparkRegistryVerifyLaunchedTag",
    "kSparkRegistryVerifyAdmissionRejectedTag",
    "kSparkRegistryVerifyLostTag",
    "kSparkRegistryVerifyUndecidedTag",
    "kSparkRegistryVerifyNameUndecidedTag",
    "kSparkRegistryCommitNameMissingTag",
    "kSparkRegistryVerifyStrikeFaultsTag",
    "kSparkRegistryVerifyWorkersActiveTag",
)
TAGS = (
    "yuzu.spark_registry_verify_launched",
    "yuzu.spark_registry_verify_admission_rejected",
    "yuzu.spark_registry_verify_lost",
    "yuzu.spark_registry_verify_undecided",
    "yuzu.spark_registry_verify_name_undecided",
    "yuzu.spark_registry_commit_name_missing",
    "yuzu.spark_registry_verify_strike_faults",
    "yuzu.spark_registry_verify_workers_active",
)
COUNT_FIELDS = (
    "verify_launched",
    "verify_admission_rejected",
    "verify_lost",
    "verify_undecided",
    "verify_name_undecided",
    "commit_name_missing",
    "verify_strike_faults",
)
STRUCT_FIELDS = tuple(f + "_total" for f in COUNT_FIELDS) + ("verify_workers_active",)
# The designators at the end of the stats() return, after the seven existing members.
RETURN_TAIL = ("registry_verify",)
LANE_DOMAIN = (16, 2)  # (ceiling, max_digits): frozen
META_GAUGES = {
    "kSparkRegistryVerifyReportingGauge": "yuzu_fleet_agents_spark_registry_verify_reporting",
    "kSparkRegistryVerifyTagRejectedGauge": "yuzu_fleet_agents_spark_registry_verify_tag_rejected",
}
FORBIDDEN_IN_STATS = (
    (r"\bmu_\b", "mu_"),
    (r"\block_guard\b", "lock_guard"),
    (r"\bunique_lock\b", "unique_lock"),
    (r"\bscoped_lock\b", "scoped_lock"),
    (r"\bdebug_counters\b", "debug_counters"),
    (r"_for_test\b", "a *_for_test export"),
    (r"\bwatches_\b", "watches_"),
)
# The emitter's row -> local-variable pairing and each local's source field (R11 / R14): a row
# assigned from the wrong local is a silent cross-wiring that compiles.
EMIT_ROW_LOCALS = {
    "kSparkRegistryVerifyAdmissionRejectedTag": "admission_rejected",
    "kSparkRegistryVerifyLostTag": "lost",
    "kSparkRegistryVerifyUndecidedTag": "undecided",
    "kSparkRegistryVerifyNameUndecidedTag": "name_undecided",
    "kSparkRegistryCommitNameMissingTag": "name_missing",
    "kSparkRegistryVerifyStrikeFaultsTag": "strike_faults",
    "kSparkRegistryVerifyWorkersActiveTag": "workers_active",
    "kSparkRegistryVerifyLaunchedTag": "launched",
}
EMIT_LOCAL_FIELDS = {
    "admission_rejected": "verify_admission_rejected_total",
    "lost": "verify_lost_total",
    "undecided": "verify_undecided_total",
    "name_undecided": "verify_name_undecided_total",
    "name_missing": "commit_name_missing_total",
    "strike_faults": "verify_strike_faults_total",
}
LANE_FILL = "static_cast<std::uint64_t>(verify_lane_.active_workers())"
STATS_MARKER = r"SparkMechanismStats\s+stats\(\)\s+const\s+override\s*\{"

# R9. Both alert files, and the ONE rule allowed to read a Registry export gauge. The allowlist has
# exactly one entry; adding another is a decision recorded here, with its reason, not a quiet edit.
ALERTS_YML = ROOT / "docs" / "prometheus" / "yuzu-alerts.yml"
GRAFANA_ALERTS_YML = ROOT / "deploy" / "grafana" / "yuzu-alerts.yml"
REGISTRY_EXPORT_GAUGE_RE = re.compile(r"\byuzu_fleet_(?:agents_)?spark_registry_[a-z0-9_]+")
LANE_GAUGE = "yuzu_fleet_spark_registry_verify_workers_active_max"
# R8. The manual section the lane alert's runbook_url anchors to (GitHub's anchor of the heading).
MANUAL_HEADING = "### Spark Registry verification fleet gauges (#7658)"
MANUAL_ANCHOR = "spark-registry-verification-fleet-gauges-7658"
ALERT_ALLOWLIST = {
    "YuzuSparkRegistryVerifyLaneSaturated": (
        LANE_GAUGE,
        "the one continuous live reading in the set (a MAX gauge, absent-not-zero): a count latches "
        "since each agent's last restart and never resolves, so only the lane MAX supports a "
        "sustained-condition alert. Warning severity (agent-reported, one agent can raise it), "
        "uncalibrated until R3 PR-B re-derives the threshold and hold from fleet data (#9603).",
    ),
}


def read(p: pathlib.Path) -> str:
    return p.read_text(encoding="utf-8")


def block_after(code: str, start: int) -> str:
    """The brace-balanced `{ ... }` block whose opening brace is the first `{` at or after start."""
    i = code.index("{", start)
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return code[i : j + 1]
    raise ValueError("unbalanced braces")


def function_span(src: str, marker_re: str):
    """(start, end) of the brace-balanced block of the one function whose signature matches
    marker_re, or None when there is no match. Raises if the marker is ambiguous: a scoped check
    must name exactly one function."""
    ms = list(re.finditer(marker_re, src))
    if not ms:
        return None
    if len(ms) != 1:
        raise ValueError(f"function marker {marker_re!r} matches {len(ms)} times, expected 1")
    start = src.index("{", ms[0].start())
    return start, start + len(block_after(src, ms[0].start()))


def fn_body(src: str, marker_re: str, tag: str, what: str, out: list) -> str:
    """The body of the one function matching marker_re, or '' (with a vacuity problem) when the
    marker is missing or ambiguous."""
    try:
        span = function_span(src, marker_re)
    except ValueError as e:
        out.append(f"{tag}: {what}: {e}")
        return ""
    if span is None:
        out.append(f"{tag}: {what} was not found (vacuity: the check found nothing to pin)")
        return ""
    return src[span[0] : span[1]]


def split_top_level(s: str) -> list:
    """Split s on commas that sit at bracket depth 0 ((), {}, [] and <>; none of the initialisers
    pinned below has a comma inside a template argument list)."""
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch in "({[<":
            depth += 1
        elif ch in ")}]>":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def enclosing_header(code: str, idx: int) -> str:
    """The text just before the unmatched `{` that encloses code[idx] (the header of its block)."""
    depth = 0
    for j in range(idx - 1, -1, -1):
        if code[j] == "}":
            depth += 1
        elif code[j] == "{":
            if depth == 0:
                return code[max(0, j - 160):j].rstrip()
            depth -= 1
    return ""


def table_rows(src: str):
    """((tag, gauge) per count row, (tag, gauge, ceiling, digits) per MAX row), from live text."""
    live = lexh.live_text(src)
    counts, maxes = [], []
    m = re.search(r"kSparkRegistryVerifyRows\[\]\s*=\s*\{(.*?)\n\};", live, re.S)
    if m:
        counts = re.findall(r'\{\s*"(yuzu\.spark_registry_[a-z_]+)"\s*,\s*"(yuzu_fleet_[a-z_]+)"', m.group(1))
    m = re.search(r"kSparkRegistryVerifyMaxRows\[\]\s*=\s*\{(.*?)\n\};", live, re.S)
    if m:
        maxes = [(t, g, int(c), int(d)) for t, g, c, d in re.findall(
            r'\{\s*"(yuzu\.spark_registry_[a-z_]+)"\s*,\s*"(yuzu_fleet_[a-z_]+)"\s*,\s*"[^"]*"\s*,'
            r"\s*(\d+)\s*,\s*(\d+)\s*\}", m.group(1))]
    return counts, maxes


def agent_constants() -> list:
    src = lexh.live_text(read(HB_HPP))
    out = []
    for name in CONSTANTS:
        m = re.search(r"\b" + name + r'\[\]\s*=\s*"([^"]+)"', src)
        out.append(m.group(1) if m else None)
    return out


def meta_gauge_names(src: str) -> dict:
    live = lexh.live_text(src)
    out = {}
    for name in META_GAUGES:
        m = re.search(r"\b" + name + r'\s*=\s*"([^"]+)"', live)
        out[name] = m.group(1) if m else None
    return out


def agent_stats_problems(out: list) -> None:
    """R2 / R3 / R4 / R5 on spark_registry.cpp and the struct on spark_mechanism.hpp."""
    code = lexh.code_only(read(REG_CPP))
    body = fn_body(code, STATS_MARKER, "R2", "the Registry `SparkMechanismStats stats() const override`", out)

    # ---- R2: the fill --------------------------------------------------------------------
    i = body.find("SparkRegistryVerifyStats{")
    fill = block_after(body, i) if i >= 0 else ""
    if body and not fill:
        out.append("R2: stats() has no `SparkRegistryVerifyStats{` initialiser (vacuity)")
    pairs = re.findall(r"\.(\w+?)_total\s*=\s*(\w+?)_\.load\(", fill)
    names = [a for a, _ in pairs]
    if fill and sorted(names) != sorted(COUNT_FIELDS):
        out.append(f"R2: stats() fills {sorted(names)} but the count set is {sorted(COUNT_FIELDS)}")
    for field, atomic in pairs:
        if field != atomic:
            out.append(f"R2: stats() fills `{field}_total` from `{atomic}_` (a swapped or "
                       "misnamed mapping)")
    if fill and not re.search(r"\.verify_workers_active\s*=\s*static_cast<std::uint64_t>\(\s*"
                              r"verify_lane_\.active_workers\(\)\s*\)", fill):
        out.append("R2: the lane value is not read as `verify_lane_.active_workers()` in the fill")
    # Every initialiser is EXACTLY `.name = atomic_.load(std::memory_order_relaxed)` (the lane: the
    # one cast form): no arithmetic, cast, wrapper or other trailing expression survives.
    entries = [e.strip() for e in split_top_level(fill[1:-1]) if e.strip()] if fill else []
    want_names = [f + "_total" for f in COUNT_FIELDS] + ["verify_workers_active"]
    got_names = []
    for e in entries:
        em_ = re.fullmatch(r"\.(\w+)\s*=\s*(.+)", e, re.S)
        if not em_:
            out.append(f"R2: the stats() fill has an entry that is not a designated initialiser: {e!r}")
            continue
        name, val = em_.group(1), re.sub(r"\s+", "", em_.group(2))
        got_names.append(name)
        if name == "verify_workers_active":
            want = re.sub(r"\s+", "", LANE_FILL)
        elif name.endswith("_total"):
            want = f"{name[:-len('_total')]}_.load(std::memory_order_relaxed)"
        else:
            want = None
        if want is not None and val != want:
            out.append(f"R2: the stats() fill initialiser `.{name}` is `{val}`, expected exactly "
                       f"`{want}` (no arithmetic, cast or wrapper: a count is surfaced as the atomic "
                       "holds it)")
    if fill and got_names != want_names:
        out.append(f"R2: the stats() fill initialisers are {got_names}, expected exactly {want_names}")
    # The engaged block holds exactly one statement (the rv assignment), directly between the
    # `rv` declaration and the `return`: nothing may reset or alter rv on the way out.
    rv_decls = [m.end() for m in re.finditer(r"std::optional<SparkRegistryVerifyStats>\s+rv\s*;", body)]
    if body and len(rv_decls) != 1:
        out.append(f"R2: stats() declares `std::optional<SparkRegistryVerifyStats> rv;` {len(rv_decls)} "
                   "times (exactly one expected)")
    gm = re.search(r"if\s*\(\s*path_verify_ms_\s*\.\s*load\([^)]*\)\s*>\s*0\s*&&\s*"
                   r"registry_engaged_\s*\.\s*load\([^)]*\)\s*\)\s*\{", body)
    if gm and len(rv_decls) == 1:
        gb_start = gm.end() - 1
        gb = block_after(body, gb_start)
        gb_end = gb_start + len(gb)
        fi = gb.find("SparkRegistryVerifyStats{")
        stripped = gb
        if fi >= 0:
            br = fi + len("SparkRegistryVerifyStats")
            stripped = gb[:br] + gb[br + len(block_after(gb, fi)):]
        if re.sub(r"\s+", "", stripped) != "{rv=SparkRegistryVerifyStats;}":
            out.append("R2: the engagement block must contain exactly the one `rv = "
                       "SparkRegistryVerifyStats{...};` assignment (an extra statement, such as a "
                       f"reset, is in it: {re.sub(r'  +', ' ', stripped.strip())[:120]!r})")
        if body[rv_decls[0]:gm.start()].strip():
            out.append("R2: a statement sits between the `rv` declaration and the engagement block: "
                       f"{body[rv_decls[0]:gm.start()].strip()[:100]!r}")
        rj = body.find("return {", gb_end)
        if rj < 0 or body[gb_end:rj].strip():
            out.append("R2: a statement sits between the engagement block and the `return` "
                       f"(rv must reach the returned struct untouched): {body[gb_end:rj if rj >= 0 else gb_end + 100].strip()[:100]!r}")
    j = body.find("return {")
    ret = block_after(body, j) if j >= 0 else ""
    designators = re.findall(r"[{,]\s*\.(\w+)\s*=\s*([^,}]+)", ret)
    tail = tuple(d for d, _ in designators[len(designators) - len(RETURN_TAIL):]) if designators else ()
    if body and (tail != RETURN_TAIL or designators[-1][1].strip() != "rv"):
        out.append(f"R2: the returned SparkMechanismStats does not end with `.registry_verify = rv` "
                   f"(designators: {[d for d, _ in designators]})")

    # ---- R3: lock-free --------------------------------------------------------------------
    for rx, label in FORBIDDEN_IN_STATS:
        if re.search(rx, body):
            out.append(f"R3: the Registry stats() body contains {label}: it must stay lock-free "
                       "(SparkEngine::stats_by_type() holds the engine mu_ across this call)")

    # ---- R4: the engagement guard ----------------------------------------------------------
    g = re.search(r"if\s*\(\s*path_verify_ms_\s*\.\s*load\([^)]*\)\s*>\s*0\s*&&\s*"
                  r"registry_engaged_\s*\.\s*load\([^)]*\)\s*\)\s*\{", body)
    if body and not g:
        out.append("R4: the registry_verify fill is not guarded by "
                   "`path_verify_ms_.load(...) > 0 && registry_engaged_.load(...)`")
    elif g and "SparkRegistryVerifyStats{" not in block_after(body, g.start()):
        out.append("R4: the engagement guard does not enclose the `SparkRegistryVerifyStats{` fill")

    # ---- R5: the latch ---------------------------------------------------------------------
    stores = re.findall(r"registry_engaged_\s*\.\s*store\s*\(\s*true\b", code)
    if len(stores) != 1:
        out.append(f"R5: `registry_engaged_.store(true` appears {len(stores)} times (exactly one "
                   "expected)")
    commit = fn_body(code, r"void\s+commit_locked\(\s*RegWatch&\s*w\s*,", "R5", "`commit_locked`", out)
    if commit and not re.search(
            r"if\s*\(\s*!w\.wait\s*\)\s*\{[^{}]*\breturn\s*;\s*\}\s*registry_engaged_\s*\.\s*store\s*\(\s*"
            r"true\s*,\s*std::memory_order_relaxed\s*\)\s*;", commit):
        out.append("R5: the latch store is not directly after the `!w.wait` return block inside "
                   "commit_locked")
    if re.search(r"registry_engaged_\s*\.\s*store\s*\(\s*false\b", code) or \
            re.search(r"registry_engaged_\s*\.\s*(?:exchange|compare_exchange\w*)\s*\(", code) or \
            re.search(r"\bregistry_engaged_\s*=[^=]", code):
        out.append("R5: `registry_engaged_` is reset or reassigned somewhere (it must never be "
                   "cleared: not by the last unwatch, not by stop())")
    # Enumerate EVERY use of the latch: its declaration (initialiser false or absent), `.load(`, and
    # the one `.store(true, std::memory_order_relaxed);`. Any other store (a `0`, a variable), any other
    # member call and a `{true}` initialiser are each a use the latch contract does not permit.
    for m in re.finditer(r"\bregistry_engaged_\b", code):
        head, tail = code[max(0, m.start() - 40):m.start()], code[m.end():m.end() + 80]
        if re.search(r"std::atomic<bool>\s*$", head):
            init = tail.split(";", 1)[0].strip()
            if not re.fullmatch(r"(?:\{\s*(?:false)?\s*\})?", init):
                out.append(f"R5: `registry_engaged_` is declared with the initialiser {init!r} (it must "
                           "start false: the fill reads it as 'a registration has committed')")
        elif re.match(r"\s*\.\s*load\s*\(", tail):
            continue
        elif re.match(r"\s*\.\s*store\s*\(\s*true\s*,\s*std::memory_order_relaxed\s*\)\s*;", tail):
            continue
        else:
            out.append(f"R5: unpermitted use of `registry_engaged_`: `{tail[:50].strip()}` (the only "
                       "permitted uses are its declaration, `.load(` and the one "
                       "`.store(true, std::memory_order_relaxed);`)")

    # ---- the struct (spark_mechanism.hpp) --------------------------------------------------
    hpp = lexh.code_only(read(MECH_HPP))
    m = re.search(r"struct\s+SparkRegistryVerifyStats\s*\{", hpp)
    if not m:
        out.append("R2: spark_mechanism.hpp has no `struct SparkRegistryVerifyStats`")
    else:
        fields = re.findall(r"std::uint64_t\s+(\w+)\s*\{", block_after(hpp, m.start()))
        if fields != list(STRUCT_FIELDS):
            out.append(f"R2: SparkRegistryVerifyStats fields are {fields}, expected "
                       f"{list(STRUCT_FIELDS)} in that order (a CLOSED set: never add, remove or "
                       "reorder)")
    if not re.search(r"std::optional<SparkRegistryVerifyStats>\s+registry_verify\s*\{\s*\}\s*;", hpp):
        out.append("R2: SparkMechanismStats has no `std::optional<SparkRegistryVerifyStats> "
                   "registry_verify{};` member")


def heartbeat_problems(out: list) -> None:
    """R11 / R13 / R14 (agent side) on spark_heartbeat.hpp."""
    hb = lexh.code_only(read(HB_HPP))
    calls = [m.start() for m in re.finditer(r"\bemit_spark_registry_verify_tags\s*\(\s*tags\s*,", hb)]
    file_calls = [m.start() for m in re.finditer(r"\bemit_spark_file_verify_tags\s*\(\s*tags\s*,", hb)]
    wrappers = [(m.start(), m.start() + len(block_after(hb, m.start())))
                for m in re.finditer(r"spark_emit_set_contained\s*\(\s*\[&\]", hb)]
    reg_w = [w for w in wrappers if any(w[0] < c < w[1] for c in calls)]
    file_w = [w for w in wrappers if any(w[0] < c < w[1] for c in file_calls)]
    loop_end = hb.find("if (ms.watch_rejected_total == 0 && ms.quarantined_total == 0")
    if loop_end < 0:
        out.append("R11: the legacy per-mechanism loop was not found in spark_heartbeat.hpp")
    if len(calls) != 1 or len(reg_w) != 1:
        out.append(f"R11: emit_spark_registry_verify_tags is called {len(calls)} times inside "
                   f"{len(reg_w)} spark_emit_set_contained wrappers that contain it "
                   "(exactly one call, inside exactly one wrapper, expected)")
    elif len(file_calls) != 1 or len(file_w) != 1:
        out.append("R11: the File verification call was not found in exactly one wrapper "
                   "(the order check needs it)")
    else:
        rw, fw = reg_w[0], file_w[0]
        if rw == fw:
            out.append("R11: the Registry call shares a spark_emit_set_contained wrapper with the "
                       "File call (each closed set needs its OWN wrapper: one set's failure must "
                       "not skip the next)")
        elif not (loop_end < fw[0] < file_calls[0] < rw[0] < calls[0]):
            out.append("R11: the contained calls are not after the legacy per-mechanism loop in "
                       "the order File, Registry")
        if "by_type.find(SparkType::Registry)" not in hb[rw[0]:rw[1]]:
            out.append("R11: the Registry wrapper does not look up `by_type.find(SparkType::Registry)`")

    # The emitter: presence row assigned once and LAST, the set closed at the eight constants.
    em = fn_body(hb, r"void\s+emit_spark_registry_verify_tags\(", "R11",
                 "`emit_spark_registry_verify_tags`", out)
    assigns = re.findall(r"tags\[(\w+)\]\s*=", em)
    if em and (not assigns or assigns[-1] != "kSparkRegistryVerifyLaunchedTag" or
               assigns.count("kSparkRegistryVerifyLaunchedTag") != 1):
        out.append(f"R11: the presence row must be assigned once and LAST in the emitter, got {assigns}")
    if em and sorted(assigns) != sorted(CONSTANTS):
        out.append(f"R11: the Registry emitter assigns {sorted(assigns)}, but the closed set is "
                   f"{sorted(CONSTANTS)} (each tag exactly once)")
    pairs = re.findall(r"tags\[(\w+)\]\s*=\s*std::move\(\s*(\w+)\s*\)\s*;", em)
    if em:
        for const, local in pairs:
            if EMIT_ROW_LOCALS.get(const) != local:
                out.append(f"R11: the Registry emitter assigns row {const} from `{local}`, expected "
                           f"`{EMIT_ROW_LOCALS.get(const)}` (a row cross-wired to another row's value)")
        if len(pairs) != len(CONSTANTS):
            out.append(f"R11: the Registry emitter has {len(pairs)} `tags[K] = std::move(local);` rows, "
                       f"expected {len(CONSTANTS)}")

    # R13: windows.h without NOMINMAX makes a bare min/max a macro.
    if re.search(r"\bstd::(min|max)\s*\(", hb):
        out.append("R13: spark_heartbeat.hpp contains a bare std::min( or std::max( "
                   "(parenthesise: windows.h without NOMINMAX)")

    # R14 (agent side): the frozen domains as the emitter builds them.
    live_em = fn_body(lexh.live_text(read(HB_HPP)), r"void\s+emit_spark_registry_verify_tags\(",
                      "R14", "`emit_spark_registry_verify_tags` (live text)", out)
    if live_em:
        if not re.search(r'std::string\s+workers_active\s*=\s*std::to_string\(\s*s->verify_workers_active'
                         r"\s*\)\s*;", live_em):
            out.append("R14: the lane value (`workers_active`) is not a plain std::to_string of "
                       "`verify_workers_active` (the MAX row is NOT saturated by the agent)")
        sats = re.findall(r"std::string\s+(\w+)\s*=\s*sat\(\s*s->(\w+)\s*\)", live_em)
        for local, field in sats:
            if EMIT_LOCAL_FIELDS.get(local) != field:
                out.append(f"R14: the emitter builds `{local}` from `s->{field}`, expected "
                           f"`s->{EMIT_LOCAL_FIELDS.get(local)}` (a count built from the wrong field)")
        if len(sats) != 6:
            out.append(f"R14: {len(sats)} count rows are built through `sat(` in the emitter "
                       "(the six counts are saturated at kSparkVerifyWireCeiling)")
        if not re.search(r"\(std::min\)\(\s*v\s*,\s*kSparkVerifyWireCeiling\s*\)", live_em):
            out.append("R14: the count saturation is not `(std::min)(v, kSparkVerifyWireCeiling)`")
        if not re.search(r'std::string\s+launched\s*=\s*s->verify_launched_total\s*>\s*0\s*\?\s*"1"\s*:'
                         r'\s*"0"\s*;', live_em):
            out.append('R14: the witness is not exactly `verify_launched_total > 0 ? "1" : "0"`')


def server_problems(out: list) -> None:
    """R1 / R7 / R10 / R12 / R14 on the server tables, the helper, agent_registry.cpp, server.cpp."""
    table_src = read(TABLE_HPP)
    counts, maxes = table_rows(table_src)
    consts = agent_constants()
    # R10 vacuity
    if len(counts) != 7 or len(maxes) != 1:
        out.append(f"R10: found {len(counts)} count rows and {len(maxes)} MAX rows, expected 7 + 1")
    if any(c is None for c in consts):
        out.append(f"R10: not every one of the eight tag constants was found in spark_heartbeat.hpp: {consts}")
    # R1
    table_tags = [t for t, _ in counts] + [t for t, *_ in maxes]
    if table_tags and table_tags != consts:
        out.append(f"R1: the agent tag constants {consts} differ from the table tags {table_tags} "
                   "(set or order)")
    if table_tags and tuple(table_tags) != TAGS:
        out.append(f"R14: the table tags {table_tags} differ from the frozen closed set {list(TAGS)}")
    for tag, gauge in counts:
        if gauge != "yuzu_fleet_agents_" + tag[len("yuzu."):]:
            out.append(f"R1: gauge {gauge} does not follow the name rule for tag {tag}")
    for tag, gauge, _, _ in maxes:
        if gauge != "yuzu_fleet_" + tag[len("yuzu."):] + "_max":
            out.append(f"R1: MAX gauge {gauge} does not follow the name rule for tag {tag}")
    for name, want in META_GAUGES.items():
        got = meta_gauge_names(table_src)[name]
        if got != want:
            out.append(f"R1: meta gauge {name} is {got!r}, expected {want!r}")
    # R14: the presence row is row 0 (the witness the agent writes last), and the table says so twice
    live_table = lexh.live_text(table_src)
    if not re.search(r"\bkSparkRegistryVerifyPresenceIndex\s*=\s*0\s*;", live_table):
        out.append("R14: kSparkRegistryVerifyPresenceIndex is not 0 (the presence witness is row 0 of "
                   "the count table, frozen)")
    if not re.search(r"static_assert\(\s*kSparkRegistryVerifyPresenceIndex\s*<\s*kNSparkRegistryVerifyRows\b",
                     live_table):
        out.append("R14: the table's `static_assert(kSparkRegistryVerifyPresenceIndex < "
                   "kNSparkRegistryVerifyRows` is missing")
    # R14: the lane domain
    if maxes and (maxes[0][2], maxes[0][3]) != LANE_DOMAIN:
        out.append(f"R14: the lane row's domain is (ceiling, digits) = {(maxes[0][2], maxes[0][3])}, "
                   f"frozen at {LANE_DOMAIN}")

    # R7: the roll-up, accumulate, publisher and describe
    reg = lexh.code_only(read(REGISTRY_CPP))
    rm = fn_body(reg, r"void\s+AgentHealthStore::recompute_metrics\(", "R7",
                 "`AgentHealthStore::recompute_metrics`", out)
    if rm:
        if not re.search(r"keys\[i\]\s*=\s*kSparkRegistryVerifyRows\[i\]\.tag", rm):
            out.append("R7: agent_registry.cpp does not build its count keys from kSparkRegistryVerifyRows")
        if not re.search(r"keys\[i\]\s*=\s*kSparkRegistryVerifyMaxRows\[i\]\.tag", rm):
            out.append("R7: agent_registry.cpp does not build its MAX keys from kSparkRegistryVerifyMaxRows")
        if not re.search(r"accumulate_spark_count_max_set\(\s*snap\.status_tags\s*,\s*srv_keys\s*,\s*"
                         r"kSparkRegistryVerifyPresenceIndex\s*,\s*srv_max_keys\s*,\s*"
                         r"kSparkRegistryVerifyMaxRows\s*,\s*srv_os\[net_os\]\s*\)", rm):
            out.append("R7: agent_registry.cpp does not accumulate the set through "
                       "accumulate_spark_count_max_set with both key arrays, the presence index "
                       "and the os bucket")
        calls = [m.start() for m in re.finditer(r"\baccumulate_spark_count_max_set\(", rm)]
        if len(calls) != 1:
            out.append(f"R7: recompute_metrics calls accumulate_spark_count_max_set {len(calls)} times "
                       "(exactly once, per snapshot, expected)")
        else:
            prev = rm[:calls[0]].rstrip()[-1:]
            header = enclosing_header(rm, calls[0])
            if prev not in (";", "{", "}") or not re.search(r"\bfor\s*\([^)]*:\s*snapshots_\s*\)$", header):
                out.append("R7: the accumulate call is not an unconditional statement of the "
                           "per-snapshot loop (a braceless or braced `if`/`else`/`while` around it "
                           f"skips agents; preceded by {prev!r} inside `{header[-60:]}`)")
        if not re.search(r"publish_spark_count_max_set\(\s*metrics\s*,\s*kSparkRegistryVerifyRows\s*,\s*"
                         r"kSparkRegistryVerifyMaxRows\s*,\s*kSparkRegistryVerifyReportingGauge\s*,\s*"
                         r"kSparkRegistryVerifyTagRejectedGauge\s*,\s*srv_os\s*\)", rm):
            out.append("R7: agent_registry.cpp does not publish both tables with both meta gauges "
                       "through publish_spark_count_max_set")
    helper = lexh.code_only(read(HELPER_HPP))
    acc = fn_body(helper, r"void\s+accumulate_spark_count_max_set\(", "R7",
                  "`accumulate_spark_count_max_set`", out)
    if acc:
        if not re.search(r"tally\.measured\(\s*N\s*\+\s*M\s*\)", acc) or \
                not re.search(r"tally\.rejected\(\s*N\s*\+\s*M\s*\)", acc):
            out.append("R7: the accumulate step must judge measured AND rejected over N + M "
                       "(count rows plus MAX rows), not N")
        if not re.search(r"if\s*\(\s*!tally\.measured\(\s*N\s*\+\s*M\s*\)\s*\)\s*return\s*;\s*"
                         r"\+\+bucket\.counts\.reporting\s*;", acc):
            out.append("R7: the accumulate step must return when not measured and then "
                       "`++bucket.counts.reporting` (the reporting increment is missing or moved)")
        if not re.search(r"if\s*\(\s*tally\.rejected\(\s*N\s*\+\s*M\s*\)\s*\)\s*\+\+bucket\.counts\.rejected\s*;", acc):
            out.append("R7: the accumulate step must `++bucket.counts.rejected` when the tally is rejected")
        if not re.search(r"for\s*\(std::size_t i = 0; i < N; \+\+i\)\s*if\s*\(\s*counted\[i\]\s*\)\s*"
                         r"\+\+bucket\.counts\.counts\[i\]\s*;", acc):
            out.append("R7: the accumulate step must count each `counted[i]` row into "
                       "`bucket.counts.counts[i]`")
        if not re.search(r"if\s*\(\s*!valid\[k\]\s*\)\s*continue\s*;\s*"
                         r"if\s*\(\s*!bucket\.max_seen\[k\]\s*\|\|\s*values\[k\]\s*>\s*bucket\.max\[k\]\s*\)\s*"
                         r"bucket\.max\[k\]\s*=\s*values\[k\]\s*;\s*bucket\.max_seen\[k\]\s*=\s*true\s*;", acc):
            out.append("R7: the MAX update must be exactly `if (!valid[k]) continue; if (!max_seen[k] || "
                       "values[k] > max[k]) max[k] = values[k]; max_seen[k] = true;` (the comparison "
                       "direction decides MAX versus MIN)")
        if not re.search(r"parse_spark_bounded_gauge\(\s*it->second\s*,\s*max_rows\[k\]\.ceiling\s*,\s*"
                         r"max_rows\[k\]\.max_digits\s*\)", acc):
            out.append("R7: the MAX value is not parsed with its own row's ceiling and digit gate")
    pub = fn_body(helper, r"void\s+publish_spark_count_max_set\(", "R7",
                  "`publish_spark_count_max_set`", out)
    if pub:
        clears = [(m.start(), m.group(1)) for m in re.finditer(r"clear_gauge_family\(\s*([\w.]+)\s*\)", pub)]
        if [c for _, c in clears] != ["reporting_gauge", "rejected_gauge", "r.gauge", "r.gauge"]:
            out.append("R7: the publisher must clear _reporting first, then _rejected, then the count "
                       f"families, then the MAX families (got {[c for _, c in clears]})")
        guard = pub.find("if (bucket.counts.reporting > 0)")
        count = pub.find(".set(static_cast<double>(bucket.counts.counts[i]))")
        mx = pub.find(".set(bucket.max[k])")
        rej = pub.find(".set(static_cast<double>(bucket.counts.rejected))")
        rep = pub.find(".set(static_cast<double>(bucket.counts.reporting))")
        loop = pub.find("for (const auto& [os, bucket] : by_os)")
        max_guard = pub.find("if (bucket.max_seen[k])")
        end_guard = pub.find("{", guard) if guard >= 0 else -1
        block_end = (end_guard + len(block_after(pub, guard))) if guard >= 0 else -1
        # Order is load-bearing: counts, then MAX (both only while reporting > 0, MAX only where a
        # value was seen), then _rejected, then _reporting LAST.
        if not (0 <= loop < guard < count < max_guard < mx < block_end < rej < rep):
            out.append("R7: the publisher must gate the counts and the MAX rows on `bucket.counts.reporting > 0` "
                       "(the MAX row also on `max_seen`) and then set _rejected and _reporting LAST, in the "
                       "order counts, MAX, _rejected, _reporting")
        elif clears and not clears[-1][0] < loop:
            out.append("R7: the publisher clears a family after its per-os loop has started")
        if rep >= 0 and pub.rfind(".set(") != rep:
            out.append("R7: the _reporting set is not the last `.set(` in the publisher")

    srv = lexh.code_only(read(SERVER_CPP))
    for table in ("kSparkRegistryVerifyRows", "kSparkRegistryVerifyMaxRows"):
        if not re.search(r"for\s*\(const auto&\s*m\s*:\s*detail::" + table + r"\)\s*"
                         r"metrics_\.describe\(m\.gauge,\s*m\.help,", srv):
            out.append(f"R7: server.cpp does not describe by looping {table}")
    srv_live = lexh.live_text(read(SERVER_CPP))
    for table in ("kSparkRegistryVerifyRows", "kSparkRegistryVerifyMaxRows"):
        if not re.search(r"for\s*\(const auto&\s*m\s*:\s*detail::" + table + r"\)\s*"
                         r'metrics_\.describe\(\s*m\.gauge\s*,\s*m\.help\s*,\s*"gauge"\s*\)', srv_live):
            out.append(f'R7: server.cpp describes the {table} gauges with a type other than "gauge" '
                       "(every one of them is a gauge, MAX included)")
    for g in ("kSparkRegistryVerifyReportingGauge", "kSparkRegistryVerifyTagRejectedGauge"):
        if not re.search(r"metrics_\.describe\(\s*detail::" + g + r'\s*,\s*detail::\w+\s*,\s*"gauge"\s*\)', srv_live):
            out.append(f'R7: server.cpp describes {g} with a type other than "gauge"')
    for g, h in (("kSparkRegistryVerifyReportingGauge", "kSparkRegistryVerifyReportingHelp"),
                 ("kSparkRegistryVerifyTagRejectedGauge", "kSparkRegistryVerifyTagRejectedHelp")):
        if not re.search(r"metrics_\.describe\(\s*detail::" + g + r"\s*,\s*detail::" + h + r"\b", srv):
            out.append(f"R7: server.cpp does not describe {g} with {h}")

    # R12: ASCII and the HELP gate's list
    for path in (TABLE_HPP, HELPER_HPP):
        if any(ord(c) > 127 for c in read(path)):
            out.append(f"R12: {path.name} holds non-ASCII characters")
    if TABLE_REL not in read(ASCII_SH):
        out.append("R12: the table header is not in check-metrics-help-ascii.sh's help_tables list")


def _indent(ln: str) -> int:
    return len(ln) - len(ln.lstrip())


def alert_rules(text: str, defects: list = None):
    """[(name, expr)] for every rule item under a `rules:` key of an alert rules file.

    Comment lines are dropped first (a commented-out rule is not a rule, and the group comment
    blocks name gauges on purpose). A rule is a list item; its keys are read in ANY order (`- expr:`
    before `alert:` is a rule like any other), and its expr is the `expr:` value only, scalar or
    block scalar, with any deeper-indented continuation lines: annotations are text, not reads.
    Stdlib only (PyYAML is not in every runner's `python3 -I` path), so the recogniser REJECTS what
    it cannot classify: an item with neither or both of `alert`/`record`, with no `expr`, written as
    a flow mapping or with a stray line at key indent is a DEFECT appended to `defects` (and still
    returned, named `<unclassified ...>`, so its expr is read); and a final count of `expr:` /
    `alert:` / `record:` keys in the whole file must equal the keys found inside recognised rule
    items, so a rule the walk never reached (a flow-style `rules: [...]`, say) is a defect too."""
    defects = [] if defects is None else defects
    lines = [ln.rstrip() for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    rules, seen_keys = [], {"expr": 0, "alert": 0, "record": 0}

    def parse_item(item):
        dash = re.match(r"^(\s*)-(\s+)(.*)$", item[0])
        if not dash:
            defects.append(f"a bare `-` list item under `rules:` ({item[0].strip()!r}) cannot be classified")
            return
        key_indent = len(dash.group(1)) + 1 + len(dash.group(2))
        body = [" " * key_indent + dash.group(3)] + item[1:]
        keys, cur = {}, None
        for ln in body:
            if not ln.strip():
                continue
            ind = _indent(ln)
            if ind == key_indent:
                km = re.match(r"^([A-Za-z_][\w-]*):(?:\s+(.*))?$", ln.strip())
                if not km:
                    defects.append(f"rule item line {ln.strip()!r} is not a `key: value` pair (flow "
                                   "mapping or stray line): the item cannot be classified")
                    cur = None
                    continue
                if km.group(1) in keys:
                    defects.append(f"rule item repeats the key {km.group(1)!r}")
                cur = keys.setdefault(km.group(1), [km.group(2) or "", []])
            elif ind > key_indent and cur is not None:
                cur[1].append(ln.strip())
            else:
                defects.append(f"rule item line {ln.strip()!r} is outside the item's key column")
        for k in seen_keys:
            if k in keys:
                seen_keys[k] += 1
        names = [k for k in ("alert", "record") if k in keys]
        expr = ""
        if "expr" in keys:
            rest, cont = keys["expr"]
            rest = "" if rest[:1] in ("|", ">") else rest.strip().strip("\"'")
            expr = " ".join(x for x in [rest] + cont if x)
        label = None
        if len(names) == 1:
            label = keys[names[0]][0].strip().strip("\"'")
        if label is None or "expr" not in keys:
            label = label or f"<unclassified item: {body[0].strip()[:40]}>"
            defects.append(f"rule {label!r} has " + ("neither or both of `alert`/`record`"
                                                     if len(names) != 1 else "no `expr`")
                           + " (the allowlist cannot judge it)")
        rules.append((label, expr))

    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)rules:\s*$", lines[i])
        i += 1
        if not m:
            continue
        while i < len(lines) and not lines[i].strip():
            i += 1
        if i >= len(lines) or not re.match(r"^\s*-(\s|$)", lines[i]) or _indent(lines[i]) < len(m.group(1)):
            continue
        item_indent = _indent(lines[i])
        while i < len(lines):
            if not lines[i].strip():
                i += 1
                continue
            if _indent(lines[i]) != item_indent or not re.match(r"^\s*-(\s|$)", lines[i]):
                break
            start = i
            i += 1
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > item_indent):
                i += 1
            parse_item(lines[start:i])
    for k, n in seen_keys.items():
        # `expr:` (the key the allowlist reads) is counted ANYWHERE in a line, so a flow mapping
        # (`{alert: X, expr: ...}`) cannot hide one; alert/record only at the start of an item or
        # line, since prose in an annotation can say "alert: ".
        rx = (r"(?:^|[\s{,\[])expr:(?:\s|$)" if k == "expr" else r"^\s*(?:-\s+)?" + k + r":(?:\s|$)")
        total = sum(len(re.findall(rx, ln)) if k == "expr" else int(bool(re.match(rx, ln))) for ln in lines)
        if total != n:
            defects.append(f"the file has {total} `{k}:` keys but {n} sit inside a recognised rule item "
                           "(a rule the walk did not reach: a flow-style or oddly nested rules list)")
    return rules


def alert_problems(out: list) -> None:
    """R9: the alert allowlist."""
    docs_rules = alert_rules(read(ALERTS_YML))
    # vacuity: the parser found the rules file's rules and the allowlisted one among them
    if len(docs_rules) < 100:
        out.append(f"R9: found only {len(docs_rules)} rules in {ALERTS_YML.name} (vacuity: the "
                   "rule parser found almost nothing to check)")
    found = {}
    for path in (ALERTS_YML, GRAFANA_ALERTS_YML):
        defects = []
        rules = alert_rules(read(path), defects)
        for d in defects:
            out.append(f"R9: {path.relative_to(ROOT)}: {d}")
        for name, expr in rules:
            reads = sorted(set(REGISTRY_EXPORT_GAUGE_RE.findall(expr)))
            if not reads:
                continue
            allowed = ALERT_ALLOWLIST.get(name) if path == ALERTS_YML else None
            if allowed is None:
                out.append(f"R9: rule {name} in {path.relative_to(ROOT)} reads a Registry export gauge "
                           f"{reads} but is not on the allowlist (the allowlist has one entry: add a "
                           "reasoned entry here first)")
                continue
            found[name] = reads
            if reads != [allowed[0]]:
                out.append(f"R9: allowlisted rule {name} reads {reads}, the allowlist permits only "
                           f"[{allowed[0]!r}] (a count gauge latches and cannot back this alert)")
    for name, (gauge, _reason) in ALERT_ALLOWLIST.items():
        if name not in found:
            out.append(f"R9: the allowlisted rule {name} was not found reading {gauge} in "
                       f"{ALERTS_YML.name} (removed, renamed or no longer reading the lane gauge)")
    if len(ALERT_ALLOWLIST) != 1:
        out.append(f"R9: the allowlist has {len(ALERT_ALLOWLIST)} entries, expected exactly 1")


def docs_problems(out: list) -> None:
    """R8: the manual has a row for every tag and gauge of the closed set, and the runbook heading."""
    md = read(METRICS_MD)
    counts, maxes = table_rows(read(TABLE_HPP))
    gauges = [g for _, g in counts] + [g for _, g, _, _ in maxes] + list(META_GAUGES.values())
    tags = [t for t, _ in counts] + [t for t, *_ in maxes]
    if len(gauges) != 10 or len(tags) != 8:
        out.append(f"R8: expected 10 gauges and 8 tags from the table, found {len(gauges)} and {len(tags)} "
                   "(vacuity: the table rows were not found)")
    for g in gauges:
        if not re.search(r"^\| `" + re.escape(g) + r"\{os\}` \|", md, re.M):
            out.append(f"R8: metrics.md has no table row for gauge {g}")
    for t in tags:
        if not re.search(r"^\| `" + re.escape(t) + r"` \|", md, re.M):
            out.append(f"R8: metrics.md has no table row for tag {t}")
    if not re.search(r"^" + re.escape(MANUAL_HEADING) + r"\s*$", md, re.M):
        out.append(f"R8: metrics.md has no heading {MANUAL_HEADING!r} (the lane alert's runbook anchor)")
    rules_text = read(ALERTS_YML)
    start = rules_text.find("- alert: YuzuSparkRegistryVerifyLaneSaturated")
    m = re.search(r'runbook_url:\s*"([^"]+)"', rules_text[start:]) if start >= 0 else None
    url = m.group(1) if m else ""
    if not url.endswith("/docs/user-manual/metrics.md#" + MANUAL_ANCHOR):
        out.append(f"R8: the lane alert's runbook_url {url!r} does not end with "
                   f"docs/user-manual/metrics.md#{MANUAL_ANCHOR}")


def lane_cap_problems(out: list) -> None:
    """R15: the lane cap, the server's MAX ceiling and the alert threshold agree."""
    m = re.search(r"\bkRegVerifyLaneCap\s*=\s*(\d+)\s*;", lexh.code_only(read(REG_CPP)))
    if not m:
        out.append("R15: kRegVerifyLaneCap was not found in spark_registry.cpp (vacuity: nothing to pin)")
        return
    cap = int(m.group(1))
    _counts, maxes = table_rows(read(TABLE_HPP))
    if len(maxes) != 1:
        out.append(f"R15: expected one MAX row in the server table, found {len(maxes)} (vacuity)")
        return
    ceiling = maxes[0][2]
    if cap > ceiling:
        out.append(f"R15: kRegVerifyLaneCap is {cap}, above the server's MAX ceiling {ceiling}: every honest "
                   "agent's lane value would be a rejected value and the lane alert would stay silent "
                   "while the lane saturates")
    expr = dict(alert_rules(read(ALERTS_YML))).get("YuzuSparkRegistryVerifyLaneSaturated")
    t = re.search(r">=\s*(\d+)\s*$", expr.strip()) if expr else None
    if not t:
        out.append("R15: the lane alert's expression has no trailing `>= N` threshold (vacuity: not found)")
    elif int(t.group(1)) != cap:
        out.append(f"R15: the lane alert's threshold is {t.group(1)} but kRegVerifyLaneCap is {cap}: the "
                   "alert would fire below the cap or never")


def problems() -> list:
    out = []
    lane_cap_problems(out)
    docs_problems(out)
    alert_problems(out)
    agent_stats_problems(out)
    heartbeat_problems(out)
    server_problems(out)
    return out


class SparkRegistryExportLexical(unittest.TestCase):
    def _problems_with(self, transforms):
        """problems() with each path in `transforms` read through its function."""
        global read
        real_read = read
        try:
            read = lambda p: transforms[p](real_read(p)) if p in transforms else real_read(p)  # noqa: E731
            return problems()
        finally:
            read = real_read

    def _mutate(self, old, new, path=REG_CPP, count=1):
        def f(s):
            self.assertEqual(s.count(old), count, f"mutation anchor missing or ambiguous: {old!r}")
            return s.replace(old, new, 1)
        return {path: f}

    def _mutate_in_fn(self, path, marker_re, edit):
        """A transform that applies `edit(block) -> block` to the ONE function matching marker_re,
        so an anchor needs to be unique within that function only (a later closed set may reuse
        the same text elsewhere in the file). `edit` asserts its own anchors via `_swap`."""
        def f(s):
            span = function_span(s, marker_re)
            self.assertIsNotNone(span, f"function marker missing: {marker_re!r}")
            a, b = span
            return s[:a] + edit(s[a:b]) + s[b:]
        return {path: f}

    def _swap(self, block, old, new):
        self.assertEqual(block.count(old), 1, f"mutation anchor missing or ambiguous in its function: {old!r}")
        return block.replace(old, new, 1)

    def _stats_edit(self, old, new):
        return self._mutate_in_fn(REG_CPP, STATS_MARKER, lambda b: self._swap(b, old, new))

    def _expect(self, transforms, tag, needle=""):
        found = self._problems_with(transforms)
        self.assertTrue(any(p.startswith(tag) and needle in p for p in found),
                        f"expected a {tag} problem containing {needle!r}, got {found}")

    def test_no_drift(self):
        found = problems()
        self.assertEqual(found, [], "\n" + "\n".join(f"  - {p}" for p in found))

    # R10 vacuity: the anchors the checks depend on exist, so a clean run is not an empty one.
    def test_the_checks_found_what_they_pin(self):
        counts, maxes = table_rows(read(TABLE_HPP))
        self.assertEqual((len(counts), len(maxes)), (7, 1))
        self.assertEqual(agent_constants(), [t for t, _ in counts] + [t for t, *_ in maxes])
        self.assertEqual(len(agent_constants()), 8)
        code = lexh.code_only(read(REG_CPP))
        errs = []
        body = fn_body(code, STATS_MARKER, "R2", "stats", errs)
        self.assertEqual(errs, [])
        i = body.find("SparkRegistryVerifyStats{")
        self.assertEqual(len(re.findall(r"\.(\w+?)_total\s*=\s*(\w+?)_\.load\(", block_after(body, i))), 7)
        self.assertEqual(len(re.findall(r"registry_engaged_\s*\.\s*store\s*\(\s*true\b", code)), 1)

    # ---- agent side: R2 ----
    def test_mutation_two_field_mappings_swapped(self):
        def edit(b):
            b = self._swap(b, "verify_lost_total = verify_lost_.load(",
                           "verify_lost_total = verify_undecided_.load(")
            return self._swap(b, "verify_undecided_total = verify_undecided_.load(",
                              "verify_undecided_total = verify_lost_.load(")
        self._expect(self._mutate_in_fn(REG_CPP, STATS_MARKER, edit), "R2", "swapped or misnamed")

    def test_mutation_a_count_missing_from_the_fill(self):
        self._expect(self._stats_edit(
            "                .commit_name_missing_total = commit_name_missing_.load(std::memory_order_relaxed),\n", ""),
            "R2", "stats() fills")

    def test_mutation_lane_not_read_from_the_lane(self):
        self._expect(self._stats_edit("static_cast<std::uint64_t>(verify_lane_.active_workers())",
                                      "static_cast<std::uint64_t>(0)"), "R2", "active_workers")

    def test_mutation_return_no_longer_carries_the_fill(self):
        self._expect(self._stats_edit(".registry_verify = rv,", ".registry_verify = {},"),
                     "R2", "does not end with")

    def test_mutation_a_field_is_added_to_the_struct(self):
        self._expect(self._mutate_in_fn(
            MECH_HPP, r"struct\s+SparkRegistryVerifyStats\s*\{",
            lambda b: self._swap(b, "    std::uint64_t verify_workers_active{0};\n",
                                 "    std::uint64_t verify_workers_active{0};\n"
                                 "    std::uint64_t extra{0};\n")), "R2", "CLOSED set")

    def test_mutation_struct_fields_reordered(self):
        def edit(b):
            a = "    std::uint64_t verify_lost_total{0};\n"
            c = "    std::uint64_t verify_undecided_total{0};\n"
            b = self._swap(b, a, "@@")
            b = self._swap(b, c, a)
            return b.replace("@@", c, 1)
        self._expect(self._mutate_in_fn(MECH_HPP, r"struct\s+SparkRegistryVerifyStats\s*\{", edit),
                     "R2", "in that order")

    def test_mutation_optional_member_removed(self):
        self._expect(self._mutate("std::optional<SparkRegistryVerifyStats> registry_verify{};",
                                  "std::optional<SparkRegistryVerifyStats> registry_verify_x{};",
                                  path=MECH_HPP), "R2", "registry_verify{};")

    # ---- agent side: R3 ----
    def test_mutation_a_lock_added_to_stats(self):
        self._expect(self._stats_edit("        const bool boot = boot_inert_.load(std::memory_order_acquire);\n",
                                      "        std::lock_guard lk(mu_);\n"
                                      "        const bool boot = boot_inert_.load(std::memory_order_acquire);\n"),
                     "R3", "lock_guard")

    def test_mutation_debug_counters_called_from_stats(self):
        self._expect(self._stats_edit("        std::optional<SparkRegistryVerifyStats> rv;\n",
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"
                                      "        (void)debug_counters();\n"), "R3", "debug_counters")

    def test_mutation_watches_read_from_stats(self):
        self._expect(self._stats_edit("        std::optional<SparkRegistryVerifyStats> rv;\n",
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"
                                      "        (void)watches_.size();\n"), "R3", "watches_")

    def test_mutation_a_for_test_export_called_from_stats(self):
        self._expect(self._stats_edit("        std::optional<SparkRegistryVerifyStats> rv;\n",
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"
                                      "        (void)sweep_cursor_for_test();\n"), "R3", "_for_test")

    # ---- agent side: R4 ----
    def test_mutation_engagement_guard_removed_from_the_fill(self):
        self._expect(self._stats_edit(" &&\n            registry_engaged_.load(std::memory_order_relaxed)", ""),
                     "R4", "not guarded")

    def test_mutation_interval_guard_removed_from_the_fill(self):
        self._expect(self._stats_edit("path_verify_ms_.load(std::memory_order_relaxed) > 0 &&\n            ", ""),
                     "R4", "not guarded")

    def test_mutation_interval_guard_loosened(self):
        self._expect(self._stats_edit("path_verify_ms_.load(std::memory_order_relaxed) > 0",
                                      "path_verify_ms_.load(std::memory_order_relaxed) >= 0"),
                     "R4", "not guarded")

    def test_mutation_guard_no_longer_encloses_the_fill(self):
        def edit(b):
            b = self._swap(b, "        if (path_verify_ms_.load(std::memory_order_relaxed) > 0 &&\n"
                              "            registry_engaged_.load(std::memory_order_relaxed)) {\n"
                              "            rv = SparkRegistryVerifyStats{",
                           "        if (path_verify_ms_.load(std::memory_order_relaxed) > 0 &&\n"
                           "            registry_engaged_.load(std::memory_order_relaxed)) {\n"
                           "        }\n"
                           "        {\n"
                           "            rv = SparkRegistryVerifyStats{")
            return b
        self._expect(self._mutate_in_fn(REG_CPP, STATS_MARKER, edit), "R4", "does not enclose")

    # ---- agent side: R5 ----
    def test_mutation_latch_store_moved_before_the_no_wait_return(self):
        def f(s):
            store = "        registry_engaged_.store(true, std::memory_order_relaxed);\n"
            self.assertEqual(s.count(store), 1)
            s = s.replace(store, "", 1)
            anchor = "        if (!w.wait)\n            w.wait = res.wait.release(); // initial establishment brought its own wait\n"
            self.assertEqual(s.count(anchor), 1)
            return s.replace(anchor, anchor + store, 1)
        self._expect({REG_CPP: f}, "R5", "directly after the `!w.wait` return")

    def test_mutation_latch_store_removed(self):
        self._expect(self._mutate("        registry_engaged_.store(true, std::memory_order_relaxed);\n", ""),
                     "R5", "0 times")

    def test_mutation_a_second_latch_store_added(self):
        self._expect(self._mutate("        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n",
                                  "        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n"
                                  "        registry_engaged_.store(true, std::memory_order_relaxed);\n"),
                     "R5", "2 times")

    def test_mutation_latch_reset_added(self):
        self._expect(self._mutate("        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n",
                                  "        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n"
                                  "        registry_engaged_.store(false, std::memory_order_relaxed);\n"),
                     "R5", "reset or reassigned")

    def test_mutation_latch_exchanged(self):
        self._expect(self._mutate("        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n",
                                  "        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n"
                                  "        registry_engaged_.exchange(false);\n"),
                     "R5", "reset or reassigned")

    # ---- heartbeat: R1 / R10 / R11 / R13 / R14 ----
    def test_mutation_constant_renamed_on_one_side_only(self):
        self._expect(self._mutate('"yuzu.spark_registry_verify_lost"', '"yuzu.spark_registry_verify_lostX"',
                                  path=HB_HPP), "R1", "differ from the table")

    def test_mutation_tags_reordered_in_the_table(self):
        def f(s):
            a = '{"yuzu.spark_registry_verify_lost",'
            b = '{"yuzu.spark_registry_verify_undecided",'
            self.assertEqual(s.count(a), 1)
            self.assertEqual(s.count(b), 1)
            return s.replace(a, "@@", 1).replace(b, a, 1).replace("@@", b, 1)
        self._expect({TABLE_HPP: f}, "R1", "differ from the table")

    def test_mutation_a_constant_is_missing(self):
        self._expect(self._mutate("kSparkRegistryVerifyStrikeFaultsTag[] =", "kSparkRegistryVerifyStrikeFaultsTagX[] =",
                                  path=HB_HPP), "R10", "eight tag constants")

    def test_mutation_the_table_array_is_missing(self):
        self._expect(self._mutate("kSparkRegistryVerifyRows[] = {", "kSparkRegistryVerifyRowsX[] = {",
                                  path=TABLE_HPP), "R10", "7 + 1")

    def test_mutation_the_max_array_is_missing(self):
        self._expect(self._mutate("kSparkRegistryVerifyMaxRows[] = {", "kSparkRegistryVerifyMaxRowsX[] = {",
                                  path=TABLE_HPP), "R10", "7 + 1")

    def test_mutation_containment_removed_from_the_registry_call(self):
        # The anchor runs through the Registry lookup: File's wrapper begins with the same text.
        self._expect(self._mutate("spark_emit_set_contained([&] {\n        if (const auto it = "
                                  "by_type.find(SparkType::Registry)",
                                  "([&] {\n        if (const auto it = by_type.find(SparkType::Registry)",
                                  path=HB_HPP), "R11", "inside 0")

    def test_mutation_registry_shares_the_file_wrapper(self):
        self._expect(self._mutate("    });\n    spark_emit_set_contained([&] {\n"
                                  "        if (const auto it = by_type.find(SparkType::Registry)",
                                  "        if (const auto it = by_type.find(SparkType::Registry)",
                                  path=HB_HPP), "R11", "OWN")

    def test_mutation_registry_call_moved_before_the_file_call(self):
        def f(s):
            blk = ("    spark_emit_set_contained([&] {\n        if (const auto it = by_type.find"
                   "(SparkType::Registry); it != by_type.end())\n            emit_spark_registry_verify_tags"
                   "(tags, it->second.registry_verify);\n    });\n")
            self.assertEqual(s.count(blk), 1)
            s = s.replace(blk, "", 1)
            anchor = ("    spark_emit_set_contained([&] {\n        if (const auto it = by_type.find"
                      "(SparkType::File)")
            self.assertEqual(s.count(anchor), 1)
            return s.replace(anchor, blk + anchor, 1)
        self._expect({HB_HPP: f}, "R11", "in the order File, Registry")

    def test_mutation_registry_call_moved_before_the_legacy_loop(self):
        def f(s):
            blk = ("    spark_emit_set_contained([&] {\n        if (const auto it = by_type.find"
                   "(SparkType::Registry); it != by_type.end())\n            emit_spark_registry_verify_tags"
                   "(tags, it->second.registry_verify);\n    });\n")
            self.assertEqual(s.count(blk), 1)
            s = s.replace(blk, "", 1)
            anchor = ("    for (const auto& [type, ms] : by_type) {\n"
                      "        if (ms.watch_rejected_total == 0")
            self.assertEqual(s.count(anchor), 1)
            return s.replace(anchor, blk + anchor, 1)
        self._expect({HB_HPP: f}, "R11", "in the order File, Registry")

    def test_mutation_registry_looks_up_the_wrong_mechanism(self):
        self._expect(self._mutate("by_type.find(SparkType::Registry); it != by_type.end())",
                                  "by_type.find(SparkType::Guard); it != by_type.end())", path=HB_HPP),
                     "R11", "find(SparkType::Registry)")

    def test_mutation_presence_row_no_longer_last(self):
        def f(s):
            last = "    tags[kSparkRegistryVerifyLaunchedTag] = std::move(launched); // row 0, last\n"
            self.assertEqual(s.count(last), 1)
            s = s.replace(last, "", 1)
            first = "    tags[kSparkRegistryVerifyAdmissionRejectedTag] = std::move(admission_rejected);\n"
            self.assertEqual(s.count(first), 1)
            return s.replace(first, last + first, 1)
        self._expect({HB_HPP: f}, "R11", "LAST")

    def test_mutation_a_tag_is_not_written(self):
        self._expect(self._mutate("    tags[kSparkRegistryVerifyStrikeFaultsTag] = std::move(strike_faults);\n", "",
                                  path=HB_HPP), "R11", "closed set")

    def test_mutation_bare_std_min_in_the_emitter(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, "(std::min)(v, kSparkVerifyWireCeiling)",
                                 "std::min(v, kSparkVerifyWireCeiling)")), "R13")

    def test_mutation_bare_std_max_elsewhere_in_the_header(self):
        anchor = "inline constexpr std::uint64_t kSparkVerifyWireCeiling = 1'000'000'000ULL;\n"
        self._expect(self._mutate(anchor, anchor + "inline const auto kBare = std::max(1, 2);\n",
                                  path=HB_HPP), "R13")

    def test_mutation_lane_value_saturated(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, "std::to_string(s->verify_workers_active)",
                                 "sat(s->verify_workers_active)")), "R14", "NOT saturated")

    def test_mutation_a_count_not_saturated(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, "std::string lost = sat(s->verify_lost_total);",
                                 "std::string lost = std::to_string(s->verify_lost_total);")),
            "R14", "through `sat(`")

    def test_mutation_saturation_ceiling_changed(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, "(std::min)(v, kSparkVerifyWireCeiling)", "(std::min)(v, std::uint64_t{9})")),
            "R14", "count saturation")

    def test_mutation_witness_token_changed(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, 's->verify_launched_total > 0 ? "1" : "0"',
                                 's->verify_launched_total > 0 ? "2" : "0"')), "R14", "witness")

    # ---- server: R14 / R1 ----
    def test_mutation_lane_ceiling_changed(self):
        self._expect(self._mutate("     16, 2},", "     17, 2},", path=TABLE_HPP), "R14", "lane row's domain")

    # ---- R15: the lane cap, the server ceiling and the alert threshold ----
    def test_lane_cap_pin_found_what_it_pins(self):
        out = []
        lane_cap_problems(out)
        self.assertEqual(out, [])
        self.assertEqual(re.findall(r"\bkRegVerifyLaneCap\s*=\s*(\d+)\s*;", lexh.code_only(read(REG_CPP))), ["4"])
        expr = dict(alert_rules(read(ALERTS_YML)))["YuzuSparkRegistryVerifyLaneSaturated"]
        self.assertEqual(re.findall(r">=\s*(\d+)\s*$", expr.strip()), ["4"])

    def test_mutation_lane_cap_above_the_server_ceiling(self):
        self._expect(self._mutate("constexpr std::size_t kRegVerifyLaneCap = 4;",
                                  "constexpr std::size_t kRegVerifyLaneCap = 20;"), "R15", "above the server's MAX ceiling")

    def test_mutation_alert_threshold_differs_from_the_cap(self):
        self._expect(self._mutate("[5m:1m]) >= 4\n        for: 15m", "[5m:1m]) >= 5\n        for: 15m",
                                  path=ALERTS_YML), "R15", "alert's threshold is 5")

    def test_mutation_alert_threshold_removed(self):
        self._expect(self._mutate("[5m:1m]) >= 4\n        for: 15m", "[5m:1m]) > 0\n        for: 15m",
                                  path=ALERTS_YML), "R15", "no trailing")

    def test_mutation_lane_digit_gate_changed(self):
        self._expect(self._mutate("     16, 2},", "     16, 3},", path=TABLE_HPP), "R14", "lane row's domain")

    def test_mutation_a_tag_is_renamed_in_both_places(self):
        # A coordinated rename passes R1 but not the frozen closed set.
        def table(s):
            self.assertEqual(s.count('"yuzu.spark_registry_verify_lost"'), 1)
            return s.replace('"yuzu.spark_registry_verify_lost"', '"yuzu.spark_registry_verify_lostx"', 1)

        def hb(s):
            self.assertEqual(s.count('"yuzu.spark_registry_verify_lost"'), 1)
            return s.replace('"yuzu.spark_registry_verify_lost"', '"yuzu.spark_registry_verify_lostx"', 1)
        self._expect({TABLE_HPP: table, HB_HPP: hb}, "R14", "frozen closed set")

    def test_mutation_count_gauge_breaks_the_name_rule(self):
        self._expect(self._mutate('"yuzu_fleet_agents_spark_registry_verify_lost"',
                                  '"yuzu_fleet_spark_registry_verify_lost"', path=TABLE_HPP), "R1", "name rule")

    def test_mutation_max_gauge_loses_its_suffix(self):
        self._expect(self._mutate('"yuzu_fleet_spark_registry_verify_workers_active_max"',
                                  '"yuzu_fleet_spark_registry_verify_workers_active"', path=TABLE_HPP),
                     "R1", "MAX gauge")

    def test_mutation_meta_gauge_renamed(self):
        self._expect(self._mutate('"yuzu_fleet_agents_spark_registry_verify_reporting";',
                                  '"yuzu_fleet_agents_spark_registry_verify_reporters";', path=TABLE_HPP),
                     "R1", "meta gauge")

    # ---- server: R7 ----
    def test_mutation_count_keys_not_built_from_the_table(self):
        self._expect(self._mutate("keys[i] = kSparkRegistryVerifyRows[i].tag;",
                                  'keys[i] = "x";', path=REGISTRY_CPP), "R7", "count keys")

    def test_mutation_max_keys_not_built_from_the_table(self):
        self._expect(self._mutate("keys[i] = kSparkRegistryVerifyMaxRows[i].tag;",
                                  'keys[i] = "x";', path=REGISTRY_CPP), "R7", "MAX keys")

    def test_mutation_accumulate_call_removed(self):
        self._expect(self._mutate(
            "        accumulate_spark_count_max_set(snap.status_tags, srv_keys, kSparkRegistryVerifyPresenceIndex,\n"
            "                                       srv_max_keys, kSparkRegistryVerifyMaxRows, srv_os[net_os]);\n",
            "", path=REGISTRY_CPP), "R7", "accumulate the set")

    def test_mutation_accumulate_reads_the_wrong_presence_index(self):
        self._expect(self._mutate("kSparkRegistryVerifyPresenceIndex,\n                                       srv_max_keys",
                                  "1,\n                                       srv_max_keys", path=REGISTRY_CPP),
                     "R7", "accumulate the set")

    def test_mutation_publish_call_removed(self):
        self._expect(self._mutate(
            "    publish_spark_count_max_set(metrics, kSparkRegistryVerifyRows, kSparkRegistryVerifyMaxRows,\n"
            "                                kSparkRegistryVerifyReportingGauge,\n"
            "                                kSparkRegistryVerifyTagRejectedGauge, srv_os);\n",
            "", path=REGISTRY_CPP), "R7", "publish both tables")

    def test_mutation_publish_uses_the_file_meta_gauges(self):
        self._expect(self._mutate("                                kSparkRegistryVerifyReportingGauge,\n"
                                  "                                kSparkRegistryVerifyTagRejectedGauge, srv_os);",
                                  "                                kSparkFileVerifyReportingGauge,\n"
                                  "                                kSparkRegistryVerifyTagRejectedGauge, srv_os);",
                                  path=REGISTRY_CPP), "R7", "publish both tables")

    def test_mutation_accumulate_measured_over_n_only(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "if (!tally.measured(N + M))", "if (!tally.measured(N))")),
            "R7", "N + M")

    def test_mutation_accumulate_rejected_over_n_only(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "if (tally.rejected(N + M))", "if (tally.rejected(N))")),
            "R7", "N + M")

    def test_mutation_max_parsed_with_a_constant_ceiling(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "parse_spark_bounded_gauge(it->second, max_rows[k].ceiling, max_rows[k].max_digits)",
                                 "parse_spark_bounded_gauge(it->second, 99, max_rows[k].max_digits)")),
            "R7", "own row's ceiling")

    def test_mutation_reporting_set_before_the_counts(self):
        def edit(b):
            blk = ("        metrics\n            .gauge(reporting_gauge, {{kSparkCountLabelOs, os}}) // LAST: "
                   "see the invariant above\n            .set(static_cast<double>(bucket.counts.reporting));\n")
            b = self._swap(b, blk, "")
            anchor = "        if (bucket.counts.reporting > 0) {\n"
            return self._swap(b, anchor, blk + anchor)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit), "R7", "LAST")

    def test_mutation_rejected_set_after_the_reporting_set(self):
        def edit(b):
            rej = ("        metrics.gauge(rejected_gauge, {{kSparkCountLabelOs, os}})\n"
                   "            .set(static_cast<double>(bucket.counts.rejected));\n")
            b = self._swap(b, rej, "")
            anchor = ("            .set(static_cast<double>(bucket.counts.reporting));\n")
            return self._swap(b, anchor, anchor + rej)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit), "R7", "LAST")

    def test_mutation_reporting_cleared_after_the_counts(self):
        def edit(blk):
            a = "    metrics.clear_gauge_family(reporting_gauge); // FIRST: see the invariant above\n"
            blk = self._swap(blk, a, "")
            b = "    for (const auto& r : rows)\n        metrics.clear_gauge_family(r.gauge);\n"
            return self._swap(blk, b, b + a)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit), "R7", "clear _reporting first")

    def test_mutation_max_families_never_cleared(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+publish_spark_count_max_set\(",
            lambda b: self._swap(b, "    for (const auto& r : max_rows)\n        metrics.clear_gauge_family(r.gauge);\n",
                                 "")), "R7", "clear _reporting first")

    def test_mutation_max_families_cleared_after_the_per_os_loop(self):
        def edit(b):
            clr = "    for (const auto& r : max_rows)\n        metrics.clear_gauge_family(r.gauge);\n"
            b = self._swap(b, clr, "")
            self.assertTrue(b.endswith("}"))
            return b[:-1] + clr + "}"
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit),
                     "R7", "after its per-os loop")

    def test_mutation_another_set_after_the_reporting_set(self):
        def edit(b):
            self.assertTrue(b.endswith("}"))
            return b[:-1] + "    metrics.gauge(rejected_gauge, {}).set(1.0);\n}"
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit),
                     "R7", "not the last `.set(`")

    def test_mutation_max_gauge_set_outside_the_reporting_guard(self):
        def edit(b):
            blk = ("            for (std::size_t k = 0; k < M; ++k)\n"
                   "                if (bucket.max_seen[k])\n"
                   "                    metrics.gauge(max_rows[k].gauge, {{kSparkCountLabelOs, os}}).set(bucket.max[k]);\n")
            b = self._swap(b, blk, "")
            anchor = "        metrics.gauge(rejected_gauge, {{kSparkCountLabelOs, os}})\n"
            return self._swap(b, anchor, blk + anchor)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_max_set\(", edit), "R7", "gate the counts")

    def test_mutation_max_gauge_set_without_a_seen_value(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+publish_spark_count_max_set\(",
            lambda b: self._swap(b, "if (bucket.max_seen[k])", "if (true)")), "R7", "max_seen")

    def test_mutation_count_publication_guard_loosened(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+publish_spark_count_max_set\(",
            lambda b: self._swap(b, "if (bucket.counts.reporting > 0)", "if (bucket.counts.reporting >= 0)")),
            "R7", "gate the counts")

    def test_mutation_describe_loop_replaced_by_a_hand_list(self):
        self._expect(self._mutate("for (const auto& m : detail::kSparkRegistryVerifyRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"gauge\");",
                                  "metrics_.describe(\"x\", \"y\", \"gauge\");", path=SERVER_CPP),
                     "R7", "looping kSparkRegistryVerifyRows")

    def test_mutation_max_describe_loop_removed(self):
        self._expect(self._mutate("for (const auto& m : detail::kSparkRegistryVerifyMaxRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"gauge\");",
                                  "metrics_.describe(\"x\", \"y\", \"gauge\");", path=SERVER_CPP),
                     "R7", "looping kSparkRegistryVerifyMaxRows")

    def test_mutation_meta_gauge_not_described(self):
        self._expect(self._mutate("metrics_.describe(detail::kSparkRegistryVerifyReportingGauge,\n"
                                  "                          detail::kSparkRegistryVerifyReportingHelp, \"gauge\");",
                                  "(void)0;", path=SERVER_CPP), "R7", "kSparkRegistryVerifyReportingGauge")

    def test_mutation_meta_gauge_described_with_the_wrong_help(self):
        self._expect(self._mutate("metrics_.describe(detail::kSparkRegistryVerifyTagRejectedGauge,\n"
                                  "                          detail::kSparkRegistryVerifyTagRejectedHelp, \"gauge\");",
                                  "metrics_.describe(detail::kSparkRegistryVerifyTagRejectedGauge,\n"
                                  "                          detail::kSparkRegistryVerifyReportingHelp, \"gauge\");",
                                  path=SERVER_CPP), "R7", "kSparkRegistryVerifyTagRejectedGauge")

    # ---- R12 ----
    def test_mutation_table_header_dropped_from_the_help_gate(self):
        self._expect(self._mutate('        "server/core/src/spark_registry_verify_fleet_tags.hpp",\n', "",
                                  path=ASCII_SH), "R12", "help_tables")

    def test_mutation_non_ascii_in_the_table(self):
        self._expect({TABLE_HPP: lambda s: s + "\n// café\n"}, "R12", "non-ASCII")

    def test_mutation_non_ascii_in_the_helper(self):
        self._expect({HELPER_HPP: lambda s: s + "\n// café\n"}, "R12", "non-ASCII")

    # ---- R8: the manual ----
    def test_manual_rows_found_what_they_pin(self):
        md = read(METRICS_MD)
        self.assertEqual(len(re.findall(r"^\| `yuzu_fleet_(?:agents_)?spark_registry_[a-z_]+\{os\}` \|", md, re.M)), 10)
        self.assertEqual(len(re.findall(r"^\| `yuzu\.spark_registry_[a-z_]+` \|", md, re.M)), 8)

    def test_mutation_a_count_gauge_row_is_removed_from_the_manual(self):
        self._expect(self._mutate("| `yuzu_fleet_agents_spark_registry_verify_lost{os}` |", "| `gone{os}` |",
                                  path=METRICS_MD), "R8", "verify_lost")

    def test_mutation_the_max_gauge_row_is_removed_from_the_manual(self):
        self._expect(self._mutate("| `" + LANE_GAUGE + "{os}` |", "| `gone{os}` |", path=METRICS_MD),
                     "R8", LANE_GAUGE)

    def test_mutation_a_meta_gauge_row_is_removed_from_the_manual(self):
        self._expect(self._mutate("| `yuzu_fleet_agents_spark_registry_verify_tag_rejected{os}` |",
                                  "| `gone{os}` |", path=METRICS_MD), "R8", "verify_tag_rejected")

    def test_mutation_a_gauge_is_renamed_in_the_manual_only(self):
        self._expect(self._mutate("| `yuzu_fleet_agents_spark_registry_commit_name_missing{os}` |",
                                  "| `yuzu_fleet_agents_spark_registry_commit_name_absent{os}` |",
                                  path=METRICS_MD), "R8", "commit_name_missing")

    def test_mutation_a_tag_row_is_removed_from_the_manual(self):
        self._expect(self._mutate("| `yuzu.spark_registry_verify_strike_faults` |", "| `gone` |",
                                  path=METRICS_MD), "R8", "yuzu.spark_registry_verify_strike_faults")

    def test_mutation_the_lane_tag_row_is_removed_from_the_manual(self):
        self._expect(self._mutate("| `yuzu.spark_registry_verify_workers_active` |", "| `gone` |",
                                  path=METRICS_MD), "R8", "yuzu.spark_registry_verify_workers_active")

    def test_mutation_the_manual_heading_is_renamed(self):
        self._expect(self._mutate(MANUAL_HEADING, MANUAL_HEADING.replace("Registry", "Registries"),
                                  path=METRICS_MD), "R8", "heading")

    def test_mutation_the_runbook_url_names_another_anchor(self):
        self._expect(self._mutate("metrics.md#" + MANUAL_ANCHOR, "metrics.md#spark-registry-verification",
                                  path=ALERTS_YML), "R8", "runbook_url")

    def test_mutation_the_runbook_url_loses_its_anchor(self):
        self._expect(self._mutate("metrics.md#" + MANUAL_ANCHOR, "metrics.md", path=ALERTS_YML),
                     "R8", "runbook_url")

    # ---- R9: the alert allowlist ----
    def _alert_rule_span(self, text, name):
        i = text.index(f"- alert: {name}")
        j = text.index("runbook_url:", i)
        j = text.index("\n", j) + 1
        return i, j

    def test_alert_parser_finds_the_allowlisted_rule(self):
        rules = dict(alert_rules(read(ALERTS_YML)))
        self.assertIn("YuzuSparkRegistryVerifyLaneSaturated", rules)
        self.assertEqual(REGISTRY_EXPORT_GAUGE_RE.findall(rules["YuzuSparkRegistryVerifyLaneSaturated"]),
                         [LANE_GAUGE])
        self.assertEqual(len(ALERT_ALLOWLIST), 1)

    def test_a_gauge_named_only_in_a_comment_or_an_annotation_is_not_a_read(self):
        # The shipped file already does both (the group comment and the description name the lane
        # gauge and a count gauge); this adds a rule that names a count gauge only in text.
        extra = ("\n      - alert: ZZNotAReader\n        expr: up == 0\n        for: 1m\n"
                 "        annotations:\n          description: \"see yuzu_fleet_agents_spark_registry_verify_lost\"\n"
                 "      # - alert: ZZCommented\n      #   expr: yuzu_fleet_agents_spark_registry_verify_lost > 0\n")
        self.assertEqual([p for p in self._problems_with({ALERTS_YML: lambda s: s + extra})
                          if p.startswith("R9")], [])

    def test_mutation_the_allowlisted_rule_is_removed(self):
        def f(s):
            i, j = self._alert_rule_span(s, "YuzuSparkRegistryVerifyLaneSaturated")
            return s[:i] + s[j:]
        self._expect({ALERTS_YML: f}, "R9", "was not found")

    def test_mutation_the_allowlisted_rule_is_renamed(self):
        self._expect(self._mutate("- alert: YuzuSparkRegistryVerifyLaneSaturated",
                                  "- alert: YuzuSparkRegistryVerifyLaneSaturatedX", path=ALERTS_YML),
                     "R9", "not on the allowlist")

    def test_mutation_a_second_rule_reads_the_lane_gauge(self):
        extra = ("\n      - alert: ZZSecondReader\n        expr: " + LANE_GAUGE + " > 3\n        for: 5m\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZSecondReader")

    def test_mutation_a_second_rule_reads_a_count_gauge(self):
        extra = ("\n      - alert: ZZCountReader\n        expr: |\n          "
                 "sum(yuzu_fleet_agents_spark_registry_verify_lost) > 0\n        for: 5m\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZCountReader")

    def test_mutation_a_recording_rule_reads_a_count_gauge(self):
        extra = ("\n      - record: zz:registry_verify_launched\n        expr: "
                 "yuzu_fleet_agents_spark_registry_verify_launched\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "zz:registry_verify_launched")

    def test_mutation_the_allowlisted_rule_reads_a_count_gauge(self):
        self._expect(self._mutate(
            "max by (job, os) (" + LANE_GAUGE + '{os="windows"})',
            'max by (job, os) (yuzu_fleet_agents_spark_registry_verify_admission_rejected{os="windows"})',
            path=ALERTS_YML), "R9", "allowlist permits only")

    def test_mutation_the_allowlisted_rule_also_reads_a_count_gauge(self):
        self._expect(self._mutate(
            ")[5m:1m]) >= 4\n        for: 15m",
            ")[5m:1m]) >= 4 and on (os) yuzu_fleet_agents_spark_registry_verify_launched\n        for: 15m",
            path=ALERTS_YML), "R9", "allowlist permits only")

    def test_mutation_the_grafana_copy_reads_the_lane_gauge(self):
        extra = ("\n      - alert: ZZGrafanaReader\n        expr: " + LANE_GAUGE + " >= 4\n        for: 15m\n")
        self._expect({GRAFANA_ALERTS_YML: lambda s: s + extra}, "R9", "deploy/grafana/yuzu-alerts.yml")

    def test_mutation_the_allowlist_gains_an_entry(self):
        global ALERT_ALLOWLIST
        saved = ALERT_ALLOWLIST
        try:
            ALERT_ALLOWLIST = dict(saved, ZZExtra=(LANE_GAUGE, "x"))
            found = problems()
        finally:
            ALERT_ALLOWLIST = saved
        self.assertTrue(any(p.startswith("R9") and "expected exactly 1" in p for p in found), found)


    # ---- R9 recogniser hardening: key order and unclassifiable items ----
    _LANE_READ = "yuzu_fleet_agents_spark_registry_verify_lost > 0"

    def test_mutation_a_rule_with_expr_before_alert_is_still_read(self):
        extra = ("\n      - expr: " + self._LANE_READ + "\n        alert: ZZCountReader\n        for: 5m\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZCountReader")

    def test_mutation_a_block_expr_before_alert_is_still_read(self):
        extra = ("\n      - expr: |\n          sum(yuzu_fleet_agents_spark_registry_verify_lost) > 0\n"
                 "        for: 5m\n        alert: ZZBlockFirst\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZBlockFirst")

    def test_mutation_a_rule_after_labels_and_annotations_is_still_read(self):
        extra = ("\n      - labels:\n          severity: warning\n        annotations:\n"
                 "          summary: x\n        alert: ZZLabelsFirst\n        expr: " + self._LANE_READ + "\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZLabelsFirst")

    def test_mutation_a_continued_plain_expr_is_still_read(self):
        extra = ("\n      - alert: ZZContinued\n        expr: up == 0 or\n          "
                 "yuzu_fleet_agents_spark_registry_verify_lost > 0\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "ZZContinued")

    def test_mutation_an_item_with_no_alert_or_record_is_refused(self):
        extra = "\n      - expr: " + self._LANE_READ + "\n        for: 5m\n"
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "neither or both")

    def test_mutation_an_item_with_no_expr_is_refused(self):
        self._expect({ALERTS_YML: lambda s: s + "\n      - alert: ZZNoExpr\n        for: 5m\n"},
                     "R9", "no `expr`")

    def test_mutation_a_flow_mapping_rule_is_refused(self):
        extra = "\n      - {alert: ZZFlow, expr: " + self._LANE_READ + "}\n"
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "cannot be classified")

    def test_mutation_a_flow_style_rules_list_is_refused(self):
        extra = ("\n  - name: zz-flow\n    rules: [{alert: ZZFlowList, expr: " + self._LANE_READ + "}]\n")
        self._expect({ALERTS_YML: lambda s: s + extra}, "R9", "did not reach")

    def test_alert_recogniser_agrees_with_pyyaml_when_available(self):
        try:
            import yaml  # noqa: PLC0415
        except ImportError:
            self.skipTest("PyYAML is not importable here; the recogniser is stdlib-only by design")
        for path in (ALERTS_YML, GRAFANA_ALERTS_YML):
            want = [(r.get("alert") or r.get("record"), " ".join(str(r["expr"]).split()))
                    for g in yaml.safe_load(read(path))["groups"] for r in g["rules"]]
            got = [(n, " ".join(e.split())) for n, e in alert_rules(read(path))]
            self.assertEqual(got, want, path.name)

    # ---- R2: the stats() fill, field by field, and the engaged block ----
    def test_mutation_a_count_initialiser_gets_trailing_arithmetic(self):
        self._expect(self._stats_edit(".verify_lost_total = verify_lost_.load(std::memory_order_relaxed),",
                                      ".verify_lost_total = verify_lost_.load(std::memory_order_relaxed) * 0,"),
                     "R2", "expected exactly")

    def test_mutation_a_count_initialiser_is_cast(self):
        self._expect(self._stats_edit(".commit_name_missing_total = commit_name_missing_.load(std::memory_order_relaxed),",
                                      ".commit_name_missing_total = static_cast<std::uint64_t>("
                                      "commit_name_missing_.load(std::memory_order_relaxed)),"),
                     "R2", "expected exactly")

    def test_mutation_a_count_initialiser_loads_with_another_order(self):
        self._expect(self._stats_edit(".verify_lost_total = verify_lost_.load(std::memory_order_relaxed),",
                                      ".verify_lost_total = verify_lost_.load(),"), "R2", "expected exactly")

    def test_mutation_the_lane_initialiser_gets_an_addend(self):
        self._expect(self._stats_edit("static_cast<std::uint64_t>(verify_lane_.active_workers()),",
                                      "static_cast<std::uint64_t>(verify_lane_.active_workers()) + 1,"),
                     "R2", "verify_workers_active")

    def test_mutation_rv_is_reset_inside_the_engaged_block(self):
        self._expect(self._stats_edit("            };\n        }\n        return {",
                                      "            };\n            rv.reset();\n        }\n        return {"),
                     "R2", "exactly the one")

    def test_mutation_rv_is_reset_after_the_engaged_block(self):
        self._expect(self._stats_edit("        }\n        return {",
                                      "        }\n        rv.reset();\n        return {"),
                     "R2", "between the engagement block and the `return`")

    def test_mutation_a_statement_sits_between_rv_and_the_engaged_block(self):
        self._expect(self._stats_edit("        std::optional<SparkRegistryVerifyStats> rv;\n",
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"
                                      "        rv = SparkRegistryVerifyStats{};\n"),
                     "R2", "between the `rv` declaration")

    def test_mutation_rv_declared_twice(self):
        self._expect(self._stats_edit("        std::optional<SparkRegistryVerifyStats> rv;\n",
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"
                                      "        std::optional<SparkRegistryVerifyStats> rv;\n"),
                     "R2", "declares")

    # ---- R5: every use of the latch ----
    def test_mutation_the_latch_starts_true(self):
        self._expect(self._mutate("std::atomic<bool> registry_engaged_{false};",
                                  "std::atomic<bool> registry_engaged_{true};"), "R5", "declared with the initialiser")

    def test_mutation_the_latch_starts_true_by_assignment(self):
        self._expect(self._mutate("std::atomic<bool> registry_engaged_{false};",
                                  "std::atomic<bool> registry_engaged_ = true;"), "R5", "declared with the initialiser")

    def test_mutation_the_latch_store_writes_zero(self):
        self._expect(self._mutate("        registry_engaged_.store(true, std::memory_order_relaxed);\n",
                                  "        registry_engaged_.store(0, std::memory_order_relaxed);\n"),
                     "R5", "unpermitted use")

    def test_mutation_a_second_store_writes_zero(self):
        self._expect(self._mutate("        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n",
                                  "        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n"
                                  "        registry_engaged_.store(0, std::memory_order_relaxed);\n"),
                     "R5", "unpermitted use")

    def test_mutation_a_second_store_writes_a_variable(self):
        self._expect(self._mutate("        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n",
                                  "        retiring_count_ = 0;\n        retiring_gauge_.store(0, std::memory_order_relaxed);\n"
                                  "        registry_engaged_.store(retiring_count_ == 0, std::memory_order_relaxed);\n"),
                     "R5", "unpermitted use")

    def test_mutation_the_latch_store_uses_a_stronger_order(self):
        self._expect(self._mutate("        registry_engaged_.store(true, std::memory_order_relaxed);\n",
                                  "        registry_engaged_.store(true, std::memory_order_seq_cst);\n"),
                     "R5", "unpermitted use")

    # ---- R11 / R14: the emitter's row wiring ----
    def test_mutation_a_row_is_assigned_from_the_wrong_local(self):
        self._expect(self._mutate("    tags[kSparkRegistryVerifyLostTag] = std::move(lost);\n",
                                  "    tags[kSparkRegistryVerifyLostTag] = std::move(undecided);\n", path=HB_HPP),
                     "R11", "cross-wired")

    def test_mutation_two_rows_exchange_their_locals(self):
        def edit(b):
            b = self._swap(b, "tags[kSparkRegistryVerifyNameUndecidedTag] = std::move(name_undecided);",
                           "tags[kSparkRegistryVerifyNameUndecidedTag] = std::move(name_missing);")
            return self._swap(b, "tags[kSparkRegistryCommitNameMissingTag] = std::move(name_missing);",
                              "tags[kSparkRegistryCommitNameMissingTag] = std::move(name_undecided);")
        self._expect(self._mutate_in_fn(HB_HPP, r"void\s+emit_spark_registry_verify_tags\(", edit),
                     "R11", "cross-wired")

    def test_mutation_the_lane_row_carries_a_count_local(self):
        self._expect(self._mutate("    tags[kSparkRegistryVerifyWorkersActiveTag] = std::move(workers_active);\n",
                                  "    tags[kSparkRegistryVerifyWorkersActiveTag] = std::move(strike_faults);\n",
                                  path=HB_HPP), "R11", "cross-wired")

    def test_mutation_a_local_is_built_from_the_wrong_field(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_registry_verify_tags\(",
            lambda b: self._swap(b, "std::string lost = sat(s->verify_lost_total);",
                                 "std::string lost = sat(s->verify_undecided_total);")),
            "R14", "wrong field")

    # ---- server: presence index, accumulate and the call site ----
    def test_mutation_the_presence_index_moves_to_one(self):
        self._expect(self._mutate("kSparkRegistryVerifyPresenceIndex = 0;", "kSparkRegistryVerifyPresenceIndex = 1;",
                                  path=TABLE_HPP), "R14", "is not 0")

    def test_mutation_the_presence_index_assert_is_dropped(self):
        self._expect(self._mutate("static_assert(kSparkRegistryVerifyPresenceIndex < kNSparkRegistryVerifyRows,",
                                  "static_assert(true || kSparkRegistryVerifyPresenceIndex < kNSparkRegistryVerifyRows,",
                                  path=TABLE_HPP), "R14", "static_assert")

    def test_mutation_the_max_comparison_is_flipped(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "values[k] > bucket.max[k]", "values[k] < bucket.max[k]")),
            "R7", "comparison direction")

    def test_mutation_the_valid_guard_is_removed_from_the_max_update(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "        if (!valid[k])\n            continue;\n", "")),
            "R7", "comparison direction")

    def test_mutation_the_reporting_increment_is_removed(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "    ++bucket.counts.reporting;\n", "")), "R7", "reporting increment")

    def test_mutation_the_rejected_increment_is_removed(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "        ++bucket.counts.rejected;\n", "        (void)0;\n")),
            "R7", "rejected")

    def test_mutation_the_count_rows_are_no_longer_counted(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+accumulate_spark_count_max_set\(",
            lambda b: self._swap(b, "            ++bucket.counts.counts[i];\n", "            (void)i;\n")),
            "R7", "counted[i]")

    _ACC_CALL = ("        accumulate_spark_count_max_set(snap.status_tags, srv_keys, kSparkRegistryVerifyPresenceIndex,\n"
                 "                                       srv_max_keys, kSparkRegistryVerifyMaxRows, srv_os[net_os]);\n")

    def test_mutation_the_accumulate_call_is_wrapped_in_a_braceless_if_false(self):
        self._expect(self._mutate(self._ACC_CALL, "        if (false)\n" + self._ACC_CALL, path=REGISTRY_CPP),
                     "R7", "unconditional statement")

    def test_mutation_the_accumulate_call_is_wrapped_in_a_braced_condition(self):
        self._expect(self._mutate(self._ACC_CALL, "        if (net_os.empty()) {\n" + self._ACC_CALL + "        }\n",
                                  path=REGISTRY_CPP), "R7", "unconditional statement")

    def test_mutation_the_accumulate_call_follows_an_else(self):
        self._expect(self._mutate(self._ACC_CALL, "        if (false) {\n        } else\n" + self._ACC_CALL,
                                  path=REGISTRY_CPP), "R7", "unconditional statement")

    def test_mutation_the_accumulate_call_is_duplicated(self):
        self._expect(self._mutate(self._ACC_CALL, self._ACC_CALL + self._ACC_CALL, path=REGISTRY_CPP),
                     "R7", "times")

    def test_mutation_the_max_gauge_is_described_as_a_counter(self):
        self._expect(self._mutate("for (const auto& m : detail::kSparkRegistryVerifyMaxRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"gauge\");",
                                  "for (const auto& m : detail::kSparkRegistryVerifyMaxRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"counter\");", path=SERVER_CPP),
                     "R7", "type other than")

    def test_mutation_a_count_gauge_is_described_as_a_counter(self):
        self._expect(self._mutate("for (const auto& m : detail::kSparkRegistryVerifyRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"gauge\");",
                                  "for (const auto& m : detail::kSparkRegistryVerifyRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"counter\");", path=SERVER_CPP),
                     "R7", "type other than")

    def test_mutation_a_meta_gauge_is_described_as_a_counter(self):
        self._expect(self._mutate("detail::kSparkRegistryVerifyReportingHelp, \"gauge\");",
                                  "detail::kSparkRegistryVerifyReportingHelp, \"counter\");", path=SERVER_CPP),
                     "R7", "type other than")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
