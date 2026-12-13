#!/usr/bin/env python3
"""#7658 drift guard for the File mechanism's verification stats surface and its fleet export.

The File mechanism (agents/core/src/spark_file.cpp, Windows-only) surfaces six cumulative
directory-identity verification values on `SparkMechanismStats::file_verify`
(`SparkFileVerifyStats`, agents/core/src/spark_mechanism.hpp), and the agent heartbeat
(agents/core/src/spark_heartbeat.hpp) exports them as a closed set of six tags that the server
(server/core/src/spark_file_verify_fleet_tags.hpp, spark_count_set_fleet_tags.hpp,
agent_registry.cpp, server.cpp) rolls up as a count of agents per os. This gate pins the
mechanism side (the `stats()` fill, the engagement latch, the launch-class counting) and the
export side (names, containment, publication, docs, ASCII).

Neither spark_file.cpp nor the tests that drive it compile on Linux or macOS, so none of the
things below is checked by a build there. By source text only (no build) it enforces, on
comment-stripped code (tests/cpp_lex_helper.py, `code_only`):

  L2   The File `stats()` body fills the six values from their own atomics, each as
       `.X_total = X_.load(` with the SAME name on both sides (a swapped pair is caught), and the
       fill sits behind `file_engaged_.load(`, and the returned struct carries `.file_verify`.
  L3   The `stats()` body takes no lock and never calls `debug_counters()` or a `*_for_test`
       export: SparkEngine::stats_by_type() holds the engine's mu_ across this call, so a lock
       here closes an ABBA cycle (spark_mechanism.hpp contract).
  L4   The reconcile counter line counts a verification launch by the class recorded at staging
       (`pl.sentinel`), the staging push passes `for_sentinel_debt` as that member, and no counter
       expression reads `verify_is_sentinel` through the watch any more.
  L9a  `file_engaged_.store(true` appears exactly once, textually AFTER the closing braces of the
       `fresh` / not-`fresh` registration block and BEFORE `if (!fresh) {`.
  L9b  The latch is never reset: no `file_engaged_.store(false`, no `.exchange(`, no assignment.
  L1   The six tag constants in spark_heartbeat.hpp equal the table's tags, in the same order.
  L5   agent_registry.cpp builds its keys from `kSparkFileVerifyRows`, reads through the shared
       tally with the presence index, and publishes through `publish_spark_count_set` with the
       table and both meta gauge names; the helper judges the presence row by the witness
       validator and gates a count on `reporting > 0` while publishing both meta gauges
       unconditionally; server.cpp describes by looping the table and describes both meta gauges.
  L6   docs/user-manual/metrics.md has a table row per gauge and per tag.
  L7   No alert in docs/prometheus/yuzu-alerts.yml reads any gauge of the family (an EMPTY
       allowlist: each future entry would need a reason).
  L8   Vacuity: exactly six rows and six constants are found.
  L9c  `emit_spark_file_verify_tags` is called once in `emit_spark_heartbeat_tags`, inside exactly
       one `spark_emit_set_contained` wrapper (the one whose block holds the call; other closed
       sets may have their own wrappers), after the legacy per-mechanism loop.
  L9d  In the emitter the presence-row assignment is the LAST tag assignment.
  L10  Both new server headers are 7-bit ASCII and the table header is in the HELP ASCII gate's
       `help_tables` list.
  L11  spark_heartbeat.hpp has no bare `std::min(` / `std::max(` (windows.h without NOMINMAX).

Stated limits: text matching only. A rename defeats a check until the check is updated. It proves
no compile and no behaviour. L2 shows the SHAPE of the `verify_launch_failed` mapping; it does not
show that the increment ever executes (no existing test drives a nonzero value).

Each check has an in-memory mutation self-test that must produce ITS OWN diagnostic.

Scoping (#7658 PR 3): further closed sets add wrappers and helper functions to the two headers, so
every check that reads the helper header or the heartbeat header is scoped to the function or
wrapper it is about (`function_span`), never to end of file or to a whole-file count, and every
mutation anchor that sits inside a function is applied inside that function's block
(`_mutate_in_fn`), with a unique-match assertion within the block.

Usage: python3 tests/test_spark_file_verify_lexical.py
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE_CPP = ROOT / "agents" / "core" / "src" / "spark_file.cpp"
MECH_HPP = ROOT / "agents" / "core" / "src" / "spark_mechanism.hpp"
HB_HPP = ROOT / "agents" / "core" / "src" / "spark_heartbeat.hpp"
TABLE_HPP = ROOT / "server" / "core" / "src" / "spark_file_verify_fleet_tags.hpp"
HELPER_HPP = ROOT / "server" / "core" / "src" / "spark_count_set_fleet_tags.hpp"
REGISTRY_CPP = ROOT / "server" / "core" / "src" / "agent_registry.cpp"
SERVER_CPP = ROOT / "server" / "core" / "src" / "server.cpp"
METRICS_MD = ROOT / "docs" / "user-manual" / "metrics.md"
ALERTS_YML = ROOT / "docs" / "prometheus" / "yuzu-alerts.yml"
GRAFANA_ALERTS_YML = ROOT / "deploy" / "grafana" / "yuzu-alerts.yml"
ASCII_SH = ROOT / "scripts" / "ci" / "check-metrics-help-ascii.sh"
CONSTANTS = (
    "kSparkFileVerifyLaunchedTag",
    "kSparkFileVerifyUnverifiableTag",
    "kSparkFileVerifyRefusedTag",
    "kSparkFileVerifyLaunchFailedTag",
    "kSparkFilePathLostStuckTag",
    "kSparkFileVerifyStarvedTag",
)

FIELDS = (
    "verify_launched",
    "verify_unverifiable",
    "verify_refused",
    "verify_launch_failed",
    "path_lost_stuck",
    "verify_starved",
)
FORBIDDEN_IN_STATS = (
    (r"\bmu_\b", "mu_"),
    (r"\block_guard\b", "lock_guard"),
    (r"\bunique_lock\b", "unique_lock"),
    (r"\bscoped_lock\b", "scoped_lock"),
    (r"\bdebug_counters\b", "debug_counters"),
    (r"_for_test\b", "a *_for_test export"),
)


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


def stats_body(code: str):
    m = re.search(r"SparkMechanismStats\s+stats\(\)\s+const\s+override\s*\{", code)
    if not m:
        return None
    return block_after(code, m.start())


def fill_block(body: str) -> str:
    """The `SparkFileVerifyStats{ ... }` initialiser inside a stats() body ('' if absent)."""
    i = body.find("SparkFileVerifyStats{")
    return block_after(body, i) if i >= 0 else ""


def table_rows() -> list:
    """(tag, gauge) pairs of the server table, in order."""
    src = read(TABLE_HPP)
    m = re.search(r"kSparkFileVerifyRows\[\]\s*=\s*\{(.*?)\n\};", src, re.S)
    if not m:
        return []
    return re.findall(r'\{\s*"(yuzu\.spark_file_[a-z_]+)"\s*,\s*"(yuzu_fleet_agents_[a-z_]+)"', m.group(1))


def agent_constants() -> list:
    src = lexh.live_text(read(HB_HPP))
    out = []
    for name in CONSTANTS:
        m = re.search(r"\b" + name + r'\[\]\s*=\s*"([^"]+)"', src)
        out.append(m.group(1) if m else None)
    return out


def export_problems() -> list:
    out = []
    rows = table_rows()
    consts = agent_constants()
    # L8 vacuity
    if len(rows) != 6:
        out.append(f"L8: found {len(rows)} table rows, expected exactly 6")
    if any(c is None for c in consts):
        out.append(f"L8: not every one of the six tag constants was found in spark_heartbeat.hpp: {consts}")
    # L1
    if rows and [t for t, _ in rows] != consts:
        out.append(f"L1: the agent tag constants {consts} differ from the table tags "
                   f"{[t for t, _ in rows]} (set or order)")
    for tag, gauge in rows:
        if gauge != "yuzu_fleet_agents_" + tag[len("yuzu."):]:
            out.append(f"L1: gauge {gauge} does not follow the name rule for tag {tag}")

    # L5: the rollup, publisher and describe
    reg = lexh.code_only(read(REGISTRY_CPP))
    if not re.search(r"keys\[i\]\s*=\s*kSparkFileVerifyRows\[i\]\.tag", reg):
        out.append("L5: agent_registry.cpp does not build its keys from kSparkFileVerifyRows")
    if not re.search(r"tally_spark_count_rows\(\s*snap\.status_tags\s*,\s*sfv_keys\s*,\s*"
                     r"kSparkFileVerifyPresenceIndex\b", reg):
        out.append("L5: agent_registry.cpp does not read the set through tally_spark_count_rows with "
                   "the presence index")
    if not re.search(r"publish_spark_count_set\(\s*metrics\s*,\s*kSparkFileVerifyRows\s*,\s*"
                     r"kSparkFileVerifyReportingGauge\s*,\s*kSparkFileVerifyTagRejectedGauge\s*,"
                     r"\s*sfv_os\s*\)", reg):
        out.append("L5: agent_registry.cpp does not publish the table with both meta gauges")
    helper = lexh.code_only(read(HELPER_HPP))
    tal = function_span(helper, r"void\s+tally_spark_count_rows\(")
    if not tal or not re.search(r"is_presence\s*\?\s*classify_spark_witness\(", helper[tal[0]:tal[1]]):
        out.append("L5: the tally does not judge the presence row with classify_spark_witness")
    # Only the publisher's own block: later closed sets add functions after it (#7658 PR 3).
    pub = function_span(helper, r"void\s+publish_spark_count_set\(")
    body = helper[pub[0]:pub[1]] if pub else ""
    guard = body.find("if (bucket.reporting > 0)")
    meta_rep = body.find(".set(static_cast<double>(bucket.reporting))")
    meta_rej = body.find(".set(static_cast<double>(bucket.rejected))")
    count = body.find(".set(static_cast<double>(bucket.counts[i]))")
    # Order is load-bearing (up-1): counts first (gated on reporting > 0), then _rejected, then
    # _reporting LAST, so a reader never sees _reporting above 0 without that os's counts.
    if not (0 <= guard < count < meta_rej < meta_rep):
        out.append("L5: the publisher must gate each count on `bucket.reporting > 0` and set the "
                   "meta gauges unconditionally, in the order counts, _rejected, _reporting LAST")
    clr = [body.find(f"clear_gauge_family({n})") for n in ("reporting_gauge", "rejected_gauge", "r.gauge")]
    if not (0 <= clr[0] < clr[1] < clr[2] < guard):
        out.append("L5: the publisher must clear _reporting first, then _rejected, then the count "
                   "families, before any set")
    srv = lexh.code_only(read(SERVER_CPP))
    if not re.search(r"for\s*\(const auto&\s*m\s*:\s*detail::kSparkFileVerifyRows\)\s*"
                     r"metrics_\.describe\(m\.gauge,\s*m\.help,", srv):
        out.append("L5: server.cpp does not describe by looping kSparkFileVerifyRows")
    for g in ("kSparkFileVerifyReportingGauge", "kSparkFileVerifyTagRejectedGauge"):
        if not re.search(r"metrics_\.describe\(\s*detail::" + g + r"\b", srv):
            out.append(f"L5: server.cpp does not describe {g}")

    # L6: docs
    md = read(METRICS_MD)
    gauges = [g for _, g in rows] + ["yuzu_fleet_agents_spark_file_verify_reporting",
                                     "yuzu_fleet_agents_spark_file_verify_tag_rejected"]
    for g in gauges:
        if not re.search(r"^\| `" + re.escape(g) + r"\{os\}` \|", md, re.M):
            out.append(f"L6: metrics.md has no table row for gauge {g}")
    for t, _ in rows:
        if not re.search(r"^\| `" + re.escape(t) + r"` \|", md, re.M):
            out.append(f"L6: metrics.md has no table row for tag {t}")

    # L7: no alert reads the family
    for alerts in (ALERTS_YML, GRAFANA_ALERTS_YML):
        if re.search(r"yuzu_fleet_agents_spark_file_", read(alerts)):
            out.append(f"L7: a rule in {alerts.relative_to(ROOT)} reads a File verification gauge "
                       "(the allowlist is empty: add a reasoned entry here first)")

    # L9c / L9d / L11: the emitter
    hb = lexh.code_only(read(HB_HPP))
    calls = [m.start() for m in re.finditer(r"\bemit_spark_file_verify_tags\s*\(\s*tags\s*,", hb)]
    # Every wrapper's [start, end) block: other closed sets add their own wrappers (#7658 PR 3),
    # so only the wrapper that CONTAINS the File call is judged.
    wrappers = [(m.start(), m.start() + len(block_after(hb, m.start())))
                for m in re.finditer(r"spark_emit_set_contained\s*\(\s*\[&\]", hb)]
    contained = [w[0] for w in wrappers if any(w[0] < c < w[1] for c in calls)]
    loop_end = hb.find("if (ms.watch_rejected_total == 0 && ms.quarantined_total == 0")
    if loop_end < 0:
        out.append("L9c: the legacy per-mechanism loop was not found in spark_heartbeat.hpp")
    if len(calls) != 1 or len(contained) != 1:
        out.append(f"L9c: emit_spark_file_verify_tags is called {len(calls)} times inside "
                   f"{len(contained)} spark_emit_set_contained wrappers that contain it "
                   "(exactly one call, inside exactly one wrapper, expected)")
    elif not (loop_end < contained[0] < calls[0]):
        out.append("L9c: the contained File call is not after the legacy per-mechanism loop, "
                   "inside the wrapper")
    em = hb.find("void emit_spark_file_verify_tags(")
    assigns = re.findall(r"tags\[(\w+)\]\s*=", block_after(hb, em)) if em >= 0 else []
    if not assigns or assigns[-1] != "kSparkFileVerifyLaunchedTag" or \
            assigns.count("kSparkFileVerifyLaunchedTag") != 1:
        out.append(f"L9d: the presence row must be assigned once and LAST in the emitter, got {assigns}")
    if re.search(r"\bstd::(min|max)\s*\(", hb):
        out.append("L11: spark_heartbeat.hpp contains a bare std::min( or std::max( "
                   "(parenthesise: windows.h without NOMINMAX)")

    # L10: ASCII and the HELP gate's list
    for path in (TABLE_HPP, HELPER_HPP):
        bad = [c for c in read(path) if ord(c) > 127]
        if bad:
            out.append(f"L10: {path.name} holds non-ASCII characters")
    if "server/core/src/spark_file_verify_fleet_tags.hpp" not in read(ASCII_SH):
        out.append("L10: the table header is not in check-metrics-help-ascii.sh's help_tables list")
    return out


def problems() -> list:
    out = export_problems()
    code = lexh.code_only(read(FILE_CPP))

    # ---- L2 / L3: the stats() fill ---------------------------------------------------------
    body = stats_body(code)
    if body is None:
        out.append("L2: no `SparkMechanismStats stats() const override` found in spark_file.cpp "
                   "(vacuity: the check found nothing to pin)")
        body = ""
    fill = fill_block(body)
    pairs = re.findall(r"\.(\w+?)_total\s*=\s*(\w+?)_\.load\(", fill)
    names = [a for a, _ in pairs]
    if sorted(names) != sorted(FIELDS):
        out.append(f"L2: stats() fills {sorted(names)} but the set is {sorted(FIELDS)}")
    for field, atomic in pairs:
        if field != atomic:
            out.append(f"L2: stats() fills `{field}_total` from `{atomic}_` (a swapped or "
                       "misnamed mapping)")
    if not re.search(r"if\s*\(\s*file_engaged_\.load\(", body):
        out.append("L2: the file_verify fill is not guarded by `file_engaged_.load(`")
    elif body.find("file_engaged_.load(") > body.find("SparkFileVerifyStats{"):
        out.append("L2: the `file_engaged_.load(` guard does not come before the fill")
    if not re.search(r"\.file_verify\s*=\s*\w+", body):
        out.append("L2: the returned SparkMechanismStats does not carry `.file_verify`")
    for rx, label in FORBIDDEN_IN_STATS:
        if re.search(rx, body):
            out.append(f"L3: the File stats() body contains {label}: it must stay lock-free "
                       "(SparkEngine::stats_by_type() holds the engine mu_ across this call)")

    # ---- L4: launch-class counting ---------------------------------------------------------
    if not re.search(r"\(\s*pl\.sentinel\s*\?\s*sentinel_verify_launched_\s*:\s*verify_launched_\s*\)"
                     r"\s*\.fetch_add\(", code):
        out.append("L4: the reconcile counter line does not count by `pl.sentinel`")
    if re.search(r"verify_is_sentinel\s*\?", code):
        out.append("L4: a counter expression still reads `verify_is_sentinel` through the watch")
    if not re.search(r"probe_launches\.push_back\(\{[^;]*?std::nullopt,\s*true,\s*false,"
                     r"\s*for_sentinel_debt\s*\}\)", code):
        out.append("L4: the verification staging push does not pass `for_sentinel_debt` as the "
                   "`sentinel` member")
    if not re.search(r"bool\s+sentinel\s*\{\s*false\s*\}\s*;", code):
        out.append("L4: FilePassWork::ProbeLaunch has no `bool sentinel{false};` member")

    # ---- L9a / L9b: the latch ---------------------------------------------------------------
    stores = re.findall(r"file_engaged_\s*\.\s*store\s*\(\s*true\b", code)
    if len(stores) != 1:
        out.append(f"L9a: `file_engaged_.store(true` appears {len(stores)} times (exactly one "
                   "expected)")
    if not re.search(r"\}\s*\}\s*file_engaged_\s*\.\s*store\s*\(\s*true\s*,\s*"
                     r"std::memory_order_relaxed\s*\)\s*;\s*if\s*\(\s*!fresh\s*\)\s*\{", code):
        out.append("L9a: the latch store is not directly after the registration block and "
                   "before `if (!fresh) {`")
    if re.search(r"file_engaged_\s*\.\s*store\s*\(\s*false\b", code) or \
            re.search(r"file_engaged_\s*\.\s*exchange\s*\(", code) or \
            re.search(r"\bfile_engaged_\s*=[^=]", code):
        out.append("L9b: `file_engaged_` is reset or reassigned somewhere (it must never be "
                   "cleared: not by the last unwatch, not by stop())")

    # ---- the struct (spark_mechanism.hpp) ---------------------------------------------------
    hpp = lexh.code_only(read(MECH_HPP))
    m = re.search(r"struct\s+SparkFileVerifyStats\s*\{", hpp)
    if not m:
        out.append("L2: spark_mechanism.hpp has no `struct SparkFileVerifyStats`")
    else:
        fields = re.findall(r"std::uint64_t\s+(\w+)_total\s*\{", block_after(hpp, m.start()))
        if fields != list(FIELDS):
            out.append(f"L2: SparkFileVerifyStats fields are {fields}, expected {list(FIELDS)} "
                       "in that order (a CLOSED set: never add, remove or reorder)")
    if not re.search(r"std::optional<SparkFileVerifyStats>\s+file_verify\s*\{\s*\}\s*;", hpp):
        out.append("L2: SparkMechanismStats has no `std::optional<SparkFileVerifyStats> "
                   "file_verify{};` member")
    return out


class SparkFileVerifyLexical(unittest.TestCase):
    def _problems_with(self, transforms):
        """problems() with each path in `transforms` read through its function."""
        global read
        real_read = read
        try:
            read = lambda p: transforms[p](real_read(p)) if p in transforms else real_read(p)  # noqa: E731
            return problems()
        finally:
            read = real_read

    def _mutate(self, old, new, path=FILE_CPP, count=1):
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

    def _expect(self, transforms, tag, needle=""):
        found = self._problems_with(transforms)
        self.assertTrue(any(p.startswith(tag) and needle in p for p in found),
                        f"expected a {tag} problem containing {needle!r}, got {found}")

    def test_no_drift(self):
        found = problems()
        self.assertEqual(found, [], "\n" + "\n".join(f"  - {p}" for p in found))

    # vacuity: the anchors the checks depend on exist, so a clean run is not an empty one.
    def test_the_checks_found_what_they_pin(self):
        code = lexh.code_only(read(FILE_CPP))
        body = stats_body(code)
        self.assertIsNotNone(body)
        self.assertEqual(len(re.findall(r"\.(\w+?)_total\s*=\s*(\w+?)_\.load\(",
                                        fill_block(body))), len(FIELDS))
        self.assertEqual(len(re.findall(r"file_engaged_\s*\.\s*store\s*\(\s*true\b", code)), 1)

    # Mutation 1: the latch store moved BEFORE the registration block.
    def test_mutation_latch_store_moved_before_the_registration_block(self):
        def f(s):
            store = "        file_engaged_.store(true, std::memory_order_relaxed);\n"
            self.assertEqual(s.count(store), 1)
            s = s.replace(store, "", 1)
            anchor = "        const bool fresh = !slot;\n"
            self.assertEqual(s.count(anchor), 1)
            return s.replace(anchor, anchor + store, 1)
        self._expect({FILE_CPP: f}, "L9a", "directly after the registration block")

    # Mutation 2: the file_engaged_ guard removed from the fill.
    def test_mutation_engagement_guard_removed_from_the_fill(self):
        self._expect(self._mutate("if (file_engaged_.load(std::memory_order_relaxed)) {",
                                  "if (true) {"), "L2", "not guarded")

    # Mutation 3: a latch reset added (as in stop()).
    def test_mutation_latch_reset_added(self):
        self._expect(self._mutate("        stop_.store(true, std::memory_order_release);\n",
                                  "        stop_.store(true, std::memory_order_release);\n"
                                  "        file_engaged_.store(false, std::memory_order_relaxed);\n"),
                     "L9b")

    # Mutation 4: two field mappings swapped in the fill.
    def test_mutation_two_field_mappings_swapped(self):
        def f(s):
            a = "verify_refused_total = verify_refused_.load("
            b = "verify_launch_failed_total = verify_launch_failed_.load("
            self.assertEqual(s.count(a), 1)
            self.assertEqual(s.count(b), 1)
            return s.replace(a, "verify_refused_total = verify_launch_failed_.load(", 1) \
                    .replace(b, "verify_launch_failed_total = verify_refused_.load(", 1)
        self._expect({FILE_CPP: f}, "L2", "swapped or misnamed")

    # Mutation 7: a lock added to stats().
    def test_mutation_a_lock_added_to_stats(self):
        self._expect(self._mutate("        const bool boot = boot_inert_.load(std::memory_order_acquire);\n"
                                  "        const bool degraded = degraded_.load(std::memory_order_acquire);\n"
                                  "        const bool stalled = pulse_.stalled(",
                                  "        std::lock_guard lk(mu_);\n"
                                  "        const bool boot = boot_inert_.load(std::memory_order_acquire);\n"
                                  "        const bool degraded = degraded_.load(std::memory_order_acquire);\n"
                                  "        const bool stalled = pulse_.stalled("), "L3", "lock_guard")

    def test_mutation_debug_counters_called_from_stats(self):
        self._expect(self._mutate("        std::optional<SparkFileVerifyStats> fv;\n",
                                  "        std::optional<SparkFileVerifyStats> fv;\n"
                                  "        (void)debug_counters();\n"), "L3", "debug_counters")

    # Mutation 8: pl.sentinel reverted to the watch's flag.
    def test_mutation_pl_sentinel_reverted_to_the_watch_flag(self):
        self._expect(self._mutate("(pl.sentinel ? sentinel_verify_launched_ : verify_launched_)",
                                  "(current && vw->verify_is_sentinel ? sentinel_verify_launched_ "
                                  ": verify_launched_)"), "L4", "pl.sentinel")

    def test_mutation_staging_push_drops_the_recorded_class(self):
        self._expect(self._mutate("/*sentinel=*/for_sentinel_debt});", "/*sentinel=*/false});"),
                     "L4", "for_sentinel_debt")

    def test_mutation_a_second_latch_store_added(self):
        self._expect(self._mutate("        stop_.store(true, std::memory_order_release);\n",
                                  "        stop_.store(true, std::memory_order_release);\n"
                                  "        file_engaged_.store(true, std::memory_order_relaxed);\n"),
                     "L9a", "2 times")

    # ---- export side ----
    def test_export_vacuity_finds_six_rows_and_constants(self):
        self.assertEqual(len(table_rows()), 6)
        self.assertEqual(agent_constants(), [t for t, _ in table_rows()])

    def test_mutation_constant_renamed_on_one_side_only(self):
        self._expect(self._mutate('"yuzu.spark_file_verify_refused"', '"yuzu.spark_file_verify_refusedX"',
                                  path=HB_HPP), "L1")

    def test_mutation_tags_reordered_in_the_table(self):
        def f(s):
            a = '{"yuzu.spark_file_verify_refused",'
            b = '{"yuzu.spark_file_verify_launch_failed",'
            self.assertEqual(s.count(a), 1)
            self.assertEqual(s.count(b), 1)
            return s.replace(a, "@@", 1).replace(b, a, 1).replace("@@", b, 1)
        self._expect({TABLE_HPP: f}, "L1")

    def test_mutation_containment_removed_from_the_call(self):
        # The anchor runs through the File lookup: other closed sets' wrappers begin with the same
        # `spark_emit_set_contained([&] {\n        if (const auto it` text.
        self._expect(self._mutate("spark_emit_set_contained([&] {\n        if (const auto it = "
                                  "by_type.find(SparkType::File)",
                                  "([&] {\n        if (const auto it = by_type.find(SparkType::File)",
                                  path=HB_HPP), "L9c")

    def test_mutation_file_call_moved_before_the_legacy_loop(self):
        def f(s):
            blk = ("    spark_emit_set_contained([&] {\n        if (const auto it = by_type.find"
                   "(SparkType::File); it != by_type.end())\n            emit_spark_file_verify_tags"
                   "(tags, it->second.file_verify);\n    });\n")
            self.assertEqual(s.count(blk), 1)
            s = s.replace(blk, "", 1)
            anchor = ("    for (const auto& [type, ms] : by_type) {\n"
                      "        if (ms.watch_rejected_total == 0")
            self.assertEqual(s.count(anchor), 1)
            return s.replace(anchor, blk + anchor, 1)
        self._expect({HB_HPP: f}, "L9c", "after the legacy")

    def test_mutation_presence_row_no_longer_last(self):
        def f(s):
            last = "    tags[kSparkFileVerifyLaunchedTag] = std::move(launched); // row 0, last\n"
            self.assertEqual(s.count(last), 1)
            s = s.replace(last, "", 1)
            first = "    tags[kSparkFileVerifyUnverifiableTag] = std::move(unverifiable);\n"
            return s.replace(first, last + first, 1)
        self._expect({HB_HPP: f}, "L9d")

    def test_mutation_count_publication_guard_loosened(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+publish_spark_count_set\(",
            lambda b: self._swap(b, "if (bucket.reporting > 0)", "if (bucket.reporting >= 0)")),
            "L5", "gate each count")

    def test_mutation_count_publication_guard_removed(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+publish_spark_count_set\(",
            lambda b: self._swap(b, "        if (bucket.reporting > 0)\n            for", "        for")),
            "L5", "gate each count")

    def test_mutation_reporting_set_before_the_counts(self):
        def edit(b):
            blk = ("        metrics.gauge(reporting_gauge, {{kSparkCountLabelOs, os}}) // LAST: "
                   "see the note above\n            .set(static_cast<double>(bucket.reporting));\n")
            b = self._swap(b, blk, "")
            anchor = "        if (bucket.reporting > 0)\n            for (std::size_t i = 0; i < N"
            return self._swap(b, anchor, blk + anchor)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_set\(", edit), "L5", "LAST")

    def test_mutation_reporting_cleared_after_the_counts(self):
        def edit(blk):
            a = "    metrics.clear_gauge_family(reporting_gauge);\n"
            blk = self._swap(blk, a, "")
            b = "    for (const auto& r : rows)\n        metrics.clear_gauge_family(r.gauge);\n"
            return self._swap(blk, b, b + a)
        self._expect(self._mutate_in_fn(HELPER_HPP, r"void\s+publish_spark_count_set\(", edit), "L5", "clear _reporting first")

    def test_mutation_presence_row_judged_by_the_count_classifier(self):
        self._expect(self._mutate_in_fn(
            HELPER_HPP, r"void\s+tally_spark_count_rows\(",
            lambda b: self._swap(b, "is_presence ? classify_spark_witness(it->second)\n"
                                    "                                         : classify_spark_count(it->second).verdict",
                                 "classify_spark_count(it->second).verdict")),
            "L5", "witness")

    def test_mutation_describe_loop_replaced_by_a_hand_list(self):
        self._expect(self._mutate("for (const auto& m : detail::kSparkFileVerifyRows)\n"
                                  "            metrics_.describe(m.gauge, m.help, \"gauge\");",
                                  "metrics_.describe(\"x\", \"y\", \"gauge\");", path=SERVER_CPP),
                     "L5", "looping")

    def test_mutation_a_metrics_row_is_missing(self):
        self._expect(self._mutate("| `yuzu_fleet_agents_spark_file_verify_starved{os}` |",
                                  "| `gone{os}` |", path=METRICS_MD), "L6")

    def test_mutation_an_alert_reads_a_gauge(self):
        self._expect({ALERTS_YML: lambda s: s + "\n      - alert: X\n        expr: "
                      "yuzu_fleet_agents_spark_file_verify_refused{os=\"windows\"} > 0\n"}, "L7")

    def test_mutation_an_alert_in_the_deploy_copy_reads_a_gauge(self):
        self._expect({GRAFANA_ALERTS_YML: lambda s: s + "\n      - alert: X\n        expr: "
                      "yuzu_fleet_agents_spark_file_verify_refused{os=\"windows\"} > 0\n"},
                     "L7", "deploy/grafana")

    def test_mutation_table_header_dropped_from_the_help_gate(self):
        self._expect(self._mutate('        "server/core/src/spark_file_verify_fleet_tags.hpp",\n', "",
                                  path=ASCII_SH), "L10", "help_tables")

    def test_mutation_non_ascii_in_the_table(self):
        self._expect({TABLE_HPP: lambda s: s + "\n// caf\u00e9\n"}, "L10", "non-ASCII")

    def test_mutation_bare_std_min_in_the_emitter(self):
        self._expect(self._mutate_in_fn(
            HB_HPP, r"void\s+emit_spark_file_verify_tags\(",
            lambda b: self._swap(b, "(std::min)(v, kSparkVerifyWireCeiling)",
                                 "std::min(v, kSparkVerifyWireCeiling)")), "L11")

    def test_mutation_a_field_is_added_to_the_struct(self):
        self._expect(self._mutate_in_fn(
            MECH_HPP, r"struct\s+SparkFileVerifyStats\s*\{",
            lambda b: self._swap(b, "    std::uint64_t verify_starved_total{0};\n",
                                 "    std::uint64_t verify_starved_total{0};\n"
                                 "    std::uint64_t extra_total{0};\n")),
            "L2", "CLOSED set")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
