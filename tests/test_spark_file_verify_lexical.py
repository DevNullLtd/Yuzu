#!/usr/bin/env python3
"""#7658 drift guard for the File mechanism's verification stats surface.

The File mechanism (agents/core/src/spark_file.cpp, Windows-only) surfaces six cumulative
directory-identity verification values on `SparkMechanismStats::file_verify`
(`SparkFileVerifyStats`, agents/core/src/spark_mechanism.hpp). This gate pins the File
mechanism's `stats()` fill, its engagement latch and its launch-class counting; it says nothing
about any wire or server surface.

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

Stated limits: text matching only. A rename defeats a check until the check is updated. It proves
no compile and no behaviour. L2 shows the SHAPE of the `verify_launch_failed` mapping; it does not
show that the increment ever executes (no existing test drives a nonzero value).

Each check has an in-memory mutation self-test that must produce ITS OWN diagnostic.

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


def stats_body(code: str):
    m = re.search(r"SparkMechanismStats\s+stats\(\)\s+const\s+override\s*\{", code)
    if not m:
        return None
    return block_after(code, m.start())


def fill_block(body: str) -> str:
    """The `SparkFileVerifyStats{ ... }` initialiser inside a stats() body ('' if absent)."""
    i = body.find("SparkFileVerifyStats{")
    return block_after(body, i) if i >= 0 else ""


def problems() -> list:
    out = []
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

    def test_mutation_a_field_is_added_to_the_struct(self):
        self._expect(self._mutate("    std::uint64_t verify_starved_total{0};\n",
                                  "    std::uint64_t verify_starved_total{0};\n"
                                  "    std::uint64_t extra_total{0};\n", path=MECH_HPP),
                     "L2", "CLOSED set")


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
