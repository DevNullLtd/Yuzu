#!/usr/bin/env python3
"""Static lexical gate over agents/core/src/agent.cpp: the clock-offset heartbeat wiring
(ADR-0076, `clock_offset.hpp`).

The estimator, the jump detector and the sample arithmetic have unit cases
(tests/unit/test_clock_offset.cpp), but nothing exercises the heartbeat loop (no seam in
agent.cpp, #1492). This gate pins the wiring those cases cannot see:

1. `--clock-offset-disable` guards both blocks: the tag build (`if (!cfg_.clock_offset_disable)
   try {`) and the sample (`if (status.ok() && !cfg_.clock_offset_disable) try {`), and the flag is
   read nowhere else except the one startup log line.
2. A detected step flushes the window (`hb_clock_estimator.flush();` directly in the branch of
   `hb_clock_jumps.observe(...)`), only a step passing `clockoff::is_reported_jump` is counted, and
   the observe (with its flush) comes before the one `hb_clock_estimator.estimate(` call, so samples
   of the old clock are never reported.
3. The estimator and the detector are declared once, before the heartbeat RPC (inside the heartbeat
   lambda, so a reconnect starts them empty), the estimator with the interval-scaled age limit
   (`clockoff::max_sample_age_ms(`), and the jump count and last size are class members declared
   after it (so they survive a reconnect).
4. The send time and both round-trip clocks are read immediately before the RPC, in this order:
   wall, sleep-inclusive, steady, then `hb_stub->Heartbeat(`. Reusing `sent_at` (stamped before the
   tags are built) would bias the offset; dropping the sleep-inclusive read would let a sleep during
   the call through.
5. The sample is made only under the `status.ok()` guard, and is passed the sleep-inclusive round
   trip.
6. Each of the four tag constants is written exactly once.

`//` comments are stripped and whitespace is collapsed before matching, so line wrapping and comment
text cannot satisfy or break the check. Lexical only: code disabled by `#if 0` or wrapped in
`/* */` still matches. The self-test applies one in-memory mutation per assertion and requires
each to go red.

Usage: python3 tests/test_clock_offset_heartbeat_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

AGENT_CPP = Path(__file__).resolve().parent.parent / "agents" / "core" / "src" / "agent.cpp"
TAG = "test_clock_offset_heartbeat_wiring_lexical"

TAG_GUARD = r"if \( ?! ?cfg_\.clock_offset_disable ?\) try \{"
STARTUP_LOG = r"if \( ?cfg_\.clock_offset_disable ?\) spdlog::info\("
COUNTED = (r"if \( ?clockoff::is_reported_jump\(\*step\) ?\) \{ "
           r"clock_jumps_\.fetch_add\(1, std::memory_order_relaxed\);")
SAMPLE_GUARD = r"if \( ?status\.ok\(\) && ! ?cfg_\.clock_offset_disable ?\) try \{"
FLUSH = r"hb_clock_jumps\.observe\([^;{}]*\)\) \{ hb_clock_estimator\.flush\(\);"
T1_ORDER = (r"const auto hb_t1_wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>\( ?"
            r"std::chrono::system_clock::now\(\)\.time_since_epoch\(\) ?\) ?\.count\(\); "
            r"const auto hb_t1_incl = clockoff::suspend_inclusive_now_ms\(\); "
            r"const auto hb_t1_steady = std::chrono::steady_clock::now\(\); "
            r"auto status = hb_stub->Heartbeat\(")
SAMPLE = (SAMPLE_GUARD + r" const auto mono = clockoff::suspend_inclusive_now_ms\(\); "
          r"if \( ?hb_t1_incl && mono ?\) \{ if \( ?const auto sample = clockoff::make_sample\( ?"
          r"static_cast<std::int64_t>\(hb_t1_wall_ms\), "
          r"static_cast<std::int64_t>\(hb_rtt_ms\), \*mono - \*hb_t1_incl,")
ESTIMATOR_DECL = "clockoff::ClockOffsetEstimator hb_clock_estimator{ clockoff::max_sample_age_ms("
DETECTOR_DECL = "clockoff::ClockJumpDetector hb_clock_jumps;"
MEMBERS = ("std::atomic<std::uint64_t> clock_jumps_{0};",
           "std::atomic<std::int64_t> clock_last_jump_ms_{0};")
TAG_CONSTANTS = ("kClockTagOffsetMs", "kClockTagUncertMs", "kClockTagJumps", "kClockTagLastJumpMs")


def normalise(src):
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def problems(src):
    """[] when agent.cpp's clock-offset wiring holds every invariant in the module docstring."""
    t = normalise(src)
    out = []
    if (len(re.findall(TAG_GUARD, t)) != 1 or len(re.findall(SAMPLE_GUARD, t)) != 1
            or len(re.findall(STARTUP_LOG, t)) != 1 or t.count("clock_offset_disable") != 3):
        out.append("both clock-offset blocks must be guarded by cfg_.clock_offset_disable, and the "
                   "flag read nowhere else but the startup log (1)")
    if len(re.findall(FLUSH, t)) != 1 or t.count("hb_clock_estimator.flush();") != 1:
        out.append("a detected step must flush the window directly in the observe() branch (2)")
    if len(re.findall(COUNTED, t)) != 1 or t.count("clock_jumps_.fetch_add(") != 1:
        out.append("a jump must be counted once, only under clockoff::is_reported_jump (2)")
    observe = t.find("hb_clock_jumps.observe(")
    if (t.count("hb_clock_estimator.estimate(") != 1
            or not 0 <= observe < t.find("hb_clock_estimator.estimate(")):
        out.append("the step check (and its flush) must come before the one estimate() call (2)")
    rpc = t.find("hb_stub->Heartbeat(")
    for decl in (ESTIMATOR_DECL, DETECTOR_DECL):
        if t.count(decl) != 1 or rpc < 0 or t.find(decl) > rpc:
            out.append(f"`{decl}` must be declared once, inside the heartbeat lambda before the "
                       "RPC (3)")
    for member in MEMBERS:
        if t.count(member) != 1 or t.find(member) < rpc:
            out.append(f"`{member}` must be a class member declared once, after the heartbeat "
                       "loop (3)")
    if len(re.findall(T1_ORDER, t)) != 1:
        out.append("the wall, sleep-inclusive and steady send times must be read immediately "
                   "before hb_stub->Heartbeat(, in that order (4)")
    if len(re.findall(SAMPLE, t)) != 1 or t.count("clockoff::make_sample(") != 1:
        out.append("the sample must be made once, under the status.ok() guard, with the "
                   "sleep-inclusive round trip (5)")
    for name in TAG_CONSTANTS:
        if len(re.findall(r"tags\[clockoff::" + name + r"\] =", t)) != 1:
            out.append(f"tags[clockoff::{name}] must be written exactly once (6)")
    return out


class ClockOffsetWiringLexical(unittest.TestCase):
    def setUp(self):
        self.raw = AGENT_CPP.read_text(encoding="utf-8")

    def test_source_is_clean(self):
        p = problems(self.raw)
        for m in p:
            print(f"\n::error::{TAG}: {m} (if the heartbeat block was legitimately restructured, "
                  "update this gate)", file=sys.stderr)
        self.assertEqual(p, [])

    def mutation_is_caught(self, pattern, replacement, count=1):
        mutated, n = re.subn(pattern, replacement, self.raw, count=count)
        self.assertGreaterEqual(n, 1, "mutation changed nothing (stale pattern)")
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_tag_guard_dropped(self):  # (1)
        self.mutation_is_caught(r"if \(!cfg_\.clock_offset_disable\) try \{", "try {")

    def test_sample_guard_dropped(self):  # (1)
        self.mutation_is_caught(r"status\.ok\(\) && !cfg_\.clock_offset_disable", "status.ok()")

    def test_flush_dropped(self):  # (2)
        self.mutation_is_caught(r"hb_clock_estimator\.flush\(\);", "")

    def test_every_step_counted(self):  # (2)
        self.mutation_is_caught(r"clockoff::is_reported_jump\(\*step\)", "true")

    def test_estimate_before_observe(self):  # (2)
        est = "if (const auto est = hb_clock_estimator.estimate(*mono)) {"
        obs = "if (const auto step = hb_clock_jumps.observe("
        self.assertEqual(self.raw.count(est), 1)
        mutated = self.raw.replace(est, "if (const auto est = std::optional<int>{}) {", 1)
        mutated = mutated.replace(obs, "(void)hb_clock_estimator.estimate(*mono);\n" + obs, 1)
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_startup_log_dropped(self):  # (1)
        self.mutation_is_caught(r"if \(cfg_\.clock_offset_disable\)\s*spdlog::info\(", "if (false) spdlog::info(")

    def test_fixed_age_limit(self):  # (3)
        self.mutation_is_caught(r"hb_clock_estimator\{\s*clockoff::max_sample_age_ms\(",
                                "hb_clock_estimator{ (")

    def test_estimator_made_a_member(self):  # (3)
        mutated = self.raw.replace(ESTIMATOR_DECL, "", 1) + "\n" + ESTIMATOR_DECL + "\n"
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_jump_count_made_lambda_local(self):  # (3)
        decl = "clockoff::ClockJumpDetector hb_clock_jumps;"
        mutated = self.raw.replace(MEMBERS[0], "", 1).replace(decl, decl + " " + MEMBERS[0], 1)
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_sleep_inclusive_send_read_dropped(self):  # (4)
        self.mutation_is_caught(r"const auto hb_t1_incl = clockoff::suspend_inclusive_now_ms\(\);",
                                "")

    def test_sample_without_ok_guard(self):  # (5)
        self.mutation_is_caught(r"if \(status\.ok\(\) && ", "if (true && ")

    def test_sample_without_inclusive_rtt(self):  # (5)
        self.mutation_is_caught(r"\*mono - \*hb_t1_incl,", "static_cast<std::int64_t>(hb_rtt_ms),")

    def test_tag_written_twice(self):  # (6)
        self.mutation_is_caught(r"(tags\[clockoff::kClockTagJumps\] = std::to_string\(n\);)",
                                r"\1 \1")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
