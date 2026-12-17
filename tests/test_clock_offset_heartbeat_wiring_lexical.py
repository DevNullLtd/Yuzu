#!/usr/bin/env python3
"""Static lexical gate over agents/core/src/agent.cpp: the clock-offset heartbeat wiring
(ADR-0076, `clock_offset.hpp`).

The estimator, the jump detector and the sample arithmetic have unit cases
(tests/unit/test_clock_offset.cpp), but nothing exercises the heartbeat loop (no seam in
agent.cpp, #1492). This gate pins the wiring those cases cannot see:

1. `--clock-offset-disable` guards all three clock-offset sites: the tag build
   (`if (!cfg_.clock_offset_disable) try {`), the step check before the RPC and the sample
   (`if (status.ok() && !cfg_.clock_offset_disable) try {`), and the flag is read nowhere else
   except the one startup log line.
2. The step helper `hb_clock_step` flushes the window on any step the detector reports, counts
   only a step passing `clockoff::is_reported_jump`, and is called exactly three times: in the tag
   build before the one `hb_clock_estimator.estimate(` call, just before the RPC, and just after
   it, where a step drops the sample. Two opposite steps around one call would otherwise cancel
   across the interval and leave a sample of a different clock in the window.
3. The estimator and the detector are declared once, before the heartbeat RPC (inside the heartbeat
   lambda, so a reconnect starts them empty), the detector with the platform's drift allowance
   (`clockoff::kSuspendInclusiveClockDrifts`: Windows only, since an allowance on Linux and macOS
   would hide real steps), the estimator with the age limit scaled by the
   configured interval (`clockoff::max_sample_age_ms(cfg_.heartbeat_interval)`, not a constant),
   and the jump count and last size are class members declared after it (so they survive a
   reconnect).
4. Just before the RPC, in this order: the step check on its own fresh (wall, sleep-inclusive)
   pair (it may log, so it runs before the exchange is timed), then the send time on the
   sleep-inclusive, steady and wall clocks, then `hb_stub->Heartbeat(`. Both round-trip brackets
   start before the wall read, so a suspend between the reads is inside the brackets (hidden sleep)
   rather than between a pre-sleep wall reading and a post-sleep reply. Reusing `sent_at` (stamped
   before the tags are built) would bias the offset; dropping the sleep-inclusive read would let a
   sleep during the call through.
5. The sample is made only under the `status.ok()` guard, only when the step check after the call
   saw no step, and is passed the sleep-inclusive round trip.
6. Each of the four tag constants is written exactly once, and the tag block's catch erases all
   four (inside its own try) before warning, so a throw between two writes never sends an offset
   without its uncertainty.
7. When the step check just before the RPC sees a step, it erases the offset pair (offset first)
   from the request's tags: those values came from the window the step just flushed, and would
   otherwise go out on this one heartbeat.

The flag count in (1) is exact on purpose: a new read of `clock_offset_disable` (a fifth
occurrence) is either a fourth guarded site that must also be pinned here, or a mistake.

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
COUNTED = (r"const bool jump = clockoff::is_reported_jump\(\*step\); if \( ?jump ?\) \{ "
           r"clock_jumps_\.fetch_add\(1, std::memory_order_relaxed\);")
SAMPLE_GUARD = r"if \( ?status\.ok\(\) && ! ?cfg_\.clock_offset_disable ?\) try \{"
FLUSH = (r"const auto step = hb_clock_jumps\.observe\(wall_ms, mono_ms\); "
         r"if \( ?! ?step ?\) return false; hb_clock_estimator\.flush\(\);")
TAG_STEP = "(void)hb_clock_step(static_cast<std::int64_t>(wall_ms), *mono);"
POST_STEP = "!hb_clock_step(static_cast<std::int64_t>(wall_after), *mono)"
T1_ORDER = (r"if \( ?! ?cfg_\.clock_offset_disable ?\) \{ const auto pre_wall_ms = "
            r"std::chrono::duration_cast<std::chrono::milliseconds>\( ?"
            r"std::chrono::system_clock::now\(\)\.time_since_epoch\(\) ?\) ?\.count\(\); "
            r"if \( ?const auto pre_incl = clockoff::suspend_inclusive_now_ms\(\); ?pre_incl && "
            r"hb_clock_step\( ?static_cast<std::int64_t>\(pre_wall_ms\), \*pre_incl\) ?\) \{ "
            r"try \{ tags\.erase\(clockoff::kClockTagOffsetMs\); "
            r"tags\.erase\(clockoff::kClockTagUncertMs\); \} catch \(\.\.\.\) \{ "
            r"hb_clock_contain\( ?0, (?:\"[^\"]*\" ?)+\); \} \} \} "
            r"const auto hb_t1_incl = clockoff::suspend_inclusive_now_ms\(\); "
            r"const auto hb_t1_steady = std::chrono::steady_clock::now\(\); "
            r"const auto hb_t1_wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>\( ?"
            r"std::chrono::system_clock::now\(\)\.time_since_epoch\(\) ?\) ?\.count\(\); "
            r"auto status = hb_stub->Heartbeat\(")
SAMPLE = (SAMPLE_GUARD + r" const auto mono = clockoff::suspend_inclusive_now_ms\(\); "
          r"const auto wall_after = std::chrono::duration_cast<std::chrono::milliseconds>\( ?"
          r"std::chrono::system_clock::now\(\)\.time_since_epoch\(\) ?\) ?\.count\(\); "
          r"if \( ?hb_t1_incl && mono && !hb_clock_step\( ?static_cast<std::int64_t>\(wall_after\), "
          r"\*mono\) ?\) \{ if \( ?const auto sample = clockoff::make_sample\( ?"
          r"static_cast<std::int64_t>\(hb_t1_wall_ms\), "
          r"static_cast<std::int64_t>\(hb_rtt_ms\), \*mono - \*hb_t1_incl,")
ESTIMATOR_DECL = ("clockoff::ClockOffsetEstimator hb_clock_estimator{ "
                  "clockoff::max_sample_age_ms(cfg_.heartbeat_interval)};")
CATCH_ERASE = (r"catch \(\.\.\.\) \{ try \{ tags\.erase\(clockoff::kClockTagOffsetMs\); "
               r"tags\.erase\(clockoff::kClockTagUncertMs\); tags\.erase\(clockoff::kClockTagJumps\); "
               r"tags\.erase\(clockoff::kClockTagLastJumpMs\); \} catch \(\.\.\.\) \{ ?\} "
               r"hb_clock_contain\(0,")
DETECTOR_DECL = "clockoff::ClockJumpDetector hb_clock_jumps{ clockoff::kSuspendInclusiveClockDrifts};"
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
            or len(re.findall(STARTUP_LOG, t)) != 1 or t.count("clock_offset_disable") != 4):
        out.append("all three clock-offset sites must be guarded by cfg_.clock_offset_disable, and "
                   "the flag read nowhere else but the startup log (1)")
    if (len(re.findall(FLUSH, t)) != 1 or t.count("hb_clock_estimator.flush();") != 1
            or t.count("hb_clock_jumps.observe(") != 1):
        out.append("the step helper must flush the window on every step it sees (2)")
    if len(re.findall(COUNTED, t)) != 1 or t.count("clock_jumps_.fetch_add(") != 1:
        out.append("a jump must be counted once, only under clockoff::is_reported_jump (2)")
    if (t.count("hb_clock_step(") != 3 or t.count(TAG_STEP) != 1 or t.count(POST_STEP) != 1
            or t.count("hb_clock_estimator.estimate(") != 1
            or not 0 <= t.find(TAG_STEP) < t.find("hb_clock_estimator.estimate(")):
        out.append("hb_clock_step must run at the tag build before the one estimate() call, "
                   "before the RPC and after it (2)")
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
        out.append("the pre-call step check (erasing the offset pair on a step), then the "
                   "sleep-inclusive, steady and wall send times, must come immediately before "
                   "hb_stub->Heartbeat(, in that order (4), (7)")
    if len(re.findall(SAMPLE, t)) != 1 or t.count("clockoff::make_sample(") != 1:
        out.append("the sample must be made once, under the status.ok() guard, with the "
                   "sleep-inclusive round trip (5)")
    for name in TAG_CONSTANTS:
        if len(re.findall(r"tags\[clockoff::" + name + r"\] =", t)) != 1:
            out.append(f"tags[clockoff::{name}] must be written exactly once (6)")
    if len(re.findall(CATCH_ERASE, t)) != 1:
        out.append("the tag block's catch must erase all four clock tags before warning (6)")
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
        obs = TAG_STEP
        self.assertEqual(self.raw.count(est), 1)
        mutated = self.raw.replace(est, "if (const auto est = std::optional<int>{}) {", 1)
        mutated = mutated.replace(obs, "(void)hb_clock_estimator.estimate(*mono);\n" + obs, 1)
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_startup_log_dropped(self):  # (1)
        self.mutation_is_caught(r"if \(cfg_\.clock_offset_disable\)\s*spdlog::info\(", "if (false) spdlog::info(")

    def test_drift_allowance_everywhere(self):  # (3)
        self.mutation_is_caught(r"hb_clock_jumps\{\s*clockoff::kSuspendInclusiveClockDrifts\}",
                                "hb_clock_jumps{true}")

    def test_fixed_age_limit(self):  # (3)
        self.mutation_is_caught(r"max_sample_age_ms\(cfg_\.heartbeat_interval\)",
                                "max_sample_age_ms(std::chrono::seconds{30})")

    def test_estimator_made_a_member(self):  # (3)
        mutated = self.raw.replace(ESTIMATOR_DECL, "", 1) + "\n" + ESTIMATOR_DECL + "\n"
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_jump_count_made_lambda_local(self):  # (3)
        decl = "clockoff::ClockJumpDetector hb_clock_jumps{"
        self.assertEqual(self.raw.count(decl), 1)
        mutated = self.raw.replace(MEMBERS[0], "", 1).replace(decl, MEMBERS[0] + " " + decl, 1)
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_pre_rpc_step_check_dropped(self):  # (2), (4)
        self.mutation_is_caught(r"pre_incl &&\s*hb_clock_step\(static_cast<std::int64_t>\(pre_wall_ms\),"
                                r"\s*\*pre_incl\)", "pre_incl")

    def test_pre_rpc_step_keeps_stale_pair(self):  # (7)
        self.mutation_is_caught(r"tags\.erase\(clockoff::kClockTagOffsetMs\);\s*"
                                r"tags\.erase\(clockoff::kClockTagUncertMs\);\s*\}\s*catch \(\.\.\.\) \{\s*"
                                r"hb_clock_contain\(\s*0,",
                                "} catch (...) { hb_clock_contain(0,")

    def test_wall_read_before_brackets(self):  # (4)
        wall = ("const auto hb_t1_wall_ms =\n"
                "                                std::chrono::duration_cast<std::chrono::milliseconds>(\n"
                "                                    std::chrono::system_clock::now().time_since_epoch())\n"
                "                                    .count();\n")
        incl = "const auto hb_t1_incl = clockoff::suspend_inclusive_now_ms();\n"
        self.assertEqual(self.raw.count(wall), 1)
        mutated = self.raw.replace(wall, "", 1).replace(incl, wall.lstrip() + "                            " + incl, 1)
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_catch_erase_dropped(self):  # (6)
        self.mutation_is_caught(r"tags\.erase\(clockoff::kClockTagUncertMs\);", "")

    def test_post_rpc_step_check_dropped(self):  # (2), (5)
        self.mutation_is_caught(r"&&\s*!hb_clock_step\(static_cast<std::int64_t>\(wall_after\), "
                                r"\*mono\)", "")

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
