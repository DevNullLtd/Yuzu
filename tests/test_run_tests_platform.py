#!/usr/bin/env python3
"""Exercise the local test runner's platform selection and failure propagation."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")
# One run_tier() call's limit, in seconds. A call takes about 0.8 s on an idle Windows host (the
# costliest 1.07 s), but a loaded CI runner has run calls 14 to 18 times slower, and the old 10 s limit
# failed a healthy call at 10.8 s. Meson's shard timeout (60 s, doubled on macOS) is the real backstop.
# This limit stays under it but above any healthy call whose shard would still pass: at 25 s the
# costliest case would have failed at about 23 times idle while its shard would have passed until about
# 35. It can only fire first for a hung call early in its shard, and the log names the case only if the
# rest of the shard finishes before meson kills it (unittest prints tracebacks at the end). On Windows a
# child that keeps the pipes open can hold the call until meson's kill anyway.
RUN_TIER_TIMEOUT = 50


@unittest.skipUnless(BASH, "the shell runner requires bash")
class RunnerPlatform(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="yuzu_test_runner_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ("scripts", "bin", "build/tests", "gateway"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "scripts/run-tests.sh", self.root / "scripts/run-tests.sh")
        shutil.copyfile(ROOT / "scripts/gateway_test_summary.py", self.root / "scripts/gateway_test_summary.py")
        self.executable("bin/rebar3", '''
printf 'rebar3' >> "$YUZU_TEST_CALLS"
printf ' <%s>' "$@" >> "$YUZU_TEST_CALLS"
printf '\\n' >> "$YUZU_TEST_CALLS"
printf '%s\\n' "$YUZU_TEST_CT_OUTPUT"
exit "${YUZU_TEST_CT_EXIT:-0}"
''')
        self.executable("bin/uname", 'printf "%s\\n" "$YUZU_TEST_PLATFORM"\n')
        self.executable("bin/meson", '''
printf 'meson' >> "$YUZU_TEST_CALLS"
printf ' <%s>' "$@" >> "$YUZU_TEST_CALLS"
printf '\\n' >> "$YUZU_TEST_CALLS"
for arg in "$@"; do
    case "$arg" in
        yuzu_*_tests) [[ -x "$YUZU_BUILDDIR/tests/$arg" ]] || exit 2 ;;
    esac
done
exit "${YUZU_TEST_COMPILE_EXIT:-0}"
''')
        self.executable("build/tests/yuzu_agent_tests", '''
printf 'agent\\n' >> "$YUZU_TEST_CALLS"
printf '%s\\n%s\\n' "$MESON_BUILD_ROOT" "$YUZU_BUILDDIR" > "$YUZU_TEST_CALLS.agent-root"
exit "${YUZU_TEST_AGENT_EXIT:-0}"
''')
        self.executable("scripts/integration-test.sh", '''
printf 'integration <%s> <%s>\\n' "$1" "$2" >> "$YUZU_TEST_CALLS"
exit "${YUZU_TEST_INTEGRATION_EXIT:-0}"
''')

    def executable(self, relative, body):
        path = self.root / relative
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def server(self):
        self.executable("build/tests/yuzu_server_tests", '''
printf 'server\\n' >> "$YUZU_TEST_CALLS"
printf '%s\\n%s\\n' "$MESON_BUILD_ROOT" "$YUZU_BUILDDIR" > "$YUZU_TEST_CALLS.server-root"
exit "${YUZU_TEST_SERVER_EXIT:-0}"
''')

    def run_tier(self, platform, tier="unit", **overrides):
        env = os.environ.copy()
        env.update(YUZU_TEST_PLATFORM=platform, **overrides)
        # Resolve fixture paths inside MSYS2 on Windows before constructing PATH.
        # This also keeps the fixture independent of the developer's build dir.
        command = '''
fixture_root=$1
if command -v cygpath >/dev/null 2>&1; then fixture_root=$(cygpath -u "$fixture_root"); fi
export PATH="$fixture_root/bin:$PATH"
export YUZU_BUILDDIR="$fixture_root/build"
export TMPDIR="$fixture_root"
export YUZU_TEST_CALLS="$fixture_root/calls.log"
exec bash "$fixture_root/scripts/run-tests.sh" "$2"
'''
        result = subprocess.run(
            [BASH, "-c", command, "runner-fixture", str(self.root), tier],
            env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=RUN_TIER_TIMEOUT,
        )
        calls = self.root / "calls.log"
        return result, calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []

    def test_darwin_runs_agent_and_skips_unavailable_server(self):
        result, calls = self.run_tier("Darwin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(calls[0].endswith(" <yuzu_agent_tests>"), calls)
        self.assertEqual(calls[1:], ["agent"])
        self.assertNotIn("yuzu_server_tests", calls[0])
        self.assertIn("Server unit tests", result.stdout)
        self.assertIn("(skipped)", result.stdout)

    def test_windows_runs_agent_without_server(self):
        result, calls = self.run_tier("MINGW64_NT-10.0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls[1:], ["agent"])
        self.assertNotIn("yuzu_server_tests", calls[0])

    def test_darwin_agent_failure_stays_failure(self):
        result, calls = self.run_tier("Darwin", YUZU_TEST_AGENT_EXIT="7")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls[1:], ["agent"])

    def test_missing_agent_is_not_a_platform_skip(self):
        (self.root / "build/tests/yuzu_agent_tests").unlink()
        result, calls = self.run_tier("Darwin")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)
        self.assertIn("C++ test compilation failed", result.stdout)

    def test_linux_runs_both_binaries(self):
        self.server()
        result, calls = self.run_tier("Linux")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(calls[0].endswith(" <yuzu_agent_tests> <yuzu_server_tests>"), calls)
        self.assertEqual(calls[1:], ["agent", "server"])

    def test_linux_missing_server_fails(self):
        result, calls = self.run_tier("Linux")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("yuzu_server_tests", calls[0])
        self.assertEqual(len(calls), 1)

    def test_both_binaries_receive_selected_build_root_over_stale_environment(self):
        self.server()
        result, calls = self.run_tier("Linux", MESON_BUILD_ROOT="/stale-unrelated-build")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls[1:], ["agent", "server"])
        for component in ("agent", "server"):
            observed, selected = (self.root / f"calls.log.{component}-root").read_text().splitlines()
            self.assertEqual(observed, selected)
            self.assertNotEqual(observed, "/stale-unrelated-build")

    def test_linux_server_failure_stays_failure(self):
        self.server()
        result, calls = self.run_tier("Linux", YUZU_TEST_SERVER_EXIT="9")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls[1:], ["agent", "server"])

    def test_non_linux_integration_is_explicitly_skipped(self):
        result, calls = self.run_tier("Darwin", "integration", YUZU_TEST_INTEGRATION_EXIT="8")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, [])
        self.assertIn("Full-stack integration test", result.stdout)
        self.assertIn("(skipped)", result.stdout)
        self.assertIn("Passed:  0", result.stdout)

    def test_linux_integration_runs_and_preserves_failure(self):
        result, calls = self.run_tier("Linux", "integration", YUZU_TEST_INTEGRATION_EXIT="8")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, ["integration <--agents> <2>"])

    # Common Test must report a non-empty, complete run. One case per incomplete shape (not one
    # looping case) so the shard assignment below can spread their cost.
    def assert_common_test_rejected(self, output, code="0"):
        result, _ = self.run_tier("Darwin", "erlang-ct", YUZU_TEST_CT_OUTPUT=output, YUZU_TEST_CT_EXIT=code)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Failed:  4", result.stdout)
        self.assertIn("Passed:  0", result.stdout)

    def test_common_test_rejects_zero_tests(self):
        self.assert_common_test_rejected("All 0 tests passed.")

    def test_common_test_rejects_missing_summary(self):
        self.assert_common_test_rejected("no terminal summary")

    def test_common_test_rejects_failed_summary(self):
        self.assert_common_test_rejected("Failed 1 tests. Passed 2 tests.")

    def test_common_test_rejects_nonzero_exit(self):
        self.assert_common_test_rejected("All 2 tests passed.", "7")

    def test_common_test_rejects_cancelled_tests(self):
        self.assert_common_test_rejected("All 2 tests passed.\nOne or more tests were cancelled.")

    def test_common_test_runs_all_four_suites(self):
        result, calls = self.run_tier("Darwin", "erlang-ct", YUZU_TEST_CT_OUTPUT="All 2 tests passed.")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 4)
        for suite in ("e2e", "integration", "metrics_e2e", "prometheus"):
            self.assertTrue(any(f"<--suite=yuzu_gw_{suite}_SUITE>" in call for call in calls), calls)
        self.assertIn("Passed:  4", result.stdout)

    def store_stub_python3(self):
        # The Windows Store `python3` exists on PATH but only prints a hint and
        # fails; the runner must probe by execution and move on to `python`.
        self.executable("bin/python3", 'echo "Python was not found" >&2\nexit 9009\n')

    def test_store_stub_python3_falls_back_to_python(self):
        self.store_stub_python3()
        self.executable("bin/python", 'exec "$YUZU_TEST_REAL_PYTHON" "$@"\n')
        result, calls = self.run_tier("MINGW64_NT-10.0", "erlang-ct",
                                      YUZU_TEST_CT_OUTPUT="All 2 tests passed.",
                                      YUZU_TEST_REAL_PYTHON=sys.executable)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 4)
        self.assertIn("Passed:  4", result.stdout)

    def test_no_working_python_fails_loudly(self):
        self.store_stub_python3()
        self.executable("bin/python", 'exit 127\n')
        result, _ = self.run_tier("MINGW64_NT-10.0", "erlang-ct",
                                  YUZU_TEST_CT_OUTPUT="All 2 tests passed.")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Failed:  4", result.stdout)
        self.assertIn("no working Python 3 interpreter", result.stderr)

    def test_performance_tier_rejects_empty_execution(self):
        result, _ = self.run_tier("Darwin", "erlang-perf", YUZU_TEST_CT_OUTPUT="All 0 tests passed.")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Failed:  1", result.stdout)


# What each case costs, in seconds: the median of three runs on an idle Windows host (BigSenga, Git
# Bash, 2026-12-04, after the Common Test split; CI's MSYS2 runner is about three times slower when
# idle, about 5 to 8 times slower when loaded, and at least 9 times on runs where three shards timed
# out, which is why meson runs six shards).
# The costliest cases are the store-stub one and those that run the Common Test summary step. Only
# the ratios matter: they decide the shards below. A case missing from this table, or an entry with
# no case, fails every shard, so the table cannot drift from the class. Each shard prints its
# estimated load beside its case durations, so a CI log shows when the table needs re-measuring.
SHARD_COST = {
    "test_both_binaries_receive_selected_build_root_over_stale_environment": 0.29,
    "test_common_test_rejects_cancelled_tests": 0.88,
    "test_common_test_rejects_failed_summary": 0.83,
    "test_common_test_rejects_missing_summary": 0.86,
    "test_common_test_rejects_nonzero_exit": 0.86,
    "test_common_test_rejects_zero_tests": 0.85,
    "test_common_test_runs_all_four_suites": 0.91,
    "test_darwin_agent_failure_stays_failure": 0.23,
    "test_darwin_runs_agent_and_skips_unavailable_server": 0.25,
    "test_linux_integration_runs_and_preserves_failure": 0.17,
    "test_linux_missing_server_fails": 0.21,
    "test_linux_runs_both_binaries": 0.30,
    "test_linux_server_failure_stays_failure": 0.28,
    "test_missing_agent_is_not_a_platform_skip": 0.19,
    "test_no_working_python_fails_loudly": 0.77,
    "test_non_linux_integration_is_explicitly_skipped": 0.14,
    "test_performance_tier_rejects_empty_execution": 0.37,
    "test_store_stub_python3_falls_back_to_python": 1.07,
    "test_windows_runs_agent_without_server": 0.25,
}


def _case_name(case):
    return case.id().rsplit(".", 1)[1]


def assign_shards(cases, count):
    """Split `cases` into `count` shards of about equal SHARD_COST: the costliest case first, each into
    the cheapest shard so far (ties to the lower shard), so the split is the same on every host.

    scripts/gateway_eunit_shards.py splits the gateway EUnit modules the same way, but gives an
    unknown module a default weight; here an unknown case fails instead, because there are few
    cases and an unmeasured one could land the costly cases in one shard again (#8371)."""
    names = {_case_name(case) for case in cases}
    if names != set(SHARD_COST):
        sys.exit(f"SHARD_COST is out of date: no cost for {sorted(names - set(SHARD_COST))}, "
                 f"no case for {sorted(set(SHARD_COST) - names)}. Add an entry for each new case (its "
                 f"seconds on an idle run; only the ratios matter) and drop each removed one.")
    shards, loads = [[] for _ in range(count)], [0.0] * count
    for case in sorted(cases, key=lambda c: (-SHARD_COST[_case_name(c)], c.id())):
        target = min(range(count), key=lambda k: (loads[k], k))
        shards[target].append(case)
        loads[target] += SHARD_COST[_case_name(case)]
    return shards


def _each_test(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _each_test(item)
        else:
            yield item


if __name__ == "__main__":
    # `<index>/<count>` runs shard `index` of `count` (see assign_shards), so meson can run the cases
    # as parallel shards: each case starts the real runner in its own shells, which is slow on
    # Windows, and one process running all of them passed its 30 s limit on a loaded runner (#8207);
    # assigning every third case by name put the costly ones in one shard (#8371). The default `0/1`
    # runs every case.
    index, count = (int(part) for part in (sys.argv[1] if len(sys.argv) > 1 else "0/1").split("/"))
    if not 0 <= index < count:
        sys.exit(f"shard {index}/{count} is out of range")
    cases = list(_each_test(unittest.defaultTestLoader.loadTestsFromTestCase(RunnerPlatform)))
    shards = assign_shards(cases, count)
    shard = sorted(shards[index], key=lambda case: case.id())
    estimate = sum(SHARD_COST[_case_name(case)] for case in shard)
    print(f"shard {index}/{count}: {len(shard)} cases, estimated {estimate:.2f} of "
          f"{sum(SHARD_COST.values()):.2f} s (SHARD_COST)", file=sys.stderr)
    # Each case's duration, so SHARD_COST can be checked against a CI log.
    timing = {"durations": 0} if sys.version_info >= (3, 12) else {}
    outcome = unittest.TextTestRunner(verbosity=1, **timing).run(unittest.TestSuite(shard))
    sys.exit(0 if outcome.wasSuccessful() else 1)
