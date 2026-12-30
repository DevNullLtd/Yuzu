#!/usr/bin/env python3
"""Regression tests for runner-health-check.py.

Run directly; no runner access or GitHub credentials are used.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("runner-health-check.py")
ROOT = SCRIPT.parents[2]
SPEC = importlib.util.spec_from_file_location("runner_health_check", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner_health = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = runner_health
SPEC.loader.exec_module(runner_health)


def runner(name: str, labels: list[str], status: str = "online") -> dict[str, object]:
    return {
        "name": name,
        "status": status,
        "busy": False,
        "labels": [{"name": label} for label in labels],
    }


class QueryRunnersTests(unittest.TestCase):
    def query(self, *, returncode: int = 0, stdout: str = "", stderr: str = ""):
        completed = subprocess.CompletedProcess([], returncode, stdout, stderr)
        with mock.patch.object(runner_health.subprocess, "run", return_value=completed):
            with redirect_stdout(io.StringIO()):
                return runner_health.query_runners()

    def test_auth_failure_is_distinct_from_api_failure(self) -> None:
        auth = self.query(returncode=1, stderr="HTTP 403: Resource not accessible")
        api = self.query(returncode=1, stderr="dial tcp: network unreachable")

        self.assertEqual(auth.state, runner_health.QueryState.AUTH_ERROR)
        self.assertEqual(api.state, runner_health.QueryState.API_ERROR)

    def test_live_actions_admin_403_is_an_authentication_failure(self) -> None:
        result = self.query(
            returncode=1,
            stderr="gh: Resource not accessible by integration (HTTP 403)",
        )
        self.assertEqual(result.state, runner_health.QueryState.AUTH_ERROR)

    def test_rate_limit_is_distinct_from_authentication_failure(self) -> None:
        result = self.query(returncode=1, stderr="HTTP 403: API rate limit exceeded")
        self.assertEqual(result.state, runner_health.QueryState.RATE_LIMIT)
        self.assertIn("rate limit", result.report.lower())

    def test_transient_api_failure_retries_three_times(self) -> None:
        payload = {"runners": [runner("linux-0", ["self-hosted", "Linux", "X64"])]}
        responses = [
            subprocess.CompletedProcess([], 1, "", "network unreachable"),
            subprocess.CompletedProcess([], 1, "", "temporary gateway error"),
            subprocess.CompletedProcess([], 0, json.dumps(payload), ""),
        ]
        with (
            mock.patch.object(runner_health.subprocess, "run", side_effect=responses) as run,
            mock.patch.object(runner_health.time, "sleep") as sleep,
        ):
            result = runner_health.query_runners()

        self.assertEqual(result.state, runner_health.QueryState.OK)
        self.assertEqual(run.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])

    def test_invalid_json_is_malformed_response(self) -> None:
        result = self.query(stdout="not-json")
        self.assertEqual(result.state, runner_health.QueryState.MALFORMED_RESPONSE)

    def test_transport_timeout_is_api_error(self) -> None:
        timeout = subprocess.TimeoutExpired(["gh", "api"], 30)
        with mock.patch.object(runner_health.subprocess, "run", side_effect=timeout):
            result = runner_health.query_runners()
        self.assertEqual(result.state, runner_health.QueryState.API_ERROR)
        self.assertIn("timed out", result.report)

    def test_missing_gh_executable_is_api_error(self) -> None:
        with mock.patch.object(
            runner_health.subprocess,
            "run",
            side_effect=FileNotFoundError("gh not found"),
        ):
            result = runner_health.query_runners()
        self.assertEqual(result.state, runner_health.QueryState.API_ERROR)
        self.assertIn("could not start", result.report)

    def test_missing_runner_schema_is_malformed_response(self) -> None:
        result = self.query(stdout=json.dumps({"total_count": 1}))
        self.assertEqual(result.state, runner_health.QueryState.MALFORMED_RESPONSE)

    def test_valid_response_is_ok(self) -> None:
        payload = {"runners": [runner("linux-0", ["self-hosted", "Linux", "X64"])]}
        result = self.query(stdout=json.dumps(payload))
        self.assertEqual(result.state, runner_health.QueryState.OK)
        self.assertEqual(result.payload, payload)

    def test_invalid_field_types_and_duplicate_names_are_rejected(self) -> None:
        malformed = {"runners": [runner("linux-0", []), runner("linux-0", [])]}
        duplicate = self.query(stdout=json.dumps(malformed))
        self.assertEqual(duplicate.state, runner_health.QueryState.MALFORMED_RESPONSE)
        malformed["runners"][0]["busy"] = "false"
        malformed["runners"].pop()
        wrong_type = self.query(stdout=json.dumps(malformed))
        self.assertEqual(wrong_type.state, runner_health.QueryState.MALFORMED_RESPONSE)


class MainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        root = Path(self.tempdir.name)
        self.inventory = root / "inventory.json"
        self.output = root / "github-output"
        self.expected = [
            {
                "name": "linux-0",
                "labels": ["self-hosted", "Linux", "X64", "yuzu-bigtam-linux"],
            },
            {
                "name": "windows-0",
                "labels": ["self-hosted", "Windows", "X64", "yuzu-weetam-windows"],
            },
            {
                "name": "bigmags-0",
                "labels": ["self-hosted", "macOS", "ARM64", "yuzu-bigmags-macos"],
            },
        ]
        self.inventory.write_text(
            json.dumps({"strict_unknown_runners": True, "expected_runners": self.expected}),
            encoding="utf-8",
        )

    def run_main(self, result, *args: str) -> tuple[int, str]:
        self.output.write_text("", encoding="utf-8")
        env = {"GITHUB_OUTPUT": str(self.output)}
        with (
            mock.patch.object(runner_health, "INVENTORY_PATH", str(self.inventory)),
            mock.patch.object(runner_health, "query_runners", return_value=result),
            mock.patch.dict(os.environ, env, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            code = runner_health.main(list(args))
        return code, self.output.read_text(encoding="utf-8")

    def test_control_failure_is_red_and_emits_typed_false_outputs(self) -> None:
        result = runner_health.QueryResult(
            runner_health.QueryState.AUTH_ERROR,
            report="token rejected",
        )
        code, output = self.run_main(result, "--mode", "preflight", "--require-pool", "bigtam")

        self.assertEqual(code, 1)
        self.assertIn("bigtam_pool_healthy=false\n", output)
        self.assertIn("control_state=auth_error\n", output)
        self.assertIn("failure_kind=runner_control_error\n", output)
        self.assertIn("failure_report=token rejected\n", output)

    def test_unavailable_required_pool_is_red(self) -> None:
        payload = {
            "runners": [
                runner("linux-0", self.expected[0]["labels"], status="offline"),
                runner("windows-0", self.expected[1]["labels"]),
                runner("bigmags-0", self.expected[2]["labels"]),
            ]
        }
        result = runner_health.QueryResult(runner_health.QueryState.OK, payload=payload)
        code, output = self.run_main(
            result, "--mode", "preflight", "--require-pool", "bigtam"
        )

        self.assertEqual(code, 1)
        self.assertIn("failure_kind=required_pool_unavailable\n", output)
        self.assertIn("bigtam_pool_healthy=false\n", output)

    def test_automatic_fork_preflight_is_red_and_never_queries(self) -> None:
        with (
            mock.patch.object(runner_health, "INVENTORY_PATH", str(self.inventory)),
            mock.patch.object(runner_health, "query_runners") as query,
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_OUTPUT": str(self.output),
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REPOSITORY": "DevNullLtd/Yuzu",
                    "GITHUB_HEAD_REPOSITORY": "contributor/Yuzu",
                },
                clear=True,
            ),
            redirect_stdout(io.StringIO()),
        ):
            code = runner_health.main(["--mode", "preflight"])

        query.assert_not_called()
        self.assertEqual(code, 1)
        output = self.output.read_text(encoding="utf-8")
        self.assertIn("control_state=auth_error\n", output)
        self.assertIn("bigtam_pool_healthy=false\n", output)
        self.assertIn("weetam_pool_healthy=false\n", output)

    def test_healthy_required_pools_pass(self) -> None:
        payload = {
            "runners": [
                runner("linux-0", self.expected[0]["labels"]),
                runner("windows-0", self.expected[1]["labels"]),
                runner("bigmags-0", self.expected[2]["labels"]),
            ]
        }
        result = runner_health.QueryResult(runner_health.QueryState.OK, payload=payload)
        code, output = self.run_main(
            result,
            "--mode", "preflight",
            "--require-pool", "bigtam",
            "--require-pool", "weetam",
            "--require-pool", "bigmags",
        )

        self.assertEqual(code, 0)
        self.assertIn("bigtam_pool_healthy=true\n", output)
        self.assertIn("weetam_pool_healthy=true\n", output)
        self.assertIn("bigmags_pool_healthy=true\n", output)
        self.assertIn("control_state=ok\n", output)

    def test_sentinel_drift_emits_issue_ready_report(self) -> None:
        payload = {
            "runners": [
                runner("linux-0", self.expected[0]["labels"], status="offline"),
                runner("windows-0", self.expected[1]["labels"]),
                runner("bigmags-0", self.expected[2]["labels"]),
            ]
        }
        result = runner_health.QueryResult(runner_health.QueryState.OK, payload=payload)
        code, output = self.run_main(result, "--mode", "sentinel")

        self.assertEqual(code, 1)
        self.assertIn("failure_kind=inventory_drift\n", output)
        self.assertIn("failure_count=1\n", output)
        self.assertIn("OFFLINE", output)

    def test_malformed_inventory_is_red_with_typed_report(self) -> None:
        self.inventory.write_text('{"expected_runners": "not-a-list"}', encoding="utf-8")

        code, output = self.run_main(
            runner_health.QueryResult(runner_health.QueryState.OK, payload={"runners": []}),
            "--mode",
            "sentinel",
        )

        self.assertEqual(code, 1)
        self.assertIn("control_state=config_error\n", output)
        self.assertIn("failure_kind=runner_control_error\n", output)
        self.assertIn("failure_report=Runner inventory cannot be trusted:", output)

    def test_non_boolean_strict_mode_is_a_config_error(self) -> None:
        self.inventory.write_text(
            json.dumps({"strict_unknown_runners": [], "expected_runners": self.expected}),
            encoding="utf-8",
        )

        code, output = self.run_main(
            runner_health.QueryResult(runner_health.QueryState.OK, payload={"runners": []}),
            "--mode",
            "sentinel",
        )

        self.assertEqual(code, 1)
        self.assertIn("control_state=config_error\n", output)

    def test_shulgi_does_not_satisfy_the_weetam_pool(self) -> None:
        self.expected[1]["labels"] = ["self-hosted", "Windows", "X64"]
        self.inventory.write_text(
            json.dumps({"strict_unknown_runners": True, "expected_runners": self.expected}),
            encoding="utf-8",
        )
        payload = {
            "runners": [
                runner("linux-0", self.expected[0]["labels"]),
                runner("windows-0", self.expected[1]["labels"]),
            ]
        }

        code, output = self.run_main(
            runner_health.QueryResult(runner_health.QueryState.OK, payload=payload),
            "--mode",
            "preflight",
            "--require-pool",
            "weetam",
        )

        self.assertEqual(code, 1)
        self.assertIn("weetam_pool_healthy=false\n", output)


class WorkflowWiringTests(unittest.TestCase):
    @staticmethod
    def job(workflow: str, name: str) -> str:
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        match = re.search(
            rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            text,
        )
        if not match:
            raise AssertionError(f"job {name!r} not found in {workflow}")
        return match.group(1)

    @staticmethod
    def meson_test_chunks() -> list[str]:
        """tests/meson.build split at every test( call; each chunk starts after it."""
        text = (ROOT / "tests" / "meson.build").read_text(encoding="utf-8")
        return re.split(r"(?m)^[ \t]*test\(", text)[1:]

    @staticmethod
    def meson_test_name(chunk: str) -> str:
        return re.match(r"\s*('[^']*')", chunk).group(1)

    # ── Tier 2b release-legs dispatch (docs/ci-architecture.md) ──────────────
    DIRECT_DISPATCH = "(github.event_name == 'workflow_dispatch' && !inputs.head_sha)"

    def test_release_leg_matrix_predicates_stay_in_lockstep(self) -> None:
        """The three build matrices carry the same two build_type excludes, and
        the Linux conditional include: list the same predicate. A drift silently
        misconfigures one OS (e.g. a dev push building release on one pool).
        Windows and macOS are agent-only (ADR-0035) and carry no pg_mode
        include."""
        rel = ("- build_type: ${{ (github.event_name == 'pull_request' || (github.event_name == 'push' "
               "&& github.ref == 'refs/heads/dev')) && 'release' || 'NONE' }}")
        dbg = ("- build_type: ${{ (github.event_name == 'workflow_dispatch' && !inputs.head_sha "
               "&& inputs.legs != 'all') && 'debug' || 'NONE' }}")
        inc = ("include: ${{ fromJSON((github.event_name == 'workflow_dispatch' && !inputs.head_sha "
               "&& inputs.legs != 'all') && '[{\"pg_mode\":\"smoke\"}]' || ")
        for job in ("linux", "windows", "macos"):
            with self.subTest(job=job):
                body = self.job("ci.yml", job)
                self.assertIn(rel, body)
                self.assertIn(dbg, body)
                if job == "linux":  # only Linux runs the server Postgres suites
                    self.assertIn(inc, body)
                else:
                    self.assertNotIn("matrix.pg_mode", body)
                    self.assertNotIn('"pg_mode":', body)

    def test_direct_dispatch_never_posts_a_required_context_name(self) -> None:
        """Every job carrying a ruleset-required context name is suffixed on a
        direct dispatch, so a dispatch cannot post, satisfy or shadow it —
        except proto-compat (next test)."""
        for job in ("preflight", "linux", "windows", "macos"):
            with self.subTest(job=job):
                name_line = next(l for l in self.job("ci.yml", job).splitlines()
                                 if l.startswith("    name:"))
                self.assertIn(self.DIRECT_DISPATCH, name_line)
                self.assertIn("[dispatch]", name_line)

    def test_proto_compat_keeps_its_literal_name_and_never_skips_on_dispatch(self) -> None:
        """proto-compat is routinely skipped (docs-only PRs) and GitHub does not
        evaluate a skipped job's name expression, so its name must stay the
        literal required context. On a direct dispatch it must instead never be
        skipped: it runs, or fails red when preflight-gate did not succeed."""
        body = self.job("ci.yml", "proto-compat")
        self.assertIn('    name: "Proto backward-compat"\n', body)
        self.assertIn(f"if: ${{{{ ({self.DIRECT_DISPATCH} && always()) || (success() && ", body)
        self.assertIn(f"if: always() && {self.DIRECT_DISPATCH} && (needs.preflight-gate.result != 'success' "
                      "|| needs.preflight-gate.outputs.linux_pool_healthy != 'true')", body)
        self.assertIn("runs-on: ${{ ((github.event_name == 'workflow_dispatch' && !inputs.head_sha) && (needs.preflight-gate.result != 'success' || needs.preflight-gate.outputs.linux_pool_healthy != 'true')) && 'ubuntu-24.04' || fromJSON(", body)
        self.assertIn("if: always() && " + self.DIRECT_DISPATCH, body)
        self.assertIn("if: always() && " + self.DIRECT_DISPATCH + " && cancelled()", body)
        self.assertIn("exit 1", body)

    def test_ci_yml_stays_within_the_trusted_fork_token_ceiling(self) -> None:
        """trusted-fork-ci.yml calls ci.yml as a reusable workflow with a
        read-only token; GitHub rejects the whole call at load time if any
        nested job requests more (before any if:). So ci.yml requests no write
        permission at all — the release-legs alert lives in its own workflow."""
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        writes = re.findall(r"(?m)^\s+[a-z-]+:\s*write\b", text)
        self.assertEqual(writes, [], f"ci.yml requests write permission(s): {writes}")

    def test_weetam_gate_matches_every_windows_consumer(self) -> None:
        # ci.yml's pool probe lives in the fast `preflight-gate` job (the required
        # `preflight` check carries only the source gates); nightly.yml still has
        # the one `preflight` job.
        for workflow, job_name, gate in (
            ("ci.yml", "windows", "preflight-gate"),
            ("nightly.yml", "windows-asan", "preflight"),
        ):
            with self.subTest(workflow=workflow, job=job_name):
                job = self.job(workflow, job_name)
                self.assertRegex(
                    job,
                    r"(?m)^    runs-on: \[self-hosted, Windows, X64, yuzu-weetam-windows\]$",
                )
                self.assertIn(f"needs.{gate}.outputs.weetam_pool_healthy == 'true'", job)

        for workflow, gate in (("ci.yml", "preflight-gate"), ("nightly.yml", "preflight")):
            with self.subTest(workflow=workflow):
                preflight = self.job(workflow, gate)
                self.assertIn("--require-pool weetam", preflight)
                self.assertIn("weetam_pool_healthy", preflight)

    def test_bigmags_gate_matches_every_macos_consumer(self) -> None:
        for workflow, job_name in (("ci.yml", "macos"),):
            with self.subTest(workflow=workflow, job=job_name):
                job = self.job(workflow, job_name)
                self.assertRegex(
                    job,
                    r"(?m)^    runs-on: \[self-hosted, macOS, ARM64, yuzu-bigmags-macos\]$",
                )
                self.assertIn("needs.preflight-gate.outputs.bigmags_pool_healthy == 'true'", job)

        for workflow in ("ci.yml",):
            with self.subTest(workflow=workflow):
                preflight = self.job(workflow, "preflight-gate")
                self.assertIn("--require-pool bigmags", preflight)
                self.assertIn("bigmags_pool_healthy", preflight)

    def test_preflight_context_names_are_unique(self) -> None:
        expected = {
            # ci.yml's name is an expression (` [dispatch]` suffix on a direct
            # dispatch); this is its non-dispatch arm, the required context.
            "ci.yml": "|| 'Preflight (runner health)' }}",
            "nightly.yml": 'name: "Nightly preflight (runner health)"',
            "sanitizer-tests.yml": 'name: "Sanitizer preflight (runner health)"',
        }
        for workflow, name_line in expected.items():
            with self.subTest(workflow=workflow):
                self.assertIn(name_line, self.job(workflow, "preflight"))

    def test_automatic_fork_detection_comes_from_the_event_payload(self) -> None:
        preflight = self.job("ci.yml", "preflight-gate")
        self.assertIn(
            "GITHUB_HEAD_REPOSITORY: ${{ github.event.pull_request.head.repo.full_name }}",
            preflight,
        )
        self.assertIn(
            "github.event.pull_request.head.repo.full_name != github.repository",
            preflight,
        )
        self.assertIn("steps.codegate.outputs.code_changed == 'true'", preflight)

    def test_trusted_call_uses_its_input_and_always_verifies_checkout(self) -> None:
        trusted_inputs = self.job("ci.yml", "trusted_inputs")
        gate = self.job("ci.yml", "preflight-gate")
        preflight = self.job("ci.yml", "preflight")
        self.assertIn('if [[ -z "$APPROVED_SHA" ]]', trusted_inputs)
        self.assertNotIn("EVENT_NAME", trusted_inputs)
        self.assertIn("checkout_sha=$head_sha", trusted_inputs)
        self.assertIn("trusted_execution=true", trusted_inputs)
        self.assertIn("ref: ${{ github.workflow_sha }}", gate)
        self.assertIn("- name: Verify resolved checkout", preflight)
        self.assertNotIn("if: github.event_name == 'workflow_call'", preflight)
        self.assertNotIn("if: github.event_name == 'workflow_call'", gate)

    def test_ci_preflight_split_wiring(self) -> None:
        """The required check name stays on `preflight`; the fast `preflight-gate`
        job feeds every consumer, and `preflight` fails closed on it."""
        gate = self.job("ci.yml", "preflight-gate")
        for pool in ("bigtam", "weetam", "bigmags"):
            self.assertIn(f"--require-pool {pool}", gate)
        self.assertIn("id: codegate", gate)
        self.assertIn("id: health", gate)
        self.assertIn("secrets.RUNNER_INVENTORY_TOKEN", gate)
        self.assertIn('name: "Preflight (gate)"', gate)

        preflight = self.job("ci.yml", "preflight")
        # The required-check name, unchanged on every event except a direct
        # dispatch, which suffixes it so a dispatch never posts a required
        # context (docs/ci-architecture.md Tier 2b).
        self.assertIn("|| 'Preflight (runner health)' }}", preflight)
        self.assertIn("'Preflight (runner health) [dispatch]'", preflight)
        self.assertIn("needs: [trusted_inputs, preflight-gate]", preflight)
        self.assertIn("if: ${{ !cancelled() }}", preflight)
        self.assertIn("needs.preflight-gate.result", preflight)
        # The only step that sees the administration-scoped token is in the gate.
        self.assertNotIn("secrets.RUNNER_INVENTORY_TOKEN", preflight)

        for job_name, pool in (
            ("proto-compat", "linux"),
            ("linux", "bigtam"),
            ("windows", "weetam"),
            ("macos", "bigmags"),
        ):
            with self.subTest(job=job_name):
                job = self.job("ci.yml", job_name)
                self.assertIn("needs: [preflight-gate]", job)
                self.assertIn(
                    f"needs.preflight-gate.outputs.{pool}_pool_healthy == 'true'", job
                )
                self.assertIn("needs.preflight-gate.outputs.code_changed == 'true'", job)
        stub = self.job("ci.yml", "docs-required-checks")
        self.assertIn("needs: [preflight-gate]", stub)
        self.assertIn("needs.preflight-gate.outputs.code_changed == 'false'", stub)
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"needs\.preflight\.outputs\.")

    def test_windows_suite_cover_guards_match_their_selections(self) -> None:
        """The one Windows Test step runs assert-suite-cover.py over the suites it
        really selects. The leg is agent-only (ADR-0035), so no server suite is
        registered and none may be selected: assert-suite-cover.py fails on a
        --suite that matches zero entries (#4884)."""
        windows = self.job("ci.yml", "windows")
        steps = [
            step
            for step in re.split(r"(?m)^      - ", windows)
            if "python scripts/ci/assert-suite-cover.py" in step
        ]
        expected = (
            ({"agent", "platform", "proto", "echo", "gateway"}, {"docs", "trial"}),
        )
        self.assertEqual(len(expected), len(steps))
        for step, (selected, excluded) in zip(steps, expected):
            with self.subTest(selected=sorted(selected)):
                self.assertTrue(step.startswith("name: Test (non-pg suites)\n"))
                suites = re.search(r"suites=\(([^)]*)\)", step)
                self.assertIsNotNone(suites)
                self.assertEqual(selected, set(re.findall(r"--suite (\S+)", suites.group(1))))
                guard = re.search(
                    r"python scripts/ci/assert-suite-cover\.py(?:[^\n]*\\\n)*[^\n]*", step
                )
                self.assertIsNotNone(guard)
                self.assertEqual(excluded, set(re.findall(r"--exclude-suite (\S+)", guard.group(0))))
                # The guard and flake-retry share one list, so neither can drift.
                self.assertEqual(2, step.count('"${suites[@]}"'))

    def test_linux_suite_cover_guard_matches_the_selections(self) -> None:
        """The Linux guard step repeats what the test step selects, by suite and by name.
        If they differ the guard vouches for entries that never run."""
        linux = self.strip_comments(self.job("ci.yml", "linux"))
        steps = re.split(r"(?m)^      - ", linux)
        guards = [i for i, s in enumerate(steps) if "scripts/ci/assert-suite-cover.py" in s]
        self.assertEqual(1, len(guards))
        guard, test_step = steps[guards[0]], steps[guards[0] + 1]
        self.assertTrue(test_step.startswith("name: Test (non-pg + pg halves, concurrent)\n"))
        runs = [line for line in test_step.splitlines() if "flake-retry.py" in line]
        self.assertEqual(4, len(runs))
        suites = {s for r in runs for s in re.findall(r"--suite (\S+)", r)}
        names = {n for r in runs for n in re.findall(r'"([^"]*)"', r) if "$" not in n}
        self.assertEqual(suites, set(re.findall(r"--suite (\S+)", guard)))
        self.assertEqual(names, set(re.findall(r'--test "([^"]+)"', guard)))
        self.assertGreater(len(names), 5)

    def test_every_test_leg_records_history(self) -> None:
        """Each leg starts telemetry before its tests and finishes it whatever happens, under
        one job name, so its cases and entries reach that runner's database."""
        for job in ("linux", "windows", "macos"):
            with self.subTest(job=job):
                body = self.job("ci.yml", job)
                start, finish = (body.index(f"ci-telemetry.py {c}") for c in ("start", "finish"))
                self.assertLess(start, body.index("scripts/ci/flake-retry.py --builddir"))
                self.assertLess(body.index("scripts/ci/flake-retry.py --builddir"), finish)
                step = body[body.rindex("      - name:", 0, finish):finish]
                self.assertIn("if: always()", step)
                labels = re.findall(r'--job-name "([^"]+)"', body)
                self.assertEqual(2, len(labels))
                self.assertEqual(labels[0], labels[1])

    @staticmethod
    def strip_comments(body: str) -> str:
        """`body` without the lines whose first non-space character is `#`
        (YAML comments and bash comments inside run: blocks), so a pin cannot
        be satisfied by a commented-out copy of the line it pins."""
        return "\n".join(
            line for line in body.splitlines() if not line.lstrip().startswith("#")
        )

    @staticmethod
    def meson_setups(body: str) -> list[str]:
        """Each `meson setup` command (not a comment mentioning one) with its
        backslash continuation lines."""
        return re.findall(r"(?m)^[ \t]*meson setup (?:[^\n]*\\\n)*[^\n]*", body)

    def assert_agent_only_setup(self, cmd: str) -> None:
        """ADR-0035 step 3: the configure names NO server switch at all. The
        `server` feature option's `auto` turns the server off on a non-Linux
        target (meson.build), and these legs reconfigure persistent build
        dirs on Wee Tam: an explicit -Dserver=disabled would be STORED there
        and break the reconfigure of any branch that predates the option
        ("Unknown options: server"), and the deprecated -Dbuild_server must
        not come back either (step 4 deletes it). So neither token, in any
        spelling, appears in the command."""
        self.assertNotIn("build_server", cmd)
        self.assertNotRegex(cmd, r"-Dserver\b", cmd)

    def assert_agent_only_install(self, body: str, where: str) -> None:
        """ADR-0035 step 3: the leg's one vcpkg install is the agent-only
        profile, `--x-no-default-features --x-feature=tests`, and never asks
        for the `server` feature, so libpq, xmlsec and drogon are not
        installed. On Wee Tam every Windows workflow shares one
        vcpkg_installed tree per runner workspace, so one leg asking for the
        full manifest would reinstall the server ports for all of them."""
        installs = re.findall(
            r'(?m)^[^\n]*?/vcpkg(?:\.exe)?"? install (?:[^\n]*[\\`]\n)*[^\n]*', body
        )
        self.assertEqual(1, len(installs), f"{where}: expected one vcpkg install: {installs!r}")
        self.assertRegex(
            installs[0], r"--x-no-default-features --x-feature=tests(?!\S)", where
        )
        self.assertNotRegex(installs[0], r"--x-feature=server\b", where)

    def test_server_build_is_linux_only_in_ci(self) -> None:
        """ADR-0035 ladder steps 1 and 3: the Windows and macOS legs, the
        CodeQL Windows row and the nightly windows-asan leg configure with no
        server switch (auto is off off-Linux) and install the agent-only
        vcpkg profile; no other leg names build_server or -Dserver at all.
        The Windows leg builds into agent-only dir names, so a build dir
        configured with the server on (before step 1) is never reused."""
        for job_name in ("windows", "macos"):
            with self.subTest(job=job_name):
                found = self.meson_setups(self.job("ci.yml", job_name))
                self.assertEqual(
                    1, len(found),
                    f"{job_name}: expected exactly one `meson setup` (the agent-only "
                    f"configure); a second setup could configure the server: {found!r}",
                )
                self.assert_agent_only_setup(found[0])
                self.assert_agent_only_install(
                    self.strip_comments(self.job("ci.yml", job_name)), f"ci.yml {job_name}"
                )

        nightly_asan = self.strip_comments(self.job("nightly.yml", "windows-asan"))
        nightly_setups = self.meson_setups(nightly_asan)
        self.assertEqual(1, len(nightly_setups), nightly_setups)
        self.assert_agent_only_setup(nightly_setups[0])
        self.assert_agent_only_install(nightly_asan, "nightly.yml windows-asan")

        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        other_jobs = [
            name
            for name in re.findall(r"(?m)^  ([A-Za-z0-9_-]+):\n", ci_text.split("\njobs:\n", 1)[1])
            if name not in ("windows", "macos")
        ]
        self.assertIn("linux", other_jobs)
        linux_setups = self.meson_setups(self.job("ci.yml", "linux"))
        self.assertTrue(linux_setups)
        for job_name in other_jobs:
            with self.subTest(job=job_name):
                for cmd in self.meson_setups(self.job("ci.yml", job_name)):
                    self.assertNotIn("build_server", cmd)
                    self.assertNotRegex(cmd, r"-Dserver\b", cmd)

        windows = self.strip_comments(self.job("ci.yml", "windows"))
        # The one build-dir assignment is the agent-only name, and the
        # configure, build, test and summary steps all use it.
        self.assertEqual(
            ["BUILDDIR=build-windows-agent-${{ matrix.build_type }}"],
            re.findall(r"BUILDDIR=[^\n]*", windows),
        )
        self.assertRegex(windows, r'(?m)^[ \t]*meson setup \$reconfig "\$BUILDDIR" \\$')
        self.assertNotRegex(windows, r"build-windows-\$\{\{")
        builddirs = re.findall(r'(?:--builddir|meson compile -C)\s+"?([^\s"]+)', windows)
        self.assertTrue(builddirs)
        for builddir in builddirs:
            self.assertEqual("build-windows-agent-${{", builddir[: len("build-windows-agent-${{")], builddir)

        # The legacy (server-configured) dirs are wiped by the step that
        # runs BEFORE actions/checkout, on every run, outside the
        # branch-switch condition (which does not fire on detached-HEAD PR
        # checkouts).
        steps = re.split(r"(?m)^      - ", windows)
        checkout_idx = next(
            i for i, step in enumerate(steps) if step.startswith("uses: actions/checkout@")
        )
        legacy_loop = "for legacy in build-windows build-windows-debug build-windows-release; do"
        holders = [i for i, step in enumerate(steps) if legacy_loop in step]
        self.assertEqual(
            [checkout_idx - 1], holders,
            "the legacy-dir loop must live in exactly one step, the one immediately "
            "before actions/checkout",
        )
        wipe = steps[checkout_idx - 1]
        self.assertTrue(
            wipe.startswith("name: Wipe build-windows/ on branch switch (pre-checkout)\n"),
            "the step before actions/checkout must be the pre-checkout wipe step",
        )
        self.assertRegex(
            wipe, r'(?m)^ {10}for legacy in ',
            "the legacy loop must sit at the top level of run:, not inside the "
            "branch-switch if (which never fires on detached-HEAD PR checkouts)",
        )
        # Guarded rm, and best-effort: a file locked by a leftover process
        # must warn (pointing at the recovery), never red the required check.
        self.assertRegex(
            wipe,
            r'rm -rf "\$\{GITHUB_WORKSPACE:\?\}/\$legacy" \\\n[ \t]*'
            r'\|\| echo "::warning::could not fully remove legacy \$legacy/[^"\n]*'
            r'docs/ci-troubleshooting\.md entry 8\.?"\n',
            "the legacy rm must be guarded by ${GITHUB_WORKSPACE:?} and best-effort "
            "(`|| echo \"::warning::...\"` naming ci-troubleshooting entry 8)",
        )
        self.assertNotRegex(
            wipe, r'rm -rf "\$GITHUB_WORKSPACE',
            "every rm -rf in the wipe step must use ${GITHUB_WORKSPACE:?}",
        )

        codeql = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
        codeql_setups = self.meson_setups(codeql)
        self.assertEqual(2, len(codeql_setups))
        windows_rows = [cmd for cmd in codeql_setups if "vc++latest" in cmd]
        self.assertEqual(1, len(windows_rows))
        for cmd in codeql_setups:
            if cmd in windows_rows:
                self.assert_agent_only_setup(cmd)
            else:
                self.assertNotIn("build_server", cmd)
                self.assertNotRegex(cmd, r"-Dserver\b", cmd)
        # CodeQL's one install takes its features from the matrix row: the
        # Windows row is the agent-only profile, the Linux row the full
        # manifest (it analyses the server).
        codeql_code = self.strip_comments(codeql)
        self.assertEqual(
            1,
            len(re.findall(r"vcpkg_bin \}\}\"? install\b|\bvcpkg(?:\.exe)?\"? install\b", codeql_code)),
        )
        self.assertRegex(
            codeql_code,
            r'--x-manifest-root="\$GITHUB_WORKSPACE" \$\{\{ matrix\.vcpkg_features \}\}\n',
        )
        rows = re.findall(r'(?m)^ {12}vcpkg_features: "([^"\n]*)"$', codeql_code)
        # Matrix order is linux, windows (the setups check above relies on it too).
        self.assertEqual(["", "--x-no-default-features --x-feature=tests"], rows)
        self.assertEqual(["linux", "windows"], re.findall(r"(?m)^ {10}- os: (\S+)$", codeql_code))
        # The live yuzu-server.exe smoke rig was server-only (ADR-0035).
        self.assertFalse(
            (ROOT / ".github" / "workflows" / "instructions-windows-validate.yml").exists()
        )

    def test_agent_only_legs_carry_no_server_or_postgres_steps(self) -> None:
        """ADR-0035 ladder step 1 removed every server and Postgres step from
        the Windows and macOS legs. Checked on the comment-stripped job body,
        case-insensitively, so a re-added step, env var, matrix key or suite
        selection fails here while the comments that explain the removal
        stay legal. No legitimate non-comment occurrence exists today (Wee
        Tam's Postgres health check lives inside Assert-Toolchain.ps1, not in
        the job text), so nothing is exempted."""
        forbidden = (
            "pg_mode", "postgres", "server-pg", "server-nonpg", "server-checks",
            "yuzu_pg_canary",
        )
        # A second configure route (a post-setup `meson configure`, or the
        # server named by any spelling) would undo the agent-only configure.
        forbidden_patterns = (r"build_server", r"-dserver\b", r"meson\s+configure")
        for job_name in ("windows", "macos"):
            body = self.strip_comments(self.job("ci.yml", job_name)).lower()
            for token in forbidden:
                with self.subTest(job=job_name, token=token):
                    self.assertNotIn(token, body)
            for pattern in forbidden_patterns:
                with self.subTest(job=job_name, pattern=pattern):
                    self.assertNotRegex(body, pattern)

    def test_per_leg_suite_selectors_and_platform_entries(self) -> None:
        """docs runs on the Linux leg only; the OS-contract entries live in suite
        `platform` and run on every leg (#4884)."""
        self.assertIn(
            "--suite agent --suite docs --suite proto --suite echo --suite gateway --suite platform",
            self.job("ci.yml", "linux"),
        )
        self.assertIn("--no-suite docs", self.job("ci.yml", "macos"))
        # A dual label ('healthcheck CLI contract' is ['server', 'platform']) counts too.
        platform = {
            self.meson_test_name(chunk)
            for chunk in self.meson_test_chunks()
            if re.search(r"suite:\s*(?:'platform'|\[[^\]]*'platform'[^\]]*\])", chunk)
        }
        self.assertEqual(
            {
                "'Windows toolchain contract'",
                "'gateway build wrapper'",
                "'gateway OTP pin resolution'",
                "'deploy build DLLs selftest'",
                "'instructions runner hardening'",
                "'contract evidence selftest'",
                "'gateway wrapper guard selftest'",
                "'local test runner platform selftest 1 of 6'",
                "'local test runner platform selftest 2 of 6'",
                "'local test runner platform selftest 3 of 6'",
                "'local test runner platform selftest 4 of 6'",
                "'local test runner platform selftest 5 of 6'",
                "'local test runner platform selftest 6 of 6'",
                "'windows sdk contract'",
                "'build_examples=false gating smoke test'",
                "'start-UAT.sh kill_stale scoping (#5333)'",
                "'capability matrix gate shell tests (#2204 F10)'",
                "'healthcheck CLI contract (#5906)'",
                "'ci case history'",
            },
            platform,
        )

    def test_contract_pilots_execute_and_upload_portable_evidence(self) -> None:
        linux = self.job("ci.yml", "linux")
        self.assertNotIn("-Dbuild_contract_tests", linux.split("- name: Contract migration evidence", 1)[0])
        capture = linux.split("- name: Contract migration evidence", 1)[1].split("- name: Upload contract migration evidence", 1)[0]
        self.assertIn("if: matrix.compiler == 'gcc-15' && matrix.build_type == 'debug'", capture)
        self.assertIn("YUZU_TEST_SLOT_DIR: /tmp/yuzu-bigtam-test-slots", capture)
        self.assertIn("YUZU_TEST_SLOT_NAME: yuzu-bigtam-heavy", capture)
        self.assertIn("bash scripts/ci/with-test-slot.sh 3 --", capture)
        self.assertIn("CONTRACT_BUILD: build-linux-contracts-gcc15-debug", capture)
        self.assertIn('-Dbuild_contract_tests=true', capture)
        self.assertIn('-Dcmake_prefix_path=', capture)
        self.assertIn('-Dpkg_config_path=', capture)
        self.assertIn('--build-dir "$CONTRACT_BUILD"', capture)
        self.assertIn("scripts/test/contract-evidence.py run", capture)
        self.assertNotIn("--only", capture)  # Every registered pilot must execute.
        self.assertIn("|| rc=$?", capture)
        self.assertIn("scripts/test/contract-evidence.py bundle", capture)
        self.assertIn('exit "$rc"', capture)
        upload = linux.split("- name: Upload contract migration evidence", 1)[1].split("- name:", 1)[0]
        self.assertIn("success() || failure()", upload)
        self.assertIn("steps.contract_evidence.outcome", upload)
        self.assertIn("${{ github.run_attempt }}.zip", upload)
        self.assertNotIn("--include-sensitive", capture)

    def test_duration_summary_follows_every_flake_retry_test_step(self) -> None:
        """meson overwrites testlog.json on each invocation, so the summary runs
        once per flake-retry Test step, against that step's own build dir."""
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertEqual(5, len(re.findall(r"scripts/ci/test-durations-summary\.py --builddir", ci)))
        for job_name, labels in (
            ("linux", ["Linux non-pg (cheap suites)", "Linux non-pg (server shards)", "Linux pg shards"]),
            ("windows", ["Windows non-pg"]),
            ("macos", ["macOS"]),
        ):
            with self.subTest(job=job_name):
                job = self.job("ci.yml", job_name)
                summaries = list(
                    re.finditer(
                        r'scripts/ci/test-durations-summary\.py --builddir (.+?) --label "([^"]+)"', job
                    )
                )
                self.assertEqual(labels, [m.group(2) for m in summaries])
                for m in summaries:
                    runs = re.findall(r"flake-retry\.py --builddir (.+?) --", job[: m.start()])
                    self.assertTrue(runs)
                    self.assertEqual(runs[-1], m.group(1))

    def test_linux_concurrent_halves_isolate_their_logs(self) -> None:
        """The Linux test step runs its non-pg and pg halves concurrently in one
        build dir. Every flake-retry invocation there must carry --no-rebuild
        (one serial meson-test-prereq build precedes them) and its own
        --logbase, each summary must read the logbase of the invocation it
        follows, and the telemetry import must name exactly those logbases and the trial step's."""
        job = self.job("ci.yml", "linux")
        self.assertIn("meson-test-prereq", job)
        runs = re.findall(r"flake-retry\.py --builddir \S+ -- (.*)", job)
        self.assertEqual(4, len(runs))  # cheap, server shards, pg full, pg smoke
        bases = []
        for args in runs:
            with self.subTest(args=args[:60]):
                self.assertIn("--no-rebuild", args)
                m = re.search(r"--logbase (\S+)", args)
                self.assertIsNotNone(m)
                bases.append(m.group(1))
        # full and smoke are exclusive branches of the pg half, so they share one.
        self.assertEqual(
            ["testlog-nonpg-cheap", "testlog-nonpg-server", "testlog-pg", "testlog-pg"], bases
        )
        summary_bases = re.findall(
            r'test-durations-summary\.py --builddir \S+ --label "[^"]+" --logbase (\S+)', job
        )
        self.assertEqual(bases[:3], summary_bases)
        self.assertEqual(
            sorted({*bases, "testlog-trial"}), sorted(re.findall(r"^\s*--logbase (\S+)\s*$", job, re.M))
        )

    def test_every_catch2_entry_carries_durations(self) -> None:
        """The per-case summary reads Catch2's `--durations=yes` (the `=` form is
        required, see docs/ci-architecture.md). Every `*_exe` test() entry is a
        Catch2 binary. The two exemptions are deliberate: a ~3 s non-PR smoke
        entry and the [tsan-heavy] checkpoints entry."""
        exempt = {"'server pg smoke'", "'agent tsan-heavy checkpoints'"}
        seen = set()
        for chunk in self.meson_test_chunks():
            m = re.match(r"\s*('[^']*'(?:\s*\+\s*\w+)?)\s*,\s*(\w+_exe)\b", chunk)
            if not m:
                continue
            seen.add(m.group(1))
            if m.group(1) not in exempt:
                with self.subTest(entry=m.group(1)):
                    self.assertIn("'--durations=yes'", chunk)
        self.assertLessEqual(exempt, seen)
        self.assertGreater(len(seen - exempt), 1)

    def test_trusted_fork_secret_and_cache_boundaries_are_explicit(self) -> None:
        wrapper = (ROOT / ".github" / "workflows" / "trusted-fork-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("secrets: inherit", wrapper)
        self.assertIn("TRUSTED_FORK_CI_GATE: ${{ secrets.TRUSTED_FORK_CI_GATE }}", wrapper)
        self.assertIn("RUNNER_INVENTORY_TOKEN: ${{ secrets.RUNNER_INVENTORY_TOKEN }}", wrapper)

        # #4471 quarantine-ref contract. ci.yml's trusted_inputs step is covered
        # behaviourally by tests/shell/test_trusted_inputs_validate.sh, and
        # fork-dynamic-review.yml's own quarantine guard by
        # tests/shell/test_fork_dynamic_review_validate.sh (both extraction
        # harnesses) -- this string pin is a cheap structural backstop, not
        # the only net. The wrapper's purge job is the sole actions:write
        # holder, checks nothing out, and must never hand that grant to the
        # reusable gate.
        quarantine = "^refs/heads/trusted-fork/pr-${PR_NUMBER}(-[0-9a-fA-F]{7,40})?$"
        review = (ROOT / ".github" / "workflows" / "fork-dynamic-review.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(quarantine, review)
        self.assertIn(quarantine, self.job("ci.yml", "trusted_inputs"))
        purge = self.job("trusted-fork-ci.yml", "purge-quarantine-cache")
        self.assertIn("actions: write", purge)
        self.assertEqual(wrapper.count("actions: write"), 1)
        self.assertNotIn("actions/checkout", purge)
        self.assertIn("if: always()", purge)
        self.assertIn("needs: [trusted-gate]", purge)
        # The purge job's own scope guard is a separate spelling (no PR number
        # in scope there); pin it so it cannot drift or vanish unnoticed.
        self.assertIn("^refs/heads/trusted-fork/pr-[1-9][0-9]*(-[0-9a-fA-F]{7,40})?$", purge)

    def test_codeql_query_filters_are_exactly_the_documented_two(self) -> None:
        """#4471: the poisonable-step exclusion is the trade-off that stops
        alert #5177 re-firing on every preflight step; a query-id rename or an
        accidental broadening would silently reopen or over-suppress it."""
        config = (ROOT / ".github" / "codeql" / "codeql-config.yml").read_text(encoding="utf-8")
        ids = re.findall(r"(?m)^\s*-\s*exclude:\n\s*id:\s*(\S+)\s*$", config)
        self.assertEqual(
            ids,
            ["cpp/poorly-documented-function", "actions/cache-poisoning/poisonable-step"],
        )

        # linux + windows carry the full boundary: conditional clean:false
        # (safe only with their branch-switch wipe step + vcpkg sentinel) plus
        # the trusted-fork cache-isolation trio.
        for job_name in ("linux", "windows"):
            with self.subTest(job=job_name):
                job = self.job("ci.yml", job_name)
                self.assertIn(
                    "clean: ${{ needs.preflight-gate.outputs.trusted_execution == 'true' }}",
                    job,
                )
                self.assertIn("VCPKG_BINARY_SOURCES=clear", job)
                self.assertIn("CCACHE_DIR=$cache_root/ccache", job)
                self.assertIn("Purge trusted-fork workspace", job)

    def test_pr_derived_checkout_refs_stay_in_the_quarantined_workflows(self) -> None:
        """#4471: CodeQL's actions/cache-poisoning/poisonable-step is excluded in
        .github/codeql/codeql-config.yml because its model cannot see the
        trusted-fork/pr-<N> quarantine. This sweep is the in-repo replacement:
        a workflow that checks out a PR-derived ref must be one of the two that
        carry the quarantine assertion. Extending the allowlist is a security
        decision, not a routine edit. Any dispatch input or job output used as a
        checkout ref counts (deliberately broad). Only `with:` blocks written
        after the `uses:` line are inspected — every checkout in this repo is
        written that way."""
        allowed = {"ci.yml", "fork-dynamic-review.yml"}
        pr_derived = re.compile(
            r"refs/pull/|github\.event\.pull_request\.head|inputs\.|needs\.[A-Za-z0-9_-]+\.outputs\."
        )
        offenders = []
        # GitHub loads BOTH extensions ("must have either a .yml or .yaml file
        # extension" — Workflow syntax docs); adversarial-review (CDX-4471-02 /
        # kimi P2) mutation-proved that globbing only *.yml lets an offending
        # *.yaml workflow pass unseen. zizmor.yml's own grep already covers
        # both (`--include='*.yml' --include='*.yaml'`) — match that pattern.
        for path in sorted(
            p for ext in ("*.yml", "*.yaml") for p in (ROOT / ".github" / "workflows").glob(ext)
        ):
            text = path.read_text(encoding="utf-8")
            # A checkout step's `with:` block: the indented lines after the
            # `uses:` line (either `- uses:` or `- name:` + `uses:` form) up to
            # the next `- ` step.
            for step in re.finditer(
                r"(?m)^[ \t]*(?:- )?uses: actions/checkout@[^\n]*\n((?:(?![ \t]*- )[ \t]+[^\n]*\n)*)",
                text,
            ):
                ref = re.search(r"(?m)^[ \t]*ref:[ \t]*(.+)$", step.group(1))
                if ref and pr_derived.search(ref.group(1)) and path.name not in allowed:
                    offenders.append(f"{path.name}: ref: {ref.group(1).strip()}")
        self.assertEqual(offenders, [])

    def test_fork_review_guard_precedes_checkout(self) -> None:
        """#4471 (adversarial-review CDX-4471-03 / kimi K3): the extraction
        test keys on step NAME only, so a future reorder that moves the
        checkout above the quarantine-ref guard would keep every existing
        assertion green while checking out unreviewed fork code first. Pin
        the ORDER, not just the presence, of the two steps."""
        review = self.job("fork-dynamic-review.yml", "linux")
        validate_at = review.find("- name: Validate immutable inputs")
        checkout_at = review.find("- name: Check out exact PR revision")
        self.assertNotEqual(validate_at, -1)
        self.assertNotEqual(checkout_at, -1)
        self.assertLess(validate_at, checkout_at)

        # macOS deliberately keeps actions/checkout's default clean:true (a
        # fresh workspace every run is a *stronger* fork-isolation boundary; the
        # conditional clean:false form is not adopted here because its
        # branch-switch wipe step + vcpkg sentinel companions are not ported to
        # macOS — cross-run incrementality is deferred). So macOS is asserted
        # for the SAME cache-isolation trio but NOT the conditional clean
        # expression — asserting that would force clean:false with no wipe
        # companion, shipping cross-run staleness.
        with self.subTest(job="macos"):
            job = self.job("ci.yml", "macos")
            self.assertNotIn(
                "clean: ${{ needs.preflight-gate.outputs.trusted_execution == 'true' }}",
                job,
            )
            self.assertIn("VCPKG_BINARY_SOURCES=clear", job)
            self.assertIn("CCACHE_DIR=$cache_root/ccache", job)
            self.assertIn("Purge trusted-fork workspace", job)

    def test_nightly_alert_does_not_open_a_merge_block_after_cancellation(self) -> None:
        nightly = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        # #4018 added an `inputs.jobs != 'windows-asan'` clause so a windows-asan-only
        # dispatch doesn't comment on the shared nightly-broken issue; !cancelled()
        # (the property this test guards) is still the leading status-check function,
        # unaffected by the AND'd clause after it.
        # #4019 added `contains(needs.*.result, 'cancelled')` so a leg that hits its
        # timeout-minutes (reported `cancelled`, not `failure`) still opens the issue.
        # It must sit INSIDE the leading !cancelled(): a whole-run cancel by an operator
        # must still open nothing. Pin both the exact guard and that property.
        guard = (
            "if: ${{ !cancelled() && inputs.jobs != 'windows-asan' && "
            "(failure() || contains(needs.*.result, 'cancelled') || "
            "needs.preflight.result == 'failure') }}"
        )
        self.assertIn(guard, nightly)
        # The property, read from the ALERT job's own if: (not from `guard` above), so a
        # future edit that keeps the text elsewhere but reorders this guard still fails.
        alert = nightly[nightly.index("\n  alert:\n") :]
        alert = alert[: alert.index("\n  close-on-green:\n")]
        alert_if = next(l.strip() for l in alert.splitlines() if l.strip().startswith("if:"))
        self.assertTrue(alert_if.startswith("if: ${{ !cancelled() && "), alert_if)
        self.assertIn("contains(needs.*.result, 'cancelled')", alert_if)

    def test_sentinel_opens_an_issue_for_untyped_failures(self) -> None:
        sentinel = (ROOT / ".github" / "workflows" / "runner-inventory-sentinel.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "if: ${{ always() && steps.check.outcome == 'failure' }}",
            sentinel,
        )
        self.assertIn("runner_control_crash", sentinel)
        self.assertIn("failed before it could emit typed evidence", sentinel)


    def test_self_hosted_runner_label_lists_are_pinned_to_a_declared_pool(self) -> None:
        """A bare [self-hosted, Linux, X64] list matches every runner carrying
        those default labels, including runners outside the inventory (a retired
        runner stayed registered and took proto-compat and cache-prune jobs).
        Every self-hosted `runs-on:` / matrix `runner:` label list must carry a
        yuzu-* pool label and be a subset of some declared runner's labels.

        Covers: inline flow lists (single or multi-line), block lists, and a
        bare `runs-on: self-hosted` string, in *.yml and *.yaml workflows.
        Skips any list containing a `${{ }}` expression. Does not cover
        `runs-on: ${{ matrix.runner }}` itself (its matrix `runner:` lists are
        scanned instead), the `runs-on: {group:, labels:}` mapping form, or
        matrix keys other than `runner:`. Labels are compared case-insensitively
        and trailing `# comments` are ignored."""
        inventory = json.loads(
            (ROOT / ".github" / "runner-inventory.json").read_text(encoding="utf-8")
        )
        declared = [set(r["labels"]) for r in inventory["expected_runners"]]
        flow = re.compile(r"^[ \t-]*(?:runs-on|runner):[ \t]*\[([^\]]*)\]", re.MULTILINE)
        block = re.compile(
            r"^[ \t]*runs-on:[ \t]*\n((?:[ \t]+-[ \t]*[^\n]+\n?)+)", re.MULTILINE
        )
        string = re.compile(
            r"^[ \t]*runs-on:[ \t]*['\"]?(self-hosted)['\"]?[ \t]*(?:#.*)?$",
            re.MULTILINE | re.IGNORECASE,
        )
        offenders: list[str] = []

        def norm(raw: str) -> str:
            return raw.split("#", 1)[0].strip().strip("'\"").lower()

        declared = [{x.lower() for x in d} for d in declared]

        def check(name: str, labels: set[str], shown: str) -> None:
            if "self-hosted" not in labels or any("${{" in x for x in labels):
                return
            pooled = any(label.startswith("yuzu-") for label in labels)
            if not pooled or not any(labels <= d for d in declared):
                offenders.append(f"{name}: {shown}")

        workflows = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
        self.assertTrue(workflows)
        for path in workflows:
            text = path.read_text(encoding="utf-8")
            for m in flow.finditer(text):
                labels = {norm(p) for p in m.group(1).split(",") if norm(p)}
                check(path.name, labels, f"[{m.group(1).strip()}]")
            for m in block.finditer(text):
                labels = {
                    norm(ln.strip()[1:])
                    for ln in m.group(1).splitlines()
                    if ln.strip().startswith("-") and norm(ln.strip()[1:])
                }
                check(path.name, labels, f"block {sorted(labels)}")
            for m in string.finditer(text):
                offenders.append(f"{path.name}: runs-on: {m.group(1)} (bare string)")
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
