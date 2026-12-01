#!/usr/bin/env python3
r"""Run the Prometheus alert-rule unit tests under promtool.

THIS SCRIPT IS THE ONLY HOME for the promtool invocation and for the pinned
image. `.github/workflows/docs-lint.yml`'s `prometheus-rules-slice` jobs call
it with `YUZU_TEST_ENABLE_PROMTOOL_DOCKER=1` (and its `prometheus-rules` job
calls `--verify-slices`), and `meson test --suite docs` calls it without, so CI
and a local run are provably the same code. That follows the
pattern this repo already uses for a CI-pulled image - `PROBE_IMAGE` in
`scripts/ci/verify-healthcheck-invariants.sh`, `PG_IMAGE` in
`scripts/ci/ensure-postgres.sh`: the pin lives in the script and the workflows
carry zero copies of it.

An alert rule is code that runs in production and never compiles, and
`promtool check rules` proves only that the PromQL parses. A rule that parses
perfectly and can never fire for the case it was written for passes it - which
is how `YuzuAuditRetentionNotRunning` shipped blind to a crash-looping server
(#2553). `test rules` is the behaviour gate.

WHY DOCKER IS OPT-IN. `scripts/ci/flake-retry.py` runs `meson test` with NO
`--suite` filter on three REQUIRED build legs, so a docker-dependent test in the
`docs` suite would put a container-registry dependency on all three. An earlier
version of this wiring did exactly that and was reverted (#2553). With the
opt-in unset and no usable native promtool this exits 77 (meson SKIP), so an
unattended leg cannot reach a registry at all.

SKIP-vs-FAIL contract, mirroring the repo's `YUZU_TEST_ENABLE_PG` convention:

  - opt-in UNSET and no usable native promtool -> exit 77 (meson SKIP). A
    developer without the toolchain is not blocked by it.
  - opt-in SET but docker unusable            -> FAIL. The operator asked for
    this path; a broken one is a real failure, never a quiet skip.
  - a usable promtool, either way             -> run it, and FAIL on a bad rule.

The opt-in takes PRECEDENCE over a native promtool, so "the opt-in runs the
pinned image" is true rather than nearly-true: a stray 3.x binary on a
self-hosted box cannot silently answer for it.

VERSION CHECK. Prometheus 3.0 made range selectors left-open, which shifts
`increase()` and `resets()` by a sample at window edges - exactly what these
cases measure - so the MAJOR is load-bearing. A `promtool` that prints no
parseable version is treated as unusable rather than trusted: without that, a
stub which only `exit 0`s reports success for every rule (measured on the
reverted first attempt). It raises the bar from any exit-0 binary named
`promtool` to one that also prints a plausible banner; it does NOT authenticate
the binary, and anyone who can place that binary already has code execution
here. The authoritative gate is the CI job, which always uses the pinned image.

Unverified and deliberately unreached: on Windows the docker branch would mount
`C:\...:/w:ro` under LOCAL SYSTEM, which nobody has tested. The opt-in keeps CI
out of that path; if you enable it there, that mount is what you are testing.

THE PUBLISHED STATUS CHECK IS NAMED "Prometheus alert rules", not
`prometheus-rules`. The latter is the JOB ID; branch protection matches on the
name. docs/testing/unit-test-conventions.md points here for this fact, so it
must stay.

CI SPLITS THE SHIPPED SUITE ACROSS RUNNERS. One 4-vCPU runner ran its slowest
shard in about 150 s against a 240 s per-call limit, and timed out whenever the
hosted runner was slow. So docs-lint.yml runs this script once per matrix leg
with `--slice I/N --report FILE`: leg I runs only every Nth case of the shipped
test file, starting at case I-1, against both the real rules and the canary's
broken copy. The extracted gate is small and runs whole in every leg. The
`prometheus-rules` job (the "Prometheus alert rules" check) then runs
`--verify-slices DIR --slices N` over the legs' reports, and that is what turns
N partial runs back into evidence about the whole suite: every leg reported,
the legs' cases together cover every case in the file, and at least one leg's
canary reddened. A leg on its own proves only its slice - its check can be
green while its canary stayed green, because the cases that catch the mutation
may sit in another slice - so ONLY the aggregate "Prometheus alert rules" check
is evidence about the suite: never make the per-slice checks required on their
own. That is also why `--slice` refuses to run without `--report`. The
aggregate's log line, kept for the repo's log retention, is the retained
record; the leg reports are short-lived artifacts that only feed it. A file
the shard planner refuses fails every leg at once rather than running whole. A
run without `--slice` (meson, a developer) behaves exactly as before. To
reproduce one red leg locally:
`YUZU_TEST_ENABLE_PROMTOOL_DOCKER=1 python3 tests/prometheus/run_promtool_tests.py
--slice I/N --report /tmp/slice.json`, where N is the length of the
`prometheus-rules-slice` matrix in docs-lint.yml and I the red leg's number.

`--selftest` exercises the pure logic - version parsing, docker argv
construction, the vacuity verdict, the test-file sharding and slicing and the
sliced canary (against a fake promtool), the slice-report verifier, and the
assertion COUNTER itself against
synthetic docs with known answers - with no promtool, no docker and no network, matching `scripts/ci/flake-retry.py
--selftest` and `scripts/ci/check-plugin-spawn-lexical.sh --selftest`.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

SKIP = 77


class CaseFacts(NamedTuple):
    """What the test file declares. `assertions` is the load-bearing one."""
    cases: int
    assertions: int
    caseless: int

# Pinned as tag@digest, the form this repo uses elsewhere (`busybox:1.37@sha256:`,
# `postgres:18.4-bookworm@sha256:`): the tag keeps the version readable for a
# human and an updater, the digest is what actually gets pulled. This is
# promtool 3.13.1, the build these cases were written and mutation-checked
# against. Note `prom/prometheus:3.13.1` is not a tag Docker Hub publishes - the
# registry uses a `v` prefix.
PROMTOOL_IMAGE = (
    "prom/prometheus:v3.13.1@sha256:"
    "3c42b892cf723fa54d2f262c37a0e1f80aa8c8ddb1da7b9b0df9455a35a7f893"
)

# The only major whose range-selector semantics these cases were validated
# against. A different major SKIPs rather than silently passing.
PINNED_MAJOR = 3

DOCKER_OPT_IN = "YUZU_TEST_ENABLE_PROMTOOL_DOCKER"

# (attempt, sleep-after) - one home, so the failure message cannot drift from it.
PULL_LADDER = ((1, 15), (2, 0))
PULL_ATTEMPTS = len(PULL_LADDER)

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES = "docs/prometheus/yuzu-alerts.yml"
TESTS = "tests/prometheus/yuzu-alerts.test.yml"

# Marker-extraction of the commented-out yuzu-guardian-journal group (#2340
# CH-2 + CH-5-PROM). RULES' own REASON 2 (see its "DISABLED" preamble) means
# this group stays commented in production past the prefer_spark cutover -
# extraction lets promtool verify it anyway, off a temp-materialized copy
# this script writes fresh every run. RULES itself is never uncommented.
EXTRACT_GROUP = "yuzu-guardian-journal"
EXTRACT_BEGIN = f"# PROMTOOL-EXTRACT-BEGIN: {EXTRACT_GROUP}"
EXTRACT_END = f"# PROMTOOL-EXTRACT-END: {EXTRACT_GROUP}"
EXTRACTED_RULES = "tests/prometheus/generated/yuzu-guardian-journal-extracted.rules.yml"
EXTRACTED_TESTS = "tests/prometheus/yuzu-guardian-journal-extracted.test.yml"

# Mutation target for the extracted gate's own canary. TelemetryDark is the
# one rule in the group RULES' own preamble calls out as able to be sound
# today (a server-owned pipeline-health counter, not a fleet sum of agent
# monotonics), so it is the rule CH-5-PROM actually pins. Uniqueness is
# checked the same way CANARY_FROM is below (exactly one, or fail closed);
# no indent-anchoring needed - the extracted block is ~220 lines, not 3800,
# and this guard clause appears nowhere else in it.
EXTRACTED_CANARY_FROM = "and on() yuzu_fleet_agents_healthy > 0"
EXTRACTED_CANARY_TO = "and on() yuzu_fleet_agents_healthy > 999999999999"

# Namespace/resource limits: the container parses a test file a fork PR can
# control. The mount is read-only and no credential is present, so the bound is
# runner CPU and time, but there is no reason for this to have a network.
#
# The `--tmpfs /tmp` is REQUIRED, not belt-and-braces: `promtool test rules`
# creates a `/tmp/test_storage<n>` TSDB per case, so `--read-only` alone fails
# every case with "read-only file system". Measured, not predicted. Keeping the
# rootfs read-only and giving `/tmp` an ephemeral noexec mount is the pairing
# that actually works.
DOCKER_HARDENING = [
    "--network", "none",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
    "--pids-limit", "256",
    "--memory", "1g",
    # Belt-and-braces: the image already runs as uid 65534 with no effective
    # capabilities, so there is nothing here to escalate to. Cheap to state.
    "--security-opt", "no-new-privileges",
]


def gh_error(msg: str) -> None:
    """Surface a failure as a GitHub Actions annotation when running in one."""
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::error::{msg}", flush=True)


def gh_warning(msg: str) -> None:
    """Surface a warning as a GitHub Actions annotation when running in one."""
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::warning::{msg}", flush=True)


def retune_warning_due(argv: list[str], elapsed: float, timeout: int) -> bool:
    """True when a finished call is a `promtool test rules` call (argv ends
    `test rules <file>`) that used more than half its limit."""
    return argv[-3:-1] == ["test", "rules"] and elapsed > timeout / 2


def run(argv: list[str], timeout: int = 300, quiet: bool = False) -> tuple[int, str]:
    """Run promtool, echo its output, and return `(rc, combined output)`.

    The output is returned because promtool's exit code is not sufficient
    evidence on its own - see `check_gate_output`.
    """
    print("+ " + " ".join(argv), flush=True)
    # errors="replace": a decode error in promtool's output must not become an
    # uncaught traceback in place of a clean pass/fail.
    # timeout: output is captured, not streamed, so a wedged registry or
    # container would otherwise print NOTHING until the job's own 10-minute
    # timeout killed it -- reporting as "the gate timed out" rather than naming
    # what hung.
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, cwd=REPO_ROOT, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        msg = f"timed out after {timeout}s: {' '.join(argv)}"
        print(f"FAIL: {msg}", flush=True)
        gh_error(msg)
        return 1, ""
    # Elapsed vs limit on EVERY finished call, quiet or not (#7191): the margin
    # against the per-call limit was invisible, so a shard creeping toward it
    # looked identical to a healthy one until it finally timed out. One line,
    # written in ONE write() call, so parallel shards do not interleave mid-line.
    elapsed = time.monotonic() - started
    sys.stdout.write(f"elapsed {elapsed:.1f}s of {timeout}s limit "
                     f"(rc {proc.returncode}): {argv[-1]}\n")
    sys.stdout.flush()
    # THE RE-TUNE SIGNAL. Past half its limit a `test rules` call is one slow
    # runner away from timing out - the state the single job sat in,
    # unannounced, before #7191 and again before the slice split. A warning
    # annotation surfaces it on the run's summary without anyone reading four
    # leg logs. Only `test rules` calls, whose cost the slice count controls,
    # and only in GitHub Actions: a developer's unsliced local run is
    # expected to be slower and has nothing to re-tune.
    if retune_warning_due(argv, elapsed, timeout):
        gh_warning(f"`promtool test rules` took {elapsed:.0f}s of its {timeout}s limit "
                   f"(over half): {argv[-1]}. Raise the slice count before it starts "
                   f"timing out: add a leg to prometheus-rules-slice's matrix in "
                   f".github/workflows/docs-lint.yml AND raise PROMTOOL_SLICES to match.")
    out = proc.stdout + proc.stderr
    if out and not quiet:
        print(out, end="" if out.endswith("\n") else "\n", flush=True)
    return proc.returncode, out


# `promtool test rules` runs its cases one after another in ONE process and is
# CPU-bound (it builds a TSDB per case and evaluates every rule over each
# window). Measured with promtool 3.13.1 (the pinned image), 289 cases / 181
# rules, local docker pinned to 4 CPUs (--cpuset-cpus 0-3): 86 s as one process,
# 30 s as 4 parallel processes over a round-robin split. In CI the unsplit call
# took about 118 s and 120 s on two green docs-lint runs (40663221423,
# 40688324438; measured between the log lines around the call) against the
# 120 s per-call timeout it had then, and timed out on others. Capped at
# min(4, os.cpu_count()): a public-repo ubuntu-24.04 runner has 4 vCPUs
# (cflite-pr.yml). cpu_count ignores CPU affinity and cgroup quotas, which only
# over-counts on a pinned or quota-limited box; the cap bounds that.
TEST_SHARDS = max(1, min(4, os.cpu_count() or 1))

# Per-call limit for `promtool test rules` (each shard, and the canary's run).
# 120 -> 240 for #7191. After sharding, one of four shards intermittently ran
# past 120 s on CI while the other three passed (see #7191 for the failing
# runs). The image pull is outside this limit (about 3 s in those jobs), so the
# 120 s went on the `docker run` itself. The unsplit call measured 118 s / 120 s
# against this same limit before sharding, so a 4-way split should have left
# about 4x headroom; that it did not shows a shard can be several times slower
# than the local 30 s, but WHY (a slow runner, an uneven split, or a stall) is
# not established. 240 s is simply 2x the old limit. It is not derived from a
# measured shard cost: the per-shard `elapsed` line `run()` now prints is how
# to re-tune it from real data. A stalled call still fails, but now after 240 s
# rather than 120 s. `check rules` calls stay at 120 s: they are a parse,
# measured in seconds. THE LADDER MUST FIT INSIDE THE TIMEOUTS THAT
# ENCLOSE IT: a gate is now 120 + 240 + 240 + 120 = 720 s - see main()'s ladder
# comment, meson's `timeout:` and docs-lint.yml's `timeout-minutes`.
TEST_RULES_TIMEOUT = 240


_YAML_MERGE_TAG = "tag:yaml.org,2002:merge"


def _signature(yaml, node):
    """What promtool's YAML reader can see of `node`: every scalar's tag,
    quoting style and spelled text, and the shape around them. Raises
    ValueError on a merge key, which PyYAML expands and promtool may not."""
    if isinstance(node, yaml.ScalarNode):
        if node.tag == _YAML_MERGE_TAG:
            raise ValueError("merge key")
        return ("s", node.tag, node.style, node.value)
    if isinstance(node, yaml.SequenceNode):
        return ("q", node.tag, tuple(_signature(yaml, c) for c in node.value))
    return ("m", node.tag, tuple((_signature(yaml, k), _signature(yaml, v))
                                 for k, v in node.value))


# Two of `plan_shards`' refusal reasons that `slice_refusal` treats differently
# from the rest; shared constants so the two functions cannot drift apart.
_PLAN_TOO_FEW_CASES = "it has fewer than two cases, or only one shard is allowed"
_PLAN_NO_PYYAML = "PyYAML is not installed"


class _Refuse(Exception):
    """`plan_shards` cannot split the file safely; the message says why."""


def plan_shards(text: str, max_shards: int) -> tuple[list[str] | None, str]:
    """Split the test file `text` into up to `max_shards` complete test files.

    Returns `(shard_texts, "")`, or `(None, reason)` when the file cannot be
    split SAFELY; the caller then lets promtool read the original.

    A SHARD IS THE ORIGINAL TEXT WITH THE OTHER CASES CUT OUT. Nothing is
    parsed into Python values and written back, and nothing is re-emitted.
    Reviews found five ways a re-emitted shard passes (rc 0) where the unsplit
    file fails (rc 1) on the pinned promtool. In each, re-emission launders
    something promtool's reader (Go yaml v2) rejects or types differently from
    PyYAML:
      - a repeated mapping key (PyYAML keeps the last value);
      - YAML 1.1 coercion (`on`, `0755`, `1.10`, `2026-01-01T00:00:00Z`);
      - a quoted string written back plain (`'0.1e1'` becomes a float);
      - an explicit tag dropped as redundant (`!!str 1e0` becomes a float);
      - an escape PyYAML accepts and Go rejects (a backslash-slash inside double
        quotes is rewritten without the backslash).
    Each fix closed one instance and the next review found another, so the fix
    is to keep every case's bytes exactly as written: whatever promtool does
    with a case, it does the same with it in a shard.

    The seam is the `tests:` block sequence. Each item runs from the start of
    the line holding its `- ` to the start of the next item's line, the head
    (everything before the first item) and the tail (everything after the last)
    are repeated in every shard, and an item that does not begin on its dash's
    line, or a flow-style `tests:`, is refused. The result is not trusted: each
    shard's text is parsed and its (kind, tag, style, text) signature must equal
    the original node tree with only that shard's cases, else None. Also
    refused, so promtool gives the verdict on the file as written: a repeated
    key (PyYAML's loader keeps the last; the `Strict` loader subclass rejects
    it), an anchor or alias, a
    merge key, a duplicate or non-sequence `tests`, unparseable text, no
    PyYAML, fewer than two cases, and any unexpected error in this function.
    """
    try:
        import yaml
    except ImportError:
        return None, _PLAN_NO_PYYAML

    class Strict(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            if isinstance(node, yaml.MappingNode):
                self.flatten_mapping(node)
                keys = [self.construct_object(k, deep=True) for k, _ in node.value]
                if len(set(keys)) != len(keys):
                    raise yaml.constructor.ConstructorError(
                        None, None, "duplicate mapping key", node.start_mark)
            return super().construct_mapping(node, deep)

    try:
        try:
            doc = yaml.load(text, Loader=Strict)  # noqa: S506 - SafeLoader subclass
        except (yaml.YAMLError, ValueError, TypeError, RecursionError) as ex:
            raise _Refuse(f"it does not load strictly ({type(ex).__name__}: a repeated "
                          f"key, unparseable text or an unsupported value)") from ex
        if any(isinstance(e, yaml.NodeEvent) and e.anchor is not None
               for e in yaml.parse(text)):
            raise _Refuse("it uses an anchor or alias")
        root = yaml.compose(text)
        if not isinstance(doc, dict) or not isinstance(root, yaml.MappingNode):
            raise _Refuse("it is not a single mapping")
        cases = doc.get("tests")
        at = [i for i, (k, _) in enumerate(root.value)
              if isinstance(k, yaml.ScalarNode) and k.value == "tests"]
        if len(at) != 1 or not isinstance(cases, list):
            raise _Refuse("`tests` is missing, repeated or not a list")
        index = at[0]
        key_node, seq = root.value[index]
        n = min(max_shards, len(cases))
        if n <= 1:
            raise _Refuse(_PLAN_TOO_FEW_CASES)
        if (not isinstance(seq, yaml.SequenceNode) or len(seq.value) != len(cases)
                or seq.flow_style):
            raise _Refuse("`tests` is not a block sequence")

        # Where each case begins: the start of the line holding its "- ".
        starts, dash_cols = [], set()
        for item in seq.value:
            at_idx = item.start_mark.index
            line_start = text.rfind("\n", 0, at_idx) + 1
            prefix = text[line_start:at_idx]
            if not re.fullmatch(r" *- +", prefix):
                raise _Refuse("a case is not a '- ' entry starting its own line (a null item, "
                          "an empty entry, or a line ending other than LF)")
            starts.append(line_start)
            dash_cols.add(prefix.index("-"))
        if len(dash_cols) != 1 or starts != sorted(set(starts)):
            raise _Refuse("the cases are not aligned one per line")
        end = seq.end_mark.index
        if end > 0 and text[end - 1] != "\n":
            nl = text.find("\n", end)
            end = len(text) if nl == -1 else nl + 1
        bounds = starts + [end]
        pieces = [text[bounds[i]:bounds[i + 1]] for i in range(len(starts))]
        head, tail = text[:starts[0]], text[end:]

        shards = []
        for k in range(n):
            shard_text = head + "".join(pieces[k::n]) + tail
            part = yaml.SequenceNode(seq.tag, seq.value[k::n], seq.start_mark,
                                     seq.end_mark, flow_style=seq.flow_style)
            entries = list(root.value)
            entries[index] = (key_node, part)
            want = yaml.MappingNode(root.tag, entries, root.start_mark,
                                    root.end_mark, flow_style=root.flow_style)
            if _signature(yaml, yaml.compose(shard_text)) != _signature(yaml, want):
                raise _Refuse("a shard did not parse back to the cases it was cut for")
            shards.append(shard_text)
    except _Refuse as why:
        return None, str(why)
    except Exception as ex:  # noqa: BLE001 - any planner failure means: let promtool read the original
        return None, f"the planner failed ({type(ex).__name__})"
    return shards, ""


def parse_slice(arg: str) -> tuple[int, int]:
    """`"I/N"` -> `(I, N)`, 1 <= I <= N, N >= 2. Raises ValueError otherwise.

    1-based so the number in a CI job's name is the number it passes. N == 1 is
    refused rather than read as "the whole file": a one-slice matrix would put
    the aggregation machinery around a run that needs none, and a typo is the
    likelier cause.
    """
    m = re.fullmatch(r"([1-9]\d*)/([1-9]\d*)", arg)
    if not m:
        raise ValueError(f"--slice wants I/N (for example 2/4), got {arg!r}")
    i, n = int(m.group(1)), int(m.group(2))
    if n < 2 or i > n:
        raise ValueError(f"--slice {arg}: need 1 <= I <= N and N >= 2")
    return i, n


def cut_slice(text: str, part: tuple[int, int]) -> tuple[str | None, list[int] | None, str]:
    """Slice I of N of the test file `text`: `(slice_text, case_indices, "")`.

    The slice is `plan_shards(text, N)[I-1]`, so it is cut by the same
    byte-preserving, re-verified planner as a shard and holds the cases at
    0-based indices I-1, I-1+N, I-1+2N... (`plan_shards` checks each cut against
    exactly that `seq.value[k::n]` selection). Returns `(None, None, reason)`
    when the file cannot be cut into N slices - the planner refused it, or it has
    fewer than N cases - and the caller then runs the WHOLE file in this leg; the
    report then claims every case, so the verifier still sees full coverage.
    That whole-file path is only usable for a SMALL file: the 572-case suite
    run unsplit in one process far exceeds the per-call limit. So a CI leg
    whose file the planner refuses fails at once (`slice_refusal`, called from
    `main`) instead of timing out in every leg with the reason buried above;
    the whole-file path remains for a file with fewer cases than slices.

    PURE, so `run_test_rules` (what the leg runs) and `write_slice_report` (what
    the leg claims it ran) compute the same answer from the same bytes.
    """
    i, n = part
    slices, why = plan_shards(text, n)
    if slices is None:
        return None, None, why
    if len(slices) != n:
        return None, None, f"it has fewer than {n} cases"
    import yaml  # plan_shards succeeded, so PyYAML is present and the text loads
    total = len(yaml.safe_load(text)["tests"])
    return slices[i - 1], list(range(i - 1, total, n)), ""


def slice_refusal(part: tuple[int, int], tests_rel: str | None = None) -> str | None:
    """The FAIL message for a CI slice whose test file the shard planner will
    not cut at all, else None. A file too small to split is NOT a refusal: one
    with fewer cases than slices (the planner cuts it into fewer pieces), or
    with zero or one cases, when that is the planner's ONLY objection - each
    leg runs all of it, cheap at that size, and the gate's own vacuity check
    judges an empty one. Below two cases only the planner's LOAD-level
    refusals still apply - an anchor or alias, or a repeated key - because it
    checks the case count before the layout ones; a one-case file with a merge
    key or a flow-style `tests:` therefore runs whole, as written, which is
    harmless (nothing is cut, so promtool sees the original bytes). Without
    PyYAML nothing can be cut and the message says to install it.

    Why fail rather than fall back: run unsplit, the whole suite times out in
    every leg, and the reason the planner gave scrolls past above four
    identical timeout failures. The planner refuses only what it cannot cut
    byte-for-byte (an anchor or alias, a repeated key, a merge key, a
    flow-style `tests:` - see `plan_shards`); restructure the file, or run it
    without `--slice` to see promtool's own verdict on it.
    """
    rel = TESTS if tests_rel is None else tests_rel
    try:
        with open(REPO_ROOT / rel, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except (OSError, ValueError) as ex:
        return f"FAIL: --slice {part[0]}/{part[1]}: cannot read {rel} ({ex})"
    slices, why = plan_shards(text, part[1])
    if slices is None:
        if why == _PLAN_NO_PYYAML:
            return (f"FAIL: --slice {part[0]}/{part[1]} needs PyYAML to cut {rel} into "
                    f"slices; install it (requirements-ci.txt)")
        if why == _PLAN_TOO_FEW_CASES:
            return None  # too small to split: every leg runs all of it
        return (f"FAIL: --slice {part[0]}/{part[1]}: {rel} cannot be cut into "
                f"slices: {why}. Running it whole would exceed the per-call limit in "
                f"every leg. Restructure the file, or run "
                f"tests/prometheus/run_promtool_tests.py without --slice to see "
                f"promtool's verdict on it.")
    return None


def run_test_rules(promtool_argv: list[str], tests_argv: str, tests_host: Path, *,
                   timeout: int, quiet: bool = False,
                   part: tuple[int, int] | None = None) -> tuple[int, str]:
    """`promtool test rules` over `tests_host`, split across parallel processes.

    With `part` = (I, N) it runs only slice I of N (`cut_slice`), still split
    across parallel processes; when the file cannot be cut it runs all of it.
    Under `--slice`, `main` has already refused a file the planner cannot cut
    (`slice_refusal`), so in CI that fallback is reached only for a file with
    fewer cases than slices.
    A slice the shard planner will not split further (one case, say) runs as a
    single temp file - never as the original, which would run every case.

    `tests_argv` is the same file as promtool sees it (a /w/... path under
    docker, the host path natively); `tests_host` is where THIS process can read
    it. `plan_shards` produces the shard texts; each is written BESIDE the
    original so its `rule_files:` resolves to the same rules file - promtool
    resolves it relative to the test file. A shard is deleted when the run ends.

    Returns `(rc, combined output)` like `run()`: rc is the first non-zero shard
    rc, and the output is every shard's, so `check_gate_output`'s "no file match
    pattern" scan covers all of them. When `plan_shards` refuses it runs the
    ORIGINAL file unsplit, so promtool gives the verdict, and prints the reason.
    A refused file costs speed only. Without PyYAML `gate()`'s strict
    `inspect_test_file` then fails the run.
    """
    shard_texts, why = None, "the file could not be read"
    sliced = None
    try:
        # newline="" keeps the file's own line endings, so a shard is a byte-exact
        # cut of the original and no platform translates it on the way out.
        with open(tests_host, encoding="utf-8", newline="") as fh:
            text = fh.read()
        if part is not None:
            sliced, covered, slice_why = cut_slice(text, part)
            if sliced is None:
                print(f"slice {part[0]} of {part[1]}: running ALL of "
                      f"{Path(tests_argv).name}: {slice_why}", flush=True)
            else:
                print(f"slice {part[0]} of {part[1]}: {len(covered)} case(s) of "
                      f"{Path(tests_argv).name}", flush=True)
                text = sliced
        shard_texts, why = plan_shards(text, TEST_SHARDS)
        if shard_texts is None and sliced is not None:
            # The slice must run as itself: falling back to the original here
            # would run every case in every leg.
            shard_texts, why = [sliced], ""
    except (OSError, ValueError):
        pass
    if shard_texts is None:
        print(f"running {Path(tests_argv).name} unsplit: {why}", flush=True)
        return run(promtool_argv + ["test", "rules", tests_argv],
                   timeout=timeout, quiet=quiet)

    print(f"sharding {Path(tests_argv).name} into {len(shard_texts)} parallel "
          f"promtool runs", flush=True)
    argv_dir = tests_argv[:len(tests_argv) - len(Path(tests_argv).name)]
    paths: list[Path] = []
    try:
        for shard_text in shard_texts:
            fd, name = tempfile.mkstemp(dir=tests_host.parent, prefix=".promtool-shard-",
                                        suffix=".test.yml")
            path = Path(name)
            paths.append(path)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(shard_text)
            # Same umask hazard as build_canary_tree: uid 65534 must be able to
            # read it through the read-only mount.
            path.chmod(0o644)
        with ThreadPoolExecutor(max_workers=len(paths)) as pool:
            results = list(pool.map(
                lambda path: run(promtool_argv + ["test", "rules", argv_dir + path.name],
                                 timeout=timeout, quiet=True),
                paths))
    finally:
        for path in paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass  # a transient hold (AV/indexer); .gitignore covers a leftover
    out = "".join(o if o.endswith("\n") or not o else o + "\n" for _, o in results)
    if out and not quiet:
        print(out, end="", flush=True)
    return next((rc for rc, _ in results if rc), 0), out


def check_gate_output(check_out: str, test_out: str,
                      facts: CaseFacts | None, *,
                      tests_label: str = TESTS) -> str | None:
    """The reason this run proves nothing, or None if it is real evidence.

    PROMTOOL EXITS 0 ON AN EMPTY RUN, and that is the whole reason this function
    exists. Measured on 3.13.1:

      `test rules` against a `rule_files:` glob matching no file prints
      "WARNING: no file match pattern <path>" and then "SUCCESS", rc 0.
      A test file whose `tests:` list is empty also prints "SUCCESS", rc 0.
      A test file whose cases have NO ASSERTION BLOCKS also prints "SUCCESS",
      rc 0 - and that one got through an earlier version of this function,
      which counted cases (#2553, Gate 5).

    So an edit that leaves the cases in place but removes what they assert -
    commented out while debugging, lost in a merge - turns this gate green
    having validated 62 rules and checked none of them. A green check that
    proves nothing is worse than no check, because it is reported as evidence.

    NOTE the decoy case - `rule_files:` naming some OTHER existing rules file -
    needs no check HERE, but not because it is inherently self-detecting. It is
    caught TODAY because the suite happens to assert that specific alertnames
    FIRE, and those do not exist in another file, so promtool exits non-zero on
    its own. NOTHING ENFORCES THAT PROPERTY - 10 of the 23 current assertions are
    negative (`exp_samples: []`) and pass against any rules at all, including
    none. Measured: a decoy glob plus negative-only assertions passes this whole
    function. What actually closes it is the canary in `gate()`, not this
    paragraph. An earlier revision reimplemented Go's
    `filepath.Glob` to catch it and that seam produced FOUR findings of its own
    (a false-PASS, a decoy widening, a case-sensitivity bug and the boundary
    objection itself). Deleted rather than maintained.
    """
    if "no file match pattern" in test_out:
        return ("`test rules` matched NO rule file - its `rule_files:` path is "
                "stale, so zero rules were loaded and every case vacuously "
                "passed. promtool exits 0 for this; the gate must not.")
    m = re.search(r"SUCCESS:\s*(\d+)\s+rules found", check_out)
    if not m:
        return ("`check rules` did not report a rule count; cannot confirm any "
                "rule was loaded.")
    if int(m.group(1)) == 0:
        return "`check rules` loaded 0 rules - nothing was validated."
    if facts is not None:
        if facts.cases == 0:
            return f"{tests_label} declares no test cases - nothing was asserted."
        if facts.assertions == 0:
            return (f"{tests_label} declares {facts.cases} case(s) and ZERO assertions "
                    f"- promtool exits 0 on that, so the run validated the rules "
                    f"and checked none of them.")
        if facts.caseless:
            return (f"{tests_label} has {facts.caseless} case(s) with no assertion "
                    f"block; each is dead weight that reads as coverage.")
    return None


def inspect_test_file(tests_rel: str = TESTS, *, strict: bool = True) -> CaseFacts | None:
    """What the test file actually asserts. `strict` decides the no-parser case.

    STRICT IS KEYWORD-ONLY ON PURPOSE. The two mistakes are not symmetric: a new
    GATE caller that forgot the flag would ship a silent false green - the defect
    this branch has now had four times - while a new TEST caller that forgot it
    would break a leg loudly on its own PR. Silent-and-indefinite is the worse
    failure, so the default is strict and the parameter cannot be passed by
    position at all.

    A MISSING PARSER AND AN UNPARSEABLE FILE ARE DIFFERENT. Without PyYAML the
    assertion counts genuinely cannot be answered. Under `strict` that FAILS -
    `gate()` is about to call a promtool exit 0 evidence and must not do so on a
    disabled guard. An earlier revision said instead that a missing parser "must
    not redden the gate", and that sentence is exactly what both external
    reviewers blocked on; it is quoted here only so nobody restores it. Under
    `strict=False` - `--selftest`, which must need no toolchain - it returns None
    with a note. Either way, a file that is PRESENT and does not parse is a
    failure: the suite promtool just ran is not the suite this repo thinks it has.

    The `rule_files` read exists because `check rules` validates a hardcoded path
    while `test rules` loads whatever the test file names. Repointing that at
    another EXISTING rules file produces no promtool warning at all, so nothing
    else notices the cases stopped covering the rules that were validated.
    """
    try:
        import yaml  # noqa: PLC0415 - see below
    except ImportError:
        # FAIL CLOSED ON THE GATE PATH. Without PyYAML the assertion-count checks
        # cannot run, and those are the whole reason a green promtool exit counts
        # as evidence - promtool itself exits 0 on a suite that asserts nothing.
        #
        # An earlier revision fail-closed only when the docker opt-in was set, on
        # the reasoning that an unset opt-in meant a developer running it by hand
        # who should not be blocked. That was wrong, and BOTH external reviewers
        # blocked on it independently (#2553): a native promtool of the pinned
        # major reaches this function with the opt-in UNSET, so the guard
        # switched itself off on exactly the path the docstring promises will
        # "run it, and FAIL on a bad rule". Reproduced three times - a fake
        # major-3 promtool, PyYAML blocked, a case with no assertion blocks, and
        # the harness exited 0.
        #
        # STRICT IS THE GATE PATH ONLY. `gate()` is about to call a promtool exit
        # 0 evidence, so a disabled guard there must fail. `--selftest` asserts
        # pure logic and is registered as its own meson entry that runs on all
        # three REQUIRED legs with no toolchain at all - making THAT depend on
        # PyYAML would break a leg, which is the policy floor. The first cut of
        # this fix did exactly that: measured, `--selftest` exited 1 with the
        # import blocked. All three legs happen to install PyYAML via
        # requirements-ci.txt today, so it was not live - but the selftest is
        # supposed to need nothing, and a fix that survives only by luck is not
        # a fix.
        if not strict:
            print("note: PyYAML unavailable; skipping the shipped-file checks",
                  flush=True)
            return None
        sys.exit(
            "FAIL: PyYAML is unavailable, so the assertion-count checks cannot "
            "run - and those are what stop a suite that asserts nothing from "
            "reporting success. Refusing to call a promtool exit 0 evidence on a "
            "weakened gate. Install PyYAML (`pip install pyyaml`), or unset any "
            "promtool from PATH to skip these tests instead."
        )
    try:
        with (REPO_ROOT / tests_rel).open(encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as ex:
        sys.exit(f"FAIL: {tests_rel} is present but could not be parsed ({ex}).")
    if not isinstance(doc, dict):
        sys.exit(f"FAIL: {tests_rel} did not parse to a mapping (got {type(doc).__name__}).")
    return count_assertions(doc)


def count_assertions(doc: dict) -> CaseFacts:
    """COUNT ASSERTIONS, NOT CASES.

    A case whose `promql_expr_test:` block is removed still counts as a case,
    and promtool still exits 0. MEASURED (#2553, Gate 5): stripping every
    assertion block while keeping all the cases produced `SUCCESS: 62 rules
    found`, `test rules` SUCCESS and rc 0 - the exact false-green this guard
    exists to stop, reached through the guard itself.

    SPLIT OUT SO `--selftest` CAN EXERCISE IT, and that split is the finding
    that forced it. The first version of this guard was tested only through
    `check_gate_output` with HAND-BUILT `CaseFacts`, so the counting loop - the
    half that actually broke - had no coverage at all: re-injecting the
    count-the-cases bug left `--selftest` printing `ok`. Shape assertions
    against the real file cannot catch it either, because the buggy counter
    produces the same shape. Only a synthetic doc with a KNOWN answer can.

    SCOPE, stated because the name overpromises: this counts the structural
    PRESENCE of assertion blocks. It does not and will not judge their content.
    A case asserting `exp_samples: []` against an alertname that does not exist
    is vacuous and counts here as a real assertion. Validating content means
    reimplementing promtool's semantics, which is the seam that produced a
    false-PASS and was deleted; the defence against vacuous assertions is that
    the suite carries positive FIRE assertions, which redden on a rename.
    """
    tests = doc.get("tests") or []
    assertions = 0
    caseless = 0
    for case in tests:
        if not isinstance(case, dict):
            continue
        n = (len(case.get("promql_expr_test") or [])
             + len(case.get("alert_rule_test") or []))
        assertions += n
        if n == 0:
            caseless += 1
    return CaseFacts(cases=len(tests), assertions=assertions, caseless=caseless)


def extract_marked_block(text: str, begin: str, end: str) -> str:
    """Pull the single BEGIN/END-marked block out of `text`, strip its
    comment prefix, and return it as a standalone value for a `groups:` key
    (still needs that key prepended and each line re-indented by the
    caller - see `build_extracted_rules_text`).

    PURE FUNCTION, no filesystem, so `--selftest` can drive it against
    synthetic text with known answers - the same split `count_assertions`
    uses, for the same reason: a bug in the extraction logic itself needs a
    KNOWN answer to redden against, not just the shipped file's shape.

    FAILS CLOSED (raises ValueError) on exactly the defect class this
    machinery exists to catch - a silently-wrong extraction that promtool
    would still exit 0 on:
      - the begin/end marker missing, or present more than once (a moved or
        duplicated marker mutates the wrong span, or none);
      - the end marker not after the begin marker;
      - zero lines between the markers, or only blank ones (nothing to
        extract);
      - a line between the markers that is not a comment - either exactly
        "  #" (a blank line inside the commented block) or prefixed "  # "
        - which means the markers now straddle something that was never
          YAML-shaped (see yuzu-alerts.yml's EXTRACT ANCHOR comment: this is
          the exact shape of the trailing "remaining counters" prose bug the
          markers are placed to avoid).
    """
    lines = text.splitlines()
    begins = [i for i, ln in enumerate(lines) if ln.strip() == begin]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == end]
    if len(begins) != 1:
        raise ValueError(f"expected exactly one {begin!r} marker, found {len(begins)}")
    if len(ends) != 1:
        raise ValueError(f"expected exactly one {end!r} marker, found {len(ends)}")
    b, e = begins[0], ends[0]
    if e <= b:
        raise ValueError(
            f"end marker at line {e + 1} is not after begin marker at line {b + 1}")
    block = lines[b + 1:e]
    if not block:
        raise ValueError("no lines between the markers - empty extraction")
    stripped = []
    for i, ln in enumerate(block):
        if ln == "  #":
            stripped.append("")
        elif ln.startswith("  # "):
            stripped.append(ln[4:])
        else:
            raise ValueError(
                f"line {b + 2 + i} between the markers is not a '  # '-prefixed "
                f"comment line: {ln!r}")
    if not any(s.strip() for s in stripped):
        raise ValueError("extraction contained only blank lines")
    return "\n".join(stripped)


def build_extracted_rules_text(rules_text: str) -> str:
    """The extracted `yuzu-guardian-journal` group, wrapped as a standalone
    rules file. Raises ValueError on the same conditions as
    `extract_marked_block`; the caller decides how to fail closed."""
    block = extract_marked_block(rules_text, EXTRACT_BEGIN, EXTRACT_END)
    indented = "\n".join(("  " + ln if ln else ln) for ln in block.split("\n"))
    return f"groups:\n{indented}\n"


def materialize_extracted_rules() -> None:
    """Write the extracted group to `EXTRACTED_RULES`, fresh every run. This
    is a generated artifact (gitignored), never the committed RULES file -
    the production group stays commented; this is a temp-materialized copy
    promtool can actually load.

    FAILS CLOSED on the extraction itself (see `extract_marked_block`) and,
    separately, on the wrapped result not parsing as a single non-empty
    `groups:` entry with at least one rule - the "zero rules parsed" leg of
    Part 1's fail-closed set, checked HERE with PyYAML rather than left to
    promtool's own `SUCCESS: 0 rules found` path, because a YAML syntax
    error in the wrapped text (as opposed to a structurally-empty one) would
    otherwise surface as an opaque promtool parse failure instead of naming
    what this script did wrong.

    PyYAML is required on this path unconditionally - this only ever runs
    right before a real promtool invocation (`gate()` is about to call that
    invocation's exit 0 evidence), so a missing parser here must fail the
    same way `inspect_test_file(strict=True)` already does, not skip.
    """
    try:
        import yaml  # noqa: PLC0415 - see below
    except ImportError:
        sys.exit(
            "FAIL: PyYAML is unavailable, so the extracted-group rules file "
            "cannot be validated before handing it to promtool. Install "
            "PyYAML (`pip install pyyaml`), or unset any promtool from PATH "
            "to skip these tests instead."
        )
    rules_text = (REPO_ROOT / RULES).read_text(encoding="utf-8")
    try:
        wrapped = build_extracted_rules_text(rules_text)
    except ValueError as ex:
        sys.exit(
            f"FAIL: could not extract the {EXTRACT_GROUP!r} block from {RULES}: {ex}"
        )
    try:
        doc = yaml.safe_load(wrapped)
    except yaml.YAMLError as ex:
        sys.exit(
            f"FAIL: the extracted {EXTRACT_GROUP!r} block does not parse as YAML "
            f"once unwrapped ({ex})."
        )
    groups = isinstance(doc, dict) and doc.get("groups")
    rules = (isinstance(groups, list) and len(groups) == 1
             and isinstance(groups[0], dict) and groups[0].get("rules"))
    if not rules:
        sys.exit(
            f"FAIL: the extracted {EXTRACT_GROUP!r} block did not unwrap to a "
            f"single `groups:` entry with at least one rule - 0 rules parsed."
        )
    dest = REPO_ROOT / EXTRACTED_RULES
    # Refuse to write THROUGH a pre-existing symlink at either level, rather
    # than follow it (#2340 PR-4 adversarial review). `build_canary_tree`'s
    # sibling hazard is covered by razing its whole scratch tree before every
    # rebuild; this path has no such raze step, so it needs its own explicit
    # check. Not a privilege boundary on its own - anything that can commit a
    # symlink here already has code execution on this no-secrets runner - but
    # cheap enough to close outright rather than accept.
    if dest.parent.is_symlink():
        sys.exit(f"FAIL: {dest.parent} exists and is a symlink; refusing to write through it.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or dest.exists():
        dest.unlink()
    dest.write_text(wrapped, encoding="utf-8")
    # Same restrictive-umask hazard `build_canary_tree` chmods for (see its
    # comment): the container runs as uid 65534, and a 077 umask (a common
    # hardened-shell/CI default) would otherwise leave this 0700/0600 and
    # unreadable to it. MEASURED (adversarial review, #2340 PR-4): without
    # this, `umask 077` makes the second gate fail on a permission error
    # before promtool ever opens the file.
    dest.parent.chmod(0o755)
    dest.chmod(0o644)


# The canary mutation. `unless` is what makes YuzuAuditRetentionNotRunning's
# never-ran grace an EXCLUSION; `and` inverts it so the rule can fire ONLY on a
# never-anchored database, and every case asserting it FIRES on an anchored one
# must go red. Measured against this suite (#2553 pass 13, quality-engineer's
# M3; re-measured for the #2854 rung D expression). ANCHORED TO THE EXPR'S
# 10-SPACE INDENT deliberately: a bare "unless (" also appears in prose
# comments (the rung D history block, the rising-edge note), where the old
# form would mutate prose and report the wrong failure - a comment line cannot
# consist of exactly this indented fragment. The rules file carries a matching
# "CANARY ANCHOR" marker comment above the rule; change either side only with
# the other.
CANARY_FROM = "\n          unless (\n"
CANARY_TO = "\n          and (\n"


def build_canary_tree(dest: Path, rules_rel: str, tests_rel: str,
                      canary_from: str, canary_to: str) -> None:
    """Mirror `rules_rel` + `tests_rel` under `dest`, with the rules copy
    deliberately broken.

    The layout MIRRORS the repo because promtool resolves a test file's
    `rule_files:` relative to THE TEST FILE, not to cwd. Copying the test file
    byte-unchanged is the whole point: its own glob is the thing under test.

    GENERALIZED (#2340 PR-4) to take rules/tests/canary as parameters rather
    than the module-level RULES/TESTS/CANARY_FROM/CANARY_TO, so the same
    mirror-and-mutate logic serves both the shipped gate and the extracted
    yuzu-guardian-journal gate - one canary implementation, not two.
    """
    for rel in (rules_rel, tests_rel):
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(REPO_ROOT / tests_rel, dest / tests_rel)
    text = (REPO_ROOT / rules_rel).read_text(encoding="utf-8")
    # Exactly-one, not merely present (#2854 rung D governance UP-16): with
    # `replace(..., 1)` a SECOND match added above the intended rule would be
    # the one mutated - its own cases might redden, and the real target's
    # grace would go unguarded while the canary reports success. Presence
    # alone cannot see that; the count can.
    n = text.count(canary_from)
    if n != 1:
        sys.exit(
            f"FAIL: canary anchor {canary_from!r} matches {n} times in {rules_rel} "
            f"(need exactly 1), so the canary would mutate the wrong site or "
            f"nothing - silently inert, which is the exact failure it exists to "
            f"catch. Re-anchor the canary to the intended rule."
        )
    (dest / rules_rel).write_text(text.replace(canary_from, canary_to, 1),
                                  encoding="utf-8")
    # The container runs as uid 65534 with the tree mounted read-only. Under a
    # restrictive umask (077 is a common hardened-shell and CI default) these
    # files are created 0600/0700 and promtool cannot stat them - it exits
    # non-zero on a PERMISSION error, which the caller must not mistake for the
    # suite reddening. MEASURED: without these chmods, `umask 077` makes the
    # canary print "suite reddens against broken rules" while promtool never
    # opened the file.
    for path in [dest, *dest.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)


class GateResult(NamedTuple):
    """`rc` is the gate's verdict. `canary_reddened` says whether the suite went
    red against the broken copy (None when no canary ran). It only matters for
    a SLICED gate: an unsliced gate whose canary stays green never returns."""
    rc: int
    canary_reddened: bool | None = None


def gate(promtool_argv: list[str], rules: str, tests: str, *,
        rules_rel: str = RULES, tests_rel: str = TESTS,
        canary_from: str = CANARY_FROM, canary_to: str = CANARY_TO,
        canary_for=None, part: tuple[int, int] | None = None) -> GateResult:
    """`check rules`, `test rules`, prove the run was not vacuous, then prove
    the behaviour suite is testing THE RULES FILE UNDER TEST (`rules`/
    `rules_rel` - the shipped file by default, or whichever file a caller
    passes; #2340 PR-4 generalized this to also serve the never-shipped
    extracted-group pair).

    THAT LAST STEP EXISTS BECAUSE THE FIRST TWO VALIDATE DIFFERENT FILES.
    `check rules` is handed `rules` by the caller. `test rules` is handed the
    TEST file, and promtool then loads whatever THAT file's own `rule_files:`
    glob names. Nothing tied the two together. MEASURED on 3.13.1 (#2553 pass
    13): point the glob at a real-but-wrong rules file and make the assertions
    negative-only, and the whole gate exits 0 while printing "SUCCESS: 62 rules
    found" - a count that came from a file the behaviour run never opened.

    The vacuity guard above cannot see it: there ARE cases, there ARE
    assertions, and not one of them is empty. So instead we break a COPY of
    the rules under test and require the suite to notice. A suite that stays
    green against deliberately broken rules is not testing them.

    Note what this deliberately does NOT do: parse the glob or canonicalise
    paths. An earlier revision reimplemented Go's `filepath.Glob` in Python to
    answer this same question and produced FOUR findings doing it - Python's
    `**` recurses and Go's does not. Ask promtool instead of modelling it.

    WITH `part` (a CI slice) both `test rules` runs cover only that slice, and
    a canary that stays GREEN is not a failure here: the cases that catch the
    mutation may all sit in another slice. The gate returns
    `canary_reddened=False` instead, and `verify_slice_reports` fails the run
    unless SOME slice reddened - the same "the suite as a whole notices" test,
    decided where every slice's answer is visible. Every other canary check
    (the mutated copy was read back, a non-zero exit was a real test failure)
    still fails the leg on its own.
    """
    rc, check_out = run(promtool_argv + ["check", "rules", rules], timeout=120)
    if rc:
        return GateResult(rc)
    rc, test_out = run_test_rules(promtool_argv, tests, REPO_ROOT / tests_rel,
                                  timeout=TEST_RULES_TIMEOUT, part=part)
    if rc:
        return GateResult(rc)
    reason = check_gate_output(check_out, test_out,
                               inspect_test_file(tests_rel, strict=True),
                               tests_label=tests_rel)
    if reason:
        sys.exit(f"FAIL: promtool exited 0 but the run proves nothing - {reason}")
    if canary_for is None:
        return GateResult(0)
    # A UNIQUE directory per call, not a fixed name (#2340 PR-4 adversarial
    # review, UP-1). This function now runs TWICE per script invocation (once
    # per gate) - a fixed ".promtool-canary" name meant a second concurrent
    # invocation of this script against the same checkout could have one
    # process's `finally` rmtree race another's read of the mutated tree,
    # turning an I/O error into a wrongly-trusted "canary reddened" verdict.
    # `mkdtemp` under REPO_ROOT keeps it on the same filesystem as the mount
    # docker needs, with no collision possible between concurrent callers.
    tmp = Path(tempfile.mkdtemp(dir=REPO_ROOT, prefix=".promtool-canary-"))
    try:
        build_canary_tree(tmp, rules_rel, tests_rel, canary_from, canary_to)
        canary_argv, canary_tests, canary_rules = canary_for(tmp)
        # Quiet on purpose: a PASSING canary means promtool printed a wall of
        # `FAILED:` detail, which above the reassuring line reads as a broken
        # build. The output is still captured and is printed on every failure
        # arm below.
        canary_rc, canary_out = run_test_rules(canary_argv, canary_tests,
                                               tmp / tests_rel,
                                               timeout=TEST_RULES_TIMEOUT, quiet=True,
                                               part=part)
        canary_check_rc, canary_check_out = run(
            canary_argv + ["check", "rules", canary_rules], timeout=120, quiet=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # PROVE THE MUTATED COPY WAS ACTUALLY READ, before trusting any redden.
    #
    # An exit code alone is not evidence: promtool exits non-zero for "I could
    # not read that file" too, and reading THAT as success is a false green -
    # measured under `umask 077`, where the mounted tree is unreadable to uid
    # 65534 and an earlier revision printed "suite reddens against broken rules".
    #
    # BUT NEITHER IS THE `FAILED` TOKEN, which is where the first fix for that
    # stopped. promtool prints the same `FAILED:` banner with every assertion
    # `got: nil` when it cannot OPEN the rules file, and again when the glob
    # matched nothing - measured with `chmod 000` on the copied rules file and
    # on its directory. Both are indistinguishable from a genuine redden by
    # substring. So the only sound premise is a positive rule count read back
    # off the mutated copy itself: if promtool can parse it and load rules from
    # it, a `FAILED` from the suite is about the mutation rather than about I/O.
    #
    # The sweep instrument (blind_band_sweep.py) had the root form of this bug
    # in its own now-renamed `silent()`/`measure()`, and the `CouldNotMeasure`
    # exception it raises states the rule this keeps re-learning: an
    # instrument that cannot run must say so, never return a value.
    loaded = re.search(r"SUCCESS:\s*(\d+)\s+rules found", canary_check_out)
    if canary_check_rc != 0 or not loaded or int(loaded.group(1)) == 0:
        sys.exit(
            f"FAIL: the canary's mutated copy of {rules_rel} could not be read back "
            f"(rc {canary_check_rc}, "
            f"{'no rule count reported' if not loaded else loaded.group(1) + ' rules'}), "
            f"so a `FAILED` from the suite would prove only that promtool could "
            f"not open a file. This is not a pass.\n"
            f"{canary_check_out.strip()[:500]}"
        )
    if canary_rc != 0 and "FAILED" not in canary_out:
        sys.exit(
            f"FAIL: the canary could not be MEASURED - promtool exited "
            f"{canary_rc} against the mutated copy without reporting a test "
            f"failure, so we do not know whether the suite would have caught it. "
            f"This is not a pass.\n{canary_out.strip()[:500]}"
        )
    if canary_rc == 0 and part is not None:
        print(f"canary: slice {part[0]} of {part[1]} did not catch the mutation (normal "
              f"when the cases that catch it sit in another slice); the aggregate "
              f"check requires that some slice did", flush=True)
        return GateResult(0, canary_reddened=False)
    if canary_rc == 0:
        sys.exit(
            f"FAIL: the suite stayed GREEN against a deliberately broken copy of "
            f"{rules_rel} ({canary_from!r} -> {canary_to!r}), so it is not testing "
            f"the rules under test. TWO causes produce this, both measured:\n"
            f"  1. `rule_files:` in {tests_rel} names a different file. That is what "
            f"the behaviour run loads; `check rules` above validated {rules_rel}, so "
            f"the two halves can disagree silently.\n"
            f"  2. Every assertion is negative (`exp_samples: []`). Those pass "
            f"whatever the rules say - including against no rules at all - so the "
            f"suite has cases and assertions but proves nothing. At least one "
            f"assertion must expect a sample to EXIST."
        )
    print("canary: suite reddens against broken rules - it is testing them",
          flush=True)
    return GateResult(0, canary_reddened=True)


SLICE_REPORT_FORMAT = 1
_SLICE_REPORT_KEYS = {"format", "tests_file", "slice", "of", "cases_total",
                      "covered", "canary_reddened", "sha"}


def write_slice_report(path: Path, part: tuple[int, int], canary_reddened: bool) -> None:
    """What this leg proved, for `verify_slice_reports`. Written only after
    both gates passed, so a report's existence means its leg went green.

    `covered` is recomputed by `cut_slice` from the same bytes `run_test_rules`
    cut, so it names the cases the leg ran; when the file could not be cut the
    leg ran all of it and claims all of it. `cases_total` is the strict
    assertion counter's case count, so a leg and the verifier count cases the
    same way.
    """
    total = inspect_test_file(TESTS, strict=True).cases
    with open(REPO_ROOT / TESTS, encoding="utf-8", newline="") as fh:
        _, covered, _ = cut_slice(fh.read(), part)
    report = {
        "format": SLICE_REPORT_FORMAT,
        "tests_file": TESTS,
        "slice": part[0],
        "of": part[1],
        "cases_total": total,
        "covered": covered if covered is not None else list(range(total)),
        "canary_reddened": canary_reddened,
        "sha": os.environ.get("GITHUB_SHA", ""),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report) + "\n", encoding="utf-8")
    print(f"wrote slice report {path} ({len(report['covered'])} of {total} cases)",
          flush=True)


def verify_slice_reports(reports: list, slices: int, total: int, sha: str) -> list[str]:
    """Everything wrong with a set of leg reports; empty means they add up.

    This is the check that makes N partial runs evidence about the whole suite,
    so it fails closed on anything it does not recognise. `slices` and `total`
    come from the VERIFIER's side - the workflow's slice count and this
    checkout's own case count - never from the reports, so a missing leg cannot
    shrink the expectation to match itself. It requires: exactly `slices`
    well-formed reports for THIS test file, one per slice number 1..slices,
    with every count and index a real JSON integer; every report counting
    `total` cases; the covered case indices together equal to 0..total-1 (an
    overlap is allowed - a leg whose file had fewer cases than slices ran all
    of it); and at least one canary that reddened. Each report must also name
    commit `sha` - but only when `sha` is non-empty: GitHub Actions always sets
    GITHUB_SHA, while a local run has none and `verify_main` says the commit
    went unchecked.
    """
    problems = []
    if slices < 2:
        return [f"--slices must be at least 2, got {slices}"]
    if total < 1:
        return [f"{TESTS} has no cases to cover"]

    def exact_int(x) -> bool:
        # JSON gives ints, floats and booleans; only a real int is a count or
        # an index here (`True == 1` and `1.0 == 1` both compare equal).
        return type(x) is int

    seen: dict[int, int] = {}
    union: set[int] = set()
    reddened = False
    for n, rep in enumerate(reports):
        where = f"report {n + 1}"
        if not isinstance(rep, dict) or set(rep) != _SLICE_REPORT_KEYS:
            problems.append(f"{where} is not a slice report with exactly the keys "
                            f"{sorted(_SLICE_REPORT_KEYS)}")
            continue
        s = rep["slice"]
        if exact_int(s):
            where = f"slice {s}'s report"
        if not exact_int(rep["format"]) or rep["format"] != SLICE_REPORT_FORMAT:
            problems.append(f"{where} has format {rep['format']!r}, "
                            f"want {SLICE_REPORT_FORMAT}")
        if rep["tests_file"] != TESTS:
            problems.append(f"{where} covers {rep['tests_file']!r}, not {TESTS}")
        if not exact_int(rep["of"]):
            problems.append(f"{where} has a non-integer slice count {rep['of']!r}")
        elif rep["of"] != slices:
            problems.append(f"{where} ran as one of {rep['of']} slices, but the "
                            f"verifier expects {slices}: the matrix and --slices disagree")
        if not exact_int(s):
            problems.append(f"{where} has a non-integer slice number {s!r}")
        elif not 1 <= s <= slices:
            problems.append(f"{where} has slice number {s}, outside 1..{slices}")
        else:
            seen[s] = seen.get(s, 0) + 1
        if not exact_int(rep["cases_total"]):
            problems.append(f"{where} has a non-integer case count {rep['cases_total']!r}")
        elif rep["cases_total"] != total:
            problems.append(f"{where} counted {rep['cases_total']} cases, but this "
                            f"checkout of {TESTS} has {total}")
        cov = rep["covered"]
        if (not isinstance(cov, list) or not cov
                or not all(exact_int(c) and 0 <= c < total for c in cov)
                or len(set(cov)) != len(cov)):
            problems.append(f"{where} has a malformed `covered` list (it must be "
                            f"distinct case indices in 0..{total - 1}, at least one)")
        else:
            union.update(cov)
        if not isinstance(rep["canary_reddened"], bool):
            problems.append(f"{where} has a non-boolean canary_reddened")
        elif rep["canary_reddened"]:
            reddened = True
        if sha and rep["sha"] != sha:
            problems.append(f"{where} is for commit {rep['sha']!r}, not {sha}")
    dupes = sorted(s for s, c in seen.items() if c > 1)
    if dupes:
        problems.append(f"more than one report for slice(s) {dupes}")
    missing = sorted(set(range(1, slices + 1)) - set(seen))
    if missing:
        problems.append(f"no usable report for slice(s) {missing}: that leg did not "
                        f"pass, its report is missing or malformed (see above), or the "
                        f"matrix lists fewer legs than --slices")
    if len(reports) != slices:
        problems.append(f"got {len(reports)} report(s), want exactly {slices}")
    gap = sorted(set(range(total)) - union)
    if gap and not problems:
        problems.append(f"{len(gap)} of {total} case(s) were run by no slice "
                        f"(first indices: {gap[:10]})")
    if not reddened and not problems:
        problems.append("no slice's canary reddened, so the suite as a whole stayed "
                        "GREEN against a deliberately broken copy of the rules - it is "
                        "not testing them (see gate()'s canary failure message)")
    return problems


def load_slice_reports(directory: Path) -> tuple[list, list[str]]:
    """Every `*.json` file directly in `directory`, parsed. A file that is not
    JSON is a problem, not a skip: anything in the reports directory was put
    there as a report."""
    reports, problems = [], []
    if not directory.is_dir():
        return [], [f"slice report directory {directory} does not exist"]
    for path in sorted(directory.iterdir()):
        if path.suffix != ".json":
            problems.append(f"unexpected file {path.name} among the slice reports")
            continue
        try:
            reports.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as ex:
            problems.append(f"{path.name} is not readable JSON ({type(ex).__name__})")
    return reports, problems


def parse_major(version_output: str) -> int | None:
    """Major version from a `promtool --version` banner, or None if unparseable.

    Split out from the subprocess call so `--selftest` can exercise it.
    """
    m = re.search(r"version (\d+)\.(\d+)\.(\d+)", version_output)
    return int(m.group(1)) if m else None


def native_promtool() -> tuple[str, int] | None:
    """`(path, major)` for a usable promtool on PATH, else None.

    Returns the RESOLVED path, and the caller executes that same path - not the
    bare name - so a PATH change between the check and the run cannot swap the
    binary, and Windows' application-directory search order does not apply.
    """
    exe = shutil.which("promtool")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "--version"], capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as ex:
        print(f"note: `{exe} --version` could not be run ({ex})", flush=True)
        return None
    # The banner lands on stderr in some builds, stdout in others.
    major = parse_major(proc.stdout + proc.stderr)
    if major is None:
        print(
            f"note: `{exe} --version` printed no parseable version; treating it "
            f"as unusable rather than trusting its exit code",
            flush=True,
        )
        return None
    return exe, major


def docker_usable() -> bool:
    """`docker info`, not `which docker`.

    The binary is frequently present where the daemon is down or the user is not
    in the docker group.
    """
    if not shutil.which("docker"):
        return False
    # Bounded: a wedged dockerd is a routine self-hosted failure, and without a
    # timeout `docker info` blocks until meson's own 600s timeout kills the run,
    # which reports as "the gate timed out" rather than "docker is wedged".
    try:
        return subprocess.run(
            ["docker", "info"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=30,
        ).returncode == 0
    except subprocess.TimeoutExpired:
        print("note: `docker info` timed out after 30s (daemon wedged?)", flush=True)
        return False


def pull_with_retry() -> bool:
    """Retry a transient registry hiccup rather than call it a broken rule."""
    import time

    # THE LADDER MUST FIT INSIDE THE TIMEOUTS THAT ENCLOSE IT. An earlier
    # version was 3 attempts x run()'s 300s default plus 10s+30s of sleeping =
    # 940s, against a `timeout-minutes: 10` job and a meson `timeout: 600` - so
    # a slow-but-failing registry got killed from outside and reported as "the
    # job timed out", which is the exact diagnosis the per-call timeout was
    # added to prevent (#2553, Gate 5). Pull ladder ceiling is 2x90 + 15 = 195s
    # here, plus ~30s for the daemon probe: 225s before a single promtool call.
    # ONE full gate() - check + test + the canary's own test + check - is
    # 120 + TEST_RULES_TIMEOUT(240) + 240 + 120 = 720s worst case (480s before
    # #7191 raised the two test calls from 120s); an earlier version of this
    # comment counted only the first two and undercounted its own ceiling by
    # the canary's 240s. #2340 PR-4 (marker-extraction of yuzu-guardian-journal,
    # CH-2 + CH-5-PROM) made `main()` run gate() TWICE per invocation - once for
    # RULES/TESTS, once for the extracted group - so THIS SCRIPT's own worst
    # case is now 225 + 720x2 = 1665s under the docker opt-in (1440s on a native
    # promtool, no pull/probe; was 1185s / 960s before #7191). meson's
    # `timeout:` on this test covers that with margin (see tests/meson.build).
    # `timeout-minutes` on each `prometheus-rules-slice` leg covers this
    # script's docker-path ceiling (1665s): a slice runs fewer cases in each
    # call but has the same per-call limits, so its ceiling is unchanged. The
    # second promtool-driven step (`blind_band_sweep.py --check`, ~945s by its
    # own comment) shared that job's budget until the slice split and now has
    # its own job, `prometheus-rules-sweep` - see `docs-lint.yml`'s comments
    # on both for the arithmetic and current values. Sized to the WORST-CASE
    # SUM of the documented ceilings, not to typical measured runtime - sizing
    # to typical runtime is exactly what once let the sweep ship with a
    # per-call ceiling the shared budget could not actually survive if
    # promtool ever genuinely wedges. Size any FURTHER addition the same way:
    # against the enclosing job's total worst-case budget, not this comment's
    # number alone.
    #
    # Two attempts, not three: a transient blip clears in seconds and a second
    # try covers it. This still does not pretend to outlast an anonymous Docker
    # Hub quota window - that is hours - and nothing here should imply it does.
    for attempt, delay in PULL_LADDER:
        t0 = time.monotonic()
        rc, _ = run(["docker", "pull", "--quiet", PROMTOOL_IMAGE], timeout=90)
        # Print the elapsed time so the 90s ceiling is MEASURABLE rather than
        # argued: nobody can currently say how close a real pull runs to it.
        print(f"pull attempt {attempt} took {time.monotonic() - t0:.1f}s (ceiling 90s)",
              flush=True)
        if rc == 0:
            return True
        if delay:
            print(f"pull attempt {attempt} failed, retrying in {delay}s", flush=True)
            time.sleep(delay)
    return False


def docker_argv(root: Path = REPO_ROOT) -> list[str]:
    """`root` is the tree mounted at /w. It is a parameter ONLY so the canary
    can mount its own mirror tree; every other caller wants the repo."""
    return [
        "docker", "run", "--rm",
        "-v", f"{root}:/w:ro",
        *DOCKER_HARDENING,
        "--entrypoint", "/bin/promtool", PROMTOOL_IMAGE,
    ]


# Fake promtool for `sharding_selftest`: argv[-1] is the file it was handed. It
# first leaves a "<LOG>.<name>.call" marker (before it parses anything, so a run
# that crashes is still seen to have been invoked), then a "<LOG>.<name>.rec"
# record of what it was handed: each case's `name` scalar as (style, value, RAW
# SOURCE TEXT) read from the YAML nodes and their marks, never from loaded
# Python values, so a quoted string that came back plain, an `on` that came back
# `true` or a tag or escape that was rewritten is visible; the top-level entries;
# and the file's mode. One file per invocation, never a shared append,
# so concurrent shards cannot overwrite one another on Windows. It exits 1 if a
# case is named FAIL* and prints the no-match warning if one is named NOMATCH*.
_FAKE_PROMTOOL = r"""
import json, pathlib, sys
p = pathlib.Path(sys.argv[-1])
open(LOG + "." + p.name + ".call", "w").close()
import yaml
data = open(p, encoding="utf-8", newline="").read()
root = yaml.compose(data)
def flat(n):
    if isinstance(n, yaml.ScalarNode): return n.value
    if isinstance(n, yaml.SequenceNode): return [flat(c) for c in n.value]
    return {k.value: flat(v) for k, v in n.value}
tops = {k.value: v for k, v in root.value}
names = []
for case in tops["tests"].value:
    fields = {k.value: v for k, v in case.value}
    node = fields.get("name")
    names.append([node.style, node.value, data[node.start_mark.index:node.end_mark.index]]
                 if node is not None else [None, None, None])
with open(LOG + "." + p.name + ".rec", "w") as fh:
    json.dump({"file": p.name, "names": names, "mode": p.stat().st_mode & 0o044,
               "top": {k: flat(v) for k, v in tops.items() if k != "tests"}}, fh)
if any(str(n[1]).startswith("NOMATCH") for n in names):
    print("WARNING: no file match pattern /w/gone.yml")
if any(str(n[1]).startswith("FAIL") for n in names):
    print("  FAILED: boom"); sys.exit(1)
print("  SUCCESS")
"""


def sharding_selftest(failures: list[str]) -> None:
    """Drive `run_test_rules` against a fake promtool: no docker, no promtool.

    Skipped when PyYAML is absent (the unsplit path is then all there is, and
    `gate()` fails that case itself). Forces TEST_SHARDS so a 1-vCPU box still
    exercises the sharded path. Every "runs the original unsplit" row asserts
    the fake was invoked EXACTLY ONCE, on the original file: a run that crashed
    before invoking anything must not read as a fallback. Every "must shard" row
    compares each case's name as (style, value, raw source text) read out of the
    shard, so any byte change shows.
    """
    global TEST_SHARDS, run
    try:
        import yaml
    except ImportError:
        print("note: sharding selftest skipped (PyYAML unavailable)", flush=True)
        return
    saved_shards, saved_run = TEST_SHARDS, run
    top = {"rule_files": ["../../docs/x.yml"], "evaluation_interval": "1m"}

    def fail(msg: str) -> None:
        failures.append("run_test_rules: " + msg)

    def go(tmp: Path, text: str, *, shards: int = 3, name: str = "t.test.yml",
           part: tuple[int, int] | None = None):
        global TEST_SHARDS
        f = tmp / name
        if text is not None:
            f.write_bytes(text.encode("utf-8"))
        for old in tmp.glob("log.*"):
            old.unlink()
        argv = [sys.executable, "-c", f"LOG={str(tmp / 'log')!r}\n" + _FAKE_PROMTOOL]
        TEST_SHARDS = shards
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                res = run_test_rules(argv, str(f), f, timeout=60, quiet=True, part=part)
            except BaseException as ex:  # noqa: BLE001 - reported as a failure
                res = ex
        recs = [json.loads(q.read_text()) for q in sorted(tmp.glob("log.*.rec"))]
        calls = sorted(q.name[len("log."):-len(".call")] for q in tmp.glob("log.*.call"))
        left = [q.name for q in tmp.iterdir() if q.name.startswith(".promtool-shard-")]
        return res, recs, calls, left, f

    def doc(names: list[str]) -> str:
        return yaml.safe_dump({**top, "tests": [{"name": n, "interval": "1m"}
                                                for n in names]}, sort_keys=False)

    def ok(res) -> bool:
        return not isinstance(res, BaseException)

    def seen(recs) -> list:
        return sorted((tuple(n) for r in recs for n in r["names"]), key=repr)

    def names_of(text: str) -> list:
        """The (style, value, raw source text) of every case's `name` in `text`."""
        out = []
        for case in dict((k.value, v) for k, v in yaml.compose(text).value)["tests"].value:
            node = dict((k.value, v) for k, v in case.value)["name"]
            out.append((node.style, node.value, text[node.start_mark.index:node.end_mark.index]))
        return out

    def sharded(res, recs, calls, f) -> bool:
        with open(f, encoding="utf-8", newline="") as fh:
            want = sorted(names_of(fh.read()), key=repr)
        return (ok(res) and seen(recs) == want and len(recs) > 1
                and f.name not in calls and all(r["names"] for r in recs)
                and all(r["mode"] == 0o044 for r in recs))

    names = [f"c{i}" for i in range(10)]
    plain = [(None, n) for n in names]
    try:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_promtool_shard_") as td:
            tmp = Path(td)
            # Union of the shards == the original, none empty, the original never
            # run, readable by the container user, top-level keys verbatim,
            # nothing left behind.
            res, recs, calls, left, f = go(tmp, doc(names))
            if not (sharded(res, recs, calls, f) and len(recs) == 3 and res[0] == 0):
                fail(f"partition wrong: {res!r} recs={recs!r} calls={calls!r}")
            if any(r["top"] != top for r in recs):
                fail("top-level keys not preserved in every shard")
            if left:
                fail(f"shard files left after success: {left}")
            # A failing case in EVERY shard position reddens the run.
            for pos in range(3):
                nm = list(names)
                nm[pos] = "FAIL"
                res, _, _, left, _ = go(tmp, doc(nm))
                if not ok(res) or res[0] == 0 or "FAILED" not in res[1]:
                    fail(f"failing case in shard {pos} did not redden: {res!r}")
                if left:
                    fail("shard files left after a failing shard")
            # The no-match warning from a NON-first shard survives into the output.
            nm = list(names)
            nm[2] = "NOMATCH"
            res, *_ = go(tmp, doc(nm))
            if not ok(res) or "no file match pattern" not in res[1]:
                fail(f"no-match warning from a later shard was lost: {res!r}")
            # An exception while running still removes the shard files.
            def boom(argv, timeout=300, quiet=False):
                raise RuntimeError("x")
            run = boom
            try:
                res, _, _, left, _ = go(tmp, doc(names))
            finally:
                run = saved_run
            if not isinstance(res, RuntimeError):
                fail(f"an exception was not propagated: {res!r}")
            if left:
                fail(f"shard files left after an exception: {left}")
            # Every case is cut out of the original BYTE FOR BYTE: nothing is
            # re-typed (`on`, 0755, 1.10, a timestamp, ~), re-quoted ('0.1e1' must
            # stay quoted: promtool reads a plain 0.1e1 as a float), de-tagged
            # (!!str 1e0), or unescaped ("a\/b": Go rejects the escape, PyYAML
            # accepts it, so a rewrite would launder it), and a literal block, a
            # non-ASCII value and a folded scalar keep their text.
            text = ("rule_files: [r.yml]\ntests:\n- name: on\n- name: yes\n- name: 0755\n"
                    "- name: 1.10\n- name: 2026-01-01T00:00:00Z\n- name: ~\n"
                    "- name: '0.1e1'\n- name: \"1e3\"\n- name: 'y'\n- name: 'on'\n"
                    "- name: !!str 1e0\n- name: \"a\\/b\"\n- name: caf\u00e9\n"
                    "- name: |\n    lit\n- name: >\n    fold\n    ed\n- name: x\n")
            res, recs, calls, left, f = go(tmp, text, shards=4)
            if not sharded(res, recs, calls, f):
                fail(f"a case was not cut out byte for byte: {seen(recs)!r} / {res!r}")
            # CRLF files keep their line endings in every shard (the literal
            # block's raw text contains them).
            res, recs, calls, left, f = go(tmp, "rule_files: [r.yml]\r\ntests:\r\n"
                                           "- name: a\r\n- name: |\r\n    lit\r\n"
                                           "- name: c\r\n", shards=3)
            if not sharded(res, recs, calls, f) or not any("\r\n" in n[2] for r in recs
                                                              for n in r["names"]):
                fail(f"CRLF test file not cut byte for byte: {seen(recs)!r} / {res!r}")
            # The head and the tail are repeated in EVERY shard: here a top-level
            # key and a comment come after `tests:`, and none before it.
            res, recs, calls, left, f = go(tmp, "tests:\n- name: a\n- name: b\n- name: c\n"
                                           "# trailing comment\nevaluation_interval: 1m\n"
                                           "rule_files: [r.yml]\n", shards=3)
            if (not sharded(res, recs, calls, f)
                    or any(r["top"] != {"evaluation_interval": "1m", "rule_files": ["r.yml"]}
                           for r in recs)):
                fail(f"head/tail not repeated in every shard: {recs!r} / {res!r}")
            # SLICES (the CI multi-runner split). Slice I of N runs exactly the
            # cases at indices I-1, I-1+N, ... - still sharded locally, never the
            # original - and `cut_slice`'s claim (what the report says) names
            # exactly the cases the fake was handed. Over all I the slices
            # partition the file. 11 cases, 3 slices: sizes 4/4/3.
            names11 = [f"s{i}" for i in range(11)]
            union = []
            for i in (1, 2, 3):
                res, recs, calls, left, f = go(tmp, doc(names11), shards=2, part=(i, 3))
                got = sorted(n[1] for r in recs for n in r["names"])
                want = sorted(names11[i - 1::3])
                _, claim, _ = cut_slice(f.read_text(encoding="utf-8"), (i, 3))
                if (not ok(res) or res[0] != 0 or got != want or f.name in calls
                        or len(recs) != 2 or left):
                    fail(f"slice {i}/3 ran {got!r}, want {want!r} sharded in 2 "
                         f"(calls={calls!r} left={left!r} res={res!r})")
                if claim is None or [names11[c] for c in claim] != names11[i - 1::3]:
                    fail(f"slice {i}/3's claimed cases {claim!r} are not what it ran")
                union += got
            if sorted(union) != sorted(names11):
                fail(f"the three slices do not partition the file: {sorted(union)!r}")
            # A failing case reddens its OWN slice only.
            nm = list(names11)
            nm[4] = "FAIL"  # index 4 -> slice 2 of 3
            for i, want_rc in ((1, 0), (2, 1), (3, 0)):
                res, *_ = go(tmp, doc(nm), shards=2, part=(i, 3))
                if not ok(res) or (res[0] != 0) != bool(want_rc):
                    fail(f"a failing case in slice 2 gave slice {i} rc {res!r}")
            # A one-case slice that the shard planner will not split runs as a
            # temp file of its own, NOT as the original (which would run all 4).
            res, recs, calls, left, f = go(tmp, doc(["a", "b", "c", "d"]), shards=3,
                                           part=(2, 3))
            got = sorted(n[1] for r in recs for n in r["names"])
            if not ok(res) or got != ["b"] or f.name in calls or left:
                fail(f"a one-case slice ran {got!r} (calls={calls!r}), want only 'b' "
                     f"from a temp file")
            # Fewer cases than slices: the leg runs ALL of them, and claims none
            # (None), which the report turns into "all".
            res, recs, calls, left, f = go(tmp, doc(["a", "b"]), shards=3, part=(1, 3))
            got = sorted(n[1] for r in recs for n in r["names"])
            if not ok(res) or got != ["a", "b"]:
                fail(f"a file with fewer cases than slices ran {got!r}, want all")
            if cut_slice(f.read_text(encoding="utf-8"), (1, 3))[1] is not None:
                fail("cut_slice claimed a slice of a file it could not cut")
            # A file the planner refuses runs whole, unsplit, as today.
            res, recs, calls, left, f = go(tmp, "rule_files: []\ntests:\n- name: &a x\n"
                                           "- name: *a\n- name: z\n", shards=3, part=(1, 2))
            if not ok(res) or calls != [f.name]:
                fail(f"a refused file under a slice did not run unsplit: {calls!r}")
            # Runs the ORIGINAL file, once, unsplit.
            unsplit = (
                ("one case", doc(["only"]), 3),
                ("TEST_SHARDS == 1", doc(names), 1),
                ("a repeated key", "rule_files: []\ntests:\n- name: a\n"
                 "  alert_rule_test: [1]\n  alert_rule_test: [2]\n- name: b\n", 3),
                ("unparseable", "tests: [\n", 3),
                ("a list document", "- a\n", 3),
                ("an unhashable key", "? [a, b]\n: 1\ntests:\n- name: x\n- name: y\n", 3),
                ("tests not a list", "evaluation_interval: 1m\ntests: 5\n", 3),
                ("no tests key", "evaluation_interval: 1m\n", 3),
                ("an anchor and alias", "tests:\n- name: &a x\n- name: *a\n- name: z\n", 3),
                ("an inline merge key", "tests:\n- <<: {name: a}\n- name: y\n- name: z\n", 3),
                ("a bad date", "tests:\n- name: 2026-13-45\n- name: y\n- name: z\n", 3),
                ("deep nesting", "tests: " + "[" * 3000 + "]" * 3000 + "\n", 3),
                ("a flow-style tests", "tests: [{name: a}, {name: b}, {name: c}]\n", 3),
                ("a dash on its own line", "tests:\n-\n  name: a\n-\n  name: b\n"
                 "- name: c\n", 3),
                ("null items", "tests:\n-\n- \n- name: c\n", 3),
                ("an anchor inside one item", "tests:\n- name: &a x\n  other: 1\n"
                 "- name: y\n- name: z\n", 3),
                ("a bad bool tag", "tests:\n- name: !!bool '\\\\'\n- name: y\n- name: z\n", 3),
            )
            for label, text, shards in unsplit:
                res, recs, calls, left, f = go(tmp, text, shards=shards)
                if not ok(res) or calls != [f.name] or left:
                    fail(f"{label}: expected one unsplit run of the original, got "
                         f"{calls!r} / {res!r} / left={left!r}")
            # An unreadable test file (here a directory) is promtool's to report.
            (tmp / "d.test.yml").mkdir(exist_ok=True)
            res, _, calls, _, f = go(tmp, None, name="d.test.yml")
            if not ok(res) or calls != [f.name]:
                fail(f"unreadable file: expected one unsplit run, got {calls!r} / {res!r}")
            # Not UTF-8: promtool reports it, not this planner.
            (tmp / "b.test.yml").write_bytes(b"tests:\n- name: \xff\n- name: b\n")
            res, _, calls, _, f = go(tmp, None, name="b.test.yml")
            if not ok(res) or calls != [f.name]:
                fail(f"invalid UTF-8: expected one unsplit run, got {calls!r} / {res!r}")
            saved_yaml = sys.modules.get("yaml")
            sys.modules["yaml"] = None  # makes `import yaml` raise ImportError
            try:
                res, recs, calls, _, f = go(tmp, doc(names))
            finally:
                sys.modules["yaml"] = saved_yaml
            if not ok(res) or calls != [f.name]:
                fail(f"PyYAML unavailable did not run the unsplit file: {res!r} {calls!r}")
    finally:
        TEST_SHARDS, run = saved_shards, saved_run


# Fake promtool for `slice_gate_selftest` and `run_gates_selftest`. `check rules`
# reports two rules. `test rules` reads the rules file its test file's
# `rule_files[0]` names (relative to the test file, as promtool resolves it) and
# fails every case named POS* when that file holds one of MARKS (by default the
# text MUTATED) - so the suite reddens against the broken copy only through the
# cases that test the mutated rule; a rules file containing BROKEN fails every
# case, mutated or not. With LOG set it also records, one file per
# call, which rules file it read, whether it was mutated and the case names it
# was handed, so a test can see exactly which cases each run covered.
_FAKE_GATE_PROMTOOL = r"""
import json, pathlib, sys, uuid
import yaml
args = sys.argv[1:]
p = pathlib.Path(args[-1])
if args[:2] == ["check", "rules"]:
    print("  SUCCESS: 2 rules found"); sys.exit(0)
doc = yaml.safe_load(p.read_text(encoding="utf-8"))
rules = (p.parent / doc["rule_files"][0]).read_text(encoding="utf-8")
mutated = any(m in rules for m in globals().get("MARKS", ["MUTATED"]))
broken = "BROKEN" in rules  # a genuinely failing rule: every case fails
names = [str(c["name"]) for c in doc["tests"]]
if globals().get("LOG"):
    with open(LOG + "." + uuid.uuid4().hex + ".rec", "w") as fh:
        json.dump({"rules": doc["rule_files"][0], "mutated": mutated,
                   "names": names}, fh)
bad = [n for n in names if broken or (mutated and n.startswith("POS"))]
if bad:
    print("  FAILED: " + ", ".join(bad)); sys.exit(1)
print("  SUCCESS")
"""


def slice_gate_selftest(failures: list[str]) -> None:
    """Drive `gate()` itself with a slice, over a throwaway tree standing in for
    the repo: the canary that catches the mutation lives in ONE slice, so only
    that leg reports `canary_reddened=True`, the others pass with False rather
    than failing, and an unsliced gate keeps the old rule (a green canary
    exits). Skipped without PyYAML, like `sharding_selftest`."""
    global REPO_ROOT, TEST_SHARDS
    try:
        import yaml  # noqa: F401 - the fake promtool child needs it
    except ImportError:
        print("note: slice gate selftest skipped (PyYAML unavailable)", flush=True)
        return
    saved_root, saved_shards = REPO_ROOT, TEST_SHARDS
    argv = [sys.executable, "-c", _FAKE_GATE_PROMTOOL]

    def tree(root: Path, names: list[str]) -> None:
        (root / "r").mkdir(exist_ok=True)
        (root / "t").mkdir(exist_ok=True)
        (root / "r" / "rules.yml").write_text("groups: []\n# expr: ORIGINAL\n",
                                              encoding="utf-8")
        cases = "".join(f"- name: {n}\n  alert_rule_test:\n  - eval_time: 1m\n"
                        f"    alertname: A\n" for n in names)
        (root / "t" / "x.test.yml").write_text(
            "rule_files: [../r/rules.yml]\ntests:\n" + cases, encoding="utf-8")

    def run_gate(part):
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                return gate(argv, str(REPO_ROOT / "r/rules.yml"),
                            str(REPO_ROOT / "t/x.test.yml"),
                            rules_rel="r/rules.yml", tests_rel="t/x.test.yml",
                            canary_from="ORIGINAL", canary_to="MUTATED",
                            canary_for=lambda d: (argv, str(d / "t/x.test.yml"),
                                                  str(d / "r/rules.yml")),
                            part=part)
            except SystemExit as ex:
                return ex

    try:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_promtool_slicegate_") as td:
            REPO_ROOT = Path(td)
            TEST_SHARDS = 2
            # POS at index 4 -> slice 2 of 3 (indices 1, 4).
            tree(REPO_ROOT, ["c0", "c1", "c2", "c3", "POS4", "c5"])
            for i, want in ((1, False), (2, True), (3, False)):
                got = run_gate((i, 3))
                if got != GateResult(0, canary_reddened=want):
                    failures.append(f"sliced gate {i}/3: got {got!r}, want "
                                    f"GateResult(0, canary_reddened={want})")
            got = run_gate(None)
            if got != GateResult(0, canary_reddened=True):
                failures.append(f"unsliced gate with a reddening canary: got {got!r}")
            # No case catches the mutation: unsliced still EXITS (unchanged rule),
            # each slice passes with False - and the verifier is what fails it.
            tree(REPO_ROOT, ["c0", "c1", "c2", "c3", "c4", "c5"])
            if not isinstance(run_gate(None), SystemExit):
                failures.append("an unsliced gate whose canary stayed green did not exit")
            for i in (1, 2, 3):
                got = run_gate((i, 3))
                if got != GateResult(0, canary_reddened=False):
                    failures.append(f"sliced gate {i}/3 with no reddening case: got {got!r}")
            if [p.name for p in REPO_ROOT.rglob(".promtool-*")]:
                failures.append("the sliced gate left canary or shard files behind")
    finally:
        REPO_ROOT, TEST_SHARDS = saved_root, saved_shards


def run_gates_selftest(failures: list[str]) -> None:
    """The whole CI leg path over a throwaway tree standing in for the repo:
    `run_gates` (both gates, the shipped one sliced, the extracted one not),
    `write_slice_report`, `verify_main`, and `main`'s stale-report delete and
    fail-fast on a file the planner refuses. The fake promtool logs every call,
    so the report's `covered` claim is checked against the cases the leg's
    real (unmutated) shipped run was actually handed, and the extracted gate
    is checked to have run every one of its cases in every leg. Uses the REAL
    canary anchors, because `run_gates` passes the module's own. Skipped
    without PyYAML."""
    global REPO_ROOT, TEST_SHARDS, RULES, TESTS, EXTRACTED_RULES, EXTRACTED_TESTS
    global native_promtool
    try:
        import yaml  # noqa: F401 - the fake promtool child needs it
    except ImportError:
        print("note: run_gates selftest skipped (PyYAML unavailable)", flush=True)
        return
    saved = (REPO_ROOT, TEST_SHARDS, RULES, TESTS, EXTRACTED_RULES, EXTRACTED_TESTS,
             native_promtool)
    saved_env = {k: os.environ.get(k) for k in ("GITHUB_SHA", DOCKER_OPT_IN,
                                                "GITHUB_STEP_SUMMARY")}

    def fail(msg: str) -> None:
        failures.append("run_gates: " + msg)

    def case_block(names):
        return "".join(f"- name: {n}\n  alert_rule_test:\n  - eval_time: 1m\n"
                       f"    alertname: A\n" for n in names)

    try:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_promtool_rungates_") as td:
            root = Path(td)
            REPO_ROOT, TEST_SHARDS = root, 2
            RULES, TESTS = "r/rules.yml", "t/x.test.yml"
            EXTRACTED_RULES, EXTRACTED_TESTS = "e/rules.yml", "t/e.test.yml"
            for d in ("r", "e", "t", "logs", "reports"):
                (root / d).mkdir()
            (root / RULES).write_text("groups: []\n# a\n" + CANARY_FROM.lstrip("\n")
                                      + "# b\n", encoding="utf-8")
            (root / EXTRACTED_RULES).write_text(
                "groups: []\n# " + EXTRACTED_CANARY_FROM + "\n", encoding="utf-8")
            shipped = ["c0", "c1", "c2", "c3", "POS4", "c5", "c6"]
            extracted = ["e0", "POSe1", "e2"]
            (root / TESTS).write_text("rule_files: [../r/rules.yml]\ntests:\n"
                                      + case_block(shipped), encoding="utf-8")
            (root / EXTRACTED_TESTS).write_text("rule_files: [../e/rules.yml]\ntests:\n"
                                                + case_block(extracted), encoding="utf-8")
            log = root / "logs" / "call"
            argv = [sys.executable, "-c",
                    f"LOG={str(log)!r}\nMARKS={[CANARY_TO.strip(), EXTRACTED_CANARY_TO]!r}\n"
                    + _FAKE_GATE_PROMTOOL]
            os.environ["GITHUB_SHA"] = "feedface"
            os.environ.pop("GITHUB_STEP_SUMMARY", None)

            def calls():
                recs = [json.loads(q.read_text()) for q in sorted(log.parent.glob("*.rec"))]
                for q in log.parent.glob("*.rec"):
                    q.unlink()
                return recs

            def seen(recs, rules, mutated):
                return sorted(n for r in recs if r["rules"] == rules
                              and r["mutated"] == mutated for n in r["names"])

            # POS4 is at index 4 -> slice 2 of 3 (indices 1, 4).
            for i in (1, 2, 3):
                report = root / "reports" / f"slice-{i}.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = run_gates(argv, lambda rel, base=None: str((base or REPO_ROOT) / rel),
                                   lambda base: argv, part=(i, 3), report=report)
                recs = calls()
                if rc != 0 or not report.exists():
                    fail(f"slice {i}/3: rc {rc}, report written: {report.exists()}")
                    continue
                rep = json.loads(report.read_text())
                ran = seen(recs, "../r/rules.yml", False)
                if ran != sorted(shipped[i - 1::3]):
                    fail(f"slice {i}/3's shipped run was handed {ran!r}, want "
                         f"{sorted(shipped[i - 1::3])!r}")
                if [shipped[c] for c in rep["covered"]] != shipped[i - 1::3]:
                    fail(f"slice {i}/3's report claims {rep['covered']!r}, not what it ran")
                for mut in (False, True):
                    if seen(recs, "../e/rules.yml", mut) != sorted(extracted):
                        fail(f"slice {i}/3 did not run the WHOLE extracted file "
                             f"(mutated={mut}): {seen(recs, '../e/rules.yml', mut)!r}")
                want = {"format": SLICE_REPORT_FORMAT, "tests_file": TESTS, "slice": i,
                        "of": 3, "cases_total": 7, "canary_reddened": i == 2,
                        "sha": "feedface"}
                got = {k: v for k, v in rep.items() if k != "covered"}
                if got != want:
                    fail(f"slice {i}/3's report is {got!r}, want {want!r}")
            summary = root / "summary.md"
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = verify_main(root / "reports", 3)
            if rc != 0 or "covered all 7 cases" not in summary.read_text():
                fail(f"verify_main over the three real reports: rc {rc}")
            (root / "reports" / "slice-3.json").unlink()
            before = summary.read_text()
            with contextlib.redirect_stdout(io.StringIO()):
                rc = verify_main(root / "reports", 3)
            added = summary.read_text()[len(before):]
            if rc != 1 or "FAILED" not in added or "covered all" in added:
                fail(f"verify_main with slice 3's report gone: rc {rc}, summary "
                     f"added {added!r}; want rc 1 and a FAILED line only")
            # An unsliced run never writes a report, even if handed a path: a
            # report claims a slice, and only `--slice` runs one.
            report = root / "reports" / "unsliced.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = run_gates(argv, lambda rel, base=None: str((base or REPO_ROOT) / rel),
                               lambda base: argv, part=None, report=report)
            if rc != 0 or report.exists():
                fail(f"an unsliced run_gates: rc {rc}, report written {report.exists()}")
            calls()
            # A leg whose shipped gate, or whose extracted gate, genuinely fails
            # writes NO report - a report is the leg's claim that both passed.
            good_rules = (root / RULES).read_text()
            good_extracted = (root / EXTRACTED_RULES).read_text()
            for label, path, text in (("shipped", RULES, good_rules + "# BROKEN\n"),
                                      ("extracted", EXTRACTED_RULES,
                                       good_extracted + "# BROKEN\n")):
                (root / path).write_text(text, encoding="utf-8")
                report = root / "reports" / f"red-{label}.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = run_gates(argv, lambda rel, base=None: str((base or REPO_ROOT) / rel),
                                   lambda base: argv, part=(1, 3), report=report)
                if rc == 0 or report.exists():
                    fail(f"a failing {label} gate: rc {rc}, report written "
                         f"{report.exists()}; want rc != 0 and no report")
                (root / RULES).write_text(good_rules, encoding="utf-8")
                (root / EXTRACTED_RULES).write_text(good_extracted, encoding="utf-8")
            calls()
            # `main`: the stale report goes BEFORE anything else runs. With no
            # promtool and the opt-in unset it then SKIPs, so the deletion is
            # the only thing it did.
            native_promtool = lambda: None  # noqa: E731
            os.environ.pop(DOCKER_OPT_IN, None)
            stale = root / "reports" / "slice-1.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["--slice", "1/3", "--report", str(stale)])
            if rc != SKIP or stale.exists():
                fail(f"main left a stale report in place (rc {rc}, exists {stale.exists()})")
            # A test file the planner refuses fails a slice at once, naming why.
            (root / TESTS).write_text("rule_files: [../r/rules.yml]\ntests:\n"
                                      "- name: &a x\n- name: *a\n- name: z\n",
                                      encoding="utf-8")
            msg = slice_refusal((1, 3))
            if not msg or "anchor" not in msg:
                fail(f"slice_refusal on an anchored file: {msg!r}")
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    main(["--slice", "1/3", "--report", str(stale)])
                fail("main ran a slice of a file the planner refuses")
            except SystemExit as ex:
                if "cannot be cut" not in str(ex.code):
                    fail(f"main's refusal message: {ex.code!r}")
            # Fewer cases than slices is NOT a refusal: each leg runs it all.
            (root / TESTS).write_text("rule_files: [../r/rules.yml]\ntests:\n"
                                      + case_block(["POS0", "c1"]), encoding="utf-8")
            if slice_refusal((1, 3)) is not None:
                fail("slice_refusal refused a file with fewer cases than slices")
            (root / TESTS).write_text("rule_files: [../r/rules.yml]\ntests:\n"
                                      "- name: &a x\n", encoding="utf-8")
            if not (slice_refusal((1, 3)) or "").count("anchor"):
                fail("slice_refusal let a 1-case file the planner refuses for its "
                     "shape (an anchor) through")
            saved_yaml = sys.modules.get("yaml")
            sys.modules["yaml"] = None  # `import yaml` raises ImportError
            try:
                msg = slice_refusal((1, 3))
            finally:
                if saved_yaml is None:
                    sys.modules.pop("yaml", None)
                else:
                    sys.modules["yaml"] = saved_yaml
            if not msg or "needs PyYAML" not in msg:
                fail(f"slice_refusal without PyYAML: {msg!r}")
            for cases, body in ((1, "tests:\n" + case_block(["only"])),
                                (0, "tests: []\n")):
                (root / TESTS).write_text("rule_files: [../r/rules.yml]\n" + body,
                                          encoding="utf-8")
                if slice_refusal((1, 3)) is not None:
                    fail(f"slice_refusal refused a {cases}-case file: "
                         f"{slice_refusal((1, 3))!r}")
            (root / TESTS).write_text("rule_files: [../r/rules.yml]\ntests:\n"
                                      + case_block(["POS0", "c1"]), encoding="utf-8")
            calls()
            report = root / "reports" / "small.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = run_gates(argv, lambda rel, base=None: str((base or REPO_ROOT) / rel),
                               lambda base: argv, part=(3, 3), report=report)
            ran = seen(calls(), "../r/rules.yml", False)
            claim = json.loads(report.read_text())["covered"] if report.exists() else None
            if rc != 0 or ran != ["POS0", "c1"] or claim != [0, 1]:
                fail(f"a 2-case file under slice 3/3: rc {rc}, ran {ran!r}, "
                     f"claimed {claim!r}; want it to run and claim BOTH cases")
            if list(root.rglob(".promtool-*")):
                fail("run_gates left canary or shard files behind")
    finally:
        (REPO_ROOT, TEST_SHARDS, RULES, TESTS, EXTRACTED_RULES, EXTRACTED_TESTS,
         native_promtool) = saved
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def check_workflow_matrix(text: str) -> list[str]:
    """Problems with docs-lint.yml's Prometheus slice wiring (the text of the
    file): the matrix list must be exactly 1..PROMTOOL_SLICES and the aggregate
    must need exactly the slice and sweep jobs. Needs PyYAML."""
    import yaml
    try:
        jobs = yaml.safe_load(text)["jobs"]
        legs = jobs["prometheus-rules-slice"]["strategy"]["matrix"]["slice"]
        want = int(jobs["prometheus-rules"]["env"]["PROMTOOL_SLICES"])
        needs = set(jobs["prometheus-rules"]["needs"])
    except (KeyError, TypeError, ValueError, yaml.YAMLError) as ex:
        return [f"docs-lint.yml: cannot read the Prometheus slice jobs ({ex!r})"]
    problems = []
    if legs != list(range(1, want + 1)):
        problems.append(f"docs-lint.yml: prometheus-rules-slice's matrix {legs!r} is "
                        f"not 1..{want} (PROMTOOL_SLICES); change both together")
    if needs != {"prometheus-rules-slice", "prometheus-rules-sweep"}:
        problems.append(f"docs-lint.yml: prometheus-rules needs {sorted(needs)!r}")
    return problems


def workflow_matrix_selftest(failures: list[str]) -> None:
    """docs-lint.yml's slice matrix and the aggregator's PROMTOOL_SLICES must
    agree. The aggregate check catches a mismatch at run time, but it is not a
    required check; this runs in the meson `docs` suite, so a drift fails
    before merge, as the repo's other shard splits do (the pg/agent shard
    partition invariant, the gateway EUnit MesonAndCiAgree test). Skipped
    without PyYAML or when the workflow file is absent."""
    try:
        import yaml  # noqa: F401 - check_workflow_matrix needs it
    except ImportError:
        print("note: workflow matrix selftest skipped (PyYAML unavailable)", flush=True)
        return
    path = REPO_ROOT / ".github" / "workflows" / "docs-lint.yml"
    if not path.exists():
        print(f"note: {path} absent; workflow matrix selftest skipped", flush=True)
        return
    failures.extend(check_workflow_matrix(path.read_text(encoding="utf-8")))
    # And the checker itself, against wiring with known answers.
    good = ("jobs:\n  prometheus-rules-slice:\n    strategy:\n      matrix:\n"
            "        slice: [1, 2, 3]\n  prometheus-rules:\n"
            "    needs: [prometheus-rules-slice, prometheus-rules-sweep]\n"
            "    env:\n      PROMTOOL_SLICES: \"3\"\n")
    if check_workflow_matrix(good):
        failures.append(f"check_workflow_matrix rejected good wiring: "
                        f"{check_workflow_matrix(good)!r}")
    for label, text in (("a dropped leg", good.replace("[1, 2, 3]", "[1, 2]")),
                        ("a duplicated leg", good.replace("[1, 2, 3]", "[1, 2, 2]")),
                        ("an extra leg", good.replace("[1, 2, 3]", "[1, 2, 3, 4]")),
                        ("a different count", good.replace('"3"', '"4"')),
                        ("the sweep not needed",
                         good.replace(", prometheus-rules-sweep", "")),
                        ("no slice job", good.replace("prometheus-rules-slice:",
                                                      "renamed:"))):
        if not check_workflow_matrix(text):
            failures.append(f"check_workflow_matrix accepted {label}")


def slice_verify_selftest(failures: list[str]) -> None:
    """`verify_slice_reports`, `load_slice_reports`, `parse_slice` and the CLI's
    pairing rules against inputs with known answers. Pure; no promtool."""
    def check(name: str, got, want):
        if got != want:
            failures.append(f"{name}: got {got!r}, want {want!r}")

    check("slice 2/4", parse_slice("2/4"), (2, 4))
    check("slice 4/4", parse_slice("4/4"), (4, 4))
    for bad in ("0/4", "5/4", "1/1", "a/4", "1/4/2", " 1/4", "01/4", "1/0", "", "1"):
        try:
            parse_slice(bad)
            failures.append(f"parse_slice accepted {bad!r}")
        except ValueError:
            pass
    for argv in (["--slice", "1/4"], ["--report", "x"], ["--verify-slices", "d"],
                 ["--slices", "4"], ["--slice", "9/4", "--report", "x"],
                 ["--verify-slices", "d", "--slices", "4", "--slice", "1/4",
                  "--report", "x"],
                 # Each of these is otherwise well-paired, so only the
                 # --selftest exclusivity rule can refuse it.
                 ["--selftest", "--slice", "1/4", "--report", "x"],
                 ["--selftest", "--verify-slices", "d", "--slices", "4"],
                 ["--unknown"]):
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                parse_args(argv)
                failures.append(f"parse_args accepted {argv!r}")
            except SystemExit:
                pass
    check("CLI slice", parse_args(["--slice", "3/4", "--report", "r.json"])[1], (3, 4))
    # The re-tune warning: `test rules` calls only, strictly past half the limit.
    test_argv = ["docker", "run", "img", "test", "rules", "/w/t.yml"]
    check("retune at 121 of 240", retune_warning_due(test_argv, 121, 240), True)
    check("retune at 120 of 240", retune_warning_due(test_argv, 120, 240), False)
    check("retune at 60 of 240", retune_warning_due(test_argv, 60, 240), False)
    check("retune on a check rules call",
          retune_warning_due(["promtool", "check", "rules", "/w/r.yml"], 119, 120), False)
    check("retune on a pull", retune_warning_due(["docker", "pull", "img"], 89, 90), False)
    check("CLI plain", parse_args([])[1], None)

    def reports(n=3, total=10, red=2):
        return [{"format": SLICE_REPORT_FORMAT, "tests_file": TESTS, "slice": i,
                 "of": n, "cases_total": total, "covered": list(range(i - 1, total, n)),
                 "canary_reddened": i == red, "sha": "abc"} for i in range(1, n + 1)]

    def verdict(reps, n=3, total=10, sha="abc"):
        return verify_slice_reports(reps, n, total, sha)

    check("a complete set", verdict(reports()), [])
    check("no sha to compare (local)", verdict(reports(), sha=""), [])
    full = reports()
    full[0]["covered"] = list(range(10))  # a leg that could not cut runs all
    check("an overlapping leg", verdict(full), [])

    def bad(label, reps, want, **kw):
        got = verdict(reps, **kw)
        if not any(want in p for p in got):
            failures.append(f"verify_slice_reports({label}) = {got!r}, want a "
                            f"problem mentioning {want!r}")

    bad("a missing leg", reports()[:2], "no usable report for slice(s) [3]")
    reps = reports()
    reps[2] = dict(reps[0])
    bad("a duplicated leg", reps, "more than one report")
    bad("matrix vs --slices", reports(n=4), "disagree", n=3)
    bad("an extra leg", reports() + [reports()[0]], "want exactly 3")
    bad("a stale case count", reports(total=9), "counted 9")
    reps = reports()
    reps[0]["covered"] = [0, 3, 6]  # index 9 now run by nobody
    bad("a coverage gap", reps, "run by no slice")
    bad("no canary reddened", reports(red=0), "no slice's canary reddened")
    bad("another commit", reports(), "not xyz", sha="xyz")
    reps = reports()
    reps[1]["sha"] = "def"
    bad("one leg from another commit", reps, "not abc")
    reps = reports()
    reps[0]["extra"] = 1
    bad("an unknown key", reps, "exactly the keys")
    reps = reports()
    del reps[0]["canary_reddened"]
    bad("a missing key", reps, "exactly the keys")
    reps = reports()
    reps[0]["slice"] = True
    bad("a boolean slice number", reps, "non-integer slice number")
    reps = reports()
    reps[0]["slice"] = 9
    bad("a slice number out of range", reps, "outside 1..3")
    # Exact JSON integers only: a float or boolean compares equal to an int
    # in Python (1.0 == 1, True == 1), so each count and index is type-checked.
    for key, value, want in (("slice", 1.0, "non-integer slice number"),
                             ("of", 3.0, "non-integer slice count"),
                             ("of", True, "non-integer slice count"),
                             ("cases_total", 10.0, "non-integer case count"),
                             ("cases_total", True, "non-integer case count"),
                             ("format", 1.0, "format"),
                             ("format", True, "format"),
                             ("covered", "0,3,6,9", "malformed"),
                             ("covered", 5, "malformed"),
                             ("covered", None, "malformed"),
                             ("covered", [True, 3, 6, 9], "malformed"),
                             ("covered", [0.0, 3, 6, 9], "malformed")):
        reps = reports()
        reps[0][key] = value
        bad(f"{key}={value!r}", reps, want)
    reps = reports()
    reps[0]["covered"] = []
    bad("an empty covered list", reps, "malformed")
    reps = reports()
    reps[0]["covered"] = [0, 0, 3]
    bad("a repeated index", reps, "malformed")
    reps = reports()
    reps[0]["covered"] = [0, 3, 10]
    bad("an index past the end", reps, "malformed")
    reps = reports()
    reps[0]["canary_reddened"] = "yes"
    bad("a non-boolean canary", reps, "non-boolean")
    reps = reports()
    reps[0]["format"] = 2
    bad("a future format", reps, "format")
    reps = reports()
    reps[0]["tests_file"] = "tests/other.test.yml"
    bad("another test file", reps, "covers")
    bad("not a dict", ["x", *reports()[1:]], "exactly the keys")
    bad("one slice", reports(n=1), "at least 2", n=1)

    # write_step_summary: nothing without GITHUB_STEP_SUMMARY, a note (not an
    # exception) when it cannot write; gh_warning prints nothing outside Actions.
    saved_env = {k: os.environ.get(k) for k in ("GITHUB_STEP_SUMMARY", "GITHUB_ACTIONS")}
    try:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_promtool_summary_") as td:
            os.environ.pop("GITHUB_STEP_SUMMARY", None)
            out = io.StringIO()
            cwd = os.getcwd()
            os.chdir(td)  # a relative stray write would land here
            try:
                with contextlib.redirect_stdout(out):
                    write_step_summary("x")
            finally:
                os.chdir(cwd)
            check("summary with no GITHUB_STEP_SUMMARY", (out.getvalue(),
                                                          os.listdir(td)), ("", []))
            os.environ["GITHUB_STEP_SUMMARY"] = td  # a directory: open() fails
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                write_step_summary("x")
            if "could not write the step summary" not in out.getvalue():
                failures.append(f"write_step_summary on an unwritable path: "
                                f"{out.getvalue()!r}")
            os.environ.pop("GITHUB_ACTIONS", None)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                gh_warning("x")
            check("gh_warning outside Actions", out.getvalue(), "")
            os.environ["GITHUB_ACTIONS"] = "true"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                gh_warning("x")
            check("gh_warning in Actions", out.getvalue(), "::warning::x\n")
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    with tempfile.TemporaryDirectory(prefix="yuzu_test_promtool_reports_") as td:
        d = Path(td)
        for rep in reports():
            (d / f"slice-{rep['slice']}.json").write_text(json.dumps(rep), encoding="utf-8")
        reps, probs = load_slice_reports(d)
        check("load three reports", (len(reps), probs), (3, []))
        (d / "notes.txt").write_text("x", encoding="utf-8")
        (d / "broken.json").write_text("{", encoding="utf-8")
        _, probs = load_slice_reports(d)
        if len(probs) != 2:
            failures.append(f"load_slice_reports missed a stray or broken file: {probs!r}")
        _, probs = load_slice_reports(d / "absent")
        if not probs:
            failures.append("load_slice_reports accepted a missing directory")


def selftest() -> int:
    """No promtool, no docker, no network. It DOES read the repo tree:
    `inspect_test_file()` opens the shipped test file and can exit on a broken
    one, and `sharding_selftest()` writes temp files and launches short Python
    child processes as a fake promtool. An earlier version of this line claimed
    "no filesystem", which is the sentence a reviewer would use to conclude this
    is platform-independent."""
    failures = []

    def check(name: str, got, want):
        if got != want:
            failures.append(f"{name}: got {got!r}, want {want!r}")

    # Version parsing is what stops a stub binary reporting success.
    check("real banner",
          parse_major("promtool, version 3.13.1 (branch: HEAD, revision: abc)"), 3)
    check("stderr banner", parse_major("promtool, version 2.55.1 (branch: HEAD)"), 2)
    check("major 4", parse_major("promtool, version 4.0.0"), 4)
    check("silent stub", parse_major(""), None)
    check("no version token", parse_major("promtool\nusage: ..."), None)
    check("truncated version", parse_major("promtool, version 3.13"), None)

    # The container must never gain a network or a writable rootfs.
    argv = docker_argv()
    for flag in ("--network", "none", "--read-only", "--pids-limit", "--memory",
                 "--tmpfs"):
        if flag not in argv:
            failures.append(f"docker argv missing {flag}")
    if "--rm" not in argv:
        failures.append("docker argv missing --rm")
    # `--read-only` without a writable /tmp fails every promtool case; the two
    # must move together.
    if "--read-only" in argv and not any(a.startswith("/tmp:") for a in argv):
        failures.append("--read-only without a /tmp tmpfs breaks promtool test rules")
    ro_mounts = [a for a in argv if a.endswith(":/w:ro")]
    if len(ro_mounts) != 1:
        failures.append(f"expected exactly one read-only mount, got {ro_mounts}")

    # The pin must stay tag@digest so the version stays readable.
    if "@sha256:" not in PROMTOOL_IMAGE or ":v" not in PROMTOOL_IMAGE:
        failures.append(f"image pin is not tag@digest: {PROMTOOL_IMAGE}")
    if f"v{PINNED_MAJOR}." not in PROMTOOL_IMAGE:
        failures.append(
            f"pinned image {PROMTOOL_IMAGE} disagrees with PINNED_MAJOR={PINNED_MAJOR}"
        )

    # The vacuity check is the reason a green run is evidence at all. promtool
    # exits 0 on a suite that loaded no rules, so these are the cases that stop
    # this gate grading itself.
    ok_check = "Checking rules\n  SUCCESS: 61 rules found\n"
    real = CaseFacts(cases=9, assertions=14, caseless=0)
    check("real run accepted", check_gate_output(ok_check, "  SUCCESS\n", real), None)
    stale = check_gate_output(
        ok_check, "  WARNING: no file match pattern /w/docs/gone.yml\n  SUCCESS\n", real)
    if stale is None:
        failures.append("unresolved rule_files glob was accepted as a pass")
    if check_gate_output("SUCCESS: 0 rules found\n", "  SUCCESS\n", real) is None:
        failures.append("a zero-rule check run was accepted as a pass")
    if check_gate_output("some other output\n", "  SUCCESS\n", real) is None:
        failures.append("a check run with no rule count was accepted as a pass")
    if check_gate_output(ok_check, "  SUCCESS\n",
                         CaseFacts(0, 0, 0)) is None:
        failures.append("a test file declaring no cases was accepted as a pass")
    # THE GATE-5 CASE: cases present, every assertion block stripped. promtool
    # exits 0 on this and the previous case-counting version accepted it.
    if check_gate_output(ok_check, "  SUCCESS\n",
                         CaseFacts(cases=13, assertions=0, caseless=13)) is None:
        failures.append("a suite with ZERO assertions was accepted as a pass")
    # One stripped case among many is the realistic edit, and must also fail.
    if check_gate_output(ok_check, "  SUCCESS\n",
                         CaseFacts(cases=13, assertions=20, caseless=1)) is None:
        failures.append("a single assertion-less case was accepted as a pass")
    # Unknowable (no PyYAML) must NOT redden the gate on its own.
    check("unknowable facts still pass",
          check_gate_output(ok_check, "  SUCCESS\n", None), None)

    # THE COUNTING LOOP ITSELF, against synthetic docs with KNOWN answers.
    # Shape assertions against the real file cannot catch a broken counter - the
    # bug that shipped (one per case instead of counting entries) produces the
    # same shape on a file whose cases all have exactly one block. These rows
    # are the ones that redden when it is reintroduced.
    for doc, want, why in [
        ({"tests": []}, CaseFacts(0, 0, 0), "no cases"),
        ({}, CaseFacts(0, 0, 0), "no tests key at all"),
        ({"tests": [{"promql_expr_test": [1, 2, 3]}]}, CaseFacts(1, 3, 0),
         "THREE assertions in ONE case - a per-case counter reports 1 here"),
        ({"tests": [{"promql_expr_test": []}]}, CaseFacts(1, 0, 1),
         "the chaos-B2 shape: a case with its block emptied"),
        ({"tests": [{"name": "x"}]}, CaseFacts(1, 0, 1), "no block at all"),
        ({"tests": [{"alert_rule_test": [1]}, {"promql_expr_test": [1, 1]}]},
         CaseFacts(2, 3, 0), "both assertion kinds, mixed"),
        ({"tests": [{"promql_expr_test": [1]}, "not-a-mapping"]},
         CaseFacts(2, 1, 0), "a non-mapping entry is skipped, not crashed on"),
        # BOTH block kinds in ONE case. The row above puts them in SEPARATE
        # cases, which an `elif` between the two lookups still counts correctly -
        # so without this row a mutually-exclusive counter passes silently. The
        # shipped file happens to have no combined case either, so nothing else
        # would catch it. Found by breaking the loop, not by reading it (#2553).
        ({"tests": [{"promql_expr_test": [1, 1], "alert_rule_test": [1]}]},
         CaseFacts(1, 3, 0), "both kinds in ONE case must SUM, not pick one"),
        # An explicit YAML null block, as distinct from an absent one. `or []`
        # already handles it; this row is what stops a future edit from deciding
        # a null block counts for one.
        ({"tests": [{"promql_expr_test": None}]},
         CaseFacts(1, 0, 1), "an explicit null block is not an assertion"),
    ]:
        got = count_assertions(doc)
        if got != want:
            failures.append(f"count_assertions({why}) = {got}, want {want}")

    # And the shipped files must themselves carry assertions in every case -
    # both the original suite and the marker-extracted one (#2340 PR-4).
    for tests_rel in (TESTS, EXTRACTED_TESTS):
        facts = inspect_test_file(tests_rel, strict=False)
        if facts is not None:
            if facts.cases == 0:
                failures.append(f"{tests_rel} declares no cases")
            if facts.assertions == 0:
                failures.append(f"{tests_rel} declares no assertions")
            if facts.caseless:
                failures.append(
                    f"{tests_rel} has {facts.caseless} case(s) with no assertion block")

    # And the REAL commented block must itself still extract cleanly (#2340
    # PR-4 adversarial review: architect + quality-engineer independently -
    # every case above proves the synthetic-text logic works, but none of
    # them ever run extraction against the actual shipped RULES file, so a
    # real-file break - a reformatted indent, a moved marker, a merge that
    # duplicates one - is caught only by the non-required docs-lint.yml job,
    # never by the three REQUIRED build legs this selftest runs on).
    # build_extracted_rules_text() needs no PyYAML (that's
    # materialize_extracted_rules()'s job, which also validates and is gate-
    # path-only) so this is safe to run unconditionally here.
    try:
        build_extracted_rules_text((REPO_ROOT / RULES).read_text(encoding="utf-8"))
    except ValueError as ex:
        failures.append(f"extraction of the real {EXTRACT_GROUP!r} block failed: {ex}")

    # extract_marked_block() ITSELF, against synthetic text with KNOWN
    # answers - Part 1's fail-closed set (marker missing, duplicate, empty
    # extraction, a malformed line inside the block) each needs its own
    # case proving the harness catches it, not just the shipped file's
    # shape (same reasoning as the count_assertions rows above).
    B, E = "# BEGIN", "# END"

    def extract_fails(text: str, *, contains: str) -> bool:
        try:
            extract_marked_block(text, B, E)
        except ValueError as ex:
            if contains not in str(ex):
                failures.append(
                    f"extract_marked_block wrong reason for {contains!r}: {ex}")
            return True
        return False

    if not extract_fails("no markers here at all\n", contains="found 0"):
        failures.append("a missing begin/end marker was accepted")
    if not extract_fails(f"  {B}\n  # x\n  {E}\n  {B}\n  # y\n  {E}\n",
                         contains="found 2"):
        failures.append("a duplicated marker was accepted")
    if not extract_fails(f"  {B}\n  {E}\n", contains="empty extraction"):
        failures.append("zero lines between the markers was accepted")
    if not extract_fails(f"  {B}\n  #\n  #\n  {E}\n", contains="only blank"):
        failures.append("a block of only blank comment lines was accepted")
    if not extract_fails(f"  {E}\n  # x\n  {B}\n", contains="not after"):
        failures.append("an END marker before BEGIN was accepted")
    if not extract_fails(f"  {B}\n  # ok\n  not a comment line\n  {E}\n",
                         contains="not a '  # '-prefixed"):
        failures.append("a non-comment line inside the block was accepted")
    # The GOOD path, so the checks above are not just testing that everything
    # fails: a clean two-line block strips its prefix and blank lines survive
    # as blank, not as "  #" or missing entirely.
    good = extract_marked_block(f"  {B}\n  # - name: x\n  #   rules: []\n  #\n  {E}\n",
                                B, E)
    check("clean extraction", good, "- name: x\n  rules: []\n")

    # The selftests below patch module globals; each must restore them, or a
    # later one runs against a deleted temp tree (the workflow matrix check
    # would then skip as "file absent" and pass without checking anything).
    def module_state():
        return (REPO_ROOT, TESTS, RULES, EXTRACTED_RULES, EXTRACTED_TESTS,
                TEST_SHARDS, native_promtool, run)
    pristine = module_state()
    for part_test in (sharding_selftest, slice_gate_selftest, run_gates_selftest):
        part_test(failures)
        if module_state() != pristine:
            failures.append(f"{part_test.__name__} did not restore the module globals")
            break
    else:
        workflow_matrix_selftest(failures)
        slice_verify_selftest(failures)

    for f in failures:
        print(f"SELFTEST FAIL: {f}", flush=True)
    print(f"selftest: {'FAIL' if failures else 'ok'}", flush=True)
    return 1 if failures else 0


def run_gates(argv: list[str], path_of, canary_argv_for, *,
              part: tuple[int, int] | None, report: Path | None) -> int:
    """Both gates, then the slice report when this is a CI slice.

    `path_of(rel)` is how promtool names a repo file (`/w/<rel>` under docker,
    the relative path natively, whose cwd is REPO_ROOT); `canary_argv_for(root)`
    is the argv for promtool over a canary tree mounted at, or resolved
    against, `root`. The shipped gate runs the slice; the extracted gate is a
    few seconds of work and runs whole in every leg, so its canary keeps the
    unsliced rule that it must redden in this very run.
    """
    def canary_for(tests_rel: str, rules_rel: str):
        return lambda root: (canary_argv_for(root), path_of(tests_rel, root),
                             path_of(rules_rel, root))

    # rules_rel/tests_rel passed explicitly, not left to gate()'s defaults:
    # those are bound once at definition, so they would not follow the module
    # values (the same in production; run_gates_selftest relies on the difference).
    shipped = gate(argv, path_of(RULES), path_of(TESTS),
                   rules_rel=RULES, tests_rel=TESTS,
                   canary_for=canary_for(TESTS, RULES), part=part)
    if shipped.rc:
        return shipped.rc
    # SECOND GATE: the marker-extracted yuzu-guardian-journal group (#2340
    # CH-2 + CH-5-PROM). Same machinery, its own rules/tests/canary - RULES
    # itself stays commented; only the generated copy at EXTRACTED_RULES is
    # ever handed to promtool.
    extracted = gate(argv, path_of(EXTRACTED_RULES), path_of(EXTRACTED_TESTS),
                     rules_rel=EXTRACTED_RULES, tests_rel=EXTRACTED_TESTS,
                     canary_from=EXTRACTED_CANARY_FROM, canary_to=EXTRACTED_CANARY_TO,
                     canary_for=canary_for(EXTRACTED_TESTS, EXTRACTED_RULES))
    if extracted.rc:
        return extracted.rc
    if part is not None:
        write_slice_report(report, part, bool(shipped.canary_reddened))
    return 0


def verify_main(directory: Path, slices: int) -> int:
    """`--verify-slices DIR --slices N`: no promtool, no docker. Exit 0 only when
    the legs' reports add up to the whole suite (`verify_slice_reports`)."""
    total = inspect_test_file(TESTS, strict=True).cases
    sha = os.environ.get("GITHUB_SHA", "")
    if not sha:
        # Locally nothing pins the reports to a commit, so yesterday's reports
        # for a since-edited file with the same case count would pass.
        print("note: GITHUB_SHA is unset, so the reports' commit is NOT checked; "
              "verify only reports produced from this checkout", flush=True)
    reports, problems = load_slice_reports(directory)
    problems += verify_slice_reports(reports, slices, total, sha)
    for p in problems:
        print(f"FAIL: {p}", flush=True)
        gh_error(p)
    if problems:
        write_step_summary(f"Prometheus alert rules: FAILED - {len(problems)} problem(s) "
                           f"with the slice reports (all listed in this job's log); "
                           f"the first: {problems[0]}")
        return 1
    verdict = (f"slices: {slices} legs covered all {total} cases of {TESTS}"
               f"{' at ' + sha[:12] if sha else ''} and at least one canary reddened")
    print(verdict, flush=True)
    # THE RETAINED EVIDENCE is this line in the job log (kept for the
    # repository's log retention setting, 90 days when this was written), not
    # the leg reports, which are artifacts kept only long enough for a re-run.
    # Also put it on the run's summary page.
    write_step_summary(f"Prometheus alert rules: {verdict}")
    return 0


def write_step_summary(line: str) -> None:
    """Append `line` to the GitHub Actions run summary, when there is one. A
    failure to write it is noted, never fatal: the job log is the record."""
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    try:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as ex:
        print(f"note: could not write the step summary ({ex})", flush=True)


def parse_args(argv: list[str]):
    import argparse  # noqa: PLC0415 - only the CLI path needs it
    ap = argparse.ArgumentParser(description="Run the Prometheus alert-rule tests "
                                 "under promtool (see the module docstring).")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--slice", metavar="I/N",
                    help="run only slice I of N of the shipped suite (CI)")
    ap.add_argument("--report", type=Path, metavar="FILE",
                    help="where a --slice leg writes what it proved (required with --slice)")
    ap.add_argument("--verify-slices", type=Path, metavar="DIR",
                    help="check the legs' reports in DIR add up to the whole suite")
    ap.add_argument("--slices", type=int, metavar="N",
                    help="how many legs --verify-slices expects (required with it)")
    args = ap.parse_args(argv)
    if args.selftest and (args.slice or args.report or args.verify_slices or args.slices):
        ap.error("--selftest takes no other option")
    if args.verify_slices is not None and (args.slice or args.report):
        ap.error("--verify-slices does not run promtool; drop --slice/--report")
    if (args.verify_slices is None) != (args.slices is None):
        ap.error("--verify-slices and --slices go together")
    if (args.slice is None) != (args.report is None):
        # A leg proves only its slice; without a report nothing ever checks
        # that the other slices ran, so its green would read as the suite's.
        ap.error("--slice and --report go together")
    part = None
    if args.slice is not None:
        try:
            part = parse_slice(args.slice)
        except ValueError as ex:
            ap.error(str(ex))
    return args, part


def main(argv: list[str]) -> int:
    args, part = parse_args(argv)
    if args.selftest:
        return selftest()
    if args.verify_slices is not None:
        return verify_main(args.verify_slices, args.slices)
    if args.report is not None:
        # A stale report from an earlier run must never stand in for this one.
        args.report.unlink(missing_ok=True)
    if part is not None:
        refusal = slice_refusal(part)
        if refusal:
            sys.exit(refusal)

    opted_in = bool(os.environ.get(DOCKER_OPT_IN))

    # The opt-in takes precedence: an explicit request for the pinned image must
    # not be answered by whatever happens to be on PATH.
    if not opted_in:
        native = native_promtool()
        if native is not None:
            exe, major = native
            if major != PINNED_MAJOR:
                print(
                    f"SKIP: {exe} is major {major}; these cases are validated only "
                    f"against major {PINNED_MAJOR} (Prometheus 3.0 made range "
                    f"selectors left-open, which moves increase()/resets() at "
                    f"window edges - the exact thing these cases measure). Install "
                    f"a {PINNED_MAJOR}.x promtool, or set {DOCKER_OPT_IN}=1 to use "
                    f"the pinned image.",
                    flush=True,
                )
                return SKIP
            print(f"using native promtool: {exe} (major {major})", flush=True)
            materialize_extracted_rules()
            # Native resolves the canary tree by absolute path; `run()`'s cwd is
            # REPO_ROOT, which is the wrong root for the mirror.
            return run_gates(
                [exe],
                lambda rel, root=None: rel if root is None else str(root / rel),
                lambda root: [exe], part=part, report=args.report)

        print(
            f"SKIP: no usable promtool on PATH and {DOCKER_OPT_IN} is unset. Set "
            f"{DOCKER_OPT_IN}=1 to run them via the pinned image, or install a "
            f"promtool {PINNED_MAJOR}.x. CI runs these in the docs-lint "
            f"`prometheus-rules-slice` jobs either way.",
            flush=True,
        )
        return SKIP

    # Opt-in SET: a broken docker is now a FAILURE, not a skip.
    if not docker_usable():
        sys.exit(
            f"FAIL: {DOCKER_OPT_IN} is set but docker is not usable (not "
            f"installed, daemon down, or no permission). Unset it to skip these "
            f"tests instead."
        )

    if not pull_with_retry():
        sys.exit(f"FAIL: could not pull {PROMTOOL_IMAGE} after {PULL_ATTEMPTS} attempts.")

    materialize_extracted_rules()
    # Same pinned image and hardening for both gates; the extracted rules copy
    # is mounted read-only inside the SAME /w tree. The canary mounts its own
    # mirror tree at /w, so its paths are /w/<rel> too.
    return run_gates(docker_argv(), lambda rel, root=None: f"/w/{rel}",
                     docker_argv, part=part, report=args.report)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
