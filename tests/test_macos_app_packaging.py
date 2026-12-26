#!/usr/bin/env python3
"""Portable contracts for the macOS Endpoint Security development package lane."""

from __future__ import annotations

import ast
import contextlib
import datetime as dt
import io
import importlib.util
import json
import os
import plistlib
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/packaging/macos/build-app.py"
PLIST_HELPER = ROOT / "deploy/packaging/macos/generate-launchd-plist.py"
MERGE_PLIST_HELPER = ROOT / "deploy/packaging/macos/merge-launchd-plist.js"
BUILD_PKG = ROOT / "deploy/packaging/macos/build-pkg.sh"
# An otool stand-in: every Mach-O answers one LC_BUILD_VERSION load command with this minos.
OTOOL_MINOS = ("#!/bin/sh\nprintf 'Load command 4\\n      cmd LC_BUILD_VERSION\\n    minos {minos}\\n      sdk 26.5\\n'\n")
# Run the package builder under the shell a stock Mac actually has. /bin/bash is
# GNU bash 3.2 on macOS; a newer bash first on PATH (Homebrew) hides 3.2-only
# defects such as an empty "${array[@]}" tripping `set -u` (PR #4482 review).
PKG_SHELL = "/bin/bash" if Path("/bin/bash").is_file() else "bash"

# ── Bounded harness runs (#10962) ────────────────────────────────────────────
# Every child this file starts goes through run_harness. A child that does not
# return inside HARNESS_TIMEOUT fails its own case, naming the case, the command
# and what the child had printed, instead of the whole file reaching the meson
# timeout with nothing said. Every real call measured returns in under 3 s, so
# 30 s only ever catches a hang.
HARNESS_TIMEOUT = 30.0
# How long the output drain waits after the kill, and then the reap.
HARNESS_DRAIN = 5.0
# After this many timeouts in one run, later calls fail at once, so the file
# still reaches unittest's summary (which prints the tracebacks) inside the
# meson limit: the timeout in tests/meson.build, multiplied on the sanitizer and
# macOS legs. test_the_timeout_budget_fits_the_meson_limit holds the arithmetic.
HARNESS_TIMEOUT_BUDGET = 3
# A shell `-c` harness gets a no-op `sync` first. The installer scripts call the
# real one (a whole-system flush) after removing a recovery pointer; no case can
# observe that flush, and on a busy shared CI host each call can stall, so the
# suite made 100 real sync() calls per run. A case that defines its own sync()
# later in the script still overrides this one; the scripts only ever say a bare
# `sync`, which the stub shadows (pinned by a self-test).
HARNESS_SYNC_STUB = "sync() { :; }\n"


class HarnessTimeout(AssertionError):
    """A harness child did not return inside its timeout."""


_harness_timeouts = 0
# Children still running, so a SIGTERM or SIGHUP to this process (meson's timeout,
# a cancelled job) takes their groups down too: each child leads its own group,
# outside the one meson kills. A bare SIGKILL to this process cannot be caught,
# so it leaves a running harness child behind; meson sends SIGTERM first.
_live_harness_children: set[subprocess.Popen] = set()
# Children that outlived their kill (uninterruptible sleep): held, not dropped, so
# the record of them stays and nothing reports them as cleanly finished.
_abandoned_harness_children: list[subprocess.Popen] = []
# Cases with a timed-out call: their later calls fail at once.
_timed_out_cases: set[str] = set()
# A signal that lands while a child is being started (before it is in the set
# above) is held until it is, then delivered again.
_spawning = 0
_pending_signal: int | None = None


def _kill_group(process: subprocess.Popen) -> None:
    """Kill the child and everything left in its process group (POSIX); on
    Windows there is no group, so only the child itself."""
    try:
        if os.name == "nt":
            process.kill()
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _kill_live_groups_and_reraise(signum, _frame) -> None:
    global _pending_signal
    # Record first, then look: run_harness drops its count, then looks at the
    # record, so whichever side looks second acts. (The two plain stores and
    # loads are ordered under the GIL; a free-threaded build is not relied on.)
    _pending_signal = signum
    if _spawning:
        return
    try:
        for process in list(_live_harness_children):
            _kill_group(process)
    finally:
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)


if os.name != "nt":
    for _signum in (signal.SIGTERM, signal.SIGHUP):
        # Leave an inherited disposition (nohup's SIG_IGN, a caller's handler) alone.
        if signal.getsignal(_signum) is signal.SIG_DFL:
            signal.signal(_signum, _kill_live_groups_and_reraise)


def _current_case() -> tuple[str, str]:
    """The running unittest case: its label for the diagnostic (with the
    subTest, if any) and the case's own id."""
    frame = sys._getframe(1)
    while frame is not None:
        candidate = frame.f_locals.get("self")
        if isinstance(candidate, unittest.TestCase):
            subtest = getattr(candidate, "_subtest", None)
            return (str(subtest) if subtest is not None else candidate.id()), candidate.id()
        frame = frame.f_back
    return "<no unittest case>", "<no unittest case>"


def _text(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


def _is_shell_script(args) -> bool:
    """`bash -c SCRIPT` / `sh -ceu SCRIPT` and the like: the script is args[2]."""
    return (isinstance(args, (list, tuple)) and len(args) >= 3
            and os.path.basename(str(args[0])) in ("bash", "sh")
            and str(args[1]).startswith("-") and not str(args[1]).startswith("--") and "c" in str(args[1]))


def _command_summary(args) -> str:
    if _is_shell_script(args):
        script = str(args[2])
        tail = script if len(script) <= 400 else "..." + script[-400:]
        return f"{args[0]} {args[1]} (script tail):\n{tail}"
    return " ".join(str(part) for part in args) if isinstance(args, (list, tuple)) else str(args)


def _process_state(pid: int) -> str:
    """What a child that would not die is doing (Linux /proc only; read, never spawned)."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        wchan = Path(f"/proc/{pid}/wchan").read_text().strip() or "-"
        return f"state {state}, waiting in {wchan}"
    except (OSError, IndexError):
        return "state not readable"


def _group_members(pgid: int) -> str:
    """Every process in a process group, with its command, state and wait
    channel: on Linux read from /proc, never by starting a process."""
    proc = Path("/proc")
    if not (proc / "self/stat").exists():
        return "not readable on this OS"
    members = []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
            fields = stat.rsplit(")", 1)[1].split()
            if int(fields[2]) != pgid:
                continue
            comm = stat[stat.index("(") + 1:stat.rindex(")")]
            wchan = (entry / "wchan").read_text().strip() or "-"
            members.append(f"{entry.name} {comm} {fields[0]} {wchan}")
        except (OSError, ValueError, IndexError):
            continue  # gone, or not ours to read
    return "; ".join(sorted(members)[:20]) or "none"


def _syncs_the_stub_cannot_shadow(script: str) -> list[int]:
    """Lines of a shell script that name `sync` in any form but a bare `sync`
    (with at most a comment after it), which is all HARNESS_SYNC_STUB shadows.
    A comment line is dropped before continued lines are joined, since bash
    does not continue a comment."""
    offenders, logical, start = [], "", 0
    for number, line in enumerate(script.splitlines(), 1):
        if not logical and line.lstrip().startswith("#"):
            continue
        if not logical:
            start = number
        if line.endswith("\\"):
            logical += line[:-1] + " "
            continue
        logical += line
        if re.search(r"\bsync\b", logical) and not re.fullmatch(r"\s*sync\s*(#.*)?", logical):
            offenders.append(start)
        logical = ""
    return offenders


def run_harness(args, *, input=None, check: bool = False, capture_output: bool = False,
                timeout: float = HARNESS_TIMEOUT, drain: float = HARNESS_DRAIN,
                **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run for this file's harnesses, with every wait bounded.

    The subprocess.run contract for the arguments this file uses (input,
    check, capture_output, text, env, stdin, stdout, stderr, pass_fds), with
    three differences: stdin is /dev/null unless input or stdin is given; a
    shell `-c` script runs with HARNESS_SYNC_STUB in front (the result still
    carries the caller's args); and a call that outlives `timeout` raises
    HarnessTimeout. On POSIX the child leads its own process group and the
    whole group is killed at the timeout, so a stuck grandchild cannot hold
    the pipes; if a process outside the group still does, the drain gives up
    after `drain` seconds and closes them. On Windows only the child is
    killed, and the drain still gives up after `drain` seconds but leaves the
    pipes open.
    """
    global _harness_timeouts, _spawning, _pending_signal
    case, case_id = _current_case()
    if case_id in _timed_out_cases:
        # One case's subTests must not spend the whole run's budget.
        raise HarnessTimeout(f"{case}: not run, an earlier harness call in this case timed out "
                             "(see the HARNESS TIMEOUT above)")
    if _harness_timeouts >= HARNESS_TIMEOUT_BUDGET:
        raise HarnessTimeout(f"{case}: not run, {_harness_timeouts} harness calls in this run already timed out "
                             "(see the first HARNESS TIMEOUT above)")
    command = [args[0], args[1], HARNESS_SYNC_STUB + args[2], *args[3:]] if _is_shell_script(args) else args
    if capture_output:
        kwargs["stdout"] = kwargs["stderr"] = subprocess.PIPE
    if input is not None:
        kwargs["stdin"] = subprocess.PIPE
    else:
        kwargs.setdefault("stdin", subprocess.DEVNULL)
    _spawning += 1
    try:
        process = subprocess.Popen(command, start_new_session=True, **kwargs)
        _live_harness_children.add(process)
    finally:
        _spawning -= 1
        if not _spawning and _pending_signal is not None:
            # Delivered again now the child is in the set: the handler kills it.
            os.kill(os.getpid(), _pending_signal)
    try:
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired as expired:
            _harness_timeouts += 1
            _timed_out_cases.add(case_id)
            before = _group_members(process.pid) if os.name != "nt" else "-"
            _kill_group(process)
            stdout, stderr = expired.stdout, expired.stderr
            pipe_held = False
            try:
                stdout, stderr = process.communicate(timeout=drain)
            except subprocess.TimeoutExpired:
                pipe_held = True
                # Something outside the group still holds a pipe: give up on it. Not
                # on Windows, where closing a pipe a reader thread holds would block
                # (scripts/ci/bounded_git.py makes the same exception).
                if os.name != "nt":
                    for pipe in (process.stdin, process.stdout, process.stderr):
                        if pipe is not None:
                            pipe.close()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=drain)  # reap the killed child, but never wait on it unbounded
            survived = process.poll() is None
            if survived:
                _abandoned_harness_children.append(process)
                fate = f"could not be killed and is still running ({_process_state(process.pid)})"
            else:
                fate = "was killed"
            if pipe_held and not survived:  # the child is gone, so something else holds the output
                fate += (f"; its output was still held {drain:g} s after the kill, by a process outside"
                         " its group or one the kill could not stop")
            message = (f"{case}: harness call did not return within {timeout:g} s and {fate}\n"
                       f"command: {_command_summary(command)}\n"
                       f"its process group before the kill (pid command state wait-channel): {before}\n")
            if (survived or pipe_held) and os.name != "nt":
                # Only when something outlived the kill, so the group id is still in use.
                message += f"still in its group after the kill: {_group_members(process.pid)}\n"
            message += (f"stdout so far:\n{_text(stdout)[-2000:]}\n"
                        f"stderr so far:\n{_text(stderr)[-2000:]}")
            # unittest prints tracebacks only at the end of the run: say it now too,
            # in case the run never gets there.
            print("\nHARNESS TIMEOUT " + message, file=sys.stderr, flush=True)
            raise HarnessTimeout(message) from None
    finally:
        # No child outlives its call: anything it left running in its group goes
        # too, as it would have under meson's own group kill. By now the leader is
        # usually reaped; a group that still has members keeps its id, and an
        # empty one answers ESRCH. The one residual is the id being reused by a
        # new group leader in between, which needs the pid space to wrap first.
        _kill_group(process)
        _live_harness_children.discard(process)
    completed = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check:
        completed.check_returncode()
    return completed


def script_function(source: str, name: str) -> str:
    """One shell function, verbatim, from an installer script."""
    start = source.index("\n" + name + "() {") + 1
    return source[start:source.index("\n}\n", start) + 3]
MACOS_TRIPLET = ROOT / "triplets/arm64-osx.cmake"
spec = importlib.util.spec_from_file_location("macos_bundle", HELPER)
assert spec and spec.loader
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


# The installer scripts only ever run on macOS. Cases that reach BSD stat
# (`stat -f`), `shasum` or `ditto` need that userland; GNU coreutils parses
# `stat -f` as --file-system. Pure-Bash cases with stubbed platform commands
# stay portable to Linux, but native Windows cannot host the Bash fixtures.
macos_userland = unittest.skipUnless(sys.platform == "darwin", "needs macOS userland (BSD stat, shasum, ditto)")
posix_shell = unittest.skipIf(os.name == "nt", "POSIX Bash fixture; native Windows never runs these installers")

# Production preamble of every installer script (governance qe-2): a harness
# that drops pipefail or calls the function under test as `fn && echo X`
# suspends errexit inside it and hides a mid-function failure.
PREAMBLE = "set -euo pipefail\n"


def _shell_case(table: dict, default: str) -> str:
    arms = " ".join(f"{shlex.quote(str(path))}) echo {value} ;;" for path, value in table.items())
    return f'case "$3" in {arms} *) {default} ;; esac'


def stat_stub(owners: dict | None = None, modes: dict | None = None, real_modes: bool = False) -> str:
    """`stat -f FMT PATH` stub: the installer runs as root, a test does not.

    Owners and groups come from `owners` (default 0, root). Modes come from
    `modes`, else the real BSD stat (`real_modes`, macOS only) or 755.
    """
    mode_default = 'command stat "$@"' if real_modes else "echo 755"
    return ('stat() { case "$2" in '
            f'%u|%g) {_shell_case(owners or {}, "echo 0")} ;; '
            f'%Lp) {_shell_case(modes or {}, mode_default)} ;; '
            '*) command stat "$@" ;; esac; }\n')


def launchctl_stub(root: Path) -> str:
    """launchd as a state fixture: `print` answers from launchctl.state (absent:
    service not loaded), `print-disabled` from launchctl.disabled; every call
    is logged. `bootout` unloads (print then answers 113) until the next
    `bootstrap`, as launchd does once the job has gone; a test that needs a
    slow unload drives `print` itself. `sleep` is a no-op so the real
    require_started and stop_service run instantly.

    A `gui/<uid>/<label>` target is a signed-in user's job, not the daemon: `print` answers from
    helper-job.<uid> (absent: not loaded), `bootout` removes that file and `bootstrap` creates it. The
    daemon's state files are never touched by one."""
    return f'''launchctl() {{
    echo "$*" >> "{root}/launchctl.log"
    case "$2" in
        gui/*) local uid="${{2#gui/}}"; uid="${{uid%%/*}}"
               case "$1" in
                   print) [[ -f "{root}/helper-job.$uid" ]] || return 113; cat "{root}/helper-job.$uid" ;;
                   bootout) rm -f "{root}/helper-job.$uid" ;;
                   bootstrap) : > "{root}/helper-job.$uid" ;;
               esac
               return 0 ;;
    esac
    case "$1" in
        print) [[ ! -e "{root}/launchctl.unloaded" && -f "{root}/launchctl.state" ]] || return 113
               cat "{root}/launchctl.state" ;;
        print-disabled) cat "{root}/launchctl.disabled" 2>/dev/null || true ;;
        bootout) : > "{root}/launchctl.unloaded" ;;
        bootstrap) rm -f "{root}/launchctl.unloaded" ;;
    esac
}}
sleep() {{ :; }}
'''


RUNNING = "state = running\npid = 4242\n"


def profile(**changes: object) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    result: dict = {
        "Platform": ["macOS"],
        "CreationDate": now - dt.timedelta(days=1),
        "ExpirationDate": now + dt.timedelta(days=1),
        "TeamIdentifier": ["TEAM123"],
        "ProvisionedDevices": ["device-1"],
        "DeveloperCertificates": [b"test certificate"],
        "Entitlements": {
            "application-identifier": "PREFIX123.com.example.yuzu",
            "com.apple.developer.team-identifier": "TEAM123",
            "com.apple.developer.endpoint-security.client": True,
        },
    }
    result.update(changes)
    return result


class HarnessRunnerTests(unittest.TestCase):
    """run_harness itself (#10962): a hang fails fast and leaves nothing running."""

    def setUp(self) -> None:
        global _harness_timeouts
        self._saved_timeouts = _harness_timeouts
        _harness_timeouts = 0  # these cases time out on purpose; they must not spend the run's budget
        self._saved_timed_out_cases = set(_timed_out_cases)
        temporary = tempfile.TemporaryDirectory(prefix="yuzu_test_harness_")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def tearDown(self) -> None:
        global _harness_timeouts
        _harness_timeouts = self._saved_timeouts
        _timed_out_cases.clear()
        _timed_out_cases.update(self._saved_timed_out_cases)

    def _reap_later(self, pidfile: Path) -> None:
        """Kill a pid the case recorded if the case did not prove it gone first.

        A case that proves the process exited removes the pidfile, so a passing
        case never signals a pid number the system may already have reused."""
        def reap() -> None:
            try:
                os.kill(int(pidfile.read_text().split()[0]), signal.SIGKILL)
            except (OSError, ValueError, IndexError):
                pass
        self.addCleanup(reap)

    def _require_the_handler(self) -> None:
        if signal.getsignal(signal.SIGTERM) is not _kill_live_groups_and_reraise:
            self.skipTest("SIGTERM was not at its default when this run started, so no handler was installed")

    def _module_loader(self) -> str:
        """Python text that loads this file as `module` in a child process."""
        return ("import importlib.util, os, pathlib, signal, sys, threading, time\n"
                "spec = importlib.util.spec_from_file_location("
                f"'packaging_under_test', {str(Path(__file__).resolve())!r})\n"
                "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n")

    def _assert_all_writers_gone(self, read_end: int, record: Path | None = None, within: float = 10.0) -> None:
        """EOF on a pipe is the proof every holder of its write end has exited:
        unlike a pid probe it cannot be fooled by a zombie or a reused pid."""
        deadline = time.monotonic() + within
        while True:
            remaining = deadline - time.monotonic()
            self.assertGreater(remaining, 0, "a process still holds the pipe's write end")
            readable, _, _ = select.select([read_end], [], [], remaining)
            if readable and os.read(read_end, 4096) == b"":
                if record is not None:
                    record.unlink(missing_ok=True)  # proved gone: nothing left for the cleanup to kill
                return

    def _pipe(self) -> tuple[int, int]:
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        return read_end, write_end

    @posix_shell
    def test_a_returning_call_keeps_the_run_contract(self) -> None:
        result = run_harness(["bash", "-c", "echo out; echo err >&2"], capture_output=True, text=True)
        self.assertIsInstance(result, subprocess.CompletedProcess)
        self.assertEqual(result.args, ["bash", "-c", "echo out; echo err >&2"])  # the caller's, not the stubbed one
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "out\n", "err\n"))
        self.assertEqual(run_harness(["bash", "-c", "cat"], input="fed", capture_output=True, text=True).stdout, "fed")
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            run_harness(["bash", "-c", "exit 3"], check=True)
        self.assertEqual(raised.exception.returncode, 3)
        # No stdin is inherited: the child reads /dev/null even when this process's
        # stdin is an open pipe (meson's own is /dev/null, which would prove nothing).
        probe = '[ /dev/stdin -ef /dev/null ] && echo devnull || echo other'
        held_read, held_write = os.pipe()
        saved_stdin = os.dup(0)
        try:
            os.dup2(held_read, 0)
            answer = run_harness(["bash", "-c", probe], capture_output=True, text=True).stdout
        finally:
            os.dup2(saved_stdin, 0)
            for fd in (saved_stdin, held_read, held_write):
                os.close(fd)
        self.assertEqual(answer, "devnull\n")

    @posix_shell
    def test_a_shell_script_gets_a_no_op_sync_its_own_definition_overrides(self) -> None:
        self.assertEqual(run_harness(["bash", "-c", "type -t sync"], capture_output=True, text=True).stdout,
                         "function\n")
        self.assertEqual(run_harness([PKG_SHELL, "-ceu", "sync; echo synced"], capture_output=True, text=True).stdout,
                         "synced\n")
        own = run_harness(["bash", "-c", "sync() { echo mine; }\nsync"], capture_output=True, text=True)
        self.assertEqual(own.stdout, "mine\n")
        # The stub shadows the name only: `/bin/sync`, `command sync` or `env sync`
        # would reach the real one, so every installer script's `sync` must be bare.
        for script in sorted((ROOT / "deploy/packaging/macos").iterdir()):
            if script.is_file() and script.suffix in ("", ".sh"):
                self.assertEqual(_syncs_the_stub_cannot_shadow(script.read_text(encoding="utf-8")), [], script.name)
        # The rule itself, on the spellings it exists to catch.
        self.assertEqual(_syncs_the_stub_cannot_shadow("a\n    sync\nsync  # flush\n# env sync\n"), [])
        for bad in ("env sync\n", "nice -n 0 sync\n", "/bin/sync\n", "command sync\n", "env \\\nsync\n",
                    "# a comment ending in a backslash \\\nenv sync\n"):
            with self.subTest(spelling=bad):
                self.assertNotEqual(_syncs_the_stub_cannot_shadow(bad), [])

    @posix_shell
    def test_a_hung_call_fails_its_case_naming_the_case_and_the_command(self) -> None:
        started, printed = time.monotonic(), io.StringIO()
        with self.assertRaises(HarnessTimeout) as raised, contextlib.redirect_stderr(printed):
            run_harness(["bash", "-c", "echo partial; sleep 30"], capture_output=True, text=True, timeout=3)
        # The group is killed at the timeout, so the output drain ends at once
        # and never waits out its own 5 s bound.
        self.assertLess(time.monotonic() - started, 7.5)
        self.assertEqual(_harness_timeouts, 1)  # counted against the run's budget
        message = str(raised.exception)
        # Said at once as well as raised: unittest only prints tracebacks at the end of the run.
        self.assertIn("HARNESS TIMEOUT " + message, printed.getvalue())
        self.assertIn("did not return within 3 s", message)
        self.assertIn("test_a_hung_call_fails_its_case_naming_the_case_and_the_command", message)
        self.assertIn("sleep 30", message)
        self.assertIn("partial", message)
        self.assertNotIn("output was still held", message)  # a clean group kill closes it
        if Path("/proc/self/stat").exists():
            # What was in the group when it was killed, read from /proc.
            self.assertRegex(message, r"process group before the kill [^\n]*: [^\n]* sleep ")
            self.assertNotIn("still in its group after the kill", message)  # nothing outlived it

    @posix_shell
    def test_a_timeout_kills_the_grandchildren_too(self) -> None:
        read_end, write_end = self._pipe()
        pidfile = self.root / "sleeper.pid"
        self._reap_later(pidfile)
        try:
            with self.assertRaises(HarnessTimeout), contextlib.redirect_stderr(io.StringIO()):
                run_harness(["bash", "-c", f'sleep 30 & echo $! > "{pidfile}"; wait'],
                            pass_fds=(write_end,), timeout=3)
        finally:
            os.close(write_end)
        self._assert_all_writers_gone(read_end, pidfile)

    @posix_shell
    def test_a_returning_call_leaves_nothing_running_behind_it(self) -> None:
        read_end, write_end = self._pipe()
        pidfile = self.root / "sleeper.pid"
        self._reap_later(pidfile)
        try:
            result = run_harness(["bash", "-c", f'sleep 30 & echo $! > "{pidfile}"'], pass_fds=(write_end,))
        finally:
            os.close(write_end)
        self.assertEqual(result.returncode, 0)
        self._assert_all_writers_gone(read_end, pidfile)

    @posix_shell
    def test_a_pipe_held_outside_the_group_does_not_hold_the_timeout(self) -> None:
        # The child starts a holder in a session of its own that keeps the
        # child's stdout, then hangs: the group kill cannot reach the holder, so
        # the drain must give up on the pipe rather than wait for it. The holder
        # is a `cat` reading a pipe this case keeps open, so it ends when the case
        # closes that pipe: nothing is ever killed by pid number.
        release_read, release_write = os.pipe()
        alive_read, alive_write = self._pipe()
        started_marker = self.root / "holder.started"
        code = ("import pathlib, subprocess, sys, time\n"
                f"subprocess.Popen(['cat'], stdin={release_read}, pass_fds=({alive_write},), start_new_session=True)\n"
                f"pathlib.Path({str(started_marker)!r}).touch()\n"
                "time.sleep(30)\n")
        started = time.monotonic()
        try:
            with self.assertRaises(HarnessTimeout) as raised, contextlib.redirect_stderr(io.StringIO()):
                run_harness([sys.executable, "-c", code], capture_output=True, text=True,
                            pass_fds=(release_read, alive_write), timeout=4, drain=1)
            self.assertLess(time.monotonic() - started, 12)
            # Said, not passed off as a clean kill: a holder outside the group kept the output open.
            self.assertIn("was killed; its output was still held 1 s after the kill", str(raised.exception))
            self.assertTrue(started_marker.exists(), "the child was killed before it started the holder")
        finally:
            for fd in (release_read, alive_write, release_write):
                os.close(fd)  # the last close ends the holder's input, and it exits
        self._assert_all_writers_gone(alive_read, started_marker)

    @posix_shell
    def test_a_child_that_cannot_be_killed_is_reported_as_still_running(self) -> None:
        # A child in uninterruptible sleep (a stalled sync(2), say) outlives
        # SIGKILL until it returns. Stand in for one by making the kill a no-op;
        # the child is a `cat` that ends when this case closes its input.
        release_read, release_write = os.pipe()
        started, printed = time.monotonic(), io.StringIO()
        try:
            with mock.patch.object(sys.modules[__name__], "_kill_group", lambda process: None), \
                    self.assertRaises(HarnessTimeout) as raised, contextlib.redirect_stderr(printed):
                run_harness(["cat"], stdin=release_read, timeout=1, drain=0.5)
        finally:
            os.close(release_read)
            os.close(release_write)  # ends the child's input: it exits now
        self.assertLess(time.monotonic() - started, 8)
        self.assertTrue(_abandoned_harness_children, "the child that outlived its kill was not kept")
        _abandoned_harness_children.pop().wait(timeout=10)
        self.assertIn("did not return within 1 s and could not be killed and is still running (", str(raised.exception))

    @posix_shell
    def test_sigterm_to_the_test_process_takes_the_running_child_group_with_it(self) -> None:
        # meson kills this process (SIGTERM, then SIGKILL) at its own timeout; the
        # child leads a group meson's kill does not reach, so the handler must.
        self._require_the_handler()
        read_end, write_end = self._pipe()
        pidfile, ready = self.root / "sleeper.pid", self.root / "ready"
        self._reap_later(pidfile)
        this_file = str(Path(__file__).resolve())
        sleeper = f'sleep 30 & echo $! > "{pidfile}"; wait'
        # The child says it is ready only once its harness child is registered,
        # and keeps its main thread free to take the signal.
        code = ("import importlib.util, os, pathlib, sys, threading, time\n"
                f"spec = importlib.util.spec_from_file_location('packaging_under_test', {this_file!r})\n"
                "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n"
                f"call = lambda: module.run_harness(['bash', '-c', {sleeper!r}], pass_fds=({write_end},))\n"
                "worker = threading.Thread(target=call, daemon=True)\n"
                "worker.start()\n"
                "while not module._live_harness_children:\n"
                "    time.sleep(0.01)\n"
                f"pathlib.Path({str(ready)!r} + '.tmp').write_text(str(os.getpid()))\n"
                f"os.replace({str(ready)!r} + '.tmp', {str(ready)!r})\n"
                "while worker.is_alive():\n"
                "    worker.join(0.1)\n")
        # No pipe on the child's output: the sleeper would inherit it and hold
        # this call open whether or not the handler ran. Only the pipe below
        # tells the two apart, and it must close within 5 s of the signal, not
        # when the sleeper's 30 s run out.
        child_stderr = self.root / "child.stderr"
        outcome: list = []
        with child_stderr.open("w") as stderr_file:
            runner = threading.Thread(daemon=True, target=lambda: outcome.append(
                run_harness([sys.executable, "-c", code], pass_fds=(write_end,), stdout=subprocess.DEVNULL,
                            stderr=stderr_file, timeout=40)))
            runner.start()
            try:
                deadline = time.monotonic() + 20
                while not (ready.exists() and pidfile.exists() and pidfile.read_text().strip()):
                    self.assertLess(time.monotonic(), deadline, "the child never started its sleeper")
                    time.sleep(0.05)
                os.kill(int(ready.read_text()), signal.SIGTERM)
            finally:
                os.close(write_end)
            self._assert_all_writers_gone(read_end, pidfile, within=5)
            runner.join(10)
        self.assertFalse(runner.is_alive())
        self.assertTrue(outcome, child_stderr.read_text())
        self.assertEqual(outcome[0].returncode, -signal.SIGTERM, child_stderr.read_text())

    @posix_shell
    def test_a_signal_between_the_spawn_and_the_registration_is_held_then_acted_on(self) -> None:
        # The signal lands after the child exists but before run_harness has
        # recorded it: acting at once would kill nothing and orphan the child, and
        # dropping it would leave the child running. Held and delivered again, it
        # takes the child down within the grace period.
        self._require_the_handler()
        read_end, write_end = self._pipe()
        code = (self._module_loader()
                + "real_popen = module.subprocess.Popen\n"
                "class SignalledBeforeRegistration(real_popen):\n"
                "    def __init__(self, *args, **kwargs):\n"
                "        super().__init__(*args, **kwargs)\n"
                "        os.kill(os.getpid(), signal.SIGTERM)\n"
                "module.subprocess.Popen = SignalledBeforeRegistration\n"
                f"module.run_harness(['bash', '-c', 'sleep 30'], pass_fds=({write_end},))\n")
        child_stderr = self.root / "child.stderr"
        started = time.monotonic()
        try:
            with child_stderr.open("w") as stderr_file:
                result = run_harness([sys.executable, "-c", code], pass_fds=(write_end,),
                                     stdout=subprocess.DEVNULL, stderr=stderr_file, timeout=40)
        finally:
            os.close(write_end)
        self.assertLess(time.monotonic() - started, 10, "the signal was dropped, not delivered again")
        self.assertEqual(result.returncode, -signal.SIGTERM, child_stderr.read_text())
        self._assert_all_writers_gone(read_end, within=5)

    @posix_shell
    def test_an_inherited_ignored_signal_is_left_alone(self) -> None:
        # Under `nohup` or a caller that ignores SIGTERM, importing this file must
        # not start acting on the signal; a default disposition gets the handler.
        if signal.getsignal(signal.SIGHUP) is not _kill_live_groups_and_reraise:
            self.skipTest("SIGHUP was not at its default when this run started (nohup?)")
        code = (self._module_loader()
                + "print(signal.getsignal(signal.SIGTERM) is signal.SIG_IGN,"
                " signal.getsignal(signal.SIGHUP) is module._kill_live_groups_and_reraise)\n")
        result = run_harness(["bash", "-c", f"trap '' TERM; exec {shlex.quote(sys.executable)} -c {shlex.quote(code)}"],
                             capture_output=True, text=True)
        self.assertEqual(result.stdout, "True True\n", result.stderr)

    def test_after_the_budget_of_timeouts_a_call_fails_at_once(self) -> None:
        global _harness_timeouts
        _harness_timeouts = HARNESS_TIMEOUT_BUDGET
        started = time.monotonic()
        with self.assertRaises(HarnessTimeout) as raised:
            run_harness(["bash", "-c", "true"])
        self.assertLess(time.monotonic() - started, 1)
        self.assertIn("already timed out", str(raised.exception))

    @posix_shell
    def test_after_a_timeout_the_rest_of_its_case_fails_at_once(self) -> None:
        with self.assertRaises(HarnessTimeout), contextlib.redirect_stderr(io.StringIO()):
            run_harness(["bash", "-c", "sleep 30"], timeout=1, drain=1)
        started = time.monotonic()
        for shape in ("one", "two"):
            with self.subTest(shape=shape), self.assertRaises(HarnessTimeout) as raised:
                run_harness(["bash", "-c", "true"])
            self.assertIn("an earlier harness call in this case timed out", str(raised.exception))
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(_harness_timeouts, 1)  # the later calls spend nothing

    def test_the_timeout_budget_fits_the_meson_limit(self) -> None:
        # The worst a run can spend in timeouts before the breaker stops it: each
        # timeout waits the timeout, then the drain, then the reap. It must leave
        # at least half of this test's meson timeout for the cases themselves.
        meson = (ROOT / "tests/meson.build").read_text(encoding="utf-8")
        block = re.search(r"test\('macOS Endpoint Security app packaging',.*?\n\)", meson, re.S)
        self.assertIsNotNone(block, "this test's entry in tests/meson.build")
        limit = int(re.search(r"^\s*timeout:\s*(\d+)", block.group(0), re.M).group(1))
        worst = HARNESS_TIMEOUT_BUDGET * (HARNESS_TIMEOUT + 2 * HARNESS_DRAIN)
        self.assertLessEqual(worst, limit / 2, f"{worst:g} s of timeouts against a {limit} s meson limit")

    def test_every_child_this_file_starts_goes_through_run_harness(self) -> None:
        spawners = {("subprocess", name) for name in
                    ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")}
        spawners |= {("os", name) for name in ("system", "popen", "posix_spawn", "posix_spawnp", "fork",
                                               "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle",
                                               "spawnlp", "spawnlpe", "execv", "execve", "execvp", "execvpe")}
        spawners |= {("os", "forkpty"), ("pty", "spawn"), ("pty", "fork"),
                     ("asyncio", "create_subprocess_exec"), ("asyncio", "create_subprocess_shell")}
        spawning_modules = {module for module, _ in spawners} | {"multiprocessing"}
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        allowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "run_harness":
                allowed = {id(inner) for inner in ast.walk(node)}
        self.assertTrue(allowed, "run_harness not found")
        offenders = [node.lineno for node in ast.walk(tree)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                     and isinstance(node.func.value, ast.Name)
                     and (node.func.value.id, node.func.attr) in spawners and id(node) not in allowed]
        # The check reads `module.name(...)` calls, so a spawner must not be
        # reachable under another name: no `from subprocess import run`, no
        # `import subprocess as sp`, no multiprocessing. It reads this file only:
        # build-app.py's own run() (loaded here as `bundle`) is unbounded, and
        # every case that reaches it today mocks it.
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in spawning_modules - {"os"}:
                offenders.append(node.lineno)
            elif isinstance(node, ast.ImportFrom) and node.module == "os" and any(
                    ("os", alias.name) in spawners for alias in node.names):
                offenders.append(node.lineno)
            elif isinstance(node, ast.Import) and any(
                    alias.name.split(".")[0] in spawning_modules
                    and (alias.asname is not None or alias.name == "multiprocessing") for alias in node.names):
                offenders.append(node.lineno)
        self.assertEqual(offenders, [], "start children through run_harness, which bounds them (#10962)")


class ProfileValidationTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX Bash fixture; native Windows does not use these installers")
    def test_legacy_classifier_rejects_bad_signature_in_conditional(self) -> None:
        # Run the real function bodies in the conditional context that disables
        # Bash errexit. Stub only platform commands, never the classifier logic.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_legacy_app_") as temporary:
            candidate = Path(temporary) / "YuzuAgent.app"
            contents = candidate / "Contents"
            contents.mkdir(parents=True)
            embedded = contents / "embedded.provisionprofile"
            embedded.touch()
            # preinstall no longer classifies legacy apps: its snapshot copy was
            # dead (governance sec-8).
            self.assertNotIn("legacy_app_is_managed", (BUILD_PKG.parent / "preinstall").read_text())
            for script in ("postinstall", "uninstall.sh"):
                source = (BUILD_PKG.parent / script).read_text()
                start = source.index("legacy_app_is_managed() {")
                end = source.index("\n}", start) + 2
                function = source[start:end].replace("/usr/libexec/PlistBuddy", "plist_buddy")
                harness = r'''
set -euo pipefail
LEGACY_APP_ID=TEAM.com.example.yuzu
LEGACY_TEAM_ID=TEAM
LEGACY_SIGNING_AUTHORITY='Test Authority'
LEGACY_PROFILE_SHA256=testdigest
plist_buddy() { echo com.example.yuzu; }
codesign() {
    if [[ "$1" == --verify ]]; then return "$VERIFY_STATUS"; fi
    printf 'TeamIdentifier=TEAM\nAuthority=Test Authority\n'
}
shasum() { echo 'testdigest fixture'; }
'''
                harness += function + '\nif legacy_app_is_managed "$1"; then echo MANAGED; else echo REJECTED; fi\n'
                for status, expected in ((0, "MANAGED"), (1, "REJECTED")):
                    with self.subTest(script=script, signature_status=status):
                        result = run_harness(
                            ["bash", "-c", harness, "legacy-contract", str(candidate)],
                            env={**os.environ, "VERIFY_STATUS": str(status)},
                            capture_output=True, text=True, check=True,
                        )
                        self.assertEqual(result.stdout.strip(), expected)

    def test_full_xcode_sdk_layout_requires_es_header_and_linker_stub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_sdk_") as temporary:
            sdk = Path(temporary)
            header = sdk / "usr/include/EndpointSecurity/EndpointSecurity.h"
            stub = sdk / "usr/lib/libEndpointSecurity.tbd"
            header.parent.mkdir(parents=True)
            stub.parent.mkdir(parents=True)
            header.touch()
            stub.touch()
            with mock.patch.object(bundle, "run", return_value=str(sdk)):
                bundle.require_es_sdk()
            stub.unlink()
            with mock.patch.object(bundle, "run", return_value=str(sdk)):
                with self.assertRaisesRegex(bundle.BundleError, "linker stub"):
                    bundle.require_es_sdk()

    @unittest.skipIf(os.name == "nt", "POSIX packaging fixture")
    def test_loose_builder_supports_nested_flat_and_empty_plugin_layouts(self) -> None:
        for layout in ("nested", "flat", "empty", "duplicate", "no core", "no helper"):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory(prefix="yuzu_test_loose_pkg_") as temporary:
                root = Path(temporary)
                binaries = root / "build"
                (binaries / "agents/core").mkdir(parents=True)
                (binaries / "agents/core/yuzu-agent").write_bytes(b"agent fixture")
                if layout != "no helper":
                    (binaries / "agents/core/yuzu-session-helper").write_bytes(b"helper fixture")
                if layout != "no core":
                    (binaries / "agents/core/libyuzu_agent_core.dylib").write_bytes(b"core fixture")
                if layout != "empty":
                    plugins = binaries / ("plugins" if layout == "flat" else "agents/plugins/echo")
                    plugins.mkdir(parents=True)
                    (plugins / "echo.dylib").write_bytes(b"plugin fixture")
                if layout == "duplicate":
                    other = binaries / "agents/plugins/other"
                    other.mkdir()
                    (other / "echo.dylib").write_bytes(b"collision")
                tools = root / "tools"
                tools.mkdir()
                captured = root / "manifest"
                # The builder now fails when a plugin cannot be hashed (governance
                # uh-2), so a host without macOS's shasum gets a sha256sum shim.
                shim = {} if shutil.which("shasum") else {
                    "shasum": '#!/bin/sh\n[ "$1" = -a ] && shift 2\nexec sha256sum "$@"\n'}
                for name, body in {
                    **shim,
                    "lipo": "#!/bin/sh\necho arm64\n",
                    "otool": OTOOL_MINOS.format(minos="13.3"),
                    "pkgbuild": "#!/bin/sh\nset -eu\nroot=; last=\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --root) root=\"$2\"; shift 2 ;; *) last=\"$1\"; shift ;; esac; done\ncp \"$root/usr/local/lib/yuzu/.package-files.incoming\" \"$CAPTURED_MANIFEST\"\n: > \"$last\"\n",
                    "productbuild": "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n",
                }.items():
                    tool = tools / name
                    tool.write_text(body)
                    tool.chmod(0o755)
                result = run_harness(
                    [PKG_SHELL, str(BUILD_PKG), "--bin-dir", str(binaries), "--version", "1.0", "--output", str(root / "dist")],
                    env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "CAPTURED_MANIFEST": str(captured)},
                    text=True, capture_output=True,
                )
                if layout == "duplicate":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("duplicate", result.stderr)
                    self.assertFalse(captured.exists())
                elif layout == "no core":
                    # yuzu-agent links the shared core: no package without it
                    # (PR #4482 review, FortitudeEtc 2026-10-15).
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("libyuzu_agent_core.dylib not found", result.stderr)
                    self.assertFalse(captured.exists())
                elif layout == "no helper":
                    # The interaction actions reach a user only through the session
                    # helper: a package without it is refused, never shipped.
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("yuzu-session-helper not found", result.stderr)
                    self.assertFalse(captured.exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    # The first line names the package version (governance rd-2).
                    self.assertEqual(captured.read_text(), "# package-version 1.0\n" +
                                     ("" if layout == "empty" else "plugins/echo.dylib\n"))

    def _build_loose(self, root: Path, plugin_name: str,
                     extra_tools: dict[str, str] | None = None, version: str = "1.0") -> subprocess.CompletedProcess:
        """build-pkg.sh's loose lane with stub packaging tools. The pkgbuild stub
        captures the hash sidecar, the Scripts directory and a payload listing."""
        binaries = root / "build"
        (binaries / "agents/core").mkdir(parents=True)
        (binaries / "agents/core/yuzu-agent").write_bytes(b"agent fixture")
        (binaries / "agents/core/libyuzu_agent_core.dylib").write_bytes(b"core fixture")
        (binaries / "agents/core/yuzu-session-helper").write_bytes(b"helper fixture")
        (binaries / "plugins").mkdir()
        (binaries / "plugins" / plugin_name).write_bytes(b"plugin fixture")
        tools = root / "tools"
        tools.mkdir()
        # The builder hashes the loose binary and every plugin; a host without
        # macOS's shasum gets a sha256sum shim.
        shim = {} if shutil.which("shasum") else {
            "shasum": '#!/bin/sh\n[ "$1" = -a ] && shift 2\nexec sha256sum "$@"\n'}
        pkgbuild = ('#!/bin/sh\nset -eu\nroot=; scripts=; last=\nwhile [ "$#" -gt 0 ]; do case "$1" in '
                    '--root) root="$2"; shift 2 ;; --scripts) scripts="$2"; shift 2 ;; *) last="$1"; shift ;; esac; done\n'
                    'cp "$root/usr/local/lib/yuzu/.package-files.sha256.incoming" "$CAPTURED_HASHES"\n'
                    'cp -R "$scripts" "$CAPTURED_SCRIPTS"\n(cd "$root" && find . -print) > "$CAPTURED_PAYLOAD"\n'
                    ': > "$last"\n')
        for name, body in {
            **shim,
            "lipo": "#!/bin/sh\necho arm64\n",
            # The loose lane checks every staged Mach-O's deployment target through otool.
            "otool": OTOOL_MINOS.format(minos="13.3"),
            "pkgbuild": pkgbuild,
            "productbuild": "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n",
            **(extra_tools or {}),
        }.items():
            (tools / name).write_text(body)
            (tools / name).chmod(0o755)
        return run_harness(
            [PKG_SHELL, str(BUILD_PKG), "--bin-dir", str(binaries), "--version", version, "--output", str(root / "dist")],
            env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "CAPTURED_HASHES": str(root / "hashes"),
                 "CAPTURED_SCRIPTS": str(root / "scripts"), "CAPTURED_PAYLOAD": str(root / "payload.txt")},
            text=True, capture_output=True)

    @posix_shell
    def test_loose_builder_refuses_a_binary_with_the_wrong_deployment_target(self) -> None:
        # An Objective-C++ binary linked without apple_objcpp_link_args carries the SDK's minos.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_pkg_minos_") as temporary:
            root = Path(temporary)
            result = self._build_loose(root, "echo.dylib",
                                       extra_tools={"otool": OTOOL_MINOS.format(minos="26.0")})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("FAIL: echo.dylib targets macOS 26.0, expected 13.3", result.stderr)
            self.assertFalse((root / "payload.txt").exists())

    @posix_shell
    def test_builder_accepts_release_candidate_versions(self) -> None:
        # Governance rd-n1: release.yml turns a tag's "-" into "_" (0.15.0_rc1).
        for version, accepted in (("0.15.0_rc1", True), ("0.15.0", True), ("0.15.0+build.7", True),
                                  ("1.0;rm", False), ("1.0 x", False), ("_1.0", False), ("1.0/..", False)):
            with self.subTest(version=version), tempfile.TemporaryDirectory(prefix="yuzu_test_pkg_version_") as temporary:
                root = Path(temporary)
                result = self._build_loose(root, "echo.dylib", version=version)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if accepted:
                    self.assertEqual((root / "scripts/package-files.list").read_text().splitlines()[0],
                                     f"# package-version {version}")
                else:
                    self.assertIn("--version must be a plain version string", result.stderr)
        with tempfile.TemporaryDirectory(prefix="yuzu_test_pkg_version_") as temporary:
            result = self._build_loose(Path(temporary), "echo.dylib", version="")
            self.assertNotEqual(result.returncode, 0)

    @posix_shell
    def test_builder_ships_preinstall_facts_and_the_merge_helper_in_scripts(self) -> None:
        # Governance rd-n2/G8-S3: preinstall reads the lane, the unsigned-plugin flag
        # and the plugin list from the package's Scripts directory; the root-run
        # merge helper ships there too, never in the payload below /usr/local.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_pkg_scripts_") as temporary:
            root = Path(temporary)
            result = self._build_loose(root, "echo.dylib")
            self.assertEqual(result.returncode, 0, result.stderr)
            scripts = root / "scripts"
            self.assertEqual(sorted(path.name for path in scripts.iterdir()),
                             ["merge-launchd-plist.js", "package-files.list", "package-info", "postinstall", "preinstall"])
            self.assertEqual((scripts / "package-info").read_text(), "mode=loose\nunsigned_plugins=1\n")
            self.assertEqual((scripts / "package-files.list").read_text(), "# package-version 1.0\nplugins/echo.dylib\n")
            self.assertEqual((scripts / "merge-launchd-plist.js").read_bytes(), MERGE_PLIST_HELPER.read_bytes())
            payload = (root / "payload.txt").read_text()
            self.assertNotIn("merge-launchd-plist", payload)
            self.assertIn("./usr/local/bin/.yuzu-agent.incoming", payload)
            self.assertIn("./usr/local/bin/.libyuzu_agent_core.incoming.dylib", payload)
            # The session helper and the LaunchAgent that starts it travel with the daemon.
            self.assertIn("./usr/local/bin/.yuzu-session-helper.incoming", payload)
            self.assertIn("./Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist", payload)

    @macos_userland
    def test_builder_records_each_plugin_hash(self) -> None:
        import hashlib
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plugin_hashes_") as temporary:
            root = Path(temporary)
            result = self._build_loose(root, "echo.dylib")
            self.assertEqual(result.returncode, 0, result.stderr)
            agent = hashlib.sha256(b"agent fixture").hexdigest()
            core = hashlib.sha256(b"core fixture").hexdigest()
            helper = hashlib.sha256(b"helper fixture").hexdigest()
            expected = hashlib.sha256(b"plugin fixture").hexdigest()
            # The loose binary and core are recorded too, so postinstall can verify
            # the delivered bytes before promoting them (governance ch-5).
            self.assertEqual((root / "hashes").read_text(),
                             f"{agent}  bin/yuzu-agent\n{core}  bin/libyuzu_agent_core.dylib\n"
                             f"{helper}  bin/yuzu-session-helper\n{expected}  plugins/echo.dylib\n")

    @posix_shell
    def test_builder_rejects_a_plugin_name_with_whitespace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plugin_space_") as temporary:
            result = self._build_loose(Path(temporary), "bad name.dylib")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contains whitespace", result.stderr)

    @posix_shell
    def test_builder_fails_when_a_plugin_cannot_be_hashed(self) -> None:
        # Governance uh-2: the hash was computed inside a printf argument, so a
        # failing shasum recorded an empty hash and the build still succeeded.
        # A shasum that misbehaves only for one target and hashes anything else
        # (with sha256sum where macOS's shasum is absent).
        real = ('[ -x /usr/bin/shasum ] && exec /usr/bin/shasum "$@"\n'
                '[ "$1" = -a ] && shift 2\nexec sha256sum "$@"\n')
        for target, name, message in (
                ("*/echo.dylib", "echo.dylib", "cannot hash plugin|invalid SHA-256 for plugin"),
                ("*/.yuzu-agent.incoming", "yuzu-agent", "cannot hash yuzu-agent|invalid SHA-256 for yuzu-agent"),
                ("*/.libyuzu_agent_core.incoming.dylib", "libyuzu_agent_core.dylib",
                 "cannot hash libyuzu_agent_core.dylib|invalid SHA-256 for libyuzu_agent_core.dylib"),
                ("*/.yuzu-session-helper.incoming", "yuzu-session-helper",
                 "cannot hash yuzu-session-helper|invalid SHA-256 for yuzu-session-helper")):
            for label, bad in (("fails", "exit 1"), ("prints garbage", "echo 'not-a-digest  x'; exit 0")):
                shasum = f'#!/bin/sh\ncase "$3" in {target}) {bad} ;; esac\n' + real
                with self.subTest(target=name, shasum=label), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_plugin_nohash_") as temporary:
                    root = Path(temporary)
                    result = self._build_loose(root, "echo.dylib", {"shasum": shasum})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(name, result.stderr)
                    self.assertRegex(result.stderr, message)
                    self.assertFalse((root / "hashes").exists())
                    self.assertFalse((root / "dist").exists() and any((root / "dist").iterdir()))

    # PR #4482 review: package ownership of a plugin is its recorded bytes, not its name.
    def _ownership_harness(self, root: Path, body: str) -> subprocess.CompletedProcess:
        source = (BUILD_PKG.parent / "postinstall").read_text()
        program = "\n".join(script_function(source, name)
                            for name in ("plugin_hash_matches", "was_managed_plugin", "harden_managed_plugins"))
        stubs = PREAMBLE + f"""chown() {{ echo "CHOWN $*" >> "{root}/chown.log"; }}
PLUGIN_DIR="{root}/plugins"; MANIFEST="{root}/package-files.list"; HASHES="{root}/package-files.sha256"
"""
        return run_harness([PKG_SHELL, "-c", stubs + program + "\n" + body], text=True, capture_output=True)

    @macos_userland
    def test_plugin_ownership_requires_the_recorded_hash(self) -> None:
        import hashlib
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plugin_owner_") as temporary:
            root = Path(temporary)
            (root / "plugins").mkdir()
            (root / "plugins/echo.dylib").write_bytes(b"package bytes")
            (root / "package-files.list").write_text("plugins/echo.dylib\n")
            (root / "package-files.sha256").write_text(
                f"{hashlib.sha256(b'package bytes').hexdigest()}  plugins/echo.dylib\n")
            ok = self._ownership_harness(
                root, 'if was_managed_plugin echo.dylib; then echo MANAGED; fi\nharden_managed_plugins "$MANIFEST"\necho OWNED')
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(ok.stdout.split(), ["MANAGED", "OWNED"])
            self.assertIn("CHOWN root:wheel", (root / "chown.log").read_text())
            (root / "chown.log").unlink()
            (root / "plugins/echo.dylib").write_bytes(b"replaced by someone else")
            managed = self._ownership_harness(root, 'if was_managed_plugin echo.dylib; then echo MANAGED; else echo NOT-MANAGED; fi')
            self.assertIn("NOT-MANAGED", managed.stdout)
            harden = self._ownership_harness(root, 'harden_managed_plugins "$MANIFEST"')
            self.assertNotEqual(harden.returncode, 0)
            self.assertIn("does not match the package's recorded hash", harden.stderr)
            self.assertNotIn("echo.dylib", (root / "chown.log").read_text() if (root / "chown.log").exists() else "")
            (root / "package-files.sha256").unlink()   # an older, name-only package
            legacy = self._ownership_harness(root, 'if was_managed_plugin echo.dylib; then echo MANAGED; fi')
            self.assertIn("MANAGED", legacy.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX receipt fixture")
    def test_legacy_plugin_ownership_comes_only_from_exact_receipt_paths(self) -> None:
        source = (BUILD_PKG.parent / "preinstall").read_text()
        # uh8-4 split the receipt reader out of adopt_receipted_plugins.
        function = "\n".join(script_function(source, name) for name in
                             ("receipt_plugin_entries", "adopt_receipted_plugins")).replace("/usr/sbin/pkgutil", "pkgutil")
        # (receipt listing, --pkg-info status, --files status, manifest, succeeds)
        for receipt, info_status, files_status, expected, succeeds in (
            ("usr/local/lib/yuzu/plugins/echo.dylib\nusr/local/lib/other.dylib\n", 0, 0, "plugins/echo.dylib\n", True),
            ("usr/local/lib/yuzu/plugins/sub/evil.dylib\n", 0, 0, None, False),
            ("usr/local/lib/yuzu/plugins/../evil.dylib\n", 0, 0, None, False),
            ("usr/local/lib/yuzu/plugins/a\tb.dylib\n", 0, 0, None, False),
            ("usr/local/lib/yuzu/plugins/.hidden.dylib\n", 0, 0, None, False),
            # AppleDouble metadata a build host leaves in the receipt is skipped (xp-15).
            ("usr/local/lib/yuzu/plugins/._echo.dylib\nusr/local/lib/yuzu/plugins/echo.dylib\n", 0, 0,
             "plugins/echo.dylib\n", True),
            # No receipt at all: nothing to adopt, not an error.
            ("usr/local/lib/yuzu/plugins/echo.dylib\n", 1, 0, None, True),
            # uh8r4-1: a receipt that exists but cannot be listed is an error, never
            # "no receipt" (which would disown its plugins).
            ("usr/local/lib/yuzu/plugins/echo.dylib\n", 0, 1, None, False),
        ):
            with self.subTest(receipt=receipt, info_status=info_status, files_status=files_status), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_receipt_") as temporary:
                root = Path(temporary)
                (root / "plugins").mkdir()
                (root / "plugins/third-party.dylib").write_bytes(b"unmanaged")
                harness = PREAMBLE + '''pkgutil() {
    [[ "$2" == com.yuzu.agent ]] || exit 99
    case "$1" in
        --pkg-info) return "$INFO_STATUS" ;;
        --files) printf '%s' "$RECEIPT"; return "$FILES_STATUS" ;;
        *) exit 99 ;;
    esac
}
''' + function + "\nadopt_receipted_plugins\n"
                result = run_harness(["bash", "-c", harness], text=True, capture_output=True,
                                     env={**os.environ, "YUZU_LIB": temporary, "RECEIPT": receipt,
                                          "INFO_STATUS": str(info_status), "FILES_STATUS": str(files_status)})
                manifest = root / "package-files.list"
                self.assertEqual(manifest.read_text() if manifest.exists() else None, expected)
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                if files_status:
                    self.assertIn("cannot list the Installer receipt's files", result.stderr)
                self.assertEqual(sorted(p.name for p in root.iterdir() if p.name.startswith(".legacy-manifest")), [])
                self.assertEqual((root / "plugins/third-party.dylib").read_bytes(), b"unmanaged")

    @macos_userland
    def test_data_directory_created_when_missing_and_preserved_when_present(self) -> None:
        for script in ("postinstall", "preinstall"):
            with self.subTest(script=script):
                self._data_directory_contract(script)

    def _data_directory_contract(self, script: str) -> None:
        source = (BUILD_PKG.parent / script).read_text()
        functions = "\n".join(script_function(source, name)
                              for name in ("operational_directory_trusted", "refuse_operational_directory",
                                           "acl_grants_write", "require_trusted_data_directory"))
        if script == "postinstall":
            functions += "\n" + script_function(source, "ensure_data_directory")
            call = "ensure_data_directory\n"
        else:
            call = "require_trusted_data_directory\n"
        # Off macOS, GNU ls has no -e: report no ACLs (they are tested natively below).
        no_acls = "acl_grants_write() { return 1; }\n" if sys.platform != "darwin" else ""
        with tempfile.TemporaryDirectory(prefix="yuzu_test_data_dir_") as temporary:
            data = Path(temporary) / "data"
            # The installer runs as root; the fixture reports the data directory's owner as
            # FAKE_UID (default root), so ownership can be exercised without privileges.
            fake_stat = 'stat() { if [[ "$2" == "%u" ]]; then echo "${FAKE_UID:-0}"; else command stat "$@"; fi; }\n'
            harness = (PREAMBLE + fake_stat + "require_trusted_directory() { return 0; }\nchown() { echo CHOWN; }\n"
                       + functions + "\n" + no_acls + call + "echo DONE\n")
            def invoke(**extra):
                return run_harness([PKG_SHELL, "-c", harness], text=True, capture_output=True,
                                   env={**os.environ, "DATA_DIR": str(data), **extra})
            if script == "postinstall":
                result = invoke()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(data.stat().st_mode & 0o777, 0o750)
                self.assertEqual(result.stdout.split(), ["CHOWN", "DONE"])
            else:
                data.mkdir(mode=0o750)
                data.chmod(0o750)
            data.chmod(0o710)
            sentinel = data / "keep"
            sentinel.write_bytes(b"existing data")
            # Root-owned and not group/world writable: accepted, untouched.
            before = data.stat()
            result = invoke(FAKE_UID="0")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "DONE")
            self.assertEqual(data.stat().st_uid, before.st_uid)
            self.assertEqual(data.stat().st_mode, before.st_mode)
            self.assertEqual(sentinel.read_bytes(), b"existing data")
            if script == "postinstall":
                link = Path(temporary) / "link"
                link.symlink_to(data, target_is_directory=True)
                result = run_harness([PKG_SHELL, "-c", harness], text=True, capture_output=True,
                                     env={**os.environ, "DATA_DIR": str(link)})
                self.assertNotEqual(result.returncode, 0)
            # Group/world writable, or owned by any other account, the _yuzu service
            # account included (PR #4482 review, FortitudeEtc 2026-10-15): refused
            # and left exactly as it was.
            cases = [(0o777, "0", False), (0o770, "0", False), (0o750, "299", False), (0o750, "501", False)]
            if sys.platform == "darwin":
                cases.append((0o750, "0", True))
            for mode, uid, acl in cases:
                data.chmod(mode)
                if acl:
                    run_harness(["/bin/chmod", "+a", "everyone allow add_subdirectory", str(data)], check=True)
                try:
                    before = data.stat()
                    result = invoke(FAKE_UID=uid)
                    self.assertNotEqual(result.returncode, 0, f"mode {oct(mode)} uid {uid} acl {acl} was accepted")
                    self.assertNotIn("DONE", result.stdout)
                    self.assertIn("existing data directory must be root-owned, not group/world writable", result.stderr)
                    # The data root holds the agent's identity: never advise removing it.
                    self.assertNotIn("remove it", result.stderr)
                    self.assertIn("not delete it", result.stderr)
                    self.assertEqual(data.stat().st_mode, before.st_mode)
                    self.assertEqual(sentinel.read_bytes(), b"existing data")
                finally:
                    if acl:
                        run_harness(["/bin/chmod", "-N", str(data)], check=True)

    def test_preinstall_refuses_an_untrusted_data_directory_before_staging(self) -> None:
        preinstall = (BUILD_PKG.parent / "preinstall").read_text()
        check = preinstall.index('require_trusted_data_directory || exit 1')
        self.assertLess(check, preinstall.index('secure_payload_parent "$APP_ROOT" 755'))
        self.assertLess(check, preinstall.index('write_recovery_phase "$RECOVERY" prepared'))
        self.assertLess(preinstall.index('require_trusted_data_directory() {'), check)

    def test_provisioning_udid_is_not_substituted_with_hardware_uuid(self) -> None:
        hardware_uuid = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
        provisioning_udid = "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB"
        system_profiler = (
            "Hardware:\n"
            f"    Hardware UUID: {hardware_uuid}\n"
            f"    Provisioning UDID: {provisioning_udid}\n"
        )
        self.assertEqual(bundle.provisioning_udid_from_system_profiler(system_profiler),
                         provisioning_udid)

    def test_valid_profile_returns_profile_prefix_and_team(self) -> None:
        self.assertEqual(bundle.validate_profile(profile(), "com.example.yuzu", device_id="device-1"),
                         ("PREFIX123", "TEAM123"))

    def test_documented_macos_application_identifier_key_is_required(self) -> None:
        candidate = profile()
        entitlements = candidate["Entitlements"].copy()
        entitlements.pop("application-identifier")
        entitlements["com.apple.application-identifier"] = "PREFIX123.com.example.yuzu"
        candidate["Entitlements"] = entitlements
        self.assertEqual(bundle.validate_profile(candidate, "com.example.yuzu", device_id="device-1"),
                         ("PREFIX123", "TEAM123"))

    def test_apple_legacy_osx_platform_tag_is_recognized_as_macos(self) -> None:
        self.assertEqual(bundle.validate_profile(profile(Platform=["OSX"]), "com.example.yuzu",
                                                 device_id="device-1"), ("PREFIX123", "TEAM123"))

    def test_f01_rejects_missing_false_or_non_boolean_es_grant(self) -> None:
        for value in (None, False, "true"):
            with self.subTest(value=value):
                candidate = profile()
                entitlements = candidate["Entitlements"].copy()
                if value is None:
                    entitlements.pop("com.apple.developer.endpoint-security.client")
                else:
                    entitlements["com.apple.developer.endpoint-security.client"] = value
                candidate["Entitlements"] = entitlements
                with self.assertRaisesRegex(bundle.BundleError, "Endpoint Security"):
                    bundle.validate_profile(candidate, "com.example.yuzu", device_id="device-1")

    def test_f01_rejects_expired_wrong_platform_and_ineligible_device(self) -> None:
        expired = profile(ExpirationDate=dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1))
        with self.assertRaisesRegex(bundle.BundleError, "expired"):
            bundle.validate_profile(expired, "com.example.yuzu", device_id="device-1")
        with self.assertRaisesRegex(bundle.BundleError, "macOS"):
            bundle.validate_profile(profile(Platform=["iOS"]), "com.example.yuzu", device_id="device-1")
        with self.assertRaisesRegex(bundle.BundleError, "not eligible"):
            bundle.validate_profile(profile(), "com.example.yuzu", device_id="other-device")

    def test_f02_rejects_signer_not_authorized_by_profile(self) -> None:
        with self.assertRaisesRegex(bundle.BundleError, "not authorized"):
            bundle.validate_profile(profile(), "com.example.yuzu", device_id="device-1",
                                    signer_fingerprint="0" * 40)

    def test_f03_rejects_wrong_bundle_or_team(self) -> None:
        with self.assertRaisesRegex(bundle.BundleError, "bundle ID"):
            bundle.validate_profile(profile(), "com.other.yuzu", device_id="device-1")
        candidate = profile(TeamIdentifier=["OTHERTEAM"])
        with self.assertRaisesRegex(bundle.BundleError, "TeamIdentifier"):
            bundle.validate_profile(candidate, "com.example.yuzu", device_id="device-1")


class PackagingStructureTests(unittest.TestCase):
    # ── Shared installer harness ────────────────────────────────────────────────
    # Real installer functions, extracted verbatim, run under the production
    # preamble against a fixture tree. Only platform commands are stubbed:
    # launchctl (a state fixture), sleep, stat (the installer runs as root),
    # chown, ditto and, where noted, PlistBuddy/id/pkgutil. require_started is
    # always the real one. /usr/local is rewritten to the fixture's "ul".
    RECOVERY_NAMES = {
        "preinstall": ("plugin_hash_matches", "remove_managed_plugins", "quarantine_legacy_app",
                       "acl_grants_write", "code_directory_chain_trusted", "require_started", "stop_service",
                       "restart_restored_service", "recover_interrupted_promotion", "copy_back",
                       "restore_missing_live_files", "require_trusted_restore_targets", "code_directory_trusted",
                       "boot_out_session_helpers", "root_file_trusted", "operational_tree_trusted", "operational_directory_trusted",
                       "reject_untrusted_operational_entries"),
        "postinstall": ("recovery_path", "plugin_hash_matches", "remove_managed_plugins", "quarantine_legacy_app",
                        "acl_grants_write", "code_directory_chain_trusted", "require_started", "stop_service",
                        "restart_restored_service", "finish_recovery", "restore_previous",
                        "boot_out_session_helpers", "require_trusted_restore_targets", "code_directory_trusted", "root_file_trusted",
                        "carries_acl", "operational_tree_trusted", "operational_directory_trusted",
                        "reject_untrusted_operational_entries"),
    }

    def _installer_harness(self, root: Path, script: str, names: tuple[str, ...], body: str, *,
                           plist: str = "agent", owners: dict | None = None, modes: dict | None = None,
                           real_modes: bool = False, stubs: str = "") -> subprocess.CompletedProcess:
        source = (BUILD_PKG.parent / script).read_text()
        if "restart_restored_service" in names and "reject_untrusted_code_entries" not in names:
            # Every fixture file is owned by the test user, which the real check's
            # `find ! -user 0` always lists; it has its own tests, and
            # test_recovery_restart_requires_trusted_code_entries wires it in for real.
            stubs = "reject_untrusted_code_entries() { return 0; }\n" + stubs
        program = "\n".join(script_function(source, name) for name in names)
        program = (program.replace("/usr/local", str(root / "ul")).replace("/usr/bin/id", "id")
                   .replace("/usr/sbin/pkgutil", "pkgutil").replace("/bin/ps", "ps"))
        if plist != "real":
            program = program.replace("/usr/libexec/PlistBuddy", "plist_buddy")
        plist_buddy = {
            # `Print :ProgramArguments:0` names whichever lane's executable the
            # fixture restored; any other print answers with the whole array.
            "agent": ('if [[ "$2" == *:0 ]]; then if [[ -e "$LOOSE_BIN/yuzu-agent" ]]; then '
                      'echo "$LOOSE_BIN/yuzu-agent"; else echo "$APP/Contents/MacOS/yuzu-agent"; fi; '
                      'else printf \'Array {\\n    %s\\n}\\n\' "$LOOSE_BIN/yuzu-agent"; fi'),
            "legacy": 'printf \'Array {\\n    %s\\n}\\n\' "$LEGACY_APP/Contents/MacOS/yuzu-agent"',
            "fail": "return 1",
            "real": ":",
        }[plist]
        ul = root / "ul"
        variables = f"""
STATE_DIR="{root}/state"; RECOVERY_FILE="$STATE_DIR/current-recovery"
DATA_DIR="{root}/data"; LEGACY_APP="$DATA_DIR/YuzuAgent.app"; LOG_DIR="{root}/logs"
LOOSE_BIN="{ul}/bin"; YUZU_LIB="{ul}/lib/yuzu"; PLUGIN_DIR="$YUZU_LIB/plugins"
INCOMING_PLUGIN_DIR="$YUZU_LIB/.plugins.incoming"; MODE_FILE="$YUZU_LIB/package-mode"
MANIFEST="$YUZU_LIB/package-files.list"; INCOMING_MANIFEST="$YUZU_LIB/.package-files.incoming"
HASHES="$YUZU_LIB/package-files.sha256"; INCOMING_HASHES="$YUZU_LIB/.package-files.sha256.incoming"
INCOMING_BUNDLE_ARCHIVE="$YUZU_LIB/.bundle-contents.incoming.zip"
APP_ROOT="{root}/app"; APP="$APP_ROOT/YuzuAgent.app"; INCOMING_APP="$APP_ROOT/.YuzuAgent.incoming.app"
PLIST="{root}/LaunchDaemons/com.yuzu.agent.plist"; INCOMING_PLIST="{root}/LaunchDaemons/.com.yuzu.agent.incoming.plist"
LAUNCH_AGENT_DIR="{root}/LaunchAgents"; HELPER_PLIST="$LAUNCH_AGENT_DIR/com.yuzu.session-helper.plist"
INCOMING_HELPER_PLIST="$LAUNCH_AGENT_DIR/.com.yuzu.session-helper.incoming.plist"
DEFAULT_CA="{root}/etc/default-ca.pem"; HELPER_LABEL="com.yuzu.session-helper"
"""
        # The installer only runs on macOS. Off macOS, GNU ls has no -e, so the real
        # acl_grants_write would read every path as an ACL write grant; report none
        # there. ACL handling itself is tested natively (test_acl_write_grants_...).
        no_acls = "".join(f"{name}() {{ return 1; }}\n" for name in ("acl_grants_write", "carries_acl")
                          if sys.platform != "darwin" and name in names)
        harness = (PREAMBLE + stat_stub(owners, modes, real_modes) + launchctl_stub(root)
                   + "chown() { :; }\n"
                   # No signed-in session by default; a test that needs one defines its own `ps` in stubs.
                   + "ps() { :; }\n"
                   + 'ditto() { if [[ -d "$1" ]]; then mkdir -p "$2"; cp -R "$1/." "$2/"; '
                     'else mkdir -p "$(dirname "$2")"; cp "$1" "$2"; fi; }\n'
                   + f"plist_buddy() {{ {plist_buddy}; }}\n" + variables + stubs + program + "\n"
                   + no_acls + body)
        return run_harness([PKG_SHELL, "-c", harness], text=True, capture_output=True)

    def _recovery_layout(self, root: Path, *, phase: str = "promoting", was_running: bool = True,
                         loose: bool = False) -> Path:
        for folder in ("LaunchDaemons", "app", "data", "logs", "etc", "ul/bin", "ul/lib/yuzu/plugins"):
            (root / folder).mkdir(parents=True, exist_ok=True)
        recovery = root / "state/install-recovery.TEST"
        (recovery / "LaunchDaemons").mkdir(parents=True)
        (recovery / "LaunchDaemons/com.yuzu.agent.plist").write_text("previous definition")
        (recovery / "phase").write_text(phase + "\n")
        if was_running:
            (recovery / "service-was-running").touch()
        if loose:
            (recovery / "loose").mkdir()
            (recovery / "loose/yuzu-agent").write_text("previous loose agent")
        else:
            # The bundle lane's executable, which a restarted definition must name.
            (recovery / "YuzuAgent.app/Contents/MacOS").mkdir(parents=True)
            (recovery / "YuzuAgent.app/Contents/MacOS/yuzu-agent").write_text("previous bundle agent")
        (root / "state/current-recovery").write_text(f"{recovery}\n")
        return recovery

    def _recovery_modes(self, root: Path, **extra: int) -> dict:
        """recovery_path/require_recovery_directory demand pointer 600, snapshot 700."""
        modes = {root / "state/current-recovery": 600, root / "state/install-recovery.TEST": 700}
        modes.update({root / path: mode for path, mode in extra.items()})
        return modes

    def _restore(self, root: Path, script: str, recovery: Path, **options) -> subprocess.CompletedProcess:
        # Plain statement, then a marker: production errexit applies inside (qe-2).
        body = ("restore_previous\necho RESTORED\n" if script == "postinstall"
                else f'recover_interrupted_promotion "{recovery}"\necho RESTORED\n')
        options.setdefault("modes", self._recovery_modes(root))
        names = options.pop("names", self.RECOVERY_NAMES[script])
        return self._installer_harness(root, script, names, body, **options)

    def _launchctl_log(self, root: Path) -> str:
        log = root / "launchctl.log"
        return log.read_text() if log.exists() else ""

    @posix_shell
    def test_interrupted_plugin_promotion_restores_old_generation_and_allows_retry(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        with tempfile.TemporaryDirectory(prefix="yuzu_test_retry_manifest_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root)
            lib = root / "ul/lib/yuzu"
            (lib / ".plugins.incoming").mkdir()
            (lib / "package-files.list").write_text("plugins/old.dylib\n")
            (lib / ".package-files.incoming").write_text("plugins/old.dylib\nplugins/new.dylib\n")
            (recovery / "package-files.list").write_text("plugins/old.dylib\n")
            (recovery / "yuzu/plugins").mkdir(parents=True)
            (recovery / "yuzu/plugins/old.dylib").write_bytes(b"old generation")
            (lib / "plugins/old.dylib").write_bytes(b"replacement")
            (lib / "plugins/new.dylib").write_bytes(b"new before crash")
            (lib / "plugins/third-party.dylib").write_bytes(b"unmanaged")
            (lib / ".plugins.incoming/new.dylib").write_bytes(b"retry")
            collisions = "\n".join(script_function(post, name)
                                   for name in ("was_managed_plugin", "reject_unmanaged_plugin_collisions"))
            result = self._installer_harness(
                root, "preinstall", self.RECOVERY_NAMES["preinstall"],
                f'recover_interrupted_promotion "{recovery}"\nreject_unmanaged_plugin_collisions\necho DONE\n',
                stubs=collisions + "\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("DONE", result.stdout)
            self.assertFalse((lib / "plugins/new.dylib").exists())
            self.assertEqual((lib / "plugins/old.dylib").read_bytes(), b"old generation")
            self.assertEqual((lib / "plugins/third-party.dylib").read_bytes(), b"unmanaged")

    # ── PR #4482 review (Doomgoose blocker 1): an unrecognized legacy app must never
    # deadlock recovery. Governance qe-1: BOTH recovery paths are exercised — the
    # preinstall recover_interrupted_promotion and the postinstall restore_previous.
    @posix_shell
    def test_unrecognized_legacy_app_is_quarantined_without_rolling_back_a_healthy_install(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_legacy_retire_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root)
            (root / "data/YuzuAgent.app/Contents").mkdir(parents=True)
            result = self._installer_harness(
                root, "postinstall", ("quarantine_legacy_app", "retire_legacy_app"),
                f'recovery="{recovery}"\nretire_legacy_app\necho RETIRED\n',
                stubs="legacy_app_is_managed() { return 1; }\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RETIRED", result.stdout)
            self.assertIn("quarantined an unrecognized legacy", result.stderr)
            self.assertFalse((root / "data/YuzuAgent.app").exists())
            self.assertFalse((recovery / "legacy-retired.app").exists())
            self.assertEqual(len(list((root / "state/quarantine").glob("legacy-YuzuAgent.*/YuzuAgent.app"))), 1)

    @posix_shell
    def test_recovery_with_a_retained_legacy_app_restarts_the_previous_service(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_legacy_recover_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (recovery / "legacy-retired.app/Contents").mkdir(parents=True)
                (root / "launchctl.state").write_text(RUNNING)
                # preinstall's recovery must also be repeatable, never a dead end;
                # postinstall's ends by discarding the pointer and snapshot.
                for _attempt in ((1, 2) if script == "preinstall" else (1,)):
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                self.assertFalse((recovery / "legacy-retired.app").exists())
                self.assertEqual(len(list((root / "state/quarantine").glob("legacy-YuzuAgent.*/YuzuAgent.app"))), 1)
                self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")
                log = self._launchctl_log(root)
                self.assertIn("enable system/com.yuzu.agent", log)
                self.assertIn("bootstrap system", log)
                if script == "postinstall":
                    self.assertFalse((root / "state/current-recovery").exists())
                    self.assertFalse(recovery.exists())

    @posix_shell
    def test_recovery_never_starts_a_legacy_data_root_service_but_does_not_block(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_legacy_plist_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery, plist="legacy")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertIn("did not start it from non-package-owned data", result.stderr)
                self.assertNotIn("bootstrap", self._launchctl_log(root))

    @posix_shell
    def test_recovery_does_not_start_a_service_whose_definition_cannot_be_read(self) -> None:
        # A failed read used to flow through `| grep -q` and look like "not the legacy
        # program", so the service was started anyway (PR #4482 review, pipefail item).
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_plist_unreadable_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery, plist="fail")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertIn("could not read the restored service definition", result.stderr)
                self.assertNotIn("bootstrap", self._launchctl_log(root))

    @posix_shell
    def test_recovery_refuses_an_untrusted_loose_lane_before_writing(self) -> None:
        # Governance uh8r3-1: recovery runs before this install's trust checks, so it
        # checks first. A loose-lane snapshot over a group-writable /usr/local/bin is
        # neither restored into nor started from: nothing is written, the agent is
        # not touched, and the pointer stays for a run after the directory is fixed.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_loose_recover_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, loose=True)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery,
                                       modes=self._recovery_modes(root, **{"ul/bin": 775}))
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("RESTORED", result.stdout)
                self.assertIn(f"{root / 'ul/bin'} is not a real, root-owned directory", result.stderr)
                self.assertFalse((root / "ul/bin/yuzu-agent").exists())
                self.assertEqual(self._launchctl_log(root), "")
                self.assertTrue((root / "state/current-recovery").exists())

    @posix_shell
    def test_recovery_puts_back_the_previous_session_helper_and_launch_agent(self) -> None:
        # A promotion that dies after laying down the new helper and its LaunchAgent
        # plist restores the snapshot's pair, or removes the new pair when the snapshot
        # held none (delete the restore lines and the new helper outlives the recovery).
        for script in ("preinstall", "postinstall"):
            for had_helper in (True, False):
                with self.subTest(script=script, had_helper=had_helper), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_helper_restore_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root, loose=True)
                    (root / "LaunchAgents").mkdir()
                    (root / "ul/bin/yuzu-session-helper").write_text("new helper")
                    (root / "LaunchAgents/com.yuzu.session-helper.plist").write_text("new plist")
                    if had_helper:
                        (recovery / "loose/yuzu-session-helper").write_text("previous helper")
                        (recovery / "LaunchAgents").mkdir()
                        (recovery / "LaunchAgents/com.yuzu.session-helper.plist").write_text("previous plist")
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    helper = root / "ul/bin/yuzu-session-helper"
                    plist = root / "LaunchAgents/com.yuzu.session-helper.plist"
                    if had_helper:
                        self.assertEqual((helper.read_text(), plist.read_text()), ("previous helper", "previous plist"))
                    else:
                        self.assertFalse(helper.exists() or plist.exists())

    @posix_shell
    def test_recovery_refuses_an_untrusted_launch_agent_directory_before_writing(self) -> None:
        # The helper's plist is restored into /Library/LaunchAgents whatever the snapshot's lane, so a
        # snapshot over a group-writable or a symlinked one is refused before any write: the live plist,
        # the pointer and the snapshot stay as they were, and launchctl is never called.
        for script in ("preinstall", "postinstall"):
            for loose in (True, False):
                for fault in ("group-writable", "symlink"):
                    with self.subTest(script=script, loose=loose, fault=fault), \
                            tempfile.TemporaryDirectory(prefix="yuzu_test_agents_recover_") as temporary:
                        root = Path(temporary)
                        recovery = self._recovery_layout(root, loose=loose)
                        (recovery / "LaunchAgents").mkdir()
                        (recovery / "LaunchAgents/com.yuzu.session-helper.plist").write_text("snapshot plist")
                        if fault == "group-writable":
                            (root / "LaunchAgents").mkdir()
                            (root / "LaunchAgents/com.yuzu.session-helper.plist").write_text("new plist")
                            live = root / "LaunchAgents/com.yuzu.session-helper.plist"
                            modes = self._recovery_modes(root, LaunchAgents=775)
                        else:
                            (root / "elsewhere").mkdir()
                            (root / "elsewhere/com.yuzu.session-helper.plist").write_text("new plist")
                            (root / "LaunchAgents").symlink_to(root / "elsewhere")
                            live = root / "elsewhere/com.yuzu.session-helper.plist"
                            modes = self._recovery_modes(root)
                        (root / "launchctl.state").write_text(RUNNING)
                        result = self._restore(root, script, recovery, modes=modes)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("RESTORED", result.stdout)
                        self.assertIn(f"{root / 'LaunchAgents'} is not a real, root-owned directory", result.stderr)
                        self.assertEqual(live.read_text(), "new plist")
                        self.assertTrue((root / "state/current-recovery").exists())
                        self.assertEqual((recovery / "LaunchAgents/com.yuzu.session-helper.plist").read_text(),
                                         "snapshot plist")
                        self.assertEqual(self._launchctl_log(root), "")

    @posix_shell
    def test_bundle_snapshot_restores_the_helper_plist_through_a_trusted_directory(self) -> None:
        # A bundle snapshot that holds the helper's plist gets it back, and one that holds none removes
        # the plist the failed install laid down.
        for script in ("preinstall", "postinstall"):
            for had_plist in (True, False):
                with self.subTest(script=script, had_plist=had_plist), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_bundle_plist_restore_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    (root / "LaunchAgents").mkdir()
                    plist = root / "LaunchAgents/com.yuzu.session-helper.plist"
                    plist.write_text("new plist")
                    if had_plist:
                        (recovery / "LaunchAgents").mkdir()
                        (recovery / "LaunchAgents/com.yuzu.session-helper.plist").write_text("snapshot plist")
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    self.assertEqual(plist.read_text() if had_plist else plist.exists(),
                                     "snapshot plist" if had_plist else False)

    @posix_shell
    def test_preinstall_prepared_branch_refuses_an_untrusted_launch_agent_directory(self) -> None:
        # The prepared branch checks first too: it copies nothing back from a bundle snapshot over a
        # group-writable LaunchAgents directory, then succeeds once the directory is fixed.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_prepared_agents_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="prepared")
            (root / "LaunchAgents").mkdir()
            result = self._run_recovery_block(root, stub_recovery=False,
                                              modes=self._recovery_modes(root, LaunchAgents=775))
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("PROCEEDED", result.stdout)
            self.assertIn(f"{root / 'LaunchAgents'} is not a real, root-owned directory", result.stderr)
            self.assertFalse((root / "LaunchDaemons/com.yuzu.agent.plist").exists())
            self.assertTrue(recovery.exists())
            fixed = self._run_recovery_block(root, stub_recovery=False)
            self.assertEqual(fixed.returncode, 0, fixed.stderr)
            self.assertIn("PROCEEDED", fixed.stdout)
            self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")

    @posix_shell
    def test_recovery_refuses_an_untrusted_package_directory_and_leaves_it_untouched(self) -> None:
        # Governance uh8r3-1: a group-writable plugin directory (any lane). Nothing
        # written into it, nothing deleted from it, the pointer kept.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_untrusted_dir_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (recovery / "yuzu/plugins").mkdir(parents=True)
                (recovery / "yuzu/plugins/echo.dylib").write_bytes(b"previous plugin")
                plugins = root / "ul/lib/yuzu/plugins"
                (plugins / "listed.dylib").write_bytes(b"current plugin")
                (root / "ul/lib/yuzu/package-files.list").write_text("plugins/listed.dylib\n")
                before = sorted(p.name for p in plugins.iterdir())
                result = self._restore(root, script, recovery,
                                       modes=self._recovery_modes(root, **{"ul/lib/yuzu/plugins": 775}))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{plugins} is not a real, root-owned directory", result.stderr)
                self.assertEqual(sorted(p.name for p in plugins.iterdir()), before)
                self.assertEqual((plugins / "listed.dylib").read_bytes(), b"current plugin")
                self.assertTrue((root / "ul/lib/yuzu/package-files.list").exists())
                self.assertEqual(self._launchctl_log(root), "")
                self.assertTrue((root / "state/current-recovery").exists())

    @macos_userland
    def test_recovery_refuses_a_package_directory_with_a_write_acl(self) -> None:
        # Governance uh8r3-1 with G8-S7: a write-granting ACL counts as untrusted too.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_untrusted_acl_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                yuzu_lib = root / "ul/lib/yuzu"
                run_harness(["chmod", "+a", "everyone allow add_file,write", str(yuzu_lib)], check=True)
                try:
                    result = self._restore(root, script, recovery)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{yuzu_lib} is not a real, root-owned directory", result.stderr)
                    self.assertEqual(self._launchctl_log(root), "")
                    self.assertFalse((root / "LaunchDaemons/com.yuzu.agent.plist").exists())
                finally:
                    run_harness(["chmod", "-N", str(yuzu_lib)], check=False)

    @posix_shell
    def test_bundle_lane_recovery_leaves_a_symlinked_loose_directory_alone(self) -> None:
        # Governance uh8r3-4: the bundle lane does not use /usr/local/bin, so a link
        # there neither blocks its recovery nor is deleted through.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_bundle_bin_link_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                elsewhere = root / "elsewhere"
                elsewhere.mkdir()
                for name in ("yuzu-agent.old", ".yuzu-update-verified", "libyuzu_agent_core.dylib"):
                    (elsewhere / name).write_text("not ours")
                (root / "ul/bin").rmdir()
                (root / "ul/bin").symlink_to(elsewhere)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertEqual(sorted(p.name for p in elsewhere.iterdir()),
                                 [".yuzu-update-verified", "libyuzu_agent_core.dylib", "yuzu-agent.old"])
                self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")

    @posix_shell
    def test_recovery_starts_only_a_service_that_was_running(self) -> None:
        # Governance sec-1/hp-1: a service that was stopped (or never configured)
        # when the snapshot was taken is restored, not started.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_not_running_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, was_running=False)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertIn("it was not running before, so it was not started", result.stderr)
                self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")
                self.assertNotIn("bootstrap", self._launchctl_log(root))

    @macos_userland
    def test_recovery_restart_requires_trusted_code_entries(self) -> None:
        # Governance S8-1: recovery runs before this install's trust checks, so its
        # restart applies the install's own bar. A plugin another account could have
        # written (every fixture file here) blocks the restart; the restore happens.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_restore_entries_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "ul/lib/yuzu/plugins/planted.dylib").write_bytes(b"planted")
                (root / "launchctl.state").write_text(RUNNING)
                result = self._restore(root, script, recovery,
                                       names=self.RECOVERY_NAMES[script] + ("reject_untrusted_code_entries",))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertIn("planted.dylib", result.stderr)
                self.assertIn("did not start it: its code directories or files", result.stderr)
                self.assertNotIn("bootstrap", self._launchctl_log(root))
                self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")

    @posix_shell
    def test_recovery_refuses_to_write_through_a_symlinked_package_directory(self) -> None:
        # Governance S8-1: never restore through a link someone placed.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_restore_symlink_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (recovery / "yuzu/plugins").mkdir(parents=True)
                (recovery / "yuzu/plugins/echo.dylib").write_bytes(b"previous plugin")
                elsewhere = root / "elsewhere"
                elsewhere.mkdir()
                plugins = root / "ul/lib/yuzu/plugins"
                plugins.rmdir()
                plugins.symlink_to(elsewhere)
                result = self._restore(root, script, recovery)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{plugins} is not a real, root-owned directory", result.stderr)
                self.assertIn("The agent may be stopped", result.stderr)
                self.assertEqual(list(elsewhere.iterdir()), [])
                self.assertNotIn("bootout", self._launchctl_log(root))
                # The pointer stays, so a later run recovers once the link is gone.
                self.assertTrue((root / "state/current-recovery").exists())
                self.assertEqual((recovery / "phase").read_text(), "promoting\n")

    @posix_shell
    def test_recovery_restores_a_disable_override_even_when_the_restart_fails(self) -> None:
        # Governance uh8r3-6: the restart enables the job; if the restored agent will
        # not stay up, the administrator's disable override is still put back.
        for script in ("preinstall", "postinstall"):
            for disabled in (True, False):
                with self.subTest(script=script, disabled=disabled), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_restore_disabled_fail_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    if disabled:
                        (recovery / "service-was-disabled").touch()
                    (root / "launchctl.state").write_text("state = spawn scheduled\n")
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("did not stay running", result.stderr)
                    log = self._launchctl_log(root)
                    self.assertIn("enable system/com.yuzu.agent", log)
                    if disabled:
                        self.assertIn("\ndisable system/com.yuzu.agent", log)
                        self.assertLess(log.index("bootstrap system"), log.index("\ndisable system/com.yuzu.agent"))
                    else:
                        self.assertNotIn("\ndisable system/com.yuzu.agent", log)

    @posix_shell
    def test_recovery_restores_an_administrators_disable_override(self) -> None:
        # Governance sre8-3: a running agent that was also disabled is restarted by
        # recovery (enable, bootstrap) and then disabled again for the next boot.
        for script in ("preinstall", "postinstall"):
            for disabled in (True, False):
                with self.subTest(script=script, disabled=disabled), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_restore_disabled_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    if disabled:
                        (recovery / "service-was-disabled").touch()
                    (root / "launchctl.state").write_text(RUNNING)
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    log = self._launchctl_log(root)
                    self.assertIn("bootstrap system", log)
                    if disabled:
                        self.assertIn("\ndisable system/com.yuzu.agent", log)
                        self.assertLess(log.index("bootstrap system"), log.index("\ndisable system/com.yuzu.agent"))
                    else:
                        self.assertNotIn("\ndisable system/com.yuzu.agent", log)

    @posix_shell
    def test_postinstall_records_a_disable_override_before_promoting(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        record = post.index('if service_disabled; then : > "$recovery/service-was-disabled"')
        self.assertLess(record, post.index("PROMOTION_ARMED=1\n"))

    @posix_shell
    def test_recovery_completes_when_the_restored_service_will_not_stay_running(self) -> None:
        # Governance sec-1: the restored agent never reaches `state = running`. The
        # real require_started gives up; recovery reports it and completes instead
        # of failing (which left the pointer at "promoting" and wedged every install).
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_restore_unhealthy_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "launchctl.state").write_text("state = spawn scheduled\n")
                result = self._restore(root, script, recovery)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RESTORED", result.stdout)
                self.assertIn("did not stay running", result.stderr)
                log = self._launchctl_log(root)
                self.assertIn("bootstrap system", log)
                # The real require_started: six polls after the bootstrap. stop_service's
                # own polls (before the restore) are not health observations.
                self.assertEqual(log.split("bootstrap system", 1)[1].count("print system/com.yuzu.agent"), 6)
                if script == "postinstall":
                    self.assertFalse((root / "state/current-recovery").exists())
                    self.assertFalse(recovery.exists())

    @posix_shell
    def test_restore_previous_is_a_no_op_before_promotion(self) -> None:
        # Governance uh-3/ch-2: a failure before "promoting" has changed nothing
        # active, so the restore must not bounce the service or touch any file.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_restore_prepared_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="prepared")
            (root / "ul/bin/yuzu-agent").write_text("active agent")
            (root / "ul/lib/yuzu/plugins/third-party.dylib").write_text("operator plugin")
            (root / "LaunchDaemons/com.yuzu.agent.plist").write_text("active definition")
            result = self._restore(root, "postinstall", recovery)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RESTORED", result.stdout)
            self.assertEqual(self._launchctl_log(root), "")
            self.assertEqual((root / "ul/bin/yuzu-agent").read_text(), "active agent")
            self.assertEqual((root / "ul/lib/yuzu/plugins/third-party.dylib").read_text(), "operator plugin")
            self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "active definition")
            self.assertTrue((root / "state/current-recovery").exists())
            self.assertTrue(recovery.exists())

    @posix_shell
    def test_recovery_removes_the_pointer_before_the_snapshot(self) -> None:
        # Governance uh-1: an orphaned snapshot is harmless; a pointer to a deleted
        # snapshot wedged every later install. `sync` records what exists when called.
        sync = ('sync() { local p=absent s=absent; [[ -e "$RECOVERY_FILE" ]] && p=present; '
                '[[ -d "$STATE_DIR/install-recovery.TEST" ]] && s=present; '
                'echo "pointer=$p snapshot=$s" >> "$STATE_DIR/../sync.log"; }\n')
        with tempfile.TemporaryDirectory(prefix="yuzu_test_restore_order_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root)
            (root / "launchctl.state").write_text(RUNNING)
            result = self._restore(root, "postinstall", recovery, stubs=sync)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "sync.log").read_text().splitlines()[-1], "pointer=absent snapshot=present")
            self.assertFalse(recovery.exists())
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        with tempfile.TemporaryDirectory(prefix="yuzu_test_discard_order_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="prepared")
            result = self._installer_harness(root, "preinstall", ("discard_recovery",),
                                             f'discard_recovery "{recovery}"\necho DONE\n', stubs=sync)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "sync.log").read_text().splitlines(), ["pointer=absent snapshot=present"])
            self.assertFalse(recovery.exists())
        self.assertNotIn('rm -rf "$pending"\n            rm -f "$RECOVERY_FILE"', pre)

    # ── Governance uh-1: the preinstall recovery block never wedges ─────────────
    def _preinstall_recovery_block(self) -> str:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index('if [[ -e "$RECOVERY_FILE" || -L "$RECOVERY_FILE" ]]; then\n    pending=')
        # uh8-7: the pending recovery and the orphan sweep end where the refusing
        # checks begin.
        return pre[start:pre.index('\nPACKAGE_MODE="$(awk', start)] + "\n"

    def _run_recovery_block(self, root: Path, *, stub_recovery: bool, **options) -> subprocess.CompletedProcess:
        names = ("require_recovery_directory", "read_recovery_path", "discard_recovery")
        if not stub_recovery:
            names += self.RECOVERY_NAMES["preinstall"]
        stubs = options.pop("stubs", "")
        if stub_recovery:
            stubs += ('recover_interrupted_promotion() { echo "RECOVER $1" >> "$STATE_DIR/../recover.log"; }\n'
                      'restore_missing_live_files() { echo "MISSING $1" >> "$STATE_DIR/../recover.log"; }\n'
                      'require_trusted_restore_targets() { echo "TRUST $1" >> "$STATE_DIR/../recover.log"; }\n')
        options.setdefault("modes", self._recovery_modes(root))
        return self._installer_harness(root, "preinstall", names,
                                       self._preinstall_recovery_block() + "echo PROCEEDED\n",
                                       stubs=stubs, **options)

    @posix_shell
    def test_preinstall_recovery_block_resolves_every_phase(self) -> None:
        for phase, recovers in (("prepared", False), ("promoting", True), ("", True), ("garbage", True),
                                ("prepared  ", True)):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix="yuzu_test_phase_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, phase=phase)
                result = self._run_recovery_block(root, stub_recovery=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("PROCEEDED", result.stdout)
                log = root / "recover.log"
                # A prepared snapshot's copy-back is preceded by the trust check (uh8r3-1);
                # a promoting one's runs inside recover_interrupted_promotion.
                self.assertEqual(log.read_text() if log.exists() else "",
                                 f"RECOVER {recovery}\n" if recovers
                                 else f"TRUST {recovery}\nMISSING {recovery}\n")
                self.assertFalse((root / "state/current-recovery").exists())
                self.assertFalse(recovery.exists())

    @posix_shell
    def test_preinstall_prepared_branch_refuses_an_untrusted_directory_before_copying_back(self) -> None:
        # Governance uh8r3-1: the prepared branch's copy-back checks first. An
        # untrusted plugin directory exits the run with the pointer kept and copies
        # nothing back (the live definition stays missing until a fixed run).
        with tempfile.TemporaryDirectory(prefix="yuzu_test_prepared_untrusted_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="prepared")
            result = self._run_recovery_block(root, stub_recovery=False,
                                              modes=self._recovery_modes(root, **{"ul/lib/yuzu/plugins": 775}))
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("PROCEEDED", result.stdout)
            self.assertIn("is not a real, root-owned directory", result.stderr)
            self.assertFalse((root / "LaunchDaemons/com.yuzu.agent.plist").exists())
            self.assertTrue((root / "state/current-recovery").exists())
            self.assertTrue(recovery.exists())
            # Fixed, the same run restores the missing definition and discards the snapshot.
            fixed = self._run_recovery_block(root, stub_recovery=False)
            self.assertEqual(fixed.returncode, 0, fixed.stderr)
            self.assertIn("PROCEEDED", fixed.stdout)
            self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")
            self.assertFalse(recovery.exists())

    @posix_shell
    def test_preinstall_recovery_with_an_unhealthy_service_is_not_repeated(self) -> None:
        # Governance sec-1, end to end through the real block: the restored agent will
        # not stay up, recovery still completes, and the next install finds nothing.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_recover_unhealthy_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root)
            (root / "launchctl.state").write_text("state = not running\n")
            first = self._run_recovery_block(root, stub_recovery=False)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertIn("PROCEEDED", first.stdout)
            self.assertIn("did not stay running", first.stderr)
            self.assertFalse((root / "state/current-recovery").exists())
            self.assertFalse(recovery.exists())
            calls = self._launchctl_log(root)
            second = self._run_recovery_block(root, stub_recovery=False)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertIn("PROCEEDED", second.stdout)
            self.assertEqual(self._launchctl_log(root), calls)

    @posix_shell
    def test_an_unusable_recovery_pointer_is_dropped_not_fatal(self) -> None:
        for case in ("missing snapshot", "empty", "symlink", "outside state root", "valid"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="yuzu_test_pointer_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                pointer = root / "state/current-recovery"
                elsewhere = root / "state/install-recovery.TEST"
                if case == "missing snapshot":
                    pointer.write_text(f"{root}/state/install-recovery.GONE\n")
                elif case == "empty":
                    pointer.write_text("")
                elif case == "symlink":
                    target = root / "pointer-target"
                    target.write_text(f"{recovery}\n")
                    pointer.unlink()
                    pointer.symlink_to(target)
                elif case == "outside state root":
                    elsewhere = root / "app"
                    pointer.write_text(f"{elsewhere}\n")
                result = self._installer_harness(
                    root, "preinstall", ("require_recovery_directory", "read_recovery_path"),
                    'out="$(read_recovery_path)"\necho "OUT=[$out]"\n', modes=self._recovery_modes(root))
                self.assertEqual(result.returncode, 0, result.stderr)
                if case == "valid":
                    self.assertIn(f"OUT=[{recovery}]", result.stdout)
                    self.assertTrue(pointer.exists())
                    continue
                self.assertIn("OUT=[]", result.stdout)
                self.assertIn("discarding an unusable installation recovery pointer", result.stderr)
                self.assertFalse(pointer.exists() or pointer.is_symlink())
                # The pointer's target is never deleted on the pointer's say-so.
                self.assertTrue(recovery.exists())
                self.assertTrue(elsewhere.exists())
                if case == "symlink":
                    self.assertTrue((root / "pointer-target").exists())

    # ── Governance sec-5/uh-3/ch-2/rd-n2: postinstall's flag-guarded EXIT trap ─
    def _promotion_exit(self, body: str) -> subprocess.CompletedProcess:
        """The real on_exit, armed as postinstall arms it (both flags 0, then the
        trap), with the two restores replaced by loggers."""
        post = (BUILD_PKG.parent / "postinstall").read_text()
        harness = (PREAMBLE + script_function(post, "on_exit")
                   + 'restore_previous() { echo RESTORE >> "$RESTORE_LOG"; }\n'
                   + 'restore_missing_live_files() { echo MISSING >> "$RESTORE_LOG"; }\n'
                   + "INSTALL_COMPLETED=0\nPROMOTION_ARMED=0\ntrap on_exit EXIT\n" + body)
        with tempfile.TemporaryDirectory(prefix="yuzu_test_on_exit_") as temporary:
            log = Path(temporary) / "restore.log"
            result = run_harness([PKG_SHELL, "-c", harness], text=True, capture_output=True,
                                 env={**os.environ, "RESTORE_LOG": str(log)})
            text = log.read_text() if log.exists() else ""
            result.restores = text.count("RESTORE")  # type: ignore[attr-defined]
            result.missing = text.count("MISSING")  # type: ignore[attr-defined]
        return result

    @posix_shell
    def test_promotion_failures_restore_exactly_when_armed(self) -> None:
        done = "PROMOTION_ARMED=0\nINSTALL_COMPLETED=1\n"
        cases = {
            # Before promotion an exit is a refusal: only missing live files are
            # put back (rd-n2), never the snapshot.
            "failure before arming": ("false\nPROMOTION_ARMED=1\n", 0, 1, False),
            "refusal exit before arming": ("exit 1\n", 0, 1, False),
            # errexit inside a function skipped the non-inherited ERR trap (sec-5).
            "failure inside a function": ("PROMOTION_ARMED=1\nstep() { false; echo unreachable; }\nstep\n", 1, 0, False),
            "failure at top level": ("PROMOTION_ARMED=1\nfalse\n", 1, 0, False),
            # bash 3.2 reports $?=0 to an EXIT trap after a `set -u` abort.
            "set -u abort": ('PROMOTION_ARMED=1\necho "$NEVER_DEFINED_ANYWHERE"\n' + done, 1, 0, False),
            "explicit exit": ("PROMOTION_ARMED=1\nexit 3\n", 1, 0, False),
            # A handled failure inside a command substitution must never restore
            # (with `set -E` bash 3.2 fired the ERR trap inside the subshell).
            "handled substitution": ('PROMOTION_ARMED=1\nx="$(false)" || true\n'
                                     'probe() { local o; o="$(false)" || return 0; }\nprobe\n' + done, 0, 0, True),
            "completed": ("PROMOTION_ARMED=1\ntrue\n" + done, 0, 0, True),
            # Disarmed but not completed (a failure after the disarm): a refusal-style
            # exit, never a restore of the snapshot over the new install.
            "failure after disarm": ("PROMOTION_ARMED=1\nPROMOTION_ARMED=0\nfalse\n", 0, 1, False),
        }
        for name, (body, restores, missing, succeeds) in cases.items():
            with self.subTest(case=name):
                result = self._promotion_exit(body)
                self.assertEqual(result.restores, restores, result.stderr)  # type: ignore[attr-defined]
                self.assertEqual(result.missing, missing, result.stderr)  # type: ignore[attr-defined]
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                self.assertNotIn("unreachable", result.stdout)

    @posix_shell
    def test_successful_postinstall_tail_restores_nothing(self) -> None:
        # Quality g8q-1: the real tail, from the legacy retirement to the completion
        # flag, run behaviourally. A good install must neither restore the snapshot
        # nor run the refusal restore; a failure after the disarm must not restore
        # the snapshot over the new install.
        post = (BUILD_PKG.parent / "postinstall").read_text()
        # Anchored on markers the guarded lines are not part of, so deleting the
        # disarm or the completion flag fails behaviourally, not by slicing.
        start = post.index("\nretire_legacy_app", post.index("# The previous development bundle lived below")) + 1
        tail = post[start:post.index('echo "$outcome"\n', start)]
        for name, finish, restores, missing, succeeds in (
                ("clean", ":", 0, 0, True),
                ("finish_recovery fails", "false", 0, 1, False)):
            with self.subTest(case=name):
                body = ('retire_legacy_app() { :; }\n'
                        f'finish_recovery() {{ {finish}; }}\nrecovery=/nonexistent\n'
                        'PROMOTION_ARMED=1\n' + tail + 'echo TAIL-DONE\n')
                result = self._promotion_exit(body)
                self.assertEqual(result.restores, restores, result.stderr)  # type: ignore[attr-defined]
                self.assertEqual(result.missing, missing, result.stderr)  # type: ignore[attr-defined]
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                self.assertEqual("TAIL-DONE" in result.stdout, succeeds)

    @posix_shell
    def test_a_failed_legacy_retirement_never_rolls_back_a_healthy_install(self) -> None:
        # Governance uh8-3: retiring the old development app is housekeeping after the
        # new agent is healthy; its failure warns and the install still completes,
        # with no snapshot restore (which every retry would otherwise repeat).
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index("\nretire_legacy_app", post.index("# The previous development bundle lived below")) + 1
        tail = post[start:post.index('echo "$outcome"\n', start)]
        body = ('retire_legacy_app() { mv /nonexistent/a /nonexistent/b; }\n'
                'finish_recovery() { :; }\nrecovery=/nonexistent\nPROMOTION_ARMED=1\n' + tail + 'echo TAIL-DONE\n')
        result = self._promotion_exit(body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TAIL-DONE", result.stdout)
        self.assertEqual(result.restores, 0, result.stderr)  # type: ignore[attr-defined]
        self.assertEqual(result.missing, 0, result.stderr)  # type: ignore[attr-defined]
        self.assertIn("could not retire the legacy development app", result.stderr)

    @posix_shell
    def test_stale_manifest_rederivation_fails_when_the_receipt_cannot_be_listed(self) -> None:
        # Governance uh8r4-1: --pkg-info says the receipt exists, so a failing --files
        # is an error, never "no receipt" (which wrote a header-less manifest that
        # disowned the receipt's plugins and wedged every later install).
        digest = "a" * 64
        shasum = f'shasum() {{ echo "{digest}  $3"; }}\n'
        for files_ok in (False, True):
            with self.subTest(files_ok=files_ok), tempfile.TemporaryDirectory(prefix="yuzu_test_stale_unlisted_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                (lib / "plugins").mkdir(parents=True)
                (lib / "plugins/a.dylib").write_text("a")
                manifest = "# package-version 2.0\nplugins/a.dylib\n"
                hashes = f"{digest}  plugins/a.dylib\n"
                (lib / "package-files.list").write_text(manifest)
                (lib / "package-files.sha256").write_text(hashes)
                stubs = (self._pkgutil_stub(root, version="1.0", files_ok=files_ok) + shasum
                         + "RECEIPT='usr/local/lib/yuzu/plugins/a.dylib\n'\n")
                result = self._installer_harness(
                    root, "preinstall", ("receipt_plugin_entries", "discard_stale_manifest"),
                    "discard_stale_manifest\necho DONE\n", stubs=stubs)
                if files_ok:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((lib / "package-files.list").read_text(), "plugins/a.dylib\n")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("DONE", result.stdout)
                    self.assertIn("cannot list the Installer receipt's files", result.stderr)
                    self.assertEqual((lib / "package-files.list").read_text(), manifest)
                    self.assertEqual((lib / "package-files.sha256").read_text(), hashes)
                for pattern in (".still-owned.*", ".rederived-manifest.*", ".rederived-hashes.*"):
                    self.assertEqual(list(lib.glob(pattern)), [], pattern)

    @posix_shell
    def test_preinstall_refuses_a_lane_switch_away_from_an_untrusted_loose_install(self) -> None:
        # Governance uh8r4-2: an installed loose-lane agent must be restorable into
        # /usr/local/bin if a switch to the bundle lane fails, so that directory must
        # be trusted first. The installed lane comes from root-owned state (the mode
        # file, else a receipt = a pre-mode-file loose package), never /usr/local/bin.
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index('installed_lane=""\n')
        # Anchored on the next statement, so mutating the refusal itself fails
        # behaviourally rather than by slicing.
        end = pre.index('secure_payload_parent "$APP_ROOT" 755\n', start)
        block = pre[start:end].replace("/usr/sbin/pkgutil", "pkgutil")
        tree = pre.index('require_trusted_code_tree "$PACKAGE_MODE" || exit 1\n')
        self.assertEqual(pre[tree:start].count("\n"), 6, pre[tree:start])  # right after the tree check
        cases = (
            # (mode file, receipt, package, /usr/local/bin trusted, planted agent, proceeds)
            ("loose", False, "bundle", False, False, False),
            ("loose", False, "loose", False, False, True),     # same lane: the chain check covers it
            ("bundle", False, "bundle", False, False, True),
            (None, True, "bundle", False, False, False),      # receipt, no mode file: loose
            (None, False, "bundle", False, False, True),      # fresh host
            ("loose", False, "bundle", True, False, True),
            ("bundle", False, "bundle", False, True, True),   # a planted agent changes nothing
            (None, False, "bundle", False, True, True),
        )
        for mode_file, receipt, package, trusted, planted, proceeds in cases:
            with self.subTest(mode_file=mode_file, receipt=receipt, package=package, trusted=trusted, planted=planted), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_lane_switch_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                lib.mkdir(parents=True)
                (root / "ul/bin").mkdir(parents=True)
                if mode_file is not None:
                    (lib / "package-mode").write_text(mode_file + "\n")
                if planted:
                    (root / "ul/bin/yuzu-agent").write_text("planted")
                result = self._installer_harness(
                    root, "preinstall", ("acl_grants_write", "code_directory_trusted"),
                    f"PACKAGE_MODE={package}\n" + block + "echo PROCEEDED\n",
                    modes={} if trusted else {root / "ul/bin": 775},
                    stubs=self._pkgutil_stub(root, info_ok=receipt))
                self.assertEqual(result.returncode == 0, proceeds, result.stderr)
                self.assertEqual("PROCEEDED" in result.stdout, proceeds)
                self.assertEqual("fix it before switching lanes" in result.stderr, not proceeds)

    @posix_shell
    def test_a_failing_step_inside_legacy_retirement_is_reported(self) -> None:
        # Governance uh8r4-5: the caller's `||` turns errexit off inside
        # retire_legacy_app, so each step returns its own failure; otherwise a failed
        # move ran on silently and the WARNING never printed. Still no restore.
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index("\nretire_legacy_app", post.index("# The previous development bundle lived below")) + 1
        tail = post[start:post.index('echo "$outcome"\n', start)]
        with tempfile.TemporaryDirectory(prefix="yuzu_test_retire_fail_") as temporary:
            root = Path(temporary)
            (root / "data/YuzuAgent.app").mkdir(parents=True)
            (root / "state/quarantine").mkdir(parents=True)
            body = ("\n".join(script_function(post, name) for name in
                               ("legacy_app_is_managed", "quarantine_legacy_app", "retire_legacy_app")) + "\n"
                    + f'STATE_DIR="{root}/state"; DATA_DIR="{root}/data"; LEGACY_APP="$DATA_DIR/YuzuAgent.app"\n'
                    + f'recovery="{root}/state/install-recovery.TEST"; mkdir -p "$recovery"\n'
                    + "mv() { return 1; }\nfinish_recovery() { :; }\nPROMOTION_ARMED=1\n" + tail + "echo TAIL-DONE\n")
            result = self._promotion_exit(body)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("TAIL-DONE", result.stdout)
            self.assertIn("could not retire the legacy development app", result.stderr)
            self.assertEqual(result.restores, 0, result.stderr)  # type: ignore[attr-defined]
            self.assertTrue((root / "data/YuzuAgent.app").is_dir())

    @posix_shell
    def test_promotion_failure_announces_the_restore_before_running_it(self) -> None:
        # Governance uh8-5: if the restore stops part-way, the log's last line says a
        # restore was under way, not nothing at all.
        post = (BUILD_PKG.parent / "postinstall").read_text()
        harness = (PREAMBLE + script_function(post, "on_exit")
                   + 'restore_previous() { echo "RESTORE-OUTPUT" >&2; }\n'
                   + 'restore_missing_live_files() { echo "MISSING-OUTPUT" >&2; }\n'
                   + "INSTALL_COMPLETED=0\nPROMOTION_ARMED=0\ntrap on_exit EXIT\nPROMOTION_ARMED=1\nfalse\n")
        result = run_harness([PKG_SHELL, "-c", harness], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installation failed; restoring the previous package state", result.stderr)
        announce = result.stderr.index("installation failed; restoring the previous package state")
        self.assertLess(announce, result.stderr.index("RESTORE-OUTPUT"))
        # A refusal before promotion restores nothing from the snapshot and says so not.
        refusal = run_harness([PKG_SHELL, "-c", harness.replace("PROMOTION_ARMED=1\nfalse\n", "false\n")],
                              text=True, capture_output=True)
        self.assertNotIn("restoring the previous package state", refusal.stderr)
        self.assertIn("MISSING-OUTPUT", refusal.stderr)

    def test_installer_scripts_run_with_pipefail(self) -> None:
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            source = (BUILD_PKG.parent / name).read_text()
            self.assertIn("\nset -euo pipefail\n", source, name)
            self.assertNotRegex(source, r"(?m)^\s*set -[a-zA-Z]*E", name)
            self.assertNotIn("trap 'restore_previous' ERR", source, name)
        post = (BUILD_PKG.parent / "postinstall").read_text()
        # The trap is armed before the first main-flow statement, so every early
        # refusal also runs it (rd-n2); the snapshot restore is armed only after
        # the promoting phase is durable and just before the service is stopped.
        trap = post.index("trap on_exit EXIT\n\nensure_state_dir\n")
        self.assertLess(post.index("INSTALL_COMPLETED=0\nPROMOTION_ARMED=0\non_exit() {"), trap)
        phase = post.index("mv -f \"$recovery/.phase.new\" \"$recovery/phase\"")
        armed = post.index("PROMOTION_ARMED=1\nrequire_stopped\n")
        self.assertLess(trap, phase)
        self.assertLess(phase, armed)
        disarmed = post.index("PROMOTION_ARMED=0\nfinish_recovery \"$recovery\"\nINSTALL_COMPLETED=1\n")
        self.assertLess(post.index("\nretire_legacy_app", armed), disarmed)

    # ── Governance sec-2: the whole /usr/local chain, both lanes ───────────────
    @macos_userland
    def test_code_directory_chain_must_be_root_owned_and_not_writable(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_chain_") as temporary:
                root = Path(temporary)
                ul = root / "ul"
                levels = [ul, ul / "lib", ul / "lib/yuzu", ul / "bin"]
                for level in levels:
                    level.mkdir(parents=True, exist_ok=True)
                    level.chmod(0o755)

                def verdicts(owners: dict | None = None) -> tuple[str, str]:
                    out = []
                    for lane in ("bundle", "loose"):
                        result = self._installer_harness(
                            root, script, ("acl_grants_write", "code_directory_chain_trusted"),
                            f'if code_directory_chain_trusted {lane}; then echo TRUSTED; else echo REFUSED; fi\n',
                            owners=owners, real_modes=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        out.append(result.stdout.strip())
                    return out[0], out[1]

                self.assertEqual(verdicts(), ("TRUSTED", "TRUSTED"))
                for level in levels:
                    lane_bin = level == ul / "bin"
                    expected = ("TRUSTED", "REFUSED") if lane_bin else ("REFUSED", "REFUSED")
                    level.chmod(0o775)
                    self.assertEqual(verdicts(), expected, f"group-writable {level}")
                    level.chmod(0o757)
                    self.assertEqual(verdicts(), expected, f"world-writable {level}")
                    level.chmod(0o755)
                    self.assertEqual(verdicts({level: 501}), expected, f"user-owned {level}")
                self.assertEqual(verdicts(), ("TRUSTED", "TRUSTED"))
                # A symlinked level is refused; an absent one has nothing to swap.
                (ul / "lib/yuzu").rmdir()
                self.assertEqual(verdicts(), ("TRUSTED", "TRUSTED"))
                (root / "elsewhere").mkdir()
                (ul / "lib/yuzu").symlink_to(root / "elsewhere")
                self.assertEqual(verdicts(), ("REFUSED", "REFUSED"))

    def test_loose_promotion_is_refused_before_the_active_service_is_touched(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        stop = post.index("require_stopped\nremove_managed_plugins")
        promoting = post.index("printf 'promoting\\n'")
        for check in ('require_trusted_log_directory || exit 1', 'require_trusted_code_tree "$MODE" || exit 1',
                      "reject_unmanaged_plugin_collisions || exit 1",
                      "verify_incoming_loose_code || exit 1",
                      'recovery="$(recovery_path)" || {',
                      '/usr/bin/osascript -l JavaScript "$SCRIPT_SRC/merge-launchd-plist.js"',
                      "reject_unsigned_plugins_under_enforcement || exit 1"):
            at = post.index(check)
            self.assertLess(at, stop, check)
            self.assertLess(at, promoting, check)
        self.assertLess(post.index("require_trusted_code_tree() {"), post.index('require_trusted_code_tree "$MODE" || exit 1'))
        # The merge helper runs from the package's Scripts directory, never from
        # below /usr/local (sec-2, G8-S3).
        self.assertIn('SCRIPT_SRC="$(cd "$(dirname "$0")" && pwd)"', post)
        self.assertNotIn("$YUZU_LIB/merge-launchd-plist.js", post)
        self.assertNotIn("$recovery/merge-launchd-plist.js", post)
        self.assertNotIn("osascript -l JavaScript /usr/local/lib/yuzu/merge-launchd-plist.js", post)
        # preinstall runs every payload-independent check before Installer writes
        # anything (rd-n2): package-info, data and log directories, and the lane's
        # code tree before any payload parent; collisions and signature enforcement
        # before the snapshot copies and the pointer.
        payload = pre.index('secure_payload_parent "$APP_ROOT" 755')
        for check in ('"$SCRIPT_SRC/package-info"', "require_trusted_data_directory || exit 1",
                      "require_trusted_log_directory || exit 1", 'require_trusted_code_tree "$PACKAGE_MODE" || exit 1'):
            self.assertLess(pre.index(check), payload, check)
        snapshot = pre.index('copy_if_present "$PLIST" "$RECOVERY/LaunchDaemons/com.yuzu.agent.plist"')
        for check in ("reject_unmanaged_plugin_collisions || exit 1", "reject_unsigned_plugins_under_enforcement || exit 1"):
            self.assertLess(pre.index("adopt_receipted_plugins\n" + "reject_unmanaged"), pre.index(check))
            self.assertLess(pre.index(check), snapshot, check)
            self.assertLess(pre.index(check), pre.index('> "$RECOVERY_FILE.new"'), check)
        # The recovery pointer is written through a temporary name (uh-1).
        self.assertLess(pre.index('> "$RECOVERY_FILE.new"'), pre.index('mv -f "$RECOVERY_FILE.new" "$RECOVERY_FILE"'))

    def test_preinstall_snapshots_the_session_helper_and_its_launch_agent(self) -> None:
        # ADR-3003, macOS Update: the helper and its LaunchAgent plist are snapshotted with the daemon's files
        # and restored in the same recovery. The recovery tests above write the snapshot by hand, so they
        # pass without these two lines; deleting either one fails here.
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        cleanup = pre.index('rm -rf "$APP_ROOT/.YuzuAgent.incoming.app"')
        daemon_plist = pre.index('copy_if_present "$PLIST" "$RECOVERY/LaunchDaemons/com.yuzu.agent.plist"')
        for line in ('copy_if_present "$LOOSE_BIN/yuzu-session-helper" "$RECOVERY/loose/yuzu-session-helper"',
                     'copy_if_present "$HELPER_PLIST" "$RECOVERY/LaunchAgents/com.yuzu.session-helper.plist"'):
            self.assertIn(line, pre)
            self.assertLess(daemon_plist, pre.index(line), line)
            self.assertLess(pre.index(line), cleanup, line)

    # ── Governance ch-4: content a non-root account could have written ─────────
    @macos_userland
    def test_untrusted_code_entries_are_listed_and_refused(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_entries_") as temporary:
                root = Path(temporary)
                bin_dir, plugins = root / "ul/bin", root / "ul/lib/yuzu/plugins"
                bin_dir.mkdir(parents=True)
                plugins.mkdir(parents=True)

                def run(owners: dict | None = None) -> subprocess.CompletedProcess:
                    return self._installer_harness(root, script, ("acl_grants_write", "reject_untrusted_code_entries"),
                                                   "reject_untrusted_code_entries\necho ACCEPTED\n",
                                                   owners=owners, real_modes=True)

                clean = run()
                self.assertEqual(clean.returncode, 0, clean.stderr)
                self.assertIn("ACCEPTED", clean.stdout)
                # /usr/local/bin entries go through the (stubbed-owner) stat check;
                # everything below plugins/ through find, whose -user 0 cannot be
                # stubbed: every file a test creates is non-root, so all of them
                # must be listed, at any depth and under any name (G8-S1).
                (plugins / "sub").mkdir()
                files = {bin_dir / "yuzu-agent": 0o644, bin_dir / "yuzu-agent.old": 0o664,
                         bin_dir / "libyuzu_agent_core.dylib": 0o644, bin_dir / ".yuzu-update-verified": 0o666,
                         bin_dir / ".yuzu-agent.incoming": 0o775,
                         bin_dir / ".libyuzu_agent_core.incoming.dylib": 0o755,
                         bin_dir / "other-tool": 0o666, plugins / "good.dylib": 0o644,
                         plugins / ".hidden": 0o664, plugins / "..evil.dylib": 0o644,
                         plugins / "sub/nested.dylib": 0o644}
                for path, mode in files.items():
                    path.write_text("fixture")
                    path.chmod(mode)
                (plugins / "evil.dylib").symlink_to(plugins / "good.dylib")
                result = run({bin_dir / "libyuzu_agent_core.dylib": 501})
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ACCEPTED", result.stdout)
                listed = {line.strip() for line in result.stderr.splitlines() if line.startswith("         /")}
                self.assertEqual(listed, {str(bin_dir / "yuzu-agent.old"), str(bin_dir / "libyuzu_agent_core.dylib"),
                                          str(bin_dir / ".yuzu-update-verified"), str(bin_dir / ".yuzu-agent.incoming"),
                                          str(plugins / "good.dylib"), str(plugins / ".hidden"),
                                          str(plugins / "..evil.dylib"), str(plugins / "sub"),
                                          str(plugins / "sub/nested.dylib"), str(plugins / "evil.dylib")})
                self.assertIn("remove anything you did not install as root", result.stderr)
                self.assertIn("Do not chown -R", result.stderr)

    @macos_userland
    def test_code_tree_check_reports_entries_even_when_a_directory_is_refused(self) -> None:
        # G8-S1: a directory refusal must not hide the file listing, or a
        # recursive chown "fix" makes planted files look root-installed.
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_tree_") as temporary:
                root = Path(temporary)
                ul = root / "ul"
                for level in (ul, ul / "lib", ul / "lib/yuzu", ul / "lib/yuzu/plugins", ul / "bin"):
                    level.mkdir(parents=True, exist_ok=True)
                    level.chmod(0o755)
                (ul / "lib/yuzu/plugins/..evil.dylib").write_text("planted")
                names = ("acl_grants_write", "code_directory_chain_trusted", "reject_untrusted_code_entries",
                         "require_trusted_code_tree")
                for lane, loosened, chain_refused in (("bundle", ul / "lib", True), ("bundle", ul / "bin", False),
                                                      ("loose", ul / "bin", True)):
                    loosened.chmod(0o775)
                    result = self._installer_harness(root, script, names,
                                                     f"require_trusted_code_tree {lane}\necho ACCEPTED\n",
                                                     real_modes=True)
                    loosened.chmod(0o755)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("ACCEPTED", result.stdout)
                    self.assertEqual("must be root-owned and not group/world writable" in result.stderr, chain_refused,
                                     (lane, loosened, result.stderr))
                    # The harness rewrites /usr/local to the fixture's "ul" in messages too.
                    self.assertEqual(f"{ul}/bin must be" in result.stderr, chain_refused and lane == "loose")
                    self.assertIn(str(ul / "lib/yuzu/plugins/..evil.dylib"), result.stderr)

    @macos_userland
    def test_launch_agents_directory_is_in_the_trusted_chain_on_both_lanes(self) -> None:
        # The helper's LaunchAgent plist is installed into /Library/LaunchAgents whatever the package's lane,
        # so an untrusted directory there refuses a bundle install as it refuses a loose one.
        for script in ("preinstall", "postinstall"):
            for lane in ("bundle", "loose"):
                for fault in ("group-writable", "symlink"):
                    with self.subTest(script=script, lane=lane, fault=fault), \
                            tempfile.TemporaryDirectory(prefix="yuzu_test_launchagents_") as temporary:
                        root = Path(temporary)
                        ul = root / "ul"
                        for level in (ul, ul / "lib", ul / "lib/yuzu", ul / "lib/yuzu/plugins", ul / "bin"):
                            level.mkdir(parents=True, exist_ok=True)
                            level.chmod(0o755)
                        agents = root / "LaunchAgents"
                        if fault == "group-writable":
                            agents.mkdir()
                            agents.chmod(0o775)
                        else:
                            (root / "elsewhere").mkdir()
                            agents.symlink_to(root / "elsewhere")
                        names = ("acl_grants_write", "code_directory_chain_trusted",
                                 "reject_untrusted_code_entries", "require_trusted_code_tree")
                        result = self._installer_harness(root, script, names,
                                                         f"require_trusted_code_tree {lane}\necho ACCEPTED\n",
                                                         real_modes=True)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("ACCEPTED", result.stdout)
                        self.assertIn(str(agents), result.stderr)
                        self.assertIn("must be root-owned and not group/world writable", result.stderr)
                        # The same tree with a trusted LaunchAgents directory is accepted, so the refusal
                        # above is the directory's and nothing else's.
                        if agents.is_symlink():
                            agents.unlink()
                            agents.mkdir()
                        agents.chmod(0o755)
                        clean = self._installer_harness(root, script, names,
                                                        f"require_trusted_code_tree {lane}\necho ACCEPTED\n",
                                                        real_modes=True)
                        self.assertEqual(clean.returncode, 0, clean.stderr)
                        self.assertIn("ACCEPTED", clean.stdout)

    @unittest.skipUnless(sys.platform == "darwin", "native macOS archive/plist integration")
    def test_two_stage_final_output_cms_policy_is_verified_before_publication(self) -> None:
        # Orchestration fixture, not a cryptographic claim: the verifier double
        # checks exact final bytes and argv. Real CMS verification is covered by
        # the agent CMS suite; never bypass it in the builder.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_final_cms_") as temporary:
            root = Path(temporary)
            app = root / "bundle/YuzuAgent.app/Contents/MacOS"
            app.mkdir(parents=True)
            verifier = app / "yuzu-agent"
            verifier.write_text('#!/bin/sh\nset -eu\n[ "$1" = --verify-plugin-signature ]\n[ "$3" = --plugin-trust-bundle ]\ncmp "$2" "$2.sig"\n')
            verifier.chmod(0o755)
            self._add_session_helper(app)
            (app.parent / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.0"}))
            plugins = root / "bundle/plugins"
            plugins.mkdir()
            plugin = plugins / "echo.dylib"
            plugin.write_bytes(b"final Apple-signed byte fixture")
            (plugins / "echo.dylib.sig").write_bytes(plugin.read_bytes())
            (plugins / "plugin-signing-policy.json").write_text(json.dumps(
                {"runtime_plugin_trust_bundle": "/etc/yuzu-agent/certs/plugins.pem"}))
            trust = root / "trust.pem"
            trust.write_text("fixture trust")
            tools = root / "tools"
            tools.mkdir()
            captured = root / "captured.plist"
            for name, body in {
                "codesign": "#!/bin/sh\nexit 0\n",
                "lipo": "#!/bin/sh\necho arm64\n",
                "pkgbuild": "#!/bin/sh\nset -eu\nroot=; last=\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --root) root=\"$2\"; shift 2 ;; *) last=\"$1\"; shift ;; esac; done\ncp \"$root/Library/LaunchDaemons/.com.yuzu.agent.incoming.plist\" \"$CAPTURED_PLIST\"\n: > \"$last\"\n",
                "productbuild": "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n",
            }.items():
                tool = tools / name
                tool.write_text(body)
                tool.chmod(0o755)
            for tampered in (False, True):
                if tampered:
                    plugin.write_bytes(b"changed after CMS signing")
                output = root / ("tampered" if tampered else "valid")
                result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                      "--version", "1.0", "--output", str(output),
                                      "--plugin-trust-bundle", str(trust)], text=True, capture_output=True,
                                     env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                                          "CAPTURED_PLIST": str(captured)})
                if tampered:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = plistlib.loads(captured.read_bytes())["ProgramArguments"]
                    self.assertIn("--plugin-require-signature", args)
                    self.assertEqual(args[args.index("--plugin-trust-bundle") + 1],
                                     "/etc/yuzu-agent/certs/plugins.pem")

    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_native_plist_merge_falls_back_on_an_unreadable_previous_definition(self) -> None:
        # Governance ch-1: an unparseable or malformed live definition (a hand-edit
        # typo, a torn write) installs the package default with a warning instead of
        # wedging every upgrade. A malformed GENERATED definition is a package bug
        # and still fails without touching the destination.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plist_native_") as temporary:
            root = Path(temporary)
            previous, destination = root / "previous.plist", root / "new.plist"
            generated = plistlib.dumps({"ProgramArguments": ["/new/agent"]})
            for prior in (b"not a plist at all", b"", plistlib.dumps({"ProgramArguments": []}),
                          plistlib.dumps({"ProgramArguments": [42]}),
                          plistlib.dumps({"ProgramArguments": ["/old/agent"], "EnvironmentVariables": []}),
                          plistlib.dumps({"ProgramArguments": ["/old/agent"], "EnvironmentVariables": {"A": 1}})):
                with self.subTest(prior=prior[:40]):
                    previous.write_bytes(prior)
                    destination.write_bytes(generated)
                    result = run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER),
                                          "--previous", str(previous), "--destination", str(destination)],
                                         text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(destination.read_bytes(), generated)
                    self.assertIn("cannot be read", result.stderr)
            previous.write_bytes(plistlib.dumps({"ProgramArguments": ["/old/agent"]}))
            broken = plistlib.dumps({"ProgramArguments": []})
            destination.write_bytes(broken)
            result = run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER),
                                  "--previous", str(previous), "--destination", str(destination)],
                                 text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(destination.read_bytes(), broken)

    def test_vcpkg_macos_target_triplet_pins_the_documented_runtime_floor(self) -> None:
        triplet = MACOS_TRIPLET.read_text()
        self.assertIn("set(VCPKG_TARGET_ARCHITECTURE arm64)", triplet)
        self.assertIn("set(VCPKG_CMAKE_SYSTEM_NAME Darwin)", triplet)
        self.assertIn('set(VCPKG_OSX_DEPLOYMENT_TARGET "13.3")', triplet)

    def test_builder_requires_the_documented_macos_deployment_target(self) -> None:
        output = (
            "binary:\n"
            "Load command 4\n"
            "      cmd LC_BUILD_VERSION\n"
            "    minos 13.3\n"
            "      sdk 26.5\n"
        )
        with mock.patch.object(bundle, "run", return_value=output):
            self.assertEqual(bundle.macho_deployment_targets(Path("binary")), ["13.3"])
            bundle.require_macos_deployment_target([Path("binary")])
        wrong_target = output.replace("minos 13.3", "minos 26.0")
        with mock.patch.object(bundle, "run", return_value=wrong_target):
            with self.assertRaisesRegex(bundle.BundleError, "rebuild with meson/native"):
                bundle.require_macos_deployment_target([Path("binary")])

    def test_builder_requires_all_machos_to_match_agent_architectures(self) -> None:
        def lipo(argv: list[str]) -> str:
            return "arm64\n" if argv[-1] == "agent" else "x86_64\n"

        with mock.patch.object(bundle, "run", side_effect=lipo):
            with self.assertRaisesRegex(bundle.BundleError, "architectures x86_64, expected arm64"):
                bundle.require_matching_architectures(Path("agent"), [Path("plugin")])

    def test_builder_requires_the_exact_echo_plugin_basename(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            plugin_dir = Path(temporary) / "plugins"
            plugin_dir.mkdir()
            (plugin_dir / "not_echo.dylib").touch()
            with self.assertRaisesRegex(bundle.BundleError, "Echo plugin"):
                bundle.find_plugins(Path(temporary))
            (plugin_dir / "echo.dylib").touch()
            self.assertEqual({plugin.name for plugin in bundle.find_plugins(Path(temporary))},
                             {"not_echo.dylib", "echo.dylib"})

    def test_payload_is_staged_before_postinstall_promotes_it(self) -> None:
        preinstall = (ROOT / "deploy/packaging/macos/preinstall").read_text()
        postinstall = (ROOT / "deploy/packaging/macos/postinstall").read_text()
        package_builder = BUILD_PKG.read_text()
        self.assertIn('.bundle-contents.incoming.zip', package_builder)
        self.assertIn('ditto -c -k --keepParent "$APP/Contents"', package_builder)
        self.assertIn('.plugins.incoming', package_builder)
        self.assertNotIn('rm -rf "/Library/Application Support/Yuzu/YuzuAgent.app"', preinstall)
        self.assertIn('recover_interrupted_promotion', preinstall)
        self.assertNotIn('launchctl bootout',
                         preinstall[:preinstall.index('recover_interrupted_promotion')])
        self.assertIn('secure_payload_parent "$APP_ROOT" 755', preinstall)
        self.assertIn('Never change it', preinstall)
        self.assertNotIn('secure_payload_parent "$DATA_DIR"', preinstall)
        self.assertIn('ensure_data_directory', postinstall)
        self.assertIn('secure_payload_parent "$YUZU_LIB" 755', preinstall)
        self.assertIn('root-owned and not group/world writable', preinstall)
        self.assertIn('ensure_state_dir()', preinstall)
        self.assertIn('recovery state root must be root:wheel mode 700', preinstall)
        self.assertIn('recovery pointer must be root:wheel mode 600', postinstall)
        self.assertIn('discarding an unusable installation recovery pointer', preinstall)
        self.assertIn('refusing recovery path outside the trusted state root', preinstall)
        self.assertIn('secure_payload_parent "$parent" 755', preinstall)
        self.assertIn('write_recovery_phase "$RECOVERY" prepared', preinstall)
        self.assertIn('promoting)', preinstall)
        self.assertIn('recover_interrupted_promotion "$pending"', preinstall)
        self.assertIn('mv "$INCOMING_APP" "$APP"', postinstall)
        self.assertIn('incoming bundle archive is missing or symlinked', postinstall)
        self.assertIn('set -euo pipefail', postinstall)
        self.assertIn('/usr/bin/unzip -Z1 "$INCOMING_BUNDLE_ARCHIVE"', postinstall)
        self.assertIn('incoming bundle archive has an unsafe entry', postinstall)
        self.assertIn('incoming bundle contains a symlink', postinstall)
        self.assertIn('require_stopped', postinstall)
        self.assertIn('require_started', postinstall)
        self.assertIn('stable=0', postinstall)
        self.assertIn('require_started', preinstall)
        self.assertNotIn('launchctl bootstrap system "$PLIST" >/dev/null 2>&1 || true', postinstall)
        self.assertNotIn('chown root:wheel "$APP_ROOT" "$LOG_DIR" "$CONFIG_DIR" "$CERT_DIR" "$YUZU_LIB"', postinstall)
        self.assertIn('preserve_or_create_directory "$CONFIG_DIR" 755', postinstall)
        self.assertIn('operational directory must be root-owned and not group/world writable', postinstall)
        self.assertIn('preserve_or_create_directory "$CERT_DIR" 755', postinstall)
        self.assertIn('"$parent" == "/etc" && -L "$parent"', postinstall)
        self.assertIn('"$(readlink "$parent")" == "private/etc"', postinstall)
        self.assertIn('require_trusted_directory "/private/etc"', postinstall)
        self.assertIn('remove_managed_plugins "$MANIFEST"', postinstall)
        self.assertIn('rm -rf "$recovery"', postinstall)
        self.assertIn('finish_recovery "$recovery"', postinstall)

    def test_recovery_clears_both_lanes_and_uninstall_removes_transition_paths(self) -> None:
        preinstall = (ROOT / "deploy/packaging/macos/preinstall").read_text()
        postinstall = (ROOT / "deploy/packaging/macos/postinstall").read_text()
        uninstall = (ROOT / "deploy/packaging/macos/uninstall.sh").read_text()
        clear_lanes = ('rm -f "$LOOSE_BIN/yuzu-agent" "$LOOSE_BIN/libyuzu_agent_core.dylib" '
                       '/usr/local/lib/libyuzu_agent_core.dylib \\\n'
                       '          "$LOOSE_BIN/yuzu-agent.old" "$LOOSE_BIN/.yuzu-update-verified"')
        # Promotion and restore (postinstall) and recovery (preinstall) also drop the
        # updater's rollback file and marker (governance ch-4, rd-5).
        pattern = re.escape(clear_lanes).replace(re.escape("\\\n          "), r"\\\n\s+")
        self.assertEqual(len(re.findall(pattern, postinstall)), 1)  # promotion
        # Recovery clears the loose lane on a loose-lane snapshot, or from a
        # trusted /usr/local/bin; never through an untrusted one (uh8r3-4,
        # S8r4-1); the legacy core-library location is cleared either way.
        recovery_lanes = ('    if [[ "$RESTORE_LANE" == loose ]] || code_directory_trusted "$LOOSE_BIN"; then\n'
                          '        rm -f "$LOOSE_BIN/yuzu-agent" "$LOOSE_BIN/libyuzu_agent_core.dylib" \\\n'
                          '              "$LOOSE_BIN/yuzu-agent.old" "$LOOSE_BIN/.yuzu-update-verified"\n')
        self.assertEqual(postinstall.count(recovery_lanes), 1)
        self.assertEqual(preinstall.count(recovery_lanes), 1)
        self.assertIn('"$LOOSE_BIN/yuzu-agent.old" "$LOOSE_BIN/.yuzu-update-verified"', uninstall)
        self.assertIn('remove_managed_plugins "$MANIFEST"', postinstall)
        self.assertIn('harden_managed_plugins "$MANIFEST"', postinstall)
        collision = "collides with one not installed by a Yuzu package, or changed since"
        self.assertIn(collision, postinstall)
        self.assertIn(collision, preinstall)
        self.assertNotIn("unmanaged third-party plugin", preinstall + postinstall)
        self.assertIn('reject_unmanaged_plugin_collisions()', postinstall)
        self.assertLess(postinstall.index('reject_unmanaged_plugin_collisions || exit 1'),
                        postinstall.index('require_stopped\nremove_managed_plugins'))
        self.assertEqual(postinstall.count(collision), 1)
        self.assertIn('remove_managed_plugins "$INCOMING_MANIFEST"', postinstall)
        self.assertIn('LEGACY_APP="$DATA_DIR/YuzuAgent.app"', preinstall)
        # The snapshot's legacy copy was never restored from (sec-8): preinstall
        # neither copies nor classifies a legacy app, and carries no identity pins.
        self.assertNotIn('legacy_app_is_managed', preinstall)
        self.assertNotIn('$RECOVERY/legacy', preinstall)
        for pin in ("LEGACY_TEAM_ID", "LEGACY_APP_ID", "LEGACY_SIGNING_AUTHORITY", "LEGACY_PROFILE_SHA256"):
            self.assertNotIn(pin, preinstall)
            self.assertIn(pin + "=", postinstall)
            self.assertIn(pin + "=", uninstall)
        self.assertIn('codesign -dvv "$candidate"', postinstall)
        self.assertIn('legacy-retired.app', postinstall)
        self.assertIn('retire_legacy_app', postinstall)
        self.assertIn('did not start it from non-package-owned data', preinstall)
        self.assertIn('did not start it from non-package-owned data', postinstall)
        self.assertIn('quarantine_legacy_app "$recovery/legacy-retired.app"', preinstall)
        self.assertIn('quarantine_legacy_app "$recovery/legacy-retired.app"', postinstall)
        self.assertNotIn('retained legacy app in root-owned recovery', preinstall + postinstall)
        self.assertIn('retire_legacy_app', postinstall)
        self.assertNotIn('recovery/legacy/YuzuAgent.app', postinstall)
        self.assertIn('retire_legacy_app', uninstall)
        self.assertIn('"/Library/Application Support/Yuzu/YuzuAgent.app"', uninstall)
        self.assertIn('YUZU_LIB="/usr/local/lib/yuzu"', uninstall)
        self.assertIn('"$YUZU_LIB/merge-launchd-plist.py"', uninstall)
        self.assertIn('"$YUZU_LIB/plugin-signing-policy.json"', uninstall)
        self.assertIn('sync', postinstall)
        self.assertNotIn('rm -rf "$APP" "$PLUGIN_DIR"', postinstall)
        self.assertIn('.YuzuAgent.incoming.app', uninstall)
        self.assertIn('.bundle-contents.incoming.zip', uninstall)
        self.assertIn('.plugins.incoming', uninstall)
        self.assertIn('invalid package plugin manifest entry', uninstall)
        self.assertNotIn('rm -rf "/Library/Application Support/Yuzu/YuzuAgent.app" \\\n+       "/Library/Application Support/Yuzu/.YuzuAgent.incoming.app" \\\n+       /usr/local/lib/yuzu/plugins', uninstall)

    def test_cms_enforcement_refuses_mixed_plugin_sidecars(self) -> None:
        source = HELPER.read_text()
        self.assertIn('all external plugins must have CMS sidecars', source)
        package_builder = (ROOT / "deploy/packaging/macos/build-pkg.sh").read_text()
        self.assertIn('all external plugins must have CMS sidecars when signing policy is present', package_builder)
        self.assertIn('CMS_ENFORCEMENT=1', package_builder)
        self.assertIn('intentionally never read again, closing validation-to-publication races', package_builder)
        self.assertIn('codesign --verify --deep --strict --verbose=2 "$STAGED_APP"', package_builder)
        self.assertIn('for plugin in "$STAGED_PLUGINS"/*.dylib; do', package_builder)
        self.assertIn('AGENT_BIN="$STAGED_APP/Contents/MacOS/yuzu-agent"', package_builder)
        self.assertIn('staged bundle version does not match --version', package_builder)
        package_readme = (ROOT / "deploy/packaging/macos/README.md").read_text()
        self.assertIn('--plugin-trust-bundle <build-trust.pem>', package_readme)
        self.assertIn('unrecognized', package_readme)
        # The README states what the scripts now do: an unrecognized app is
        # quarantined and never blocks (uninstall included), and one lock
        # serialises installs and uninstalls (governance ch-3).
        self.assertIn('/var/db/yuzu-agent/quarantine/legacy-YuzuAgent.*/', package_readme)
        self.assertIn('/var/db/.yuzu-agent-transition.lock', package_readme)
        self.assertNotIn('uninstall-legacy.*', package_readme)
        self.assertNotIn('uninstall stopped before deleting package code',
                         (ROOT / "deploy/packaging/macos/uninstall.sh").read_text())

    @unittest.skipUnless(sys.platform == "darwin", "native macOS archive/plist integration")
    def test_package_builder_rejects_a_mixed_cms_plugin_set_before_publishing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_mixed_cms_") as temporary:
            root = Path(temporary)
            app = root / "bundle/YuzuAgent.app/Contents/MacOS"
            app.mkdir(parents=True)
            executable = app / "yuzu-agent"
            executable.write_text("#!/bin/sh\nexit 42\n")
            executable.chmod(0o755)
            self._add_session_helper(app)
            with (app.parent / "Info.plist").open("wb") as output:
                plistlib.dump({"CFBundleShortVersionString": "1.0"}, output)
            plugins = root / "bundle/plugins"
            plugins.mkdir()
            (plugins / "echo.dylib").write_bytes(b"echo")
            (plugins / "echo.dylib.sig").write_bytes(b"echo sidecar")
            (plugins / "other.dylib").write_bytes(b"missing sidecar")
            (plugins / "plugin-signing-policy.json").write_text(
                json.dumps({"runtime_plugin_trust_bundle": "/etc/yuzu-agent/certs/plugins.pem"}) + "\n")
            trust = root / "plugins.pem"
            trust.write_text("test trust material\n")
            tools = root / "tools"
            tools.mkdir()
            codesign = tools / "codesign"
            codesign.write_text("#!/bin/sh\nexit 0\n")
            codesign.chmod(0o755)
            output = root / "dist"
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                  "--version", "1.0", "--output", str(output),
                                  "--plugin-trust-bundle", str(trust)],
                                 capture_output=True, text=True,
                                 env=os.environ | {"PATH": f"{tools}:{os.environ['PATH']}"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("all external plugins must have CMS sidecars", result.stderr)
            self.assertFalse(output.exists())

    @unittest.skipUnless(sys.platform == "darwin", "native macOS stat/permissions integration")
    def test_operational_directory_guard_rejects_untrusted_owner_and_symlink(self) -> None:
        postinstall = (ROOT / "deploy/packaging/macos/postinstall").read_text()
        start = postinstall.index("preserve_or_create_directory()")
        end = postinstall.index("\n\nlegacy_app_is_managed()", start)
        guard = postinstall[start:end]
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_operational_dir_") as temporary:
            root = Path(temporary)
            unsafe = root / "unsafe"
            unsafe.mkdir()
            for path in (unsafe, root / "linked"):
                if path.name == "linked":
                    path.symlink_to(unsafe, target_is_directory=True)
                result = run_harness(["bash", "-ceu", guard + "\npreserve_or_create_directory \"$TARGET\" 755"],
                                     env=os.environ | {"TARGET": str(path)},
                                     capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("operational path", result.stderr) if path.is_symlink() else \
                    self.assertIn("operational directory must be root-owned", result.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "native macOS archive/plist integration")
    def test_package_builder_validates_the_private_plugin_snapshot_after_source_mutation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_package_race_") as temporary:
            root = Path(temporary)
            app = root / "bundle/YuzuAgent.app/Contents/MacOS"
            app.mkdir(parents=True)
            executable = app / "yuzu-agent"
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
            self._add_session_helper(app)
            with (app.parent / "Info.plist").open("wb") as output:
                plistlib.dump({"CFBundleShortVersionString": "1.0"}, output)
            plugins = root / "bundle/plugins"
            plugins.mkdir()
            source_plugin = plugins / "echo.dylib"
            source_plugin.write_bytes(b"original staged bytes")
            tools = root / "tools"
            tools.mkdir()
            captured = root / "captured-plugin"
            for name, body in {
                "codesign": "#!/bin/sh\ncase \"$*\" in */YuzuAgent.app*) printf 'mutated source bytes' > \"$RACE_SOURCE\"; printf 'mutated source plist' > \"$RACE_INFO\" ;; esac\nexit 0\n",
                "lipo": "#!/bin/sh\necho arm64\n",
                "pkgbuild": "#!/bin/sh\nroot=; last=\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --root) root=\"$2\"; shift 2 ;; *) last=\"$1\"; shift ;; esac; done\ncp \"$root/usr/local/lib/yuzu/.plugins.incoming/echo.dylib\" \"$CAPTURED_PLUGIN\"\n: > \"$last\"\n",
                "productbuild": "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n",
            }.items():
                tool = tools / name
                tool.write_text(body)
                tool.chmod(0o755)
            output = root / "dist"
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                  "--version", "1.0", "--output", str(output)],
                                 capture_output=True, text=True,
                                 env=os.environ | {"PATH": f"{tools}:{os.environ['PATH']}",
                                                   "RACE_SOURCE": str(source_plugin),
                                                   "RACE_INFO": str(app.parent / "Info.plist"),
                                                   "CAPTURED_PLUGIN": str(captured)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(source_plugin.read_bytes(), b"mutated source bytes")
            self.assertEqual((app.parent / "Info.plist").read_bytes(), b"mutated source plist")
            self.assertEqual(captured.read_bytes(), b"original staged bytes")

    @staticmethod
    def _add_session_helper(macos: Path) -> None:
        """The bundle the package builder reads carries the per-user helper beside the daemon."""
        (macos / "yuzu-session-helper").write_text("#!/bin/sh\nexit 0\n")
        (macos / "yuzu-session-helper").chmod(0o755)

    def _bundle_fixture(self, root: Path, productbuild: str) -> tuple[Path, dict[str, str]]:
        app = root / "bundle/YuzuAgent.app/Contents/MacOS"
        app.mkdir(parents=True)
        (app / "yuzu-agent").write_text("#!/bin/sh\nexit 0\n")
        (app / "yuzu-agent").chmod(0o755)
        self._add_session_helper(app)
        with (app.parent / "Info.plist").open("wb") as output:
            plistlib.dump({"CFBundleShortVersionString": "1.0"}, output)
        (root / "bundle/plugins").mkdir()
        (root / "bundle/plugins/echo.dylib").write_bytes(b"plugin")   # no plugin-signing-policy.json
        tools = root / "tools"
        tools.mkdir()
        for name, body in {
            "codesign": "#!/bin/sh\nexit 0\n",
            "lipo": "#!/bin/sh\necho arm64\n",
            "pkgbuild": "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n",
            "productbuild": productbuild,
        }.items():
            (tools / name).write_text(body)
            (tools / name).chmod(0o755)
        return root / "dist", os.environ | {"PATH": f"{tools}:{os.environ['PATH']}"}

    @macos_userland
    def test_policy_free_bundle_package_is_built_under_the_stock_shell(self) -> None:
        # PR #4482 review: an empty POLICY_ARGS tripped `set -u` on bash 3.2 and the
        # EXIT trap turned the abort into exit 0 with no package written.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_nopolicy_") as temporary:
            output, env = self._bundle_fixture(Path(temporary), "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n")
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(Path(temporary) / "bundle"),
                                  "--version", "1.0", "--output", str(output)],
                                 capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("unbound variable", result.stderr)
            self.assertTrue((output / "YuzuAgent-1.0-macos-arm64.pkg").is_file())

    @macos_userland
    def test_bundle_lane_payload_carries_the_session_helper_launch_agent(self) -> None:
        # ADR-3003, macOS Update: the bundle lane delivers the helper inside the app and its LaunchAgent
        # beside the daemon's definition, and the plist names the bundle's helper, not the loose path.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_helper_pkg_") as temporary:
            root = Path(temporary)
            output, env = self._bundle_fixture(root, "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n")
            pkgbuild = root / "tools/pkgbuild"
            pkgbuild.write_text('#!/bin/sh\nset -eu\nroot=; last=\nwhile [ "$#" -gt 0 ]; do case "$1" in '
                                '--root) root="$2"; shift 2 ;; *) last="$1"; shift ;; esac; done\n'
                                '(cd "$root" && find . -print) > "$CAPTURED_PAYLOAD"\n'
                                'cp "$root/Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist" "$CAPTURED_PLIST"\n'
                                ': > "$last"\n')
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                  "--version", "1.0", "--output", str(output)],
                                 capture_output=True, text=True,
                                 env={**env, "CAPTURED_PAYLOAD": str(root / "payload.txt"),
                                      "CAPTURED_PLIST": str(root / "helper.plist")})
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = (root / "payload.txt").read_text()
            self.assertIn("./usr/local/lib/yuzu/.plugins.incoming/echo.dylib", payload)
            self.assertIn("./Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist", payload)
            # The helper itself travels inside the sealed archive, not as a loose payload entry.
            self.assertNotIn("./usr/local/bin", payload)
            definition = plistlib.loads((root / "helper.plist").read_bytes())
            self.assertEqual(definition["Label"], "com.yuzu.session-helper")
            self.assertEqual(definition["ProgramArguments"], [
                "/Library/Application Support/YuzuAgent/YuzuAgent.app/Contents/MacOS/yuzu-session-helper"])

    @macos_userland
    def test_bundle_lane_refuses_a_bundle_without_the_session_helper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_nohelper_") as temporary:
            root = Path(temporary)
            output, env = self._bundle_fixture(root, "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n")
            (root / "bundle/YuzuAgent.app/Contents/MacOS/yuzu-session-helper").unlink()
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                  "--version", "1.0", "--output", str(output)],
                                 capture_output=True, text=True, env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no executable yuzu-session-helper", result.stderr)

    @macos_userland
    def test_bundle_lane_verifies_the_helper_under_its_signing_identifier(self) -> None:
        # codesign is asked to check the helper against its own identifier; a bundle whose helper carries
        # another identifier fails the package build.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_helper_id_") as temporary:
            root = Path(temporary)
            output, env = self._bundle_fixture(root, "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n")
            (root / "tools/codesign").write_text(
                '#!/bin/sh\ncase "$*" in *-R=*) echo "$*" >> "$CODESIGN_LOG"; '
                'case "$*" in *\'identifier "com.yuzu.session-helper"\'*) exit "${HELPER_VERDICT:-0}" ;; esac; exit 9 ;; esac\nexit 0\n')
            for verdict, accepted in (("0", True), ("3", False)):
                log = root / f"codesign-{verdict}.log"
                result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                      "--version", "1.0", "--output", str(root / f"dist{verdict}")],
                                     capture_output=True, text=True,
                                     env={**env, "CODESIGN_LOG": str(log), "HELPER_VERDICT": verdict})
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertIn("yuzu-session-helper", log.read_text())

    @macos_userland
    def test_builder_fails_when_no_package_was_written(self) -> None:
        # A tool that exits 0 without producing the artifact, or a stale artifact from an
        # earlier run, must never be reported as a successful build.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_nopkg_") as temporary:
            output, env = self._bundle_fixture(Path(temporary), "#!/bin/sh\nexit 0\n")
            output.mkdir()
            (output / "YuzuAgent-1.0-macos-arm64.pkg").write_text("stale from an earlier run")
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(Path(temporary) / "bundle"),
                                  "--version", "1.0", "--output", str(output)],
                                 capture_output=True, text=True, env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("did not write", result.stderr)

    def test_builder_refuses_a_populated_output_before_touching_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            output = Path(temporary) / "published"
            output.mkdir()
            sentinel = output / "keep"
            sentinel.write_text("unchanged")
            args = type("Args", (), {
                "bin_dir": str(Path(temporary) / "missing-bin"),
                "profile": str(Path(temporary) / "missing-profile"),
                "output_dir": str(output),
                "bundle_id": "com.example.yuzu",
                "sign_identity": "unused",
                "version": "1.0",
                "final_plugin_sig_dir": None,
            })()
            with self.assertRaisesRegex(bundle.BundleError, "already exists and is populated"):
                bundle.build(args)
            self.assertEqual(sentinel.read_text(), "unchanged")

    def test_bundle_build_stages_and_signs_the_session_helper_before_the_app(self) -> None:
        # The helper ships in Contents/MacOS under its own identifier (the daemon's peer requirement names
        # it), signed before the app seals it as nested code.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_helper_") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            (bin_dir / "agents/core").mkdir(parents=True)
            (bin_dir / "agents/plugins/echo").mkdir(parents=True)
            for name in ("agents/core/yuzu-agent", "agents/core/libyuzu_agent_core.dylib",
                         "agents/core/yuzu-session-helper", "agents/plugins/echo/echo.dylib"):
                (bin_dir / name).write_bytes(name.encode())
            # The linker's executables under a restrictive umask: owner-only.
            for name in ("agents/core/yuzu-agent", "agents/core/yuzu-session-helper"):
                (bin_dir / name).chmod(0o700)
            profile = root / "profile.provisionprofile"
            profile.write_bytes(b"profile")
            signed: list[tuple[str, str | None]] = []
            checked: list[list[str]] = []

            def record_sign(path: Path, identity: str, *, entitlements=None, identifier=None) -> None:
                signed.append((path.name, identifier))

            def record_target(paths) -> None:
                checked.append([Path(path).name for path in paths])

            args = type("Args", (), {
                "bin_dir": str(bin_dir), "profile": str(profile), "output_dir": str(root / "out"),
                "bundle_id": "com.example.yuzu", "sign_identity": "unused", "version": "1.0",
                "final_plugin_sig_dir": None, "plugin_trust_bundle": None,
                "runtime_plugin_trust_bundle": None,
            })()
            with mock.patch.multiple(
                    bundle, parse_profile=mock.DEFAULT, validate_profile=mock.DEFAULT,
                    local_device_id=mock.DEFAULT, require_es_sdk=mock.DEFAULT,
                    require_matching_architectures=mock.DEFAULT, verify_code=mock.DEFAULT,
                    ensure_no_build_paths=mock.DEFAULT, relocate=mock.DEFAULT) as patched, \
                    mock.patch.object(bundle, "select_identity", return_value=("fp", "ID")), \
                    mock.patch.object(bundle, "profile_app_identity", return_value=("PFX", "id", "TEAM")), \
                    mock.patch.object(bundle, "copy_dependency_closure", return_value={}), \
                    mock.patch.object(bundle, "require_macos_deployment_target", side_effect=record_target), \
                    mock.patch.object(bundle, "sign", side_effect=record_sign):
                previous_umask = os.umask(0o077)  # a restrictive build host
                try:
                    result = bundle.build(args)
                finally:
                    os.umask(previous_umask)
            helper = result / "YuzuAgent.app/Contents/MacOS/yuzu-session-helper"
            self.assertEqual(helper.read_bytes(), b"agents/core/yuzu-session-helper")
            # Modes are explicit, not the build's umask: every directory 755, executables 755, the rest 644.
            # Windows has no POSIX mode bits, so the build host's modes can only be read back on a POSIX host.
            if os.name != "nt":
                for directory in (result, result / "YuzuAgent.app", result / "YuzuAgent.app/Contents",
                                  result / "YuzuAgent.app/Contents/MacOS", result / "plugins"):
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o755, directory)
                self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
                self.assertEqual((result / "YuzuAgent.app/Contents/MacOS/yuzu-agent").stat().st_mode & 0o777, 0o755)
                self.assertEqual((result / "YuzuAgent.app/Contents/Info.plist").stat().st_mode & 0o777, 0o644)
            self.assertLess(signed.index(("yuzu-session-helper", "com.yuzu.session-helper")),
                            signed.index(("YuzuAgent.app", None)))
            # The deployment target and the build-path scan both cover the helper.
            self.assertTrue(all("yuzu-session-helper" in names for names in checked))
            scanned = [path.name for path in patched["ensure_no_build_paths"].call_args.args[0]]
            self.assertIn("yuzu-session-helper", scanned)

    def test_check_deployment_target_with_no_file_exits_2(self) -> None:
        # meson's should_fail accepts any non-zero exit, so only this case tells "nothing named" (2) from
        # "a file failed" (1).
        result = run_harness([sys.executable, str(HELPER), "--check-deployment-target"],
                             text=True, capture_output=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("no binary named", result.stderr)
        missing = run_harness([sys.executable, str(HELPER), "--check-deployment-target", "/nonexistent/yuzu"],
                              text=True, capture_output=True)
        self.assertEqual(missing.returncode, 1, missing.stderr)

    def test_bundle_build_names_the_missing_helper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_no_helper_") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            (bin_dir / "agents/core").mkdir(parents=True)
            for name in ("yuzu-agent", "libyuzu_agent_core.dylib"):
                (bin_dir / "agents/core" / name).write_bytes(b"x")
            profile = root / "profile.provisionprofile"
            profile.write_bytes(b"profile")
            args = type("Args", (), {
                "bin_dir": str(bin_dir), "profile": str(profile), "output_dir": str(root / "out"),
                "bundle_id": "com.example.yuzu", "sign_identity": "unused", "version": "1.0",
                "final_plugin_sig_dir": None, "plugin_trust_bundle": None,
                "runtime_plugin_trust_bundle": None,
            })()
            with mock.patch.multiple(bundle, parse_profile=mock.DEFAULT, validate_profile=mock.DEFAULT,
                                     local_device_id=mock.DEFAULT, require_es_sdk=mock.DEFAULT), \
                    mock.patch.object(bundle, "select_identity", return_value=("fp", "ID")):
                with self.assertRaisesRegex(bundle.BundleError, "required yuzu-session-helper was not found"):
                    bundle.build(args)

    def test_otool_dependency_parser_excludes_an_id_by_load_command_type(self) -> None:
        output = (
            "libyuzu_agent_core.dylib:\n"
            "Load command 4\n"
            "          cmd LC_ID_DYLIB\n"
            "         name @rpath/libyuzu_agent_core.dylib (offset 24)\n"
            "Load command 12\n"
            "          cmd LC_LOAD_DYLIB\n"
            "         name /usr/lib/libSystem.B.dylib (offset 24)\n"
        )
        with mock.patch.object(bundle, "run", return_value=output):
            self.assertEqual(bundle.otool_dependencies(Path("libyuzu_agent_core.dylib")),
                             ["/usr/lib/libSystem.B.dylib"])

    def test_otool_dependency_parser_retains_all_real_dependency_kinds(self) -> None:
        output = (
            "yuzu-agent:\n"
            "Load command 14\n"
            "          cmd LC_LOAD_DYLIB\n"
            "         name @rpath/libyuzu_agent_core.dylib (offset 24)\n"
            "Load command 15\n"
            "          cmd LC_LOAD_WEAK_DYLIB\n"
            "         name @rpath/liboptional.dylib (offset 24)\n"
            "Load command 16\n"
            "          cmd LC_REEXPORT_DYLIB\n"
            "         name @rpath/libreexport.dylib (offset 24)\n"
            "Load command 17\n"
            "          cmd LC_LOAD_UPWARD_DYLIB\n"
            "         name @rpath/libupward.dylib (offset 24)\n"
            "Load command 18\n"
            "          cmd LC_LAZY_LOAD_DYLIB\n"
            "         name @rpath/liblazy.dylib (offset 24)\n"
        )
        with mock.patch.object(bundle, "run", return_value=output):
            self.assertEqual(bundle.otool_dependencies(Path("yuzu-agent")),
                             ["@rpath/libyuzu_agent_core.dylib", "@rpath/liboptional.dylib",
                              "@rpath/libreexport.dylib", "@rpath/libupward.dylib",
                              "@rpath/liblazy.dylib"])

    def test_bundle_plist_preserves_external_plugins_and_disables_ota(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            root = Path(temporary)
            destination = root / "output with spaces.plist"
            result = run_harness([sys.executable, str(PLIST_HELPER), "--source",
                                  str(ROOT / "deploy/packaging/macos/com.yuzu.agent.plist"), "--output",
                                  str(destination), "--bundle-executable", "/example/YuzuAgent.app/Contents/MacOS/yuzu-agent"],
                                 check=True, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            with destination.open("rb") as output:
                plist = plistlib.load(output)
            arguments = plist["ProgramArguments"]
            self.assertEqual(arguments[0], "/example/YuzuAgent.app/Contents/MacOS/yuzu-agent")
            self.assertIn("--plugin-dir", arguments)
            self.assertEqual(arguments[arguments.index("--plugin-dir") + 1], "/usr/local/lib/yuzu/plugins")
            self.assertIn("--no-auto-update", arguments)

    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_bundle_upgrade_preserves_hardened_plugin_policy_and_server_settings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            root = Path(temporary)
            previous, destination = root / "previous.plist", root / "new.plist"
            with previous.open("wb") as output:
                plistlib.dump({"ProgramArguments": ["/usr/local/bin/yuzu-agent", "--server",
                                                    "server.example:50051", "--plugin-trust-bundle",
                                                    "/etc/yuzu-agent/certs/plugins.pem",
                                                    "--plugin-require-signature", "--plugin-dir",
                                                    "/old/plugins"],
                                "EnvironmentVariables": {
                                    "YUZU_SERVER": "env-server.example:50051",
                                    "YUZU_TLS_SYSTEM_ROOTS": "1",
                                    "YUZU_PLUGIN_ALLOWLIST": "/etc/yuzu-agent/plugins.sha256",
                                    "YUZU_PLUGIN_TRUST_BUNDLE": "/etc/yuzu-agent/certs/env-plugins.pem",
                                    "YUZU_PLUGIN_REQUIRE_SIGNATURE": "1",
                                }}, output)
            run_harness([sys.executable, str(PLIST_HELPER), "--source",
                         str(ROOT / "deploy/packaging/macos/com.yuzu.agent.plist"), "--output",
                         str(destination), "--bundle-executable", "/bundle/yuzu-agent"], check=True)
            run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER), "--previous", str(previous),
                         "--destination", str(destination)], check=True)
            with destination.open("rb") as output:
                merged = plistlib.load(output)["ProgramArguments"]
            self.assertEqual(merged[0], "/bundle/yuzu-agent")
            self.assertIn("--no-auto-update", merged)
            self.assertIn("--plugin-require-signature", merged)
            self.assertEqual(merged[merged.index("--plugin-trust-bundle") + 1],
                             "/etc/yuzu-agent/certs/plugins.pem")
            self.assertEqual(merged[merged.index("--server") + 1], "server.example:50051")
            self.assertEqual(merged[merged.index("--plugin-dir") + 1],
                             "/usr/local/lib/yuzu/plugins")
            with destination.open("rb") as output:
                environment = plistlib.load(output)["EnvironmentVariables"]
            self.assertEqual(environment, {
                "YUZU_SERVER": "env-server.example:50051", "YUZU_TLS_SYSTEM_ROOTS": "1",
                "YUZU_PLUGIN_ALLOWLIST": "/etc/yuzu-agent/plugins.sha256",
                "YUZU_PLUGIN_TRUST_BUNDLE": "/etc/yuzu-agent/certs/env-plugins.pem",
                "YUZU_PLUGIN_REQUIRE_SIGNATURE": "1",
            })

            policy = root / "plugin-policy.json"
            policy.write_text(json.dumps({"runtime_plugin_trust_bundle": "/etc/yuzu-agent/certs/new.pem"}))
            policy_destination = root / "policy.plist"
            run_harness([sys.executable, str(PLIST_HELPER), "--source",
                         str(ROOT / "deploy/packaging/macos/com.yuzu.agent.plist"), "--output",
                         str(policy_destination), "--bundle-executable", "/bundle/yuzu-agent",
                         "--plugin-signing-policy", str(policy)], check=True)
            run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER), "--previous", str(previous),
                         "--destination", str(policy_destination)], check=True)
            with policy_destination.open("rb") as output:
                policy_plist = plistlib.load(output)
            self.assertEqual(policy_plist["EnvironmentVariables"], {
                "YUZU_SERVER": "env-server.example:50051", "YUZU_TLS_SYSTEM_ROOTS": "1",
                "YUZU_PLUGIN_ALLOWLIST": "/etc/yuzu-agent/plugins.sha256",
            })
            policy_arguments = policy_plist["ProgramArguments"]
            self.assertEqual(policy_arguments[policy_arguments.index("--plugin-trust-bundle") + 1],
                             "/etc/yuzu-agent/certs/new.pem")
            self.assertIn("--plugin-require-signature", policy_arguments)

    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_legacy_upgrade_retains_operator_disabled_ota(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            root = Path(temporary)
            previous, destination = root / "previous.plist", root / "new.plist"
            with previous.open("wb") as output:
                plistlib.dump({"ProgramArguments": ["/usr/local/bin/yuzu-agent", "--no-auto-update"]}, output)
            with destination.open("wb") as output:
                plistlib.dump({"ProgramArguments": ["/usr/local/bin/yuzu-agent"]}, output)
            run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER), "--previous", str(previous),
                         "--destination", str(destination)], check=True)
            with destination.open("rb") as output:
                self.assertIn("--no-auto-update", plistlib.load(output)["ProgramArguments"])
            with destination.open("wb") as output:
                plistlib.dump({"ProgramArguments": ["/usr/local/bin/yuzu-agent"]}, output)
            run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER), "--previous", str(previous),
                         "--destination", str(destination), "--force-no-auto-update"], check=True)
            with destination.open("rb") as output:
                self.assertEqual(plistlib.load(output)["ProgramArguments"], ["/usr/local/bin/yuzu-agent"])

    def test_final_plugin_sidecars_use_the_shared_agent_verifier(self) -> None:
        with mock.patch.object(bundle, "run", return_value="") as run:
            bundle.verify_final_plugin_sidecar(Path("/bundle/yuzu-agent"), Path("/plugins/echo.dylib"),
                                               Path("/trust/plugins.pem"))
        run.assert_called_once_with([str(Path("/bundle/yuzu-agent")), "--verify-plugin-signature",
                                     str(Path("/plugins/echo.dylib")), "--plugin-trust-bundle",
                                     str(Path("/trust/plugins.pem"))])

    @unittest.skipUnless(sys.platform == "darwin", "native macOS archive/plist integration")
    def test_packaging_refuses_a_stale_cms_sidecar_before_publishing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_macos_bundle_") as temporary:
            root = Path(temporary)
            app = root / "bundle/YuzuAgent.app"
            executable = app / "Contents/MacOS/yuzu-agent"
            executable.parent.mkdir(parents=True)
            executable.write_text("#!/bin/sh\nexit 42\n")
            executable.chmod(0o755)
            self._add_session_helper(executable.parent)
            with (app / "Contents/Info.plist").open("wb") as output:
                plistlib.dump({"CFBundleShortVersionString": "1.0"}, output)
            plugins = root / "bundle/plugins"
            plugins.mkdir()
            (plugins / "echo.dylib").write_bytes(b"stale-final-plugin-bytes")
            (plugins / "echo.dylib.sig").write_bytes(b"stale-sidecar")
            (plugins / "plugin-signing-policy.json").write_text(
                json.dumps({"runtime_plugin_trust_bundle": "/etc/yuzu-agent/certs/plugins.pem"}) + "\n")
            trust = root / "plugins.pem"
            trust.write_text("test trust material\n")
            tools = root / "tools"
            tools.mkdir()
            for name, body in {
                "codesign": "#!/bin/sh\nexit 0\n",
                "lipo": "#!/bin/sh\necho arm64\n",
                "pkgbuild": "#!/bin/sh\nexit 99\n",
                "productbuild": "#!/bin/sh\nexit 99\n",
            }.items():
                tool = tools / name
                tool.write_text(body)
                tool.chmod(0o755)
            environment = os.environ | {"PATH": f"{tools}:{os.environ['PATH']}"}
            output = root / "dist"
            result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bundle-dir", str(root / "bundle"),
                                  "--version", "1.0", "--output", str(output),
                                  "--plugin-trust-bundle", str(trust)],
                                 capture_output=True, text=True, env=environment)
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertFalse((output / "YuzuAgent-1.0-macos-arm64.pkg").exists())

    @unittest.skipIf(os.name == "nt", "POSIX Bash fixture")
    def test_builder_rejects_ambiguous_lanes_before_invoking_macos_tools(self) -> None:
        result = run_harness([PKG_SHELL, str(BUILD_PKG), "--bin-dir", "x", "--bundle-dir", "y",
                              "--version", "1.0"], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly one", result.stderr)

    # ── Governance uh-5: orphaned snapshots are collected, nothing else ────────
    @posix_shell
    def test_preinstall_collects_only_well_formed_orphan_snapshots(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index('for orphan in "$STATE_DIR"/install-recovery.*; do')
        loop = pre[start:pre.index("\ndone\n", start) + 6]
        self.assertLess(pre.index('if [[ -e "$RECOVERY_FILE" || -L "$RECOVERY_FILE" ]]; then'), start)
        self.assertLess(start, pre.index('RECOVERY="$(mktemp -d'))
        with tempfile.TemporaryDirectory(prefix="yuzu_test_orphans_") as temporary:
            root = Path(temporary)
            state = root / "state"
            for name in ("install-recovery.OLD/LaunchDaemons", "install-recovery.LOOSE_MODE", "quarantine/legacy-YuzuAgent.X"):
                (state / name).mkdir(parents=True)
            (state / "install-recovery.FILE").write_text("not a snapshot")
            (root / "elsewhere").mkdir()
            (root / "elsewhere/keep").write_text("kept")
            (state / "install-recovery.LINK").symlink_to(root / "elsewhere")
            result = self._installer_harness(root, "preinstall", ("require_recovery_directory",),
                                             loop + "echo DONE\n",
                                             modes={state / "install-recovery.OLD": 700,
                                                    state / "install-recovery.LINK": 700})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("DONE", result.stdout)
            self.assertFalse((state / "install-recovery.OLD").exists())
            for kept in ("install-recovery.LOOSE_MODE", "install-recovery.FILE", "quarantine/legacy-YuzuAgent.X"):
                self.assertTrue((state / kept).exists(), kept)
            self.assertTrue((state / "install-recovery.LINK").is_symlink())
            self.assertEqual((root / "elsewhere/keep").read_text(), "kept")

    # ── Governance sec-3: removal honours the recorded hash in every script ────
    @macos_userland
    def test_plugin_removal_keeps_an_operator_modified_listed_plugin(self) -> None:
        import hashlib
        for script in ("preinstall", "postinstall", "uninstall.sh"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_plugin_remove_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                plugins = lib / "plugins"
                plugins.mkdir(parents=True)
                manifest, hashes = lib / "package-files.list", lib / "package-files.sha256"

                def populate() -> None:
                    (plugins / "ours.dylib").write_bytes(b"package bytes")
                    (plugins / "ours.dylib.sig").write_bytes(b"sidecar")
                    (plugins / "theirs.dylib").write_bytes(b"operator rebuild")
                    (plugins / "third-party.dylib").write_bytes(b"never listed")

                populate()
                manifest.write_text("# package-version 1.0\nplugins/ours.dylib\nplugins/theirs.dylib\n")
                hashes.write_text(f"{hashlib.sha256(b'package bytes').hexdigest()}  plugins/ours.dylib\n"
                                  f"{hashlib.sha256(b'original package bytes').hexdigest()}  plugins/theirs.dylib\n")
                body = 'remove_managed_plugins "$MANIFEST" "$HASHES"\necho DONE\n'
                result = self._installer_harness(root, script, ("plugin_hash_matches", "remove_managed_plugins"), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DONE", result.stdout)
                self.assertFalse((plugins / "ours.dylib").exists())
                self.assertFalse((plugins / "ours.dylib.sig").exists())
                self.assertEqual((plugins / "theirs.dylib").read_bytes(), b"operator rebuild")
                self.assertIn("kept", result.stderr)
                self.assertIn("theirs.dylib", result.stderr)
                self.assertEqual((plugins / "third-party.dylib").read_bytes(), b"never listed")
                # A package that recorded no hashes owned its files by name.
                hashes.unlink()
                populate()
                result = self._installer_harness(root, script, ("plugin_hash_matches", "remove_managed_plugins"), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((plugins / "ours.dylib").exists())
                self.assertFalse((plugins / "theirs.dylib").exists())
                self.assertEqual((plugins / "third-party.dylib").read_bytes(), b"never listed")

    # ── Governance uh8-1: ownership is any package's record, not just the paired one ─
    @macos_userland
    def test_plugin_removal_accepts_any_package_hash_record(self) -> None:
        import hashlib
        def line(data: bytes, name: str) -> str:
            return f"{hashlib.sha256(data).hexdigest()}  plugins/{name}\n"
        for script in ("preinstall", "postinstall", "uninstall.sh"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_any_record_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                plugins = lib / "plugins"
                plugins.mkdir(parents=True)
                (plugins / "new.dylib").write_bytes(b"new package bytes")
                (plugins / "theirs.dylib").write_bytes(b"operator rebuild")
                (lib / "manifest").write_text("# package-version 2.0\nplugins/new.dylib\nplugins/theirs.dylib\n")
                (lib / "old.sha256").write_text(line(b"original", "theirs.dylib"))
                (lib / "new.sha256").write_text(line(b"new package bytes", "new.dylib") + line(b"new", "theirs.dylib"))
                body = ('remove_managed_plugins "$YUZU_LIB/manifest" "$YUZU_LIB/old.sha256" '
                        '"$YUZU_LIB/absent.sha256" "$YUZU_LIB/new.sha256"\necho DONE\n')
                result = self._installer_harness(root, script, ("plugin_hash_matches", "remove_managed_plugins"), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DONE", result.stdout)
                # Matched only by the second record: removed.
                self.assertFalse((plugins / "new.dylib").exists())
                # Matched by none: kept, with the warning.
                self.assertEqual((plugins / "theirs.dylib").read_bytes(), b"operator rebuild")
                self.assertIn("kept", result.stderr)
                # No record exists at all: removed by name.
                (plugins / "new.dylib").write_bytes(b"anything")
                body = ('remove_managed_plugins "$YUZU_LIB/manifest" "$YUZU_LIB/absent.sha256"\necho DONE\n')
                result = self._installer_harness(root, script, ("plugin_hash_matches", "remove_managed_plugins"), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((plugins / "new.dylib").exists())
                self.assertFalse((plugins / "theirs.dylib").exists())

    @macos_userland
    def test_recovery_in_the_manifest_hashes_window_removes_the_new_package_plugins(self) -> None:
        # uh8-1: promotion moved the new manifest but the new hashes had not yet
        # replaced the old ones. Recovery must still recognise the new package's
        # plugin, from the incoming record or from the snapshot's copy of it.
        import hashlib
        def line(data: bytes, name: str) -> str:
            return f"{hashlib.sha256(data).hexdigest()}  plugins/{name}\n"
        for script in ("postinstall", "preinstall"):
            for record in ("incoming", "snapshot copy"):
                with self.subTest(script=script, record=record), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_hash_window_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root, was_running=False)
                    lib = root / "ul/lib/yuzu"
                    (lib / "plugins/new.dylib").write_bytes(b"new package bytes")
                    (lib / "package-files.list").write_text("# package-version 2.0\nplugins/new.dylib\n")
                    (lib / "package-files.sha256").write_text(line(b"old", "old.dylib"))
                    new_record = line(b"new package bytes", "new.dylib")
                    if record == "incoming":
                        (lib / ".package-files.sha256.incoming").write_text(new_record)
                    else:
                        (recovery / "incoming-package-files.sha256").write_text(new_record)
                    result = self._restore(root, script, recovery)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    self.assertFalse((lib / "plugins/new.dylib").exists(), result.stderr)
                    self.assertNotIn("kept", result.stderr)

    @posix_shell
    def test_postinstall_keeps_the_new_hash_record_in_the_snapshot_before_promoting(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        copy = 'ditto "$INCOMING_HASHES" "$recovery/incoming-package-files.sha256"'
        self.assertIn(copy, post)
        self.assertLess(post.index(copy), post.index("printf 'promoting\\n' > \"$recovery/.phase.new\""))
        self.assertLess(post.index(copy), post.index('mv "$INCOMING_MANIFEST" "$MANIFEST"'))

    # ── Governance rd-2: a manifest left behind by a rollback is re-derived ────
    @macos_userland
    def test_stale_manifest_after_a_rollback_is_re_derived(self) -> None:
        import hashlib
        pkgutil = '''pkgutil() {
    case "$1" in
        --pkg-info) [[ -n "${RECEIPT_VERSION:-}" ]] || return 1
                    printf 'package-id: com.yuzu.agent\\nversion: %s\\nvolume: /\\n' "$RECEIPT_VERSION" ;;
        --files) printf '%s\\n' usr/local/lib/yuzu/plugins/a.dylib usr/local/lib/yuzu/plugins/c.dylib usr/local/bin/yuzu-agent ;;
    esac
}
'''
        stale = "# package-version 2.0\nplugins/a.dylib\nplugins/b.dylib\nplugins/n.dylib\n"
        for receipt, rederived in (("1.0", True), ("2.0", False), ("", False), ("header-less", False)):
            with self.subTest(receipt=receipt), tempfile.TemporaryDirectory(prefix="yuzu_test_stale_manifest_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                (lib / "plugins").mkdir(parents=True)
                manifest, hashes = lib / "package-files.list", lib / "package-files.sha256"
                written = stale.split("\n", 1)[1] if receipt == "header-less" else stale
                manifest.write_text(written)
                # The rollback overwrote a.dylib with the older release's bytes and left
                # N-only n.dylib as N shipped it; b.dylib is gone.
                (lib / "plugins/a.dylib").write_bytes(b"release O")
                (lib / "plugins/n.dylib").write_bytes(b"release N only")
                hash_text = "".join(f"{hashlib.sha256(data).hexdigest()}  plugins/{name}\n" for name, data in
                                    (("a.dylib", b"release N"), ("b.dylib", b"b"), ("n.dylib", b"release N only")))
                hashes.write_text(hash_text)
                version = "1.0" if receipt == "header-less" else receipt
                result = self._installer_harness(
                    root, "preinstall", ("receipt_plugin_entries", "discard_stale_manifest"),
                    "discard_stale_manifest\necho DONE\n", stubs=f"RECEIPT_VERSION={version}\n" + pkgutil)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DONE", result.stdout)
                if rederived:
                    self.assertEqual(manifest.read_text(), "plugins/a.dylib\nplugins/c.dylib\nplugins/n.dylib\n")
                    # uh8-4: the re-derived manifest and its hashes agree. Each listed,
                    # present plugin is recorded with the bytes now on disk; c.dylib is absent.
                    self.assertEqual(hashes.read_text(),
                                     f"{hashlib.sha256(b'release O').hexdigest()}  plugins/a.dylib\n"
                                     f"{hashlib.sha256(b'release N only').hexdigest()}  plugins/n.dylib\n")
                    self.assertIn("re-deriving plugin ownership", result.stderr)
                else:
                    self.assertEqual(manifest.read_text(), written)
                    self.assertEqual(hashes.read_text(), hash_text)
                for pattern in (".still-owned.*", ".rederived-manifest.*", ".rederived-hashes.*"):
                    self.assertEqual(list(lib.glob(pattern)), [], pattern)

    @macos_userland
    def test_stale_manifest_rederivation_interrupted_between_moves_converges(self) -> None:
        # uh8-4: the re-derived hashes move first. A stop before the manifest moves
        # leaves the stale, version-stamped manifest beside hashes that already
        # describe the bytes on disk; the next run re-derives again and ends in
        # the same agreeing pair.
        import hashlib
        pkgutil = ('pkgutil() { case "$1" in --pkg-info) printf \'version: 1.0\\n\' ;; '
                   '--files) printf \'%s\\n\' usr/local/lib/yuzu/plugins/a.dylib ;; esac; }\n')
        failing_second_mv = ('mv() { local n; n=$(cat "$YUZU_LIB/../mv.count" 2>/dev/null || echo 0); '
                             'echo $((n + 1)) > "$YUZU_LIB/../mv.count"; [[ "$n" != 1 ]] || return 1; command mv "$@"; }\n')
        with tempfile.TemporaryDirectory(prefix="yuzu_test_stale_interrupted_") as temporary:
            root = Path(temporary)
            lib = root / "ul/lib/yuzu"
            (lib / "plugins").mkdir(parents=True)
            manifest, hashes = lib / "package-files.list", lib / "package-files.sha256"
            manifest.write_text("# package-version 2.0\nplugins/a.dylib\nplugins/n.dylib\n")
            (lib / "plugins/a.dylib").write_bytes(b"release O")
            (lib / "plugins/n.dylib").write_bytes(b"release N only")
            hashes.write_text(f"{hashlib.sha256(b'release N').hexdigest()}  plugins/a.dylib\n"
                              f"{hashlib.sha256(b'release N only').hexdigest()}  plugins/n.dylib\n")
            names = ("receipt_plugin_entries", "discard_stale_manifest")
            first = self._installer_harness(root, "preinstall", names, "discard_stale_manifest\necho DONE\n",
                                            stubs=pkgutil + failing_second_mv)
            self.assertNotEqual(first.returncode, 0)
            self.assertNotIn("DONE", first.stdout)
            self.assertTrue(manifest.read_text().startswith("# package-version 2.0\n"))
            second = self._installer_harness(root, "preinstall", names, "discard_stale_manifest\necho DONE\n",
                                             stubs=pkgutil)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertIn("re-deriving plugin ownership", second.stderr)
            self.assertEqual(manifest.read_text(), "plugins/a.dylib\nplugins/n.dylib\n")
            self.assertEqual(hashes.read_text(), f"{hashlib.sha256(b'release O').hexdigest()}  plugins/a.dylib\n"
                                                 f"{hashlib.sha256(b'release N only').hexdigest()}  plugins/n.dylib\n")

    @macos_userland
    def test_stale_manifest_rederivation_failure_leaves_no_temporary_file(self) -> None:
        # If the Installer receipt cannot be adopted, the refusal must not leak
        # its .still-owned temp file into /usr/local/lib/yuzu (g8ch, S11).
        pkgutil = ('pkgutil() { [[ "$1" == --pkg-info ]] || return 1; '
                   "printf 'package-id: com.yuzu.agent\\nversion: 1.0\\n'; }\n")
        with tempfile.TemporaryDirectory(prefix="yuzu_test_stale_leak_") as temporary:
            root = Path(temporary)
            lib = root / "ul/lib/yuzu"
            (lib / "plugins").mkdir(parents=True)
            (lib / "package-files.list").write_text("# package-version 2.0\nplugins/a.dylib\n")
            (lib / "package-files.sha256").write_text("stale hashes\n")
            result = self._installer_harness(
                root, "preinstall", ("discard_stale_manifest",), "discard_stale_manifest\necho DONE\n",
                stubs=pkgutil + 'receipt_plugin_entries() { echo "ERROR: unsafe receipt" >&2; return 1; }\n')
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("DONE", result.stdout)
            self.assertIn("unsafe receipt", result.stderr)
            for pattern in (".still-owned.*", ".rederived-manifest.*", ".rederived-hashes.*"):
                self.assertEqual(list(lib.glob(pattern)), [], pattern)
            # Nothing was replaced: the stale pair stays for the next run to re-derive.
            self.assertEqual((lib / "package-files.list").read_text(), "# package-version 2.0\nplugins/a.dylib\n")
            self.assertEqual((lib / "package-files.sha256").read_text(), "stale hashes\n")

    @posix_shell
    def test_stale_manifest_rederivation_stops_when_a_plugin_cannot_be_hashed(self) -> None:
        # Governance uh8r3-2: a failed hash in either loop must not silently disown a
        # plugin (which later reads as a third-party collision). The run fails, the
        # stale pair stays for the next run, and no temporary is left behind.
        pkgutil = ('pkgutil() { [[ "$1" == --pkg-info ]] || return 1; '
                   "printf 'package-id: com.yuzu.agent\\nversion: 1.0\\n'; }\n")
        receipt = 'receipt_plugin_entries() { printf \'plugins/b.dylib\\n\' >> "$1"; }\n'
        digest = "a" * 64
        for failing_call, loop in ((1, "still-owned"), (2, "re-derived hashes")):
            with self.subTest(loop=loop), tempfile.TemporaryDirectory(prefix="yuzu_test_stale_hash_fail_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                (lib / "plugins").mkdir(parents=True)
                (lib / "plugins/a.dylib").write_text("a")
                (lib / "plugins/b.dylib").write_text("b")
                manifest = "# package-version 2.0\nplugins/a.dylib\n"
                hashes = f"{digest}  plugins/a.dylib\n"
                (lib / "package-files.list").write_text(manifest)
                (lib / "package-files.sha256").write_text(hashes)
                shasum = (f'shasum() {{ local n; n=$(cat "{root}/hash-calls" 2>/dev/null || echo 0); '
                          f'n=$((n + 1)); echo "$n" > "{root}/hash-calls"; '
                          f'[[ "$n" != {failing_call} ]] || return 1; echo "{digest}  $3"; }}\n')
                result = self._installer_harness(
                    root, "preinstall", ("discard_stale_manifest",), "discard_stale_manifest\necho DONE\n",
                    stubs=pkgutil + receipt + shasum)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("DONE", result.stdout)
                self.assertIn("cannot hash", result.stderr)
                # uh8r4-4: the message says what to do.
                self.assertIn("make it readable by root or remove it, then retry", result.stderr)
                self.assertEqual((lib / "package-files.list").read_text(), manifest)
                self.assertEqual((lib / "package-files.sha256").read_text(), hashes)
                for pattern in (".still-owned.*", ".rederived-manifest.*", ".rederived-hashes.*"):
                    self.assertEqual(list(lib.glob(pattern)), [], pattern)

    # ── Governance g8ch-B1 / g8ch-L2: bootout returns before the job is gone ────
    @posix_shell
    def test_stop_service_waits_for_launchd_to_unload_the_job(self) -> None:
        # Measured on macOS 15: bootout returns in ~8 ms, the job leaves ~1.3 s later.
        # A counter-driven launchd answers `print` for the first `loaded` calls.
        def launchd(root: Path, loaded: int) -> str:
            return f"""launchctl() {{
    echo "$*" >> "{root}/launchctl.log"
    [[ "$1" == print ]] || return 0
    local n; n=$(cat "{root}/prints" 2>/dev/null || echo 0); echo $((n + 1)) > "{root}/prints"
    [[ "$n" -lt {loaded} ]] || return 113
}}
"""
        for script in ("preinstall", "postinstall", "uninstall.sh"):
            for loaded, stops in ((0, True), (1, True), (4, True), (61, True), (1000, False)):
                with self.subTest(script=script, loaded=loaded), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_stop_") as temporary:
                    root = Path(temporary)
                    result = self._installer_harness(
                        root, script, ("stop_service",),
                        "if stop_service; then echo STOPPED; else echo STILL_LOADED; fi\n",
                        stubs=launchd(root, loaded))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), "STOPPED" if stops else "STILL_LOADED")
                    log = self._launchctl_log(root)
                    self.assertEqual(log.count("bootout system/com.yuzu.agent"), 1 if loaded else 0)
                    prints = int((root / "prints").read_text())
                    # One probe, then one poll per 0.5 s for at most 60 polls (30 s).
                    self.assertEqual(prints, min(loaded, 61) + 1 if stops else 62)
        with tempfile.TemporaryDirectory(prefix="yuzu_test_stop_refuse_") as temporary:
            root = Path(temporary)
            result = self._installer_harness(root, "postinstall", ("stop_service", "require_stopped"),
                                             "require_stopped\necho PROCEEDED\n", stubs=launchd(root, 1000))
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("PROCEEDED", result.stdout)
            self.assertIn("did not unload within 30 seconds", result.stderr)

    # ── PR #4482 review (FortitudeEtc 2026-10-15): recovery state ACLs ─────────
    # chmod 700 leaves an ACL in place. The installer never sets one on its state,
    # and a new entry can only inherit from its parent, so any entry (even a
    # read-only one) is refused, never stripped, and the evidence stays.
    @macos_userland
    def test_recovery_state_with_an_acl_is_refused_not_stripped(self) -> None:
        def has_acl(path: Path) -> bool:
            listing = run_harness(["/bin/ls", "-lde", str(path)], text=True, capture_output=True).stdout
            return any(line.strip()[:2].rstrip(":").isdigit() for line in listing.splitlines()[1:])
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_state_acl_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                state = root / "state"
                modes = self._recovery_modes(root, state=700)
                try:
                    # The state root: refused, the ACL left for inspection.
                    for acl in (False, True):
                        if acl:
                            run_harness(["/bin/chmod", "+a", "everyone allow list", str(state)], check=True)
                        result = self._installer_harness(
                            root, script, ("ensure_state_dir", "carries_acl"), "ensure_state_dir\necho READY\n",
                            modes=modes, stubs="require_trusted_directory() { :; }\n")
                        self.assertEqual("READY" in result.stdout, not acl, result.stderr)
                        if acl:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn("has an access control list, which the installer never sets", result.stderr)
                            self.assertIn("sudo chmod -N", result.stderr)
                            self.assertTrue(has_acl(state))
                    run_harness(["/bin/chmod", "-N", str(state)], check=True)
                    # The pending snapshot: refused, with the pointer and snapshot kept,
                    # never dropped as an interrupted cleanup.
                    run_harness(["/bin/chmod", "+a", "everyone allow list", str(recovery)], check=True)
                    if script == "preinstall":
                        names = ("require_recovery_directory", "read_recovery_path", "carries_acl")
                        body = 'pending="$(read_recovery_path)" || { echo "REFUSED"; exit 1; }\necho "PENDING=$pending"\n'
                    else:
                        names = ("recovery_path", "carries_acl")
                        body = 'pending="$(recovery_path)" || { echo "REFUSED"; exit 1; }\necho "PENDING=$pending"\n'
                    result = self._installer_harness(root, script, names, body, modes=modes)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("REFUSED", result.stdout)
                    self.assertNotIn("PENDING=", result.stdout)
                    self.assertIn("has an access control list", result.stderr)
                    self.assertNotIn("discarding", result.stderr)
                    self.assertTrue((root / "state/current-recovery").exists())
                    self.assertTrue(recovery.is_dir())
                    self.assertTrue(has_acl(recovery))
                    if script == "preinstall":
                        # A new snapshot is checked, not repaired, before anything is copied into it.
                        result = self._installer_harness(
                            root, script, ("require_recovery_directory", "carries_acl"),
                            f'require_recovery_directory "{recovery}" || {{ echo REFUSED; exit 1; }}\n', modes=modes)
                        self.assertIn("REFUSED", result.stdout)
                        self.assertIn("has an access control list", result.stderr)
                finally:
                    run_harness(["/bin/chmod", "-RN", str(root)], capture_output=True)

    @posix_shell
    def test_recovery_restart_requires_the_packages_own_definition_and_executable(self) -> None:
        # PR #4482 review (FortitudeEtc 2026-10-15): the restored definition is
        # started as root, so it must name one of the package's two executables, and
        # neither the definition nor that executable may be writable by another
        # account. Otherwise recovery restores but does not start, and completes.
        elsewhere = ('plist_buddy() { if [[ "$2" == *:0 ]]; then echo /opt/elsewhere/yuzu-agent; '
                     'else printf \'Array {\\n    %s\\n}\\n\' /opt/elsewhere/yuzu-agent; fi; }\n')
        for script in ("preinstall", "postinstall"):
            for case in ("package agent", "another program", "writable definition",
                         "executable owned by another account", "executable is a symlink"):
                with self.subTest(script=script, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_restart_definition_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    (root / "launchctl.state").write_text(RUNNING)
                    modes = self._recovery_modes(root)
                    owners, stubs = {}, ""
                    executable = root / "app/YuzuAgent.app/Contents/MacOS/yuzu-agent"
                    if case == "another program":
                        stubs = elsewhere
                    elif case == "writable definition":
                        modes[root / "LaunchDaemons/com.yuzu.agent.plist"] = 664
                    elif case == "executable owned by another account":
                        owners[executable] = 501
                    elif case == "executable is a symlink":
                        target = root / "elsewhere-agent"
                        target.write_text("not the package's")
                        snapshot_exe = recovery / "YuzuAgent.app/Contents/MacOS/yuzu-agent"
                        snapshot_exe.unlink()
                        snapshot_exe.symlink_to(target)
                    result = self._restore(root, script, recovery, modes=modes, owners=owners, stubs=stubs)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    started = "bootstrap system" in self._launchctl_log(root)
                    self.assertEqual(started, case == "package agent", result.stderr)
                    if case == "another program":
                        self.assertIn("does not run the package's agent", result.stderr)
                    elif case != "package agent":
                        self.assertIn("service definition or executable is not root-owned", result.stderr)

    @posix_shell
    def test_uninstall_refuses_when_the_agent_will_not_stop(self) -> None:
        # PR #4482 review (FortitudeEtc 2026-10-15): an agent still running after 30 s
        # keeps its server session, so nothing is removed, the recovery state
        # included, and the uninstall fails.
        source = (BUILD_PKG.parent / "uninstall.sh").read_text()
        start = source.index("\nstop_service || {\n") + 1
        block = source[start:source.index("\nclear_recovery_state\n", start) + len("\nclear_recovery_state\n")]
        never_unloads = 'launchctl() { echo "$*" >> "$STATE_DIR/../launchctl.log"; return 0; }\n'
        for stuck in (False, True):
            with self.subTest(stuck=stuck), tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_stuck_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "launchctl.state").write_text(RUNNING)
                result = self._installer_harness(root, "uninstall.sh", ("stop_service", "clear_recovery_state"),
                                                 block + "echo REMOVING\n",
                                                 stubs=never_unloads + "sync() { :; }\n" if stuck else "sync() { :; }\n")
                self.assertEqual(result.returncode == 0, not stuck, result.stderr)
                self.assertEqual("REMOVING" in result.stdout, not stuck)
                self.assertEqual((root / "state/current-recovery").exists(), stuck)
                self.assertEqual(recovery.exists(), stuck)
                if stuck:
                    self.assertIn("did not stop within 30 seconds; nothing was removed", result.stderr)
                    self.assertEqual(self._launchctl_log(root).count("print system/com.yuzu.agent"), 62)

    # ── PR #4482 review, second round (FortitudeEtc 2026-10-15): what is inside ──
    # The root daemon opens agent.db, its stores and its log by name and follows
    # symlinks, so a root-owned directory is not enough: every entry in the data
    # and log directories must be root's own plain file or directory.
    FIND_AS_ROOT = ('find() { local a=() prev="" x; for x in "$@"; do '
                    '[[ "$prev" == -user && "$x" == 0 ]] && x="$(id -u)"; a+=("$x"); prev="$x"; done; '
                    'command find "${a[@]}"; }\n')

    @posix_shell
    def test_operational_entries_must_be_root_owned_plain_files(self) -> None:
        cases = ["clean", "symlink", "group-writable file", "fifo", "hard link", "another account",
                 "legacy app contents skipped", "legacy app is a symlink", "symlink in the log directory"]
        if sys.platform == "darwin":
            cases.append("write ACL")
        for script in ("preinstall", "postinstall"):
            for case in cases:
                with self.subTest(script=script, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_operational_entries_") as temporary:
                    root = Path(temporary)
                    data, logs = root / "data", root / "logs"
                    for directory in (data, logs, data / "state"):
                        directory.mkdir(parents=True)
                        directory.chmod(0o755)
                    for path in (data / "agent.db", data / "state/kv_store.db", logs / "yuzu-agent.log"):
                        path.write_text("root's own")
                        path.chmod(0o644)
                    expected = None
                    stubs = self.FIND_AS_ROOT
                    if case == "symlink":
                        (data / "agent.db").unlink()
                        (data / "agent.db").symlink_to(root / "elsewhere")
                        expected = data / "agent.db"
                    elif case == "group-writable file":
                        (data / "state/kv_store.db").chmod(0o664)
                        expected = data / "state/kv_store.db"
                    elif case == "fifo":
                        os.mkfifo(data / "command_dedup.db")
                        expected = data / "command_dedup.db"
                    elif case == "hard link":
                        os.link(data / "agent.db", root / "outside")
                        expected = data / "agent.db"
                    elif case == "another account":
                        # Real ownership: a non-root test user owns every fixture file;
                        # a root test run (a container) gives this one to nobody.
                        stubs = ""
                        if os.geteuid() == 0:
                            os.chown(data / "agent.db", 65534, 65534)
                        expected = data / "agent.db"
                    elif case == "legacy app contents skipped":
                        (data / "YuzuAgent.app/Contents").mkdir(parents=True)
                        (data / "YuzuAgent.app/Contents/link").symlink_to(root / "elsewhere")
                    elif case == "legacy app is a symlink":
                        (data / "YuzuAgent.app").symlink_to(root, target_is_directory=True)
                        expected = data / "YuzuAgent.app"
                    elif case == "symlink in the log directory":
                        (logs / "yuzu-agent.log").unlink()
                        (logs / "yuzu-agent.log").symlink_to(root / "elsewhere")
                        expected = logs / "yuzu-agent.log"
                    elif case == "write ACL":
                        run_harness(["/bin/chmod", "+a", "everyone allow write", str(data / "agent.db")], check=True)
                        expected = data / "agent.db"
                    try:
                        result = self._installer_harness(
                            root, script, ("acl_grants_write", "reject_untrusted_operational_entries"),
                            "reject_untrusted_operational_entries\necho ACCEPTED\n", stubs=stubs)
                    finally:
                        if case == "write ACL":
                            run_harness(["/bin/chmod", "-N", str(data / "agent.db")], check=True)
                    self.assertEqual("ACCEPTED" in result.stdout, expected is None, result.stderr)
                    if expected is not None:
                        self.assertNotEqual(result.returncode, 0)
                        listed = [line.strip() for line in result.stderr.splitlines() if line.startswith("         /")]
                        self.assertTrue(any(line.startswith(str(expected)) for line in listed), result.stderr)
                        self.assertIn("Never chown -R", result.stderr)
                    # Nothing is changed or removed.
                    self.assertTrue((logs).is_dir())
                    self.assertTrue((data / "agent.db").exists() or (data / "agent.db").is_symlink())

    @posix_shell
    def test_operational_entries_are_checked_before_anything_changes(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        check = pre.index("\nreject_untrusted_operational_entries || exit 1\n")
        self.assertLess(pre.index("\nrequire_trusted_log_directory || exit 1\n"), check)
        self.assertLess(check, pre.index('secure_payload_parent "$APP_ROOT" 755'))
        self.assertLess(check, pre.index('RECOVERY="$(mktemp -d'))
        post = (BUILD_PKG.parent / "postinstall").read_text()
        check = post.index("\nreject_untrusted_operational_entries || exit 1\n")
        self.assertLess(post.index("\nensure_data_directory || exit 1\n"), check)
        self.assertLess(check, post.index("PROMOTION_ARMED=1\n"))

    @posix_shell
    def test_recovery_does_not_start_the_agent_over_an_untrusted_data_tree(self) -> None:
        # Recovery runs before an install's own data and log checks, so it applies
        # them itself before starting root code; it still restores and completes.
        for script in ("preinstall", "postinstall"):
            for case in ("trusted", "planted symlink", "data directory owned by another account"):
                with self.subTest(script=script, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_recover_data_tree_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    (root / "launchctl.state").write_text(RUNNING)
                    owners = {}
                    if case == "planted symlink":
                        (root / "data/agent.db").symlink_to(root / "elsewhere")
                    elif case == "data directory owned by another account":
                        owners[root / "data"] = 299
                    result = self._restore(root, script, recovery, owners=owners, stubs=self.FIND_AS_ROOT)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    started = "bootstrap system" in self._launchctl_log(root)
                    self.assertEqual(started, case == "trusted", result.stderr)
                    self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "previous definition")
                    if case != "trusted":
                        self.assertIn("data or log directory, or something in it", result.stderr)

    @macos_userland
    def test_restart_refuses_a_definition_or_executable_with_a_write_acl(self) -> None:
        # The ACL half of root_file_trusted (second review round: no test failed
        # when it was deleted).
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_root_file_acl_") as temporary:
                target = Path(temporary) / "file"
                target.write_text("x")
                target.chmod(0o644)
                body = f'if root_file_trusted "{target}"; then echo TRUSTED; else echo REFUSED; fi\n'
                names = ("acl_grants_write", "root_file_trusted")
                self.assertIn("TRUSTED", self._installer_harness(Path(temporary), script, names, body).stdout)
                run_harness(["/bin/chmod", "+a", "everyone allow write", str(target)], check=True)
                try:
                    self.assertIn("REFUSED", self._installer_harness(Path(temporary), script, names, body).stdout)
                finally:
                    run_harness(["/bin/chmod", "-N", str(target)], check=True)

    # ── Governance G8-S7: an access-control list is a write grant mode bits miss ─
    @macos_userland
    def test_acl_write_grants_are_refused_and_stripped(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_acl_") as temporary:
                root = Path(temporary)
                ul = root / "ul"
                levels = [ul, ul / "lib", ul / "lib/yuzu", ul / "bin"]
                for level in levels:
                    level.mkdir(parents=True, exist_ok=True)
                    level.chmod(0o755)
                try:
                    self._acl_cases(root, script, ul, levels)
                finally:
                    # A failed assertion must not leave a deny ACL that stops the
                    # temporary directory from being removed.
                    run_harness(["chmod", "-RN", str(ul)], capture_output=True)
        # Hardening strips an ACL from promoted code (chmod go-w alone leaves it).
        with tempfile.TemporaryDirectory(prefix="yuzu_test_acl_harden_") as temporary:
            root = Path(temporary)
            plugins = root / "ul/lib/yuzu/plugins"
            plugins.mkdir(parents=True)
            (plugins / "x.dylib").write_text("plugin")
            (plugins / "x.dylib.sig").write_text("sidecar")
            for name in ("x.dylib", "x.dylib.sig"):
                run_harness(["chmod", "+a", "everyone allow write,append", str(plugins / name)], check=True)
            (root / "ul/lib/yuzu/package-files.list").write_text("plugins/x.dylib\n")
            result = self._installer_harness(root, "postinstall",
                                             ("plugin_hash_matches", "harden_managed_plugins"),
                                             'harden_managed_plugins "$MANIFEST"\necho HARDENED\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("HARDENED", result.stdout)
            for name in ("x.dylib", "x.dylib.sig"):
                listing = run_harness(["/bin/ls", "-le", str(plugins / name)], capture_output=True, text=True).stdout
                self.assertNotRegex(listing, r"(?m)^ *\d+: ", name)


    def _acl_cases(self, root: Path, script: str, ul: Path, levels: list) -> None:
        def chain(lane: str) -> str:
            result = self._installer_harness(
                root, script, ("acl_grants_write", "code_directory_chain_trusted"),
                f"if code_directory_chain_trusted {lane}; then echo TRUSTED; else echo REFUSED; fi\n",
                real_modes=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

        self.assertEqual((chain("bundle"), chain("loose")), ("TRUSTED", "TRUSTED"))
        for level in levels:
            in_both = level != ul / "bin"
            run_harness(["chmod", "+a", "everyone allow add_file,add_subdirectory", str(level)], check=True)
            self.assertEqual((chain("bundle"), chain("loose")),
                             ("REFUSED" if in_both else "TRUSTED", "REFUSED"), f"allow ACL on {level}")
            run_harness(["chmod", "-N", str(level)], check=True)
            # Deny entries name write permissions too; only an allow is a grant.
            run_harness(["chmod", "+a", "everyone deny add_file,add_subdirectory,delete_child,writeattr",
                         str(level)], check=True)
            self.assertEqual((chain("bundle"), chain("loose")), ("TRUSTED", "TRUSTED"),
                             f"deny-only ACL on {level}")
            run_harness(["chmod", "-N", str(level)], check=True)

        # Entries: a /usr/local/bin entry the (stubbed) owner and mode checks
        # pass, the plugin directory itself (find's -mindepth 1 never lists it)
        # and a plugin file, each flagged only by its ACL.
        plugins = ul / "lib/yuzu/plugins"
        plugins.mkdir()
        agent = ul / "bin/yuzu-agent"
        agent.write_text("agent")
        agent.chmod(0o755)
        plugin = plugins / "acl.dylib"
        plugin.write_text("plugin")
        plugin.chmod(0o644)
        run_harness(["chmod", "+a", "everyone allow write,append", str(agent)], check=True)
        run_harness(["chmod", "+a", "everyone allow write", str(plugin)], check=True)
        run_harness(["chmod", "+a", "everyone allow add_file", str(plugins)], check=True)
        result = self._installer_harness(root, script, ("acl_grants_write", "reject_untrusted_code_entries"),
                                         "reject_untrusted_code_entries\necho ACCEPTED\n", real_modes=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("ACCEPTED", result.stdout)
        listed = {line.strip() for line in result.stderr.splitlines() if line.startswith("         /")}
        acl = " (access control list grants write)"
        self.assertIn(str(agent), listed)
        self.assertIn(str(plugins) + acl, listed)
        self.assertIn(str(plugin) + acl, listed)
        self.assertNotIn(str(plugins / "missing") + acl, listed)

    # ── Governance rd-r2-1: an interrupted O→N install leaves a prepared snapshot ──
    @posix_shell
    def test_prepared_snapshot_restores_missing_live_files_before_it_is_discarded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_prepared_restore_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="prepared", loose=True)
            (recovery / "yuzu/plugins").mkdir(parents=True)
            (recovery / "yuzu/plugins/a.dylib").write_text("snapshot a")
            (recovery / "yuzu/plugins/b.dylib").write_text("snapshot b")
            (recovery / "package-files.list").write_text("plugins/a.dylib\nplugins/b.dylib\n")
            # Installer removed the old receipt's live files; only b.dylib and a newer
            # plist remain. Nothing may be overwritten.
            (root / "LaunchDaemons/com.yuzu.agent.plist").write_text("live definition")
            (root / "ul/lib/yuzu/plugins/b.dylib").write_text("live b")
            result = self._run_recovery_block(root, stub_recovery=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PROCEEDED", result.stdout)
            self.assertEqual((root / "ul/bin/yuzu-agent").read_text(), "previous loose agent")
            self.assertEqual((root / "ul/lib/yuzu/plugins/a.dylib").read_text(), "snapshot a")
            self.assertEqual((root / "ul/lib/yuzu/plugins/b.dylib").read_text(), "live b")
            self.assertEqual((root / "LaunchDaemons/com.yuzu.agent.plist").read_text(), "live definition")
            self.assertEqual((root / "ul/lib/yuzu/package-files.list").read_text(), "plugins/a.dylib\nplugins/b.dylib\n")
            self.assertFalse((root / "state/current-recovery").exists())
            self.assertFalse(recovery.exists())
            # A prepared snapshot is never a reason to touch launchd.
            self.assertEqual(self._launchctl_log(root), "")

    # ── Governance rd-r2-3: configuration directories are checked before the payload ──
    def _configuration_check(self) -> str:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index("for configuration_dir in /private/etc/yuzu-agent")
        return pre[start:pre.index("done\n", start) + len("done\n")]

    @macos_userland
    def test_preinstall_refuses_untrusted_configuration_directories_before_the_payload(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        check = self._configuration_check()
        self.assertLess(pre.index(check), pre.index('secure_payload_parent "$APP_ROOT" 755\n'))
        self.assertLess(pre.index(check), pre.index('\nRECOVERY="$(mktemp'))
        for case, mode, owner, accepted in (("absent", None, 0, True), ("root 755", 0o755, 0, True),
                                            ("group-writable", 0o775, 0, False),
                                            ("another owner", 0o755, 501, False)):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="yuzu_test_config_dir_") as temporary:
                root = Path(temporary)
                etc = root / "etc"
                etc.mkdir()
                etc.chmod(0o755)
                config = etc / "yuzu-agent"
                owners = {}
                if mode is not None:
                    (config / "certs").mkdir(parents=True)
                    for path in (config, config / "certs"):
                        path.chmod(0o755)
                    (config / "certs").chmod(mode)
                    owners = {config / "certs": owner}
                body = check.replace("/private/etc", str(etc)) + "echo ACCEPTED\n"
                result = self._installer_harness(root, "preinstall", ("require_trusted_directory",), body,
                                                 owners=owners, real_modes=True)
                self.assertEqual("ACCEPTED" in result.stdout, accepted, result.stderr)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if not accepted:
                    self.assertIn(str(config / "certs"), result.stderr)

    # ── Governance hp-1 / sre-2 / hp-2: the postinstall start decision ─────────
    def _write_plist(self, path: Path, arguments: list[str] | None = None, environment: dict | None = None) -> None:
        plist = plistlib.loads((BUILD_PKG.parent / "com.yuzu.agent.plist").read_bytes())
        plist["ProgramArguments"] = plist["ProgramArguments"] + (arguments or [])
        if environment:
            plist["EnvironmentVariables"] = environment
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(plistlib.dumps(plist))

    @macos_userland
    def test_service_definition_configured_requires_a_trust_anchor(self) -> None:
        cases = (([], None, False, False), (["--server", "s:50051"], {"YUZU_SERVER": "s:50051"}, False, False),
                 (["--ca-cert", "/etc/ca.pem"], None, False, True), (["--ca-cert=/etc/ca.pem"], None, False, True),
                 (["--tls-system-roots"], None, False, True), (["--no-tls"], None, False, True),
                 ([], {"YUZU_CA_CERT": "/etc/ca.pem"}, False, True), ([], {"YUZU_TLS_SYSTEM_ROOTS": "1"}, False, True),
                 # As the agent reads them (xp-18): env_truthy, and a non-empty CA path.
                 ([], {"YUZU_TLS_SYSTEM_ROOTS": "TRUE"}, False, True), ([], {"YUZU_TLS_SYSTEM_ROOTS": "on"}, False, True),
                 ([], {"YUZU_TLS_SYSTEM_ROOTS": "0"}, False, False), ([], {"YUZU_TLS_SYSTEM_ROOTS": "false"}, False, False),
                 ([], {"YUZU_CA_CERT": ""}, False, False), ([], {"YUZU_CA_CERT": "  "}, False, False),
                 ([], None, True, True))
        for arguments, environment, default_ca, configured in cases:
            with self.subTest(arguments=arguments, environment=environment, default_ca=default_ca), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_configured_") as temporary:
                root = Path(temporary)
                self._write_plist(root / "LaunchDaemons/com.yuzu.agent.plist", arguments, environment)
                if default_ca:
                    (root / "etc").mkdir()
                    (root / "etc/default-ca.pem").write_text("ca")
                result = self._installer_harness(
                    root, "postinstall", ("service_definition_configured",),
                    'if service_definition_configured "$PLIST"; then echo CONFIGURED; else echo UNCONFIGURED; fi\n',
                    plist="real")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "CONFIGURED" if configured else "UNCONFIGURED")

    @posix_shell
    def test_service_state_probes_read_launchd_exactly(self) -> None:
        # "Was running" = the same pid across two observations (xp-17): an agent
        # launchd keeps restarting is momentarily running with a new pid each time.
        for states, running in (((RUNNING, RUNNING), True),
                                (("state = running\n\tpid = 7\n", "state = running\n\tpid = 7\n"), True),
                                ((RUNNING, "state = running\npid = 4343\n"), False),
                                ((RUNNING, "state = spawn scheduled\n"), False),
                                (("state = running\n", "state = running\n"), False),
                                (("state = not running\n",), False), (("state = waiting\n",), False), ((None,), False)):
            with self.subTest(states=states), tempfile.TemporaryDirectory(prefix="yuzu_test_running_") as temporary:
                root = Path(temporary)
                for index, state in enumerate(states):
                    if state is not None:
                        (root / f"launchctl.state.{index}").write_text(state)
                sequence = f'''launchctl() {{
    local n; n=$(cat "{root}/launchctl.calls" 2>/dev/null || echo 0); echo $((n + 1)) > "{root}/launchctl.calls"
    [[ -f "{root}/launchctl.state.$n" ]] || return 113; cat "{root}/launchctl.state.$n"
}}
'''
                result = self._installer_harness(root, "postinstall", ("service_pid", "service_running_stably"),
                                                 sequence + "if service_running_stably; then echo RUNNING; else echo STOPPED; fi\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "RUNNING" if running else "STOPPED")
        for overrides, disabled in (('\t"com.yuzu.agent" => disabled\n', True), ('\t"com.yuzu.agent" => true\n', True),
                                    ('\t"com.yuzu.agent" => enabled\n', False), ('\t"com.yuzu.agent" => false\n', False),
                                    ('\t"com.yuzu.agentx" => disabled\n', False), ("", False)):
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory(prefix="yuzu_test_disabled_") as temporary:
                root = Path(temporary)
                (root / "launchctl.disabled").write_text("disabled services = {\n" + overrides + "}\n")
                result = self._installer_harness(root, "postinstall", ("service_disabled",),
                                                 "if service_disabled; then echo DISABLED; else echo ENABLED; fi\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "DISABLED" if disabled else "ENABLED")

    @macos_userland
    def test_install_starts_only_what_it_should(self) -> None:
        # The real start-decision block. A fresh install of the stock package must not
        # be rolled back for an agent that exits until it is configured (hp-1); an
        # administrator-disabled service is respected (sre-2); a previously running
        # service is health-gated (a failure exits, and the EXIT trap restores).
        post = (BUILD_PKG.parent / "postinstall").read_text()
        block = post[post.index("# Start decision."):post.index("# The previous development bundle lived below")]
        cases = {
            "running before, healthy": (True, RUNNING, "", ["--no-tls"], True, "installed and started", True),
            "running before, unhealthy": (True, "state = not running\n", "", ["--no-tls"], True, None, False),
            # g8ch-M1: the merge fell back to the unconfigured default; never health-gated.
            "running before, settings lost": (True, RUNNING, "", [], False,
                                              "NOT started: the previous service definition could not be read", True),
            # g8ch-i5: enabled to restart, then the administrator's override is put back.
            "running and disabled": (True, RUNNING, '"com.yuzu.agent" => disabled', ["--no-tls"], True,
                                     "installed and started", True),
            "disabled by administrator": (False, RUNNING, '"com.yuzu.agent" => disabled', ["--ca-cert", "/c"], False,
                                          "disabled by an administrator", True),
            "configured, healthy": (False, RUNNING, "", ["--ca-cert", "/c"], True, "installed and started", True),
            "configured, unhealthy": (False, "state = not running\n", "", ["--no-tls"], True,
                                      "did not stay running", True),
            "fresh, unconfigured": (False, "state = not running\n", "", [], False,
                                    "not started: no server trust anchor", True),
            # con8-2: the merge reported an unreadable definition; even a trust anchor
            # the default definition finds (here --no-tls stands in for default-ca.pem)
            # must not health-gate and start it against the default server.
            "running before, definition lost but configured": (True, RUNNING, "", ["--no-tls"], False,
                                                              "NOT started: the previous service definition could not be read",
                                                              True),
        }
        for name, (was_running, state, disabled, arguments, bootstraps, outcome, succeeds) in cases.items():
            lost = 1 if "definition lost" in name else 0
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_start_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, was_running=was_running)
                self._write_plist(root / "LaunchDaemons/com.yuzu.agent.plist", arguments)
                (root / "launchctl.state").write_text(state)
                (root / "launchctl.disabled").write_text("disabled services = {\n\t" + disabled + "\n}\n")
                result = self._installer_harness(
                    root, "postinstall", ("require_started", "service_disabled", "service_definition_configured"),
                    f'recovery="{recovery}"\nprior_definition_lost={lost}\n' + block + 'echo "OUTCOME=$outcome"\n',
                    plist="real")
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                log = self._launchctl_log(root)
                self.assertEqual("bootstrap system" in log, bootstraps, log)
                self.assertEqual("enable system/com.yuzu.agent" in log, was_running and bootstraps, log)
                if was_running and bootstraps:
                    self.assertLess(log.index("enable system/com.yuzu.agent"), log.index("bootstrap system"))
                if was_running and disabled and succeeds:
                    self.assertIn("\ndisable system/com.yuzu.agent", log)
                    self.assertLess(log.index("bootstrap system"), log.index("\ndisable system/com.yuzu.agent"))
                else:
                    self.assertNotIn("\ndisable system/com.yuzu.agent", log)
                if outcome is None:
                    self.assertNotIn("OUTCOME=", result.stdout)
                else:
                    self.assertIn(outcome, result.stdout)

    # ── Governance pd-1: retained signature enforcement vs unsigned plugins ────
    @macos_userland
    def test_unsigned_plugins_are_refused_when_signatures_will_be_required(self) -> None:
        # CLI11's reading (g8b-3): a bare flag is on; =VALUE and the env var are off
        # for 0/false/off/no/empty, on otherwise; the command line overrides the env.
        cases = (([], None, False, True), (["--plugin-require-signature"], None, False, False),
                 (["--plugin-require-signature"], None, True, True),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "1"}, False, False),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "TRUE"}, False, False),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "0"}, False, True),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "Off"}, False, True),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": ""}, False, True),
                 (["--plugin-require-signature=false"], None, False, True),
                 (["--plugin-require-signature=yes"], None, False, False),
                 (["--plugin-require-signature=false"], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "1"}, False, True),
                 (["--plugin-require-signature=false", "--plugin-require-signature"], None, False, False),
                 ([], {"YUZU_PLUGIN_TRUST_BUNDLE": "/t.pem"}, False, True))
        for arguments, environment, signed, accepted in cases:
            with self.subTest(arguments=arguments, environment=environment, signed=signed), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_unsigned_") as temporary:
                root = Path(temporary)
                self._write_plist(root / "LaunchDaemons/.com.yuzu.agent.incoming.plist", arguments, environment)
                incoming = root / "ul/lib/yuzu/.plugins.incoming"
                incoming.mkdir(parents=True)
                (incoming / "echo.dylib").write_bytes(b"plugin")
                if signed:
                    (incoming / "echo.dylib.sig").write_bytes(b"sidecar")
                result = self._installer_harness(
                    root, "postinstall",
                    ("cli11_flag_value_enabled", "plugin_signatures_required_by",
                     "service_definition_requires_plugin_signatures", "reject_unsigned_plugins_under_enforcement"),
                    "reject_unsigned_plugins_under_enforcement\necho ACCEPTED\n", plist="real")
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("ACCEPTED" in result.stdout, accepted)
                if not accepted:
                    self.assertIn("echo.dylib has no signature", result.stderr)

    # ── Governance er-2: every operator YUZU_* setting survives an upgrade ─────
    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_plist_merge_retains_every_operator_yuzu_setting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plist_env_") as temporary:
            root = Path(temporary)
            previous, destination = root / "previous.plist", root / "new.plist"
            operator = {
                "YUZU_UPDATE_TRUST_BUNDLE": "/etc/yuzu-agent/certs/update.pem",
                "YUZU_UPDATE_REQUIRE_SIGNATURE": "1",
                "YUZU_AGENT_INVENTORY_DISABLE": "1",
                "YUZU_AGENT_LICENSE_SCAN_USER_REF": "omit",
                "HTTPS_PROXY": "http://proxy.example:3128",
            }
            previous.write_bytes(plistlib.dumps({
                "ProgramArguments": ["/usr/local/bin/yuzu-agent", "--server", "s:50051"],
                "EnvironmentVariables": {**operator, "DYLD_INSERT_LIBRARIES": "/tmp/inject.dylib",
                                         "YUZU_DATA_DIR": "/tmp/elsewhere"}}))
            self._write_plist(destination)
            result = run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER),
                                  "--previous", str(previous), "--destination", str(destination)],
                                 text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            merged = plistlib.loads(destination.read_bytes())
            self.assertEqual(merged["EnvironmentVariables"], operator)
            self.assertIn("not retaining DYLD_INSERT_LIBRARIES", result.stderr)
            self.assertIn("not retaining YUZU_DATA_DIR", result.stderr)
            self.assertEqual(merged["ProgramArguments"][-2:], ["--server", "s:50051"])

    # ── The session helper: its LaunchAgent, the daemon's Mach service, the installers ──
    @staticmethod
    def _rules_constant(name: str) -> str:
        header = (ROOT / "agents/core/src/session_bridge_mac_rules.hpp").read_text()
        match = re.search(r"\b" + name + r'\s*=\s*"([^"]+)"', header)
        assert match, name
        return match.group(1)

    def test_the_helper_embeds_an_info_plist_that_keeps_it_out_of_the_dock(self) -> None:
        # ADR-3003, macOS Update: the helper is a plain Mach-O with an embedded Info.plist, not an .app.
        # LSUIElement keeps it out of the Dock and the menu bar; the identifier is the code-signing
        # identifier the daemon's peer requirement names.
        plist = plistlib.loads((ROOT / "agents/core/src/session_helper_mac.plist").read_bytes())
        self.assertIs(plist["LSUIElement"], True)
        self.assertEqual(plist["CFBundleIdentifier"], self._rules_constant("kMacHelperSigningId"))
        meson = (ROOT / "agents/core/meson.build").read_text()
        self.assertIn("src' / 'session_helper_mac.plist'", meson)
        self.assertIn("-sectcreate,__TEXT,__info_plist,", meson)

    def test_session_helper_launch_agent_is_loaded_and_never_started_by_launchd(self) -> None:
        # The agent starts the job itself (`launchctl kickstart -k`), so the plist
        # carries no RunAtLoad, KeepAlive, MachServices, WatchPaths, QueueDirectories,
        # StartInterval or Sockets: the key set is exact, and any addition fails here.
        plist = plistlib.loads((BUILD_PKG.parent / "com.yuzu.session-helper.plist").read_bytes())
        self.assertEqual(plist, {"Label": "com.yuzu.session-helper",
                                 "ProgramArguments": ["/usr/local/bin/yuzu-session-helper"],
                                 "LimitLoadToSessionType": "Aqua",
                                 # Step 0: a replacing kickstart waits 10.03 s under launchd's
                                 # default interval and 1.04 s under 1, and the agent's connect
                                 # wait (kMacConnectBound) is sized for the second figure.
                                 "ThrottleInterval": 1})
        # The label, the helper path and the plist path are the ones the agent's rules header names.
        self.assertEqual(plist["Label"], self._rules_constant("kMacHelperLabel"))
        self.assertEqual(self._rules_constant("kMacHelperPlist"), "/Library/LaunchAgents/com.yuzu.session-helper.plist")
        self.assertEqual(plist["Label"], self._rules_constant("kMacHelperSigningId"))

    def test_the_daemon_plist_declares_the_session_bridge_mach_service(self) -> None:
        # Without MachServices launchd gives the daemon no name to listen on, and every
        # helper's connection is refused.
        plist = plistlib.loads((BUILD_PKG.parent / "com.yuzu.agent.plist").read_bytes())
        self.assertEqual(plist["MachServices"], {self._rules_constant("kMacBridgeService"): True})

    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_plist_merge_keeps_the_mach_service_of_the_packaged_definition(self) -> None:
        # The merge starts from the packaged definition and carries the operator's
        # arguments over it, so the Mach service survives a definition the operator edited.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_plist_mach_") as temporary:
            root = Path(temporary)
            previous, destination = root / "previous.plist", root / "new.plist"
            previous.write_bytes(plistlib.dumps({
                "ProgramArguments": ["/usr/local/bin/yuzu-agent", "--server", "s:50051"]}))
            self._write_plist(destination)
            result = run_harness(["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER),
                                  "--previous", str(previous), "--destination", str(destination)],
                                 text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(plistlib.loads(destination.read_bytes())["MachServices"],
                             {self._rules_constant("kMacBridgeService"): True})

    def test_postinstall_verifies_the_helper_before_the_service_is_touched(self) -> None:
        # The recorded hash of the helper is checked with the agent's, before the
        # active service is stopped; a swapped helper never reaches promotion.
        post = (BUILD_PKG.parent / "postinstall").read_text()
        self.assertLess(post.index("verify_incoming_loose_code || exit 1"), post.index("\nrequire_stopped\n"))
        self.assertLess(post.index('mv "$LOOSE_BIN/.yuzu-session-helper.incoming"'),
                        post.index('mv "$INCOMING_PLIST" "$PLIST"'))

    @posix_shell
    def test_uninstall_boots_the_job_out_of_every_gui_session_it_finds(self) -> None:
        # One bootout per uid that owns a loginwindow process: a local account and a
        # directory account alike; uid 0 and any other program are left out.
        loginwindow = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"
        ps = ("ps() { printf '%s\\n' "
              f"'  501 {loginwindow}' '    0 {loginwindow}' ' 1234 {loginwindow}' "
              "'  502 /usr/bin/not-a-loginwindow-process' '  503 /usr/sbin/cron'; }\n")
        with tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_boot_") as temporary:
            root = Path(temporary)
            result = self._installer_harness(root, "uninstall.sh", ("boot_out_session_helpers",),
                                             "HELPER_LABEL=com.yuzu.session-helper\nboot_out_session_helpers\necho DONE\n",
                                             stubs=ps)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("DONE", result.stdout)
            self.assertEqual(self._launchctl_log(root).splitlines(),
                             ["bootout gui/501/com.yuzu.session-helper", "bootout gui/1234/com.yuzu.session-helper"])
        uninstall = (BUILD_PKG.parent / "uninstall.sh").read_text()
        self.assertIn(f'HELPER_LABEL="{self._rules_constant("kMacHelperLabel")}"', uninstall)
        # The jobs are booted out after the agent has stopped and before their files go.
        self.assertLess(uninstall.index("\nstop_service || {\n"), uninstall.index("\nboot_out_session_helpers\n"))
        self.assertLess(uninstall.index("\nboot_out_session_helpers\n"), uninstall.index('"$LOOSE_BIN/yuzu-session-helper"'))

    @posix_shell
    def test_uninstall_removes_the_session_helper_and_its_launch_agent(self) -> None:
        uninstall = (BUILD_PKG.parent / "uninstall.sh").read_text()
        start = uninstall.index('rm -f "$LOOSE_BIN/yuzu-agent"')
        block = uninstall[start:uninstall.index('\n[[ "$RECEIPT_PRESENT"', start)]
        with tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_helper_") as temporary:
            root = Path(temporary)
            (root / "ul/bin").mkdir(parents=True)
            (root / "ul/lib/yuzu").mkdir(parents=True)
            (root / "LaunchAgents").mkdir()
            (root / "LaunchDaemons").mkdir()
            kept = root / "LaunchAgents/com.example.other.plist"
            kept.write_text("another vendor's agent")
            files = [root / "ul/bin/yuzu-session-helper", root / "ul/bin/.yuzu-session-helper.incoming",
                     root / "LaunchAgents/com.yuzu.session-helper.plist",
                     root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist"]
            for path in files:
                path.write_text("x")
            result = self._installer_harness(
                root, "uninstall.sh", (), block.replace("/Library/LaunchDaemons", str(root / "LaunchDaemons"))
                + "\necho DONE\n", stubs='HELPER_LABEL=com.yuzu.session-helper\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([path.exists() for path in files], [False] * 4)
            self.assertTrue(kept.exists())

    # ── Governance ch-3: one transition at a time; uninstall clears recovery ───
    def test_installer_scripts_take_the_transition_lock_first(self) -> None:
        guard = ('if [[ "${YUZU_PKG_TRANSITION_LOCKED:-}" != 1 ]]; then\n')
        # uh8-6: the lock is held on this shell's own descriptor; the wrapper form
        # is only the fallback for a lockf without the descriptor form.
        descriptor = '    exec 9>>"$TRANSITION_LOCK"\n    lock_status=0\n    /usr/bin/lockf -s -t 120 9 2>/dev/null || lock_status=$?\n'
        execute = ('        exec /usr/bin/lockf -k -t 120 "$TRANSITION_LOCK" \\\n'
                   '            /usr/bin/env YUZU_PKG_TRANSITION_LOCKED=1 /bin/bash "$0" "$@"\n    fi\nfi\n')
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            source = (BUILD_PKG.parent / name).read_text()
            self.assertIn(guard, source, name)
            self.assertIn(descriptor, source, name)
            self.assertIn(execute, source, name)
            first_work = min(source.index(marker) for marker in ("PLIST=", "DATA_DIR=") if marker in source)
            self.assertLess(source.index(descriptor), source.index(execute), name)
            self.assertLess(source.index(execute), first_work, name)
            # PATH is pinned before anything runs (G8-S4).
            self.assertLess(source.index("PATH=/usr/bin:/bin:/usr/sbin:/sbin\nexport PATH\n"), source.index(guard), name)
            self.assertIn("TRANSITION_LOCK=/var/db/.yuzu-agent-transition.lock\n", source, name)
        uninstall = (BUILD_PKG.parent / "uninstall.sh").read_text()
        # The agent is stopped before recovery state is cleared, and a stop that
        # times out refuses with everything in place (FortitudeEtc 2026-10-15).
        stop = uninstall.index("\nstop_service || {\n")
        self.assertLess(uninstall.index("\nensure_state_dir\n"), stop)
        self.assertLess(stop, uninstall.index("\nclear_recovery_state\n"))
        self.assertIn("nothing was removed", uninstall[stop:uninstall.index("\nclear_recovery_state\n")])
        self.assertIn("    exit 1; }\nclear_recovery_state\n", uninstall)

    @posix_shell
    def test_uninstall_clears_recovery_state_pointer_first_and_keeps_the_quarantine(self) -> None:
        sync = ('sync() { local p=absent s=absent; [[ -e "$RECOVERY_FILE" ]] && p=present; '
                'compgen -G "$STATE_DIR/install-recovery.*" >/dev/null && s=present; '
                'echo "pointer=$p snapshot=$s" >> "$STATE_DIR/../sync.log"; }\n')
        with tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_state_") as temporary:
            root = Path(temporary)
            state = root / "state"
            for name in ("install-recovery.A/LaunchDaemons", "install-recovery.B", "uninstall-legacy.C",
                         "quarantine/legacy-YuzuAgent.Q/YuzuAgent.app"):
                (state / name).mkdir(parents=True)
            (state / "current-recovery").write_text(f"{state}/install-recovery.A\n")
            (state / "current-recovery.new").write_text("torn")
            result = self._installer_harness(root, "uninstall.sh", ("clear_recovery_state",),
                                             "clear_recovery_state\necho DONE\n", stubs=sync)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("DONE", result.stdout)
            self.assertEqual((root / "sync.log").read_text().splitlines(), ["pointer=absent snapshot=present"])
            self.assertEqual(sorted(path.name for path in state.iterdir()), ["quarantine"])
            self.assertTrue((state / "quarantine/legacy-YuzuAgent.Q/YuzuAgent.app").is_dir())

    # ── Governance G8-S2 / uh8-6: the transition lock ──────────────────────────
    _WRAPPER = ('        exec /usr/bin/lockf -k -t 120 "$TRANSITION_LOCK" \\\n'
                '            /usr/bin/env YUZU_PKG_TRANSITION_LOCKED=1 /bin/bash "$0" "$@"\n')

    def _lock_preamble(self, name: str, lock: Path, perl: str = "/usr/bin/perl",
                       lockf_installed: bool = True) -> str:
        """The script's real lock preamble against a fixture lock path; lockf is
        resolved through PATH (a test may define a function), perl is the given
        path (a missing one disables the flock fallback), the wrapper re-exec
        reports WRAPPER instead of re-running the script, and LOCKED marks falling
        through with the lock held on fd 9."""
        source = (BUILD_PKG.parent / name).read_text()
        start = source.index("TRANSITION_LOCK=/var/db/.yuzu-agent-transition.lock\n")
        tail = '/bin/bash "$0" "$@"\n    fi\nfi\n'
        preamble = source[start:source.index(tail, start) + len(tail)]
        self.assertIn(self._WRAPPER, preamble, name)
        preamble = (preamble.replace(self._WRAPPER, '        echo WRAPPER; exit 0\n')
                    .replace("/usr/bin/lockf -s -t 120 9", "lockf -s -t 120 9")
                    .replace("/usr/bin/perl", shlex.quote(perl))
                    # Whether /usr/bin/lockf exists is the test's choice, not the host's:
                    # macOS 13 and 14 ship none (#5903), and neither does Linux.
                    .replace("[[ -x /usr/bin/lockf ]]", "[[ -x /bin/sh ]]" if lockf_installed else "[[ -x /nonexistent/lockf ]]")
                    .replace("TRANSITION_LOCK=/var/db/.yuzu-agent-transition.lock",
                             f"TRANSITION_LOCK={shlex.quote(str(lock))}"))
        return preamble + "echo LOCKED\n"

    def _run_lock(self, script: str) -> subprocess.CompletedProcess:
        env = {key: value for key, value in os.environ.items() if key != "YUZU_PKG_TRANSITION_LOCKED"}
        return run_harness([PKG_SHELL, "-c", PREAMBLE + "umask 022\n" + script],
                           text=True, capture_output=True, env=env)

    @posix_shell
    def test_transition_lock_is_created_owner_only_and_never_followed(self) -> None:
        # Off macOS there is no lockf; the descriptor form is stubbed as granted.
        lockf = "" if sys.platform == "darwin" else "lockf() { return 0; }\n"
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            for case in ("absent", "world-readable", "symlink"):
                with self.subTest(script=name, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_lock_") as temporary:
                    root = Path(temporary)
                    lock, target = root / "transition.lock", root / "elsewhere"
                    if case == "world-readable":
                        lock.write_text("")
                        lock.chmod(0o644)
                    elif case == "symlink":
                        target.write_text("not a lock")
                        target.chmod(0o644)
                        lock.symlink_to(target)
                    result = self._run_lock(lockf + self._lock_preamble(name, lock))
                    if case == "symlink":
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("LOCKED", result.stdout)
                        self.assertIn("refusing a symlinked transition lock", result.stderr)
                        self.assertEqual(target.stat().st_mode & 0o777, 0o644)
                        self.assertEqual(target.read_text(), "not a lock")
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("LOCKED", result.stdout)
                        self.assertNotIn("WRAPPER", result.stdout)
                        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

    @macos_userland
    def test_transition_lock_is_held_by_the_script_itself(self) -> None:
        # uh8-6: the real lockf locks the script's own fd 9, so the lock is held
        # for exactly as long as the script runs, with no wrapper process whose
        # death would release it.
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            with self.subTest(script=name), tempfile.TemporaryDirectory(prefix="yuzu_test_lock_held_") as temporary:
                lock = Path(temporary) / "transition.lock"
                # Under the production errexit preamble the probe's status is captured.
                probe = (f'second=0; /usr/bin/lockf -s -t 1 {shlex.quote(str(lock))} true || second=$?\n'
                         'echo "SECOND=$second"\n')
                result = self._run_lock(self._lock_preamble(name, lock) + probe)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("LOCKED", result.stdout)
                self.assertNotIn("WRAPPER", result.stdout)
                self.assertIn("SECOND=75", result.stdout)
                after = run_harness(["/usr/bin/lockf", "-s", "-t", "1", str(lock), "true"])
                self.assertEqual(after.returncode, 0)

    @posix_shell
    def test_transition_lock_falls_back_or_refuses_on_lockf_status(self) -> None:
        # uh8-6: lockf's descriptor form first; then perl's flock on the same fd;
        # only with neither, the wrapper form. A timeout (75) from either refuses.
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            # #5903: macOS 13/14 have no lockf (status 127); there perl takes the lock,
            # and with neither tool the install refuses instead of exec'ing a missing lockf.
            for status, perl, outcome, installed in ((64, "missing", "WRAPPER", True), (2, "missing", "WRAPPER", True),
                                                     (75, "real", "REFUSED", True), (64, "exit 75", "REFUSED", True),
                                                     (64, "exit 2", "WRAPPER", True), (64, "real", "LOCKED", True),
                                                     (127, "real", "LOCKED", False), (127, "missing", "NO-TOOL", False)):
                with self.subTest(script=name, status=status, perl=perl, lockf_installed=installed), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_lock_status_") as temporary:
                    root = Path(temporary)
                    lock = root / "transition.lock"
                    perl_path = {"missing": str(root / "no-perl"), "real": "/usr/bin/perl"}.get(perl)
                    if perl_path is None:
                        perl_path = str(root / "fake-perl")
                        Path(perl_path).write_text(f"#!/bin/sh\necho PERL-CALLED >&2\n{perl}\n")
                        Path(perl_path).chmod(0o755)
                    lockf = f"lockf() {{ return {status}; }}\n"
                    # A descriptor still open at the wrapper means the fallback leaked it.
                    probe_fd = 'echo "FD9=$( { true >&9; } 2>/dev/null && echo open || echo closed)"\n'
                    script = self._lock_preamble(name, lock, perl=perl_path, lockf_installed=installed).replace(
                        '        echo WRAPPER; exit 0\n', '        ' + probe_fd + '        echo WRAPPER; exit 0\n')
                    result = self._run_lock(lockf + script)
                    if outcome == "WRAPPER":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertNotIn("LOCKED", result.stdout)
                        self.assertIn("WRAPPER", result.stdout)
                        self.assertIn("FD9=closed", result.stdout)
                    elif outcome == "LOCKED":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("LOCKED", result.stdout)
                        self.assertNotIn("WRAPPER", result.stdout)
                    elif outcome == "NO-TOOL":
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("LOCKED", result.stdout)
                        self.assertNotIn("WRAPPER", result.stdout)
                        self.assertIn("neither /usr/bin/lockf nor", result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("LOCKED", result.stdout)
                        self.assertNotIn("WRAPPER", result.stdout)
                        self.assertIn("did not finish within 2 minutes", result.stderr)
                    # lockf's own timeout never consults perl.
                    if status == 75:
                        self.assertNotIn("PERL-CALLED", result.stderr)

    @posix_shell
    def test_transition_lock_perl_fallback_holds_the_scripts_own_descriptor(self) -> None:
        # uh8-6: with a lockf lacking the descriptor form, perl flocks fd 9 itself.
        # The lock outlives the perl process (the script's fd 9 shares the open
        # file), blocks a concurrent locker while the script runs, and is free
        # once the script exits. No wrapper process exists to be killed.
        probe = ("/usr/bin/perl -MFcntl=:flock -e "
                 "'open(my $f, \">>\", $ARGV[0]) or exit 2; exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 75)' ")
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            with self.subTest(script=name), tempfile.TemporaryDirectory(prefix="yuzu_test_lock_perl_") as temporary:
                lock = Path(temporary) / "transition.lock"
                held = (f'second=0; {probe}{shlex.quote(str(lock))} || second=$?\n'
                        'echo "SECOND=$second"\n')
                result = self._run_lock("lockf() { return 64; }\n" + self._lock_preamble(name, lock) + held)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("LOCKED", result.stdout)
                self.assertNotIn("WRAPPER", result.stdout)
                self.assertIn("SECOND=75", result.stdout)
                after = run_harness(["/bin/sh", "-c", probe + shlex.quote(str(lock))])
                self.assertEqual(after.returncode, 0)

    # ── Governance rd-n2: a pre-promotion refusal puts back missing live files ─
    @posix_shell
    def test_refusal_restores_only_missing_live_files_from_a_prepared_snapshot(self) -> None:
        names = ("recovery_path", "copy_back", "restore_missing_live_files", "acl_grants_write",
                 "code_directory_trusted", "require_trusted_restore_targets")
        # The last case: a group-writable /usr/local/bin with a loose snapshot. The
        # copy-back never writes through a directory another account controls
        # (uh8r3-1); the next preinstall retries once it is fixed.
        for phase, pointer, restores, untrusted in (("prepared", True, True, False), ("promoting", True, False, False),
                                                    ("prepared", False, False, False), ("prepared", True, False, True)):
            with self.subTest(phase=phase, pointer=pointer, untrusted=untrusted), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_missing_live_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, phase=phase, loose=True)
                (recovery / "loose/libyuzu_agent_core.dylib").write_text("previous core")
                (recovery / "package-files.list").write_text("plugins/a.dylib\nplugins/b.dylib\n")
                (recovery / "yuzu/plugins").mkdir(parents=True)
                (recovery / "yuzu/plugins/a.dylib").write_text("previous a")
                (recovery / "yuzu/plugins/b.dylib").write_text("previous b")
                lib = root / "ul/lib/yuzu"
                # Installer removed the old receipt's plist, binary and a.dylib; b.dylib
                # and the manifest survived with other bytes and must not be touched.
                (lib / "plugins/b.dylib").write_text("live b")
                (lib / "package-files.list").write_text("live manifest\n")
                if not pointer:
                    (root / "state/current-recovery").unlink()
                extra = {"ul/bin": 775} if untrusted else {}
                result = self._installer_harness(root, "postinstall", names,
                                                 "restore_missing_live_files\necho DONE\n",
                                                 modes=self._recovery_modes(root, **extra))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DONE", result.stdout)
                live = {root / "LaunchDaemons/com.yuzu.agent.plist": "previous definition",
                        root / "ul/bin/yuzu-agent": "previous loose agent",
                        root / "ul/bin/libyuzu_agent_core.dylib": "previous core",
                        lib / "plugins/a.dylib": "previous a"}
                for path, content in live.items():
                    if restores:
                        self.assertEqual(path.read_text(), content, path)
                    else:
                        self.assertFalse(path.exists(), path)
                self.assertEqual((lib / "plugins/b.dylib").read_text(), "live b")
                self.assertEqual((lib / "package-files.list").read_text(), "live manifest\n")
                self.assertEqual(self._launchctl_log(root), "")
                self.assertTrue(recovery.exists())

    # ── Governance rd-n2: preinstall refuses before the payload exists ─────────
    @posix_shell
    def test_preinstall_requires_its_package_facts(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index('PACKAGE_MODE="$(awk')
        block = pre[start:pre.index("\n", pre.index('echo "ERROR: the package is missing its package-info', start)) + 1]
        for info, listing, accepted in (("mode=loose\nunsigned_plugins=1\n", True, True),
                                        ("mode=bundle\nunsigned_plugins=0\n", True, True),
                                        (None, True, False), ("mode=loose\n", False, False),
                                        ("mode=other\nunsigned_plugins=0\n", True, False), ("", True, False)):
            with self.subTest(info=info, listing=listing), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_package_info_") as temporary:
                scripts = Path(temporary)
                if info is not None:
                    (scripts / "package-info").write_text(info)
                if listing:
                    (scripts / "package-files.list").write_text("# package-version 1.0\n")
                result = run_harness([PKG_SHELL, "-c", PREAMBLE + f"SCRIPT_SRC={shlex.quote(str(scripts))}\n" + block
                                      + 'echo "MODE=$PACKAGE_MODE UNSIGNED=$UNSIGNED_PLUGINS"\n'],
                                     text=True, capture_output=True)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if accepted:
                    mode = "loose" if "loose" in info else "bundle"
                    self.assertIn(f"MODE={mode} UNSIGNED={'1' if 'plugins=1' in info else '0'}", result.stdout)
                else:
                    self.assertIn("missing its package-info or plugin list", result.stderr)

    # ── Governance uh8-7: a pending recovery runs before any refusal ───────────
    def test_preinstall_recovers_before_its_refusing_checks(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        recovery = pre.index('ensure_state_dir\nif [[ -e "$RECOVERY_FILE" || -L "$RECOVERY_FILE" ]]; then')
        for check in ('PACKAGE_MODE="$(awk', "require_trusted_data_directory || exit 1",
                      "require_trusted_log_directory || exit 1", "require_trusted_directory \"$configuration_dir\"",
                      'require_trusted_code_tree "$PACKAGE_MODE" || exit 1', 'secure_payload_parent "$APP_ROOT" 755',
                      "reject_unmanaged_plugin_collisions || exit 1"):
            self.assertLess(recovery, pre.index(check), check)

    @posix_shell
    def test_preinstall_refusal_follows_the_pending_recovery(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        start = pre.index('ensure_state_dir\nif [[ -e "$RECOVERY_FILE" || -L "$RECOVERY_FILE" ]]; then')
        end = pre.index("require_trusted_log_directory || exit 1\n", start) + len("require_trusted_log_directory || exit 1\n")
        block = pre[start:end]
        names = ("require_trusted_directory", "ensure_state_dir", "require_recovery_directory", "read_recovery_path",
                 "discard_recovery", "carries_acl", "acl_grants_write", "operational_directory_trusted",
                 "refuse_operational_directory", "require_trusted_data_directory", "require_trusted_log_directory")
        with tempfile.TemporaryDirectory(prefix="yuzu_test_recover_first_") as temporary:
            root = Path(temporary)
            recovery = self._recovery_layout(root, phase="promoting")
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "package-info").write_text("mode=loose\nunsigned_plugins=1\n")
            (scripts / "package-files.list").write_text("# package-version 1.0\n")
            stubs = (f"SCRIPT_SRC={shlex.quote(str(scripts))}\n"
                     'recover_interrupted_promotion() { echo "RECOVER $1" >> "$STATE_DIR/../recover.log"; }\n'
                     'restore_missing_live_files() { echo "MISSING $1" >> "$STATE_DIR/../recover.log"; }\n')
            modes = self._recovery_modes(root, state=700, data=775)
            result = self._installer_harness(root, "preinstall", names, block + "echo PROCEEDED\n",
                                             stubs=stubs, modes=modes)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("PROCEEDED", result.stdout)
            self.assertIn("existing data directory must be root-owned", result.stderr)
            # The interrupted promotion was recovered first, and its state cleared.
            self.assertEqual((root / "recover.log").read_text(), f"RECOVER {recovery}\n")
            self.assertFalse((root / "state/current-recovery").exists())
            self.assertFalse(recovery.exists())

    @macos_userland
    def test_preinstall_refuses_a_plugin_collision_before_the_payload(self) -> None:
        import hashlib
        names = ("plugin_hash_matches", "was_managed_plugin", "reject_unmanaged_plugin_collisions")
        for case, accepted in (("absent", True), ("managed", True), ("managed, no hash sidecar", True),
                               ("unlisted", False), ("operator-modified", False)):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="yuzu_test_pre_collision_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                (lib / "plugins").mkdir(parents=True)
                (root / "scripts").mkdir()
                (root / "scripts/package-files.list").write_text("# package-version 2.0\nplugins/a.dylib\n")
                if case != "absent":
                    (lib / "plugins/a.dylib").write_bytes(b"modified" if case == "operator-modified" else b"shipped")
                if case != "unlisted":
                    (lib / "package-files.list").write_text("# package-version 1.0\nplugins/a.dylib\n")
                if case != "managed, no hash sidecar":
                    (lib / "package-files.sha256").write_text(f"{hashlib.sha256(b'shipped').hexdigest()}  plugins/a.dylib\n")
                result = self._installer_harness(root, "preinstall", names,
                                                 "reject_unmanaged_plugin_collisions\necho ACCEPTED\n",
                                                 stubs=f'SCRIPT_SRC="{root}/scripts"\n')
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("ACCEPTED" in result.stdout, accepted)
                if not accepted:
                    self.assertIn("plugin a.dylib collides with one not installed by a Yuzu package", result.stderr)

    @macos_userland
    def test_preinstall_refuses_unsigned_plugins_under_retained_enforcement(self) -> None:
        cases = (("1", ["--plugin-require-signature"], None, "plist", False),
                 ("1", [], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "1"}, "plist", False),
                 ("1", [], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "0"}, "plist", True),
                 ("1", ["--plugin-require-signature=no"], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "1"}, "plist", True),
                 ("1", [], None, "plist", True),
                 ("1", ["--plugin-require-signature"], None, "unreadable", True),
                 ("1", [], None, "absent", True),
                 ("0", ["--plugin-require-signature"], None, "plist", True))
        for unsigned, arguments, environment, kind, accepted in cases:
            with self.subTest(unsigned=unsigned, arguments=arguments, environment=environment, kind=kind), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_pre_unsigned_") as temporary:
                root = Path(temporary)
                plist = root / "LaunchDaemons/com.yuzu.agent.plist"
                if kind == "plist":
                    self._write_plist(plist, arguments, environment)
                elif kind == "unreadable":
                    plist.parent.mkdir(parents=True)
                    plist.write_text("<plist><dict><key>ProgramArguments</key><array><string>--plugin-require-sig")
                result = self._installer_harness(root, "preinstall", ("cli11_flag_value_enabled", "plugin_signatures_required_by",
                                                                      "reject_unsigned_plugins_under_enforcement"),
                                                 "reject_unsigned_plugins_under_enforcement\necho ACCEPTED\n",
                                                 plist="real", stubs=f"UNSIGNED_PLUGINS={unsigned}\n")
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("ACCEPTED" in result.stdout, accepted)
                if not accepted:
                    self.assertIn("this package has unsigned plugins", result.stderr)

    # ── Governance rd-n3: the log directory follows the data directory's rule ──
    # Root only since the PR #4482 review (FortitudeEtc 2026-10-15): the agent is
    # root and opens its log by path, so a _yuzu-owned directory is refused.
    @macos_userland
    def test_log_directory_must_be_root_owned(self) -> None:
        for script in ("preinstall", "postinstall"):
            names = ("operational_directory_trusted", "refuse_operational_directory", "acl_grants_write",
                     "require_trusted_log_directory")
            for case, owner, mode, acl, accepted in (("root", 0, 0o755, False, True),
                                                     ("_yuzu", 299, 0o750, False, False),
                                                     ("group-writable", 0, 0o775, False, False),
                                                     ("another account", 501, 0o755, False, False),
                                                     ("root with a write ACL", 0, 0o755, True, False),
                                                     ("missing", None, None, False, True)):
                with self.subTest(script=script, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_log_dir_") as temporary:
                    root = Path(temporary)
                    logs = root / "logs"
                    owners = {}
                    if owner is not None:
                        logs.mkdir()
                        logs.chmod(mode)
                        (logs / "yuzu-agent.log").write_text("history")
                        owners = {logs: owner}
                        if acl:
                            run_harness(["/bin/chmod", "+a", "everyone allow add_file", str(logs)], check=True)
                    try:
                        result = self._installer_harness(
                            root, script, names, "require_trusted_log_directory\necho ACCEPTED\n",
                            owners=owners, real_modes=True, stubs="require_trusted_directory() { :; }\n")
                        self.assertEqual(result.returncode == 0, accepted, result.stderr)
                        self.assertEqual("ACCEPTED" in result.stdout, accepted)
                        if owner is None:
                            # postinstall creates a missing one root:wheel 755; preinstall leaves it.
                            self.assertEqual(logs.is_dir(), script == "postinstall")
                            if script == "postinstall":
                                self.assertEqual(logs.stat().st_mode & 0o777, 0o755)
                        else:
                            self.assertEqual(logs.stat().st_mode & 0o777, mode)
                            self.assertEqual((logs / "yuzu-agent.log").read_text(), "history")
                        if not accepted:
                            self.assertIn("existing log directory must be root-owned", result.stderr)
                            # The directory itself only: a recursive chown would make a
                            # planted entry look root-owned (second review round).
                            self.assertIn("sudo chown root:wheel", result.stderr)
                            self.assertIn("Never chown -R", result.stderr)
                            self.assertNotIn("chown -hR", result.stderr)
                    finally:
                        if acl:
                            run_harness(["/bin/chmod", "-N", str(logs)], check=True)

    # ── Governance ch-5: the delivered loose code must be the package's bytes ──
    @macos_userland
    def test_incoming_loose_code_must_match_the_recorded_hashes(self) -> None:
        import hashlib
        agent, core, helper = b"agent bytes", b"core bytes", b"helper bytes"
        record = {"agent": f"{hashlib.sha256(agent).hexdigest()}  bin/yuzu-agent\n",
                  "core": f"{hashlib.sha256(core).hexdigest()}  bin/libyuzu_agent_core.dylib\n",
                  "helper": f"{hashlib.sha256(helper).hexdigest()}  bin/yuzu-session-helper\n"}
        # (agent, core, recorded, accepted, message, changes to the helper and its plist)
        cases = {
            "agent, core and helper match": (agent, core, "agent core helper", True, None, {}),
            # All three are required: yuzu-agent links the shared core (FortitudeEtc
            # 2026-10-15) and the agent starts the session helper for every user call.
            "agent only, no core delivered or recorded": (agent, None, "agent helper", False,
                                                          "recorded no hash for libyuzu_agent_core.dylib", {}),
            "core recorded but not delivered": (agent, None, "agent core helper", False,
                                                "incoming libyuzu_agent_core.dylib is missing or not a regular file", {}),
            "swapped agent": (b"evil", core, "agent core helper", False, "incoming yuzu-agent does not match", {}),
            "swapped core": (agent, b"evil", "agent core helper", False,
                             "incoming libyuzu_agent_core.dylib does not match", {}),
            "agent unrecorded": (agent, None, "helper", False, "recorded no hash for yuzu-agent", {}),
            "core delivered but unrecorded": (agent, core, "agent helper", False,
                                              "recorded no hash for libyuzu_agent_core.dylib", {}),
            "agent symlinked": ("symlink", None, "agent core helper", False,
                                "incoming yuzu-agent is missing or not a regular file", {}),
            "agent missing": (None, None, "agent core helper", False,
                              "incoming yuzu-agent is missing or not a regular file", {}),
            # The session helper runs in a user's session as that user: its bytes are the recorded ones.
            "helper swapped": (agent, core, "agent core helper", False,
                               "incoming yuzu-session-helper does not match", {"helper": b"evil"}),
            "helper delivered but unrecorded": (agent, core, "agent core", False,
                                                "recorded no hash for yuzu-session-helper", {}),
            "helper missing": (agent, core, "agent core helper", False,
                               "incoming yuzu-session-helper is missing or not a regular file", {"helper": None}),
            "helper symlinked": (agent, core, "agent core helper", False,
                                 "incoming yuzu-session-helper is missing or not a regular file",
                                 {"helper": "symlink"}),
            "LaunchAgent plist missing": (agent, core, "agent core helper", False,
                                          "incoming session helper LaunchAgent plist is missing or not a regular file",
                                          {"plist": None}),
            "LaunchAgent plist symlinked": (agent, core, "agent core helper", False,
                                            "incoming session helper LaunchAgent plist is missing or not a regular file",
                                            {"plist": "symlink"}),
        }
        for name, (agent_bytes, core_bytes, recorded, accepted, message, changes) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_loose_hash_") as temporary:
                root = Path(temporary)
                bin_dir, lib, agents = root / "ul/bin", root / "ul/lib/yuzu", root / "LaunchAgents"
                bin_dir.mkdir(parents=True)
                lib.mkdir(parents=True)
                agents.mkdir()
                incoming = bin_dir / ".yuzu-agent.incoming"
                if agent_bytes == "symlink":
                    (root / "real-agent").write_bytes(agent)
                    incoming.symlink_to(root / "real-agent")
                elif agent_bytes is not None:
                    incoming.write_bytes(agent_bytes)
                if core_bytes is not None:
                    (bin_dir / ".libyuzu_agent_core.incoming.dylib").write_bytes(core_bytes)
                helper_bytes = changes.get("helper", helper)
                if helper_bytes == "symlink":
                    (root / "real-helper").write_bytes(helper)
                    (bin_dir / ".yuzu-session-helper.incoming").symlink_to(root / "real-helper")
                elif helper_bytes is not None:
                    (bin_dir / ".yuzu-session-helper.incoming").write_bytes(helper_bytes)
                plist = agents / ".com.yuzu.session-helper.incoming.plist"
                if changes.get("plist", "present") == "symlink":
                    (root / "real.plist").write_text("plist")
                    plist.symlink_to(root / "real.plist")
                elif changes.get("plist", "present") is not None:
                    plist.write_text("plist")
                (lib / ".package-files.sha256.incoming").write_text(
                    "".join(record[key] for key in recorded.split()) + "0" * 64 + "  plugins/echo.dylib\n")
                result = self._installer_harness(root, "postinstall", ("verify_incoming_loose_code",),
                                                 "verify_incoming_loose_code\necho VERIFIED\n")
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("VERIFIED" in result.stdout, accepted)
                if message:
                    self.assertIn(message, result.stderr)

    # ── Governance G8-S5: bash 3.2 ignores a failing bare [[ ]] under errexit ──
    @macos_userland
    def test_bundle_definition_without_no_auto_update_is_refused(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index('if [[ "$MODE" == "bundle" ]]; then\n    chown -R root:wheel "$APP"')
        block = post[start:post.index("\nsync\n", start) + 6].replace("/usr/libexec/PlistBuddy", "plist_buddy")
        for arguments, accepted in (("--plugin-dir x --no-auto-update", True), ("--plugin-dir x", False)):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory(prefix="yuzu_test_bundle_tail_") as temporary:
                root = Path(temporary)
                (root / "app/YuzuAgent.app").mkdir(parents=True)
                stubs = ('chmod() { :; }\nharden_managed_plugins() { :; }\n'
                         f'plist_buddy() {{ printf "Array {{\\n    %s\\n}}\\n" {arguments}; }}\nMODE=bundle\n')
                result = self._installer_harness(root, "postinstall", (), block + "echo PAST\n", stubs=stubs)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("PAST" in result.stdout, accepted)
                if not accepted:
                    self.assertIn("lacks --no-auto-update", result.stderr)

    # ── The session helper's LaunchAgent, both lanes (#10072) ─────────────────
    @macos_userland
    def test_helper_launch_agent_must_start_the_lanes_own_helper(self) -> None:
        # One function checks the incoming plist for both lanes: it must be a regular file and its first
        # program argument must be the helper this package verified for that lane.
        bundle = "/Library/Application Support/YuzuAgent/YuzuAgent.app/Contents/MacOS/yuzu-session-helper"
        loose = "/usr/local/bin/yuzu-session-helper"
        cases = (("bundle plist, bundle lane", bundle, bundle, None),
                 ("loose plist, loose lane", loose, loose, None),
                 ("loose plist, bundle lane", loose, bundle, "starts /usr/local/bin/yuzu-session-helper"),
                 ("bundle plist, loose lane", bundle, loose, "starts /Library/Application Support"),
                 ("missing", None, bundle, "is missing or not a regular file"),
                 ("symlinked", "symlink", bundle, "is missing or not a regular file"),
                 ("unreadable", "garbage", bundle, "cannot read the incoming session helper LaunchAgent plist"))
        for name, written, expected, refusal in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_helper_plist_") as temporary:
                root = Path(temporary)
                (root / "LaunchAgents").mkdir()
                incoming = root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist"
                if written == "symlink":
                    (root / "real.plist").write_bytes(plistlib.dumps({"ProgramArguments": [bundle]}))
                    incoming.symlink_to(root / "real.plist")
                elif written == "garbage":
                    incoming.write_text("not a plist")
                elif written is not None:
                    incoming.write_bytes(plistlib.dumps({"ProgramArguments": [written]}))
                # The harness rewrites /usr/local to the fixture, so the expectation is passed the same way.
                result = self._installer_harness(root, "postinstall", ("require_helper_launch_agent",),
                                                 f'require_helper_launch_agent "{expected}"\necho ACCEPTED\n',
                                                 plist="real")
                self.assertEqual(result.returncode == 0, refusal is None, result.stderr)
                self.assertEqual("ACCEPTED" in result.stdout, refusal is None)
                if refusal:
                    self.assertIn(refusal, result.stderr)

    @posix_shell
    def test_postinstall_requires_the_helper_before_stopping_the_agent(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        stop = post.index("\nrequire_stopped\n")
        for line in ('[[ -x "$INCOMING_APP/Contents/MacOS/yuzu-session-helper" ]]',
                     'require_helper_launch_agent "$APP/Contents/MacOS/yuzu-session-helper" || exit 1',
                     'require_helper_launch_agent "$LOOSE_BIN/yuzu-session-helper" || exit 1'):
            self.assertIn(line, post)
            self.assertLess(post.index(line), stop, line)

    @posix_shell
    def test_promotion_moves_the_helper_plist_on_both_lanes(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index('rm -f "$LOOSE_BIN/yuzu-session-helper"\nif [[ "$MODE" == "bundle" ]]; then')
        end = post.index('mv "$INCOMING_HELPER_PLIST" "$HELPER_PLIST"\n', start) + len('mv "$INCOMING_HELPER_PLIST" "$HELPER_PLIST"\n')
        block = post[start:end]
        for mode in ("bundle", "loose"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="yuzu_test_promote_helper_") as temporary:
                root = Path(temporary)
                for folder in ("ul/bin", "LaunchAgents", "app/.YuzuAgent.incoming.app", "ul/lib/yuzu"):
                    (root / folder).mkdir(parents=True)
                (root / "ul/bin/yuzu-session-helper").write_text("snapshot loose helper")
                (root / "LaunchAgents/com.yuzu.session-helper.plist").write_text("snapshot plist")
                (root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist").write_text("incoming plist")
                (root / "ul/bin/.yuzu-agent.incoming").write_text("agent")
                (root / "ul/bin/.yuzu-session-helper.incoming").write_text("incoming helper")
                (root / "ul/lib/yuzu/.bundle-contents.incoming.zip").write_text("archive")
                result = self._installer_harness(root, "postinstall", (), block + "echo PROMOTED\n",
                                                 stubs=f"MODE={mode}\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                plist = root / "LaunchAgents/com.yuzu.session-helper.plist"
                self.assertEqual(plist.read_text(), "incoming plist")
                self.assertFalse((root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist").exists())
                helper = root / "ul/bin/yuzu-session-helper"
                # The loose helper binary exists only after a loose promotion.
                self.assertEqual(helper.read_text() if helper.exists() else None,
                                 "incoming helper" if mode == "loose" else None)

    @posix_shell
    def test_helper_launch_agent_is_root_owned_on_both_lanes(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index('if [[ "$MODE" == "bundle" ]]; then\n    chown -R root:wheel "$APP"')
        block = post[start:post.index("\nsync\n", start) + 6].replace("/usr/libexec/PlistBuddy", "plist_buddy")
        for mode in ("bundle", "loose"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="yuzu_test_helper_owner_") as temporary:
                root = Path(temporary)
                (root / "app/YuzuAgent.app").mkdir(parents=True)
                stubs = ('chmod() { echo "chmod $*" >> "$CALLS"; }\nchown() { echo "chown $*" >> "$CALLS"; }\n'
                         'harden_managed_plugins() { :; }\n'
                         'plist_buddy() { printf "Array {\\n    --no-auto-update\\n}\\n"; }\n'
                         f'CALLS="{root}/calls"; MODE={mode}\n')
                result = self._installer_harness(root, "postinstall", (), block + "echo PAST\n", stubs=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = (root / "calls").read_text().splitlines()
                plist = str(root / "LaunchAgents/com.yuzu.session-helper.plist")
                self.assertEqual([call for call in calls if call.endswith(plist) or call.endswith(plist + " ")],
                                 [f"chown root:wheel {plist}", f"chmod -N {plist}", f"chmod go-w {plist}"])

    @posix_shell
    def test_uninstall_removes_the_helper_plist_after_a_bundle_install(self) -> None:
        # A bundle install leaves no loose helper: the plist and a stale incoming one are still removed.
        uninstall = (BUILD_PKG.parent / "uninstall.sh").read_text()
        start = uninstall.index('rm -f "$LOOSE_BIN/yuzu-agent"')
        block = uninstall[start:uninstall.index('\n[[ "$RECEIPT_PRESENT"', start)]
        with tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_bundle_plist_") as temporary:
            root = Path(temporary)
            for folder in ("ul/bin", "ul/lib/yuzu", "LaunchAgents", "LaunchDaemons"):
                (root / folder).mkdir(parents=True)
            kept = root / "LaunchAgents/com.example.other.plist"
            kept.write_text("another vendor's agent")
            plists = [root / "LaunchAgents/com.yuzu.session-helper.plist",
                      root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist"]
            for path in plists:
                path.write_text("x")
            result = self._installer_harness(
                root, "uninstall.sh", (), block.replace("/Library/LaunchDaemons", str(root / "LaunchDaemons"))
                + "\necho DONE\n", stubs='HELPER_LABEL=com.yuzu.session-helper\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([path.exists() for path in plists], [False, False])
            self.assertTrue(kept.exists())

    # ── The install, restore and uninstall reach the signed-in users' helper jobs (#10081) ────
    LOGINWINDOW = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"

    def _two_sessions(self) -> str:
        # uid 0 and another program are in the table: neither is a GUI session.
        return ("ps() { printf '%s\\n' "
                f"'  501 {self.LOGINWINDOW}' '    0 {self.LOGINWINDOW}' ' 1234 {self.LOGINWINDOW}' "
                "'  502 /usr/bin/not-a-loginwindow-process'; }\n")

    @posix_shell
    def test_postinstall_boots_the_helper_job_out_of_every_gui_session_it_finds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_post_boot_") as temporary:
            root = Path(temporary)
            (root / "launchctl.state").write_text(RUNNING)
            result = self._installer_harness(root, "postinstall", ("boot_out_session_helpers",),
                                             "boot_out_session_helpers\necho DONE\n",
                                             stubs=self._two_sessions() + "HELPER_LABEL=com.yuzu.session-helper\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([line for line in self._launchctl_log(root).splitlines() if line.startswith("bootout")],
                             ["bootout gui/501/com.yuzu.session-helper", "bootout gui/1234/com.yuzu.session-helper"])
            # A user's job is not the daemon: its bootout leaves the daemon's state as it was.
            self.assertEqual((root / "launchctl.state").read_text(), RUNNING)
            self.assertFalse((root / "launchctl.unloaded").exists())
        post = (BUILD_PKG.parent / "postinstall").read_text()
        self.assertIn(f'HELPER_LABEL="{self._rules_constant("kMacHelperLabel")}"', post)
        # The call follows the plist's promotion, as the restore's follows its files: a sign-in before it
        # would load the plist that was just replaced.
        self.assertRegex(post, r'mv "\$INCOMING_HELPER_PLIST" "\$HELPER_PLIST"\n(#[^\n]*\n)*boot_out_session_helpers\n')
        self.assertNotIn("\nrequire_stopped\nboot_out_session_helpers\n", post)

    @posix_shell
    def test_an_install_leaves_one_plist_and_boots_the_helper_job_out(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index('rm -f "$LOOSE_BIN/yuzu-session-helper"\nif [[ "$MODE" == "bundle" ]]; then')
        mv_plist = post.index('mv "$INCOMING_HELPER_PLIST" "$HELPER_PLIST"\n', start)
        end = post.index("\nboot_out_session_helpers\n", mv_plist) + len("\nboot_out_session_helpers\n")
        block = post[start:end]
        bundle = "/Library/Application Support/YuzuAgent/YuzuAgent.app/Contents/MacOS/yuzu-session-helper"
        loose = "/usr/local/bin/yuzu-session-helper"
        for live_lane, incoming in (("loose", "bundle"), ("bundle", "loose"), ("bundle", "bundle"), ("loose", "loose")):
            with self.subTest(live=live_lane, incoming=incoming), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_install_boot_") as temporary:
                root = Path(temporary)
                for folder in ("ul/bin", "LaunchAgents", "app/.YuzuAgent.incoming.app", "ul/lib/yuzu", "ul/lib/yuzu/plugins"):
                    (root / folder).mkdir(parents=True)
                paths = {"bundle": bundle, "loose": loose.replace("/usr/local", str(root / "ul"))}
                live = root / "LaunchAgents/com.yuzu.session-helper.plist"
                live.write_bytes(plistlib.dumps({"Label": "com.yuzu.session-helper",
                                                 "ProgramArguments": [paths[live_lane]]}))
                (root / "LaunchAgents/.com.yuzu.session-helper.incoming.plist").write_bytes(
                    plistlib.dumps({"Label": "com.yuzu.session-helper", "ProgramArguments": [paths[incoming]]}))
                if live_lane == "loose":
                    (root / "ul/bin/yuzu-session-helper").write_text("live helper")
                (root / "ul/bin/.yuzu-agent.incoming").write_text("agent")
                (root / "ul/bin/.yuzu-session-helper.incoming").write_text("incoming helper")
                (root / "ul/lib/yuzu/.bundle-contents.incoming.zip").write_text("archive")
                # The job is loaded for uid 501 from the live plist; uid 0 has none.
                (root / "helper-job.501").write_text(paths[live_lane])
                stubs = self._two_sessions() + f"MODE={incoming}\nHELPER_LABEL=com.yuzu.session-helper\n"
                result = self._installer_harness(root, "postinstall", ("boot_out_session_helpers",),
                                                 block + "echo PROMOTED\n", stubs=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = [line for line in self._launchctl_log(root).splitlines() if line.startswith("bootout")]
                self.assertEqual(log, ["bootout gui/501/com.yuzu.session-helper",
                                       "bootout gui/1234/com.yuzu.session-helper"])
                self.assertFalse((root / "helper-job.501").exists())
                self.assertEqual([path.name for path in (root / "LaunchAgents").iterdir()],
                                 ["com.yuzu.session-helper.plist"])
                self.assertEqual(plistlib.loads(live.read_bytes())["ProgramArguments"], [paths[incoming]])

    @posix_shell
    def test_a_helper_job_that_stays_loaded_after_bootout_is_reported(self) -> None:
        # launchctl bootout returns before the job is gone, and a job that never goes keeps its previous
        # definition until the user signs out. The wait is bounded; the function then fails and says which
        # uid, so the install refuses and a restore carries on with a warning.
        stays = 'launchctl() { echo "$*" >> "$LAUNCHCTL_LOG"; case "$1" in print) return 0 ;; esac; }\n'
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_helper_stays_") as temporary:
                root = Path(temporary)
                result = self._installer_harness(
                    root, script, ("boot_out_session_helpers",),
                    "rc=0; boot_out_session_helpers || rc=$?; echo \"RC=$rc\"\n",
                    stubs=self._two_sessions() + "HELPER_LABEL=com.yuzu.session-helper\n"
                    + f'LAUNCHCTL_LOG="{root}/launchctl.log"\n' + stays)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RC=1", result.stdout)
                self.assertIn("session helper job of uid 501 is still loaded", result.stderr)
                self.assertIn("session helper job of uid 1234 is still loaded", result.stderr)
                prints = [line for line in self._launchctl_log(root).splitlines() if line.startswith("print gui/501")]
                self.assertEqual(len(prints), 41)  # one before the first wait step, then every 0.5 s up to 20 s

    @posix_shell
    def test_a_restore_unloads_the_helper_job_loaded_from_the_incoming_plist(self) -> None:
        # The incoming daemon may have loaded the incoming helper definition before the install failed, and
        # launchd keeps a loaded definition. After the snapshot's files are back and before the daemon is
        # started again, each signed-in user's job is booted out, so the agent's next call loads the
        # restored plist.
        daemon_down = "bootout system/com.yuzu.agent"
        for script in ("preinstall", "postinstall"):
            for snapshot_lane, incoming_lane in (("loose", "bundle"), ("bundle", "loose"), ("bundle", "bundle"),
                                                 ("loose", "loose")):
                with self.subTest(script=script, snapshot=snapshot_lane, incoming=incoming_lane), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_restore_boot_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root, loose=snapshot_lane == "loose")
                    (root / "LaunchAgents").mkdir()
                    (recovery / "LaunchAgents").mkdir()
                    (recovery / "LaunchAgents/com.yuzu.session-helper.plist").write_text("snapshot plist")
                    (root / "LaunchAgents/com.yuzu.session-helper.plist").write_text(f"{incoming_lane} plist")
                    (root / "launchctl.state").write_text(RUNNING)
                    (root / "helper-job.501").write_text(f"loaded from the {incoming_lane} plist")
                    result = self._restore(root, script, recovery, stubs=self._two_sessions())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("RESTORED", result.stdout)
                    self.assertFalse((root / "helper-job.501").exists())
                    self.assertEqual((root / "LaunchAgents/com.yuzu.session-helper.plist").read_text(), "snapshot plist")
                    log = [line for line in self._launchctl_log(root).splitlines()
                           if not line.startswith(("print", "print-disabled"))]
                    helper_boots = [line for line in log if "gui/" in line]
                    self.assertEqual(helper_boots, ["bootout gui/501/com.yuzu.session-helper",
                                                    "bootout gui/1234/com.yuzu.session-helper"])
                    self.assertLess(log.index(daemon_down), log.index(helper_boots[0]))
                    self.assertLess(log.index(helper_boots[-1]), log.index(f"bootstrap system {root}/LaunchDaemons/com.yuzu.agent.plist"))

    @posix_shell
    def test_a_refused_recovery_boots_no_helper_job_out(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_refused_boot_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root)
                (root / "LaunchAgents").mkdir()
                (root / "helper-job.501").write_text("loaded")
                result = self._restore(root, script, recovery, stubs=self._two_sessions(),
                                       modes=self._recovery_modes(root, LaunchAgents=775))
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue((root / "helper-job.501").exists())
                self.assertNotIn("bootout", self._launchctl_log(root))

    @posix_shell
    def test_recovery_boots_the_helper_job_out_just_before_the_restart(self) -> None:
        for script in ("preinstall", "postinstall"):
            source = (BUILD_PKG.parent / script).read_text()
            self.assertIn(f'HELPER_LABEL="{self._rules_constant("kMacHelperLabel")}"', source)
            self.assertIn('    boot_out_session_helpers || echo "WARNING: a session helper job is still loaded; '
                          'restoring anyway" >&2\n    restart_restored_service "$recovery"\n', source)

    # ── Governance con8-1: the signature setting read as CLI11 2.6 reads it ────
    CLI11_ON = ("1", "9", "t", "y", "+", "true", "TRUE", "True", "on", "yes", "enable", "42", "+3",
                " yes", "\ton\t", "maybe", "2x")
    CLI11_OFF = ("0", "f", "n", "-", "false", "FALSE", "off", "no", "disable", "-1", "00", "+0", " 0 ", "No")

    @posix_shell
    def test_cli11_flag_values_match_cli11(self) -> None:
        # to_flag_value: 1-9/t/y/+ and true/on/yes/enable on; 0/f/n/- and
        # false/off/no/disable off; other integers on when positive; anything
        # CLI11 would reject counts as on (refuse rather than guess). An empty
        # inline value is the bare flag (on); an empty environment value is off.
        cases = ([(value, source, True) for value in self.CLI11_ON for source in ("argument", "environment")]
                 + [(value, source, False) for value in self.CLI11_OFF for source in ("argument", "environment")]
                 + [("", "argument", True), ("", "environment", False),
                    ("  ", "argument", True), ("  ", "environment", False)])
        body = "".join(
            f"if cli11_flag_value_enabled '{value}' {source}; then echo 'ON|{value}|{source}'; "
            f"else echo 'OFF|{value}|{source}'; fi\n" for value, source, _ in cases) + "echo DONE\n"
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_cli11_") as temporary:
                result = self._installer_harness(Path(temporary), script, ("cli11_flag_value_enabled",), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DONE", result.stdout)
                lines = [line for line in result.stdout.splitlines() if line != "DONE"]
                self.assertEqual(len(lines), len(cases))
                for line, (value, source, enabled) in zip(lines, cases):
                    self.assertEqual(line, f"{'ON' if enabled else 'OFF'}|{value}|{source}",
                                     f"{script}: {value!r} from the {source}")

    @macos_userland
    def test_empty_inline_signature_flag_requires_signatures_but_empty_env_does_not(self) -> None:
        # con8-1: `--plugin-require-signature=` is the bare flag to CLI11, so the
        # upgraded agent would reject unsigned plugins; an empty environment value
        # leaves enforcement off.
        cases = ((["--plugin-require-signature="], None, 0),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": ""}, 1),
                 (["--plugin-require-signature=f"], None, 1),
                 ([], {"YUZU_PLUGIN_REQUIRE_SIGNATURE": "enable"}, 0))
        for script in ("preinstall", "postinstall"):
            for arguments, environment, expected in cases:
                with self.subTest(script=script, arguments=arguments, environment=environment), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_cli11_plist_") as temporary:
                    root = Path(temporary)
                    self._write_plist(root / "LaunchDaemons/com.yuzu.agent.plist", arguments, environment)
                    result = self._installer_harness(
                        root, script, ("cli11_flag_value_enabled", "plugin_signatures_required_by"),
                        'status=0\nplugin_signatures_required_by "$PLIST" || status=$?\necho "STATUS=$status"\n',
                        plist="real")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"STATUS={expected}", result.stdout)

    # ── Governance con8-3: ACLs on every trusted directory, stripped from owned roots ──
    @macos_userland
    def test_trusted_directories_refuse_write_acls_and_secured_roots_lose_them(self) -> None:
        for script in ("preinstall", "postinstall"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix="yuzu_test_acl_dir_") as temporary:
                root = Path(temporary)
                target = root / "parent"
                target.mkdir(mode=0o755)
                target.chmod(0o755)

                def check() -> subprocess.CompletedProcess:
                    return self._installer_harness(
                        root, script, ("acl_grants_write", "require_trusted_directory"),
                        f'require_trusted_directory "{target}"\necho TRUSTED\n', real_modes=True)

                try:
                    result = check()
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("TRUSTED", result.stdout)
                    run_harness(["chmod", "+a", "everyone allow add_file,add_subdirectory", str(target)],
                                check=True)
                    result = check()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("TRUSTED", result.stdout)
                    self.assertIn("access control list lets another account modify", result.stderr)
                    run_harness(["chmod", "-N", str(target)], check=True)
                    run_harness(["chmod", "+a", "everyone deny add_file,delete_child", str(target)], check=True)
                    result = check()
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("TRUSTED", result.stdout)
                finally:
                    run_harness(["chmod", "-RN", str(root)], capture_output=True)
        # preinstall secures the package-owned roots it creates or adopts: an ACL
        # someone added to APP_ROOT (or YUZU_LIB) is stripped, not carried along.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_acl_secure_") as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            app_root = root / "app"
            app_root.mkdir(mode=0o755)
            try:
                run_harness(["chmod", "+a", "everyone allow add_file,add_subdirectory", str(app_root)],
                            check=True)
                result = self._installer_harness(
                    root, "preinstall", ("acl_grants_write", "require_trusted_directory", "secure_payload_parent"),
                    'secure_payload_parent "$APP_ROOT" 755\necho SECURED\n', real_modes=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("SECURED", result.stdout)
                listing = run_harness(["/bin/ls", "-lde", str(app_root)], capture_output=True, text=True).stdout
                self.assertNotRegex(listing, r"(?m)^ *\d+: ", listing)
            finally:
                run_harness(["chmod", "-RN", str(root)], capture_output=True)

    # ── Governance con8-2: the merge reports a lost definition to postinstall ──
    @unittest.skipUnless(sys.platform == "darwin", "native macOS plist integration")
    def test_plist_merge_reports_an_unreadable_previous_definition_on_stdout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yuzu_test_merge_report_") as temporary:
            root = Path(temporary)
            good, bad = root / "good.plist", root / "bad.plist"
            self._write_plist(good, ["--server", "s:50051", "--no-tls"])
            bad.write_text("<plist><dict><key>ProgramArguments</key><array><string>--server")
            for previous, expected in ((good, ""), (bad, "prior-unreadable")):
                with self.subTest(previous=previous.name):
                    destination = root / f"new-{previous.name}"
                    destination.write_bytes((BUILD_PKG.parent / "com.yuzu.agent.plist").read_bytes())
                    result = run_harness(
                        ["/usr/bin/osascript", "-l", "JavaScript", str(MERGE_PLIST_HELPER),
                         "--previous", str(previous), "--destination", str(destination)],
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)

    @posix_shell
    def test_postinstall_reads_the_lost_definition_report(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        # The merge's stdout is captured, and the report sets the flag the start
        # decision reads.
        self.assertIn('merge_result="$(/usr/bin/osascript -l JavaScript "$SCRIPT_SRC/merge-launchd-plist.js"', post)
        start = post.index("prior_definition_lost=0\n")
        # Anchored on the next statement, so mutating the report check itself
        # fails behaviourally rather than by slicing.
        block = post[start:post.index("reject_unsigned_plugins_under_enforcement || exit 1\n", start)]
        self.assertLess(start, post.index("# Start decision."))
        for name, setup, lost in (("no previous definition", "", 0),
                                  ("normal merge", "merge_result=\n", 0),
                                  ("unreadable previous definition", "merge_result=prior-unreadable\n", 1)):
            with self.subTest(case=name):
                result = run_harness([PKG_SHELL, "-c", PREAMBLE + setup + block +
                                      'echo "LOST=$prior_definition_lost"\n'],
                                     capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"LOST={lost}", result.stdout)

    # ── Governance con8-4: uninstall after a rollback removes plugins by name ──
    def _uninstall_receipt_block(self) -> str:
        """uninstall.sh's one read of the receipt database (governance U-1, uh8r4-3),
        from RECEIPT_PRESENT=0 through its closing fi, with the stubbed pkgutil,
        never this host's real receipt database."""
        source = (BUILD_PKG.parent / "uninstall.sh").read_text()
        start = source.index("RECEIPT_PRESENT=0\n")
        end = source.index("\nfi\n", source.index('RECEIPT_VERSION="$(awk', start)) + 4
        return source[start:end].replace("/usr/sbin/pkgutil", "pkgutil")

    @staticmethod
    def _pkgutil_stub(root: Path, *, pkgs_ok: bool = True, listed: bool = True, info_ok: bool = True,
                      version: str = "1.0", files_ok: bool = True) -> str:
        """A logged pkgutil: --pkgs lists com.yuzu.agent when `listed`; --files prints $RECEIPT."""
        pkgs = ("return 1" if not pkgs_ok else
                "printf '%s\\n' com.apple.pkg.Core" + (" com.yuzu.agent" if listed else ""))
        info = f"printf 'package-id: com.yuzu.agent\\nversion: {version}\\n'" if info_ok else "return 1"
        files = 'printf "%s" "${RECEIPT:-}"' if files_ok else "return 1"
        return (f'pkgutil() {{ echo "$*" >> "{root}/pkgutil.log"; case "$1" in '
                f'--pkgs) {pkgs} ;; --pkg-info) {info} ;; --files) {files} ;; --forget) return 0 ;; '
                f'*) return 99 ;; esac; }}\n')

    def _uninstall_plugin_block(self) -> str:
        source = (BUILD_PKG.parent / "uninstall.sh").read_text()
        start = source.index('if [[ ! -f "$MANIFEST" ]]; then\n')
        return self._uninstall_receipt_block() + \
            source[start:source.index("\nfi\n", start) + 4].replace("/usr/sbin/pkgutil", "pkgutil")

    @posix_shell
    def test_uninstall_forgets_only_a_receipt_it_confirmed(self) -> None:
        # Governance U-1, uh8r4-3: the receipt database is read once, before anything
        # is removed. A missing receipt is not an error; an unreadable database or an
        # unreadable listed receipt stops the uninstall; the real forget line runs only
        # for a receipt this run confirmed.
        source = (BUILD_PKG.parent / "uninstall.sh").read_text()
        block_at = source.index("RECEIPT_PRESENT=0\n")
        self.assertLess(block_at, source.index("\nensure_state_dir\n"))
        self.assertLess(block_at, source.index("\nclear_recovery_state\n"))
        forget = next(line for line in source.splitlines()
                      if "pkgutil --forget com.yuzu.agent" in line and not line.lstrip().startswith("#")) + "\n"
        for case, options, completes, forgets, message in (
                ("listed and readable", {}, True, True, None),
                ("not listed", {"listed": False}, True, False, None),
                ("listed, --pkg-info fails", {"info_ok": False}, False, False,
                 "cannot read the Yuzu Agent Installer receipt"),
                ("database unreadable", {"pkgs_ok": False}, False, False,
                 "cannot read the Installer receipt database")):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="yuzu_test_forget_") as temporary:
                root = Path(temporary)
                result = run_harness([PKG_SHELL, "-c", PREAMBLE + self._pkgutil_stub(root, **options)
                                      + self._uninstall_receipt_block() + forget + "echo DONE\n"],
                                     capture_output=True, text=True)
                log = (root / "pkgutil.log").read_text() if (root / "pkgutil.log").exists() else ""
                self.assertEqual(result.returncode == 0, completes, result.stderr)
                self.assertEqual("DONE" in result.stdout, completes)
                self.assertEqual("--forget com.yuzu.agent" in log, forgets, log)
                if message:
                    self.assertIn(message, result.stderr)
                    self.assertIn("nothing was removed", result.stderr)

    @posix_shell
    def test_restore_lane_comes_from_the_snapshot_only(self) -> None:
        # Governance S8r4-1/S8r4-2: entries another account can create in
        # /usr/local/bin never decide the lane; any loose-lane code in the root-only
        # snapshot (even the core library alone) makes it the loose lane.
        for script in ("preinstall", "postinstall"):
            for case, snapshot_files, live_files, lane in (
                    ("bundle snapshot, planted live agent", [], ["yuzu-agent"], "bundle"),
                    ("snapshot with only the core library", ["libyuzu_agent_core.dylib"], [], "loose"),
                    ("loose snapshot", ["yuzu-agent"], [], "loose"),
                    ("bundle snapshot", [], [], "bundle")):
                with self.subTest(script=script, case=case), \
                        tempfile.TemporaryDirectory(prefix="yuzu_test_restore_lane_") as temporary:
                    root = Path(temporary)
                    recovery = self._recovery_layout(root)
                    for name in snapshot_files:
                        (recovery / "loose").mkdir(exist_ok=True)
                        (recovery / "loose" / name).write_text("previous")
                    for name in live_files:
                        (root / "ul/bin" / name).write_text("planted")
                    result = self._installer_harness(
                        root, script, ("acl_grants_write", "code_directory_trusted", "require_trusted_restore_targets"),
                        f'require_trusted_restore_targets "{recovery}"\necho "LANE=$RESTORE_LANE"\n',
                        modes=self._recovery_modes(root))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"LANE={lane}", result.stdout)

    @macos_userland
    def test_uninstall_removes_plugins_by_name_when_the_manifest_is_stale(self) -> None:
        import hashlib
        receipt = ("usr/local/lib/yuzu/plugins/old.dylib\nusr/local/lib/yuzu/plugins/._old.dylib\n"
                   "usr/local/bin/yuzu-agent\n")
        # (manifest written, installed version, survivors)
        cases = {
            # Stale: the hashes are N's, the bytes O's; removed by name anyway, and
            # the receipt's own plugin with them. The AppleDouble entry names nothing.
            "stale manifest": ("2.0", "1.0", {"third.dylib", "._old.dylib"}),
            # No manifest at all: only the receipt names package plugins.
            "no manifest": (None, "1.0", {"shared.dylib", "modified.dylib", "third.dylib", "._old.dylib"}),
            # A current manifest keeps the hash rule: the operator's modified copy stays.
            "current manifest": ("1.0", "1.0", {"modified.dylib", "old.dylib", "third.dylib", "._old.dylib"}),
        }
        for name, (written, installed, survivors) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_stale_") as temporary:
                root = Path(temporary)
                plugins = root / "ul/lib/yuzu/plugins"
                plugins.mkdir(parents=True)
                for plugin in ("shared.dylib", "modified.dylib", "old.dylib", "third.dylib", "._old.dylib"):
                    (plugins / plugin).write_bytes(f"bytes of {plugin}".encode())
                lib = root / "ul/lib/yuzu"
                if written is not None:
                    (lib / "package-files.list").write_text(
                        f"# package-version {written}\nplugins/shared.dylib\nplugins/modified.dylib\n")
                    recorded = {"shared.dylib": hashlib.sha256(b"bytes of shared.dylib").hexdigest(),
                                "modified.dylib": hashlib.sha256(b"what the package shipped").hexdigest()}
                    (lib / "package-files.sha256").write_text(
                        "".join(f"{digest}  plugins/{plugin}\n" for plugin, digest in recorded.items()))
                stubs = self._pkgutil_stub(root, version=installed) + f"RECEIPT='{receipt}'\n"
                result = self._installer_harness(
                    root, "uninstall.sh",
                    ("plugin_hash_matches", "remove_managed_plugins", "manifest_is_stale", "remove_receipted_plugins"),
                    self._uninstall_plugin_block() + "echo REMOVED\n", stubs=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("REMOVED", result.stdout)
                self.assertEqual({path.name for path in plugins.iterdir()}, survivors)
                self.assertEqual("predates the installed package" in result.stderr, name == "stale manifest")

    @posix_shell
    def test_uninstall_stops_before_forgetting_a_receipt_it_cannot_list(self) -> None:
        # Governance uh8r3-3: a receipt that exists but cannot be listed must stop the
        # uninstall before `pkgutil --forget`, or its plugins are orphaned and the next
        # install refuses them as third-party. No receipt at all is not an error.
        uninstall = (BUILD_PKG.parent / "uninstall.sh").read_text()
        block_at = uninstall.index('if [[ ! -f "$MANIFEST" ]]; then\n')
        self.assertLess(block_at, uninstall.index("pkgutil --forget com.yuzu.agent"))
        for name, manifest, receipt_exists, stops in (
                ("no manifest, unlistable receipt", None, True, True),
                ("stale manifest, unlistable receipt", "2.0", True, True),
                ("no manifest, no receipt", None, False, False)):
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_uninstall_receipt_") as temporary:
                root = Path(temporary)
                plugins = root / "ul/lib/yuzu/plugins"
                plugins.mkdir(parents=True)
                (plugins / "old.dylib").write_text("old")
                if manifest is not None:
                    (root / "ul/lib/yuzu/package-files.list").write_text(
                        f"# package-version {manifest}\nplugins/other.dylib\n")
                stubs = self._pkgutil_stub(root, listed=receipt_exists, files_ok=False)
                body = self._uninstall_plugin_block() + "pkgutil --forget com.yuzu.agent\necho FORGOT\n"
                result = self._installer_harness(
                    root, "uninstall.sh",
                    ("plugin_hash_matches", "remove_managed_plugins", "manifest_is_stale", "remove_receipted_plugins"),
                    body, stubs=stubs)
                log = (root / "pkgutil.log").read_text() if (root / "pkgutil.log").exists() else ""
                if stops:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("cannot list the Installer receipt's files", result.stderr)
                    self.assertNotIn("--forget", log)
                    self.assertNotIn("FORGOT", result.stdout)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("FORGOT", result.stdout)
                    self.assertNotIn("--files", log)
                self.assertTrue((plugins / "old.dylib").exists())

    @posix_shell
    def test_uninstall_manifest_staleness_is_read_from_its_version_header(self) -> None:
        # uh8r4-3: compared with the version read once at the start, never a second
        # pkgutil call that could fail on its own.
        for first_line, receipt_version, stale in (
                ("# package-version 2.0", "1.0", True),
                ("# package-version 1.0", "1.0", False),
                ("plugins/x.dylib", "1.0", False),          # older manifest: no header
                ("# package-version 2.0", "", False)):      # no receipt, or one without a version
            with self.subTest(first_line=first_line, receipt_version=receipt_version), \
                    tempfile.TemporaryDirectory(prefix="yuzu_test_stale_check_") as temporary:
                root = Path(temporary)
                lib = root / "ul/lib/yuzu"
                lib.mkdir(parents=True)
                (lib / "package-files.list").write_text(first_line + "\n")
                stubs = self._pkgutil_stub(root) + f'RECEIPT_VERSION="{receipt_version}"\n'
                result = self._installer_harness(
                    root, "uninstall.sh", ("manifest_is_stale",),
                    "if manifest_is_stale; then echo STALE; else echo CURRENT; fi\n", stubs=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "STALE" if stale else "CURRENT")
                self.assertFalse((root / "pkgutil.log").exists(), "manifest_is_stale must not call pkgutil")

    # ── Governance con8-10: the "preserved" line survives the snapshot's removal ──
    @posix_shell
    def test_preserved_line_prints_after_an_upgrade_only(self) -> None:
        post = (BUILD_PKG.parent / "postinstall").read_text()
        start = post.index("\nretire_legacy_app", post.index("# The previous development bundle lived below")) + 1
        tail = post[start:]
        # r2-L2: not after a lost definition either, whose settings were not kept.
        for name, prior, lost, preserved in (("upgrade", True, 0, True), ("fresh install", False, 0, False),
                                             ("upgrade, definition lost", True, 1, False)):
            upgrade = preserved
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="yuzu_test_preserved_") as temporary:
                root = Path(temporary)
                recovery = self._recovery_layout(root, phase="promoting")
                if not prior:
                    (recovery / "LaunchDaemons/com.yuzu.agent.plist").unlink()
                body = ('retire_legacy_app() { :; }\n'
                        f'recovery="{recovery}"\noutcome="OUTCOME-LINE"\nPROMOTION_ARMED=1\n'
                        f'prior_definition_lost={lost}\n' + tail)
                result = self._installer_harness(root, "postinstall", ("finish_recovery",), body)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("OUTCOME-LINE", result.stdout)
                # finish_recovery really ran: the snapshot and the pointer are gone.
                self.assertFalse(recovery.exists())
                self.assertFalse((root / "state/current-recovery").exists())
                self.assertEqual("service settings were preserved" in result.stdout, upgrade)

    # ── Governance uh8-4 residue: leftover re-derivation temporaries are swept ──
    @posix_shell
    def test_preinstall_sweeps_leftover_rederivation_files(self) -> None:
        pre = (BUILD_PKG.parent / "preinstall").read_text()
        secured = pre.index('secure_payload_parent "$YUZU_LIB" 755\n')
        start = pre.index("rm -f ", secured)
        sweep = pre[start:pre.index("\n", pre.index(".legacy-manifest.*", start)) + 1]
        # Right after YUZU_LIB is secured, and before anything reads the manifest.
        self.assertEqual(pre[secured:start].count("\n"), 2, pre[secured:start])
        self.assertLess(start, pre.index("\ndiscard_stale_manifest\n"))
        with tempfile.TemporaryDirectory(prefix="yuzu_test_sweep_") as temporary:
            lib = Path(temporary) / "lib/yuzu"
            (lib / "plugins").mkdir(parents=True)
            leftovers = (".rederived-manifest.AbC123", ".rederived-hashes.x9", ".still-owned.QQ", ".legacy-manifest.z")
            kept = ("package-files.list", "package-files.sha256", ".package-files.incoming",
                    ".package-files.sha256.incoming", "rederived-manifest.visible")
            for name in leftovers + kept:
                (lib / name).write_text(name)
            result = run_harness([PKG_SHELL, "-c", PREAMBLE + f'YUZU_LIB="{lib}"\n' + sweep + "echo SWEPT\n"],
                                 capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SWEPT", result.stdout)
            self.assertEqual({path.name for path in lib.iterdir()}, set(kept) | {"plugins"})
            # With nothing to sweep the line is still a no-op, never an error.
            result = run_harness([PKG_SHELL, "-c", PREAMBLE + f'YUZU_LIB="{lib}"\n' + sweep + "echo SWEPT\n"],
                                 capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

if __name__ == "__main__":
    unittest.main()
