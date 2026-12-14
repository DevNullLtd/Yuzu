#!/usr/bin/env python3
"""Self-tests for scripts/ci/bounded_git.py, and the check that the lints use it (#9637).

bounded_git.py is the one bounded way the lints run git on the real repository: every call is
bounded, runs without the caller's GIT_* variables (but KEPT_VARS), overrides core.fsmonitor
and core.hooksPath, and a listing refuses a skip-worktree entry the caller reads. Moved here from
tests/test_metadata_action_flavor.py, where the helper began (#9074 to #9728).

What this file proves:

- run_bounded(): a git that overruns is killed and its pipes drained within the bound, whether
  it exits on the kill, leaves a process holding its pipes, has a process write after the kill,
  or ignores the kill (the overrun cases, each retried only when the StallMeter measured a stall
  that could explain a failure); an exception while git runs kills and reaps it;
- run_git(): how each outcome is named (overrun, failure, start failures that are git's, the
  system's or the file system's), with stderr cut to its first line and tail;
- repo_env() and ls_files(), against scratch repositories: the caller's GIT_DIR, GIT_WORK_TREE
  and GIT_INDEX_FILE do not redirect a listing; a configured fsmonitor hook runs on a plain
  `ls-files` but never on ls_files(); `-c` settings passed through the environment are dropped
  and named; a skip-worktree entry the caller reads is refused (set by hand, with a separate git
  directory, and from a sparse checkout with a sparse index), one it does not read is not;
- repo_env() is an allowlist: pathspec switches, repository-local variables, GIT_TRACE,
  GIT_REDIRECT_STDOUT, `-c` settings passed through the environment and a trace2 target in a
  config file all leave a listing whole (each proved on plain git first); git never looks above
  the root for a repository; ls_files() refuses output that is not a `-t` listing and returns
  each path once;
- Callers: every tracked lint under scripts/ and tests/ that lists files with `git ls-files`
  imports this module, or is recorded in SCRATCH_ONLY with why it does not need it; each one that
  imports it makes no other git call of its own on the real repository; and each meson test()
  entry of a caller leaves room for one listing's worst case.

The fsmonitor case needs git 2.36 or later (an older git reads core.fsmonitor as a hook path).
The Callers checks list this repository, so the file needs a git checkout (a source tarball errors).
The script exits non-zero unless every test ran and passed, and none was skipped.
"""
import errno
import inspect
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ci"))  # run as `python3 -I`, which leaves it off
import bounded_git  # noqa: E402
from bounded_git import (GIT_DRAIN, GIT_TIMEOUT, SKIP_WORKTREE_REMEDY, STDERR_HEAD, STDERR_TAIL,  # noqa: E402
                         STORAGE_ERRNOS, SYSTEM_ERRNOS, SYSTEM_WINERRORS, ls_files, repo_env, run_bounded,
                         run_git, stderr_tail)

# How long the self-test's pipe-holding processes live: more than any bound it asserts.
GRANDCHILD_LIFE = 20
# The overrun self-test cases' attempts, (timeout, drain) in seconds, tried in turn (see
# SelfTest.overrun_case), and how many times each case runs: held_pipes once per entry of
# HELD_PIPES_CHILD_EXITS, with the child overrunning and with it exiting at once. "unkillable" is
# the one call whose child ignores the kill. test_overrun_budget_fits_meson_timeout keeps their
# longest run inside meson's timeout, and checks that the test takes its attempts from here.
HELD_PIPES_CHILD_EXITS = (False, True)
OVERRUN_ATTEMPTS = {
    "killed_child": (((1, 0.5), (5, 2)), 1),
    "held_pipes": (((1.5, 0.5), (5, 0.5)), len(HELD_PIPES_CHILD_EXITS)),
    "late_write": (((1, 1.5), (5, 1.5)), 1),
    "unkillable": (((0.5, 0.5),), 1),
}


class StallMeter:
    """While active, records each time a thread of this process that wakes every TICK s went longer without running.

    The overrun self-tests use it to tell a starved test process from a fault in run_bounded. A
    stall is a gap between this thread's wake-ups beyond TICK: the process descheduled, the GIL
    held elsewhere, or the OS timer's granularity (about 16 ms on Windows). It measures its own
    thread, not the caller's, so it can be wrong both ways: the caller stalled alone reads as no
    stall (a failed check then fails: a false red), and this thread stalled alone reads as one
    (a failed check is then retried, which can hide an intermittent fault for one attempt). A
    process starved in many short slices records each late wake-up as its own short stall and
    never sums them, so a run of them never reads as one stall as long as the drain. `clock` is
    for the meter's own test.
    """
    TICK = 0.02

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.stalls = []  # (from, to): clock readings between which the thread did not run, past TICK
        self._last = None
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _note(self, now):
        if now - self._last > self.TICK:
            self.stalls.append((self._last + self.TICK, now))
        self._last = now

    def _run(self):
        while not self._done.wait(self.TICK):
            self._note(self.clock())

    def __enter__(self):
        self._last = self.clock()
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._done.set()
        self._thread.join()
        self._note(self.clock())  # the gap since the last wake-up, read once the thread has stopped
        return False

    def longest(self, start=float("-inf"), end=float("inf")):
        """The longest stall, in seconds, counting only its part between `start` and `end`."""
        return max([0.0] + [min(to, end) - max(since, start) for since, to in self.stalls])


def overrun_verdict(ready, faults, stall, drain):
    """What an overrun self-test attempt shows: "pass", "retry" or "fail".

    `ready` says the case could check what it checks: the child's marker was there by the
    timeout (it had done what the case checks), and for the late-write case the drain read also
    ended at the pipes' close, not at its time limit (every holder of the pipes had exited, the
    writer normally after writing); `faults` are the checks that failed, and a check that needs
    the case ready is made only when it was; `stall` is the StallMeter's longest stall between
    the kill and the call's return. That window holds run_bounded's drain of what the child
    wrote, and after a drain that ran out also its wait for the child. A failed check is retried
    only when that stall was at least the drain, which could explain it; otherwise it fails at
    once, ready or not. With no failed check, a case not ready proves nothing: retried. Besides
    a stall of the caller's thread alone (see StallMeter), two causes are not measured and read
    as a fault (a false red): a child starved on its own, so still exiting when the wait ends
    (its reap check, #10158), and a late writer that died before writing (the stderr check).
    """
    if faults:
        return "retry" if stall >= drain else "fail"
    return "pass" if ready else "retry"


class SelfTest(unittest.TestCase):
    def test_listing_environment_fsmonitor_and_skip_worktree(self):
        """repo_env() and ls_files() against scratch repositories (see the module docstring)."""
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")}
        try:
            with tempfile.TemporaryDirectory(prefix="yuzu_test_bounded_git_") as tmp:
                os.environ["GIT_CEILING_DIRECTORIES"] = str(Path(tmp).parent)
                os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
                os.environ["GIT_CONFIG_NOSYSTEM"] = "1"

                def git(*args, cwd=tmp):
                    r = subprocess.run(["git", "-C", cwd, "-c", "init.defaultBranch=main", "-c", "user.name=t",
                                        "-c", "user.email=t@example.invalid", *args], capture_output=True,
                                       timeout=GIT_TIMEOUT)
                    self.assertEqual(r.returncode, 0, f"git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace')}")
                    return r.stdout

                git("init", "-q", "--template=")
                for rel in ("a/x.txt", "b/y.txt", "new.txt"):
                    (Path(tmp) / rel).parent.mkdir(parents=True, exist_ok=True)
                    (Path(tmp) / rel).write_bytes(b"x\n")
                git("add", "a/x.txt", "b/y.txt")
                self.assertEqual(ls_files(Path(tmp)), ["a/x.txt", "b/y.txt"])
                self.assertEqual(sorted(ls_files(Path(tmp), "--cached", "--others", "--exclude-standard")),
                                 ["a/x.txt", "b/y.txt", "new.txt"])
                self.assertEqual(ls_files(Path(tmp), "--", "b"), ["b/y.txt"])
                # Every GIT_* variable but KEPT_VARS is removed (an allowlist: sec-9637-g8-1). Each
                # case is proved first on plain git, so it cannot pass vacuously, and its listing
                # must come back whole. The pathspec switches make `*.txt` match nothing (UP-9637-3;
                # ICASE changes nothing here); the repository-local ones point git elsewhere; a trace
                # writes into the output; GIT_REDIRECT_STDOUT (read on Windows) sends it to a file.
                self.assertEqual(bounded_git.KEPT_VARS, ("GIT_CEILING_DIRECTORIES", "GIT_CONFIG_GLOBAL",
                                                         "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM"))
                self.assertEqual(bounded_git.SET_VARS, {"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
                                                        "GIT_TERMINAL_PROMPT": "0", "GIT_TRACE2": "0",
                                                        "GIT_TRACE2_EVENT": "0", "GIT_TRACE2_PERF": "0"})
                trace = Path(tmp) / "trace.out"
                redirect = Path(tmp) / "redirect.out"
                cases = {
                    "GIT_LITERAL_PATHSPECS": {"GIT_LITERAL_PATHSPECS": "1"},
                    "GIT_NOGLOB_PATHSPECS": {"GIT_NOGLOB_PATHSPECS": "1"},
                    "GIT_GLOB_PATHSPECS": {"GIT_GLOB_PATHSPECS": "1"},
                    "GIT_ICASE_PATHSPECS": {"GIT_ICASE_PATHSPECS": "1"},
                    "repository-local": {"GIT_DIR": str(Path(tmp) / "nowhere"), "GIT_WORK_TREE": str(Path(tmp) / "b"),
                                         "GIT_INDEX_FILE": str(Path(tmp) / "no-index")},
                    "trace": {"GIT_TRACE": str(trace), "GIT_TRACE2_EVENT": str(trace)},
                    "redirect": {"GIT_REDIRECT_STDOUT": str(redirect)},
                }
                for name, setting in cases.items():
                    with self.subTest(case=name):
                        os.environ.update(setting)
                        try:
                            plain = subprocess.run(["git", "-C", tmp, "ls-files", "*.txt"],  # scratch repository
                                                   capture_output=True, timeout=GIT_TIMEOUT).stdout
                            if name == "trace":  # it writes to its file, not the output
                                self.assertTrue(trace.exists(), "GIT_TRACE did not affect plain git")
                            elif name != "GIT_ICASE_PATHSPECS" and (name != "redirect" or os.name == "nt"):
                                self.assertNotEqual(plain, b"a/x.txt\nb/y.txt\n", f"{name} did not affect plain git")
                            for f in (trace, redirect):
                                if f.exists():
                                    f.unlink()
                            self.assertEqual(ls_files(Path(tmp), "*.txt"), ["a/x.txt", "b/y.txt"])
                            self.assertEqual(bounded_git.run_repo_git(Path(tmp), "ls-files", "-z"),
                                             b"a/x.txt\0b/y.txt\0")
                            self.assertFalse(trace.exists() or redirect.exists(), "a bounded call wrote a trace")
                            named = sorted(k for k in setting if k not in bounded_git.SET_VARS)
                            self.assertEqual(repo_env(Path(tmp))[1], f" (run without the caller's "
                                                                     f"{', '.join(named)})")
                        finally:
                            for key in setting:
                                del os.environ[key]
                self.assertEqual(repo_env(Path(tmp))[1], "")
                # SET_VARS are always set, whatever the caller had, and never named as removed.
                os.environ.update({k: "1" if v == "0" else "0" for k, v in bounded_git.SET_VARS.items()})
                try:
                    env, note = repo_env(Path(tmp))
                    self.assertEqual(({k: env[k] for k in bounded_git.SET_VARS}, note), (bounded_git.SET_VARS, ""))
                finally:
                    for key in bounded_git.SET_VARS:
                        del os.environ[key]

                # A config file git still reads (KEPT_VARS choose it) cannot send a trace2 trace
                # into the output or anywhere else (sec-9637-g8b-1). Plain git proves each setting
                # works: to a file on every system, and to /dev/stdout on POSIX, where it splices
                # trace lines into the listing.
                trace2_file = Path(tmp) / "trace2.out"
                targets = [trace2_file.as_posix()] + (["/dev/stdout"] if os.name != "nt" else [])
                for key in ("normalTarget", "eventTarget", "perfTarget"):
                    for target in targets:
                        with self.subTest(trace2=key, target=target):
                            config = Path(tmp) / "trace2.gitconfig"
                            config.write_text(f"[trace2]\n\t{key} = {target}\n", encoding="utf-8")
                            os.environ["GIT_CONFIG_GLOBAL"] = str(config)
                            try:
                                plain = git("ls-files", "-z")
                                if target == "/dev/stdout":
                                    self.assertNotEqual(plain, b"a/x.txt\0b/y.txt\0", "the trace did not reach stdout")
                                else:
                                    self.assertTrue(trace2_file.exists(), f"trace2.{key} did not write its file")
                                    trace2_file.unlink()
                                self.assertEqual(ls_files(Path(tmp)), ["a/x.txt", "b/y.txt"])
                                self.assertEqual(bounded_git.run_repo_git(Path(tmp), "ls-files", "-z"),
                                                 b"a/x.txt\0b/y.txt\0")
                                self.assertFalse(trace2_file.exists(), "a bounded call wrote a trace2 trace")
                            finally:
                                os.environ["GIT_CONFIG_GLOBAL"] = os.devnull

                # git never looks above root for a repository: a directory that is not one fails,
                # where plain git would find the outer repository and list nothing (chaos-9637-g8b-2).
                inner = Path(tmp) / "inner"
                inner.mkdir()
                self.assertEqual(git("ls-files", cwd=str(inner)), b"")
                with self.assertRaisesRegex(RuntimeError, r"git ls-files failed in .*inner"):
                    ls_files(inner)

                # A configured core.fsmonitor hook runs on a plain `ls-files` (proved first, so
                # the case cannot pass vacuously), but never on ls_files() or run_repo_git().
                marker = Path(tmp) / "fsmonitor-ran"
                hook = Path(tmp) / "fsmonitor-hook"
                # Bytes, so Windows does not write CRLF line endings into the shell script.
                hook.write_bytes(f"#!/bin/sh\necho ran > {shlex.quote(marker.as_posix())}\nexit 1\n".encode())
                hook.chmod(0o755)
                git("config", "core.fsmonitor", shlex.quote(hook.as_posix()))  # git runs it through sh
                git("ls-files")
                self.assertTrue(marker.exists(), "the fsmonitor hook did not run on a plain ls-files")
                marker.unlink()
                self.assertEqual(ls_files(Path(tmp)), ["a/x.txt", "b/y.txt"])
                bounded_git.run_repo_git(Path(tmp), "ls-files")
                self.assertFalse(marker.exists(), "a bounded listing ran the configured fsmonitor hook")
                git("config", "--unset", "core.fsmonitor")

                # `-c` settings passed through the environment (GIT_CONFIG_COUNT and its pairs, or
                # GIT_CONFIG_PARAMETERS) are dropped, and named. Here one excludes new.txt: plain git
                # proves it applies, the bounded listing still lists the file.
                excludes = Path(tmp) / "excludes"
                excludes.write_bytes(b"new.txt\n")
                setting = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.excludesFile",
                           "GIT_CONFIG_VALUE_0": excludes.as_posix()}
                os.environ.update(setting)
                try:
                    self.assertNotIn(b"new.txt", git("ls-files", "--others", "--exclude-standard"))
                    self.assertIn("new.txt", ls_files(Path(tmp), "--others", "--exclude-standard"))
                    self.assertEqual(repo_env(Path(tmp))[1], f" (run without the caller's {', '.join(sorted(setting))})")
                finally:
                    for key in setting:
                        del os.environ[key]

                # A skip-worktree entry is refused, not read as absent, when the caller reads it, and
                # only then. The bit is set by hand here; the sparse-index case below gets it from a
                # sparse checkout.
                git("update-index", "--skip-worktree", "a/x.txt")
                with self.assertRaisesRegex(bounded_git.SkipWorktreeError, r"skip-worktree entries .*'a/x\.txt'") as cm:
                    ls_files(Path(tmp))
                self.assert_remedy(str(cm.exception))
                # Its own type, so a caller that walks the tree when git fails can refuse to walk here.
                self.assertIs(type(cm.exception), bounded_git.SkipWorktreeError)
                # Not a RuntimeError, so `except RuntimeError: walk()` or `skipTest` cannot swallow it.
                self.assertFalse(issubclass(bounded_git.SkipWorktreeError, RuntimeError))
                self.assertEqual(ls_files(Path(tmp), reads=lambda p: p.startswith("b/")), ["a/x.txt", "b/y.txt"])
                with self.assertRaisesRegex(bounded_git.SkipWorktreeError, r"skip-worktree entries .*'a/x\.txt'"):
                    ls_files(Path(tmp), reads=lambda p: p.startswith("a/"))

                # The same with the repository's git directory kept apart from its work tree.
                sep = os.path.join(tmp, "sep")
                git("init", "-q", "--template=", "--separate-git-dir", os.path.join(tmp, "sep.git"), sep)
                (Path(sep) / "a").mkdir(parents=True)
                (Path(sep) / "a/x.txt").write_bytes(b"x\n")
                git("add", "a/x.txt", cwd=sep)
                self.assertEqual(ls_files(Path(sep)), ["a/x.txt"])
                git("update-index", "--skip-worktree", "a/x.txt", cwd=sep)
                with self.assertRaisesRegex(bounded_git.SkipWorktreeError, r"skip-worktree entries .*'a/x\.txt'") as cm:
                    ls_files(Path(sep))
                self.assert_remedy(str(cm.exception))

                # A cone-mode sparse checkout with a sparse index: git collapses the directory into
                # one index entry, and `ls-files` must still list its files as S.
                sparse = os.path.join(tmp, "sparse")
                git("init", "-q", "--template=", sparse)
                for rel in ("a/x.txt", "docs/x.md"):
                    (Path(sparse) / rel).parent.mkdir(parents=True)
                    (Path(sparse) / rel).write_bytes(b"x\n")
                git("add", ".", cwd=sparse)
                git("commit", "-q", "-m", "fixture", cwd=sparse)
                git("sparse-checkout", "init", "--cone", "--sparse-index", cwd=sparse)
                git("sparse-checkout", "set", "docs", cwd=sparse)
                self.assertFalse((Path(sparse) / "a/x.txt").exists())
                # The index really is sparse: the directory is one collapsed entry.
                self.assertIn(b"S a/\n", git("ls-files", "--sparse", "-t", cwd=sparse))
                with self.assertRaisesRegex(bounded_git.SkipWorktreeError, r"skip-worktree entries .*'a/x\.txt'") as cm:
                    ls_files(Path(sparse))
                self.assert_remedy(str(cm.exception))
                self.assertEqual(ls_files(Path(sparse), reads=lambda p: p.startswith("docs/")),
                                 ["a/x.txt", "docs/x.md"])
        finally:
            # Drop every GIT_* (ours and any the test left), then restore the caller's own.
            for k in [k for k in os.environ if k.startswith("GIT_")]:
                del os.environ[k]
            os.environ.update(saved)

    def test_ls_files_refuses_output_that_is_not_a_listing(self):
        """An entry without a `-t` tag and a space (a trace or a wrapper writing to stdout) is refused."""
        for out in (b"H a\0trace: something\0", b"H a\0X b\0", b"H\0", b"Hab\0"):
            with self.subTest(out=out), mock.patch("bounded_git.repo_env", return_value=({}, "")), \
                    mock.patch("bounded_git.run_git", return_value=out), \
                    self.assertRaisesRegex(RuntimeError, "not its `-t` listing"):
                ls_files(ROOT)
        with mock.patch("bounded_git.repo_env", return_value=({}, "")), \
                mock.patch("bounded_git.run_git", return_value=b"H a\0? b c\0S d\0"):
            self.assertEqual(ls_files(ROOT, reads=lambda p: False), ["a", "b c", "d"])

    def test_a_failed_kill_still_ends_in_a_bounded_overrun(self):
        """An OSError from the kill at the timeout (the child already gone, say) is not a start failure."""
        py = sys.executable
        with mock.patch.object(subprocess.Popen, "kill", autospec=True, side_effect=OSError(errno.ESRCH, "gone")):
            start = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                run_bounded([py, "-c", "import time; time.sleep(3)"], timeout=0.5, drain=0.5)
            self.assertLess(time.monotonic() - start, 10)

    def test_ls_files_returns_each_path_once(self):
        """A conflicted path, listed once per stage (`M` three times), comes back once, in order (UP-9637-5)."""
        with mock.patch("bounded_git.repo_env", return_value=({}, "")), \
                mock.patch("bounded_git.run_git", return_value=b"H a\0M f\0M f\0M f\0H g\0"):
            self.assertEqual(ls_files(ROOT), ["a", "f", "g"])

    def test_input_and_an_exception_while_git_runs(self):
        """`input` reaches stdin; an exception while the child runs kills and reaps it (UP-9728-5)."""
        py = sys.executable
        self.assertEqual(run_bounded([py, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"],
                                     input=b"abc"), b"ABC")
        self.assertEqual(run_bounded([py, "-c", "import sys; sys.stdout.write(repr(sys.stdin.read()))"]), b"''")
        started = []
        real_popen = subprocess.Popen

        def popen_spy(*a, **kw):
            started.append(real_popen(*a, **kw))
            return started[-1]

        for exc in (OSError(errno.EBADF, "Bad file descriptor"), KeyboardInterrupt()):
            started.clear()
            with self.subTest(exc=type(exc).__name__), \
                    mock.patch.object(subprocess.Popen, "communicate", autospec=True, side_effect=exc), \
                    mock.patch.object(subprocess, "Popen", side_effect=popen_spy), \
                    self.assertRaises(type(exc)) as cm:
                run_bounded([py, "-c", "import time; time.sleep(60)"], drain=5)
            self.assertEqual(len(started), 1)
            self.assertIsNotNone(started[0].returncode, "the child was left running or unreaped")
            if isinstance(exc, OSError):
                self.assertIsInstance(cm.exception, bounded_git.OutputReadError)
                self.assertEqual(cm.exception.errno, errno.EBADF)

    def test_repo_env_folds_case_only_on_windows(self):
        """Windows reads environment names in any case, so `Git_Dir` is removed there; POSIX git ignores it."""
        env = {"Git_Dir": "/elsewhere", "git_config_count": "1", "GIT_WORK_TREE": "/w", "PATH": "/bin",
               "git_config_global": "/g"}
        with mock.patch.object(os, "environ", env):
            with mock.patch.object(os, "name", "nt"):
                on_windows = repo_env()
            with mock.patch.object(os, "name", "posix"):
                on_posix = repo_env()
        added = bounded_git.SET_VARS
        self.assertEqual(on_windows, ({"PATH": "/bin", "git_config_global": "/g", **added},
                                      " (run without the caller's GIT_WORK_TREE, Git_Dir, git_config_count)"))
        self.assertEqual(on_posix, ({"Git_Dir": "/elsewhere", "git_config_count": "1", "PATH": "/bin",
                                     "git_config_global": "/g", **added},
                                    " (run without the caller's GIT_WORK_TREE)"))

    def assert_remedy(self, message):
        """The skip-worktree remedy: what it must say, and no command that discards the edits a bit can hide."""
        self.assertIn(SKIP_WORKTREE_REMEDY, message)
        # Hard-coded in full, so any edit to SKIP_WORKTREE_REMEDY must be repeated here: the
        # fragments below alone let a condition such as "If no worktree ... needs" be dropped.
        self.assertEqual(SKIP_WORKTREE_REMEDY, (
            "`git sparse-checkout disable` clears the bits, restores missing files and keeps local edits. It also "
            "sets extensions.worktreeConfig in the repository's config and writes its sparse settings, switched "
            "off, to the worktree's config.worktree. If no worktree of the repository needs a config.worktree of "
            "its own, `git config --unset extensions.worktreeConfig` undoes that (unless it was set before: "
            "`git config extensions.worktreeConfig`, run before the disable, shows whether it was). To "
            "check, look for config.worktree files under `git rev-parse --git-common-dir` (the main worktree's at "
            "its top, a linked worktree's under worktrees/<name>/): one holding anything but the switched-off "
            "sparse settings is needed. In a submodule, the disable also moves core.worktree from the "
            "repository's config into that config.worktree, so the file is then needed and "
            "extensions.worktreeConfig must stay set"))
        for wording in ("`git sparse-checkout disable`", "keeps local edits",
                        "sets extensions.worktreeConfig in the repository's config",
                        "to the worktree's config.worktree", "`git config --unset extensions.worktreeConfig`",
                        "look for config.worktree files under `git rev-parse --git-common-dir`",
                        "In a submodule, the disable also moves core.worktree from the repository's config into "
                        "that config.worktree, so the file is then needed and extensions.worktreeConfig must "
                        "stay set"):
            self.assertIn(wording, message)
        for destructive in ("git checkout", "git switch", "git read-tree", "git reset", "git restore", "git stash",
                            "git clean", "git rm", "--force", "--hard", " -f "):
            self.assertNotIn(destructive, message)

    def overrun_case(self, attempts, attempt):
        """Run one overrun case: attempt(timeout, drain) for each pair in `attempts` until one passes.

        attempt() returns overrun_verdict()'s (ready, faults, stall). A "fail" fails at once, a
        "retry" moves on to the next pair, and either message gives every attempt's facts so far.
        """
        history = []
        for timeout, drain in attempts:
            ready, faults, stall = attempt(timeout, drain)
            verdict = overrun_verdict(ready, faults, stall, drain)
            if verdict == "pass":
                return
            if faults:
                history.append(f"{timeout} s timeout: {'; '.join(faults)} (the longest stall the meter measured "
                               f"between the kill and the return was {stall:.2f} s, against the {drain} s drain)")
            else:
                history.append(f"{timeout} s timeout: the case was not ready (its child's marker was late, "
                               "or the late-write drain read ran out of time)")
            if verdict == "fail":
                self.fail("a fault in run_bounded, or a child starved on its own, a late writer that died before "
                          "writing, or the test's thread stalled alone (none is measured: a re-run tells them "
                          "apart), as no stall the meter measured as long as the drain explains it: "
                          + " | ".join(history))
        self.fail("not conclusive: on every attempt the case was not ready or the meter measured a stall as long "
                  "as the drain (a loaded runner, or a fault that coincided with such a stall; re-run): "
                  + " | ".join(history))

    def test_git_overrun_and_failure_are_errors(self):
        py = sys.executable
        # The Popen run_bounded makes, when it kills it, and how each of its reads ended ("ran out",
        # "returned" or "raised"), in the spied cases.
        procs, kills, outcomes = [], [], []
        real_popen, real_kill, real_communicate = subprocess.Popen, subprocess.Popen.kill, subprocess.Popen.communicate

        def overrun(argv, timeout, drain, after_kill=None):
            """run_bounded(argv), which must overrun, under the spies and a StallMeter: (its stderr, the stall)."""
            procs.clear()
            kills.clear()
            outcomes.clear()
            waits = []  # the timeout of each communicate() run_bounded makes
            # For each communicate(): how many kills came before it, and whether stderr was still
            # open (on Windows its reader thread closes it at EOF, so that is not checked there).
            order = []

            def communicate_spy(proc, *args, **kwargs):
                waits.append(kwargs.get("timeout"))
                order.append((len(kills), os.name == "nt" or not proc.stderr.closed))
                outcomes.append("raised")  # unless it returns or runs out of time, below
                try:
                    result = real_communicate(proc, *args, **kwargs)
                except subprocess.TimeoutExpired:
                    outcomes[-1] = "ran out"
                    raise
                outcomes[-1] = "returned"
                return result

            def popen_spy(*args, **kwargs):
                procs.append(real_popen(*args, **kwargs))
                return procs[-1]

            def kill_spy(proc):
                kills.append(time.monotonic())
                real_kill(proc)
                if after_kill:
                    after_kill()

            start = time.monotonic()
            with StallMeter() as meter:
                # kill and communicate are patched on the real class first: once Popen is the mock,
                # they would not be.
                with mock.patch.object(subprocess.Popen, "kill", autospec=True, side_effect=kill_spy), \
                        mock.patch.object(subprocess.Popen, "communicate", autospec=True,
                                          side_effect=communicate_spy), \
                        mock.patch.object(subprocess, "Popen", side_effect=popen_spy), \
                        self.assertRaises(subprocess.TimeoutExpired) as cm:
                    run_bounded(argv, timeout=timeout, drain=drain)
                returned = time.monotonic()
            self.assertGreaterEqual(returned - start, timeout, "the call returned before its timeout")
            self.assertLess(returned - start, GRANDCHILD_LIFE - 5)
            self.assertEqual(len(procs), 1)
            self.assertEqual(len(kills), 1, "run_bounded did not kill the overrunning child once")
            # Timing-free: the reads are given the timeout, then the whole drain, never less.
            self.assertEqual(waits, [timeout, drain], "run_bounded's reads were not given the timeout, then the drain")
            # Nor may a read fail with anything but its time running out while run_bounded goes on.
            self.assertNotIn("raised", outcomes, f"a read run_bounded made raised an error, and run_bounded went on "
                                                 f"(how each read ended: {outcomes})")
            # And the drain read came after the kill, on a stderr nothing had closed (not checked on
            # Windows, above): so a run_bounded that kills late, or closes the pipes itself first,
            # does not pass by luck. (A read of its own that throws bytes away is not seen here: the
            # late-write case catches it only when that read took bytes the drain should have had.)
            self.assertEqual(order, [(0, True), (1, True)],
                             f"run_bounded did not read, then kill, then read the still-open stderr: got {order}, "
                             "each read as (kills so far, stderr still open; always True on Windows); "
                             "want (0, True) then (1, True)")
            return cm.exception.stderr, meter.longest(kills[0], returned)

        # A child that overruns: killed and reaped, and its stderr so far kept. Each case runs at
        # most twice, and overrun_verdict() decides from facts run_bounded cannot change:
        # - the child's own marker file, created once it has flushed its stderr or started its
        #   grandchild. A check of what the child wrote is made only when the case is ready (the
        #   marker exists, see overrun_verdict()): no marker by the timeout (a slow start) proves
        #   nothing and is retried with more time.
        #   The child normally starts in well under a second, so the retry costs time only then.
        # - a StallMeter's longest stall between the kill and the return, the window in which
        #   run_bounded drains the pipes. A failed check is retried only when that stall was at
        #   least the drain: the test process may then not have run to read what was written
        #   (UP-9728-3). Any other failure, ready or not, fails at once, so a retry does not hide
        #   an intermittent loss of the stderr (bci-9692-2) unless it coincides with such a stall;
        #   the late-write case below catches a lost drain read with no stall at all.
        # The timing checks fail at once. A stall cannot make a call return early, so the lower
        # bound holds under any load; the upper bound leaves the longest correct attempt (a 5 s
        # timeout and two 2 s drains) 6 s of margin, so only a stall of over 6 s inside one call
        # trips it. overrun() also checks, without timing, that the reads came before and after the
        # kill, the one after it on a stderr still open (POSIX), that it was given the whole drain,
        # and that none raised.
        def killed_child(timeout, drain):
            with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
                marker = os.path.join(tmp, "ready")
                # drain < timeout, so a run_bounded that swapped the two is caught by the elapsed check.
                err, stall = overrun([py, "-c", "import sys, time; sys.stderr.write('waiting'); sys.stderr.flush(); "
                                      f"open({marker!r}, 'w').close(); time.sleep(60)"], timeout, drain)
                ready = os.path.exists(marker)
            faults = []
            # returncode, not poll(): a poll() here would reap a child run_bounded left unreaped.
            if procs[0].returncode is None:
                faults.append("the overrunning child was not killed and reaped")
            if ready and err != b"waiting":
                faults.append(f"its stderr so far was not kept: {err!r}")
            return ready, faults, stall

        self.overrun_case(OVERRUN_ATTEMPTS["killed_child"][0], killed_child)

        # A child that starts a process holding its pipes, then overruns, or exits at once (the
        # holder alone keeps the call waiting): the call still returns once the drain runs out
        # (on Windows, subprocess.run() would wait for it), with the child reaped and, on POSIX,
        # the pipes closed and the stderr read so far kept. The grandchild holds the pipes until
        # the test creates a stop file or removes the scratch directory, or GRANDCHILD_LIFE
        # seconds pass, well past the bound asserted in overrun(); it is stopped that way even
        # when the child was killed before it could say it had started one, and no pid is ever
        # signalled. The drain always runs out here, so it stays 0.5 s on the retry too, keeping
        # the file inside meson's timeout.
        def held_pipes(child_exits):
            def attempt(timeout, drain):
                with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
                    spawned, stop = os.path.join(tmp, "spawned"), os.path.join(tmp, "stop")
                    holder = (f"import os, time\nend = time.monotonic() + {GRANDCHILD_LIFE}\n"
                              f"while time.monotonic() < end and os.path.isdir({tmp!r}) "
                              f"and not os.path.exists({stop!r}):\n    time.sleep(0.05)\n")
                    child = ("import subprocess, sys, time\n"
                             "sys.stderr.write('started'); sys.stderr.flush()\n"
                             f"subprocess.Popen([sys.executable, '-c', {holder!r}], stdout=sys.stdout, "
                             "stderr=sys.stderr)\n"
                             f"open({spawned!r}, 'w').close()\n"
                             + ("" if child_exits else f"time.sleep({GRANDCHILD_LIFE})\n"))
                    try:
                        err, stall = overrun([py, "-c", child], timeout, drain)
                    finally:
                        Path(stop).touch()
                    ready = os.path.exists(spawned)
                faults = []
                if procs[0].returncode is None:
                    faults.append("the child was not reaped")
                if os.name != "nt":  # Windows' reader threads keep the pipes and the stderr
                    if not (procs[0].stdout.closed and procs[0].stderr.closed):
                        faults.append("the pipes were not closed after the drain ran out")
                    if ready and err != b"started":
                        faults.append(f"its stderr so far was not kept: {err!r}")
                return ready, faults, stall
            return attempt

        for child_exits in HELD_PIPES_CHILD_EXITS:
            with self.subTest(child_exits=child_exits):
                self.overrun_case(OVERRUN_ATTEMPTS["held_pipes"][0], held_pipes(child_exits))

        # A child whose stderr gets more after the kill: its grandchild, holding the pipes, writes
        # once the test sees run_bounded kill the child, then exits, closing them. Only the drain
        # can read those bytes, so a run_bounded that skips its drain read, or ends it before that
        # close, fails here with no stall involved (one that cuts its time short or kills late fails
        # in overrun(), as, on POSIX, does one that closes the pipes itself). A correct drain read
        # ends at that close, after the write, and the stderr check is made only when it did: a
        # drain read that ran out of time (the writer starved past it, or the test process stalled
        # for it) proves nothing and is retried.
        def late_write(timeout, drain):
            with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
                spawned, killed = os.path.join(tmp, "spawned"), os.path.join(tmp, "killed")
                writer = (f"import os, sys, time\nend = time.monotonic() + {GRANDCHILD_LIFE}\n"
                          f"while time.monotonic() < end and os.path.isdir({tmp!r}) "
                          f"and not os.path.exists({killed!r}):\n    time.sleep(0.01)\n"
                          f"if os.path.exists({killed!r}):\n"
                          "    sys.stderr.write('late'); sys.stderr.flush()\n")
                child = ("import subprocess, sys, time\n"
                         "sys.stderr.write('started'); sys.stderr.flush()\n"
                         f"subprocess.Popen([sys.executable, '-c', {writer!r}], stdout=sys.stdout, "
                         "stderr=sys.stderr)\n"
                         f"open({spawned!r}, 'w').close()\n"
                         f"time.sleep({GRANDCHILD_LIFE})\n")
                err, stall = overrun([py, "-c", child], timeout, drain, after_kill=Path(killed).touch)
                ready = os.path.exists(spawned) and outcomes == ["ran out", "returned"]
            faults = []
            if procs[0].returncode is None:
                faults.append("the child was not reaped")
            if ready and err != b"startedlate":
                faults.append("the stderr written after the kill was not all read (or the writer died before "
                              f"writing it): {err!r}")
            return ready, faults, stall

        self.overrun_case(OVERRUN_ATTEMPTS["late_write"][0], late_write)

        # A child that does not exit when killed (as a git in uninterruptible I/O would not):
        # the call still returns after the drain and the wait, leaving the child unreaped.
        started = []
        (unkillable_timeout, unkillable_drain), = OVERRUN_ATTEMPTS["unkillable"][0]
        with mock.patch.object(subprocess.Popen, "kill", autospec=True, side_effect=started.append):
            start = time.monotonic()
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    run_bounded([py, "-c", f"import time; time.sleep({GRANDCHILD_LIFE})"],
                                timeout=unkillable_timeout, drain=unkillable_drain)
                self.assertLess(time.monotonic() - start, GRANDCHILD_LIFE - 5)
                self.assertEqual(len(started), 1, "run_bounded did not try to kill the overrunning child")
            finally:
                for proc in started:
                    real_kill(proc)
                    proc.wait()
        # A child that fails: its exit status and stderr kept.
        with self.assertRaises(subprocess.CalledProcessError) as cm:
            run_bounded([py, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"])
        self.assertEqual((cm.exception.returncode, cm.exception.stderr), (3, b"boom"))
        self.assertEqual(run_bounded([py, "-c", "print('ok')"]).strip(), b"ok")

        # How run_git names each outcome.
        timeout = subprocess.TimeoutExpired(["git"], GIT_TIMEOUT)
        with mock.patch("bounded_git.run_bounded", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, rf"git ls-files did not finish within {GIT_TIMEOUT} s in ") as cm:
                run_git(ROOT, "ls-files")
            self.assertNotIn("stderr so far", str(cm.exception))
            self.assertIn("it was killed, but it or a process it started may still be running", str(cm.exception))
        timeout = subprocess.TimeoutExpired(["git"], GIT_TIMEOUT, stderr=b"waiting for fsmonitor")
        with mock.patch("bounded_git.run_bounded", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, r"within \d+ s in .*; its stderr so far: waiting for fsmonitor$"):
                run_git(ROOT, "ls-files")
            # An overrun carries the `note`, after the stderr.
            with self.assertRaisesRegex(RuntimeError, r"; its stderr so far: waiting for fsmonitor \(NOTE\)$"):
                run_git(ROOT, "ls-files", note=" (NOTE)")
        # A flood of stderr keeps only its first line (cut to STDERR_HEAD) and its tail, on a
        # timeout and on a failure (sec-9728-2: a hook's banner on the first line survives).
        flood = b"hook: refusing\n" + b"x" * (STDERR_TAIL + 500) + b"\nfatal: END"
        for exc in (subprocess.TimeoutExpired(["git"], GIT_TIMEOUT, stderr=flood),
                    subprocess.CalledProcessError(1, ["git"], stderr=flood)):
            with self.subTest(exc=type(exc).__name__), mock.patch("bounded_git.run_bounded", side_effect=exc), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files")
            msg = str(cm.exception)
            total = len(flood)
            self.assertIn(f"hook: refusing [{total - len('hook: refusing') - STDERR_TAIL} of {total} characters "
                          f"dropped after the first line] ...{'x' * (STDERR_TAIL - 11)}\nfatal: END", msg)
            self.assertNotIn("x" * STDERR_TAIL, msg)
        one_line = b"y" * (STDERR_TAIL + 500)  # no newline: the head is the line's first STDERR_HEAD characters
        self.assertEqual(stderr_tail(one_line), f"{'y' * STDERR_HEAD} [{300} of {STDERR_TAIL + 500} characters "
                                                f"dropped after the first line] ...{'y' * STDERR_TAIL}")
        self.assertEqual(stderr_tail(b"z" * (STDERR_TAIL + 1)), "z" * (STDERR_TAIL + 1))  # head + tail hold it all
        self.assertEqual(stderr_tail(b"  short\n"), "short")
        self.assertEqual(stderr_tail(None), "")
        failed = subprocess.CalledProcessError(128, ["git"], stderr=b"fatal: not a git repository")
        with mock.patch("bounded_git.run_bounded", side_effect=failed):
            with self.assertRaisesRegex(RuntimeError, "git ls-files failed in .*: fatal: not a git repository; this") as cm:
                run_git(ROOT, "ls-files")
            self.assertEqual(str(cm.exception), f"git ls-files failed in {ROOT} (exit status 128): fatal: not a git "
                                                f"repository; this lint needs a git checkout")
            self.assertNotIn("repository-local", str(cm.exception))
            with self.assertRaisesRegex(RuntimeError, r"not a git repository \(run without the caller's "
                                                      r"repository-local GIT_DIR\); this"):
                run_git(ROOT, "ls-files", note=" (run without the caller's repository-local GIT_DIR)")
        # A git killed by a signal (the OOM killer, say) is named as that (UP-9637-4).
        killed = subprocess.CalledProcessError(-9, ["git"], stderr=b"")
        with mock.patch("bounded_git.run_bounded", side_effect=killed), self.assertRaises(RuntimeError) as cm:
            run_git(ROOT, "ls-files")
        self.assertEqual(str(cm.exception), f"git ls-files failed in {ROOT} (killed by signal 9)")
        # An OSError while git ran (reading its pipes) is not a failure to start it (con-9637-2).
        read_error = bounded_git.OutputReadError(errno.EIO, "Input/output error")
        with mock.patch("bounded_git.run_bounded", side_effect=read_error), self.assertRaises(RuntimeError) as cm:
            run_git(ROOT, "ls-files", note=" (NOTE)")
        self.assertEqual(str(cm.exception), f"git ls-files started in {ROOT}, but reading its output failed: "
                                            f"{read_error} (NOTE); it was sent a kill, but it or a process it started "
                                            f"(on Windows, the git under Git for Windows' launcher) may still be "
                                            f"running")
        # On Windows a failed pipe read inside communicate() is printed by its reader thread and the
        # output comes back as None; that is a failed read too, not an empty success (xp-9637-g8-3).
        py = sys.executable
        with mock.patch.object(subprocess.Popen, "communicate", autospec=True, return_value=(None, b"")), \
                self.assertRaises(bounded_git.OutputReadError) as lost:
            run_bounded([py, "-c", "pass"])
        self.assertFalse(lost.exception.killed)  # the child had exited: nothing was killed
        with mock.patch("bounded_git.run_bounded", side_effect=lost.exception), self.assertRaises(RuntimeError) as cm:
            run_git(ROOT, "ls-files")
        self.assertEqual(str(cm.exception), f"git ls-files started in {ROOT}, but reading its output failed: "
                                            f"{lost.exception}")
        missing = FileNotFoundError(2, "No such file or directory", "git")
        with mock.patch("bounded_git.run_bounded", side_effect=missing):
            with self.assertRaisesRegex(RuntimeError, r"git could not be started for `git ls-files` in .*No such "
                                                      r"file.*; this lint needs git$"):
                run_git(ROOT, "ls-files")
        # git present but unusable, or a fault on its path, is still git's (on Windows a git.exe that
        # is not a program is EINVAL; EBADARCH is macOS's); a system limit is not, and says so.
        git_faults = [errno.EACCES, errno.EPERM, errno.ENOEXEC, errno.ELOOP, errno.ENOTDIR, errno.ENAMETOOLONG,
                      errno.EINVAL] + [getattr(errno, n) for n in ("ETXTBSY", "EBADARCH") if hasattr(errno, n)]
        for code in git_faults:
            error = OSError(code, os.strerror(code))
            with self.subTest(errno=errno.errorcode[code]), \
                    mock.patch("bounded_git.run_bounded", side_effect=error), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files")
            self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: {error}; "
                                                f"this lint needs git")
        # A start failure carries no `note` (it is not about the removed variables).
        with mock.patch("bounded_git.run_bounded", side_effect=OSError("no errno")), \
                self.assertRaisesRegex(RuntimeError, r": no errno; this lint needs git$") as cm:
            run_git(ROOT, "ls-files", note=" (NOTE)")
        self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: no errno; this "
                                            f"lint needs git")
        # A real start failure: the only PATH entry is a file, so exec fails with ENOTDIR. Not on
        # Windows, nor when the scratch path holds the PATH separator, which would split the entry.
        with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
            path_file = os.path.join(tmp, "file")
            if os.name != "nt" and os.pathsep not in path_file:
                Path(path_file).touch()
                with self.assertRaisesRegex(RuntimeError, r"Not a directory.*; this lint needs git$"):
                    run_git(ROOT, "ls-files", env={"PATH": path_file})
        self.assertEqual(set(SYSTEM_ERRNOS), {errno.EMFILE, errno.ENFILE, errno.E2BIG, errno.ENOMEM, errno.EAGAIN})
        self.assertEqual(SYSTEM_WINERRORS, (14, 155, 1450, 1451, 1452, 1453, 1454, 1455))
        # On Windows CPython reports these as EINVAL, the errno of a git.exe that is not a program,
        # so only the Windows code tells them apart (set by hand here, as only Windows sets it).
        system_errors = [OSError(code, os.strerror(code)) for code in SYSTEM_ERRNOS]
        for winerror in SYSTEM_WINERRORS:
            system_errors.append(OSError(errno.EINVAL, os.strerror(errno.EINVAL)))
            system_errors[-1].winerror = winerror
        for error in system_errors:
            with self.subTest(errno=errno.errorcode[error.errno], winerror=getattr(error, "winerror", None)), \
                    mock.patch("bounded_git.run_bounded", side_effect=error), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files", note=" (NOTE)")  # a start failure carries no note
            self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: {error}; "
                                                f"the system could not start a process, which is not a fault of "
                                                f"git (the error says why)")
        # A fault of the file system git is on (UP-9728-g8-2): named as that, not as a missing git.
        expected_storage = {errno.EIO, errno.ENOTCONN} | ({errno.ESTALE} if hasattr(errno, "ESTALE") else set())
        self.assertEqual(set(STORAGE_ERRNOS), expected_storage)
        self.assertFalse(set(STORAGE_ERRNOS) & set(SYSTEM_ERRNOS))
        for code in STORAGE_ERRNOS:
            error = OSError(code, os.strerror(code))
            with self.subTest(errno=errno.errorcode[code]), mock.patch("bounded_git.run_bounded", side_effect=error), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files", note=" (NOTE)")
            self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: {error}; "
                                                f"the file system holding git failed (a failing disk, a stale network "
                                                f"handle or a dead mount), which is not a fault of git")
        # A value the OS cannot pass to a process is named as that, not as a missing git: a NUL
        # in an argument (real, not mocked), and a value that cannot be encoded.
        with self.assertRaisesRegex(RuntimeError, r"git could not be started for `git ls-files` in .*; an argument "
                                                  r"or environment value cannot be passed to a process$") as cm:
            run_git(ROOT, "ls-files", "a\0b", note=" (NOTE)")
        # The whole message, so a `note` anywhere in it fails (CPython says "byte" on POSIX, "character" on Windows).
        self.assertRegex(str(cm.exception), rf"\Agit could not be started for `git ls-files` in {re.escape(str(ROOT))}: "
                                            rf"embedded null (byte|character); an argument or environment value cannot "
                                            rf"be passed to a process\Z")
        unencodable = UnicodeEncodeError("utf-8", "\udcff", 0, 1, "surrogates not allowed")
        with mock.patch("bounded_git.run_bounded", side_effect=unencodable):
            with self.assertRaisesRegex(RuntimeError, r"surrogates not allowed; an argument or environment value"):
                run_git(ROOT, "ls-files")

        # Every git call is bounded and overrides core.fsmonitor.
        with mock.patch("bounded_git.run_bounded", wraps=run_bounded) as spy:
            ls_files(ROOT)
        self.assertTrue(spy.call_args_list)
        for call in spy.call_args_list:
            self.assertEqual(call.kwargs.get("timeout"), GIT_TIMEOUT, call)
            argv = call.args[0]
            self.assertEqual(argv[:6], ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C"],
                             call)

    def test_overrun_retry_rule(self):
        """overrun_verdict(): a failed check is retried only under a stall at least as long as the drain."""
        self.assertEqual(overrun_verdict(False, [], 0.0, 0.5), "retry")
        self.assertEqual(overrun_verdict(False, ["x"], 0.0, 0.5), "fail")
        self.assertEqual(overrun_verdict(False, ["x"], 0.5, 0.5), "retry")
        self.assertEqual(overrun_verdict(True, [], 9.0, 0.5), "pass")
        self.assertEqual(overrun_verdict(True, ["x"], 0.49, 0.5), "fail")
        self.assertEqual(overrun_verdict(True, ["x"], 0.5, 0.5), "retry")
        self.assertEqual(overrun_verdict(True, ["x"], 1.9, 2), "fail")

    def test_stall_meter_records_stalls(self):
        """StallMeter records a gap past TICK, including the last one, and counts only its part in a window."""
        caller, now = threading.current_thread(), [0.0]

        def clock():  # the meter's thread sees half a TICK pass per wake-up, the caller a second
            now[0] += 1.0 if threading.current_thread() is caller and now[0] else StallMeter.TICK / 2
            return now[0]

        with StallMeter(clock=clock) as meter:
            time.sleep(0.1)  # some wake-ups, none late
        self.assertEqual(len(meter.stalls), 1, meter.stalls)  # only the gap __exit__ read
        since, to = meter.stalls[0]
        self.assertEqual(to, now[0])
        self.assertAlmostEqual(to - since, 1.0 - StallMeter.TICK, places=9)
        meter.stalls = [(1.0, 2.0), (5.0, 5.3)]
        self.assertAlmostEqual(meter.longest(), 1.0, places=9)
        self.assertAlmostEqual(meter.longest(1.5, 10), 0.5, places=9)
        self.assertAlmostEqual(meter.longest(5.1, 5.2), 0.1, places=9)
        self.assertEqual(meter.longest(3, 4), 0.0)

    def test_stall_meter_sees_a_held_gil(self):
        """A real StallMeter reads a stall while its thread cannot run (the GIL held); load only lengthens it."""
        old = sys.getswitchinterval()
        sys.setswitchinterval(5)  # the busy loop below keeps the GIL, so the meter's thread cannot run
        try:
            with StallMeter() as busy:
                time.sleep(0.1)  # let the thread start and tick
                end = time.monotonic() + 0.8
                while time.monotonic() < end:
                    pass
        finally:
            sys.setswitchinterval(old)
        self.assertGreaterEqual(busy.longest(), 0.5, "a held GIL did not read as a stall")

    def meson_timeout(self):
        """The timeout tests/meson.build sets on this file's test() entry, in seconds."""
        text = (ROOT / "tests/meson.build").read_text(encoding="utf-8")
        block = re.search(r"test\('bounded git helper',(.*?)\n\)", text, re.DOTALL)
        self.assertIsNotNone(block, "this file's test() entry was not found in tests/meson.build")
        # The entry must end at its own closing line, or the timeout read would be the next entry's.
        self.assertNotRegex(block.group(1), r"\btest\(", "this file's test() entry does not end on its own line")
        m = re.search(r"\btimeout:\s*(\d+)", block.group(1))
        self.assertIsNotNone(m, "this file's test() entry sets no timeout")
        return int(m.group(1))

    def test_git_bound_stays_under_meson_timeout(self):
        """One hung listing's worst case (LISTING_WORST_CASE) and MESON_MARGIN more end before meson's timeout."""
        self.assertLessEqual(LISTING_WORST_CASE + MESON_MARGIN, self.meson_timeout())
        self.assertGreater(GIT_DRAIN, 0)

    def test_overrun_budget_fits_meson_timeout(self):
        """The overrun cases at their longest must leave at least 10 s of meson's timeout for the rest of the file.

        At their longest, every attempt of every case runs: its timeout, then both drains (the
        drain read and the wait for the child). The rest of the file, everything but the overrun
        test, took about 1.2 s idle on Linux; the whole file took 15.0 to 15.6 s on Windows
        (BigSenga, Python 3.14, 2026-12-14), overrun test included. A stall that forces the
        retries also slows the rest. The test must take
        its attempts from OVERRUN_ATTEMPTS, never from a literal, or this check would not see them.
        """
        longest = sum(runs * sum(timeout + 2 * drain for timeout, drain in attempts)
                      for attempts, runs in OVERRUN_ATTEMPTS.values())
        limit = self.meson_timeout()
        self.assertLess(longest + 10, limit, f"the overrun cases at their longest take {longest} s, which with 10 s "
                                             f"for the rest of the file does not fit meson's {limit} s timeout")
        for attempts, runs in OVERRUN_ATTEMPTS.values():
            self.assertGreater(runs, 0)
            for _, drain in attempts:
                self.assertGreater(drain, 0)
        body = inspect.getsource(SelfTest.test_git_overrun_and_failure_are_errors)
        calls = re.findall(r"self\.overrun_case\(([^,]*),", body)
        self.assertEqual(sorted(calls), sorted(f'OVERRUN_ATTEMPTS["{case}"][0]' for case in
                                               ("killed_child", "held_pipes", "late_write")))
        self.assertIn('OVERRUN_ATTEMPTS["unkillable"][0]', body)


# Files under scripts/ and tests/ that name `ls-files` but run git only in scratch repositories
# of their own, or not at all, with why they need no bounded_git. A stale entry (the file is gone,
# or no longer names `ls-files`) fails, so the list cannot grow silently.
SCRATCH_ONLY = {
    "tests/test_docs_drift_selftest.py": "its own git calls run only in scratch repositories it creates; the "
                                         "real-repository listing it triggers runs inside "
                                         "scripts/ci/check-docs-drift.py, which uses bounded_git",
    "tests/shell/test_lint_exit_status.sh": "names `ls-files` only in a comment and runs no git",
}
# Callers with no tests/meson.build entry, with where they run instead. Any other caller without
# an entry fails, so the meson timeout check cannot skip one silently.
NO_MESON_ENTRY = {
    "scripts/ci/check-portable-paths.sh": "not a meson test: run directly by the preflight job of "
                                          ".github/workflows/ci.yml, under that job's timeout",
    "tests/shell/test_vcpkg_baseline_bump.sh": "not a meson test: run directly by the preflight job of "
                                               ".github/workflows/ci.yml, under that job's timeout",
}
# Callers that walk the directory tree when the git listing fails. Each must re-raise
# SkipWorktreeError before that fallback: the walk would read the absent or stale copy.
WALK_FALLBACK = (
    "tests/shell/test_vcpkg_baseline_bump.sh",
    "tests/test_compose_certs_volume.py",
    "tests/test_legacy_quarantine_plugin_removed_lexical.py",
    "tests/test_vendored_notice_hashes.py",
)
RERAISE_RE = re.compile(r"except bounded_git\.SkipWorktreeError:\s*\n\s*raise\b")
FALLBACK_EXCEPT_RE = re.compile(r"except (?:RuntimeError|Exception)\b")


def unguarded_fallbacks(texts):
    """WALK_FALLBACK files whose first broad `except` around the listing is not preceded by a SkipWorktreeError re-raise."""
    bad = []
    for rel in WALK_FALLBACK:
        text = texts.get(rel, "")
        reraise, broad = RERAISE_RE.search(text), FALLBACK_EXCEPT_RE.search(text)
        if not reraise or (broad and broad.start() < reraise.start()):
            bad.append(rel)
    return bad


# The marker a caller puts on (or on the line before) a git call it makes in a scratch repository
# of its own, which is not the real repository and so needs no bounded_git.
SCRATCH_MARKER = "scratch repository"
# A Python argv list that starts with git: `["git", ...` or `("git", ...`.
GIT_ARGV_RE = re.compile(r"""[\[(]\s*["']git["']\s*[,\])]""")
# One listing's worst case, in seconds: it overruns its bound, then both drains run (repo_env()
# makes no git call of its own). A caller's meson timeout must leave
# MESON_MARGIN more, so the first hung call is named before meson kills the test.
LISTING_WORST_CASE = GIT_TIMEOUT + 2 * GIT_DRAIN
MESON_MARGIN = 5
MESON_DEFAULT_TIMEOUT = 30


def meson_entries():
    """{file name as files() names it: [timeout, ...]} for every test() entry in tests/meson.build.

    Each entry runs from `test(` at the start of a line (after any indentation) to its matching
    `)`, counted over the text outside meson's '...' strings and # comments, so a one-line entry
    and a nested call both end in the right place. A timeout that is not a number (a variable)
    is kept as its text, never read as the default; short_meson_timeouts() refuses it.
    """
    text = (ROOT / "tests/meson.build").read_text(encoding="utf-8")
    entries = {}
    for m in re.finditer(r"(?m)^[ \t]*test\(", text):
        depth, i, quoted = 1, m.end(), False
        while depth and i < len(text):
            c = text[i]
            if quoted:
                quoted = c != "'" or text[i - 1] == "\\"
            elif c == "'":
                quoted = True
            elif c == "#":
                i = text.find("\n", i)
                if i < 0:
                    break
            elif c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            i += 1
        if depth:
            raise AssertionError(f"tests/meson.build: the test( at offset {m.start()} is not closed")
        # The entry without its # comments (a `#` inside a '...' string is kept), so a timeout
        # named in a comment is not read as the entry's.
        block = re.sub(r"(?m)^((?:[^'#\n]|'(?:[^'\\\n]|\\.)*')*)#.*$", r"\1", text[m.end():i - 1])
        t = re.search(r"\btimeout\s*:\s*([^,)\n]+)", block)
        value = t.group(1).strip() if t else ""
        timeout = (int(value) if value.isdigit() else value) if t else MESON_DEFAULT_TIMEOUT
        for f in re.findall(r"files\('([^']+)'\)", block):
            entries.setdefault(f, []).append(timeout)
    return entries


# The module and this file, which name `ls-files` and git argv lists for their own reasons.
SELF = ("scripts/ci/bounded_git.py", "tests/test_bounded_git.py")
IMPORT_RE = re.compile(r"(?m)^\s*(?:import bounded_git\b|from bounded_git import )")


def uses_module(text):
    """True when the text imports bounded_git (a line of its own, so not a comment or a string)."""
    return IMPORT_RE.search(text) is not None


def unrouted(texts):
    """Files naming `ls-files` that neither import bounded_git nor are in SCRATCH_ONLY, and stale SCRATCH_ONLY keys."""
    listing = {rel for rel, text in texts.items() if "ls-files" in text and rel not in SELF}
    missing = sorted(rel for rel in listing if rel not in SCRATCH_ONLY and not uses_module(texts[rel]))
    stale = sorted(rel for rel in SCRATCH_ONLY if rel not in listing or uses_module(texts[rel]))
    return missing, stale


def unmarked_git_calls(texts):
    """`file:line: text` for each git argv list in a file importing bounded_git, unmarked as a scratch call."""
    found = []
    for rel in sorted(texts):
        if rel in SELF or not uses_module(texts[rel]):
            continue
        lines = texts[rel].split("\n")
        for i, line in enumerate(lines):
            if GIT_ARGV_RE.search(line) and not any(SCRATCH_MARKER in lines[j] for j in (i - 1, i) if j >= 0):
                found.append(f"{rel}:{i + 1}: {line.strip()}")
    return found


def short_meson_timeouts(callers, entries):
    """Callers whose meson test() timeout leaves no room for one listing's worst case and MESON_MARGIN,
    or that have no entry and are not in NO_MESON_ENTRY."""
    need = LISTING_WORST_CASE + MESON_MARGIN
    short = []
    for rel in callers:
        name = rel[len("tests/"):] if rel.startswith("tests/") else "../" + rel
        if name not in entries and rel not in NO_MESON_ENTRY:
            short.append(f"{rel}: no tests/meson.build entry, and not in NO_MESON_ENTRY")
        for t in entries.get(name, []):
            if not isinstance(t, int):
                short.append(f"{rel}: meson timeout {t!r} is not a number this check can read")
            elif t < need:
                short.append(f"{rel}: meson timeout {t} s, under {need} s")
    return short


class Callers(unittest.TestCase):
    """Every lint that lists files with git uses bounded_git, or is recorded as not needing it.

    Lexical and best effort, against an accidental edit: a file is a lister when its text names
    `ls-files`, and a user when a line of its own imports bounded_git. Not seen: a listing spelled
    some other way, git run from shell lines of a .sh caller, or a git argv list built away from
    its `"git"` literal.
    """

    @classmethod
    def setUpClass(cls):
        cls.texts = {}
        for rel in ls_files(ROOT, "--", "scripts", "tests"):
            if rel.endswith((".py", ".sh")):
                try:
                    cls.texts[rel] = (ROOT / rel).read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as e:
                    raise AssertionError(f"{rel}: {e}") from e
        cls.callers = sorted(rel for rel, text in cls.texts.items() if rel not in SELF and uses_module(text))

    def test_every_listing_lint_uses_the_module(self):
        # The scan read the real tree, not a fragment of it (456 .py and .sh files when written).
        self.assertGreater(len(self.texts), 300, "the scan found too few scripts and tests to be the real tree")
        self.assertGreaterEqual(len(self.callers), 18, self.callers)  # the 18 users when written
        missing, stale = unrouted(self.texts)
        self.assertEqual(missing, [], "these files list files with `git ls-files` without scripts/ci/bounded_git.py; "
                                      "use it, or record in SCRATCH_ONLY why they need not")
        self.assertEqual(stale, [], "SCRATCH_ONLY names files that are gone, no longer name `ls-files`, or now "
                                    "import bounded_git")
        for rel, why in SCRATCH_ONLY.items():
            self.assertTrue(why.strip(), rel)

    def test_callers_make_no_git_call_of_their_own(self):
        """A caller's own git argv lists are scratch-repository calls, marked as such."""
        self.assertEqual(unmarked_git_calls(self.texts), [],
                         "git calls outside bounded_git in a file that uses it: route them through bounded_git, "
                         f"or mark a scratch-repository call with {SCRATCH_MARKER!r}")

    def test_callers_meson_timeouts_leave_room_for_one_listing(self):
        entries = meson_entries()
        self.assertEqual(short_meson_timeouts(self.callers, entries), [])
        self.assertEqual(sorted(rel for rel in NO_MESON_ENTRY if rel not in self.callers), [],
                         "NO_MESON_ENTRY names files that no longer use bounded_git")

        # The parser found real entries, so the check above is not vacuous.
        self.assertIn("test_bounded_git.py", entries)
        found = [rel for rel in self.callers
                 if ("../" + rel if rel.startswith("scripts/") else rel[len("tests/"):]) in entries]
        self.assertGreaterEqual(len(found), 15, found)

    def test_walk_fallbacks_refuse_skip_worktree(self):
        self.assertEqual(unguarded_fallbacks(self.texts), [])
        self.assertTrue(set(WALK_FALLBACK) <= set(self.callers), sorted(set(WALK_FALLBACK) - set(self.callers)))

    def test_listing_failure_is_never_a_skip(self):
        """The two `*meson.build` listers fail, never skip, when the listing fails in a checkout (UP-9637-1).

        Each test module is loaded from its file and run with ls_files() raising: an overrun (a
        RuntimeError) and a skip-worktree refusal. Its result must be an error, with no skip.
        """
        import importlib.util
        for rel in ("tests/test_meson_python_lookup.py", "tests/test_docker_context_embeds_lexical.py"):
            spec = importlib.util.spec_from_file_location(f"yuzu_listing_{Path(rel).stem}", ROOT / rel)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            for failure in (RuntimeError("git ls-files did not finish within 10 s"),
                            bounded_git.SkipWorktreeError("skip-worktree entries")):
                with self.subTest(file=rel, failure=type(failure).__name__), \
                        mock.patch.object(module.bounded_git, "ls_files", side_effect=failure):
                    result = unittest.TestResult()
                    unittest.defaultTestLoader.loadTestsFromModule(module).run(result)
                    self.assertEqual((result.testsRun, len(result.errors), len(result.skipped)), (1, 1, 0),
                                     [str(e) for _, e in result.errors] + [r for _, r in result.skipped])

    def test_checks_catch_their_mutations(self):
        """Each check, on in-memory texts: a clean fixture passes, and each mutation is caught."""
        lister = 'import bounded_git\npaths = bounded_git.ls_files(ROOT)  # was `git ls-files`\n'
        scratch = ('import bounded_git\n# scratch repository: not bounded_git\n'
                   'subprocess.run(["git", "init", tmp])\n')
        texts = {"tests/a.py": lister, "tests/b.py": scratch,
                 **{rel: "# ls-files\n" for rel in SCRATCH_ONLY}}
        self.assertEqual(unrouted(texts), ([], []))
        self.assertEqual(unmarked_git_calls(texts), [])
        mutations = {
            "a lister that does not import it": (
                {"tests/a.py": 'out = subprocess.run(["git", "ls-files"])\n'}, unrouted, (["tests/a.py"], [])),
            "an import only in a comment": (
                {"tests/a.py": "# import bounded_git\nls-files\n"}, unrouted, (["tests/a.py"], [])),
            "a stale SCRATCH_ONLY entry": (
                {next(iter(SCRATCH_ONLY)): "nothing\n"}, unrouted, ([], [next(iter(SCRATCH_ONLY))])),
            "an unmarked git call in a user": (
                {"tests/b.py": 'import bounded_git\nsubprocess.run(["git", "show"])\n'}, unmarked_git_calls,
                ['tests/b.py:2: subprocess.run(["git", "show"])']),
            "a tuple argv": (
                {"tests/b.py": "import bounded_git\nsubprocess.run(('git', 'diff'))\n"}, unmarked_git_calls,
                ["tests/b.py:2: subprocess.run(('git', 'diff'))"]),
        }
        for name, (change, check, expected) in mutations.items():
            with self.subTest(name):
                self.assertEqual(check({**texts, **change}), expected)
        guarded = ("try:\n    x = bounded_git.ls_files(R)\nexcept bounded_git.SkipWorktreeError:\n    raise\n"
                   "except RuntimeError:\n    x = walk()\n")
        fallback = {rel: guarded for rel in WALK_FALLBACK}
        self.assertEqual(unguarded_fallbacks(fallback), [])
        first = WALK_FALLBACK[0]
        for name, text in {"no re-raise": guarded.replace("except bounded_git.SkipWorktreeError:\n    raise\n", ""),
                           "broad except first": "try:\n    x = 1\nexcept Exception:\n    pass\n" + guarded,
                           "re-raise swallowed": guarded.replace("    raise\n", "    pass\n", 1)}.items():
            with self.subTest(name):
                self.assertEqual(unguarded_fallbacks({**fallback, first: text}), [first])
        need = LISTING_WORST_CASE + MESON_MARGIN
        self.assertEqual(short_meson_timeouts(["tests/zz.py"], {}),
                         ["tests/zz.py: no tests/meson.build entry, and not in NO_MESON_ENTRY"])
        self.assertEqual(short_meson_timeouts(["tests/a.py", "scripts/ci/c.py"],
                                              {"a.py": [need], "../scripts/ci/c.py": [need]}), [])
        self.assertEqual(short_meson_timeouts(["tests/a.py", "scripts/ci/c.py"],
                                              {"a.py": [need - 1], "../scripts/ci/c.py": [10]}),
                         [f"tests/a.py: meson timeout {need - 1} s, under {need} s",
                          f"scripts/ci/c.py: meson timeout 10 s, under {need} s"])

    def test_meson_entries_parses_each_shape(self):
        """meson_entries() on the shapes tests/meson.build uses: multi-line, one-line, nested, no timeout."""
        text = ("test('a', py, args: [files('a.py')], suite: 'docs', timeout: 45)\n"
                "test('b',\n  py,\n  args: [files('b.py'), '--x'],  # a (comment, timeout: 99\n  env: env(),\n"
                "  timeout : 60,\n)\n"
                "test('c', py, args: [files('c.py')])  # timeout: 5\n"
                "foreach x : xs\n  test('d', py, args: [files('d.py'), '#not-a-comment'], timeout: 40)\nendforeach\n")
        with mock.patch.object(Path, "read_text", return_value=text):
            self.assertEqual(meson_entries(), {"a.py": [45], "b.py": [60], "c.py": [MESON_DEFAULT_TIMEOUT],
                                               "d.py": [40]})
        with mock.patch.object(Path, "read_text", return_value="test('e', py, args: [files('e.py')], timeout: t)\n"
                                                                "test('f', py, args: [files('f.py')], timeout: 30 * m)\n"):
            self.assertEqual(meson_entries(), {"e.py": ["t"], "f.py": ["30 * m"]})
        self.assertEqual(short_meson_timeouts(["tests/e.py"], {"e.py": ["t"]}),
                         ["tests/e.py: meson timeout 't' is not a number this check can read"])


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    ran = result.testsRun > 0 and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses
    sys.exit(0 if result.wasSuccessful() and ran else 1)
