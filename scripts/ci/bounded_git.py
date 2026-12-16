#!/usr/bin/env python3
"""The one bounded way the lints run git on the real repository (#9637).

A lint that lists or reads files through git imports this module instead of calling
subprocess itself. Every call made through run_git():

- passes GIT_CONFIG_ARGS: `-c core.fsmonitor=false`, since `ls-files` would otherwise run a
  configured fsmonitor hook (seen on git 2.53, with or without the index extension; a git
  older than 2.36 reads the value as a hook path and runs `false`, which only makes it scan
  the work tree), and `-c core.hooksPath=/dev/null`, so a tree's own hooks never run;
- is bounded: past its timeout (GIT_TIMEOUT unless the caller passes another) git is killed
  (on Windows, the process started, which for Git for Windows is a launcher: see run_bounded),
  its pipes are drained for at most GIT_DRAIN seconds more and it is waited for at most
  GIT_DRAIN seconds after that, so neither a process it started that keeps the pipes open nor
  a git that does not exit (stuck in uninterruptible I/O, say) holds the call; a git that does
  not exit is left unreaped. One call's worst case is its timeout plus two GIT_DRAINs;
- turns every failure into a RuntimeError naming the command, the repository and the cause:
  git could not be started (and whether that was git's fault, the system's or the file
  system's), git failed (its stderr kept, first line and tail), or git overran.

repo_env() gives the environment to pass: the caller's, with every GIT_* variable removed but
KEPT_VARS (which only choose the global or system config file, and where repository discovery
stops). So a hook or `rebase -x` that left GIT_DIR, GIT_WORK_TREE or GIT_INDEX_FILE set cannot
point the call at another repository or index, a GIT_*_PATHSPECS variable cannot change what a
pathspec matches, and a trace or redirect switch cannot bend the output. A checkout that works
only with GIT_DIR or GIT_WORK_TREE set, or with `-c` settings passed through the environment
(safe.directory in a container, say), fails instead, and the message names what was removed.
One consequence: inside a commit hook, GIT_INDEX_FILE names the index about to be committed,
and removing it makes a caller read the repository's own index instead (no hook in this
repository runs a caller; CI reads a fresh checkout). repo_env() also sets GIT_OPTIONAL_LOCKS=0,
GIT_NO_LAZY_FETCH=1, GIT_TERMINAL_PROMPT=0, and GIT_TRACE2, GIT_TRACE2_EVENT and GIT_TRACE2_PERF
to "0", which overrides a trace2 target set in a config file git still reads; and given a root,
it adds the root's parent to GIT_CEILING_DIRECTORIES, so git never looks above the root for a
repository (see its docstring).

ls_files() is the listing: `git ls-files -z -t` with the caller's arguments, run with
repo_env(), refusing any entry the caller reads from the work tree that is marked
skip-worktree (a sparse checkout, with or without a sparse index, or a bit set by hand), whose
work-tree copy is absent or not what git tracks: a lint reading it would find the file missing
and might pass by matching nothing. ls_files() alone also refuses output that is not a `-t`
listing (an entry without a tag and a space), a backstop against anything writing to git's
stdout; run_repo_git() returns its output as git wrote it.

What is not bounded: the work-tree reads a caller makes after the listing, and the memory git's
output takes (all of it is held, stderr included, for at most the call's timeout; capping stderr
would mean replacing communicate() with readers of our own: UP-9728-6, tracked in #10183).

Imported by path: callers run under `python3 -I`, so each inserts scripts/ci on sys.path.
The self-tests are tests/test_bounded_git.py, which also checks that every lint that lists files
with git uses this module or records why it does not.
"""
import errno
import os
import subprocess

# Bound on each git call, in seconds. A listing takes milliseconds, so a call that needs more
# than this is itself the fault worth reporting. It bounds every call made through run_git(),
# not only listings: check-personal-data's `cat-file --batch` (at most about 64 MiB a call) and
# `diff -M` took under 0.3 s each on the CI runner (December 2026). tests/test_bounded_git.py
# checks that each caller's meson timeout leaves room for one listing's worst case; a caller
# that makes several calls, or passes a longer timeout, is not covered by that check.
GIT_TIMEOUT = 10
# After a timeout the child is killed, and its pipes are drained for at most this long: a
# process the child started (on Windows as on POSIX) can hold them open after the kill.
GIT_DRAIN = 2
# Passed to every git call; see the module docstring.
GIT_CONFIG_ARGS = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null")


class OutputReadError(OSError):
    """An OSError raised while the child ran (reading its pipes), not while starting it.

    `killed` says whether run_bounded() tried to kill the child (False: it had already exited).
    """

    killed = True


def _abandon(proc, drain):
    """Kill proc and wait for it at most `drain` seconds; best effort (a git that does not exit stays unreaped)."""
    try:
        proc.kill()
    except OSError:
        pass
    if os.name != "nt":  # on Windows, communicate()'s reader threads may still own the pipes
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
    try:
        proc.wait(timeout=drain)
    except subprocess.TimeoutExpired:
        pass


def run_bounded(argv, env=None, timeout=GIT_TIMEOUT, drain=GIT_DRAIN, input=None, with_stderr=False):
    """stdout of argv (with with_stderr, (stdout, stderr)); subprocess.TimeoutExpired past `timeout`,
    CalledProcessError on a non-zero exit.

    `input` (bytes) is written to the child's stdin, which is otherwise /dev/null.

    subprocess.run() is not used: after a timeout it kills the child and then, on Windows,
    reads its pipes with no bound, so a process the child started that still holds them
    would block the call. Here the pipes are drained for at most `drain` seconds more. Any
    other exception raised while the child runs (an OSError reading a pipe, an interrupt)
    kills it and waits for it, bounded by `drain`, before it propagates; an OSError comes
    back as OutputReadError, so it is not taken for a failure to start the child. On
    Windows the kill reaches the process started, which for Git for Windows' `git.exe` is a
    launcher: the git it runs is not killed, and its pipes are given up after the drain.
    """
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL if input is None else subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        out, err = proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass  # it exited, or cannot be killed: the drain and wait below are bounded either way
        try:
            _, err = proc.communicate(timeout=drain)
        except subprocess.TimeoutExpired as e2:
            # Something else holds the pipes; give up on them, keeping the stderr read so far
            # (POSIX carries it on the exception; Windows does not).
            err = e2.stderr or b""
            if os.name != "nt":  # on Windows, communicate()'s reader threads still own them
                for pipe in (proc.stdout, proc.stderr):
                    try:
                        pipe.close()
                    except OSError:
                        pass  # given up on anyway; the overrun is what is reported
            try:
                proc.wait(timeout=drain)
            except subprocess.TimeoutExpired:
                pass  # not reaped (uninterruptible I/O): best effort, see the module docstring
        except OSError as e:
            _abandon(proc, drain)
            raise OutputReadError(e.errno, e.strerror or str(e)) from e
        except BaseException:
            _abandon(proc, drain)
            raise
        raise subprocess.TimeoutExpired(argv, timeout, stderr=err) from None
    except OSError as e:
        _abandon(proc, drain)
        raise OutputReadError(e.errno, e.strerror or str(e)) from e
    except BaseException:
        _abandon(proc, drain)
        raise
    if out is None or err is None:
        # On Windows communicate() reads the pipes in threads, and a failed read there is printed,
        # not raised: the output comes back as None. Name it like any other failed read.
        lost = OutputReadError(errno.EIO, "a read of the child's output failed, and the output was lost")
        lost.killed = False  # the child had already exited
        raise lost
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, argv, out, err)
    return (out, err) if with_stderr else out


# The most of git's stderr a refusal keeps: its first line (at most STDERR_HEAD characters,
# where a hook or wrapper often says what it is) and its tail (where git puts its `fatal:`
# line). A call that floods stderr and then hangs would otherwise put all of it in the message
# and the CI log.
STDERR_TAIL = 2000
STDERR_HEAD = 200
# Errors from starting git that are the system's, not git's: too many open files (in this
# process or in the system), an argument list too long, out of memory, or no process free.
# Any other OSError is about git, as is one with no errno: git missing, not executable or not a
# program this system can run, a link loop or a file where a directory should be on its path,
# or a binary that is busy. On Windows a git.exe that is not a program is EINVAL (read here as
# git's), but so are several system faults, which are therefore named by their Windows error
# code (SYSTEM_WINERRORS); and an argument list too long is WinError 206, which Python reports as
# ENOENT (the arguments callers pass are short, so that one does not arise).
SYSTEM_ERRNOS = (errno.EMFILE, errno.ENFILE, errno.E2BIG, errno.ENOMEM, errno.EAGAIN)
# Windows codes for a lack of system resources that CPython reports as EINVAL (measured on
# Python 3.14): 14 ERROR_OUTOFMEMORY, 155 ERROR_TOO_MANY_TCBS (no more threads), 1450
# ERROR_NO_SYSTEM_RESOURCES, 1451 ERROR_NONPAGED_SYSTEM_RESOURCES, 1452
# ERROR_PAGED_SYSTEM_RESOURCES, 1453 ERROR_WORKING_SET_QUOTA, 1454 ERROR_PAGEFILE_QUOTA and 1455
# ERROR_COMMITMENT_LIMIT (the paging file is too small). The others map to their own errnos
# (8 and 1816 ENOMEM, 4 EMFILE, 89 EAGAIN), so SYSTEM_ERRNOS covers them.
SYSTEM_WINERRORS = (14, 155, 1450, 1451, 1452, 1453, 1454, 1455)
# Errors from starting git that are the file system's: an I/O error (a failing disk), a stale
# network file handle, or a transport that is not connected (a dead FUSE or network mount).
# Git is not at fault, and installing it would not help (owner decision on UP-9728-g8-2, #9637).
# ESTALE is absent from Windows' errno module.
STORAGE_ERRNOS = tuple(e for e in (errno.EIO, getattr(errno, "ESTALE", None), errno.ENOTCONN) if e is not None)


def stderr_tail(raw):
    """raw stderr bytes as text, stripped; past STDERR_TAIL characters, its first line and its tail."""
    err = (raw or b"").decode("utf-8", "replace").strip()
    if len(err) <= STDERR_TAIL:
        return err
    head = err.split("\n", 1)[0][:STDERR_HEAD]
    rest = err[len(head):]
    if len(rest) <= STDERR_TAIL:
        return err
    dropped = f"[{len(rest) - STDERR_TAIL} of {len(err)} characters dropped after the first line]"
    return f"{head} {dropped} ...{rest[-STDERR_TAIL:]}"


def run_git(root, *args, env=None, note="", timeout=GIT_TIMEOUT, input=None, with_stderr=False):
    """stdout of `git -C root *args` (with with_stderr, (stdout, stderr), for a caller that shows git's
    warnings), or RuntimeError when git cannot start, fails (its stderr kept) or overruns.

    `note` (repo_env()'s account of what it removed) is appended to the message of a git that failed or
    overran; one that could not be started gets none, as removing those variables cannot stop git starting.
    """
    try:
        return run_bounded(["git", *GIT_CONFIG_ARGS, "-C", str(root), *args], env=env, timeout=timeout,
                           input=input, with_stderr=with_stderr)
    except subprocess.TimeoutExpired as e:
        err = stderr_tail(e.stderr)
        detail = f"; its stderr so far: {err}" if err else ""
        raise RuntimeError(f"git {args[0]} did not finish within {timeout} s in {root}, or left a process "
                           f"holding its output open; it was killed, but it or a process it started may still "
                           f"be running{detail}{note}") from e
    except subprocess.CalledProcessError as e:
        err = stderr_tail(e.stderr)
        detail = f": {err}" if err else ""
        if e.returncode < 0:  # killed by a signal (the OOM killer, say): not a checkout problem
            raise RuntimeError(f"git {args[0]} failed in {root} (killed by signal {-e.returncode}){detail}{note}") from e
        raise RuntimeError(f"git {args[0]} failed in {root} (exit status {e.returncode}){detail}{note}; this lint "
                           f"needs a git checkout") from e
    except OutputReadError as e:
        after = ("; it was sent a kill, but it or a process it started (on Windows, the git under Git for "
                 "Windows' launcher) may still be running") if e.killed else ""
        raise RuntimeError(f"git {args[0]} started in {root}, but reading its output failed: {e}{note}{after}") from e
    except OSError as e:
        if e.errno in SYSTEM_ERRNOS or getattr(e, "winerror", None) in SYSTEM_WINERRORS:
            raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; the system could "
                               f"not start a process, which is not a fault of git (the error says why)") from e
        if e.errno in STORAGE_ERRNOS:
            raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; the file system "
                               f"holding git failed (a failing disk, a stale network handle or a dead mount), "
                               f"which is not a fault of git") from e
        # git missing from PATH, not executable, or not a program this system can run
        raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; this lint needs git") from e
    except ValueError as e:  # an argument or environment value the OS cannot pass (a NUL, say)
        raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; an argument or "
                           f"environment value cannot be passed to a process") from e


# The caller's GIT_* variables repo_env() passes on: the ones that only choose which global or
# system config file git reads, and where repository discovery stops (repo_env() adds the root's
# parent to the last). Every other GIT_* variable is removed. git reads dozens (GIT_DIR, GIT_INDEX_FILE, GIT_CONFIG_COUNT, the GIT_*_PATHSPECS,
# GIT_TRACE, GIT_REDIRECT_STDOUT on Windows, ...), and each one that a call let through could
# point it at another repository or index, change what a pathspec matches, or bend its output,
# so a listing could match nothing and a lint pass by checking nothing (UP-9637-3, sec-9637-g8-1).
KEPT_VARS = ("GIT_CEILING_DIRECTORIES", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM")
# Set on every call made with repo_env(); see its docstring.
SET_VARS = {"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_TRACE2": "0", "GIT_TRACE2_EVENT": "0", "GIT_TRACE2_PERF": "0"}
# The `-t` tags `git ls-files` writes (cached, skip-worktree, unmerged, removed, changed,
# to be killed, other). An entry with any other shape is refused as malformed.
LS_FILES_TAGS = b"HSMRCK?"


def repo_env(root=None):
    """(os.environ without the caller's GIT_* variables but KEPT_VARS, plus SET_VARS; a note naming what was removed).

    An allowlist, not git's own list of repository-local variables: nothing the caller left
    set (a hook's GIT_DIR or GIT_INDEX_FILE, `rebase -x`, a trace or redirect switch) reaches
    the call, and no git call is needed to decide. Removing GIT_CONFIG_PARAMETERS and
    GIT_CONFIG_COUNT also drops `-c` settings passed through the environment (safe.directory in
    a container, say). The note names every caller variable removed, SET_VARS aside, and is
    empty when there is none. Windows environment names are case-insensitive, so `Git_Dir` is
    removed there too.

    SET_VARS: GIT_OPTIONAL_LOCKS=0, so a call killed at its bound leaves no index.lock behind;
    GIT_NO_LAZY_FETCH=1 (git 2.45 and later), so a partial clone never fetches a missing object
    (and runs core.sshCommand) during a listing or a read; GIT_TERMINAL_PROMPT=0, so a fetch
    never waits for a password; GIT_TRACE2, GIT_TRACE2_EVENT and GIT_TRACE2_PERF set to "0",
    which overrides the trace2.normalTarget, eventTarget and perfTarget settings of any config
    file git still reads (an empty value would not), so a trace cannot be written into the
    output (sec-9637-g8b-1). The config files themselves are still read: KEPT_VARS choose them.

    With `root`, the parent of its real path (`dirname(realpath(root))`) is added to
    GIT_CEILING_DIRECTORIES, so git never looks above root for a repository: a root that is not
    itself a repository (a source tarball unpacked inside another checkout, say) fails instead
    of listing the outer repository's files there, which are none, and passing. A tree tracked
    as a subdirectory of another repository (a subtree) therefore fails too. Limit: git splits
    GIT_CEILING_DIRECTORIES on os.pathsep, so a parent path containing it (`:` on POSIX, `;` on
    Windows) sets no ceiling (UP-9637-g8c-2, tracked in #10424).
    """
    def name(k):  # the name as git reads it
        return k.upper() if os.name == "nt" else k

    removed = sorted(k for k in os.environ if name(k).startswith("GIT_") and name(k) not in KEPT_VARS)
    shown = [k for k in removed if name(k) not in SET_VARS]
    note = f" (run without the caller's {', '.join(shown)})" if shown else ""
    env = {k: v for k, v in os.environ.items() if k not in removed}
    env.update(SET_VARS)
    if root is not None:
        top = os.path.realpath(str(root))
        parent = os.path.dirname(top)
        if parent != top:
            ceiling = next((k for k in env if name(k) == "GIT_CEILING_DIRECTORIES"), "GIT_CEILING_DIRECTORIES")
            env[ceiling] = os.pathsep.join(x for x in (parent, env.get(ceiling, "")) if x)
    return env, note


def run_repo_git(root, *args, timeout=GIT_TIMEOUT, input=None, with_stderr=False):
    """run_git() with repo_env(): the usual call for a command on the real repository."""
    env, note = repo_env(root)
    return run_git(root, *args, env=env, note=note, timeout=timeout, input=input, with_stderr=with_stderr)


# The remedy ls_files() names for skip-worktree entries. It must not discard the local edits
# a skip-worktree bit can hide; the self-test pins what it says and what it must never say.
SKIP_WORKTREE_REMEDY = (
    "`git sparse-checkout disable` clears the bits, restores missing files and keeps local edits. It also "
    "sets extensions.worktreeConfig in the repository's config and writes its sparse settings, switched "
    "off, to the worktree's config.worktree. If no worktree of the repository needs a config.worktree of "
    "its own, `git config --unset extensions.worktreeConfig` undoes that (unless it was set before: "
    "`git config extensions.worktreeConfig`, run before the disable, shows whether it was). To "
    "check, look for config.worktree files under `git rev-parse --git-common-dir` (the main worktree's at "
    "its top, a linked worktree's under worktrees/<name>/): one holding anything but the switched-off "
    "sparse settings is needed. In a submodule, the disable also moves core.worktree from the "
    "repository's config into that config.worktree, so the file is then needed and "
    "extensions.worktreeConfig must stay set")


class SkipWorktreeError(Exception):
    """ls_files() found a skip-worktree entry the caller reads.

    Not a RuntimeError, so a caller that handles a git failure with `except RuntimeError` (by
    walking the directory tree, or skipping) does not handle this: the walk would read the
    absent or stale work-tree copy the refusal is about, and a skip would read as a pass.
    """


def ls_files(root, *args, reads=None, timeout=GIT_TIMEOUT):
    """Paths `git ls-files -z -t *args` lists in root, in git's order, as str (os.fsdecode).

    `reads(path)` says whether the caller reads that path from the work tree (default: every
    path); a skip-worktree entry it reads raises SkipWorktreeError, and any failure or overrun
    of git a RuntimeError. Pass only options that keep `-t`'s "<tag> <path>" entries with an
    upper-case tag (not `-s`, `-u`, `-v`, `-f`, `--resolve-undo`, `--format` or `--debug`, whose
    output the shape check refuses). git lists a conflicted path once per stage; each path is
    returned once.
    """
    env, note = repo_env(root)
    out = run_git(root, "ls-files", "-z", "-t", *args, env=env, note=note, timeout=timeout)
    # Each entry is "<status> <path>"; S marks a skip-worktree entry (a sparse checkout, or
    # `update-index --skip-worktree`), whose work-tree copy is absent or not what git tracks.
    raw = [e for e in out.split(b"\0") if e]
    malformed = [e[:40] for e in raw if len(e) < 3 or e[1:2] != b" " or e[:1] not in LS_FILES_TAGS]
    if malformed:
        raise RuntimeError(f"git ls-files in {root} wrote output that is not its `-t` listing (a trace or a "
                           f"wrapper writing to stdout?): {malformed[:3]}{note}")
    entries = [(e[:1], os.fsdecode(e[2:])) for e in raw]
    skipped = sorted(p for status, p in entries if status == b"S" and (reads is None or reads(p)))
    if skipped:
        raise SkipWorktreeError(f"skip-worktree entries in {root} (a sparse checkout?): {skipped}; this lint reads "
                           f"the work tree, so run it in a full checkout. {SKIP_WORKTREE_REMEDY}")
    # A conflicted path is listed once per stage; each path is returned once, in git's order.
    return list(dict.fromkeys(p for _, p in entries))
