#!/usr/bin/env python3
"""Lock `flavor: latest=false` on every docker/metadata-action step (#9074).

The first v0.16.0 release run (46326352497) failed on all six image-publish
legs at "Tag the release". Each metadata-action step asks for `:latest` with an
explicit `type=raw,value=latest` rule, and the action's default flavor
(`latest=auto`) added a second `:latest` on a stable tag, which
scripts/ci/image-publish.sh's distinct-tags check (`tags_ok`) refused. #9051
fixed it with `flavor: latest=false` on each step.

No other test catches a regression: tests/test_image_publish.py writes
`steps.meta.outputs.tags` itself and never runs the action, and release.yml
runs only on a tag. A dropped `flavor`, or a new metadata-action step without
one, would first fail at the next stable tag, after the full build matrix.

The threat is an accidental edit, not hostile YAML or a disguised script: a
committer able to hide a step, or a write to TAGS, could as easily edit this
test (owner ruling, 2026-12-06, #9273). The files are read with PyYAML, so
quoting, escapes, anchors and aliases, folded scalars and flow style resolve
to the values GitHub sees (an earlier stdlib line reader could not keep up;
owner decision 2026-11-30). The loader refuses non-scalar keys everywhere and
duplicate keys in every mapping it builds (a mapping reached only through a
`<<:` merge is not checked for duplicates, and a file that names the action
may not use merge keys at all). It refuses a value under the `!!omap`,
`!!pairs`, `!!set` or `!!binary` tag, which the checks would not walk; a `<<:`
merge value under one is either merged as plain mappings and walked or
refused, and a key under one keeps its text like any other. It keeps keys as
their text, as GitHub reads them, so YAML 1.1 booleans such as `on` and `yes`
stay distinct keys. It reads booleans and dates in values as YAML 1.2 does:
only true and false are booleans (`id: on` is the step id "on"), and there are
no timestamps, so a date-like value stays a string. Other YAML 1.1 forms, such
as `0b11` or `1_000`, still read as numbers; no check reads a number.

Which files: every top-level workflow in .github/workflows (`.yml` or
`.yaml`) and every `action.yml`/`action.yaml`, all matched in any letter case,
that `git ls-files` lists as tracked or untracked-and-not-ignored, and that
still exists in the work tree. So a local, untracked action.yml can fail the
lint on a developer's machine but not in CI. The listing runs without the
caller's repository-local variables (`git rev-parse --local-env-vars`: GIT_DIR,
GIT_WORK_TREE, GIT_INDEX_FILE, GIT_CONFIG_PARAMETERS and the rest), so a hook
or `rebase -x` cannot point it at another repository or index; a checkout that
works only with GIT_DIR or GIT_WORK_TREE set, or with `-c` settings passed
through the environment, fails instead. Every git call also passes
`-c core.fsmonitor=false`, since `ls-files` would otherwise run a configured
fsmonitor hook (a git older than 2.36 reads that value as a hook path and runs
`false`, which only makes it scan the work tree; the self-test needs git 2.36).
If git cannot be started, cannot list the files, takes longer than
GIT_TIMEOUT, or lists a scanned file as skip-worktree (a sparse checkout, with
or without a sparse index, or a bit set by hand, whose work-tree copy is absent
or not what git tracks), the test fails. Each call is bounded: an overrunning
git is killed, its pipes are drained for at most GIT_DRAIN seconds more and it
is waited for at most GIT_DRAIN seconds after that, so neither a process it
started that keeps the pipes open nor a git that does not exit (stuck in
uninterruptible I/O, say) holds the call; a git that does not exit is left
unreaped. The work-tree reads that follow have no bound.

What it pins in those files:

- a "mention" is a string naming the action: `/metadata-action` or
  `/ghaction-docker-meta` (the old crazy-max name) after any owner or path, in
  any letter case, with or without a sub-path or `@ref`, so a vendored copy
  used through a local path or a `docker://` image counts too;
- every mapping whose `uses` value is a mention is a step with exactly one
  `with` key and, inside it, exactly one `flavor` key. Both are counted
  without regard to letter case (action inputs are case-insensitive), and the
  one found must be spelled in lower case. The flavor's value must be exactly
  `latest=false` (one trailing newline allowed, as a `|` or `>` block
  leaves). Other `with` inputs are free. Any other flavor,
  including other valid ones (`prefix=`, a second entry), is refused: widen
  this contract deliberately when a workflow needs more. A `with` key holding
  an expression (`${{`) is refused, since it could evaluate to `flavor`;
- a mention anywhere else fails when it is in a structural position: a
  mapping key, a `Uses`-style key, a `repository:`/`image:` value (an action
  checked out by name), or any string value or list item that is, as a whole,
  a reference to the action, such as the `action:` input of a generic retry
  wrapper. A whole reference is one token (no space or `*`; each `${{ }}`
  expression read as one token) that names the action, optionally followed by
  a sub-path, `@ref` or `:tag`. It counts only in one of these forms: an `@`
  after the first mention (`someone/metadata-action/sub@v6`,
  `docker/metadata-action@${{ env.REF }}`), or a `docker://`, `./` (a local
  action path) or `docker/` prefix. The `docker/` form counts with or without
  a ref, which is stricter than `uses`. A mention inside longer text (`name:`,
  `run:`, a script, a path glob), in a plain path, URL, slug or image name
  with none of those forms (`tools/metadata-action`, `someone/metadata-action`,
  `ghcr.io/docker/metadata-action:v6`,
  `${{ github.workspace }}/metadata-action/dist`,
  `https://github.com/docker/metadata-action`) and in comments is free;
- no key is `INPUT_FLAVOR` (any letter case) and no string value or list item
  contains it: the action reads its flavor input from that variable. Comments
  are free;
- no action.yml declares a `flavor` input (a vendored metadata-action under
  another name);
- a file that names the action anywhere in its text (comments included, no
  `/` needed) or holds a mention in its parsed values also may not use merge
  keys (`<<`) or hold U+0085, U+2028, U+2029 or U+FEFF, where
  PyYAML and GitHub could read it differently. Other files are not held to
  that (PyYAML refuses U+000B and U+000C in every file);
- the three image-publish jobs of release.yml (docker-publish,
  docker-publish-postgres, docker-publish-chisel) each have such a step inline
  in their own `steps`, so the test cannot pass by matching nothing. A step
  moved into a reusable workflow or a local action fails here too, even when
  the called file keeps the flavor: that move is a deliberate change to this
  contract;
- each of those jobs has exactly one step whose `run` calls
  `image-publish.sh tag`, its env `TAGS` is `${{ steps.<id>.outputs.tags }}`
  and nothing else (ASCII whitespace around it or inside the braces is
  ignored, other whitespace refused; ASCII letters in any case, as GitHub
  resolves them; the `steps['<id>']` index form is refused) for the id of
  one of the job's own metadata-action steps (an id that is not read as text,
  such as `id: true`, is refused by name), and its `run` reads `$TAGS` and
  names TAGS only to read it, so it cannot write TAGS itself (an assignment
  such as `TAGS=`, `TAGS+=` or `TAGS[0]=`, with or without `export`, `local`
  or `declare`, or `read`, `mapfile`, `readarray`, `unset`, `printf -v`,
  `declare -n` or `for` naming it). The rule is a closed whitelist, so it
  fails closed: every mention of the name TAGS in the script must be a plain
  read, `$TAGS`, `${TAGS}`, or `${TAGS` followed by `:-`, `-`, `:?`, `?`, `:+`
  or `+`. Any other mention, an echo, a comment and other read-only forms such
  as `${#TAGS}` or `${TAGS[@]}` included, is refused, as is a longer name
  ending in TAGS after a letter (`XTAGS`) or after a positional parameter
  (`$1TAGS`, which bash reads as TAGS). The script is checked as written and
  with its backslash-newlines removed, as bash removes them, so a line
  continuation cannot split or hide the name. A tag list typed by hand into
  TAGS would skip the flavor pin.
  tests/test_image_vuln_gate.py separately requires exactly one
  `scripts/ci/image-publish.sh tag` in each job of its GATED_PUSH_JOBS;
- any job in any workflow whose step runs `image-publish.sh tag` is one of
  those three jobs of release.yml, or a job of release.yml named in
  HAND_TAGGED_JOBS (docker-publish-agent-bundle, which has no metadata-action
  step and sets its one tag by hand on purpose), so a new publish job cannot
  skip these checks. A mention of `image-publish.sh tag` in a comment or an
  echo in a `run` counts as a call here (this fails closed). Each
  HAND_TAGGED_JOBS name must still be such a job of release.yml; that check
  counts the same mentions, so there it fails open: a stale entry whose job
  only mentions the call in a comment or an echo survives. Such a mention can
  also meet the plain substring counts of the call in
  tests/test_image_vuln_gate.py (an echo; it skips a line that is only a
  comment) and tests/test_image_publish.py.

What it cannot see: an action from another repository that wraps
metadata-action (a remote composite action or reusable workflow); a fork whose
repository name is not exactly `metadata-action` (for example
`someone/docker-metadata-action`); a vendored copy under another directory
name that also drops its `flavor` input; a copy fetched at run time
(`run: git clone .../metadata-action meta`, then `uses: ./meta`); a copy
vendored as a git submodule, since `git ls-files` lists only the submodule's
gitlink, never its action.yml; a wrapper given the reference only as an
expression (`action: ${{ vars.META_ACTION }}` or a secret), whose value lives
outside the repository (one held in the repository's own `env:` or `inputs:`
is still caught where it is written); a wrapper given a fork as a bare slug
with no ref (`action: someone/metadata-action`), should the wrapper accept
one; a reference whose `@` comes from an expression placed straight after the
name (`docker/metadata-action${{ env.AT_REF }}`); a wrapper given the
owner and the repository as separate inputs; a Tag step whose script reads
`$TAGS` but also, or instead, passes a hand-typed tag, or writes TAGS in a
form that does not spell the name (`eval`, a name built by expansion such as
`declare ${T}GS=...` or a computed nameref, a quoting split such as `T''AGS`);
more generally, anything bash runs that is not the run's literal text: a
sourced script, an alias (its text is read again as source, so one ending in
a backslash can join the next line into the name), code delivered through the
environment (`BASH_ENV`, a `BASH_FUNC_*` function, `PS4` under `set -x`,
`BASHOPTS` or `SHELLOPTS`), whether set on the step or by an earlier step
through `GITHUB_ENV`, and a `shell:` set on the step or as a job or workflow
`defaults.run.shell`
(image-publish.sh's distinct-tags check refuses a second `:latest` on a stable
release only; on a prerelease a hand-typed `:latest` is the only one, and it
is accepted: #9638); a tag mover not spelled `image-publish.sh tag` (a quote
closing the script path, as in `"scripts/ci/image-publish.sh" tag`, is still
seen), in a new job or an existing one (the script path in a variable, a
quoted `"tag"`, the path quoted in pieces as in `image-publish".sh" tag`, a
line continuation (a backslash and a line break) after the script name, a
repository script that wraps it, a local action or a reusable workflow;
tests/test_image_vuln_gate.py follows repository scripts); the tag a
HAND_TAGGED_JOBS job sets by hand; and merge-conflict markers in a file that
still parses (git lists a conflicted file as unmerged, not skip-worktree).

The real files are checked as they stand. The checks themselves are proved
against an embedded fixture shaped like release.yml: each mutation of it must
fail for the reason it names, and each accepted variant must pass, so an edit
to release.yml never breaks the self-test. A further self-test runs the file
discovery against a scratch git repository. The script exits non-zero unless
the real-file check itself ran to the end and passed, no test was skipped,
marked as an expected failure or passed unexpectedly, and every test passed.
Without PyYAML it exits 77 (a meson SKIP), or 1 when YUZU_REQUIRE_PYYAML=1,
which Docs Lint sets.
"""

import errno
import inspect
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

try:
    import yaml
except ImportError:  # handled in __main__
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
RELEASE_NAME = ".github/workflows/release.yml"
PUBLISH_JOBS = ("docker-publish", "docker-publish-postgres", "docker-publish-chisel")
# Jobs that run `image-publish.sh tag` with a tag set by hand, on purpose: the agent
# bundle has no metadata-action step and gets `:X.Y.Z` only. Any other job that runs
# the tag mover must be in PUBLISH_JOBS, so a new publish job cannot skip the checks.
HAND_TAGGED_JOBS = ("docker-publish-agent-bundle",)

MENTION_RE = re.compile(r"/(?:metadata-action|ghaction-docker-meta)(?![A-Za-z0-9_-])", re.IGNORECASE)
TEXT_MENTION_RE = re.compile(r"metadata-action|ghaction-docker-meta", re.IGNORECASE)
# Each `${{ ... }}` expression counts as one opaque token, so a ref such as
# `docker/metadata-action@${{ env.REF }}` is still a reference.
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
# One token (no spaces or globs) naming the action, then an optional sub-path,
# `@ref` or `:tag` (`rest`). The prefix is lazy, so `rest` starts at the FIRST
# mention and a second one after the `@` cannot hide it. is_reference() also
# requires one of the reference forms (REF_PREFIXES, or an `@` in `rest`), so
# a plain path, URL or slug naming the action is not a reference.
REF_RE = re.compile(r"[^\s*]*?/(?:metadata-action|ghaction-docker-meta)(?P<rest>(?:[@:/][^\s*]*)?)", re.IGNORECASE)
REF_PREFIXES = ("docker://", "./", "docker/")
# Built with chr() so this file stays ASCII. PyYAML itself refuses U+000B and
# U+000C anywhere (a parse error), so they need no entry here.
ODD_CHARS = {chr(c): f"U+{c:04X}" for c in (0x85, 0x2028, 0x2029, 0xFEFF)}
ACCEPTED_FLAVORS = ("latest=false", "latest=false\n")
STRUCTURAL_VALUE_KEYS = ("repository", "image")
# Bound on each git call. Docs Lint sets no step timeout (only the job's 10 minutes), so a hung
# call is reported there by name. One call's worst case is GIT_TIMEOUT plus two GIT_DRAINs, and a
# run lists the repository twice (RepositoryFiles and the self-test's discover()). Two such calls
# plus 10 s for the rest of the run stay under meson's 60 s test timeout (the self-test reads
# tests/meson.build to hold that), so on an idle Linux runner, where the whole run takes about
# 10 s, meson shows the named errors. On Windows (about 17 s) or a loaded runner a hung listing
# can still end as a bare meson timeout (unittest prints errors at the end; measured at the
# earlier 30 s timeout: meson reports TIMEOUT, SIGTERM, and no message). Run directly, as Docs
# Lint runs it, the hung call is named, twice. A listing takes
# milliseconds, so a call that needs more than 20 s is itself the fault worth reporting. See the
# module docstring.
GIT_TIMEOUT = 20
# After a timeout the child is killed, and its pipes are drained for at most this long: a
# process the child started (on Windows as on POSIX) can hold them open after the kill.
GIT_DRAIN = 2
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
# Passed to every git call: `ls-files` runs a configured core.fsmonitor hook (seen on git
# 2.53, with or without the index extension), and a stuck or hostile hook would decide the
# listing.
GIT_CONFIG_ARGS = ("-c", "core.fsmonitor=false")
ASCII_WHITESPACE = " \t\n\r\f\v"  # what re.ASCII's \s matches
# A publish job's Tag step: it runs `image-publish.sh tag` (a quote may close the script
# path, as in `exec "scripts/ci/image-publish.sh" tag`, the form TAG_MOVER in
# tests/test_image_vuln_gate.py also accepts), its TAGS is the job's own metadata-action
# output (GitHub reads the expression in any letter case; re.ASCII keeps a look-alike such
# as U+017F from matching `s`), and its script reads $TAGS.
TAG_RUN_RE = re.compile(r"image-publish\.sh[\"']?\s+tag(?![A-Za-z0-9_-])")
TAGS_EXPR_RE = re.compile(r"\$\{\{\s*steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.tags\s*\}\}", re.IGNORECASE | re.ASCII)
TAGS_USE_RE = re.compile(r"\$\{?TAGS(?![A-Za-z0-9_])")
# The script must not replace TAGS before reading it. Rather than list the ways bash can write a
# variable, tags_write() admits only reads: every mention of the name must be `$TAGS`, `${TAGS}`
# or `${TAGS` followed by one of TAGS_READ_AFTER (see the module docstring). One linear scan.
# A letter may precede the name (an option cluster such as `printf -vTAGS` or `read -raTAGS`), so only
# `_` and a digit stop a match on the left, so a name such as MY_TAGS is not a mention; a longer name
# such as XTAGS is refused (fails closed). A digit right after `$` does not stop it: in `$1TAGS` bash
# expands the empty positional parameter and is left with TAGS.
TAGS_NAME_RE = re.compile(r"(?:(?<=\$[0-9])|(?<![0-9_]))TAGS(?![A-Za-z0-9_])")
TAGS_READ_AFTER = ("}", ":-", "-", ":?", "?", ":+", "+")
# The operators a refusal names after `${TAGS` (the `}` is `${TAGS}`, named on its own).
TAGS_READ_OPERATORS = ", ".join(f"`{s}`" for s in TAGS_READ_AFTER if s != "}")


def tags_write(run):
    """The script text around the first mention of TAGS in run that is not a plain read, or None.

    bash removes a backslash-newline before it reads words (`$\\` then `1TAGS` on the next line is
    `$1TAGS`), so the text is checked as written and with those removed.
    """
    for text in (run, run.replace("\\\n", "")):
        for m in TAGS_NAME_RE.finditer(text):
            i, j = m.start(), m.end()
            if text[i - 1:i] == "$" and i > 0:
                continue
            if i > 1 and text[i - 2:i] == "${" and text.startswith(TAGS_READ_AFTER, j):
                continue
            return text[max(0, i - 40):j + 40].strip()
    return None


def is_scanned(rel):
    """True when GitHub could run the file: a workflow or a composite action."""
    parts = rel.split("/")
    name = parts[-1].lower()
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        return name.endswith((".yml", ".yaml"))
    return name in ("action.yml", "action.yaml")


def run_bounded(argv, env=None, timeout=GIT_TIMEOUT, drain=GIT_DRAIN):
    """stdout of argv; subprocess.TimeoutExpired past `timeout`, CalledProcessError on a non-zero exit.

    subprocess.run() is not used: after a timeout it kills the child and then, on Windows,
    reads its pipes with no bound, so a process the child started that still holds them
    would block the call. Here the pipes are drained for at most `drain` seconds more.
    """
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            _, err = proc.communicate(timeout=drain)
        except subprocess.TimeoutExpired as e2:
            # Something else holds the pipes; give up on them, keeping the stderr read so far
            # (POSIX carries it on the exception; Windows does not).
            err = e2.stderr or b""
            if os.name != "nt":  # on Windows, communicate()'s reader threads still own them
                proc.stdout.close()
                proc.stderr.close()
            try:
                proc.wait(timeout=drain)
            except subprocess.TimeoutExpired:
                pass  # not reaped (uninterruptible I/O): best effort, see the module docstring
        raise subprocess.TimeoutExpired(argv, timeout, stderr=err) from None
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, argv, out, err)
    return out


# The most of git's stderr a refusal keeps: its tail, where git and a hook put the error. A call
# that floods stderr and then hangs would otherwise put all of it in the message and the CI log.
STDERR_TAIL = 2000
# Errors from starting git that are the system's, not git's: too many open files (in this
# process or in the system), an argument list too long, out of memory, or no process free.
# Any other OSError is about git, as is one with no errno: git missing, not executable or not a
# program this system can run, a link loop or a file where a directory should be on its path,
# or a binary that is busy. On Windows a git.exe that is not a program is EINVAL (read here as
# git's), but so are several system faults, which are therefore named by their Windows error
# code (SYSTEM_WINERRORS); and an argument list too long is WinError 206, which Python reports as
# ENOENT (the arguments run_git passes are fixed, so that one does not arise).
SYSTEM_ERRNOS = (errno.EMFILE, errno.ENFILE, errno.E2BIG, errno.ENOMEM, errno.EAGAIN)
# Windows codes for a lack of system resources that CPython reports as EINVAL (measured on
# Python 3.14): 14 ERROR_OUTOFMEMORY, 155 ERROR_TOO_MANY_TCBS (no more threads), 1450
# ERROR_NO_SYSTEM_RESOURCES, 1451 ERROR_NONPAGED_SYSTEM_RESOURCES, 1452
# ERROR_PAGED_SYSTEM_RESOURCES, 1453 ERROR_WORKING_SET_QUOTA, 1454 ERROR_PAGEFILE_QUOTA and 1455
# ERROR_COMMITMENT_LIMIT (the paging file is too small). The others map to their own errnos
# (8 and 1816 ENOMEM, 4 EMFILE, 89 EAGAIN), so SYSTEM_ERRNOS covers them.
SYSTEM_WINERRORS = (14, 155, 1450, 1451, 1452, 1453, 1454, 1455)


def stderr_tail(raw):
    """raw stderr bytes as text, stripped, keeping only the last STDERR_TAIL characters."""
    err = (raw or b"").decode("utf-8", "replace").strip()
    if len(err) <= STDERR_TAIL:
        return err
    dropped = f"[{len(err) - STDERR_TAIL} of {len(err)} characters dropped from the start]"
    return f"{dropped} ...{err[-STDERR_TAIL:]}"


def run_git(root, *args, env=None, note=""):
    """stdout of `git -C root *args`, or RuntimeError when git cannot start, fails (its stderr kept) or overruns.

    `note` (repo_env()'s account of what it removed) is appended to the message of a git that failed or
    overran; one that could not be started gets none, as removing those variables cannot stop git starting.
    """
    try:
        return run_bounded(["git", *GIT_CONFIG_ARGS, "-C", str(root), *args], env=env, timeout=GIT_TIMEOUT)
    except subprocess.TimeoutExpired as e:
        err = stderr_tail(e.stderr)
        detail = f"; its stderr so far: {err}" if err else ""
        raise RuntimeError(f"git {args[0]} did not finish within {GIT_TIMEOUT} s in {root}, or left a process "
                           f"holding its output open; it was killed, but it or a process it started may still "
                           f"be running{detail}{note}") from e
    except subprocess.CalledProcessError as e:
        err = stderr_tail(e.stderr)
        detail = f": {err}" if err else ""
        raise RuntimeError(f"git {args[0]} failed in {root}{detail}{note}; this lint needs a git checkout") from e
    except OSError as e:
        if e.errno in SYSTEM_ERRNOS or getattr(e, "winerror", None) in SYSTEM_WINERRORS:
            raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; the system could "
                               f"not start a process, which is not a fault of git (the error says why)") from e
        # git missing from PATH, not executable, or not a program this system can run
        raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; this lint needs git") from e
    except ValueError as e:  # an argument or environment value the OS cannot pass (a NUL, say)
        raise RuntimeError(f"git could not be started for `git {args[0]}` in {root}: {e}; an argument or "
                           f"environment value cannot be passed to a process") from e


def repo_env():
    """(os.environ without the variables git treats as repository-local, a note naming the ones removed).

    The variables are git's own list (`git rev-parse --local-env-vars`). A GIT_DIR,
    GIT_WORK_TREE or GIT_INDEX_FILE left set by a hook or `rebase -x` would otherwise
    point the listing at another repository or index. The list needs no repository, so
    it is read from ROOT with the caller's environment. Dropping GIT_CONFIG_PARAMETERS
    and GIT_CONFIG_COUNT also drops `-c` settings passed through the environment
    (safe.directory in a container, say). The note is empty when nothing was removed.
    """
    local = set(run_git(ROOT, "rev-parse", "--local-env-vars").decode("utf-8", "replace").split())
    # Windows environment names are case-insensitive; elsewhere git reads only the exact name.
    removed = sorted(k for k in os.environ if (k.upper() if os.name == "nt" else k) in local)
    note = f" (run without the caller's repository-local {', '.join(removed)})" if removed else ""
    return {k: v for k, v in os.environ.items() if k not in removed}, note


# The remedy discover() names for skip-worktree entries. It must not discard the local edits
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


def discover(root=ROOT):
    """Repo-relative paths of every scanned file that git lists (tracked or new, not ignored).

    RuntimeError when git fails or overruns GIT_TIMEOUT, or lists a scanned path as skip-worktree.
    """
    env, note = repo_env()
    out = run_git(root, "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard", env=env, note=note)
    # Each entry is "<status> <path>"; S marks a skip-worktree entry (a sparse checkout, or
    # `update-index --skip-worktree`), whose work-tree copy is absent or not what git tracks.
    entries = [(e[:1], os.fsdecode(e[2:])) for e in out.split(b"\0") if e]
    skipped = sorted(p for status, p in entries if status == b"S" and is_scanned(p))
    if skipped:
        raise RuntimeError(f"skip-worktree entries in {root} (a sparse checkout?): {skipped}; this lint reads "
                           f"the work tree, so run it in a full checkout. {SKIP_WORKTREE_REMEDY}")
    return sorted({p for _, p in entries if is_scanned(p) and (Path(root) / p).is_file()})


def sources(root=ROOT):
    """{path: text}; a file that cannot be read or decoded maps to the exception."""
    texts = {}
    for p in discover(root):
        try:
            texts[p] = (Path(root) / p).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            texts[p] = e
    return texts


if yaml is not None:
    class StrictLoader(yaml.SafeLoader):
        """SafeLoader that refuses duplicate and non-scalar keys and unwalked tags, keeps keys as text, and notes merge keys."""

        merge_used = False

    # GitHub reads YAML 1.2, which has no timestamp type: `2026-13-45` is a
    # string there, never a ValueError. Its booleans are only true and false, so
    # `id: on` is the step id "on", not True. A copy, so SafeLoader keeps its own.
    StrictLoader.yaml_implicit_resolvers = {
        first: [r for r in resolvers if r[0] not in ("tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool")]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()}
    StrictLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))

    def _refuse_non_scalar(key_node):
        if not isinstance(key_node, yaml.ScalarNode):
            raise yaml.constructor.ConstructorError(
                None, None, "non-scalar mapping key refused", key_node.start_mark)

    def _construct_mapping(loader, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                loader.merge_used = True
                continue
            _refuse_non_scalar(key_node)
            if key_node.value in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key_node.value!r}", key_node.start_mark)
            seen.add(key_node.value)
        loader.flatten_mapping(node)  # merged pairs first, so explicit keys win below
        for key_node, _ in node.value:  # a merged mapping's keys were not checked above
            _refuse_non_scalar(key_node)
        # Keys stay as their text (GitHub's reading): `on` and `yes` must not both become True.
        return {k.value: loader.construct_object(v, deep=deep) for k, v in node.value}

    StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)

    def _refuse_tag(loader, node):
        raise yaml.constructor.ConstructorError(
            None, None, f"tag {node.tag} refused: the checks do not walk its value", node.start_mark)

    # These build tuples, sets or bytes, which walk() never enters: a step inside one would go unchecked.
    for _tag in ("omap", "pairs", "set", "binary"):
        StrictLoader.add_constructor(f"tag:yaml.org,2002:{_tag}", _refuse_tag)


_PARSED = {}


class LoaderFault(Exception):
    """A non-YAML exception from the loader: a bug in this lint, or an explicit tag or nesting it cannot build."""


def parse(text):
    """(document, merge keys used), a yaml.YAMLError, or a LoaderFault. Cached: the self-test reparses one file."""
    if text not in _PARSED:
        loader = None
        try:
            loader = StrictLoader(text)  # the reader refuses some characters here already
            _PARSED[text] = (loader.get_single_data(), loader.merge_used)
        except yaml.YAMLError as e:
            _PARSED[text] = e
        except Exception as e:  # noqa: BLE001 - still reported against the file, but named as a lint fault
            _PARSED[text] = LoaderFault(f"{type(e).__name__}: {e}")
        finally:
            if loader is not None:
                loader.dispose()
    return _PARSED[text]


def walk(node):
    """Yield (path, parent, key, value) once per item of every distinct mapping and sequence.

    A container reached again through an alias is walked once.
    """
    seen = set()
    stack = [((), node)]
    while stack:
        path, cur = stack.pop()
        if not isinstance(cur, (dict, list)) or id(cur) in seen:
            continue
        seen.add(id(cur))
        for k, v in (cur.items() if isinstance(cur, dict) else enumerate(cur)):
            yield path, cur, k, v
            stack.append((path + (k,), v))


def is_mention(s):
    return isinstance(s, str) and MENTION_RE.search(s) is not None


def is_reference(s):
    """True when the whole string is a reference to the action (not prose, a script, a glob or a plain path)."""
    if not isinstance(s, str):
        return False
    token = EXPR_RE.sub("x", s.strip())
    m = REF_RE.fullmatch(token)
    return m is not None and ("@" in m.group("rest") or token.lower().startswith(REF_PREFIXES))


def check_step(where, step):
    """Problems with one metadata-action step's flavor."""
    withs = [k for k in step if k.lower() == "with"]
    if not withs:
        return [f"{where}: metadata-action step has no `with` block, expected `with:` holding `flavor: latest=false`"]
    if withs != ["with"]:
        return [f"{where}: metadata-action step has `with` keys {withs}, expected exactly ['with']"]
    w = step["with"]
    if not isinstance(w, dict):
        return [f"{where}: metadata-action step's `with` is not a mapping"]
    odd = [k for k in w if "${{" in k]
    if odd:
        return [f"{where}: metadata-action step has `with` keys containing `${{{{`: {odd}"]
    flavors = [k for k in w if k.lower() == "flavor"]
    if not flavors:
        return [f"{where}: metadata-action step has no `flavor` under `with`, expected latest=false"]
    if flavors != ["flavor"]:
        return [f"{where}: metadata-action step has flavor keys {flavors}, expected exactly ['flavor']"]
    if w["flavor"] not in ACCEPTED_FLAVORS:
        return [f"{where}: metadata-action flavor is {w['flavor']!r}, expected exactly 'latest=false'"]
    return []


def file_problems(name, text):
    """(problems, whether it parsed, document, ids of the file's metadata-action steps)."""
    if isinstance(text, Exception):
        return [f"{name}: cannot be read as UTF-8: {text}"], False, None, set()
    parsed = parse(text)
    if isinstance(parsed, LoaderFault):
        return [f"{name}: the lint's loader failed with {parsed}; this is likely a bug in "
                f"tests/test_metadata_action_flavor.py, or a value under an explicit tag (`!!int`, "
                f"`!!timestamp`) or a nesting depth the loader cannot build"], False, None, set()
    if isinstance(parsed, Exception):
        first = (str(parsed).splitlines() or [""])[0]
        return [f"{name}: not parseable under the strict loader: {type(parsed).__name__}: {first}"], False, None, set()
    doc, merge_used = parsed
    found, steps, mentions = [], set(), TEXT_MENTION_RE.search(text) is not None
    for path, parent, key, value in walk(doc):
        dotted = ".".join(map(str, path + (key,)))
        in_dict = isinstance(parent, dict)
        if (in_dict and key.upper() == "INPUT_FLAVOR") or (isinstance(value, str) and "INPUT_FLAVOR" in value.upper()):
            found.append(f"{name}:{dotted}: names INPUT_FLAVOR, the variable the action reads its flavor from")
        if in_dict and is_mention(key):
            mentions = True
            found.append(f"{name}:{dotted}: a key names metadata-action")
        if not is_mention(value):
            continue
        mentions = True
        if in_dict and key == "uses":
            steps.add(id(parent))
            found += check_step(f"{name}:{'.'.join(map(str, path)) or '<root>'}", parent)
        elif in_dict and key.lower() == "uses":
            found.append(f"{name}:{dotted}: metadata-action named under key {key!r}, expected `uses`")
        elif (in_dict and key.lower() in STRUCTURAL_VALUE_KEYS) or is_reference(value):
            found.append(f"{name}:{dotted}: names metadata-action outside a step's `uses` value")
    if not name.startswith(".github/workflows/") and isinstance(doc, dict):
        inputs = next((v for k, v in doc.items() if k.lower() == "inputs"), None)
        if isinstance(inputs, dict) and any(i.lower() == "flavor" for i in inputs):
            found.append(f"{name}: declares a `flavor` input (a vendored metadata-action?)")
    if mentions:
        odd = sorted({label for ch, label in ODD_CHARS.items() if ch in text})
        if odd:
            found.append(f"{name}: mentions metadata-action and holds {', '.join(odd)}, which YAML parsers split differently")
        if merge_used:
            found.append(f"{name}: mentions metadata-action and uses a merge key `<<`")
    return found, True, doc, steps


def tag_step_problems(job, job_steps, meta_steps):
    """Problems with a publish job's Tag step: one step runs `image-publish.sh tag` with this job's meta tags.

    A tag list typed by hand into TAGS would skip the flavor pin altogether. The count of
    `image-publish.sh tag` calls in each job of GATED_PUSH_JOBS is also pinned, by a plain
    substring, in tests/test_image_vuln_gate.py.
    """
    where = f"{RELEASE_NAME}: job {job}"
    tag_steps = [s for s in job_steps if isinstance(s, dict) and isinstance(s.get("run"), str)
                 and TAG_RUN_RE.search(s["run"])]
    if len(tag_steps) != 1:
        return [f"{where} has {len(tag_steps)} steps running `image-publish.sh tag`, expected exactly one"]
    step = tag_steps[0]
    metas = [s for s in job_steps if id(s) in meta_steps and isinstance(s, dict)]
    found = [f"{where}: a metadata-action step's id {s['id']!r} is not read as text (YAML reads "
             f"it as a number, a boolean or null); rename it to start with a letter or `_`"
             for s in metas if "id" in s and not isinstance(s["id"], str)]
    meta_ids = sorted({s["id"].lower() for s in metas if isinstance(s.get("id"), str)})
    env = step.get("env")
    tags = env.get("TAGS") if isinstance(env, dict) else None
    shown = repr(tags) if isinstance(env, dict) and "TAGS" in env else "missing"
    m = TAGS_EXPR_RE.fullmatch(tags.strip(ASCII_WHITESPACE)) if isinstance(tags, str) else None
    if m is None or m.group(1).lower() not in meta_ids:
        found.append(f"{where}: the Tag step's env TAGS is {shown}, expected `${{{{ steps.<id>.outputs.tags }}}}` "
                     f"naming this job's metadata-action step (ids: {meta_ids})")
    if not TAGS_USE_RE.search(step["run"]):
        found.append(f"{where}: the Tag step's run does not read $TAGS")
    w = tags_write(step["run"])
    if w:
        found.append(f"{where}: the Tag step's run mentions TAGS other than as a plain read ({w!r}); it must "
                     f"only read the env value, as `$TAGS`, `${{TAGS}}` or `${{TAGS` followed by one of "
                     f"{TAGS_READ_OPERATORS} (a closed list: widen tags_write() deliberately for another form)")
    return found


def tag_mover_problems(name, doc):
    """A job running `image-publish.sh tag` must be a checked publish job of release.yml, or named in HAND_TAGGED_JOBS."""
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    found = []
    for job, spec in (jobs.items() if isinstance(jobs, dict) else ()):
        job_steps = spec.get("steps") if isinstance(spec, dict) else None
        if not isinstance(job_steps, list) or not any(
                isinstance(s, dict) and isinstance(s.get("run"), str) and TAG_RUN_RE.search(s["run"]) for s in job_steps):
            continue
        if name == RELEASE_NAME and job in PUBLISH_JOBS + HAND_TAGGED_JOBS:
            continue
        if name != RELEASE_NAME:
            fix = (f"move the job into {RELEASE_NAME}, then name it in this file's PUBLISH_JOBS or "
                   f"HAND_TAGGED_JOBS")
        else:
            fix = ("name it in this file's PUBLISH_JOBS (its tags then come from its metadata-action step) or, "
                   "for a tag set by hand, HAND_TAGGED_JOBS")
        found.append(f"{name}: job {job} runs `image-publish.sh tag` but is not one of {RELEASE_NAME}'s checked "
                     f"publish jobs; {fix}, and in tests/test_image_vuln_gate.py's GATED_PUSH_JOBS. "
                     f"{MENTION_COUNTS} {NEW_IMAGE_LISTS}")
    return found


# A job that only names the call (in a comment or an echo) is refused like one that makes it.
# tests/test_image_vuln_gate.py counts mentions in other places (jobs_of() keeps every line of a
# job but one that is only a comment), so the remedy names both.
MENTION_COUNTS = ("A mention in a `run` counts as a call (a comment or an echo, say), and "
                  "tests/test_image_vuln_gate.py counts one anywhere in the job except on a line that is only "
                  "a comment, so a step name counts too: if the job does not move a tag, reword every mention "
                  "instead.")
# Where else a new published image must be listed. tests/test_image_vuln_gate.py
# (publish_job_list_errors) and tests/test_image_publish.py check these lists against release.yml
# (#9726), but the refusal names them so the author need not wait for those failures (in CI they run
# on the Linux meson leg, after the build). A job that runs after the release job (as
# docker-publish-agent-bundle does) needs other entries, so the refusal says which case is which.
NEW_IMAGE_LISTS = (
    "A new published image also needs entries in other lists; tests/test_image_vuln_gate.py and "
    "tests/test_image_publish.py fail until they agree with release.yml. For every new image: its gate "
    "step's image name in tests/test_image_vuln_gate.py's gate-report evidence test and in its PUBLISHED "
    "list, and the image in pre-release.yml's security-scan loops. If its job runs before the release job, "
    "also: the job in the release job's `needs:`, entries in scripts/check-release-artifacts.sh's "
    "GATE_REPORT_IMAGES and SBOM_BASES, and an entry in tests/test_image_publish.py's SBOM_EDIT_ORDER. If "
    "its job lists the release job in its own `needs:`, as docker-publish-agent-bundle does, it needs "
    "none of the \"If its job runs before the release job\" entries and cannot be in the release job's "
    "`needs:`; a job like "
    "attach-bundle-gate-report, with the same job-level `if:`, downloads and attaches its gate report "
    "instead")


def problems(texts):
    found = []
    for name, text in texts.items():
        got, parsed, doc, steps = file_problems(name, text)
        found += got
        if name == RELEASE_NAME and parsed:
            jobs = doc.get("jobs") if isinstance(doc, dict) else None
            for job in PUBLISH_JOBS:
                spec = jobs.get(job) if isinstance(jobs, dict) else None
                job_steps = spec.get("steps") if isinstance(spec, dict) else None
                if not (isinstance(job_steps, list) and any(id(s) in steps for s in job_steps)):
                    found.append(f"{RELEASE_NAME}: job {job} has no inline metadata-action step; keep the step in "
                                 f"this job's own steps (the lint does not follow a reusable workflow or local action)")
                if isinstance(job_steps, list):
                    found += tag_step_problems(job, job_steps, steps)
            for job in HAND_TAGGED_JOBS:
                spec = jobs.get(job) if isinstance(jobs, dict) else None
                job_steps = spec.get("steps") if isinstance(spec, dict) else None
                if not (isinstance(job_steps, list) and any(isinstance(s, dict) and isinstance(s.get("run"), str)
                                                            and TAG_RUN_RE.search(s["run"]) for s in job_steps)):
                    found.append(f"{RELEASE_NAME}: HAND_TAGGED_JOBS names {job}, which is not a job of this file "
                                 f"that runs `image-publish.sh tag`; drop or rename the entry, or restore the call")
        if parsed and name.startswith(".github/workflows/"):
            found += tag_mover_problems(name, doc)
    if RELEASE_NAME not in texts:
        found.append(f"{RELEASE_NAME}: not found")
    return found


# The self-test's fixture: release.yml's three publish jobs, each with the step
# shape release.yml uses. Mutations edit this text, never the real file.
PIN = "dc802804100637a589fabce1cb79ff13a1411302"
META = f"""\
      - name: Compute image tags and labels
        id: meta
        uses: docker/metadata-action@{PIN} # v6.2.0
        with:
          images: ghcr.io/example/yuzu-x
          tags: |
            type=semver,pattern={{{{version}}}}
            type=raw,value=latest,enable=${{{{ !contains(github.ref_name, '-') }}}}
          # latest=false: the raw line above is the one source of :latest.
          flavor: |
            latest=false
          labels: |
            org.opencontainers.image.title=yuzu-x
"""
TAG_STEP = """\
      - name: Tag the release
        env:
          REF: ghcr.io/example/yuzu-x@sha256:0
          TAGS: ${{ steps.meta.outputs.tags }}
        run: |
          mapfile -t tags < <(printf '%s\\n' "$TAGS" | sed '/^[[:space:]]*$/d')
          exec scripts/ci/image-publish.sh tag "$RUNNER_TEMP/g" x 1 "$REF" "${tags[@]}"
"""
TAGS_ENV = "          TAGS: ${{ steps.meta.outputs.tags }}\n"

# The agent-bundle job's shape: a tag set by hand, allowed by name (HAND_TAGGED_JOBS).
BUNDLE_JOB = """\
  docker-publish-agent-bundle:
    runs-on: ubuntu-24.04
    steps:
      - name: Tag the release
        env:
          REF: ghcr.io/example/yuzu-agent-bundle@sha256:0
          TAG: ghcr.io/example/yuzu-agent-bundle:1.2.3
        run: exec scripts/ci/image-publish.sh tag "$RUNNER_TEMP/g" b 1 "$REF" "$TAG"
"""
NEW_PUBLISH_JOB = BUNDLE_JOB.replace("docker-publish-agent-bundle:", "docker-publish-new:")
FIXTURE = "name: Release\non:\n  push:\n    tags: ['v*']\njobs:\n" + "".join(
    f"  {job}:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo build\n{META}{TAG_STEP}"
    for job in PUBLISH_JOBS) + BUNDLE_JOB

FLAVOR = "          flavor: |\n            latest=false\n"
USES = f"uses: docker/metadata-action@{PIN} # v6.2.0\n"
WITH = USES + "        with:\n"

NEW_STEP_NO_FLAVOR = """\
name: new
on: push
jobs:
  publish:
    runs-on: ubuntu-24.04
    steps:
      - name: Compute tags
        uses: docker/metadata-action@v6
        with:
          images: ghcr.io/example/x
"""

COMPOSITE_NO_FLAVOR = """\
name: tags
runs:
  using: composite
  steps:
    - uses: docker/metadata-action@v6
      with:
        images: ghcr.io/example/x
"""


def replace_nth(text, old, new, n):
    """Replace the n-th (0-based) occurrence of old."""
    idx = -1
    for _ in range(n + 1):
        idx = text.find(old, idx + 1)
        if idx < 0:
            return text
    return text[:idx] + new + text[idx + len(old):]


# Set only at the end of the real-file check. __main__ requires it, so a
# refactor that stops that test running (renamed, de-subclassed, skipped,
# marked expectedFailure) fails the script even while the self-test passes.
REAL_FILES_CHECKED = False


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


class RepositoryFiles(unittest.TestCase):
    def test_workflows_and_actions_are_clean(self):
        global REAL_FILES_CHECKED
        texts = sources()
        self.assertIn(RELEASE_NAME, texts)
        self.assertEqual(problems(texts), [])
        REAL_FILES_CHECKED = True


class SelfTest(unittest.TestCase):
    def check(self, label, texts, expect=None):
        got = problems(texts)
        if expect is None:
            self.assertEqual(got, [], f"accepted variant refused: {label}")
        else:
            self.assertTrue(any(expect in g for g in got), f"mutation not caught as {expect!r}: {label}: {got}")

    def release(self, text, **extra):
        return {RELEASE_NAME: text} | {(k if "/" in k else ".github/workflows/" + k): v for k, v in extra.items()}

    def test_fixture_is_clean(self):
        self.assertEqual(FIXTURE.count(FLAVOR), 3)
        self.assertEqual(FIXTURE.count(WITH), 3)
        self.check("fixture", self.release(FIXTURE))

    def test_mutations_are_caught(self):
        r = FIXTURE
        no_flavor = r.replace(FLAVOR, "", 1)
        cases = {
            "flavor dropped from one step": (no_flavor, "no `flavor`"),
            "flavor dropped from every step": (r.replace(FLAVOR, ""), "no `flavor`"),
            "latest=auto": (r.replace(FLAVOR, "          flavor: |\n            latest=auto\n", 1), "'latest=auto\\n'"),
            "latest=true": (r.replace(FLAVOR, "          flavor: |\n            latest=true\n", 1), "'latest=true\\n'"),
            "inline latest=auto": (r.replace(FLAVOR, "          flavor: latest=auto\n", 1), "'latest=auto'"),
            "second line overrides": (r.replace(FLAVOR, FLAVOR + "            latest=auto\n", 1), "expected exactly"),
            "comma list overrides": (r.replace(FLAVOR, "          flavor: latest=false,latest=auto\n", 1), "expected exactly"),
            "flavor commented out": (r.replace(FLAVOR, "          # flavor: |\n          #   latest=false\n", 1), "no `flavor`"),
            "prefix only": (r.replace(FLAVOR, "          flavor: prefix=x-\n", 1), "'prefix=x-'"),
            "flavor plus prefix": (r.replace(FLAVOR, FLAVOR + "            prefix=x-\n", 1), "expected exactly"),
            "empty flavor": (r.replace(FLAVOR, '          flavor: ""\n', 1), "''"),
            "null flavor": (r.replace(FLAVOR, "          flavor:\n", 1), "None"),
            "expression flavor": (r.replace(FLAVOR, "          flavor: ${{ vars.FLAVOR }}\n", 1), "vars.FLAVOR"),
            "duplicate flavor key": (r.replace(FLAVOR, FLAVOR + "          flavor: latest=auto\n", 1), "duplicate key 'flavor'"),
            "case-variant flavor key": (r.replace(FLAVOR, FLAVOR + "          Flavor: latest=auto\n", 1),
                                        "flavor keys ['flavor', 'Flavor']"),
            "expression key beside flavor": (r.replace(FLAVOR, FLAVOR + "          ${{ 'flav' }}or: latest=auto\n", 1),
                                             "containing `${{`"),
            "flavor at step level": (no_flavor.replace(WITH, USES + "        flavor: latest=false\n        with:\n", 1), "no `flavor`"),
            "capitalised With": (no_flavor.replace(WITH, USES + "        With:\n", 1), "`with` keys ['With']"),
            "capitalised Uses key": (no_flavor.replace("uses: docker/", "Uses: docker/", 1), "named under key 'Uses'"),
            "escaped uses": (no_flavor.replace(f"uses: docker/metadata-action@{PIN}",
                                               f'uses: "docker\\x2fmetadata-action@{PIN}"', 1), "no `flavor`"),
            "folded uses": (no_flavor.replace("uses: docker/", "uses: >-\n          docker/", 1), "no `flavor`"),
            "upper-case uses value": (no_flavor.replace("uses: docker/metadata-action", "uses: Docker/Metadata-Action", 1),
                                      "no `flavor`"),
            "another owner": (no_flavor.replace("uses: docker/", "uses: someone/", 1), "no `flavor`"),
            "sub-path": (no_flavor.replace("metadata-action@", "metadata-action/sub@", 1), "no `flavor`"),
            "old action name": (no_flavor.replace("docker/metadata-action@", "crazy-max/ghaction-docker-meta@", 1), "no `flavor`"),
            "vendored local path": (no_flavor.replace(f"docker/metadata-action@{PIN}", "./third_party/metadata-action", 1),
                                    "no `flavor`"),
            "docker:// image": (no_flavor.replace(f"docker/metadata-action@{PIN}", "docker://ghcr.io/docker/metadata-action:v6", 1),
                                "no `flavor`"),
            "action checked out by name": (r.replace("      - run: echo build\n",
                                                     "      - uses: actions/checkout@v4\n        with:\n"
                                                     "          repository: docker/metadata-action\n", 1),
                                           "outside a step's `uses`"),
            "action given to a wrapper's input": (r.replace("      - run: echo build\n",
                                                            "      - uses: Wandalen/wretry.action@v3\n        with:\n"
                                                            "          action: docker/metadata-action@v6\n"
                                                            "          with: |\n            images: ghcr.io/x/y\n", 1),
                                                  "with.action: names metadata-action outside a step's `uses`"),
            "wrapper ref built from an expression": (r.replace("      - run: echo build\n",
                                                               "      - uses: Wandalen/wretry.action@v3\n        with:\n"
                                                               "          action: docker/metadata-action@${{ env.META_REF }}\n", 1),
                                                     "with.action: names metadata-action outside"),
            "wrapper ref with a sub-path": (r.replace("      - run: echo build\n",
                                                      "      - uses: Wandalen/wretry.action@v3\n        with:\n"
                                                      "          action: docker/metadata-action/sub@v6\n", 1),
                                            "with.action: names metadata-action outside"),
            "fork reference for a wrapper": (r.replace("      - run: echo build\n",
                                                       "      - uses: some/wrapper@v1\n        with:\n"
                                                       "          action: someone/metadata-action/sub@v6\n", 1),
                                             "with.action: names metadata-action outside"),
            "fork reference naming the action twice": (r.replace("      - run: echo build\n",
                                                                 "      - uses: some/wrapper@v1\n        with:\n"
                                                                 "          action: SomeOne/Metadata-Action@fix/metadata-action\n", 1),
                                                       "with.action: names metadata-action outside"),
            "bare docker/ slug for a wrapper": (r.replace("      - run: echo build\n",
                                                          "      - uses: some/wrapper@v1\n        with:\n"
                                                          "          action: docker/metadata-action\n", 1),
                                                "with.action: names metadata-action outside"),
            "local action path for a wrapper": (r.replace("      - run: echo build\n",
                                                          "      - uses: some/wrapper@v1\n        with:\n"
                                                          "          action: ./third_party/metadata-action\n", 1),
                                                "with.action: names metadata-action outside"),
            "lower-case input_flavor in a value": (r.replace("      - run: echo build\n",
                                                             "      - run: echo input_flavor=latest=auto >> \"$GITHUB_ENV\"\n", 1),
                                                   "INPUT_FLAVOR"),
            "action reference in an env value": (r.replace("        id: meta\n",
                                                           "        id: meta\n        env:\n          META: docker/metadata-action@v6\n", 1),
                                                 "env.META: names metadata-action outside"),
            "action reference as a list item": (r.replace("      - run: echo build\n",
                                                          "      - uses: some/wrapper@v1\n        with:\n"
                                                          "          actions: [docker://ghcr.io/docker/metadata-action:v6]\n", 1),
                                                "with.actions.0: names metadata-action outside"),
            "step with no with block": (no_flavor.replace(WITH, USES, 1).replace(
                "          images: ghcr.io/example/yuzu-x\n", "        env:\n          images: ghcr.io/example/yuzu-x\n", 1),
                                        "has no `with` block"),
            "INPUT_FLAVOR as a list item": (r.replace("      - run: echo build\n",
                                                      "      - uses: some/wrapper@v1\n        with:\n"
                                                      "          args: [INPUT_FLAVOR=latest=auto]\n", 1), "INPUT_FLAVOR"),
            "action named as a key": (r.replace("      - run: echo build\n", "      - run: echo build\n        env:\n"
                                                "          docker/metadata-action: x\n", 1), "a key names metadata-action"),
            "INPUT_FLAVOR env key": (r.replace("        id: meta\n", "        id: meta\n        env:\n          input_flavor: latest=auto\n", 1),
                                     "INPUT_FLAVOR"),
            "INPUT_FLAVOR via GITHUB_ENV": (r.replace("      - run: echo build\n",
                                                      "      - run: echo INPUT_FLAVOR=latest=auto >> \"$GITHUB_ENV\"\n", 1),
                                            "INPUT_FLAVOR"),
            "merge key in a mentioning file": (r.replace(FLAVOR, "          <<: {flavor: latest=false}\n", 1), "merge key"),
            "unparseable file": (r + "\n  : : bad\n\t- x\n", "not parseable"),
            "postgres job loses its step": (replace_nth(r, "uses: docker/metadata-action@", "uses: docker/other-action@", 1),
                                            "job docker-publish-postgres has no inline metadata-action step"),
            "no step left": (r.replace("uses: docker/metadata-action@", "uses: docker/other-action@"),
                             "has no inline metadata-action step"),
            "release.yml emptied to a comment": ("# nothing\n", "has no inline metadata-action step"),
            "step moved to a reusable workflow": (r.replace(
                "  docker-publish-postgres:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo build\n" + META + TAG_STEP,
                "  docker-publish-postgres:\n    uses: ./.github/workflows/publish-postgres.yml\n", 1),
                "job docker-publish-postgres has no inline metadata-action step; keep the step"),
            "hand-typed TAGS": (r.replace(TAGS_ENV, "          TAGS: ghcr.io/example/yuzu-x:latest\n", 1),
                                "job docker-publish: the Tag step's env TAGS is 'ghcr.io/example/yuzu-x:latest'"),
            "TAGS from another step": (r.replace(TAGS_ENV, "          TAGS: ${{ steps.other.outputs.tags }}\n", 1),
                                       "expected `${{ steps.<id>.outputs.tags }}` naming this job's metadata-action step"),
            "TAGS from another output": (r.replace(TAGS_ENV, "          TAGS: ${{ steps.meta.outputs.labels }}\n", 1),
                                         "the Tag step's env TAGS is '${{ steps.meta.outputs.labels }}'"),
            "hand-typed tag after the TAGS expression": (
                r.replace(TAGS_ENV, '          TAGS: "${{ steps.meta.outputs.tags }} ghcr.io/example/yuzu-x:latest"\n', 1),
                "the Tag step's env TAGS is '${{ steps.meta.outputs.tags }} ghcr.io/example/yuzu-x:latest'"),
            "TAGS with a non-ASCII look-alike letter": (
                r.replace(TAGS_ENV, "          TAGS: ${{ steps.meta.outputs.tag" + chr(0x17F) + " }}\n", 1),
                "job docker-publish: the Tag step's env TAGS is '${{ steps.meta.outputs.tag" + chr(0x17F) + " }}'"),
            "TAGS in the index form": (
                r.replace(TAGS_ENV, "          TAGS: ${{ steps['meta'].outputs.tags }}\n", 1),
                "job docker-publish: the Tag step's env TAGS is \"${{ steps['meta'].outputs.tags }}\""),
            "TAGS after a no-break space": (
                r.replace(TAGS_ENV, '          TAGS: "' + chr(0xA0) + '${{ steps.meta.outputs.tags }}"\n', 1),
                "job docker-publish: the Tag step's env TAGS is '\\xa0${{ steps.meta.outputs.tags }}'"),
            "TAGS dropped": (r.replace(TAGS_ENV, "", 1), "job docker-publish: the Tag step's env TAGS is missing"),
            "lower-case tags key": (r.replace(TAGS_ENV, TAGS_ENV.replace("TAGS:", "tags:"), 1),
                                    "job docker-publish: the Tag step's env TAGS is missing"),
            "TAGS from a step that is not metadata-action": (
                replace_nth(r, "uses: docker/metadata-action@", "uses: docker/other-action@", 2),
                "job docker-publish-chisel: the Tag step's env TAGS"),
            "run ignores $TAGS": (r.replace("printf '%s\\n' \"$TAGS\"", "printf '%s\\n' ghcr.io/example/yuzu-x:latest", 1),
                                  "job docker-publish: the Tag step's run does not read $TAGS"),
            "Tag step removed": (r.replace(TAG_STEP, "", 1), "job docker-publish has 0 steps running `image-publish.sh tag`"),
            "second Tag step": (r.replace(TAG_STEP, TAG_STEP * 2, 1), "job docker-publish has 2 steps running"),
            "new publish job with hand-typed TAGS": (r + NEW_PUBLISH_JOB,
                                                     "job docker-publish-new runs `image-publish.sh tag` but is not one of"),
            "hand-tagged job renamed": (r.replace("docker-publish-agent-bundle:", "docker-publish-bundle:", 1),
                                        "HAND_TAGGED_JOBS names docker-publish-agent-bundle, which is not a job"),
            "meta step id true": (r.replace("        id: meta\n", "        id: true\n", 1).replace(
                "steps.meta.outputs", "steps.true.outputs", 1), "a metadata-action step's id True is not read as text"),
        }
        for label, line in {"TAGS assigned": "TAGS=ghcr.io/example/yuzu-x:latest",
                            "TAGS exported": "export TAGS=ghcr.io/example/yuzu-x:latest",
                            "TAGS appended": "TAGS+=$'\\n'ghcr.io/example/yuzu-x:latest",
                            "TAGS element assigned": "TAGS[1]=ghcr.io/example/yuzu-x:latest",
                            "TAGS declared": "declare TAGS=ghcr.io/example/yuzu-x:latest",
                            "TAGS read": "read -r TAGS <<< ghcr.io/example/yuzu-x:latest",
                            "TAGS from printf -v": "printf -v TAGS '%s' ghcr.io/example/yuzu-x:latest",
                            "TAGS unset": "unset TAGS",
                            "TAGS from mapfile with a quoted | delimiter": "mapfile -d '|' -t TAGS <<< 'x:latest|'",
                            "TAGS from readarray with a quoted ; delimiter": "readarray -d ';' -t TAGS < /dev/null",
                            "TAGS read with a quoted & delimiter": "read -r -d '&' TAGS <<< 'x:latest&'",
                            "TAGS read after a line continuation": "read -r \\\n            TAGS <<< x:latest",
                            "TAGS unset after a line continuation": "unset -v \\\n            TAGS",
                            "TAGS from printf -v after a continuation": "printf -v \\\n            TAGS '%s' x:latest",
                            "TAGS from printf -v with the name attached": "printf -vTAGS '%s' x:latest",
                            "TAGS read with the name attached": "read -raTAGS <<< x:latest",
                            "TAGS element with ] in its index": "TAGS[${a[0]}]=x:latest",
                            "TAGS element with a long index": "TAGS[" + "0+" * 200 + "0]=x:latest",
                            "TAGS defaulted by expansion": ': "${TAGS:=x:latest}"',
                            "TAGS as a nameref target": "declare -n T=TAGS",
                            "TAGS as a loop variable": "for TAGS in x:latest; do :; done",
                            "TAGS named in a comment": "# TAGS is set below",
                            "TAGS declared after an empty positional parameter": "declare -g $1TAGS=x:latest",
                            "TAGS read after an empty positional parameter": "read -r $9TAGS <<< x:latest",
                            "TAGS after a parameter split by a continuation": "declare -g $\\\n          1TAGS=x:latest",
                            "TAGS split by a continuation": "TA\\\n          GS=x:latest",
                            # Read-only, but outside the closed whitelist: refused (fails closed).
                            "TAGS length read": 'echo "${#TAGS}"',
                            "TAGS read as an array": 'printf "%s\\n" "${TAGS[@]}"'}.items():
            cases[label] = (r.replace("        run: |\n          mapfile", f"        run: |\n          {line}\n          mapfile", 1),
                            "job docker-publish: the Tag step's run mentions TAGS other than as a plain read")
        cases["refusal says the whitelist is closed"] = (
            cases["TAGS length read"][0], "(a closed list: widen tags_write() deliberately for another form)")
        cases["hand-tagged job stops calling the tag mover"] = (
            r.replace('run: exec scripts/ci/image-publish.sh tag "$RUNNER_TEMP/g" b 1 "$REF" "$TAG"', "run: echo done", 1),
            "HAND_TAGGED_JOBS names docker-publish-agent-bundle, which is not a job of this file that runs "
            "`image-publish.sh tag`; drop or rename the entry, or restore the call")
        cases["tag mover's refusal names the other image lists"] = (
            r + NEW_PUBLISH_JOB, "GATED_PUSH_JOBS. " + MENTION_COUNTS + " " + NEW_IMAGE_LISTS)
        self.assertEqual(MENTION_COUNTS, "A mention in a `run` counts as a call (a comment or an echo, say), and "
                                         "tests/test_image_vuln_gate.py counts one anywhere in the job except on a "
                                         "line that is only a comment, so a step name counts too: if the job does "
                                         "not move a tag, reword every mention instead.")
        cases["a mention of the tag mover in an echo counts"] = (
            r + NEW_PUBLISH_JOB.replace('run: exec scripts/ci/image-publish.sh tag "$RUNNER_TEMP/g" b 1 "$REF" "$TAG"',
                                        "run: echo 'image-publish.sh tag runs in release.yml'"),
            "job docker-publish-new runs `image-publish.sh tag` but is not one of")
        cases["new publish job with a quoted script path"] = (
            r + NEW_PUBLISH_JOB.replace("exec scripts/ci/image-publish.sh tag", 'exec "scripts/ci/image-publish.sh" tag'),
            "job docker-publish-new runs `image-publish.sh tag` but is not one of")
        cases["second Tag step with a quoted script path"] = (
            r.replace(TAG_STEP, TAG_STEP + TAG_STEP.replace("exec scripts/ci/image-publish.sh",
                                                             "exec 'scripts/ci/image-publish.sh'"), 1),
            "job docker-publish has 2 steps running")
        # Hard-coded in full, so any edit to NEW_IMAGE_LISTS must be repeated here: the case above
        # pins only that the refusal carries the constant, whatever it says.
        self.assertEqual(NEW_IMAGE_LISTS, (
            "A new published image also needs entries in other lists; tests/test_image_vuln_gate.py and "
            "tests/test_image_publish.py fail until they agree with release.yml. For every new image: its gate "
            "step's image name in tests/test_image_vuln_gate.py's gate-report evidence test and in its PUBLISHED "
            "list, and the image in pre-release.yml's security-scan loops. If its job runs before the release "
            "job, also: the job in the release job's `needs:`, entries in scripts/check-release-artifacts.sh's "
            "GATE_REPORT_IMAGES and SBOM_BASES, and an entry in tests/test_image_publish.py's SBOM_EDIT_ORDER. "
            "If its job lists the release job in its own `needs:`, as docker-publish-agent-bundle does, it needs "
            "none of the \"If its job runs before the release job\" entries and cannot be in the release job's "
            "`needs:`; a job like "
            "attach-bundle-gate-report, with the same job-level `if:`, downloads and attaches its gate report "
            "instead"))
        # Hard-coded, so dropping an entry from ODD_CHARS fails here instead of
        # silently dropping its case too.
        self.assertEqual(sorted(ODD_CHARS.values()), ["U+0085", "U+2028", "U+2029", "U+FEFF"])
        for ch, label in ODD_CHARS.items():
            cases[f"{label} in a mentioning file"] = (r.replace("# v6.2.0\n", f"# v6.2.0{ch}\n", 1), label)
        for label, (mutated, expect) in cases.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r, f"mutation did not apply: {label}")
                self.check(label, self.release(mutated), expect)

    def test_other_files_are_caught(self):
        anchored = NEW_STEP_NO_FLAVOR.replace("uses: docker/metadata-action@v6", "uses: &meta docker/metadata-action@v6") + """\
          flavor: latest=false
      - name: Second
        uses: *meta
        with:
          images: ghcr.io/example/y
"""
        flow = NEW_STEP_NO_FLAVOR.replace(
            "      - name: Compute tags\n", "      - {name: Flow, uses: docker/metadata-action@v6, with: {images: x}}\n"
            "      - name: Compute tags\n") + "          flavor: latest=false\n"
        cases = {
            "new workflow step": ({"new.yml": NEW_STEP_NO_FLAVOR}, "no `flavor`"),
            "composite action anywhere": ({"tools/tag/action.yml": COMPOSITE_NO_FLAVOR}, "no `flavor`"),
            "composite Action.yaml": ({"tools/tag/Action.yaml": COMPOSITE_NO_FLAVOR}, "no `flavor`"),
            "alias reuses the action without flavor": ({"new.yml": anchored}, "steps.1: metadata-action step has no `flavor`"),
            "flow-style step": ({"new.yml": flow}, "steps.0: metadata-action step has no `flavor`"),
            "complex key": ({"new.yml": NEW_STEP_NO_FLAVOR + "          ? [flavor]\n          : latest=false\n"}, "non-scalar"),
            "complex key through a merge": ({"new.yml": "on: push\nenv:\n  <<: {[a]: 1}\n"}, "non-scalar"),
            "step inside !!omap": ({"new.yml": "on: push\njobs:\n  j:\n    steps:\n      - !!omap [uses: docker/metadata-action@v6,"
                                    " with: {images: x}]\n"}, "tag tag:yaml.org,2002:omap refused"),
            "step inside !!pairs": ({"new.yml": "on: push\njobs:\n  j:\n    steps:\n      - !!pairs [uses: docker/metadata-action@v6]\n"},
                                    "tag tag:yaml.org,2002:pairs refused"),
            "steps as !!set": ({"new.yml": "on: push\njobs:\n  j:\n    steps: !!set {docker/metadata-action@v6}\n"},
                               "tag tag:yaml.org,2002:set refused"),
            "!!binary value": ({"new.yml": "on: push\nenv:\n  X: !!binary aGk=\n"}, "tag tag:yaml.org,2002:binary refused"),
            "YAML 1.1 boolean job ids stay two jobs": ({"new.yml": "on: push\njobs:\n  on:\n    steps:\n"
                                                        "      - uses: docker/metadata-action@v6\n        with: {images: x}\n"
                                                        "  yes:\n    steps:\n      - run: echo\n"}, "jobs.on.steps.0"),
            "not UTF-8": ({"bad.yml": UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")}, "bad.yml: cannot be read"),
            "vendored action declares flavor": ({"third_party/m/action.yml": "name: m\ninputs:\n  flavor:\n    required: false\n"
                                                 "runs:\n  using: node20\n  main: index.js\n"}, "declares a `flavor` input"),
            "hand-tagged job outside release.yml": ({"other.yml": "on: push\njobs:\n" + BUNDLE_JOB},
                                                    "other.yml: job docker-publish-agent-bundle runs `image-publish.sh tag`"),
            "tag mover outside release.yml is told to move": ({"other.yml": "on: push\njobs:\n" + NEW_PUBLISH_JOB},
                                                              "publish jobs; move the job into .github/workflows/release.yml"),
            # A mention counts as a call for this check: it fails closed.
            "tag mover named only in an echo": ({"other.yml": "on: push\njobs:\n  note:\n    runs-on: ubuntu-24.04\n"
                                                 "    steps:\n      - run: echo run image-publish.sh tag later\n"},
                                                "other.yml: job note runs `image-publish.sh tag`"),
        }
        for label, (files, expect) in cases.items():
            with self.subTest(label=label):
                self.check(label, self.release(FIXTURE, **files), expect)

    def test_tags_write_reads_only(self):
        """Only plain reads of TAGS pass, whatever separates the words; a long script is scanned linearly."""
        for read in ('"$TAGS"', "${TAGS}", "${TAGS:-x}", "${TAGS-x}", "${TAGS:?x}", "${TAGS?x}", "${TAGS:+x}",
                     "${TAGS+x}", "$TAGS_COUNT", "MY_TAGS=1", "X1_TAGS=1", "$1_TAGS", "tags=1"):
            self.assertIsNone(tags_write(f"echo {read}\n"), read)
        # bash ends a line only at \n, so no other line break may hide a write.
        for sep in ("\f", "\v", "\r", "\x1c", "\x85", "\u2028"):
            self.assertIsNotNone(tags_write(f"read -r -d '{sep}' TAGS"), repr(sep))
        # bash joins a backslash-newline before it reads words.
        for split in ("declare -g $\\\n1TAGS=x", "TA\\\nGS=x", "read -r T\\\nAGS"):
            self.assertIsNotNone(tags_write(split), repr(split))
        for unit in ("read ", "printf -v ", '"$TAGS" ', "${TAGS} "):
            text = unit * (300_000 // len(unit))
            start = time.monotonic()
            self.assertIsNone(tags_write(text))
            self.assertLess(time.monotonic() - start, 0.5, unit)  # about 15 ms on Linux
        self.assertEqual(tags_write("read -r x\nTAGS=y"), "read -r x\nTAGS=y")

    def test_loader_fault_is_named_as_such(self):
        text = "name: loader fault probe\n"
        _PARSED.pop(text, None)
        try:
            with mock.patch.object(StrictLoader, "get_single_data", side_effect=TypeError("probe")):
                got = file_problems("probe.yml", text)[0]
        finally:
            _PARSED.pop(text, None)
        self.assertEqual(len(got), 1, got)
        self.assertIn("probe.yml: the lint's loader failed with TypeError: probe", got[0])
        self.assertNotIn("not parseable", got[0])

    def test_accepted_variants(self):
        r = FIXTURE
        unrelated = ("name: other\non: push\nenv:\n  since: 2026-11-30\n  base: &b {x: 1}\n  more:\n    <<: *b\n"
                     f"  note: plain  # odd char{chr(0x2028)}\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n")
        variants = {
            "inline latest=false": (r.replace(FLAVOR, "          flavor: latest=false\n"), {}),
            "|- block": (r.replace(FLAVOR, "          flavor: |-\n            latest=false\n"), {}),
            "> block": (r.replace(FLAVOR, "          flavor: >\n            latest=false\n"), {}),
            "quoted": (r.replace(FLAVOR, "          flavor: 'latest=false'\n"), {}),
            "re-pinned action": (r.replace(PIN, "0123456789abcdef0123456789abcdef01234567"), {}),
            "pins bumped unevenly": (r.replace(PIN, "0123456789abcdef0123456789abcdef01234567", 1), {}),
            "key between uses and with": (r.replace(WITH, USES + "        continue-on-error: false\n        with:\n"), {}),
            "a fourth step with flavor": (r + META, {}),
            "comment naming INPUT_FLAVOR": (r.replace("# v6.2.0\n", "# v6.2.0 (do not set INPUT_FLAVOR)\n"), {}),
            "action named in name: and run:": (r.replace("      - run: echo build\n",
                                                         "      - name: check pins of docker/metadata-action\n"
                                                         "        run: grep -n docker/metadata-action@ .github/workflows/*.yml\n"), {}),
            "unrelated workflow with a date, merge key and odd char": (r, {"other.yml": unrelated}),
            "action named in a script, a path glob and an if": (r.replace("      - run: echo build\n",
                "      - uses: actions/github-script@v7\n        if: github.repository != 'docker/metadata-action'\n"
                "        env:\n          REPO: ${{ github.repository == 'docker/metadata-action' }}\n"
                "        with:\n          script: core.info('see docker/metadata-action@v6')\n"
                "          path: tools/metadata-action/**\n", 1), {}),
            "plain paths, a URL and a slug naming the action": (r.replace("      - run: echo build\n",
                "      - uses: actions/checkout@v4\n        with:\n          path: ${{ github.workspace }}/metadata-action/dist\n"
                "        env:\n          SRC: https://github.com/docker/metadata-action\n          FORK: someone/metadata-action\n"
                "          DIR: tools/metadata-action\n        working-directory: tools/metadata-action/sub\n", 1), {}),
            "invalid date stays a string": (r.replace("        id: meta\n", "        id: meta\n        env:\n          D: 2026-13-45\n"), {}),
            "YAML 1.1 boolean keys": (r.replace("        id: meta\n", "        id: meta\n        env:\n          ON: a\n          YES: b\n"), {}),
            "one step shared across the publish jobs": (
                FIXTURE.replace("      - name: Compute image tags and labels\n", "      - &metastep\n        name: Compute\n", 1), {}),
            "new step with flavor": (r, {"new.yml": NEW_STEP_NO_FLAVOR + "          flavor: latest=false\n"}),
            "TAGS expression without spaces, read as ${TAGS}": (
                r.replace(TAGS_ENV, "          TAGS: ${{steps.meta.outputs.tags}}\n").replace('"$TAGS"', '"${TAGS}"'), {}),
            # GitHub resolves `steps.<id>` without regard to case.
            "TAGS names the meta step in another case": (r.replace(TAGS_ENV, TAGS_ENV.replace("steps.meta", "steps.Meta")), {}),
            "TAGS expression in another case": (
                r.replace(TAGS_ENV, "          TAGS: ${{ Steps.meta.Outputs.TAGS }}\n"), {}),
            "TAGS with leading whitespace": (
                r.replace(TAGS_ENV, '          TAGS: " \t${{ steps.meta.outputs.tags }}"\n'), {}),
            "TAGS as a block scalar": (
                r.replace(TAGS_ENV, "          TAGS: |\n            ${{ steps.meta.outputs.tags }}\n"), {}),
            # `tagged` is not a real subcommand: the case only proves TAG_RUN_RE's lookahead.
            # In release.yml, tests/test_image_vuln_gate.py's substring count would refuse it.
            "another image-publish.sh subcommand starting with tag": (
                r.replace(TAG_STEP, TAG_STEP + '      - run: exec scripts/ci/image-publish.sh tagged "$RUNNER_TEMP/g" x\n'),
                {}),
            "the agent-bundle job sets its tag by hand": (r, {}),
            # Accepted here so its TAGS are still checked; tests/test_image_publish.py (TAG_LAST and its
            # count) and tests/shell/test_release_guard.sh refuse this shape: the Tag line is unquoted.
            "Tag step with a quoted script path": (
                r.replace("exec scripts/ci/image-publish.sh tag", 'exec "scripts/ci/image-publish.sh" tag'), {}),
            # GitHub reads YAML 1.2: `on` is the text "on", so it is a usable step id.
            "meta step id is a YAML 1.1 boolean word": (
                r.replace("        id: meta\n", "        id: on\n").replace("steps.meta.outputs", "steps.on.outputs"), {}),
            "run tests TAGS and sets a TAGS_ variable": (
                r.replace("        run: |\n          mapfile",
                          '        run: |\n          test -n "$TAGS" && : "${TAGS:?}"\n          TAGS_COUNT=0\n'
                          "          mapfile"), {}),
        }
        for label, (mutated, extra) in variants.items():
            with self.subTest(label=label):
                self.check(label, self.release(mutated, **extra))

    def test_discovery_lists_tracked_and_new_files(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")}
        saved_xdg = os.environ.get("XDG_CONFIG_HOME")
        saved_lc_all = os.environ.get("LC_ALL")
        try:
            with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
                os.environ["GIT_CEILING_DIRECTORIES"] = str(Path(tmp).parent)
                # The developer's own git config, default excludes file (~/.config/git/ignore)
                # and template info/exclude must not hide a fixture path. discover() drops
                # GIT_CONFIG_COUNT (a repository-local variable), so the excludes file is
                # moved through XDG_CONFIG_HOME, which it keeps.
                os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
                os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
                os.environ["XDG_CONFIG_HOME"] = str(Path(tmp) / "xdg")
                # A template whose info/exclude hides the fixtures: `init --template=` must not copy it.
                (Path(tmp) / "tpl/info").mkdir(parents=True)
                (Path(tmp) / "tpl/info/exclude").write_bytes(b"tools/\n.github/\n")
                os.environ["GIT_TEMPLATE_DIR"] = str(Path(tmp) / "tpl")

                def git(*args, cwd=tmp):
                    r = subprocess.run(["git", "-C", cwd, "-c", "init.defaultBranch=main", "-c", "user.name=t",
                                        "-c", "user.email=t@example.invalid", *args], capture_output=True,
                                       timeout=GIT_TIMEOUT)
                    self.assertEqual(r.returncode, 0, f"git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace')}")

                git("init", "-q", "--template=")
                layout = (".github/workflows/a.yml", ".github/workflows/gone.yml", ".github/workflows/sub/b.yml",
                          "tools/x/action.yml", "tools/y/Action.yaml", "ignored/action.yml", "docs/actions.yml",
                          ".gitignore")
                for rel in layout:
                    (Path(tmp) / rel).parent.mkdir(parents=True, exist_ok=True)
                    (Path(tmp) / rel).write_bytes(b"ignored/\n" if rel == ".gitignore" else b"name: x\n")
                git("add", ".github/workflows/a.yml", ".github/workflows/gone.yml")
                (Path(tmp) / ".github/workflows/gone.yml").unlink()  # tracked, deleted from the work tree
                expected = [".github/workflows/a.yml", "tools/x/action.yml", "tools/y/Action.yaml"]
                # A directory name that is not valid UTF-8. A filesystem that refuses one
                # (APFS) cannot hold such a file for git to list, and Windows refuses a
                # bytes path that is not UTF-8 (ValueError), so the case is moot there.
                # One that accepts the name but stores other bytes (HFS+ `%FF`, some vfat
                # or SMB mounts) is moot too: the stored entry is removed again. Only those
                # two skip the case; a failed write after the name is accepted still errors.
                tools = os.path.join(os.fsencode(tmp), b"tools")
                before = set(os.listdir(tools))
                try:
                    raw = os.path.join(tools, b"\xff")
                    os.makedirs(raw)
                    f = open(os.path.join(raw, b"action.yml"), "wb")
                except (OSError, ValueError):
                    pass
                else:
                    with f:
                        f.write(b"name: x\n")
                    stored = set(os.listdir(tools)) - before
                    if stored == {b"\xff"}:
                        expected.append(os.fsdecode(b"tools/\xff/action.yml"))
                    else:
                        for name in stored:
                            shutil.rmtree(os.path.join(tools, name))
                self.assertEqual(discover(Path(tmp)), sorted(expected))
                self.assertEqual(sources(Path(tmp)), {p: "name: x\n" for p in expected})

                # The caller's repository-local variables (a hook's GIT_DIR, GIT_WORK_TREE,
                # GIT_INDEX_FILE) must not redirect the listing.
                os.environ.update(GIT_DIR=str(Path(tmp) / "nowhere"), GIT_WORK_TREE=str(Path(tmp) / "tools"),
                                  GIT_INDEX_FILE=str(Path(tmp) / "no-index"))
                self.assertEqual(discover(Path(tmp)), sorted(expected))
                # A failure message names what was removed, and only then.
                self.assertEqual(repo_env()[1], " (run without the caller's repository-local GIT_DIR, "
                                                "GIT_INDEX_FILE, GIT_WORK_TREE)")
                for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
                    del os.environ[k]
                self.assertEqual(repo_env()[1], "")

                # A configured core.fsmonitor hook runs on a plain `ls-files` (proved first, so
                # the case cannot pass vacuously), but never on the lint's own listing.
                marker = Path(tmp) / "fsmonitor-ran"
                hook = Path(tmp) / "fsmonitor-hook"
                # Bytes, so Windows does not write CRLF line endings into the shell script.
                hook.write_bytes(f"#!/bin/sh\necho ran > {shlex.quote(marker.as_posix())}\nexit 1\n".encode())
                hook.chmod(0o755)
                git("config", "core.fsmonitor", shlex.quote(hook.as_posix()))  # git runs it through sh
                git("ls-files")
                self.assertTrue(marker.exists(), "the fsmonitor hook did not run on a plain ls-files")
                marker.unlink()
                self.assertEqual(discover(Path(tmp)), sorted(expected))
                self.assertFalse(marker.exists(), "the lint's listing ran the configured fsmonitor hook")
                git("config", "--unset", "core.fsmonitor")

                # `-c` settings passed through the environment are dropped with the repository-local
                # variables, so a safe.directory supplied that way (in a container, say) does not reach
                # the listing, and the failure names what was removed. git's test switch makes this
                # repository look owned by another user; the plain listing first proves the setting
                # works when it is passed through, so the case cannot pass vacuously.
                # LC_ALL=C: the regex reads git's English message, which a translated git would not print.
                os.environ.update(GIT_TEST_ASSUME_DIFFERENT_OWNER="1", GIT_CONFIG_COUNT="1",
                                  GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*", LC_ALL="C")
                git("ls-files")
                with self.assertRaisesRegex(RuntimeError, r"(?s)git ls-files failed in .*dubious ownership.*\(run "
                                                          r"without the caller's repository-local GIT_CONFIG_COUNT\); "
                                                          r"this lint needs a git checkout$"):
                    discover(Path(tmp))
                for k in ("GIT_TEST_ASSUME_DIFFERENT_OWNER", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
                          "LC_ALL"):
                    del os.environ[k]  # the finally below restores the caller's own LC_ALL

                # A skip-worktree entry on a path the lint does not scan is no reason to refuse.
                git("add", "docs/actions.yml")
                git("update-index", "--skip-worktree", "docs/actions.yml")
                self.assertEqual(discover(Path(tmp)), sorted(expected))

                # A skip-worktree entry is refused, not read as absent. The bit is set by hand
                # here; the sparse-index case below gets it from a sparse checkout.
                git("update-index", "--skip-worktree", ".github/workflows/a.yml")
                with self.assertRaisesRegex(RuntimeError, r"skip-worktree entries .*\.github/workflows/a\.yml") as cm:
                    discover(Path(tmp))
                self.assert_remedy(str(cm.exception))

                # The same with the repository's git directory kept apart from its work tree.
                sep = os.path.join(tmp, "sep")
                git("init", "-q", "--template=", "--separate-git-dir", os.path.join(tmp, "sep.git"), sep)
                (Path(sep) / ".github/workflows").mkdir(parents=True)
                (Path(sep) / ".github/workflows/a.yml").write_bytes(b"name: x\n")
                git("add", ".github/workflows/a.yml", cwd=sep)
                self.assertEqual(discover(Path(sep)), [".github/workflows/a.yml"])
                git("update-index", "--skip-worktree", ".github/workflows/a.yml", cwd=sep)
                with self.assertRaisesRegex(RuntimeError, r"skip-worktree entries .*\.github/workflows/a\.yml") as cm:
                    discover(Path(sep))
                self.assert_remedy(str(cm.exception))

                # A cone-mode sparse checkout with a sparse index: git collapses the workflows
                # directory into one index entry, and `ls-files` must still list its files as S.
                sparse = os.path.join(tmp, "sparse")
                git("init", "-q", "--template=", sparse)
                for rel in (".github/workflows/a.yml", "docs/x.md"):
                    (Path(sparse) / rel).parent.mkdir(parents=True)
                    (Path(sparse) / rel).write_bytes(b"name: x\n")
                git("add", ".", cwd=sparse)
                git("commit", "-q", "-m", "fixture", cwd=sparse)
                git("sparse-checkout", "init", "--cone", "--sparse-index", cwd=sparse)
                git("sparse-checkout", "set", "docs", cwd=sparse)
                self.assertFalse((Path(sparse) / ".github/workflows/a.yml").exists())
                # The index really is sparse: the workflows directory is one collapsed entry.
                listed = subprocess.run(["git", "-C", sparse, "ls-files", "--sparse", "-t"], capture_output=True,
                                        timeout=GIT_TIMEOUT)
                self.assertIn(b"S .github/\n", listed.stdout, listed.stderr.decode("utf-8", "replace"))
                with self.assertRaisesRegex(RuntimeError, r"skip-worktree entries .*\.github/workflows/a\.yml") as cm:
                    discover(Path(sparse))
                self.assert_remedy(str(cm.exception))
        finally:
            # Drop every GIT_* (ours and any the test left), then restore the caller's own.
            for k in [k for k in os.environ if k.startswith("GIT_")]:
                del os.environ[k]
            os.environ.update(saved)
            if saved_xdg is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = saved_xdg
            if saved_lc_all is None:
                os.environ.pop("LC_ALL", None)
            else:
                os.environ["LC_ALL"] = saved_lc_all

    def test_repo_env_folds_case_only_on_windows(self):
        """Windows reads environment names in any case, so `Git_Dir` is removed there; POSIX git ignores it."""
        env = {"Git_Dir": "/elsewhere", "git_config_count": "1", "GIT_WORK_TREE": "/w", "PATH": "/bin"}
        with mock.patch(f"{__name__}.run_git", return_value=b"GIT_CONFIG_COUNT\nGIT_DIR\nGIT_WORK_TREE\n"), \
                mock.patch.object(os, "environ", env):
            with mock.patch.object(os, "name", "nt"):
                on_windows = repo_env()
            with mock.patch.object(os, "name", "posix"):
                on_posix = repo_env()
        self.assertEqual(on_windows, ({"PATH": "/bin"}, " (run without the caller's repository-local GIT_WORK_TREE, "
                                                        "Git_Dir, git_config_count)"))
        self.assertEqual(on_posix, ({"Git_Dir": "/elsewhere", "git_config_count": "1", "PATH": "/bin"},
                                    " (run without the caller's repository-local GIT_WORK_TREE)"))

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
        with mock.patch(f"{__name__}.run_bounded", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, rf"git ls-files did not finish within {GIT_TIMEOUT} s in ") as cm:
                run_git(ROOT, "ls-files")
            self.assertNotIn("stderr so far", str(cm.exception))
            self.assertIn("it was killed, but it or a process it started may still be running", str(cm.exception))
        timeout = subprocess.TimeoutExpired(["git"], GIT_TIMEOUT, stderr=b"waiting for fsmonitor")
        with mock.patch(f"{__name__}.run_bounded", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, r"within \d+ s in .*; its stderr so far: waiting for fsmonitor$"):
                run_git(ROOT, "ls-files")
            # An overrun carries the `note`, after the stderr.
            with self.assertRaisesRegex(RuntimeError, r"; its stderr so far: waiting for fsmonitor \(NOTE\)$"):
                run_git(ROOT, "ls-files", note=" (NOTE)")
        # A flood of stderr keeps only its tail, on a timeout and on a failure.
        flood = b"x" * (STDERR_TAIL + 500) + b"END"
        for exc in (subprocess.TimeoutExpired(["git"], GIT_TIMEOUT, stderr=flood),
                    subprocess.CalledProcessError(1, ["git"], stderr=flood)):
            with self.subTest(exc=type(exc).__name__), mock.patch(f"{__name__}.run_bounded", side_effect=exc), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files")
            msg = str(cm.exception)
            self.assertIn(f"[503 of {STDERR_TAIL + 503} characters dropped from the start] "
                          f"...{'x' * (STDERR_TAIL - 3)}END", msg)
            self.assertNotIn("x" * (STDERR_TAIL + 1), msg)
        self.assertEqual(stderr_tail(b"  short\n"), "short")
        self.assertEqual(stderr_tail(None), "")
        failed = subprocess.CalledProcessError(128, ["git"], stderr=b"fatal: not a git repository")
        with mock.patch(f"{__name__}.run_bounded", side_effect=failed):
            with self.assertRaisesRegex(RuntimeError, "git ls-files failed in .*: fatal: not a git repository; this") as cm:
                run_git(ROOT, "ls-files")
            self.assertEqual(str(cm.exception), f"git ls-files failed in {ROOT}: fatal: not a git repository; this "
                                                f"lint needs a git checkout")
            self.assertNotIn("repository-local", str(cm.exception))
            with self.assertRaisesRegex(RuntimeError, r"not a git repository \(run without the caller's "
                                                      r"repository-local GIT_DIR\); this"):
                run_git(ROOT, "ls-files", note=" (run without the caller's repository-local GIT_DIR)")
        missing = FileNotFoundError(2, "No such file or directory", "git")
        with mock.patch(f"{__name__}.run_bounded", side_effect=missing):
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
                    mock.patch(f"{__name__}.run_bounded", side_effect=error), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files")
            self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: {error}; "
                                                f"this lint needs git")
        # A start failure carries no `note` (it is not about the removed variables).
        with mock.patch(f"{__name__}.run_bounded", side_effect=OSError("no errno")), \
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
                    mock.patch(f"{__name__}.run_bounded", side_effect=error), \
                    self.assertRaises(RuntimeError) as cm:
                run_git(ROOT, "ls-files", note=" (NOTE)")  # a start failure carries no note
            self.assertEqual(str(cm.exception), f"git could not be started for `git ls-files` in {ROOT}: {error}; "
                                                f"the system could not start a process, which is not a fault of "
                                                f"git (the error says why)")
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
        with mock.patch(f"{__name__}.run_bounded", side_effect=unencodable):
            with self.assertRaisesRegex(RuntimeError, r"surrogates not allowed; an argument or environment value"):
                run_git(ROOT, "ls-files")

        # Every git call is bounded and overrides core.fsmonitor.
        with mock.patch(f"{__name__}.run_bounded", wraps=run_bounded) as spy:
            discover()
        self.assertTrue(spy.call_args_list)
        for call in spy.call_args_list:
            self.assertEqual(call.kwargs.get("timeout"), GIT_TIMEOUT, call)
            argv = call.args[0]
            self.assertEqual(argv[:4], ["git", "-c", "core.fsmonitor=false", "-C"], call)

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
        """The timeout tests/meson.build sets on this lint's test() entry, in seconds."""
        text = (ROOT / "tests/meson.build").read_text(encoding="utf-8")
        block = re.search(r"test\('metadata-action latest flavor lint',(.*?)\n\)", text, re.DOTALL)
        self.assertIsNotNone(block, "the lint's test() entry was not found in tests/meson.build")
        # The entry must end at its own closing line, or the timeout read would be the next entry's.
        self.assertNotRegex(block.group(1), r"\btest\(", "the lint's test() entry does not end on its own line")
        m = re.search(r"\btimeout:\s*(\d+)", block.group(1))
        self.assertIsNotNone(m, "the lint's test() entry sets no timeout")
        return int(m.group(1))

    def test_git_bound_stays_under_meson_timeout(self):
        """Two hung git listings (each its timeout plus two drains) and 10 s more end before meson's timeout."""
        self.assertLess(2 * (GIT_TIMEOUT + 2 * GIT_DRAIN) + 10, self.meson_timeout())
        self.assertGreater(GIT_DRAIN, 0)

    def test_overrun_budget_fits_meson_timeout(self):
        """The overrun cases at their longest must leave at least 10 s of meson's timeout for the rest of the file.

        At their longest, every attempt of every case runs: its timeout, then both drains (the
        drain read and the wait for the child). The rest of the file, everything but the overrun
        test, took about 2 s idle on Linux and 9.1 to 9.3 s on Windows (BigSenga, Python 3.14,
        December 2026); a stall that forces the retries also slows the rest. The test must take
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

    def test_scanned_paths(self):
        for p in (".github/workflows/a.yml", ".github/workflows/a.yaml", ".github/workflows/a.YML", "action.yml",
                  "tools/tag/action.yml", ".github/actions/x/action.yaml", "tools/m/Action.yml"):
            self.assertTrue(is_scanned(p), p)
        for p in (".github/workflows/sub/a.yml", ".github/workflows/a.json", "docs/actions.yml", "tools/tag/my-action.yml"):
            self.assertFalse(is_scanned(p), p)


if __name__ == "__main__":
    if yaml is None:
        print("test_metadata_action_flavor: PyYAML is not installed", file=sys.stderr)
        sys.exit(1 if os.environ.get("YUZU_REQUIRE_PYYAML") == "1" else 77)
    result = unittest.main(exit=False, verbosity=1).result
    ran = (result.testsRun > 0 and REAL_FILES_CHECKED and not result.skipped
           and not result.expectedFailures and not result.unexpectedSuccesses)
    if not ran:
        print(f"test_metadata_action_flavor: ran {result.testsRun} tests, {len(result.skipped)} skipped, "
              f"{len(result.expectedFailures)} expected failures, {len(result.unexpectedSuccesses)} unexpected "
              f"successes; real files checked: {REAL_FILES_CHECKED}",
              file=sys.stderr)
    sys.exit(0 if result.wasSuccessful() and ran else 1)
