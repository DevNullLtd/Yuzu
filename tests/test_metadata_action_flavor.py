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

The threat is an accidental edit, not hostile YAML: a committer able to hide a
step could as easily edit this test. The files are read with PyYAML, so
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
stay distinct keys. It reads no timestamps either: a date-like value stays a
string, as GitHub reads it.

Which files: every top-level workflow in .github/workflows (`.yml` or
`.yaml`) and every `action.yml`/`action.yaml`, all matched in any letter case,
that `git ls-files` lists as tracked or untracked-and-not-ignored, and that
still exists in the work tree. So a local, untracked action.yml can fail the
lint on a developer's machine but not in CI. The listing runs without the
caller's repository-local variables (`git rev-parse --local-env-vars`: GIT_DIR,
GIT_WORK_TREE, GIT_INDEX_FILE, GIT_CONFIG_PARAMETERS and the rest), so a hook
or `rebase -x` cannot point it at another repository or index; a checkout that
works only with GIT_DIR or GIT_WORK_TREE set, or with `-c` settings passed
through the environment, fails instead. If git cannot list the files, takes
longer than GIT_TIMEOUT, or lists a scanned file as skip-worktree (a sparse
checkout, or a bit set by hand, whose work-tree copy is absent or not what
git tracks), the test fails. The
timeout is best effort: a git stuck in uninterruptible I/O is sent SIGKILL
but may not exit, so the call can still block, and the work-tree reads that
follow have no bound.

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
  one of the job's own metadata-action steps, and its `run`
  reads `$TAGS`. A tag list typed by hand into TAGS would skip the flavor pin.
  tests/test_image_vuln_gate.py separately requires exactly one
  `scripts/ci/image-publish.sh tag` in each of the four publish jobs.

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
`$TAGS` but also, or instead, passes a hand-typed tag, or assigns TAGS itself
(image-publish.sh's distinct-tags check refuses a second `:latest` on a stable
release only; on a prerelease a hand-typed `:latest` is the only one, and it
is accepted); a second tag mover not spelled `image-publish.sh tag` (the
script path in a variable, a quoted `"tag"`, a line break after the script
name, a local action or a reusable workflow); and a publish job not named
above: docker-publish-agent-bundle, which has no metadata-action step and
sets its one tag by hand on purpose, and any publish job added later.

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

import os
import re
import shutil
import subprocess
import sys
import tempfile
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
# Bound on each git call. Docs Lint sets no step timeout (only the job's 5 minutes), and 20 s
# stays under meson's 30 s test timeout, so a one-off hung call is still reported by name
# there; a hang that repeats on every call outlasts meson, which reports only a timeout
# (unittest prints errors at the end). Best effort: see the module docstring.
GIT_TIMEOUT = 20
ASCII_WHITESPACE = " \t\n\r\f\v"  # what re.ASCII's \s matches
# A publish job's Tag step: it runs `image-publish.sh tag`, its TAGS is the
# job's own metadata-action output (GitHub reads the expression in any letter
# case; re.ASCII keeps a look-alike such as U+017F from matching `s`), and its
# script reads $TAGS.
TAG_RUN_RE = re.compile(r"image-publish\.sh\s+tag(?![A-Za-z0-9_-])")
TAGS_EXPR_RE = re.compile(r"\$\{\{\s*steps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.tags\s*\}\}", re.IGNORECASE | re.ASCII)
TAGS_USE_RE = re.compile(r"\$\{?TAGS(?![A-Za-z0-9_])")


def is_scanned(rel):
    """True when GitHub could run the file: a workflow or a composite action."""
    parts = rel.split("/")
    name = parts[-1].lower()
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        return name.endswith((".yml", ".yaml"))
    return name in ("action.yml", "action.yaml")


def run_git(root, *args, env=None):
    """stdout of `git -C root *args`, or RuntimeError when git fails (its stderr kept) or overruns GIT_TIMEOUT."""
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True,
                              timeout=GIT_TIMEOUT, env=env).stdout
    except subprocess.TimeoutExpired as e:
        err = (e.stderr or b"").decode("utf-8", "replace").strip()
        detail = f"; its stderr so far: {err}" if err else ""
        raise RuntimeError(f"git {args[0]} did not finish within {GIT_TIMEOUT} s in {root}{detail}") from e
    except subprocess.CalledProcessError as e:
        err = e.stderr.decode("utf-8", "replace").strip()
        detail = f": {err}" if err else ""
        stripped = "" if env is None else " (run without the caller's repository-local GIT_* variables)"
        raise RuntimeError(f"git {args[0]} failed in {root}{detail}{stripped}; this lint needs a git checkout") from e


def repo_env():
    """os.environ without the variables git treats as repository-local (`git rev-parse --local-env-vars`).

    A GIT_DIR, GIT_WORK_TREE or GIT_INDEX_FILE left set by a hook or `rebase -x`
    would otherwise point the listing at another repository or index. The list is
    git's own and needs no repository, so it is read from ROOT with the caller's
    environment. Dropping GIT_CONFIG_PARAMETERS and GIT_CONFIG_COUNT also drops `-c`
    settings passed through the environment (safe.directory in a container, say).
    """
    local = set(run_git(ROOT, "rev-parse", "--local-env-vars").decode("ascii").split())
    return {k: v for k, v in os.environ.items() if k.upper() not in local}


def discover(root=ROOT):
    """Repo-relative paths of every scanned file that git lists (tracked or new, not ignored).

    RuntimeError when git fails or overruns GIT_TIMEOUT, or lists a scanned path as skip-worktree.
    """
    out = run_git(root, "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard", env=repo_env())
    # Each entry is "<status> <path>"; S marks a skip-worktree entry (a sparse checkout, or
    # `update-index --skip-worktree`), whose work-tree copy is absent or not what git tracks.
    entries = [(e[:1], os.fsdecode(e[2:])) for e in out.split(b"\0") if e]
    skipped = sorted(p for status, p in entries if status == b"S" and is_scanned(p))
    if skipped:
        raise RuntimeError(f"skip-worktree entries in {root} (a sparse checkout?): {skipped}; this lint reads "
                           f"the work tree, so run it in a full checkout (`git sparse-checkout disable` clears "
                           f"the bits, restores missing files and keeps local edits; it also sets "
                           f"extensions.worktreeConfig in the repository's config)")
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
    # string there, never a ValueError. A copy, so SafeLoader keeps its own.
    StrictLoader.yaml_implicit_resolvers = {
        first: [r for r in resolvers if r[0] != "tag:yaml.org,2002:timestamp"]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()}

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
    `image-publish.sh tag` calls in all four publish jobs is also pinned, by a plain substring,
    in tests/test_image_vuln_gate.py.
    """
    where = f"{RELEASE_NAME}: job {job}"
    tag_steps = [s for s in job_steps if isinstance(s, dict) and isinstance(s.get("run"), str)
                 and TAG_RUN_RE.search(s["run"])]
    if len(tag_steps) != 1:
        return [f"{where} has {len(tag_steps)} steps running `image-publish.sh tag`, expected exactly one"]
    step = tag_steps[0]
    meta_ids = sorted({s["id"].lower() for s in job_steps
                       if id(s) in meta_steps and isinstance(s, dict) and isinstance(s.get("id"), str)})
    env = step.get("env")
    tags = env.get("TAGS") if isinstance(env, dict) else None
    shown = repr(tags) if isinstance(env, dict) and "TAGS" in env else "missing"
    m = TAGS_EXPR_RE.fullmatch(tags.strip(ASCII_WHITESPACE)) if isinstance(tags, str) else None
    found = []
    if m is None or m.group(1).lower() not in meta_ids:
        found.append(f"{where}: the Tag step's env TAGS is {shown}, expected `${{{{ steps.<id>.outputs.tags }}}}` "
                     f"naming this job's metadata-action step (ids: {meta_ids})")
    if not TAGS_USE_RE.search(step["run"]):
        found.append(f"{where}: the Tag step's run does not read $TAGS")
    return found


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
FIXTURE = "name: Release\non:\n  push:\n    tags: ['v*']\njobs:\n" + "".join(
    f"  {job}:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo build\n{META}{TAG_STEP}" for job in PUBLISH_JOBS)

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
        }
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
        }
        for label, (files, expect) in cases.items():
            with self.subTest(label=label):
                self.check(label, self.release(FIXTURE, **files), expect)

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
        }
        for label, (mutated, extra) in variants.items():
            with self.subTest(label=label):
                self.check(label, self.release(mutated, **extra))

    def test_discovery_lists_tracked_and_new_files(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")}
        saved_xdg = os.environ.get("XDG_CONFIG_HOME")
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

                def git(*args):
                    r = subprocess.run(["git", "-C", tmp, "-c", "init.defaultBranch=main", *args], capture_output=True,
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
                for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
                    del os.environ[k]

                # A skip-worktree entry on a path the lint does not scan is no reason to refuse.
                git("add", "docs/actions.yml")
                git("update-index", "--skip-worktree", "docs/actions.yml")
                self.assertEqual(discover(Path(tmp)), sorted(expected))

                # A skip-worktree entry (a sparse checkout) is refused, not read as absent.
                git("update-index", "--skip-worktree", ".github/workflows/a.yml")
                with self.assertRaisesRegex(RuntimeError, r"skip-worktree entries .*\.github/workflows/a\.yml") as cm:
                    discover(Path(tmp))
                # The remedy it names must not discard the edits a skip-worktree bit can hide.
                self.assertIn("`git sparse-checkout disable`", str(cm.exception))
                for destructive in ("git checkout", "git update-index", "git reset", "git restore", "git stash",
                                    "git clean", "--force"):
                    self.assertNotIn(destructive, str(cm.exception))
        finally:
            # Drop every GIT_* (ours and any the test left), then restore the caller's own.
            for k in [k for k in os.environ if k.startswith("GIT_")]:
                del os.environ[k]
            os.environ.update(saved)
            if saved_xdg is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = saved_xdg

    def test_git_overrun_and_failure_are_errors(self):
        timeout = subprocess.TimeoutExpired(["git"], GIT_TIMEOUT)
        with mock.patch.object(subprocess, "run", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, rf"git ls-files did not finish within {GIT_TIMEOUT} s in ") as cm:
                run_git(ROOT, "ls-files")
            self.assertNotIn("stderr so far", str(cm.exception))
        timeout = subprocess.TimeoutExpired(["git"], GIT_TIMEOUT, stderr=b"waiting for fsmonitor")
        with mock.patch.object(subprocess, "run", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, r"within \d+ s in .*; its stderr so far: waiting for fsmonitor$"):
                run_git(ROOT, "ls-files")
        failed = subprocess.CalledProcessError(128, ["git"], stderr=b"fatal: not a git repository")
        with mock.patch.object(subprocess, "run", side_effect=failed):
            with self.assertRaisesRegex(RuntimeError, "git ls-files failed in .*: fatal: not a git repository; this"):
                run_git(ROOT, "ls-files")
            with self.assertRaisesRegex(RuntimeError, r"not a git repository \(run without the caller's "
                                                      r"repository-local GIT_\* variables\); this"):
                run_git(ROOT, "ls-files", env={})
        with mock.patch.object(subprocess, "run", wraps=subprocess.run) as spy:
            discover()
        self.assertTrue(spy.call_args_list)
        for call in spy.call_args_list:
            self.assertEqual(call.kwargs.get("timeout"), GIT_TIMEOUT, call)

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
