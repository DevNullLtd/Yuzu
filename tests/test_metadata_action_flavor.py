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

The files are read with a real YAML parser (PyYAML), so quoting, escapes,
anchors and aliases, folded scalars and flow style all resolve to the values
GitHub sees. An earlier stdlib line reader lost that race one shape at a time
(#9074 governance, owner decision 2026-11-30). On top of the parser, the test
fails closed on the YAML that PyYAML and GitHub might read differently:
duplicate keys, merge keys (`<<`), non-scalar keys, values that are not a
mapping, sequence, string, number, boolean or null
(`!!set`, `!!omap`, `!!pairs`, `!!binary`, timestamps), and the
line-break-like characters YAML 1.1 and 1.2 treat differently (U+0085, U+2028,
U+2029) or a BOM/form feed/vertical tab. Mapping keys are kept as their text,
as GitHub reads them, so YAML 1.1 booleans such as `on`, `yes` and `ON` stay
distinct keys (and distinct jobs) instead of all becoming True. A file that is
not UTF-8, cannot be read, or cannot be parsed is reported by name.

Which files: every top-level workflow in .github/workflows (`.yml`/`.yaml`)
and every `action.yml`/`action.yaml` (any letter case) in the files git lists
as tracked or untracked-and-not-ignored. If git cannot list them, the test
walks the tree instead, skipping `.git`, `node_modules`, top-level `build*`
and `vcpkg_installed` directories and `.claude/worktrees`. That is build and
tooling output in practice, so it scans nearly the same set, plus ignored
files; it misses only an action.yml tracked inside one of those trees.

What it pins in those files:

- a "mention" is any key or string value naming the action: `/metadata-action`
  or `/ghaction-docker-meta` (the old crazy-max name) after any owner or path,
  in any letter case, with or without a sub-path or `@ref`. So a vendored copy
  used through a local path, or a `docker://` image, counts too;
- every mapping whose `uses` value is a mention is a step with exactly one key
  spelled `with`, holding a mapping with exactly one key that is `flavor` in
  any letter case (action inputs are case-insensitive), spelled `flavor`,
  whose value is exactly `latest=false` (one trailing newline allowed, as a
  `|` or `>` block leaves). Other `with` inputs are free. Any other flavor,
  including other valid ones (`prefix=`, a second entry), is refused: widen
  this contract deliberately when a workflow needs more. A `with` key holding
  an expression (`${{`) is refused, since it could evaluate to `flavor`;
- no mention appears anywhere except as such a step's `uses` value, so a step
  hidden under an unexpected key, or an action checked out by name
  (`repository: docker/metadata-action`), fails instead of being skipped;
- no action.yml declares a `flavor` input (a vendored metadata-action under
  another name);
- no file mentions `INPUT_FLAVOR`, the environment variable the action reads
  its flavor input from;
- the three image-publish jobs of release.yml (docker-publish,
  docker-publish-postgres, docker-publish-chisel) each have such a step, so
  the test cannot pass by matching nothing.

What it cannot see: an action from another repository that wraps
metadata-action (a remote composite action or reusable workflow), a fork
renamed so its path no longer ends in `metadata-action`, and a vendored copy
under another directory name that also drops its `flavor` input.

Each check is also run against mutated copies of the sources and must fail
there, for the reason the mutation names. The script exits non-zero unless
every test ran, none was skipped, and all passed. Without PyYAML it exits 77
(a meson SKIP), or 1 when YUZU_REQUIRE_PYYAML=1, which Docs Lint sets.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # handled in __main__
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
RELEASE_NAME = ".github/workflows/release.yml"
PUBLISH_JOBS = ("docker-publish", "docker-publish-postgres", "docker-publish-chisel")

MENTION_RE = re.compile(r"/(?:metadata-action|ghaction-docker-meta)(?![A-Za-z0-9_-])", re.IGNORECASE)
ODD_CHARS = {"\x0b": "U+000B", "\x0c": "U+000C", "\x85": "U+0085",
             " ": "U+2028", " ": "U+2029", "﻿": "U+FEFF"}
ACCEPTED_FLAVORS = ("latest=false", "latest=false\n")
PLAIN_TYPES = (dict, list, str, int, float, bool, type(None))
MAX_VISITS = 200_000


def is_scanned(rel):
    """True when GitHub could run the file: a workflow or a composite action."""
    parts = rel.split("/")
    name = parts[-1].lower()
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        return name.endswith((".yml", ".yaml"))
    return name in ("action.yml", "action.yaml")


def git_paths(root):
    """Paths git lists (tracked, or untracked and not ignored), or None if git fails."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [os.fsdecode(p) for p in out.split(b"\0") if p]


def walk_paths(root):
    """Every file under root, skipping `.git`, `node_modules`, top-level `build*`/`vcpkg_installed`
    and `.claude/worktrees`, which are build or tooling output in practice."""
    paths = []
    for d, dirs, files in os.walk(root):
        rel = Path(d).relative_to(root).as_posix()
        keep = []
        for x in dirs:
            if x in (".git", "node_modules"):
                continue
            if rel == "." and (x.startswith("build") or x == "vcpkg_installed"):
                continue
            if rel == ".claude" and x == "worktrees":
                continue
            keep.append(x)
        dirs[:] = keep
        paths += [Path(d, f).relative_to(root).as_posix() for f in files]
    return paths


def discover(root=ROOT):
    """Repo-relative paths of every scanned file."""
    paths = git_paths(root)
    if paths is None:
        paths = walk_paths(root)
    return sorted(p for p in set(paths) if is_scanned(p) and (Path(root) / p).is_file())


def decode(data):
    """The UTF-8 text, or the UnicodeDecodeError (reported by name in problems())."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        return e


def sources(root=ROOT):
    texts = {}
    for p in discover(root):
        try:
            texts[p] = decode((Path(root) / p).read_bytes())
        except OSError as e:
            texts[p] = e
    return texts


_PARSED = {}


def parse(text):
    """The strict-loaded document, or the exception. Cached: mutations reparse one file."""
    if text not in _PARSED:
        try:
            _PARSED[text] = yaml.load(text, Loader=StrictLoader)  # noqa: S506 - a SafeLoader subclass
        except Exception as e:  # noqa: BLE001 - every failure is reported against the file
            _PARSED[text] = e
    return _PARSED[text]


if yaml is not None:
    class StrictLoader(yaml.SafeLoader):
        """SafeLoader that refuses duplicate, merge and non-scalar keys, and keeps keys as text."""

    def _construct_mapping(loader, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    None, None, "merge key `<<` refused", key_node.start_mark)
            if not isinstance(key_node, yaml.ScalarNode):
                raise yaml.constructor.ConstructorError(
                    None, None, "non-scalar mapping key refused", key_node.start_mark)
            if key_node.value in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key_node.value!r}", key_node.start_mark)
            seen.add(key_node.value)
        # Keys stay as their text (GitHub's reading): `on` and `yes` must not both become True.
        return {k.value: loader.construct_object(v, deep=deep) for k, v in node.value}

    StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


class TooLarge(Exception):
    pass


def walk(node):
    """Yield (path, parent, key, value) once per item of every distinct mapping and sequence.

    A container reached again through an alias is not walked twice, so an alias
    bomb stays linear; MAX_VISITS bounds the rest. Iterative, so nesting depth
    cannot overflow the stack.
    """
    seen = set()
    stack = [((), node)]
    visits = 0
    while stack:
        path, cur = stack.pop()
        if not isinstance(cur, (dict, list)) or id(cur) in seen:
            continue
        seen.add(id(cur))
        items = cur.items() if isinstance(cur, dict) else enumerate(cur)
        for k, v in items:
            visits += 1
            if visits > MAX_VISITS:
                raise TooLarge(f"more than {MAX_VISITS} values")
            yield path, cur, k, v
            stack.append((path + (k,), v))


def is_mention(s):
    return isinstance(s, str) and MENTION_RE.search(s) is not None


def check_step(where, step):
    """Problems with one metadata-action step's flavor."""
    withs = [k for k in step if isinstance(k, str) and k.lower() == "with"]
    if withs != ["with"]:
        return [f"{where}: metadata-action step has `with` keys {withs}, expected exactly ['with']"]
    w = step["with"]
    if not isinstance(w, dict):
        return [f"{where}: metadata-action step's `with` is not a mapping"]
    odd = [k for k in w if "${{" in k]  # keys are always text (StrictLoader)
    if odd:
        return [f"{where}: metadata-action step has `with` keys containing `${{{{`: {odd}"]
    flavors = [k for k in w if k.lower() == "flavor"]
    if not flavors:
        return [f"{where}: metadata-action step has no `flavor` under `with`, expected latest=false"]
    if flavors != ["flavor"]:
        return [f"{where}: metadata-action step has flavor keys {flavors}, expected exactly ['flavor']"]
    value = w["flavor"]
    if value not in ACCEPTED_FLAVORS:
        return [f"{where}: metadata-action flavor is {value!r}, expected exactly 'latest=false'"]
    return []


def file_problems(name, text):
    """(problems, whether the file was fully checked, document, ids of its metadata-action steps)."""
    if isinstance(text, UnicodeDecodeError):
        return [f"{name}: not valid UTF-8: {text}"], False, None, set()
    if isinstance(text, Exception):
        return [f"{name}: cannot be read: {text}"], False, None, set()
    odd = sorted({label for ch, label in ODD_CHARS.items() if ch in text})
    if odd:
        return [f"{name}: holds {', '.join(odd)}, which YAML parsers split differently"], False, None, set()
    found = []
    if "input_flavor" in text.lower():
        found.append(f"{name}: names INPUT_FLAVOR, the variable the action reads its flavor from")
    doc = parse(text)
    if isinstance(doc, Exception):
        first = (str(doc).splitlines() or [""])[0]
        return found + [f"{name}: not parseable under the strict loader: {type(doc).__name__}: {first}"], False, None, set()
    steps = set()
    try:
        for path, parent, key, value in walk(doc):
            dotted = ".".join(map(str, path + (key,)))
            for v in (key, value):
                if not isinstance(v, PLAIN_TYPES):
                    found.append(f"{name}:{dotted}: holds a {type(v).__name__}, refused (only plain YAML types)")
            if isinstance(parent, dict) and isinstance(key, str) and key.lower() == "uses" and is_mention(value):
                where = f"{name}:{'.'.join(map(str, path)) or '<root>'}"
                if key != "uses":
                    found.append(f"{where}: metadata-action named under key {key!r}, expected `uses`")
                    continue
                steps.add(id(parent))
                found += check_step(where, parent)
                continue
            if is_mention(key) or is_mention(value):
                found.append(f"{name}:{dotted}: names metadata-action outside a step's `uses` value")
    except TooLarge as e:
        return found + [f"{name}: too large to check: {e}"], False, None, set()
    if is_scanned(name) and not name.startswith(".github/workflows/") and isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(k, str) and k.lower() == "inputs" and isinstance(v, dict) \
                    and any(isinstance(i, str) and i.lower() == "flavor" for i in v):
                found.append(f"{name}: declares a `flavor` input (a vendored metadata-action?)")
    return found, True, doc, steps


def problems(texts):
    found = []
    for name, text in texts.items():
        got, checked, doc, steps = file_problems(name, text)
        found += got
        if name == RELEASE_NAME and checked:
            jobs = doc.get("jobs") if isinstance(doc, dict) else None
            for job in PUBLISH_JOBS:
                job_steps = (jobs or {}).get(job, {}).get("steps") if isinstance((jobs or {}).get(job), dict) else None
                if not (isinstance(job_steps, list) and any(id(s) in steps for s in job_steps)):
                    found.append(f"{RELEASE_NAME}: job {job} has no metadata-action step (the test would match nothing)")
    if RELEASE_NAME not in texts:
        found.append(f"{RELEASE_NAME}: not found")
    return found


NEW_STEP_NO_FLAVOR = """\
name: new
on: push
jobs:
  publish:
    runs-on: ubuntu-24.04
    steps:
      - name: Compute tags
        id: meta
        uses: docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302 # v6.2.0
        with:
          images: ghcr.io/example/x
          tags: |
            type=semver,pattern={{version}}
            type=raw,value=latest
"""

COMPOSITE_NO_FLAVOR = """\
name: tags
runs:
  using: composite
  steps:
    - uses: docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302
      with:
        images: ghcr.io/example/x
"""

SHARED_STEP_RELEASE = """\
name: release
on: push
jobs:
  docker-publish:
    runs-on: ubuntu-24.04
    steps:
      - &metastep
        id: meta
        uses: docker/metadata-action@v6
        with:
          images: ghcr.io/example/x
          flavor: latest=false
  docker-publish-postgres:
    runs-on: ubuntu-24.04
    steps:
      - *metastep
  docker-publish-chisel:
    runs-on: ubuntu-24.04
    steps:
      - *metastep
"""

FLAVOR = "          flavor: |\n            latest=false\n"
USES = "uses: docker/metadata-action@"
WITH_LINE = "        with:\n"
META_RE = re.compile(r"uses: docker/metadata-action@(\S+)([^\n]*)\n        with:\n")


def alias_bomb(depth, fanout=10):
    lines = ["name: bomb", "on: push", "env:", "  l0: &l0 x"]
    for i in range(1, depth + 1):
        lines.append(f"  l{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * fanout) + "]")
    lines += ["jobs:", "  j:", "    runs-on: ubuntu-24.04", "    steps:", "      - run: echo"]
    return "\n".join(lines) + "\n"


def replace_nth(text, old, new, n):
    """Replace the n-th (0-based) occurrence of old."""
    idx = -1
    for _ in range(n + 1):
        idx = text.find(old, idx + 1)
        if idx < 0:
            return text
    return text[:idx] + new + text[idx + len(old):]


class MetadataActionFlavor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texts = sources()

    def setUp(self):
        self.release = self.texts[RELEASE_NAME]
        self.assertEqual(self.release.count(FLAVOR), 3, "mutation anchor: three flavor blocks in release.yml")
        pins = META_RE.findall(self.release)
        self.assertEqual(len(pins), 3, "mutation anchor: three metadata-action steps in release.yml")
        self.assertEqual(len(set(pins)), 1, f"mutation anchor: one metadata-action pin in release.yml, got {pins}")
        self.ref, comment = pins[0]
        self.meta_line = USES + self.ref + comment + "\n"
        self.meta_with = self.meta_line + WITH_LINE

    def check(self, label, texts, expect=None):
        got = problems(texts)
        if expect is None:
            self.assertEqual(got, [], f"accepted variant refused: {label}")
        else:
            self.assertTrue(any(expect in g for g in got), f"mutation not caught as {expect!r}: {label}: {got}")

    def with_release(self, new):
        t = dict(self.texts)
        t[RELEASE_NAME] = new
        return t

    def with_file(self, name, text):
        t = dict(self.texts)
        t[name] = text
        return t

    def test_source_is_clean(self):
        self.assertEqual(problems(self.texts), [])

    def test_release_mutations_are_caught(self):
        r = self.release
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
            "case-variant flavor key": (r.replace(FLAVOR, FLAVOR + "          Flavor: latest=auto\n", 1), "flavor keys ['flavor', 'Flavor']"),
            "expression key beside flavor": (r.replace(FLAVOR, FLAVOR + "          ${{ 'flav' }}or: latest=auto\n", 1),
                                             "containing `${{`"),
            "flavor at step level": (no_flavor.replace(self.meta_with, self.meta_line + "        flavor: latest=false\n" + WITH_LINE, 1),
                                     "no `flavor`"),
            "capitalised With": (no_flavor.replace(self.meta_with, self.meta_line + "        With:\n", 1), "`with` keys ['With']"),
            "capitalised Uses key": (no_flavor.replace(USES, "Uses: docker/metadata-action@", 1), "named under key 'Uses'"),
            "escaped uses": (no_flavor.replace(USES + self.ref, 'uses: "docker\\x2fmetadata-action@' + self.ref + '"', 1),
                             "no `flavor`"),
            "folded uses": (no_flavor.replace(USES, "uses: >-\n          docker/metadata-action@", 1), "no `flavor`"),
            "upper-case uses value": (no_flavor.replace(USES, "uses: Docker/Metadata-Action@", 1), "no `flavor`"),
            "another owner": (no_flavor.replace(USES, "uses: someone/metadata-action@", 1), "no `flavor`"),
            "sub-path": (no_flavor.replace(USES, "uses: docker/metadata-action/sub@", 1), "no `flavor`"),
            "old action name": (no_flavor.replace(USES, "uses: crazy-max/ghaction-docker-meta@", 1), "no `flavor`"),
            "vendored local path": (no_flavor.replace(USES + self.ref, "uses: ./third_party/metadata-action", 1), "no `flavor`"),
            "action named outside uses": (r.replace("        id: meta\n", "        id: meta\n        note: docker/metadata-action@v6\n", 1),
                                          "outside a step's `uses`"),
            "action checked out by name": (r.replace("        id: meta\n", "        id: meta\n        note: docker/metadata-action\n", 1),
                                           "outside a step's `uses`"),
            "INPUT_FLAVOR in env": (r.replace("        id: meta\n", "        id: meta\n        env:\n          INPUT_FLAVOR: latest=auto\n", 1),
                                    "INPUT_FLAVOR"),
            "binary uses": (no_flavor.replace(USES + self.ref, "uses: !!binary ZG9ja2VyL21ldGFkYXRhLWFjdGlvbkB2Ng==", 1),
                            "holds a bytes"),
            "unparseable file": (r + "\n  : : bad\n\t- x\n", "not parseable"),
            "postgres job loses its step": (replace_nth(r, USES, "uses: docker/other-action@", 1),
                                            "job docker-publish-postgres has no metadata-action step"),
            "no step left": (r.replace(USES, "uses: docker/other-action@"), "has no metadata-action step"),
            "release.yml emptied to a comment": ("# nothing\n", "has no metadata-action step"),
        }
        for ch, label in ODD_CHARS.items():
            cases[f"{label} in a comment"] = (r.replace("# v6.2.0\n", f"# v6.2.0{ch}\n", 1) if "# v6.2.0\n" in r
                                              else r.replace("\non:", f"\n# x{ch}\non:", 1), label)
        for label, (mutated, expect) in cases.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r, f"mutation did not apply: {label}")
                self.check(label, self.with_release(mutated), expect)

    def test_yaml_level_hiding_is_caught(self):
        anchored = NEW_STEP_NO_FLAVOR.replace(
            "        uses: docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302 # v6.2.0",
            "        uses: &meta docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302") + """\
          flavor: latest=false
      - name: Second
        uses: *meta
        with:
          images: ghcr.io/example/y
"""
        merged = NEW_STEP_NO_FLAVOR + "          <<: {flavor: latest=false}\n"
        flow = NEW_STEP_NO_FLAVOR.replace(
            "      - name: Compute tags\n", "      - {name: Flow, uses: docker/metadata-action@v6, with: {images: x}}\n      - name: Compute tags\n"
        ) + "          flavor: latest=false\n"
        hidden = {"set": "      - !!set {uses: docker/metadata-action@v6, with: {images: x}}\n",
                  "omap": "      - !!omap [{uses: docker/metadata-action@v6}, {with: {images: x}}]\n",
                  "pairs": "      - !!pairs [{uses: docker/metadata-action@v6}, {with: {images: x}}]\n"}
        tagged = {t: NEW_STEP_NO_FLAVOR + "          flavor: latest=false\n" + h for t, h in hidden.items()}
        deep = "name: deep\non: push\nx: " + "[" * 1000 + "]" * 1000 + "\n"
        cases = {
            "alias reuses the action without flavor": ({"new.yml": anchored}, "steps.1: metadata-action step has no `flavor`"),
            "merge key": ({"new.yml": merged}, "merge key"),
            "flow-style step": ({"new.yml": flow}, "steps.0: metadata-action step has no `flavor`"),
            "complex key": ({"new.yml": NEW_STEP_NO_FLAVOR + "          ? [flavor]\n          : latest=false\n"}, "non-scalar"),
            "!!set step": ({"new.yml": tagged["set"]}, "holds a set"),
            "!!omap step": ({"new.yml": tagged["omap"]}, "holds a tuple"),
            "!!pairs step": ({"new.yml": tagged["pairs"]}, "holds a tuple"),
            "timestamp value": ({"new.yml": NEW_STEP_NO_FLAVOR + "          flavor: latest=false\n        date: 2026-11-30\n"},
                                "holds a date"),
            "deep nesting, next file still checked": ({"deep.yml": deep, "new.yml": NEW_STEP_NO_FLAVOR}, "deep.yml"),
            "YAML 1.1 boolean job ids stay two jobs": ({"new.yml": "on: push\njobs:\n  on:\n    steps:\n"
                                                        "      - uses: docker/metadata-action@v6\n        with: {images: x}\n"
                                                        "  yes:\n    steps:\n      - run: echo\n"}, "jobs.on.steps.0"),
            "not UTF-8": ({"bad.yml": decode(b"on: \xff\n")}, "bad.yml: not valid UTF-8"),
            "vendored action declares flavor": ({"third_party/m/action.yml": "name: m\ninputs:\n  flavor:\n    required: false\n"
                                                 "runs:\n  using: node20\n  main: index.js\n"}, "declares a `flavor` input"),
        }
        for label, (files, expect) in cases.items():
            with self.subTest(label=label):
                t = dict(self.texts)
                t.update({(k if "/" in k else ".github/workflows/" + k): v for k, v in files.items()})
                self.check(label, t, expect)
        both = problems(self.with_file(".github/workflows/deep.yml", deep) | {".github/workflows/new.yml": NEW_STEP_NO_FLAVOR})
        self.assertTrue(any("new.yml" in g and "no `flavor`" in g for g in both), both)

    def test_aliases_stay_linear(self):
        bomb = alias_bomb(8)
        doc = parse(bomb)
        self.assertIsInstance(doc, dict)
        self.assertLess(sum(1 for _ in walk(doc)), 200, "alias bomb was re-walked")
        self.check("alias bomb", self.with_file(".github/workflows/bomb.yml", bomb))
        self.check("shared step across publish jobs", {RELEASE_NAME: SHARED_STEP_RELEASE})
        self.check("shared step without flavor",
                   {RELEASE_NAME: SHARED_STEP_RELEASE.replace("          flavor: latest=false\n", "")}, "no `flavor`")

    def test_new_steps_without_flavor_are_caught(self):
        self.check("new workflow step", self.with_file(".github/workflows/new.yml", NEW_STEP_NO_FLAVOR), "no `flavor`")
        self.check("composite action anywhere", self.with_file("tools/tag/action.yml", COMPOSITE_NO_FLAVOR), "no `flavor`")
        self.check("composite action.yaml, capitalised", self.with_file("tools/tag/Action.yaml", COMPOSITE_NO_FLAVOR), "no `flavor`")

    def test_scanned_paths(self):
        for p in (".github/workflows/a.yml", ".github/workflows/a.yaml", ".github/workflows/a.YML", "action.yml",
                  "tools/tag/action.yml", ".github/actions/x/action.yaml", "tools/m/Action.yml"):
            self.assertTrue(is_scanned(p), p)
        for p in (".github/workflows/sub/a.yml", ".github/workflows/a.json", "docs/actions.yml",
                  "tools/tag/my-action.yml"):
            self.assertFalse(is_scanned(p), p)
        self.assertIn(RELEASE_NAME, discover())

    def test_discovery_finds_every_scanned_file(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_flavor_") as tmp:
            root = Path(tmp)
            want = {".github/workflows/w.yaml", "deploy/build-tools/x/action.yml", "tools/m/Action.yml"}
            for p in want | {"node_modules/x/action.yml", "build-linux/action.yml", ".claude/worktrees/w/action.yml",
                             ".github/workflows/sub/s.yml", "docs/actions.yml"}:
                (root / p).parent.mkdir(parents=True, exist_ok=True)
                (root / p).write_text("name: x\n", encoding="utf-8")
            self.assertEqual({p for p in walk_paths(root) if is_scanned(p)}, want)
            self.assertIsNone(git_paths(root), "a directory that is not a git repository must fall back to the walk")
            self.assertEqual(set(discover(root)), want)
        names = [os.fsdecode(b".github/workflows/\xff.yml"), "notes/a.txt"]
        self.assertEqual([p for p in names if is_scanned(p)], names[:1], "a non-UTF-8 name is still scanned")

    def test_accepted_variants(self):
        r = self.release
        variants = {
            "inline latest=false": r.replace(FLAVOR, "          flavor: latest=false\n"),
            "|- block": r.replace(FLAVOR, "          flavor: |-\n            latest=false\n"),
            "> block": r.replace(FLAVOR, "          flavor: >\n            latest=false\n"),
            "quoted": r.replace(FLAVOR, "          flavor: 'latest=false'\n"),
            "re-pinned action": r.replace(self.ref, "0123456789abcdef0123456789abcdef01234567"),
            "YAML 1.1 boolean keys": r.replace("        id: meta\n", "        id: meta\n        env:\n          ON: a\n          YES: b\n", 1),
        }
        for label, mutated in variants.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r)
                self.check(label, self.with_release(mutated))
        self.check("new step with flavor",
                   self.with_file(".github/workflows/new.yml", NEW_STEP_NO_FLAVOR + "          flavor: |\n            latest=false\n"))

    def test_missing_pyyaml_exit_codes(self):
        script = str(Path(__file__).resolve())
        env = {k: v for k, v in os.environ.items() if k != "YUZU_REQUIRE_PYYAML"} | {CHILD_ENV: "1"}
        skip = subprocess.run([sys.executable, "-I", "-S", script], capture_output=True, env=env, check=False, timeout=60)
        self.assertEqual(skip.returncode, 77, skip.stderr)
        req = subprocess.run([sys.executable, "-I", "-S", script], capture_output=True,
                             env=env | {"YUZU_REQUIRE_PYYAML": "1"}, check=False, timeout=60)
        self.assertEqual(req.returncode, 1, req.stderr)


EXPECTED_TESTS = 9
CHILD_ENV = "YUZU_FLAVOR_LINT_CHILD"

if __name__ == "__main__":
    if yaml is None:
        print("test_metadata_action_flavor: PyYAML is not installed", file=sys.stderr)
        sys.exit(1 if os.environ.get("YUZU_REQUIRE_PYYAML") == "1" else 77)
    if os.environ.get(CHILD_ENV) == "1":
        print("test_metadata_action_flavor: PyYAML is importable under -I -S, so the missing-PyYAML child "
              "cannot test the no-PyYAML path; refusing to rerun the suite (exit 2)", file=sys.stderr)
        sys.exit(2)
    result = unittest.main(exit=False, verbosity=1).result
    ran_all = (result.testsRun == EXPECTED_TESTS and not result.skipped)
    if not ran_all:
        print(f"test_metadata_action_flavor: ran {result.testsRun} of {EXPECTED_TESTS} tests, "
              f"{len(result.skipped)} skipped", file=sys.stderr)
    sys.exit(0 if result.wasSuccessful() and ran_all else 1)
