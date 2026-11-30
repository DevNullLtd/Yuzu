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
duplicate keys, merge keys (`<<`), non-scalar keys, and the line-break-like
characters YAML 1.1 and 1.2 treat differently (U+0085, U+2028, U+2029) or a
BOM/form feed/vertical tab.

What it pins, for every workflow in .github/workflows and every composite
action (`action.yml`/`action.yaml`) anywhere in the repository:

- every mapping with a `uses` value naming metadata-action (any owner, any
  letter case, a sub-path, or the old name crazy-max/ghaction-docker-meta) is
  a step with exactly one key spelled `with`, holding a mapping with exactly
  one key that is `flavor` in any letter case (action inputs are
  case-insensitive), spelled `flavor`, whose value is exactly `latest=false`
  (one trailing newline allowed, as a `|` block leaves). Any other flavor,
  including other valid ones (`prefix=`, a second entry), is refused: widen
  this contract deliberately when a workflow needs more;
- no string anywhere names the action except such a step's `uses` value, so a
  step hidden under an unexpected key fails instead of being skipped;
- no file mentions `INPUT_FLAVOR`, the environment variable the action reads
  its flavor input from;
- the three image-publish jobs of release.yml (docker-publish,
  docker-publish-postgres, docker-publish-chisel) each have such a step, so
  the test cannot pass by matching nothing.

Each check is also run against mutated copies of the sources and must fail
there, for the reason the mutation names. The script exits non-zero unless
every test ran, none was skipped, and all passed. Without PyYAML it exits 77
(a meson SKIP), or 1 when YUZU_REQUIRE_PYYAML=1, which Docs Lint sets.
"""

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # handled in __main__
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
RELEASE_NAME = ".github/workflows/release.yml"
PUBLISH_JOBS = ("docker-publish", "docker-publish-postgres", "docker-publish-chisel")

MENTION_RE = re.compile(r"/(?:metadata-action|ghaction-docker-meta)(?:/[^@\s]*)?@", re.IGNORECASE)
ODD_CHARS = {"\x0b": "U+000B", "\x0c": "U+000C", "\x85": "U+0085",
             "\u2028": "U+2028", "\u2029": "U+2029", "\ufeff": "U+FEFF"}
ACCEPTED_FLAVORS = ("latest=false", "latest=false\n")
PRUNE_DIRS = {".git", "node_modules", "vcpkg_installed", "_build", "subprojects"}


def is_scanned(rel):
    """True when GitHub could run the file: a workflow or a composite action."""
    parts = rel.split("/")
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        return parts[2].endswith((".yml", ".yaml"))
    return parts[-1] in ("action.yml", "action.yaml")


def discover():
    """Repo-relative paths of every scanned file (tracked or new, not ignored)."""
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, check=True).stdout.decode("utf-8")
        paths = [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        paths = []
        for d, dirs, files in os.walk(ROOT):
            dirs[:] = [x for x in dirs if x not in PRUNE_DIRS and not x.startswith("build")]
            paths += [Path(d, f).relative_to(ROOT).as_posix() for f in files]
    return sorted(p for p in set(paths) if is_scanned(p) and (ROOT / p).is_file())


def sources():
    return {p: (ROOT / p).read_text(encoding="utf-8") for p in discover()}


_PARSED = {}


def parse(text):
    """The strict-loaded document, or the YAMLError. Cached: mutations reparse one file."""
    if text not in _PARSED:
        try:
            _PARSED[text] = yaml.load(text, Loader=StrictLoader)  # noqa: S506 - a SafeLoader subclass
        except yaml.YAMLError as e:
            _PARSED[text] = e
    return _PARSED[text]


if yaml is not None:
    class StrictLoader(yaml.SafeLoader):
        """SafeLoader that refuses duplicate, merge and non-scalar keys."""

    def _construct_mapping(loader, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    None, None, "merge key `<<` refused", key_node.start_mark)
            if not isinstance(key_node, yaml.ScalarNode):
                raise yaml.constructor.ConstructorError(
                    None, None, "non-scalar mapping key refused", key_node.start_mark)
            key = loader.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

    StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def walk(node, path=()):
    """Yield (path, parent, key, value) for every value in the tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield path, node, k, v
            yield from walk(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield path, node, i, v
            yield from walk(v, path + (i,))


def check_step(where, step):
    """Problems with one metadata-action step's flavor."""
    withs = [k for k in step if isinstance(k, str) and k.lower() == "with"]
    if withs != ["with"]:
        return [f"{where}: metadata-action step has `with` keys {withs}, expected exactly ['with']"]
    w = step["with"]
    if not isinstance(w, dict):
        return [f"{where}: metadata-action step's `with` is not a mapping"]
    flavors = [k for k in w if isinstance(k, str) and k.lower() == "flavor"]
    if not flavors:
        return [f"{where}: metadata-action step has no `flavor` under `with`, expected latest=false"]
    if flavors != ["flavor"]:
        return [f"{where}: metadata-action step has flavor keys {flavors}, expected exactly ['flavor']"]
    value = w["flavor"]
    if value not in ACCEPTED_FLAVORS:
        return [f"{where}: metadata-action flavor is {value!r}, expected exactly 'latest=false'"]
    return []


def problems(texts):
    found = []
    publish_steps = {}
    for name, text in texts.items():
        odd = sorted({label for ch, label in ODD_CHARS.items() if ch in text})
        if odd:
            found.append(f"{name}: holds {', '.join(odd)}, which YAML parsers split differently")
            continue
        if "input_flavor" in text.lower():
            found.append(f"{name}: names INPUT_FLAVOR, the variable the action reads its flavor from")
        doc = parse(text)
        if isinstance(doc, yaml.YAMLError):
            found.append(f"{name}: not parseable under the strict loader: {str(doc).splitlines()[0]}")
            continue
        steps = set()
        for path, parent, key, value in walk(doc):
            if isinstance(parent, dict) and isinstance(key, str) and key.lower() == "uses" \
                    and isinstance(value, str) and MENTION_RE.search(value):
                where = f"{name}:{'.'.join(map(str, path)) or '<root>'}"
                if key != "uses":
                    found.append(f"{where}: metadata-action named under key {key!r}, expected `uses`")
                    continue
                if id(parent) in steps:
                    continue
                steps.add(id(parent))
                found += check_step(where, parent)
                if name == RELEASE_NAME and len(path) >= 2 and path[0] == "jobs":
                    publish_steps[path[1]] = publish_steps.get(path[1], 0) + 1
                continue
            for s in (key, value):
                if isinstance(s, str) and MENTION_RE.search(s):
                    where = f"{name}:{'.'.join(map(str, path + (key,)))}"
                    found.append(f"{where}: names metadata-action outside a step's `uses` value")
    if RELEASE_NAME in texts:
        for job in PUBLISH_JOBS:
            if not publish_steps.get(job):
                found.append(f"{RELEASE_NAME}: job {job} has no metadata-action step (the test would match nothing)")
    else:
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

FLAVOR = "          flavor: |\n            latest=false\n"
USES = "uses: docker/metadata-action@"
PIN = "dc802804100637a589fabce1cb79ff13a1411302 # v6.2.0\n"
META_WITH = USES + PIN + "        with:\n"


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
        self.assertEqual(self.release.count(META_WITH), 3, "mutation anchor: three metadata-action steps in release.yml")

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
            "flavor at step level": (no_flavor.replace(META_WITH, USES + PIN + "        flavor: latest=false\n        with:\n", 1), "no `flavor`"),
            "capitalised With": (no_flavor.replace(META_WITH, USES + PIN + "        With:\n", 1), "`with` keys ['With']"),
            "escaped uses": (no_flavor.replace(USES + "dc802804100637a589fabce1cb79ff13a1411302 # v6.2.0",
                                               'uses: "docker\\x2fmetadata-action@dc802804100637a589fabce1cb79ff13a1411302" # v6.2.0', 1),
                             "no `flavor`"),
            "folded uses": (no_flavor.replace(USES, "uses: >-\n          docker/metadata-action@", 1), "no `flavor`"),
            "upper-case uses value": (no_flavor.replace(USES, "uses: Docker/Metadata-Action@", 1), "no `flavor`"),
            "old action name": (no_flavor.replace(USES, "uses: crazy-max/ghaction-docker-meta@", 1), "no `flavor`"),
            "action named outside uses": (r.replace("        id: meta\n", "        id: meta\n        note: docker/metadata-action@v6\n", 1),
                                          "outside a step's `uses`"),
            "INPUT_FLAVOR in env": (r.replace("        id: meta\n", "        id: meta\n        env:\n          INPUT_FLAVOR: latest=auto\n", 1),
                                    "INPUT_FLAVOR"),
            "U+2028 in a comment": (r.replace("# v6.2.0\n", "# v6.2.0\u2028\n", 1), "U+2028"),
            "unparseable file": (r + "\n  : : bad\n\t- x\n", "not parseable"),
            "postgres job loses its step": (replace_nth(r, USES, "uses: docker/other-action@", 1),
                                            "job docker-publish-postgres has no metadata-action step"),
            "no step left": (r.replace(USES, "uses: docker/other-action@"), "has no metadata-action step"),
        }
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
        cases = {
            "alias reuses the action without flavor": (anchored, "steps.1: metadata-action step has no `flavor`"),
            "merge key": (merged, "merge key"),
            "flow-style step": (flow, "steps.0: metadata-action step has no `flavor`"),
            "complex key": (NEW_STEP_NO_FLAVOR + "          ? [flavor]\n          : latest=false\n", "non-scalar"),
        }
        for label, (text, expect) in cases.items():
            with self.subTest(label=label):
                self.check(label, self.with_file(".github/workflows/new.yml", text), expect)

    def test_new_steps_without_flavor_are_caught(self):
        self.check("new workflow step", self.with_file(".github/workflows/new.yml", NEW_STEP_NO_FLAVOR), "no `flavor`")
        self.check("composite action anywhere", self.with_file("tools/tag/action.yml", COMPOSITE_NO_FLAVOR), "no `flavor`")

    def test_scanned_paths(self):
        for p in (".github/workflows/a.yml", ".github/workflows/a.yaml", "action.yml",
                  "tools/tag/action.yml", ".github/actions/x/action.yaml"):
            self.assertTrue(is_scanned(p), p)
        for p in (".github/workflows/sub/a.yml", ".github/workflows/a.json", "docs/actions.yml",
                  "tools/tag/my-action.yml"):
            self.assertFalse(is_scanned(p), p)
        self.assertIn(RELEASE_NAME, discover())

    def test_accepted_variants(self):
        r = self.release
        variants = {
            "inline latest=false": r.replace(FLAVOR, "          flavor: latest=false\n"),
            "|- block": r.replace(FLAVOR, "          flavor: |-\n            latest=false\n"),
            "quoted": r.replace(FLAVOR, "          flavor: 'latest=false'\n"),
        }
        for label, mutated in variants.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r)
                self.check(label, self.with_release(mutated))
        self.check("new step with flavor",
                   self.with_file(".github/workflows/new.yml", NEW_STEP_NO_FLAVOR + "          flavor: |\n            latest=false\n"))


EXPECTED_TESTS = 6

if __name__ == "__main__":
    if yaml is None:
        print("test_metadata_action_flavor: PyYAML is not installed", file=sys.stderr)
        sys.exit(1 if os.environ.get("YUZU_REQUIRE_PYYAML") == "1" else 77)
    result = unittest.main(exit=False, verbosity=1).result
    ran_all = (result.testsRun == EXPECTED_TESTS and not result.skipped)
    if not ran_all:
        print(f"test_metadata_action_flavor: ran {result.testsRun} of {EXPECTED_TESTS} tests, "
              f"{len(result.skipped)} skipped", file=sys.stderr)
    sys.exit(0 if result.wasSuccessful() and ran_all else 1)
