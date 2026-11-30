#!/usr/bin/env python3
"""Lock `flavor: latest=false` on every docker/metadata-action step (#9074).

The first v0.16.0 release run (46326352497) failed on all six image-publish
legs at "Tag the release". Each metadata-action step asks for `:latest` with an
explicit `type=raw,value=latest` rule, and the action's default flavor
(`latest=auto`) added a second `:latest` on a stable tag, which
scripts/ci/image-publish.sh's distinct-tags check (`tags_ok`) refused. #9051
fixed it with `flavor: latest=false` on each step.

Nothing else catches a regression: tests/test_image_publish.py writes
`steps.meta.outputs.tags` itself and never runs the action, and release.yml
runs only on a tag. A dropped `flavor`, or a new metadata-action step without
one, would first fail at the next stable tag, after the full build matrix.

What this pins, for every workflow under .github/workflows and every composite
action under .github/actions:

- every step that uses docker/metadata-action has a `with:` mapping holding
  exactly one `flavor:` key, and that flavor names `latest` exactly once, as
  `latest=false`. The rule covers every such step, not only those with a raw
  `:latest` rule: under `latest=auto` the action adds `:latest` on its own for
  a stable semver tag, so `latest=false` keeps the raw rule the one source of
  `:latest`, the convention release.yml documents;
- every non-comment mention of `docker/metadata-action@` is a step this test
  parsed, so a step written in a form the parser does not recognise fails
  instead of being skipped;
- release.yml has at least one such step, so the test cannot pass by matching
  nothing.

The parser reads the block-style YAML these workflows use, by indentation.
Stdlib only, so it runs under `python3 -I` with no PyYAML. Each check is also
run against mutated copies of the sources and must fail there.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"
RELEASE_NAME = ".github/workflows/release.yml"

USES_RE = re.compile(r"""^(\s*)(-\s+)?uses:\s*["']?docker/metadata-action@""")
MENTION_RE = re.compile(r"docker/metadata-action@")
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")


def sources():
    """Every workflow and composite-action file, keyed by repo-relative path."""
    paths = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    if ACTIONS.is_dir():
        paths += sorted(ACTIONS.rglob("action.yml")) + sorted(ACTIONS.rglob("action.yaml"))
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in paths}


def indent(line):
    return len(line) - len(line.lstrip(" "))


def is_content(line):
    s = line.strip()
    return bool(s) and not s.startswith("#")


def step_bounds(lines, uses_idx):
    """(start, end, key_indent) of the sequence item holding lines[uses_idx]."""
    m = USES_RE.match(lines[uses_idx])
    if m.group(2):  # `- uses: ...` opens the step itself
        dash = len(m.group(1))
        start = uses_idx
    else:
        key_indent = len(m.group(1))
        start = None
        for j in range(uses_idx - 1, -1, -1):
            if not is_content(lines[j]):
                continue
            ind = indent(lines[j])
            if ind < key_indent:
                if lines[j].lstrip().startswith("- ") and ind == key_indent - 2:
                    start = j
                break
        if start is None:
            return None
        dash = indent(lines[start])
    end = len(lines)
    for j in range(uses_idx + 1, len(lines)):
        if is_content(lines[j]) and indent(lines[j]) <= dash:
            end = j
            break
    return start, end, dash + 2


def child_block(lines, start, end, parent_indent, key):
    """Lines of the mapping under `key:` at parent_indent, as (indices)."""
    hits = [i for i in range(start, end)
            if is_content(lines[i])
            and indent(lines[i]) == parent_indent
            and re.match(rf"^(-\s+)?{re.escape(key)}:(\s|$)", lines[i].strip())]
    return hits


def flavor_entries(lines, idx, stop):
    """The flavor value's entries, split the way metadata-action splits a list."""
    head = lines[idx].split(":", 1)[1].strip()
    if head and not BLOCK_SCALAR_RE.match(head):
        raw = head.split(" #", 1)[0].strip().strip("'\"")
    else:
        key_ind = indent(lines[idx])
        body = []
        for j in range(idx + 1, stop):
            if lines[j].strip() and indent(lines[j]) <= key_ind:
                break
            body.append(lines[j].strip())
        raw = "\n".join(body)
    return [e.strip() for e in re.split(r"[\n,]", raw) if e.strip()]


def problems(texts):
    found = []
    release_steps = 0
    for name, text in texts.items():
        lines = text.splitlines()
        mentions = sum(1 for ln in lines if is_content(ln) and MENTION_RE.search(ln))
        parsed = 0
        for i, line in enumerate(lines):
            if not USES_RE.match(line):
                continue
            where = f"{name}:{i + 1}"
            bounds = step_bounds(lines, i)
            if bounds is None:
                found.append(f"{where}: metadata-action `uses:` is not inside a recognisable step")
                continue
            parsed += 1
            start, end, key_ind = bounds
            withs = child_block(lines, start, end, key_ind, "with")
            if len(withs) != 1:
                found.append(f"{where}: metadata-action step has {len(withs)} `with:` keys, expected 1")
                continue
            w = withs[0]
            w_end = end
            for j in range(w + 1, end):
                if is_content(lines[j]) and indent(lines[j]) <= key_ind:
                    w_end = j
                    break
            body = [j for j in range(w + 1, w_end) if is_content(lines[j])]
            if not body:
                found.append(f"{where}: metadata-action step has an empty `with:`")
                continue
            child_ind = indent(lines[body[0]])
            flavors = child_block(lines, w + 1, w_end, child_ind, "flavor")
            if len(flavors) != 1:
                found.append(f"{where}: metadata-action step has {len(flavors)} `flavor:` keys under `with:`, expected 1 holding latest=false")
                continue
            latest = [e for e in flavor_entries(lines, flavors[0], w_end)
                      if e.split("=", 1)[0].strip() == "latest"]
            if latest != ["latest=false"]:
                found.append(f"{where}: metadata-action flavor sets latest as {latest or 'nothing'}, expected exactly ['latest=false']")
        if parsed != mentions:
            found.append(f"{name}: {mentions} non-comment mentions of docker/metadata-action@ but {parsed} parsed step(s)")
        if name == RELEASE_NAME:
            release_steps = parsed
    if release_steps < 1:
        found.append(f"{RELEASE_NAME}: no docker/metadata-action step found (the test would match nothing)")
    return found


# A metadata-action step with no flavor, as a new workflow might add it.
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

FLAVOR = "          flavor: |\n            latest=false\n"


class MetadataActionFlavor(unittest.TestCase):
    def setUp(self):
        self.texts = sources()
        self.release = self.texts[RELEASE_NAME]
        self.assertGreaterEqual(self.release.count(FLAVOR), 1, "mutation anchor not in release.yml")

    def check(self, label, texts, expect_fail=True):
        got = problems(texts)
        if expect_fail:
            self.assertTrue(got, f"mutation not caught: {label}")
        else:
            self.assertEqual(got, [], f"accepted variant refused: {label}")

    def with_release(self, new):
        t = dict(self.texts)
        t[RELEASE_NAME] = new
        return t

    def test_source_is_clean(self):
        self.assertEqual(problems(self.texts), [])

    def test_mutations_are_caught(self):
        r = self.release
        mutations = {
            "flavor dropped from one step": r.replace(FLAVOR, "", 1),
            "flavor dropped from every step": r.replace(FLAVOR, ""),
            "latest=auto": r.replace(FLAVOR, "          flavor: |\n            latest=auto\n", 1),
            "latest=true": r.replace(FLAVOR, "          flavor: |\n            latest=true\n", 1),
            "inline latest=auto": r.replace(FLAVOR, "          flavor: latest=auto\n", 1),
            "latest=false then latest=auto": r.replace(FLAVOR, FLAVOR + "            latest=auto\n", 1),
            "latest=false,latest=auto inline": r.replace(FLAVOR, "          flavor: latest=false,latest=auto\n", 1),
            "flavor commented out": r.replace(FLAVOR, "          # flavor: |\n          #   latest=false\n", 1),
            "flavor with only a prefix": r.replace(FLAVOR, "          flavor: |\n            prefix=x-\n", 1),
            "flavor key duplicated": r.replace(FLAVOR, FLAVOR + "          flavor: |\n            latest=auto\n", 1),
            "empty flavor": r.replace(FLAVOR, "          flavor: \"\"\n", 1),
            "quoted uses, no flavor": r.replace(FLAVOR, "", 1).replace(
                "uses: docker/metadata-action@", 'uses: "docker/metadata-action@', 1).replace(
                "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
            "no metadata-action step left": r.replace("docker/metadata-action@", "docker/other-action@"),
        }
        for label, mutated in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r, f"mutation did not apply: {label}")
                self.check(label, self.with_release(mutated))

    def test_new_step_without_flavor_is_caught(self):
        t = dict(self.texts)
        t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR
        self.check("new workflow step without flavor", t)

    def test_unparsed_mention_is_caught(self):
        t = dict(self.texts)
        t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR.replace(
            "        uses: docker/metadata-action@", "        uses: >-\n          docker/metadata-action@")
        self.check("folded uses value the parser cannot read", t)

    def test_accepted_variants(self):
        r = self.release
        variants = {
            "inline latest=false": r.replace(FLAVOR, "          flavor: latest=false\n"),
            "latest=false with a prefix": r.replace(FLAVOR, "          flavor: |\n            latest=false\n            prefix=x-\n"),
            "comma list": r.replace(FLAVOR, "          flavor: prefix=x-,latest=false\n"),
            "new step with flavor": None,
        }
        for label, mutated in variants.items():
            with self.subTest(label=label):
                if mutated is None:
                    t = dict(self.texts)
                    t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR + "          flavor: |\n            latest=false\n"
                else:
                    self.assertNotEqual(mutated, r)
                    t = self.with_release(mutated)
                self.check(label, t, expect_fail=False)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False, verbosity=1).result.wasSuccessful() else 1)
