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

What this pins, for every workflow under .github/workflows and every composite
action under .github/actions:

- every step that uses metadata-action (any owner, any letter case, or its old
  name crazy-max/ghaction-docker-meta) has a `with:` mapping holding exactly
  one `flavor:` key, and that flavor names `latest` exactly once, as
  `latest=false`. The rule covers every such step, not only those with a raw
  `:latest` rule: under `latest=auto` the action adds `:latest` on its own for
  a stable semver tag, so `latest=false` keeps the raw rule the one source of
  `:latest`, the convention release.yml documents;
- the flavor has a small, closed form that the pinned action (src/context.ts
  and src/flavor.ts at dc80280, which CSV-parse the value) reads one way only,
  and anything outside it fails. The test does not emulate the action's parser;
  it refuses what it does not accept. Accepted: an inline plain or single-pair
  quoted value, or a literal (`|`) block whose lines sit at one indentation;
  each line a comma-separated list of `key=value` entries in plain ASCII
  letters, digits and `._+-`, with optional spaces around `=`. The key is
  compared without regard to case, as the action compares it, and the action's
  "last `latest` wins" never applies because exactly one `latest` entry is
  allowed. Refused, among others: a folded (`>`) flavor, a `${{ }}` expression,
  a quote or `#` comment line inside the value, a `with:` value that continues
  onto a deeper line or leaves a quote open, and a line-break-like or BOM
  character (U+2028, U+2029, NEL, VT, FF, U+FEFF) anywhere in the step, which
  YAML, the action and Python could split differently;
- every non-comment mention of the action is a step this test parsed, so a
  step written in a form the parser does not recognise fails instead of being
  skipped;
- release.yml has at least one such step, so the test cannot pass by matching
  nothing.

The parser reads the block-style YAML these workflows use, by indentation.
Stdlib only, so it runs under `python3 -I` with no PyYAML. Each check is also
run against mutated copies of the sources and must fail there, for the reason
the mutation names. The script exits non-zero unless every test ran, none was
skipped, and all passed.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"
RELEASE_NAME = ".github/workflows/release.yml"

ACTION = r"[A-Za-z0-9_.-]+/(?:metadata-action|ghaction-docker-meta)@"
USES_RE = re.compile(rf"""^(\s*)(-\s+)?uses:\s*["']?{ACTION}""", re.IGNORECASE)
MENTION_RE = re.compile(ACTION, re.IGNORECASE)
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")
ENTRY_RE = re.compile(r"^[A-Za-z]+ *= *[A-Za-z0-9._+-]*$")
QUOTED_RE = re.compile(r"""^(["'])([^"'\\]*)\1(\s+#.*)?$""")
ODD_BREAKS = "\x0b\x0c\x85\u2028\u2029\ufeff"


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
    """Indices of the `key:` lines at parent_indent."""
    hits = [i for i in range(start, end)
            if is_content(lines[i])
            and indent(lines[i]) == parent_indent
            and re.match(rf"^(-\s+)?{re.escape(key)}:(\s|$)", lines[i].strip())]
    return hits


def inline_value(line):
    """The inline value after `key:`, its trailing ` #` comment dropped."""
    head = line.split(":", 1)[1].strip()
    if head.startswith(("'", '"')):
        return head
    return head.split(" #", 1)[0].strip()


def open_quote(value):
    """True when a quoted inline value is not closed on its own line."""
    if not value or value[0] not in "'\"":
        return False
    q = value[0]
    rest = value[1:]
    if q == "'":
        rest = rest.replace("''", "")
    else:
        rest = re.sub(r"\\.", "", rest)
    return q not in rest


def with_shape_problems(lines, w, w_end, child_ind):
    """Inline `with:` values that continue past their own line."""
    found = []
    keys = [i for i in range(w + 1, w_end)
            if is_content(lines[i]) and indent(lines[i]) == child_ind]
    for n, k in enumerate(keys):
        value = inline_value(lines[k])
        if not value or BLOCK_SCALAR_RE.match(value):
            continue
        if open_quote(value):
            found.append(f"line {k + 1}: quoted `with:` value is not closed on its line")
            continue
        nxt = keys[n + 1] if n + 1 < len(keys) else w_end
        if any(is_content(lines[j]) for j in range(k + 1, nxt)):
            found.append(f"line {k + 1}: inline `with:` value continues onto a deeper line")
    return found


def flavor_entries(lines, idx, stop):
    """(entries, problem): the flavor's entries if it has the accepted form."""
    head = lines[idx].split(":", 1)[1].strip()
    if head and not BLOCK_SCALAR_RE.match(head):
        if head[0] in "'\"":
            m = QUOTED_RE.match(head)
            if not m:
                return [], "quoted flavor is not a single plain quoted string"
            raw_lines = [m.group(2)]
        else:
            raw_lines = [re.split(r"\s+#", head, maxsplit=1)[0].strip()]
    else:
        if head.startswith(">"):
            return [], "folded (`>`) flavor; use a literal `|` block"
        key_ind = indent(lines[idx])
        body = []
        for j in range(idx + 1, stop):
            if lines[j].strip() and indent(lines[j]) <= key_ind:
                break
            if lines[j].strip():
                body.append(lines[j])
        if body and len({indent(b) for b in body}) != 1:
            return [], "flavor block lines are not all at one indentation"
        raw_lines = [b.strip() for b in body]
    if any("${{" in ln for ln in raw_lines):
        return [], "flavor holds a `${{ }}` expression, which cannot be checked statically"
    if any(ln.startswith("#") for ln in raw_lines):
        return [], "flavor holds a `#` comment line; keep comments above the `flavor:` key"
    entries = []
    for ln in raw_lines:
        if not ln:
            continue
        for e in ln.split(","):
            if not ENTRY_RE.match(e.strip()):
                return [], f"flavor entry {e.strip()!r} is not a plain key=value (letters, digits, ._+-)"
            entries.append(e.strip())
    return entries, None


def latest_entries(entries):
    """Every entry whose key is `latest`, compared without regard to case, normalised."""
    out = []
    for e in entries:
        key, _, value = e.partition("=")
        if key.strip().lower() == "latest":
            out.append(f"latest={value.strip()}")
    return out


def problems(texts):
    found = []
    release_steps = 0
    for name, text in texts.items():
        lines = text.split("\n")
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
            odd = [j + 1 for j in range(start, end) if any(c in lines[j] for c in ODD_BREAKS)]
            if odd:
                found.append(f"{where}: line-break-like or BOM character on line(s) {odd}")
                continue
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
            shape = with_shape_problems(lines, w, w_end, child_ind)
            if shape:
                found.extend(f"{where}: {p}" for p in shape)
                continue
            flavors = child_block(lines, w + 1, w_end, child_ind, "flavor")
            if len(flavors) != 1:
                found.append(f"{where}: metadata-action step has {len(flavors)} `flavor:` keys under `with:`, expected exactly 1 (holding latest=false)")
                continue
            entries, why = flavor_entries(lines, flavors[0], w_end)
            if why:
                found.append(f"{where}: {why}")
                continue
            latest = latest_entries(entries)
            if latest != ["latest=false"]:
                found.append(f"{where}: metadata-action flavor sets latest as {latest or 'nothing'}, expected exactly ['latest=false']")
        if parsed != mentions:
            found.append(f"{name}: {mentions} non-comment mentions of metadata-action but {parsed} parsed step(s)")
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
IMAGES = "          images: ghcr.io/"
USES = "uses: docker/metadata-action@"


def flavor_block(*body):
    return "          flavor: |\n" + "".join(f"            {b}\n" for b in body)


class MetadataActionFlavor(unittest.TestCase):
    def setUp(self):
        self.texts = sources()
        self.release = self.texts[RELEASE_NAME]
        steps = sum(1 for ln in self.release.split("\n") if USES_RE.match(ln))
        self.assertGreaterEqual(steps, 1, "no metadata-action step in release.yml")
        self.assertEqual(self.release.count(FLAVOR), steps,
                         "every release.yml metadata-action step must carry the mutation anchor")
        self.assertEqual(self.release.count(IMAGES), steps,
                         "every release.yml metadata-action step must carry the images anchor")

    def check(self, label, texts, expect=None):
        got = problems(texts)
        if expect is None:
            self.assertEqual(got, [], f"accepted variant refused: {label}")
        else:
            self.assertTrue(got, f"mutation not caught: {label}")
            self.assertTrue(any(expect in p for p in got),
                            f"mutation {label!r} caught for another reason: {got}")

    def with_release(self, new):
        t = dict(self.texts)
        t[RELEASE_NAME] = new
        return t

    def test_source_is_clean(self):
        self.assertEqual(problems(self.texts), [])

    def test_mutations_are_caught(self):
        r = self.release
        no_flavor = r.replace(FLAVOR, "", 1)
        mutations = {
            "flavor dropped from one step": (no_flavor, "0 `flavor:` keys"),
            "flavor dropped from every step": (r.replace(FLAVOR, ""), "0 `flavor:` keys"),
            "latest=auto": (r.replace(FLAVOR, flavor_block("latest=auto"), 1), "['latest=auto']"),
            "latest=true": (r.replace(FLAVOR, flavor_block("latest=true"), 1), "['latest=true']"),
            "latest=FALSE (the action refuses the value)": (
                r.replace(FLAVOR, flavor_block("latest=FALSE"), 1), "['latest=FALSE']"),
            "inline latest=auto": (r.replace(FLAVOR, "          flavor: latest=auto\n", 1), "['latest=auto']"),
            "latest=false then latest=auto": (
                r.replace(FLAVOR, flavor_block("latest=false", "latest=auto"), 1),
                "['latest=false', 'latest=auto']"),
            "latest=false then LATEST=auto (key case)": (
                r.replace(FLAVOR, flavor_block("latest=false", "LATEST=auto"), 1),
                "['latest=false', 'latest=auto']"),
            "latest=false,latest=auto inline": (
                r.replace(FLAVOR, "          flavor: latest=false,latest=auto\n", 1),
                "['latest=false', 'latest=auto']"),
            "flavor commented out": (
                r.replace(FLAVOR, "          # flavor: |\n          #   latest=false\n", 1), "0 `flavor:` keys"),
            "latest=false commented out inside the block": (
                r.replace(FLAVOR, flavor_block("# latest=false", "prefix=x-"), 1), "`#` comment line"),
            "comment line inside the block": (
                r.replace(FLAVOR, flavor_block("# the raw rule owns :latest", "latest=false"), 1),
                "`#` comment line"),
            "deeper-indented comment line in the block": (
                r.replace(FLAVOR, flavor_block("latest=false", " # note"), 1), "one indentation"),
            "deeper-indented entry in the block": (
                r.replace(FLAVOR, flavor_block("latest=false", "  prefix=x-"), 1), "one indentation"),
            "CSV-quoted field spanning lines": (
                r.replace(FLAVOR, flavor_block('"prefix=', "latest=false", '"'), 1), "not a plain key=value"),
            "trailing comma": (
                r.replace(FLAVOR, flavor_block("latest=false,"), 1), "not a plain key=value"),
            "doubled quote after a single-quoted flavor": (
                r.replace(FLAVOR, "          flavor: 'latest=false'''\n", 1), "single plain quoted string"),
            "doubled quote before a single-quoted flavor": (
                r.replace(FLAVOR, "          flavor: '''latest=false'\n", 1), "single plain quoted string"),
            "line separator inside the flavor": (
                r.replace(FLAVOR, flavor_block("latest=false latest=auto"), 1), "line-break-like or BOM"),
            "BOM before a flavor key": (
                r.replace(FLAVOR, flavor_block("latest=false", "﻿latest=auto"), 1), "line-break-like or BOM"),
            "inline comment on a block line (the action reads `false # keep`)": (
                r.replace(FLAVOR, flavor_block("latest=false # keep"), 1), "not a plain key=value"),
            "flavor with only a prefix": (r.replace(FLAVOR, flavor_block("prefix=x-"), 1), "as nothing"),
            "flavor key duplicated": (
                r.replace(FLAVOR, FLAVOR + flavor_block("latest=auto"), 1), "2 `flavor:` keys"),
            "empty flavor": (r.replace(FLAVOR, "          flavor: \"\"\n", 1), "as nothing"),
            "inline flavor continued on a deeper line": (
                r.replace(FLAVOR, "          flavor: latest=false,\n            latest=auto\n", 1),
                "continues onto a deeper line"),
            "quoted inline flavor continued on a deeper line": (
                r.replace(FLAVOR, "          flavor: \"latest=false,\n            latest=auto\"\n", 1),
                "not closed on its line"),
            "open quote on images swallows the flavor key": (
                r.replace(IMAGES, '          images: "ghcr.io/', 1).replace(
                    "          flavor: |\n            latest=false\n",
                    "          flavor: latest=false\"\n", 1),
                "not closed on its line"),
            "folded flavor": (
                r.replace(FLAVOR, "          flavor: >\n            prefix=x-\n            latest=false\n", 1),
                "folded (`>`) flavor"),
            "expression line beside latest=false": (
                r.replace(FLAVOR, flavor_block("latest=false", "${{ inputs.extra }}"), 1),
                "`${{ }}` expression"),
            "inline expression beside latest=false": (
                r.replace(FLAVOR, "          flavor: latest=false,${{ inputs.extra }}\n", 1),
                "`${{ }}` expression"),
            "quoted uses, no flavor": (
                no_flavor.replace(USES, 'uses: "docker/metadata-action@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "0 `flavor:` keys"),
            "mixed-case uses, no flavor": (
                no_flavor.replace(USES, "uses: Docker/Metadata-Action@", 1), "0 `flavor:` keys"),
            "another owner's metadata-action, no flavor": (
                no_flavor.replace(USES, "uses: example/metadata-action@", 1), "0 `flavor:` keys"),
            "old action name, no flavor": (
                no_flavor.replace(USES, "uses: crazy-max/ghaction-docker-meta@", 1), "0 `flavor:` keys"),
            "no metadata-action step left": (
                r.replace("docker/metadata-action@", "docker/other-action@"), "no docker/metadata-action step"),
        }
        for label, (mutated, expect) in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, r, f"mutation did not apply: {label}")
                self.check(label, self.with_release(mutated), expect)

    def test_new_step_without_flavor_is_caught(self):
        t = dict(self.texts)
        t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR
        self.check("new workflow step without flavor", t, "0 `flavor:` keys")

    def test_unparsed_mention_is_caught(self):
        t = dict(self.texts)
        t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR.replace(
            "        uses: docker/metadata-action@", "        uses: >-\n          docker/metadata-action@")
        self.check("folded uses value the parser cannot read", t, "parsed step(s)")

    def test_accepted_variants(self):
        r = self.release
        variants = {
            "inline latest=false": r.replace(FLAVOR, "          flavor: latest=false\n"),
            "quoted inline latest=false": r.replace(FLAVOR, "          flavor: \"latest=false\"\n"),
            "inline latest=false with a trailing comment": r.replace(
                FLAVOR, "          flavor: latest=false # the raw rule owns :latest\n"),
            "strip-chomped block": r.replace(FLAVOR, "          flavor: |-\n            latest=false\n"),
            "spaces around =": r.replace(FLAVOR, flavor_block("latest = false")),
            "upper-case key": r.replace(FLAVOR, flavor_block("LATEST=false")),
            "latest=false with a prefix": r.replace(FLAVOR, flavor_block("latest=false", "prefix=x-")),
            "single-quoted inline latest=false": r.replace(FLAVOR, "          flavor: 'latest=false'\n"),
            "quoted inline latest=false with a trailing comment": r.replace(
                FLAVOR, "          flavor: \"latest=false\" # the raw rule owns :latest\n"),
            "comma list": r.replace(FLAVOR, "          flavor: prefix=x-,latest=false\n"),
            "new step with flavor": None,
        }
        for label, mutated in variants.items():
            with self.subTest(label=label):
                if mutated is None:
                    t = dict(self.texts)
                    t[".github/workflows/new.yml"] = NEW_STEP_NO_FLAVOR + FLAVOR
                else:
                    self.assertNotEqual(mutated, r)
                    t = self.with_release(mutated)
                self.check(label, t)


EXPECTED_TESTS = sum(1 for n in vars(MetadataActionFlavor) if n.startswith("test_"))

if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    ran_all = (EXPECTED_TESTS > 0 and result.testsRun == EXPECTED_TESTS
               and not result.skipped)
    if not ran_all:
        print(f"expected {EXPECTED_TESTS} tests run and none skipped; ran {result.testsRun},"
              f" skipped {len(result.skipped)}", file=sys.stderr)
    sys.exit(0 if ran_all and result.wasSuccessful() else 1)
