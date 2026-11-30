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

The test is a CONTRACT on the source text, not a YAML or CSV parser. It
accepts the few exact shapes below and refuses everything else, so a shape
that YAML or the action might read differently fails here instead of passing.
Earlier revisions tried to read the flavor the way the action does, and each
review round found a shape the two read differently; a closed form ends that.
For every workflow under .github/workflows and every composite action under
.github/actions:

- every step that uses metadata-action (any owner, any letter case, or its old
  name crazy-max/ghaction-docker-meta) has exactly one bare `with:` line, and
  every key directly under it is a plain lower-case `name:` key (no quotes, no
  `?`, no space before the colon);
- exactly one of those keys is `flavor` (counted without regard to case), and
  it is written either as `flavor: latest=false` or as `flavor: |` (or `|-`)
  followed by exactly the line `latest=false`, two spaces past the key, each
  optionally followed by a ` # comment`. Nothing else belongs to the value:
  after it come only empty lines or comments no deeper than the key. Any other
  flavor, including other valid ones (quoted, spaced, `prefix=`), is refused;
  widen this contract deliberately when a workflow needs more;
- no other `with:` value is a quoted string left open on its line or a plain
  value continued onto a deeper line, either of which could swallow the
  `flavor:` line;
- no step-level key of such a step holds a quoted string left open on its
  line or a `{`/`[` flow value, either of which could hide a decoy `with:`;
- in every file, every line with a `uses` key is the plain form
  `uses: <ref>` (optionally after `- `, optionally with a ` # comment`): no
  quotes, escapes, flow mappings, or a value on the next line, any of which
  could spell the action's name past the match; no file holds a
  line-break-like or BOM character (U+000B, U+000C, U+0085, U+2028, U+2029,
  U+FEFF), which YAML, the action and Python could split differently; and no
  file names `INPUT_FLAVOR`, the environment variable the action reads its
  flavor input from;
- every non-comment mention of the action, counted after decoding YAML
  `\\xHH`/`\\uHHHH`/`\\UHHHHHHHH` escapes and escaped line breaks, is a step this
  test parsed, so a step written in a form the parser does not recognise
  fails instead of being skipped;
- release.yml has at least one such step, so the test cannot pass by matching
  nothing.

The `latest=false` the contract requires keeps the raw rule the one source of
`:latest`: under `latest=auto` the action adds `:latest` on its own for a
stable semver tag, so the rule covers every step, not only those with a raw
`:latest` rule. Stdlib only, so it runs under `python3 -I` with no PyYAML.
Each check is also run against mutated copies of the sources and must fail
there, for the reason the mutation names. The script exits non-zero unless
every test ran, none was skipped, and all passed.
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
ANY_USES_RE = re.compile(r"""(^|[\s{,\[])["']?uses["']?\s*:""", re.IGNORECASE)
PLAIN_USES_RE = re.compile(r"""^\s*(-\s+)?uses: [^\s"'#,{}\[\]\\]+( +#.*)?$""")
ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
MENTION_RE = re.compile(ACTION, re.IGNORECASE)
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")
WITH_ANY_RE = re.compile(r"^(-\s+)?with\s*:", re.IGNORECASE)
WITH_BARE_RE = re.compile(r"^(-\s+)?with:( +#.*)?$")
PLAIN_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]*:( |$)")
FLAVOR_ANY_RE = re.compile(r"""^["']?flavor["']?\s*:""", re.IGNORECASE)
FLAVOR_INLINE_RE = re.compile(r"^flavor: latest=false( +#.*)?$")
FLAVOR_BLOCK_RE = re.compile(r"^flavor: \|-?( +#.*)?$")
ODD_BREAKS = "\x0b\x0c\x85\u2028\u2029\ufeff"

M_FORM = "flavor is not `flavor: latest=false` or `flavor: |` then `latest=false`"
M_BLOCK = "flavor block is not exactly the line `latest=false`, two spaces past `flavor:`"
M_EXTRA = "flavor value runs past its one line"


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


def with_problems(lines, w, w_end, key_ind):
    """Problems with the `with:` body, or (child keys, child indent) when sound."""
    body = [j for j in range(w + 1, w_end) if is_content(lines[j])]
    if not body:
        return ["metadata-action step has an empty `with:`"], None
    child_ind = indent(lines[body[0]])
    keys = []
    for j in body:
        ind = indent(lines[j])
        if ind < child_ind:
            return [f"line {j + 1}: `with:` body is not at one indentation"], None
        if ind == child_ind:
            if not PLAIN_KEY_RE.match(lines[j].strip()):
                return [f"line {j + 1}: `with:` key is not a plain lower-case `name:` key"], None
            keys.append(j)
    found = []
    for n, k in enumerate(keys):
        value = lines[k].split(":", 1)[1].strip()
        if not value or BLOCK_SCALAR_RE.match(value):
            continue
        if open_quote(value):
            found.append(f"line {k + 1}: quoted `with:` value is not closed on its line")
            continue
        nxt = keys[n + 1] if n + 1 < len(keys) else w_end
        if any(is_content(lines[j]) for j in range(k + 1, nxt)):
            found.append(f"line {k + 1}: inline `with:` value continues onto a deeper line")
    return found, (keys, child_ind)


def flavor_problem(lines, f, w_end, child_ind):
    """None when lines[f] starts a flavor in the accepted form, else why not."""
    head = lines[f].strip()
    if FLAVOR_INLINE_RE.match(head):
        after = f + 1
    elif FLAVOR_BLOCK_RE.match(head):
        if f + 1 >= w_end or lines[f + 1] != " " * (child_ind + 2) + "latest=false":
            return M_BLOCK
        after = f + 2
    else:
        return M_FORM
    for j in range(after, w_end):
        line = lines[j]
        if line == "":
            continue
        if line.strip() and indent(line) <= child_ind:
            if is_content(line):
                return None
            continue  # a comment no deeper than the key
        return f"{M_EXTRA} (line {j + 1})"
    return None


def decoded(text):
    """The text with YAML escaped line breaks joined and hex escapes decoded."""
    text = re.sub(r"\\\n\s*", "", text)
    return ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2) or m.group(3), 16)), text)


def step_key_problems(lines, start, end, key_ind):
    """Step-level keys holding an open quote or a flow value."""
    found = []
    for j in range(start, end):
        if not is_content(lines[j]) or indent(lines[j]) not in (key_ind, key_ind - 2):
            continue
        stripped = lines[j].strip()
        if stripped.startswith("- "):
            stripped = stripped[2:].lstrip()
        if ":" not in stripped:
            continue
        value = stripped.split(":", 1)[1].strip()
        if open_quote(value):
            found.append(f"line {j + 1}: step key holds a quoted string left open on its line")
        elif value[:1] in ("{", "["):
            found.append(f"line {j + 1}: step key holds a flow value")
    return found


def file_problems(name, lines):
    found = []
    odd = [i + 1 for i, ln in enumerate(lines) if any(c in ln for c in ODD_BREAKS)]
    if odd:
        found.append(f"{name}: line-break-like or BOM character on line(s) {odd}")
    for i, ln in enumerate(lines):
        if is_content(ln) and ANY_USES_RE.search(ln) and not PLAIN_USES_RE.match(ln):
            found.append(f"{name}:{i + 1}: `uses` line is not a plain `uses: <ref>`")
        if is_content(ln) and "input_flavor" in ln.lower():
            found.append(f"{name}:{i + 1}: names INPUT_FLAVOR, the action's flavor input")
    return found


def problems(texts):
    found = []
    release_steps = 0
    for name, text in texts.items():
        lines = text.split("\n")
        found.extend(file_problems(name, lines))
        mentions = sum(1 for ln in decoded(text).split("\n")
                       if is_content(ln) and MENTION_RE.search(ln))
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
            keyed = step_key_problems(lines, start, end, key_ind)
            if keyed:
                found.extend(f"{where}: {p}" for p in keyed)
                continue
            withs = [j for j in range(start, end)
                     if is_content(lines[j]) and indent(lines[j]) in (key_ind, key_ind - 2)
                     and WITH_ANY_RE.match(lines[j].strip())]
            if len(withs) != 1:
                found.append(f"{where}: metadata-action step has {len(withs)} `with:` keys, expected 1")
                continue
            w = withs[0]
            if not WITH_BARE_RE.match(lines[w].strip()):
                found.append(f"{where}: `with:` line is not a bare `with:`")
                continue
            w_end = end
            for j in range(w + 1, end):
                if is_content(lines[j]) and indent(lines[j]) <= key_ind:
                    w_end = j
                    break
            shape, sound = with_problems(lines, w, w_end, key_ind)
            if shape:
                found.extend(f"{where}: {p}" for p in shape)
                continue
            keys, child_ind = sound
            flavors = [k for k in keys if FLAVOR_ANY_RE.match(lines[k].strip())]
            if len(flavors) != 1:
                found.append(f"{where}: metadata-action step has {len(flavors)} `flavor:` keys under `with:`, expected exactly 1 (holding latest=false)")
                continue
            why = flavor_problem(lines, flavors[0], w_end, child_ind)
            if why:
                found.append(f"{where}: {why}")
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
META_WITH = "# v6.2.0\n        with:\n"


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
        self.assertEqual(self.release.count(META_WITH), steps,
                         "every release.yml metadata-action step must carry the with: anchor")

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
        after = FLAVOR + "          labels: |\n"
        mutations = {
            "flavor dropped from one step": (no_flavor, "0 `flavor:` keys"),
            "flavor dropped from every step": (r.replace(FLAVOR, ""), "0 `flavor:` keys"),
            "flavor commented out": (
                r.replace(FLAVOR, "          # flavor: |\n          #   latest=false\n", 1), "0 `flavor:` keys"),
            "latest=auto": (r.replace(FLAVOR, flavor_block("latest=auto"), 1), M_BLOCK),
            "latest=true": (r.replace(FLAVOR, flavor_block("latest=true"), 1), M_BLOCK),
            "latest=FALSE": (r.replace(FLAVOR, flavor_block("latest=FALSE"), 1), M_BLOCK),
            "spaces around =": (r.replace(FLAVOR, flavor_block("latest = false"), 1), M_BLOCK),
            "trailing space": (r.replace(FLAVOR, flavor_block("latest=false "), 1), M_BLOCK),
            "flavor with only a prefix": (r.replace(FLAVOR, flavor_block("prefix=x-"), 1), M_BLOCK),
            "comment line first in the block": (
                r.replace(FLAVOR, flavor_block("# note", "latest=false"), 1), M_BLOCK),
            "block deeper than two spaces": (
                r.replace(FLAVOR, "          flavor: |\n              latest=false\n", 1), M_BLOCK),
            "CSV-quoted field spanning lines": (
                r.replace(FLAVOR, flavor_block('"prefix=', "latest=false", '"'), 1), M_BLOCK),
            "latest=false then latest=auto": (
                r.replace(FLAVOR, flavor_block("latest=false", "latest=auto"), 1), M_EXTRA),
            "latest=false then LATEST=auto": (
                r.replace(FLAVOR, flavor_block("latest=false", "LATEST=auto"), 1), M_EXTRA),
            "expression line after latest=false": (
                r.replace(FLAVOR, flavor_block("latest=false", "${{ inputs.extra }}"), 1), M_EXTRA),
            "deeper comment after latest=false": (
                r.replace(FLAVOR, flavor_block("latest=false", " # note"), 1), M_EXTRA),
            "whitespace-only deeper line after latest=false": (
                r.replace(after, FLAVOR + "                \n          labels: |\n", 1), M_EXTRA),
            "inline latest=auto": (r.replace(FLAVOR, "          flavor: latest=auto\n", 1), M_FORM),
            "inline latest=false,latest=auto": (
                r.replace(FLAVOR, "          flavor: latest=false,latest=auto\n", 1), M_FORM),
            "inline expression": (
                r.replace(FLAVOR, "          flavor: latest=false,${{ inputs.extra }}\n", 1), M_FORM),
            "inline no-break space before #": (
                r.replace(FLAVOR, "          flavor: latest=false\xa0#,latest=auto\n", 1), M_FORM),
            "quoted inline": (r.replace(FLAVOR, "          flavor: \"latest=false\"\n", 1), M_FORM),
            "doubled single quote": (r.replace(FLAVOR, "          flavor: 'latest=false'''\n", 1), M_FORM),
            "empty flavor": (r.replace(FLAVOR, "          flavor: \"\"\n", 1), M_FORM),
            "folded flavor": (r.replace(FLAVOR, "          flavor: >\n            latest=false\n", 1), M_FORM),
            "flavor value on the next line without |": (
                r.replace(FLAVOR, "          flavor:\n            prefix=\n            latest=false\n", 1), M_FORM),
            "keep-chomped block": (r.replace(FLAVOR, "          flavor: |+\n            latest=false\n", 1), M_FORM),
            "flavor key duplicated": (
                r.replace(FLAVOR, FLAVOR + "          flavor: latest=auto\n", 1), "2 `flavor:` keys"),
            "second flavor key in another letter case": (
                r.replace(FLAVOR, FLAVOR + "          Flavor: latest=auto\n", 1), "not a plain lower-case"),
            "second flavor key quoted": (
                r.replace(FLAVOR, FLAVOR + "          \"flavor\": latest=auto\n", 1), "not a plain lower-case"),
            "second flavor key with a space before the colon": (
                r.replace(FLAVOR, FLAVOR + "          flavor : latest=auto\n", 1), "not a plain lower-case"),
            "complex-key flavor": (r.replace(FLAVOR, "          ? flavor\n          : latest=false\n", 1),
                                   "not a plain lower-case"),
            "inline flavor continued on a deeper line": (
                r.replace(FLAVOR, "          flavor: latest=false,\n            latest=auto\n", 1),
                "continues onto a deeper line"),
            "quoted inline flavor continued on a deeper line": (
                r.replace(FLAVOR, "          flavor: \"latest=false,\n            latest=auto\"\n", 1),
                "not closed on its line"),
            "open quote on images swallows the flavor key": (
                r.replace(IMAGES, '          images: "ghcr.io/', 1).replace(
                    FLAVOR, "          flavor: latest=false\"\n", 1),
                "not closed on its line"),
            "with: with an anchor": (
                r.replace(META_WITH, "# v6.2.0\n        with: &w\n", 1), "not a bare `with:`"),
            "line separator inside the flavor": (
                r.replace(FLAVOR, flavor_block("latest=false\u2028latest=auto"), 1), "line-break-like or BOM"),
            "BOM in the flavor": (
                r.replace(FLAVOR, flavor_block("latest=false", "\ufefflatest=auto"), 1), "line-break-like or BOM"),
            "escaped action name in uses": (
                no_flavor.replace(USES, 'uses: "docker/metadata\\x2daction@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "not a plain `uses: <ref>`"),
            "escaped action name on the line after uses": (
                no_flavor.replace(USES, 'uses:\n          "docker/metadata\\x2daction@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "not a plain `uses: <ref>`"),
            "escaped line break in the action name": (
                no_flavor.replace(USES, 'uses: "docker/metadata-\\\n          action@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "not a plain `uses: <ref>`"),
            "quoted uses key": (
                no_flavor.replace(USES, '"uses": docker/metadata-action@', 1), "not a plain `uses: <ref>`"),
            "escaped uses key and action name": (
                no_flavor.replace(USES, '"u\\x73es": "docker/metadata\\x2daction@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "non-comment mentions of metadata-action but"),
            "flow-style step": (
                no_flavor.replace("        id: meta\n        " + USES,
                                  "        id: meta\n      - {name: x, uses: docker/metadata-action@", 1).replace(
                    "# v6.2.0\n        with:", "}\n        with:", 1),
                "not a plain `uses: <ref>`"),
            "decoy with: inside an open step name": (
                no_flavor.replace("        id: meta\n", "        id: meta\n        name2: \"x\n", 1),
                "step key holds a quoted string left open"),
            "INPUT_FLAVOR in a step env": (
                r.replace(META_WITH, "# v6.2.0\n        env:\n          INPUT_FLAVOR: latest=auto\n        with:\n", 1),
                "INPUT_FLAVOR"),
            "quoted uses, no flavor": (
                no_flavor.replace(USES, 'uses: "docker/metadata-action@', 1).replace(
                    "# v6.2.0\n        with:", '" # v6.2.0\n        with:', 1),
                "not a plain `uses: <ref>`"),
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
            "inline latest=false with a comment": r.replace(
                FLAVOR, "          flavor: latest=false # the raw rule owns :latest\n"),
            "strip-chomped block": r.replace(FLAVOR, "          flavor: |-\n            latest=false\n"),
            "block head with a comment": r.replace(FLAVOR, "          flavor: | # the raw rule owns :latest\n"
                                                           "            latest=false\n"),
            "empty line and comment after the block": r.replace(
                FLAVOR, FLAVOR + "\n          # labels follow\n"),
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
