#!/usr/bin/env python3
"""Static lexical gate over where the Windows apply sets StepResult::untouched in the firewall
plugin.

When a first quarantine apply fails with `untouched` set, the driver drops the new record and
answers `refused` with NO rollback. WinLeg::apply sets it only when apply_steps() never set
`wrote`, which apply_steps must do before every first write attempt, to the plugin's storage or to
the firewall. The driver's branch is unit-tested on a supplied flag, but the two assignments sit in
the `_WIN32` COM leg, so no macOS or Linux build or test can observe one deleted or moved. With the
second one inside the `if`, a stored restore image and a disabled-rules list that did not grow would
leave `wrote` unset while the leg writes the firewall: a failed firewall write would then be
reported untouched and its rollback skipped. This gate pins:

  1. The wrapper, WinLeg::apply, as one sequence, exactly once and with nothing between its
     statements: `bool wrote = false;`, the apply_steps() call that is passed `wrote`,
     `r.untouched = !r.ok && !wrote;`, `return r;`.
  2. `wrote = true;` exactly twice.
  3. In apply_steps(), the first as the statement that follows the label
     `case fq::PriorStore::store:`, directly before `if (!pc.storage_set(prior_key,` and before any
     other `pc.storage_set(`.
  4. In apply_steps(), the second directly after a statement that ends in `;` (so not the body of a
     braceless `if` and not the first statement of a block) and directly before
     `if (merged.grew && !pc.storage_set(list_key,`, so outside that `if`.

Robustness: `//` comments are stripped and whitespace is collapsed before matching, so line
wrapping, re-indentation and comment text mentioning a token cannot satisfy or break a check.
Patterns pin whole statements and what stands against them, never line numbers.

Lexical only: it still cannot see a block opened further back that encloses the second assignment
behind another statement, a `wrote = false;` inside apply_steps(), or any other change of control
flow that leaves these sequences as they are (review-enforced), nor a write that goes through
neither stored key. The self-test applies in-memory mutations (the assignments deleted, moved or
made conditional, `wrote` reset after the call, the wrapper line deleted or overridden) and requires
problems() to be non-empty on each; a mutation whose pattern no longer matches fails loudly (stale
pattern) rather than passing vacuously.

Usage: python3 tests/test_firewall_apply_untouched_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_CPP = ROOT / "agents" / "plugins" / "firewall" / "src" / "firewall_plugin.cpp"
TAG = "test_firewall_apply_untouched_wiring_lexical"
HINT = (
    " (this gate pins where the Windows apply sets StepResult::untouched; if firewall_plugin.cpp"
    " was legitimately restructured, update tests/test_firewall_apply_untouched_wiring_lexical.py)"
)

# Patterns on normalised text.
WRAPPER = (r"\bbool wrote = false; auto r = apply_steps\([^;]*, wrote ?\); "
           r"r\.untouched = !r\.ok && !wrote; return r;")
SET_FLAG = r"\bwrote = true;"
BEFORE_IMAGE = (r"\bcase fq::PriorStore::store: wrote = true; "
                r"if \( ?!pc\.storage_set\( ?prior_key,")
BEFORE_LIST = r"(?<=; )wrote = true; if \( ?merged\.grew && !pc\.storage_set\( ?list_key,"


def normalise(src):
    """Strip // comments, join lines, collapse whitespace (/* */ deliberately not stripped)."""
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def problems(plugin_src):
    """One message per violated invariant, in invariant order; [] when clean."""
    out = []
    cpp = normalise(plugin_src)

    if len(re.findall(WRAPPER, cpp)) != 1:
        out.append("firewall_plugin.cpp must have the wrapper `bool wrote = false; auto r = "
                   "apply_steps(..., wrote); r.untouched = !r.ok && !wrote; return r;` exactly once "
                   "(anything else can report a failed apply untouched after a write, or never)")
    if len(re.findall(SET_FLAG, cpp)) != 2:
        out.append("firewall_plugin.cpp must set `wrote = true;` exactly twice (before the stored "
                   "restore image, and before the disabled-rules list and the firewall writes)")

    leg = re.search(r"class WinLeg final : public fq::Leg \{", cpp)
    steps = None
    if leg:
        steps = re.search(
            r"fq::StepResult apply_steps\(.*?bool& wrote ?\) \{(.*?)fq::StepResult remove\(",
            cpp[leg.end():])
    if not steps:
        out.append("firewall_plugin.cpp no longer defines WinLeg::apply_steps( with `bool& wrote` "
                   "ahead of remove(")
        return out
    text = steps.group(1)

    image = re.search(BEFORE_IMAGE, text)
    first_set = re.search(r"pc\.storage_set\(", text)
    if not image or not first_set or not image.start() < first_set.start() < image.end():
        out.append("apply_steps() no longer sets `wrote = true;` unconditionally after "
                   "`case fq::PriorStore::store:` and directly before "
                   "`if (!pc.storage_set(prior_key,`, ahead of every other pc.storage_set( (a "
                   "failed first storage write would be reported untouched)")
    if not re.search(BEFORE_LIST, text):
        out.append("apply_steps() no longer sets `wrote = true;` unconditionally, directly before "
                   "`if (merged.grew && !pc.storage_set(list_key,`, outside that `if` (with a "
                   "stored image and a list that did not grow, a failed firewall write would be "
                   "reported untouched and its rollback skipped)")
    return out


def _delete_first_assignment(raw):
    return re.subn(r"\n[ \t]*wrote = true;(?=\s*if \(!pc\.storage_set\(prior_key,)", "", raw,
                   count=1)


def _move_second_inside_the_if(raw):
    return re.subn(
        r"wrote = true;\s*if \(merged\.grew && !pc\.storage_set\(list_key,([^;]*;)",
        r"if (merged.grew) { wrote = true; if (!pc.storage_set(list_key,\1 }", raw, count=1)


def _delete_wrapper_line(raw):
    return re.subn(r"\n[ \t]*r\.untouched = !r\.ok && !wrote;", "", raw, count=1)


def _make_second_conditional(raw):
    return re.subn(r"wrote = true;(?=\s*if \(merged\.grew && !pc\.storage_set\(list_key,)",
                   "if (merged.grew) wrote = true;", raw, count=1)


def _brace_an_if_around_second(raw):
    return re.subn(r"(wrote = true;\s*if \(merged\.grew && !pc\.storage_set\(list_key,[^;]*;)",
                   r"if (merged.grew) { \1 }", raw, count=1)


def _make_first_conditional(raw):
    return re.subn(r"wrote = true;(?=\s*if \(!pc\.storage_set\(prior_key,)",
                   "if (image_exists) wrote = true;", raw, count=1)


def _reset_after_apply_steps(raw):
    return re.subn(r"(auto r = apply_steps\([^;]*;)", r"\1 wrote = false;", raw, count=1)


def _override_untouched(raw):
    return re.subn(r"(r\.untouched = !r\.ok && !wrote;)", r"\1 r.untouched = !r.ok;", raw, count=1)


WRAPPER_PROBLEM = "r.untouched = !r.ok && !wrote; return r;` exactly once"
FIRST_PROBLEM = "directly before `if (!pc.storage_set(prior_key,`"
SECOND_PROBLEM = "outside that `if`"

# Each row removes one invariant: (mutator, expected substring of a problem message).
MUTATIONS = [
    (_delete_first_assignment, FIRST_PROBLEM),
    (_move_second_inside_the_if, SECOND_PROBLEM),
    (_delete_wrapper_line, WRAPPER_PROBLEM),
    (_make_second_conditional, SECOND_PROBLEM),
    (_brace_an_if_around_second, SECOND_PROBLEM),
    (_make_first_conditional, FIRST_PROBLEM),
    (_reset_after_apply_steps, WRAPPER_PROBLEM),
    (_override_untouched, WRAPPER_PROBLEM),
]


class FirewallApplyUntouchedWiringLexical(unittest.TestCase):
    def setUp(self):
        self.cpp = PLUGIN_CPP.read_text(encoding="utf-8")

    def test_source_is_clean(self):
        p = problems(self.cpp)
        for m in p:
            print(f"\n::error::{TAG}: {m}{HINT}", file=sys.stderr)
        self.assertEqual(p, [])

    def test_mutations_are_caught(self):
        for i, (mutate, expected) in enumerate(MUTATIONS, 1):
            with self.subTest(mutation=i, expected=expected):
                mutated, n = mutate(self.cpp)
                self.assertEqual(n, 1, "mutation changed nothing (stale pattern)")
                p = problems(mutated)
                self.assertTrue(p, "mutation was NOT detected by the gate")
                self.assertTrue(any(expected in m for m in p), f"expected {expected!r} in {p}")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
