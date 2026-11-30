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

  1. `r.untouched = !r.ok && !wrote;` exactly once (the wrapper, WinLeg::apply).
  2. `wrote = true;` exactly twice.
  3. In apply_steps(), the first directly before `if (!pc.storage_set(prior_key,` and before any
     other `pc.storage_set(`.
  4. In apply_steps(), the second directly before
     `if (merged.grew && !pc.storage_set(list_key,`, so outside that `if`.

Robustness: `//` comments are stripped and whitespace is collapsed before matching, so line
wrapping, re-indentation and comment text mentioning a token cannot satisfy or break a check.
Patterns anchor on distinctive tokens, never line numbers.

Lexical only: it cannot see a relocation that keeps the tokens but changes control flow
(review-enforced), nor a write that goes through neither stored key. The self-test applies in-memory
mutations (the first assignment deleted, the second moved inside the `if`, the wrapper line
deleted) and requires problems() to be non-empty on each; a mutation whose pattern no longer
matches fails loudly (stale pattern) rather than passing vacuously.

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
WRAPPER = r"\br\.untouched = !r\.ok && !wrote;"
SET_FLAG = r"\bwrote = true;"
BEFORE_IMAGE = r"\bwrote = true; if \( ?!pc\.storage_set\( ?prior_key,"
BEFORE_LIST = r"\bwrote = true; if \( ?merged\.grew && !pc\.storage_set\( ?list_key,"


def normalise(src):
    """Strip // comments, join lines, collapse whitespace (/* */ deliberately not stripped)."""
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def problems(plugin_src):
    """One message per violated invariant, in invariant order; [] when clean."""
    out = []
    cpp = normalise(plugin_src)

    if len(re.findall(WRAPPER, cpp)) != 1:
        out.append("firewall_plugin.cpp must have `r.untouched = !r.ok && !wrote;` exactly once "
                   "(without it no failed apply is reported untouched)")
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
        out.append("apply_steps() no longer sets `wrote = true;` directly before "
                   "`if (!pc.storage_set(prior_key,`, ahead of every other pc.storage_set( (a "
                   "failed first storage write would be reported untouched)")
    if not re.search(BEFORE_LIST, text):
        out.append("apply_steps() no longer sets `wrote = true;` directly before "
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


# Each row removes one invariant: (mutator, expected substring of a problem message).
MUTATIONS = [
    (_delete_first_assignment, "directly before `if (!pc.storage_set(prior_key,`"),
    (_move_second_inside_the_if, "outside that `if`"),
    (_delete_wrapper_line, "`r.untouched = !r.ok && !wrote;` exactly once"),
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
