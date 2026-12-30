#!/usr/bin/env python3
"""Mutation suite for the response conditions of the outbound engine: the condition evaluator
(outbound_conditions.cpp), its use by the response evaluator (outbound_outcome_rules.cpp), what the
validator allows (outbound_request_definition.cpp) and how a pack spells them (outbound_pack.cpp).

The harness is the one of outbound_pack_mutants.py: each mutant is one text patch applied to a COPY
of the outbound sources in a fresh temporary directory, built standalone with the test files below
and run. The real files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, and must run at least one case.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 -I <this file> --vcpkg DIR --report FILE

usage: outbound_conditions_mutants.py --vcpkg DIR [--cxx CXX] [--only SUBSTR] [--report FILE]
                                      [--baseline-only] [--check-anchors]
--baseline-only builds and runs the unmodified copy and stops.
--check-anchors resolves every patch against the real files and builds nothing.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "outbound_pack_mutants_sibling", Path(__file__).resolve().parent / "outbound_pack_mutants.py")
HARNESS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(HARNESS)
HARNESS.SOURCES += ("outbound_conditions.cpp", "outbound_outcome_rules.cpp")
HARNESS.TEST_FILES = ("test_outbound_conditions.cpp", "test_outbound_outcome_rules.cpp",
                      "test_outbound_extraction.cpp", "test_outbound_pack.cpp",
                      "test_outbound_registry.cpp", "test_outbound_definition_validate.cpp",
                      "outbound_header_names.hpp", "outbound_sweep_support.hpp")

COND = "outbound_conditions.cpp"
RULES = "outbound_outcome_rules.cpp"
DEFN = "outbound_request_definition.cpp"
PACK = "outbound_pack.cpp"

# name, file, [(old, new)]
MUTANTS = [
    # Doubt and false must not be read as each other, or as true.
    ("01-doubt-falls-through", RULES, [
        ("            if (matches == Truth::False)\n                continue;",
         "            if (matches != Truth::True)\n                continue;"),
        ("            if (matches == Truth::Doubt) {", "            if (doc == nullptr) {")]),
    ("02-conditions-not-read-by-a-rule", RULES, [
        ("return conditions_hold(rule.when, doc, budget);", "return Truth::True;")]),
    ("03-rule-with-only-when-ignores-the-body", RULES, [
        ("if (rule.pointer.has_value() || !rule.when.empty()) {",
         "if (rule.pointer.has_value()) {")]),
    ("03a-doubt-on-a-success-is-assumed", RULES, [
        ("!conditional && in_range(status, 200, 299)", "in_range(status, 200, 299)")]),
    ("03b-pointer-only-rule-is-ambiguous", RULES, [
        ("!conditional && in_range(status, 200, 299)", "false")]),
    ("03e-conditions-of-another-status-count", RULES, [
        ("!rule.when.empty() && in_range(status, rule.status_lo, rule.status_hi)",
         "!rule.when.empty()")]),
    ("03f-only-the-first-rule's-conditions-count", RULES, [
        ("std::ranges::any_of(def.rules, [&](const OutcomeRule& rule) {\n        return !rule.when.empty()",
         "std::ranges::any_of(def.rules, [&](const OutcomeRule& rule) {\n        return &rule == &def.rules.front() && !rule.when.empty()")]),
    ("03c-conditions-read-past-the-rule's-pointer", RULES, [
        ("    if (rule.pointer.has_value() && !pointer_matches(rule, doc))\n        return Truth::False;\n    return conditions_hold(rule.when, doc, budget);",
         "    const Truth when = conditions_hold(rule.when, doc, budget);\n    if (when == Truth::True && rule.pointer.has_value() && !pointer_matches(rule, doc))\n        return Truth::False;\n    return when;")]),
    ("03d-first-element-does-not-read-the-body", RULES, [
        ("return e.source != ExtractionSource::ResponseHeader;",
         "return e.source == ExtractionSource::JsonPointer;")]),
    ("04-doubt-wins-over-false", COND, [
        ("        if (holds == Truth::False)\n            return holds;\n        if (holds == Truth::Doubt)\n            all = holds;",
         "        if (holds == Truth::Doubt)\n            return holds;\n        if (holds == Truth::False)\n            all = holds;")]),
    ("05-doubt-dropped-from-and", COND, [
        ("        if (holds == Truth::Doubt)\n            all = holds;\n", "")]),
    ("06-missing-is-doubt", COND, [
        ("    if (parent == nullptr || parent->is_object() || parent->is_null())\n        return {};",
         "    if (parent == nullptr || parent->is_object() || parent->is_null())\n        return {Truth::Doubt, nullptr};")]),
    ("07-wrong-shape-is-missing", COND, [
        ("parent->is_array() && index ? Truth::False : Truth::Doubt", "Truth::False")]),
    ("07a-leading-zero-is-an-index", COND, [
        ("(!step.empty() && step.front() != '0' &&", "(!step.empty() &&")]),
    ("07b-operator-outside-the-enum-can-be-false", COND, [
        ("c.values.empty() ||\n        c.op >= ConditionOp::kCount)", "c.values.empty())")]),
    ("08-null-is-compared", COND, [
        ("    if (at.value->is_null() && !std::holds_alternative<std::monostate>(c.values.front()))\n        return Truth::False;\n",
         "")]),
    ("09-ne-reads-another-type-as-different", COND, [
        ("return same == Truth::Doubt ? same : truth(same == Truth::False);",
         "return truth(same != Truth::True);")]),
    # Comparisons.
    ("10-unsigned-read-as-signed", COND, [
        ("    if (v.is_number_unsigned()) {", "    if (false && v.is_number_unsigned()) {")]),
    ("11-float-accepted", COND, [
        ("n != nullptr && v.is_number_integer() ?", "n != nullptr && v.is_number() ?")]),
    ("12-less-accepts-equal", COND, [("{ return o < 0; }", "{ return o <= 0; }")]),
    ("13-greater-accepts-equal", COND, [("{ return o > 0; }", "{ return o >= 0; }")]),
    ("14-set-reads-first-literal-only", COND, [
        ("for (const auto& literal : values) {", "for (const auto& literal : values.first(1)) {")]),
    # Lists.
    ("15-missing-list-counts-zero", COND, [
        ("    if (list.why != Truth::True)\n        return list.why;",
         "    if (list.why == Truth::False)\n        return compare(c.op, Json(0), c.values);\n    if (list.why != Truth::True)\n        return list.why;")]),
    ("16-list-length-cap-removed", COND, [
        ("|| at.value->size() > kMaxConditionListElements)", ")")]),
    ("17-visit-budget-not-taken", COND, [
        ("if (!budget.take() || !element.is_object())", "if (!element.is_object())")]),
    ("18-element-without-field-skipped", COND, [
        ("    const Json* v = pointer_get(element, m.field.ptr);\n    if (v == nullptr)\n        return Truth::Doubt;",
         "    const Json* v = pointer_get(element, m.field.ptr);\n    if (v == nullptr)\n        return Truth::False;")]),
    ("19-count-skips-unreadable-element", COND, [
        ("        if (matches == Truth::Doubt)\n            return matches;\n        n +=", "        n +=")]),
    ("20-first-match-passes-doubt", COND, [
        ("        if (matches != Truth::False)\n            return {matches,",
         "        if (matches == Truth::True)\n            return {matches,")]),
    # What a definition may say.
    ("21-condition-count-cap-removed", DEFN, [
        ("if (r.when.size() > kMaxConditionsPerRule)",
         "if (false && r.when.size() > kMaxConditionsPerRule)")]),
    ("22-list-count-cap-removed", DEFN, [
        ("return lists > kMaxConditionListsPerDefinition ?",
         "return false && lists > kMaxConditionListsPerDefinition ?")]),
    ("22a-list-fault-always-names-the-rules", DEFN, [
        ('? "rules" : "extraction"', '? "rules" : "rules"')]),
    ("23-any-condition-justifies-rejected", DEFN, [
        ("return c.pointer.has_value() && (c.op == ConditionOp::Equal || c.op == ConditionOp::InSet);",
         "return c.pointer.has_value();")]),
    ("23a-ambiguous-success-without-a-condition", DEFN, [
        ("if (!mutation || (meets_2xx && r.when.empty()))", "if (!mutation)")]),
    ("23b-ambiguous-success-never-allowed", DEFN, [
        ("if (!mutation || (meets_2xx && r.when.empty()))", "if (!mutation || meets_2xx)")]),
    ("24-mixed-set-allowed", DEFN, [
        ("{ return v.index() == first.index(); }", "{ return v.index() != 0; }")]),
    ("25-root-field-allowed", DEFN, [("&& !m.field.text.empty() &&", "&&")]),
    ("26-first-element-without-match-allowed", DEFN, [
        ("!e.first.has_value() || !element_match_ok(*e.first))",
         "(e.first.has_value() && !element_match_ok(*e.first)))")]),
    # What a pack may say.
    ("27-version-6-may-use-when", PACK, [
        ('            if (auto f = refuse_keys(e, at, {"when"}))\n                return f;\n', "")]),
    ("28-version-6-may-use-first-element", PACK, [
        ("if (first && registry < kConditionsRegistryVersion)", "if (false)")]),
    ("29-empty-when-allowed", PACK, [
        ('if (e.at("when").is_array() && e.at("when").empty())', "if (false)")]),
    ("30-stated-version-not-kept", PACK, [
        ('at("definitions"), pack.registry_version_)', 'at("definitions"), kOutboundRegistryVersion)')]),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vcpkg")
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only", default="")
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true")
    ap.add_argument("--check-anchors", action="store_true")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected:
        print("no mutant matches --only")
        return 2
    if args.check_anchors:
        bad = 0
        for name, target, patches in selected:
            try:
                HARNESS.patch((HARNESS.SRC / target).read_text(), patches, name)
            except ValueError as e:
                bad += 1
                print(f"ERROR: {e}")
        print(f"{len(selected) - bad} of {len(selected)} mutants resolve")
        return 1 if bad else 0
    if not args.vcpkg:
        ap.error("--vcpkg is required (except with --check-anchors)")
    before = HARNESS.hashes()
    commit = subprocess.run(["git", "-C", str(HARNESS.REPO), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    lines = [f"commit {commit}"]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    cases, failed = HARNESS.build_and_run(args, "baseline", None, [])
    note(f"baseline: {cases} cases, {failed} failed")
    ok = bool(cases) and not failed
    for name, target, patches in selected if ok and not args.baseline_only else []:
        try:
            n, f = HARNESS.build_and_run(args, name, target, patches)
            verdict = "KILLED (run)" if n == cases and f else f"SURVIVED ({n} cases, {f} failed)"
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            verdict = f"ERROR: {e}"
        ok = ok and verdict.startswith("KILLED")
        note(f"{name}: {verdict}")
    if HARNESS.hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    note(("PARTIAL RUN" if args.only or args.baseline_only else "ALL MUTANTS KILLED") if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
