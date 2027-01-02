#!/usr/bin/env python3
"""Mutation suite for the job vocabulary of the outbound engine: the judging of a started job and of
a job poll (outbound_outcome_rules.cpp), what the validator allows a `job` block and a `job_started`
rule (outbound_request_definition.cpp, outbound_registry.hpp), how a pack spells them and which
registry version may (outbound_pack.cpp), the rule that a `delivered` or `rejected` rule of a
definition with a job must pin a value the vendor sent (outbound_request_definition.cpp), which
references the engine accepts (outbound_registry.hpp), and the places that treat a started job as an
unclear send or refuse a poll: the sender's result table and its refusal of a queued poll
(outbound_sender.cpp), the classifier of a transport result (outbound_prepare.hpp) and the enqueue
service (outbound_enqueue_service.cpp).

Two groups, each with the harness of an existing suite. Each mutant is one text patch applied to a
COPY of the sources in a fresh temporary directory. The real files are only ever read: their SHA-256
is checked before and after.

  * light: the harness of outbound_conditions_mutants.py. The copy is built standalone with the
    pack, registry, definition, extraction, condition and outcome test files and run. Needs --vcpkg.
  * heavy: the harness of outbound_probe_sender_mutants.py. The sender, the classifier and the
    enqueue service are compiled with the compile commands of an existing build directory and linked
    against that build's libraries, and the cases of the sender, prepare and enqueue test files run.
    Needs --build.

  * The unmodified copy (baseline) must pass, and must run at least one case.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build that fails with static assertion errors only is KILLED too
    (compile): a static assertion in a header or a test file refuses it before any test runs, as in
    outbound_send_classify_mutants.py. Any other build failure, a timeout, a crash or a patch whose
    anchor is not found exactly once is an ERROR, never a kill.

Each group hashes the real sources and the test files it builds before and after the run, and the
run fails if one moved.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 -I <this file> --vcpkg DIR --build DIR --report FILE

usage: outbound_job_mutants.py [--vcpkg DIR] [--build DIR] [--cxx CXX] [--jobs N] [--only SUBSTR]
                               [--group light|heavy|all] [--report FILE] [--baseline-only]
                               [--check-anchors]
--check-anchors resolves every patch against the real files and builds nothing.
--baseline-only builds and runs the unmodified copy of each selected group and stops.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# The light harness: the pack suite's, with the sources and test files the judging needs.
HARNESS = _load("outbound_job_pack_sibling", HERE / "outbound_pack_mutants.py")
HARNESS.SOURCES += ("outbound_conditions.cpp", "outbound_outcome_rules.cpp")
HARNESS.TEST_FILES = ("test_outbound_conditions.cpp", "test_outbound_outcome_rules.cpp",
                      "test_outbound_extraction.cpp", "test_outbound_pack.cpp",
                      "test_outbound_registry.cpp", "test_outbound_definition_validate.cpp",
                      "outbound_header_names.hpp", "outbound_sweep_support.hpp")

RULES = "outbound_outcome_rules.cpp"
OUTCOME_HPP = "outbound_outcome_rules.hpp"
DEFN = "outbound_request_definition.cpp"
REGISTRY = "outbound_registry.hpp"
PACK = "outbound_pack.cpp"
SENDER = "outbound_sender.cpp"
PREPARE = "outbound_prepare.hpp"
ENQUEUE = "outbound_enqueue_service.cpp"

# name, file, [(old, new)]
LIGHT = [
    # --- the sets of a job and what they say together ---
    ("01-unclear-read-as-succeeded", RULES, [
        ("return hit.has_value() ? kFindings[*hit] : JobFinding::Unclear;",
         "return hit.has_value() ? kFindings[*hit] : JobFinding::Succeeded;")]),
    ("02-two-sets-true-takes-the-first", RULES, [
        ("            if (hit.has_value())\n                return JobFinding::Unclear;\n            hit = i;",
         "            if (!hit.has_value())\n                hit = i;")]),
    ("03-doubt-ignored", RULES, [
        ("        if (held[i] == Truth::Doubt)\n            return JobFinding::Unclear;\n", "")]),
    ("04-partial-and-failed-swapped", RULES, [
        ("JobFinding::Succeeded, JobFinding::Partial,\n"
         "                                                  JobFinding::Failed, JobFinding::Running};",
         "JobFinding::Succeeded, JobFinding::Failed,\n"
         "                                                  JobFinding::Partial, JobFinding::Running};")]),
    ("05-empty-set-asked", RULES, [
        ("    if (set.empty())\n        return Truth::False;\n    return conditions_hold(set, doc, budget);",
         "    return conditions_hold(set, doc, budget);")]),
    ("06-sets-judged-until-the-first-true", RULES, [
        ("    const std::array<Truth, 4> held{\n"
         "        judge_set(job.succeeded, *doc, budget), judge_set(job.partial, *doc, budget),\n"
         "        judge_set(job.failed, *doc, budget), judge_set(job.running, *doc, budget)};",
         "    const bool first = judge_set(job.succeeded, *doc, budget) == Truth::True;\n"
         "    const std::array<Truth, 4> held{\n"
         "        first ? Truth::True : Truth::False,\n"
         "        first ? Truth::False : judge_set(job.partial, *doc, budget),\n"
         "        first ? Truth::False : judge_set(job.failed, *doc, budget),\n"
         "        first ? Truth::False : judge_set(job.running, *doc, budget)};")]),
    # --- what a poll answer must be to be read ---
    ("07-poll-id-not-compared", RULES, [
        ("!start.job.has_value() || start.job->poll != poll.id || !is_job_poll(poll)",
         "!start.job.has_value() || !is_job_poll(poll)")]),
    ("08-poll-need-not-be-a-job-poll", RULES, [
        ("!start.job.has_value() || start.job->poll != poll.id || !is_job_poll(poll)",
         "!start.job.has_value() || start.job->poll != poll.id")]),
    ("09-start-not-validated", RULES, [
        ("    if (validate_definition(start).has_value() || validate_definition(poll).has_value() ||\n",
         "    if (validate_definition(poll).has_value() ||\n")]),
    ("10-poll-not-validated", RULES, [
        ("    if (validate_definition(start).has_value() || validate_definition(poll).has_value() ||\n",
         "    if (validate_definition(start).has_value() ||\n")]),
    ("11-status-not-checked", RULES, [
        ("const bool status_ok = response.status >= 200 && response.status <= 202;",
         "const bool status_ok = true;")]),
    ("12-status-206-read", RULES, [
        ("const bool status_ok = response.status >= 200 && response.status <= 202;",
         "const bool status_ok = response.status >= 200 && response.status <= 206;")]),
    ("13-unusable-body-read-as-no-finding-set", RULES, [
        ("    const Json* doc = status_ok ? body.get() : nullptr;\n    if (doc == nullptr) {\n        probe_unreadable(e);\n        return verdict;\n    }",
         "    static const Json empty = Json::object();\n    const Json* doc = status_ok ? body.get() : nullptr;\n    if (doc == nullptr && status_ok)\n        doc = &empty;\n    if (doc == nullptr) {\n        probe_unreadable(e);\n        return verdict;\n    }")]),
    ("14-poll-delivered-by-evaluate-response", RULES, [
        ("if ((def.matches.has_value() || is_job_poll(def)) && e.outcome == Out::Delivered) {",
         "if (def.matches.has_value() && e.outcome == Out::Delivered) {")]),
    ("15-other-outcomes-not-passed-through", RULES, [
        ("    if (e.outcome != Out::Delivered)\n        return verdict; // the rules or the table said something else (or the body was unusable)\n\n    // Only a 200, 201 or 202",
         "    if (e.outcome == Out::Rejected)\n        return verdict;\n\n    // Only a 200, 201 or 202")]),
    # --- a started job, and a job that never assumes ---
    ("16-effect-assumed-kept-for-a-job", RULES, [
        ("    if (def.job.has_value() && e.outcome == Out::EffectAssumed)\n        e.outcome = Out::Ambiguous;",
         "")]),
    ("17-unreadable-reference-still-job-started", RULES, [
        ("    verdict.evaluation.outcome = Out::Ambiguous;\n    verdict.evaluation.undecidable = true;\n}",
         "}")]),
    ("18-reference-shape-not-checked", RULES, [
        ("if (value.has_value() && is_job_reference(*value)) {", "if (value.has_value()) {")]),
    ("19-reference-read-without-the-reference-rules", RULES, [
        ("        spec.is_reference = true;\n        auto value = extract_one(spec, body.get(), headers, budget);",
         "        spec.is_reference = false;\n        auto value = extract_one(spec, body.get(), headers, budget);")]),
    ("21-job-started-maps-to-delivered", OUTCOME_HPP, [
        ("    case RuleOutcome::JobStarted:\n        return ContractOutcome::JobStarted;",
         "    case RuleOutcome::JobStarted:\n        return ContractOutcome::Delivered;")]),
    # --- the reference ---
    ("22-slash-allowed-in-a-reference", REGISTRY, [
        ("b > 0x7E || c == '/' ||", "b > 0x7E ||")]),
    ("23-percent-allowed-in-a-reference", REGISTRY, [
        ("c == '\\\\' || c == '%' ||", "c == '\\\\' ||")]),
    ("24-dot-allowed-as-a-reference", REGISTRY, [
        ('ref.size() > kMaxJobReferenceBytes || ref == "." ||\n        ref.find("..")',
         'ref.size() > kMaxJobReferenceBytes ||\n        ref.find("..")')]),
    ("25-reference-bound-off-by-one", REGISTRY, [
        ("ref.size() > kMaxJobReferenceBytes", "ref.size() > kMaxJobReferenceBytes + 1")]),
    # --- what a definition may say ---
    ("26-class-c-allowed-with-a-job", DEFN, [
        ("d.repeat_safe || !d.guarantee.has_value() ||\n        std::holds_alternative<ProbeReconcileDecl>(*d.guarantee))",
         "d.repeat_safe || !d.guarantee.has_value())")]),
    ("27-interval-below-the-minimum-allowed", DEFN, [
        ("if (j.interval < kMinJobInterval || j.interval > kMaxJobInterval)",
         "if (j.interval > kMaxJobInterval)")]),
    ("28-job-started-allowed-on-any-success", DEFN, [
        ("!has_job || !within(r, 200, 202))", "!has_job || !within(r, 200, 299))")]),
    ("29-job-started-allowed-without-a-job", DEFN, [
        ("if (!mutation || !has_job || !within(r, 200, 202))", "if (!mutation || !within(r, 200, 202))")]),
    ("30-job-without-a-job-started-rule", DEFN, [
        ("    if (std::ranges::none_of(\n            d.rules, [](const OutcomeRule& r) { return r.outcome == RuleOutcome::JobStarted; }))\n        return fail(Code::JobFault, \"rules\");\n",
         "")]),
    ("31-interval-above-max-wait-allowed", DEFN, [
        ("    if (j.interval > j.max_wait)\n        return fail(Code::BoundOutOfRange, \"job.interval_seconds\");\n", "")]),
    ("32-job-reference-may-be-the-root", DEFN, [
        ("if (!pointer_ok(j.reference) || j.reference.text.empty())",
         "if (!pointer_ok(j.reference))")]),
    ("33-job-ref-in-a-header", DEFN, [
        ("return (pos != Pos::Header && ctx.job_poll_shape) ? std::nullopt",
         "return (ctx.job_poll_shape) ? std::nullopt")]),
    # --- what a pack may say ---
    ("34-version-below-8-may-use-job", PACK, [
        ('    if (registry < kJobsRegistryVersion) {\n        if (auto f = refuse_keys(v, where, {"job"}))\n            return f;\n    }\n',
         "")]),
    ("35-version-below-8-may-use-job-started", PACK, [
        ("if (r.outcome == RuleOutcome::JobStarted && registry < kJobsRegistryVersion)",
         "if (false)")]),
    ("36-version-below-8-may-use-job-ref", PACK, [
        ("&&\n            registry >= kJobsRegistryVersion)\n            return TemplatePart{JobRef{}};",
         "&&\n            true)\n            return TemplatePart{JobRef{}};")]),
    # --- a rule of a job's start that could read the start as done or as refused ---
    ("37-delivered-on-a-start-status-needs-no-pin", DEFN, [
        ("            reads_a_start = std::ranges::any_of(d.rules, [&](const OutcomeRule& s) {\n"
         "                return s.outcome == RuleOutcome::JobStarted && meets(r, s.status_lo, s.status_hi);\n"
         "            });",
         "            reads_a_start = false;")]),
    ("38-rejected-on-a-success-needs-no-pin", DEFN, [
        ("            reads_a_start = meets(r, 200, 299);", "            reads_a_start = false;")]),
    ("39-null-condition-counts-as-a-value", DEFN, [
        ("    return pins_a_value(c) && !c.values.empty() &&\n"
         "           !std::holds_alternative<std::monostate>(c.values.front());",
         "    return pins_a_value(c) && !c.values.empty();")]),
    ("40-null-literal-counts-as-a-value", DEFN, [
        ("    if (r.literal.has_value() && !std::holds_alternative<std::monostate>(*r.literal))\n"
         "        return true;",
         "    if (r.literal.has_value())\n        return true;")]),
    ("41-ne-counts-as-a-value", DEFN, [
        ("    return pins_a_value(c) && !c.values.empty() &&\n"
         "           !std::holds_alternative<std::monostate>(c.values.front());",
         "    return (pins_a_value(c) || (c.pointer.has_value() && c.op == ConditionOp::NotEqual)) &&\n"
         "           !c.values.empty() && !std::holds_alternative<std::monostate>(c.values.front());")]),
    ("42-bare-pointer-counts-as-a-value", DEFN, [
        ("    if (r.literal.has_value() && !std::holds_alternative<std::monostate>(*r.literal))\n"
         "        return true;",
         "    if (r.pointer.has_value() ||\n"
         "        (r.literal.has_value() && !std::holds_alternative<std::monostate>(*r.literal)))\n"
         "        return true;")]),
    ("43-pin-rule-not-applied-to-a-job", DEFN, [
        ("    return check_job_rules_pin_values(d);\n}", "    return std::nullopt;\n}")]),
    # --- the poll's rules and the four sets share one visit budget ---
    ("45-sets-get-a-fresh-visit-budget", RULES, [
        ("    const JobDecl& job = *start.job;\n    const std::array<Truth, 4> held{",
         "    const JobDecl& job = *start.job;\n    budget = VisitBudget{};\n"
         "    const std::array<Truth, 4> held{")]),
    # --- the reference: no `..` anywhere in it ---
    ("44-dots-allowed-inside-a-reference", REGISTRY, [
        ('ref == "." ||\n        ref.find("..") != std::string_view::npos)', 'ref == ".")')]),
]

PS = None  # the heavy harness, loaded when the heavy group runs

# name, file, [(old, new)], test filter of the cases that can kill it
HEAVY = [
    ("60-job-started-mapped-to-delivered", SENDER, [
        ("    case ContractOutcome::JobStarted: // the server does not poll: a started job is an unclear send\n    case ContractOutcome::Ambiguous:",
         "    case ContractOutcome::JobStarted:\n        set(RequestState::Delivered, reason::kDelivered, reason::kDelivered);\n        return out;\n    case ContractOutcome::Ambiguous:")],
     "[outbound_sender]"),
    ("61-job-started-mapped-to-a-retry", SENDER, [
        ("    case ContractOutcome::JobStarted: // the server does not poll: a started job is an unclear send\n    case ContractOutcome::Ambiguous:",
         "    case ContractOutcome::JobStarted:\n        wait(RequestState::RetryWait, reason::kReadFailed, reason::kReadFailed);\n        return out;\n    case ContractOutcome::Ambiguous:")],
     "[outbound_sender]"),
    ("62-effect-assumed-kept-for-a-job-by-the-classifier", PREPARE, [
        ("        e.outcome = !mutation             ? ContractOutcome::ReadFailed\n"
         "                    : def.job.has_value() ? ContractOutcome::Ambiguous\n"
         "                                          : ContractOutcome::EffectAssumed;",
         "        e.outcome = mutation ? ContractOutcome::EffectAssumed : ContractOutcome::ReadFailed;")],
     "[outbound_prepare]"),
    ("63-poll-read-allowed-at-enqueue", ENQUEUE, [
        ("    if (is_job_poll(*out.definition))\n        return std::unexpected(E::DefinitionNotAllowed);\n", "")],
     "[outbound_enqueue]"),
    ("64-stored-poll-sent-by-the-sender", SENDER, [
        ("        } else if (definition->matches.has_value() || is_job_poll(*definition)) {",
         "        } else if (definition->matches.has_value()) {")],
     "[outbound_sender]"),
]


ERROR_LINE = re.compile(r"^(?P<file>[^\s:]+):\d+:\d+: error: (?P<msg>.*)$")
# The harnesses keep the first 3000 bytes of the compiler's output in their error text.
OUTPUT_KEPT = 3000


def static_assert_only(message):
    """True when `message` is a harness's build failure and every compiler error in it is a static
    assertion, so that a header or a test file refused the mutant before any test ran. A cut-off
    output cannot be judged and is False."""
    _, sep, output = message.partition("failed:\n")
    if not sep or len(output) >= OUTPUT_KEPT:
        return False
    errors = [ERROR_LINE.match(line) for line in output.splitlines() if ": error:" in line]
    return bool(errors) and all(m is not None and re.search(r"static[ _]assert", m["msg"])
                                for m in errors)


def check_anchors(selected_light, selected_heavy):
    """Resolve every patch against the real files. Returns the number of unresolved mutants."""
    bad = 0
    for name, target, patches, *_ in selected_light + selected_heavy:
        path = HARNESS.SRC / target
        try:
            before = path.read_text(encoding="utf-8")
            after = HARNESS.patch(before, patches, name)
            if after == before:
                raise ValueError(f"{name}: the patch changed nothing")
        except ValueError as e:
            bad += 1
            print(f"ERROR: {e}")
    total = len(selected_light) + len(selected_heavy)
    print(f"{total - bad} of {total} mutants resolve")
    return bad


def run_light(args, selected, note):
    cases, failed = HARNESS.build_and_run(args, "baseline", None, [])
    note(f"light baseline: {cases} cases, {failed} failed")
    ok = bool(cases) and not failed
    for name, target, patches in selected if ok and not args.baseline_only else []:
        try:
            n, f = HARNESS.build_and_run(args, name, target, patches)
            verdict = "KILLED (run)" if n == cases and f else f"SURVIVED ({n} cases, {f} failed)"
        except RuntimeError as e:
            verdict = ("KILLED (compile): a static assertion refuses it" if static_assert_only(str(e))
                       else f"ERROR: {e}")
        except (ValueError, subprocess.TimeoutExpired) as e:
            verdict = f"ERROR: {e}"
        ok = ok and verdict.startswith("KILLED")
        note(f"{name}: {verdict}")
    return ok


def run_heavy(args, selected, note):
    global PS
    PS = _load("outbound_job_probe_sender_sibling", HERE / "outbound_probe_sender_mutants.py")
    src = PS.SRC
    PS.SOURCES += (f"{src}/outbound_enqueue_service.cpp",)
    PS.TESTS += ("tests/unit/server/test_outbound_enqueue_service.cpp",)
    build = PS.Build(args.build)
    ok = True
    before = PS.hashes()  # the sources and test files this group builds, and its harness
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache, base = Path(td), {}, {}
        base_exe = PS.build_tree(build, args, work, "baseline", {}, cache)
        for flt in sorted({m[3] for m in selected}):
            base[flt] = PS.run_exe(base_exe, flt, "baseline")
            cases, failed, skipped = base[flt]
            note(f"heavy baseline {flt}: {cases} cases, {failed} failed, {skipped} skipped")
            ok = ok and bool(cases) and not failed and not skipped
        for name, target, patches, flt in selected if ok and not args.baseline_only else []:
            try:
                plan = {target: [lambda text, p=patches, n=name: HARNESS.patch(text, p, n)]}
                exe = PS.build_tree(build, args, work, name, plan, cache)
                n, f, s = PS.run_exe(exe, flt, name)
                verdict = ("KILLED (run)" if n == base[flt][0] and f
                           else f"SURVIVED ({n} cases, {f} failed)")
            except RuntimeError as e:
                verdict = ("KILLED (compile): a static assertion refuses it"
                           if static_assert_only(str(e)) else f"ERROR: {e}")
            except (ValueError, subprocess.TimeoutExpired) as e:
                verdict = f"ERROR: {e}"
            ok = ok and verdict.startswith("KILLED")
            note(f"{name}: {verdict}")
    if PS.hashes() != before:
        note("ERROR: a real file of the heavy group changed during the run")
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vcpkg")
    ap.add_argument("--build", type=Path)
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only", default="")
    ap.add_argument("--group", choices=("light", "heavy", "all"), default="all")
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true")
    ap.add_argument("--check-anchors", action="store_true")
    args = ap.parse_args()
    # English compiler output: static_assert_only reads it.
    os.environ["LC_ALL"] = "C"
    os.environ["LANG"] = "C"
    os.environ["GCC_COLORS"] = ""
    os.environ["NO_COLOR"] = "1"
    light = [m for m in LIGHT if args.only in m[0] and args.group in ("light", "all")]
    heavy = [m for m in HEAVY if args.only in m[0] and args.group in ("heavy", "all")]
    if not light and not heavy:
        print("no mutant matches --only")
        return 2
    if args.check_anchors:
        return 1 if check_anchors(light, heavy) else 0
    if light and not args.vcpkg:
        ap.error("--vcpkg is required for the light group")
    if heavy and not args.build:
        ap.error("--build is required for the heavy group")
    before = HARNESS.hashes()
    commit = subprocess.run(["git", "-C", str(HARNESS.REPO), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    lines = [f"commit {commit}"]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    ok = True
    if light:
        ok = run_light(args, light, note) and ok
    if heavy:
        ok = run_heavy(args, heavy, note) and ok
    if HARNESS.hashes() != before:
        note("ERROR: a real file of the light group changed during the run")
        ok = False
    partial = args.only or args.baseline_only or args.group != "all"
    note(("PARTIAL RUN" if partial else "ALL MUTANTS KILLED") if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
