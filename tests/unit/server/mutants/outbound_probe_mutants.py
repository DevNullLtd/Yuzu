#!/usr/bin/env python3
"""Mutation suite for the probe-and-reconcile guarantee class (class C) of the outbound engine:
its declaration and the probe read's `matches` and key filter in the definition validator, the
key filter's field and equality text in the encoders, the render of a class C mutation and of a
probe read, the probe evaluator (`evaluate_probe` and the override in `evaluate_response`), the
pack spelling of the class, and the enqueue refusal of a check request.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test (the definition validator, the renderer, the outcome
rules, the pack parser and the enqueue service) and the test files that judge them (the registry,
definition, encoder, render, outcome rule, extraction, pack and enqueue cases) are compiled with
the compile commands of an existing build directory, the runner's own main, and linked against
that build's libraries; only those objects come from the copy. The runner is given the case
filter CASE_FILTER, so the baseline and every mutant run only the cases tagged with one of the
tags of those test files; the whole server test binary is never run. None of these cases needs a
database. The real files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed by another case is
    still killed, and the name is then the one to fix.

Every patch names an anchor that must occur exactly once in its region (a whole file, or the one
function it names), or the mutant is an ERROR.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 -I <this file> --build DIR --report FILE

usage: outbound_probe_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                 [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test
(the library of the server core in it holds the other objects, and configured with the test files
below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run:
                      nice -n 19 python3 -I tests/unit/server/mutants/outbound_probe_mutants.py \\
                        --build build-linux --baseline-only --report FILE
  --check-anchors   no build: resolve every patch of every mutant against the real files (an
                    anchor that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = "server/core/src"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


SIBLING = _load("outbound_request_mutants_sibling", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request_definition", "outbound_render",
                                           "outbound_outcome_rules", "outbound_pack",
                                           "outbound_enqueue_service"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(
    f"tests/unit/server/{n}.cpp"
    for n in ("test_outbound_registry", "test_outbound_definition_validate",
              "test_outbound_encoders", "test_outbound_render", "test_outbound_outcome_rules",
              "test_outbound_extraction", "test_outbound_pack", "test_outbound_enqueue_service"))
# Every case of the eight test files above (each file has its own tag; none needs a database).
CASE_FILTER = ",".join(f"[{t}]" for t in ("outbound_registry", "outbound_definition",
                                          "outbound_encoders", "outbound_render",
                                          "outbound_outcome", "outbound_extraction",
                                          "outbound_pack", "outbound_enqueue"))

DEFINITION_CPP = "outbound_request_definition.cpp"
ENCODERS_HPP = "outbound_encoders.hpp"
RENDER_CPP = "outbound_render.cpp"
OUTCOME_CPP = "outbound_outcome_rules.cpp"
PACK_CPP = "outbound_pack.cpp"
ENQUEUE_CPP = "outbound_enqueue_service.cpp"

# The test cases the mutants are expected to be killed by.
T_CLASS_C = "class C: the declaration, its bounds and the key in the body"
T_ABSENT = "T-ABS on absent: refusals per value"
T_MATCH = "probe read: `matches` only on a GET with no variables"
T_FILTER = ("probe read: exactly one key filter, only as a query value of a `matches` read")
T_SET = "validate_definitions: a class C probe names a read with `matches` in the set"
T_FIELD = "key filter: is_key_filter_field is a letter then letters, digits and underscore"
T_EQUALITY = "key filter: build_equality_filter refuses a bad field or a bad wire key"
T_R_CLASS_C = "T33r render class C: the key rides in the body and the path, no carrier header"
T_R_PROBE = "T33r render probe read: the key filter is one encoded query value"
T_R_FILTER = "T33r render key filter: only in a query value of a read with matches"
T_R_PATH_PART = "T33r render key filter: a path segment of a body-carried key is BadDefinition"
T_O_COUNT = "T-PROBE an empty array is none, one of our rows is one, two or more are many"
T_O_UNRELATED = "T-PROBE answers that are no finding: unrelated rows"
T_O_NOT_ARRAY = "T-PROBE answers that are no finding: the result is not an array or is missing"
T_O_200 = "T-PROBE only a 200 is a finding; 201, 202, 204 and 206 are not a complete list"
T_O_PASSED = "T-PROBE a response that is not a success is passed through"
T_O_RETRY = "T-PROBE a 429 states Retry-After, and it is read for every answer"
T_O_OVERRIDE = "T-PROBE evaluate_response never says Delivered for a read with matches"
T_O_INVALID = "T-PROBE a definition that is invalid or has no matches decides nothing"
T_O_KEY = "T-PROBE a wire key that is not a wire key decides nothing"
T_O_ARRAY_ROW = ("T-PROBE a row that is an array is not a row, even when the key pointer is an "
                 "index")
T_O_TEXT_KEY = ("T-PROBE a number, a boolean or a null is not our key even when its text equals "
                "it")
T_P_SPELLING = "T-PACK probe class: the documented spelling parses and maps to the model"
T_P_REQUIRED = "T-PACK probe class: every required key is required, one row per key"
T_P_MISPLACED = "T-PACK probe class: an unknown or misplaced key is refused"
T_E_CHECK = ("submit: a check request is refused right after the definition is found, before the "
             "connection is read")
T_E_DRY = "dry run: a check request is refused before the connection is read"


# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def replace_once(old, new):
    """Replace the one occurrence of `old` in the file."""
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def in_region(anchor, end, old, new):
    """Replace the one occurrence of `old` in the region that starts at the one occurrence of
    `anchor` and ends at the first `end` after it (a whole function)."""
    def fn(text):
        if text.count(anchor) != 1:
            raise ValueError(f"region anchor found {text.count(anchor)} times: {anchor[:70]!r}")
        start = text.index(anchor)
        stop = text.find(end, start)
        if stop < 0:
            raise ValueError(f"the region of {anchor[:50]!r} has no end {end!r}")
        region = text[start:stop]
        if region.count(old) != 1:
            raise ValueError(f"anchor found {region.count(old)} times in the region of "
                             f"{anchor[:50]!r}: {old[:70]!r}")
        return text[:start] + region.replace(old, new) + text[stop:]
    return fn


FN_END = "\n}\n"
BUILD_EQUALITY = "build_equality_filter(std::string_view field, std::string_view wire_key) {"
RENDER_QUERY = "Result<std::string> render_query(const RequestDefinition& def, const Env& env) {"
PROBE_FN = "ProbeVerdict evaluate_probe(const RequestDefinition& def, std::string_view wire_key,"
VALIDATE_SET = "std::optional<DefinitionFault> validate_definitions("
DEDUP_GUARANTEE = "Result<GuaranteeDecl> read_dedup_guarantee(const Json& g, const std::string& where) {"
PROBE_GUARANTEE = "Result<GuaranteeDecl> read_probe_guarantee(const Json& g, const std::string& where) {"
READ_GUARANTEE = "Result<GuaranteeDecl> read_guarantee(const Json& g, const std::string& where) {"
CHECK_MATCHES = "Check check_matches(const Ctx& ctx) {"
CHECK_PROBE_RECONCILE = ("Check check_probe_reconcile(const ProbeReconcileDecl& a, "
                         "const BodyFacts& facts) {")
POINTER_OK = "bool pointer_ok(const PackPointer& p) {"

# The probe-read refusal in check_shape, whole, so each rule of it can be dropped on its own.
SHAPE_RULE = "d.matches.has_value() && (d.method != HttpMethod::Get || !d.variables.empty())"

# name, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # --- definition validator (outbound_request_definition.cpp) ---
    # 1 the settle delay may be below its lower bound
    ("01-settle-delay-lower-bound-dropped", T_CLASS_C, [
        (DEFINITION_CPP, replace_once("a.settle_delay < kMinProbeSettleDelay || ", ""))]),
    # 2 the settle delay may be above its upper bound
    ("02-settle-delay-upper-bound-dropped", T_CLASS_C, [
        (DEFINITION_CPP, replace_once(" || a.settle_delay > kMaxProbeSettleDelay", ""))]),
    # 3 an `on_absent` outside the enum is accepted
    ("03-on-absent-range-dropped", T_ABSENT, [
        (DEFINITION_CPP, replace_once("if (a.on_absent >= OnAbsent::kCount)",
                                      "if (a.on_absent >= OnAbsent::kCount && false)"))]),
    # 4 the wire key need not be in the body exactly once at the declared pointer
    ("04-key-in-body-once-check-dropped", T_CLASS_C, [
        (DEFINITION_CPP, replace_once(
            "if (facts.wire_keys != 1 || !(*facts.first_wire_key == a.body_pointer.ptr))",
            "if (facts.wire_keys != 1 && false)"))]),
    # 5 `matches` is accepted on a method that is not GET (HEAD); the rule is also the only one that
    # refuses a mutation with `matches` (a mutation is never a GET), so this lets that through too
    ("05-matches-on-a-non-get-allowed", T_MATCH, [
        (DEFINITION_CPP, replace_once(SHAPE_RULE,
                                      "d.matches.has_value() && !d.variables.empty()"))]),
    # 6 `matches` is accepted on a read that declares variables
    ("06-matches-with-variables-allowed", T_MATCH, [
        (DEFINITION_CPP, replace_once(
            SHAPE_RULE, "d.matches.has_value() && d.method != HttpMethod::Get"))]),
    # 7 the count of key filters is not checked: none or two are accepted
    ("07-key-filter-count-check-dropped", T_FILTER, [
        (DEFINITION_CPP, replace_once("if (filters != 1)", "if (filters != 1 && false)"))]),
    # 8 a key filter is accepted in any position (a path segment, a header value)
    ("08-key-filter-allowed-in-any-position", T_FILTER, [
        (DEFINITION_CPP, replace_once(
            "(pos == Pos::Query && ctx.def.matches.has_value() && is_key_filter_field(k->field))",
            "(ctx.def.matches.has_value() && is_key_filter_field(k->field))"))]),
    # 9 a key filter is accepted in a definition that has no `matches` (a plain read, a mutation)
    ("09-key-filter-allowed-without-matches", T_FILTER, [
        (DEFINITION_CPP, replace_once(
            "pos == Pos::Query && ctx.def.matches.has_value() && is_key_filter_field",
            "pos == Pos::Query && is_key_filter_field"))]),
    # 10 the field of a key filter is not checked
    ("10-key-filter-field-unchecked", T_FILTER, [
        (DEFINITION_CPP, replace_once("&& is_key_filter_field(k->field))", ")"))]),
    # 11 the set rule is dropped: a class C probe may name nothing
    ("11-probe-set-rule-dropped", T_SET, [
        (DEFINITION_CPP, in_region(VALIDATE_SET, FN_END, "!probes.contains(decl->probe))",
                                   "!probes.contains(decl->probe) && false)"))]),
    # 12 every member counts as a probe read: a class C probe may name a plain read or a mutation
    ("12-set-rule-accepts-any-member", T_SET, [
        (DEFINITION_CPP, in_region(VALIDATE_SET, FN_END, "if (d.matches.has_value())\n"
                                   "            probes.insert(d.id);",
                                   "probes.insert(d.id);"))]),
    # 13 the key pointer of `matches` may be the root pointer
    ("13-key-pointer-root-allowed", T_MATCH, [
        (DEFINITION_CPP, in_region(CHECK_MATCHES, FN_END,
                                   " || m->key_pointer.text.empty()", ""))]),
    # 14 the reference pointer of `matches` may be the root pointer
    ("14-reference-pointer-root-allowed", T_MATCH, [
        (DEFINITION_CPP, in_region(CHECK_MATCHES, FN_END,
                                   " || m->reference_pointer->text.empty()", ""))]),
    # 15 the result pointer of `matches` need not agree with its text
    ("15-result-pointer-halves-unchecked", T_MATCH, [
        (DEFINITION_CPP, in_region(CHECK_MATCHES, FN_END, "if (!pointer_ok(m->result_pointer))",
                                   "if (false && !pointer_ok(m->result_pointer))"))]),
    # 16 the key pointer of `matches` need not agree with its text
    ("16-key-pointer-halves-unchecked", T_MATCH, [
        (DEFINITION_CPP, in_region(CHECK_MATCHES, FN_END, "!pointer_ok(m->key_pointer) || ", ""))]),
    # 17 the reference pointer of `matches` need not agree with its text
    ("17-reference-pointer-halves-unchecked", T_MATCH, [
        (DEFINITION_CPP, in_region(CHECK_MATCHES, FN_END,
                                   "!pointer_ok(*m->reference_pointer) || ", ""))]),
    # 18 a pointer's text may be of any length
    ("18-pointer-length-bound-dropped", T_MATCH, [
        (DEFINITION_CPP, in_region(POINTER_OK, FN_END, "p.text.size() <= kMaxConstantBytes && ",
                                   ""))]),
    # 19 the class C body pointer need not agree with its text
    ("19-class-c-body-pointer-halves-unchecked", T_CLASS_C, [
        (DEFINITION_CPP, in_region(CHECK_PROBE_RECONCILE, FN_END, "if (!pointer_ok(a.body_pointer))",
                                   "if (false && !pointer_ok(a.body_pointer))"))]),
    # 20 the class C key may sit at another pointer than the declared one
    ("20-class-c-key-pointer-comparison-dropped", T_CLASS_C, [
        (DEFINITION_CPP, in_region(
            CHECK_PROBE_RECONCILE, FN_END,
            "if (facts.wire_keys != 1 || !(*facts.first_wire_key == a.body_pointer.ptr))",
            "if (facts.wire_keys != 1)"))]),
    # 21 a class C body may hold more than one key (the count is only checked for none; the first
    # key is the one at the declared pointer in the test, so the comparison does not refuse it)
    ("21-class-c-key-count-only-checked-for-none", T_CLASS_C, [
        (DEFINITION_CPP, in_region(CHECK_PROBE_RECONCILE, FN_END, "facts.wire_keys != 1 ||",
                                   "facts.wire_keys == 0 ||"))]),
    # 22 the `probe` of a class C declaration need not be an identifier
    ("22-class-c-probe-identifier-unchecked", T_CLASS_C, [
        (DEFINITION_CPP, in_region(CHECK_PROBE_RECONCILE, FN_END, "if (!is_identifier(a.probe))",
                                   "if (false && !is_identifier(a.probe))"))]),
    # --- encoders (outbound_encoders.hpp) ---
    # 23 a key filter field may start with a digit or an underscore
    ("23-key-filter-field-letter-first-dropped", T_FIELD, [
        (ENCODERS_HPP, replace_once("if (!(letter || (i > 0 && other)))",
                                    "if (!(letter || other))"))]),
    # 24 the equality filter does not check its field
    ("24-equality-filter-field-unchecked", T_EQUALITY, [
        (ENCODERS_HPP, in_region(BUILD_EQUALITY, FN_END, "if (!is_key_filter_field(field))",
                                 "if (false && !is_key_filter_field(field))"))]),
    # 25 the equality filter does not check its wire key: a key with `&` or `=` reaches the text
    ("25-equality-filter-wire-key-unchecked", T_EQUALITY, [
        (ENCODERS_HPP, in_region(BUILD_EQUALITY, FN_END, "if (!is_wire_key(wire_key))",
                                 "if (false && !is_wire_key(wire_key))"))]),
    # --- render (outbound_render.cpp) ---
    # 26 a class C mutation is not keyed: a bad wire key renders
    ("26-class-c-not-keyed", T_R_CLASS_C, [
        (RENDER_CPP, replace_once("k.keyed = k.decl != nullptr || probe;",
                                  "k.keyed = k.decl != nullptr;"))]),
    # 27 a probe read is not keyed: a bad wire key renders
    ("27-probe-read-not-keyed", T_R_PROBE, [
        (RENDER_CPP, replace_once("        k.keyed = true;\n        k.in_query = true;",
                                  "        k.in_query = true;"))]),
    # 28 the key of a class C mutation is not carried in the body or the path
    ("28-class-c-key-not-in-the-body", T_R_CLASS_C, [
        (RENDER_CPP, replace_once("k.in_body = probe || (k.decl != nullptr",
                                  "k.in_body = (k.decl != nullptr"))]),
    # 29 a key filter renders in any definition
    ("29-key-filter-allowed-everywhere", T_R_FILTER, [
        (RENDER_CPP, replace_once("if (!env.key_filter_allowed)",
                                  "if (false && !env.key_filter_allowed)"))]),
    # 30 the filter text `field=key` reaches the wire without query encoding
    ("30-key-filter-rendered-unencoded", T_R_PROBE, [
        (RENDER_CPP, in_region(RENDER_QUERY, FN_END, "out += *enc;",
                               "out += std::holds_alternative<KeyFilter>(p.value) "
                               "? std::string{text} : *enc;"))]),
    # 31 a `matches` definition is keyed whatever its method and effect (a mutation, a POST)
    ("31-matches-keyed-on-any-method-and-effect", T_R_FILTER, [
        (RENDER_CPP, replace_once(
            "if (def.matches.has_value() && def.effect == Effect::Read && "
            "def.method == HttpMethod::Get) {", "if (def.matches.has_value()) {"))]),
    # 32 a key filter in a path segment of a body-carried key is read as the wire key
    ("32-key-filter-path-segment-read-as-the-wire-key", T_R_PATH_PART, [
        (RENDER_CPP, replace_once("} else if (std::holds_alternative<WireKeyRef>(part)) {",
                                  "} else if (true) {"))]),
    # --- evaluator (outbound_outcome_rules.cpp) ---
    # 33 the key of every row is not compared with ours
    ("33-every-row-key-check-dropped", T_O_UNRELATED, [
        (OUTCOME_CPP, replace_once("|| key->get_ref<const std::string&>() != wire_key)", ")"))]),
    # 34 a result that is not an array reads as none
    ("34-non-array-read-as-none", T_O_NOT_ARRAY, [
        (OUTCOME_CPP, replace_once("if (!list.is_array())\n        return std::nullopt;",
                                   "if (!list.is_array())\n        return std::size_t{0};"))]),
    # 35 any 2xx is a complete list, not only 200
    ("35-200-only-relaxed-to-2xx", T_O_200, [
        (OUTCOME_CPP, replace_once("response.status == 200 ? body.get() : nullptr",
                                   "(response.status >= 200 && response.status < 300) "
                                   "? body.get() : nullptr"))]),
    # 36 more than one row reads as one
    ("36-many-read-as-one", T_O_COUNT, [
        (OUTCOME_CPP, replace_once("*count == 1 ? ProbeFinding::One",
                                   "*count >= 1 ? ProbeFinding::One"))]),
    # 37 evaluate_response says Delivered for a read with `matches`
    ("37-evaluate-response-override-removed", T_O_OVERRIDE, [
        (OUTCOME_CPP, replace_once(
            "if ((def.matches.has_value() || is_job_poll(def)) && e.outcome == Out::Delivered) {",
            "if (is_job_poll(def) && e.outcome == Out::Delivered) {"))]),
    # 38 the wire key is not checked: a key that is no wire key still decides
    ("38-wire-key-check-removed", T_O_KEY, [
        (OUTCOME_CPP, replace_once("!is_wire_key(wire_key)) {", "false) {"))]),
    # 39 the definition is not validated: an invalid read still decides
    ("39-definition-validation-removed", T_O_INVALID, [
        (OUTCOME_CPP, replace_once("validate_definition(def).has_value() || !def.matches",
                                   "false || !def.matches"))]),
    # 40 an outcome that is not Delivered is not passed through: the body is read anyway
    ("40-non-delivered-outcome-not-passed-through", T_O_PASSED, [
        (OUTCOME_CPP, in_region(PROBE_FN, FN_END,
                                "if (e.outcome != Out::Delivered)\n        return verdict;",
                                "if (e.outcome != Out::Delivered && false)\n"
                                "        return verdict;"))]),
    # 41 Retry-After is not read for a probe answer
    ("41-retry-after-not-read", T_O_RETRY, [
        (OUTCOME_CPP, in_region(
            PROBE_FN, FN_END,
            "e.retry_after = read_throttle(ThrottleSource::RetryAfter, response.headers, ctx);",
            "(void)ctx;"))]),
    # 42 a reference is read from the first row of a Many answer
    ("42-reference-read-for-many", T_O_COUNT, [
        (OUTCOME_CPP, replace_once("*verdict.finding == ProbeFinding::One && "
                                   "m.reference_pointer.has_value()",
                                   "*verdict.finding != ProbeFinding::None && "
                                   "m.reference_pointer.has_value()"))]),
    # 43 an element that is not an object is read through the key pointer (an array row, at an index)
    ("43-non-object-row-read-through-the-key-pointer", T_O_ARRAY_ROW, [
        (OUTCOME_CPP, replace_once("        if (!row.is_object())\n            return std::nullopt;\n",
                                   ""))]),
    # 44 a key that is not a string is compared by its JSON text (123456 against "123456")
    ("44-non-string-key-compared-by-its-text", T_O_TEXT_KEY, [
        (OUTCOME_CPP, replace_once(
            "if (key == nullptr || !key->is_string() || key->get_ref<const std::string&>() != "
            "wire_key)",
            "if (key == nullptr || "
            "(key->is_string() ? key->get<std::string>() : key->dump()) != wire_key)"))]),
    # --- pack (outbound_pack.cpp) ---
    # 45 class C falls through to the dedup reader
    ("45-probe-class-read-as-dedup", T_P_SPELLING, [
        (PACK_CPP, replace_once("return read_probe_guarantee(g, where);",
                                "return read_dedup_guarantee(g, where);"))]),
    # 46 `on_absent` is not required
    ("46-on-absent-not-required", T_P_REQUIRED, [
        (PACK_CPP, replace_once('{"body_pointer", "probe", "settle_delay_seconds", "on_absent"}',
                                '{"body_pointer", "probe", "settle_delay_seconds"}'))]),
    # 47 a dedup key is accepted in a class C guarantee
    ("47-dedup-keys-allowed-in-the-probe-class", T_P_MISPLACED, [
        (PACK_CPP, in_region(
            PROBE_GUARANTEE, FN_END,
            '{"carrier", "scope", "same_key_diff", "window_seconds", "header"}',
            '{"zz_unused_key"}'))]),
    # 48 a class C key is accepted in a receiver-dedup guarantee
    ("48-probe-keys-allowed-in-the-dedup-class", T_P_MISPLACED, [
        (PACK_CPP, in_region(DEDUP_GUARANTEE, FN_END,
                             '{"probe", "settle_delay_seconds", "on_absent"}',
                             '{"zz_unused_key"}'))]),
    # 49 a class C key is accepted in a guarantee of class none
    ("49-probe-keys-allowed-in-class-none", T_P_MISPLACED, [
        (PACK_CPP, in_region(READ_GUARANTEE, FN_END,
                             '{"probe", "settle_delay_seconds", "on_absent"}',
                             '{"zz_unused_key"}'))]),
    # 50 `matches` is not a key of a definition
    ("50-matches-not-a-definition-key", T_P_SPELLING, [
        (PACK_CPP, replace_once('"guarantee", "matches"}', '"guarantee"}'))]),
    # --- enqueue (outbound_enqueue_service.cpp) ---
    # 51 a check request is not refused
    ("51-enqueue-refusal-of-a-check-dropped", T_E_CHECK, [
        (ENQUEUE_CPP, replace_once("    if (out.definition->matches.has_value())\n"
                                   "        return std::unexpected(E::DefinitionNotAllowed);\n",
                                   ""))]),
    # 52 the refusal is made after the connection is read
    ("52-enqueue-refusal-after-the-connection-read", T_E_CHECK, [
        (ENQUEUE_CPP, replace_once("    if (out.definition->matches.has_value())\n"
                                   "        return std::unexpected(E::DefinitionNotAllowed);\n",
                                   "")),
        (ENQUEUE_CPP, replace_once("    // 6. The variables, and one dry render",
                                   "    if (out.definition->matches.has_value())\n"
                                   "        return std::unexpected(E::DefinitionNotAllowed);\n"
                                   "    // 6. The variables, and one dry render"))]),
]

def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / t for t in TESTS]
    files += sorted((REPO / "tests/unit/server").glob("outbound_*.hpp"))
    files += [Path(__file__).resolve()]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a mutant, checking each patch on the real file: an anchor
    that is not found exactly once is a ValueError."""
    plan = {}
    for rel, fn in patches:
        try:
            fn((REPO / SRC / rel).read_text(encoding="utf-8"))
        except ValueError as e:
            raise ValueError(f"{name}: {e}")
        plan.setdefault(rel, []).append(fn)
    return plan


def build_and_run(build, args, work, name, plan, cache, case_filter):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    header_touched = any(f.endswith(".hpp") for f in plan)
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        patched = rel.startswith(SRC + "/") and rel[len(SRC) + 1:] in plan
        reuse = rel in cache and plan and not header_touched and not patched
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe), case_filter], capture_output=True, text=True, timeout=3600)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def check_anchors(selected):
    """Resolve every patch against the real files, with no build. True when every mutant's anchors
    are found exactly once in their regions and every patch changes its file."""
    ok = True
    for name, expected, patches in selected:
        try:
            plan = resolve(name, patches)
            for rel, fns in plan.items():
                before = (REPO / SRC / rel).read_text(encoding="utf-8")
                after = before
                for fn in fns:
                    after = fn(after)
                if after == before:
                    raise ValueError(f"{name}: the patch of {rel} changed nothing")
            print(f"{name}: anchors ok ({', '.join(sorted(plan))}); killed by: {expected}")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    before = hashes()
    if not selected:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", {}, cache,
                                               CASE_FILTER)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
            if hashes() != before:
                note("ERROR: a real source file changed during the run")
                ok = False
            if args.report:
                Path(args.report).write_text("\n".join(lines) + "\n")
            return 0 if ok else 1
        else:
            for name, expected, patches in selected:
                try:
                    plan = resolve(name, patches)
                    n, f, _ = build_and_run(build, args, work, name, plan, cache, CASE_FILTER)
                    verdict = (f"KILLED (run, {f} cases failed; expected: {expected})"
                               if n == cases and f else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
