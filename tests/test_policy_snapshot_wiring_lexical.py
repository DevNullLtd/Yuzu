#!/usr/bin/env python3
"""Lexical gate for the WP06 F4 authorised-pair snapshot (runs without a build).

Three properties, all about what a storing path is allowed to say:

1. Every PRODUCTION caller of `PolicyStore::create_fragment` passes a snapshot it derived, never
   an empty literal. `create_fragment` has no default for the snapshot, so a new storing path
   cannot omit it; this closes the other door, writing `""` to satisfy the compiler. A fragment
   that names no instruction legitimately stores no snapshot, but that is decided from the YAML
   (`pairs.empty() ? std::string{} : ...`), never a literal at the call.
2. `policy_fragments` has exactly the writers this change knows about: `create_fragment`'s INSERT,
   the migration steps, and the re-approve UPDATE. Anything else is a new way to
   store or rewrite a snapshot and needs a decision, not a silent addition.

3. The wiring that gives those callers an authoriser is still there: server.cpp hands the one
   closure to BOTH storing surfaces (an unwired authoriser refuses every create, which no unit
   test of the routes would notice), and each surface asks it before it stores.

Run: python3 -I tests/test_policy_snapshot_wiring_lexical.py [--src DIR]   (DIR = server/core/src)
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"
if len(sys.argv) == 3 and sys.argv[1] == "--src":
    SRC = pathlib.Path(sys.argv[2])  # the mutation check runs the gate over an edited copy

# (file, text that must be present, what it pins)
REQUIRED = [
    ("server.cpp", "wf_deps.authorize_instruction_fn = authorize_instruction;",
     "pack install is handed the authoriser"),
    ("server.cpp", "set_authorize_instruction_fn(authorize_instruction)",
     "the fragment route is handed the authoriser"),
    ("policy_admin_routes.cpp", "authorize_fragment_instructions(req, res, yaml_source, instruction_pairs)",
     "the fragment route authorises before it stores"),
    ("workflow_routes.cpp", "authorize_instruction_fn(req, n.id)",
     "pack install authorises each instruction a fragment names"),
    ("server.cpp", "set_caller_visible_fn(caller_visible)",
     "the remediation route is handed the operator's visible device set"),
    ("policy_admin_routes.cpp", "remediate(id, agent_ids, caller)",
     "an operator remediation passes the operator to the evaluator"),
    ("policy_admin_routes.cpp", "authorize_fragment_instructions(req, res, f.yaml_source, instruction_pairs,",
     "the re-approve route authorises the caller for every instruction before it stores"),
    ("policy_admin_routes.cpp", "reapprove_fragment(id, ",
     "the re-approve route is the writer of a snapshot after creation"),
    ("server.cpp", "restricted_verdict_refusal(",
     "the authoriser asks the Forensics:Read decision for a check on a restricted action"),
    ("server.cpp", "restricted_binding_refusal(",
     "policy creation asks the Forensics:Read decision over the fragment's snapshot"),
    ("server.cpp", "set_policy_binding_refusal_fn(policy_binding_refusal)",
     "the policy routes are handed the binding decision"),
    ("policy_admin_routes.cpp", "policy_binding_refusal_fn_(req, (*frag)->instruction_pairs)",
     "policy create asks before it stores"),
    ("server.cpp", "wf_deps.policy_binding_refusal_fn = policy_binding_refusal;",
     "pack install is handed the binding decision"),
    ("workflow_routes.cpp", "policy_binding_refusal_fn(req, instruction_pairs)",
     "pack install's one policy check asks the binding decision over the pairs it is given"),
    ("workflow_routes.cpp", "authorize_policy_pairs(name, (*frag)->instruction_pairs)",
     "pack install asks over the stored fragment's snapshot before it stores a policy"),
    ("workflow_routes.cpp", "return authorize_policy_pairs(PolicyStore::peek_fragment_name(yaml_source),",
     "the whole-pack pre-check asks the same decision before anything is stored (#10614)"),
    ("server.cpp", "[&] { return forensics_visibility_fn(req); }",
     "the decision is given the one production resolver, unmapped"),
]

# `PolicyStore::reapprove_fragment` replaces a stored snapshot. It runs from the authorised
# re-approve route and nowhere else: never from the evaluator, a tick or any other background path.
REAPPROVE_CALLERS = {"policy_store.cpp", "policy_admin_routes.cpp"}
REAPPROVE_CALL = re.compile(r"reapprove_fragment\s*\(")

# The two-argument PolicyEvaluator::remediate is the SYSTEM caller (no operator, no visibility
# filter). Nothing outside the evaluator itself may call it from production code.
SYSTEM_REMEDIATE = re.compile(r"(?:->|\.)remediate\(\s*[^,()]+,\s*[^,()]+\)")

CALL = re.compile(r"create_fragment\s*\(")
EMPTY_SNAPSHOT = re.compile(r'""\s*\)|/\*\s*instruction_pairs\s*=\s*\*/\s*""')
WRITE_SQL = re.compile(r"(INSERT\s+INTO|UPDATE)\s+(?:policy_store\.)?policy_fragments\b", re.I)

# Files allowed to hold a write to policy_fragments, and how many writes each may hold.
ALLOWED_WRITERS = {
    "policy_store.cpp": 3,  # create_fragment INSERT, migration v5 UPDATE, re-approve UPDATE
}


def balanced(text, start):
    depth, i = 1, start
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced")


def production_calls():
    for path in sorted(SRC.glob("*.cpp")):
        text = path.read_text(encoding="utf-8")
        for m in CALL.finditer(text):
            # Skip the definition and declarations: a call has a receiver before it.
            before = text[max(0, m.start() - 3):m.start()]
            if not (before.endswith("->") or before.endswith(".")):
                continue
            end = balanced(text, m.end())
            yield path.name, text[:m.start()].count("\n") + 1, text[m.end():end]


def main():
    failures = []

    calls = list(production_calls())
    if not calls:
        failures.append("found no production caller of create_fragment (the scan is broken)")
    for name, line, args in calls:
        if EMPTY_SNAPSHOT.search(args + ")"):
            failures.append(f"{name}:{line}: create_fragment is passed an empty snapshot literal")

    writers = {}
    for path in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        n = len(WRITE_SQL.findall(path.read_text(encoding="utf-8")))
        if n:
            writers[path.name] = n
    for name, n in writers.items():
        allowed = ALLOWED_WRITERS.get(name, 0)
        if n > allowed:
            failures.append(f"{name}: {n} write(s) to policy_fragments, {allowed} allowed")

    for path in sorted(SRC.glob("*.cpp")):
        if path.name == "policy_evaluator.cpp":
            continue
        for m in SYSTEM_REMEDIATE.finditer(path.read_text(encoding="utf-8")):
            failures.append(f"{path.name}: the system-caller remediate(id, ids) is called from "
                            f"production code ({m.group(0)!r}); an operator route passes the operator")

    for path in sorted(SRC.glob("*.cpp")):
        if path.name in REAPPROVE_CALLERS:
            continue
        if REAPPROVE_CALL.search(path.read_text(encoding="utf-8")):
            failures.append(f"{path.name}: calls reapprove_fragment; only the authorised re-approve "
                            "route may replace a stored snapshot (never the evaluator or a tick)")

    for name, needle, what in REQUIRED:
        path = SRC / name
        if not path.exists() or needle not in path.read_text(encoding="utf-8"):
            failures.append(f"{name}: missing `{needle}` ({what})")

    if failures:
        print("policy snapshot wiring: FAIL")
        for f in failures:
            print("  " + f)
        return 1
    print(f"policy snapshot wiring: ok ({len(calls)} production call(s), writers {writers})")
    return 0


sys.exit(main())
