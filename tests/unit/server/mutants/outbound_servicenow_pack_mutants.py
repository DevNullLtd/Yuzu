#!/usr/bin/env python3
"""Mutation suite for the shipped ServiceNow pack and the pure layer of the vendor contract suite.

The object under test is the pack's BYTES. Each mutant is one set of text patches applied to a
copy of `content/packs/servicenow-table.json`; the harness emits the patched text as the
`kBundledOutboundPacks` entry of a stub translation unit, so the pack in the tree is never
changed. The contract suite (`tests/unit/server/outbound_contract/test_outbound_contract.cpp`) is
built standalone with the outbound sources it needs and Catch2Main, with
OUTBOUND_CONTRACT_PURE_ONLY defined so the loopback wire cases are compiled out; the transport and
the fake vendor are not part of the build. Every unit except the stub is compiled once; each mutant
recompiles the stub and relinks. The real files are only ever read: their SHA-256 is checked
before and after.

  * The unmodified copy (baseline) must pass, and must run at least one case.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * The pack has two definitions, `create_incident` and `create_normal_change`, so an anchor that
    occurs in both is ambiguous as a pack-wide string. Every patch therefore names the definition
    it applies to: the harness cuts the pack text into one slice per definition (from its `"id"`
    key to the next definition's) and the anchor must occur exactly once inside that slice. A
    patch with no definition (None) is checked against the whole text and is used only for a
    pack-level key.

Mutants 01 to 15 patch `create_incident`. Mutant 14 makes the validator refuse the pack (a
mutation without a class); mutant 15 leaves a parsing pack with one data class changed. Both are
judged by the same run, so the contract suite's pack case must read the declared class and data
class. Mutant 06 changes the 403-404 rule from `ambiguous` to `rejected`, the answer the engine's
table gives for an unmatched 403 or 404, so it is not an equivalent mutant: the rule is the only
thing that makes those two statuses wait for an operator. Mutants 16 to 34 cover the request id
trace, the change request definition and the pack version. No mutant needs a definition the pack
does not ship (only `create_incident` and `create_normal_change` ship).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --vcpkg DIR --report FILE
  python3 <this file> --list        (checks every anchor against the pack; builds nothing)

usage: outbound_servicenow_pack_mutants.py --vcpkg DIR [--cxx CXX] [--only SUBSTR] [--report FILE]
                                           [--list]
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = REPO / "server/core/src"
TESTS = REPO / "tests/unit/server"
CONTRACT = TESTS / "outbound_contract"
FIXTURES = REPO / "tests/unit/fixtures"
PACKS = REPO / "content/packs"
PACK_NAME = "servicenow-table.json"
SOURCES = ("outbound_pack.cpp", "outbound_request_definition.cpp", "outbound_strict_json.cpp",
           "outbound_render.cpp", "outbound_outcome_rules.cpp", "outbound_retry_after.cpp",
           "outbound_conditions.cpp")
CONTRACT_TEST = "test_outbound_contract.cpp"
DELIM = "YZMUT"

INC = "create_incident"
CHG = "create_normal_change"

RULE_403_404 = '{"status_lo": 403, "status_hi": 404, "outcome": "ambiguous"}'

# name, [(definition id or None for the whole text, old, new)]
MUTANTS = [
    ("01-delivered-range-moved-to-200", [
        (INC, '"status_lo": 201, "status_hi": 201,', '"status_lo": 200, "status_hi": 200,')]),
    ("02-delivered-rule-outcome-rejected", [
        (INC, '"outcome": "delivered"', '"outcome": "rejected"')]),
    ("03-401-rule-outcome-rejected", [
        (INC, '"outcome": "auth_failed"', '"outcome": "rejected"')]),
    ("04-429-rule-outcome-ambiguous", [
        (INC, '"outcome": "throttled"', '"outcome": "ambiguous"')]),
    ("05-400-rule-outcome-ambiguous", [
        (INC, '{"status_lo": 400, "status_hi": 400, "outcome": "rejected"}',
         '{"status_lo": 400, "status_hi": 400, "outcome": "ambiguous"}')]),
    ("06-403-404-rule-outcome-rejected", [
        (INC, RULE_403_404, RULE_403_404.replace("ambiguous", "rejected"))]),
    ("07-reference-pointer-sys-id", [
        (INC, '"pointer": "/result/number", "is_reference"',
         '"pointer": "/result/sys_id", "is_reference"')]),
    ("08-reference-flag-removed", [
        (INC, ', "is_reference": true', "")]),
    ("09-path-segment-changed", [
        (INC, '"table", "incident"]', '"table", "problem"]')]),
    ("10-query-constant-narrowed", [
        (INC, '"value": "number,sys_id"', '"value": "number"')]),
    ("11-accept-header-removed", [
        (INC, '      "headers": [{"name": "Accept", "value": ["application/json"]}],\n', "")]),
    ("12-short-description-bound-widened", [
        (INC, '"max_len": 160', '"max_len": 4000')]),
    ("13-urgency-upper-bound-widened", [
        (INC, '"name": "urgency", "type": "integer", "data_class": "operational", '
              '"min": 1, "max": 3',
         '"name": "urgency", "type": "integer", "data_class": "operational", '
         '"min": 1, "max": 5')]),
    ("14-guarantee-removed", [
        (INC, ',\n      "guarantee": {"class": "none"}', "")]),
    ("15-data-class-personal-to-operational", [
        (INC, '"name": "short_description", "type": "string", "data_class": "personal"',
         '"name": "short_description", "type": "string", "data_class": "operational"')]),
    # The request id trace, on the incident.
    ("16-incident-request-id-placeholder-removed", [
        (INC, '        "correlation_id": {"$request_id": true},\n', "")]),
    ("17-incident-correlation-display-changed", [
        (INC, '"correlation_display": "Yuzu"', '"correlation_display": "yuzu"')]),
    ("18-incident-correlation-key-renamed", [
        (INC, '"correlation_id": {"$request_id": true}', '"correlation_uid": {"$request_id": true}')]),
    ("19-incident-403-404-rule-removed", [
        (INC, ",\n        " + RULE_403_404, "")]),
    # The change request definition.
    ("20-change-path-segment-changed", [
        (CHG, '"table", "change_request"]', '"table", "change_task"]')]),
    ("21-change-type-emergency", [
        (CHG, '"type": "normal"', '"type": "emergency"')]),
    ("22-change-assignment-group-bound-widened", [
        (CHG, '"max_len": 32', '"max_len": 4000')]),
    ("23-change-risk-upper-bound-widened", [
        (CHG, '"min": 2, "max": 4', '"min": 2, "max": 40')]),
    ("24-change-403-404-rule-outcome-rejected", [
        (CHG, RULE_403_404, RULE_403_404.replace("ambiguous", "rejected"))]),
    ("25-change-403-404-rule-removed", [
        (CHG, ",\n        " + RULE_403_404, "")]),
    ("26-change-request-id-placeholder-removed", [
        (CHG, '        "correlation_id": {"$request_id": true},\n', "")]),
    ("27-change-assignment-group-data-class-personal", [
        (CHG, '"name": "assignment_group", "type": "string", "data_class": "operational"',
         '"name": "assignment_group", "type": "string", "data_class": "personal"')]),
    ("28-change-short-description-bound-widened", [
        (CHG, '"max_len": 160', '"max_len": 4000')]),
    ("29-change-delivered-rule-outcome-rejected", [
        (CHG, '"outcome": "delivered"', '"outcome": "rejected"')]),
    ("30-change-401-rule-outcome-rejected", [
        (CHG, '"outcome": "auth_failed"', '"outcome": "rejected"')]),
    ("31-change-reference-pointer-sys-id", [
        (CHG, '"pointer": "/result/number", "is_reference"',
         '"pointer": "/result/sys_id", "is_reference"')]),
    ("32-change-guarantee-removed", [
        (CHG, ',\n      "guarantee": {"class": "none"}', "")]),
    ("33-pack-version-lowered", [
        (None, '"version": 3,', '"version": 2,')]),
    ("34-change-risk-lower-bound-lowered", [
        (CHG, '"min": 2, "max": 4', '"min": 1, "max": 4')]),
]

STUB = """#include "bundled_content.hpp"
namespace yuzu::server {{
extern const std::vector<std::pair<std::string, std::string>> kBundledOutboundPacks = {{
    {{"{name}", R"{d}({text}){d}"}},
}};
}}
"""


def real_files():
    files = sorted(SRC.glob("outbound_*")) + [SRC / "bundled_content.hpp", PACKS / PACK_NAME]
    files += sorted(p for p in CONTRACT.glob("*") if p.is_file())
    files += sorted(p for p in FIXTURES.rglob("*") if p.is_file())
    files += [TESTS / "outbound_test_support.hpp", TESTS / "outbound_header_names.hpp"]
    return [p for p in files if p.is_file()]


def hashes():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in real_files()}


def definition_span(text, def_id):
    """(start, end) of the slice of `text` that belongs to definition `def_id`: from its `"id"`
    key to the next definition's `"id"` key, or to the end of the text for the last one."""
    key = f'"id": "{def_id}"'
    if text.count(key) != 1:
        raise ValueError(f"definition {def_id}: id found {text.count(key)} times")
    start = text.index(key)
    nxt = text.find('"id": "', start + len(key))
    return start, len(text) if nxt == -1 else nxt


def patch(text, patches, name):
    """Apply the patches; every anchor must occur exactly once inside its definition's slice (the
    whole text when the patch names no definition)."""
    for def_id, old, new in patches:
        start, end = (0, len(text)) if def_id is None else definition_span(text, def_id)
        part = text[start:end]
        if part.count(old) != 1:
            where = "the pack" if def_id is None else def_id
            raise ValueError(f"{name}: anchor found {part.count(old)} times in {where}: "
                             f"{old[:60]!r}")
        text = text[:start] + part.replace(old, new) + text[end:]
    return text


def stub_text(pack_text):
    if f"){DELIM}\"" in pack_text or not pack_text.isascii():
        raise ValueError("the pack text cannot be embedded in a raw string")
    return STUB.format(name=PACK_NAME, d=DELIM, text=pack_text)


def compile_unit(args, work, unit, out, extra):
    cmd = [args.cxx, "-std=c++23", "-O0", "-pthread", "-c", "-DOUTBOUND_CONTRACT_PURE_ONLY",
           f'-DYUZU_TEST_FIXTURE_DIR="{FIXTURES}"',
           "-I", str(work / "src"), "-I", str(work / "contract"), "-I", str(SRC),
           "-I", str(TESTS), "-I", str(REPO / "tests/unit"), "-I", str(REPO / "sdk/include"),
           "-I", str(REPO / "server/core/include"), "-I", str(REPO / "common/include"),
           "-isystem", str(Path(args.vcpkg) / "include"), *extra, str(unit), "-o", str(out)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise RuntimeError(f"compile of {unit.name} failed:\n{done.stderr[:3000]}")


def link_and_run(args, name, objects, out):
    vcpkg = Path(args.vcpkg)
    cmd = [args.cxx, "-pthread", *map(str, objects), str(vcpkg / "lib/manual-link/libCatch2Main.a"),
           str(vcpkg / "lib/libCatch2.a"),
           # outbound_pack.cpp hashes with OpenSSL EVP; libcrypto goes last so it resolves them
           str(vcpkg / "lib/libcrypto.a"), "-ldl", "-o", str(out)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise RuntimeError(f"{name}: link failed:\n{done.stderr[:3000]}")
    run = subprocess.run([str(out)], capture_output=True, text=True, timeout=600)
    text = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", text, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*?(\d+) failed", text, re.M)
    if bad and run.returncode > 0:
        return int(bad.group(1)), int(bad.group(2))
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{text[-2000:]}")


def prepare(work):
    """Copy the sources and the contract suite into `work`; compile everything but the stub."""
    (work / "src").mkdir()
    (work / "contract").mkdir()
    for p in SRC.glob("outbound_*"):
        (work / "src" / p.name).write_bytes(p.read_bytes())
    (work / "src" / "bundled_content.hpp").write_bytes((SRC / "bundled_content.hpp").read_bytes())
    for p in CONTRACT.glob("*"):
        if p.is_file():
            (work / "contract" / p.name).write_bytes(p.read_bytes())


def objects_for(args, work):
    objs = []
    for f in SOURCES:
        out = work / (Path(f).stem + ".o")
        compile_unit(args, work, work / "src" / f, out, ())
        objs.append(out)
    out = work / "contract_test.o"
    compile_unit(args, work, work / "contract" / CONTRACT_TEST, out, ())
    objs.append(out)
    return objs


def run_one(args, work, base_objs, name, pack_text):
    stub = work / "src" / "stub.cpp"
    stub.write_text(stub_text(pack_text))
    out = work / "stub.o"
    compile_unit(args, work, stub, out, ())
    return link_and_run(args, name, [*base_objs, out], work / "t")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vcpkg")
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only", default="")
    ap.add_argument("--report")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    pack_text = (PACKS / PACK_NAME).read_text(encoding="ascii")
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected:
        print("no mutant matches --only")
        return 2
    if args.list:
        bad = 0
        for name, patches in selected:
            try:
                changed = patch(pack_text, patches, name) != pack_text
                print(f"{name}: anchors ok" if changed else f"{name}: patch changes nothing")
                bad += 0 if changed else 1
            except ValueError as e:
                print(f"{name}: ERROR: {e}")
                bad += 1
        return 1 if bad else 0
    if not args.vcpkg:
        print("--vcpkg is required")
        return 2
    before = hashes()
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work = Path(td)
        prepare(work)
        base_objs = objects_for(args, work)
        cases, failed = run_one(args, work, base_objs, "baseline", pack_text)
        note(f"baseline: {cases} cases, {failed} failed")
        if failed or not cases:
            ok = False
        else:
            for name, patches in selected:
                try:
                    n, f = run_one(args, work, base_objs, name, patch(pack_text, patches, name))
                    verdict = "KILLED (run)" if n == cases and f else f"SURVIVED ({n} cases, {f} failed)"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
    if hashes() != before:
        note("ERROR: a real file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
