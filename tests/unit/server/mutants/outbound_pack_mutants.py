#!/usr/bin/env python3
"""Mutation suite for outbound pack format v1, the version 4 definition rules (PR 1.2) and the
throttle declaration with its budget reader.

Each mutant is one text patch applied to a COPY of the outbound sources in a fresh temporary
directory, built standalone with the pack, registry and definition test files (Catch2Main, an
empty kBundledOutboundPacks) and run. The real files are only ever read: their SHA-256 is checked
before and after. The one boot mutant is judged by the seam gate's check 13 on the patched
server.cpp text, not by a build.

  * The unmodified copy (baseline) must pass, and must run at least one case.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

Not a meson test: it builds ten binaries, so it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --vcpkg DIR --report FILE

usage: outbound_pack_mutants.py --vcpkg DIR [--cxx CXX] [--only SUBSTR] [--report FILE]
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import hashlib
import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = REPO / "server/core/src"
TESTS = REPO / "tests/unit/server"
SOURCES = ("outbound_pack.cpp", "outbound_request_definition.cpp", "outbound_strict_json.cpp",
           "outbound_retry_after.cpp")
TEST_FILES = ("test_outbound_pack.cpp", "test_outbound_registry.cpp",
              "test_outbound_definition_validate.cpp", "test_outbound_retry_after.cpp",
              "outbound_header_names.hpp", "outbound_sweep_support.hpp")

# name, file, [(old, new)]
MUTANTS = [
    ("01-unknown-key-check-removed", "outbound_pack.cpp", [
        ("            return make_fault(Code::UnknownKey, where);\n    }\n    return std::nullopt;\n}\n\nCheck require_keys",
         "            continue;\n    }\n    return std::nullopt;\n}\n\nCheck require_keys")]),
    ("02-older-registry-accepted", "outbound_pack.cpp", [
        ("registry.get<std::uint64_t>() < kMinOutboundRegistryVersion)",
         "registry.get<std::uint64_t>() < 1)")]),
    ("03-evidence-check-removed", "outbound_pack.cpp", [
        ("if (claimed && !out)", "if (claimed && !out && false)")]),
    ("04-reserved-name-removed", "outbound_registry.hpp", [
        ('"X-Real-IP",', '"X-Real-IP-gone",')]),
    ("05-forwarded-prefix-removed", "outbound_registry.hpp", [
        ('std::string_view{"X-Forwarded-"}', 'std::string_view{"X-Forwarded-gone-"}')]),
    ("06-unused-variable-check-removed", "outbound_request_definition.cpp", [
        ("    if (auto f = check_variables_used(ctx))\n        return f;\n", "")]),
    ("07-header-parts-cap-removed", "outbound_request_definition.cpp", [
        ("if (h.value.size() > kMaxHeaderValueParts)",
         "if (h.value.size() > kMaxHeaderValueParts && false)")]),
    ("08-size-bound-string-off-by-one", "outbound_request_definition.cpp", [
        ("return grow(s.size() + 2);", "return grow(s.size() + 3);")]),
    ("09-definition-count-cap-removed", "outbound_request_definition.cpp", [
        ("if (defs.size() > kMaxDefinitionsPerPack)",
         "if (defs.size() > kMaxDefinitionsPerPack && false)")]),
    # The throttle declaration (outbound_pack.cpp).
    ("11-throttle-reset-not-required", "outbound_pack.cpp", [
        ('    if (auto f = require_keys(t, where, {"reset"}))\n        return f;\n', "")]),
    ("12-throttle-no-count-allowed", "outbound_pack.cpp", [
        ('if (!t.contains("limit") && !t.contains("remaining"))',
         'if (!t.contains("limit") && !t.contains("remaining") && false)')]),
    ("13-throttle-name-length-cap-removed", "outbound_pack.cpp", [
        ("h.size() > kMaxThrottleHeaderNameBytes", "h.size() > 4096")]),
    ("14-throttle-reserved-header-allowed", "outbound_pack.cpp", [
        ("header_reserved(h))", "false)")]),
    ("15-throttle-credential-word-allowed", "outbound_pack.cpp", [
        ("if (holds_word(h, word))", "if (false && holds_word(h, word))")]),
    ("16-throttle-equal-names-allowed", "outbound_pack.cpp", [
        ("if (same(b.limit, b.remaining) || same(b.limit, b.reset) || same(b.remaining, b.reset))",
         "if (false)")]),
    ("17-throttle-equal-names-case-sensitive", "outbound_pack.cpp", [
        ("return !a.empty() && detail::ascii_iequals(a, c);", "return !a.empty() && a == c;")]),
    ("18-throttle-scope-not-read", "outbound_pack.cpp", [
        ('if (t.contains("scope")) {', 'if (false && t.contains("scope")) {')]),
    ("19-throttle-root-key-not-listed", "outbound_pack.cpp", [
        ('"version", "throttle",', '"version",')]),
    # The budget reader (outbound_retry_after.cpp).
    ("20-budget-duplicate-header-allowed", "outbound_retry_after.cpp", [
        ("        if (found != nullptr)\n            return std::nullopt;\n        found = &value;",
         "        found = &value;")]),
    ("21-budget-limit-cap-removed", "outbound_retry_after.cpp", [
        ("out.limit = read_digits(*v, kMaxBudgetCount);",
         "out.limit = read_digits(*v, kMaxBudgetCount * 5);")]),
    ("22-budget-remaining-cap-removed", "outbound_retry_after.cpp", [
        ("out.remaining = read_digits(*v, kMaxBudgetCount);",
         "out.remaining = read_digits(*v, kMaxBudgetCount * 5);")]),
    ("23-budget-epoch-past-not-zero", "outbound_retry_after.cpp", [
        ("std::clamp<std::int64_t>(*n - floor_seconds(now), 0, kCap)",
         "std::clamp<std::int64_t>(*n - floor_seconds(now), -kCap, kCap)")]),
    ("24-budget-epoch-cap-removed", "outbound_retry_after.cpp", [
        ("std::clamp<std::int64_t>(*n - floor_seconds(now), 0, kCap)",
         "std::max<std::int64_t>(*n - floor_seconds(now), 0)")]),
    ("25-budget-delta-cap-removed", "outbound_retry_after.cpp", [
        ("const auto n = read_digits(v, kCap);", "const auto n = read_digits(v, kCap * 100);")]),
    ("26-budget-reset-cut-at-horizon", "outbound_retry_after.cpp", [
        ("constexpr std::int64_t kCap = kMaxRetryAfterSaturation.count();",
         "constexpr std::int64_t kCap = kRetryAfterHorizonCap.count();")]),
    ("27-budget-trim-removed", "outbound_retry_after.cpp", [
        ("const std::string_view v = trim_sp_htab(*found);", "const std::string_view v = *found;")]),
    ("28-budget-length-limit-removed", "outbound_retry_after.cpp", [
        ("    if (v.empty() || v.size() > kMaxValueBytes)\n        return std::nullopt;\n    return v;",
         "    if (v.empty())\n        return std::nullopt;\n    return v;")]),
    ("29-budget-empty-name-matches", "outbound_retry_after.cpp", [
        ("    if (name.empty())\n        return std::nullopt;\n    const std::string* found",
         "    const std::string* found")]),
    ("30-budget-reset-alone-is-no-reading", "outbound_retry_after.cpp", [
        ("found = found || out.reset_in.has_value();", "")]),
    ("31-date-delay-past-not-zero", "outbound_retry_after.cpp", [
        ("std::clamp<std::int64_t>(away, 0, kMaxRetryAfterSaturation.count())",
         "std::clamp<std::int64_t>(away, -1, kMaxRetryAfterSaturation.count())")]),
]
BOOT_MUTANT = ("10-boot-failure-flag-removed", "startup_failed_ = true;", "")

STUB = """#include "bundled_content.hpp"
namespace yuzu::server {
extern const std::vector<std::pair<std::string, std::string>> kBundledOutboundPacks = {};
}
"""


def hashes():
    files = [SRC / "server.cpp"] + sorted(SRC.glob("outbound_*")) + [TESTS / f for f in TEST_FILES]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


def build_and_run(args, name, target, patches):
    """(case count, failed count) of the patched copy; raises on any other outcome."""
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work = Path(td)
        (work / "src").mkdir()
        for p in SRC.glob("outbound_*"):
            shutil.copy(p, work / "src" / p.name)
        shutil.copy(SRC / "bundled_content.hpp", work / "src" / "bundled_content.hpp")
        for f in TEST_FILES:
            shutil.copy(TESTS / f, work / "src" / f)
        (work / "src" / "stub.cpp").write_text(STUB)
        if target:
            path = work / "src" / target
            path.write_text(patch(path.read_text(), patches, name))
        vcpkg = Path(args.vcpkg)
        units = [str(work / "src" / f)
                 for f in SOURCES + tuple(t for t in TEST_FILES if t.endswith(".cpp")) + ("stub.cpp",)]
        cmd = [args.cxx, "-std=c++23", "-O0", "-pthread", "-I", str(work / "src"), "-I", str(SRC),
               "-I", str(REPO / "sdk/include"), "-I", str(REPO / "server/core/include"),
               "-I", str(REPO / "common/include"), "-isystem", str(vcpkg / "include"), *units,
               str(vcpkg / "lib/manual-link/libCatch2Main.a"), str(vcpkg / "lib/libCatch2.a"),
               # outbound_pack.cpp hashes with OpenSSL EVP; libcrypto goes last so it resolves them
               str(vcpkg / "lib/libcrypto.a"), "-ldl", "-o", str(work / "t")]
        build = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        if build.returncode != 0:
            raise RuntimeError(f"{name}: build failed:\n{build.stderr[:3000]}")
        run = subprocess.run([str(work / "t")], capture_output=True, text=True, timeout=600)
        out = run.stdout + run.stderr
        ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
        if ok and run.returncode == 0:
            return int(ok.group(1)), 0
        bad = re.search(r"^test cases:\s+(\d+) \|.*?(\d+) failed", out, re.M)
        if bad and run.returncode > 0:
            return int(bad.group(1)), int(bad.group(2))
        raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def boot_mutant():
    """True when check 13 passes on the real server.cpp and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (SRC / "server.cpp").read_text(encoding="utf-8")
    name, old, new = BOOT_MUTANT
    hook = text.index("load_packs(kBundledOutboundPacks)")
    at = text.index(old, hook)
    mutated = text[:at] + new + text[at + len(old):]
    return not gate.check13(text) and bool(gate.check13(mutated))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vcpkg", required=True)
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only", default="")
    ap.add_argument("--report")
    args = ap.parse_args()
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    boot = args.only in BOOT_MUTANT[0]
    if not selected and not boot:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    lines = [f"commit {commit}"]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    ok = True
    cases, failed = build_and_run(args, "baseline", None, [])
    note(f"baseline: {cases} cases, {failed} failed")
    if failed or not cases:
        ok = False
    else:
        for name, target, patches in selected:
            try:
                n, f = build_and_run(args, name, target, patches)
                verdict = "KILLED (run)" if n == cases and f else f"SURVIVED ({n} cases, {f} failed)"
            except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                verdict = f"ERROR: {e}"
            ok = ok and verdict.startswith("KILLED")
            note(f"{name}: {verdict}")
        if boot:
            killed = boot_mutant()
            ok = ok and killed
            note(f"{BOOT_MUTANT[0]}: {'KILLED (seam gate check 13)' if killed else 'SURVIVED'}")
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
