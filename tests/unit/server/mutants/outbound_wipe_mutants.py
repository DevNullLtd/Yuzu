#!/usr/bin/env python3
"""Mutation suite for what the token call, the answer parser, the strict JSON parser and the
credential injector leave in the memory they free (outbound REST engine).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The token module, the strict JSON parser and the CA bundle reader, and the freed-block test
(test_outbound_injection_freed.cpp, which replaces the global operator new and delete and looks
at every block released while it is armed), are compiled with the compile commands of an existing
build directory, the runner's own main, and linked against that build's libraries; only those
objects come from the copy. The injector is a header and is compiled into the test from the copy.
The real files are only ever read: their SHA-256 is checked before and after the run.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * The build directory must be one without a sanitizer: the test owns the allocator.
  * No test of these units needs Postgres.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_wipe_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build: apply every patch of every mutant to the real file in memory (an
                    anchor that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_token", "outbound_strict_json", "outbound_tls"))
TESTS = ("tests/unit/test_runner_main.cpp", "tests/unit/server/test_outbound_injection_freed.cpp")

# name, file under server/core/src, [(old, new)]. Every anchor must occur exactly once.
MUTANTS = [
    ("01-token-request-not-wiped", "outbound_token.cpp", [
        ("    const RequestWipe wipe_request{*request};\n", "")]),
    ("02-token-answer-body-not-wiped", "outbound_token.cpp", [
        ("    const StringWipe wipe_body{sent.core.response_body};\n", "")]),
    ("03-answer-tree-not-wiped", "outbound_token.cpp", [
        ("    const TreeWipe wipe_tree{*doc};\n", "")]),
    ("04-answer-tree-wipe-reaches-the-top-level-only", "outbound_strict_json.cpp", [
        ("        for (auto& child : tree)\n            zero_strings(child);",
         "        for (auto& child : tree)\n            if (child.is_string())\n                zero_strings(child);")]),
    ("05-refused-document-keeps-its-partial-tree", "outbound_strict_json.cpp", [
        ("        if (!keep_)\n            zero_strings(root_);", "        if (false)\n            zero_strings(root_);")]),
    # The guard cannot make this one: `return root;` moves the tree out, so a guard that zeroes
    # `root_` after the return reaches a tree that is empty and the answer is as it was. The mutant
    # zeroes the tree before it is returned.
    ("06-accepted-document-is-zeroed-too", "outbound_strict_json.cpp", [
        ("    wipe.keep();\n    return root;", "    zero_strings(root);\n    wipe.keep();\n    return root;")]),
    ("07-zeroing-writes-nothing", "outbound_strict_json.cpp", [
        ("        ::yuzu::secure_zero(tree.get_ref<std::string&>());",
         "        static_cast<void>(tree.get_ref<std::string&>());")]),
    ("08-bearer-value-always-fits", "outbound_credential_injection.hpp", [
        ("        return secret_bytes <= kMaxHeaderValueBytes - kBearerPrefixBytes;",
         "        return true;")]),
    ("09-api-key-value-always-fits", "outbound_credential_injection.hpp", [
        ("        return secret_bytes <= kMaxHeaderValueBytes;", "        return true;")]),
    ("10-basic-value-always-fits", "outbound_credential_injection.hpp", [
        ("        return user_bytes < kMaxBasicJoinedBytes &&\n               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;",
         "        return true;")]),
    ("11-basic-size-ignores-the-user", "outbound_credential_injection.hpp", [
        ("        return user_bytes < kMaxBasicJoinedBytes &&\n               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;",
         "        return secret_bytes <= kMaxBasicJoinedBytes - 1;")]),
    ("12-basic-size-limit-too-wide", "outbound_credential_injection.hpp", [
        ("inline constexpr std::size_t kMaxBasicJoinedBytes = (kMaxHeaderValueBytes - 6) / 4 * 3;",
         "inline constexpr std::size_t kMaxBasicJoinedBytes = (kMaxHeaderValueBytes - 6) / 4 * 3 + 3;")]),
    ("13-bearer-prefix-not-counted", "outbound_credential_injection.hpp", [
        ("inline constexpr std::size_t kBearerPrefixBytes = 7;",
         "inline constexpr std::size_t kBearerPrefixBytes = 0;")]),
    ("14-bearer-size-not-asked-before-the-build", "outbound_credential_injection.hpp", [
        ("        if (!value_fits(scheme, 0, credential.secret.size()) ||\n            !visible_ascii_secret(credential.secret))\n            return std::unexpected(InjectFault::BadCredentialBytes);\n        value.reserve(kBearerPrefixBytes",
         "        if (!visible_ascii_secret(credential.secret))\n            return std::unexpected(InjectFault::BadCredentialBytes);\n        value.reserve(kBearerPrefixBytes")]),
    ("15-basic-size-not-asked-before-the-build", "outbound_credential_injection.hpp", [
        ("        if (!value_fits(scheme, credential.user.size(), credential.secret.size()))\n            return std::unexpected(InjectFault::BadCredentialBytes);\n",
         "")]),
    ("16-ca-block-copy-not-sized-for-its-line-end", "outbound_tls.cpp", [
        ("    std::string text;\n    text.reserve(block.size() + 1);\n    text.append(block);\n    text.push_back('\\n');\n",
         "    std::string text(block);\n    text.push_back('\\n');\n")]),
    ("17-ca-block-copy-not-wiped", "outbound_tls.cpp", [
        ("    const CleanseOnExit cleanse(text);\n", "")]),
]


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*"))
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                              timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"compile of {rel} failed:\n{done.stderr[:3000]}")

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


def build_and_run(build, args, work, name, target, patches, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (target.endswith(".cpp")
                                                     and Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=900)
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
    """Resolve every patch against the real file with no build. True when every anchor is found
    exactly once and every patch changes its file."""
    ok = True
    for name, target, patches in selected:
        try:
            before = (REPO / SRC / target).read_text(encoding="utf-8")
            if patch(before, patches, name) == before:
                raise ValueError(f"{name}: the patch of {target} changed nothing")
            print(f"{name}: anchors ok ({target})")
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
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]]) else 1
    if args.build is None:
        ap.error("--build is required (except with --check-anchors)")
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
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
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            pass
        else:
            for name, target, patches in selected:
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
