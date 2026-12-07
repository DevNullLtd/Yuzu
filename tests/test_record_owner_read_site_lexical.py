#!/usr/bin/env python3
"""Static lexical gate: `DispatchCaller::record_owner` is stamped in one place and read in one (#9163).

`DispatchCaller::record_owner` (server/core/src/dispatch_caller.hpp) is the owner string written to
`command_execution.owner_key` for a dispatch, so a later result poll can bind a stored row to the
session that dispatched it. It is a RECORDING field, never an authorization input: nothing may
branch on it, and a second reader would make it one. BEST-EFFORT TRIPWIRE, not proof. On
comment-stripped text with string contents blanked, over every .cpp/.hpp under server/ and
common/ (unit tests live under tests/ and are not scanned):

  1. `record_owner` (the whole word) appears in exactly three places and nowhere else:
       * the field declaration `std::string record_owner{}` in dispatch_caller.hpp (once);
       * the stamp `.record_owner = yuzu::server::record_owner_of(yuzu::server::execution_owner_key(sess))`
         in server.cpp, inside the body of `derive_dispatch_caller(const auth::Session& sess)` (once);
       * the read `caller.record_owner` in server.cpp, as the LAST argument of the one
         `agent_service_.record_command_dispatch(` call (once);
  2. `record_owner_of(` is called exactly once in production code (the stamp above); the
     declarations in execution_scope_rules.hpp (the friend and the definition) are the only other
     occurrences.

A reader added anywhere else (an authorization check, a copy into another caller, a log line) fails
here and needs this gate, the `DispatchCaller::record_owner` doc comment and a review. The
self-test mutates the real sources in memory: a second read in another file, a second read in
server.cpp, the read moved off the record call, the stamp removed, a second stamp, a second
`record_owner_of(` call and a removed field declaration.

A pattern that stops matching fails loudly, so a rename or reformat cannot pass vacuously.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = "server/core/src/server.cpp"
CALLER_HPP = "server/core/src/dispatch_caller.hpp"
RULES_HPP = "server/core/src/execution_scope_rules.hpp"

STAMP = (r"\.record_owner = yuzu::server::record_owner_of\(yuzu::server::execution_owner_key\(sess\)\)")
READ_CALL = (r"agent_service_\.record_command_dispatch\([^;]*?,\s*record_latch,\s*caller\.record_owner\)\s*;")
DERIVE_HDR = r"DispatchCaller derive_dispatch_caller\(const auth::Session& sess\)\s*\{"


def _brace_body(t: str, open_idx: int) -> str:
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == "{":
            d += 1
        elif t[k] == "}":
            d -= 1
            if d == 0:
                return t[open_idx + 1:k]
    return ""


def load() -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("server", "common"):
        for p in sorted((ROOT / sub).rglob("*")):
            if p.suffix in (".cpp", ".hpp") and p.is_file():
                out[p.relative_to(ROOT).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return out


def problems(files: dict[str, str]) -> list[str]:
    errs: list[str] = []
    stamps = reads = decls = 0
    of_calls = 0
    for rel, src in files.items():
        if "record_owner" not in src:
            continue
        t = lexh.code_only(src)
        n_word = len(re.findall(r"\brecord_owner\b", t))
        if rel == CALLER_HPP:
            decls = len(re.findall(r"\bstd::string record_owner\{\}\s*;", t))
            if n_word != decls:
                errs.append(f"{rel}: `record_owner` appears {n_word} time(s) in code; only the field "
                            f"declaration (once) is allowed")
        elif rel == SERVER:
            stamps = len(re.findall(STAMP, t))
            reads = len(re.findall(READ_CALL, t))
            if n_word != stamps + reads:
                errs.append(f"{rel}: `record_owner` appears {n_word} time(s) in code; only the stamp "
                            f"and the read at the record call ({stamps} + {reads} found) are allowed")
            m = re.search(DERIVE_HDR, t)
            body = _brace_body(t, m.end() - 1) if m else ""
            if not m or len(re.findall(STAMP, body)) != 1:
                errs.append(f"{rel}: derive_dispatch_caller must carry the one record_owner stamp "
                            f"`.record_owner = yuzu::server::record_owner_of(yuzu::server::"
                            f"execution_owner_key(sess))` in its body")
        else:
            if n_word:
                errs.append(f"{rel}: reads or names `record_owner` ({n_word}x); it is read only at the "
                            f"record call in server.cpp")
    if decls != 1:
        errs.append(f"{CALLER_HPP}: expected exactly one `std::string record_owner{{}};` declaration, found {decls}")
    if stamps != 1:
        errs.append(f"{SERVER}: expected exactly one record_owner stamp, found {stamps}")
    if reads != 1:
        errs.append(f"{SERVER}: expected exactly one `caller.record_owner` read as the last argument of "
                    f"agent_service_.record_command_dispatch(, found {reads}")
    for rel, src in files.items():
        if "record_owner_of" not in src:
            continue
        t = lexh.code_only(src)
        calls = len(re.findall(r"\brecord_owner_of\s*\(\s*(?:yuzu::server::)?execution_owner_key\s*\(", t))
        any_use = len(re.findall(r"\brecord_owner_of\b", t))
        if rel == RULES_HPP:
            if calls:
                errs.append(f"{rel}: must not call record_owner_of(execution_owner_key(...))")
            continue
        of_calls += calls
        if any_use != calls:
            errs.append(f"{rel}: names record_owner_of {any_use}x but only {calls} are the stamp call; "
                        f"a general use of the adapter is a security decision")
    if of_calls != 1:
        errs.append(f"expected exactly one record_owner_of(execution_owner_key(...)) call in production "
                    f"code (the derive_dispatch_caller stamp), found {of_calls}")
    return errs


def self_test(files: dict[str, str]) -> list[str]:
    errs: list[str] = []
    if problems(files):
        return ["self-test: the real sources were already reported"]

    def expect_fail(name: str, rel: str, old: str, new: str) -> None:
        text = files[rel]
        if old not in text:
            errs.append(f"self-test: anchor for '{name}' is not in {rel}")
            return
        mutated = {**files, rel: text.replace(old, new, 1)}
        if not problems(mutated):
            errs.append(f"self-test: {name} was not reported")

    stamp = ("yuzu::server::record_owner_of(yuzu::server::execution_owner_key(sess))")
    expect_fail("a second read in another file", "server/core/src/rest_api_v1.cpp",
                "#include", "#include <string>\nstatic std::string leak_owner(const yuzu::server::DispatchCaller& c) "
                "{ return c.record_owner; }\n#include", )
    expect_fail("a second read in server.cpp", SERVER, "caller.record_owner);",
                "caller.record_owner); if (!caller.record_owner.empty()) { spdlog::info(\"x\"); }")
    expect_fail("the read moved off the record call", SERVER, "record_latch, caller.record_owner);",
                "record_latch, std::string{}); (void)caller.record_owner;")
    expect_fail("the read removed from the record call", SERVER, "record_latch, caller.record_owner);",
                "record_latch);")
    expect_fail("the stamp removed", SERVER, ".record_owner = " + stamp, ".record_owner = std::string{}")
    expect_fail("a second stamp", SERVER, ".record_owner = " + stamp,
                ".record_owner = " + stamp + ", .record_owner = " + stamp)
    expect_fail("a second record_owner_of call", SERVER, ".record_owner = " + stamp,
                ".record_owner = " + stamp + " + yuzu::server::record_owner_of("
                "yuzu::server::execution_owner_key(sess))")
    expect_fail("the adapter used on a bare key", "server/core/src/rest_api_v1.cpp", "#include",
                "#include <string>\nstatic auto k = yuzu::server::record_owner_of(key);\n#include")
    expect_fail("the field declaration removed", CALLER_HPP, "std::string record_owner{};", "")
    expect_fail("a second field declaration", CALLER_HPP, "std::string record_owner{};",
                "std::string record_owner{}; std::string record_owner{};")
    return errs


def main() -> int:
    files = load()
    errs = self_test(files) + problems(files)
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("record_owner read-site lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
