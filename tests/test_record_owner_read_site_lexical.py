#!/usr/bin/env python3
"""Static lexical gate: `DispatchCaller::record_owner` is written in one place, stamped from two and read in one (#9163, #9703).

`DispatchCaller::record_owner` (server/core/src/dispatch_caller.hpp) is the owner string written to
`command_execution.owner_key` for a dispatch, so a later result poll can bind a stored row to the
session that dispatched it. It is a RECORDING field, never an authorization input: nothing may
branch on it, and a second reader would make it one. BEST-EFFORT TRIPWIRE, not proof. On
comment-stripped text with string contents blanked, over every .cpp/.hpp under server/ and
common/ (unit tests live under tests/ and are not scanned):

  1. `record_owner` (the whole word) appears in exactly three places and nowhere else:
       * the field declaration `std::string record_owner{}` in dispatch_caller.hpp (once);
       * the write `caller.record_owner = record_owner_of(execution_owner_key(sess))` in
         execution_scope_rules.hpp, inside the body of `stamp_record_owner(DispatchCaller&,
         const auth::Session&)` (once);
       * the read `caller.record_owner` in server.cpp, as the LAST argument of the one
         `agent_service_.record_command_dispatch(` call (once);
  2. `record_owner_of(execution_owner_key(` is called exactly once in production code, inside
     `stamp_record_owner` (the write above); the friend and the definition in
     execution_scope_rules.hpp are the only other occurrences of `record_owner_of`;
  3. `stamp_record_owner` is CALLED exactly twice, both in server.cpp: once in the body of
     `derive_dispatch_caller(const auth::Session& sess)` and once in the body of
     `derive_live_dispatch_caller(const auth::Session& sess)`, the two sanctioned derivations. It
     is named in no other file. The second is held NARROW: its body is exactly the system caller
     (`DispatchCaller{.system = true}`: no principal, no `exec_visible`, no elevation field), the
     stamp and the return, and it is named only by its definition and the two live-panel wiring
     lambdas (the DexRoutes and DeviceRoutes dispatch closures).

A reader or writer added anywhere else (an authorization check, a copy into another caller, a log
line, a third stamping derivation) fails here and needs this gate, the `DispatchCaller::record_owner`
doc comment and a review. The self-test mutates the real sources in memory: a second read in
another file, a second read in server.cpp, the read moved off the record call, the write removed or
duplicated, a second `record_owner_of(` call, a removed field declaration, a third stamping call,
a stamping call in another file, a missing stamp in either derivation, and a live derivation that
gains a field.

A pattern that stops matching fails loudly, so a rename or reformat cannot pass vacuously.
"""
import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = "server/core/src/server.cpp"
CALLER_HPP = "server/core/src/dispatch_caller.hpp"
RULES_HPP = "server/core/src/execution_scope_rules.hpp"

WRITE = (r"\bcaller\.record_owner = record_owner_of\(execution_owner_key\(sess\)\)\s*;")
READ_CALL = (r"agent_service_\.record_command_dispatch\([^;]*?,\s*record_latch,\s*caller\.record_owner\)\s*;")
STAMP_HDR = (r"inline void stamp_record_owner\(DispatchCaller& caller, const auth::Session& sess\)\s*\{")
DERIVE_HDR = r"DispatchCaller derive_dispatch_caller\(const auth::Session& sess\)\s*\{"
LIVE_HDR = r"DispatchCaller derive_live_dispatch_caller\(const auth::Session& sess\)\s*\{"
STAMP_CALL = r"\bstamp_record_owner\(\s*caller\s*,\s*sess\s*\)"
# The two wiring lambdas (DexRoutes and DeviceRoutes dispatch closures) derive the live caller from
# THEIR OWN session parameter, named `sess`, and forward it through command_dispatch_caller_fn: an
# argument of `auth::Session{}`, another variable or nothing at all would compile or stamp the wrong
# operator (QE-P2-2). The literal `""` is the execution id (its comment is stripped by `_code`).
LIVE_LAMBDA = (r"\[this, command_dispatch_caller_fn\]\(\s*const (?:yuzu::server::)?auth::Session& sess,"
               r"[^{}]*?\)\s*->\s*(?:yuzu::server::)?ConfinedDispatchOutcome\s*\{\s*"
               r"return command_dispatch_caller_fn\(plugin, action, agent_ids, scope_expr, parameters,\s*"
               r"\"\",\s*derive_live_dispatch_caller\(sess\)\);\s*\}")
# command_dispatch_caller_fn itself must hand the CALLER it was given on to dispatch_confined, so the
# stamped `record_owner` reaches the record call in build_classified_command.
CALLER_FN = (r"auto command_dispatch_caller_fn\s*=\s*\[this\]\([^{}]*?const yuzu::server::DispatchCaller& caller\)"
             r"\s*->\s*yuzu::server::ConfinedDispatchOutcome\s*\{\s*return dispatch_confined\(plugin, action, "
             r"agent_ids, scope_expr, parameters,\s*execution_id, caller, false\);\s*\}")
# The live derivation is held to exactly this body (whitespace-normalised): the system caller, the
# stamp, the return. A copied operator field would turn an operator dispatch into a system one.
LIVE_BODY = ("auto caller = yuzu::server::DispatchCaller{.system = true}; "
             "yuzu::server::stamp_record_owner(caller, sess); return caller;")


@functools.lru_cache(maxsize=None)
def _code(src: str) -> str:
    # Memoised: the self-test re-runs `problems` once per mutation, each mutating ONE file, so every
    # unchanged file's comment stripping is paid once.
    return lexh.code_only(src)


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


def _body_after(t: str, hdr: str) -> str | None:
    m = re.search(hdr, t)
    return _brace_body(t, m.end() - 1) if m else None


def problems(files: dict[str, str]) -> list[str]:
    errs: list[str] = []
    writes = reads = decls = 0
    of_calls = 0
    for rel, src in files.items():
        if "record_owner" not in src:
            continue
        t = _code(src)
        n_word = len(re.findall(r"\brecord_owner\b", t))
        if rel == CALLER_HPP:
            decls = len(re.findall(r"\bstd::string record_owner\{\}\s*;", t))
            if n_word != decls:
                errs.append(f"{rel}: `record_owner` appears {n_word} time(s) in code; only the field "
                            f"declaration (once) is allowed")
        elif rel == RULES_HPP:
            writes = len(re.findall(WRITE, t))
            body = _body_after(t, STAMP_HDR)
            if n_word != writes:
                errs.append(f"{rel}: `record_owner` appears {n_word} time(s) in code; only the write "
                            f"inside stamp_record_owner (once) is allowed")
            if body is None or len(re.findall(WRITE, body)) != 1:
                errs.append(f"{rel}: stamp_record_owner must carry the one write "
                            f"`caller.record_owner = record_owner_of(execution_owner_key(sess));` in its body")
        elif rel == SERVER:
            reads = len(re.findall(READ_CALL, t))
            if n_word != reads:
                errs.append(f"{rel}: `record_owner` appears {n_word} time(s) in code; only the read at "
                            f"the record call ({reads} found) is allowed")
        else:
            if n_word:
                errs.append(f"{rel}: reads or names `record_owner` ({n_word}x); it is read only at the "
                            f"record call in server.cpp")
    if decls != 1:
        errs.append(f"{CALLER_HPP}: expected exactly one `std::string record_owner{{}};` declaration, found {decls}")
    if writes != 1:
        errs.append(f"{RULES_HPP}: expected exactly one record_owner write, found {writes}")
    if reads != 1:
        errs.append(f"{SERVER}: expected exactly one `caller.record_owner` read as the last argument of "
                    f"agent_service_.record_command_dispatch(, found {reads}")
    stamp_calls_total = 0
    for rel, src in files.items():
        t = _code(src)
        if "record_owner_of" in t:
            calls = len(re.findall(r"\brecord_owner_of\s*\(\s*(?:yuzu::server::)?execution_owner_key\s*\(", t))
            any_use = len(re.findall(r"\brecord_owner_of\b", t))
            if rel == RULES_HPP:
                # the friend, the definition and the one call in stamp_record_owner
                if calls != 1 or any_use != 3:
                    errs.append(f"{rel}: expected the friend, the definition and exactly one "
                                f"record_owner_of(execution_owner_key(...)) call (3 names, 1 call); found "
                                f"{any_use} names, {calls} calls")
            else:
                if any_use:
                    errs.append(f"{rel}: names record_owner_of {any_use}x; a general use of the adapter "
                                f"is a security decision (only stamp_record_owner may call it)")
            of_calls += calls
        if "stamp_record_owner" in t:
            n = len(re.findall(r"\bstamp_record_owner\b", t))
            if rel == RULES_HPP:
                if n != 1:
                    errs.append(f"{rel}: expected only the stamp_record_owner definition, found {n} names")
            elif rel == SERVER:
                stamp_calls_total += len(re.findall(STAMP_CALL, t))
                if n != 2 or len(re.findall(STAMP_CALL, t)) != 2:
                    errs.append(f"{rel}: stamp_record_owner must be called exactly twice (derive_dispatch_caller "
                                f"and derive_live_dispatch_caller), found {n} names, "
                                f"{len(re.findall(STAMP_CALL, t))} calls")
            else:
                errs.append(f"{rel}: names stamp_record_owner ({n}x); only the two derivations in server.cpp "
                            f"may call it")
    if of_calls != 1:
        errs.append(f"expected exactly one record_owner_of(execution_owner_key(...)) call in production "
                    f"code (inside stamp_record_owner), found {of_calls}")
    st = _code(files[SERVER])
    for name, hdr in (("derive_dispatch_caller", DERIVE_HDR), ("derive_live_dispatch_caller", LIVE_HDR)):
        body = _body_after(st, hdr)
        if body is None or len(re.findall(STAMP_CALL, body)) != 1:
            errs.append(f"{SERVER}: {name} must carry exactly one stamp_record_owner(caller, sess) call in its body")
    live = _body_after(st, LIVE_HDR)
    if live is not None and " ".join(live.split()) != LIVE_BODY:
        errs.append(f"{SERVER}: derive_live_dispatch_caller must be exactly the system caller, the stamp and "
                    f"the return (`{LIVE_BODY}`); it must copy nothing from the session but the owner")
    uses = len(re.findall(r"\bderive_live_dispatch_caller\b", st))
    if uses != 3:
        errs.append(f"{SERVER}: derive_live_dispatch_caller must be named exactly 3 times (its definition and "
                    f"the DexRoutes and DeviceRoutes dispatch closures), found {uses}")
    wired = len(re.findall(LIVE_LAMBDA, st))
    if wired != 2:
        errs.append(f"{SERVER}: expected exactly 2 dispatch closures of the shape `[this, command_dispatch_caller_fn]"
                    f"(const auth::Session& sess, ...) {{ return command_dispatch_caller_fn(..., "
                    f"derive_live_dispatch_caller(sess)); }}` (each deriving from its OWN session parameter), found {wired}")
    if len(re.findall(CALLER_FN, st)) != 1:
        errs.append(f"{SERVER}: command_dispatch_caller_fn must be exactly one closure that forwards its "
                    f"`caller` argument to dispatch_confined (the stamped record_owner rides it)")
    for rel, src in files.items():
        if rel != SERVER and "derive_live_dispatch_caller" in _code(src):
            errs.append(f"{rel}: names derive_live_dispatch_caller; it is wired only from server.cpp")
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

    write = "caller.record_owner = record_owner_of(execution_owner_key(sess));"
    stamp_call = "yuzu::server::stamp_record_owner(caller, sess);"
    expect_fail("a second read in another file", "server/core/src/rest_api_v1.cpp",
                "#include", "#include <string>\nstatic std::string leak_owner(const yuzu::server::DispatchCaller& c) "
                "{ return c.record_owner; }\n#include", )
    expect_fail("a second read in server.cpp", SERVER, "caller.record_owner);",
                "caller.record_owner); if (!caller.record_owner.empty()) { spdlog::info(\"x\"); }")
    expect_fail("the read moved off the record call", SERVER, "record_latch, caller.record_owner);",
                "record_latch, std::string{}); (void)caller.record_owner;")
    expect_fail("the read removed from the record call", SERVER, "record_latch, caller.record_owner);",
                "record_latch);")
    expect_fail("the write removed", RULES_HPP, write, "caller.record_owner = std::string{};")
    expect_fail("a second write", RULES_HPP, write, write + " " + write)
    expect_fail("a write outside stamp_record_owner", SERVER, stamp_call,
                stamp_call + " caller.record_owner = std::string{};")
    expect_fail("a second record_owner_of call", RULES_HPP, write,
                write + " (void)record_owner_of(execution_owner_key(sess));")
    expect_fail("the adapter used on a bare key", "server/core/src/rest_api_v1.cpp", "#include",
                "#include <string>\nstatic auto k = yuzu::server::record_owner_of(key);\n#include")
    expect_fail("the adapter called from server.cpp", SERVER, stamp_call,
                stamp_call + " (void)yuzu::server::record_owner_of(yuzu::server::execution_owner_key(sess));")
    expect_fail("the field declaration removed", CALLER_HPP, "std::string record_owner{};", "")
    expect_fail("a second field declaration", CALLER_HPP, "std::string record_owner{};",
                "std::string record_owner{}; std::string record_owner{};")
    # The two sanctioned derivations: a third stamping call, a stamp elsewhere, a missing stamp.
    expect_fail("a third stamping call in server.cpp", SERVER, "auto caller = yuzu::server::DispatchCaller{.system = true};",
                "auto caller = yuzu::server::DispatchCaller{.system = true}; "
                "{ yuzu::server::DispatchCaller other; yuzu::server::stamp_record_owner(caller, sess); }")
    expect_fail("a stamping call in another file", "server/core/src/rest_api_v1.cpp", "#include",
                "#include <string>\nstatic void s(yuzu::server::DispatchCaller& c, const auth::Session& sess) "
                "{ yuzu::server::stamp_record_owner(c, sess); }\n#include")
    expect_fail("derive_dispatch_caller without the stamp", SERVER,
                "        yuzu::server::stamp_record_owner(caller, sess);\n        return caller;\n    }\n\n    /// #9163/#9703: the SECOND",
                "        return caller;\n    }\n\n    /// #9163/#9703: the SECOND")
    expect_fail("derive_live_dispatch_caller without the stamp", SERVER,
                "auto caller = yuzu::server::DispatchCaller{.system = true};\n        " + stamp_call,
                "auto caller = yuzu::server::DispatchCaller{.system = true};")
    expect_fail("the live derivation copying the principal", SERVER,
                "auto caller = yuzu::server::DispatchCaller{.system = true};\n        " + stamp_call,
                "auto caller = yuzu::server::DispatchCaller{.system = true, .principal = sess.username};\n        "
                + stamp_call)
    expect_fail("the live derivation turned non-system", SERVER,
                "auto caller = yuzu::server::DispatchCaller{.system = true};\n        " + stamp_call,
                "auto caller = yuzu::server::DispatchCaller{.system = false};\n        " + stamp_call)
    expect_fail("the live derivation wired from a third site", SERVER, "/*execution_id=*/\"\",\n",
                "/*execution_id=*/\"\",\n                                                  "
                "(void)derive_live_dispatch_caller(sess),\n")
    live_call = "derive_live_dispatch_caller(sess));\n            },"
    for name, new in (("the wiring lambda stamping from a default-constructed session",
                       "derive_live_dispatch_caller(auth::Session{}));\n            },"),
                      ("the wiring lambda stamping from another variable",
                       "derive_live_dispatch_caller(this_other));\n            },"),
                      ("the wiring lambda dropping the session argument",
                       "derive_live_dispatch_caller());\n            },")):
        expect_fail(name, SERVER, live_call, new)
    expect_fail("command_dispatch_caller_fn dropping the caller", SERVER,
                "execution_id, caller, /*broadcast_on_none=*/false);",
                "execution_id, yuzu::server::DispatchCaller{.system = true}, /*broadcast_on_none=*/false);")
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
