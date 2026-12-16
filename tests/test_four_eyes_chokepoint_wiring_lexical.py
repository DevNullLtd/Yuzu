#!/usr/bin/env python3
"""Four-eyes P1 (ADR-1009): lexical pin of the chokepoint wiring.

`classify_and_authorize_dispatch` (agent_registry.hpp) takes the four-eyes mode as a DEFAULTED
trailing argument (`FourEyesMode::NotEnforcing`), so the existing unit tests keep their call
shape. A production call that forgot the argument would silently never enforce. This gate pins:

  1. every call of `classify_and_authorize_dispatch(` in production code (server/core/src, the
     definition in agent_registry.hpp excepted) passes `four_eyes_mode()` inside the call;
  2. `ApprovalProvenance::StoredContainmentReplay` is STAMPED in exactly one production place, the
     quarantine reconciler's closure `quarantine_replay_dispatch_fn` in server.cpp, and the
     reconciler's `.dispatch_fn` is that closure (the reference sites that only read it, four_eyes_gate.hpp
     and agent_registry.hpp, are named);
  3. `four_eyes_mode()` never reads a null state as off.

Code only: comments and string contents are masked (cpp_lex_helper.code_only), so a name in a
comment cannot satisfy a pin. Best effort: a macro, an alias or a call through a function pointer
is invisible to it. Carries an in-memory mutation self-test; no build needed.
"""
import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC = ROOT / "server/core/src"
DEFINITION = "agent_registry.hpp"
REPLAY_READERS = {"four_eyes_gate.hpp", "agent_registry.hpp", "dispatch_caller.hpp"}


@functools.lru_cache(maxsize=None)
def masked(text: str) -> str:
    return lexh.code_only(text)


def call_spans(code: str, name: str):
    """Yield (offset, argument text) for every `name(` call, the argument text up to its balanced ')'."""
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\(", code):
        i, depth = m.end(), 1
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        yield m.start(), code[m.end():i - 1]


def check(sources: dict[str, str]) -> list[str]:
    errs: list[str] = []
    calls = 0
    for rel, text in sorted(sources.items()):
        code = masked(text)
        for off, args in call_spans(code, "classify_and_authorize_dispatch"):
            line = code.count("\n", 0, off) + 1
            if rel == DEFINITION:
                continue
            calls += 1
            if not re.search(r"\bfour_eyes_mode\s*\(\s*\)", args):
                errs.append(f"{rel}:{line}: classify_and_authorize_dispatch call does not pass four_eyes_mode()")
    if calls < 2:
        errs.append(f"expected at least the two server.cpp chokepoint calls, found {calls}")

    stamps = []
    for rel, text in sorted(sources.items()):
        code = masked(text)
        for m in re.finditer(r"\bStoredContainmentReplay\b", code):
            line = code.count("\n", 0, m.start()) + 1
            if rel in REPLAY_READERS:
                continue
            stamps.append((rel, line, m.start(), code))
    if len(stamps) != 1:
        errs.append(f"StoredContainmentReplay must be stamped exactly once outside {sorted(REPLAY_READERS)}, "
                    f"found {[(r, l) for r, l, _, _ in stamps]}")
    else:
        rel, line, off, code = stamps[0]
        start = code.rfind("quarantine_replay_dispatch_fn", 0, off)
        if rel != "server.cpp" or start < 0 or code.count("};", start, off) != 0:
            errs.append(f"{rel}:{line}: StoredContainmentReplay is stamped outside quarantine_replay_dispatch_fn")

    server = masked(sources.get("server.cpp", ""))
    m = re.search(r"QuarantineContainmentReconciler::Deps\s*\{(.*?)\}\s*\)", server, re.S)
    if not m or not re.search(r"\.dispatch_fn\s*=\s*quarantine_replay_dispatch_fn\b", m.group(1)):
        errs.append("server.cpp: the quarantine reconciler's .dispatch_fn is not quarantine_replay_dispatch_fn")
    if not re.search(r"four_eyes_state_\s*\?\s*four_eyes_state_\s*->\s*mode\s*\(\s*\)\s*:"
                     r"\s*yuzu::server::FourEyesMode::StateUnknown", server):
        errs.append("server.cpp: four_eyes_mode() must read a null state as FourEyesMode::StateUnknown")
    return errs


def load() -> dict[str, str]:
    """Only files that name either symbol can matter; server.cpp always (the reconciler pin)."""
    out = {}
    for p in SRC.glob("*.[ch]pp"):
        text = p.read_text(encoding="utf-8")
        if p.name == "server.cpp" or "classify_and_authorize_dispatch" in text or "StoredContainmentReplay" in text:
            out[p.name] = text
    return out


def selftest(real: dict[str, str]) -> list[str]:
    fails: list[str] = []
    if check(real):
        return ["self-test: the real sources were already reported"]
    srv = real["server.cpp"]

    def mutated(new_srv: str) -> dict[str, str]:
        d = dict(real)
        d["server.cpp"] = new_srv
        return d

    muts = {
        "drop the mode at the send path": srv.replace("four_eyes_mode()); // four-eyes P1: every production", "); //", 1),
        "drop the mode at the dry run": srv.replace("/*parameters=*/nullptr, four_eyes_mode());", "/*parameters=*/nullptr);", 1),
        "reconciler on command_dispatch_fn": srv.replace(".dispatch_fn = quarantine_replay_dispatch_fn,", ".dispatch_fn = command_dispatch_fn,", 1),
        "null reads as off": srv.replace("yuzu::server::FourEyesMode::StateUnknown;", "yuzu::server::FourEyesMode::NotEnforcing;", 1),
        "second stamp": srv + "\nauto x = yuzu::server::ApprovalProvenance::StoredContainmentReplay;\n",
    }
    for name, text in muts.items():
        if text == srv:
            fails.append(f"self-test: mutation '{name}' did not apply")
        elif not check(mutated(text)):
            fails.append(f"self-test: mutation '{name}' was not reported")
    quiet = srv + "\n// classify_and_authorize_dispatch(x) StoredContainmentReplay\nconst char* s = \"StoredContainmentReplay\";\n"
    if check(mutated(quiet)):
        fails.append("self-test: a comment or a string was reported")
    return fails


def main() -> int:
    real = load()
    errs = selftest(real) + check(real)
    for e in errs:
        print("FAIL:", e)
    if errs:
        return 1
    print("four-eyes chokepoint wiring lexical gate: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
