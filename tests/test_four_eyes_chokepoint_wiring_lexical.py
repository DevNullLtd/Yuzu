#!/usr/bin/env python3
"""Four-eyes P1 (ADR-1009): lexical pin of the chokepoint wiring.

`classify_and_authorize_dispatch` (agent_registry.hpp) takes the four-eyes mode as a DEFAULTED
trailing argument (`FourEyesMode::NotEnforcing`), so the existing unit tests keep their call
shape. A production call that forgot the argument would silently never enforce. This gate pins:

  1. every call of `classify_and_authorize_dispatch(` in production code (server/core/src; ONLY the
     one definition in agent_registry.hpp is skipped, a call inside that file is judged like any
     other) passes `four_eyes_mode()` as its LAST top-level argument (the arguments are split by
     paren, brace and bracket depth, so a `four_eyes_mode()` inside a lambda argument does not count);
  2. `ApprovalProvenance::StoredContainmentReplay` is STAMPED in exactly one production place, the
     quarantine reconciler's closure `quarantine_replay_dispatch_fn` in server.cpp, and the
     reconciler's `.dispatch_fn` is that closure (the reference sites that only read it, four_eyes_gate.hpp
     and agent_registry.hpp, are named);
  3. `four_eyes_mode()` never reads a null state as off;
  4. `four_eyes_state_->start()` is called exactly once in server.cpp and that call is inside the
     body of `ServerImpl::run()`, never in the constructor (a thread started there can outlive
     the stores it borrows when a later constructor step throws).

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
    """Yield (offset, argument text, is_definition) for every `name(`, the argument text up to its
    balanced ')'. A definition is a span whose ')' is followed by '{'."""
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\(", code):
        i, depth = m.end(), 1
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        rest = code[i:].lstrip()
        yield m.start(), code[m.end():i - 1], rest.startswith("{")


_CHAR_LITERAL = re.compile(r"'(?:\\.|[^\\'])'")


def top_level_args(args: str) -> list[str]:
    """Split an argument list at commas that sit at paren/brace/bracket depth 0. The text is
    already comment- and string-masked; a char literal such as '(' is skipped. Template commas
    are not modelled (a split there only makes the check stricter, never looser)."""
    out: list[str] = []
    depth, start, i = 0, 0, 0
    while i < len(args):
        c = args[i]
        if c == "'" and (i == 0 or not args[i - 1].isalnum()):
            m = _CHAR_LITERAL.match(args, i)
            if m:
                i = m.end()
                continue
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(args[start:i])
            start = i + 1
        i += 1
    out.append(args[start:])
    return [a.strip() for a in out]


_MODE_ARG = re.compile(r"four_eyes_mode\s*\(\s*\)")


def matching_brace(code: str, open_idx: int) -> int:
    """Index of the '}' that closes the '{' at open_idx (masked code), or -1."""
    depth, i = 0, open_idx
    while i < len(code):
        c = code[i]
        if c == "'" and (i == 0 or not code[i - 1].isalnum()):
            m = _CHAR_LITERAL.match(code, i)
            if m:
                i = m.end()
                continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def check(sources: dict[str, str]) -> list[str]:
    errs: list[str] = []
    calls = 0
    definitions = 0
    for rel, text in sorted(sources.items()):
        code = masked(text)
        for off, args, is_definition in call_spans(code, "classify_and_authorize_dispatch"):
            line = code.count("\n", 0, off) + 1
            if rel == DEFINITION and is_definition:
                definitions += 1
                continue
            calls += 1
            last = top_level_args(args)[-1]
            if not _MODE_ARG.fullmatch(last):
                errs.append(f"{rel}:{line}: classify_and_authorize_dispatch call does not pass four_eyes_mode() "
                            f"as its last top-level argument")
    if definitions != 1:
        errs.append(f"expected exactly one definition of classify_and_authorize_dispatch in {DEFINITION}, "
                    f"found {definitions}")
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
    starts = [m.start() for m in re.finditer(r"\bfour_eyes_state_\s*->\s*start\s*\(\s*\)", server)]
    run_m = re.search(r"\bvoid\s+run\s*\(\s*\)\s*override\s*\{", server)
    run_end = matching_brace(server, run_m.end() - 1) if run_m else -1
    if len(starts) != 1:
        errs.append(f"server.cpp: four_eyes_state_->start() must be called exactly once, found {len(starts)}")
    elif not run_m or run_end < 0 or not (run_m.end() < starts[0] < run_end):
        errs.append("server.cpp: four_eyes_state_->start() must be inside ServerImpl::run(), not the constructor")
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
    reg = real[DEFINITION]
    call_in_registry = reg + (
        "\ninline void probe_helper() {\n"
        "    (void)classify_and_authorize_dispatch(registry, caller, p, a, fn, nullptr);\n}\n")
    d = dict(real)
    d[DEFINITION] = call_in_registry
    if not check(d):
        fails.append("self-test: a call without the mode inside agent_registry.hpp was not reported")
    lambda_only = srv + (
        "\nvoid probe_lambda() {\n"
        "    (void)yuzu::server::detail::classify_and_authorize_dispatch(\n"
        "        reg, caller, p, a,\n"
        "        [this](std::string_view x, std::string_view y, int z) { return four_eyes_mode() == m; },\n"
        "        nullptr);\n}\n")
    if not check(mutated(lambda_only)):
        fails.append("self-test: a four_eyes_mode() only inside the has_permission lambda was not reported")
    good_tail = srv + (
        "\nvoid probe_ok() {\n"
        "    (void)yuzu::server::detail::classify_and_authorize_dispatch(\n"
        "        reg, caller, p, a, [](auto, auto, auto) { return true; }, nullptr,\n"
        "        four_eyes_mode() /* trailing comment */);\n}\n")
    if check(mutated(good_tail)):
        fails.append("self-test: a correct last argument with a trailing comment was reported")
    ctor_start = srv.replace(
        "if (four_eyes_state_->boot())\n                    startup_failed_ = true;",
        "if (four_eyes_state_->boot())\n                    startup_failed_ = true;\n                else\n"
        "                    four_eyes_state_->start();", 1)
    if ctor_start == srv:
        fails.append("self-test: mutation 'start in the constructor' did not apply")
    elif not check(mutated(ctor_start)):
        fails.append("self-test: a second start() in the constructor was not reported")
    moved = srv.replace("four_eyes_state_->start();", "four_eyes_state_->stop();", 1)
    if moved == srv:
        fails.append("self-test: mutation 'no start' did not apply")
    elif not check(mutated(moved)):
        fails.append("self-test: a missing start() was not reported")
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
