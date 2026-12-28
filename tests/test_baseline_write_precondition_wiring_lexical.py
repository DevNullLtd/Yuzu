#!/usr/bin/env python3
"""Lexical gate: every production write of a Baseline row carries the version token.

`BaselineStore::mark_deployed`, `BaselineStore::delete_baseline` and
`BaselineStore::update_baseline_atomic` compare the caller's `updated_at` inside the write
statement. The store's parameter defaults to `std::nullopt` (a write that sends none compares
nothing), so it is this gate, not the signature, that requires the token of every production
caller, and a caller can still pass any number. The shared operations
(`guardian_baseline_ops.cpp`) pass the token the caller sent or, when none was sent, the version of
the row the operation itself read, so a Baseline that changes after that read is refused.

The gate requires, in non-test source under `server/core/src`:
  1. the only calls to the three store writes are in `guardian_baseline_ops.cpp` (a new caller is a
     change to review, not a silent addition);
  2. no production code calls the three UNCONDITIONAL store writes (`update_baseline`,
     `set_members`, `set_assignment`) on a Baseline store: they carry no version token, so a new
     caller is a change to review, not a silent addition;
  3. each such call's argument list names `expected_updated_at`, and the two single-statement
     writes (`mark_deployed`, `delete_baseline`) pass it through `value_or(` so an absent token
     falls back to the version the operation read.

LIMITS. Lexical, after comments and string contents are dropped: it proves the call text names the
token, not that the value reaching it is the right one. The behaviour is pinned by the unit tests
(stale token refusals for deploy, delete and update on every surface).
"""
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "server" / "core" / "src"
OPS_FILE = "guardian_baseline_ops.cpp"
STORE_FILES = {"baseline_store.cpp", "baseline_store.hpp"}
WRITES = ("mark_deployed", "delete_baseline", "update_baseline_atomic")
SINGLE_STATEMENT = ("mark_deployed", "delete_baseline")
# Writes with no version token. Matched only on a receiver that names a Baseline store, because
# `set_members` is also an unrelated method on other types.
UNCONDITIONAL = ("update_baseline", "set_members", "set_assignment")
_UNCONDITIONAL_CALL = re.compile(
    r"\b(?:baselines|baseline_store_?)\s*(?:->|\.)\s*(" + "|".join(UNCONDITIONAL) + r")\s*\("
)

_LEX = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', re.DOTALL)
# A store call: a member access (`->` or `.`) to the write, then its argument list.
_CALL = re.compile(r"(?:->|\.)\s*(" + "|".join(WRITES) + r")\s*\(")


def code_only(text: str) -> str:
    """Drop // and /* */ comments and string literal contents in one left-to-right pass."""
    return _LEX.sub(lambda m: '""' if m.group(0).startswith('"') else " ", text)


def arg_list(text: str, open_paren: int) -> str:
    """The text between the parenthesis at `open_paren` and its match."""
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : i]
    return text[open_paren + 1 :]


def calls(text: str):
    """Yield (name, argument text) for each store write call in already-stripped `text`."""
    for m in _CALL.finditer(text):
        yield m.group(1), arg_list(text, m.end() - 1)


def problems_for(filename: str, raw: str):
    out = []
    for m in _UNCONDITIONAL_CALL.finditer(code_only(raw)):
        out.append(f"{filename}: calls {m.group(1)}, a Baseline write with no version token")
    for name, args in calls(code_only(raw)):
        if filename != OPS_FILE:
            out.append(f"{filename}: calls {name}; only {OPS_FILE} may write a Baseline row")
            continue
        if "expected_updated_at" not in args:
            out.append(f"{filename}: {name}(...) does not pass expected_updated_at")
        elif name in SINGLE_STATEMENT and "value_or(" not in args:
            out.append(f"{filename}: {name}(...) must fall back to the version it read (value_or)")
    return out


def selftest() -> None:
    ok = "d.baselines->mark_deployed(id, snap, who, in.expected_updated_at.value_or(b->updated_at));"
    assert not problems_for(OPS_FILE, ok)
    assert problems_for(OPS_FILE, "d.baselines->mark_deployed(id, snap, who, b->updated_at);")
    assert problems_for(OPS_FILE, "d.baselines->delete_baseline(id, in.expected_updated_at);")
    assert not problems_for(OPS_FILE, "d.baselines->delete_baseline(id, in.expected_updated_at.value_or(1));")
    assert not problems_for(OPS_FILE, "x->update_baseline_atomic(id, n, d, a, m, in.expected_updated_at);")
    assert problems_for(OPS_FILE, "x->update_baseline_atomic(id, n, d, a, m, std::nullopt);")
    assert problems_for("other.cpp", ok)
    assert not problems_for("other.cpp", "// d.baselines->mark_deployed(id);")
    assert not problems_for("other.cpp", 'auto s = "->delete_baseline(id)";')
    assert problems_for("other.cpp", "baseline_store_->set_members(id, ids);")
    assert problems_for(OPS_FILE, "d.baselines->update_baseline(id, n);")
    assert problems_for("other.cpp", "baseline_store.set_assignment(id, x);")
    assert not problems_for("other.cpp", "out.set_members(expr, std::move(ids));")
    assert not problems_for("other.cpp", "// baselines->set_members(id, ids);")
    # Nested parentheses in the argument list are balanced.
    nested = "x->delete_baseline(f(id), g(in).expected_updated_at.value_or(h(b)));"
    assert not problems_for(OPS_FILE, nested)


def main() -> int:
    selftest()
    failures = []
    seen_in_ops = 0
    for path in sorted(SRC.glob("*.[ch]pp")):
        if path.name in STORE_FILES:
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        failures.extend(problems_for(path.name, raw))
        if path.name == OPS_FILE:
            seen_in_ops = sum(1 for _ in calls(code_only(raw)))
    if seen_in_ops < len(WRITES):
        failures.append(f"{OPS_FILE}: found {seen_in_ops} Baseline row writes, expected {len(WRITES)}")
    for f in failures:
        print("FAIL:", f)
    if failures:
        return 1
    print("OK: every production Baseline row write passes the version token")
    return 0


if __name__ == "__main__":
    sys.exit(main())
