#!/usr/bin/env python3
"""Lexical gate: no production source calls BaselineStore::update_baseline.

`update_baseline(const Baseline&)` writes every scalar column of a Baseline from the caller's
copy of the row. It stays for the store's own tests and for fixtures that put a row into a chosen
state. A production edit goes through `update_baseline_atomic` (it writes only the columns it
owns, in one transaction), a deploy through `mark_deployed` and a removal through
`delete_baseline`.

The scan reads every server/core/src/*.{cpp,hpp} except the store's own two files, with comments
and string literals removed, and fails on a member-call spelling (`->update_baseline(` or
`.update_baseline(`). The free function `guardian::update_baseline(deps, id, input)` is called
with `::` and is not matched. It also checks that the store still defines both methods, so the
gate cannot pass because the names moved.

LIMITS. Lexical: it does not see a call through a pointer-to-member or a wrapper that forwards to
the method under another name. It is a tripwire for the ordinary way the method gets called.
"""
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "server" / "core" / "src"
STORE_FILES = {"baseline_store.cpp", "baseline_store.hpp"}

CALL = re.compile(r"(?:->|\.)\s*update_baseline\s*\(")


def strip(text: str) -> str:
    """Remove comments and string/char literal contents (a linear lexer pass)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            i += 2
            while i < n - 1 and not (text[i] == "*" and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            i += 2
        elif c == "R" and nxt == '"':
            m = re.match(r'R"([^()\\ ]{0,16})\(', text[i:])
            if m:
                end = text.find(")" + m.group(1) + '"', i + len(m.group(0)))
                end = n if end < 0 else end + len(m.group(1)) + 2
                out.append('""')
                out.extend("\n" for ch in text[i:end] if ch == "\n")
                i = end
            else:
                out.append(c)
                i += 1
        elif c in "\"'":
            q = c
            out.append(q)
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
            out.append(q)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def main() -> int:
    failures = []
    for path in sorted(SRC.glob("*.[ch]pp")):
        if path.name in STORE_FILES:
            continue
        body = strip(path.read_text(encoding="utf-8", errors="replace"))
        for m in CALL.finditer(body):
            line = body.count("\n", 0, m.start()) + 1
            failures.append(f"{path.name}:{line}: a production source calls update_baseline")
    store_cpp = strip((SRC / "baseline_store.cpp").read_text(encoding="utf-8"))
    for needle in ("BaselineStore::update_baseline(", "BaselineStore::update_baseline_atomic("):
        if needle not in store_cpp:
            failures.append(f"baseline_store.cpp no longer defines {needle}")
    if failures:
        print("FAIL: BaselineStore::update_baseline is for tests and fixtures only:")
        for f in failures:
            print("  " + f)
        return 1
    print("OK: no production source calls BaselineStore::update_baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
