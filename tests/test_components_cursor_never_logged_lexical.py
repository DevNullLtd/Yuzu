#!/usr/bin/env python3
"""ADR-0016 (components sweep): a collection's cursor is held in memory between two calls only,
never logged, cached or stored. The log half cannot be captured by a unit test (the executable
has no log sink to read), so this pins it lexically: no log statement in the sync source that
drives the sweep, and none in the components plugin, names a cursor.

A log statement is `spdlog::<level>(` up to its matching `)`; `//` comments and string-literal
text are not code, so a message that merely says "cursor" in prose is checked as text too (the
words of a message are what an operator reads): any statement mentioning `cursor` fails.
Carries its own in-memory mutation self-test. No build required.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = [ROOT / "agents/core/src/sync_source_installed_software.cpp"] + sorted(
    (ROOT / "agents/plugins/components/src").glob("*"))
LOG_CALL = re.compile(r"\bspdlog::\w+\s*\(")


def statements(src):
    """Yield the text of every spdlog call: from the name to its matching close paren."""
    for m in LOG_CALL.finditer(src):
        depth, i = 1, m.end()
        in_str = False
        while i < len(src) and depth:
            c = src[i]
            if in_str:
                if c == "\\":
                    i += 1
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
        yield src[m.start():i]


def problems(src, name):
    return [f"{name}: a log statement names a cursor: {s[:100]!r}"
            for s in statements(src) if re.search(r"cursor", s, re.IGNORECASE)]


def selftest():
    bad = 'void f() { spdlog::warn("sync: slice {} cursor {}", n, cursor); }'
    assert problems(bad, "x"), "a log statement that formats a cursor must be caught"
    wrapped = 'spdlog::debug("a",\n   read.cursor);'
    assert problems(wrapped, "x"), "a wrapped statement must be caught"
    ok = 'spdlog::warn("sync: {} rc={}", source, r.rc); auto cursor = take();'
    assert not problems(ok, "x"), "a cursor outside a log statement is fine"


def main():
    selftest()
    found = []
    seen = 0
    for f in FILES:
        if not f.is_file():
            continue
        src = f.read_text(encoding="utf-8", errors="replace")
        seen += len(list(statements(src)))
        found += problems(src, str(f.relative_to(ROOT)))
    assert seen > 0, "no log statement found in the scanned files: the scan has drifted from the source"
    if found:
        print("\n".join(found))
        return 1
    print(f"ok: {seen} log statements, none names a cursor")
    return 0


if __name__ == "__main__":
    sys.exit(main())
