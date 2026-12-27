#!/usr/bin/env python3
"""Lexical gate: no production source calls BaselineStore::update_baseline or ::set_members.

`update_baseline(const Baseline&)` writes every scalar column of a Baseline from the caller's
copy of the row. It stays for the store's own tests and for fixtures that put a row into a chosen
state. A production edit goes through `update_baseline_atomic` (it writes only the columns it
owns, in one transaction), a deploy through `mark_deployed` and a removal through
`delete_baseline`.

`set_members(id, rule_ids)` replaces a Baseline's member list on its own, outside the version
compare of `update_baseline_atomic` and the single transaction of `create_baseline_atomic`. It is
public for the store's own tests and fixtures, and no production source may call it: a member
replace goes through `update_baseline_atomic` (edit) or `create_baseline_atomic` (create). One
other class in the tree has a `set_members` method of its own (the scope preflight's name-to-id
table in `guardian_rule_scope_preflight.hpp`); it is exempted by file and the gate checks that the
file still defines it, so the exemption cannot outlive its reason.

The scan reads every *.cpp and *.hpp under server/core/src (subdirectories included) except the
store's own two files, with comments and string literals removed, and fails on a member-call
spelling (`->update_baseline(` or `.update_baseline(`). The free function
`guardian::update_baseline(deps, id, input)` is called with `::` and is not matched. It also
checks that the store still defines both methods, so the gate cannot pass because the names moved.
A digit separator (`60'000`) is not read as the start of a character literal. The gate proves
itself first: a seeded production-style call must be caught, one placed after a digit separator
and one in a subdirectory included, and a comment or string that merely names the method must not.

LIMITS. Lexical: it does not see a call through a pointer-to-member or a wrapper that forwards to
the method under another name. It is a tripwire for the ordinary way the method gets called.
"""
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "server" / "core" / "src"
STORE_FILES = {"baseline_store.cpp", "baseline_store.hpp"}

GUARDED = ("update_baseline", "set_members")
CALL = re.compile(r"(?:->|\.)\s*(" + "|".join(GUARDED) + r")\s*\(")
# A different class's method of the same name: path under SRC (posix) -> the names it may call.
EXEMPT = {"guardian_rule_scope_preflight.hpp": {"set_members"}}


def is_digit_separator(text: str, i: int) -> bool:
    """True when the quote at text[i] sits inside a numeric literal (60'000, 0xFF'FF).

    The token before the quote starts with a digit (so `u8'a'`, `L'a'` and `'a'` are still
    character literals) and an identifier or digit character follows it."""
    if i + 1 >= len(text) or not (text[i + 1].isalnum()):
        return False
    j = i
    while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "_.'"):
        j -= 1
    return j < i and text[j].isdigit()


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
        elif c == "'" and is_digit_separator(text, i):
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


def scan_text(name: str, text: str) -> list:
    body = strip(text)
    allowed = EXEMPT.get(name, set())
    return [
        f"{name}:{body.count(chr(10), 0, m.start()) + 1}: a production source calls {m.group(1)}"
        for m in CALL.finditer(body)
        if m.group(1) not in allowed
    ]


def scan_tree(root: Path) -> list:
    failures = []
    for path in sorted(root.rglob("*")):
        if path.suffix not in (".cpp", ".hpp") or not path.is_file():
            continue
        if path.parent == root and path.name in STORE_FILES:
            continue
        failures += scan_text(
            path.relative_to(root).as_posix(), path.read_text(encoding="utf-8", errors="replace")
        )
    return failures


def self_test() -> list:
    """The gate must fail on a seeded call and stay quiet on a mere mention."""
    problems = []
    seeded = {
        "plain": "void f(BaselineStore* s, const Baseline& b) { s->update_baseline(b); }\n",
        "member": "void f(BaselineStore& s, const Baseline& b) { s.update_baseline(b); }\n",
        "after a digit separator": (
            "constexpr int kCap = 60'000;\n"
            "void f(BaselineStore& s, const Baseline& b) { s.update_baseline(b); }\n"
        ),
        "after a hex digit separator": (
            "constexpr auto kMask = 0xFF'FF; char c = 'x';\n"
            "void f(BaselineStore* s, const Baseline& b) { s->update_baseline(b); }\n"
        ),
    }
    seeded["set_members, pointer"] = "void f(BaselineStore* s) { s->set_members(id, {}); }\n"
    seeded["set_members, reference"] = "void f(BaselineStore& s) { s.set_members(id, ids); }\n"
    for label, text in seeded.items():
        if not scan_text("seed.cpp", text):
            problems.append(f"self-test: the gate missed a seeded call ({label})")
    quiet = {
        "comment": "// s->update_baseline(b) is for tests\nint x = 1;\n",
        "string": 'const char* k = "s->update_baseline(b)";\n',
        "free function": "auto r = guardian::update_baseline(deps, id, in);\n",
        "char literal": "char c = '\\''; int y = 0;\n",
        "set_members comment": "// s->set_members(id, ids) is for tests\nint x = 1;\n",
        "set_members string": 'const char* k = "s.set_members(id, ids)";\n',
        "an exempted file's own method": "void f(Table& t) { t.set_members(e, ids); }\n",
    }
    for label, text in quiet.items():
        name = "guardian_rule_scope_preflight.hpp" if label.startswith("an exempted") else "quiet.cpp"
        if scan_text(name, text):
            problems.append(f"self-test: the gate flagged a non-call ({label})")
    with tempfile.TemporaryDirectory(prefix="yuzu_test_lexical_") as tmp:
        root = Path(tmp)
        (root / "sub" / "deeper").mkdir(parents=True)
        (root / "sub" / "deeper" / "seed.cpp").write_text(seeded["after a digit separator"])
        (root / "baseline_store.cpp").write_text(seeded["plain"])
        found = scan_tree(root)
        if len(found) != 1 or "deeper" not in found[0]:
            problems.append(f"self-test: a call in a subdirectory was not the one finding: {found}")
    # The exemption is for set_members only: update_baseline in that file is still a finding.
    if not scan_text("guardian_rule_scope_preflight.hpp", seeded["plain"]):
        problems.append("self-test: the exemption of the preflight file also hid update_baseline")
    return problems


def main() -> int:
    problems = self_test()
    if problems:
        print("FAIL: the lexical gate's self-test:")
        for p in problems:
            print("  " + p)
        return 1
    failures = scan_tree(SRC)
    store_cpp = strip((SRC / "baseline_store.cpp").read_text(encoding="utf-8"))
    for needle in ("BaselineStore::update_baseline(", "BaselineStore::update_baseline_atomic("):
        if needle not in store_cpp:
            failures.append(f"baseline_store.cpp no longer defines {needle}")
    for exempt in EXEMPT:
        text = strip((SRC / exempt).read_text(encoding="utf-8"))
        if not re.search(r"\bset_members\s*\(", text) or "BaselineStore" in text:
            failures.append(f"{exempt}: no longer a separate class with its own set_members (drop the exemption)")
    if failures:
        print("FAIL: BaselineStore::update_baseline and ::set_members are for tests and fixtures only:")
        for f in failures:
            print("  " + f)
        return 1
    print("OK: no production source calls BaselineStore::update_baseline or ::set_members")
    return 0


if __name__ == "__main__":
    sys.exit(main())
