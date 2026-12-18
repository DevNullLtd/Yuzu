#!/usr/bin/env python3
"""Lexical gate: the certificate actions run through ONE pipeline (ADR-3010, certificate remediation row 15).

`discover`, `scan`, `walk` and `protocols` are four callers of one driver (certificates_discover.hpp's run_slice), one
coverage model (agents/shared/cert_coverage.hpp), one trailer builder (agents/shared/cert_rows.hpp) and one
status-only source constructor. A second copy of any of them is how the four answers drifted apart before, so
this gate pins, over the C++ files under agents/ (comments removed, strings kept, a name built at run time or
reached by indirection is not caught):
  1. the spellings of the removed pipeline are gone: run_protocols_slice, ProtoCursor, protocols_trailer_row and
     the `cp1` cursor prefix;
  2. each of `is_gap`, `trailer_row` and `status_source` has exactly one definition in the certificate sources
     (agents/plugins/certificates/src and agents/shared/cert_*.hpp).
A definition is a function named so whose parameter list is followed by a body.
The self-test plants each forbidden spelling and each second definition and requires it be named.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

AGENTS = ROOT / "agents"
CERT_SOURCES = [ROOT / "agents/plugins/certificates/src", ROOT / "agents/shared"]
CPP_SUFFIXES = {".hpp", ".cpp", ".h", ".mm"}

# the spellings of the removed pipeline
REMOVED = [
    (re.compile(r"\brun_protocols_slice\b"), "run_protocols_slice: protocols runs through run_slice"),
    (re.compile(r"\bProtoCursor\b"), "ProtoCursor: protocols seals the driver's cursor"),
    (re.compile(r"\bprotocols_trailer_row\b"), "protocols_trailer_row: one trailer builder, trailer_row"),
    (re.compile(r"\bcp1\b"), "the cp1 cursor prefix: protocols' cursor is the driver's"),
]

# the names that have one definition each
ONE_DEFINITION = ["is_gap", "trailer_row", "status_source", "run_action_contained"]


def _paths(roots: list[pathlib.Path], prefix: str = "") -> list[pathlib.Path]:
    out: list[pathlib.Path] = []
    for root in roots:
        out += [p for p in root.rglob("*") if p.is_file() and p.suffix in CPP_SUFFIXES and p.name.startswith(prefix)]
    return sorted(out)


def _cert_sources() -> list[pathlib.Path]:
    plugin = _paths([ROOT / "agents/plugins/certificates/src"])
    shared = [p for p in _paths([ROOT / "agents/shared"], "cert_")]
    return plugin + shared


def _definitions(text: str, name: str) -> int:
    """How many functions named `name` have a body in the lexed text."""
    count = 0
    for m in re.finditer(rf"(?<![\w.>:]){name}\s*\(", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        rest = re.match(r"\s*(?:const\s*|noexcept\s*)*(\{)?", text[i:])
        # a name after a type is a declaration or a definition; a call has no type before it
        before = text[: m.start()].rstrip()
        typed = bool(re.search(r"[\w>&*]$", before)) and not before.endswith(("return", "else", "co_return"))
        if typed and rest and rest.group(1):
            count += 1
    return count


def check(files: list[pathlib.Path], cert_files: list[pathlib.Path], read=lambda p: p.read_text(errors="replace")) -> list[str]:
    errs: list[str] = []
    for path in files:
        text = lexh.lex(read(path))
        for pattern, why in REMOVED:
            if pattern.search(text):
                errs.append(f"{path.relative_to(ROOT)}: {why}")
    for name in ONE_DEFINITION:
        total = sum(_definitions(lexh.lex(read(p)), name) for p in cert_files)
        if total != 1:
            errs.append(f"{name} has {total} definitions in the certificate sources, expected exactly 1")
    return errs


def scan() -> list[str]:
    return check(_paths([AGENTS]), _cert_sources())


def self_check() -> list[str]:
    """Each planted spelling and each second definition is named; the one definition is not."""
    errs: list[str] = []
    fake = pathlib.Path(ROOT / "agents/planted.hpp")
    one = {name: f"inline bool {name}(int x) {{ return x; }}\nvoid use() {{ {name}(1); }}\n" for name in ONE_DEFINITION}
    base = {fake: "".join(one.values())}
    reader = lambda files: (lambda p: files[p])  # noqa: E731
    if check([fake], [fake], reader(base)):
        errs.append("self-check: flagged a clean file with one definition of each name")
    for pattern, why in REMOVED:
        word = pattern.pattern.replace("\\b", "")
        for text in (f"int {word}(int);\n", f'const char* k = "{word}";\n'):
            planted = {fake: base[fake] + text}
            if not any(why in e for e in check([fake], [fake], reader(planted))):
                errs.append(f"self-check: did not name a planted {word}: {text!r}")
        commented = {fake: base[fake] + f"// {word} was here\n"}
        if check([fake], [fake], reader(commented)):
            errs.append(f"self-check: named {word} in a comment")
    for name in ONE_DEFINITION:
        planted = {fake: base[fake] + f"inline bool {name}(long y) {{ return y; }}\n"}
        if not any("2 definitions" in e and name in e for e in check([fake], [fake], reader(planted))):
            errs.append(f"self-check: did not name a second definition of {name}")
        missing = {fake: base[fake].replace(one[name], "")}
        if not any("0 definitions" in e and name in e for e in check([fake], [fake], reader(missing))):
            errs.append(f"self-check: did not name the absence of {name}")
    return errs


def main(argv: list[str]) -> int:
    errs = scan() + self_check()
    for e in errs:
        print(e, file=sys.stderr)
    print("test_certificates_one_pipeline_lexical:", "FAILED" if errs else "OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
