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
     (agents/plugins/certificates/src and agents/shared/cert_*.hpp);
  3. every token of the closed reason table (kReasons in cert_coverage.hpp) has an emit site: a quoted spelling or a
     use of its `reason::` constant outside the table and the constant's own definition, or a refusal token the
     walk takes from the shared volume plan (`to_token(r.reason)`). The README's list is the table element for
     element (tests/test_certificates_definition.py), so a token cannot be listed there and emitted nowhere.
A definition is a function named so whose parameter list is followed by a body.
The self-test plants each forbidden spelling, each second definition and a table token with no emit site and
requires each be named.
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
PLAN_REASONS = ROOT / "agents/shared/file_search_coverage.hpp"  # the walk's volume plan names its refusals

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


_TABLE = re.compile(r"kReasons\s*=\s*\{\{?([^}]*)\}\}?\s*;")
_CONSTANT = re.compile(r'inline constexpr Reason (\w+) = "(\w+)";')


def unemitted_reasons(texts: dict[str, str], plan_text: str) -> list[str]:
    """The tokens of the closed reason table that no code emits. `texts` maps a certificate source's file name to
    its lexed text; `plan_text` is the shared volume plan's, whose refusal tokens the walk passes on."""
    table = _TABLE.search(texts.get("cert_coverage.hpp", ""))
    if not table:
        return ["cert_coverage.hpp: no kReasons table found"]
    tokens = re.findall(r'"(\w+)"', table.group(1))
    body = "\n".join(texts.values()).replace(table.group(0), "")
    constants = {tok: name for name, tok in _CONSTANT.findall(body)}
    body = _CONSTANT.sub("", body)
    plan: set[str] = set()
    if "to_token(r.reason)" in texts.get("certificates_walk.hpp", ""):
        reasons = plan_text.partition("to_token(Reason")[2].partition("[[nodiscard]]")[0]
        plan = set(re.findall(r'return "(\w+)";', reasons))
    return [
        f"{tok}: a token of the closed reason table that no code emits (remove it from kReasons and the README, or emit it)"
        for tok in tokens
        if f'"{tok}"' not in body
        and not (tok in constants and re.search(rf"\breason::{constants[tok]}\b", body))
        and tok not in plan
    ]


def scan() -> list[str]:
    texts = {p.name: lexh.lex(p.read_text(errors="replace")) for p in _cert_sources()}
    plan = lexh.lex(PLAN_REASONS.read_text(errors="replace"))
    return check(_paths([AGENTS]), _cert_sources()) + unemitted_reasons(texts, plan)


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
    table = 'inline constexpr std::array<std::string_view, 3> kReasons = {"seen", "named", "planned"};\n'
    user = 'void f() { emit("seen"); }\ninline constexpr Reason named = "named";\n'
    texts = {"cert_coverage.hpp": table, "user.hpp": user}
    plan = 'to_token(Reason r) { return "planned"; }\n[[nodiscard]] x\nreturn "other";\n'
    got = unemitted_reasons(texts, plan)
    if [g.split(":")[0] for g in got] != ["named", "planned"]:
        errs.append(f"self-check: did not name a constant nothing uses and a plan token the walk does not pass on: {got}")
    texts["user.hpp"] = user + "void g() { emit(reason::named); }\n"
    texts["certificates_walk.hpp"] = "x = fsr::to_token(r.reason);\n"
    if unemitted_reasons(texts, plan):
        errs.append(f"self-check: named an emitted token: {unemitted_reasons(texts, plan)}")
    commented = {"cert_coverage.hpp": table, "user.hpp": lexh.lex('emit("seen"); // "named" "planned"\n')}
    if len(unemitted_reasons(commented, "")) != 2:
        errs.append("self-check: counted a token named only in a comment")
    return errs


def main(argv: list[str]) -> int:
    errs = scan() + self_check()
    for e in errs:
        print(e, file=sys.stderr)
    print("test_certificates_one_pipeline_lexical:", "FAILED" if errs else "OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
