#!/usr/bin/env python3
"""Lexical gate: the certificate actions run through ONE pipeline (ADR-3010, certificate remediation row 15).

`discover`, `login_keychain`, `scan`, `walk` and `protocols` are five callers of one driver (certificates_discover.hpp's run_slice), one
coverage model (agents/shared/cert_coverage.hpp), one trailer builder (agents/shared/cert_rows.hpp) and one
status-only source constructor. A second copy of any of them lets those answers differ, so
this gate pins, over the C++ files under agents/ (comments removed, strings kept, a name built at run time or
reached by indirection is not caught):
  1. no run_protocols_slice, ProtoCursor, protocols_trailer_row or `cp1` cursor prefix spelling exists under agents/, and
     no name of a reader that is not one of the pipeline's (list_certs_*, details_cert_*, delete_cert_*, CertRecord,
     enumerate_store, read_linux_cert_record, delete_matching_cert, certificates_linux_store, parse_pem_block_macos,
     read_keychain_secitem);
  2. each of `is_gap`, `trailer_row` and `status_source` has exactly one definition in the certificate sources
     (agents/plugins/certificates/src and agents/shared/cert_*.hpp);
  3. every token of the closed reason table (kReasons in cert_coverage.hpp) has an emit site: a quoted spelling or a
     use of its `reason::` constant outside the table and the constant's own definition, or a refusal token the
     walk takes from the shared volume plan (`to_token(r.reason)`). The README's list is the table element for
     element (tests/test_certificates_definition.py), so a token cannot be listed there and emitted nowhere;
  4. the other way: every quoted token at a place a Reason is built from a literal, in the certificate sources and the
     certificate unit tests (tests/unit/test_cert*.cpp), is a token of kReasons. `Reason`'s constructor is constexpr, so
     only a constant evaluation of an unknown literal fails to compile; any other one compiles and stops the process at
     its first use. This check is the build-time net for those. It is BEST EFFORT and lexical: it knows the shapes
     REASON_SITES lists (a `CoverageState::x, "tok"` pair, `Reason{"tok"}` / `Reason("tok")`, `Reason x = "tok"`, a
     `Reason x[] = {...}` list, `ended_in(s, "tok")`, `.partial("tok")` / `.note("tok")`, `.reason = "tok"`, and a
     ternary of two literals after a `CoverageState::x,`); a literal reaching a Reason parameter in any other shape, or
     a token built at run time, is not seen (a run-time token goes through reason_from, which refuses an unknown one).
  5. `delete` has ONE act per place: `CertDeleteCertificateFromStore(` is called once, in agents/core/src/win_cert_store_delete.cpp
     and nowhere else; the argv literal `"delete-certificate"` appears once under agents/plugins/certificates; `unlink_at(` is
     called once under the plugin's src, in certificates_delete.hpp; certificates_delete.hpp never names `discover_carry`
     (it resolves an occurrence live, never from a carried walker); and the plugin's actions() lists exactly discover,
     login_keychain, protocols, scan, walk and delete.
  6. a paged action's slice limits come from its caller: run_plan_slice takes `limits` with no default, its deadline
     from limits.budget, calls cd::apply_limits(env, limits) and does not name kDiscoverActionBudget; and
     run_login_keychain reaches the driver through it (no run_slice of its own) with cd::login_slice_limits.
A definition is a function named so whose parameter list is followed by a body.
The self-test plants each forbidden spelling, each second definition, each second act and a table token with no emit site
and requires each be named.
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

# the spellings no certificate source holds
FORBIDDEN = [
    (re.compile(r"\brun_protocols_slice\b"), "run_protocols_slice: protocols runs through run_slice"),
    (re.compile(r"\bProtoCursor\b"), "ProtoCursor: protocols seals the driver's cursor"),
    (re.compile(r"\bprotocols_trailer_row\b"), "protocols_trailer_row: one trailer builder, trailer_row"),
    (re.compile(r"\bcp1\b"), "the cp1 cursor prefix: protocols' cursor is the driver's"),
]
# names with no place in the pipeline: a store is read by the driver's legs only, and removed by `delete`'s one act
for _os in ("win", "linux", "macos"):
    for _stem in ("list_certs", "details_cert", "delete_cert"):
        FORBIDDEN.append((re.compile(rf"\b{_stem}_{_os}\b"), f"{_stem}_{_os}: a store is read by the driver's legs and removed by delete's one act"))
for _name in ("CertRecord", "enumerate_store", "read_linux_cert_record", "delete_matching_cert", "certificates_linux_store",
              "parse_pem_block_macos", "read_keychain_secitem"):
    FORBIDDEN.append((re.compile(rf"\b{_name}\b"), f"{_name}: a store is read by the driver's legs and removed by delete's one act"))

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
        for pattern, why in FORBIDDEN:
            if pattern.search(text):
                errs.append(f"{path.relative_to(ROOT)}: {why}")
    for name in ONE_DEFINITION:
        total = sum(_definitions(lexh.lex(read(p)), name) for p in cert_files)
        if total != 1:
            errs.append(f"{name} has {total} definitions in the certificate sources, expected exactly 1")
    return errs


CERT_SRC = "agents/plugins/certificates/src"
CERT_DIR = "agents/plugins/certificates/"
STORE_DELETE_TU = "agents/core/src/win_cert_store_delete.cpp"
DELETE_HEADER = f"{CERT_SRC}/certificates_delete.hpp"
PLUGIN_TU = f"{CERT_SRC}/certificates_plugin.cpp"
ACTIONS = ["delete", "discover", "login_keychain", "protocols", "scan", "walk"]
_STORE_CALL = re.compile(r"\bCertDeleteCertificateFromStore\s*\(")
_ARGV_LITERAL = re.compile(r'"delete-certificate"')
_UNLINK_CALL = re.compile(r"\bunlink_at\s*\(")
_CARRY = re.compile(r"\bdiscover_carry\b")
_ACTION_LIST = re.compile(r"\bacts\[\]\s*=\s*\{([^}]*)\}")
_DELETE_WORDS = ("CertDeleteCertificateFromStore", "delete-certificate", "unlink_at", "discover_carry", "acts[]")


def delete_errors(files: list[pathlib.Path], read=lambda p: p.read_text(errors="replace")) -> list[str]:
    """The `delete` action's one act per place and its action list (check 5). Only a file that spells one of the names is
    lexed; `files` is every C++ file under agents/."""
    errs: list[str] = []
    store = argv = unlink = 0
    actions: list[str] | None = None
    for path in files:
        raw = read(path)
        if not any(word in raw for word in _DELETE_WORDS):
            continue
        rel = path.relative_to(ROOT).as_posix()
        text = lexh.lex(raw)
        calls = len(_STORE_CALL.findall(text))
        if calls and rel == STORE_DELETE_TU:
            store += calls
        elif calls:
            errs.append(f"{rel}: CertDeleteCertificateFromStore is called only in {STORE_DELETE_TU}")
        if rel.startswith(CERT_DIR):
            argv += len(_ARGV_LITERAL.findall(text))
        if rel.startswith(CERT_SRC + "/"):
            calls = len(_UNLINK_CALL.findall(text))
            if calls and rel == DELETE_HEADER:
                unlink += calls
            elif calls:
                errs.append(f"{rel}: unlink_at( is called only in certificates_delete.hpp (delete's one act of a file)")
        if rel == DELETE_HEADER and _CARRY.search(text):
            errs.append(f"{rel}: delete names discover_carry: an occurrence is resolved live, never from a carried walker")
        if rel == PLUGIN_TU:
            found = _ACTION_LIST.search(text)
            actions = sorted(re.findall(r'"(\w+)"', found.group(1))) if found else []
    for what, count, where in (("CertDeleteCertificateFromStore( call", store, STORE_DELETE_TU),
                               ('"delete-certificate" argv literal', argv, CERT_DIR),
                               ("unlink_at( call", unlink, DELETE_HEADER)):
        if count != 1:
            errs.append(f"{count} {what}s under {where}, expected exactly 1")
    if actions != ACTIONS:
        errs.append(f"{PLUGIN_TU}: actions() lists {actions}, expected exactly {ACTIONS}")
    return errs


def _closing(text: str, i: int, opener: str, closer: str) -> int:
    """The index after the closer matching the opener at text[i]."""
    depth = 0
    for j in range(i, len(text)):
        depth += {opener: 1, closer: -1}.get(text[j], 0)
        if not depth:
            return j + 1
    return len(text)


def _function(text: str, name: str) -> tuple[str, str] | None:
    """The parameter list and body of the function named `name` that has a body in the lexed text."""
    for m in re.finditer(rf"(?<![\w.>:]){name}\s*\(", text):
        end = _closing(text, m.end() - 1, "(", ")")
        brace = re.match(r"\s*\{", text[end:])
        if brace:
            start = end + brace.end() - 1
            return text[m.end() : end - 1], text[start : _closing(text, start, "{", "}")]
    return None


def limits_errors(plugin_text: str) -> list[str]:
    """Check 6, over the lexed plugin translation unit."""
    found = _function(plugin_text, "run_plan_slice")
    if not found:
        return [f"{PLUGIN_TU}: no run_plan_slice definition found"]
    params, body = found
    errs = []
    if not re.search(r"\bSliceLimits\s*&\s*limits\s*(?:,|$)", params):
        errs.append("run_plan_slice must take `const cd::SliceLimits& limits` with no default")
    if not re.search(r"now\(\)\s*\+\s*limits\.budget\b", body):
        errs.append("run_plan_slice must take its deadline from limits.budget")
    if not re.search(r"\bapply_limits\(\s*env\s*,\s*limits\s*\)", body):
        errs.append("run_plan_slice must call cd::apply_limits(env, limits)")
    if re.search(r"\bkDiscoverActionBudget\b", body):
        errs.append("run_plan_slice must not name kDiscoverActionBudget: the caller names its budget")
    login = _function(plugin_text, "run_login_keychain")
    if not login:
        return errs + [f"{PLUGIN_TU}: no run_login_keychain definition found"]
    if not re.search(r"\brun_plan_slice\s*\(", login[1]) or re.search(r"\brun_slice\s*\(", login[1]):
        errs.append("run_login_keychain must reach the driver through run_plan_slice and no run_slice of its own")
    if not re.search(r"\bcd::login_slice_limits\s*\(", login[1]):
        errs.append("run_login_keychain must pass cd::login_slice_limits(...) to run_plan_slice")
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


# the places a Reason is built from a literal (check 4); each group holds one token or a list of quoted tokens
REASON_SITES = [
    re.compile(r'CoverageState::\w+\s*,\s*"(\w*)"'),
    re.compile(r'CoverageState::\w+\s*,\s*[^,;{}]*?\?\s*[^,;{}]*?"(\w*)"\s*:\s*[^,;{}]*?"(\w*)"'),
    re.compile(r'\bReason\s*[{(]\s*"(\w*)"'),
    re.compile(r'\bReason\s+\w+\s*(?:=|\{)\s*"(\w*)"'),
    re.compile(r'\bReason\s+\w+\[\]\s*=\s*\{([^}]*)\}'),
    re.compile(r'\bended_in\([^,()]+,\s*"(\w*)"'),
    re.compile(r'\.(?:partial|note)\(\s*(?:[\w:]+\s*,\s*)?"(\w*)"'),
    re.compile(r'\.reason\s*=\s*"(\w*)"'),
]


def unlisted_reasons(texts: dict[str, str], table_text: str) -> list[str]:
    """The quoted tokens at a Reason construction site (REASON_SITES) that are not in kReasons. `texts` maps a file
    name to its lexed text (comments removed, strings kept); `table_text` is cert_coverage.hpp's."""
    table = _TABLE.search(table_text)
    if not table:
        return ["cert_coverage.hpp: no kReasons table found"]
    listed = set(re.findall(r'"(\w+)"', table.group(1))) | {""}
    errs: set[str] = set()  # one site can match two shapes
    for name, text in sorted(texts.items()):
        flat = re.sub(r"\s+", " ", text)
        for pattern in REASON_SITES:
            for m in pattern.finditer(flat):
                for group in m.groups():
                    for tok in re.findall(r'"([^"]*)"', group) if '"' in group else [group]:
                        if tok not in listed:
                            errs.add(f"{name}: reason {tok!r} is built from a literal but is not in kReasons "
                                        "(add it to the table and the README, or use a token of the table)")
    return sorted(errs)


def scan() -> list[str]:
    texts = {p.name: lexh.lex(p.read_text(errors="replace")) for p in _cert_sources()}
    plan = lexh.lex(PLAN_REASONS.read_text(errors="replace"))
    tests = {p.name: lexh.lex(p.read_text(errors="replace")) for p in sorted((ROOT / "tests/unit").glob("test_cert*.cpp"))}
    return (check(_paths([AGENTS]), _cert_sources()) + delete_errors(_paths([AGENTS])) + unemitted_reasons(texts, plan)
            + unlisted_reasons({**texts, **tests}, texts["cert_coverage.hpp"])
            + limits_errors(lexh.lex((ROOT / PLUGIN_TU).read_text(errors="replace"))))


def self_check() -> list[str]:
    """Each planted spelling and each second definition is named; the one definition is not."""
    errs: list[str] = []
    fake = pathlib.Path(ROOT / "agents/planted.hpp")
    one = {name: f"inline bool {name}(int x) {{ return x; }}\nvoid use() {{ {name}(1); }}\n" for name in ONE_DEFINITION}
    base = {fake: "".join(one.values())}
    reader = lambda files: (lambda p: files[p])  # noqa: E731
    if check([fake], [fake], reader(base)):
        errs.append("self-check: flagged a clean file with one definition of each name")
    for pattern, why in FORBIDDEN:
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
    # check 4: each site shape with a token outside the table is named; the same shapes with table tokens are not
    shapes = [
        'SourceStatus{CoverageState::partial, "{t}"}',
        'f(cd::CoverageState::inaccessible, ok ? "seen" : "{t}");',
        'x = Reason{"{t}"};',
        'Reason("{t}")',
        'inline constexpr Reason r = "{t}";',
        'const sc::Reason all[] = {"seen", "{t}"};',
        'return ended_in(CoverageState::partial, "{t}");',
        'tally.partial("{t}");',
        'g.reason = "{t}";',
    ]
    for shape in shapes:
        if unlisted_reasons({"user.hpp": shape.replace("{t}", "seen")}, table):
            errs.append(f"self-check: named a table token in {shape!r}")
        got = unlisted_reasons({"user.hpp": shape.replace("{t}", "bogus_token")}, table)
        if len(got) != 1 or "'bogus_token'" not in got[0]:
            errs.append(f"self-check: did not name an unlisted token in {shape!r}: {got}")
    if unlisted_reasons({"user.hpp": lexh.lex('// Reason{"bogus_token"}\nint x;\n')}, table):
        errs.append("self-check: named a token in a comment")
    errs += _delete_self_check()
    errs += _limits_self_check()
    return errs


def _limits_self_check() -> list[str]:
    """Each planted breach of check 6 is named; the clean shape is not."""
    clean = ('R run_plan_slice(const ActionCall& call, const cd::SliceLimits& limits, M make) {\n'
             '    const auto deadline = std::chrono::steady_clock::now() + limits.budget;\n'
             '    cd::apply_limits(env, limits);\n'
             '}\n'
             'R run_discover(C c) { return run_plan_slice(c, cd::SliceLimits{kDiscoverActionBudget}, m); }\n'
             'R run_login_keychain(C c) { return run_plan_slice(c, cd::login_slice_limits(c.ctx.time_left_ms()), m); }\n')
    errs = [f"self-check: flagged the clean limits shape: {e}" for e in limits_errors(clean)]
    mutants = [("run_plan_slice without the apply_limits call", "    cd::apply_limits(env, limits);\n", "", "apply_limits"),
               ("run_plan_slice reading kDiscoverActionBudget", "now() + limits.budget", "now() + kDiscoverActionBudget",
                "kDiscoverActionBudget"),
               ("a default argument on limits", "SliceLimits& limits", "SliceLimits& limits = cd::SliceLimits{}", "no default"),
               ("run_login_keychain passing the daemon's budget", "cd::login_slice_limits(c.ctx.time_left_ms())",
                "cd::SliceLimits{kDiscoverActionBudget}", "login_slice_limits"),
               ("run_login_keychain with a driver of its own", "return run_plan_slice(c, cd::login",
                "return run_slice(c, cd::login", "no run_slice of its own")]
    for name, old, new, expect in mutants:
        if not any(expect in e for e in limits_errors(clean.replace(old, new, 1))):
            errs.append(f"self-check: did not name {name}")
    if not limits_errors("int x;\n"):
        errs.append("self-check: did not name an absent run_plan_slice")
    return errs


def _delete_self_check() -> list[str]:
    """Each planted second act, each name in the wrong place and each wrong action list is named; the clean tree is not."""
    errs: list[str] = []
    def at(rel: str) -> pathlib.Path:
        return ROOT / rel
    clean = {
        at(STORE_DELETE_TU): "void f() { CertDeleteCertificateFromStore(c); }\n",
        at(PLUGIN_TU): 'static const char* acts[] = {"discover", "login_keychain", "protocols", "scan", "walk", "delete", nullptr};\n'
                       'void g() { run({"/usr/bin/security", "delete-certificate", "-Z"}); }\n',
        at(DELETE_HEADER): "void h() { cfs::unlink_at(d, n, k, s); }\n",
        at(f"{CERT_SRC}/certificates_scan.hpp"): "int ok();\n",
    }
    def run(files: dict[pathlib.Path, str]) -> list[str]:
        return delete_errors(sorted(files), lambda p: files[p])
    if run(clean):
        errs.append(f"self-check: flagged the clean delete tree: {run(clean)}")
    def plant(rel: str, extra: str, expect: str) -> None:
        files = dict(clean)
        files[at(rel)] = files.get(at(rel), "") + extra
        if not any(expect in e for e in run(files)):
            errs.append(f"self-check: did not name {extra.strip()!r} planted in {rel}: {expect!r}")
    plant("agents/shared/other.hpp", "void x() { CertDeleteCertificateFromStore(c); }\n", "is called only in")
    plant(STORE_DELETE_TU, "void y() { CertDeleteCertificateFromStore(c); }\n", "2 CertDeleteCertificateFromStore( calls")
    plant(f"{CERT_SRC}/certificates_scan.hpp", 'auto a = {"delete-certificate"};\n', '2 "delete-certificate" argv literals')
    plant(f"{CERT_SRC}/certificates_scan.hpp", "void z() { unlink_at(d, n); }\n", "unlink_at( is called only in")
    plant(DELETE_HEADER, "void w() { unlink_at(d, n); }\n", "2 unlink_at( calls")
    plant(DELETE_HEADER, "auto& c = discover_carry();\n", "delete names discover_carry")
    listed = '"discover", "login_keychain", "protocols", "scan", "walk", "delete", nullptr'
    for listing, why in (('"discover", "login_keychain", "protocols", "scan", "walk", nullptr', "a missing delete"),
                         ('"discover", "protocols", "scan", "walk", "delete", nullptr', "a missing login_keychain"),
                         ('"discover", "login_keychain", "protocols", "scan", "walk", "delete", "list", nullptr',
                          "a seventh action")):
        files = dict(clean)
        files[at(PLUGIN_TU)] = files[at(PLUGIN_TU)].replace(listed, listing)
        if not any("actions() lists" in e for e in run(files)):
            errs.append(f"self-check: did not name {why} in actions()")
    files = dict(clean)
    files[at(PLUGIN_TU)] = files[at(PLUGIN_TU)].replace("acts[]", "names[]")
    if not any("actions() lists []" in e for e in run(files)):
        errs.append("self-check: did not name an actions() list that is not there")
    commented = dict(clean)
    commented[at(f"{CERT_SRC}/certificates_scan.hpp")] = '// CertDeleteCertificateFromStore( "delete-certificate" unlink_at( discover_carry\n'
    if run(commented):
        errs.append("self-check: named a delete spelling in a comment")
    return errs


def main(argv: list[str]) -> int:
    errs = scan() + self_check()
    for e in errs:
        print(e, file=sys.stderr)
    print("test_certificates_one_pipeline_lexical:", "FAILED" if errs else "OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
