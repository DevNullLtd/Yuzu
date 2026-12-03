#!/usr/bin/env python3
"""Static lexical gate: every DispatchCaller CONSTRUCTION site is a recorded decision (#9193).

`DispatchCaller::service_scoped` (server/core/src/dispatch_caller.hpp) tells the injected dispatch
permission binders to hold a pair to the ITServiceOwner ceiling when the caller's session is a
service-scoped API token. It is stamped by `ServerImpl::derive_dispatch_caller` for every
session-derived caller (and by MCP `execute_bundle`, MCP `quarantine_caller`, the REST bundle
`pre_caller`, and forwarded by `BundleOrchestrator`), but a caller built BY HAND elsewhere does not
carry it. Whether each unstamped route should be held to the ceiling is a separate decision (#9193);
this gate only makes sure a NEW construction site cannot appear without someone deciding
stamped or unstamped and writing the reason down. BEST-EFFORT TRIPWIRE, not proof.

What it scans: every .cpp/.hpp under server/core/src, comment-stripped and with string contents
blanked, for
  * a braced construction `DispatchCaller{...}` / `DispatchCaller name{...}`
    (any namespace prefix; `struct DispatchCaller {` is the definition and is skipped), and
  * a default-constructed declaration `DispatchCaller name;` whose members are then assigned
    (`name.field = ...`) in the same scope (a bare struct member declaration is not a site).
A copy (`DispatchCaller c = other;`) and a caller derived by a function call construct nothing and
are not sites; the literal inside a ternary fallback IS a site.

Each site is keyed by (file, anchor, kind): the anchor is the nearest enclosing named function,
plus the label of each enclosing lambda (`.field =` or `x.field =` it is assigned to, else `lambda`);
the kind is `system` (`.system = true`), `deny_all` (only `.exec_visible = ...deny_all()`), `empty`
(`DispatchCaller{}`), `fields` (anything else) or `decl` (declare-then-assign). The EXPECTED table
below holds one row per key: stamped or unstamped, how many sites, and the reason. Checked:
  * a site not in the table FAILS, naming file and line (add a row, or stamp it);
  * a row whose site no longer exists, or whose count differs, FAILS (stale row);
  * a `stamped` site must assign or forward `service_scoped` (inside its literal, or as
    `name.service_scoped =` later in its scope when it initialises a `DispatchCaller name`);
  * an `unstamped` site must not mention `service_scoped` at all (a half-stamped site fails).

`python3 tests/test_dispatch_caller_stamping_sites_lexical.py --list` prints every site found.
The self-test mutates the real sources in memory and expects each mutation to be reported.
"""
import pathlib
import re
import sys
from collections import defaultdict
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC_DIR = ROOT / "server/core/src"
SRC = "server/core/src/"


class Row(NamedTuple):
    file: str
    anchor: str
    kind: str
    stamped: bool
    count: int
    reason: str


S, U = True, False


# One row per (file, anchor, kind). `reason` says why the site is stamped or why it needs no ceiling.
EXPECTED: list[Row] = [
    # ---- stamped: every session-derived caller, and the bundle surfaces that rebuild or build their own ----
    Row(SRC + "server.cpp", "derive_dispatch_caller", "fields", S, 1,
        "the one session-derived caller: .service_scoped = !sess.token_scope_service.empty() (#9162)"),
    Row(SRC + "bundle_orchestrator.cpp", "BundleOrchestrator::dispatch", "fields", S, 1,
        "per-step rebuild forwards the caller's own service_scoped (the #1398 defect class: a rebuild must not drop a field)"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/tool:execute_bundle", "deny_all", S, 1,
        "execute_bundle handler: the unwired fallback literal, then caller.service_scoped = ...token_scope_service.empty() before the pre-check"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/tool:quarantine_device", "fields", S, 1,
        "MCP quarantine_caller built by hand and stamped from the session's token_scope_service"),
    Row(SRC + "rest_api_v1.cpp", "RestApiV1::register_routes/lambda", "fields", S, 1,
        "REST postBundles pre_caller: .service_scoped = service_scoped (the all-or-nothing pre-check sees the ceiling)"),
    # ---- unstamped: built by hand from a session, no ceiling today (the open decision is #9193) ----
    Row(SRC + "rest_api_v1.cpp", "caller_from_session", "decl", U, 1,
        "REST quarantine create/release and (via resolve_secondary_caller) the echo retention-paused purge; decided by the scoped-permission gate's service confinement on the minter's grant alone, ceiling question open in #9193"),
    Row(SRC + "rest_api_v1.cpp", "RestApiV1::register_routes/resolve_secondary_caller", "decl", U, 1,
        "no-authenticator fallback of the same resolver: EMPTY principal plus deny_all, refused as AnonymousOperator, so a ceiling is moot"),
    Row(SRC + "rest_api_v1.cpp", "RestApiV1::register_routes/run_async", "fields", U, 1,
        "REST result-set create (principal, role, exec_visible only); ceiling question open in #9193"),
    Row(SRC + "deployment_routes.cpp", "DeploymentRoutes::caller_from_session", "fields", U, 1,
        "DeploymentRoutes session caller; ceiling question open in #9193"),
    Row(SRC + "dispatch_caller.hpp", "caller_for_stored_username", "fields", U, 1,
        "ScheduleRunner fire path: a stored username with no live session, so there is no token scope to read; open in #9193"),
    # ---- unstamped: fail-closed fallbacks (EMPTY principal + present-empty visible set, refused as AnonymousOperator) ----
    Row(SRC + "dispatch_caller.hpp", "caller_for_stored_username", "deny_all", U, 1,
        "creator no longer resolves: empty principal + deny_all, refused before any permission check"),
    Row(SRC + "dashboard_routes.cpp", "DashboardRoutes::register_routes/lambda", "deny_all", U, 5,
        "unwired CallerFn fallback (five dashboard handlers): empty principal + deny_all, a ceiling is moot"),
    Row(SRC + "dashboard_routes.cpp", "DashboardRoutes::register_routes/lambda", "empty", U, 1,
        "unwired CallerFn fallback reset to an empty caller, then exec_visible = deny_all(): fail closed"),
    Row(SRC + "instruction_execute_routes.cpp", "register_instruction_execute_routes/lambda", "deny_all", U, 1,
        "unwired CallerFn fallback: empty principal + deny_all"),
    Row(SRC + "workflow_execute_routes.cpp", "register_workflow_execute_v1_route/lambda", "deny_all", U, 1,
        "unwired caller_fn fallback: empty principal + deny_all"),
    Row(SRC + "workflow_routes.cpp", "WorkflowRoutes::register_routes/lambda", "deny_all", U, 2,
        "unwired caller_fn fallback (two handlers): empty principal + deny_all"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/parse_workflow_call", "deny_all", U, 1,
        "unwired caller_fn fallback: empty principal + deny_all"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/tool:execute_instruction_definition", "deny_all", U, 2,
        "unwired caller_fn fallback (two sites in the handler): empty principal + deny_all"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda", "deny_all", U, 1,
        "unwired caller_fn fallback: empty principal + deny_all"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/tool:get_device_live", "deny_all", U, 1,
        "unwired caller_fn fallback: empty principal + deny_all (the live read decides the ceiling explicitly)"),
    Row(SRC + "mcp_server.cpp", "McpServer::build_handler/lambda/tool:execute_instruction", "deny_all", U, 1,
        "unwired caller_fn fallback: empty principal + deny_all"),
    Row(SRC + "server.cpp", "start_web_server/lambda", "deny_all", U, 2,
        "unwired-session fallback of a CallerFn (session ? derive_dispatch_caller : deny_all): the real path is stamped by derive"),
    Row(SRC + "server.cpp", "start_web_server/wf_deps.caller_fn", "deny_all", U, 1,
        "unwired-session fallback of wf_deps.caller_fn; the real path is derive_dispatch_caller"),
    Row(SRC + "server.cpp", "start_web_server/instr_exec_deps.caller_fn", "deny_all", U, 1,
        "unwired-session fallback of instr_exec_deps.caller_fn; the real path is derive_dispatch_caller"),
    Row(SRC + "server.cpp", "forward_legacy_command", "deny_all", U, 1,
        "legacy-forward: session ? derive_dispatch_caller : deny_all fallback"),
    # ---- unstamped: background/system callers with no session at all ----
    Row(SRC + "server.cpp", "ServerImpl/fetcher", "system", U, 1,
        "echo fleet snapshot fetcher: .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "ServerImpl/.send_push", "system", U, 1,
        "__guard__.push_rules internal push (system_reserved): .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "ServerImpl/deps.send", "system", U, 1,
        "settings sync send: .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "build_sync_now_command", "system", U, 1,
        "daily-sync now command: .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "push_asset_tags_to_agent", "system", U, 1,
        "asset_tags.sync push (system_reserved): .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "start_web_server/command_dispatch_fn", "system", U, 1,
        "background engines and legacy callers dispatch as SYSTEM (command_dispatch_fn): .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "start_web_server/guardian_push_fn_", "system", U, 1,
        "__guard__.push_rules guardian push (system_reserved): .system = true, no operator session exists"),
]


class Site(NamedTuple):
    file: str
    line: int
    anchor: str
    kind: str
    stamped_evidence: bool
    mentions: bool


_FIELDS = r"(?:principal|principal_role|exec_visible|system|principal_is_admin|approval_provenance|service_scoped)"
_CONTROL = {"if", "for", "while", "switch", "catch", "else", "do", "try"}


def masked_source(src: str) -> str:
    """Comments removed, strings blanked, dead `#if 0` lines blanked, every line kept (line numbers hold)."""
    blank = lexh.lex(src, keep_strings=False)
    dead = lexh.dead_lines(blank)
    lines = re.findall(r"[^\n]*\n|[^\n]+", blank)
    return "".join("\n" if k in dead else l for k, l in enumerate(lines))


def _balanced(t: str, open_idx: int, op: str = "{", cl: str = "}") -> int:
    """Index just past the matching close, or -1."""
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == op:
            d += 1
        elif t[k] == cl:
            d -= 1
            if d == 0:
                return k + 1
    return -1


def _fragment(t: str, brace: int) -> str:
    """The text of the statement head ending at `{` (back to the previous `;`, `{` or `}` outside any
    parentheses, so a default argument `= {}` inside a parameter list does not cut it short)."""
    d = 0
    for k in range(brace - 1, -1, -1):
        c = t[k]
        if c == ")":
            d += 1
        elif c == "(":
            d -= 1
        elif d <= 0 and c in ";{}":
            return t[k + 1:brace]
    return t[:brace]


def _frame(t: str, brace: int) -> tuple[str, str] | None:
    """Classify the `{` at `brace`: ('lambda', label) / ('fn', name) / None (transparent)."""
    frag = _fragment(t, brace)
    frag = re.sub(r"\s+", " ", frag).strip()
    # trailing qualifiers and a trailing return type
    prev = None
    while prev != frag:
        prev = frag
        frag = re.sub(r"(?:\b(?:const|noexcept|override|final|mutable|constexpr)\b|->[^(){};]*)\s*$", "", frag).strip()
    if frag.endswith("]"):
        return "lambda", _label(frag[: frag.rfind("[")])
    if not frag.endswith(")"):
        return None
    if re.search(r"\bif\s*\(.*\btool_name\s*==\s*\"\"\s*\)$", frag):
        return "tool", ""
    ctor = re.match(r"(?:[\w:<>*&\s]*?\s)?(~?[A-Za-z_][\w:]*)\s*\(.*\)\s*:\s*[A-Za-z_][\w:]*\s*[({]", frag)
    if ctor and "?" not in frag.split("(", 1)[0] and ctor.group(1) not in _CONTROL:
        return "fn", ctor.group(1)
    d = 0
    op = -1
    for k in range(len(frag) - 1, -1, -1):
        if frag[k] == ")":
            d += 1
        elif frag[k] == "(":
            d -= 1
            if d == 0:
                op = k
                break
    if op < 0:
        return None
    head = frag[:op].rstrip()
    if head.endswith("]"):
        return "lambda", _label(head[: head.rfind("[")])
    m = re.search(r"([~A-Za-z_][\w:]*)$", head)
    if not m or m.group(1) in _CONTROL:
        return None
    return "fn", m.group(1)


def _label(before: str) -> str:
    m = re.search(r"([.\w>\-]*[A-Za-z_]\w*)\s*=\s*$", before.rstrip())
    return m.group(1) if m else "lambda"


def _tool_name(t: str, brace: int, orig_lines: list[str]) -> str:
    """The `if (tool_name == "x")` handler name, read from the ORIGINAL lines (strings are blanked in `t`)."""
    line = t.count("\n", 0, brace)  # 0-based line of the brace
    for k in range(line, max(-1, line - 4), -1):
        m = re.search(r'\btool_name\s*==\s*"(\w+)"', orig_lines[k])
        if m:
            return m.group(1)
    return "?"


def _anchor(t: str, stack: list[int], orig_lines: list[str]) -> str:
    parts: list[str] = []
    fn = "<file scope>"
    for b in reversed(stack):
        f = _frame(t, b)
        if f is None:
            continue
        if f[0] == "lambda":
            parts.append(f[1])
        elif f[0] == "tool":
            parts.append("tool:" + _tool_name(t, b, orig_lines))
        else:
            fn = f[1]
            break
    return fn + "".join("/" + l for l in reversed(parts))


def _kind(body: str) -> str:
    b = body.strip()
    if re.search(r"\.system\s*=\s*true", b):
        return "system"
    if not b:
        return "empty"
    if re.fullmatch(r"\.exec_visible\s*=\s*[\w:]*deny_all\(\s*\)\s*,?", b):
        return "deny_all"
    return "fields"


def find_sites(rel: str, src: str) -> list[Site]:
    if "DispatchCaller" not in src:
        return []
    t = masked_source(src)
    orig_lines = src.split("\n")
    cands: list[tuple[int, str, str | None]] = []  # (index, form, var)
    for m in re.finditer(r"\bDispatchCaller\s*(?:(\w+)\s*)?\{", t):
        before = t[max(0, m.start() - 60):m.start()]
        if re.search(r"\b(?:struct|class)\s*$", before):
            continue
        if re.search(r"->\s*(?:[A-Za-z_]\w*::)*$", before):
            continue  # a lambda's trailing return type, not a construction
        # `DispatchCaller name{` is a braced declaration; `DispatchCaller{` a literal
        cands.append((m.end() - 1, "brace", m.group(1)))
    for m in re.finditer(r"\bDispatchCaller\s+(\w+)\s*;", t):
        cands.append((m.start(), "decl", m.group(1)))
    cands.sort()
    sites: list[Site] = []
    stack: list[int] = []
    ci = 0
    pending = []
    for bm in list(re.finditer(r"[{}]", t)) + [None]:
        pos = bm.start() if bm else len(t) + 1
        while ci < len(cands) and cands[ci][0] <= pos:
            pending.append((cands[ci], list(stack)))
            ci += 1
        if bm is None:
            break
        if bm.group() == "{":
            stack.append(bm.start())
        elif stack:
            stack.pop()
    for (idx, form, var), stk in pending:
        line = t.count("\n", 0, idx) + 1
        scope_end = _balanced(t, stk[-1]) if stk else len(t)
        if scope_end < 0:
            scope_end = len(t)
        if form == "brace":
            end = _balanced(t, idx)
            body = t[idx + 1:end - 1]
            stmt_start = max(t.rfind(";", 0, idx), t.rfind("{", 0, idx), t.rfind("}", 0, idx)) + 1
            decl = re.search(r"\b(?:DispatchCaller|auto)\s+(?:const\s+)?(\w+)\s*=", t[stmt_start:idx])
            name = var or (decl.group(1) if decl else None)
            tail = t[end:scope_end]
            kind = _kind(body)
            lit_evidence = bool(re.search(r"\bservice_scoped\s*=(?!=)", body))
            lit_mention = bool(re.search(r"\bservice_scoped\b", body))
        else:
            name = var
            if not re.search(rf"\b{re.escape(name)}\.{_FIELDS}\s*=(?!=)", t[idx:scope_end]):
                continue  # a bare member declaration, not a construction
            tail = t[idx:scope_end]
            kind = "decl"
            lit_evidence = lit_mention = False
        later_evidence = later_mention = False
        if name:
            later_evidence = bool(re.search(rf"\b{re.escape(name)}\.service_scoped\s*=(?!=)", tail))
            later_mention = bool(re.search(rf"\b{re.escape(name)}\.service_scoped\b", tail))
        sites.append(Site(rel, line, _anchor(t, stk, orig_lines), kind, lit_evidence or later_evidence,
                          lit_mention or later_mention))
    return sites


def scan(sources: dict[str, str]) -> list[Site]:
    out: list[Site] = []
    for rel in sorted(sources):
        out.extend(find_sites(rel, sources[rel]))
    return out


def problems(sites: list[Site], expected: list[Row] = None) -> list[str]:
    expected = EXPECTED if expected is None else expected
    out: list[str] = []
    rows = {(r.file, r.anchor, r.kind): r for r in expected}
    if len(rows) != len(expected):
        out.append("EXPECTED has a duplicate (file, anchor, kind) key")
    found: dict[tuple, list[Site]] = defaultdict(list)
    for s in sites:
        found[(s.file, s.anchor, s.kind)].append(s)
    for key, ss in sorted(found.items()):
        row = rows.get(key)
        where = ", ".join(str(s.line) for s in ss)
        if row is None:
            out.append(f"{key[0]}:{ss[0].line}: unknown DispatchCaller construction site (anchor {key[1]!r}, kind "
                       f"{key[2]!r}, line(s) {where}): add a row to EXPECTED in this script with stamped/unstamped and "
                       f"a reason; if unstamped, say why the route needs no service-token ceiling or cite #9193")
            continue
        if len(ss) != row.count:
            out.append(f"{key[0]}: {key[1]!r}/{key[2]}: expected {row.count} site(s), found {len(ss)} (line(s) {where}); "
                       f"a new site under a recorded anchor needs its own decision: update the row's count and reason")
        for s in ss:
            if row.stamped and not s.stamped_evidence:
                out.append(f"{s.file}:{s.line}: site marked stamped ({key[1]!r}) does not assign or forward "
                           f"service_scoped within its literal or later in its scope")
            if not row.stamped and s.mentions:
                out.append(f"{s.file}:{s.line}: site marked unstamped ({key[1]!r}) mentions service_scoped "
                           f"(a half-stamped caller): mark the row stamped or remove the field")
    for key, row in rows.items():
        if key not in found:
            out.append(f"{row.file}: stale EXPECTED row, no site with anchor {row.anchor!r} kind {row.kind!r} "
                       f"exists any more: delete or update the row")
    return out


def load_sources() -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(SRC_DIR.rglob("*")):
        if p.suffix in (".cpp", ".hpp") and "tests" not in p.relative_to(SRC_DIR).parts:
            out[str(p.relative_to(ROOT)).replace("\\", "/")] = p.read_text(encoding="utf-8")
    return out


def self_test(sources: dict[str, str]) -> list[str]:
    errs: list[str] = []
    base = scan(sources)
    if not base:
        return ["self-test: no DispatchCaller site found at all (the scanner stopped matching)"]
    if problems(base):
        errs.append("self-test: the real sources were already reported")
    stamped = [r for r in EXPECTED if r.stamped]
    unstamped = [r for r in EXPECTED if not r.stamped]
    if not stamped or not unstamped:
        return errs + ["self-test: EXPECTED must hold both stamped and unstamped rows"]

    def expect_fail(name: str, mutated: dict[str, str]) -> None:
        if not problems(scan(mutated)):
            errs.append(f"self-test: {name} was not reported")

    def with_src(rel: str, new: str) -> dict[str, str]:
        m = dict(sources)
        m[rel] = new
        return m

    # 1. remove each stamped site's stamping (every `service_scoped =` assignment in its file)
    for r in stamped:
        s = sources[r.file]
        new = re.sub(r"\bservice_scoped(\s*=)(?!=)", r"service_scoped_removed\1", s)
        if new == s:
            errs.append(f"self-test: stamped row {r.file} {r.anchor} has no service_scoped assignment to mutate")
        else:
            expect_fail(f"a stamped site without its stamp ({r.file} {r.anchor})", with_src(r.file, new))

    # 2. a new construction: a literal, a declare-then-assign, in an existing file and in a new file
    rel = unstamped[0].file
    expect_fail("a new DispatchCaller literal in an existing file",
                with_src(rel, sources[rel] + "\nvoid fake_new_site() { auto c = yuzu::server::DispatchCaller{.system = true}; }\n"))
    expect_fail("a new default-declared caller in an existing file",
                with_src(rel, sources[rel] + "\nvoid fake_new_decl() { yuzu::server::DispatchCaller c; c.principal = x; }\n"))
    expect_fail("a new DispatchCaller literal in a new file",
                with_src("server/core/src/zz_fake_new_file.cpp", "void f() { return DispatchCaller{.principal = p}; }\n"))
    # a comment or string naming the type is not a site
    if problems(scan(with_src(rel, sources[rel] + '\n// DispatchCaller{.system = true}\nconst char* k = "DispatchCaller{.system = true}";\n'))):
        errs.append("self-test: a comment or a string literal was taken for a construction site")

    # 3. a site deleted (its row goes stale), and a row for a site that never existed
    r0 = unstamped[0]
    expect_fail(f"a deleted site ({r0.file} {r0.anchor})",
                with_src(r0.file, re.sub(r"\bDispatchCaller\b", "DispatchCallerGone", sources[r0.file])))
    if not problems(base, EXPECTED + [Row(SRC + "nowhere.cpp", "ghost", "fields", False, 1, "x")]):
        errs.append("self-test: a stale EXPECTED row was not reported")

    # 4. a stamped site marked unstamped, and an unstamped site marked stamped
    flip = lambda target: [Row(r.file, r.anchor, r.kind, not r.stamped, r.count, r.reason) if r is target else r
                           for r in EXPECTED]
    if not problems(base, flip(stamped[0])):
        errs.append("self-test: a stamped site marked unstamped was not reported")
    if not problems(base, flip(unstamped[0])):
        errs.append("self-test: an unstamped site marked stamped was not reported")

    # 5. a half-stamped unstamped site: the field appears in a site the table calls unstamped
    def first_site(row: Row) -> Site:
        return [x for x in base if (x.file, x.anchor, x.kind) == (row.file, row.anchor, row.kind)][0]

    lit = next(r for r in unstamped if r.kind != "decl")
    lines = sources[lit.file].split("\n")
    for j in range(first_site(lit).line - 1, min(first_site(lit).line + 5, len(lines))):
        if "{" in lines[j] and "DispatchCaller" in lines[j]:
            lines[j] = lines[j].replace("{", "{.service_scoped = true, ", 1)
            break
    else:
        errs.append(f"self-test: cannot place a half-stamp in {lit.file}:{first_site(lit).line}")
    expect_fail(f"a half-stamped unstamped literal ({lit.file} {lit.anchor})", with_src(lit.file, "\n".join(lines)))
    dec = next(r for r in unstamped if r.kind == "decl")
    lines = sources[dec.file].split("\n")
    k = first_site(dec).line - 1
    lines[k] = lines[k] + " caller.service_scoped = true;"
    expect_fail(f"a half-stamped unstamped declaration ({dec.file} {dec.anchor})", with_src(dec.file, "\n".join(lines)))

    # 6. a changed count under a recorded anchor
    multi = [r for r in EXPECTED if r.count > 1]
    if not multi:
        errs.append("self-test: EXPECTED has no multi-site row to pin the count check")
    elif not problems(base, [Row(r.file, r.anchor, r.kind, r.stamped, r.count - 1, r.reason) if r is multi[0] else r
                             for r in EXPECTED]):
        errs.append("self-test: a changed site count was not reported")
    return errs


def main() -> int:
    sources = load_sources()
    if "--list" in sys.argv:
        for s in scan(sources):
            print(f"{s.file}:{s.line}: anchor={s.anchor!r} kind={s.kind} "
                  f"{'stamped' if s.stamped_evidence else 'unstamped'}{' (mentions)' if s.mentions else ''}")
        return 0
    errs = self_test(sources) + problems(scan(sources))
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("dispatch caller stamping sites lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
