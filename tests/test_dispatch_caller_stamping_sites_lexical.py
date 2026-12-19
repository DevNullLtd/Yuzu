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
  * a braced construction `DispatchCaller{...}` / `DispatchCaller name{...}` / `DispatchCaller name = {...}`
    (any namespace prefix; `struct DispatchCaller {` is the definition and is skipped),
  * `name = {...}` where `name` is a variable or member declared as a DispatchCaller, and a braced
    `return {...}` in a function or trailing-return lambda whose return type is DispatchCaller,
  * `make_unique` / `make_shared` / `make_optional<DispatchCaller>(...)`, paren-initialisation
    `DispatchCaller name(...)` and a temporary `DispatchCaller(...)` inside a function body,
  * every one of the above through a `using X = DispatchCaller;` / `typedef DispatchCaller X;` alias
    (an alias name is taken as the type in EVERY file, which over-reports loudly rather than hiding a site), and
  * a default-constructed declaration `DispatchCaller name;` whose members are then assigned
    (`name.field = ...`) in the same scope (a bare struct member declaration is not a site).
A copy (`DispatchCaller c = other;`) and a caller derived by a function call construct nothing and
are not sites; the literal inside a ternary fallback IS a site.

BACKSTOP: every other mention of the type name in a production file must be a recognised non-construction
use (a `const DispatchCaller&` / pointer parameter, a by-value parameter, a function declared to return it,
a `std::function` signature, `std::optional<DispatchCaller>` as a return type, reference, or a variable that
is never `.emplace`d, an alias definition, the struct definition, `DispatchCaller::`). Anything else (a
`std::vector<DispatchCaller>` whose `push_back({...})` builds one without naming the type, an `emplace`d
optional, a cast, a temporary outside a function body) FAILS as `UNCLASSIFIED use of DispatchCaller`: add a
row or extend the scanner. The EXPECTED table below stays the primary decision record. Not seen at all: a
construction that never names the type (a template `T c{}` instantiated with it, a deduced `auto` from a
braced list). Known gaps, all best-effort limits of a lexical tripwire: a braced `return {{...}}` from a
function returning `std::optional<DispatchCaller>`; a multi-declarator `DispatchCaller a, b;` that is
assigned in the body (the by-value-parameter rule accepts it); a member declared `DispatchCaller caller;`
whose fields are assigned from another scope or file (only the declaring scope is searched); and a stamp
expression is only required to MENTION `token_scope_service` or `service_scoped`, not to be correct (the
#9162 bundle gate pins the exact `derive_dispatch_caller` expression). This is why it is a tripwire and
not a proof.

Each site is keyed by (file, anchor, kind): the anchor is the nearest enclosing named function,
plus the label of each enclosing lambda (`.field =` or `x.field =` it is assigned to, else `lambda`);
the kind is `system` (`.system = true`), `deny_all` (only `.exec_visible = ...deny_all()`), `empty`
(`DispatchCaller{}`), `fields` (anything else), `decl` (declare-then-assign) or `call` (`make_*` / parenthesised
construction). The EXPECTED table
below holds one row per key: stamped or unstamped, how many sites, and the reason. Checked:
  * a site not in the table FAILS, naming file and line (add a row, or stamp it);
  * a row whose site no longer exists, or whose count differs, FAILS (stale row);
  * a `stamped` site must assign or forward `service_scoped` (inside its literal, or as
    `name.service_scoped =` later in its scope when it initialises a `DispatchCaller name`) from an
    EXPRESSION that reads the session (`token_scope_service`) or a forwarded `service_scoped`; the literals
    `false` and `true` do not count;
  * an `unstamped` site must not mention `service_scoped` at all (a half-stamped site fails).

`python3 tests/test_dispatch_caller_stamping_sites_lexical.py --list` prints every site found.
The self-test mutates the real sources in memory and expects each mutation to be reported: each stamped
site's stamp removed and made a literal (one site at a time), every construction shape above injected, every
unclassifiable shape injected, and a set of legitimate non-construction uses that must stay quiet. The
whole run takes about 10 s (the C++ comment/string lexer dominates; masked text is cached per source).
"""
import functools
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
    Row(SRC + "server.cpp", "start_web_server/quarantine_replay_dispatch_fn", "system", U, 1,
        "four-eyes P1: the quarantine reconciler's own closure, command_dispatch_fn plus approval_provenance = "
        "StoredContainmentReplay (the fifth approval-provenance stamping site, dispatch_caller.hpp): .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "start_web_server/guardian_push_fn_", "system", U, 1,
        "__guard__.push_rules guardian push (system_reserved): .system = true, no operator session exists"),
    Row(SRC + "server.cpp", "derive_live_dispatch_caller", "system", U, 1,
        "DEX perf + device live cards (#9703): the SAME .system = true authorization as command_dispatch_fn, plus the record owner only; "
        "authorization unchanged from command_dispatch_fn (no principal, no ceiling field), the owner added; a service-scoped session stamps an EMPTY owner, so its polls bind to nothing"),
    # ---- unstamped: never dispatches ----
    Row(SRC + "four_eyes_automation.hpp", "four_eyes_automation_refusal", "empty", U, 1,
        "four-eyes P2 pre-check: nothing is sent with this caller; the empty caller only asks four_eyes_denial whether the pair "
        "needs a second person, and it takes none of that function's exemptions (not system, no approval provenance)"),
]


class Site(NamedTuple):
    file: str
    line: int
    anchor: str
    kind: str
    stamp_rhs: tuple = ()  # right-hand sides of the `service_scoped` assignments belonging to this site
    mentions: bool = False
    stamp_lines: tuple = ()  # 1-based lines of those assignments (the self-test mutates exactly these)
    note: str = ""  # kind == "unclassified": what could not be classified


def stamp_rhs_ok(rhs: str) -> bool:
    """A stamp must be computed from the session (or forwarded from a caller/parameter), never a literal."""
    r = rhs.strip()
    return r not in ("true", "false") and bool(re.search(r"\b(?:token_scope_service|service_scoped)\b", r))


_FIELDS = r"(?:principal|principal_role|exec_visible|system|principal_is_admin|approval_provenance|service_scoped)"
_CONTROL = {"if", "for", "while", "switch", "catch", "else", "do", "try"}


_MASKED: dict[str, str] = {}


def masked_source(src: str) -> str:
    """Comments removed, strings blanked, dead `#if 0` lines blanked, every line kept (line numbers hold)."""
    got = _MASKED.get(src)
    if got is None:
        blank = lexh.lex(src, keep_strings=False)
        dead = lexh.dead_lines(blank)
        lines = re.findall(r"[^\n]*\n|[^\n]+", blank)
        got = _MASKED[src] = "".join("\n" if k in dead else l for k, l in enumerate(lines))
    return got


def prime_masked(src: str, masked: str) -> str:
    """Self-test only: register the masked form of a mutation derived from an already-lexed source, so the
    large file is not lexed again for every injected line (the lexer is the whole cost of this gate)."""
    _MASKED[src] = masked
    return src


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


def _rhs(t: str, start: int, hi: int) -> str:
    """The expression after an `=` at `start`: up to a top-level `,` or `;` or the enclosing close."""
    d = 0
    for k in range(start, hi):
        c = t[k]
        if c in "([{":
            d += 1
        elif c in ")]}":
            if d == 0:
                return t[start:k].strip()
            d -= 1
        elif c in ",;" and d == 0:
            return t[start:k].strip()
    return t[start:hi].strip()


def _stamps(t: str, lo: int, hi: int, pat: str) -> list[tuple[int, str]]:
    """(1-based line, right-hand side) of every `service_scoped` assignment matching `pat` in t[lo:hi]."""
    out = []
    for m in re.finditer(pat, t[lo:hi]):
        out.append((t.count("\n", 0, lo + m.start()) + 1, _rhs(t, lo + m.end(), hi)))
    return out


# ---- the type, its aliases and its variables ----

TYPE = "DispatchCaller"
_QUAL = r"(?:[A-Za-z_]\w*\s*::\s*)*"


@functools.lru_cache(maxsize=None)
def _aliases_in(src: str, names: tuple) -> frozenset:
    if TYPE not in src and not any(n in src for n in names):
        return frozenset()
    t = masked_source(src)
    tn = "(?:" + "|".join(map(re.escape, names)) + ")"
    out = {m.group(1) for m in re.finditer(rf"\busing\s+(\w+)\s*=\s*{_QUAL}{tn}\s*;", t)}
    out |= {m.group(1) for m in re.finditer(rf"\btypedef\s+{_QUAL}{tn}\s+(\w+)\s*;", t)}
    return frozenset(out)


@functools.lru_cache(maxsize=None)
def _vars_in(src: str, names: tuple) -> frozenset:
    if not any(n in src for n in names):
        return frozenset()
    t = masked_source(src)
    tn = "(?:" + "|".join(map(re.escape, names)) + ")"
    out = {m.group(1) for m in re.finditer(rf"\b{tn}\s*[&*]*\s*(?:const\s+)?(\w+)\s*(?=[;={{,)(])", t)}
    out |= {m.group(1) for m in re.finditer(rf"\bauto\s+(\w+)\s*=\s*{_QUAL}{tn}\b", t)}
    out |= {m.group(1) for m in re.finditer(rf"\boptional\s*<\s*{_QUAL}{tn}\s*>\s*(\w+)\s*[;={{,)(]", t)}
    return frozenset(out - {"const", "operator"})


def context(sources: dict[str, str]) -> tuple[frozenset, frozenset]:
    """(alias names of DispatchCaller, names of variables/members declared with it), over every file."""
    aliases: frozenset = frozenset()
    for _ in range(3):  # aliases of aliases
        names = (TYPE, *sorted(aliases))
        grown = aliases.union(*(_aliases_in(s, names) for s in sources.values()))
        if grown == aliases:
            break
        aliases = grown
    names = (TYPE, *sorted(aliases))
    return aliases, frozenset().union(*(_vars_in(s, names) for s in sources.values()))


@functools.lru_cache(maxsize=None)
def _idents(src: str) -> frozenset:
    return frozenset(re.findall(r"\w+", src))


def _stacks_at(t: str, positions) -> dict[int, tuple]:
    """The brace stack in force at each position (a `{` at a position is NOT yet on its own stack)."""
    pos = sorted(set(positions))
    out: dict[int, tuple] = {}
    stack: list[int] = []
    pi = 0
    for bm in re.finditer(r"[{}]", t):
        while pi < len(pos) and pos[pi] <= bm.start():
            out[pos[pi]] = tuple(stack)
            pi += 1
        if bm.group() == "{":
            stack.append(bm.start())
        elif stack:
            stack.pop()
    for p in pos[pi:]:
        out[p] = tuple(stack)
    return out


def _in_body(t: str, stk) -> bool:
    return any((f := _frame(t, b)) is not None for b in stk)


def _returns_type(t: str, stk, tn: str) -> bool:
    """Does the nearest enclosing function or lambda declare a return type of exactly DispatchCaller?"""
    for b in reversed(stk):
        f = _frame(t, b)
        if f is None or f[0] == "tool":
            continue
        frag = re.sub(r"\s+", " ", _fragment(t, b)).strip()
        m = re.search(r"->\s*([^(){};]*)$", frag)
        if m:
            rt = re.sub(r"\b(?:const|noexcept|override|final|mutable)\b", "", m.group(1)).strip()
            return bool(re.fullmatch(rf"(?:const\s+)?{_QUAL}{tn}", rt))
        if f[0] == "fn":
            i = frag.find(f[1])
            prefix = frag[:i].rstrip() if i > 0 else ""
            return bool(re.search(rf"(?:^|[\s\]])(?:const\s+)?{_QUAL}{tn}$", prefix))
        return False  # a lambda with no trailing return type cannot return a braced list
    return False


def _inside_template(pre: str, name: str) -> bool:
    """Is the text just after `pre` still inside an open `name<` template argument list?"""
    ms = list(re.finditer(rf"\b{name}\s*<", pre))
    if not ms:
        return False
    rest = pre[ms[-1].end():].replace("->", "")
    return 1 + rest.count("<") - rest.count(">") >= 1


def _classify(t: str, s: int, e: int, stk, tn: str) -> tuple[str, str | None]:
    """A DispatchCaller token that is not a brace/decl/make_* construction: ('ok'|'call'|'bad', var)."""
    pre = re.sub(rf"{_QUAL}$", "", t[max(0, s - 300):s]).rstrip()
    post = t[e:e + 300].lstrip()
    body = _in_body(t, stk)
    if re.search(r"\b(?:struct|class)$", pre) or post.startswith("::"):
        return "ok", None  # the definition; a static member or nested name
    if re.match(r"[&*]", post):
        return "ok", None  # a reference or pointer
    if re.search(r"\busing\s+\w+\s*=$", pre) or re.search(r"\btypedef$", pre):
        return "ok", None  # the alias definition (its uses are scanned as the type)
    if pre.endswith("->"):
        return "ok", None  # a trailing return type
    if _inside_template(pre, "function"):
        return "ok", None  # a std::function signature
    if re.search(r"\boptional\s*<$", pre) and post.startswith(">"):
        before = re.sub(r"\boptional\s*<$", "", pre).rstrip()
        before = re.sub(r"(?:std\s*::\s*)$", "", before).rstrip()
        rest = post[1:].lstrip()
        if before.endswith("->") or re.match(r"[&*]", rest):
            return "ok", None  # std::optional<DispatchCaller> as a return type or by reference
        if not body and re.match(r"[\w:~]+\s*\(", rest):
            return "ok", None  # a function declared to return std::optional<DispatchCaller>
        mv = re.match(r"(\w+)\s*[;=,)]", rest)
        if mv:  # a variable that only ever receives a caller another function derived (never `.emplace`d here)
            end = _balanced(t, stk[-1]) if stk else len(t)
            if not re.search(rf"\b{mv.group(1)}\s*\.\s*emplace\s*\(", t[e:len(t) if end < 0 else end]):
                return "ok", None
        return "bad", None
    m = re.match(r"([\w:~]+)\s*\(", post)
    if m and m.group(1) != "const":
        # `DispatchCaller name(`: a function declaration outside a body, paren-initialisation inside one
        return ("call", m.group(1)) if body else ("ok", None)
    if post.startswith("("):
        return ("call", None) if body else ("bad", None)  # a temporary `DispatchCaller(...)`
    if re.match(r"(?:const\s+)?\w+\s*[,)]", post):
        return "ok", None  # a by-value parameter
    if re.match(r"(?:const\s+)?\w+\s*=\s*[^{=]", post):
        return "ok", None  # a copy or a caller derived by a call: constructs nothing
    return "bad", None


def _analyse(rel: str, src: str, aliases: frozenset, var_names: frozenset) -> tuple[Site, ...]:
    names = (TYPE, *sorted(aliases))
    if not any(n in src for n in names):
        return ()
    t = masked_source(src)
    orig_lines = src.split("\n")
    tn = "(?:" + "|".join(map(re.escape, names)) + ")"
    # candidates: pos -> (form, var, tail_hint); claimed spans are the matches that classify the token
    cands: dict[int, tuple[str, str | None]] = {}
    claimed: list[tuple[int, int]] = []
    for m in re.finditer(rf"\b{tn}\s*(?:(\w+)\s*)?\{{", t):
        before = t[max(0, m.start() - 60):m.start()]
        claimed.append(m.span())
        if re.search(r"\b(?:struct|class)\s*$", before):
            continue
        if re.search(r"->\s*(?:[A-Za-z_]\w*::)*$", before):
            continue  # a lambda's trailing return type, not a construction
        cands[m.end() - 1] = ("brace", m.group(1))  # `T name{` is a braced declaration; `T{` a literal
    for m in re.finditer(rf"\b{tn}\s+(\w+)\s*;", t):
        cands[m.start()] = ("decl", m.group(1))
        claimed.append(m.span())
    for m in re.finditer(rf"\b{tn}\s+(?:const\s+)?(\w+)\s*=\s*\{{", t):  # `T name = {...}`
        cands[m.end() - 1] = ("brace", m.group(1))
        claimed.append(m.span())
    for m in re.finditer(r"(?:[\w\]\)]\s*(?:\.|->)\s*)?\b(\w+)\s*=\s*\{", t):  # `name = {...}` on a DispatchCaller
        if m.group(1) in var_names and (m.end() - 1) not in cands:
            cands[m.end() - 1] = ("brace", m.group(1))
    for m in re.finditer(r"\breturn\s*\{", t):  # `return {...}` where the function returns a DispatchCaller
        cands.setdefault(m.end() - 1, ("return", None))
    for m in re.finditer(rf"\bmake_(?:unique|shared|optional)\s*<\s*{_QUAL}{tn}\s*>\s*\(", t):
        cands[m.end() - 1] = ("call", None)
        claimed.append(m.span())
    occ = [m for m in re.finditer(rf"\b{tn}\b", t)
           if not any(a <= m.start() < b for a, b in claimed)]
    stacks = _stacks_at(t, list(cands) + [m.start() for m in occ])
    sites: list[Site] = []

    def add_site(idx: int, form: str, var: str | None, at: int | None = None) -> None:
        at = idx if at is None else at  # where the token sits (the stack and the line are read there)
        stk = stacks[at]
        line = t.count("\n", 0, at) + 1
        scope_end = _balanced(t, stk[-1]) if stk else len(t)
        if scope_end < 0:
            scope_end = len(t)
        if form == "return" and not _returns_type(t, stk, tn):
            return
        if form in ("brace", "return"):
            end = _balanced(t, idx)
            body = t[idx + 1:end - 1]
            stmt_start = max(t.rfind(";", 0, idx), t.rfind("{", 0, idx), t.rfind("}", 0, idx)) + 1
            decl = re.search(rf"\b(?:{tn}|auto)\s+(?:const\s+)?(\w+)\s*=", t[stmt_start:idx])
            name = var or (decl.group(1) if decl else None)
            tail_lo, tail = end, scope_end
            kind = _kind(body)
            stamps = _stamps(t, idx + 1, end - 1, r"(?<!\w)\.service_scoped\s*=(?!=)")
            mention = bool(re.search(r"\bservice_scoped\b", body))
        elif form == "call":
            name = var
            end = _balanced(t, idx, "(", ")")
            tail_lo, tail = (end if end > 0 else idx), scope_end
            kind = "call"
            stamps, mention = [], False
        else:  # decl
            name = var
            if not re.search(rf"\b{re.escape(name)}\.{_FIELDS}\s*=(?!=)", t[idx:scope_end]):
                return  # a bare member declaration, not a construction
            tail_lo, tail = idx, scope_end
            kind = "decl"
            stamps, mention = [], False
        if name:
            pat = rf"\b{re.escape(name)}\.service_scoped\s*=(?!=)"
            stamps = stamps + _stamps(t, tail_lo, tail, pat)
            mention = mention or bool(re.search(rf"\b{re.escape(name)}\.service_scoped\b", t[tail_lo:tail]))
        sites.append(Site(rel, line, _anchor(t, list(stk), orig_lines), kind, tuple(r for _, r in stamps),
                          mention, tuple(l for l, _ in stamps)))

    for idx in sorted(cands):
        form, var = cands[idx]
        add_site(idx, form, var)
    # backstop: every other mention of the type must be a recognised non-construction use
    for m in occ:
        verdict, var = _classify(t, m.start(), m.end(), stacks[m.start()], tn)
        if verdict == "call":
            add_site(t.find("(", m.end()), "call", var, at=m.start())
        elif verdict == "bad":
            sites.append(Site(rel, t.count("\n", 0, m.start()) + 1, "", "unclassified",
                              note=re.sub(r"\s+", " ", t[m.start():m.start() + 70]).strip()))
    return tuple(sites)


_analyse_cached = functools.lru_cache(maxsize=None)(_analyse)


def find_sites(rel: str, src: str, aliases: frozenset = frozenset(), var_names: frozenset = frozenset()) -> list[Site]:
    ids = _idents(src)  # only what the file mentions can matter to it, which keeps the cache key stable
    return list(_analyse_cached(rel, src, aliases & ids, var_names & ids))


def scan(sources: dict[str, str]) -> list[Site]:
    aliases, var_names = context(sources)
    out: list[Site] = []
    for rel in sorted(sources):
        out.extend(find_sites(rel, sources[rel], aliases, var_names))
    return out


def problems(sites: list[Site], expected: list[Row] = None) -> list[str]:
    expected = EXPECTED if expected is None else expected
    out: list[str] = []
    rows = {(r.file, r.anchor, r.kind): r for r in expected}
    if len(rows) != len(expected):
        out.append("EXPECTED has a duplicate (file, anchor, kind) key")
    found: dict[tuple, list[Site]] = defaultdict(list)
    for s in sites:
        if s.kind == "unclassified":
            out.append(f"{s.file}:{s.line}: UNCLASSIFIED use of DispatchCaller at {s.file}:{s.line} ({s.note!r}): "
                       f"add a row or extend the scanner (a container, an optional that is emplaced, a cast or any "
                       f"other shape this gate cannot tell from a construction)")
            continue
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
            if row.stamped and not any(stamp_rhs_ok(r) for r in s.stamp_rhs):
                if s.stamp_rhs:
                    out.append(f"{s.file}:{s.line}: site marked stamped ({key[1]!r}) assigns service_scoped from "
                               f"{s.stamp_rhs[0]!r}, which is a literal or does not read the session's "
                               f"token_scope_service (or a forwarded service_scoped)")
                else:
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

    def expect_fail(name: str, mutated: dict[str, str], needle: str = "") -> None:
        got = problems(scan(mutated))
        if not got:
            errs.append(f"self-test: {name} was not reported")
        elif needle and not any(needle in g for g in got):
            errs.append(f"self-test: {name} was reported, but not as {needle!r}: {got[0][:160]}")

    def with_src(rel: str, new: str) -> dict[str, str]:
        m = dict(sources)
        m[rel] = new
        return m

    def edit_lines(rel: str, lines_1based: tuple, fn) -> str | None:
        """The source with `fn` applied to exactly the given (code) lines; None if nothing changed."""
        lines = sources[rel].split("\n")
        mlines = masked_source(sources[rel]).split("\n")
        for n in lines_1based:
            lines[n - 1] = fn(lines[n - 1])
            if len(mlines) == len(lines):
                mlines[n - 1] = fn(mlines[n - 1])
        new = "\n".join(lines)
        if new == sources[rel]:
            return None
        return prime_masked(new, "\n".join(mlines)) if len(mlines) == len(lines) else new

    def appended(rel: str, snippet: str) -> dict[str, str]:
        """`sources` with a snippet appended to one file (its masked form is the base's plus the snippet's)."""
        new = sources[rel] + "\n" + snippet + "\n"
        prime_masked(new, masked_source(sources[rel]) + "\n" + masked_source("\n" + snippet + "\n").lstrip("\n") + "\n")
        return with_src(rel, new)

    # 1. take ONE stamped site's stamp away at a time (rename the assignment, then make it a literal)
    for r in stamped:
        for site in (x for x in base if (x.file, x.anchor, x.kind) == (r.file, r.anchor, r.kind)):
            if not site.stamp_lines:
                errs.append(f"self-test: stamped site {r.file}:{site.line} {r.anchor} has no service_scoped assignment")
                continue
            what = f"{r.file}:{site.line} {r.anchor}"
            gone = edit_lines(r.file, site.stamp_lines,
                              lambda l: re.sub(r"\bservice_scoped(\s*=)(?!=)", r"service_scoped_removed\1", l, count=1))
            if gone is None:
                errs.append(f"self-test: cannot remove the stamp of {what}")
            else:
                expect_fail(f"a stamped site without its stamp ({what})", with_src(r.file, gone), "does not assign")
            for lit in ("false", "true"):
                new = edit_lines(r.file, site.stamp_lines,
                                 lambda l, lit=lit: re.sub(r"(\bservice_scoped\s*=(?!=)\s*)[^,;}]*", rf"\g<1>{lit}", l, count=1))
                if new is None:
                    errs.append(f"self-test: cannot make the stamp of {what} a literal {lit}")
                else:
                    expect_fail(f"a stamped site assigning the literal {lit} ({what})", with_src(r.file, new), "literal")

    # 2. a new construction of every shape, in an existing file and in a new file
    rel = unstamped[0].file
    NS = "yuzu::server::"
    shapes = {
        "a literal": f"void fake_a() {{ auto c = {NS}DispatchCaller{{.system = true}}; }}",
        "a default-declared caller": f"void fake_b() {{ {NS}DispatchCaller c; c.principal = x; }}",
        "an = { aggregate declaration": f"void fake_c() {{ {NS}DispatchCaller c = {{.principal = x}}; }}",
        "an = { assignment to a caller": f"void fake_d() {{ {NS}DispatchCaller c; c = {{.principal = x}}; }}",
        "a braced return in a DispatchCaller function": f"{NS}DispatchCaller fake_e() {{ return {{.principal = x}}; }}",
        "a braced return in a trailing-return lambda": f"void fake_f() {{ auto l = []() -> {NS}DispatchCaller {{ return {{.principal = x}}; }}; }}",
        "make_unique": f"void fake_g() {{ auto p = std::make_unique<{NS}DispatchCaller>(); }}",
        "make_shared": f"void fake_h() {{ auto p = std::make_shared<{NS}DispatchCaller>(); }}",
        "make_optional": f"void fake_i() {{ auto p = std::make_optional<{NS}DispatchCaller>(); }}",
        "paren-init": f"void fake_j() {{ {NS}DispatchCaller c(x); }}",
        "a temporary built with parentheses": f"void fake_k() {{ use({NS}DispatchCaller(x)); }}",
        "a using alias": f"using Dc = {NS}DispatchCaller;\nvoid fake_l() {{ Dc c{{.principal = x}}; }}",
        "a using alias literal": f"using Dc = {NS}DispatchCaller;\nvoid fake_m() {{ use(Dc{{.principal = x}}); }}",
        "a typedef alias": f"typedef {NS}DispatchCaller Dc;\nvoid fake_n() {{ Dc c = {{.principal = x}}; }}",
        "an alias of an alias": f"using Dc = {NS}DispatchCaller;\nusing Dd = Dc;\nvoid fake_o() {{ Dd c{{.principal = x}}; }}",
    }
    for name, code in shapes.items():
        expect_fail(f"a new construction: {name}, in an existing file", appended(rel, code),
                    "unknown DispatchCaller construction site")
    expect_fail("a new DispatchCaller literal in a new file",
                with_src("server/core/src/zz_fake_new_file.cpp", "void f() { return DispatchCaller{.principal = p}; }\n"),
                "unknown DispatchCaller construction site")
    unclassifiable = {
        "a vector of callers (push_back / emplace_back build it)": f"void fake_p() {{ std::vector<{NS}DispatchCaller> v; v.push_back({{.principal = x}}); }}",
        "an optional that is emplaced": f"void fake_q() {{ std::optional<{NS}DispatchCaller> o; o.emplace(); }}",
        "a cast": f"void fake_r() {{ auto c = static_cast<{NS}DispatchCaller>(x); }}",
        "an unclassified temporary at namespace scope": f"auto fake_s = {NS}DispatchCaller(x);",
    }
    for name, code in unclassifiable.items():
        expect_fail(f"{name}, in an existing file", appended(rel, code), "UNCLASSIFIED")
    # a comment or string naming the type is not a site, and neither is a non-construction use
    benign = (
        '\n// DispatchCaller{.system = true}\nconst char* k = "DispatchCaller{.system = true}";\n'
        f"void fake_g1(const {NS}DispatchCaller& c, {NS}DispatchCaller by_value, {NS}DispatchCaller* p);\n"
        f"using CallerFn = std::function<{NS}DispatchCaller(const httplib::Request&)>;\n"
        f"using VisFn = std::function<std::optional<{NS}DispatchCaller>(int)>;\n"
        f"{NS}DispatchCaller fake_g2(const std::string& u);\n"
        f"std::optional<{NS}DispatchCaller> fake_g3(int);\n"
        f"void fake_g4(const std::optional<{NS}DispatchCaller>& o);\n"
        f"void fake_g5() {{ const {NS}DispatchCaller c = fake_g2(\"u\"); {NS}DispatchCaller d = c; "
        f"auto l = []() -> std::optional<{NS}DispatchCaller> {{ return std::nullopt; }}; }}\n"
        f"struct Holder {{ {NS}DispatchCaller caller; }};\n"
    )
    got = problems(scan(appended(rel, benign)))
    if got:
        errs.append(f"self-test: a comment, a string or a non-construction use was reported: {got[0][:200]}")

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
                  f"{'stamped' if any(stamp_rhs_ok(r) for r in s.stamp_rhs) else 'unstamped'}{' (mentions)' if s.mentions else ''}"
                  f"{' ' + s.note if s.note else ''}")
        return 0
    errs = self_test(sources) + problems(scan(sources))
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("dispatch caller stamping sites lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
