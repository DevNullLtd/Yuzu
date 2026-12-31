#!/usr/bin/env python3
"""Lexical gate: the "Outbound connections" panel of the Integrations page.

What it reads: server/core/src/outbound_panel_render.{hpp,cpp} (the renderer),
server/core/src/outbound_panel_routes.{hpp,cpp} (the fragment and script routes),
server/core/static/yuzu-integrations-outbound.js (the page script), the REST health route
(outbound_connection_routes.cpp), the MCP health tool (mcp_tools_outbound.cpp) and the operator
docs. C++ is read as tokens with comments dropped and string literals kept, the script with its
comments dropped, so a comment satisfies nothing and trips nothing. A source scan: it says nothing
about what runs; the behavioural proof is test_outbound_panel_render.cpp and
test_outbound_panel_routes.cpp, and a real browser is not part of this gate.

  a. The panel files are leaves. None includes a transport, credential, key, store, Postgres,
     sender, destination or spdlog header; only the routes files may include httplib.h.
  b. The renderer escapes everything it prints. In every function that returns std::string, each
     returned or appended value is built only from string literals, the escaping helpers
     (`html_escape`, `html_escape_marked`, `std::to_string`), helper functions of the same file
     that themselves pass this check, and local strings built that way. A raw variable, a raw
     member or a call to anything else inside the markup is a finding. Two pre-escaped
     parameters are allowed and pinned: `action_button`'s `extra_attrs` (every call must pass a
     built-safe expression) and the fixed-token parameters `cls` of `pill` and `action` of
     `action_button` (written only as `std::string{...}`, every call must pass a literal). `text`
     must call `html_escape_marked` and `attr` must call `html_escape`. No markup literal sits
     outside those functions.
  c. The renderer's strings carry no `hx-on`, no inline `on*=` handler, no `style=`, no hex
     colour. (Dynamic values are escaped in b; the three action names are pinned here.)
  d. The page script has none of innerHTML, outerHTML, insertAdjacentHTML, eval(, new Function,
     document.write, window.confirm (and the other blocking dialogs), no network call of its
     own, no `hx-on`, `on*=` or `style=`, no hex colour, no template literal. Every call is
     `.request('POST', ...)`; every string with a slash is one of the two route prefixes or the
     three route tails.
  e. The fragment route runs `admin_fn`, then `perm_fn` for OutboundConnection:Read, then
     `perm_fn` for OutboundRequestAll:Read, each as `if (!gate) return;`, and nothing is read or
     written before the third. It answers `no-store`. The script route is `no-store`. The
     registration refuses when any of the closures is missing.
  f. `PanelDeps` holds exactly the five read closures: no write closure.
  g. The panel fragment, the REST health route and the MCP health tool each name the same two
     securables, OutboundConnection:Read then OutboundRequestAll:Read, before they read.
  h. The docs name the leader limit and the step-up behaviour.

The self-test mutates synthetic in-memory inputs only (it needs no real tree); the real-tree test
runs the live checks over the tree this file sits in.
"""
import collections
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
RENDER_HPP = SRC + "outbound_panel_render.hpp"
RENDER_CPP = SRC + "outbound_panel_render.cpp"
ROUTES_HPP = SRC + "outbound_panel_routes.hpp"
ROUTES_CPP = SRC + "outbound_panel_routes.cpp"
PANEL_FILES = (RENDER_HPP, RENDER_CPP, ROUTES_HPP, ROUTES_CPP)
JS = "server/core/static/yuzu-integrations-outbound.js"
REST_CPP = SRC + "outbound_connection_routes.cpp"
ADMIN_HPP = SRC + "outbound_connection_admin.hpp"
MCP_CPP = SRC + "mcp_tools_outbound.cpp"
DOC_USER = "docs/user-manual/outbound-connections.md"
DOC_CONN = "docs/outbound-connections.md"
DOC_BREAKER = "docs/outbound-circuit-breaker.md"
DOCS = (DOC_USER, DOC_CONN, DOC_BREAKER)

FRAGMENT_PATH = "/fragments/settings/outbound"
SCRIPT_PATH = "/static/yuzu-integrations-outbound.js"
REST_HEALTH_PATH = "/api/v1/outbound/connections/health"
MCP_HEALTH_TOOL = "list_outbound_connection_health"
MCP_HEALTH_HANDLER = "handle_list_outbound_connection_health"
# The two securables every health read names, in the order they are checked.
SECURABLES = [("OutboundConnection", "Read"), ("OutboundRequestAll", "Read")]

# The closures of PanelDeps: exactly these, all reads (f).
PANEL_CLOSURES = ("admin_fn", "perm_fn", "health_fn", "held_fn", "now_fn")
# The data-ob-action values the renderer may write (c); the script handles exactly these.
ACTIONS = ("pause", "resume", "resolve")

# a. includes
FORBIDDEN_INCLUDES = (r"outbound_transport", r"outbound_http_client", r"outbound_destination",
                      r"outbound_sender", r"secret_codec", r"credential", r"key_provider",
                      r"key_ref", r"_store", r"(^|/)pg/", r"spdlog", r"(^|/)libpq")
HTTPLIB_RE = r"(^|/)httplib\.h$"

# b. escaping
ESCAPERS = {"html_escape", "html_escape_marked", "std::to_string"}
# (function, parameter) pairs: a parameter built safe by every caller.
PREESCAPED = {("action_button", "extra_attrs")}
# (function, parameter) pairs: a parameter that is only ever a literal at every call.
FIXED_TOKEN = {("pill", "cls"), ("action_button", "action")}
# function -> argument positions that are written into markup as they are.
HTML_ARGS = {"action_button": (3,)}
# function -> argument positions that must be a single string literal at every call.
LITERAL_ARGS = {"pill": (0,), "action_button": (0,)}

# d. script
JS_BANNED = ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function",
             "document.write", "window.confirm", "window.alert", "window.prompt", "fetch(",
             "XMLHttpRequest", "sendBeacon", "htmx.ajax", "WebSocket", "EventSource",
             "importScripts", "hx-on", "setAttribute('on", 'setAttribute("on', "localStorage",
             "sessionStorage", "location.assign", "location.href", "location.replace", "`")
JS_URL_STRINGS = {"/api/v1/outbound/connections/", "/api/v1/outbound/requests/", "/pause",
                  "/resume", "/resolve"}
HEX_COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b")
INLINE_HANDLER = re.compile(r"(?:^|[\s.\"'<])on[a-z]+\s*=(?!=)", re.I)


# --- tokens ------------------------------------------------------------------------------------
Tok = collections.namedtuple("Tok", "kind text pos end")

_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)|(?P<cm>//[^\n]*|/\*.*?\*/)"
    r'|(?P<raw>(?:u8|[uUL])?R"(?P<d>[^()\\\s]{0,16})\((?P<rb>.*?)\)(?P=d)")'
    r'|(?P<str>(?:u8|[uUL])?"(?:[^"\\\n]|\\.)*")'
    r"|(?P<chr>(?:u8|[uUL])?'(?:[^'\\\n]|\\.)+')"
    r"|(?P<num>\d(?:\w|'(?=\w))*)"
    r"|(?P<id>[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)"
    r"|(?P<op>>=|<=|==|!=|->|&&|\|\||.)", re.S)
_ESC = {"n": "\n", "t": "\t"}
_OPEN = {"(", "[", "{"}
_CLOSE = {")", "]", "}"}


def tokenize(text):
    """Tokens of C++ `text` without whitespace and comments. Kinds: str (text = the unescaped
    contents, raw strings as written), chr, num, id (qualified names kept whole), op."""
    out = []
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind in ("ws", "cm"):
            continue
        s = m.group()
        if kind == "raw":
            out.append(Tok("str", m.group("rb"), m.start(), m.end()))
        elif kind == "str":
            body = s[s.index('"') + 1:-1]
            body = re.sub(r"\\(.)", lambda e: _ESC.get(e.group(1), e.group(1)), body, flags=re.S)
            out.append(Tok("str", body, m.start(), m.end()))
        else:
            out.append(Tok(kind, s, m.start(), m.end()))
    return out


def strip_comments(text):
    """`text` with every comment replaced by blanks (newlines kept), strings untouched."""
    out, last = [], 0
    for m in _TOKEN_RE.finditer(text):
        if m.lastgroup == "cm":
            out.append(text[last:m.start()])
            out.append(re.sub(r"[^\n]", " ", m.group()))
            last = m.end()
    out.append(text[last:])
    return "".join(out)


def match_close(toks, i):
    """Index of the token closing the bracket at toks[i] (len(toks) when unclosed)."""
    depth = 0
    for j in range(i, len(toks)):
        t = toks[j]
        if t.kind == "op":
            if t.text in _OPEN:
                depth += 1
            elif t.text in _CLOSE:
                depth -= 1
                if depth == 0:
                    return j
    return len(toks)


def split_top(toks, seps):
    """Split `toks` at the top-level tokens whose text is in `seps` (brackets nest)."""
    parts, cur, depth = [], [], 0
    for t in toks:
        if t.kind == "op" and t.text in _OPEN:
            depth += 1
        elif t.kind == "op" and t.text in _CLOSE:
            depth -= 1
        if depth == 0 and t.kind == "op" and t.text in seps:
            parts.append(cur)
            cur = []
        else:
            cur.append(t)
    parts.append(cur)
    return parts


def split_args(toks, open_idx):
    """The top-level comma-separated token lists inside the bracket at toks[open_idx]."""
    close = match_close(toks, open_idx)
    inner = toks[open_idx + 1:close]
    return split_top(inner, {","}) if inner else []


def joined(toks):
    return " ".join(t.text for t in toks)


def includes(text):
    return re.findall(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', strip_comments(text), re.M)


# --- check a: leaves ---------------------------------------------------------------------------
def check_includes(rel, text):
    out = []
    routes = rel in (ROUTES_HPP, ROUTES_CPP)
    for inc in includes(text):
        if re.search(HTTPLIB_RE, inc):
            if not routes:
                out.append(f"{rel}: includes {inc} (only the routes files may)")
            continue
        for pat in FORBIDDEN_INCLUDES:
            if re.search(pat, inc):
                out.append(f"{rel}: includes {inc} (a panel file stays free of transports, "
                           f"credentials, keys, stores, Postgres, the sender and logging)")
    return out


# --- check b: the renderer escapes -------------------------------------------------------------
def string_functions(toks):
    """[(name, params tokens, body lo, body hi)] of every `std::string name(...) {...}`; body
    indexes are the tokens strictly inside the braces."""
    out = []
    for i, t in enumerate(toks):
        if t.text != "std::string" or i + 2 >= len(toks):
            continue
        name, paren = toks[i + 1], toks[i + 2]
        if name.kind != "id" or paren.text != "(":
            continue
        close = match_close(toks, i + 2)
        if close + 1 < len(toks) and toks[close + 1].text == "{":
            out.append((name.text, toks[i + 3:close], close + 2, match_close(toks, close + 1)))
    return out


def param_names(params):
    names = set()
    for part in split_top(params, {","}):
        ids = [t for t in part if t.kind == "id"]
        if ids and (len(part) < 2 or part[-1].kind == "id"):
            names.add(ids[-1].text)
    return names


def contexts(toks, lo, hi):
    """The expressions of one function body that print or return a string:
    ("local", name, expr tokens | None) for `std::string name [= expr];`,
    ("append", None, expr) for `x += expr;`, ("return", None, expr) for `return expr;`."""
    out = []
    i = lo
    while i < hi:
        t = toks[i]
        if t.text == "std::string" and i + 1 < hi and toks[i + 1].kind == "id" \
                and toks[i + 1].text != "" and (i + 2 < hi) and toks[i + 2].text in ("=", ";", "{"):
            name = toks[i + 1].text
            if toks[i + 2].text == ";":
                out.append(("local", name, None))
            elif toks[i + 2].text == "=":
                end = _stmt_end(toks, i + 3, hi)
                out.append(("local", name, toks[i + 3:end]))
                i = end
        elif t.text == "return":
            end = _stmt_end(toks, i + 1, hi)
            out.append(("return", None, toks[i + 1:end]))
            i = end
        elif t.text == "+" and i + 1 < hi and toks[i + 1].text == "=" \
                and toks[i].end == toks[i + 1].pos:
            end = _stmt_end(toks, i + 2, hi)
            out.append(("append", None, toks[i + 2:end]))
            i = end
        i += 1
    return out


def _stmt_end(toks, start, hi):
    depth = 0
    for j in range(start, hi):
        t = toks[j]
        if t.kind == "op" and t.text in _OPEN:
            depth += 1
        elif t.kind == "op" and t.text in _CLOSE:
            depth -= 1
        elif depth == 0 and t.kind == "op" and t.text == ";":
            return j
    return hi


class Env:
    def __init__(self, fn, safe_functions, safe_locals):
        self.fn = fn
        self.safe_functions = safe_functions
        self.safe_locals = safe_locals


def classify_expr(toks, env):
    """Findings (strings) for an expression: [] when every part is safe."""
    if not toks:
        return []
    qs = split_top(toks, {"?"})
    if len(qs) > 1:
        rest = toks[len(qs[0]) + 1:]
        # the first top-level `:` after the `?` that is not part of a nested `?:`
        depth_q, parts, cur, depth = 0, [], [], 0
        for t in rest:
            if t.kind == "op" and t.text in _OPEN:
                depth += 1
            elif t.kind == "op" and t.text in _CLOSE:
                depth -= 1
            if depth == 0 and t.kind == "op" and t.text == "?":
                depth_q += 1
            if depth == 0 and t.kind == "op" and t.text == ":" and depth_q == 0 and not parts:
                parts.append(cur)
                cur = []
                continue
            if depth == 0 and t.kind == "op" and t.text == ":" and depth_q > 0:
                depth_q -= 1
            cur.append(t)
        parts.append(cur)
        out = []
        for branch in parts:
            out += classify_expr(branch, env)
        return out
    # split at a binary `+` (not `++`, not `+=`)
    ops, cur, depth = [], [], 0
    for k, t in enumerate(toks):
        if t.kind == "op" and t.text in _OPEN:
            depth += 1
        elif t.kind == "op" and t.text in _CLOSE:
            depth -= 1
        if depth == 0 and t.kind == "op" and t.text == "+":
            adjacent_next = k + 1 < len(toks) and toks[k + 1].pos == t.end
            adjacent_prev = k > 0 and toks[k - 1].end == t.pos and toks[k - 1].text == "+"
            if not adjacent_next and not adjacent_prev:
                ops.append(cur)
                cur = []
                continue
        cur.append(t)
    ops.append(cur)
    out = []
    for op in ops:
        out += classify_operand(op, env)
    return out


def classify_operand(op, env):
    if not op:
        return []
    if all(t.kind == "str" for t in op):
        return []
    if op[0].text == "(" and match_close(op, 0) == len(op) - 1:
        return classify_expr(op[1:-1], env)
    if op[0].text == "std::string" and len(op) >= 3 and op[1].text == "{" \
            and match_close(op, 1) == len(op) - 1:
        inner = op[2:-1]
        if all(t.kind == "str" for t in inner):
            return []
        if len(inner) == 1 and inner[0].kind == "id" and (env.fn, inner[0].text) in FIXED_TOKEN:
            return []
        return [f"{env.fn}: std::string{{{joined(inner)}}} wraps a value that is not a literal"]
    if op[0].kind == "id" and len(op) >= 3 and op[1].text == "(" \
            and match_close(op, 1) == len(op) - 1:
        name = op[0].text
        if name in ESCAPERS:
            return []
        if name in env.safe_functions:
            out = []
            args = split_args(op, 1)
            for pos in HTML_ARGS.get(name, ()):
                if pos < len(args):
                    out += classify_expr(args[pos], env)
            return out
        return [f"{env.fn}: `{name}(...)` is not an escaping helper of this file"]
    if len(op) == 1 and op[0].kind == "id":
        name = op[0].text
        if name in env.safe_locals or (env.fn, name) in PREESCAPED:
            return []
        return [f"{env.fn}: `{name}` is a raw variable inside the markup"]
    return [f"{env.fn}: `{joined(op)}` is a raw value inside the markup"]


def function_findings(toks, name, params, lo, hi, safe_functions):
    env = Env(name, safe_functions, set())
    out = []
    for kind, local, expr in contexts(toks, lo, hi):
        if kind == "local":
            found = classify_expr(expr, env) if expr is not None else []
            out += found
            if not found:
                env.safe_locals.add(local)
        else:
            out += classify_expr(expr, env)
    return out


def call_sites(toks, name):
    """[(index of the name token, argument token lists)] of every call of `name` (a definition,
    whose return type `std::string` precedes the name, is not a call)."""
    out = []
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == name and i + 1 < len(toks) and toks[i + 1].text == "(" \
                and not (i > 0 and toks[i - 1].text == "std::string"):
            out.append((i, split_args(toks, i + 1)))
    return out


def check_escaping(rel, toks):
    out = []
    funcs = string_functions(toks)
    if not funcs:
        return [f"{rel}: no std::string function found (the renderer builds markup in some)"]
    # fixpoint: a function is safe once all its expressions are safe given the safe ones so far
    safe = set(ESCAPERS)
    changed = True
    while changed:
        changed = False
        for name, params, lo, hi in funcs:
            if name not in safe and not function_findings(toks, name, params, lo, hi, safe):
                safe.add(name)
                changed = True
    for name, params, lo, hi in funcs:
        out += function_findings(toks, name, params, lo, hi, safe)
    # the two base helpers are the escaping ones
    by_name = {}
    for name, params, lo, hi in funcs:
        by_name.setdefault(name, []).append((lo, hi))
    for helper, escaper in (("text", "html_escape_marked"), ("attr", "html_escape")):
        spans = by_name.get(helper)
        if not spans:
            out.append(f"{rel}: helper `{helper}` not found")
            continue
        for lo, hi in spans:
            if not any(t.text == escaper and k + 1 < hi and toks[k + 1].text == "("
                       for k, t in enumerate(toks[lo:hi], lo)):
                out.append(f"{rel}: `{helper}` does not call {escaper}")
    # pre-escaped and fixed-token parameters: every call site passes what the body relies on
    for fn, positions in LITERAL_ARGS.items():
        for i, args in call_sites(toks, fn):
            for pos in positions:
                if pos >= len(args) or not (args[pos] and all(t.kind == "str" for t in args[pos])):
                    out.append(f"{rel}: call of {fn} passes a non-literal as argument {pos}")
    for fn, positions in HTML_ARGS.items():
        for i, args in call_sites(toks, fn):
            enclosing = next((n for n, _p, lo, hi in funcs if lo <= i < hi), "(file)")
            e = Env(enclosing, safe, set(_locals_before(toks, funcs, i)))
            for pos in positions:
                if pos < len(args):
                    out += classify_expr(args[pos], e)
    # markup literal outside any analysed function
    spans = [(lo, hi) for _n, _p, lo, hi in funcs]
    for k, t in enumerate(toks):
        if t.kind == "str" and "<" in t.text and not any(lo <= k < hi for lo, hi in spans):
            out.append(f"{rel}: a markup literal sits outside the escaping-checked functions: "
                       f"{t.text[:40]!r}")
    return out


def _locals_before(toks, funcs, i):
    """Safe locals of the function that holds token i, declared before it (approximation: every
    `std::string name = ...` of the function whose expression is safe is taken as safe by the
    caller's own check in function_findings; a use before its declaration does not compile)."""
    for name, params, lo, hi in funcs:
        if lo <= i < hi:
            return [n for kind, n, expr in contexts(toks, lo, i) if kind == "local"]
    return []


# --- check c: the renderer's strings -----------------------------------------------------------
def check_markup_strings(rel, toks):
    out = []
    actions = []
    for t in toks:
        if t.kind != "str":
            continue
        s = t.text
        if "hx-on" in s:
            out.append(f"{rel}: markup string has hx-on: {s[:50]!r}")
        if INLINE_HANDLER.search(s):
            out.append(f"{rel}: markup string has an inline on*= handler: {s[:50]!r}")
        if re.search(r"style\s*=", s, re.I):
            out.append(f"{rel}: markup string has style=: {s[:50]!r}")
        if HEX_COLOUR.search(s):
            out.append(f"{rel}: markup string has a hex colour: {s[:50]!r}")
        if re.search(r"<script|javascript:", s, re.I):
            out.append(f"{rel}: markup string has a script or javascript: URL: {s[:50]!r}")
    for k, t in enumerate(toks):
        if t.kind == "id" and t.text == "action_button" and k + 1 < len(toks) \
                and toks[k + 1].text == "(" and not (k > 0 and toks[k - 1].text == "std::string"):
            args = split_args(toks, k + 1)
            if args and len(args[0]) == 1 and args[0][0].kind == "str":
                actions.append(args[0][0].text)
    if sorted(set(actions)) != sorted(ACTIONS):
        out.append(f"{rel}: the buttons written are {sorted(set(actions))}, want {sorted(ACTIONS)}")
    return out


# --- check d: the page script ------------------------------------------------------------------
def strip_js(text):
    """(code, ok): `text` with comments blanked and strings kept. ok is False when the scan ends
    inside a string or a block comment (fail closed)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            if j < 0:
                return "".join(out), False
            out.append(re.sub(r"[^\n]", " ", text[i:j + 2]))
            i = j + 2
        elif c in "'\"":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                if j < n and text[j] == "\n":
                    return "".join(out), False
                j += 1
            if j >= n:
                return "".join(out), False
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out), True


def js_strings(code):
    return [m.group(0)[1:-1] for m in re.finditer(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"",
                                                   code)]


def check_script(rel, text):
    out = []
    code, ok = strip_js(text)
    if not ok:
        return [f"{rel}: the script ends inside a string or a comment (cannot be scanned)"]
    for word in JS_BANNED:
        if word in code:
            out.append(f"{rel}: the script contains {word!r}")
    if HEX_COLOUR.search(code):
        out.append(f"{rel}: the script contains a hex colour")
    if INLINE_HANDLER.search(code):
        out.append(f"{rel}: the script contains an inline on*= handler")
    if re.search(r"style\s*=", code):
        out.append(f"{rel}: the script contains style=")
    seen = set()
    for s in js_strings(code):
        if "/" in s or "://" in s:
            if s not in JS_URL_STRINGS:
                out.append(f"{rel}: the script names a URL or path that is not one of the three "
                           f"action routes: {s[:50]!r}")
            seen.add(s)
    for want in sorted(JS_URL_STRINGS - seen):
        out.append(f"{rel}: the script does not name {want!r}")
    calls = len(re.findall(r"\.request\(", code))
    posts = len(re.findall(r"\.request\(\s*'POST'\s*,", code))
    if calls == 0:
        out.append(f"{rel}: the script makes no YuzuDialog.request call")
    if calls != posts:
        out.append(f"{rel}: {calls - posts} request call(s) are not POST")
    return out


# --- check e and f: the routes -----------------------------------------------------------------
def route_span(toks, verb_path):
    """(lo, hi) of the tokens inside the call `<x>.Get("<path>", ...)`, or None."""
    for i, t in enumerate(toks):
        if t.kind == "str" and t.text == verb_path and i >= 2 and toks[i - 1].text == "(" \
                and toks[i - 2].kind == "id" and base(toks[i - 2].text) in ("Get", "Post"):
            return i, match_close(toks, i - 1)
    return None


def base(name):
    return name.split("::")[-1]


def calls_in(toks, lo, hi, names):
    """[(index, base name, args)] of the calls of any `names` inside toks[lo:hi], in order."""
    out = []
    for i in range(lo, hi):
        t = toks[i]
        if t.kind == "id" and base(t.text) in names and i + 1 < hi and toks[i + 1].text == "(":
            out.append((i, base(t.text), split_args(toks, i + 1)))
    return out


def is_guard(toks, i, close):
    """True when the call at toks[i] (closing at `close`) is `if (!call) return;` or the braced
    form."""
    k = i
    while k >= 2 and toks[k - 1].text in ("->", ".") and toks[k - 2].kind == "id":
        k -= 2
    if not (k >= 3 and toks[k - 1].text == "!" and toks[k - 2].text == "("
            and toks[k - 3].text == "if"):
        return False
    after = [t.text for t in toks[close + 1:close + 6]]
    return after[:3] == [")", "return", ";"] or after[:5] == [")", "{", "return", ";", "}"]


def lit(arg):
    return arg[0].text if len(arg) == 1 and arg[0].kind == "str" else None


def check_fragment_route(rel, toks):
    out = []
    span = route_span(toks, FRAGMENT_PATH)
    if span is None:
        return [f"{rel}: no route for {FRAGMENT_PATH}"]
    lo, hi = span
    seq = calls_in(toks, lo, hi, {"admin_fn", "perm_fn", "health_fn", "held_fn", "now_fn",
                                  "render_outbound_body", "set_content", "set_header"})
    names = [n for _i, n, _a in seq]
    gates = [(i, n, a) for i, n, a in seq if n in ("admin_fn", "perm_fn")]
    if [n for _i, n, _a in gates] != ["admin_fn", "perm_fn", "perm_fn"]:
        out.append(f"{rel}: the fragment's gate calls are {[n for _i, n, _a in gates]}, want "
                   f"admin_fn, perm_fn, perm_fn")
        return out
    pairs = [(lit(a[2]), lit(a[3])) if len(a) >= 4 else (None, None)
             for _i, n, a in gates if n == "perm_fn"]
    if pairs != SECURABLES:
        out.append(f"{rel}: the fragment checks {pairs}, want {SECURABLES} in that order")
    for i, n, a in gates:
        if not is_guard(toks, i, match_close(toks, i + 1)):
            out.append(f"{rel}: the fragment's {n} call is not `if (!gate) return;`")
    last_gate = gates[-1][0]
    for i, n, _a in seq:
        if n not in ("admin_fn", "perm_fn") and i < last_gate:
            out.append(f"{rel}: the fragment calls {n} before its last gate")
    for need in ("health_fn", "held_fn", "render_outbound_body"):
        if names.count(need) != 1:
            out.append(f"{rel}: the fragment calls {need} {names.count(need)} times, want 1")
    headers = [a for _i, n, a in seq if n == "set_header"]
    if not any(len(a) >= 2 and lit(a[0]) == "Cache-Control" and lit(a[1]) == "no-store"
               for a in headers):
        out.append(f"{rel}: the fragment does not set Cache-Control: no-store")
    return out


def check_script_route(rel, toks):
    span = route_span(toks, SCRIPT_PATH)
    if span is None:
        return [f"{rel}: no route for {SCRIPT_PATH}"]
    lo, hi = span
    seq = calls_in(toks, lo, hi, {"set_header", "admin_fn", "perm_fn"})
    out = []
    if any(n != "set_header" for _i, n, _a in seq):
        out.append(f"{rel}: the script route calls a gate (it is a static file)")
    if not any(len(a) >= 2 and lit(a[0]) == "Cache-Control" and "no-store" in (lit(a[1]) or "")
               for _i, n, a in seq):
        out.append(f"{rel}: the script route does not set a no-store Cache-Control")
    return out


def check_registration(rel, toks):
    """The registration function throws when any of the closures is missing."""
    out = []
    for i, t in enumerate(toks):
        if t.text == "register_outbound_panel_routes" and i + 1 < len(toks) \
                and toks[i + 1].text == "(" and not (i > 0 and toks[i - 1].text == "."):
            close = match_close(toks, i + 1)
            if close + 1 < len(toks) and toks[close + 1].text == "{":
                end = match_close(toks, close + 1)
                body = toks[close + 2:end]
                for k, b in enumerate(body):
                    if b.text == "if" and body[k + 1].text == "(":
                        c = match_close(body, k + 1)
                        stmt = body[c + 1:c + 4]
                        if any(s.text == "throw" for s in stmt):
                            names = set(re.findall(r"deps\s*\.\s*(\w+)", joined(body[k + 1:c + 1])
                                                   .replace(" . ", ".")))
                            missing = [n for n in PANEL_CLOSURES if n not in names]
                            if missing:
                                out.append(f"{rel}: registration does not refuse a missing "
                                           f"{', '.join(missing)}")
                            return out
                out.append(f"{rel}: registration has no `if (...) throw` guard")
                return out
    return [f"{rel}: register_outbound_panel_routes is not defined"]


def check_deps_struct(rel, toks):
    out = []
    for i, t in enumerate(toks):
        if t.text == "struct" and i + 2 < len(toks) and toks[i + 1].text == "PanelDeps" \
                and toks[i + 2].text == "{":
            close = match_close(toks, i + 2)
            members = []
            k = i + 3
            while k < close:
                if toks[k].kind == "op" and toks[k].text in _OPEN:
                    k = match_close(toks, k) + 1
                    continue
                if toks[k].kind == "id" and k + 1 < close and toks[k + 1].text == ";" \
                        and k >= 1 and toks[k - 1].kind == "id":
                    members.append(toks[k].text)
                k += 1
            if sorted(members) != sorted(PANEL_CLOSURES):
                out.append(f"{rel}: PanelDeps members are {sorted(members)}, want "
                           f"{sorted(PANEL_CLOSURES)} (a new closure needs this gate changed on "
                           f"purpose; none may write)")
            return out
    return [f"{rel}: struct PanelDeps not found"]


# --- check g: the three reads name the same securables -----------------------------------------
def resolve_str(name, token_sets, depth=0):
    """The string a constant is set to: `name = "x"`, `name{"x"}`, or an alias of another
    constant (`name{ns::other}`), searched in every token list."""
    if depth > 4:
        return None
    short = base(name)
    for toks in token_sets:
        for i, t in enumerate(toks):
            if t.kind == "id" and base(t.text) == short and i + 2 < len(toks) \
                    and toks[i + 1].text in ("=", "{"):
                v = toks[i + 2]
                if v.kind == "str":
                    return v.text
                if v.kind == "id":
                    return resolve_str(v.text, token_sets, depth + 1)
    return None


def arg_value(arg, token_sets):
    if len(arg) == 1 and arg[0].kind == "str":
        return arg[0].text
    if len(arg) == 1 and arg[0].kind == "id":
        return resolve_str(arg[0].text, token_sets)
    return None


def rest_securables(toks, token_sets):
    span = route_span(toks, REST_HEALTH_PATH)
    if span is None:
        return None, None
    lo, hi = span
    seq = calls_in(toks, lo, hi, {"auth_fn", "perm_fn", "health_fn"})
    pairs = [(arg_value(a[2], token_sets), arg_value(a[3], token_sets)) if len(a) >= 4
             else (None, None) for _i, n, a in seq if n == "perm_fn"]
    names = [n for _i, n, _a in seq]
    first_read = next((i for i, n, _a in seq if n == "health_fn"), None)
    last_gate = max((i for i, n, _a in seq if n == "perm_fn"), default=None)
    ordered = first_read is not None and last_gate is not None and last_gate < first_read \
        and names[:1] == ["auth_fn"]
    return pairs, ordered


def check_rest_health(rel, toks, token_sets):
    pairs, ordered = rest_securables(toks, token_sets)
    if pairs is None:
        return [f"{rel}: no route for {REST_HEALTH_PATH}"]
    out = []
    if pairs != SECURABLES:
        out.append(f"{rel}: the REST health route checks {pairs}, want {SECURABLES}")
    if not ordered:
        out.append(f"{rel}: the REST health route does not run auth_fn and both perm_fn calls "
                   f"before health_fn")
    return out


def function_span(toks, name):
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == name and i + 1 < len(toks) and toks[i + 1].text == "(" \
                and i > 0 and toks[i - 1].kind == "id":
            close = match_close(toks, i + 1)
            if close + 1 < len(toks) and toks[close + 1].text == "{":
                return close + 2, match_close(toks, close + 1)
    return None


def check_mcp_health(rel, toks):
    out = []
    span = function_span(toks, MCP_HEALTH_HANDLER)
    if span is None:
        return [f"{rel}: handler {MCP_HEALTH_HANDLER} not found"]
    lo, hi = span
    default_sec = resolve_str("kSecurable", [toks])
    default_op = None
    for i, t in enumerate(toks):
        if t.text == "admitted" and i + 1 < len(toks) and toks[i + 1].text == "(":
            close = match_close(toks, i + 1)
            if close + 1 < len(toks) and toks[close + 1].text == "{":
                for k in range(i + 2, close):
                    if toks[k].text == "operation" and toks[k + 1].text == "=" \
                            and toks[k + 2].kind == "str":
                        default_op = toks[k + 2].text
                break
    pairs = []
    reads = []
    gate_idx = []
    for i, n, a in calls_in(toks, lo, hi, {"admitted", "perm_fn", "outbound_health_fn"}):
        if n == "outbound_health_fn":
            reads.append(i)
        elif n == "admitted" and len(a) == 1:
            pairs.append((default_sec, default_op))
            gate_idx.append(i)
        elif n == "admitted" and len(a) == 3:
            pairs.append((lit(a[1]), lit(a[2])))
            gate_idx.append(i)
        elif n == "perm_fn" and len(a) >= 4:
            pairs.append((lit(a[2]), lit(a[3])))
            gate_idx.append(i)
        else:
            pairs.append((None, None))
            gate_idx.append(i)
    if pairs != SECURABLES:
        out.append(f"{rel}: the MCP health tool checks {pairs}, want {SECURABLES} in that order")
    if not reads or not gate_idx or max(gate_idx) > min(reads):
        out.append(f"{rel}: the MCP health tool reads before both securables are checked")
    # the tool record names the first securable
    rec = None
    for i, t in enumerate(toks):
        if t.kind == "str" and t.text == MCP_HEALTH_TOOL and i >= 1 and toks[i - 1].text == "{":
            rec = (i, match_close(toks, i - 1))
            break
    if rec is None:
        out.append(f"{rel}: no tool record for {MCP_HEALTH_TOOL}")
    else:
        strs = [t.text for t in toks[rec[0]:rec[1]] if t.kind == "str"]
        if ("OutboundConnection", "Read") not in list(zip(strs, strs[1:])):
            out.append(f"{rel}: the {MCP_HEALTH_TOOL} record does not name OutboundConnection, "
                       f"Read")
    return out


# --- check h: the docs -------------------------------------------------------------------------
def section(text, heading):
    """The text of the `## heading` section (to the next `## `), whitespace-normalised, or None."""
    m = re.search(r"^## " + re.escape(heading) + r"\s*$", text, re.M)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r"^## ", rest, re.M)
    return re.sub(r"\s+", " ", rest[:nxt.start()] if nxt else rest)


DOC_PINS = (
    (DOC_USER, "Panel", ("leader", "Not available on this replica", "unknown", "step-up",
                         "duplicate", "snapshot", "same-site", "audit")),
    (DOC_CONN, "Health and the panel", ("leader", "unavailable", "unknown", "needs_resolution",
                                         "QueueDepth", "ConnectionQueueCounts",
                                         "outbound_request_types.hpp", "noexcept")),
    (DOC_BREAKER, "Seeing it", ("panel", "leader", "unavailable")),
)


def check_docs(srcs):
    out = []
    for rel, heading, words in DOC_PINS:
        if rel not in srcs:
            out.append(f"{rel}: missing")
            continue
        body = section(srcs[rel], heading)
        if body is None:
            out.append(f"{rel}: no `## {heading}` section")
            continue
        for w in words:
            if w.lower() not in body.lower():
                out.append(f"{rel}: section `{heading}` does not mention {w!r}")
    return out


# --- the gate ----------------------------------------------------------------------------------
def problems(srcs):
    """Every finding over `srcs` ({repo-relative path: text}); [] when clean."""
    out = []
    toks = {}
    for rel in (*PANEL_FILES, REST_CPP, MCP_CPP, ADMIN_HPP):
        if rel not in srcs:
            out.append(f"{rel}: missing")
        else:
            toks[rel] = tokenize(srcs[rel])
    for rel in PANEL_FILES:
        if rel in srcs:
            out += check_includes(rel, srcs[rel])
    if RENDER_CPP in toks:
        out += check_escaping(RENDER_CPP, toks[RENDER_CPP])
        out += check_markup_strings(RENDER_CPP, toks[RENDER_CPP])
    if RENDER_HPP in toks:
        out += [f for f in check_markup_strings(RENDER_HPP, toks[RENDER_HPP])
                if "the buttons written" not in f]
    if ROUTES_CPP in toks:
        out += check_fragment_route(ROUTES_CPP, toks[ROUTES_CPP])
        out += check_script_route(ROUTES_CPP, toks[ROUTES_CPP])
        out += check_registration(ROUTES_CPP, toks[ROUTES_CPP])
    if ROUTES_HPP in toks:
        out += check_deps_struct(ROUTES_HPP, toks[ROUTES_HPP])
    if JS not in srcs:
        out.append(f"{JS}: missing")
    else:
        out += check_script(JS, srcs[JS])
    if REST_CPP in toks:
        sets = [toks[r] for r in (REST_CPP, ADMIN_HPP) if r in toks]
        out += check_rest_health(REST_CPP, toks[REST_CPP], sets)
    if MCP_CPP in toks:
        out += check_mcp_health(MCP_CPP, toks[MCP_CPP])
    out += check_docs(srcs)
    return out


def sources():
    srcs = {}
    for rel in (*PANEL_FILES, JS, REST_CPP, ADMIN_HPP, MCP_CPP, *DOCS):
        p = ROOT / rel
        if p.is_file():
            srcs[rel] = p.read_text(encoding="utf-8", errors="replace")
    return srcs


# --- synthetic good tree for the self-test -----------------------------------------------------
GOOD_RENDER_HPP = '''#pragma once
// A renderer. Mentions hx-on and style= and #fff only in this comment.
#include "outbound_connection_health.hpp"
#include "outbound_request.hpp"

#include <string>

namespace yuzu::server::outbound {
[[nodiscard]] std::string render_outbound_body(const HealthResult& health, const HeldResult& held,
                                               std::int64_t now_ms);
}
'''

GOOD_RENDER_CPP = '''#include "outbound_panel_render.hpp"

#include "web_utils.hpp" // html_escape, html_escape_marked

#include <string_view>

namespace yuzu::server::outbound {
namespace {

std::string text(const std::string& s) {
    return html_escape_marked(s);
}
std::string text(std::string_view s) {
    return html_escape_marked(std::string{s});
}
std::string attr(const std::string& s) {
    return html_escape(s);
}
std::string num(std::int64_t n) {
    return std::to_string(n);
}

std::string pill(std::string_view cls, std::string_view label) {
    return "<span class=\\"pill " + std::string{cls} + "\\">" + text(label) + "</span>";
}

std::string wait_text(std::int64_t now_ms, std::int64_t since_ms) {
    const std::int64_t mins = (now_ms - since_ms) / 60000;
    if (mins < 1)
        return "less than 1 min";
    return num(mins) + " min";
}

std::string action_button(std::string_view action, std::string_view label, const std::string& id,
                          const std::string& extra_attrs) {
    return "<button class=\\"btn sm\\" type=\\"button\\" data-ob-action=\\"" + std::string{action} +
           "\\" data-id=\\"" + attr(id) + "\\"" + extra_attrs + ">" + text(label) + "</button>";
}

std::string failure_box(std::string_view what, bool unavailable) {
    std::string out = "<div class=\\"note warn\\"><b>" + text(what);
    out += unavailable ? " are not available.</b> " : " could not be read.</b> ";
    out += "This is not an empty list.</div>";
    return out;
}

std::string connections_table(const HealthReport& report) {
    std::string out = "<div><b>Connections</b></div>";
    for (const auto& c : report.connections) {
        out += "<tr><td><b>" + text(c.slug) + "</b> <span class=\\"mono\\">" + text(c.origin) +
               "</span></td><td>" +
               (c.quota_group.empty() ? std::string{"<span class=\\"mut\\">none</span>"}
                                      : text(c.quota_group)) +
               "</td><td class=\\"r\\">" + num(c.queue.pending) + "</td><td>";
        if (c.queue.needs_resolution > 0)
            out += pill("warn", num(c.queue.needs_resolution) + " held");
        else
            out += "0";
        const std::string slug_attr = " data-slug=\\"" + attr(c.slug) + "\\"";
        out += c.paused ? action_button("resume", "Resume", num(c.id), slug_attr)
                        : action_button("pause", "Pause", num(c.id), slug_attr);
        out += "</td></tr>";
    }
    return out;
}

std::string held_table(const HeldResult& held, std::int64_t now_ms) {
    std::string out = "<div><b>Held requests</b></div>";
    if (!held)
        return out + failure_box("Held requests", true);
    for (const auto& r : *held) {
        out += "<tr><td>" + text(r.pack) + " / " + text(r.definition_id) + " <code>" +
               text(r.id) + "</code></td><td>" +
               (r.outcome_reason ? "<span class=\\"mono\\">" + text(*r.outcome_reason) + "</span>"
                                 : std::string{"<span class=\\"mut\\">not recorded</span>"}) +
               "</td><td>waiting " + wait_text(now_ms, r.updated_at_ms) + "</td><td>" +
               action_button("resolve", "Resolve", r.id,
                             " data-attempt=\\"" + num(r.attempt_no) + "\\"") +
               "</td></tr>";
    }
    return out;
}

} // namespace

std::string render_outbound_body(const HealthResult& health, const HeldResult& held,
                                 std::int64_t now_ms) {
    std::string out;
    if (health)
        out += connections_table(*health);
    else
        out += "<div><b>Connections</b></div>" + failure_box("Connections", false);
    out += held_table(held, now_ms);
    return out;
}

} // namespace yuzu::server::outbound
'''

GOOD_ROUTES_HPP = '''#pragma once
// The panel routes. Reads only.
#include "http_route_sink.hpp"
#include "outbound_connection_health.hpp"
#include "outbound_panel_render.hpp"

#include <httplib.h>

#include <functional>

namespace yuzu::server::outbound {

struct PanelDeps {
    using AdminFn = std::function<bool(const httplib::Request&, httplib::Response&)>;
    using PermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                      const std::string& securable, const std::string& operation)>;
    using HeldFn = std::function<HeldResult(std::size_t limit)>;
    using NowFn = std::function<std::int64_t()>;

    AdminFn admin_fn;
    PermFn perm_fn;
    HealthFn health_fn;
    HeldFn held_fn;
    NowFn now_fn;
};

void register_outbound_panel_routes(HttpRouteSink& sink, PanelDeps deps);

} // namespace yuzu::server::outbound
'''

GOOD_ROUTES_CPP = '''#include "outbound_panel_routes.hpp"

#include <memory>
#include <stdexcept>

namespace yuzu::server::outbound {

void register_outbound_panel_routes(HttpRouteSink& sink, PanelDeps deps) {
    // The gate throws when a closure is missing.
    if (!deps.admin_fn || !deps.perm_fn || !deps.health_fn || !deps.held_fn || !deps.now_fn)
        throw std::invalid_argument("register_outbound_panel_routes: every closure is required");
    const auto d = std::make_shared<const PanelDeps>(std::move(deps));

    sink.Get("/fragments/settings/outbound",
             [d](const httplib::Request& req, httplib::Response& res) {
                 if (!d->admin_fn(req, res))
                     return;
                 if (!d->perm_fn(req, res, "OutboundConnection", "Read"))
                     return;
                 if (!d->perm_fn(req, res, "OutboundRequestAll", "Read"))
                     return;
                 const HealthResult health = d->health_fn();
                 const HeldResult held = d->held_fn(kHeldShown + 1);
                 res.set_header("Cache-Control", "no-store");
                 res.set_content(render_outbound_body(health, held, d->now_fn()),
                                 "text/html; charset=utf-8");
             });

    sink.Get("/static/yuzu-integrations-outbound.js",
             [](const httplib::Request&, httplib::Response& res) {
                 res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
                 res.set_content(kJs, "application/javascript; charset=utf-8");
             });
}

} // namespace yuzu::server::outbound
'''

GOOD_JS = """/* The panel script. It mentions innerHTML and eval( and #fff only in this comment. */
(function () {
  'use strict';
  // fetch( is also only a comment here
  var CONNECTIONS = '/api/v1/outbound/connections/';
  var REQUESTS = '/api/v1/outbound/requests/';
  var CONN_ID = /^[0-9]{1,18}$/;
  function say(text) { var box = document.querySelector('[data-ob-result]'); box.textContent = text; }
  function pauseResume(D, id, pausing) {
    var path = CONNECTIONS + encodeURIComponent(id) + (pausing ? '/pause' : '/resume');
    return D.request('POST', path);
  }
  function resolve(D, id, body) {
    var path = REQUESTS + encodeURIComponent(id) + '/resolve';
    return D.request('POST', path, { json: body });
  }
  say('Delivered: the vendor applied it');
})();
"""

GOOD_REST_CPP = '''#include "outbound_connection_routes.hpp"
const std::string kTargetType{ob::kConnectionTargetType};
constexpr const char* kAllRequestsTargetType = "OutboundRequestAll";
void OutboundConnectionRoutes::register_routes(HttpRouteSink& sink, Deps deps) {
    sink.Get("/api/v1/outbound/connections/health",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!deps_.auth_fn(req, res))
                     return;
                 if (!deps_.perm_fn(req, res, kTargetType, "Read"))
                     return;
                 if (!deps_.perm_fn(req, res, kAllRequestsTargetType, "Read"))
                     return;
                 const auto report = deps_.health_fn();
             });
}
'''

GOOD_ADMIN_HPP = '''#pragma once
inline constexpr std::string_view kConnectionTargetType = "OutboundConnection";
'''

GOOD_MCP_CPP = '''namespace yuzu::server::mcp {
namespace {
constexpr const char* kSecurable = "OutboundConnection";
bool admitted(const ToolCallContext& ctx, const char* securable = kSecurable,
              const char* operation = "Read") {
    return ctx.perm_fn(ctx.req, ctx.res, securable, operation);
}
void handle_list_outbound_connection_health(const ToolCallContext& ctx) {
    if (!admitted(ctx) || !tier_admitted(ctx, "OutboundRequestAll", "Read") ||
        !ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read"))
        return;
    const auto report = deps->outbound_health_fn();
}
constexpr ToolRecord kToolRecords[] = {
    {"list_outbound_connection_health", "text", kListInputSchema, kHealthOutputSchema,
     "OutboundConnection", "Read", ServiceScopeClass::denied},
};
}
}
'''

GOOD_DOC_USER = """# Outbound connections

## Panel

The breaker column is the leader's. A replica that is not the leader shows Not available on this replica and the health unknown. Pause, resume and resolve ask for MFA step-up, the same-site
check and are audited. Send again asks about the duplicate. A snapshot when loaded.

## REST
"""

GOOD_DOC_CONN = """# Outbound connections

## Health and the panel

Only the leader holds the circuit. A follower answers unavailable and the health unknown. A held request is needs_resolution.
QueueDepth and ConnectionQueueCounts live in outbound_request_types.hpp. The snapshot is not
noexcept.

## Other
"""

GOOD_DOC_BREAKER = """# Breaker

## Seeing it

The panel shows the leader's figures; another replica says unavailable.

### Metrics
"""


def good_srcs():
    return {RENDER_HPP: GOOD_RENDER_HPP, RENDER_CPP: GOOD_RENDER_CPP, ROUTES_HPP: GOOD_ROUTES_HPP,
            ROUTES_CPP: GOOD_ROUTES_CPP, JS: GOOD_JS, REST_CPP: GOOD_REST_CPP,
            ADMIN_HPP: GOOD_ADMIN_HPP, MCP_CPP: GOOD_MCP_CPP, DOC_USER: GOOD_DOC_USER,
            DOC_CONN: GOOD_DOC_CONN, DOC_BREAKER: GOOD_DOC_BREAKER}


class RealTree(unittest.TestCase):
    def test_tree_has_no_problems(self):
        self.assertEqual(problems(sources()), [])

    def test_the_files_the_gate_reads_exist(self):
        srcs = sources()
        for rel in (*PANEL_FILES, JS, REST_CPP, ADMIN_HPP, MCP_CPP, *DOCS):
            self.assertIn(rel, srcs)

    def test_the_gate_reads_real_values(self):
        # not vacuous: the helpers, buttons, gate calls and doc sections all resolve
        srcs = sources()
        toks = tokenize(srcs[RENDER_CPP])
        names = {f[0] for f in string_functions(toks)}
        for name in ("text", "attr", "num", "pill", "action_button", "render_outbound_body"):
            self.assertIn(name, names)
        self.assertGreaterEqual(len(call_sites(toks, "action_button")), 3)
        rt = tokenize(srcs[ROUTES_CPP])
        lo, hi = route_span(rt, FRAGMENT_PATH)
        gates = [n for _i, n, _a in calls_in(rt, lo, hi, {"admin_fn", "perm_fn"})]
        self.assertEqual(gates, ["admin_fn", "perm_fn", "perm_fn"])
        pairs, ordered = rest_securables(tokenize(srcs[REST_CPP]),
                                         [tokenize(srcs[REST_CPP]), tokenize(srcs[ADMIN_HPP])])
        self.assertEqual(pairs, SECURABLES)
        self.assertTrue(ordered)
        code, ok = strip_js(srcs[JS])
        self.assertTrue(ok)
        self.assertEqual(JS_URL_STRINGS - set(js_strings(code)), set())
        for rel, heading, _w in DOC_PINS:
            self.assertIsNotNone(section(srcs[rel], heading), rel)


class SelfTest(unittest.TestCase):
    """Each mutation of the synthetic good tree must produce a finding the good tree lacks."""

    def setUp(self):
        self.good = good_srcs()
        self.assertEqual(problems(self.good), [])

    def mutated(self, rel, old, new, count=1):
        text = self.good[rel]
        self.assertEqual(text.count(old), count, (rel, old))
        m = dict(self.good)
        m[rel] = text.replace(old, new)
        return problems(m)

    def check(self, rel, old, new, count=1):
        self.assertTrue(self.mutated(rel, old, new, count), (rel, old, new))

    def quiet(self, rel, old, new, count=1):
        self.assertEqual(self.mutated(rel, old, new, count), [], (rel, old, new))

    # a
    def test_forbidden_includes(self):
        for inc in ('"outbound_transport.hpp"', '"outbound_http_client.hpp"',
                    '"outbound_request_store.hpp"', '"outbound_connection_store.hpp"',
                    '"secret_codec.hpp"', '"outbound_credential.hpp"', "<pg/pool.hpp>",
                    "<spdlog/spdlog.h>", '"outbound_sender.hpp"',
                    '"outbound_destination_guard.hpp"', '"key_provider.hpp"'):
            for rel in PANEL_FILES:
                m = dict(self.good)
                m[rel] = f"#include {inc}\n" + self.good[rel]
                self.assertTrue(problems(m), (rel, inc))

    def test_httplib_only_in_the_routes_files(self):
        for rel in (RENDER_HPP, RENDER_CPP):
            m = dict(self.good)
            m[rel] = "#include <httplib.h>\n" + self.good[rel]
            self.assertTrue(problems(m), rel)
        for rel in (ROUTES_HPP, ROUTES_CPP):
            m = dict(self.good)
            m[rel] = "#include <httplib.h>\n" + self.good[rel]
            self.assertEqual(problems(m), [], rel)

    def test_a_commented_include_and_allowed_ones_are_quiet(self):
        m = dict(self.good)
        m[RENDER_CPP] = "// #include <spdlog/spdlog.h>\n" + self.good[RENDER_CPP]
        self.assertEqual(problems(m), [])

    # b
    def test_a_raw_variable_in_a_text_node_is_caught(self):
        self.check(RENDER_CPP, 'text(c.slug) + "</b>', 'c.slug + "</b>')
        self.check(RENDER_CPP, 'text(c.origin) +', 'c.origin +')
        self.check(RENDER_CPP, '(c.quota_group.empty() ? std::string{"<span class=\\"mut\\">none</span>"}\n'
                   '                                      : text(c.quota_group))',
                   '(c.quota_group.empty() ? std::string{"<span class=\\"mut\\">none</span>"}\n'
                   '                                      : c.quota_group)')
        self.check(RENDER_CPP, 'text(r.definition_id)', 'r.definition_id')
        self.check(RENDER_CPP, 'text(r.pack)', 'r.pack')
        self.check(RENDER_CPP, 'text(*r.outcome_reason)', '*r.outcome_reason')

    def test_a_raw_variable_in_an_attribute_is_caught(self):
        self.check(RENDER_CPP, 'attr(c.slug)', 'c.slug')
        self.check(RENDER_CPP, '"\\" data-id=\\"" + attr(id)', '"\\" data-id=\\"" + id')

    def test_the_wrong_escaper_or_none_is_caught(self):
        self.check(RENDER_CPP, 'return html_escape_marked(s);', 'return s;')
        self.check(RENDER_CPP, 'return html_escape_marked(s);', 'return html_escape(s);')
        self.check(RENDER_CPP, 'return html_escape(s);', 'return s;')
        self.check(RENDER_CPP, 'return html_escape(s);', 'return html_escape_marked(s);')
        self.check(RENDER_CPP, 'return std::to_string(n);', 'return other(n);')

    def test_a_call_that_is_not_a_helper_is_caught(self):
        self.check(RENDER_CPP, 'text(c.slug) + "</b>', 'format_slug(c.slug) + "</b>')
        self.check(RENDER_CPP, 'text(c.slug) + "</b>', 'c.slug.c_str() + "</b>')

    def test_a_raw_append_or_return_is_caught(self):
        self.check(RENDER_CPP, 'out += "0";', 'out += c.slug;')
        self.check(RENDER_CPP, 'return "less than 1 min";', 'return c.slug;')
        self.check(RENDER_CPP, 'out += "</td></tr>";', 'out += r.id;')

    def test_helpers_that_return_raw_text_make_their_callers_unsafe(self):
        # a new helper that builds from a raw parameter is a finding, and so is its use
        extra = ('std::string cell(const std::string& v) {\n    return "<td>" + v + "</td>";\n}\n')
        m = dict(self.good)
        m[RENDER_CPP] = self.good[RENDER_CPP].replace("std::string pill(", extra + "std::string pill(")
        self.assertTrue(problems(m))
        # the same helper that escapes is fine
        ok = ('std::string cell(const std::string& v) {\n    return "<td>" + text(v) + "</td>";\n}\n')
        m[RENDER_CPP] = self.good[RENDER_CPP].replace("std::string pill(", ok + "std::string pill(")
        self.assertEqual(problems(m), [])

    def test_a_new_local_is_safe_only_when_built_safe(self):
        self.check(RENDER_CPP, 'const std::string slug_attr = " data-slug=\\"" + attr(c.slug) + "\\"";',
                   'const std::string slug_attr = " data-slug=\\"" + c.slug + "\\"";')

    def test_the_extra_attrs_argument_must_be_built_safe(self):
        self.check(RENDER_CPP, 'num(c.id), slug_attr)\n                        : action_button("pause"',
                   'num(c.id), c.slug)\n                        : action_button("pause"')
        self.check(RENDER_CPP, '" data-attempt=\\"" + num(r.attempt_no) + "\\""',
                   '" data-attempt=\\"" + r.id + "\\""')
        # a literal or a built-safe expression is accepted
        self.quiet(RENDER_CPP, '" data-attempt=\\"" + num(r.attempt_no) + "\\""',
                   '" data-attempt=\\"" + num(r.attempt_no) + "\\" data-x=\\"" + attr(r.id) + "\\""')

    def test_fixed_token_parameters_stay_fixed(self):
        # `cls` and `action` are only literals at every call, and only inside std::string{}
        self.check(RENDER_CPP, 'pill("warn", num(c.queue.needs_resolution) + " held")',
                   'pill(c.slug, num(c.queue.needs_resolution) + " held")')
        self.check(RENDER_CPP, 'action_button("resolve", "Resolve", r.id,',
                   'action_button(r.id, "Resolve", r.id,')
        self.check(RENDER_CPP, 'std::string{cls}', 'cls')
        self.check(RENDER_CPP, 'std::string{action}', 'action')
        self.check(RENDER_CPP, 'std::string{action}', 'std::string{label}')

    def test_a_label_through_text_is_fine(self):
        self.quiet(RENDER_CPP, 'pill("warn", num(c.queue.needs_resolution) + " held")',
                   'pill("warn", c.slug + " held")')

    def test_markup_outside_a_checked_function_is_caught(self):
        self.check(RENDER_CPP, "} // namespace\n\nstd::string render_outbound_body",
                   '} // namespace\n\nconst char* kMarkup = "<div>";\n\nstd::string render_outbound_body')

    def test_the_ternary_branches_are_both_checked(self):
        self.check(RENDER_CPP, 'out += unavailable ? " are not available.</b> " : " could not be read.</b> ";',
                   'out += unavailable ? " are not available.</b> " : what;')
        self.check(RENDER_CPP, 'out += unavailable ? " are not available.</b> " : " could not be read.</b> ";',
                   'out += unavailable ? what : " could not be read.</b> ";')

    # c
    def test_markup_rules(self):
        for bad in ('onclick=\\"x()\\"', 'hx-on:click=\\"x\\"', 'style=\\"color:red\\"',
                    'color:#ff00aa', '<script>', 'href=\\"javascript:x\\"'):
            self.check(RENDER_CPP, 'out += "</td></tr>";', f'out += "</td></tr><i {bad}>";')
        # words that only look like handlers are fine
        self.quiet(RENDER_CPP, 'out += "</td></tr>";', 'out += "</td></tr><i data-ob-action2=\\"x\\">";')
        self.quiet(RENDER_CPP, 'out += "</td></tr>";', 'out += "</td></tr> ongoing &#39; 3 items";')

    def test_the_buttons_are_exactly_three(self):
        self.check(RENDER_CPP, 'action_button("resolve",', 'action_button("resolve_all",')
        self.check(RENDER_CPP, 'action_button("pause", "Pause"', 'action_button("stop", "Pause"')
        m = dict(self.good)
        m[RENDER_CPP] = self.good[RENDER_CPP].replace(
            '        out += "</td></tr>";\n    }\n    return out;\n}\n\nstd::string held_table',
            '        out += action_button("delete", "Delete", num(c.id), slug_attr);\n'
            '        out += "</td></tr>";\n    }\n    return out;\n}\n\nstd::string held_table')
        self.assertTrue(problems(m))

    # d
    def test_script_bans(self):
        for bad in ("el.innerHTML = x;", "el.outerHTML = x;", "el.insertAdjacentHTML('a', x);",
                    "eval(x);", "new Function('x');", "document.write(x);",
                    "window.confirm('x');", "window.alert('x');", "fetch(path);",
                    "new XMLHttpRequest();", "navigator.sendBeacon(path);", "htmx.ajax('POST', p);",
                    "el.setAttribute('onclick', x);", "var c = '#c0ffee';", "el.onclick = f;",
                    "el.style = 'x';", "var t = `a${b}`;", "localStorage.setItem(a, b);",
                    "location.href = p;"):
            self.check(JS, "  say('Delivered: the vendor applied it');",
                       f"  {bad}\n  say('Delivered: the vendor applied it');")

    def test_script_comments_are_not_code(self):
        self.quiet(JS, "  // fetch( is also only a comment here",
                   "  // innerHTML eval( document.write window.confirm #ff0000 onclick = x")

    def test_script_urls(self):
        self.check(JS, "'/api/v1/outbound/requests/'", "'/api/v1/outbound/webhooks/'")
        self.check(JS, "'/api/v1/outbound/connections/'", "'/api/v1/outbound/connections'")
        self.check(JS, "'/resolve'", "'/resolve_all'")
        self.check(JS, "'/pause'", "'/stop'")
        self.check(JS, "  say('Delivered: the vendor applied it');",
                   "  var u = 'https://example.invalid/x';\n  say('Delivered: the vendor applied it');")
        # a route tail that is gone is also a finding: the script must name every action route
        self.check(JS, " + (pausing ? '/pause' : '/resume')", "")

    def test_script_calls_are_posts_through_the_dialog(self):
        self.check(JS, "D.request('POST', path);", "D.request('DELETE', path);")
        self.check(JS, "D.request('POST', path, { json: body });", "D.request('PUT', path, { json: body });")
        self.check(JS, "D.request('POST', path);", "D.request(method, path);")
        m = dict(self.good)
        m[JS] = self.good[JS].replace("D.request('POST', path);", "null;").replace(
            "D.request('POST', path, { json: body });", "null;")
        self.assertTrue(problems(m))

    def test_an_unclosed_string_or_comment_fails_closed(self):
        self.check(JS, "  say('Delivered: the vendor applied it');", "  say('Delivered")
        self.check(JS, "  say('Delivered: the vendor applied it');",
                   "  /* never closed\n  say('Delivered: the vendor applied it');")

    # e
    def test_gate_order(self):
        c = ROUTES_CPP
        admin = ("                 if (!d->admin_fn(req, res))\n                     return;\n")
        conn = ("                 if (!d->perm_fn(req, res, \"OutboundConnection\", \"Read\"))\n"
                "                     return;\n")
        reqp = ("                 if (!d->perm_fn(req, res, \"OutboundRequestAll\", \"Read\"))\n"
                "                     return;\n")
        read = "                 const HealthResult health = d->health_fn();\n"
        self.check(c, admin, "")
        self.check(c, conn, "")
        self.check(c, reqp, "")
        # swapped gates
        self.check(c, admin + conn, conn + admin)
        self.check(c, conn + reqp, reqp + conn)
        # a read before the last gate
        self.check(c, reqp + read, read + reqp)
        self.check(c, admin, read.replace("HealthResult health", "HealthResult early") + admin)
        # the gates run twice or on other securables
        self.check(c, '"OutboundRequestAll", "Read"', '"OutboundRequest", "Write"')
        self.check(c, '"OutboundConnection", "Read"', '"OutboundConnection", "Write"')
        self.check(c, '"OutboundRequestAll", "Read"', '"OutboundConnection", "Read"')
        # the all-submitters read swapped back for the caller's-own read
        self.check(c, '"OutboundRequestAll", "Read"', '"OutboundRequest", "Read"')

    def test_a_gate_whose_answer_is_ignored_is_caught(self):
        self.check(ROUTES_CPP, "if (!d->admin_fn(req, res))\n                     return;",
                   "d->admin_fn(req, res);")
        self.check(ROUTES_CPP, "if (!d->admin_fn(req, res))\n                     return;",
                   "if (d->admin_fn(req, res))\n                     return;")
        self.check(ROUTES_CPP, "if (!d->perm_fn(req, res, \"OutboundRequestAll\", \"Read\"))\n"
                   "                     return;", "d->perm_fn(req, res, \"OutboundRequestAll\", \"Read\");")
        # the braced form is accepted
        self.quiet(ROUTES_CPP, "if (!d->admin_fn(req, res))\n                     return;",
                   "if (!d->admin_fn(req, res)) {\n                     return;\n                 }")

    def test_no_store(self):
        self.check(ROUTES_CPP, '                 res.set_header("Cache-Control", "no-store");\n', "")
        self.check(ROUTES_CPP, 'res.set_header("Cache-Control", "no-store");',
                   'res.set_header("Cache-Control", "public");')
        self.check(ROUTES_CPP, '"no-cache, no-store, must-revalidate"', '"public, max-age=60"')

    def test_the_script_route_takes_no_gate(self):
        self.check(ROUTES_CPP, '                 res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");',
                   '                 if (!d->admin_fn(Request{}, res))\n                     return;\n'
                   '                 res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");')

    def test_registration_refuses_every_missing_closure(self):
        for name in PANEL_CLOSURES:
            self.check(ROUTES_CPP, f"!deps.{name}", "false")
        self.check(ROUTES_CPP, "        throw std::invalid_argument(\"register_outbound_panel_routes: every closure is required\");\n",
                   "        return;\n")
        self.check(ROUTES_CPP, "if (!deps.admin_fn || !deps.perm_fn || !deps.health_fn || !deps.held_fn || !deps.now_fn)",
                   "if (false)")

    # f
    def test_deps_have_the_five_read_closures_only(self):
        self.check(ROUTES_HPP, "    NowFn now_fn;\n", "    NowFn now_fn;\n    WriteFn write_fn;\n")
        self.check(ROUTES_HPP, "    NowFn now_fn;\n", "")
        self.check(ROUTES_HPP, "    HeldFn held_fn;\n", "    HeldFn held_fn;\n    PauseFn pause_fn;\n")

    # g
    def test_rest_health_securables(self):
        c = REST_CPP
        self.check(c, 'kAllRequestsTargetType, "Read"', 'kAllRequestsTargetType, "Write"')
        self.check(c, 'kTargetType, "Read"', 'kTargetType, "Delete"')
        self.check(c, 'constexpr const char* kAllRequestsTargetType = "OutboundRequestAll";',
                   'constexpr const char* kAllRequestsTargetType = "OutboundConnection";')
        self.check(c, 'constexpr const char* kAllRequestsTargetType = "OutboundRequestAll";',
                   'constexpr const char* kAllRequestsTargetType = "OutboundRequest";')
        self.check(c, '                 if (!deps_.perm_fn(req, res, kAllRequestsTargetType, "Read"))\n'
                   '                     return;\n', "")
        m = dict(self.good)
        m[c] = self.good[c].replace(
            "                 if (!deps_.auth_fn(req, res))\n                     return;\n", "")
        self.assertTrue(problems(m))
        m[c] = self.good[REST_CPP].replace(
            '                 const auto report = deps_.health_fn();\n', '').replace(
            '                 if (!deps_.auth_fn(req, res))',
            '                 const auto report = deps_.health_fn();\n                 if (!deps_.auth_fn(req, res))')
        self.assertTrue(problems(m))
        self.check(c, '"/api/v1/outbound/connections/health"', '"/api/v1/outbound/connections/status"')

    def test_mcp_health_securables(self):
        c = MCP_CPP
        two = ('    if (!admitted(ctx) || !tier_admitted(ctx, "OutboundRequestAll", "Read") ||\n'
               '        !ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read"))\n'
               '        return;\n')
        self.check(c, '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read"))',
                   '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequest", "Write"))')
        self.check(c, '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read"))',
                   '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequest", "Read"))')
        self.check(c, ' ||\n        !ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read")', "")
        self.check(c, two, "")
        self.check(c, "!admitted(ctx) || ", "")
        self.check(c, 'constexpr const char* kSecurable = "OutboundConnection";',
                   'constexpr const char* kSecurable = "OutboundRequest";')
        self.check(c, 'const char* operation = "Read")', 'const char* operation = "Write")')
        self.check(c, '"OutboundConnection", "Read", ServiceScopeClass::denied',
                   '"OutboundConnection", "Write", ServiceScopeClass::denied')
        self.check(c, "void handle_list_outbound_connection_health", "void handle_other")
        # swapped order, and a read before the gates
        self.check(c, two, '    if (!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read") ||\n'
                   '        !admitted(ctx))\n        return;\n')
        self.check(c, two + "    const auto report = deps->outbound_health_fn();\n",
                   "    const auto report = deps->outbound_health_fn();\n" + two)
        # the admitted(ctx, securable, operation) spelling is also accepted
        self.quiet(c, two, '    if (!admitted(ctx) || !admitted(ctx, "OutboundRequestAll", "Read"))\n'
                   '        return;\n')

    # h
    def test_docs(self):
        for rel, heading, words in DOC_PINS:
            for w in words:
                m = dict(self.good)
                m[rel] = re.sub(re.escape(w), "XXXX", self.good[rel], flags=re.I)
                self.assertTrue(problems(m), (rel, w))
            m = dict(self.good)
            m[rel] = self.good[rel].replace(f"## {heading}", "## Other heading")
            self.assertTrue(problems(m), (rel, heading))
        m = dict(self.good)
        del m[DOC_USER]
        self.assertTrue(problems(m))

    def test_missing_files_fail(self):
        for rel in (*PANEL_FILES, JS, REST_CPP, ADMIN_HPP, MCP_CPP):
            m = dict(self.good)
            del m[rel]
            self.assertTrue(problems(m), rel)


class Helpers(unittest.TestCase):
    def test_tokenizer_reads_raw_strings_and_comments(self):
        toks = tokenize("constexpr auto kA = 1'000LL; // c\n/* x */ auto s = R\"x(a)\"b)x\"; 'c'")
        self.assertEqual([t.text for t in toks if t.kind == "num"], ["1'000LL"])
        self.assertEqual([t.text for t in toks if t.kind == "str"], ['a)"b'])
        self.assertNotIn("c", [t.text for t in toks if t.kind == "id"])

    def test_strip_comments_keeps_strings_and_lines(self):
        s = strip_comments('#include <a> // x\n/* y\n z */ const char* k = "// not a comment";\n')
        self.assertIn('"// not a comment"', s)
        self.assertEqual(s.count("\n"), 3)

    def test_split_top_and_args(self):
        toks = tokenize('f(a, g(b, c), {1, 2}, "s")')
        self.assertEqual(len(split_args(toks, 1)), 4)
        self.assertEqual(len(split_top(tokenize("a + (b + c) + d"), {"+"})), 3)

    def test_strip_js(self):
        code, ok = strip_js("var a = '// not a comment'; // gone\n/* gone */ var b = \"x\";")
        self.assertTrue(ok)
        self.assertIn("'// not a comment'", code)
        self.assertNotIn("gone", code)
        self.assertEqual(js_strings(code), ["// not a comment", "x"])
        self.assertFalse(strip_js("var a = 'open")[1])
        self.assertFalse(strip_js("/* open")[1])
        self.assertEqual(strip_js("var r = /^[0-9]{1,3}$/;")[1], True)

    def test_classify_operands(self):
        env = Env("f", {"text", "num"}, {"out"})
        ok = lambda src: self.assertEqual(classify_expr(tokenize(src), env), [], src)
        bad = lambda src: self.assertTrue(classify_expr(tokenize(src), env), src)
        ok('"a" + text(x) + "b"')
        ok('out + "x"')
        ok('c ? "a" : text(x)')
        ok('"a" + (c ? text(x) : "y")')
        ok('std::string{"lit"}')
        bad('"a" + x + "b"')
        bad('"a" + x.y + "b"')
        bad('"a" + other(x)')
        bad('c ? "a" : x')
        bad('"a" + (c ? x : "y")')
        bad('std::string{x}')


if __name__ == "__main__":
    unittest.main()
