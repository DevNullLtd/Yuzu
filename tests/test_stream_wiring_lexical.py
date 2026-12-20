#!/usr/bin/env python3
"""Pin: the three SSE execution streams stay wired to the stream authority seam (#7815).

The three held-open surfaces (GET /api/v1/events in rest_api_v1.cpp, GET /sse/executions/{id} in
workflow_routes.cpp, the legacy GET /events in legacy_events_routes.cpp) are ended when the
caller's authority changes only if each holds a `StreamAuthorityApi` (stream_authority_api.hpp).
An unwired seam must read as "refuse", never as "no recheck". This gate pins, on code with
comments and string literals blanked:

  A. (always live) each route block starts with the fail-closed seam check
     `if (!stream_authority_api)` (the legacy block: `deps.stream_authority_api`) whose body answers
     503 and returns, and that check comes BEFORE the fleet-read gate call, the lease
     (`try_acquire`) and the bus subscription. The two lambda-capture routes capture the seam.
  B. (enabled per surface) the route block contains the watch call: `make_stream_watch(`,
     `.on_pass(` and `close_stream(`. WATCH_CHECKED_SURFACES below lists the surfaces whose recheck
     has landed; the change that lands a surface's recheck ADDS ITS KEY TO THAT LIST in the same
     commit. A surface not yet listed is not checked for the watch call, which is why the list is a
     named constant and not a silent skip: the self-test proves the check fails when a listed
     surface lacks the call.
  C. server.cpp builds the seam through `make_stream_authority_api(` exactly once, from
     `recheck_via_auth_routes(` and `principal_audit_via_auth_routes(`, passes it at all three
     registration sites (the legacy `Deps`, `wf_deps`, and the LAST argument of
     `rest_api_v1_->register_routes(`), and seeds the close counters
     (`describe_and_seed_stream_close_metrics(`).
  D. `require_auth` reads the injected session only inside the stream-recheck marker's condition
     (the marker itself is pinned to one function by test_stream_authority_injection_lexical.py).
  E. the close frame has no `id:` line: no string literal in stream_authority_api.cpp begins a line
     with `id:`.
  F. each route block holds an `UnwindGuard` between the bus subscription and
     `set_chunked_content_provider`, and dismisses it only after that call: the releaser that
     undoes the subscription exists only once the provider is installed. A gauge the block bumps is
     bumped only after that guard, so a throwing subscribe cannot leave it one too high.
  G. every `set_chunked_content_provider(` call in a source or header under server/core is one
     counted in PROVIDER_SITES. A new held-open response fails here until someone says how it is ended when
     the caller's authority changes (or why it need not be).
  H. one credential for the whole attach (stream_attach.hpp): each route compares every later
     lookup with the gate's session and hands that credential to its watch; server.cpp's fleet-read
     conversion returns the admitted session and wires the session-bound audit writer to the two
     Deps blocks.

WHAT THIS DOES NOT PROVE (a lexical gate is not a C++ parser): a call kept in a block but made
unreachable, a seam passed as a null pointer expression, or a guard whose body is wrong in a way
the 503/return pattern still matches, all pass it. The behavioural tests (null seam is 503 on each
route, in test_stream_events_api.cpp / test_stream_executions_sse.cpp / test_stream_legacy_events.cpp;
the recheck and close cases in the same files once they land) are the real control; this gate only
catches deletion and reordering.

Usage: python3 -I tests/test_stream_wiring_lexical.py
Self-test: python3 -I tests/test_stream_wiring_lexical.py --selftest
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC = "server/core/src/"
CORE = "server/core/"
SUFFIXES = {".cpp", ".cc", ".hpp", ".h"}

# The surfaces whose recheck loop has landed (check B). Add a key here in the SAME commit that adds
# the watch call to that route. Keys are the ROUTES keys below.
WATCH_CHECKED_SURFACES: tuple = ("api_events", "dashboard_exec", "legacy_events")

# key -> (file, a substring of the route's registration line as lexed with strings kept,
#         the seam spelling in the block, whether the lambda captures it by name)
ROUTES = {
    "api_events": (SRC + "rest_api_v1.cpp", 'sink.Get("/api/v1/events"', "stream_authority_api", True),
    "dashboard_exec": (SRC + "workflow_routes.cpp", 'sink.Get("/sse/executions/(',
                       "stream_authority_api", True),
    "legacy_events": (SRC + "legacy_events_routes.cpp", 'sink.Get("/events"',
                      "deps.stream_authority_api", False),
}

WATCH_TOKENS = ("make_stream_watch(", ".on_pass(", "close_stream(")

# file -> how many chunked responses it installs, and what ends each on lost authority.
PROVIDER_SITES = {
    SRC + "rest_api_v1.cpp": 1,            # the seam (checks A, B)
    SRC + "workflow_routes.cpp": 1,        # the seam
    SRC + "legacy_events_routes.cpp": 1,   # the seam
    SRC + "mcp_stream.cpp": 1,             # McpStreamPump's own revalidation
    SRC + "mcp_server.cpp": 1,             # McpPostPump's own revalidation
    SRC + "software_export_routes.cpp": 1,  # a bounded download, not a held-open stream
}


def blank(text: str) -> str:
    """Comments and string contents removed, line structure preserved."""
    return lexh.lex(text, keep_strings=False)


def route_block(text: str, anchor: str):
    """(header, body): the registration text up to the lambda's `{`, and the brace-balanced
    lambda body, taken from the blanked source. None when the anchor is not found exactly once."""
    keep = lexh.lex(text, keep_strings=True).split("\n")
    blk = blank(text).split("\n")
    if len(keep) != len(blk):
        return None
    hits = [i for i, line in enumerate(keep) if anchor in line]
    if len(hits) != 1:
        return None
    tail = "\n".join(blk[hits[0]:])
    i = tail.find("{")
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(tail)):
        if tail[j] == "{":
            depth += 1
        elif tail[j] == "}":
            depth -= 1
            if depth == 0:
                return tail[:i], tail[i:j + 1]
    return None


def matching(text: str, open_at: int, open_ch: str, close_ch: str):
    depth = 0
    for j in range(open_at, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return None


def check_route(key, files, watch_checked):
    rel, anchor, seam, captured = ROUTES[key]
    if rel not in files:
        return ["%s: %s not found" % (key, rel)]
    got = route_block(files[rel], anchor)
    if got is None:
        return ["%s: could not find exactly one route registration matching %r in %s" % (key, anchor, rel)]
    header, body = got
    fails = []

    # A. the fail-closed seam check.
    pat = re.compile(r"if\s*\(\s*!\s*" + re.escape(seam) + r"\s*\)")
    m = pat.search(body)
    if not m:
        fails.append("%s: the block has no `if (!%s)` fail-closed check" % (key, seam))
    else:
        brace = body.find("{", m.end())
        end = matching(body, brace, "{", "}") if brace >= 0 else None
        if brace < 0 or end is None:
            fails.append("%s: the seam check has no braced body" % key)
        else:
            inner = body[brace:end + 1]
            if not re.search(r"status\s*=\s*503\b", inner) or not re.search(r"\breturn\s*;", inner):
                fails.append("%s: the seam check body must set status 503 and return" % key)
        later = {
            "the fleet-read gate call": re.search(r"fleet_read_fn\s*\(", body),
            "the lease (try_acquire)": re.search(r"try_acquire\s*\(", body),
            "the bus subscription": re.search(r"(?:\.|->)subscribe\w*\s*\(", body),
        }
        for what, hit in later.items():
            if hit is not None and hit.start() < m.start():
                fails.append("%s: the seam check must come BEFORE %s" % (key, what))
    if captured and "stream_authority_api" not in header:
        fails.append("%s: the route lambda does not capture stream_authority_api" % key)

    # F. nothing can throw between the subscription and the releaser and leave the listener behind.
    sub = re.search(r"(?:\.|->)subscribe\w*\s*\(", body)
    provider = re.search(r"set_chunked_content_provider\s*\(", body)
    guard = re.search(r"UnwindGuard\s+(\w+)", body)
    if not (sub and provider and guard and sub.start() < guard.start() < provider.start()):
        fails.append("%s: F: no UnwindGuard between the subscribe and set_chunked_content_provider"
                     % key)
    else:
        dismiss = re.search(r"\b%s\s*\.\s*dismiss\s*\(" % guard.group(1), body)
        if not dismiss or dismiss.start() < provider.start():
            fails.append("%s: F: the guard must be dismissed after set_chunked_content_provider" % key)
        bump = re.search(r"gauge\s*\([^;]*?\.\s*increment\s*\(", body)
        if bump and bump.start() < guard.start():
            fails.append("%s: F: a gauge is bumped before the UnwindGuard that undoes it" % key)

    # B. the watch call, for the surfaces whose recheck has landed.
    if key in watch_checked:
        for tok in WATCH_TOKENS:
            if tok not in body:
                fails.append("%s: the block does not contain %s (its recheck has landed, so it "
                             "must be wired)" % (key, tok))
    return fails


def check_server(files):
    rel = SRC + "server.cpp"
    if rel not in files:
        return ["%s not found" % rel]
    code = blank(files[rel])
    fails = []
    calls = len(re.findall(r"(?<![A-Za-z0-9_:])make_stream_authority_api\s*\(", code)) + \
        len(re.findall(r"::make_stream_authority_api\s*\(", code))
    if calls != 1:
        fails.append("C: server.cpp must call make_stream_authority_api( exactly once (found %d)" % calls)
    m = re.search(r"make_stream_authority_api\s*\(", code)
    if m:
        open_at = code.find("(", m.start())
        end = matching(code, open_at, "(", ")")
        args = code[open_at:end + 1] if end else ""
        for needed in ("recheck_via_auth_routes(", "principal_audit_via_auth_routes("):
            if needed not in args:
                fails.append("C: make_stream_authority_api( is not built from %s" % needed)
    if len(re.findall(r"describe_and_seed_stream_close_metrics\s*\(", code)) != 1:
        fails.append("C: server.cpp must call describe_and_seed_stream_close_metrics( exactly once")
    if len(re.findall(r"\.stream_authority_api\s*=\s*stream_authority_api\s*,", code)) != 1:
        fails.append("C: the legacy_events::Deps{ block must set .stream_authority_api = "
                     "stream_authority_api exactly once")
    if len(re.findall(r"wf_deps\.stream_authority_api\s*=\s*stream_authority_api\s*;", code)) != 1:
        fails.append("C: server.cpp must set wf_deps.stream_authority_api = stream_authority_api "
                     "exactly once")
    sites = [m.start() for m in re.finditer(r"rest_api_v1_\s*->\s*register_routes\s*\(", code)]
    if len(sites) != 1:
        fails.append("C: server.cpp must call rest_api_v1_->register_routes( exactly once (found %d)"
                     % len(sites))
    else:
        open_at = code.find("(", sites[0])
        end = matching(code, open_at, "(", ")")
        inner = code[open_at + 1:end] if end else ""
        last = inner.rstrip().rsplit(",", 1)[-1].strip()
        if last != "stream_authority_api":
            fails.append("C: the LAST argument of rest_api_v1_->register_routes( must be "
                         "stream_authority_api (found %r)" % last[:40])
    # The order. Each of the three sites takes the seam by value, so a site that ran before the
    # seam was built would hold the null default and answer every attach with a 503. The seam is
    # built once, as a `const auto` initialised where it is declared (so it cannot be built
    # empty and assigned later), textually before the three sites.
    decl = re.search(r"const\s+auto\s+stream_authority_api\s*=\s*[^;]*?"
                     r"make_stream_authority_api\s*\(", code)
    if not decl:
        fails.append("C: the seam must be declared `const auto stream_authority_api = "
                     "...make_stream_authority_api(`")
    else:
        uses = {
            "the legacy_events::Deps block":
                r"\.stream_authority_api\s*=\s*stream_authority_api\s*,",
            "wf_deps": r"wf_deps\.stream_authority_api\s*=\s*stream_authority_api\s*;",
            "rest_api_v1_->register_routes(": r"rest_api_v1_\s*->\s*register_routes\s*\(",
        }
        for name, pat in uses.items():
            for use in re.finditer(pat, code):
                if use.start() < decl.start():
                    fails.append("C: %s comes before the seam is built" % name)
    return fails


def check_require_auth(files):
    rel = SRC + "auth_routes.cpp"
    if rel not in files:
        return ["%s not found" % rel]
    code = blank(files[rel])
    heads = [m.start() for m in re.finditer(r"AuthRoutes::require_auth\s*\(", code)]
    if len(heads) != 1:
        return ["D: could not find exactly one AuthRoutes::require_auth( definition"]
    brace = code.find("{", heads[0])
    end = matching(code, brace, "{", "}")
    body = code[brace:end + 1]
    reads = [m.start() for m in re.finditer(r"(?<![A-Za-z0-9_])injected_session", body)]
    if not reads:
        return ["D: require_auth does not read the injected session at all"]
    first = reads[0]
    window = body[max(0, first - 160):first]
    if "stream_recheck" not in window:
        return ["D: require_auth reads injected_session outside the stream_recheck condition"]
    return []


def check_frame(files):
    rel = SRC + "stream_authority_api.cpp"
    if rel not in files:
        return ["%s not found" % rel]
    text = lexh.live_text(files[rel])
    fails = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', text):
        lit = m.group(1)
        if re.match(r"id\s*:", lit) or re.search(r"\\n\s*id\s*:", lit):
            fails.append("E: a string literal in stream_authority_api.cpp starts an `id:` line: %r" % lit[:40])
    # The frame's event line is built from the two event-name constants (one place decides).
    if '"event: "' not in text:
        fails.append("E: the close frame's `event: ` prefix is missing")
    if not re.search(r"renew\s*=\s*reason == StreamCloseReason::kLifetimeExpired \|\|\s*"
                     r"reason == StreamCloseReason::kAuthUnavailable;", text):
        fails.append("E: the renewing reasons must be exactly lifetime_expired and auth_unavailable")
    return fails


def check_provider_sites(files):
    found = {}
    for rel, text in files.items():
        if not rel.startswith(CORE) or "set_chunked_content_provider" not in text:
            continue
        n = len(re.findall(r"set_chunked_content_provider\s*\(", blank(text)))
        if n:
            found[rel] = n
    return ["G: %s installs %d chunked response(s), PROVIDER_SITES says %d"
            % (rel, found.get(rel, 0), PROVIDER_SITES.get(rel, 0))
            for rel in sorted(set(found) | set(PROVIDER_SITES))
            if found.get(rel, 0) != PROVIDER_SITES.get(rel, 0)]


# key -> how many `stream_attach::same_credential(` comparisons the route makes on attach.
ATTACH_COMPARISONS = {"api_events": 1, "dashboard_exec": 1, "legacy_events": 2}


def check_attach_binding(files):
    fails = []
    for key, (rel, anchor, _seam, _captured) in ROUTES.items():
        got = route_block(files[rel], anchor) if rel in files else None
        if got is None:
            continue  # check A reports it
        body = got[1]
        found = body.count("stream_attach::same_credential(")
        if found != ATTACH_COMPARISONS[key]:
            fails.append("H: %s must compare the attach credential %d time(s) (found %d)"
                         % (key, ATTACH_COMPARISONS[key], found))
        if not re.search(r"stream_attach::credential_id\(\*session\)\)", body):
            fails.append("H: %s does not hand the admitted credential to its watch" % key)
    rel = SRC + "server.cpp"
    if rel not in files:
        return fails
    code = blank(files[rel])
    for what, pattern in (
        ("the fleet-read conversion must ask require_fleet_read for the admitted session",
         r"require_fleet_read\(req, res, securable_type, operation, &session\)"),
        ("the fleet-read conversion must return the admitted session",
         r"return\s*\{\s*true,\s*result->visible_for_query\(\),\s*std::move\(session\)\s*\}"),
        ("the legacy_events::Deps{ block must wire .audit_as_session_fn",
         r"\.audit_as_session_fn\s*=\s*auth_routes_->audit_as_session_fn\(\)\s*,"),
        ("wf_deps.audit_as_session_fn must be wired",
         r"wf_deps\.audit_as_session_fn\s*=\s*auth_routes_->audit_as_session_fn\(\)\s*;"),
    ):
        found = len(re.findall(pattern, code))
        if found != 1:
            fails.append("H: %s exactly once (found %d)" % (what, found))
    return fails


def check(files, watch_checked=WATCH_CHECKED_SURFACES):
    fails = []
    for key in ROUTES:
        fails += check_route(key, files, watch_checked)
    fails += check_server(files)
    fails += check_require_auth(files)
    fails += check_frame(files)
    fails += check_provider_sites(files)
    fails += check_attach_binding(files)
    return fails


def load():
    files = {}
    for rel in {r[0] for r in ROUTES.values()} | {SRC + "server.cpp", SRC + "auth_routes.cpp",
                                                   SRC + "stream_authority_api.cpp"}:
        files[rel] = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
    for path in sorted((ROOT / CORE).rglob("*")):
        rel = path.relative_to(ROOT).as_posix()
        if path.suffix in SUFFIXES and path.is_file() and rel not in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            if "set_chunked_content_provider" in text:
                files[rel] = text
    return files


def selftest():
    """Mutate the real sources in memory; every mutation must make `check` fail."""
    base = load()
    got = check(base)
    if got:
        print("baseline is not clean:\n" + "\n".join(got))
        return 1
    failures = []

    def mutate(label, rel, old, new, count=1, watch=WATCH_CHECKED_SURFACES):
        text = base[rel]
        if old not in text:
            failures.append("selftest cannot find %r for %s" % (old, label))
            return
        files = dict(base)
        files[rel] = text.replace(old, new, count)
        if not check(files, watch):
            failures.append("mutation not caught: " + label)

    rest, wf, legacy = SRC + "rest_api_v1.cpp", SRC + "workflow_routes.cpp", SRC + "legacy_events_routes.cpp"
    mutate("rest: seam check removed", rest, "if (!stream_authority_api) {", "if (false) {")
    mutate("dashboard: seam check removed", wf, "if (!stream_authority_api) {", "if (false) {")
    mutate("legacy: seam check removed", legacy, "if (!deps.stream_authority_api) {", "if (false) {")
    mutate("rest: seam check answers 500", rest, 'spdlog::error("api.v1.events.subscribe: stream_authority_api unwired cid={}", cid);\n            res.status = 503;',
           'spdlog::error("api.v1.events.subscribe: stream_authority_api unwired cid={}", cid);\n            res.status = 500;')
    # Moved after the gate: the original check is disabled and an equivalent one follows the gate.
    text = base[rest]
    moved = text.replace("if (!stream_authority_api) {", "if (!stream_authority_api && false) {", 1).replace(
        "            return; // gate already wrote the response.\n",
        "            return; // gate already wrote the response.\n"
        "        if (!stream_authority_api) { res.status = 503; return; }\n", 1)
    if moved == text or not check(dict(base, **{rest: moved})):
        failures.append("mutation not caught: rest: seam check moved after the gate")
    mutate("dashboard: seam not captured", wf,
           "stream_budget, stream_authority_api,", "stream_budget,")
    # server.cpp
    srv = SRC + "server.cpp"
    mutate("server: legacy deps unwired", srv,
           ".stream_authority_api = stream_authority_api, // #7815", "// #7815")
    mutate("server: wf_deps unwired", srv,
           "wf_deps.stream_authority_api = stream_authority_api;", "// removed;")
    mutate("server: rest registration unwired", srv,
           "authorize_dispatch,\n            // #7815: the SAME stream authority seam the dashboard and legacy streams hold.\n            // Unwired would make GET /api/v1/events answer 503.\n            stream_authority_api);",
           "authorize_dispatch);")
    mutate("server: seam not built from the real recheck", srv,
           "yuzu::server::stream_revalidate::recheck_via_auth_routes(*auth_routes_),",
           "yuzu::server::stream_revalidate::StreamAuthorityApi::RecheckFn{},")
    mutate("server: counters not seeded", srv,
           "yuzu::server::stream_revalidate::describe_and_seed_stream_close_metrics(metrics_);",
           "(void)0;")
    # require_auth
    mutate("require_auth reads the injected session unconditionally", SRC + "auth_routes.cpp",
           "if (g_probe_scope && g_probe_scope->stream_recheck && g_probe_scope->injected_session) {",
           "if (g_probe_scope && g_probe_scope->injected_session) {")
    # frame
    mutate("frame gains an id line", SRC + "stream_authority_api.cpp",
           'std::string frame = std::string("event: ") + event_name +',
           'std::string frame = std::string("id: 1\\nevent: ") + event_name +')
    # check B is live: for every listed surface, a source whose block lost the watch call must fail
    for key in WATCH_CHECKED_SURFACES:
        rel = ROUTES[key][0]
        if ".on_pass(" not in base[rel]:
            failures.append("check B selftest cannot find .on_pass( in %s for %s" % (rel, key))
            continue
        files = dict(base)
        files[rel] = base[rel].replace(".on_pass(", ".on_pass_removed(")
        if not check(files):
            failures.append("check B is vacuous: %s without its .on_pass( call did not fail" % key)
    # check F: per route, the guard removed, and the guard dismissed before the provider exists.
    for key, (rel, _anchor, _seam, _captured) in ROUTES.items():
        mutate("%s: unwind guard removed" % key, rel, "UnwindGuard undo_subscribe", "NoGuard undo_subscribe")
        mutate("%s: guard never dismissed" % key, rel, "undo_subscribe.dismiss();", "")
    # check G: an unlisted held-open response, and a second one in a listed file.
    new_file = dict(base, **{SRC + "brand_new_routes.cpp":
                             "void f() { res.set_chunked_content_provider(a, b); }"})
    if not check(new_file):
        failures.append("mutation not caught: a chunked response in a new file")
    for label, rel in (("a header", SRC + "brand_new.hpp"),
                       ("a subdirectory", SRC + "pg/brand_new.cpp"),
                       ("the include tree", CORE + "include/yuzu/server/brand_new.hpp")):
        extra = dict(base, **{rel: "inline void f() { res.set_chunked_content_provider(a, b); }"})
        if not check(extra):
            failures.append("mutation not caught: a chunked response in " + label)
    mutate("rest: a second chunked response", rest, "undo_subscribe.dismiss();",
           "undo_subscribe.dismiss(); res.set_chunked_content_provider(a, b);")
    mutate("rest: gauge bumped before the guard", rest, "bool counted_active = false;",
           'metrics_registry->gauge("g", {}).increment(); bool counted_active = false;')
    # check H: one credential for the whole attach.
    for label, rel in (("rest", rest), ("dashboard", wf), ("legacy", legacy)):
        mutate("%s: attach credential not compared" % label, rel,
               "stream_attach::same_credential(", "stream_attach::any_credential(")
        mutate("%s: watch not bound to the credential" % label, rel,
               "stream_attach::credential_id(*session)));", "{}));")
    mutate("server: gate session not asked for", srv,
           "securable_type, operation, &session)", "securable_type, operation)")
    mutate("server: wf audit writer unwired", srv,
           "wf_deps.audit_as_session_fn = auth_routes_->audit_as_session_fn();", "")
    mutate("server: legacy audit writer unwired", srv,
           ".audit_as_session_fn = auth_routes_->audit_as_session_fn(),\n                             .event_bus",
           ".event_bus")
    # check C, the order: the seam built after the sites that take it, and built non-const.
    seam = re.search(r"const auto stream_authority_api =.*?&metrics_\);", base[srv], re.S)
    if not seam:
        failures.append("selftest cannot find the seam declaration in server.cpp")
    else:
        moved = dict(base)
        moved[srv] = base[srv].replace(seam.group(0), "", 1) + "\n" + seam.group(0)
        if not check(moved):
            failures.append("mutation not caught: the seam built after its sites")
    mutate("server: seam no longer a const initialiser", srv,
           "const auto stream_authority_api =", "auto stream_authority_api =")
    if failures:
        print("\n".join(failures))
        return 1
    print("OK: 36 mutations caught, check B is not vacuous")
    return 0


def main():
    if "--selftest" in sys.argv:
        return selftest()
    fails = check(load())
    if fails:
        print("\n".join("FAIL: " + f for f in fails))
        return 1
    print("OK: the three SSE streams are wired to the stream authority seam "
          "(watch checks enabled for: %s)" % (", ".join(WATCH_CHECKED_SURFACES) or "none yet"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
