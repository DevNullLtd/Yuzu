#!/usr/bin/env python3
"""Static lexical gate: the result polls are bound to their dispatch record and owner (#9163).

A result poll may read the stored rows of a command id only when the SERVER's own dispatch record
binds it: the record names the plugin and the action the poll's card dispatched, and its owner is the
polling session (`decide_poll_record_bind`, response_provenance.hpp). Before this the Echo tree polls
checked only an `echo-` id prefix, so any operator holding Echo scope could read another operator's
echo.sql output by id. BEST-EFFORT TRIPWIRE over comment-stripped text (string contents kept), not a
proof; the unit tests (`[owner_bind]`) carry the behaviour. This gate pins the STRUCTURE so a refactor
cannot drop a link silently. Names and order only.

ECHO TREE (server/core/src/echo_tree_routes.{hpp,cpp} + server.cpp):
  1. server.cpp builds the owner-admits closure ONCE, as the named local `record_owner_admits_fn`
     (`const yuzu::server::SessionRecordOwnerAdmitsFn record_owner_admits_fn = [](...) { return
     yuzu::server::execution_owner_key(sess).owns(rec); }`), and hands EchoTreeRoutes exactly that
     name (`set_record_owner_admits_fn(record_owner_admits_fn)`), never an inline lambda; it also
     wires `set_command_record_fn(` and `set_poll_record_degrade_fn(make_poll_record_degrade_fn(&metrics_))`,
     each once.
  2. echo_tree_routes.cpp calls `decide_poll_record_bind(` exactly once, inside
     `EchoTreeRoutes::poll_binds_`, after the unwired-seam refusal (`!command_record_fn_ ||
     !record_owner_admits_fn_` returns false: an EMPTY owner predicate means "do not check an owner"
     to the helper, so an unwired closure must be refused before it) and after the
     `command_id_chars_ok` refusal; a degrade is counted only when the verdict names one, under the
     surface `echo_tree`.
  3. Every `poll_command(` call passes a `<name>_bound` verdict as its last argument, declared
     BEFORE it as `const bool <name>_bound = poll_binds_(*session, <id>, "<action>")` with the SAME
     command id; the (id, action) pairs are exactly the seven the cards dispatch: the five echo/sql
     ids (pcmd tcmd hcmd dcmd acmd), `scmd` echo/status and `ccmd` echo/compatibility. The file's
     `dispatch_fn_("echo", "<action>"` literals are pinned too, so the poll pairs cannot drift from
     the dispatch pairs. `poll_command` returns before `responses_fn(` when not bound.
  4. Each run arm that dispatches a result-bearing query (`/process-tree/run`, `/process-tree/device-net`
     first call, `/capture-sources/load` first call) calls `is_service_scoped_session(` BEFORE its first
     `dispatch_fn_("echo"` call; `/process-tree/detail` refuses a service-scoped session before
     `cache_render_detail(` and keeps the username comparison. (The capture-sources PUSH arm
     dispatches a write whose result is never polled; it is not a run arm of this kind.)
  5. echo_tree_routes.cpp names neither `execution_owner_key` nor the headers that define it.

The self-test mutates the real sources in memory and requires each mutation to be reported. A
pattern that stops matching fails loudly. Step 5 of the PR (hardware CI) extends this file.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = "server/core/src/server.cpp"
ECHO_CPP = "server/core/src/echo_tree_routes.cpp"
ECHO_HPP = "server/core/src/echo_tree_routes.hpp"
FILES = (SERVER, ECHO_CPP, ECHO_HPP)

ECHO_POLL_PAIRS = {("pcmd", "sql"), ("tcmd", "sql"), ("hcmd", "sql"), ("dcmd", "sql"),
                   ("acmd", "sql"), ("scmd", "status"), ("ccmd", "compatibility")}
ECHO_DISPATCH_ACTIONS = {"sql": 5, "status": 1, "compatibility": 1, "configure": 1}


def load() -> dict[str, str]:
    return {rel: (ROOT / rel).read_text(encoding="utf-8", errors="replace") for rel in FILES}


def text(src: str) -> str:
    """Comments removed, string contents kept, whitespace collapsed."""
    return re.sub(r"\s+", " ", lexh.live_text(src))


def balanced(t: str, open_idx: int, o: str = "{", c: str = "}") -> int:
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == o:
            d += 1
        elif t[k] == c:
            d -= 1
            if d == 0:
                return k
    return -1


def body_after(t: str, header_re: str) -> str | None:
    """The brace body of the first match of `header_re` (which must end just before `{`)."""
    m = re.search(header_re, t)
    if not m:
        return None
    o = t.find("{", m.end() - 1 if t[m.end() - 1] == "{" else m.end())
    if o < 0:
        return None
    e = balanced(t, o)
    return t[o + 1:e] if e > 0 else None


def route_body(t: str, route: str) -> str | None:
    """The lambda body of `sink.Get("<route>"`: the first `{` after the lambda's parameter list."""
    m = re.search(r'sink\.(?:Get|Post)\(\s*"' + re.escape(route) + r'"\s*,', t)
    if not m:
        return None
    p = t.find("(", t.find("]", m.end()))  # the lambda's parameter list
    if p < 0:
        return None
    pe = balanced(t, p, "(", ")")
    o = t.find("{", pe)
    e = balanced(t, o)
    return t[o + 1:e] if o > 0 and e > 0 else None


def problems(files: dict[str, str]) -> list[str]:
    errs: list[str] = []
    srv = text(files[SERVER])
    cpp = text(files[ECHO_CPP])
    hpp = text(files[ECHO_HPP])

    # 1. server.cpp wiring.
    decl = re.findall(r"const yuzu::server::SessionRecordOwnerAdmitsFn record_owner_admits_fn =", srv)
    if len(decl) != 1:
        errs.append(f"{SERVER}: expected exactly one named local `record_owner_admits_fn` (found {len(decl)})")
    m = re.search(r"const yuzu::server::SessionRecordOwnerAdmitsFn record_owner_admits_fn = \[\]\("
                  r"const yuzu::server::auth::Session& sess, const yuzu::server::CommandRecord& rec\) \{"
                  r" return yuzu::server::execution_owner_key\(sess\)\.owns\(rec\); \};", srv)
    if not m:
        errs.append(f"{SERVER}: record_owner_admits_fn must be exactly "
                    f"`[](const auth::Session& sess, const CommandRecord& rec) {{ return "
                    f"execution_owner_key(sess).owns(rec); }}`")
    sets = re.findall(r"echo_tree_routes_->set_record_owner_admits_fn\(([^;]*)\);", srv)
    if sets != ["record_owner_admits_fn"]:
        errs.append(f"{SERVER}: EchoTreeRoutes must be handed the shared `record_owner_admits_fn` by name, "
                    f"once (found {sets})")
    if len(re.findall(r"echo_tree_routes_->set_command_record_fn\(", srv)) != 1:
        errs.append(f"{SERVER}: echo_tree_routes_->set_command_record_fn( must be wired exactly once")
    rec_set = re.search(r"echo_tree_routes_->set_command_record_fn\(.*?lookup_command_record\(command_id, "
                        r"degrade_reason\); \}\);", srv)
    if not rec_set:
        errs.append(f"{SERVER}: the Echo record lookup must call execution_tracker_->lookup_command_record "
                    f"with the degrade reason")
    deg = re.findall(r"echo_tree_routes_->set_poll_record_degrade_fn\(([^;]*)\);", srv)
    if [d.strip() for d in deg] != ["yuzu::server::live::make_poll_record_degrade_fn(&metrics_)"]:
        errs.append(f"{SERVER}: EchoTreeRoutes must get make_poll_record_degrade_fn(&metrics_) once "
                    f"(found {deg})")

    # 2. the one decision site.
    if len(re.findall(r"\bdecide_poll_record_bind\(", cpp)) != 1:
        errs.append(f"{ECHO_CPP}: decide_poll_record_bind( must be called exactly once")
    pb = body_after(cpp, r"bool EchoTreeRoutes::poll_binds_\([^)]*\) const \{")
    if pb is None:
        errs.append(f"{ECHO_CPP}: EchoTreeRoutes::poll_binds_ not found")
    else:
        i_unwired = pb.find("if (!command_record_fn_ || !record_owner_admits_fn_) return false;")
        i_chars = pb.find("if (!command_id_chars_ok(command_id)) return false;")
        i_dec = pb.find("decide_poll_record_bind(")
        if not (0 <= i_unwired < i_chars < i_dec):
            errs.append(f"{ECHO_CPP}: poll_binds_ must refuse an unwired lookup or owner closure, then a "
                        f"malformed id, BEFORE decide_poll_record_bind")
        if "record_owner_admits_fn_(session, rec)" not in pb:
            errs.append(f"{ECHO_CPP}: poll_binds_ must pass the injected owner closure bound to the session")
        if '"echo", action' not in pb:
            errs.append(f'{ECHO_CPP}: poll_binds_ must bind plugin "echo" and the caller\'s action')
        if not re.search(r'if \(!verdict\.degrade_reason\.empty\(\) && poll_record_degrade_fn_\) '
                         r'poll_record_degrade_fn_\("echo_tree", verdict\.degrade_reason\);', pb):
            errs.append(f"{ECHO_CPP}: poll_binds_ must count ONLY a verdict degrade, on surface echo_tree")
        if not re.search(r"return verdict\.bound;", pb):
            errs.append(f"{ECHO_CPP}: poll_binds_ must return verdict.bound")

    # 3. every poll_command call is bound.
    pcb = body_after(cpp, r"PollResult poll_command\([^)]*bool bound\) \{")
    if pcb is None:
        errs.append(f"{ECHO_CPP}: poll_command must take a `bool bound` parameter")
    else:
        i_b = pcb.find("if (!bound || !responses_fn) return pr;")
        i_r = pcb.find("responses_fn(")
        if not (0 <= i_b < i_r):
            errs.append(f"{ECHO_CPP}: poll_command must return before responses_fn( when not bound")
    decls = [(mm.start(), mm.group(1), mm.group(2), mm.group(3))
             for mm in re.finditer(r'const bool (\w+)_bound = poll_binds_\(\*session, (\w+), "(\w+)"\);', cpp)]
    if {(d[2], d[3]) for d in decls} != ECHO_POLL_PAIRS or len(decls) != len(ECHO_POLL_PAIRS):
        errs.append(f"{ECHO_CPP}: the poll_binds_ (command id, action) pairs must be exactly "
                    f"{sorted(ECHO_POLL_PAIRS)} (found {sorted((d[2], d[3]) for d in decls)})")
    calls = [(mm.start(), mm.group(1), mm.group(2))
             for mm in re.finditer(r"= poll_command\(responses_fn_, (\w+), device, \w+, (\w+)_bound\);", cpp)]
    n_calls = len(re.findall(r"\bpoll_command\(responses_fn_", cpp))
    if len(calls) != n_calls or n_calls != len(ECHO_POLL_PAIRS):
        errs.append(f"{ECHO_CPP}: expected {len(ECHO_POLL_PAIRS)} poll_command calls, each ending in a "
                    f"`<name>_bound` verdict (found {n_calls} calls, {len(calls)} well-formed)")
    by_name = {d[1]: d for d in decls}
    for pos, cid, name in calls:
        d = by_name.get(name)
        if d is None or d[2] != cid or d[0] > pos:
            errs.append(f"{ECHO_CPP}: poll_command for `{cid}` must use `{name}_bound` declared before it "
                        f"from poll_binds_(*session, {cid}, ...)")
    disp: dict[str, int] = {}
    for a in re.findall(r'dispatch_fn_\("echo", "(\w+)"', cpp):
        disp[a] = disp.get(a, 0) + 1
    if disp != ECHO_DISPATCH_ACTIONS:
        errs.append(f"{ECHO_CPP}: the echo dispatch actions must be {ECHO_DISPATCH_ACTIONS} so the poll "
                    f"pairs match them (found {disp})")

    # 4. the service-scoped refusal before each run arm's dispatch, and in the cached detail.
    for route in ("/fragments/echo/process-tree/run", "/fragments/echo/process-tree/device-net",
                  "/fragments/echo/capture-sources/load"):
        b = route_body(cpp, route)
        if b is None:
            errs.append(f"{ECHO_CPP}: route {route} not found")
            continue
        i_ref = b.find("is_service_scoped_session(")
        i_dis = b.find('dispatch_fn_("echo"')
        if not (0 <= i_ref < i_dis):
            errs.append(f"{ECHO_CPP}: {route} must call is_service_scoped_session( BEFORE its first "
                        f'dispatch_fn_("echo" call')
        if "kServiceScopedRunRefusal" not in b[i_ref:i_dis if i_dis > 0 else None]:
            errs.append(f"{ECHO_CPP}: {route} must answer the service-scoped refusal note")
    d = route_body(cpp, "/fragments/echo/process-tree/detail")
    if d is None:
        errs.append(f"{ECHO_CPP}: route /fragments/echo/process-tree/detail not found")
    else:
        if not re.search(r"if \(is_service_scoped_session\(\*session\) \|\| principal\.empty\(\) \|\| "
                         r"principal != session->username\) \{ note\(res, \"This reconstruction belongs "
                         r"to a different session\. Re-run the tree\.\"\);", d):
            errs.append(f"{ECHO_CPP}: /detail must refuse a service-scoped session with the SAME note as "
                        f"a principal mismatch, keeping the username comparison")
        if d.find("is_service_scoped_session(") > d.find("cache_render_detail("):
            errs.append(f"{ECHO_CPP}: /detail must refuse before cache_render_detail(")
    pred = body_after(cpp, r"bool is_service_scoped_session\(const auth::Session& session\) noexcept \{")
    if pred is None or pred.strip() != "return !session.token_scope_service.empty();":
        errs.append(f"{ECHO_CPP}: is_service_scoped_session must be exactly "
                    f"`return !session.token_scope_service.empty();`")

    # 5. the route TU names no owner type.
    for rel, t in ((ECHO_CPP, lexh.code_only(files[ECHO_CPP])), (ECHO_HPP, lexh.code_only(files[ECHO_HPP]))):
        for banned in ("execution_owner_key", "execution_tracker.hpp", "execution_scope_rules.hpp"):
            if banned in t:
                errs.append(f"{rel}: must not name `{banned}` (the owner closure is injected)")
        for inc in re.findall(r'#include\s+"([^"]+)"', lexh.live_text(files[rel])):
            if inc in ("execution_tracker.hpp", "execution_scope_rules.hpp"):
                errs.append(f"{rel}: must not include {inc} (the owner closure is injected)")
    if "SessionRecordOwnerAdmitsFn record_owner_admits_fn_;" not in hpp:
        errs.append(f"{ECHO_HPP}: the injected owner closure member record_owner_admits_fn_ is missing")
    return errs


def self_test(files: dict[str, str]) -> list[str]:
    errs: list[str] = []
    if problems(files):
        return ["self-test: the real sources were already reported"]

    def expect_fail(name: str, rel: str, old: str, new: str, count: int = 1) -> None:
        src = files[rel]
        if old not in src:
            errs.append(f"self-test: anchor for '{name}' is not in {rel}")
            return
        if not problems({**files, rel: src.replace(old, new, count)}):
            errs.append(f"self-test: {name} was not reported")

    # server.cpp wiring
    expect_fail("the owner closure not handed over", SERVER,
                "echo_tree_routes_->set_record_owner_admits_fn(record_owner_admits_fn);", "")
    expect_fail("an inline owner closure handed over", SERVER,
                "echo_tree_routes_->set_record_owner_admits_fn(record_owner_admits_fn);",
                "echo_tree_routes_->set_record_owner_admits_fn([](const auto&, const auto&) { return true; });")
    expect_fail("the owner closure no longer checks the key", SERVER,
                "return yuzu::server::execution_owner_key(sess).owns(rec);", "return true;")
    expect_fail("the record lookup not wired", SERVER, "echo_tree_routes_->set_command_record_fn(",
                "echo_tree_routes_->unused_command_record_fn(")
    expect_fail("the degrade fn not wired", SERVER,
                "echo_tree_routes_->set_poll_record_degrade_fn(", "echo_tree_routes_->unused_degrade_fn(")
    # the decision site
    expect_fail("the unwired-seam refusal removed", ECHO_CPP,
                "if (!command_record_fn_ || !record_owner_admits_fn_)\n        return false;",
                "if (!command_record_fn_)\n        return false;")
    expect_fail("the malformed-id refusal removed", ECHO_CPP,
                "if (!command_id_chars_ok(command_id))\n        return false;", "")
    expect_fail("the owner closure dropped from the decision", ECHO_CPP,
                "[this, &session](const CommandRecord& rec) { return record_owner_admits_fn_(session, rec); }",
                "RecordOwnerAdmitsFn{}")
    expect_fail("the plugin not bound", ECHO_CPP, 'command_record_fn_, command_id, "echo", action,',
                'command_record_fn_, command_id, "device", action,')
    expect_fail("a miss counted as a degrade", ECHO_CPP,
                "if (!verdict.degrade_reason.empty() && poll_record_degrade_fn_)",
                "if (poll_record_degrade_fn_)")
    expect_fail("the decision bypassed", ECHO_CPP, "return verdict.bound;", "return true;")
    # the polls
    expect_fail("poll_command reads when not bound", ECHO_CPP, "if (!bound || !responses_fn)",
                "if (!responses_fn)")
    expect_fail("a poll with the wrong action", ECHO_CPP, 'poll_binds_(*session, scmd, "status")',
                'poll_binds_(*session, scmd, "sql")')
    expect_fail("a poll bound to another id", ECHO_CPP, "poll_command(responses_fn_, hcmd, device, kMaxEchoHoursOutputBytes, hrs_bound)",
                "poll_command(responses_fn_, hcmd, device, kMaxEchoHoursOutputBytes, tcp_bound)")
    expect_fail("a poll verdict hard-coded true", ECHO_CPP, "const bool dns_bound = poll_binds_(*session, dcmd, \"sql\");",
                "const bool dns_bound = true;")
    expect_fail("a dispatch action changed", ECHO_CPP, 'dispatch_fn_("echo", "status"',
                'dispatch_fn_("echo", "sql"')
    # the run arms and the cached detail
    expect_fail("the /run refusal removed", ECHO_CPP,
                "        if (is_service_scoped_session(*run_session)) {\n            tree_note(res, kServiceScopedRunRefusal);\n            return;\n        }\n",
                "")
    expect_fail("the device-net refusal removed", ECHO_CPP,
                "            if (is_service_scoped_session(*session)) {\n                note(res, kServiceScopedRunRefusal);\n                return;\n            }\n            const EchoWindow win",
                "            const EchoWindow win")
    expect_fail("the capture-sources refusal removed", ECHO_CPP,
                "            if (is_service_scoped_session(*session)) {\n                note(res, kServiceScopedRunRefusal);\n                return;\n            }\n            const auto caller = caller_fn_(req);\n            const auto sout",
                "            const auto caller = caller_fn_(req);\n            const auto sout")
    expect_fail("the /detail service-scoped refusal removed", ECHO_CPP,
                "if (is_service_scoped_session(*session) || principal.empty() ||",
                "if (principal.empty() ||")
    expect_fail("the service-scoped predicate widened", ECHO_CPP,
                "return !session.token_scope_service.empty();", "return false;")
    # no owner type in the route
    expect_fail("the route names the owner key", ECHO_CPP, "bool EchoTreeRoutes::poll_binds_(",
                "static auto leak = execution_owner_key;\nbool EchoTreeRoutes::poll_binds_(")
    expect_fail("the route includes the tracker", ECHO_CPP, '#include "http_route_sink.hpp"',
                '#include "http_route_sink.hpp"\n#include "execution_tracker.hpp"')
    return errs


def main() -> int:
    files = load()
    errs = self_test(files) + problems(files)
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("poll owner binding wiring lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
