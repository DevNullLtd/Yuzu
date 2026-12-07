#!/usr/bin/env python3
"""Static lexical gate pinning the wiring of the service-token ceiling on the per-device live read.

A service-scoped token is held to the ITServiceOwner ceiling on every pair a live kind dispatches
(server/core/src/live_service_ceiling.hpp). The unit tests drive each handler with its own
injected ceiling function, so a deleted `set_service_ceiling_fn(...)` call in server.cpp, or a
deleted `decide_live_service_ceiling(...)` call in a handler, leaves them green while production
reads `users` (or runs a dashboard card) through a token whose ceiling lacks it. BEST-EFFORT
TRIPWIRE, not proof. Pinned, on comment-stripped text with string contents blanked:

  1. server.cpp defines ONE `service_ceiling_fn` lambda and its body calls
     `auth_routes_->service_ceiling_pair(` exactly once;
  2. server.cpp passes that lambda to `set_service_ceiling_fn(service_ceiling_fn)` exactly once on
     each of the three surfaces: `rest_api_v1_->` (before `rest_api_v1_->register_routes(`),
     `mcp_server_->` and `device_routes_->` (before `device_routes_->register_routes(`);
  3. each handler decides the ceiling BEFORE its FIRST dispatch: rest_api_v1.cpp and mcp_server.cpp
     call `live::decide_live_service_ceiling(` exactly twice inside the live read (the first
     decision and the re-decision after the `requested` row), the first before the `requested`
     audit row, and both before the first dispatch the handler makes (searched from the handler's
     own start anchor, so a dispatch placed ahead of a decision is seen); device_routes.cpp holds
     ONE call, inside the shared `live_ceiling` lambda, which the dashboard run route calls before
     `dispatch_fn_(` and the result route calls before `responses_fn_(`;
  4. (#9219) the dashboard result route reads a stored row only for a command id whose SERVER
     dispatch record binds the kind's plugin and action: the `decide_poll_record_bind(` call
     (inside the `record_binds` lambda, over `command_record_fn_`) sits after the ceiling decision
     and before the first `responses_fn_(command_id`; the primary read is gated on `primary_bound`, computed from
     `record_binds(command_id, lk->plugin, lk->action)`; the secondary read is gated on
     `record_binds(command_id2, lk->plugin2, lk->action2)`; and server.cpp wires
     `device_routes_->set_command_record_fn(` to `execution_tracker_->lookup_command_record(`
     before `device_routes_->register_routes(`;
  5. (#9163) the verdict itself is the ONE shared `decide_poll_record_bind` in
     response_provenance.hpp (it moved there from the lambda; every clause the lambda pinned is
     pinned there now): an unwired lookup, an empty id, a missing or empty expected plugin and an
     empty expected action refuse; a degrade refuses and is the only thing reported; a miss, a
     plugin mismatch, an action mismatch and a false owner predicate refuse; and `bound` is set
     only after the last of those. The device lambda passes the owner policy
     `RequireOwner{std::move(admits)}` (never `NoOwnerCheck`), whose predicate calls the injected
     `record_owner_admits_fn_(*session, rec)`; it counts a degrade only when the verdict carries a
     `degrade_reason`, and returns `verdict.bound`;
  6. (#9163 PR 2) the result route takes the polling session after the ceiling decision and before
     the record bind; the run route refuses a service-scoped session (`token_scope_service`
     non-empty) before its first `dispatch_fn_(`; and server.cpp wires
     `device_routes_->set_record_owner_admits_fn(record_owner_admits_fn)` before
     `device_routes_->register_routes(`.

The self-test mutates the real sources: a removed or commented wiring or decision, a setter moved
after its `register_routes(`, and a dispatch inserted ahead of the first or the second decision.

A pattern that stops matching fails loudly, so a rename or reformat cannot pass vacuously.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SERVER = ROOT / "server/core/src/server.cpp"
REST = ROOT / "server/core/src/rest_api_v1.cpp"
MCP = ROOT / "server/core/src/mcp_server.cpp"
DEVICE = ROOT / "server/core/src/device_routes.cpp"
PROV = ROOT / "server/core/src/response_provenance.hpp"

SET_CALL = r"{recv}->set_service_ceiling_fn\(\s*service_ceiling_fn\s*\)\s*;"


def _brace_body(t: str, open_idx: int) -> str:
    d = 0
    for k in range(open_idx, len(t)):
        if t[k] == "{":
            d += 1
        elif t[k] == "}":
            d -= 1
            if d == 0:
                return t[open_idx + 1:k]
    return ""


def server_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    defs = list(re.finditer(r"\bauto\s+service_ceiling_fn\s*=\s*\[this\]\s*\(", t))
    if len(defs) != 1:
        return [f"expected exactly one `auto service_ceiling_fn = [this](` in server.cpp, found {len(defs)}"]
    brace = t.find("{", defs[0].end())
    body = _brace_body(t, brace) if brace >= 0 else ""
    if body.count("auth_routes_->service_ceiling_pair(") != 1:
        out.append("the service_ceiling_fn lambda must call auth_routes_->service_ceiling_pair( exactly once")
    for recv, before in (("rest_api_v1_", "rest_api_v1_->register_routes("),
                         ("mcp_server_", None),
                         ("device_routes_", "device_routes_->register_routes(")):
        calls = list(re.finditer(SET_CALL.format(recv=recv), t))
        if len(calls) != 1:
            out.append(f"expected exactly one {recv}->set_service_ceiling_fn(service_ceiling_fn); "
                       f"in server.cpp, found {len(calls)}")
            continue
        if before is not None:
            reg = t.find(before, calls[0].end())
            if reg < 0:
                out.append(f"{recv}->set_service_ceiling_fn must precede {before}")
    out += record_wiring_problems(t)
    out += metrics_wiring_problems(t)
    return out


def metrics_wiring_problems(t: str) -> list[str]:
    """#9221: the dashboard card's two counters count only if the registry is handed to the routes,
    once, before they are registered (the unit tests set it themselves, so only this pin sees it)."""
    calls = list(re.finditer(r"device_routes_->set_metrics\(&metrics_\)", t))
    if len(calls) != 1:
        return [f"expected exactly one device_routes_->set_metrics(&metrics_) in server.cpp, found {len(calls)}"]
    if t.find("device_routes_->register_routes(", calls[0].end()) < 0:
        return ["device_routes_->set_metrics(&metrics_) must precede device_routes_->register_routes("]
    return []


def record_wiring_problems(t: str) -> list[str]:
    """#9219: the dashboard result poll's dispatch-record seam is wired to the tracker's lookup,
    once, before the routes are registered."""
    calls = list(re.finditer(r"device_routes_->set_command_record_fn\(", t))
    if len(calls) != 1:
        return [f"expected exactly one device_routes_->set_command_record_fn( in server.cpp, found {len(calls)}"]
    reg = t.find("device_routes_->register_routes(", calls[0].end())
    if reg < 0:
        return ["device_routes_->set_command_record_fn must precede device_routes_->register_routes("]
    if "execution_tracker_->lookup_command_record(" not in t[calls[0].end():reg]:
        return ["device_routes_->set_command_record_fn must be bound to execution_tracker_->lookup_command_record("]
    # (#9163 PR 2) the ONE owner-admits closure is injected before the routes are registered: an
    # unwired closure refuses every poll (fail closed), so a dropped line is an outage, not a leak,
    # but a different closure would fork the owner decision.
    owner = list(re.finditer(r"device_routes_->set_record_owner_admits_fn\(\s*record_owner_admits_fn\s*\)\s*;", t))
    if len(owner) != 1:
        return ["expected exactly one device_routes_->set_record_owner_admits_fn(record_owner_admits_fn); "
                f"in server.cpp, found {len(owner)}"]
    owner_reg = t.find("device_routes_->register_routes(", owner[0].end())
    if owner_reg < 0 or t.find("device_routes_->register_routes(", calls[0].end()) < owner[0].start():
        return ["device_routes_->set_record_owner_admits_fn must precede device_routes_->register_routes("]
    return []


def _calls(t: str) -> list[int]:
    return [m.start() for m in re.finditer(r"live::decide_live_service_ceiling\(", t)]


REST_START = "live::resolve_rest_kind(kind)"  # first statement of the live handler after the kind check
MCP_START = "kind = kind_it->get<std::string>();"  # the get_device_live handler's kind read


def rest_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    calls = _calls(t)
    if len(calls) != 2:
        return [f"rest_api_v1.cpp must call live::decide_live_service_ceiling( exactly twice, found {len(calls)}"]
    start = t.find(REST_START)
    # The FIRST dispatch of the handler, searched from the handler's own start: a dispatch placed
    # ahead of a decision is then found ahead of it (searching from the decision could not).
    dispatch = re.search(r"\bcommand_dispatch_fn\(", t[start:] if start >= 0 else "")
    dispatch = start + dispatch.start() if dispatch else -1
    requested = t.find("detail::emit_behavioral_audit(live_audit, req, res, audit_action,", max(start, 0))
    if start < 0 or requested < 0 or dispatch < 0:
        return ["the live route's start anchor, `requested` audit row or its dispatch no longer "
                "matches in rest_api_v1.cpp"]
    if not (start < calls[0] < requested < calls[1] < dispatch):
        out.append("REST: the ceiling must be decided before the `requested` row, again after it, "
                   "and both before the handler's first dispatch")
    return out


def mcp_problems(src: str) -> list[str]:
    t = lexh.code_only(src)
    out: list[str] = []
    calls = _calls(t)
    if len(calls) != 2:
        return [f"mcp_server.cpp must call live::decide_live_service_ceiling( exactly twice, found {len(calls)}"]
    start = t.find(MCP_START)
    # \b keeps `command_dispatch_fn(` and `!dispatch_fn ||` out; the search runs from the handler's
    # own start so a dispatch ahead of a decision is found ahead of it.
    dispatch = re.search(r"\bdispatch_fn\(", t[start:] if start >= 0 else "")
    dispatch = start + dispatch.start() if dispatch else -1
    requested = t.find("if (!domain_row(", max(start, 0))
    if start < 0 or requested < 0 or dispatch < 0:
        return ["the get_device_live start anchor, `requested` row or its dispatch no longer "
                "matches in mcp_server.cpp"]
    if not (start < calls[0] < requested < calls[1] < dispatch):
        out.append("MCP: the ceiling must be decided before the `requested` row, again after it, "
                   "and both before the handler's first dispatch")
    return out


def device_problems(src: str) -> list[str]:
    t = lexh.live_text(src)  # string contents kept: the route path is a string literal
    calls = _calls(t)
    if len(calls) != 1:
        return [f"device_routes.cpp must call live::decide_live_service_ceiling( exactly once, found {len(calls)}"]
    lam = t.find("auto live_ceiling =")
    run = t.find('"/fragments/device/live/run"')
    result = t.find('"/fragments/device/live/result"')
    if lam < 0 or run < 0 or result < 0 or not (lam < calls[0] < run < result):
        return ["the shared live_ceiling lambda (the one decide_live_service_ceiling( call) must precede "
                "both the dashboard run and result routes in device_routes.cpp"]
    out: list[str] = []
    use = re.compile(r"\blive_ceiling\(\s*req,\s*res,\s*kind,\s*ceiling\s*\)")
    dispatch = re.search(r"dispatch_fn_\(\s*\*session,\s*lk->plugin", t[run:result])
    first = use.search(t, run, result)
    if not dispatch or not first or not (first.start() < run + dispatch.start()):
        out.append("dashboard: the run route must decide the ceiling (live_ceiling) before it dispatches")
    # (#9163 PR 2) a service-scoped session is refused, with its audit row, before the first dispatch.
    refusal = re.search(r"if\s*\(\s*!?\s*session->token_scope_service\.empty\(\)\s*\)\s*\{[^{}]*?"
                        r"\"service_scoped_refused\"[^{}]*?\breturn\s*;\s*\}", t[run:result], re.S)
    if (not refusal or not dispatch or "!session->token_scope_service.empty()" not in refusal.group(0)
            or not (refusal.start() < dispatch.start())):
        out.append("dashboard: the run route must refuse a service-scoped session (audited "
                   "service_scoped_refused) before it dispatches")
    read = t.find("responses_fn_(command_id", result)
    second = use.search(t, result)
    if read < 0 or not second or not (second.start() < read):
        out.append("dashboard: the result route must decide the ceiling (live_ceiling) before it reads "
                   "a stored row")
    out += record_problems(t, second.start() if second else -1, read)
    return out


def record_problems(t: str, ceiling_at: int, read: int) -> list[str]:
    """#9219: the server's dispatch record must bind the kind's plugin AND action before any stored
    row of the id is read, and the verdict must actually gate the read."""
    out: list[str] = []
    lookup = t.find("decide_poll_record_bind(", max(ceiling_at, 0))
    if ceiling_at < 0 or read < 0 or lookup < 0 or not (ceiling_at < lookup < read):
        out.append("dashboard: the result route must decide the command's server record bind "
                   "(decide_poll_record_bind) after the ceiling decision and before its first stored read")
    primary = re.search(r"\bprimary_bound\s*=\s*record_binds\(\s*command_id\s*,\s*lk->plugin\s*,"
                        r"\s*lk->action\s*\)", t)
    # The FIRST stored read of the route (`read`) must be the one this ternary guards.
    gated = re.search(r"\bprimary_bound\s*\?\s*(responses_fn_\(\s*command_id\s*,)", t)
    if not primary or not gated or not (ceiling_at < primary.start() < gated.start(1) == read):
        out.append("dashboard: the primary stored read must be gated on primary_bound = "
                   "record_binds(command_id, lk->plugin, lk->action)")
    # The verdict is the shared helper, over the record seam, with the plugin and the action of the
    # kind and the injected owner predicate (the helper's own clauses are pinned by helper_problems);
    # the lambda returns its `bound` and counts a degrade only when the verdict carries one.
    if not re.search(r"decide_poll_record_bind\(\s*command_record_fn_\s*,\s*cid\s*,\s*plugin\s*,\s*"
                     r"action\s*,\s*yuzu::server::RequireOwner\{\s*std::move\(\s*admits\s*\)\s*\}\s*\)", t):
        out.append("dashboard: record_binds must decide through decide_poll_record_bind("
                   "command_record_fn_, cid, plugin, action, RequireOwner{std::move(admits)})")
    if "NoOwnerCheck" in t:
        out.append("dashboard: the record bind must never use NoOwnerCheck (the owner is required)")
    if not re.search(r"admits\s*=\s*\[[^\]]*\]\s*\(\s*const\s+yuzu::server::CommandRecord&\s+rec\s*\)\s*\{\s*"
                     r"return\s+record_owner_admits_fn_\(\s*\*session\s*,\s*rec\s*\)\s*;", t):
        out.append("dashboard: the owner predicate must be record_owner_admits_fn_(*session, rec)")
    # The polling session is taken after the ceiling decision and before the record bind.
    sess = re.search(r"const\s+auto\s+session\s*=\s*auth_fn_\(\s*req\s*,\s*res\s*\)\s*;",
                     t[max(ceiling_at, 0):])
    if ceiling_at < 0 or not sess or ceiling_at + sess.start() > lookup:
        out.append("dashboard: the result route must take the polling session (auth_fn_) after the "
                   "ceiling decision and before the record bind")
    if not re.search(r"if\s*\(\s*!\s*verdict\.degrade_reason\.empty\(\)\s*\)\s*count_live_signal\(", t):
        out.append("dashboard: record_binds must count only a verdict that carries a degrade_reason")
    if not re.search(r"return\s+verdict\.bound\s*;", t):
        out.append("dashboard: record_binds must return the verdict's bound")
    secondary = re.search(r"secondary_allowed\s*&&\s*record_binds\(\s*command_id2\s*,\s*lk->plugin2\s*,"
                          r"\s*lk->action2\s*\)\s*\)\s*\{\s*rows2\s*=\s*responses_fn_\(\s*command_id2", t)
    if not secondary:
        out.append("dashboard: the secondary stored read must be gated on "
                   "record_binds(command_id2, lk->plugin2, lk->action2)")
    return out


# The clauses of the shared verdict, each a (description, pattern) over the comment-stripped helper
# body. Every one is a fail-closed refusal or the single place `bound` is set.
HELPER_CLAUSES = (
    ("an empty id, a malformed id or an unwired lookup refuses",
     r"if\s*\(\s*command_id\.empty\(\)\s*\|\|\s*!command_id_chars_ok\(\s*command_id\s*\)\s*\|\|"
     r"\s*!lookup\s*\)\s*return\s+out\s*;"),
    ("a RequireOwner policy with an unwired predicate refuses",
     r"if\s*\(\s*require\s*!=\s*nullptr\s*&&\s*!require->fn\s*\)\s*return\s+out\s*;"),
    ("a missing or empty expected plugin refuses",
     r"if\s*\(\s*!expected_plugin\s*\|\|\s*expected_plugin->empty\(\)\s*\)\s*return\s+out\s*;"),
    ("an empty expected action refuses",
     r"if\s*\(\s*expected_action\s*&&\s*expected_action->empty\(\)\s*\)\s*return\s+out\s*;"),
    ("a degrade reports its reason and refuses, even with a record returned",
     r"if\s*\(\s*!degrade\.empty\(\)\s*\)\s*\{\s*out\.degrade_reason\s*=\s*std::move\(degrade\)\s*;"
     r"\s*return\s+out\s*;\s*\}"),
    ("a miss refuses", r"if\s*\(\s*!rec\s*\)\s*return\s+out\s*;"),
    ("a plugin mismatch refuses",
     r"if\s*\(\s*rec->plugin\s*!=\s*\*expected_plugin\s*\)\s*return\s+out\s*;"),
    ("an action mismatch refuses",
     r"if\s*\(\s*expected_action\s*&&\s*rec->action\s*!=\s*\*expected_action\s*\)\s*return\s+out\s*;"),
    ("a RequireOwner predicate that returns false refuses",
     r"if\s*\(\s*require\s*!=\s*nullptr\s*&&\s*!require->fn\(\s*\*rec\s*\)\s*\)\s*return\s+out\s*;"),
    ("bound is set only after the owner check",
     r"require->fn\(\s*\*rec\s*\)\s*\)\s*return\s+out\s*;\s*out\.bound\s*=\s*true\s*;\s*return\s+out\s*;"),
)


def helper_problems(src: str) -> list[str]:
    """#9163: decide_poll_record_bind in response_provenance.hpp is the ONE verdict; every refusal
    clause the dashboard lambda used to carry must still be in it, in order, with `bound` set once."""
    t = lexh.live_text(src)
    start = t.find("decide_poll_record_bind(")
    if start < 0:
        return ["response_provenance.hpp must define decide_poll_record_bind("]
    brace = t.find("{", t.find("OwnerPolicy& owner)", start))
    if brace < 0:
        return ["response_provenance.hpp: cannot find the body of decide_poll_record_bind"]
    body = _brace_body(t, brace)
    out: list[str] = []
    last = -1
    for what, pat in HELPER_CLAUSES:
        m = re.search(pat, body)
        if not m:
            out.append(f"decide_poll_record_bind: {what} (clause missing or changed)")
            continue
        if m.start() < last:
            out.append(f"decide_poll_record_bind: {what} (clause out of order)")
        last = max(last, m.start())
    if len(re.findall(r"out\.bound\s*=\s*true", body)) != 1:
        out.append("decide_poll_record_bind: `bound` must be set to true in exactly one place")
    if re.search(r"out\.bound\s*=\s*(?!true\b)\S", body):
        out.append("decide_poll_record_bind: `bound` must never be assigned anything but true")
    return out


def self_test(server: str, rest: str, mcp: str, device: str, prov: str) -> list[str]:
    errs: list[str] = []

    def expect_fail(name: str, fn, text: str) -> None:
        if not fn(text):
            errs.append(f"self-test: {name} was not reported")

    if (server_problems(server) or rest_problems(rest) or mcp_problems(mcp) or device_problems(device) or
            helper_problems(prov)):
        errs.append("self-test: the real sources were already reported")
    for recv in ("rest_api_v1_", "mcp_server_", "device_routes_"):
        needle = f"{recv}->set_service_ceiling_fn(service_ceiling_fn)"
        if needle not in server:
            errs.append(f"self-test: {needle} is not in server.cpp")
            continue
        expect_fail(f"a removed {recv} wiring", server_problems, server.replace(needle, "(void)0", 1))
        expect_fail(f"a commented {recv} wiring", server_problems, server.replace(needle + ";", "// " + needle + ";", 1))
    expect_fail("a removed ceiling reader", server_problems,
                server.replace("auth_routes_->service_ceiling_pair(", "auth_routes_->other_pair(", 1))
    # A setter moved after its register_routes(): the statement is deleted where it stands and put
    # back right after the register_routes statement that follows it.
    for recv in ("rest_api_v1_", "device_routes_"):
        stmt = f"{recv}->set_service_ceiling_fn(service_ceiling_fn);"
        reg = f"{recv}->register_routes("
        at = server.find(stmt)
        end = server.find(";", server.find(reg, at)) if at >= 0 else -1
        if at < 0 or end < 0:
            errs.append(f"self-test: cannot place {stmt} after {reg} in server.cpp")
            continue
        moved = server[:at] + server[at + len(stmt):end + 1] + " " + stmt + server[end + 1:]
        expect_fail(f"a {recv} setter moved after register_routes", server_problems, moved)
    def replace_nth(text: str, needle: str, new: str, n: int) -> str:
        at = -1
        for _ in range(n + 1):
            at = text.find(needle, at + 1)
        return text if at < 0 else text[:at] + new + text[at + len(needle):]

    # (name, checker, source, the dispatch call a mutation inserts ahead of a decision, decisions)
    for name, fn, text, dispatch_stmt, decisions in (
            ("REST", rest_problems, rest, "command_dispatch_fn(plugin, action, {}, \"\", {});", 2),
            ("MCP", mcp_problems, mcp, "dispatch_fn(plugin, action, {}, \"\", {});", 2),
            ):
        needle = "live::decide_live_service_ceiling("
        if needle not in text:
            errs.append(f"self-test: no {needle} in the {name} source")
            continue
        expect_fail(f"a removed {name} decision", fn, text.replace(needle, "live::decide_other(", 1))
        expect_fail(f"a commented {name} decision", fn, text.replace(needle, "// " + needle + "\n(void)(", 1))
        for n in range(decisions):
            which = "first" if n == 0 else "second"
            expect_fail(f"a {name} dispatch inserted ahead of the {which} decision", fn,
                        replace_nth(text, needle, dispatch_stmt + " " + needle, n))
    # The dashboard has ONE decision (inside the shared lambda) and two call sites.
    needle = "live::decide_live_service_ceiling("
    if needle not in device:
        errs.append("self-test: no decide call in the dashboard source")
        return errs
    expect_fail("a removed dashboard decision", device_problems, device.replace(needle, "live::decide_other(", 1))
    expect_fail("a commented dashboard decision", device_problems,
                device.replace(needle, "// " + needle + "\n(void)(", 1))
    call = "if (!live_ceiling(req, res, kind, ceiling)) return;"
    if device.count(call) != 2:
        errs.append(f"self-test: expected 2 live_ceiling call sites in the dashboard source, found {device.count(call)}")
        return errs
    expect_fail("a dashboard run route without the decision", device_problems,
                replace_nth(device, call, "(void)0;", 0))
    expect_fail("a dashboard result route without the decision", device_problems,
                replace_nth(device, call, "(void)0;", 1))
    expect_fail("a dashboard dispatch ahead of the run decision", device_problems,
                replace_nth(device, call, "dispatch_fn_(*session, lk->plugin, lk->action, {}, \"\", {}); " + call, 0))
    expect_fail("a dashboard stored read ahead of the result decision", device_problems,
                replace_nth(device, call, "responses_fn_(command_id, id); " + call, 1))
    # #9219: the dispatch-record check on the result route.
    primary = "record_binds(command_id, lk->plugin, lk->action)"
    secondary = "record_binds(command_id2, lk->plugin2, lk->action2)"
    for needle in (primary, secondary, "decide_poll_record_bind(\n                command_record_fn_, cid, plugin, action,\n                yuzu::server::RequireOwner{std::move(admits)})",
                   "if (!verdict.degrade_reason.empty())", "return verdict.bound;"):
        if needle not in device:
            errs.append(f"self-test: {needle} is not in the dashboard source")
            return errs
    expect_fail("a dashboard record check removed from the primary read", device_problems,
                device.replace(primary, "true", 1))
    expect_fail("a dashboard record check removed from the secondary read", device_problems,
                device.replace(secondary, "true", 1))
    expect_fail("a dashboard record lookup removed", device_problems,
                device.replace("decide_poll_record_bind(", "decide_other_bind(", 1))
    expect_fail("a dashboard record verdict that is always bound", device_problems,
                device.replace("return verdict.bound;", "return true;", 1))
    expect_fail("a dashboard record bind that stops checking the owner",
                device_problems,
                device.replace("yuzu::server::RequireOwner{std::move(admits)})",
                               "yuzu::server::NoOwnerCheck{})", 1))
    # The ban on NoOwnerCheck is independent of the RequireOwner clause: keep the real bind and add
    # the weaker policy beside it (QE-P2 observation).
    expect_fail("a NoOwnerCheck named beside the real owner bind", device_problems,
                device.replace("yuzu::server::RequireOwner{std::move(admits)})",
                               "yuzu::server::RequireOwner{std::move(admits)}); "
                               "(void)yuzu::server::NoOwnerCheck{}", 1))
    expect_fail("a dashboard owner predicate that admits everyone", device_problems,
                device.replace("return record_owner_admits_fn_(*session, rec);", "return true;", 1))
    expect_fail("a dashboard owner predicate that reads no session", device_problems,
                device.replace("return record_owner_admits_fn_(*session, rec);",
                               "return record_owner_admits_fn_({}, rec);", 1))
    sess_stmt = "const auto session = auth_fn_(req, res);\n        if (!session) return;\n"
    if sess_stmt not in device:
        errs.append("self-test: the result route's session statement is not in the dashboard source")
    else:
        expect_fail("a dashboard result route that takes no session", device_problems,
                    device.replace(sess_stmt, "", 1))
    expect_fail("a dashboard run route that no longer refuses a service-scoped session",
                device_problems,
                device.replace("if (!session->token_scope_service.empty()) {\n"
                               "            (void)detail::emit_behavioral_audit(audit_fn_, req, res, lk->audit_action",
                               "if (false) {\n"
                               "            (void)detail::emit_behavioral_audit(audit_fn_, req, res, lk->audit_action", 1))
    expect_fail("a dashboard run refusal that no longer audits", device_problems,
                device.replace('"service_scoped_refused"', '"refused"', 1))
    expect_fail("a dashboard record bind that counts every verdict", device_problems,
                device.replace("if (!verdict.degrade_reason.empty())", "if (true)", 1))
    # The shared verdict: each clause is mutated away (a refusal turned into a no-op), the real
    # helper is clean, and `bound` assigned unconditionally is caught.
    if helper_problems(prov):
        errs.append("self-test: the real response_provenance.hpp was already reported")
    for what, pat in HELPER_CLAUSES[:-1]:
        m = re.search(pat, lexh.live_text(prov))
        if not m:
            errs.append(f"self-test: helper clause not found in the real source: {what}")
            continue
        # Mutate on the raw text: find the first line-tail return of that clause by re-matching the
        # clause on the raw source, then turn its `return out;` into a no-op.
        raw = re.search(pat, prov)
        if not raw:
            errs.append(f"self-test: helper clause not found in the raw source: {what}")
            continue
        clause = raw.group(0)
        mutated = clause.replace("return out;", "(void)0;", 1)
        expect_fail(f"a helper clause removed ({what})", helper_problems,
                    prov[:raw.start()] + mutated + prov[raw.end():])
    expect_fail("a helper whose owner policy gained a default argument", helper_problems,
                prov.replace("const OwnerPolicy& owner)", "const OwnerPolicy& owner = {})", 1))
    expect_fail("a helper that sets bound without the owner check", helper_problems,
                prov.replace("out.bound = true;", "out.bound = true; out.bound = true;", 1))
    expect_fail("a helper that binds by default", helper_problems,
                prov.replace("PollBindVerdict out;\n", "PollBindVerdict out; out.bound = true;\n", 1))
    ignored = re.sub(r"primary_bound\s*\?\s*(responses_fn_\(command_id, id\))\s*:\s*"
                     r"std::vector<DexAgentResponse>\{\}", r"\1", device, count=1)
    if ignored == device:
        errs.append("self-test: the gated primary read was not found in the dashboard source")
    else:
        expect_fail("a dashboard record verdict that does not gate the stored read", device_problems, ignored)
    # The verdict computed AFTER the stored read it must gate: the statement is cut out and put back
    # right after the read's own statement.
    stmt = re.search(r"const bool primary_bound = record_binds\(command_id, lk->plugin, lk->action\);", device)
    read_stmt = re.search(r"const auto rows = primary_bound \? [^;]*;", device)
    if not stmt or not read_stmt:
        errs.append("self-test: cannot place the record verdict after the stored read")
    else:
        moved = (device[:stmt.start()] + device[stmt.end():read_stmt.end()] + " " + stmt.group(0) +
                 device[read_stmt.end():])
        expect_fail("a dashboard record verdict moved after the stored read", device_problems, moved)
    # server.cpp: the seam unwired, bound to something else, or wired after the routes.
    setter = "device_routes_->set_command_record_fn("
    if setter not in server or "execution_tracker_->lookup_command_record(" not in server:
        errs.append("self-test: the record wiring is not in server.cpp")
    else:
        expect_fail("a removed record wiring", server_problems,
                    server.replace(setter, "(void)(", 1))
        at = server.find(setter)
        # The tracker read the DEVICE setter calls (the shared Echo/hardware lookup is declared
        # earlier in server.cpp, so mutate the first occurrence AFTER this setter, not the first).
        lk_at = server.find("execution_tracker_->lookup_command_record(", at)
        expect_fail("a record wiring bound to another lookup", server_problems,
                    server[:lk_at] + "execution_tracker_->other_lookup(" +
                    server[lk_at + len("execution_tracker_->lookup_command_record("):])
        reg_at = server.find("device_routes_->register_routes(", at)
        reg_end = server.find(";", reg_at)
        # Move the whole setter statement (it ends at the first `});` after it) after register_routes.
        stmt_end = server.find("});", at) + 3
        moved = server[:at] + server[stmt_end:reg_end + 1] + " " + server[at:stmt_end] + server[reg_end + 1:]
        expect_fail("a record wiring moved after register_routes", server_problems, moved)
    owner_setter = "device_routes_->set_record_owner_admits_fn(record_owner_admits_fn);"
    if owner_setter not in server:
        errs.append("self-test: the owner-admits wiring is not in server.cpp")
    else:
        expect_fail("a removed owner-admits wiring", server_problems,
                    server.replace(owner_setter, "(void)0;", 1))
        expect_fail("an owner-admits wiring bound to another closure", server_problems,
                    server.replace(owner_setter,
                                   "device_routes_->set_record_owner_admits_fn(other_fn);", 1))
        o_at = server.find(owner_setter)
        o_reg = server.find("device_routes_->register_routes(", o_at)
        o_reg_end = server.find(";", o_reg)
        expect_fail("an owner-admits wiring moved after register_routes", server_problems,
                    server[:o_at] + server[o_at + len(owner_setter):o_reg_end + 1] + " " + owner_setter +
                    server[o_reg_end + 1:])
    metrics_setter = "device_routes_->set_metrics(&metrics_)"
    if metrics_setter not in server:
        errs.append("self-test: the dashboard metrics wiring is not in server.cpp")
    else:
        expect_fail("a removed dashboard metrics wiring", server_problems,
                    server.replace(metrics_setter, "(void)0", 1))
        m_at = server.find(metrics_setter)
        m_reg = server.find("device_routes_->register_routes(", m_at)
        m_reg_end = server.find(";", m_reg)
        m_end = server.find(";", m_at) + 1
        expect_fail("a dashboard metrics wiring moved after register_routes", server_problems,
                    server[:m_at] + server[m_end:m_reg_end + 1] + " " + server[m_at:m_end] +
                    server[m_reg_end + 1:])
    return errs


def main() -> int:
    server = SERVER.read_text(encoding="utf-8")
    rest = REST.read_text(encoding="utf-8")
    mcp = MCP.read_text(encoding="utf-8")
    device = DEVICE.read_text(encoding="utf-8")
    prov = PROV.read_text(encoding="utf-8")
    errs = (self_test(server, rest, mcp, device, prov) + server_problems(server) + rest_problems(rest) +
            mcp_problems(mcp) + device_problems(device) + helper_problems(prov))
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errs:
        print("live service ceiling wiring lexical gate: OK")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
