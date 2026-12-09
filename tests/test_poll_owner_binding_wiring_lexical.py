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
     `EchoTreeRoutes::poll_binds_`, with `RequireOwner{std::move(admits)}` (never `NoOwnerCheck`),
     where `admits` is built from the injected closure only when it is wired (an unwired closure is an
     EMPTY `RequireOwner::fn`, which the helper refuses: the unwired-lookup, unwired-closure and
     malformed-id refusals live in the helper, pinned in test_live_service_ceiling_wiring_lexical.py);
     a poll tick's first lookup degrade is counted once under the surface `echo_tree` and the tick's
     later lookups are skipped (`if (tick.lookup_degraded) return false;` BEFORE the helper call).
  3. Every `poll_command(` call passes a `<name>_bound` verdict as its last argument, declared
     BEFORE it as `const bool <name>_bound = poll_binds_(*session, <id>, "<action>", tick)` with the
     SAME command id, the ids of one route sharing one `PollTickState tick;` (3, 2 and 2 ids); the (id, action) pairs are exactly the seven the cards dispatch: the five echo/sql
     ids (pcmd tcmd hcmd dcmd acmd), `scmd` echo/status and `ccmd` echo/compatibility. The file's
     `dispatch_fn_("echo", "<action>"` literals are pinned too, so the poll pairs cannot drift from
     the dispatch pairs. `poll_command` returns before `responses_fn(` when not bound.
  4. Each run arm that dispatches a result-bearing query (`/process-tree/run`, `/process-tree/device-net`
     first call, `/capture-sources/load` first call) calls `is_service_scoped_session(` BEFORE its first
     `dispatch_fn_("echo"` call; `/process-tree/detail` refuses a service-scoped session before
     `cache_render_detail(` and keeps the username comparison. (The capture-sources PUSH arm
     dispatches a write whose result is never polled, so it is not a run arm of this kind; it
     refuses a service-scoped session by owner ruling, after its Read and Execute checks and before
     its first dispatch, which is pinned here too.)
  5. echo_tree_routes.cpp names neither `execution_owner_key` nor the headers that define it.
  6. The only direct call of the response reader in echo_tree_routes.cpp is the ONE `responses_fn(`
     inside `poll_command` (behind the bound check); no route calls `responses_fn_(` itself (every
     poll hands `responses_fn_` to `poll_command` as an argument). A second direct call would read
     stored rows with no record bind.
  7. server.cpp derives the operator-facing dispatch caller with `derive_dispatch_caller(` (the
     session-bound one that stamps the owner), never `derive_dispatch_caller_for_username(` (the
     headless analogue, which stamps no owner): in the `/api/command` seam
     (`.derive_dispatch_caller_fn`, exactly the one-line `derive_dispatch_caller(sess)` lambda) and in
     the whole `EchoTreeRoutes::register_routes(` argument list (its `caller_fn`).

HARDWARE ACTIONS (server/core/src/hardware_routes.{hpp,cpp} + server.cpp), the
`/fragments/hardware/ci/result` poll:
  H1. server.cpp hands the hardware routes the SAME three objects the Echo polls get, by name and
      once each, inside the `HardwareRoutes::Deps{...}` block: `.command_record_fn =
      poll_command_record_fn`, `.record_owner_admits_fn = record_owner_admits_fn`, `.poll_record_degrade_fn
      = yuzu::server::live::make_poll_record_degrade_fn(&metrics_)`. No second owner closure and no
      second `execution_owner_key(` in the hardware wiring.
  H2. hardware_routes.cpp calls `decide_poll_record_bind(` exactly once, inside
      `HardwareRoutes::poll_binds_`, with `RequireOwner{std::move(admits)}` (an unwired closure is an
      empty predicate the helper refuses), the id-derived `plugin` and NO fixed action
      (`std::nullopt`: the operator chose it); a degrade is counted only when the verdict names one, under the surface `hardware_ci`;
      the body names no `execution_owner_key`.
  H3. The ci/result route reads stored rows (`responses_fn(command_id, tier, id)`) only behind
      `bound ?`, where `bound` is set from `poll_binds_(*poll_session, command_id, plugin)` BEFORE the
      read, and the route calls `responses_fn(` exactly once (counted INSIDE the ci/result route body;
      the one other call in the file is the deliberate, unbound `__sync__-` poll in the sibling route
      `/fragments/hardware/ci`, which has no `poll_binds_(`: a fixed system command, out of scope by
      design ruling 5). The poll's second authentication runs on a throwaway response, never the
      real one (a session that expires between the gates and the poll must not write a 401 onto it).
  H4. HardwareRoutes has no dispatch arm for the Actions lens (it would need a service-scoped run
      refusal): the only dispatch callback in hardware_routes.cpp is `sync_dispatch_fn`, the fixed
      `__sync__` command. A new `dispatch_fn`-style seam must be reviewed against Decision A.

DEX PERF / PROCPERF (server/core/src/dex_routes.{hpp,cpp} + server.cpp), the
`/fragments/dex/device/{perf,procperf}/result` polls and their two run arms:
  D1. server.cpp hands DexRoutes the SAME three objects the Echo and hardware polls get, by name and
      once each: `dex_routes_->set_command_record_fn(poll_command_record_fn)`,
      `set_record_owner_admits_fn(record_owner_admits_fn)`,
      `set_poll_record_degrade_fn(yuzu::server::live::make_poll_record_degrade_fn(&metrics_))`.
  D2. dex_routes.cpp calls `decide_poll_record_bind(` exactly once, inside `DexRoutes::poll_binds_`,
      with `RequireOwner{std::move(admits)}` (an unwired closure is an empty predicate the helper
      refuses), plugin "echo" and action "sql"; a degrade is counted only when the verdict names one,
      under the surface `dex_perf`; the body names no `execution_owner_key`.
  D3. Each result route refuses a malformed id (`command_id_chars_ok(`) BEFORE `poll_binds_(` and reads
      stored rows (`responses_fn_(`, once per route, twice in the file) only behind
      `bound ?`, where `bound` starts false and is set from `poll_binds_(*poll_session, command_id)`
      with the poll's own authentication on a throwaway `httplib::Response unused` (as the hardware
      poll: an expired session renders pending, never a 401).
  D4. Each run arm refuses a service-scoped session (`!session->token_scope_service.empty()`, audit row
      `service_scoped_refused`, the `kServiceScopedRunRefusal` note) BEFORE its only `dispatch_fn_(`
      call; the file has exactly those two dispatch calls, both echo/sql.
  D5. The DEX route TU names no owner type and includes neither the tracker nor the scope rules.

The self-test mutates the real sources in memory and requires each mutation to be reported. A
pattern that stops matching fails loudly.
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
HW_CPP = "server/core/src/hardware_routes.cpp"
HW_HPP = "server/core/src/hardware_routes.hpp"
DEX_CPP = "server/core/src/dex_routes.cpp"
DEX_HPP = "server/core/src/dex_routes.hpp"
FILES = (SERVER, ECHO_CPP, ECHO_HPP, HW_CPP, HW_HPP, DEX_CPP, DEX_HPP)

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
    sets = re.findall(r"echo_tree_routes_->set_command_record_fn\(([^;]*)\);", srv)
    if sets != ["poll_command_record_fn"]:
        errs.append(f"{SERVER}: EchoTreeRoutes must be handed the shared `poll_command_record_fn` by name, "
                    f"once (found {sets})")
    rec_decl = re.findall(r"const yuzu::server::CommandRecordLookupFn poll_command_record_fn =", srv)
    rec_set = re.search(r"const yuzu::server::CommandRecordLookupFn poll_command_record_fn =.*?"
                        r"lookup_command_record\(command_id, degrade_reason\); \};", srv)
    if len(rec_decl) != 1 or not rec_set:
        errs.append(f"{SERVER}: the ONE record lookup must be the named local `poll_command_record_fn` "
                    f"calling execution_tracker_->lookup_command_record with the degrade reason")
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
        i_tick = pb.find("if (tick.lookup_degraded) return false;")
        i_dec = pb.find("decide_poll_record_bind(")
        if not (0 <= i_tick < i_dec):
            errs.append(f"{ECHO_CPP}: poll_binds_ must skip the rest of a tick after its first lookup "
                        f"degrade, BEFORE decide_poll_record_bind")
        if not re.search(r"if \(record_owner_admits_fn_\) admits = \[this, &session\]\(const CommandRecord& "
                         r"rec\) \{ return record_owner_admits_fn_\(session, rec\); \};", pb):
            errs.append(f"{ECHO_CPP}: poll_binds_ must build the owner predicate from the injected closure "
                        f"bound to the session, only when the closure is wired")
        if "RequireOwner{std::move(admits)}" not in pb or "NoOwnerCheck" in pb:
            errs.append(f"{ECHO_CPP}: poll_binds_ must decide with RequireOwner{{std::move(admits)}}, "
                        f"never NoOwnerCheck")
        if '"echo", action' not in pb:
            errs.append(f'{ECHO_CPP}: poll_binds_ must bind plugin "echo" and the caller\'s action')
        if not re.search(r'if \(!verdict\.degrade_reason\.empty\(\)\) \{ tick\.lookup_degraded = true; '
                         r'if \(poll_record_degrade_fn_\) poll_record_degrade_fn_\("echo_tree", '
                         r'verdict\.degrade_reason\); \}', pb):
            errs.append(f"{ECHO_CPP}: poll_binds_ must count ONLY a verdict degrade, once per tick, on "
                        f"surface echo_tree")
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
             for mm in re.finditer(r'const bool (\w+)_bound = poll_binds_\(\*session, (\w+), "(\w+)", tick\);',
                                   cpp)]
    ticks = [mm.start() for mm in re.finditer(r"\bPollTickState tick;", cpp)]
    per_tick = [sum(1 for d in decls if lo < d[0] < hi)
                for lo, hi in zip(ticks, ticks[1:] + [len(cpp)])]
    if per_tick != [3, 2, 2] or len(re.findall(r"\bpoll_binds_\(\*session", cpp)) != len(decls):
        errs.append(f"{ECHO_CPP}: each poll route must declare ONE `PollTickState tick;` before its ids "
                    f"(3, 2 and 2 poll_binds_ calls, all passing `tick`); found {per_tick}")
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
    push_b = route_body(cpp, "/fragments/echo/capture-sources/push")
    if push_b is None:
        errs.append(f"{ECHO_CPP}: route /fragments/echo/capture-sources/push not found")
    else:
        i_read = push_b.find('scoped_perm_fn_(req, res, "Infrastructure", "Read"')
        i_exec = push_b.find("can_execute(req, device)")
        i_ref = push_b.find("is_service_scoped_session(")
        i_dis = push_b.find('dispatch_fn_("echo"')
        if not (0 <= i_read < i_exec < i_ref < i_dis):
            errs.append(f"{ECHO_CPP}: /capture-sources/push must call is_service_scoped_session( AFTER "
                        f"its Read and Execute checks and BEFORE its first "
                        f'dispatch_fn_("echo" call')
        if "kServiceScopedPushRefusal" not in push_b[i_ref:i_dis if i_dis > 0 else None]:
            errs.append(f"{ECHO_CPP}: /capture-sources/push must answer the service-scoped refusal note")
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

    # 6. the one direct reader call in the Echo routes.
    if len(re.findall(r"\bresponses_fn\(", cpp)) != 1:
        errs.append(f"{ECHO_CPP}: `responses_fn(` must be called exactly once (inside poll_command)")
    if len(re.findall(r"\bresponses_fn_\(", cpp)) != 0:
        errs.append(f"{ECHO_CPP}: no route may call `responses_fn_(` directly; hand it to poll_command")
    if pcb is not None and len(re.findall(r"\bresponses_fn\(", pcb)) != 1:
        errs.append(f"{ECHO_CPP}: the one `responses_fn(` call must sit inside poll_command")

    # 7. the operator-facing dispatch callers stamp the owner.
    errs.extend(caller_problems(srv))
    errs.extend(hardware_problems(files, srv))
    errs.extend(dex_problems(files, srv))
    return errs


def caller_problems(srv: str) -> list[str]:
    errs: list[str] = []
    cmds = re.findall(r"\.derive_dispatch_caller_fn = (\[this\]\(const auth::Session& sess\) -> "
                      r"yuzu::server::DispatchCaller \{ return derive_dispatch_caller\(sess\); \}),", srv)
    if len(re.findall(r"\.derive_dispatch_caller_fn =", srv)) != 1 or len(cmds) != 1:
        errs.append(f"{SERVER}: `.derive_dispatch_caller_fn` must be set exactly once, to the one-line "
                    f"`[this](const auth::Session& sess) -> DispatchCaller {{ return "
                    f"derive_dispatch_caller(sess); }}` (never derive_dispatch_caller_for_username: it "
                    f"stamps no owner)")
    i = srv.find("echo_tree_routes_->register_routes(")
    block = None
    if i >= 0:
        o = srv.find("(", i)
        e = balanced(srv, o, "(", ")")
        block = srv[o:e + 1] if e > 0 else None
    if block is None:
        errs.append(f"{SERVER}: the echo_tree_routes_->register_routes( call was not found")
    else:
        if "derive_dispatch_caller_for_username(" in block:
            errs.append(f"{SERVER}: EchoTreeRoutes' caller_fn must use derive_dispatch_caller(*s), never "
                        f"derive_dispatch_caller_for_username( (it stamps no owner)")
        if not re.search(r"if \(auto s = require_auth\(req, throwaway\)\) return derive_dispatch_caller\(\*s\);",
                         block):
            errs.append(f"{SERVER}: EchoTreeRoutes' caller_fn must be `if (auto s = require_auth(req, "
                        f"throwaway)) return derive_dispatch_caller(*s);`")
    return errs


def hardware_problems(files: dict[str, str], srv: str) -> list[str]:
    errs: list[str] = []
    hcpp = text(files[HW_CPP])
    hhpp = text(files[HW_HPP])

    # H1. server.cpp: the same three objects, by name, once each, inside the Deps block.
    i = srv.find("HardwareRoutes::Deps{")
    block = None
    if i >= 0:
        o = srv.find("{", i)
        e = balanced(srv, o)
        block = srv[o:e + 1] if e > 0 else None
    if block is None:
        errs.append(f"{SERVER}: the HardwareRoutes::Deps{{...}} block was not found")
    else:
        for member, value in ((".command_record_fn", "poll_command_record_fn"),
                              (".record_owner_admits_fn", "record_owner_admits_fn"),
                              (".poll_record_degrade_fn", "yuzu::server::live::make_poll_record_degrade_fn(&metrics_)")):
            got = re.findall(re.escape(member) + r" = ([^,]*(?:\([^)]*\))?),", block)
            if [g.strip() for g in got] != [value]:
                errs.append(f"{SERVER}: HardwareRoutes::Deps must set `{member} = {value}` exactly once "
                            f"(found {got})")
        if "execution_owner_key" in block:
            errs.append(f"{SERVER}: the HardwareRoutes::Deps block must not build its own owner closure")

    # H2. the one decision site.
    if len(re.findall(r"\bdecide_poll_record_bind\(", hcpp)) != 1:
        errs.append(f"{HW_CPP}: decide_poll_record_bind( must be called exactly once")
    pb = body_after(hcpp, r"bool HardwareRoutes::poll_binds_\([^)]*\) const \{")
    if pb is None:
        errs.append(f"{HW_CPP}: HardwareRoutes::poll_binds_ not found")
    else:
        if not re.search(r"if \(deps_\.record_owner_admits_fn\) admits = \[this, &session\]\(const CommandRecord& "
                         r"rec\) \{ return deps_\.record_owner_admits_fn\(session, rec\); \};", pb):
            errs.append(f"{HW_CPP}: poll_binds_ must build the owner predicate from the injected closure "
                        f"bound to the session, only when the closure is wired")
        if "RequireOwner{std::move(admits)}" not in pb or "NoOwnerCheck" in pb:
            errs.append(f"{HW_CPP}: poll_binds_ must decide with RequireOwner{{std::move(admits)}}, "
                        f"never NoOwnerCheck")
        if "deps_.command_record_fn, command_id, plugin, std::nullopt" not in pb:
            errs.append(f"{HW_CPP}: poll_binds_ must bind the id-derived plugin and NO fixed action")
        if not re.search(r'if \(!verdict\.degrade_reason\.empty\(\) && deps_\.poll_record_degrade_fn\) '
                         r'deps_\.poll_record_degrade_fn\("hardware_ci", verdict\.degrade_reason\);', pb):
            errs.append(f"{HW_CPP}: poll_binds_ must count ONLY a verdict degrade, on surface hardware_ci")
        if "return verdict.bound;" not in pb:
            errs.append(f"{HW_CPP}: poll_binds_ must return verdict.bound")
        if "execution_owner_key" in pb:
            errs.append(f"{HW_CPP}: poll_binds_ must not derive an owner key (the closure is injected)")

    # H3. the poll reads rows only behind the verdict; the sync poll is not bound.
    rb = route_body(hcpp, "/fragments/hardware/ci/result")
    if rb is None:
        errs.append(f"{HW_CPP}: route /fragments/hardware/ci/result not found")
    else:
        if len(re.findall(r"\bresponses_fn\(", rb)) != 1:
            errs.append(f"{HW_CPP}: the ci/result route must call responses_fn( exactly once")
        i_bind = rb.find("bound = poll_binds_(*poll_session, command_id, plugin);")
        i_read = rb.find("bound ? deps_.responses_fn(command_id, tier, id)")
        if not (0 <= i_bind < i_read):
            errs.append(f"{HW_CPP}: the ci/result route must set `bound` from poll_binds_(*poll_session, "
                        f"command_id, plugin) BEFORE its only stored read, which must sit behind `bound ?`")
        if "bool bound = false;" not in rb:
            errs.append(f"{HW_CPP}: the ci/result route's verdict must start false (fail closed)")
        if "deps_.auth_fn(req, res)" in rb or "httplib::Response unused; if (const auto poll_session = " \
                "deps_.auth_fn(req, unused))" not in rb:
            errs.append(f"{HW_CPP}: the ci/result poll's own authentication must run on a throwaway "
                        f"`httplib::Response unused`, never the real response")
    sb = route_body(hcpp, "/fragments/hardware/ci")
    if sb is None:
        errs.append(f"{HW_CPP}: route /fragments/hardware/ci (the __sync__ poll) not found")
    elif "poll_binds_(" in sb or "command_record_fn" in sb:
        errs.append(f"{HW_CPP}: the __sync__- poll must stay unbound (design ruling 5)")

    # H4. no Actions dispatch arm in this class.
    disp = sorted(set(re.findall(r"deps_\.(\w*dispatch\w*)\(", hcpp)))
    if disp != ["sync_dispatch_fn"]:
        errs.append(f"{HW_CPP}: the only dispatch seam may be sync_dispatch_fn (found {disp}); a new run "
                    f"arm needs the Decision A service-scoped refusal")
    for member in ("CommandRecordLookupFn command_record_fn;", "SessionRecordOwnerAdmitsFn record_owner_admits_fn;",
                   "live::PollRecordDegradeFn poll_record_degrade_fn;"):
        if member not in hhpp:
            errs.append(f"{HW_HPP}: Deps member `{member}` is missing")
    return errs


def dex_problems(files: dict[str, str], srv: str) -> list[str]:
    errs: list[str] = []
    dcpp = text(files[DEX_CPP])
    dhpp = text(files[DEX_HPP])

    # D1. server.cpp: the same three objects, by name, once each.
    for setter, value in (("set_command_record_fn", "poll_command_record_fn"),
                          ("set_record_owner_admits_fn", "record_owner_admits_fn"),
                          ("set_poll_record_degrade_fn",
                           "yuzu::server::live::make_poll_record_degrade_fn(&metrics_)")):
        got = [g.strip() for g in re.findall(r"dex_routes_->" + setter + r"\(([^;]*)\);", srv)]
        if got != [value]:
            errs.append(f"{SERVER}: DexRoutes must be handed `{setter}({value})` exactly once (found {got})")

    # D2. the one decision site.
    if len(re.findall(r"\bdecide_poll_record_bind\(", dcpp)) != 1:
        errs.append(f"{DEX_CPP}: decide_poll_record_bind( must be called exactly once")
    pb = body_after(dcpp, r"bool DexRoutes::poll_binds_\([^)]*\) const \{")
    if pb is None:
        errs.append(f"{DEX_CPP}: DexRoutes::poll_binds_ not found")
    else:
        if not re.search(r"if \(record_owner_admits_fn_\) admits = \[this, &session\]\(const CommandRecord& "
                         r"rec\) \{ return record_owner_admits_fn_\(session, rec\); \};", pb):
            errs.append(f"{DEX_CPP}: poll_binds_ must build the owner predicate from the injected closure "
                        f"bound to the session, only when the closure is wired")
        if "RequireOwner{std::move(admits)}" not in pb or "NoOwnerCheck" in pb:
            errs.append(f"{DEX_CPP}: poll_binds_ must decide with RequireOwner{{std::move(admits)}}, "
                        f"never NoOwnerCheck")
        if 'command_record_fn_, command_id, "echo", "sql"' not in pb:
            errs.append(f'{DEX_CPP}: poll_binds_ must bind plugin "echo" and action "sql" on the lookup')
        if not re.search(r'if \(!verdict\.degrade_reason\.empty\(\) && poll_record_degrade_fn_\) '
                         r'poll_record_degrade_fn_\("dex_perf", verdict\.degrade_reason\);', pb):
            errs.append(f"{DEX_CPP}: poll_binds_ must count ONLY a verdict degrade, on surface dex_perf")
        if "return verdict.bound;" not in pb:
            errs.append(f"{DEX_CPP}: poll_binds_ must return verdict.bound")
        if "execution_owner_key" in pb:
            errs.append(f"{DEX_CPP}: poll_binds_ must not derive an owner key (the closure is injected)")

    # D3. the result polls read rows only behind the verdict, after the id check.
    for route in ("/fragments/dex/device/perf/result", "/fragments/dex/device/procperf/result"):
        rb = route_body(dcpp, route)
        if rb is None:
            errs.append(f"{DEX_CPP}: route {route} not found")
            continue
        if len(re.findall(r"\bresponses_fn_\(", rb)) != 1:
            errs.append(f"{DEX_CPP}: {route} must call responses_fn_( exactly once")
        i_chars = rb.find("command_id_chars_ok(command_id)")
        i_bind = rb.find("bool bound = false;")
        i_auth = rb.find("httplib::Response unused; if (const auto poll_session = auth_fn_(req, unused)) "
                         "bound = poll_binds_(*poll_session, command_id);")
        i_read = rb.find("bound ? responses_fn_(command_id, id) : std::vector<DexAgentResponse>{}")
        if not (0 <= i_chars < i_bind < i_auth < i_read):
            errs.append(f"{DEX_CPP}: {route} must check command_id_chars_ok(command_id), then start "
                        f"`bool bound = false;`, set it from poll_binds_(*poll_session, command_id) on a "
                        f"throwaway `httplib::Response unused` (never the real response), and read stored "
                        f"rows only as `bound ? responses_fn_(command_id, id) : "
                        f"std::vector<DexAgentResponse>{{}}`")
    if len(re.findall(r"\bresponses_fn_\(", dcpp)) != 2:
        errs.append(f"{DEX_CPP}: responses_fn_( must be called exactly twice (the two result polls); a "
                    f"new reader needs its own record bind")

    # D4. the service-scoped refusal before each run arm's dispatch.
    for route, verb in (("/fragments/dex/device/perf", "dex.device.perf.query"),
                        ("/fragments/dex/device/procperf", "dex.device.procperf.query")):
        b = route_body(dcpp, route)
        if b is None:
            errs.append(f"{DEX_CPP}: route {route} not found")
            continue
        i_ref = b.find("if (!session->token_scope_service.empty()) {")
        i_dis = b.find('dispatch_fn_(*session, "echo", "sql"')
        refusal = b[i_ref:i_dis] if 0 <= i_ref < i_dis else ""
        if not refusal:
            errs.append(f"{DEX_CPP}: {route} must refuse a service-scoped session "
                        f"(`!session->token_scope_service.empty()`) BEFORE its dispatch_fn_ call")
        else:
            if "kServiceScopedRunRefusal" not in refusal or "return;" not in refusal:
                errs.append(f"{DEX_CPP}: {route}'s service-scoped refusal must answer the refusal note and return")
            if f'"{verb}", "failure", "Agent", id, "service_scoped_refused"' not in refusal:
                errs.append(f"{DEX_CPP}: {route}'s service-scoped refusal must write the "
                            f"`{verb}` failure audit row with detail service_scoped_refused")
    if len(re.findall(r"\bdispatch_fn_\(", dcpp)) != 2:
        errs.append(f"{DEX_CPP}: dispatch_fn_( must be called exactly twice (perf and procperf run arms); "
                    f"a new dispatch arm needs the Decision A service-scoped refusal")

    # D5. the route TU names no owner type.
    for rel, t in ((DEX_CPP, lexh.code_only(files[DEX_CPP])), (DEX_HPP, lexh.code_only(files[DEX_HPP]))):
        for banned in ("execution_owner_key", "execution_tracker.hpp", "execution_scope_rules.hpp"):
            if banned in t:
                errs.append(f"{rel}: must not name `{banned}` (the owner closure is injected)")
        for inc in re.findall(r'#include\s+"([^"]+)"', lexh.live_text(files[rel])):
            if inc in ("execution_tracker.hpp", "execution_scope_rules.hpp"):
                errs.append(f"{rel}: must not include {inc} (the owner closure is injected)")
    for member in ("CommandRecordLookupFn command_record_fn_;", "SessionRecordOwnerAdmitsFn record_owner_admits_fn_;",
                   "live::PollRecordDegradeFn poll_record_degrade_fn_;"):
        if member not in dhpp:
            errs.append(f"{DEX_HPP}: member `{member}` is missing")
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
    expect_fail("the record lookup no longer the tracker read", SERVER,
                "return execution_tracker_->lookup_command_record(command_id, degrade_reason);\n        };",
                "return std::nullopt;\n        };")
    expect_fail("the degrade fn not wired", SERVER,
                "echo_tree_routes_->set_poll_record_degrade_fn(", "echo_tree_routes_->unused_degrade_fn(")
    # the decision site
    expect_fail("the unwired-closure guard removed", ECHO_CPP,
                "if (record_owner_admits_fn_)\n        admits = ", "admits = ")
    expect_fail("the tick short-circuit removed", ECHO_CPP,
                "if (tick.lookup_degraded)\n        return false;", "")
    expect_fail("the owner closure dropped from the decision", ECHO_CPP,
                "return record_owner_admits_fn_(session, rec);", "return true;")
    expect_fail("the owner policy weakened to NoOwnerCheck", ECHO_CPP,
                "RequireOwner{std::move(admits)}", "NoOwnerCheck{}")
    expect_fail("the plugin not bound", ECHO_CPP, 'command_record_fn_, command_id, "echo", action,',
                'command_record_fn_, command_id, "device", action,')
    expect_fail("a miss counted as a degrade", ECHO_CPP,
                "if (!verdict.degrade_reason.empty()) {\n        tick.lookup_degraded = true;",
                "if (true) {\n        tick.lookup_degraded = true;")
    expect_fail("a degrade that does not stop the tick", ECHO_CPP,
                "tick.lookup_degraded = true;", "")
    expect_fail("a poll route without its own tick", ECHO_CPP, "        PollTickState tick;\n", "")
    expect_fail("the decision bypassed", ECHO_CPP, "return verdict.bound;", "return true;")
    # the polls
    expect_fail("poll_command reads when not bound", ECHO_CPP, "if (!bound || !responses_fn)",
                "if (!responses_fn)")
    expect_fail("a poll with the wrong action", ECHO_CPP, 'poll_binds_(*session, scmd, "status", tick)',
                'poll_binds_(*session, scmd, "sql", tick)')
    expect_fail("a poll bound to another id", ECHO_CPP, "poll_command(responses_fn_, hcmd, device, kMaxEchoHoursOutputBytes, hrs_bound)",
                "poll_command(responses_fn_, hcmd, device, kMaxEchoHoursOutputBytes, tcp_bound)")
    expect_fail("a poll verdict hard-coded true", ECHO_CPP, "const bool dns_bound = poll_binds_(*session, dcmd, \"sql\", tick);",
                "const bool dns_bound = true;")
    expect_fail("a dispatch action changed", ECHO_CPP, 'dispatch_fn_("echo", "status"',
                'dispatch_fn_("echo", "sql"')
    # the run arms and the cached detail
    expect_fail("the /run refusal removed", ECHO_CPP,
                "        if (is_service_scoped_session(*run_session)) {\n            audit_service_scoped_refusal(audit_fn_, req, res, \"echo.process_tree.read\", device);\n            tree_note(res, kServiceScopedRunRefusal);\n            return;\n        }\n",
                "")
    expect_fail("the device-net refusal removed", ECHO_CPP,
                "            if (is_service_scoped_session(*session)) {\n                audit_service_scoped_refusal(audit_fn_, req, res, \"echo.dns.read\", device);\n                audit_service_scoped_refusal(audit_fn_, req, res, \"echo.arp.read\", device);\n                note(res, kServiceScopedRunRefusal);\n                return;\n            }\n            const EchoWindow win",
                "            const EchoWindow win")
    expect_fail("the capture-sources refusal removed", ECHO_CPP,
                "            if (is_service_scoped_session(*session)) {\n                audit_service_scoped_refusal(audit_fn_, req, res, \"echo.sources.read\", device);\n                note(res, kServiceScopedRunRefusal);\n                return;\n            }\n            const auto caller = caller_fn_(req);\n            const auto sout",
                "            const auto caller = caller_fn_(req);\n            const auto sout")
    expect_fail("the push refusal removed", ECHO_CPP,
                "            push_refusal(res, kServiceScopedPushRefusal, kServiceScopedPushRefusal);\n",
                "            (void)0;\n")
    expect_fail("the push refusal moved before the Read check", ECHO_CPP,
                '        if (!scoped_perm_fn_(req, res, "Infrastructure", "Read", device)) {\n            push_toast(res, "The push was refused by the permission check."',
                '        if (is_service_scoped_session(*session)) {\n            push_refusal(res, kServiceScopedPushRefusal, kServiceScopedPushRefusal);\n            return;\n        }\n        if (!scoped_perm_fn_(req, res, "Infrastructure", "Read", device)) {\n            push_toast(res, "The push was refused by the permission check."')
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
    # the one direct reader call, and the owner-stamping callers
    expect_fail("a second direct responses_fn( call in poll_command", ECHO_CPP,
                "const auto rows = responses_fn(command_id, device);",
                "const auto rows = responses_fn(command_id, device); (void)responses_fn(command_id, device);")
    expect_fail("a route calls responses_fn_( directly", ECHO_CPP, "if (!responses_fn_) {",
                'if (!responses_fn_ || responses_fn_("x", "y").empty()) {')
    expect_fail("the /api/command caller derived without the owner", SERVER,
                "return derive_dispatch_caller(sess);\n                    },\n                    .build_classified_command_fn",
                "return derive_dispatch_caller_for_username(sess.username);\n                    },\n                    .build_classified_command_fn")
    expect_fail("the Echo caller_fn derived without the owner", SERVER,
                "if (auto s = require_auth(req, throwaway))\n                    return derive_dispatch_caller(*s);\n                return yuzu::server::DispatchCaller{\n                    .exec_visible = yuzu::server::authz::deny_all()};\n            });\n        // #4027 fix round (CDX-P1-01/K4)",
                "if (auto s = require_auth(req, throwaway))\n                    return derive_dispatch_caller_for_username(s->username);\n                return yuzu::server::DispatchCaller{\n                    .exec_visible = yuzu::server::authz::deny_all()};\n            });\n        // #4027 fix round (CDX-P1-01/K4)")
    # hardware: server.cpp wiring
    expect_fail("hardware not handed the record lookup", SERVER,
                ".command_record_fn = poll_command_record_fn,", "")
    expect_fail("hardware handed an inline owner closure", SERVER,
                ".record_owner_admits_fn = record_owner_admits_fn,",
                ".record_owner_admits_fn = [](const auto&, const auto&) { return true; },")
    expect_fail("hardware not handed the degrade fn", SERVER,
                ".poll_record_degrade_fn =\n                                 yuzu::server::live::make_poll_record_degrade_fn(&metrics_),",
                "")
    # hardware: the decision site
    expect_fail("hardware unwired-closure guard removed", HW_CPP,
                "if (deps_.record_owner_admits_fn)\n        admits = ", "admits = ")
    expect_fail("hardware owner policy weakened to NoOwnerCheck", HW_CPP,
                "RequireOwner{std::move(admits)}", "NoOwnerCheck{}")
    expect_fail("hardware owner closure dropped from the decision", HW_CPP,
                "return deps_.record_owner_admits_fn(session, rec);", "return true;")
    expect_fail("hardware plugin not bound", HW_CPP,
                "deps_.command_record_fn, command_id, plugin, std::nullopt",
                "deps_.command_record_fn, command_id, \"hardware\", std::nullopt")
    expect_fail("hardware miss counted as a degrade", HW_CPP,
                "if (!verdict.degrade_reason.empty() && deps_.poll_record_degrade_fn)",
                "if (deps_.poll_record_degrade_fn)")
    expect_fail("hardware decision bypassed", HW_CPP, "return verdict.bound;", "return true;")
    expect_fail("hardware derives its own owner key", HW_CPP,
                "RecordOwnerAdmitsFn admits;\n    if (deps_.record_owner_admits_fn)",
                "auto leak = execution_owner_key(session);\n    RecordOwnerAdmitsFn admits;\n    if (deps_.record_owner_admits_fn)")
    # hardware: the poll
    expect_fail("hardware poll reads without the verdict", HW_CPP,
                "bound ? deps_.responses_fn(command_id, tier, id) : std::vector<DexAgentResponse>{}",
                "deps_.responses_fn(command_id, tier, id)")
    expect_fail("hardware poll authenticates onto the real response", HW_CPP,
                "deps_.auth_fn(req, unused)", "deps_.auth_fn(req, res)")
    expect_fail("hardware verdict starts true", HW_CPP, "bool bound = false;", "bool bound = true;")
    expect_fail("hardware verdict from the wrong id", HW_CPP,
                "bound = poll_binds_(*poll_session, command_id, plugin);",
                "bound = poll_binds_(*poll_session, id, plugin);")
    expect_fail("the __sync__ poll bound", HW_CPP, "for (const auto& r : deps_.responses_fn(command_id, tier, id)) {",
                "for (const auto& r : deps_.responses_fn(command_id, tier, id)) { (void)poll_binds_(*session, command_id, \"x\");")
    expect_fail("a new hardware dispatch arm", HW_CPP, "const auto r = deps_.sync_dispatch_fn(id, source);",
                "const auto r = deps_.sync_dispatch_fn(id, source); deps_.run_dispatch_fn(id);")
    # DEX: server.cpp wiring
    expect_fail("dex not handed the record lookup", SERVER,
                "dex_routes_->set_command_record_fn(poll_command_record_fn);", "")
    expect_fail("dex handed an inline owner closure", SERVER,
                "dex_routes_->set_record_owner_admits_fn(record_owner_admits_fn);",
                "dex_routes_->set_record_owner_admits_fn([](const auto&, const auto&) { return true; });")
    expect_fail("dex not handed the degrade fn", SERVER,
                "dex_routes_->set_poll_record_degrade_fn(", "dex_routes_->unused_degrade_fn(")
    # DEX: the decision site
    expect_fail("dex unwired-closure guard removed", DEX_CPP,
                "if (record_owner_admits_fn_)\n        admits = ", "admits = ")
    expect_fail("dex owner policy weakened to NoOwnerCheck", DEX_CPP,
                "RequireOwner{std::move(admits)}", "NoOwnerCheck{}")
    expect_fail("dex owner closure dropped from the decision", DEX_CPP,
                "return record_owner_admits_fn_(session, rec);", "return true;")
    expect_fail("dex action not bound", DEX_CPP, 'command_id, "echo", "sql",', 'command_id, "echo", "status",')
    expect_fail("dex miss counted as a degrade", DEX_CPP,
                "if (!verdict.degrade_reason.empty() && poll_record_degrade_fn_)",
                "if (poll_record_degrade_fn_)")
    expect_fail("dex degrade counted on the wrong surface", DEX_CPP,
                'poll_record_degrade_fn_("dex_perf"', 'poll_record_degrade_fn_("hardware_ci"')
    expect_fail("dex decision bypassed", DEX_CPP, "return verdict.bound;", "return true;")
    expect_fail("dex derives its own owner key", DEX_CPP,
                "RecordOwnerAdmitsFn admits;\n    if (record_owner_admits_fn_)",
                "auto leak = execution_owner_key(session);\n    RecordOwnerAdmitsFn admits;\n    if (record_owner_admits_fn_)")
    # DEX: the polls
    expect_fail("dex perf poll reads without the verdict", DEX_CPP,
                "const auto rows = bound ? responses_fn_(command_id, id) : std::vector<DexAgentResponse>{};",
                "const auto rows = responses_fn_(command_id, id);")
    expect_fail("dex procperf poll reads without the verdict", DEX_CPP,
                "const auto rows =\n                     bound ? responses_fn_(command_id, id) : std::vector<DexAgentResponse>{};",
                "const auto rows = responses_fn_(command_id, id);")
    expect_fail("dex poll id characters unchecked", DEX_CPP, "||\n            !command_id_chars_ok(command_id)", "")
    expect_fail("dex poll verdict from the wrong id", DEX_CPP,
                "bound = poll_binds_(*poll_session, command_id);",
                "bound = poll_binds_(*poll_session, id);")
    expect_fail("dex poll authenticates onto the real response", DEX_CPP,
                "auth_fn_(req, unused)", "auth_fn_(req, res)")
    expect_fail("dex poll verdict starts true", DEX_CPP, "bool bound = false;", "bool bound = true;")
    expect_fail("a third dex reader", DEX_CPP, "if (!responses_fn_) {",
                'if (!responses_fn_ || responses_fn_("x", "y").empty()) {')
    # DEX: the run arms
    expect_fail("dex perf run refusal removed", DEX_CPP,
                "        if (!session->token_scope_service.empty()) {\n            (void)detail::emit_behavioral_audit(audit_fn_, req, res, \"dex.device.perf.query\",\n                                                \"failure\", \"Agent\", id, \"service_scoped_refused\");\n            note(res, kServiceScopedRunRefusal);\n            return;\n        }\n",
                "")
    expect_fail("dex procperf run refusal removed", DEX_CPP,
                "                 if (!session->token_scope_service.empty()) {\n",
                "                 if (false) {\n")
    expect_fail("dex perf refusal audit row dropped", DEX_CPP,
                'audit_fn_, req, res, "dex.device.perf.query",\n                                                "failure", "Agent", id, "service_scoped_refused");',
                "audit_fn_, req, res, \"dex.device.perf.query\", \"failure\", \"Agent\", id, \"refused\");")
    expect_fail("a third dex dispatch arm", DEX_CPP, "if (!dispatch_fn_ || !responses_fn_) {",
                'if (!dispatch_fn_ || !responses_fn_ || dispatch_fn_(*auth_fn_(req, res), "echo", "sql", {}, "", {}).sent < 0) {', 1)
    # DEX: no owner type in the route
    expect_fail("dex route names the owner key", DEX_CPP, "bool DexRoutes::poll_binds_(",
                "static auto leak = execution_owner_key;\nbool DexRoutes::poll_binds_(")
    expect_fail("dex route includes the tracker", DEX_CPP, '#include "http_route_sink.hpp"',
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
