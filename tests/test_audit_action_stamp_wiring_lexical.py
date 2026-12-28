#!/usr/bin/env python3
"""Static lexical gate over the registry.write audit wiring: the agent's action stamp, the
server's four ingest hooks and the weak store they write to.

Neither half has a unit seam that reaches the production call sites. agent.cpp's command loop
(the CommandContextImpl built for a gRPC command, its output flush, its terminal frame) is not
constructible from a test; the helpers in command_frames.hpp are pinned by
test_agent_command_frames.cpp, but deleting the call to them, or the `.action = cmd.action()`
that feeds them, leaves every unit test green while no frame is ever stamped, so no
`registry.write` row is ever minted. On the server the four hooks sit beside the four places a
frame is stored; the Subscribe arms and the gateway terminal arm have no runtime ordering test
(docs/executions-history-ladder.md), and no unit test reads server.cpp. This gate is that
coverage; behaviour that a unit test can drive (the budget, the exact id shape) is pinned there.
Invariants:

  agent.cpp
    1. `command_frames.hpp` is included once.
    2. Exactly one `make_output_frame(command_id, action, std::move(combined))` (the output
       flush) and exactly one `make_final_frame(cmd.command_id(), cmd.action(), rc)` (the
       terminal frame).
    3. Exactly one `.action = cmd.action(),` (the CommandContextImpl initialiser that carries the
       dispatched action to the flush).

  agent_service_impl.cpp
    4. Exactly four `response_store_->store(` calls (a fifth output-storing site needs a hook, or
       a ruling that it owes none) and exactly five `audit_registry_frame(agent_id, resp, <plugin>)`
       calls, where `<plugin>` is `plugin` or `prov.plugin` and nothing else (#4990): one beside
       each store, and `return audit_registry_frame(agent_id, resp, prov.plugin);` in
       audit_registry_frame_past_gate, for a frame the response ingest gate dropped (its wiring at
       the two drop sites is pinned by tests/test_response_ingest_gate_wiring_lexical.py).
    4a. The plugin argument is the one the SERVER recorded at dispatch, never one parsed from the
       command id the agent echoes: `prov.plugin` is only legal when the nearest preceding `prov`
       declaration is `const ResponseProvenance prov = resolve_response_provenance(resp.command_id()`
       and a bare `plugin` only when the nearest preceding `plugin` declaration is
       `const std::string& plugin = prov.plugin;` and `plugin` is never assigned afterwards. That
       alias is declared exactly twice (the two RUNNING sites) and `prov` is resolved exactly five
       times (one per frame arm, the keepalive pair included, and one for the dropped frame).
    5. Each hook is a whole statement (never the body of an `if`/`else`) IMMEDIATELY followed by its
       failure signal and then by `notify_exec_tracker(resp.command_id(), agent_id, resp, prov);`:
       the audit row is written before the execution advances. Two Subscribe forms, which add the
       audit-failed trailer once per stream through `audit_failed_signalled`, and two gateway forms,
       `(void)audit_registry_frame(agent_id, resp, <plugin>);` (the hook logs and counts every
       failure itself and the gateway has no trailer, so it adds no second line).
    6. `audit_failed_signalled` is declared exactly once, BEFORE the Subscribe read loop: declared
       inside it, it would be re-armed per frame and the trailer would be added per failed frame.
    7. The hook body reads the store only through the statement
       `const auto store = registry_audit_store_.lock();`, once, and neither it nor
       process_gateway_response or process_gateway_synthetic_outcomes (the forwarder's entries) reads the raw
       `audit_store_` the other sites use and stop() unwires: that would be a use-after-free
       (#3279). String literals and `//` comments naming it do not count.
    8. The hook's `try {` opens before the pure verdict, so what the verdict raises is reported.
    9. The hook names an overflow key (`const std::string overflow = ...;`) and charges every row
       with it; without it agents past the budget's exact table share ONE allowance (a loss cliff
       at fleet scale). A live unit case pins the behaviour; this pin names the statements.
   10. The file calls `make_registry_audit_budget();` exactly once, the one place the production
       numbers meet (unit tests pin them).
   11. The hook runs inside the shutdown rundown gate (rundown_gate.hpp), which closes the pool
       half of the #3279 reach that the weak store does not: exactly one
       `const auto in_flight = registry_audit_gate_.try_enter();` followed by
       `if (!in_flight) return true;`, after the pure verdict and BEFORE the weak lock (the
       entry must die last, so the count falls after the strong reference is released); exactly
       one `registry_audit_gate_.closed()`, after the charge and before the only `store->log(`
       (what the closed branch then does is pinned by the unit cases, not here); the owed count
       (`owed = frame.events.size();`) is taken before the entry, so a throw out of the entry or
       the store lock books every row the frame owes; the hook never closes or waits itself,
       through the gate or through the service; and the weak lock is the only
       `registry_audit_store_.lock(` in the file (a second reader would also need the gate).

  server.cpp
   12. `agent_service_.set_registry_audit_store(audit_store_);` appears exactly once and the setter
       is called nowhere else: deleting the line turns every row off silently, and clearing a weak
       pointer that a forwarder may be locking is a data race (the #3350 precedent).
   13. In stop(), `agent_service_.close_registry_audit();` then the whole statement `if (!agent_
       service_.wait_registry_audit_idle(kRegistryAuditRundownBound)) {` (the argument is the
       declared bound, not a literal) appear exactly once each, in that order, and both BEFORE the
       one `audit_store_.reset();`; the `std::_Exit(1);` is a top-level statement that ends the
       block the wait guards (on its timeout the process exits rather than go on; an `_Exit`
       nested in an `if (false)` does not count); and the bound is the declared
       `std::chrono::seconds(15)` that the documents quote. Reset the store or the pool while a
       forwarder is between two rows and the next row leases a pool that is going: the wait is
       what makes that impossible.

`//` comments are stripped and whitespace runs collapsed before matching, so line wrapping and
comment text cannot satisfy or break a check. The self-test applies in-memory mutations (a
deleted stamp call, a deleted initialiser, a hook moved after the notification, a hook made
conditional, a plugin argument (or the `plugin` alias) derived from the agent-echoed command id, a
dropped failure signal, a flag that is never set or is re-armed per frame, a raw store read beside the weak lock or
in the forwarder entry, a verdict outside the try, a charge without the overflow key, a missing
factory call, a deleted or cleared weak-store wiring, the rundown gate's entry deleted or moved
after the lock, its per-row check deleted or moved before the charge, the owed count moved after
the entry, a second weak lock, the hook closing or waiting through the gate or the service, the
close or the wait deleted, swapped or moved after the reset, the wait's result ignored, its
force-exit removed or made unconditional, the bound changed) and requires problems() to be
non-empty on each; a mutation whose pattern no longer matches fails loudly rather than passing
vacuously. A second set of BENIGN edits (a comment or a string naming the raw store, a re-wrapped
call) must leave problems() empty.

Usage: python3 tests/test_audit_action_stamp_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "agents" / "core" / "src" / "agent.cpp"
SERVER = ROOT / "server" / "core" / "src" / "agent_service_impl.cpp"
MAIN = ROOT / "server" / "core" / "src" / "server.cpp"
TAG = "test_audit_action_stamp_wiring_lexical"
HINT = (
    " (this gate pins the registry.write audit wiring; if the command loop or the frame-storing"
    " sites were legitimately restructured, update tests/test_audit_action_stamp_wiring_lexical.py)"
)


def normalise(src):
    """Strip // comments, collapse whitespace, drop spaces inside parens so a clang-format wrap
    after `(` matches the one-line form (/* */ deliberately not stripped)."""
    t = re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))
    return re.sub(r" ?([()]) ?", r"\1", t)


AGENT_ONCE = (
    '#include "command_frames.hpp"',
    "yuzu::agent::make_output_frame(command_id, action, std::move(combined))",
    "yuzu::agent::make_final_frame(cmd.command_id(), cmd.action(), rc)",
    ".action = cmd.action(),",
)

HOOK_HEAD = "audit_registry_frame(agent_id, resp, "
# The only legal third arguments: the recorded plugin (or the alias that is pinned to it below).
HOOK_ARGS = ("plugin", "prov.plugin")
HOOK_CALL_RE = re.compile(r"audit_registry_frame\(agent_id, resp, (.*?)\)(?=&&|;)")
NOTIFY = "notify_exec_tracker(resp.command_id(), agent_id, resp, prov);"
# The two terminal-frame sites also tell the tracker whether the response row was stored, so a
# hook may be followed by either spelling of the call (the notification still follows the hook).
NOTIFY_FORMS = (NOTIFY, "notify_exec_tracker(resp.command_id(), agent_id, resp, prov, response_dropped);")
PLUGIN_ALIAS = "const std::string& plugin = prov.plugin;"
PROV_DECL = "const ResponseProvenance prov = resolve_response_provenance(resp.command_id()"
FLAG_DECL = "bool audit_failed_signalled = false;"
HOOK_SIG = "bool AgentServiceImpl::audit_registry_frame("
PAST_GATE_SIG = "bool AgentServiceImpl::audit_registry_frame_past_gate("
PAST_GATE_HOOK = "return audit_registry_frame(agent_id, resp, prov.plugin);"
FORWARDER_SIG = "void AgentServiceImpl::process_gateway_response("
# The forwarder's batch-end entry (governance F3): one permit for a batch's synthetic outcomes.
SYNTH_SIG = "void AgentServiceImpl::process_gateway_synthetic_outcomes("
WEAK_LOCK = "const auto store = registry_audit_store_.lock();"
ENTER = "const auto in_flight = registry_audit_gate_.try_enter();"
ENTER_GUARD = "if (!in_flight) return true;"
CLOSED_CHECK = "registry_audit_gate_.closed()"
STORE_LOG = "store->log("
CLOSE_CALL = "agent_service_.close_registry_audit();"
WAIT_COND = "if (!agent_service_.wait_registry_audit_idle(kRegistryAuditRundownBound)) {"
EXIT_CALL = "std::_Exit(1);"
STORE_RESET = "audit_store_.reset();"
BOUND_DECL = "static constexpr auto kRegistryAuditRundownBound = std::chrono::seconds(15);"
OWED = "owed = frame.events.size();"
VERDICT = "registry_audit_events_for_frame("
LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
OVERFLOW_KEY = "const std::string overflow = registry_audit_overflow_key(agent_id);"
CHARGE = "registry_audit_budget_->try_admit(agent_id, overflow)"
BUDGET_CTOR = "registry_audit_budget_ = make_registry_audit_budget();"
WIRING = "agent_service_.set_registry_audit_store(audit_store_);"
READ_LOOP = "while (stream->Read(&resp))"
# A hook is a whole statement: it follows a `;`, `{` or `}` (never `if (...)`, `else` or a label), so
# it cannot be made conditional without this gate noticing.
BOUNDARY = r"(?:^|[;{}] ?)"  # normalise() drops a space that sits before a `(`


def subscribe_form(arg, notify=NOTIFY):
    return normalise(
        f"if (!{HOOK_HEAD}{arg}) && !audit_failed_signalled) {{ signal_grpc_audit_failed(context);"
        f" audit_failed_signalled = true; }} {notify}"
    )


def gateway_form(arg, notify=NOTIFY):
    return normalise(f"(void){HOOK_HEAD}{arg}); {notify}")


def count_forms(t, make):
    return sum(
        len(re.findall(BOUNDARY + re.escape(make(a, n)), t)) for a in HOOK_ARGS for n in NOTIFY_FORMS
    )


def last_decl(before, type_re, name):
    """The text from the nearest preceding declaration of `name` up to its `;` (or None)."""
    found = list(re.finditer(rf"(?<![\w:.]){type_re}&? {name}\b", before))
    if not found:
        return None
    rest = before[found[-1].start() :]
    return rest[: rest.find(";") + 1] if ";" in rest else rest


def plugin_binding_problems(t):
    """Every hook's plugin argument traces to the server-recorded provenance."""
    bad = []
    alias = normalise(PLUGIN_ALIAS)
    for m in HOOK_CALL_RE.finditer(t):
        arg, before = m.group(1), t[: m.start()]
        if arg not in HOOK_ARGS:
            bad.append(f"third argument `{arg}`")
            continue
        if not (last_decl(before, r"const ResponseProvenance", "prov") or "").startswith(
            normalise(PROV_DECL)
        ):
            bad.append(f"`{arg}` at a hook whose nearest `prov` is not the resolver's")
        if arg == "plugin" and last_decl(before, r"(?:const )?(?:std::string|auto)", "plugin") != alias:
            bad.append("a bare `plugin` whose nearest declaration is not the `prov.plugin` alias")
    if t.count(alias) != 2 or t.count(normalise(PROV_DECL)) != 5:
        bad.append(
            f"expected two `{PLUGIN_ALIAS}` aliases and five `{PROV_DECL}` resolutions"
            f" (found {t.count(alias)} and {t.count(normalise(PROV_DECL))})"
        )
    if re.search(r"(?<![\w.>])plugin ?= ", t.replace(alias, "")):
        bad.append("`plugin` is assigned somewhere other than its alias declaration")
    return bad


def agent_problems(src):
    t = normalise(src)
    out = []
    for snippet in AGENT_ONCE:
        n = t.count(normalise(snippet))
        if n != 1:
            out.append(f"agent.cpp: expected exactly one `{snippet}` (found {n})")
    return out


def body_of(t, sig):
    """The normalised body of the function whose signature starts with `sig` (the braces in its
    string literals balance)."""
    at = t.find(normalise(sig))
    start = t.find("{", t.find(")", at)) if at >= 0 else -1
    depth = 0
    for i in range(start, len(t)) if start >= 0 else ():
        depth += (t[i] == "{") - (t[i] == "}")
        if depth == 0:
            return t[start : i + 1]
    return None


def raw_store_read(body):
    """A bare `audit_store_` outside string literals (`registry_audit_store_` does not count)."""
    return re.search(r"(?<![A-Za-z0-9_])audit_store_", LITERAL.sub('""', body))


def brace_block(t, start):
    """The normalised text of the first `{...}` block at or after `start` (braces balanced)."""
    open_at = t.find("{", start)
    depth = 0
    for i in range(open_at, len(t)) if open_at >= 0 else ():
        depth += (t[i] == "{") - (t[i] == "}")
        if depth == 0:
            return t[open_at : i + 1]
    return ""


def main_problems(src):
    t = normalise(src)
    out = []
    wired, calls = t.count(normalise(WIRING)), t.count("set_registry_audit_store(")
    if wired != 1 or calls != 1:
        out.append(
            f"server.cpp: expected exactly one `{WIRING}` and no other call of"
            f" set_registry_audit_store (found {wired} wiring line(s) and {calls} setter call(s)):"
            " without the wiring no row is written, and clearing a weak pointer that a forwarder"
            " thread may be locking is a data race"
        )
    close, wait, reset = normalise(CLOSE_CALL), normalise(WAIT_COND), normalise(STORE_RESET)
    n_close, n_wait, n_reset = t.count(close), t.count(wait), t.count(reset)
    c, w, r = t.find(close), t.find(wait), t.find(reset)
    block = brace_block(t, w) if w >= 0 else ""
    if (
        (n_close, n_wait, n_reset) != (1, 1, 1)
        or not 0 <= c < w < r
        or not re.search(r"(?:;|#endif) " + re.escape(EXIT_CALL) + r" \}$", block)
        or t.count(normalise(BOUND_DECL)) != 1
    ):
        out.append(
            f"server.cpp: stop() must call `{CLOSE_CALL}`, then wait with `{WAIT_COND}...` whose"
            f" block holds `{EXIT_CALL}`, each exactly once, all BEFORE the one `{STORE_RESET}`,"
            f" with the bound `{BOUND_DECL}` the documents quote (found {n_close} close, {n_wait}"
            f" wait and {n_reset} reset statement(s)): reset the store or the pool while a"
            " forwarder thread is between two rows and its next row leases a pool that is going"
        )
    return out


def server_problems(src):
    t = normalise(src)
    out = []
    body = body_of(t, HOOK_SIG)
    forwarder = body_of(t, FORWARDER_SIG)
    synth = body_of(t, SYNTH_SIG)
    if (
        body is None
        or forwarder is None
        or synth is None
        or raw_store_read(synth)
        or body.count(WEAK_LOCK) != 1
        or raw_store_read(body)
        or raw_store_read(forwarder)
    ):
        out.append(
            f"agent_service_impl.cpp: audit_registry_frame must read the store only through one"
            f" `{WEAK_LOCK}` and process_gateway_response / process_gateway_synthetic_outcomes not at all (never the raw `audit_store_`,"
            " which stop() unwires and frees while detached forwarder threads still run)"
        )
    if body is not None:
        enter = normalise(f"{ENTER} {ENTER_GUARD}")
        at_enter, at_verdict, at_lock = body.find(enter), body.find(VERDICT), body.find(WEAK_LOCK)
        at_charge, at_closed = body.find(normalise(CHARGE)), body.find(CLOSED_CHECK)
        at_log, at_owed = body.find(STORE_LOG), body.find(OWED)
        if (
            body.count(enter) != 1
            or not 0 <= at_verdict < at_owed < at_enter < at_lock
            or body.count(OWED) != 1
            or body.count(CLOSED_CHECK) != 1
            or body.count(STORE_LOG) != 1
            or not 0 <= at_charge < at_closed < at_log
            or any(
                call in body
                for call in (
                    "registry_audit_gate_.close()",
                    "close_registry_audit(",
                    "wait_idle(",
                    "wait_registry_audit_idle(",
                )
            )
            or t.count("registry_audit_store_.lock(") != 1
        ):
            out.append(
                f"agent_service_impl.cpp: audit_registry_frame must enter the rundown gate with"
                f" `{ENTER} {ENTER_GUARD}` once, after the verdict and `{OWED}` and BEFORE"
                f" `{WEAK_LOCK}` (it must die last), check `{CLOSED_CHECK}` once, after the charge"
                f" and before the only `{STORE_LOG}`, never close or wait itself (through the gate"
                f" or the service), and hold the only `registry_audit_store_.lock(` in the file:"
                f" otherwise a forwarder between two rows leases a pool that stop() is destroying"
            )
    if body is None or not 0 <= body.find("try {") < body.find(VERDICT):
        out.append(
            "agent_service_impl.cpp: the try in audit_registry_frame must open before the verdict"
        )
    if body is None or any(body.count(normalise(s)) != 1 for s in (OVERFLOW_KEY, CHARGE)):
        out.append(
            f"agent_service_impl.cpp: audit_registry_frame must compute `{OVERFLOW_KEY}` once and"
            f" charge every row with `{CHARGE}`"
        )
    if t.count(normalise(BUDGET_CTOR)) != 1:
        out.append(f"agent_service_impl.cpp: expected exactly one `{BUDGET_CTOR}` in the constructor")
    stores = t.count("response_store_->store(")
    if stores != 4:
        out.append(
            f"agent_service_impl.cpp: expected exactly 4 `response_store_->store(` sites, found {stores}"
            " (a new output-storing site needs an audit_registry_frame hook before its notify)"
        )
    hooks = t.count(normalise(HOOK_HEAD))
    if hooks != 5:
        out.append(
            f"agent_service_impl.cpp: expected exactly 5 `{HOOK_HEAD}<plugin>)` hook calls, found {hooks}"
        )
    past = t.find(normalise(PAST_GATE_SIG))
    past_end = t.find("AgentServiceImpl::AgentServiceImpl(", past) if past >= 0 else -1
    past_body = t[past:past_end] if past >= 0 and past_end >= 0 else ""
    if past_body.count(normalise(PAST_GATE_HOOK)) != 1 or past_body.count(normalise(PROV_DECL)) != 1:
        out.append(
            f"agent_service_impl.cpp: the fifth hook is `{PAST_GATE_HOOK}` in"
            " audit_registry_frame_past_gate (the frame the ingest gate dropped), after its own"
            f" `{PROV_DECL}`"
        )
    bad = plugin_binding_problems(t)
    if bad:
        out.append(
            "agent_service_impl.cpp: the plugin that gates the registry.write rows must be the one"
            " the SERVER recorded at dispatch (`prov.plugin`, or the alias declared as exactly"
            f" `{PLUGIN_ALIAS}`), never one parsed from the agent-echoed command id: "
            + "; ".join(bad)
        )
    subscribe = count_forms(t, subscribe_form)
    if subscribe != 2:
        out.append(
            f"agent_service_impl.cpp: expected exactly two Subscribe hooks of the form"
            f" `{subscribe_form('<plugin>')}` as whole statements (found {subscribe}): the row is"
            " written before the execution advances, and the trailer is added once per stream"
        )
    gateway = count_forms(t, gateway_form)
    if gateway != 2:
        out.append(
            f"agent_service_impl.cpp: expected exactly two gateway hooks of the form"
            f" `{gateway_form('<plugin>')}` as whole statements (found {gateway}): the row is"
            " written before the execution advances"
        )
    decls = t.count(FLAG_DECL)
    loops = t.count(normalise(READ_LOOP))
    if decls != 1 or loops != 1 or t.find(FLAG_DECL) > t.find(normalise(READ_LOOP)):
        out.append(
            f"agent_service_impl.cpp: `{FLAG_DECL}` must appear exactly once and BEFORE the single"
            f" `{READ_LOOP}` (found {decls} declaration(s) and {loops} loop(s)): declared inside the"
            " loop it would be re-armed per frame"
        )
    return out


# (file, pattern, replacement); each must make that file's problems() non-empty.
AGENT_MUTATIONS = [
    (
        r"yuzu::agent::make_output_frame\(command_id, action, std::move\(combined\)\)",
        "pb::CommandResponse{}",
    ),
    (
        r"yuzu::agent::make_final_frame\(cmd\.command_id\(\), cmd\.action\(\), rc\)",
        "pb::CommandResponse{}",
    ),
    (r"\.action = cmd\.action\(\),", ""),
    (r'#include "command_frames\.hpp"', ""),
]
SERVER_MUTATIONS = [
    # a Subscribe hook deleted
    (
        r"if \(!audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\) && !audit_failed_signalled\) \{\s*"
        r"signal_grpc_audit_failed\(context\);\s*audit_failed_signalled = true;\s*\}",
        "",
    ),
    # the Subscribe failure signal dropped
    (
        r"(if \(!audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\) && !audit_failed_signalled\) \{)\s*"
        r"signal_grpc_audit_failed\(context\);",
        r"\1 (void)0;",
    ),
    # the once-per-stream flag never set
    (
        r"(if \(!audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\) && !audit_failed_signalled\) \{\s*"
        r"signal_grpc_audit_failed\(context\);)\s*audit_failed_signalled = true;",
        r"\1",
    ),
    # the flag declared inside the loop: re-armed for every frame
    (
        r"bool audit_failed_signalled = false;\s*while \(stream->Read\(&resp\)\) \{",
        "while (stream->Read(&resp)) {\n        bool audit_failed_signalled = false;",
    ),
    # a Subscribe hook moved after the notification
    (
        r"(if \(!audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\) && !audit_failed_signalled\) \{[^}]*\})"
        r"(\s*(?://[^\n]*\n\s*)*)(notify_exec_tracker\(resp\.command_id\(\), agent_id, resp, prov(?:, response_dropped)?\);)",
        r"\3\2\1",
    ),
    # a gateway hook moved after the notification
    (
        r"(\(void\)audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\);)"
        r"(\s*(?://[^\n]*\n\s*)*)(notify_exec_tracker\(resp\.command_id\(\), agent_id, resp, prov(?:, response_dropped)?\);)",
        r"\3\2\1",
    ),
    # a gateway hook deleted
    (r"\(void\)audit_registry_frame\(agent_id, resp, (?:prov\.)?plugin\);", ""),
    # a gateway site logs the failure a second time
    (
        r"\(void\)audit_registry_frame\(agent_id, resp, plugin\);",
        'if (!audit_registry_frame(agent_id, resp, plugin)) spdlog::error("again");',
    ),
    # each of the four hooks made conditional (skipped for a path): the whole-statement pin
    (
        r"\(void\)audit_registry_frame\(agent_id, resp, plugin\);",
        "if (resp.status() == pb::CommandResponse::RUNNING) "
        "(void)audit_registry_frame(agent_id, resp, plugin);",
    ),
    (
        r"\(void\)audit_registry_frame\(agent_id, resp, prov\.plugin\);",
        "if (resp.exit_code() == 0) (void)audit_registry_frame(agent_id, resp, prov.plugin);",
    ),
    (
        r"if \(!audit_registry_frame\(agent_id, resp, plugin\) && !audit_failed_signalled\) \{",
        "if (resp.status() == pb::CommandResponse::RUNNING)\n"
        "            if (!audit_registry_frame(agent_id, resp, plugin) && !audit_failed_signalled) {",
    ),
    (
        r"(?<!\S)if \(!audit_registry_frame\(agent_id, resp, prov\.plugin\) && !audit_failed_signalled\) \{",
        "if (resp.exit_code() == 0)\n"
        "            if (!audit_registry_frame(agent_id, resp, prov.plugin) && !audit_failed_signalled) {",
    ),
    # a hook skipped on the keepalive-style early path: an early return ahead of it is not lexical,
    # but a hook placed inside a never-taken branch is
    (
        r"\(void\)audit_registry_frame\(agent_id, resp, prov\.plugin\);",
        "if (false) { (void)audit_registry_frame(agent_id, resp, prov.plugin); }",
    ),
    # THE PLUGIN ARGUMENT (#4990): each of the four hooks fed by something derived from the
    # agent-echoed command id instead of the server-recorded plugin
    (
        r"(\(void\)audit_registry_frame\(agent_id, resp, )plugin\)",
        r"\1extract_plugin(resp.command_id()))",
    ),
    (
        r"(\(void\)audit_registry_frame\(agent_id, resp, )prov\.plugin\)",
        r"\1extract_plugin(resp.command_id()))",
    ),
    (
        r"(if \(!audit_registry_frame\(agent_id, resp, )plugin\)",
        r"\1extract_plugin(resp.command_id()))",
    ),
    (
        r"(if \(!audit_registry_frame\(agent_id, resp, )prov\.plugin\)",
        r"\1extract_plugin(resp.command_id()))",
    ),
    # ... or by a local the gate has not pinned to the recorded plugin
    (r"(\(void\)audit_registry_frame\(agent_id, resp, )plugin\)", r"\1plugin_name)"),
    # the `plugin` alias itself re-derived from the command id (first, then second declaration)
    (
        r"const std::string& plugin = prov\.plugin;",
        "const std::string plugin = extract_plugin(resp.command_id());",
    ),
    (
        r"(?s)(const std::string& plugin = prov\.plugin;.*?)const std::string& plugin = prov\.plugin;",
        r"\1const std::string plugin = extract_plugin(resp.command_id());",
    ),
    # the alias repointed at another record, or shadowed after its declaration
    (r"const std::string& plugin = prov\.plugin;", "const std::string& plugin = resp.command_id();"),
    (
        r"(const std::string& plugin = prov\.plugin;)",
        r"\1\n        std::string plugin2 = plugin;\n        plugin = extract_plugin(resp.command_id());",
    ),
    # the provenance resolved from the agent-echoed id: no longer THE resolver call
    (
        r"const ResponseProvenance prov = resolve_response_provenance\(resp\.command_id\(\)\);",
        "const ResponseProvenance prov = ResponseProvenance{extract_plugin(resp.command_id()), {}};",
    ),
    # the notification loses the provenance (the old three-argument form)
    (
        r"notify_exec_tracker\(resp\.command_id\(\), agent_id, resp, prov(?:, response_dropped)?\);\s*\n\s*std::string status_str",
        "notify_exec_tracker(resp.command_id(), agent_id, resp);\n\n        std::string status_str",
    ),
    # a fifth output-storing site appears
    (r"response_store_->store\(sr\)", "response_store_->store(sr);\nresponse_store_->store(sr)"),
    # the hook reads the raw store instead of the weak one
    (r"registry_audit_store_\.lock\(\)", "std::shared_ptr<AuditStore>(audit_store_, [](AuditStore*) {})"),
    # the rows are charged without the overflow key: agents past the exact table share ONE allowance
    (r"registry_audit_budget_->try_admit\(agent_id, overflow\)", "registry_audit_budget_->try_admit(agent_id)"),
    # the constructor stops building the production budget
    (r"registry_audit_budget_ = make_registry_audit_budget\(\);", ""),
    # a raw store read beside the weak lock (the lock count stays one)
    (
        r"(const auto store = registry_audit_store_\.lock\(\);)",
        r"\1 (void)audit_store_->is_open();",
    ),
    # a raw store read in the forwarder threads' entry point
    (
        r"(void AgentServiceImpl::process_gateway_response\(const std::string& agent_id,\s*"
        r"const pb::CommandResponse& resp,\s*bool protective_terminal\) \{)",
        r"\1 (void)audit_store_->is_open();",
    ),
    # a raw store read in the forwarder's batch-end entry point
    (
        r"(void AgentServiceImpl::process_gateway_synthetic_outcomes\([^)]*\) \{)",
        r"\1 (void)audit_store_->is_open();",
    ),
    # only the overflow declaration deleted (the charge still names it)
    (r"const std::string overflow = registry_audit_overflow_key\(agent_id\);", ""),
    # the rundown gate's entry deleted
    (
        r"const auto in_flight = registry_audit_gate_\.try_enter\(\);\s*if \(!in_flight\)\s*"
        r"return true;[^\n]*\n",
        "",
    ),
    # the entry moved after the weak lock: the strong reference would then die AFTER the count
    (
        r"(const auto in_flight = registry_audit_gate_\.try_enter\(\);\s*if \(!in_flight\)\s*"
        r"return true;[^\n]*\n\s*)(const auto store = registry_audit_store_\.lock\(\);)",
        "\\2\n        \\1",
    ),
    # the per-row check deleted
    (r"(?s)if \(registry_audit_gate_\.closed\(\)\) \{.*?return false;\s*\}", ""),
    # the per-row check moved before the charge
    (
        r"(?s)(const auto admit = registry_audit_budget_->try_admit\(agent_id, overflow\);.*?)"
        r"(if \(registry_audit_gate_\.closed\(\)\) \{.*?return false;\s*\})",
        "\\2\n            \\1",
    ),
    # the per-row check moved after the lease it must precede
    (
        r"(?s)(if \(registry_audit_gate_\.closed\(\)\) \{.*?return false;\s*\})(\s*)"
        r"(if \(!store->log\(frame\.events\[done\]\)\) \{.*?return false;\s*\})",
        "\\3\\2\\1",
    ),
    # a second lease site in the row loop
    (
        r"if \(!store->log\(frame\.events\[done\]\)\) \{",
        "(void)store->log(frame.events[done]);\n            "
        "if (!store->log(frame.events[done])) {",
    ),
    # the hook closes the gate itself
    (
        r"if \(registry_audit_gate_\.closed\(\)\) \{",
        "registry_audit_gate_.close();\n            if (registry_audit_gate_.closed()) {",
    ),
    # a second reader of the weak store
    (
        r"(const auto store = registry_audit_store_\.lock\(\);)",
        r"\1 (void)registry_audit_store_.lock();",
    ),
    # the owed count taken after the entry: a throw out of the entry books nothing
    (
        r"\n        owed = frame\.events\.size\(\);[^\n]*",
        "",
    ),
    (
        r"(const auto store = registry_audit_store_\.lock\(\);\s*"
        r"if \(!store \|\| !store->is_open\(\)\)\s*return true;[^\n]*\n)",
        "\\1        owed = frame.events.size();\n",
    ),
    # the hook waits through the service
    (
        r"if \(registry_audit_gate_\.closed\(\)\) \{",
        "(void)wait_registry_audit_idle(std::chrono::milliseconds{0});\n"
        "            if (registry_audit_gate_.closed()) {",
    ),
    # the hook closes through the service
    (
        r"if \(registry_audit_gate_\.closed\(\)\) \{",
        "close_registry_audit();\n            if (registry_audit_gate_.closed()) {",
    ),
    # the verdict outside the try
    (r"(?s)    try \{\n(        const auto frame = .*?return true;\n)", r"\1    try {\n"),
]
# Edits that must NOT be flagged: (file, pattern, replacement).
BENIGN_SERVER_EDITS = [
    # a comment naming the raw store
    (
        r"(const auto store = registry_audit_store_\.lock\(\);)",
        r"// audit_store_ is deliberately not read here\n        \1",
    ),
    # a log string naming it
    (
        r'"\[audit\] registry\.write hook threw \(agent=\{\}, command=\{\}\)"',
        '"[audit] registry.write hook threw (audit_store_ untouched; agent={}, command={})"',
    ),
    # the charge re-wrapped across lines
    (
        r"registry_audit_budget_->try_admit\(agent_id, overflow\)",
        "registry_audit_budget_->try_admit(\n                agent_id,\n                overflow)",
    ),
    # the gate entry re-wrapped across lines
    (
        r"const auto in_flight = registry_audit_gate_\.try_enter\(\);",
        "const auto in_flight =\n            registry_audit_gate_.try_enter();",
    ),
    # a comment naming what only stop() may do
    (
        r"(const auto in_flight = registry_audit_gate_\.try_enter\(\);)",
        "// registry_audit_gate_.close() is stop()'s, never the hook's\n        \\1",
    ),
]
BENIGN_MAIN_EDITS = [
    # the wiring line also kept in a comment
    (
        r"(agent_service_\.set_registry_audit_store\(audit_store_\);)",
        r"// agent_service_.set_registry_audit_store(audit_store_);\n            \1",
    ),
    # the reset also named in a comment ahead of the close
    (
        r"(agent_service_\.close_registry_audit\(\);)",
        "// audit_store_.reset(); follows the wait\n        \\1",
    ),
]
MAIN_MUTATIONS = [
    # the wiring line deleted
    (r"agent_service_\.set_registry_audit_store\(audit_store_\);", ""),
    # the gate is never closed
    (r"agent_service_\.close_registry_audit\(\);", ""),
    # the wait (and its force-exit) deleted
    (
        r"(?s)if \(!agent_service_\.wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{"
        r".*?std::_Exit\(1\);\s*\}",
        "",
    ),
    # the close moved after the wait
    (
        r"(?s)(agent_service_\.close_registry_audit\(\);)(\s*spdlog::info\(.*?\);\s*)"
        r"(if \(!agent_service_\.wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{"
        r".*?std::_Exit\(1\);\s*\})",
        r"\3\2\1",
    ),
    # the wait moved after the reset it must precede
    (
        r"(?s)(if \(!agent_service_\.wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{"
        r".*?std::_Exit\(1\);\s*\})(\s*)(audit_store_\.reset\(\);)",
        r"\3\2\1",
    ),
    # the force-exit removed: a timed-out wait would go on to reset
    (
        r"(?s)(wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{.*?)std::_Exit\(1\);",
        r"\1(void)0;",
    ),
    # the force-exit made unconditional: the process would always exit
    (
        r"(?s)(wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{.*?)"
        r"std::_Exit\(1\);(\s*\})",
        r"\1\2\n        std::_Exit(1);",
    ),
    # the documented bound changed without the documents
    (r"std::chrono::seconds\(15\);", "std::chrono::seconds(150);"),
    # the wait given a literal instead of the declared bound
    (
        r"wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{",
        "wait_registry_audit_idle(std::chrono::seconds(600))) {",
    ),
    # the force-exit nested where it can never run
    (
        r"(?s)(wait_registry_audit_idle\(kRegistryAuditRundownBound\)\) \{.*?)(std::_Exit\(1\);)(\s*\})",
        r"\1if (false) { \2 }\3",
    ),
    # the wait's result ignored
    (
        r"if \(!agent_service_\.wait_registry_audit_idle\(kRegistryAuditRundownBound\)\)",
        "(void)agent_service_.wait_registry_audit_idle(kRegistryAuditRundownBound);"
        "\n        if (false)",
    ),
    # the weak pointer cleared at shutdown (a data race against lock())
    (
        r"(agent_service_\.set_registry_audit_store\(audit_store_\);)",
        r"\1\n    agent_service_.set_registry_audit_store({});",
    ),
]


class AuditActionStampWiringLexical(unittest.TestCase):
    def setUp(self):
        self.agent = AGENT.read_text(encoding="utf-8")
        self.server = SERVER.read_text(encoding="utf-8")
        self.main = MAIN.read_text(encoding="utf-8")

    def test_source_is_clean(self):
        p = agent_problems(self.agent) + server_problems(self.server) + main_problems(self.main)
        for m in p:
            print(f"\n::error::{TAG}: {m}{HINT}", file=sys.stderr)
        self.assertEqual(p, [])

    def test_mutations_are_caught(self):
        for label, src, muts, check in (
            ("agent.cpp", self.agent, AGENT_MUTATIONS, agent_problems),
            ("agent_service_impl.cpp", self.server, SERVER_MUTATIONS, server_problems),
            ("server.cpp", self.main, MAIN_MUTATIONS, main_problems),
        ):
            for i, (pat, repl) in enumerate(muts, 1):
                with self.subTest(file=label, mutation=i, pattern=pat):
                    mutated, n = re.subn(pat, repl, src, count=1)
                    self.assertGreaterEqual(n, 1, "mutation changed nothing (stale pattern)")
                    self.assertTrue(check(mutated), "mutation was NOT detected by the gate")

    def test_benign_edits_are_not_flagged(self):
        for label, src, edits, check in (
            ("agent_service_impl.cpp", self.server, BENIGN_SERVER_EDITS, server_problems),
            ("server.cpp", self.main, BENIGN_MAIN_EDITS, main_problems),
        ):
            for i, (pat, repl) in enumerate(edits, 1):
                with self.subTest(file=label, edit=i, pattern=pat):
                    edited, n = re.subn(pat, repl, src, count=1)
                    self.assertGreaterEqual(n, 1, "benign edit changed nothing (stale pattern)")
                    self.assertEqual(check(edited), [], "a benign edit was flagged")


if __name__ == "__main__":
    unittest.main()
