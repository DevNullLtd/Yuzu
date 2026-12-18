#!/usr/bin/env python3
"""Static lexical gate over the response ingest admission wiring (response_ingest_gate.hpp).

Every command-response frame must take an ingest permit before its store and tracker writes, on
BOTH ingest paths in agent_service_impl.cpp, or a fleet-wide answer again races the shared
PostgreSQL pool and loses frames to acquire timeouts (2026-12-12 load test). The gateway path is
covered by a unit test (test_agent_service_impl.cpp drives process_gateway_response); the direct
Subscribe loop has no unit harness (bidi gRPC stream), so this pin is its coverage. Invariants:

  1. Exactly two `ingest_gate_.enter(` calls in agent_service_impl.cpp, each bound to a named
     `const auto` so the permit lives to the end of its scope (a discarded temporary would release
     at once), and each immediately followed by `if (!<name>.admitted()) {
     note_ingest_gate_timeout(...)`, the dropped frame's registry audit
     (`audit_registry_frame_past_gate`: with the audit-failed trailer on the Subscribe path,
     `(void)` on the gateway path) and a `continue;` / `return;`, so a timed-out frame does no
     response database work, is counted, and still owes its audit rows.
  1a. audit_registry_frame writes rows outside a permit only inside a registry audit bypass slot
     (bounded), counting them on `ingest_gate_timeout` when it gets none, and
     audit_registry_frame_past_gate reads provenance only inside such a slot.
  2. The `IngestPath::kDirect` one sits in the Subscribe read loop (`while (stream->Read(&resp))`),
     AFTER the solicited `__guard__` drop and BEFORE the RUNNING/terminal status split, so every
     stored frame is admitted and the Guardian side-channel is not.
  3. The `IngestPath::kGateway` one is in `AgentServiceImpl::process_gateway_response`, before its
     RUNNING split (the gateway path keeps its reserved share only if it names its own path).
  3a. Each permit names `protective_terminal ? IngestPath::kProtective : <its path>` (governance
     F2); on the Subscribe path the flag comes only from `registry_.take_protective_answer` (the
     server's record of what it wrote), never from the frame; the gateway forwarder's synthetic
     outcomes take their one permit with `enter_until_admitted` (F3), or, in the bounded mode
     forward_gateway_pending uses on the request thread (Gate 5 M2), with `enter_server_made`
     (server-made on the protective route, so it takes the synthetic share and never borrows).
     server.cpp names `SyntheticApply::kBounded` exactly once (that caller).
  4. notify_exec_tracker checks `ingest_gate_.this_thread_lost_slot()` (a frame that lost its
     permit in a store retry yield runs no tracker write).
  5. server.cpp sets the capacity from `resolve_response_ingest_capacity(` exactly once and wires
     the store's retry yield to the gate's `yield_for_retry()` exactly once.
  6. The per-agent frame budget (response_frame_budget.hpp) is checked BEFORE the gate on both
     paths, so a frame over it waits for no permit and does no response database work: in the
     Subscribe loop `frame_budgets.admit(` sits after the solicited `__guard__` drop and before the
     direct permit, and its drop branch calls `note_capped_frame(` with the audit-failed trailer
     and `continue`s; on the gateway path GatewayBatchTally::on_frame returns `kDropCapped` from its
     budget check before it can return an apply verdict, and the executor's `kDropCapped` case
     hands the frame to `capped_guarded(` and `continue`s (never `apply_guarded(`).
     note_capped_frame owes the dropped frame's audit rows through
     `audit_registry_frame_past_gate(agent_id, resp, &budget)`. server.cpp sets the budget from
     `--response-max-rows-per-agent` and passes it and `note_capped_frame` to the executor.

`//` comments are stripped and whitespace collapsed before matching. The self-test applies
in-memory mutations and requires problems() to be non-empty on each.

Usage: python3 tests/test_response_ingest_gate_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "server" / "core" / "src"
HINT = (" (this gate pins the response ingest admission wiring; if the ingest paths were"
        " legitimately restructured, update tests/test_response_ingest_gate_wiring_lexical.py)")

# Governance F2: each permit is `enter(protective_terminal ? IngestPath::kProtective :
# IngestPath::k<Path>)`, the protective route chosen by the caller from the server's own dispatch
# record (PROTECTIVE below pins where that flag comes from).
ENTER = re.compile(
    r"const auto (\w+) = ingest_gate_\.enter\(protective_terminal \? IngestPath::kProtective : "
    r"IngestPath::k(Direct|Gateway)\); "
    r"if \(!\1\.admitted\(\)\) \{ note_ingest_gate_timeout\(resp\.command_id\(\), agent_id\); "
    r"(if \(!audit_registry_frame_past_gate\(agent_id, resp\) && !audit_failed_signalled\) \{ "
    r"signal_grpc_audit_failed\(context\); audit_failed_signalled = true; \} "
    r"|\(void\)audit_registry_frame_past_gate\(agent_id, resp\); )"
    r"(continue|return); \}")
DIRECT_AUDIT = "if (!audit_registry_frame_past_gate"
HOOK_FN = "bool AgentServiceImpl::audit_registry_frame("
PAST_GATE_FN = "bool AgentServiceImpl::audit_registry_frame_past_gate("
BYPASS_CHECK = ("if (owed != 0 && !ingest_gate_.this_thread_holds_slot()) { "
                "bypass.emplace(enter_registry_audit_bypass()); if (!bypass->admitted()) { "
                "book_registry_audit_ingest_timeout(agent_id, resp.command_id(), owed);")
ANY_ENTER = re.compile(r"ingest_gate_\.enter\(")
LOOP = "while (stream->Read(&resp)) {"
GUARD_DROP = 'if (resp.plugin() == "__guard__") continue;'
DIRECT_SPLIT = "if (resp.status() == pb::CommandResponse::RUNNING) {"
GW_FN = "void AgentServiceImpl::process_gateway_response("
BUDGET_ADMIT = "const FrameCapVerdict cap = frame_budgets.admit("
BUDGET_DROP = ("if (cap != FrameCapVerdict::kAdmit) { if (!note_capped_frame(agent_id, resp, cap, "
               "*budget) && !audit_failed_signalled) { signal_grpc_audit_failed(context); "
               "audit_failed_signalled = true; } continue; }")
CAPPED_AUDIT = "return audit_registry_frame_past_gate(agent_id, resp, &budget);"
TALLY_ON_FRAME = "[[nodiscard]] Verdict on_frame("
TALLY_DROP = ("if (cap != FrameCapVerdict::kAdmit) return {Action::kDropCapped, false, false, cap, "
              "&st.budget};")
EXEC_DROP = ("case GatewayBatchTally::Action::kDropCapped: capped_guarded(resp.agent_id(), "
             "resp.response(), verdict.cap, *verdict.budget); continue;")


DIRECT_PERMIT_RE = (r"const auto ingest_permit = ingest_gate_\.enter\(protective_terminal \? "
                    r"IngestPath::kProtective\s*: IngestPath::kDirect\);")
DIRECT_PROTECTIVE = ("const bool protective_terminal = resp.status() != "
                     "pb::CommandResponse::RUNNING && registry_.take_protective_answer(agent_id, "
                     "resp.command_id());")
SYNTH_ENTER = ("permit.emplace(bounded ? ingest_gate_.enter_server_made(path) : "
               "ingest_gate_.enter_until_admitted(path, abandon));")
BOUNDED_CALLER = "detail::AgentServiceImpl::SyntheticApply::kBounded"


def normalise(text: str) -> str:
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"\s+", " ", text)


def budget_problems(s: str, server: str, tally: str, executor: str) -> list[str]:
    """Invariant 6 over normalised sources."""
    out: list[str] = []
    loop = s.find(LOOP)
    guard = s.find(GUARD_DROP, loop)
    admit = s.find(BUDGET_ADMIT, loop)
    first = ENTER.search(s, loop)
    if s.count(BUDGET_ADMIT) != 1 or admit < 0 or first is None or \
            not (guard < admit < first.start()):
        out.append("the Subscribe loop must check its frame budget once, after the solicited"
                   " __guard__ drop and before the direct ingest permit")
    elif s.find(BUDGET_DROP, admit) < 0 or not (s.find(BUDGET_DROP, admit) < first.start()):
        out.append("the Subscribe loop's frame-budget drop must call note_capped_frame with the"
                   " audit-failed trailer and continue, before the ingest permit")
    fn = s.find("bool AgentServiceImpl::note_capped_frame(")
    end = s.find("AgentServiceImpl::AgentServiceImpl(", fn) if fn >= 0 else -1
    if fn < 0 or end < 0 or CAPPED_AUDIT not in s[fn:end]:
        out.append("note_capped_frame must owe the dropped frame's audit rows through"
                   " audit_registry_frame_past_gate(agent_id, resp, &budget)")
    on = tally.find(TALLY_ON_FRAME)
    on_end = tally.find("[[nodiscard]]", on + 1) if on >= 0 else -1
    body = tally[on:on_end] if on >= 0 and on_end >= 0 else ""
    drop = body.find(TALLY_DROP)
    if drop < 0 or body.find("return {action, not_connected, terminal};") < drop:
        out.append("GatewayBatchTally::on_frame must return kDropCapped from its frame budget"
                   " before it can return an apply verdict")
    if executor.count(EXEC_DROP) != 1:
        out.append("the executor's kDropCapped case must hand the frame to capped_guarded and"
                   " continue, never apply it")
    if server.count("agent_service_.set_response_frame_cap( "
                    "static_cast<std::uint32_t>(cfg_.response_max_rows_per_agent));") != 1 or \
            server.count(".frame_cap = agent_service_.response_frame_cap()") != 1 or \
            server.count("svc->note_capped_frame(agent_id, r, v, budget)") != 1:
        out.append("server.cpp must set the frame budget from --response-max-rows-per-agent and"
                   " pass it and note_capped_frame to the gateway executor")
    return out


def problems(svc: str, server: str, tally: str = "", executor: str = "") -> list[str]:
    if not tally:
        tally = (SRC / "gateway_forward_batch.hpp").read_text(encoding="utf-8")
    if not executor:
        executor = (SRC / "gateway_forward_executor.cpp").read_text(encoding="utf-8")
    out: list[str] = []
    s = normalise(svc)
    if len(ANY_ENTER.findall(s)) != 2 or len(ENTER.findall(s)) != 2:
        out.append("expected exactly two `const auto <name> = ingest_gate_.enter();` calls"
                   " in agent_service_impl.cpp")
        return out
    loop = s.find(LOOP)
    if loop < 0:
        out.append("Subscribe read loop not found")
        return out
    guard = s.find(GUARD_DROP, loop)
    split = s.find(DIRECT_SPLIT, loop)
    first = ENTER.search(s, loop)
    if guard < 0 or split < 0 or first is None or not (guard < first.start() < split):
        out.append("the Subscribe-loop permit must sit after the solicited __guard__ drop and"
                   " before the RUNNING/terminal split")
    elif first.group(2) != "Direct" or first.group(4) != "continue" or \
            not first.group(3).startswith(DIRECT_AUDIT):
        out.append("the Subscribe-loop permit must name IngestPath::kDirect, audit the dropped"
                   " frame with the audit-failed trailer, and `continue`")
    if first is not None and (s.count(DIRECT_PROTECTIVE) != 1 or
                              not (loop < s.find(DIRECT_PROTECTIVE) < first.start())):
        out.append("the Subscribe loop must decide its protective route once, from"
                   " registry_.take_protective_answer, just before its permit")
    if s.count(SYNTH_ENTER) != 1:
        out.append("process_gateway_synthetic_outcomes must take its one permit with"
                   " enter_until_admitted (or enter_server_made in its bounded mode)")
    if server.count(BOUNDED_CALLER) != 1:
        out.append("server.cpp's forward_gateway_pending must apply its outcomes in the bounded"
                   " mode (SyntheticApply::kBounded) exactly once")
    fn = s.find(GW_FN)
    if fn < 0:
        out.append("process_gateway_response definition not found")
    else:
        fn_split = s.find("if (resp.status() == pb::CommandResponse::RUNNING) {", fn)
        second = ENTER.search(s, fn)
        if fn_split < 0 or second is None or not (second.start() < fn_split):
            out.append("process_gateway_response must take its permit before its RUNNING split")
        elif second.group(2) != "Gateway" or second.group(4) != "return" or \
                second.group(3).startswith(DIRECT_AUDIT):
            out.append("process_gateway_response must name IngestPath::kGateway, audit the dropped"
                       " frame (no trailer on this path), and `return`")
    notify = s.find("void AgentServiceImpl::notify_exec_tracker(")
    nxt = s.find("void AgentServiceImpl::", notify + 1) if notify >= 0 else -1
    if notify < 0 or "ingest_gate_.this_thread_lost_slot()" not in s[notify:nxt]:
        out.append("notify_exec_tracker must skip its writes when this_thread_lost_slot()")
    hook = s.find(HOOK_FN)
    hook_end = s.find("bool AgentServiceImpl::", hook + 1) if hook >= 0 else -1
    if hook < 0 or s[hook:hook_end if hook_end >= 0 else None].count(BYPASS_CHECK) != 1:
        out.append("audit_registry_frame must write rows outside an ingest permit only inside a"
                   " registry audit bypass slot, and count them when it gets none")
    past = s.find(PAST_GATE_FN)
    past_end = s.find("AgentServiceImpl::AgentServiceImpl(", past) if past >= 0 else -1
    body = s[past:past_end] if past >= 0 and past_end >= 0 else ""
    if not body or body.find("enter_registry_audit_bypass(") < 0 or \
            not (body.find("enter_registry_audit_bypass(")
                 < body.find("resolve_response_provenance(")):
        out.append("audit_registry_frame_past_gate must read the frame's provenance only inside"
                   " a registry audit bypass slot")
    out += budget_problems(s, normalise(server), normalise(tally), normalise(executor))
    if normalise(server).count("resolve_response_ingest_capacity(") != 1:
        out.append("server.cpp must set the ingest capacity from"
                   " resolve_response_ingest_capacity( exactly once")
    if normalise(server).count("->set_ingest_retry_yield(") != 1 or \
            normalise(server).count("gate->yield_for_retry()") != 1:
        out.append("server.cpp must wire the store's retry yield to yield_for_retry() exactly once")
    return out


class Gate(unittest.TestCase):
    def setUp(self):
        self.svc = (SRC / "agent_service_impl.cpp").read_text(encoding="utf-8")
        self.server = (SRC / "server.cpp").read_text(encoding="utf-8")

    def test_real_tree(self):
        p = problems(self.svc, self.server)
        self.assertEqual(p, [], "; ".join(p) + HINT)

    def _sub(self, pattern: str, new: str, text: str) -> str:
        m = re.sub(pattern, new, text, count=1)
        self.assertNotEqual(m, text, f"self-test mutation pattern no longer matches: {pattern!r}")
        return m

    def test_selftest_protective_route_from_frame(self):
        m = self._sub(r"registry_\.take_protective_answer\(agent_id, resp\.command_id\(\)\)",
                      'resp.plugin() == "firewall"', self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_synthetic_outcomes_droppable(self):
        m = self._sub(r"ingest_gate_\.enter_until_admitted\(path, abandon\)",
                      "ingest_gate_.enter(path)", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_bounded_mode_not_server_made(self):
        m = self._sub(r"ingest_gate_\.enter_server_made\(path\)", "ingest_gate_.enter(path)",
                      self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_request_thread_unbounded(self):
        m = self._sub(r"detail::AgentServiceImpl::SyntheticApply::kBounded",
                      "detail::AgentServiceImpl::SyntheticApply::kUntilAdmitted", self.server)
        self.assertTrue(problems(self.svc, m))

    def _mutated(self, old: str, new: str, text: str) -> str:
        self.assertIn(old, text, f"self-test mutation pattern no longer matches: {old!r}")
        return text.replace(old, new, 1)

    def test_selftest_dropped_direct_permit(self):
        m = self._sub(DIRECT_PERMIT_RE, "", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_discarded_temporary(self):
        m = self._sub(DIRECT_PERMIT_RE, "(void)ingest_gate_.enter(IngestPath::kDirect);",
                      self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_direct_drop_skips_audit(self):
        m = re.sub(r"(note_ingest_gate_timeout\(resp\.command_id\(\), agent_id\);)\s*(?://[^\n]*\n\s*)*"
                   r"if \(!audit_registry_frame_past_gate\(agent_id, resp\) && !audit_failed_signalled\) \{"
                   r"[^}]*\}", r"\1", self.svc, count=1)
        self.assertNotEqual(m, self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_direct_drop_without_trailer(self):
        m = self._mutated("            if (!audit_registry_frame_past_gate(agent_id, resp) && "
                          "!audit_failed_signalled) {\n                signal_grpc_audit_failed(context);",
                          "            if (!audit_registry_frame_past_gate(agent_id, resp) && "
                          "!audit_failed_signalled) {\n                (void)0;", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_gateway_drop_skips_audit(self):
        m = self._mutated("(void)audit_registry_frame_past_gate(agent_id, resp);", "", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_hook_without_bypass(self):
        m = self._mutated("if (owed != 0 && !ingest_gate_.this_thread_holds_slot()) {",
                          "if (false) {", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_provenance_read_before_bypass(self):
        m = self._mutated("    const auto bypass = enter_registry_audit_bypass(capped == nullptr);\n",
                          "", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_budget_after_gate(self):
        m = self._mutated("const FrameCapVerdict cap = frame_budgets.admit(",
                          "const FrameCapVerdict cap = FrameCapVerdict::kAdmit; (void)(", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_budget_drop_without_trailer(self):
        m = self._mutated("if (!note_capped_frame(agent_id, resp, cap, *budget) && "
                          "!audit_failed_signalled) {\n                    signal_grpc_audit_failed",
                          "if (!note_capped_frame(agent_id, resp, cap, *budget) && "
                          "!audit_failed_signalled) {\n                    (void)0; (void)",
                          self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_capped_frame_not_audited(self):
        m = self._mutated("    return audit_registry_frame_past_gate(agent_id, resp, &budget);",
                          "    return true;", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_tally_budget_ignored(self):
        tally = (SRC / "gateway_forward_batch.hpp").read_text(encoding="utf-8")
        m = self._mutated("        if (cap != FrameCapVerdict::kAdmit)\n",
                          "        if (false)\n", tally)
        self.assertTrue(problems(self.svc, self.server, tally=m))

    def test_selftest_executor_applies_capped(self):
        ex = (SRC / "gateway_forward_executor.cpp").read_text(encoding="utf-8")
        m = self._mutated("capped_guarded(resp.agent_id(), resp.response(), verdict.cap, "
                          "*verdict.budget);", "break;", ex)
        self.assertTrue(problems(self.svc, self.server, executor=m))

    def test_selftest_frame_cap_unset(self):
        m = self._mutated("agent_service_.set_response_frame_cap(", "(void)(", self.server)
        self.assertTrue(problems(self.svc, m))

    def test_selftest_wrong_path(self):
        m = self._sub(r": IngestPath::kGateway\);", ": IngestPath::kDirect);", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_timeout_not_dropped(self):
        m = self._mutated("if (!ingest_permit.admitted()) {", "if (false) {", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_lost_slot_unchecked(self):
        m = self._mutated("if (ingest_gate_.this_thread_lost_slot()) {", "if (false) {", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_yield_unwired(self):
        m = self._mutated("->set_ingest_retry_yield(", "->set_something_else(", self.server)
        self.assertTrue(problems(self.svc, m))

    def test_selftest_capacity_unset(self):
        m = self._mutated("resolve_response_ingest_capacity(", "std::max<std::size_t>(0, ",
                          self.server)
        self.assertTrue(problems(self.svc, m))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
