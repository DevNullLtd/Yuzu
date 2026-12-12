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
     note_ingest_gate_timeout(...)` and a `continue;` / `return;`, so a timed-out frame does no
     database work and is counted.
  2. The `IngestPath::kDirect` one sits in the Subscribe read loop (`while (stream->Read(&resp))`),
     AFTER the solicited `__guard__` drop and BEFORE the RUNNING/terminal status split, so every
     stored frame is admitted and the Guardian side-channel is not.
  3. The `IngestPath::kGateway` one is in `AgentServiceImpl::process_gateway_response`, before its
     RUNNING split (the gateway path keeps its reserved share only if it names its own path).
  4. notify_exec_tracker checks `ingest_gate_.this_thread_lost_slot()` (a frame that lost its
     permit in a store retry yield runs no tracker write).
  5. server.cpp sets the capacity from `resolve_response_ingest_capacity(` exactly once and wires
     the store's retry yield to the gate's `yield_for_retry()` exactly once.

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

ENTER = re.compile(
    r"const auto (\w+) = ingest_gate_\.enter\(IngestPath::k(Direct|Gateway)\); "
    r"if \(!\1\.admitted\(\)\) \{ note_ingest_gate_timeout\(resp\.command_id\(\), agent_id\); "
    r"(continue|return); \}")
ANY_ENTER = re.compile(r"ingest_gate_\.enter\(")
LOOP = "while (stream->Read(&resp)) {"
GUARD_DROP = 'if (resp.plugin() == "__guard__") continue;'
DIRECT_SPLIT = "if (resp.status() == pb::CommandResponse::RUNNING) {"
GW_FN = "void AgentServiceImpl::process_gateway_response("


def normalise(text: str) -> str:
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"\s+", " ", text)


def problems(svc: str, server: str) -> list[str]:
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
    elif first.group(2) != "Direct" or first.group(3) != "continue":
        out.append("the Subscribe-loop permit must name IngestPath::kDirect and `continue`")
    fn = s.find(GW_FN)
    if fn < 0:
        out.append("process_gateway_response definition not found")
    else:
        fn_split = s.find("if (resp.status() == pb::CommandResponse::RUNNING) {", fn)
        second = ENTER.search(s, fn)
        if fn_split < 0 or second is None or not (second.start() < fn_split):
            out.append("process_gateway_response must take its permit before its RUNNING split")
        elif second.group(2) != "Gateway" or second.group(3) != "return":
            out.append("process_gateway_response must name IngestPath::kGateway and `return`")
    notify = s.find("void AgentServiceImpl::notify_exec_tracker(")
    nxt = s.find("void AgentServiceImpl::", notify + 1) if notify >= 0 else -1
    if notify < 0 or "ingest_gate_.this_thread_lost_slot()" not in s[notify:nxt]:
        out.append("notify_exec_tracker must skip its writes when this_thread_lost_slot()")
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

    def _mutated(self, old: str, new: str, text: str) -> str:
        self.assertIn(old, text, f"self-test mutation pattern no longer matches: {old!r}")
        return text.replace(old, new, 1)

    def test_selftest_dropped_direct_permit(self):
        m = self._mutated("const auto ingest_permit = ingest_gate_.enter(IngestPath::kDirect);",
                          "", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_discarded_temporary(self):
        m = self._mutated("const auto ingest_permit = ingest_gate_.enter(IngestPath::kDirect);",
                          "(void)ingest_gate_.enter(IngestPath::kDirect);", self.svc)
        self.assertTrue(problems(m, self.server))

    def test_selftest_wrong_path(self):
        m = self._mutated("ingest_gate_.enter(IngestPath::kGateway)",
                          "ingest_gate_.enter(IngestPath::kDirect)", self.svc)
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
