#!/usr/bin/env python3
"""Static lexical gate: ServerImpl::stop() stops the gateway forwarder before any teardown its
workers reach (gateway_forward_executor.hpp invariant 4; governance Gate 3, 2026-12-13).

The forwarder's workers call AgentServiceImpl::process_gateway_response and
process_gateway_synthetic_outcomes, which reach the execution tracker and every response-side
store through borrowed pointers. GatewayForwardExecutor::stop() joins every worker and resolves
what was queued, so it must run inside ServerImpl::stop() BEFORE:

  - agent_service_.set_execution_tracker(nullptr) (the borrowed tracker pointer is nulled),
  - execution_tracker_.reset(), response_store_.reset(), audit_store_.reset() and
    pg_pool_.reset() (the objects themselves are destroyed),

and exactly once. A unit test cannot see ServerImpl's member teardown, so this pin is its
coverage. `//` comments are stripped before matching. The self-test applies in-memory mutations
and requires problems() to be non-empty on each.

Usage: python3 tests/test_gateway_forward_stop_order_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "server" / "core" / "src" / "server.cpp"
HINT = (" (this gate pins the shutdown order of the gateway forwarder; if ServerImpl::stop() was"
        " legitimately restructured, update tests/test_gateway_forward_stop_order_lexical.py)")

STOP_CALL = "gw_forward_executor_->stop();"
AFTER = [
    "agent_service_.set_execution_tracker(nullptr);",
    "execution_tracker_.reset();",
    "response_store_.reset();",
    "audit_store_.reset();",
    "pg_pool_.reset();",
]


def strip_comments(text: str) -> str:
    return re.sub(r"//[^\n]*", "", text)


def stop_body(text: str) -> str:
    start = text.find("void stop() noexcept override {")
    if start < 0:
        return ""
    depth = 0
    for i in range(text.index("{", start), len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return ""


def problems(server: str) -> list[str]:
    body = stop_body(strip_comments(server))
    if not body:
        return ["ServerImpl::stop() (`void stop() noexcept override {`) not found" + HINT]
    out = []
    n = body.count(STOP_CALL)
    if n != 1:
        return [f"expected exactly one `{STOP_CALL}` in ServerImpl::stop(), found {n}" + HINT]
    at = body.index(STOP_CALL)
    for marker in AFTER:
        pos = body.find(marker)
        if pos < 0:
            out.append(f"`{marker}` not found in ServerImpl::stop()" + HINT)
        elif pos < at:
            out.append(f"`{marker}` runs BEFORE `{STOP_CALL}`: a forwarding worker could reach a"
                       " released object" + HINT)
    return out


class Gate(unittest.TestCase):
    def setUp(self):
        self.src = SERVER.read_text(encoding="utf-8")

    def test_real_tree(self):
        self.assertEqual(problems(self.src), [])

    def test_selftest_stop_moved_after_tracker_null(self):
        body = stop_body(self.src)
        mutated_body = body.replace(STOP_CALL, "", 1).replace(
            "pg_pool_.reset();", "pg_pool_.reset();\n" + STOP_CALL, 1)
        self.assertTrue(problems(self.src.replace(body, mutated_body)))

    def test_selftest_stop_removed(self):
        self.assertTrue(problems(self.src.replace(STOP_CALL, "", 1)))

    def test_selftest_stop_commented_out(self):
        self.assertTrue(problems(self.src.replace(STOP_CALL, "// " + STOP_CALL, 1)))

    def test_selftest_tracker_nulled_first(self):
        body = stop_body(self.src)
        mutated_body = body.replace(
            STOP_CALL, "agent_service_.set_execution_tracker(nullptr);\n" + STOP_CALL, 1)
        self.assertTrue(problems(self.src.replace(body, mutated_body)))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
