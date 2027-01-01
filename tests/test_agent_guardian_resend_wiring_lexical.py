#!/usr/bin/env python3
"""Static lexical gate over agents/core/src/agent.cpp: the Guardian report copy and resend (#11101).

The copy and its thread are unit-tested in guardian_resend_tail.hpp; the AgentImpl wiring has no
gRPC seam (#1492), so nothing else notices if it is removed. Pinned here:

  1. Both report writers call guardian_resend_.keep() and set the ack opt-in AFTER the unsendable
     refusal and the link-down check, and BEFORE the Write.
  2. The custody signals are handled in the `__guard__` branch BEFORE the `!guardian_` check and
     guardian_->dispatch, and reply SUCCESS only.
  3. The thread is started before the Guardian sink is published, the stream is announced in the
     same lock scope that publishes it,
     disconnected() runs before the sink is reset, and quiesce_run_workers() joins it.
  4. The resender member is declared after guardian_sink_stream_ (destroyed before it) and before
     the DEX observer and the engine (which both send through it).
  5. No GuardianEngine lock and no detached thread in guardian_resend_tail.hpp.
  6. An exception cannot leave the sink published: a ScopeExit ahead of the publication cancels the
     subscribe context, then disconnects the resender, then resets the sink under the lock.
  7. The resender's callbacks write the frames the header builds, under the lock and only while a
     sink is set; a signal reply is built by the header too.
  8. The heartbeat is fed the copy's three numbers.

`//` comments are stripped and whitespace collapsed before matching. Carries an in-memory mutation
self-test. Lexical only.

Usage: python3 tests/test_agent_guardian_resend_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT_CPP = ROOT / "agents" / "core" / "src" / "agent.cpp"
TAIL_HPP = ROOT / "agents" / "core" / "src" / "guardian_resend_tail.hpp"


def normalise(src):
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def problems(agent_src, tail_src):
    t, h, out = normalise(agent_src), normalise(tail_src), []
    opt_in = (r"if \( ?guardian_resend_\.keep\( ?{ev}, ?resp\.payload\(\) ?\) ?\) "
              r"resp\.set_output\( ?yuzu::agent::guardian_resend::kAckOptIn ?\); ")
    if not re.search(r"if \( ?!guardian_sink_stream_ ?\) return LegacySendOutcome::LinkDown; "
                     + opt_in.replace("{ev}", "ev")
                     + r"return guardian_sink_stream_->Write\(", t):
        out.append("emit_guardian_event no longer keeps the report between the link check and the Write (1)")
    if not re.search(r"if \( ?!guardian_sink_stream_ ?\) return SendResult::Retain; "
                     + opt_in.replace("{ev}", "wire_ev")
                     + r"ok = guardian_sink_stream_->Write\(", t):
        out.append("send_guardian_outbox_entry no longer keeps the report between the link check and the Write (1)")

    signal = re.search(r"guardian_resend_\.on_signal\( ?cmd\.action\(\), ?cmd\.command_id\(\), ?"
                       r"cmd\.payload\(\), ?guardian_ != nullptr ?\)", t)
    engine_check = t.find("if (!guardian_) { resp.set_status(pb::CommandResponse::FAILURE);")
    dispatch = t.find("guardian_->dispatch(cmd)")
    if not signal or engine_check < 0 or dispatch < 0 or not signal.start() < engine_check < dispatch:
        out.append("the custody signals are no longer handled before the engine check and dispatch (2)")
    else:
        block = t[signal.start():engine_check]
        if "FAILURE" in block or not re.search(
                r"guardian_resend::fill_signal_reply\( ?resp, ?cmd\.action\(\), ?custody\.reply ?\); "
                r"std::lock_guard lock\(stream_write_mu_\); stream->Write\(resp, grpc::WriteOptions\(\)\);",
                block):
            out.append("a custody signal reply is no longer the header's SUCCESS reply, written (2)")
        if "continue;" not in block:
            out.append("a custody signal can fall through to dispatch (2)")

    published = t.find("guardian_sink_stream_ = stream;")
    announced = re.search(r"\{ std::lock_guard lock\(stream_write_mu_\); guardian_sink_stream_ = stream; "
                          r"guardian_resend_\.connected\(\); \}", t)
    started = t.find("guardian_resend_.start(")
    if published < 0 or not announced or started < 0 or not started < published:
        out.append("the thread is no longer started before the sink is published, or the stream is "
                   "no longer announced under the publishing lock (3)")
    if not re.search(r"guardian_resend_\.disconnected\(\); \{ std::lock_guard lock\(stream_write_mu_\); "
                     r"guardian_sink_stream_\.reset\(\); \}", t):
        out.append("disconnected() no longer runs before the sink is reset (3)")
    quiesce = re.search(r"void quiesce_run_workers\(\) noexcept \{(.*?)update_thread_\.join\(\); \}", t)
    if not quiesce or "guardian_resend_.stop();" not in quiesce.group(1):
        out.append("quiesce_run_workers() no longer joins the resender thread (3)")

    order = [t.find("std::shared_ptr<SubscribeStream> guardian_sink_stream_;"),
             t.find("yuzu::agent::GuardianResender guardian_resend_;"),
             t.find("std::unique_ptr<ISignalObserver> dex_observer_;"),
             t.find("std::unique_ptr<GuardianEngine> guardian_;")]
    if min(order) < 0 or order != sorted(order):
        out.append("guardian_resend_ is no longer declared between the sink stream and its senders (4)")

    unwind = re.search(r"ScopeExit guardian_sink_unwind\{ ?\[this\]\(\) \{ cancel_ctx\(subscribe_ctx_\); "
                       r"guardian_resend_\.disconnected\(\); std::lock_guard lock\(stream_write_mu_\); "
                       r"guardian_sink_stream_\.reset\(\); \} ?\}; if \(guardian_\) \{ \{ "
                       r"std::lock_guard lock\(stream_write_mu_\); guardian_sink_stream_ = stream;", t)
    if not unwind:
        out.append("no ScopeExit ahead of the sink publication retracts it on an exception (6)")

    write = (r" ?std::lock_guard lock\(stream_write_mu_\); return guardian_resend_\.on_stream\( ?sink ?\) && "
             r"guardian_sink_stream_ && guardian_sink_stream_->Write\( ?resp, ?grpc::WriteOptions\(\) ?\); \}")
    if not re.search(r"const auto resp = yuzu::agent::guardian_resend::make_resend_frame< ?"
                     r"pb::CommandResponse>\( ?payload ?\);" + write, t) or not re.search(
            r"const auto resp = yuzu::agent::guardian_resend::make_done_frame< ?"
            r"pb::CommandResponse>\( ?command_id, ?[^;]*\);" + write, t):
        out.append("a resender callback no longer writes the header's frame under the lock (7)")

    if not re.search(r"const auto resend = guardian_resend_\.stats\(\);", t) or (
            ".evicted = resend.evicted, .replay_stuck = resend.capped, "
            ".unacked = resend.unacked" not in t):
        out.append("the heartbeat is no longer fed the copy's numbers (8)")

    if "detach(" in h or re.search(r"\bmtx_\b", h):
        out.append("guardian_resend_tail.hpp detaches a thread or takes an engine lock (5)")
    return out


AGENT_MUTATIONS = [
    ("legacy keep removed", "if (guardian_resend_.keep(ev, resp.payload()))", "if (false)"),
    ("spark keep removed", "if (guardian_resend_.keep(wire_ev, resp.payload()))", "if (false)"),
    ("signals skip when there is no engine", "guardian_ != nullptr)", "true)"),
    ("connected removed", "guardian_resend_.connected();", ""),
    ("connected outside the publishing lock", "guardian_resend_.connected();\n                    }",
     "}\n                    guardian_resend_.connected();"),
    ("start removed", "guardian_resend_.start(", "(void)("),
    ("disconnected removed",
     "guardian_resend_.disconnected(); // #11101", "// #11101"),
    ("unwind guard removed", "ScopeExit guardian_sink_unwind{", "auto unused_unwind = {"),
    ("unwind guard forgets the resender",
     "                    guardian_resend_.disconnected();\n                    std::lock_guard",
     "                    std::lock_guard"),
    ("resend frame not from the header", "make_resend_frame<", "make_other_frame<"),
    ("resend written to a newer stream", "on_stream(sink) && guardian_sink_stream_ &&\n"
     "                                   guardian_sink_stream_->Write(resp, grpc::WriteOptions());\n"
     "                        },\n                        [this]",
     "on_stream(0) && guardian_sink_stream_ &&\n"
     "                                   guardian_sink_stream_->Write(resp, grpc::WriteOptions());\n"
     "                        },\n                        [this]"),
    ("done frame not from the header", "make_done_frame<", "make_other_frame<"),
    ("signal reply not from the header", "guardian_resend::fill_signal_reply(", "(void)("),
    ("signal reply not written",
     "custody.reply);\n                                std::lock_guard lock(stream_write_mu_);\n"
     "                                stream->Write(resp, grpc::WriteOptions());",
     "custody.reply);"),
    ("evicted feed removed", ".evicted = resend.evicted,", ""),
    ("join removed", "guardian_resend_.stop();", ""),
    ("member declared after the engine", "    yuzu::agent::GuardianResender guardian_resend_;\n", ""),
]
TAIL_MUTATIONS = [
    ("detached thread", "thread_.join();", "thread_.detach();"),
]


class ResendWiring(unittest.TestCase):
    agent = AGENT_CPP.read_text(encoding="utf-8")
    tail = TAIL_HPP.read_text(encoding="utf-8")

    def test_clean(self):
        self.assertEqual(problems(self.agent, self.tail), [])

    def test_mutations_are_caught(self):
        for name, old, new in AGENT_MUTATIONS:
            with self.subTest(name):
                self.assertEqual(self.agent.count(old), 1, f"stale mutation pattern: {name}")
                self.assertTrue(problems(self.agent.replace(old, new), self.tail), name)
        for name, old, new in TAIL_MUTATIONS:
            with self.subTest(name):
                self.assertEqual(self.tail.count(old), 1, f"stale mutation pattern: {name}")
                self.assertTrue(problems(self.agent, self.tail.replace(old, new)), name)


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=1))
