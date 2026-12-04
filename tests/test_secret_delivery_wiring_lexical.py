#!/usr/bin/env python3
"""Static lexical gate over the wiring of per-command secret delivery (ADR-3011, #9310).

The behaviour is unit-tested (test_dispatch_secrets.cpp, test_dispatch_chokepoint.cpp,
test_command_secrets.cpp). What no unit test can reach is the WIRING that lives in translation-unit
local code: `ServerImpl::build_classified_command` (server.cpp has no header), the one
`set_stream` call in `Subscribe`, the three gateway queue pushes, the agent read loop. This gate pins
the properties the threat model depends on:

  1. `open_secret_for_dispatch` has exactly ONE production caller, in server.cpp's
     `build_classified_command` (the REST and MCP surface stays write-only).
  2. `plugin_config_secret_codec_` has `set_audit_hook` wired once, and cleared in `stop()`
     (a decrypt failure on the delivery path must reach the audit log; the hook captures `this`).
  3. Every `gw_pending_.push_back` in agent_registry.cpp is preceded by the secret refusal check
     `refuse_secret_route(`, and there are exactly three (a fourth push is a new route a secret
     could ride, and must be reviewed here).
  4. `set_stream` has one production caller, in agent_service_impl.cpp, and it passes the computed
     `identity_bound` value, never a literal `true`.
  5. No spdlog call in dispatch_secrets.hpp, command_secrets.{hpp,cpp} or the agent.cpp secret
     block formats a value.
  6. The stale sentences are gone (status README, migration ladder, ADR-3005 open item and its
     "needs no read operation to gate" paragraph, the plugin.h comment, the plugin_config_routes.hpp
     comment).
  7. The gateway's vendored agent.proto copies and generated .erl do not declare the secrets field:
     D4 (a gateway cannot carry a secret, even by accident) holds until its follow-up lands.

Robustness: `//` comments are stripped and whitespace collapsed before matching, so wrapping and
comment text cannot satisfy or break a check. Patterns anchor on distinctive tokens, never line
numbers. Lexical only: it cannot see a relocation that keeps the tokens but changes control flow
(review-enforced). The self-test applies in-memory mutations and requires problems() to be
non-empty on each; a mutation whose pattern no longer matches fails loudly rather than passing.

Usage: python3 tests/test_secret_delivery_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"
TAG = "test_secret_delivery_wiring_lexical"
HINT = (
    " (this gate pins the ADR-3011 secret-delivery wiring; if the code was legitimately restructured,"
    " update tests/test_secret_delivery_wiring_lexical.py and re-read docs/adr/3011-agent-secret-delivery.md first)"
)


def read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace")


def normalise(src):
    """Strip // comments, join lines, collapse whitespace (/* */ deliberately not stripped)."""
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def spdlog_calls(code):
    """Every `spdlog::<level>(...)` statement of normalised code, up to its closing `);`."""
    return [m.group(0) for m in re.finditer(r"spdlog::\w+\((?:[^;]|\"[^\"]*\")*?\);", code)]


def problems(files):
    """One message per violated invariant, in invariant order; [] when clean.

    `files` maps a short name to the file's text (see `load()`)."""
    out = []

    # 1. exactly one production caller of open_secret_for_dispatch, in server.cpp
    callers = {}
    for name, text in files["server_sources"].items():
        if name in ("plugin_config_store.cpp", "plugin_config_store.hpp"):
            continue
        n = len(re.findall(r"open_secret_for_dispatch\s*\(", normalise(text)))
        if n:
            callers[name] = n
    if callers != {"server.cpp": 1}:
        out.append("1: open_secret_for_dispatch must have exactly one production caller, in "
                   f"server.cpp (found {callers or 'none'})")
    else:
        server = normalise(files["server.cpp"])
        build = re.search(r"build_classified_command\(.*?return std::move\(\*finalized\);", server)
        if not build or "open_secret_for_dispatch(" not in build.group(0):
            out.append("1: the one open_secret_for_dispatch caller is not inside build_classified_command")

    # 2. the plugin-config codec's audit hook: set once with a lambda, cleared once
    server = normalise(files["server.cpp"])
    if len(re.findall(r"plugin_config_secret_codec_->set_audit_hook\(\s*\[this\]", server)) != 1:
        out.append("2: plugin_config_secret_codec_->set_audit_hook([this]...) must be wired exactly once")
    if len(re.findall(r"plugin_config_secret_codec_->set_audit_hook\(\s*\{\s*\}\s*\)", server)) != 1:
        out.append("2: plugin_config_secret_codec_->set_audit_hook({}) must clear the hook exactly once (stop())")
    else:
        clear = re.search(r"plugin_config_secret_codec_->set_audit_hook\(\s*\{\s*\}\s*\)", server)
        reset = re.search(r"plugin_config_secret_codec_\.reset\(\)", server[clear.end():])
        if not reset:
            out.append("2: the hook must be cleared BEFORE plugin_config_secret_codec_.reset()")

    # 3. every gateway queue push is preceded by the refusal check
    reg = normalise(files["agent_registry.cpp"])
    pushes = [m.start() for m in re.finditer(r"gw_pending_\.push_back\(", reg)]
    if len(pushes) != 3:
        out.append(f"3: expected exactly 3 gw_pending_.push_back sites in agent_registry.cpp, found {len(pushes)}")
    for at in pushes:
        window = reg[max(0, at - 1800):at]
        if "refuse_secret_route(" not in window:
            out.append("3: a gw_pending_.push_back is not preceded by refuse_secret_route( "
                       f"(site at offset {at})")

    # 4. set_stream: one production caller, passing the computed flag
    set_stream_callers = {}
    for name, text in files["server_sources"].items():
        if name in ("agent_registry.cpp", "agent_registry.hpp"):
            continue
        n = len(re.findall(r"\bset_stream\s*\(", normalise(text)))
        if n:
            set_stream_callers[name] = n
    if set_stream_callers != {"agent_service_impl.cpp": 1}:
        out.append("4: set_stream must have one production caller, in agent_service_impl.cpp "
                   f"(found {set_stream_callers or 'none'})")
    else:
        impl = normalise(files["agent_service_impl.cpp"])
        call = re.search(r"registry_\.set_stream\(((?:[^;])*?)\);", impl)
        args = call.group(1) if call else ""
        if not re.search(r",\s*identity_bound\s*$", args):
            out.append("4: set_stream's last argument must be the computed identity_bound value")
        if re.search(r"\b(true|false)\s*$", args):
            out.append("4: set_stream must never be passed a literal identity flag")
        if not re.search(r"const bool identity_bound\s*=\s*stream_identity_bound\(", impl):
            out.append("4: identity_bound must be computed by stream_identity_bound(...) in Subscribe")

    # 5. no spdlog call formats a value
    bad = re.compile(r"\.value\(\)|->value\(\)|bytes|opened|secret_value|\bvalue\b")
    for name in ("dispatch_secrets.hpp",):
        for call in spdlog_calls(normalise(files[name])):
            # the call may name the KEY and the plugin.action, never the value
            if bad.search(re.sub(r'"[^"]*"', '""', call)):
                out.append(f"5: a spdlog call in {name} formats a value: {call[:120]}")
    for name in ("command_secrets.hpp", "command_secrets.cpp"):
        if "spdlog" in files[name]:
            out.append(f"5: {name} must not log at all")
    agent = normalise(files["agent.cpp"])
    take = agent.find("take_command_secrets(")
    if take < 0:
        out.append("5: agent.cpp no longer calls take_command_secrets( (the secret block moved)")
    else:
        block = agent[take:take + 900]
        for call in spdlog_calls(block):
            if bad.search(re.sub(r'"[^"]*"', '""', call).replace("cmd.command_id()", "")):
                out.append(f"5: a spdlog call in the agent secret block formats a value: {call[:120]}")

    # 6. stale sentences
    stale = [
        ("status README", files["status_readme"], r"always returns `nullptr`"),
        ("migration ladder", files["ladder"], r"stays an explicit open gap"),
        ("ADR-3005 open item", files["adr3005"], r"Agent-side secret delivery does not exist"),
        ("ADR-3005 authorization paragraph", files["adr3005"], r"needs no read operation to gate"),
        ("ADR-3005 stale cite", files["adr3005"], r"agent\.cpp:463"),
        ("plugin.h comment", files["plugin_h"], r"injected by the server\.\s*\n\s*\* Returns NULL if not present"),
        ("plugin_config_routes.hpp comment", files["routes_hpp"], r"needs no read operation to gate"),
    ]
    for what, text, pat in stale:
        if re.search(pat, text):
            out.append(f"6: stale sentence still present: {what}")

    # 7. the gateway's vendored proto copies do not declare field 10 / DeliveredSecret
    for rel in ("gateway/priv/proto/agent.proto", "gateway/priv/proto/yuzu/agent/v1/agent.proto"):
        text = files["gateway:" + rel]
        msg = re.search(r"message CommandRequest \{.*?\n\}", text, re.S)
        if not msg:
            out.append(f"7: {rel}: message CommandRequest not found")
            continue
        if re.search(r"=\s*10\s*;", msg.group(0)) or "DeliveredSecret" in text or re.search(r"\bsecrets\b\s*=", msg.group(0)):
            out.append(f"7: {rel} declares the secrets field: D4 (no gateway carriage) no longer holds")
    for rel in ("gateway/apps/yuzu_gw/src/agent_pb.erl", "gateway/apps/yuzu_gw/src/gateway_pb.erl"):
        if re.search(r"DeliveredSecret|delivered_secret", files["gateway:" + rel]):
            out.append(f"7: {rel} mentions DeliveredSecret: D4 (no gateway carriage) no longer holds")
    return out


def load():
    files = {"server_sources": {}}
    for p in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        files["server_sources"][p.name] = read(p)
    for name in ("server.cpp", "agent_registry.cpp", "agent_service_impl.cpp", "dispatch_secrets.hpp"):
        files[name] = files["server_sources"][name]
    files["command_secrets.hpp"] = read(ROOT / "agents" / "core" / "src" / "command_secrets.hpp")
    files["command_secrets.cpp"] = read(ROOT / "agents" / "core" / "src" / "command_secrets.cpp")
    files["agent.cpp"] = read(ROOT / "agents" / "core" / "src" / "agent.cpp")
    files["status_readme"] = read(ROOT / "agents" / "plugins" / "status" / "README.md")
    files["ladder"] = read(ROOT / "docs" / "postgres-migration-ladder.md")
    files["adr3005"] = read(ROOT / "docs" / "adr" / "3005-plugin-config-store.md")
    files["plugin_h"] = read(ROOT / "sdk" / "include" / "yuzu" / "plugin.h")
    files["routes_hpp"] = files["server_sources"]["plugin_config_routes.hpp"]
    for rel in ("gateway/priv/proto/agent.proto", "gateway/priv/proto/yuzu/agent/v1/agent.proto",
                "gateway/apps/yuzu_gw/src/agent_pb.erl", "gateway/apps/yuzu_gw/src/gateway_pb.erl"):
        files["gateway:" + rel] = read(ROOT / rel)
    return files


class WiringGate(unittest.TestCase):
    def test_wiring_is_intact(self):
        found = problems(load())
        self.assertEqual(found, [], "\n".join(found) + HINT)


class SelfTest(unittest.TestCase):
    """Each mutation must make problems() non-empty; a stale pattern fails loudly."""

    def mutate(self, key, old, new, nth=0):
        files = load()
        if key == "server_sources":
            raise AssertionError("mutate a named file")
        text = files[key]
        if old not in text:
            self.fail(f"stale mutation: {old!r} not found in {key}")
        files[key] = text.replace(old, new, 1)
        if key in files["server_sources"]:
            files["server_sources"][key] = files[key]
        return files

    def test_second_caller_of_the_opener(self):
        files = load()
        files["server_sources"]["command_routes.cpp"] += "\nauto x = store->open_secret_for_dispatch(a, b);\n"
        self.assertTrue(any(p.startswith("1:") for p in problems(files)))

    def test_codec_hook_not_cleared(self):
        files = self.mutate("server.cpp", "plugin_config_secret_codec_->set_audit_hook({});", "")
        self.assertTrue(any(p.startswith("2:") for p in problems(files)))

    def test_unguarded_gateway_push(self):
        files = load()
        files["agent_registry.cpp"] += "\nvoid f() { gw_pending_.push_back({}); }\n"
        self.assertTrue(any(p.startswith("3:") for p in problems(files)))

    def test_missing_refusal_before_a_push(self):
        files = load()
        text = files["agent_registry.cpp"]
        files["agent_registry.cpp"] = text.replace("refuse_secret_route(", "refuse_other(")
        self.assertTrue(any(p.startswith("3:") for p in problems(files)))

    def test_literal_identity_flag(self):
        files = self.mutate("agent_service_impl.cpp", "session_id,\n        identity_bound);",
                            "session_id,\n        true);")
        self.assertTrue(any(p.startswith("4:") for p in problems(files)))

    def test_logging_a_value(self):
        files = load()
        files["dispatch_secrets.hpp"] += '\ninline void g(const std::string& v) { spdlog::warn("x {}", v.value()); }\n'
        self.assertTrue(any(p.startswith("5:") for p in problems(files)))

    def test_logging_in_the_agent_bag(self):
        files = load()
        files["command_secrets.cpp"] += "\n#include <spdlog/spdlog.h>\n"
        self.assertTrue(any(p.startswith("5:") for p in problems(files)))

    def test_stale_sentence_returns(self):
        files = load()
        files["status_readme"] += " always returns `nullptr` on this agent build"
        self.assertTrue(any(p.startswith("6:") for p in problems(files)))

    def test_gateway_proto_mirrors_the_field(self):
        files = load()
        key = "gateway:gateway/priv/proto/agent.proto"
        files[key] = files[key].replace("string dispatch_tag = 9;",
                                        "string dispatch_tag = 9;\n  repeated DeliveredSecret secrets = 10;", 1)
        self.assertTrue(any(p.startswith("7:") for p in problems(files)))


if __name__ == "__main__":
    unittest.main(verbosity=1)
