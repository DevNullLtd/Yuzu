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
  8. `build_classified_command` writes the `plugin_secret.deliver` evidence row BEFORE
     `record_command_dispatch(` and fails closed (`if (!recorded)` returns a denial): no delivery
     without evidence (ADR-3011 D6.4).
  9. Both dispatch sites that audit a refused secret route make the call: `dispatch_confined` calls
     `audit_secret_route_refused(` with the command's tally, and `/api/command` calls the guarded
     `audit_secret_route_refused_fn(` (a refusal is audited as well as counted).
 10. The three wipe-on-destruction bodies are intact: `~ClassifiedCommand` calls `wipe_secrets(cmd_)`,
     `~CommandSecrets` calls `zero()` and `~WipeCommandSecretsOnExit` calls `wipe()` on a non-null bag. Nothing else tests a destructor body, so any of them could be emptied
     with every test green.
 11. The agent wipes the bag the moment the plugin call returns, on every way out: in agent.cpp one
     `const WipeCommandSecretsOnExit wipe_secrets{secrets};` is declared before the
     `std::optional<ScopedCommandSecrets> secret_scope;` and before `route_execute(target,` (the one daemon call of a plugin's `execute`, which may hand a session action to the user-session bridge), the block it
     guards closes before `ctx_impl.flush_output();`, and no hand `secrets->wipe()` remains. No unit
     test reaches `execute_command_task`, so deleting the guard would leave every test green.
12. A value typed into a secret-reference field is stored nowhere unless it is a well-formed reference
    (ADR-3011). Every site that persists caller parameters is pinned to the check that precedes it:
    each `redact_sensitive_instruction_params(` call (the redactor is what each write path applies to
    the parameters it stores) has `secret_reference_refusal(` between the handler's dispatch decision
    and the call, in the six known places (REST commands, the shared instruction execute, the legacy
    workflow execute, the REST result-set producer, and the two MCP handler sites each on their
    own); an unlisted call is a new write path that must be reviewed here. Schedule create has exactly
    one `create_schedule` call outside the engine, in schedule_routes.cpp, preceded by the route's
    refuse and unavailable arms of `decide_schedule_reference`, which itself calls the one check.
    That is all this check pins: the six redactor anchors and the single `create_schedule` call. The
    MCP checks that run before an approval ticket is minted (the result-set producer, execute_instruction
    and execute_bundle), the execute_bundle handler and the REST bundle pre-check are not lexical sites;
    each is proved by a behavioural section in tests/unit/server/test_mcp_server.cpp or
    test_rest_bundle.cpp that fails when its check is removed.

Robustness: `//` comments are stripped and whitespace collapsed before matching, so wrapping and
comment text cannot satisfy or break a check. Patterns anchor on distinctive tokens, never line
numbers. Lexical only: it cannot see a relocation that keeps the tokens but changes control flow
(review-enforced). The self-test applies in-memory mutations and requires problems() to be
non-empty on each; a mutation whose pattern no longer matches fails loudly rather than passing.

Usage: python3 tests/test_secret_delivery_wiring_lexical.py
"""
import functools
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


# Check 12's inventory: per file, in source order, (site, the token that opens the part of the handler
# which decides the dispatch, after which secret_reference_refusal( must appear before the call).
REFERENCE_SITES = {
    "command_v1_routes.cpp": [("POST /api/v1/commands", "d.authorize_dispatch_fn(")],
    "instruction_execute.cpp": [("shared instruction execute", "ports.authorize(")],
    "mcp_server.cpp": [("MCP result-set producer", "authorize_dispatch_fn_("),
                       ("MCP execute_instruction", "authorize_dispatch_fn_(")],
    "rest_api_v1.cpp": [("REST result-set producer", "authorize_dispatch_fn(")],
    "workflow_routes.cpp": [("legacy workflow execute", 'sink.Post(R"(/api/instructions/([^/]+)/execute)"')],
}


def read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace")


@functools.lru_cache(maxsize=None)
def normalise(src):
    """Strip // comments, join lines, collapse whitespace (/* */ deliberately not stripped).

    Cached: the gate normalises every server source twice and its self-tests re-run it on the same
    text many times (about 10 s uncached, which shared CI amplifies toward the 60 s test timeout)."""
    return re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))


def spdlog_calls(code):
    """Every `spdlog::<level>(...)` statement of normalised code, up to its closing `);`."""
    return [m.group(0) for m in re.finditer(r"spdlog::\w+\((?:[^;]|\"[^\"]*\")*?\);", code)]


def problems(files):
    """One message per violated invariant, in invariant order; [] when clean.

    `files` maps a short name to the file's text (see `load()`)."""
    out = []

    # 1. exactly one production caller of open_secret_for_dispatch, in server.cpp
    # build_classified_command's definition body (checks 1 and 8): from the LAST name before the
    # function's final return, which is the definition (the earlier hits are call sites).
    server = normalise(files["server.cpp"])
    end = server.find("return std::move(*finalized);")
    start = server.rfind("build_classified_command(", 0, end) if end >= 0 else -1
    body = server[start:end] if 0 <= start < end else ""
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
    elif "open_secret_for_dispatch(" not in body:
        out.append("1: the one open_secret_for_dispatch caller is not inside build_classified_command")

    # 2. the plugin-config codec's audit hook: set once with a lambda, cleared once
    if len(re.findall(r"plugin_config_secret_codec_->set_audit_hook\(\s*\[this\]", server)) != 1:
        out.append("2: plugin_config_secret_codec_->set_audit_hook([this]...) must be wired exactly once")
    if len(re.findall(r"plugin_config_secret_codec_->set_audit_hook\(\s*\{\s*\}\s*\)", server)) != 1:
        out.append("2: plugin_config_secret_codec_->set_audit_hook({}) must clear the hook exactly once (stop())")
    else:
        clear = re.search(r"plugin_config_secret_codec_->set_audit_hook\(\s*\{\s*\}\s*\)", server)
        reset = re.search(r"plugin_config_secret_codec_\.reset\(\)", server[clear.end():])
        if not reset:
            out.append("2: the hook must be cleared BEFORE plugin_config_secret_codec_.reset()")

    # 3. every gateway queue push is preceded, in its own block, by the refusal CALL
    #    `if (refuse_secret_route(...)) return false;` (the function's definition has no `if (`
    #    before the name, so it never satisfies this), and the unbound-stream refusal comes before
    #    the one stream Write.
    reg = normalise(files["agent_registry.cpp"])
    pushes = [m.start() for m in re.finditer(r"gw_pending_\.push_back\(", reg)]
    if len(pushes) != 3:
        out.append(f"3: expected exactly 3 gw_pending_.push_back sites in agent_registry.cpp, found {len(pushes)}")
    for at in pushes:
        block = reg[max(reg.rfind("{", 0, at), reg.rfind("}", 0, at)) + 1:at]
        if not re.search(r"if \(refuse_secret_route\([^;]*\)\) return false;", block):
            out.append("3: a gw_pending_.push_back has no `if (refuse_secret_route(...)) return false;` "
                       f"in its own block (site at offset {at})")
    unbound = re.search(r'if \(!identity_bound && refuse_secret_route\([^;]*"unbound_stream"\)\) return false;', reg)
    write = reg.find("stream->Write(cmd.wire()")
    if not unbound or write < 0 or unbound.end() > write:
        out.append("3: the unbound_stream refusal must precede stream->Write(cmd.wire() in deliver")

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
    for call in spdlog_calls(normalise(files["dispatch_secrets.hpp"])):
        # the call may name the KEY and the plugin.action, never the value
        if bad.search(re.sub(r'"[^"]*"', '""', call)):
            out.append(f"5: a spdlog call in dispatch_secrets.hpp formats a value: {call[:120]}")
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
        # CF-1-3 / GOV-B6: the statements this change made false, wherever they were served or kept.
        ("served REST good-to-know sentence", files["rest_api_v1.cpp"], r"Nothing delivers a stored secret"),
        ("server-admin plugin panel sentence", files["server_admin"], r"no agent reads these values yet"),
        ("ADR-3005 write-only sentence", files["adr3005"], r"returns a secret's plaintext"),
        ("authz_model.hpp PluginSecret:Read meaning", files["authz_model_hpp"], r"reveals whether one is set"),
        ("zero-reach banner: a denial is only a race / reads no cause", files["zero_reach_hpp"],
         r"reads no cause, so a denial\s+there is the generic no-agents"),
        ("ConfinedDispatchOutcome banner: workflow reads no cause", files["confined_arms_hpp"],
         r"reads no cause"),
        ("ADR-3011 D1: only during execute()", files["adr3011"], r"only for the duration of that command"),
        ("upgrading note: kept only until the plugin call returns", files["upgrading"],
         r"keeps it only until the plugin call returns"),
        ("changelog fragment: kept only until the plugin call returns", files["fragment"],
         r"keeps it only until the plugin call returns"),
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

    # 8. the evidence row: written before the dispatch is recorded, and failing closed
    at_secrets = body.find("carries_secrets(")
    at_record = body.find("record_command_dispatch(")
    seg = body[at_secrets:at_record] if 0 <= at_secrets < at_record else ""
    if not seg:
        out.append("8: build_classified_command no longer has a carries_secrets( block before record_command_dispatch(")
    else:
        if "audit_store_->log(" not in seg:
            out.append("8: the carries_secrets( block does not write the evidence row (audit_store_->log()")
        if not re.search(r"if \(!recorded\) \{.*?return std::unexpected\(", seg):
            out.append("8: the carries_secrets( block does not refuse when the evidence row was not "
                       "recorded (`if (!recorded) { ... return std::unexpected(`)")

    # 9. a refused secret route is audited at both dispatch sites
    if len(re.findall(r'audit_secret_route_refused\(\s*"dispatch_closure"[^;]*classified->secret_refusals\(\)\s*\)',
                      server)) != 1:
        out.append("9: dispatch_confined must call audit_secret_route_refused(\"dispatch_closure\", ..., "
                   "classified->secret_refusals()) exactly once")
    routes = normalise(files["command_routes.cpp"])
    if len(re.findall(r"deps\.audit_secret_route_refused_fn\(", routes)) != 1 or \
            "classified->secret_refusals() > 0" not in routes:
        out.append("9: /api/command must call deps.audit_secret_route_refused_fn( once, when "
                   "classified->secret_refusals() > 0")

    # 10. the wipe-on-destruction bodies
    if not re.search(r"~ClassifiedCommand\(\) \{ wipe_secrets\(cmd_\); \}", normalise(files["agent_registry.hpp"])):
        out.append("10: ~ClassifiedCommand must be `{ wipe_secrets(cmd_); }`")
    if not re.search(r"~CommandSecrets\(\) \{ zero\(\); \}", normalise(files["command_secrets.hpp"])):
        out.append("10: ~CommandSecrets must be `{ zero(); }`")
    if not re.search(r"~WipeCommandSecretsOnExit\(\) \{ if \(secrets_ != nullptr\) secrets_->wipe\(\); \}",
                     normalise(files["command_secrets.hpp"])):
        out.append("10: ~WipeCommandSecretsOnExit must be `{ if (secrets_ != nullptr) secrets_->wipe(); }`")

    # 11. the post-call wipe is a guard declared before the scope and the call, closed before the flush
    #     (`agent` is normalised in check 5)
    # the guard OPENS the block that the closing braces below end: a hoist above the brace would let the wipe
    # run after the flush and the response writes
    guard = "{ const WipeCommandSecretsOnExit wipe_secrets{secrets};"
    scope = "std::optional<ScopedCommandSecrets> secret_scope;"
    execute = agent.find("route_execute(target,")
    closes = re.search(r"rc = 1; \} \} ctx_impl\.flush_output\(\);", agent)
    if (agent.count(guard) != 1 or agent.count(scope) != 1 or execute < 0
            or not agent.find(guard) < agent.find(scope) < execute
            or not closes or closes.start() < execute or "secrets->wipe()" in agent):
        out.append("11: agent.cpp must open the plugin-call block with `{ const WipeCommandSecretsOnExit wipe_secrets{secrets};` "
                   "once, before `std::optional<ScopedCommandSecrets> secret_scope;` and route_execute(target,, close "
                   "its block before ctx_impl.flush_output(), and hold no hand `secrets->wipe()`")

    # 12. the reference check precedes every site that persists caller parameters. Inventory:
    #     git grep -n "redact_sensitive_instruction_params(\|create_execution(\|create_schedule(" in
    #     server/core/src. The other create_execution callers write a row that was judged when it was
    #     first written; a replay does not judge it again: the rerun copies a stored, redacted row, the
    #     schedule runner copies the stored parameters of a schedule at each fire, and the ports adapter
    #     is the shared instruction execute's own sink.
    redactors = {}
    for name, text in files["server_sources"].items():
        if name == "sensitive_instruction_params.hpp":
            continue
        n = len(re.findall(r"\bredact_sensitive_instruction_params\(", normalise(text)))
        if n:
            redactors[name] = n
    if redactors != {name: len(starts) for name, starts in REFERENCE_SITES.items()}:
        out.append("12: redact_sensitive_instruction_params( call sites changed (found "
                   f"{redactors or 'none'}); a new write path of caller parameters needs its own "
                   "secret_reference_refusal( before it and an entry in REFERENCE_SITES")
    else:
        for name, starts in REFERENCE_SITES.items():
            code = normalise(files["server_sources"][name])
            anchors = [m.start() for m in re.finditer(r"\bredact_sensitive_instruction_params\(", code)]
            for at, (label, start) in zip(anchors, starts):
                begin = code.rfind(start, 0, at)
                if begin < 0 or "secret_reference_refusal(" not in code[begin:at]:
                    out.append(f"12: {name} ({label}): secret_reference_refusal( must come after "
                               f"`{start}` and before redact_sensitive_instruction_params(")
    callers = {}
    for name, text in files["server_sources"].items():
        if name.startswith("schedule_engine") or name.startswith("schedule_store"):
            continue
        n = len(re.findall(r"(?:->|\.)create_schedule\(", normalise(text)))
        if n:
            callers[name] = n
    if callers != {"schedule_routes.cpp": 1}:
        out.append("12: create_schedule must have exactly one call site outside the engine, in "
                   f"schedule_routes.cpp (found {callers or 'none'})")
    else:
        routes = normalise(files["server_sources"]["schedule_routes.cpp"])
        call = routes.find("->create_schedule(")
        begin = routes.rfind("decide_schedule_reference(", 0, call)
        seg = routes[begin:call] if begin >= 0 else ""
        if not ("Verdict::kRefused" in seg and "Verdict::kUnavailable" in seg and seg.count("return;") >= 2):
            out.append("12: schedule_routes.cpp: the refuse and unavailable arms of "
                       "decide_schedule_reference( must return before ->create_schedule(")
        defined = routes.find("ScheduleReferenceDecision decide_schedule_reference(")
        body = routes[defined:routes.find("handle_create_schedule(", defined)] if defined >= 0 else ""
        if "secret_reference_refusal(" not in body:
            out.append("12: decide_schedule_reference must call secret_reference_refusal(")
    return out


def load():
    files = {"server_sources": {}}
    for p in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        files["server_sources"][p.name] = read(p)
    for name in ("server.cpp", "agent_registry.cpp", "agent_registry.hpp", "agent_service_impl.cpp",
                 "dispatch_secrets.hpp", "command_routes.cpp", "rest_api_v1.cpp"):
        files[name] = files["server_sources"][name]
    files["authz_model_hpp"] = files["server_sources"]["authz_model.hpp"]
    files["zero_reach_hpp"] = files["server_sources"]["dispatch_zero_reach.hpp"]
    files["confined_arms_hpp"] = files["server_sources"]["dispatch_confined_arms.hpp"]
    files["server_admin"] = read(ROOT / "docs" / "user-manual" / "server-admin.md")
    files["adr3011"] = read(ROOT / "docs" / "adr" / "3011-agent-secret-delivery.md")
    files["upgrading"] = read(ROOT / "docs" / "user-manual" / "upgrading.md")
    files["fragment"] = read(ROOT / "changelog.d" / "9310-agent-secret-delivery.added.md")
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

    def mutate(self, key, old, new):
        files = load()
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

    def test_the_one_opener_call_moved_out_of_the_definition(self):
        # The call survives in server.cpp (so clause 1 still sees one caller there) but sits in a
        # function placed between the first call site and the definition, where a span that starts
        # at the first call site would still contain it.
        head = "    std::expected<detail::ClassifiedCommand, detail::DispatchDenial> build_classified_command("
        files = self.mutate("server.cpp", "plugin_config_store_->open_secret_for_dispatch(p, k)",
                            "plugin_config_store_->open_other(p, k)")
        text = files["server.cpp"]
        self.assertEqual(text.count(head), 1, "stale mutation: definition head not found once")
        files["server.cpp"] = files["server_sources"]["server.cpp"] = text.replace(
            head, "    void stray() { store->open_secret_for_dispatch(a, b); }\n" + head)
        self.assertIn("1: the one open_secret_for_dispatch caller is not inside build_classified_command",
                      problems(files))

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

    def test_removing_ONE_gateway_refusal_is_caught(self):
        # Each of the three sites in turn: the old gate renamed every site at once, so removing one
        # passed (a neighbouring site or the function definition satisfied a wide window).
        marker = 'if (refuse_secret_route(cmd, metrics_, agent_id, "gateway_route"))'
        for n in range(3):
            files = load()
            text = files["agent_registry.cpp"]
            at = -1
            for _ in range(n + 1):
                at = text.index(marker, at + 1)  # raises (a loud, stale mutation) when a site is gone
            files["agent_registry.cpp"] = text[:at] + "if (false)" + text[at + len(marker):]
            self.assertTrue(any(p.startswith("3:") for p in problems(files)),
                            f"removing gateway refusal site {n + 1} was not caught")

    def test_unbound_refusal_after_the_write(self):
        files = self.mutate("agent_registry.cpp", "if (!identity_bound && refuse_secret_route(",
                            "if (!identity_bound && refuse_other(")
        self.assertTrue(any(p.startswith("3:") for p in problems(files)))

    def test_evidence_row_not_failing_closed(self):
        files = self.mutate("server.cpp", "if (!recorded) {", "if (false) {")
        self.assertTrue(any(p.startswith("8:") for p in problems(files)))

    def test_refused_route_not_audited(self):
        files = self.mutate("server.cpp", "classified->secret_refusals());", "0);")
        self.assertTrue(any(p.startswith("9:") for p in problems(files)))
        files = self.mutate("command_routes.cpp", "deps.audit_secret_route_refused_fn(",
                            "deps.audit_unknown_plugin_dispatch_fn(")
        self.assertTrue(any(p.startswith("9:") for p in problems(files)))

    def test_emptied_destructors(self):
        files = self.mutate("agent_registry.hpp", "~ClassifiedCommand() { wipe_secrets(cmd_); }",
                            "~ClassifiedCommand() {}")
        self.assertTrue(any(p.startswith("10:") for p in problems(files)))
        files = self.mutate("command_secrets.hpp", "~CommandSecrets() { zero(); }", "~CommandSecrets() {}")
        self.assertTrue(any(p.startswith("10:") for p in problems(files)))
        files = self.mutate("command_secrets.hpp", "if (secrets_ != nullptr)\n            secrets_->wipe();", "")
        self.assertTrue(any(p.startswith("10:") for p in problems(files)))

    def test_removed_post_call_wipe(self):
        files = self.mutate("agent.cpp", "const WipeCommandSecretsOnExit wipe_secrets{secrets};", "")
        self.assertTrue(any(p.startswith("11:") for p in problems(files)))
        # the hoist: the guard moves above the block's opening brace, so it would wipe after the flush
        files = self.mutate("agent.cpp", "{\n        const WipeCommandSecretsOnExit wipe_secrets{secrets};",
                            "const WipeCommandSecretsOnExit wipe_secrets{secrets};\n        {")
        self.assertTrue(any(p.startswith("11:") for p in problems(files)))
        files = self.mutate("agent.cpp", "rc = 1;\n        }\n        }\n\n        // Flush any buffered output",
                            "rc = 1;\n        }\n        secrets->wipe();\n        }\n\n        // Flush any buffered output")
        self.assertTrue(any(p.startswith("11:") for p in problems(files)))

    def _site_mutations(self):
        """(file, nth redactor call, label) for every REFERENCE_SITES entry, in source order."""
        for name, starts in REFERENCE_SITES.items():
            for nth, (label, _start) in enumerate(starts):
                yield name, nth, label

    def _remove_check_at(self, name, nth, move_below):
        """Rename the refusal call that serves the nth redactor call (or move it after the call)."""
        files = load()
        raw = files["server_sources"][name]
        # blank `//` comments keeping offsets, so offsets found here are valid in the raw text
        code = re.sub(r"//.*", lambda m: " " * len(m.group(0)), raw)
        anchors = [m.start() for m in re.finditer(r"\bredact_sensitive_instruction_params\(", code)]
        at = anchors[nth]
        start = REFERENCE_SITES[name][nth][1]
        begin = code.rfind(start, 0, at)
        self.assertGreaterEqual(begin, 0, f"stale mutation: {start!r} not found before the anchor")
        hit = code.find("secret_reference_refusal(", begin, at)
        self.assertGreaterEqual(hit, 0, "stale mutation: no refusal between the decision and the anchor")
        gone = "secret_reference_removed("
        if move_below:
            # the refusal call text is re-added after the anchor's statement, never before it
            end = code.index(";", at) + 1
            mutated = (raw[:hit] + gone + raw[hit + len("secret_reference_refusal("):end]
                       + " (void)secret_reference_refusal(" + raw[end:])
        else:
            mutated = raw[:hit] + gone + raw[hit + len("secret_reference_refusal("):]
        files["server_sources"][name] = mutated
        return files

    def test_deleting_the_check_at_each_persistence_anchor_is_caught(self):
        for name, nth, label in self._site_mutations():
            found = problems(self._remove_check_at(name, nth, move_below=False))
            self.assertTrue(any(p.startswith("12:") and name in p and label in p for p in found),
                            f"deleting the reference check at {name} ({label}) was not caught: {found}")

    def test_moving_the_check_below_its_anchor_is_caught(self):
        for name, nth, label in self._site_mutations():
            found = problems(self._remove_check_at(name, nth, move_below=True))
            self.assertTrue(any(p.startswith("12:") and name in p and label in p for p in found),
                            f"moving the reference check below {name} ({label}) was not caught: {found}")

    def test_a_new_write_path_of_parameters_is_caught(self):
        files = load()
        files["server_sources"]["rest_api_v1.cpp"] += "\nauto x = redact_sensitive_instruction_params(p);\n"
        self.assertTrue(any(p.startswith("12: redact_sensitive_instruction_params(") for p in problems(files)))

    def test_a_second_create_schedule_call_site_is_caught(self):
        files = load()
        files["server_sources"]["command_routes.cpp"] += "\nauto r = engine->create_schedule(s);\n"
        self.assertTrue(any(p.startswith("12: create_schedule must have exactly one") for p in problems(files)))

    def test_schedule_create_without_its_refusal_arms_is_caught(self):
        for old, new, expected in (
                ("case ScheduleReferenceDecision::Verdict::kUnavailable:",
                 "case ScheduleReferenceDecision::Verdict::kAdmit:", "12: schedule_routes.cpp"),
                ("if (auto refused = detail::secret_reference_refusal(",
                 "if (auto refused = detail::secret_reference_removed(", "12: decide_schedule_reference")):
            files = load()
            text = files["server_sources"]["schedule_routes.cpp"]
            self.assertIn(old, text, f"stale mutation: {old!r}")
            files["server_sources"]["schedule_routes.cpp"] = text.replace(old, new, 1)
            self.assertTrue(any(p.startswith(expected) for p in problems(files)))

    def test_gateway_proto_mirrors_the_field(self):
        files = load()
        key = "gateway:gateway/priv/proto/agent.proto"
        files[key] = files[key].replace("string dispatch_tag = 9;",
                                        "string dispatch_tag = 9;\n  repeated DeliveredSecret secrets = 10;", 1)
        self.assertTrue(any(p.startswith("7:") for p in problems(files)))


if __name__ == "__main__":
    unittest.main(verbosity=1)
