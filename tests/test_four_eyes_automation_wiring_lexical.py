#!/usr/bin/env python3
"""Four-eyes P2 static lexical gate: server.cpp keeps handing the automations their four-eyes seam.

The five automations that four-eyes refuses while enforcing (ADR-1009, owner ruling D2 A) are each
given the refusal seam at ONE place in server.cpp. Every unit test builds its own seam, and an
automation built without one is no longer stopped early (`ask_four_eyes` answers nullopt for an
unset seam): only the chokepoint refuses it, at send, after any claim or state write, so a dropped
line would lose the typed refusal without any test noticing. This gate pins the statements
lexically.

Required statements (each is one requirement id below):
  * seam-body         `four_eyes_refusal_fn()`'s own body returns the chokepoint's own refusal,
                      `four_eyes_automation_refusal(capability_registry_, plugin, action,
                      four_eyes_mode())`;
  * schedule-runner   the `ScheduleRunner::Deps` carries `.four_eyes_refusal = four_eyes_refusal_fn()`;
  * outbox-delivery   the `CommandOutboxDelivery::Deps` carries the same;
  * policy-evaluator  the `PolicyEvaluator::Deps` carries the same;
  * deployment        `deployment_routes_->set_four_eyes_refusal(four_eyes_refusal_fn(), &metrics_)`;
  * workflow          `wf_deps.four_eyes_refusal = four_eyes_refusal_fn()` (legacy workflow execute);
  * mcp               `mcp_server_->set_four_eyes_refusal_fn(four_eyes_refusal_fn())`;
  * preseed           the refusal metric is pre-seeded over `kFourEyesAutomations`, and inside that
                      loop (preseed-reasons, preseed-counter) over both reasons by the full
                      `metrics_.counter(kFourEyesAutomationRefusedMetric, ...)` statement;
  * dry-run-cause     the shared dry run (`authorize_dispatch`) answers a four-eyes refusal through
                      `four_eyes_denial_or_kill_switch`, with a reader that is
                      `kill_switch_read_as_off(kill_switch_decision_checked(...))` (Fable F1: a switched-off pair answers
                      `kill_switched`, a failed switch read keeps the four-eyes reason).

Comments are stripped (the scanner of tests/test_policy_dispatch_wiring_lexical.py) and all
whitespace removed before matching. Lexical only: it cannot see a statement in a branch that never
runs. `--selftest` removes each required statement in memory and requires the gate to name it.

Usage: python3 -I tests/test_four_eyes_automation_wiring_lexical.py [--selftest]
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_policy_dispatch_wiring_lexical import strip_comments  # noqa: E402

REPO_ROOT = os.path.dirname(HERE)
SERVER_CPP = os.path.join("server", "core", "src", "server.cpp")
TAG = "test_four_eyes_automation_wiring_lexical"
SEAM = ".four_eyes_refusal=four_eyes_refusal_fn(),"
SEAM_FN = "four_eyes_refusal_fn(){"
SEAM_RETURN = ("returnyuzu::server::four_eyes_automation_refusal(capability_registry_,plugin,action,"
               "four_eyes_mode());")
PRESEED_LOOP = "for(constautoautomation:yuzu::server::kFourEyesAutomations)"
PRESEED_WINDOW = 700  # the loop body follows the header within this many squashed characters
PRESEED_REASONS = ("for(constautoreason:{detail::DispatchDenialReason::SecondPersonRequired,"
                   "detail::DispatchDenialReason::FourEyesStateUnknown})")
PRESEED_COUNTER = ('metrics_.counter(yuzu::server::kFourEyesAutomationRefusedMetric,'
                   '{{"automation",std::string(automation)},'
                   '{"reason",std::string(detail::to_string(reason))}});')


def squash(text: str) -> str:
    return re.sub(r"\s+", "", strip_comments(text))


def block(src: str, opener: str) -> str | None:
    """The brace-balanced initializer that starts at `opener` (which ends in '{'), or None."""
    start = src.find(opener)
    if start < 0:
        return None
    depth = 0
    for i in range(start + len(opener) - 1, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    return None


def check(src: str) -> list[str]:
    failures: list[str] = []
    seam = block(src, SEAM_FN)
    if seam is None or SEAM_RETURN not in seam:
        failures.append("seam-body")
    for rid, opener in (("schedule-runner", "ScheduleRunner::Deps{"),
                        ("outbox-delivery", "CommandOutboxDelivery::Deps{"),
                        ("policy-evaluator", "PolicyEvaluator::Deps{")):
        b = block(src, opener)
        if b is None or SEAM not in b:
            failures.append(rid)
    if "deployment_routes_->set_four_eyes_refusal(four_eyes_refusal_fn(),&metrics_);" not in src:
        failures.append("deployment")
    if "wf_deps.four_eyes_refusal=four_eyes_refusal_fn();" not in src:
        failures.append("workflow")
    if "mcp_server_->set_four_eyes_refusal_fn(four_eyes_refusal_fn());" not in src:
        failures.append("mcp")
    at = src.find(PRESEED_LOOP)
    if at < 0:
        failures.append("preseed")
    else:
        window = src[at : at + PRESEED_WINDOW]
        if PRESEED_REASONS not in window:
            failures.append("preseed-reasons")
        if PRESEED_COUNTER not in window:
            failures.append("preseed-counter")
    if ("returnstd::unexpected(yuzu::server::detail::four_eyes_denial_or_kill_switch("
            "capability_registry_,plugin,action,std::move(decision.error()),read_as_off));"
            not in src or "returnyuzu::server::detail::kill_switch_read_as_off(plugin_config_store_->kill_switch_decision_checked(p,a));" not in src):
        failures.append("dry-run-cause")
    return failures


MUTATIONS = {
    "seam-body": ("four_eyes_mode());", "FourEyesMode::NotEnforcing);"),
    "schedule-runner": ("ScheduleRunner::Deps{", None),
    "outbox-delivery": ("CommandOutboxDelivery::Deps{", None),
    "policy-evaluator": ("PolicyEvaluator::Deps{", None),
    "deployment": ("deployment_routes_->set_four_eyes_refusal(", "deployment_routes_->noop("),
    "workflow": ("wf_deps.four_eyes_refusal=", "wf_deps.noop="),
    "mcp": ("mcp_server_->set_four_eyes_refusal_fn(", "mcp_server_->noop("),
    "preseed": ("yuzu::server::kFourEyesAutomations)", "noop)"),
    "preseed-reasons": ("detail::DispatchDenialReason::FourEyesStateUnknown}", "}"),
    "preseed-counter": ("metrics_.counter(yuzu::server::kFourEyesAutomationRefusedMetric,", "noop("),
    "dry-run-cause": ("detail::four_eyes_denial_or_kill_switch(", "detail::noop("),
}


def mutate(src: str, rid: str) -> str:
    token, repl = MUTATIONS[rid]
    if rid == "seam-body":
        # Inside the function body only: the return moved out of it must be named too.
        b = block(src, SEAM_FN)
        assert b is not None, rid
        return src.replace(b, b.replace(token, repl, 1), 1)
    if rid.startswith("preseed-"):
        # Inside the pre-seed loop only: the same tokens may appear elsewhere in server.cpp.
        at = src.find(PRESEED_LOOP)
        assert at >= 0, rid
        window = src[at : at + PRESEED_WINDOW]
        return src[:at] + window.replace(token, repl, 1) + src[at + PRESEED_WINDOW :]
    if repl is not None:
        return src.replace(token, repl, 1)
    # Drop the seam from that Deps block only.
    b = block(src, token)
    assert b is not None, rid
    return src.replace(b, b.replace(SEAM, "", 1), 1)


def main() -> int:
    with open(os.path.join(REPO_ROOT, SERVER_CPP), encoding="utf-8") as f:
        src = squash(f.read())
    failures = check(src)
    if failures:
        for rid in failures:
            print(f"{TAG}: FAIL {rid}: {SERVER_CPP} no longer carries the four-eyes P2 wiring "
                  f"statement (see this file's docstring)", file=sys.stderr)
        return 1
    if "--selftest" in sys.argv[1:]:
        for rid in MUTATIONS:
            named = check(mutate(src, rid))
            if named != [rid]:
                print(f"{TAG}: SELFTEST FAIL {rid}: mutation named {named}", file=sys.stderr)
                return 1
        print(f"{TAG}: selftest OK ({len(MUTATIONS)} mutations, each named)")
        return 0
    print(f"{TAG}: OK ({len(MUTATIONS)} statements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
