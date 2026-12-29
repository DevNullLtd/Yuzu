#!/usr/bin/env python3
"""Best-effort lexical tripwire for the agent's stop/reconnect path (agents/core/src/agent.cpp):

  1. a command's stagger/delay sleep goes through `sleep_interruptible` (never a bare
     `std::this_thread::sleep_for(std::chrono::seconds(total_delay))`), so it ends within a slice of a
     reconnect or stop;
  2. the reconnect teardown sets `command_pool_closing_` BEFORE `thread_pool_.reset()` (an unset flag
     leaves queued staggered tasks sleeping through the pool destructor);
  3. `execute_command_task` checks `command_pool_closing()` before it starts a task, and a rejected,
     never-started command goes through `reject_unstarted_command` (claim released, REJECTED).

  4. the reserved protective lane (ADR-2005) stays wired: BOTH command-pool constructions pass
     `kReservedProtectiveWorkers`, and the single `submit` site passes `protective_lane`, computed from
     `is_protective_action` (dropping either keeps every unit test green while a queued containment
     action can stall behind stuck ordinary commands).

  5. the reconnect loop's inline final-teardown block arms its own ShutdownDeadlineGuard as its first
     statement, in the block's own scope (the run()-exit guard is not armed yet when that block runs).

The behavioural proof of the slicing is tests/unit/test_interruptible_wait.cpp; this pins the wiring the
unit tests cannot see.

Usage: python3 -I tests/test_agent_stagger_stop_lexical.py
"""
import pathlib
import re
import sys

AGENT = pathlib.Path(__file__).resolve().parent.parent / "agents/core/src/agent.cpp"


_COMMENT_OR_STRING = re.compile(
    r'R"(?P<d>[^()\\\s]{0,16})\(.*?\)(?P=d)"'  # raw string literal, kept whole
    r"|'(?:\\.|[^'\\\n])'"                      # char literal, kept whole (so '\"' opens nothing)
    r'|"(?:\\.|[^"\\\n])*"'                      # string literal, kept whole
    r"|//[^\n]*|/\*.*?\*/",                        # comments
    re.S)


def strip_comments(src):
    """Source with C++ comments blanked; string, raw-string and char literals are kept whole."""
    return _COMMENT_OR_STRING.sub(
        lambda m: " " if m.group(0).startswith(("//", "/*")) else m.group(0), src)


def check(src):
    defects = []
    if re.search(r"std::this_thread::sleep_for\(\s*std::chrono::seconds\(\s*total_delay\s*\)\s*\)", src):
        defects.append("the stagger/delay sleep is a bare, uninterruptible sleep_for")
    if not re.search(r"sleep_interruptible\(\s*std::chrono::seconds\(\s*total_delay\s*\)\s*,\s*\[this\]\s*\{\s*return command_pool_closing\(\);", src):
        defects.append("the stagger/delay sleep does not use sleep_interruptible with command_pool_closing()")
    closing = [m.start() for m in re.finditer(r"command_pool_closing_\.store\(true", src)]
    resets = [m.start() for m in re.finditer(r"\n\s*thread_pool_\.reset\(\);", src)]
    # The reconnect teardown is the LAST reset in the connection loop (the stop path's own reset is
    # earlier in the file and is covered by stop_requested_ inside command_pool_closing()).
    if not closing:
        defects.append("command_pool_closing_ is never set before a pool reset")
    elif not any(0 < r - c < 400 for c in closing for r in resets):
        defects.append("command_pool_closing_.store(true) is not immediately before thread_pool_.reset()")
    # run()'s teardown guard closes the start gate before any plugin is shut down, on EVERY exit.
    if not re.search(r"ShutdownDeadlineGuard watchdog\{kShutdownDeadlineGrace\};[^;]*(?:;\s*//[^\n]*|\n\s*//[^\n]*)*\s*command_pool_closing_\.store\(true", src):
        defects.append("run()'s teardown guard does not set command_pool_closing_ before shutting plugins down")
    # The inline final teardown (before run()'s ScopeExit) has a deadline of its own, in the block's scope.
    if not re.search(r"if \(stop_requested_\.load\(std::memory_order_acquire\)\) \{\s*"
                     r"yuzu::agent::ShutdownDeadlineGuard teardown_watchdog\{kShutdownDeadlineGrace\};\s*"
                     r"quiesce_run_workers\(\);", strip_comments(src)):
        defects.append("the inline final-teardown block does not arm ShutdownDeadlineGuard before it joins the workers "
                       "and shuts the plugins down")
    # The reserved lane (ADR-2005). Matched on comment-stripped source so a comment cannot satisfy a pin.
    code = strip_comments(src)
    pools = re.findall(r"std::make_unique<ThreadPool>\(([^;]*?)\);", code, re.S)
    if len(pools) != 2 or not all(re.search(r"kCommandQueueDepth\s*,\s*kReservedProtectiveWorkers\s*,", p) for p in pools):
        defects.append("a command-pool construction does not pass kReservedProtectiveWorkers "
                       "(expected exactly two make_unique<ThreadPool>, both reserving the protective lane)")
    lane = re.search(r"const bool protective_lane\s*=\s*yuzu::protective::is_protective_action\(\s*cmd\.plugin\(\)\s*,\s*cmd\.action\(\)\s*\);", code)
    if not lane:
        defects.append("protective_lane is not computed from is_protective_action(cmd.plugin(), cmd.action())")
    submits = [m.start() for m in re.finditer(r"thread_pool_\s*->\s*submit\(", code)]
    if len(submits) != 1 or not lane or submits[0] < lane.end():
        defects.append("the single command submit site is missing or precedes protective_lane")
    elif not re.search(r"\}\s*,\s*protective_lane\s*\)\s*;", code[submits[0]:submits[0] + 4000]):
        defects.append("the single command submit site does not pass protective_lane")
    body = re.search(r"void execute_command_task\([^)]*\)\s*\{(.*?)Stagger/delay", src, re.S)
    if (not body or not re.search(r"command_may_start\(\s*cmd\.plugin\(\)\s*,\s*cmd\.action\(\)\s*,\s*command_pool_closing\(\)\s*\)", body.group(1))
            or "reject_unstarted_command" not in body.group(1)):
        defects.append("execute_command_task does not reject an unstarted ordinary command when the pool is closing "
                       "through command_may_start (protective actions are exempt)")
    if not re.search(r"command_may_expire\(\s*cmd\.plugin\(\)\s*,\s*cmd\.action\(\)\s*\)\s*&&\s*cmd\.has_expires_at\(\)", src):
        defects.append("the expiry check is not gated on command_may_expire (a protective action is never rejected as expired)")
    if not re.search(r"protective_runs_while_closing\([^;]*?note_protective_run_closing\(\s*metrics_", src, re.S):
        defects.append("a protective run at a pool close is not counted (note_protective_run_closing)")
    if src.count("yuzu_agent_protective_commands_run_closing_total") < 2:
        defects.append("yuzu_agent_protective_commands_run_closing_total is not described and pre-seeded")
    if not re.search(r"total_delay\s*>\s*0\s*&&\s*command_may_stagger\(\s*cmd\.plugin\(\)\s*,\s*cmd\.action\(\)\s*\)", src):
        defects.append("the stagger/delay sleep is not gated on command_may_stagger (a protective action never sleeps)")
    rej = re.search(r"void reject_unstarted_command\(.*?\n    \}\n", src, re.S)
    if not rej or "release(cmd.command_id())" not in rej.group(0):
        defects.append("reject_unstarted_command does not release the dedup claim")
    return defects


def drop_release_in_reject(src):
    m = re.search(r"void reject_unstarted_command\(.*?\n    \}\n", src, re.S)
    if not m:
        return src
    return src[:m.start()] + m.group(0).replace("release(cmd.command_id())", "erase(cmd.command_id())", 1) + src[m.end():]


def replace_last(src, old, new):
    i = src.rindex(old)
    return src[:i] + new + src[i + len(old):]


def selftest(src):
    mutants = {
        "final teardown has no deadline": src.replace("yuzu::agent::ShutdownDeadlineGuard teardown_watchdog{kShutdownDeadlineGrace};", "", 1),
        "final teardown deadline ends before the teardown": src.replace("yuzu::agent::ShutdownDeadlineGuard teardown_watchdog{kShutdownDeadlineGrace};", "{ yuzu::agent::ShutdownDeadlineGuard teardown_watchdog{kShutdownDeadlineGrace}; }", 1),
        "bare sleep": src.replace("if (!sleep_interruptible(std::chrono::seconds(total_delay),", "std::this_thread::sleep_for(std::chrono::seconds(total_delay)); if (!sleep_interruptible(std::chrono::seconds(0),", 1),
        "no closing flag set": src.replace("command_pool_closing_.store(true, std::memory_order_release);", ""),
        "run() exit guard does not close the gate": src.replace("command_pool_closing_.store(true, std::memory_order_release);", "", 1),
        "first pool drops the reserved lane": src.replace("kCommandQueueDepth,\n                                                         kReservedProtectiveWorkers, pool_gauge_);", "kCommandQueueDepth,\n                                                         0, pool_gauge_);", 1),
        "reconnect pool drops the reserved lane": replace_last(src, "kReservedProtectiveWorkers, pool_gauge_);", "0, pool_gauge_);"),
        "submit drops protective_lane": src.replace("}, protective_lane);", "});", 1),
        "lane not from is_protective_action": src.replace("yuzu::protective::is_protective_action(cmd.plugin(), cmd.action());", "false;", 1),
        "lane pin satisfied only by a comment": src.replace("}, protective_lane);", "}); // }, protective_lane);", 1),
        "lane computed only in a comment": src.replace("const bool protective_lane =", "const bool protective_lane_x = false; // const bool protective_lane =", 1),
        "char-literal decoy satisfies the submit pin": src.replace("}, protective_lane);", "}); char q = '\"'; // }, protective_lane); \"", 1),
        "no start check": src.replace("if (!command_may_start(cmd.plugin(), cmd.action(), command_pool_closing())) {", "if (false) {", 1),
        "reject drops the claim release": drop_release_in_reject(src),
        "protective exemption dropped": src.replace("command_may_start(cmd.plugin(), cmd.action(), command_pool_closing())", "command_pool_closing()", 1),
        "protective expires": src.replace("command_may_expire(cmd.plugin(), cmd.action()) && ", "", 1),
        "closing run not counted": src.replace("note_protective_run_closing(metrics_, protective_closing_runs_)", "false", 1),
        "closing counter not pre-seeded": src.replace('metrics_.counter("yuzu_agent_protective_commands_run_closing_total");', "", 1),
        "protective sleeps a stagger": src.replace(" && command_may_stagger(cmd.plugin(), cmd.action())", "", 1),
    }
    for name, mutated in mutants.items():
        if mutated == src:
            print(f"SELFTEST SETUP FAILED: '{name}' did not change the source")
            return 1
        if not check(mutated):
            print(f"SELFTEST FAILED: mutation '{name}' was not caught")
            return 1
    return 0


def main():
    src = AGENT.read_text(encoding="utf-8")
    defects = check(src)
    for d in defects:
        print("FAIL:", d)
    if defects:
        return 1
    if selftest(src):
        return 1
    print("agent stagger/stop wiring lexical gate OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
