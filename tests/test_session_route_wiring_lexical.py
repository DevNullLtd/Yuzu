#!/usr/bin/env python3
"""Lexical gate: a user-session action reaches the bridge through ONE route, and the bridge's
OS calls stay in their bounded files (docs/user-session-bridge.md).

The bridge's guarantee is that a plugin action flagged as a session action NEVER runs in the agent
daemon: the daemon sends it to a helper in the user's session, and answers `not_reachable` when
there is none. That holds only while every plugin execute() call goes through ONE function, and the
rest of the wiring around it stays put. Nothing exercises these seams together in a unit test (a
second call site, a reordered shutdown or a re-sent handle that precedes the replay all leave every
unit test green), so this gate pins them in agents/core/src (comments stripped, whitespace
collapsed, so wrapping and comment text can neither satisfy nor break a check):

  * `->execute(` is spelled exactly once under agents/core/src, inside route_execute (agent.cpp)
    (a null check of the pointer, `!descriptor->execute`, is not a call);
  * `RouteMode::helper` is named only in agent.cpp (the helper's dispatch shim) and
    session_helper.cpp, and agent.cpp does name it;
  * the duplicate-delivery branch asks the bridge for its handle rows (replay_rows) before it
    writes the terminal answer (dup_resp);
  * the bridge is stopped before BOTH plugin shutdown loops (the run() exit guard and the final
    stop), and there are exactly two such loops: a third is a new shutdown path that needs a stop;
  * the Task Scheduler's RunEx appears only in win_session_task.cpp, and LookupAccountName only in
    win_account_sid.cpp and process_enum.cpp (each on its own bounded driver, ADR-3008);
  * no session_*, win_* or mac_* file in agents/core/src calls bounded_call directly (they go
    through the shared bounded driver);
  * the macOS helper's launchctl start, kick_session_helper, is spelled only in
    mac_session_trigger.{hpp,cpp} and its one caller, session_bridge_mac.mm, and the launchctl verb
    `kickstart` only in session_bridge_mac_rules.hpp (the command line it builds);
  * GetNamedPipeClientProcessId appears nowhere under agents/ (R4: the pipe client is identified
    by its session id and the pipe's access list, never by a process id, which can be reused).

A backslash at the end of a line joins it to the next (translation phase 2), so line splices are
undone before anything is matched: a name split across two lines is one name.

GREP LIMIT: lexical. It cannot see a call made through a function pointer or a macro, a statement
that is present but sits in a branch that never runs, or a name built at run time (review-enforced).
`--selftest` mutates the real sources in memory, one rule at a time, and requires the gate to name
each one, so a stale pattern fails loudly instead of passing vacuously.

Usage: python3 -I tests/test_session_route_wiring_lexical.py [--selftest]
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
CORE_SRC = "agents/core/src"
AGENT_CPP = f"{CORE_SRC}/agent.cpp"
SESSION_HELPER_CPP = f"{CORE_SRC}/session_helper.cpp"
WIN_SESSION_TASK_CPP = f"{CORE_SRC}/win_session_task.cpp"
WIN_ACCOUNT_SID_CPP = f"{CORE_SRC}/win_account_sid.cpp"
PROCESS_ENUM_CPP = f"{CORE_SRC}/process_enum.cpp"
MAC_TRIGGER_CPP = f"{CORE_SRC}/mac_session_trigger.cpp"
MAC_TRIGGER_HPP = f"{CORE_SRC}/mac_session_trigger.hpp"
MAC_BACKEND_MM = f"{CORE_SRC}/session_bridge_mac.mm"
MAC_RULES_HPP = f"{CORE_SRC}/session_bridge_mac_rules.hpp"
PIPE_PID = "GetNamedPipeClientProcessId"
HINT = (" (this gate pins the user-session bridge's single route and bounded OS calls; if the code "
        "was legitimately restructured, update tests/test_session_route_wiring_lexical.py and "
        "docs/user-session-bridge.md)")

# The comment-free, whitespace-collapsed text the sibling #4990 gate already uses: one scanner.
_spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
_sib = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _sib
_spec.loader.exec_module(_sib)
canonical = _sib.canonical

_SRC_EXTS = (".cpp", ".hpp", ".h", ".cc", ".mm")
_NOT_ID = r"(?<![A-Za-z0-9_])"  # a whole identifier, never the tail of a longer one
_EXECUTE = re.compile(r"(?:->|\.)execute\(")
_ROUTE_FN = re.compile(r"int route_execute\(")
_RUNEX = re.compile(_NOT_ID + r"RunEx(?![A-Za-z0-9_])")
_LOOKUP = re.compile(_NOT_ID + r"LookupAccountName[A-Za-z0-9_]*")
_BOUNDED_CALL = re.compile(_NOT_ID + r"bounded_call(?:_ex)?(?:<[^>]*>)?\(")
_KICK = re.compile(_NOT_ID + r"kick_session_helper(?![A-Za-z0-9_])")
_KICKSTART_WORD = re.compile(_NOT_ID + r"kickstart(?![A-Za-z0-9_])")
_PIPE_PID = re.compile(_NOT_ID + PIPE_PID + r"(?![A-Za-z0-9_])")
_SHUTDOWN_LOOP = r"for\(auto&handle:plugins_\)\{if\(handle\.descriptor\(\)->shutdown\)"
# `(?:(?!X).)*?`: any text up to, but never across, X.
_NOT_LOOP = r"(?:(?!for\(auto&handle:plugins_\)).)*?"
# Each row: (id, pattern over the canonical text of agent.cpp, why). DOTALL.
REQUIRED_AGENT: list[tuple[str, str, str]] = [
    ("replay-before-write",
     r"if\(decision\.action!=DedupAction::Proceed\)\{(?:(?!stream->Write\(dup_resp).)*?"
     r"->replay_rows\((?:(?!continue;).)*?stream->Write\(dup_resp,",
     "the duplicate-delivery branch must re-send a stream's handle rows before the terminal answer"),
    ("stop-before-exit-loop",
     r"ScopeExit cleanup\{\[this\]\(\)\{" + _NOT_LOOP + r"stop_session_bridge\(\);" + _NOT_LOOP
     + _SHUTDOWN_LOOP,
     "the run() exit guard stops the bridge before it shuts any plugin down"),
    ("stop-before-final-loop",
     r"drain_detached_collectors_or_exit\(\);stop_session_bridge\(\);trigger_engine_\.stop\(\);"
     + _SHUTDOWN_LOOP,
     "the final stop stops the bridge before the plugin shutdown loop"),
]


def splice(raw: str) -> str:
    """Undo backslash-newline (and backslash CR-LF) line splices, as C++ translation phase 2 does."""
    return raw.replace("\\\r\n", "").replace("\\\n", "")


def scan_text(rel: str, raw: str) -> str | None:
    """The canonical text the gate checks for one file, or None when the gate does not read it:
    a file under agents/core/src, or any file whose spliced text spells the pipe process-id call."""
    spliced = splice(raw)
    if rel.startswith(CORE_SRC + "/") or PIPE_PID in spliced:
        return canonical(spliced)
    return None


def load(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text}: every source under agents/core/src, and any
    other file under agents/ whose raw text spells the pipe process-id call."""
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(os.path.join(root, "agents")):
        for name in files:
            if not name.endswith(_SRC_EXTS):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            with open(full, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            text = scan_text(rel, raw)
            if text is not None:
                out[rel] = text
    return out


def function_body(text: str, signature: re.Pattern[str]) -> str | None:
    """The text between the braces of the first function whose signature matches, or None. Braces
    inside string and character literals are skipped."""
    m = signature.search(text)
    if not m:
        return None
    start = text.find("{", m.end())
    if start < 0:
        return None
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return None


def problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated rule as (id, message); empty when the gate holds."""
    found: list[tuple[str, str]] = []
    core = {p: t for p, t in texts.items() if p.startswith(CORE_SRC + "/")}

    # One execute call site, inside route_execute.
    sites = {p: len(_EXECUTE.findall(t)) for p, t in core.items() if _EXECUTE.search(t)}
    body = function_body(core.get(AGENT_CPP, ""), _ROUTE_FN)
    if sum(sites.values()) != 1 or AGENT_CPP not in sites or body is None or len(_EXECUTE.findall(body)) != 1:
        found.append(("execute-site", f"`->execute(` must be spelled exactly once under {CORE_SRC}, "
                      f"inside route_execute in {AGENT_CPP} (found {sites}){HINT}"))

    # RouteMode::helper only in the helper's two files, and the shim names it.
    for path, text in sorted(core.items()):
        if "RouteMode::helper" in text and path not in (AGENT_CPP, SESSION_HELPER_CPP):
            found.append(("helper-mode", f"{path} names RouteMode::helper; only agent.cpp and "
                          f"session_helper.cpp may{HINT}"))
    if "RouteMode::helper" not in core.get(AGENT_CPP, ""):
        found.append(("helper-mode", f"{AGENT_CPP} does not name RouteMode::helper: the session "
                      f"helper's dispatch has no route{HINT}"))

    # Handle replay and the bridge stop, in agent.cpp.
    agent = core.get(AGENT_CPP, "")
    for rid, pattern, why in REQUIRED_AGENT:
        if not re.search(pattern, agent, re.DOTALL):
            found.append((rid, f"{AGENT_CPP} does not hold this ordering: {why}{HINT}"))
    loops = len(re.findall(_SHUTDOWN_LOOP, agent))
    if loops != 2:
        found.append(("two-shutdown-loops", f"{AGENT_CPP} has {loops} plugin shutdown loops, expected "
                      f"2: each needs the bridge stopped before it{HINT}"))

    # Bounded OS calls stay in their own files.
    for path, text in sorted(core.items()):
        if _RUNEX.search(text) and path != WIN_SESSION_TASK_CPP:
            found.append(("runex-only", f"{path} spells RunEx; only win_session_task.cpp may{HINT}"))
        if _LOOKUP.search(text) and path not in (WIN_ACCOUNT_SID_CPP, PROCESS_ENUM_CPP):
            found.append(("lookup-only", f"{path} spells LookupAccountName; only win_account_sid.cpp "
                          f"and process_enum.cpp may{HINT}"))
        base = path.rsplit("/", 1)[-1]
        if base.startswith(("session_", "win_", "mac_")) and _BOUNDED_CALL.search(text):
            found.append(("no-bounded-call", f"{path} calls bounded_call directly; the session, "
                          f"win_ and mac_ files use the shared bounded driver (ADR-3008){HINT}"))
        if _KICK.search(text) and path not in (MAC_TRIGGER_CPP, MAC_TRIGGER_HPP, MAC_BACKEND_MM):
            found.append(("kick-only", f"{path} spells kick_session_helper; only mac_session_trigger.* "
                          f"and session_bridge_mac.mm may{HINT}"))
        if _KICKSTART_WORD.search(text) and path != MAC_RULES_HPP:
            found.append(("kick-only", f"{path} spells the launchctl verb kickstart; only "
                          f"session_bridge_mac_rules.hpp (the command line it builds) may{HINT}"))
    if not _KICK.search(core.get(MAC_TRIGGER_CPP, "")):
        found.append(("kick-only", f"{MAC_TRIGGER_CPP} does not spell kick_session_helper: this pin is "
                      f"stale{HINT}"))
    if not _KICKSTART_WORD.search(core.get(MAC_RULES_HPP, "")):
        found.append(("kick-only", f"{MAC_RULES_HPP} does not spell kickstart: this pin is stale{HINT}"))
    if not _RUNEX.search(core.get(WIN_SESSION_TASK_CPP, "")):
        found.append(("runex-only", f"{WIN_SESSION_TASK_CPP} does not spell RunEx: this pin is stale{HINT}"))
    if not _LOOKUP.search(core.get(WIN_ACCOUNT_SID_CPP, "")):
        found.append(("lookup-only", f"{WIN_ACCOUNT_SID_CPP} does not spell LookupAccountName: this "
                      f"pin is stale{HINT}"))

    # The task is stored with the descriptor the code gives it: without TASK_DONT_ADD_PRINCIPAL_ACE the
    # scheduler adds a read entry for the task's principal (the Users group).
    if not re.search(r"RegisterTaskDefinition\([^;]*TASK_DONT_ADD_PRINCIPAL_ACE", core.get(WIN_SESSION_TASK_CPP, "")):
        found.append(("task-own-descriptor", f"{WIN_SESSION_TASK_CPP} registers the task without "
                      f"TASK_DONT_ADD_PRINCIPAL_ACE: the scheduler would add a Users read entry{HINT}"))

    # R4: no pipe process-id check anywhere under agents/.
    for path, text in sorted(texts.items()):
        if _PIPE_PID.search(text):
            found.append(("no-pipe-pid", f"{path} spells {PIPE_PID}: the pipe client is identified by "
                          f"its session id and the pipe's access list, never a process id (R4){HINT}"))
    return found


def selftest() -> int:
    """Mutate the real sources in memory (nothing on disk is touched) and require each mutation named."""
    failures: list[str] = []

    def expect(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)
            print(f"FAIL: {what}", file=sys.stderr)

    def ids(texts: dict[str, str]) -> set[str]:
        return {rid for rid, _ in problems(texts)}

    def mutated(base: dict[str, str], path: str, fn) -> dict[str, str]:
        text = base.get(path, "")
        new = fn(text)
        expect(new != text or path not in base, f"selftest mutation of {path} changed nothing (stale pattern)")
        return dict(base, **{path: new})

    base = load()
    expect(problems(base) == [], "the real tree must pass the gate: " + "; ".join(m for _, m in problems(base)))
    core_other = f"{CORE_SRC}/session_bridge.cpp"

    expect("execute-site" in ids(mutated(base, core_other, lambda t: t + canonical("void f(){d->execute(1);}"))),
           "execute-site: a second ->execute call site was NOT detected")
    expect("execute-site" in ids(mutated(base, AGENT_CPP, lambda t: t.replace("descriptor->execute(", "descriptor->run(", 1))),
           "execute-site: removing the one call was NOT detected")
    expect("execute-site" in ids(mutated(base, AGENT_CPP, lambda t: t + canonical("void g(){x->execute(1);}"))),
           "execute-site: a second call in agent.cpp outside route_execute was NOT detected")
    expect("execute-site" not in ids(dict(base, **{core_other: base[core_other] + canonical("// d->execute(1);")})),
           "execute-site: a comment mention must not count")
    expect("execute-site" not in ids(mutated(base, core_other, lambda t: t + canonical("bool n(){return !d->execute;}"))),
           "execute-site: a null check of the pointer must not count")

    expect("helper-mode" in ids(mutated(base, core_other, lambda t: t + canonical("auto m=RouteMode::helper;"))),
           "helper-mode: RouteMode::helper named in another file was NOT detected")
    expect("helper-mode" in ids(mutated(base, AGENT_CPP, lambda t: t.replace("RouteMode::helper", "RouteMode::daemon"))),
           "helper-mode: the helper shim not naming it was NOT detected")

    expect("replay-before-write" in ids(mutated(base, AGENT_CPP, lambda t: t.replace("->replay_rows(", "->rows_for(", 1))),
           "replay-before-write: deleting the replay call was NOT detected")
    expect("replay-before-write" in ids(mutated(
        base, AGENT_CPP,
        lambda t: t.replace("std::string handle_rows;", "stream->Write(dup_resp,grpc::WriteOptions());std::string handle_rows;", 1))),
        "replay-before-write: writing dup_resp before the replay was NOT detected")

    exit_stop = "command_pool_closing_.store(true,std::memory_order_release);stop_session_bridge();"
    expect("stop-before-exit-loop" in ids(mutated(base, AGENT_CPP, lambda t: t.replace(exit_stop, exit_stop.replace("stop_session_bridge();", ""), 1))),
           "stop-before-exit-loop: deleting the run() exit guard's stop was NOT detected")
    final_stop = "drain_detached_collectors_or_exit();stop_session_bridge();trigger_engine_.stop();"
    expect("stop-before-final-loop" in ids(mutated(base, AGENT_CPP, lambda t: t.replace(final_stop, final_stop.replace("stop_session_bridge();", ""), 1))),
           "stop-before-final-loop: deleting the final stop's stop was NOT detected")
    expect("two-shutdown-loops" in ids(mutated(
        base, AGENT_CPP,
        lambda t: t + canonical("void h(){for(auto& handle: plugins_){if(handle.descriptor()->shutdown){}}}"))),
        "two-shutdown-loops: a third shutdown loop was NOT detected")

    expect("runex-only" in ids(mutated(base, f"{CORE_SRC}/session_bridge_win.cpp", lambda t: t + canonical("void r(){t->RunEx(0);}"))),
           "runex-only: RunEx in another file was NOT detected")
    expect("runex-only" in ids(mutated(base, WIN_SESSION_TASK_CPP, lambda t: t.replace("RunEx", "Run"))),
           "runex-only: RunEx gone from its file (stale pin) was NOT detected")
    expect("runex-only" not in ids(mutated(base, core_other, lambda t: t + canonical("void r(){RunExtra(0);}"))),
           "runex-only: a longer identifier must not count")
    expect("task-own-descriptor" in ids(mutated(base, WIN_SESSION_TASK_CPP, lambda t: t.replace("TASK_DONT_ADD_PRINCIPAL_ACE", "0"))),
           "task-own-descriptor: registering the task without the flag was NOT detected")
    expect("lookup-only" in ids(mutated(base, f"{CORE_SRC}/session_bridge_win.cpp", lambda t: t + canonical("void l(){::LookupAccountNameW(0);}"))),
           "lookup-only: LookupAccountName in another file was NOT detected")
    expect("no-bounded-call" in ids(mutated(base, WIN_SESSION_TASK_CPP, lambda t: t + canonical("void b(){yuzu::shared::bounded_call(1,f);}"))),
           "no-bounded-call: a direct bounded_call in a session or win file was NOT detected")
    expect("no-bounded-call" in ids(mutated(base, f"{CORE_SRC}/win_wts_sessions.cpp", lambda t: t + canonical("void b(){bounded_call_ex(1,f);}"))),
           "no-bounded-call: a direct bounded_call_ex in an existing win_ file was NOT detected")
    expect("no-bounded-call" not in ids(mutated(base, f"{CORE_SRC}/passwd_lookup.cpp", lambda t: t + canonical("void b(){bounded_call(1,f);}"))),
           "no-bounded-call: a file outside session_ and win_ must not be flagged")

    expect("no-bounded-call" in ids(mutated(base, f"{CORE_SRC}/mac_gui_sessions.cpp", lambda t: t + canonical("void b(){bounded_call(1,f);}"))),
           "no-bounded-call: a direct bounded_call in a mac_ file was NOT detected")

    expect("kick-only" in ids(mutated(base, core_other, lambda t: t + canonical("void k(){kick_session_helper(1,d);}"))),
           "kick-only: kick_session_helper in another file was NOT detected")
    expect("kick-only" in ids(mutated(base, core_other, lambda t: t + canonical('const char*k="kickstart";'))),
           "kick-only: the launchctl verb in another file was NOT detected")
    expect("kick-only" in ids(mutated(base, MAC_TRIGGER_CPP, lambda t: t.replace("kick_session_helper", "start_helper"))),
           "kick-only: kick_session_helper gone from its file (stale pin) was NOT detected")
    expect("kick-only" in ids(mutated(base, MAC_RULES_HPP, lambda t: t.replace('"kickstart"', '"kick"'))),
           "kick-only: the verb gone from the rules header (stale pin) was NOT detected")
    expect("kick-only" not in ids(mutated(base, core_other, lambda t: t + canonical("void k(){kick_session_helper_x(1);}"))),
           "kick-only: a longer identifier must not count")
    split_kick = scan_text(core_other, "void k(){kick_session_hel\\\nper(1,d);}")
    expect(split_kick is not None and "kick-only" in ids(dict(base, **{core_other: base[core_other] + split_kick})),
           "kick-only: kick_session_helper split by a backslash-newline was NOT detected")

    plugin = "agents/plugins/fixture/src/fixture.cpp"
    expect("no-pipe-pid" in ids(dict(base, **{plugin: canonical("void p(){GetNamedPipeClientProcessId(h,&pid);}")})),
           "no-pipe-pid: the pipe process-id call in a plugin was NOT detected")
    expect("no-pipe-pid" in ids(mutated(base, core_other, lambda t: t + canonical("void p(){::GetNamedPipeClientProcessId(h,&pid);}"))),
           "no-pipe-pid: the pipe process-id call in agent core was NOT detected")
    expect("no-pipe-pid" not in ids(dict(base, **{plugin: canonical("// GetNamedPipeClientProcessId\nvoid q(){GetNamedPipeClientSessionId(h,&s);}")})),
           "no-pipe-pid: a comment, or the session-id call, must not count")

    split_pid = scan_text(plugin, "void p(){GetNamedPipeClientProce\\\nssId(h,&pid);}")
    expect(split_pid is not None and "no-pipe-pid" in ids(dict(base, **{plugin: split_pid})),
           "no-pipe-pid: a pipe process-id call split by a backslash-newline was NOT detected")
    split_runex = scan_text(core_other, "void r(){t->Run\\\r\nEx(0);}")
    expect(split_runex is not None and "runex-only" in ids(dict(base, **{core_other: base[core_other] + split_runex})),
           "runex-only: RunEx split by a backslash CR-LF in a core file was NOT detected")
    expect(scan_text(plugin, "int GetNamedPipeClientProce;\nint ssId;") is None,
           "splice: a plain newline must join nothing")

    print(f"selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    found = problems(load())
    for rid, msg in found:
        print(f"FAIL [{rid}]: {msg}", file=sys.stderr)
    if found:
        return 1
    print("test_session_route_wiring_lexical: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
