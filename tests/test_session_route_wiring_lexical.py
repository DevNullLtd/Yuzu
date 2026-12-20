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
    by its session id and the pipe's access list, never by a process id, which can be reused); the
    XPC twins xpc_connection_get_pid and audit_token_to_pid likewise (the macOS peer is proved by
    the listener's code-signing requirement and the audit session id);
  * the XPC connection calls (xpc_connection_create_mach_service, xpc_connection_create,
    bootstrap_look_up) are spelled only in session_bridge_mac.mm; the blocking xpc send
    (xpc_connection_send_message_with_reply_sync) nowhere under agents/, and the reply-block form
    only in that file;
  * every Objective-C block literal in a macOS bridge or form file (agents/core/src/*.mm and
    agents/plugins/interaction/src/*.mm) starts its body with contained(...): nothing thrown
    reaches the XPC library or the dispatch queue;
  * the macOS backend's identity checks keep their order (ADR-3003): the listener's code-signing
    requirement is set before the listener is activated, start_helper derives the requirement (and
    answers peer_identity_unset when the build has none) before it makes a listener or runs
    launchctl, accept_peer reads the peer's user id and audit session id from the public getters,
    and the helper sends its knock before it runs the loop;
  * the build option macos_session_peer_identity defaults to the empty string (every helper
    refused), and no workflow, script or packaging file passes the development value `adhoc`
    (read after line splices, so a name split by a backslash-newline is one name);
  * release.yml verifies the signed helper against the very requirement the agent compiles in (the
    text of session_bridge_mac_rules.hpp with the Team ID filled), signs it under the identifier
    the requirement names, and passes the option from the notarization Team ID secret.

  * the Linux backend (ADR-3003, Linux Update): the per-start socket's `rendezvous_accept` and the
    helper's `dial_rendezvous` are spelled only in session_bridge_linux.{hpp,cpp}; SO_PEERCRED and
    SO_PEERPIDFD appear under agents/core/src only in session_bridge_linux.cpp; start_helper asks the
    kernel gate (peer_pidfd_supported) before it calls rendezvous_accept; the socket is bound, made mode
    0666, put to listen and only then renamed to its published name; republish renames that name to the
    staging name and back again; probe_peer reads the peer's
    credential, then its pidfd, then its cgroup, and polls the pidfd after the read, so the pid it read
    was not reused; the helper checks the daemon (the connect, the listener's SO_PEERCRED, then
    helper_trusts_daemon, all before dial_rendezvous returns the socket) before run_linux_session_helper
    builds a channel or runs the loop;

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
LINUX_BACKEND_CPP = f"{CORE_SRC}/session_bridge_linux.cpp"
LINUX_BACKEND_HPP = f"{CORE_SRC}/session_bridge_linux.hpp"
PIPE_PID = "GetNamedPipeClientProcessId"
INTERACTION_SRC = "agents/plugins/interaction/src"
OPTIONS_FILE = "meson.options"
PEER_OPTION = "macos_session_peer_identity"
RELEASE_YML = ".github/workflows/release.yml"
# The one pre-existing reader of an audit token's process id: the echo plugin's Endpoint Security
# process events (a kernel event's own process, never an XPC peer). Frozen by file.
AUDIT_PID_FILES = ("agents/plugins/echo/src/echo_proc_es.cpp", "agents/plugins/echo/src/echo_proc_es.hpp")
# Names a file anywhere under agents/ may not spell outside their sanctioned file: a file that spells
# one is read by the gate whatever its directory.
_AGENT_WIDE = (PIPE_PID, "xpc_connection_get_pid", "audit_token_to_pid",
               "xpc_connection_send_message_with_reply", "xpc_connection_create", "bootstrap_look_up",
               "rendezvous_accept", "dial_rendezvous")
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
_XPC_PID = re.compile(_NOT_ID + r"xpc_connection_get_pid(?![A-Za-z0-9_])")
_AUDIT_PID = re.compile(_NOT_ID + r"audit_token_to_pid(?![A-Za-z0-9_])")
_XPC_SYNC = re.compile(_NOT_ID + r"xpc_connection_send_message_with_reply_sync(?![A-Za-z0-9_])")
_XPC_REPLY = re.compile(_NOT_ID + r"xpc_connection_send_message_with_reply(?![A-Za-z0-9_])")
_XPC_CREATE = re.compile(
    _NOT_ID + r"(?:xpc_connection_create_mach_service|xpc_connection_create|bootstrap_look_up)(?![A-Za-z0-9_])")
# An Objective-C block literal, `^(args){` or `^{`, in the comment-free text (whitespace is gone), whose
# body does not start with contained(: the first token of a block body is the containment.
_UNCONTAINED_BLOCK = re.compile(r"\^(?:\([^()]*\))?\{(?!contained\()")
_ADHOC = re.compile(r"(?<![A-Za-z0-9_])adhoc(?![A-Za-z0-9_])")
# The macOS backend's identity order, over the canonical text (spaces gone around punctuation).
_ENSURE_LISTENER = re.compile(_NOT_ID + r"bool ensure_listener\(")
_START_HELPER = re.compile(_NOT_ID + r"start_helper\(const SessionTarget&")
_ACCEPT_PEER = re.compile(_NOT_ID + r"void accept_peer\(")
_RUN_HELPER = re.compile(_NOT_ID + r"int run_mac_session_helper\(")
_SET_REQUIREMENT = re.compile(_NOT_ID + r"xpc_connection_set_peer_code_signing_requirement\(listener\.get\(\),")
_LISTENER_ACTIVATE = re.compile(_NOT_ID + r"listener\.activate\(\)")
# The refused-requirement branch of ensure_listener: it returns before the listener is activated.
_REFUSED_BRANCH = re.compile(r"if\(!accepted\)\{[^{}]*\breturn false;\}")
_PEER_REQ_CALL = re.compile(_NOT_ID + r"peer_requirement\(")
_ENSURE_CALL = re.compile(_NOT_ID + r"ensure_listener\(")
_KNOCK = re.compile(_NOT_ID + r"xpc_connection_send_message\([^;]*xpc_dictionary_create\(nullptr,nullptr,0\)\)")
_LOOP = re.compile(_NOT_ID + r"run_session_helper\(")
_PEER_EUID = re.compile(_NOT_ID + r"xpc_connection_get_euid\(")
_PEER_ASID = re.compile(_NOT_ID + r"xpc_connection_get_asid\(")
# The Linux backend's ordering rules, over the canonical text of session_bridge_linux.cpp.
_LINUX_RENDEZVOUS = re.compile(_NOT_ID + r"rendezvous_accept(?![A-Za-z0-9_])")
_LINUX_DIAL_NAME = re.compile(_NOT_ID + r"dial_rendezvous(?![A-Za-z0-9_])")
_PEER_CRED = re.compile(_NOT_ID + r"SO_PEERCRED(?![A-Za-z0-9_])")
_PEER_PIDFD = re.compile(_NOT_ID + r"SO_PEERPIDFD(?![A-Za-z0-9_])")
_LINUX_START = re.compile(_NOT_ID + r"start_helper\(const SessionTarget&")
_PIDFD_GATE = re.compile(_NOT_ID + r"peer_pidfd_supported\(")
_ACCEPT_CALL = re.compile(_NOT_ID + r"rendezvous_accept\(")
_PUBLISH = re.compile(_NOT_ID + r"std::string publish\(")
_SOCK_BIND = re.compile(_NOT_ID + r"::bind\(")
_SOCK_CHMOD = re.compile(_NOT_ID + r"::chmod\(")
_SOCK_LISTEN = re.compile(_NOT_ID + r"::listen\(")
_SOCK_RENAME = re.compile(_NOT_ID + r"::rename\(")
# The two renames of a re-publish, in `republish`: the published name away, then back.
_REPUBLISH = re.compile(_NOT_ID + r"std::string republish\(")
_SOCK_AWAY = re.compile(_NOT_ID + r"::rename\(published_\.c_str\(\),staging_\.c_str\(\)\)")
_SOCK_BACK = re.compile(_NOT_ID + r"::rename\(staging_\.c_str\(\),published_\.c_str\(\)\)")
_PROBE_PEER = re.compile(_NOT_ID + r"PeerFacts probe_peer\(")
_CGROUP_READ = re.compile(_NOT_ID + r"read_cgroup_of\(")
_PIDFD_POLL = re.compile(_NOT_ID + r"::poll\(")
_DIAL_FN = re.compile(_NOT_ID + r"dial_rendezvous\(std::string_view")
_DIAL_CALL = re.compile(_NOT_ID + r"dial_rendezvous\(")
_DIAL_CONNECT = re.compile(_NOT_ID + r"::connect\(")
_DIAL_TRUST = re.compile(_NOT_ID + r"helper_trusts_daemon\(")
_DIAL_RETURN = re.compile(_NOT_ID + r"return sock;")
_RUN_LINUX_HELPER = re.compile(_NOT_ID + r"int run_linux_session_helper\(")
_UNIX_CHANNEL = re.compile(_NOT_ID + r"UnixChannel(?![A-Za-z0-9_])")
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
    a file under agents/core/src, an Objective-C++ file of the interaction plugin, or any file whose
    spliced text spells a name the gate keeps out of agents/ (the pipe and XPC process-id calls, the
    XPC connection calls)."""
    spliced = splice(raw)
    if (rel.startswith(CORE_SRC + "/") or (rel.startswith(INTERACTION_SRC + "/") and rel.endswith(".mm"))
            or any(name in spliced for name in _AGENT_WIDE)):
        return canonical(spliced)
    return None


def load(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text}: every source under agents/core/src, and any
    other file under agents/ that scan_text reads."""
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
        if base.startswith(("session_", "win_", "mac_", "linux_")) and _BOUNDED_CALL.search(text):
            found.append(("no-bounded-call", f"{path} calls bounded_call directly; the session, "
                          f"win_, mac_ and linux_ files use the shared bounded driver (ADR-3008){HINT}"))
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
        if _XPC_PID.search(text) or (_AUDIT_PID.search(text) and path not in AUDIT_PID_FILES):
            found.append(("no-xpc-pid", f"{path} reads a process id from an XPC peer or an audit token: the "
                          f"macOS peer is proved by the listener's code-signing requirement and its audit "
                          f"session id, never a process id, which can be reused{HINT}"))
        if _XPC_SYNC.search(text):
            found.append(("no-xpc-sync", f"{path} sends an XPC message and blocks for the reply "
                          f"(xpc_connection_send_message_with_reply_sync): every send is bounded by the "
                          f"caller's deadline through the reply block{HINT}"))
        if _XPC_REPLY.search(text) and path != MAC_BACKEND_MM:
            found.append(("no-xpc-sync", f"{path} spells xpc_connection_send_message_with_reply; only "
                          f"{MAC_BACKEND_MM} may{HINT}"))
        if _XPC_CREATE.search(text) and path != MAC_BACKEND_MM:
            found.append(("mach-service-only", f"{path} makes an XPC connection or looks a Mach service up; "
                          f"only {MAC_BACKEND_MM} may{HINT}"))
        if (path.endswith(".mm") and (path.startswith(CORE_SRC + "/") or path.startswith(INTERACTION_SRC + "/"))
                and _UNCONTAINED_BLOCK.search(text)):
            found.append(("mac-block-contained", f"{path} has a block literal whose body does not start "
                          f"with contained(...): an exception thrown in it would reach the XPC library or "
                          f"the dispatch queue{HINT}"))
    backend = texts.get(MAC_BACKEND_MM, "")
    if not _XPC_REPLY.search(backend):
        found.append(("no-xpc-sync", f"{MAC_BACKEND_MM} does not spell xpc_connection_send_message_with_reply: "
                      f"this pin is stale{HINT}"))
    if not _XPC_CREATE.search(backend):
        found.append(("mach-service-only", f"{MAC_BACKEND_MM} makes no XPC connection: this pin is stale{HINT}"))
    if "contained(" not in backend:
        found.append(("mac-block-contained", f"{MAC_BACKEND_MM} never calls contained(): this pin is stale{HINT}"))
    found += backend_order_problems(backend)
    found += linux_problems(texts)
    return found


def _first(body: str, pattern: re.Pattern[str]) -> int:
    """The offset of the first match in `body`, or -1."""
    m = pattern.search(body)
    return m.start() if m else -1


def backend_order_problems(backend: str) -> list[tuple[str, str]]:
    """The order of the macOS backend's identity steps (ADR-3003, macOS Update). Each is read inside its own
    function, so a copy elsewhere in the file cannot satisfy it."""
    found: list[tuple[str, str]] = []
    listener = function_body(backend, _ENSURE_LISTENER) or ""
    set_at, activate_at = _first(listener, _SET_REQUIREMENT), _first(listener, _LISTENER_ACTIVATE)
    if not 0 <= set_at < activate_at:
        found.append(("peer-requirement-order", f"{MAC_BACKEND_MM}: ensure_listener must set the listener's "
                      f"code-signing requirement before it activates the listener: an active listener with "
                      f"no requirement accepts any peer{HINT}"))
    refused = _REFUSED_BRANCH.search(listener)
    if not refused or not 0 <= refused.end() <= activate_at:
        found.append(("refused-listener-unactivated", f"{MAC_BACKEND_MM}: ensure_listener must return from the "
                      f"branch where the peer requirement was refused before it activates the listener: an "
                      f"activated listener with no requirement accepts any peer{HINT}"))
    start = function_body(backend, _START_HELPER) or ""
    req_at, listen_at, kick_at = (_first(start, _PEER_REQ_CALL), _first(start, _ENSURE_CALL),
                                  _first(start, _KICK))
    if not (0 <= req_at < listen_at and req_at < kick_at) or "kMacPeerIdentityUnset" not in start[req_at:max(listen_at, 0)]:
        found.append(("start-needs-identity", f"{MAC_BACKEND_MM}: start_helper must derive the peer requirement "
                      f"and answer kMacPeerIdentityUnset when there is none before it makes a listener or "
                      f"runs launchctl: a build with no signing identity must never spawn or open XPC{HINT}"))
    accept = function_body(backend, _ACCEPT_PEER) or ""
    if not (_PEER_EUID.search(accept) and _PEER_ASID.search(accept)):
        found.append(("peer-identity-getters", f"{MAC_BACKEND_MM}: accept_peer must read the peer's user id "
                      f"(xpc_connection_get_euid) and audit session id (xpc_connection_get_asid) from the "
                      f"public getters: they key the start that expects it and the wrong-session check{HINT}"))
    helper = function_body(backend, _RUN_HELPER) or ""
    knock_at, loop_at = _first(helper, _KNOCK), _first(helper, _LOOP)
    if not 0 <= knock_at < loop_at:
        found.append(("helper-knock-first", f"{MAC_BACKEND_MM}: run_mac_session_helper must send the empty "
                      f"dictionary knock before it runs the loop: the daemon sees a peer only at its first "
                      f"message{HINT}"))
    return found


def linux_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """The Linux backend's socket and peer calls stay in their one file, in their order (ADR-3003,
    Linux Update)."""
    found: list[tuple[str, str]] = []
    for path, text in sorted(texts.items()):
        if (_LINUX_RENDEZVOUS.search(text) or _LINUX_DIAL_NAME.search(text)) and path not in (
                LINUX_BACKEND_HPP, LINUX_BACKEND_CPP):
            found.append(("linux-rendezvous-only", f"{path} spells rendezvous_accept or dial_rendezvous; only "
                          f"session_bridge_linux.hpp and session_bridge_linux.cpp may{HINT}"))
        if path.startswith(CORE_SRC + "/") and path != LINUX_BACKEND_CPP and (
                _PEER_CRED.search(text) or _PEER_PIDFD.search(text)):
            found.append(("linux-peer-cred-only", f"{path} spells SO_PEERCRED or SO_PEERPIDFD; under "
                          f"{CORE_SRC} only {LINUX_BACKEND_CPP} may: the peer is proved there, by the "
                          f"kernel, and nowhere else{HINT}"))
    backend = texts.get(LINUX_BACKEND_CPP, "")
    if not (_LINUX_RENDEZVOUS.search(backend) and _LINUX_DIAL_NAME.search(backend)):
        found.append(("linux-rendezvous-only", f"{LINUX_BACKEND_CPP} does not spell both rendezvous_accept "
                      f"and dial_rendezvous: this pin is stale{HINT}"))
    if not (_PEER_CRED.search(backend) and _PEER_PIDFD.search(backend)):
        found.append(("linux-peer-cred-only", f"{LINUX_BACKEND_CPP} does not spell both SO_PEERCRED and "
                      f"SO_PEERPIDFD: this pin is stale{HINT}"))
    return found + linux_order_problems(backend)


def linux_order_problems(backend: str) -> list[tuple[str, str]]:
    """The order of the Linux backend's steps. Each is read inside its own function, so a copy elsewhere
    in the file cannot satisfy it."""
    found: list[tuple[str, str]] = []
    start = function_body(backend, _LINUX_START) or ""
    gate_at, accept_at = _first(start, _PIDFD_GATE), _first(start, _ACCEPT_CALL)
    if not 0 <= gate_at < accept_at:
        found.append(("linux-gate-first", f"{LINUX_BACKEND_CPP}: start_helper must ask the kernel gate "
                      f"(peer_pidfd_supported) before it calls rendezvous_accept: a kernel without "
                      f"SO_PEERPIDFD must bind nothing{HINT}"))
    publish = function_body(backend, _PUBLISH) or ""
    at = [_first(publish, r) for r in (_SOCK_BIND, _SOCK_CHMOD, _SOCK_LISTEN, _SOCK_RENAME)]
    if not 0 <= at[0] < at[1] < at[2] < at[3]:
        found.append(("linux-socket-order", f"{LINUX_BACKEND_CPP}: the socket must be bound, made mode 0666 "
                      f"and put to listen before it is renamed to its published name: a published name "
                      f"that does not listen refuses a connect, and the helper then ends quietly{HINT}"))
    republish = function_body(backend, _REPUBLISH) or ""
    away, back = _first(republish, _SOCK_AWAY), _first(republish, _SOCK_BACK)
    if not 0 <= away < back:
        found.append(("linux-socket-order", f"{LINUX_BACKEND_CPP}: republish must rename the published name "
                      f"to the staging name and then back again: a name left away is a start no helper can "
                      f"find{HINT}"))
    probe = function_body(backend, _PROBE_PEER) or ""
    at = [_first(probe, r) for r in (_PEER_CRED, _PEER_PIDFD, _CGROUP_READ, _PIDFD_POLL)]
    if not 0 <= at[0] < at[1] < at[2] < at[3]:
        found.append(("linux-peer-pidfd-order", f"{LINUX_BACKEND_CPP}: probe_peer must read the "
                      f"credential, then the pidfd, then the peer's cgroup, and poll the pidfd after the "
                      f"read: without that poll the pid read may have been reused{HINT}"))
    dial = function_body(backend, _DIAL_FN) or ""
    at = [_first(dial, r) for r in (_DIAL_CONNECT, _PEER_CRED, _DIAL_TRUST, _DIAL_RETURN)]
    if not 0 <= at[0] < at[1] < at[2] < at[3]:
        found.append(("linux-helper-trust-first", f"{LINUX_BACKEND_CPP}: dial_rendezvous must connect, read "
                      f"the listener's credential and check it with helper_trusts_daemon before it returns "
                      f"the socket: a helper that serves a listener it has not checked hands its user's "
                      f"session to whoever bound the name{HINT}"))
    run = function_body(backend, _RUN_LINUX_HELPER) or ""
    at = [_first(run, r) for r in (_DIAL_CALL, _UNIX_CHANNEL, _LOOP)]
    if not 0 <= at[0] < at[1] < at[2]:
        found.append(("linux-helper-trust-first", f"{LINUX_BACKEND_CPP}: run_linux_session_helper must "
                      f"dial (dial_rendezvous, which checks the daemon) before it builds a channel or runs "
                      f"the loop{HINT}"))
    return found


def option_default(options_text: str) -> str | None:
    """The default value of the macos_session_peer_identity build option, or None when it is not found."""
    start = options_text.find(f"option('{PEER_OPTION}'")
    if start < 0:
        return None
    end = options_text.find("\noption(", start + 1)
    m = re.search(r"value:\s*'([^']*)'", options_text[start:end if end >= 0 else None])
    return m.group(1) if m else None


def adhoc_problems(options_text: str, others: dict[str, str]) -> list[tuple[str, str]]:
    """The development peer identity never reaches a release: the option's default is empty (every
    helper refused) and no workflow, script or packaging file in `others` ({path: raw text}) names it."""
    found: list[tuple[str, str]] = []
    default = option_default(options_text)
    if default is None:
        found.append(("adhoc-peer-off", f"{OPTIONS_FILE} does not define the option {PEER_OPTION} with a "
                      f"value: this pin is stale{HINT}"))
    elif default != "":
        found.append(("adhoc-peer-off", f"{OPTIONS_FILE}: the default of {PEER_OPTION} is {default!r}; it must "
                      f"be the empty string, which refuses every helper{HINT}"))
    for path, text in sorted(others.items()):
        if _ADHOC.search(splice(text)):
            found.append(("adhoc-peer-off", f"{path} spells `adhoc`, the development-only peer identity: no "
                          f"workflow, script or packaging file may pass it{HINT}"))
    return found


_ROOT_MESON = "meson.build"
_ADHOC_GUARD = re.compile(
    r"ifhost_machine\.system\(\)=='darwin'andget_option\('macos_session_peer_identity'\)=='adhoc'and"
    r"not\(get_option\('buildtype'\)in\['debug','debugoptimized'\]\)error\(")


def root_adhoc_guard_problems(meson_text: str) -> list[tuple[str, str]]:
    """The root meson.build refuses the development peer identity outside a debug build: an allow-list of
    the two buildtypes, so a new buildtype is refused until someone adds it."""
    flat = re.sub(r"\s+", "", re.sub(r"\\\n", "", re.sub(r"#[^\n]*", "", meson_text)))
    if not _ADHOC_GUARD.search(flat):
        return [("adhoc-release-refused", f"{_ROOT_MESON} must call error() when {PEER_OPTION} is the "
                 f"development value and the buildtype is neither debug nor debugoptimized: a release "
                 f"build that accepts any signed helper is the defect{HINT}")]
    return []


_ADHOC_DIRS = (".github/workflows", "scripts", "deploy/packaging")


def load_root_meson(root: str = REPO_ROOT) -> str:
    with open(os.path.join(root, _ROOT_MESON), encoding="utf-8") as fh:
        return fh.read()


def load_adhoc(root: str = REPO_ROOT) -> tuple[str, dict[str, str]]:
    """(meson.options text, {path: raw text} of every workflow, script and packaging file)."""
    with open(os.path.join(root, OPTIONS_FILE), encoding="utf-8") as fh:
        options_text = fh.read()
    others: dict[str, str] = {}
    for top in _ADHOC_DIRS:
        for dirpath, _dirs, files in os.walk(os.path.join(root, top)):
            for name in files:
                full = os.path.join(dirpath, name)
                if os.path.getsize(full) > 4_000_000:
                    continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    others[os.path.relpath(full, root).replace(os.sep, "/")] = fh.read()
    return options_text, others


_REQ_HEAD = re.compile(r'kMacPeerRequirementHead\s*=\s*((?:"(?:[^"\\]|\\.)*"\s*)+);')
_REQ_ASSIGN = re.compile(r'^[ \t]*REQUIREMENT="(.*)"[ \t]*$', re.MULTILINE)
_SIGN_ID = re.compile(r"--identifier\s+(\S+)")
_TEAM_OPTION = re.compile(r'-D' + PEER_OPTION + r'="\$\{MACOS_TEAM_ID\}"')
_TEAM_ENV = re.compile(r"MACOS_TEAM_ID:\s*\$\{\{\s*(\S+?)\s*\}\}")  # every step that reads the Team ID


def _cxx_literal(text: str, name: str) -> str | None:
    """The value of `inline constexpr std::string_view <name> = "a" "b";` (adjacent literals joined)."""
    m = re.search(name + r'\s*=\s*((?:"(?:[^"\\]|\\.)*"\s*)+);', text)
    if not m:
        return None
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))).replace('\\"', '"')


def release_problems(rules_text: str, release_text: str) -> list[tuple[str, str]]:
    """release.yml proves the signed helper against the requirement the agent compiles in, signs it under
    the identifier that requirement names, and builds the agent with the same Team ID secret."""
    found: list[tuple[str, str]] = []
    head = _cxx_literal(rules_text, "kMacPeerRequirementHead")
    signing_id = _cxx_literal(rules_text, "kMacHelperSigningId")
    if head is None or signing_id is None:
        return [("release-requirement", f"{MAC_RULES_HPP} does not define kMacPeerRequirementHead and "
                 f"kMacHelperSigningId as string literals: this pin is stale{HINT}")]
    assign = _REQ_ASSIGN.search(release_text)
    if not assign:
        found.append(("release-requirement", f"{RELEASE_YML} has no REQUIREMENT=\"...\" assignment for the "
                      f"helper's `codesign -R` check: this pin is stale{HINT}"))
    elif assign.group(1).replace('\\"', '"') != head + '${MACOS_TEAM_ID}"':
        found.append(("release-requirement", f"{RELEASE_YML}: the requirement it verifies is not the one "
                      f"{MAC_RULES_HPP} compiles in (kMacPeerRequirementHead plus the Team ID): the agent "
                      f"would refuse a helper this step passes{HINT}"))
    if not re.search(r"codesign\s+--verify\s+-R=\"\$\{REQUIREMENT\}\"", release_text):
        found.append(("release-requirement", f"{RELEASE_YML} never runs `codesign --verify -R` with that "
                      f"requirement{HINT}"))
    ids = _SIGN_ID.findall(release_text)
    if ids != [signing_id]:
        found.append(("release-requirement", f"{RELEASE_YML} signs with --identifier {ids!r}; the helper's one "
                      f"identifier is {signing_id!r} (kMacHelperSigningId){HINT}"))
    team_env = _TEAM_ENV.findall(release_text)
    if (not _TEAM_OPTION.search(release_text) or len(team_env) < 2
            or set(team_env) != {"secrets.MACOS_NOTARIZATION_TEAM_ID"}):
        found.append(("release-requirement", f"{RELEASE_YML} does not pass -D{PEER_OPTION} from "
                      f"secrets.MACOS_NOTARIZATION_TEAM_ID in both the configure and the sign step: a release "
                      f"agent would refuse every helper{HINT}"))
    return found


def load_release(root: str = REPO_ROOT) -> tuple[str, str]:
    """(session_bridge_mac_rules.hpp text, release.yml text)."""
    with open(os.path.join(root, MAC_RULES_HPP), encoding="utf-8") as fh:
        rules_text = fh.read()
    with open(os.path.join(root, RELEASE_YML), encoding="utf-8") as fh:
        return rules_text, fh.read()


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

    # ── XPC rules ──
    expect("no-xpc-pid" in ids(mutated(base, core_other, lambda t: t + canonical("void p(){auto q=xpc_connection_get_pid(c);}"))),
           "no-xpc-pid: xpc_connection_get_pid in agent core was NOT detected")
    expect("no-xpc-pid" in ids(dict(base, **{plugin: canonical("void p(){audit_token_to_pid(t);}")})),
           "no-xpc-pid: audit_token_to_pid in a plugin was NOT detected")
    expect("no-xpc-pid" not in ids(dict(base, **{plugin: canonical("// xpc_connection_get_pid\nvoid q(){xpc_connection_get_euid(c);}")})),
           "no-xpc-pid: a comment, or the euid getter, must not count")
    expect("no-xpc-pid" not in ids(dict(base, **{AUDIT_PID_FILES[0]: canonical("void p(){audit_token_to_pid(t);}")})),
           "no-xpc-pid: the frozen Endpoint Security file's audit token read must not be flagged")
    expect("no-xpc-pid" in ids(dict(base, **{AUDIT_PID_FILES[0]: canonical("void p(){xpc_connection_get_pid(c);}")})),
           "no-xpc-pid: xpc_connection_get_pid in the frozen file was NOT detected")
    split_xpc_pid = scan_text(plugin, "void p(){xpc_connection_get_\\\npid(c);}")
    expect(split_xpc_pid is not None and "no-xpc-pid" in ids(dict(base, **{plugin: split_xpc_pid})),
           "no-xpc-pid: xpc_connection_get_pid split by a backslash-newline was NOT detected")

    expect("no-xpc-sync" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t + canonical("void s(){xpc_connection_send_message_with_reply_sync(c,m);}"))),
           "no-xpc-sync: the blocking send in the backend file was NOT detected")
    expect("no-xpc-sync" in ids(dict(base, **{plugin: canonical("void s(){xpc_connection_send_message_with_reply_sync(c,m);}")})),
           "no-xpc-sync: the blocking send in a plugin was NOT detected")
    expect("no-xpc-sync" in ids(mutated(base, core_other, lambda t: t + canonical("void s(){xpc_connection_send_message_with_reply(c,m,q,b);}"))),
           "no-xpc-sync: the reply form outside the backend file was NOT detected")
    expect("no-xpc-sync" not in ids(base), "no-xpc-sync: the real backend file's reply form must not be flagged")
    expect("no-xpc-sync" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t.replace("xpc_connection_send_message_with_reply", "xpc_connection_send_message"))),
           "no-xpc-sync: the reply form gone from its file (stale pin) was NOT detected")
    split_sync = scan_text(plugin, "void s(){xpc_connection_send_message_with_re\\\nply_sync(c,m);}")
    expect(split_sync is not None and "no-xpc-sync" in ids(dict(base, **{plugin: split_sync})),
           "no-xpc-sync: the blocking send split by a backslash-newline was NOT detected")

    expect("mach-service-only" in ids(mutated(base, core_other, lambda t: t + canonical('void m(){xpc_connection_create_mach_service("n",q,0);}'))),
           "mach-service-only: a Mach service connection in another core file was NOT detected")
    expect("mach-service-only" in ids(dict(base, **{plugin: canonical("void m(){bootstrap_look_up(p,n,&port);}")})),
           "mach-service-only: bootstrap_look_up in a plugin was NOT detected")
    expect("mach-service-only" in ids(dict(base, **{plugin: canonical("void m(){xpc_connection_create(0,q);}")})),
           "mach-service-only: xpc_connection_create in a plugin was NOT detected")
    expect("mach-service-only" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t.replace("xpc_connection_create_mach_service", "make_connection"))),
           "mach-service-only: the call gone from its file (stale pin) was NOT detected")
    split_create = scan_text(plugin, "void m(){xpc_connection_create_ma\\\nch_service(n,q,0);}")
    expect(split_create is not None and "mach-service-only" in ids(dict(base, **{plugin: split_create})),
           "mach-service-only: a Mach service connection split by a backslash-newline was NOT detected")

    form_mm = f"{INTERACTION_SRC}/interaction_form_mac.mm"
    expect("mac-block-contained" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t + canonical("void b(){dispatch_async(q,^{work();});}"))),
           "mac-block-contained: a block body without contained() in the backend file was NOT detected")
    expect("mac-block-contained" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t + canonical("void b(){h(^(xpc_object_t e){work(e);});}"))),
           "mac-block-contained: a block with parameters and no contained() was NOT detected")
    expect("mac-block-contained" in ids(dict(base, **{form_mm: canonical("void b(){dispatch_async(q,^{work();});}")})),
           "mac-block-contained: a block in the interaction form file was NOT detected")
    expect("mac-block-contained" not in ids(dict(base, **{form_mm: canonical("void b(){dispatch_async(q,^{contained([&]{work();},[&]{});});}")})),
           "mac-block-contained: a contained block must not be flagged")
    expect("mac-block-contained" not in ids(dict(base, **{core_other: canonical("void b(){h(^{work();});}")})),
           "mac-block-contained: a .cpp file is outside this rule")
    expect("mac-block-contained" not in ids(dict(base, **{f"{CORE_SRC}/other.mm": canonical("int x(int a,int b){return a^b;}")})),
           "mac-block-contained: an xor must not count as a block")
    expect("mac-block-contained" in ids(mutated(base, MAC_BACKEND_MM, lambda t: t.replace("contained(", "guarded("))),
           "mac-block-contained: the backend never calling contained() (stale pin) was NOT detected")
    split_block = scan_text(MAC_BACKEND_MM, "void b(){h(^\\\n{work();});}")
    expect(split_block is not None and "mac-block-contained" in ids(dict(base, **{MAC_BACKEND_MM: base[MAC_BACKEND_MM] + split_block})),
           "mac-block-contained: a block literal split by a backslash-newline was NOT detected")

    # ── the macOS backend's identity order ──
    backend_ids = lambda t: {rid for rid, _ in backend_order_problems(t)}
    real_backend = base[MAC_BACKEND_MM]
    expect(backend_order_problems(real_backend) == [], "the real backend must hold the identity order")
    setter = "xpc_connection_set_peer_code_signing_requirement("
    expect("peer-requirement-order" in backend_ids(real_backend.replace(setter, "xpc_connection_set_other(", 1)),
           "peer-requirement-order: the setter gone from the listener (stale pin) was NOT detected")
    expect("peer-requirement-order" in backend_ids(
        real_backend.replace(setter, "listener.activate();" + setter, 1)),
        "peer-requirement-order: the listener activated before its requirement was set was NOT detected")
    expect("peer-requirement-order" in backend_ids(real_backend.replace("bool ensure_listener(", "bool make_listener(")),
           "peer-requirement-order: ensure_listener gone (stale pin) was NOT detected")
    expect("refused-listener-unactivated" not in backend_ids(real_backend),
           "refused-listener-unactivated: the real backend returns before activating on a refused requirement")
    expect("refused-listener-unactivated" in backend_ids(real_backend.replace("if(!accepted){", "if(!accepted){listener.activate();", 1)),
           "refused-listener-unactivated: the activate moved above the return of the refused branch was NOT detected")
    expect("refused-listener-unactivated" in backend_ids(real_backend.replace("if(!accepted){", "if(false){", 1)),
           "refused-listener-unactivated: the refused branch gone (stale pin) was NOT detected")
    listener_ok = ("bool ensure_listener(const std::string& r){ xpc_connection_set_peer_code_signing_re\\\nquirement"
                   "(listener.get(), r.c_str()); listener.acti\\\nvate(); return true; }")
    listener_late = ("bool ensure_listener(const std::string& r){ listener.acti\\\nvate(); "
                     "xpc_connection_set_peer_code_signing_re\\\nquirement(listener.get(), r.c_str()); return true; }")
    split_ok, split_late = scan_text(MAC_BACKEND_MM, listener_ok), scan_text(MAC_BACKEND_MM, listener_late)
    expect(split_ok is not None and "peer-requirement-order" not in backend_ids(split_ok),
           "peer-requirement-order: a setter and an activate split by a backslash-newline, in order, must be read")
    expect(split_late is not None and "peer-requirement-order" in backend_ids(split_late),
           "peer-requirement-order: a split activate before a split setter was NOT detected")

    expect("start-needs-identity" in backend_ids(real_backend.replace("peer_requirement(", "make_requirement(", 1)),
           "start-needs-identity: peer_requirement gone from start_helper (stale pin) was NOT detected")
    expect("start-needs-identity" in backend_ids(real_backend.replace("kMacPeerIdentityUnset", "kMacNoUserKey", 1)),
           "start-needs-identity: the unset answer gone from start_helper was NOT detected")
    expect("start-needs-identity" in backend_ids(real_backend.replace(
        "const auto requirement=peer_requirement(", 'ensure_listener("");const auto requirement=peer_requirement(', 1)),
        "start-needs-identity: a listener made before the requirement was derived was NOT detected")
    expect("start-needs-identity" in backend_ids(real_backend.replace(
        "const auto requirement=peer_requirement(", 'kick_session_helper(0,d);const auto requirement=peer_requirement(', 1)),
        "start-needs-identity: launchctl run before the requirement was derived was NOT detected")
    start_ok = ("std::expected<int,int> start_helper(const SessionTarget& t, SteadyTime u) override { "
                "const auto r = peer_re\\\nquirement(X); if (!r) return start_error(kMacPeerIdentityUnset); "
                "ensure_li\\\nstener(*r); kick_session_he\\\nlper(1, d); }")
    start_late = ("std::expected<int,int> start_helper(const SessionTarget& t, SteadyTime u) override { "
                  "ensure_li\\\nstener(*r); const auto r = peer_re\\\nquirement(X); "
                  "if (!r) return start_error(kMacPeerIdentityUnset); kick_session_he\\\nlper(1, d); }")
    split_start_ok, split_start_late = scan_text(MAC_BACKEND_MM, start_ok), scan_text(MAC_BACKEND_MM, start_late)
    expect(split_start_ok is not None and "start-needs-identity" not in backend_ids(split_start_ok),
           "start-needs-identity: split names, in order, must be read")
    expect(split_start_late is not None and "start-needs-identity" in backend_ids(split_start_late),
           "start-needs-identity: a split listener call before a split requirement was NOT detected")

    expect("peer-identity-getters" in backend_ids(real_backend.replace("xpc_connection_get_euid(", "xpc_connection_get_other(", 1)),
           "peer-identity-getters: the user id getter gone from accept_peer was NOT detected")
    expect("peer-identity-getters" in backend_ids(real_backend.replace("xpc_connection_get_asid(", "xpc_connection_get_other(", 1)),
           "peer-identity-getters: the audit session id getter gone from accept_peer was NOT detected")
    accept_split = scan_text(MAC_BACKEND_MM, "void accept_peer(int c, int p){ auto u = xpc_connection_get_eu\\\nid(p); "
                             "auto a = xpc_connection_get_as\\\nid(p); }")
    expect(accept_split is not None and "peer-identity-getters" not in backend_ids(accept_split),
           "peer-identity-getters: getters split by a backslash-newline must be read")
    expect(accept_split is not None and "peer-identity-getters" in backend_ids(
        accept_split.replace("xpc_connection_get_asid(", "x(")),
        "peer-identity-getters: a missing getter beside a split one was NOT detected")

    expect("helper-knock-first" in backend_ids(real_backend.replace("xpc_dictionary_create(nullptr,nullptr,0));", "nullptr);", 1)),
           "helper-knock-first: the knock gone from the helper (stale pin) was NOT detected")
    expect("helper-knock-first" in backend_ids(real_backend.replace(
        "xpc_connection_send_message(link.connection->get(),", "run_session_helper(x,y);xpc_connection_send_message(link.connection->get(),", 1)),
        "helper-knock-first: the loop run before the knock was NOT detected")
    knock_ok = ("int run_mac_session_helper() { xpc_connection_send_message(c, xpc_dictionary_cre\\\nate(nullptr, nullptr, 0)); "
                "auto e = run_sess\\\nion_helper(ch, t); return 0; }")
    knock_late = ("int run_mac_session_helper() { auto e = run_sess\\\nion_helper(ch, t); "
                  "xpc_connection_send_message(c, xpc_dictionary_cre\\\nate(nullptr, nullptr, 0)); return 0; }")
    split_knock_ok, split_knock_late = scan_text(MAC_BACKEND_MM, knock_ok), scan_text(MAC_BACKEND_MM, knock_late)
    expect(split_knock_ok is not None and "helper-knock-first" not in backend_ids(split_knock_ok),
           "helper-knock-first: split names, in order, must be read")
    expect(split_knock_late is not None and "helper-knock-first" in backend_ids(split_knock_late),
           "helper-knock-first: a split loop call before a split knock was NOT detected")

    # ── the Linux backend ──
    linux_cpp = base[LINUX_BACKEND_CPP]
    linux_ids = lambda t: {rid for rid, _ in linux_order_problems(t)}
    expect(linux_order_problems(linux_cpp) == [], "the real Linux backend must hold its order")
    expect("linux-rendezvous-only" in ids(mutated(base, core_other, lambda t: t + canonical("void a(){rendezvous_accept(d,1,u,p);}"))),
           "linux-rendezvous-only: rendezvous_accept in another core file was NOT detected")
    expect("linux-rendezvous-only" in ids(dict(base, **{plugin: canonical("void a(){rendezvous_accept(d,1,u,p);}")})),
           "linux-rendezvous-only: rendezvous_accept in a plugin was NOT detected")
    expect("linux-rendezvous-only" in ids(mutated(base, LINUX_BACKEND_CPP, lambda t: t.replace("rendezvous_accept", "rendezvous_wait"))),
           "linux-rendezvous-only: the call gone from its file (stale pin) was NOT detected")
    expect("linux-rendezvous-only" not in ids(mutated(base, core_other, lambda t: t + canonical("void a(){rendezvous_accept_x(d);}"))),
           "linux-rendezvous-only: a longer identifier must not count")
    split_rdv = scan_text(plugin, "void a(){rendezvous_acc\\\nept(d,1,u,p);}")
    expect(split_rdv is not None and "linux-rendezvous-only" in ids(dict(base, **{plugin: split_rdv})),
           "linux-rendezvous-only: rendezvous_accept split by a backslash-newline was NOT detected")
    expect("linux-peer-cred-only" in ids(mutated(base, core_other, lambda t: t + canonical("int a=SO_PEERCRED;"))),
           "linux-peer-cred-only: SO_PEERCRED in another core file was NOT detected")
    expect("linux-peer-cred-only" in ids(mutated(base, core_other, lambda t: t + canonical("int a=SO_PEERPIDFD;"))),
           "linux-peer-cred-only: SO_PEERPIDFD in another core file was NOT detected")
    expect("linux-peer-cred-only" in ids(mutated(base, LINUX_BACKEND_CPP, lambda t: t.replace("SO_PEERPIDFD", "SO_OTHER"))),
           "linux-peer-cred-only: SO_PEERPIDFD gone from its file (stale pin) was NOT detected")
    split_cred = scan_text(core_other, "int a=SO_PEER\\\nCRED;")
    expect(split_cred is not None and "linux-peer-cred-only" in ids(dict(base, **{core_other: base[core_other] + split_cred})),
           "linux-peer-cred-only: SO_PEERCRED split by a backslash-newline was NOT detected")
    expect("no-bounded-call" in ids(mutated(base, f"{CORE_SRC}/linux_login_sessions.cpp", lambda t: t + canonical("void b(){bounded_call(1,f);}"))),
           "no-bounded-call: a direct bounded_call in a linux_ file was NOT detected")

    expect("linux-gate-first" in linux_ids(linux_cpp.replace("seams_.peer_pidfd_supported()", "seams_.other()", 1)),
           "linux-gate-first: the gate gone from start_helper (stale pin) was NOT detected")
    expect("linux-gate-first" in linux_ids(linux_cpp.replace(
        "if(!seams_.peer_pidfd_supported())", "rendezvous_accept(seams_.dir,0,until,seams_.probe);if(!seams_.peer_pidfd_supported())", 1)),
        "linux-gate-first: a rendezvous made before the gate was NOT detected")
    gate_ok = ("std::expected<int,int> start_helper(const SessionTarget& t, SteadyTime u) override { "
               "if (!seams_.peer_pidfd_sup\\\nported()) return e; auto s = rendezvous_acce\\\npt(d, 1, u, p); }")
    gate_late = ("std::expected<int,int> start_helper(const SessionTarget& t, SteadyTime u) override { "
                 "auto s = rendezvous_acce\\\npt(d, 1, u, p); if (!seams_.peer_pidfd_sup\\\nported()) return e; }")
    split_gate_ok, split_gate_late = scan_text(LINUX_BACKEND_CPP, gate_ok), scan_text(LINUX_BACKEND_CPP, gate_late)
    expect(split_gate_ok is not None and "linux-gate-first" not in linux_ids(split_gate_ok),
           "linux-gate-first: split names, in order, must be read")
    expect(split_gate_late is not None and "linux-gate-first" in linux_ids(split_gate_late),
           "linux-gate-first: a split accept before a split gate was NOT detected")

    expect("linux-socket-order" in linux_ids(linux_cpp.replace("::rename(staging_.c_str(),published_.c_str())", "::other()", 1)),
           "linux-socket-order: the rename back gone from republish was NOT detected")
    expect("linux-socket-order" in linux_ids(linux_cpp.replace("::chmod(", "::chown(", 1)),
           "linux-socket-order: the chmod gone from publish (stale pin) was NOT detected")
    expect("linux-socket-order" in linux_ids(linux_cpp.replace("if(::listen(", "::rename(a,b);if(::listen(", 1)),
           "linux-socket-order: a rename before the listen was NOT detected")
    expect("linux-socket-order" in linux_ids(linux_cpp.replace("if(::chmod(", "::listen(a,1);if(::chmod(", 1)),
           "linux-socket-order: a listen before the chmod was NOT detected")
    sock_ok = ("std::string publish(const std::string& p) { ::bi\\\nnd(s, a, n); ::chm\\\nod(x, 0666); "
               "::lis\\\nten(s, 8); ::ren\\\name(x, p); } "
               "std::string republish() { ::ren\\\name(published_.c_str(), staging_.c_str()); "
               "::ren\\\name(staging_.c_str(), published_.c_str()); }")
    sock_late = ("std::string publish(const std::string& p) { ::ren\\\name(x, p); ::bi\\\nnd(s, a, n); "
                 "::chm\\\nod(x, 0666); ::lis\\\nten(s, 8); }")
    split_sock_ok, split_sock_late = scan_text(LINUX_BACKEND_CPP, sock_ok), scan_text(LINUX_BACKEND_CPP, sock_late)
    expect(split_sock_ok is not None and "linux-socket-order" not in linux_ids(split_sock_ok),
           "linux-socket-order: split names, in order, must be read")
    expect(split_sock_late is not None and "linux-socket-order" in linux_ids(split_sock_late),
           "linux-socket-order: a split rename before the bind was NOT detected")

    expect("linux-peer-pidfd-order" in linux_ids(linux_cpp.replace("facts.cgroup=read_cgroup_of(cred.pid);", "", 1)),
           "linux-peer-pidfd-order: the cgroup read gone from probe_peer (stale pin) was NOT detected")
    expect("linux-peer-pidfd-order" in linux_ids(linux_cpp.replace(
        "facts.pidfd_ok=true;", "facts.pidfd_ok=true;::poll(nullptr,0,0);", 1)),
        "linux-peer-pidfd-order: a pidfd poll before the cgroup read was NOT detected")
    expect("linux-peer-pidfd-order" in linux_ids(linux_cpp.replace(
        "facts.cred_ok=true;", "facts.cgroup=read_cgroup_of(1);facts.cred_ok=true;", 1)),
        "linux-peer-pidfd-order: a cgroup read before the credential and the pidfd was NOT detected")
    probe_ok = ("PeerFacts probe_peer(int fd) { getsockopt(fd, 1, SO_PEER\\\nCRED, &c, &l); getsockopt(fd, 1, SO_PEERPI\\\nDFD, &r, &l); "
                "f.cgroup = read_cgro\\\nup_of(c.pid); ::po\\\nll(&p, 1, 0); }")
    probe_late = ("PeerFacts probe_peer(int fd) { getsockopt(fd, 1, SO_PEER\\\nCRED, &c, &l); ::po\\\nll(&p, 1, 0); "
                  "getsockopt(fd, 1, SO_PEERPI\\\nDFD, &r, &l); f.cgroup = read_cgro\\\nup_of(c.pid); }")
    split_probe_ok, split_probe_late = scan_text(LINUX_BACKEND_CPP, probe_ok), scan_text(LINUX_BACKEND_CPP, probe_late)
    expect(split_probe_ok is not None and "linux-peer-pidfd-order" not in linux_ids(split_probe_ok),
           "linux-peer-pidfd-order: split names, in order, must be read")
    expect(split_probe_late is not None and "linux-peer-pidfd-order" in linux_ids(split_probe_late),
           "linux-peer-pidfd-order: a split poll before the pidfd and the read was NOT detected")

    expect("linux-rendezvous-only" in ids(mutated(base, core_other, lambda t: t + canonical("void a(){dial_rendezvous(d,1,b);}"))),
           "linux-rendezvous-only: dial_rendezvous in another core file was NOT detected")
    expect("linux-rendezvous-only" in ids(dict(base, **{plugin: canonical("void a(){dial_rendezvous(d,1,b);}")})),
           "linux-rendezvous-only: dial_rendezvous in a plugin was NOT detected")
    expect("linux-rendezvous-only" in ids(mutated(base, LINUX_BACKEND_CPP, lambda t: t.replace("dial_rendezvous", "dial_other"))),
           "linux-rendezvous-only: dial_rendezvous gone from its file (stale pin) was NOT detected")
    split_dial = scan_text(plugin, "void a(){dial_rendez\\\nvous(d,1,b);}")
    expect(split_dial is not None and "linux-rendezvous-only" in ids(dict(base, **{plugin: split_dial})),
           "linux-rendezvous-only: dial_rendezvous split by a backslash-newline was NOT detected")

    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace("helper_trusts_daemon(", "helper_trusts(", 1)),
           "linux-helper-trust-first: the daemon check gone from dial_rendezvous (stale pin) was NOT detected")
    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace(
        "ucred cred{};socklen_t cred_length=sizeof(cred);if(::getsockopt(sock.get()",
        "return sock;ucred cred{};socklen_t cred_length=sizeof(cred);if(::getsockopt(sock.get()", 1)),
           "linux-helper-trust-first: the socket returned before the listener was checked was NOT detected")
    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace(
        "const int rc=::connect(", "getsockopt(1,1,SO_PEERCRED,0,0);const int rc=::connect(", 1)),
        "linux-helper-trust-first: the credential read before the connect was NOT detected")
    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace(
        "auto dialed=dial_rendezvous(", "UnixChannel early{};auto dialed=dial_rendezvous(", 1)),
        "linux-helper-trust-first: a channel built before the dial was NOT detected")
    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace(
        "try{auto dialed=", "try{run_session_helper(c,t);auto dialed=", 1)),
        "linux-helper-trust-first: the loop run before the dial was NOT detected")
    expect("linux-helper-trust-first" in linux_ids(linux_cpp.replace(
        "auto dialed=dial_rendezvous(kLinuxRendezvousDir", "auto dialed=other(kLinuxRendezvousDir", 1)),
        "linux-helper-trust-first: the dial gone from run_linux_session_helper (stale pin) was NOT detected")
    trust_ok = ("std::expected<ScopedFd, HelperDial> dial_rendezvous(std::string_view dir, std::uint32_t uid, "
                "std::chrono::milliseconds b) { ::conn\\\nect(s, a, n); getsockopt(s, 1, SO_PEER\\\nCRED, &c, &l); "
                "if (!helper_trusts_\\\ndaemon(f, c.uid)) return e; return sock; }")
    trust_late = ("std::expected<ScopedFd, HelperDial> dial_rendezvous(std::string_view dir, std::uint32_t uid, "
                  "std::chrono::milliseconds b) { ::conn\\\nect(s, a, n); getsockopt(s, 1, SO_PEER\\\nCRED, &c, &l); "
                  "return sock; if (!helper_trusts_\\\ndaemon(f, c.uid)) return e; }")
    split_trust_ok, split_trust_late = scan_text(LINUX_BACKEND_CPP, trust_ok), scan_text(LINUX_BACKEND_CPP, trust_late)
    run_ok = "int run_linux_session_helper(){auto d=dial_rendezvous(a);UnixChannel c{};run_session_helper(c,t);}"
    expect(split_trust_ok is not None and "linux-helper-trust-first" not in linux_ids(split_trust_ok + run_ok),
           "linux-helper-trust-first: split names, in order, must be read")
    expect(split_trust_late is not None and "linux-helper-trust-first" in linux_ids(split_trust_late),
           "linux-helper-trust-first: a split return before a split daemon check was NOT detected")
    run_late = ("int run_linux_session_helper() { UnixChannel c{s}; auto d = dial_rend\\\nezvous(a, 1, b); "
                "run_session_hel\\\nper(c, t); }")
    split_run_late = scan_text(LINUX_BACKEND_CPP, run_late)
    expect(split_run_late is not None and "linux-helper-trust-first" in linux_ids(
        "std::expected<ScopedFd,HelperDial>dial_rendezvous(std::string_view d){::connect(1);SO_PEERCRED;helper_trusts_daemon(1);return sock;}" + split_run_late),
        "linux-helper-trust-first: a split channel before a split dial was NOT detected")

    # ── the development peer identity ──
    options, others = load_adhoc()
    expect(adhoc_problems(options, others) == [],
           "the real tree must pass the adhoc gate: " + "; ".join(m for _, m in adhoc_problems(options, others)))
    expect(option_default(options) == "", "the option default must read as the empty string")
    adhoc_ids = lambda o, f: {rid for rid, _ in adhoc_problems(o, f)}
    expect("adhoc-peer-off" in adhoc_ids(options.replace("value: ''", "value: 'adhoc'", 1), others),
           "adhoc-peer-off: a non-empty default in meson.options was NOT detected")
    expect("adhoc-peer-off" in adhoc_ids("option('other', type: 'string', value: '')", others),
           "adhoc-peer-off: the option gone from meson.options (stale pin) was NOT detected")
    expect("adhoc-peer-off" in adhoc_ids(options, dict(others, **{".github/workflows/x.yml": "run: meson setup b -D" + PEER_OPTION + "=adhoc"})),
           "adhoc-peer-off: adhoc in a workflow was NOT detected")
    expect("adhoc-peer-off" in adhoc_ids(options, dict(others, **{"scripts/x.sh": "meson setup b -D" + PEER_OPTION + "=adhoc"})),
           "adhoc-peer-off: adhoc in a script was NOT detected")
    expect("adhoc-peer-off" in adhoc_ids(options, dict(others, **{"deploy/packaging/macos/x.sh": "ID=adhoc"})),
           "adhoc-peer-off: adhoc in a packaging file was NOT detected")
    expect("adhoc-peer-off" in adhoc_ids(options, dict(others, **{"scripts/x.sh": "meson setup b -D" + PEER_OPTION + "=ad\\\nhoc"})),
           "adhoc-peer-off: adhoc split by a backslash-newline in a script was NOT detected")
    expect("adhoc-peer-off" not in adhoc_ids(options, dict(others, **{"scripts/x.sh": "# an ad hoc check, adhocracy"})),
           "adhoc-peer-off: 'ad hoc' and a longer word must not count")

    root_meson = load_root_meson()
    expect(root_adhoc_guard_problems(root_meson) == [], "the real root meson.build must refuse the development peer identity")
    expect(root_adhoc_guard_problems(root_meson.replace("get_option('buildtype') in ['debug', 'debugoptimized']", "true", 1)) != [],
           "adhoc-release-refused: a guard that no longer tests the buildtype was NOT detected")
    expect(root_adhoc_guard_problems(root_meson.replace("== 'adhoc'", "== 'other'", 1)) != [],
           "adhoc-release-refused: a guard on another value was NOT detected")
    expect(root_adhoc_guard_problems(root_meson.replace("error('-Dmacos_session_peer_identity=adhoc", "message('-Dmacos_session_peer_identity=adhoc", 1)) != [],
           "adhoc-release-refused: a guard that only messages was NOT detected")
    expect(root_adhoc_guard_problems("") != [], "adhoc-release-refused: no guard (stale pin) was NOT detected")

    # ── the release requirement ──
    rules, release = load_release()
    expect(release_problems(rules, release) == [],
           "the real tree must pass the release gate: " + "; ".join(m for _, m in release_problems(rules, release)))
    rel_ids = lambda r, y: {rid for rid, _ in release_problems(r, y)}
    expect("release-requirement" in rel_ids(rules, release.replace("subject.OU", "subject.CN", 1)),
           "release-requirement: a changed OU clause in release.yml was NOT detected")
    expect("release-requirement" in rel_ids(rules.replace("subject.OU", "subject.CN", 1), release),
           "release-requirement: a changed template in the rules header was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace("and identifier \\\"com.yuzu.session-helper\\\"", "", 1)),
           "release-requirement: a dropped identifier clause was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace('codesign --verify -R="${REQUIREMENT}"', "true", 1)),
           "release-requirement: a release that never runs the requirement check was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace("--identifier com.yuzu.session-helper", "--identifier other", 1)),
           "release-requirement: another signing identifier was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace('-D' + PEER_OPTION + '="${MACOS_TEAM_ID}"', "", 1)),
           "release-requirement: the option not passed from the Team ID was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace("MACOS_TEAM_ID: ${{ secrets.MACOS_NOTARIZATION_TEAM_ID", "MACOS_TEAM_ID: ${{ secrets.OTHER", 1)),
           "release-requirement: the Team ID taken from another secret was NOT detected")
    expect("release-requirement" in rel_ids("", release),
           "release-requirement: a rules header without the template (stale pin) was NOT detected")
    expect("release-requirement" in rel_ids(rules, release.replace("REQUIREMENT=", "NEEDED=")),
           "release-requirement: no REQUIREMENT assignment (stale pin) was NOT detected")

    print(f"selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    found = (problems(load()) + adhoc_problems(*load_adhoc()) + root_adhoc_guard_problems(load_root_meson())
             + release_problems(*load_release()))
    for rid, msg in found:
        print(f"FAIL [{rid}]: {msg}", file=sys.stderr)
    if found:
        return 1
    print("test_session_route_wiring_lexical: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
