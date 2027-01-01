#!/usr/bin/env python3
"""#4990 static lexical gate over server/core/src/server.cpp: the Forensics response tier stays wired.

The tier is enforced in the stored-response read seam, but every route class, the live event bus,
the execution tracker, the policy evaluator and the result-set materializer receive the Forensics
plugin set (and, for the operator-facing surfaces, the visibility resolver) from ONE place:
ServerImpl in server.cpp. Each of those is a setter call or a designated-initializer field, and
nothing exercises ServerImpl's wiring in a unit test. A refactor could drop one of them and every
unit test would stay green, because a route class built without its plugin set fails CLOSED
(present-empty visibility, an unwired live bus publishes nothing): the surface would quietly lose
Forensics rows for every caller and nobody would be told. This gate pins the statements lexically.

Required statements (each is one requirement id below):
  * the catalogue-derived plugin set is built from the composed capability registry, an empty or
    unsound derivation sets startup_failed_ (boot refusal), the member is declared after the
    registry it is derived from, and forensics_plugins() hands out nullptr only for a failed boot;
  * the plugin set reaches the agent service (live output bus), the execution tracker, the policy
    evaluator, the response routes, the hardware routes, the dashboard routes, the workflow routes
    (executions drawer and bundle paths), REST v1 and MCP; the result-set materializer reads
    through result_set_members(...) with it; every fixed-plugin poll uses
    for_fixed_plugin_poll(forensics_plugins());
  * the visibility resolver is wired into the response routes, hardware routes, dashboard routes,
    workflow routes, REST v1 and MCP, and is built with every dependency it needs
    (auth routes, metrics; it deliberately holds NO RBAC or management-group store, so a definitive
    global denial performs no group lookup: there is no scoped Forensics read tier);
  * the file search job tick, which has no request, asks the stored-principal resolver with the
    RBAC store and the metrics registry, and reads stored rows only through read_slice_chunks with
    the plugin set and the resolver's own answer; the legacy-admin read is one fail-closed lambda
    shared with the administrator check, answered through the shared creator-admin helper;
  * the withheld-read counter family is pre-seeded (seed_forensics_tier_metrics);
  * the file search job routes' three selector reads are bound (the visibility answer and the
    resolve each taken from one gathering with its failed-read report, the fleet-admin grant), a
    grant read that could not be made answers unknown, and only the scope ladder's typed permanent
    reasons set `abort_permanent`;
  * the drawer's Response:Read probe is the QUIET draw-time fleet-read probe, and the drawer's
    audit row is persisted through a real audit sink;
  * the dashboard results fragment's audit sink (set_persist_audit_fn) is wired before its
    registration: an unwired sink reads as "audit off", so a dropped setter silently loses the
    response.forensics.read rows;
  * setters that take effect only at registration run BEFORE the matching register_routes call;
  * lifetime orderings (ORDER_ANCHORS): the plugin-set member is declared before every member that
    borrows it, the agent service gets the set before its listener starts, and MCP gets the set and
    the resolver before the web thread starts;
  * no wiring spells the unwired hatches (a null plugin set passed to a setter or a Deps field,
    for_fixed_plugin_poll(nullptr));
  * the raw failure text of a command response (`resp.error().message()`) is read at EXACTLY the
    sites it is read today in agent_service_impl.cpp (a second file, checked by
    agent_service_problems): the two that feed the stored response row, and the one inside
    failure_text_for_sinks that reduces it for every other sink. A new read is a new sink of text
    the tier does not cover, and it fails here until it is reviewed and counted.

Robustness: comments are stripped with a literal-aware scanner (a string such as "/api/*" must not
open a comment), whitespace is collapsed and removed around punctuation, so line wrapping,
re-indentation and comment text mentioning a token cannot satisfy or break a check. Patterns anchor
on distinctive tokens, never line numbers.

The raw-failure-text pins are lexical too: they count the spellings `X.error().message()`,
`X->error().message()`, any `.message()` / `->message()`, `resp.error()` / `resp->error()` and forbid
the whole-message dumps (`DebugString`, the `Serialize*` and `AppendToString` family, JSON and text
format printers, `GetReflection()`) and the submessage hand-outs (`mutable_error()`,
`release_error()`). A response
renamed to something other than `resp` and then read only through a dump helper outside this file
is not seen (review-enforced), and neither is a read through a dump spelling not listed here.

Lexical only: it cannot see a relocation that keeps the tokens but changes control flow, or a
statement that is present but sits in a branch that never runs (review-enforced). The companion
tests/test_forensics_tier_wiring_lexical_selftest.py deletes each required statement in memory and
requires the gate to name it, so a stale pattern fails loudly instead of passing vacuously.

Usage: python3 -I tests/test_forensics_tier_wiring_lexical.py
"""
from __future__ import annotations

import functools
import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_CPP = os.path.join("server", "core", "src", "server.cpp")
AGENT_SERVICE_CPP = os.path.join("server", "core", "src", "agent_service_impl.cpp")
TAG = "test_forensics_tier_wiring_lexical"
HINT = (" (this gate pins the #4990 Forensics-tier wiring; if server.cpp was legitimately restructured "
        "or renamed, update tests/test_forensics_tier_wiring_lexical.py and its selftest)")


def strip_comments(text: str) -> str:
    """Drop // and /* */ comments, leaving string, character and raw-string literals intact."""
    out, i, n = [], 0, len(text)
    raw_open = re.compile(r'R"([^()\\\s]{0,16})\(')
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif two == "/*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif c == "R" and text[i + 1:i + 2] == '"' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            m = raw_open.match(text, i)
            if m:
                end = text.find(")" + m.group(1) + '"', m.end())
                j = n if end < 0 else end + len(m.group(1)) + 2
                out.append(text[i:j])
                i = j
            else:
                out.append(c)
                i += 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":  # a C++14 digit separator is not a quote
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


_PUNCT = re.compile(r" ?([(){},;=:.&<>*\[\]!?|]|->) ?")


# strip_comments is a per-character scan, so canonicalising the ~1400-file production tree costs
# seconds. The tree-wide pins and the selftest's mutation cases canonicalise the SAME unchanged file
# texts again and again (a mutated copy of the tree shares every other file's string object), so the
# result is memoised on the text. The bound holds the whole tree with headroom for the mutated copies
# of the few large files without growing with the number of cases.
@functools.lru_cache(maxsize=3072)
def canonical(src: str) -> str:
    """Comment-free, whitespace-collapsed text with spaces removed around punctuation."""
    t = re.sub(r"\s+", " ", strip_comments(src))
    return _PUNCT.sub(r"\1", t)


# Each row: (id, pattern over canonical(), why). The pattern carries a named group `k`: the key
# statement the selftest deletes. DOTALL is on; gaps are bounded so a deleted statement cannot be
# satisfied by a copy of the same field in a different construction further away.
_FP = r"forensics_plugins\(\)"
_VF = r"forensics_visibility_fn"
REQUIRED: list[tuple[str, str, str]] = [
    ("derive-set",
     r"(?P<k>forensics_plugin_set_=yuzu::server::derive_forensics_plugin_set\(capability_registry_\);)",
     "the Forensics plugin set must be derived from the composed capability registry, once"),
    ("boot-refusal",
     r"if\(!forensics_plugin_set_\)\{const auto defect=yuzu::server::forensics_catalogue_defect\(capability_registry_\);"
     r"spdlog::error\([^;]*\);(?P<k>startup_failed_=true;)\}",
     "an empty or unsound Forensics plugin set must refuse to start (startup_failed_)"),
    ("member-order",
     r"capability_registry_\{YUZU_ALL_CAPABILITY_FRAGMENTS\};.{0,600}?"
     r"(?P<k>std::optional<yuzu::server::ForensicsPluginSet>forensics_plugin_set_;)",
     "the plugin-set member must be declared after the registry it is derived from"),
    ("borrow-accessor",
     r"(?P<k>const yuzu::server::ForensicsPluginSet\*forensics_plugins\(\)const noexcept\{"
     r"return forensics_plugin_set_\?&\*forensics_plugin_set_:nullptr;\})",
     "forensics_plugins() must hand out the derived set, nullptr only for a failed boot"),
    ("metrics-seed",
     r"(?P<k>yuzu::server::seed_forensics_tier_metrics\(metrics_\);)",
     "the withheld-read counter family must be pre-seeded so absent-vs-zero is meaningful"),
    ("agent-service-set",
     r"(?P<k>agent_service_\.set_forensics_plugin_set\(" + _FP + r"\);)",
     "the live output bus must receive the plugin set (unset publishes no output row)"),
    ("tracker-set",
     r"(?P<k>execution_tracker_->set_forensics_plugin_set\(" + _FP + r"\);)",
     "the execution tracker must receive the plugin set (error text sanitization)"),
    ("policy-evaluator-set",
     r"PolicyEvaluator::Deps\{[^;]{0,1500}?(?P<k>\.forensics_plugins=" + _FP + r")",
     "the policy evaluator must receive the plugin set (its verdict read and its fixed token need it; unset scores unknown)"),
    ("response-routes-set",
     r"response::Deps\{[^;]{0,700}?(?P<k>\.forensics_plugins=" + _FP + r")",
     "the response routes must receive the plugin set"),
    ("response-routes-fn",
     r"response::Deps\{[^;]{0,700}?(?P<k>\." + _VF + r"=" + _VF + r")",
     "the response routes must receive the visibility resolver"),
    # NOTE (hardware-routes-fn / -set): these two anchor on the field ORDER at the tail of the
    # HardwareRoutes::Deps initializer (`.write_gate`, then the visibility fn, then the plugin set,
    # then `});`). Reordering those designated fields breaks THIS gate, not the wiring: update the
    # pattern rather than "fixing" the server.
    ("hardware-routes-fn",
     r"\.write_gate=WriteGate\{resolve_session_fn,cfg_\.csrf_trusted_origins\},(?P<k>\." + _VF + r"=" + _VF + r"),",
     "the hardware routes must receive the visibility resolver"),
    ("hardware-routes-set",
     r"\." + _VF + r"=" + _VF + r",(?P<k>\.forensics_plugins=" + _FP + r"),\}\);",
     "the hardware routes must receive the plugin set"),
    ("hardware-known-plugin",
     r"(?P<k>\.known_plugin_fn=\[this\]\(const std::string&plugin\)\{return capability_registry_\.knows_plugin\(plugin\);\})",
     "the hardware result poll must validate its plugin against the composed catalogue"),
    ("dashboard-set",
     r"(?P<k>dashboard_routes_->set_forensics_plugin_set\(" + _FP + r"\);).*?dashboard_routes_->register_routes\(",
     "the dashboard routes must receive the plugin set before registration"),
    ("dashboard-fn",
     r"(?P<k>dashboard_routes_->set_forensics_visibility_fn\(" + _VF + r"\);).*?dashboard_routes_->register_routes\(",
     "the dashboard routes must receive the visibility resolver before registration"),
    ("dashboard-persist-audit",
     r"(?P<k>dashboard_routes_->set_persist_audit_fn\(audit_fn\);).*?dashboard_routes_->register_routes\(",
     "the dashboard results fragment's response.forensics.read row must be persisted through a real "
     "audit sink (an unwired sink reads as audit-off, not as a failure)"),
    # NOTE (file-search-job-results-fn): anchors on the field ORDER at the tail of the file search job
    # routes' Deps initializer (`.metrics`, then the fleet read gate, then `.ports`), like the hardware rows
    # above: update the pattern with a reordering, never "fix" the server to satisfy it.
    ("file-search-job-results-fn",
     r"file_search_job_routes::Deps\{.{0,2500}?\.metrics=&metrics_,(?P<k>\.fleet_read_fn=fleet_read_fn),\.ports=",
     "the file search job results route must receive the fleet read gate (an unwired one answers 503, "
     "never a read)"),
    ("file-search-job-mcp-deps",
     r"(?P<k>mcp_server_->set_file_search_job_deps\(\{\.ports=file_search_job_ports,)",
     "the MCP file search job tools must be wired with the ports the routes use (their results tool "
     "asks the server's fleet read gate)"),
    # The three selector reads of a `scope` / `scope_expression` file search job, and the fail-closed
    # answers under them. Not Forensics wiring: this gate holds the route's server.cpp rows.
    ("file-search-selector-unfiltered",
     r"file_search_job_ports\.caller_unfiltered=\[this\]\(const auth::Session&sess\)->std::optional<bool>\{"
     r"bool unreadable=false;const auto visible=yuzu::server::authz::gather_exec_visible\("
     r"sess,exec_visible_sources\(\),&unreadable\);"
     r"(?P<k>if\(unreadable\)return std::nullopt;)"
     r"return!visible\.has_value\(\);\};",
     "the visibility answer and its failed-read report must come from one gathering: a failed read "
     "narrows the set to deny-all, which is not an answer"),
    ("file-search-selector-fleet-admin",
     r"(?P<k>file_search_job_ports\.fleet_admin=\[this\]\(const auth::Session&sess\)\{"
     r"return fleet_admin_grant\(sess\);\};)",
     "the all-devices rule must ask the fleet-admin grant, which can answer `unknown`"),
    ("file-search-selector-resolve",
     r"(?P<k>file_search_job_ports\.resolve=\[this\]\(const auth::Session&sess,const yuzu::server::"
     r"software_sync::Selector&sel\)\{return software_sync_resolve\(sess,sel,\"file-search-scope-\",true\);\};)",
     "a selector is resolved by the confined sync resolver, under the session asking, and refused "
     "when the session's visibility cannot be read"),
    ("file-search-selector-resolve-report",
     r"bool unreadable=false;const auto visible=yuzu::server::authz::gather_exec_visible\("
     r"sess,exec_visible_sources\(\),&unreadable\);(?P<k>auto resolved=software_sync::resolve_targets\("
     r"sel,visible,ex,refuse_unreadable_visibility&&unreadable\);)",
     "the resolver must get the failed-read report of the very gathering it intersects with"),
    ("fleet-admin-unread-answer",
     r"(?P<k>if\(!admin&&unreadable\)return std::nullopt;)",
     "a grant read the answer needed and could not make is unknown, never `not an administrator`"),
    ("scope-abort-permanent",
     r"(?P<k>out\.abort_permanent=ladder\.abort_reason==yuzu::server::ScopeAbortReason::OwnerCheckFailed\|\|"
     r"ladder\.abort_reason==yuzu::server::ScopeAbortReason::ResultSetUnusablePermanent;)",
     "only the ladder's two typed permanent reasons refuse a result set as unusable"),
    ("workflow-set",
     r"(?P<k>wf_deps\.forensics_plugins=" + _FP + r";).*?workflow_routes_->register_routes\(",
     "the workflow routes (executions drawer, bundle paths) must receive the plugin set"),
    ("workflow-fn",
     r"(?P<k>wf_deps\.forensics_visibility_fn=" + _VF + r";).*?workflow_routes_->register_routes\(",
     "the workflow routes must receive the visibility resolver"),
    ("workflow-quiet-probe",
     r"(?P<k>wf_deps\.response_probe_fn=draw_fleet_read_fn;).*?workflow_routes_->register_routes\(",
     "the drawer's Response:Read probe must be the quiet draw-time fleet-read probe"),
    ("workflow-persist-audit",
     r"(?P<k>wf_deps\.persist_audit_fn=audit_fn;).*?workflow_routes_->register_routes\(",
     "the drawer's response.forensics.read row must be persisted through a real audit sink"),
    ("rest-set",
     r"(?P<k>rest_api_v1_->set_forensics_plugin_set\(" + _FP + r"\);).*?rest_api_v1_->register_routes\(",
     "REST v1 must receive the plugin set BEFORE register_routes (captured by value there)"),
    ("rest-fn",
     r"(?P<k>rest_api_v1_->set_forensics_visibility_fn\(" + _VF + r"\);).*?rest_api_v1_->register_routes\(",
     "REST v1 must receive the visibility resolver BEFORE register_routes"),
    ("mcp-set",
     r"(?P<k>mcp_server_->set_forensics_plugin_set\(" + _FP + r"\);)",
     "MCP must receive the plugin set"),
    ("mcp-fn",
     r"(?P<k>mcp_server_->set_forensics_visibility_fn\(" + _VF + r"\);)",
     "MCP must receive the visibility resolver"),
    ("resolver-auth-routes",
     r"resolve_forensics_visible\(\{[^}]*?(?P<k>\.auth_routes=auth_routes_\.get\(\))",
     "the resolver needs the auth routes (the global Forensics:Read proof)"),
    ("resolver-metrics",
     r"resolve_forensics_visible\(\{[^}]*?(?P<k>\.metrics=&metrics_)\}",
     "the resolver needs the metrics registry (the withheld-read counter)"),
    ("materializer",
     r"(?P<k>result_set_members\(\*response_store_," + _FP + r",p\))",
     "the result-set materializer must read through result_set_members with the plugin set"),
    ("file-search-job-admin-read",
     r"(?P<k>const auto creator_is_admin=\[this\]\(const std::string&username\)->"
     r"yuzu::server::ArmingResult\{"
     r"return yuzu::server::stored_creator_is_admin\(username,stored_user_read\(\),"
     r"std::unexpected\(std::string\(\"auth store not wired\"\)\)\);\};)",
     "the file search job tick must read the creator's CURRENT legacy admin role fresh, through the "
     "one shared creator-admin helper (an unwired auth store is unavailable, never a definite "
     "answer), in one lambda shared by the visibility and the administrator checks"),
    ("stored-user-read",
     r"(?P<k>yuzu::server::StoredUserRead stored_user_read\(\)\{if\(!auth_db_\)return\{\};"
     r"return\[this\]\(const std::string&username\)\{return auth_db_->get_user\(username\);\};\})",
     "the ONE auth-store read of a stored username: the arming check, the dispatch caller derivation "
     "and the file search job tick all read the user through it (an unwired store is an empty "
     "function, never a stub user)"),
    ("file-search-job-audit",
     r"FileSearchJobRunner::Deps\{.{0,6000}?\.audit=\[this\]\(const AuditEvent&ev\)\{"
     r"(?P<k>const bool persisted=audit_store_&&audit_store_->log\(ev\);)",
     "the audit sink of the file search job runner's rows (create, end) must persist through "
     "the audit store, and report whether it did "
     "(an unwired sink or a literal true would leave a compliance row unwritten and unseen)"),
    ("file-search-job-approval-covers",
     r"FileSearchJobRunner::Deps\{.{0,8000}?\.approval_covers=\[this\]\(const std::string&approval_id,"
     r"const std::string&creator,const std::string&subject\)\{"
     r"(?P<k>auto covered=yuzu::server::file_search_job_approval_covers\(approval_manager_\.get\(\),"
     r"approval_id,creator,subject\);)",
     "the file search job's approval cover must ask the production adapter with the server's own "
     "approval manager, the ticket id, the creator and the subject (an unwired manager reads as "
     "unavailable and holds the job; a literal true would run a job whose approval has ended)"),
    ("file-search-job-read",
     r"FileSearchJobRunner::Deps\{.{0,2000}?\.read_chunks=\[this\].{0,300}?"
     r"(?P<k>return yuzu::server::read_slice_chunks\(\*response_store_," + _FP +
     r",execution_id,agent_id\);)",
     "the file search job's stored-answer read must be read_slice_chunks with the plugin set "
     "(never a stub)"),
    ("file-search-job-creator-exists",
     r"FileSearchJobRunner::Deps\{.{0,10000}?\.creator_exists=\[this\]\(const std::string&username\)\{"
     r"(?P<k>return yuzu::server::stored_creator_exists\(username,stored_user_read\(\),"
     r"std::unexpected\(std::string\(\"auth store not wired\"\)\)\);)\}",
     "the read that confirms a slice refused as anonymous must ask the shared helper over the ONE "
     "auth-store read (an unwired auth store is unavailable; a literal false would end the job)"),
    ("file-search-job-kill-switch",
     r"FileSearchJobRunner::Deps\{.{0,10000}?\.kill_switch_allows=\[this\]\(std::string_view plugin,"
     r"std::string_view action\)\{"
     r"(?P<k>return yuzu::server::file_search_job_kill_switch_allows\(plugin_config_store_\.get\(\),"
     r"plugin,action\);)\}",
     "the read that confirms a slice refused as kill-switched must ask the production adapter with "
     "the server's own plugin config store (a literal false would end the job)"),
]

# Lifetime orderings. Each row's key statement must appear BEFORE its anchor in the file; the
# selftest moves the key statement after the anchor and requires the row to be named.
#   * the plugin-set member is declared before every member that borrows `forensics_plugins()`, so
#     reverse-order destruction keeps the borrowed pointer valid until the borrowers are gone;
#   * the agent service receives the set before its gRPC listener starts (the first ingest runs on
#     a listener thread), and MCP receives it before the web thread starts.
# Anchors are the canonical (comment-free, punctuation-tight) spelling of the declaration or call.
_SET_MEMBER = r"(?P<k>std::optional<yuzu::server::ForensicsPluginSet>forensics_plugin_set_;)"
ORDER_ANCHORS: dict[str, str] = {
    "member-before-agent-service": "detail::AgentServiceImpl agent_service_;",
    "member-before-response-store": "std::unique_ptr<ResponseStore>response_store_;",
    "member-before-execution-tracker": "std::unique_ptr<ExecutionTracker>execution_tracker_;",
    "member-before-policy-evaluator": "std::unique_ptr<PolicyEvaluator>policy_evaluator_;",
    "member-before-rest-api": "std::unique_ptr<RestApiV1>rest_api_v1_;",
    "member-before-mcp-server": "std::unique_ptr<mcp::McpServer>mcp_server_;",
    "member-before-hardware-routes": "std::unique_ptr<HardwareRoutes>hardware_routes_;",
    "member-before-dashboard-routes": "std::unique_ptr<DashboardRoutes>dashboard_routes_;",
    "member-before-workflow-routes": "std::unique_ptr<WorkflowRoutes>workflow_routes_;",
    "agent-service-set-before-listener": "agent_server_=builder.BuildAndStart();",
    "mcp-set-before-web-thread": "web_thread_=std::thread(",
    "mcp-fn-before-web-thread": "web_thread_=std::thread(",
}
for _rid, _anchor in ORDER_ANCHORS.items():
    if _rid.startswith("member-before-"):
        _pat = _SET_MEMBER + r".*?" + re.escape(_anchor)
        _why = ("the plugin-set member must be declared before the member that borrows it, so it is "
                "destroyed after it")
    elif _rid == "agent-service-set-before-listener":
        _pat = (r"(?P<k>agent_service_\.set_forensics_plugin_set\(" + _FP + r"\);).*?" + re.escape(_anchor))
        _why = "the agent service must receive the plugin set before its gRPC listener starts"
    elif _rid == "mcp-set-before-web-thread":
        _pat = (r"(?P<k>mcp_server_->set_forensics_plugin_set\(" + _FP + r"\);).*?" + re.escape(_anchor))
        _why = "MCP must receive the plugin set before the web thread starts serving"
    else:
        _pat = (r"(?P<k>mcp_server_->set_forensics_visibility_fn\(" + _VF + r"\);).*?" + re.escape(_anchor))
        _why = "MCP must receive the visibility resolver before the web thread starts serving"
    REQUIRED.append((_rid, _pat, _why))

# Patterns whose occurrence COUNT is pinned (a deleted site must not hide behind the others).
COUNTED: list[tuple[str, str, int, str]] = [
    ("fixed-plugin-polls",
     r"(?P<k>ResponseTierFilter::for_fixed_plugin_poll\(" + _FP + r"\))", 3,
     "the DEX, Echo and device fixed-plugin polls must each build their tier with the plugin set"),
    # The two call anchors of ORDER_ANCHORS: a second occurrence would let the "before" ordering be
    # satisfied against the wrong site and weaken two rows silently.
    ("anchor-listener-start", r"(?P<k>agent_server_=builder\.BuildAndStart\(\);)", 1,
     "the agent gRPC listener starts at exactly one site (ORDER_ANCHORS measures against it)"),
    ("anchor-web-thread", r"(?P<k>web_thread_=std::thread\()", 1,
     "the web thread starts at exactly one site (ORDER_ANCHORS measures against it)"),
    ("file-search-job-ports", r"(?P<k>file_search_job_routes::make_ports\()", 1,
     "the file search job ports are bound once and shared by the routes and the MCP tools"),
    ("fleet-admin-unreadable-reads", r"(?P<k>unreadable=!granted\.has_value\(\);)", 2,
     "both grant reads of fleet_admin_grant (engine and RBAC) must record that they could not read"),
]

# COUNTED rows whose count is EXACT, not a minimum: a second occurrence of one of these anchors
# would let the "before" ordering rows be satisfied against the wrong site.
COUNTED_EXACT: frozenset[str] = frozenset(
    {"anchor-listener-start", "anchor-web-thread", "file-search-job-ports"})

# Spellings that open an unwired hatch. Each must NOT occur.
FORBIDDEN: list[tuple[str, str, str]] = [
    ("null-set-setter", r"set_forensics_plugin_set\((nullptr|NULL|0)\)",
     "a setter handed a null plugin set"),
    ("null-set-field", r"\.forensics_plugins=(nullptr|NULL|0)\b",
     "a Deps field handed a null plugin set"),
    ("null-fixed-poll", r"for_fixed_plugin_poll\((nullptr|NULL|0)\)",
     "for_fixed_plugin_poll handed a null plugin set"),
    # There is no scoped Forensics read tier (W1): the resolver has one global proof and no store of
    # its own, so a definitive global denial cannot perform a management-group lookup. Handing it a
    # store again would reopen that branch.
    ("resolver-rbac-store-dep", r"resolve_forensics_visible\(\{[^}]*?\.rbac_store=",
     "the resolver must not be handed an RBAC store (there is no scoped Forensics read tier)"),
    ("resolver-mgmt-store-dep", r"resolve_forensics_visible\(\{[^}]*?\.mgmt_store=",
     "the resolver must not be handed a management-group store (there is no scoped Forensics read tier)"),
]

# Tokens that must NOT appear (comments stripped) in the files that implement the Forensics read
# tier, keyed by base name under server/core/src. The resolver holds no store, so a definitive global
# denial performs no management-group lookup; the filter and the SQL builder have no per-agent
# exemption. GREP LIMIT: lexical only. It cannot see a lookup reached through a new dependency spelt
# some other way (for example a new Deps member of another type), nor a SQL arm that names the agent
# column through a different variable; the unit tests assert the behavior (a group-scoped grant and
# an unsupported subset both read no Forensics row) and review covers the rest.
# The resolver's two files stay store-free.
FORBIDDEN_TIER_TOKENS: dict[str, list[tuple[str, str, str]]] = {
    "forensics_visibility.cpp": [
        ("resolver-no-scoped-lookup", r"visible_agents_for_permission",
         "the resolver must not look up scoped visibility (no scoped Forensics read tier)"),
        ("resolver-no-mgmt-store-token", r"mgmt_store|ManagementGroupStore|management_group_store",
         "the resolver must not reference a management-group store"),
        ("resolver-no-rbac-store-token", r"rbac_store|RbacStore|rbac_enforcement_in_effect",
         "the resolver must not reference an RBAC store (the global proof goes through AuthRoutes)"),
    ],
    "forensics_visibility.hpp": [
        ("resolver-deps-no-stores", r"mgmt_store|ManagementGroupStore|rbac_store|RbacStore|"
         r"ScopeReadFailed|scope_read_failed",
         "ForensicsVisibilityDeps must not hold a store, and the reason set has no scope_read_failed"),
    ],
    "response_tier_filter.hpp": [
        ("filter-no-exempt-agents", r"exempt_agents",
         "the tier filter has no per-agent exemption (a present subset fails closed)"),
    ],
    "response_store.cpp": [
        ("store-no-exempt-agents", r"exempt_agents|\bagent_col\b",
         "the tier SQL clause has no per-agent exemption arm"),
    ],
}


# Patterns over agent_service_impl.cpp whose occurrence count is pinned EXACTLY (a new read is as
# much a defect as a deleted one). Every count is over canonical text, so wrapping and comments
# cannot move it. The first row is the catch-all: ANY `.error().message()` read, whatever it is
# assigned to; the other two say where today's reads are.
EXACT_AGENT_SERVICE: list[tuple[str, str, int, str]] = [
    ("raw-failure-text-reads", r"(?:\.|->)error\(\)(?:\.|->)message\(\)", 3,
     "the raw failure text of a command response is read at exactly three sites; a new read is a "
     "new sink the Forensics tier does not cover (route it through failure_text_for_sinks)"),
    # The same text reached another way: through a pointer or a held reference (`const auto& e =
    # resp.error(); e.message()`), so BOTH halves are pinned separately. Every `.message()` read in
    # this file is today one of the three above, and so is every `resp.error()` accessor.
    ("raw-failure-text-any-message-read", r"(?:\.|->)message\(\)", 3,
     "a `.message()` read anywhere in this file (through a pointer, a held reference, any variable) "
     "is a possible new sink of the raw failure text; there are exactly three today"),
    ("raw-failure-text-error-accessor", r"\bresp(?:\.|->)error\(\)", 3,
     "the response's error submessage is taken at exactly three sites; holding it in a reference "
     "or passing it on is a new way to reach the raw failure text"),
    ("raw-failure-text-stored-row", r"err_detail=resp\.error\(\)\.message\(\);", 2,
     "the stored response row (Subscribe and gateway ingest) keeps the raw text; it is read only "
     "through the tier-filtered stored-response reads"),
    ("raw-failure-text-helper", r"std::string text=resp\.error\(\)\.message\(\);", 1,
     "failure_text_for_sinks is the one place the raw text is reduced for the other sinks"),
    # The tracker write path skips its Forensics lookup when the persisted text equals the incoming
    # one, because the incoming text was already reduced here. Dropping this call would let a raw
    # Forensics failure text through the status upsert unreduced.
    ("tracker-status-text-reduced", r"\bs\.error_detail=failure_text_for_sinks\(", 1,
     "notify_exec_tracker must reduce the status text with failure_text_for_sinks: the tracker "
     "write path relies on the incoming text already being reduced (it skips the lookup when the "
     "persisted text equals it)"),
    # The pinned assignment above is only meaningful if nothing rewrites the field afterwards in
    # the same function. Every write to `s.error_detail` in this file (assignment, compound
    # assignment, or a mutating string call) is counted; the one allowed is the reduction itself.
    ("tracker-status-text-not-rewritten",
     r"\bs\.error_detail(?:=(?!=)| ?\+=|\.(?:append|assign|clear|swap|push_back|insert|replace|resize|erase)\()",
     1,
     "the status text must not be written again after the failure_text_for_sinks reduction: the "
     "tracker write path trusts it as already reduced"),
]


# Spellings that serialize or dump a whole message, including the error text, without ever calling
# `.message()`. None occurs in agent_service_impl.cpp today; each must NOT occur.
FORBIDDEN_AGENT_SERVICE: list[tuple[str, str, str]] = [
    ("raw-failure-text-dump",
     r"(?:Short|Utf8)?DebugString\(|SerializeAsString\(|SerializeToString\(|SerializeToArray\(|"
     r"SerializeToOstream\(|SerializeToCodedStream\(|SerializePartial\w*\(|AppendToString\(|"
     r"AppendPartialToString\(|\bMessageToJson|\bTextFormat\b|GetReflection\(",
     "a whole-message dump of a command response would carry the raw failure text; reduce it with "
     "failure_text_for_sinks and log or store only that"),
    ("raw-failure-text-mutable-error", r"(?:\.|->)(?:mutable_error|release_error|unsafe_arena_release_error)\(\)",
     "mutable_error(), release_error() and unsafe_arena_release_error() hand out the error "
     "submessage; no ingest path needs them"),
]


# ExecutionTracker::update_agent_status trusts its caller to have reduced the failure text at
# ingest (see the precondition on its declaration). Exactly one production caller exists, in
# agent_service_impl.cpp; a second caller, in any file under server/core/src, is a new writer of
# that text and fails here until it is reviewed and counted. Receivers that are the policy or
# deployment stores (unrelated classes with a same-named method) are not tracker calls.
SRC_DIR = os.path.join("server", "core", "src")
TRACKER_CALLER_FILE = "agent_service_impl.cpp"
_TRACKER_CALL = re.compile(r"(?:->|\.)update_agent_status\(")
_TRACKER_PMF = re.compile(r"&ExecutionTracker::update_agent_status\b")
_OTHER_RECEIVERS = ("policy_store", "deployment_store")


def tracker_caller_problems(sources: dict[str, str]) -> list[tuple[str, str]]:
    """(id, message) when ExecutionTracker::update_agent_status is not called from exactly one site.

    `sources` maps a file name (base name) to its text. Comments are stripped first.
    """
    sites: list[str] = []
    for name in sorted(sources):
        t = canonical(sources[name])
        for m in _TRACKER_CALL.finditer(t):
            if any(r in t[max(0, m.start() - 40):m.start()] for r in _OTHER_RECEIVERS):
                continue
            sites.append(name)
        # A pointer to member (`&ExecutionTracker::update_agent_status`) also reaches it.
        sites.extend(name for _ in _TRACKER_PMF.finditer(t))
    out: list[tuple[str, str]] = []
    if sites != [TRACKER_CALLER_FILE]:
        out.append(("tracker-update-agent-status-callers",
                    f"tracker-update-agent-status-callers: ExecutionTracker::update_agent_status must have "
                    f"exactly one call site, in {TRACKER_CALLER_FILE} (the ingest that reduces the failure "
                    f"text); found {len(sites)}: {sites}. A new caller must reduce the text with "
                    f"failure_text_for_sinks first and be reviewed, then be counted here"))
    return out


def tier_token_problems(sources: dict[str, str]) -> list[tuple[str, str]]:
    """(id, message) per forbidden token found in a Forensics read tier source file.

    `sources` maps a base name (as `read_src_tree` returns, relative to server/core/src) to its text.
    A file that is missing is itself a problem: a renamed file would otherwise pass vacuously.
    """
    out: list[tuple[str, str]] = []
    for name, rules in FORBIDDEN_TIER_TOKENS.items():
        if name not in sources:
            out.append((f"missing-{name}", f"missing-{name}: {name} not found under {SRC_DIR}; the "
                        f"scoped-branch absence checks would pass vacuously (renamed? update this gate)"))
            continue
        t = canonical(sources[name])
        for rid, pat, why in rules:
            if re.search(pat, t, re.S):
                out.append((rid, f"{rid}: {name}: {why}"))
    return out


def read_src_tree() -> dict[str, str]:
    root = os.path.join(REPO_ROOT, SRC_DIR)
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith((".cpp", ".hpp", ".h", ".cc")):
                with open(os.path.join(dirpath, f), encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(os.path.join(dirpath, f), root).replace(os.sep, "/")] = fh.read()
    return out


# -- #4990 (UP-7): server-authored response provenance ---------------------------------------------
# A response's stored plugin decides its read tier and the treatment of every derived sink, so it
# must come from the SERVER's dispatch record (resolve_response_provenance), never from the command
# id an agent echoes. Lexical pins, per file under server/core/src (canonical text: comments out,
# whitespace collapsed). Each row is (id, pattern, exact count, why). GREP LIMIT: lexical only. It
# cannot see a classification reached through a differently-spelt parse of the id (the first row
# bans the spellings this file has used); the unit tests assert the behavior on both ingest paths.
PROVENANCE_EXACT: dict[str, list[tuple[str, str, int, str]]] = {
    "agent_service_impl.cpp": [
        ("prov-no-extract-plugin", r"\bextract_plugin\(", 0,
         "the stored plugin must not be parsed from the command id the agent echoes"),
        ("prov-no-id-parse", r"command_id(?:\(\))?\.(?:find|rfind|substr)\(", 0,
         "an ingest path must not split the command id to classify a response"),
        ("prov-no-second-lookup", r"\bresolve_execution_id\b|\blookup_execution_id\b", 0,
         "the old per-site execution-id lookups are gone: one provenance lookup per frame"),
        ("prov-one-record-read", r"->lookup_command_record\(", 1,
         "the dispatch record is read in exactly one place (resolve_response_provenance)"),
        ("prov-resolved-once-per-frame",
         r"=resolve_response_provenance\(resp\.command_id\(\)(?:,resp\.output\(\)==\"__keepalive__\")?\)", 5,
         "each ingest path (direct Subscribe, gateway proxy) resolves provenance once per frame: "
         "RUNNING and terminal branch, two paths, plus the one read of a frame the response "
         "ingest gate dropped (audit_registry_frame_past_gate, for its registry audit only)"),
        ("prov-notify-sites", r"(?<![:\w])notify_exec_tracker\(", 6,
         "notify_exec_tracker is called at exactly six sites (keepalive, RUNNING, terminal on each path)"),
        ("prov-notify-carries-provenance",
         r"(?<![:\w])notify_exec_tracker\(resp\.command_id\(\),agent_id,resp,prov,response_dropped\)", 4,
         "every RUNNING and terminal notify_exec_tracker call passes the frame's already-resolved "
         "provenance and the frame's own dropped-answer flag"),
        ("prov-notify-keepalive-false",
         r"\{notify_exec_tracker\(resp\.command_id\(\),agent_id,resp,prov,false\);(?:continue|return);\}", 2,
         "only the two keepalive branches pass a literal false dropped-answer flag"),
        ("prov-plugin-aliases", r"const std::string&(?:plugin|plugin_name|gw_plugin)=prov\.plugin;", 4,
         "the plugin used by the stored row, the live output and the registry audit is the resolved one"),
        ("prov-no-call-in-plugin-assign", r"\b(?:sr|ae)\.plugin=[^;]*\(", 0,
         "a stored row's or analytics event's plugin is assigned from the resolved label, never from a call"),
        ("prov-sinks-reduce-by-resolved-plugin", r"failure_text_for_sinks\(prov\.plugin,resp\)", 3,
         "the failure text of every sink is reduced by the resolved plugin (terminal x2, tracker status)"),
        ("prov-audit-by-resolved-plugin",
         r"audit_registry_frame\(agent_id,resp,(?:plugin|prov\.plugin)\)", 5,
         "the registry audit decides by the resolved plugin (four ingest sites and the dropped "
         "frame's audit_registry_frame_past_gate)"),
        ("prov-live-output-by-resolved-plugin", r"publish_output_rows\(agent_id,plugin,resp\.output\(\)\)", 2,
         "the live output stream decides by the resolved plugin"),
        # #3678: the skip block carries exactly ONE extra statement between the degrade count and the
        # return -- `if (tracker) tracker->note_unrecorded_dispatch();` -- because a skipped record
        # is a dispatch the outbox redelivery horizon must still count. It is REQUIRED (deleting it
        # fails this pin), and nothing else is allowed there: the degrade count, the
        # `note_skipped()` and the `return` stay pinned.
        ("prov-latch-skip-after-trip",
         r"if\(latch&&latch->tripped\(\)\)\{latch->note_skipped\(\);"
         r"metrics_\.counter\(\"yuzu_exec_correlation_write_degrade_total\"\)\.increment\(\);"
         r"if\(tracker\)tracker->note_unrecorded_dispatch\(\);return;\}", 1,
         "a write after the loop's first failure is skipped AND counted as a degrade"),
        ("prov-latch-short-budget",
         r"latch\?tracker->record_command_dispatch\(command_id,plugin,action,execution_id,"
         r"latch->lease_timeout\(\),owner_key,&owner_conflict\)"
         r":tracker->record_command_dispatch\(command_id,plugin,action,execution_id,"
         r"std::nullopt,owner_key,&owner_conflict\)", 1,
         "a latched write uses the short fan-out lease budget; an unlatched one the ordinary budget"),
        # An owner-conflict refusal is not a store outage (#9163): it neither trips the latch nor
        # counts as a degrade, so both sit inside `if(!owner_conflict)`.
        ("prov-latch-trips-on-failure",
         r"bool owner_conflict=false;.{0,700}?if\(!recorded\)\{if\(!owner_conflict\)\{if\(latch\)latch->trip\(\);"
         r"metrics_\.counter\(\"yuzu_exec_correlation_write_degrade_total\"\)\.increment\(\);\}", 1,
         "the first failed write of a latched loop trips the latch and is counted, an owner-conflict "
         "refusal does neither"),
    ],
    "server.cpp": [
        ("prov-chokepoint-records-once", r"agent_service_\.record_command_dispatch\(", 1,
         "the dispatch record is written at exactly one place: build_classified_command"),
        ("prov-record-after-finalize",
         r"if\(!finalized\)\{.{0,4500}?\}agent_service_\.record_command_dispatch\(command_id,"
         r"finalized->wire\(\)\.plugin\(\),finalized->wire\(\)\.action\(\),execution_id,record_latch,"
         r"caller\.record_owner\);"
         r"return std::move\(\*finalized\);", 1,
         "the record is written after classification, authorization and the kill switch (a denied "
         "dispatch records nothing), with the wire plugin, the wire action and the caller's record "
         "owner (#9163), just before the command is handed back"),
        ("prov-latch-param-defaults-null",
         r"\bDispatchRecordLatch\*record_latch=nullptr\)", 1,
         "the builder's latch parameter defaults to null: every caller that does not name a latch "
         "keeps the ordinary lease budget and is never skipped"),
        ("prov-latch-declarations", r"DispatchRecordLatch record_latch\{", 1,
         "exactly one loop declares a dispatch-record latch (the operator Guardian push); a second "
         "needs this pin, the doc and a review"),
        ("prov-latch-passed-once", r"&record_latch", 1,
         "a latch is handed to build_classified_command at exactly the one loop site; any other "
         "dispatch (REST, MCP, dashboard, workflow, scheduler, policy, preflight) keeps the "
         "ordinary lease budget"),
        ("prov-latch-guardian-loop",
         r"int sent=0;yuzu::server::DispatchRecordLatch record_latch\{\"operator Guardian push\"\};"
         r"for\(const auto&aid:targets\)\{.{0,1500}?build_classified_command\("
         r"yuzu::server::DispatchCaller\{\.system=true\},\"__guard__\",\"push_rules\",push_command_id,"
         r"\{\},\*push_payload,0,0,\{\},\{\},&record_latch\);", 1,
         "the operator Guardian push declares its latch immediately before the per-target loop, "
         "inside the scope of that one push, and hands it to every per-target dispatch"),
        ("prov-no-old-record-api",
         r"\brecord_execution_id\b|\brecord_command_execution\b|\blookup_execution_id\b|\bresolve_execution_id\b",
         0, "the pre-provenance record/lookup API is gone"),
        ("prov-finalize-one-caller", r"\bfinalize_classified_command\(", 1,
         "the dispatch chokepoint finalizes a command at exactly one site; a second finalizer is a "
         "second place a command can reach the wire without the record being written"),
        ("prov-classified-command-mentions", r"\bClassifiedCommand\b", 6,
         "ServerImpl names ClassifiedCommand only in the builder's return type and five by-reference "
         "parameter types (the fifth is send_guardian_push, which only forwards an already-minted "
         "command); a new use is a path around the chokepoint and needs this pin"),
        ("prov-classified-command-no-construction",
         r"\bClassifiedCommand(?:\s+\w+)?\s*[({]|make_(?:unique|shared)<[^>]*ClassifiedCommand", 0,
         "ServerImpl never constructs a ClassifiedCommand itself: only finalize_classified_command does, "
         "after the record-bearing builder"),
    ],
    "forensics_plugin_set.hpp": [
        ("prov-sentinel-in-set", r"names\.emplace_back\(kUnverifiedProvenanceLabel\);", 1,
         "the unresolved-provenance label must be a member of the Forensics plugin set"),
    ],
    "response_provenance.hpp": [
        ("prov-sentinel-literal",
         r'inline constexpr std::string_view kUnverifiedProvenanceLabel="~unverified";', 1,
         "the unresolved-provenance label is `~unverified` (a character no plugin name can contain)"),
    ],
    "execution_tracker.cpp": [
        ("prov-migration-plugin-column",
         r"\{6,\"ALTER TABLE command_execution ADD COLUMN plugin TEXT NOT NULL DEFAULT ''; ?\"\}", 1,
         "the dispatch record carries the plugin (migration 6)"),
        ("prov-plugin-immutable", r"plugin=EXCLUDED\.plugin", 0,
         "the first writer's plugin wins: a later write must not relabel a recorded command"),
        # The DO UPDATE SET list (up to its guard WHERE, or the end of the statement) must never name
        # owner_key: the owner is first-writer-wins by omission, exactly like the plugin and the
        # action, and a SET of it would let a later dispatch take over a recorded id (#9163). The
        # window stops at the guard's WHERE and at the parameter vector that follows the SQL, so
        # neither the guard's own owner_key comparisons nor the bound owner_key argument count.
        ("prov-owner-immutable", r"DO UPDATE SET(?:(?!WHERE|std::vector)[^;])*owner_key", 0,
         "the first writer's owner wins: a later write must not reassign a recorded command's owner"),
        # The conflict guard itself (#9163): the upsert's DO UPDATE carries a WHERE that refuses the
        # update when the stored and incoming owners are both non-empty and different, and RETURNING
        # is how the caller tells a refused write from a written one. Without the WHERE a later
        # dispatch silently refreshes `created_at`/`execution_id` of another operator's record.
        ("prov-owner-conflict-guard",
         r"ON CONFLICT\(command_id\)DO UPDATE SET(?:(?!std::vector)[^;])*"
         r"WHERE execution_tracker\.command_execution\.owner_key=''(?:(?!std::vector)[^;])*"
         r"OR EXCLUDED\.owner_key=''(?:(?!std::vector)[^;])*"
         r"OR execution_tracker\.command_execution\.owner_key=EXCLUDED\.owner_key"
         r"(?:(?!std::vector)[^;])*RETURNING 1", 1,
         "the dispatch-record upsert must keep its owner-conflict WHERE guard (and RETURNING)"),
        ("prov-tracker-scrub-by-recorded-plugin", r"split_part\(command_id", 0,
         "the tracker's Forensics execution lookup uses the recorded plugin, not the id's prefix"),
    ],
}


# Tree-wide absence pins (every file under server/core/src; comments are stripped first). Each row is
# (id, pattern, files exempt from the pin, why). A single-file pin cannot see a new caller in another
# file, so these two are scanned across the whole production tree: the exempt file is the declaring
# header only.
PROVENANCE_TREE_ABSENT: list[tuple[str, str, frozenset[str], str]] = [
    ("prov-no-extract-plugin-tree", r"\bextract_plugin\(", frozenset(),
     "no production file may parse a plugin out of a command id (the helper was deleted; the stored "
     "plugin is the server's dispatch record)"),
    ("prov-latch-confined-to-loops", r"\bDispatchRecordLatch\b",
     frozenset({"server.cpp", "agent_service_impl.cpp", "agent_service_impl.hpp",
                "dispatch_record_policy.hpp"}),
     "the dispatch-record latch belongs to the one per-target loop in server.cpp and the record "
     "path in agent_service_impl; no route, MCP, dashboard, workflow or runner file may name it "
     "(their dispatches keep the ordinary lease budget). The exempt files have exact-count pins "
     "of their own"),
    ("prov-test-seam-unused", r"\boverride_command_record_lookup\b", frozenset({"agent_service_impl.hpp"}),
     "no production file may install a record source: it is a unit-harness seam only, declared in "
     "agent_service_impl.hpp and called from tests"),
]


def provenance_tree_problems(tree: dict[str, str]) -> list[tuple[str, str]]:
    """(id, message) per production file under server/core/src that uses a tree-banned spelling."""
    out: list[tuple[str, str]] = []
    for rid, pat, exempt, why in PROVENANCE_TREE_ABSENT:
        for name, text in sorted(tree.items()):
            if name in exempt:
                continue
            if re.search(pat, canonical(text), re.S):
                out.append((rid, f"{rid}: {name}: {why}"))
    return out


def provenance_problems(asrc: str, sources: dict[str, str] | None = None) -> list[tuple[str, str]]:
    """(id, message) per violated provenance pin; [] when clean.

    `asrc` is agent_service_impl.cpp's text; `sources` maps a base name under server/core/src to its
    text (read from disk when None). A file that is missing is itself a problem.
    """
    if sources is None:
        sources = {}
        for name in PROVENANCE_EXACT:
            if name == "agent_service_impl.cpp":
                continue
            try:
                with open(os.path.join(REPO_ROOT, SRC_DIR, name), encoding="utf-8") as fh:
                    sources[name] = fh.read()
            except OSError:
                pass
    out: list[tuple[str, str]] = []
    for name, rows in PROVENANCE_EXACT.items():
        text = asrc if name == "agent_service_impl.cpp" else sources.get(name)
        if text is None:
            out.append((f"missing-{name}", f"missing-{name}: {name} not found under {SRC_DIR}; its "
                        f"provenance pins would pass vacuously (renamed? update this gate)"))
            continue
        t = canonical(text)
        for rid, pat, want, why in rows:
            got = len(re.findall(pat, t, re.S))
            if got != want:
                out.append((rid, f"{rid}: {name}: expected exactly {want} occurrences, found {got}: {why}"))
    return out


def agent_service_problems(src: str) -> list[tuple[str, str]]:
    """(id, message) per violated exact count in agent_service_impl.cpp; [] when clean."""
    t = canonical(src)
    out: list[tuple[str, str]] = []
    for rid, pat, want, why in EXACT_AGENT_SERVICE:
        got = len(re.findall(pat, t, re.S))
        if got != want:
            out.append((rid, f"{rid}: expected exactly {want} occurrences, found {got}: {why}"))
    for rid, pat, why in FORBIDDEN_AGENT_SERVICE:
        if re.search(pat, t, re.S):
            out.append((rid, f"{rid}: {why}"))
    return out


def problems_canonical(t: str) -> list[tuple[str, str]]:
    """(id, message) per violated requirement over already-canonical text; [] when clean."""
    out: list[tuple[str, str]] = []
    for rid, pat, why in REQUIRED:
        if not re.search(pat, t, re.S):
            out.append((rid, f"{rid}: {why}"))
    for rid, pat, want, why in COUNTED:
        got = len(re.findall(pat, t, re.S))
        if got < want or (rid in COUNTED_EXACT and got != want):
            out.append((rid, f"{rid}: expected {'exactly ' if rid in COUNTED_EXACT else ''}"
                             f"{want} occurrences, found {got}: {why}"))
    for rid, pat, why in FORBIDDEN:
        if re.search(pat, t, re.S):
            out.append((rid, f"{rid}: {why}"))
    return out


def problems(src: str) -> list[tuple[str, str]]:
    return problems_canonical(canonical(src))


def main() -> int:
    path = os.path.join(REPO_ROOT, SERVER_CPP)
    try:
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
    except OSError as e:
        print(f"::error::{TAG}: cannot read {SERVER_CPP}: {e}", file=sys.stderr)
        return 1
    found = problems(src)
    for _rid, msg in found:
        print(f"::error::{TAG}: {SERVER_CPP}: {msg}{HINT}", file=sys.stderr)
    try:
        with open(os.path.join(REPO_ROOT, AGENT_SERVICE_CPP), encoding="utf-8") as fh:
            asrc = fh.read()
    except OSError as e:
        print(f"::error::{TAG}: cannot read {AGENT_SERVICE_CPP}: {e}", file=sys.stderr)
        return 1
    afound = agent_service_problems(asrc) + provenance_problems(asrc)
    for _rid, msg in afound:
        print(f"::error::{TAG}: {AGENT_SERVICE_CPP}: {msg}{HINT}", file=sys.stderr)
    tree = read_src_tree()
    tfound = tracker_caller_problems(tree)
    for _rid, msg in tfound:
        print(f"::error::{TAG}: {SRC_DIR}: {msg}{HINT}", file=sys.stderr)
    kfound = tier_token_problems(tree)
    for _rid, msg in kfound:
        print(f"::error::{TAG}: {SRC_DIR}: {msg}{HINT}", file=sys.stderr)
    pfound = provenance_tree_problems(tree)
    for _rid, msg in pfound:
        print(f"::error::{TAG}: {SRC_DIR}: {msg}{HINT}", file=sys.stderr)
    if found or afound or tfound or kfound or pfound:
        return 1
    print(f"OK: {len(REQUIRED)} wiring statements, {len(COUNTED)} counted sites, "
          f"{len(FORBIDDEN)} forbidden hatches, {len(EXACT_AGENT_SERVICE)} exact counts, "
          f"1 tracker-caller pin, {sum(len(v) for v in FORBIDDEN_TIER_TOKENS.values())} "
          f"scoped-branch absence checks, {len(PROVENANCE_TREE_ABSENT)} tree-wide provenance absence pins, "
          f"{len(FORBIDDEN_AGENT_SERVICE)} forbidden dumps checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
