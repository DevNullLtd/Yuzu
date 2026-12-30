#!/usr/bin/env python3
"""Mutation suite for whose outbound requests a read returns: the read scope type, the one resolver
that decides it, the store's scoped reads (the request, the list, the head and the attempts), the
REST and MCP request reads, the preview of both and of the resolution service, the REST health
read, the topology floor entry and the seeded grant of `OutboundRequestAll`, the two answers of the
permission gate that make a scope Unavailable instead of own (an enforcement view this server
cannot confirm, an account role that could not be read), and the one fact that the scope check
writes no audit row.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test and the test files that judge them are compiled with the
compile commands of an existing build directory, the runner's own main, and linked against that
build's libraries; only those objects come from the copy. The real files are only ever read: their
SHA-256 is checked before and after.

The sources and tests are grouped (GROUPS below). A mutant names the groups whose test files can
catch it, and its first run builds only those: the patched source, its other sources and the named
test files. A mutant that survives that run is run again with every group built into one binary
("every file"), and is KILLED only if that run kills it; the verdict says which run killed it.

  * The unmodified copy (baseline) must pass, run at least one case and skip none, for every
    set of groups a run uses.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

Every patch names an anchor that must occur exactly once in its region (a whole file, or the one
function it names), or the mutant is an ERROR.

Left out, and why:
  * mcp_server.cpp (the `kRbacSecurables` mirror): too large to build standalone. The mirror is
    pinned by the securable-count case of test_mcp_server.cpp, by the case of
    test_rbac_store.cpp that holds the seeded catalogue equal to the mirror, and by
    tests/test_outbound_read_scope_lexical.py.
  * The panel fragment's gate (outbound_panel_routes.cpp): its mutants, including the one that puts
    the gate back on `OutboundRequest`, are p04, p05, p06 and p06b of outbound_panel_mutants.py.
  * server.cpp (the wiring of the one resolver for REST and MCP, and the two preview closures that
    hand the scope to the service): pinned by the lexical gate only.

The store and seed cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set (the playbook's step 7).
Without it only the baseline of the cases that need no database can be run (--baseline-only).

Not a meson test: it is run by hand, one C++ build at a time:
  YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_read_scope_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                      [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy of every group set the run uses, print
                    the case counts and stop (no mutant). Run it as soon as the suite is written or
                    changed, before a final run.
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = "server/core/src"
TESTDIR = "tests/unit/server"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


SIBLING = _load("outbound_request_mutants_sibling_scope", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory


def _tests(*patterns):
    """The test files of `patterns` (globs under tests/unit/server), as repo-relative names."""
    found = []
    for pattern in patterns:
        found += sorted(str(p.relative_to(REPO)) for p in (REPO / TESTDIR).glob(pattern))
    return tuple(found)


# group -> (sources under server/core/src, test files). The test files of the store are every
# request store test file, so a case added to any of them judges the store mutants.
GROUPS = {
    "store": (("outbound_request_store.cpp",), _tests("test_outbound_request_store*.cpp")),
    "resolver": (("outbound_request_visibility.cpp", "forensics_visibility.cpp"),
                 _tests("test_outbound_request_visibility.cpp")),
    "rest": (("outbound_request_routes.cpp",), _tests("test_outbound_request_routes.cpp")),
    "mcp": (("mcp_tools_outbound.cpp",), _tests("test_mcp_tools_outbound.cpp")),
    "health": (("outbound_connection_routes.cpp",), _tests("test_outbound_connection_routes.cpp")),
    "floor": ((), _tests("test_authz_topology_floor.cpp")),
    "seed": (("rbac_store.cpp",), _tests("test_rbac_store.cpp")),
    "gate": (("auth_routes.cpp", "forensics_visibility.cpp"),
             _tests("test_outbound_request_visibility.cpp")),
    # the one confirmed "no grant" rule of the store: its cases are in the visibility and store tests
    "confirmed": (("rbac_store.cpp", "forensics_visibility.cpp"),
                  _tests("test_outbound_request_visibility.cpp", "test_rbac_store.cpp")),
    # the resolution service and the store backend under it: the preview's scope
    "resolution": (("outbound_resolution_service.cpp",),
                   _tests("test_outbound_resolution_service.cpp",
                          "test_outbound_request_store_resolution.cpp")),
    # the preview route
    "resolution_rest": (("outbound_resolution_routes.cpp",),
                        _tests("test_outbound_resolution_routes.cpp")),
    # the sender's submitter check: the production reads over a real database
    "sender": (("outbound_submitter_authority_reads.cpp",),
               _tests("test_outbound_submitter_authority_reads.cpp")),
}
RUNNER = "tests/unit/test_runner_main.cpp"
# Postgres cases are left out of the filter when there is no database; with one, every case runs.
CASE_FILTER = "*"
CASE_FILTER_NO_PG = "~[pg]"


def files_of(groups):
    """(sources, tests) of a set of groups, each once, in a stable order."""
    sources, tests = [], []
    for g in groups:
        src, tst = GROUPS[g]
        for s in src:
            rel = f"{SRC}/{s}"
            if rel not in sources:
                sources.append(rel)
        for t in tst:
            if t not in tests:
                tests.append(t)
    return tuple(sources), (RUNNER,) + tuple(tests)


# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def replace_once(old, new):
    """Replace the one occurrence of `old` in the file."""
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def in_region(anchor, end, old, new):
    """Replace the one occurrence of `old` in the region that starts at the one occurrence of
    `anchor` and ends at the first `end` after it (a whole function)."""
    def fn(text):
        if text.count(anchor) != 1:
            raise ValueError(f"region anchor found {text.count(anchor)} times: {anchor[:70]!r}")
        start = text.index(anchor)
        stop = text.find(end, start)
        if stop < 0:
            raise ValueError(f"the region of {anchor[:50]!r} has no end {end!r}")
        region = text[start:stop]
        if region.count(old) != 1:
            raise ValueError(f"anchor found {region.count(old)} times in the region of "
                             f"{anchor[:50]!r}: {old[:70]!r}")
        return text[:start] + region.replace(old, new) + text[stop:]
    return fn


FN_END = "\n}\n"
# The declarator of `get` runs over three lines in the source, so its anchor is the first one.
GET = "OutboundRequestStore::get(std::string_view id,"
LIST = "OutboundRequestStore::list(const RequestReadScope& scope, const ListFilter& filter,"
HEAD = "OutboundRequestStore::head_of(std::string_view id, const RequestReadScope& scope) const {"
RESOLVE = "resolve_request_read_scope(AuthRoutes* auth, const httplib::Request& req,"
READ_SCOPE_OF = "std::optional<outbound::RequestReadScope> read_scope_of(const ToolCallContext& ctx) {"
ATTEMPTS = "OutboundRequestStore::attempts_for(std::string_view id, const RequestReadScope& scope) const {"
SERVICE_PREVIEW = "ResolutionService::Result<ReplayPreview> ResolutionService::preview(const Actor& actor,"
SERVICE_BUILD = "std::expected<Built, ResolutionFailure> build(const ResolutionBackend& backend,"
PREVIEW_SCOPE_BLOCK = (
    "            const auto scope = deps_.read_scope_fn(req, session->username);\n"
    "            if (!scope) {\n"
    "                const auto refusal = ob::resolution_refusal_of(ob::ResolutionError::Unavailable);\n"
    "                rest_error(res, refusal.status, refusal.message, refusal.reason,\n"
    "                           refusal.remediation, refusal.retry_after_seconds);\n"
    "                return;\n"
    "            }\n")
MCP_PREVIEW_SCOPE_BLOCK = (
    "    const auto scope = deps->outbound_request_ports.read_scope(ctx.req, session->username);\n"
    "    if (!scope) {\n"
    "        refuse_resolution(ctx, outbound::ResolutionFailure{outbound::ResolutionError::Unavailable,\n"
    "                                                           std::nullopt, std::nullopt});\n"
    "        return;\n"
    "    }\n")
PROBE_SWITCH = (
    '    switch (auth->probe_permission_for_read_tier(req, "OutboundRequestAll", "Read")) {\n'
    "    case AuthRoutes::TierProbe::kAllowed:\n"
    "        return RequestReadScope::all();\n"
    "    case AuthRoutes::TierProbe::kDenied:\n"
    "        return RequestReadScope::own(username);\n"
    "    case AuthRoutes::TierProbe::kUnavailable:\n"
    "        break;\n"
    "    }\n")
HEALTH_HANDLER = "void handle_list_outbound_connection_health(const ToolCallContext& ctx) {"

# The predicates of the three scoped store reads, and what each becomes when it is dropped: the
# parameter stays referenced, so the statement still runs and only the narrowing is gone.
GET_PREDICATE = " AND ($2::text IS NULL OR r.submitter = $2)"
GET_DROPPED = " AND ($2::text IS NULL OR true)"
LIST_PREDICATE = '"($6::text IS NULL OR submitter = $6) "'
LIST_DROPPED = '"($6::text IS NULL OR true) "'
HEAD_PREDICATE = '"($2::text IS NULL OR submitter = $2)"'
HEAD_DROPPED = '"($2::text IS NULL OR true)"'

# name, groups whose test files can catch it, [(file under server/core/src, patch)]
MUTANTS = [
    # --- the store applies the scope in SQL
    ("01-get-drops-the-predicate", ("store",), [
        ("outbound_request_store.cpp", in_region(GET, FN_END, GET_PREDICATE, GET_DROPPED))]),
    ("02-list-drops-the-predicate", ("store",), [
        ("outbound_request_store.cpp", in_region(LIST, FN_END, LIST_PREDICATE, LIST_DROPPED))]),
    ("03-head-drops-the-predicate", ("store",), [
        ("outbound_request_store.cpp", in_region(HEAD, FN_END, HEAD_PREDICATE, HEAD_DROPPED))]),
    # the scope is applied to the rows the statement returned, after its LIMIT: a page is not full
    # of the caller's own rows
    ("04-list-applies-the-scope-after-the-limit", ("store",), [
        ("outbound_request_store.cpp", in_region(
            LIST, FN_END, LIST_PREDICATE, LIST_DROPPED)),
        ("outbound_request_store.cpp", in_region(
            LIST, FN_END, "        page.rows.push_back(std::move(*record));\n    }\n    if (page.rows.size() > limit) {",
            "        if (scope.submitter() && record->submitter != *scope.submitter())\n"
            "            continue;\n"
            "        page.rows.push_back(std::move(*record));\n    }\n    if (page.rows.size() > limit) {"))]),
    # --- the scope type
    ("05-own-becomes-all", ("store", "resolver"), [
        ("outbound_request_read_scope.hpp", replace_once(
            "return RequestReadScope{std::optional<std::string>{std::move(username)}};",
            "(void)username;\n        return RequestReadScope{std::nullopt};"))]),
    ("06-own-of-the-empty-name-becomes-all", ("store", "resolver"), [
        ("outbound_request_read_scope.hpp", replace_once(
            "return RequestReadScope{std::optional<std::string>{std::move(username)}};",
            "if (username.empty())\n            return RequestReadScope{std::nullopt};\n"
            "        return RequestReadScope{std::optional<std::string>{std::move(username)}};"))]),
    # --- the one resolver
    ("07-unavailable-read-as-own", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            '    return unavailable("authority_unconfirmed");',
            "    return RequestReadScope::own(username);"))]),
    ("08-unavailable-read-as-all", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            '    return unavailable("authority_unconfirmed");',
            "    return RequestReadScope::all();"))]),
    ("09-null-auth-as-all", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            '        return unavailable("unwired");', "        return RequestReadScope::all();"))]),
    # a definitive refusal is the one answer that reads as own, and not as Unavailable
    ("20-refusal-read-as-unavailable", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            "    case AuthRoutes::TierProbe::kDenied:\n        return RequestReadScope::own(username);",
            "    case AuthRoutes::TierProbe::kDenied:\n        break;"))]),
    # a grant reads as all, not as own
    ("21-grant-read-as-own", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            "    case AuthRoutes::TierProbe::kAllowed:\n        return RequestReadScope::all();",
            "    case AuthRoutes::TierProbe::kAllowed:\n        return RequestReadScope::own(username);"))]),
    # the resolver asks the probe that writes the gate's own audit row (a token or an engine
    # caller without the grant gets one per read)
    ("40-resolver-asks-the-auditing-probe", ("resolver",), [
        ("outbound_request_visibility.cpp", replace_once(
            PROBE_SWITCH,
            "    httplib::Response scratch;\n"
            '    if (auth->probe_permission_unavailable_aware(req, scratch, "OutboundRequestAll", '
            '"Read"))\n'
            "        return RequestReadScope::all();\n"
            "    if (scratch.status == 403)\n"
            "        return RequestReadScope::own(username);\n"))]),
    # a second session lookup that finds no session (401) is read as a refusal, not as undecided
    ("54-tier-probe-reads-an-unconfirmed-session-as-denied", ("gate",), [
        ("auth_routes.cpp", replace_once(
            "return (discarded.status == 503 || discarded.status == 401) ? TierProbe::kUnavailable",
            "return (discarded.status == 503) ? TierProbe::kUnavailable"))]),
    # the tier probe stops withholding the row of a token or an engine caller
    ("41-tier-probe-writes-its-denial-row", ("gate",), [
        ("auth_routes.cpp", replace_once(
            "    probe.withhold_all = true;", "    probe.withhold_all = false;"))]),
    # --- the REST reads ignore the scope the gate gave
    ("10-rest-list-ignores-the-scope", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "deps_.list_fn(*scope, filter, after,",
            "deps_.list_fn(ob::RequestReadScope::all(), filter, after,"))]),
    ("11-rest-get-ignores-the-scope", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "deps_.get_fn(id, *scope)", "deps_.get_fn(id, ob::RequestReadScope::all())"))]),
    ("12-rest-unreadable-row-answer-ignores-the-scope", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "deps_.head_fn(id, *scope)", "deps_.head_fn(id, ob::RequestReadScope::all())"))]),
    # --- the MCP reads
    ("13-mcp-list-ignores-the-scope", ("mcp",), [
        ("mcp_tools_outbound.cpp", replace_once(
            "ports.list(*scope, parsed->filter,",
            "ports.list(outbound::RequestReadScope::all(), parsed->filter,"))]),
    ("14-mcp-get-ignores-the-scope", ("mcp",), [
        ("mcp_tools_outbound.cpp", replace_once(
            "ports.get(id, *scope)", "ports.get(id, outbound::RequestReadScope::all())"))]),
    ("15-mcp-scope-that-cannot-be-decided-reads-all", ("mcp",), [
        ("mcp_tools_outbound.cpp", in_region(
            READ_SCOPE_OF, FN_END,
            "    if (!scope) {\n        refuse_request(ctx, outbound::RequestError::Unavailable);\n"
            "        return std::nullopt;\n    }",
            "    if (!scope)\n        return outbound::RequestReadScope::all();"))]),
    # --- the health reads and the catalogues
    ("16-rest-health-back-on-the-own-read", ("health",), [
        ("outbound_connection_routes.cpp", replace_once(
            'deps_.perm_fn(req, res, "OutboundRequestAll", "Read")',
            'deps_.perm_fn(req, res, "OutboundRequest", "Read")'))]),
    ("17-mcp-health-back-on-the-own-read", ("mcp",), [
        ("mcp_tools_outbound.cpp", in_region(
            HEALTH_HANDLER, FN_END,
            '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequestAll", "Read")',
            '!ctx.perm_fn(ctx.req, ctx.res, "OutboundRequest", "Read")'))]),
    ("18-floor-entry-dropped", ("floor",), [
        ("authz_topology_floor.hpp", replace_once('    {"OutboundRequestAll", "Read"},\n', ""))]),
    ("19-seed-given-to-another-role", ("seed",), [
        ("rbac_store.cpp", replace_once(
            '"ProductPack"})\n        grant("Viewer", t, "Read");',
            '"ProductPack", "OutboundRequestAll"})\n        grant("Viewer", t, "Read");'))]),
    # --- a fetched row that cannot be parsed is told apart from a failed query
    ("22-get-answers-an-unparsable-row-as-a-failed-query", ("store",), [
        ("outbound_request_store.cpp", replace_once(
            "PQnfields(res.get()) != 34) {\n"
            "        spdlog::error(\"outbound_request_store: a request row is not what the schema "
            "promises\");\n"
            "        count_degrade(metrics_, kReasonQueryError);\n"
            "        return std::unexpected(Error::UnreadableRow);",
            "PQnfields(res.get()) != 34) {\n"
            "        spdlog::error(\"outbound_request_store: a request row is not what the schema "
            "promises\");\n"
            "        count_degrade(metrics_, kReasonQueryError);\n"
            "        return std::unexpected(Error::DbError);"))]),
    ("23-rest-unreadable-row-answer-accepts-a-failed-query", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "if (found.error() == ob::RequestError::UnreadableRow && deps_.head_fn &&",
            "if ((found.error() == ob::RequestError::UnreadableRow ||\n"
            "                          found.error() == ob::RequestError::DbError) &&\n"
            "                         deps_.head_fn &&"))]),
    ("24-rest-reads-all-when-the-scope-is-undecided", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "        if (!scope) {\n            answer_unavailable(res, /*counted=*/false);\n"
            "            return std::nullopt;\n        }",
            "        if (!scope)\n            return ob::RequestReadScope::all();"))]),
    # --- the one confirmed "no grant" (RbacStore::check_permission_confirmed) and the gate that
    # asks for it
    ("25-confirmed-check-ignores-the-stored-setting", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "if (stmt->stored_enabled != std::optional<bool>{true})", "if (false)"))]),
    ("28-confirmed-check-ignores-a-deny", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "if (stmt->allow && !stmt->deny)", "if (stmt->allow)"))]),
    ("32-confirmed-check-answers-a-grant-from-the-plain-check", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "    if (before_statement_for_test_)\n        before_statement_for_test_();\n",
            "    if (const auto cached = check_permission_checked(username, securable_type, "
            "operation);\n        cached && *cached)\n        return true;\n"
            "    if (before_statement_for_test_)\n        before_statement_for_test_();\n"))]),
    ("39-local-write-adopts-only-a-larger-generation", ("confirmed",), [
        ("rbac_store.cpp", in_region(
            "void RbacStore::apply_local_generation(std::uint64_t new_gen) const {", FN_END,
            "    cached_generation_ = new_gen;\n",
            "    if (new_gen > cached_generation_)\n        cached_generation_ = new_gen;\n"))]),
    ("34-confirmed-check-takes-a-non-canonical-setting-as-on", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "out.stored_enabled = parse_canonical_bool(text_col(r.get(), 0, 0));",
            "out.stored_enabled = text_col(r.get(), 0, 0) != \"false\";"))]),
    ("35-confirmed-check-returns-no-without-the-statement", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "    if (before_statement_for_test_)\n        before_statement_for_test_();\n",
            "    if (const auto cached = check_permission_checked(username, securable_type, "
            "operation);\n        cached && !*cached)\n        return false;\n"
            "    if (before_statement_for_test_)\n        before_statement_for_test_();\n"))]),
    ("33-local-write-advances-the-freshness-clock", ("confirmed",), [
        ("rbac_store.cpp", in_region(
            "void RbacStore::apply_local_generation(std::uint64_t new_gen) const {", FN_END,
            "    generation_valid_ = true;\n",
            "    generation_valid_ = true;\n"
            "    refresh_started_ms_ = last_successful_refresh_ms_ = now_ms();\n"))]),
    ("38-toggle-behind-the-flag-generation-advances-the-clock", ("confirmed",), [
        ("rbac_store.cpp", replace_once(
            "    if (new_gen < flag_generation_.load(std::memory_order_relaxed))\n        return;\n",
            "    if (new_gen < flag_generation_.load(std::memory_order_relaxed)) {\n"
            "        refresh_started_ms_ = last_successful_refresh_ms_ = now_ms();\n"
            "        return;\n    }\n"))]),
    ("36-sender-uses-the-plain-check", ("sender",), [
        ("outbound_submitter_authority_reads.cpp", replace_once(
            "rbac->check_permission_confirmed(", "rbac->check_permission_checked("))]),
    ("37-gate-opt-in-uses-the-plain-check", ("gate",), [
        ("auth_routes.cpp", replace_once(
            "opt_in ? rbac_store_->check_permission_confirmed(",
            "opt_in ? rbac_store_->check_permission_checked("))]),
    ("26-gate-ignores-an-unread-account-role", ("gate",), [
        ("auth_routes.cpp", replace_once(
            "if (degrade == RbacDegradeMapping::UnavailableAs503 && session->role_unread) {",
            "if (degrade == RbacDegradeMapping::UnavailableAs503 && false) {"))]),
    ("27-a-missing-account-reads-as-an-unread-role", ("gate",), [
        ("auth_routes.cpp", replace_once(
            "            synth.role_unread =\n"
            "                !legacy_role && legacy_role.error() == "
            "auth::AuthManager::GetUserRoleError::DbError;",
            "            synth.role_unread = !legacy_role;"))]),
    # --- the label's disabled arm derives from one snapshot, not from the first read alone
    ("29-label-disabled-arm-from-the-first-read-alone", ("seed",), [
        ("rbac_store.cpp", replace_once(
            "return rbac_enforcement_label_of(first_read_enabled, store->enforcement_view());",
            "return RbacEnforcementLabel::kDisabled;"))]),
    ("30-label-derivation-ignores-an-enabled-snapshot", ("seed",), [
        ("rbac_store.cpp", replace_once(
            "return snapshot.enabled ? RbacEnforcementLabel::kEnabled : "
            "RbacEnforcementLabel::kDisabled;",
            "return RbacEnforcementLabel::kDisabled;"))]),
    ("31-label-derivation-ignores-a-stale-snapshot", ("seed",), [
        ("rbac_store.cpp", replace_once(
            "    if (snapshot.stale)\n        return RbacEnforcementLabel::kDegraded;\n", ""))]),
    # --- the attempts read of the store applies the scope
    ("42-attempts-drops-the-predicate", ("store",), [
        ("outbound_request_store.cpp", in_region(
            ATTEMPTS, FN_END, '"r.submitter = $2)) ORDER BY attempt_no, send_intent_at"',
            '"true)) ORDER BY attempt_no, send_intent_at"'))]),
    # --- the REST get reads the attempts with the scope of its own read
    ("43-rest-attempts-read-ignores-the-scope", ("rest",), [
        ("outbound_request_routes.cpp", replace_once(
            "deps_.attempts_fn(id, *scope)", "deps_.attempts_fn(id, ob::RequestReadScope::all())"))]),
    # --- the preview reads under the caller's scope, in the service
    ("44-service-preview-passes-all", ("resolution",), [
        ("outbound_resolution_service.cpp", in_region(
            SERVICE_PREVIEW, FN_END, "std::nullopt, *dropped, scope);",
            "std::nullopt, *dropped, RequestReadScope::all());"))]),
    ("45-service-build-reads-all", ("resolution",), [
        ("outbound_resolution_service.cpp", in_region(
            SERVICE_BUILD, FN_END, "backend.record_with_variables_of(id, scope)",
            "backend.record_with_variables_of(id, RequestReadScope::all())"))]),
    ("46-store-backend-preview-read-ignores-the-scope", ("resolution",), [
        ("outbound_resolution_service.cpp", replace_once(
            "return requests_.get(id, scope, true);",
            "return requests_.get(id, RequestReadScope::all(), true);"))]),
    # --- the preview route
    ("47-rest-preview-passes-all", ("resolution_rest",), [
        ("outbound_resolution_routes.cpp", replace_once(
            "deps_.preview_fn(actor_of(req, *session, res), id, *scope)",
            "deps_.preview_fn(actor_of(req, *session, res), id, ob::RequestReadScope::all())"))]),
    ("48-rest-preview-reads-all-when-the-scope-is-undecided", ("resolution_rest",), [
        ("outbound_resolution_routes.cpp", replace_once(
            PREVIEW_SCOPE_BLOCK,
            "            const auto decided = deps_.read_scope_fn(req, session->username);\n"
            "            const std::optional<ob::RequestReadScope> scope =\n"
            "                decided ? std::optional<ob::RequestReadScope>{*decided}\n"
            "                        : std::optional<ob::RequestReadScope>{ob::RequestReadScope::all()};\n"))]),
    ("49-rest-preview-reads-own-when-the-scope-is-undecided", ("resolution_rest",), [
        ("outbound_resolution_routes.cpp", replace_once(
            PREVIEW_SCOPE_BLOCK,
            "            const auto decided = deps_.read_scope_fn(req, session->username);\n"
            "            const std::optional<ob::RequestReadScope> scope =\n"
            "                decided ? std::optional<ob::RequestReadScope>{*decided}\n"
            "                        : std::optional<ob::RequestReadScope>{\n"
            "                              ob::RequestReadScope::own(session->username)};\n"))]),
    ("50-rest-preview-builds-a-scope-of-its-own", ("resolution_rest",), [
        ("outbound_resolution_routes.cpp", replace_once(
            "deps_.preview_fn(actor_of(req, *session, res), id, *scope)",
            "deps_.preview_fn(actor_of(req, *session, res), id,\n"
            "                                                    "
            "ob::RequestReadScope::own(session->username))"))]),
    # --- the preview tool
    ("51-mcp-preview-passes-all", ("mcp",), [
        ("mcp_tools_outbound.cpp", replace_once(
            "split->id, *scope)", "split->id, outbound::RequestReadScope::all())"))]),
    ("52-mcp-preview-skips-the-resolver", ("mcp",), [
        ("mcp_tools_outbound.cpp", replace_once(
            MCP_PREVIEW_SCOPE_BLOCK,
            "    const std::optional<outbound::RequestReadScope> scope =\n"
            "        outbound::RequestReadScope::own(session->username);\n"))]),
    ("53-mcp-preview-reads-all-when-the-scope-is-undecided", ("mcp",), [
        ("mcp_tools_outbound.cpp", replace_once(
            MCP_PREVIEW_SCOPE_BLOCK,
            "    auto scope = deps->outbound_request_ports.read_scope(ctx.req, session->username);\n"
            "    if (!scope)\n"
            "        scope = outbound::RequestReadScope::all();\n"))]),
    # --- the preview reads the head of the request with the caller's scope, before anything else:
    # a check state or a fault of another submitter's request is never told
    ("55-service-preview-head-reads-all", ("resolution",), [
        ("outbound_resolution_service.cpp", in_region(
            SERVICE_PREVIEW, FN_END, "backend_.head_of(id, scope)",
            "backend_.head_of(id, RequestReadScope::all())"))]),
    ("56-store-backend-head-ignores-the-scope", ("resolution",), [
        ("outbound_resolution_service.cpp", replace_once(
            "return requests_.head_of(id, scope);",
            "return requests_.head_of(id, RequestReadScope::all());"))]),
]
ALL_GROUPS = tuple(GROUPS)


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / SRC / "mcp_tools_outbound.cpp",
                                                       REPO / SRC / "rbac_store.cpp",
                                                       REPO / SRC / "auth_routes.cpp",
                                                       REPO / SRC / "authz_topology_floor.hpp"]
    for _src, tst in GROUPS.values():
        files += [REPO / t for t in tst]
    files += [REPO / "tests/test_outbound_read_scope_lexical.py", Path(__file__).resolve()]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a mutant, checking each patch on the real file: an anchor
    that is not found exactly once is a ValueError."""
    plan = {}
    for rel, fn in patches:
        try:
            fn((REPO / SRC / rel).read_text(encoding="utf-8"))
        except ValueError as e:
            raise ValueError(f"{name}: {e}")
        plan.setdefault(rel, []).append(fn)
    return plan


def build_and_run(build, args, work, name, groups, plan, cache, case_filter):
    """(case count, failed count, skipped count) of the copy with `plan` applied, built from the
    sources and tests of `groups`; raises otherwise. `cache` holds the baseline objects."""
    sources, tests = files_of(groups)
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", ignore=shutil.ignore_patterns("*.cpp"))
    for rel in tests:
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    header_touched = any(f.endswith(".hpp") for f in plan)
    objects, todo = [], []
    for rel in sources + tests:
        patched = rel.startswith(SRC + "/") and rel[len(SRC) + 1:] in plan
        reuse = rel in cache and plan and not header_touched and not patched
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(sources + tests, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe), case_filter], capture_output=True, text=True, timeout=3600)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def check_anchors(selected):
    """Resolve every patch against the real files, with no build and no database. True when every
    mutant's anchors are found exactly once in their regions and every patch changes its file."""
    ok = True
    for name, groups, patches in selected:
        try:
            plan = resolve(name, patches)
            for rel, fns in plan.items():
                before = (REPO / SRC / rel).read_text(encoding="utf-8")
                after = before
                for fn in fns:
                    after = fn(after)
                if after == before:
                    raise ValueError(f"{name}: the patch of {rel} changed nothing")
            _src, tests = files_of(groups)
            names = ", ".join(Path(t).name for t in tests[1:]) or "(no test file found)"
            print(f"{name}: anchors ok ({', '.join(sorted(plan))}); test files: {names}")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build, no database")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    have_pg = bool(os.environ.get("YUZU_TEST_POSTGRES_DSN"))
    if not have_pg and not args.baseline_only:
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    case_filter = CASE_FILTER if have_pg else CASE_FILTER_NO_PG
    before = hashes()
    if not selected:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    if not have_pg:
        note("no YUZU_TEST_POSTGRES_DSN: the Postgres cases are NOT in this run "
             f"(filter {case_filter})")
    build = Build(args.build)
    ok = True
    baselines = {}  # group set -> (cases, objects cache)
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work = Path(td)

        def baseline(groups):
            key = tuple(groups)
            if key not in baselines:
                cache = {}
                cases, failed, skipped = build_and_run(
                    build, args, work, "baseline-" + "-".join(key), key, {}, cache, case_filter)
                note(f"baseline ({', '.join(key)}): {cases} cases, {failed} failed, "
                     f"{skipped} skipped")
                baselines[key] = (cases, cache, failed or skipped or not cases)
            return baselines[key]

        if args.baseline_only:
            for groups in sorted({m[1] for m in selected} | {ALL_GROUPS}):
                if baseline(groups)[2]:
                    ok = False
            note("BASELINE ONLY: no mutant was run")
        else:
            for name, groups, patches in selected:
                try:
                    plan = resolve(name, patches)
                    verdict = None
                    for label, run_groups in (("named test files", groups),
                                              ("every file", ALL_GROUPS)):
                        cases, cache, bad = baseline(run_groups)
                        if bad:
                            verdict = f"ERROR: the baseline of {', '.join(run_groups)} is not clean"
                            break
                        n, f, _ = build_and_run(build, args, work, name, run_groups, plan, cache,
                                                case_filter)
                        if n == cases and f:
                            verdict = f"KILLED ({label}, {f} cases failed)"
                            break
                        verdict = f"SURVIVED ({label}: {n} cases, {f} failed)"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    if args.baseline_only:
        scope = "BASELINES CLEAN"
    else:
        scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
