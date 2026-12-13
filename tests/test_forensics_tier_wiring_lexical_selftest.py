#!/usr/bin/env python3
"""Self-test for tests/test_forensics_tier_wiring_lexical.py (#4990).

A gate that has never been seen to fail proves nothing. This runs the gate against in-memory
mutations of the real server/core/src/server.cpp (nothing on disk is touched):

  * for EVERY required wiring statement, delete its key text and require the gate to name exactly
    that requirement (so a stale or over-broad pattern fails loudly instead of passing vacuously);
  * for each counted site, delete the first occurrence and require the count check to fire;
  * for each forbidden hatch, append a spelling of it and require the gate to flag it;
  * move a registration-order setter after its register_routes call and require the gate to flag
    the order for REST v1, the dashboard and the workflow routes;
  * the raw failure-text reads in agent_service_impl.cpp are pinned EXACTLY: appending one more
    read, or deleting one of the stored-row reads or the helper's read, is named;
  * a comment that merely mentions a required token must not satisfy a requirement, and a string
    literal containing a comment opener must not hide a real statement.

Stdlib only.
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
g = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = g
spec.loader.exec_module(g)

FAILURES: list[str] = []


def expect(cond: bool, what: str) -> None:
    if not cond:
        FAILURES.append(what)
        print(f"FAIL: {what}", file=sys.stderr)


def ids(found: list[tuple[str, str]]) -> set[str]:
    return {rid for rid, _ in found}


def main() -> int:
    with open(os.path.join(g.REPO_ROOT, g.SERVER_CPP), encoding="utf-8") as fh:
        raw = fh.read()
    t = g.canonical(raw)

    expect(g.problems_canonical(t) == [], "the real server.cpp must pass the gate")
    expect(len(g.REQUIRED) >= 42, "the required-statement list must not shrink silently")
    # The sessionless consumer's three statements are named here, so no row can be dropped.
    expect({"file-search-job-admin-read", "stored-user-read", "file-search-job-visibility",
            "file-search-job-audit", "file-search-job-approval-covers", "file-search-job-creator-exists",
            "file-search-job-read", "file-search-job-kill-switch"} <= {r[0] for r in g.REQUIRED},
           "the file search job tick's admin read, visibility and read bindings must stay required")

    # Delete each required statement's key text.
    for rid, pat, _why in g.REQUIRED:
        m = re.search(pat, t, re.S)
        if not m:
            expect(False, f"{rid}: pattern does not match the real source (stale pattern)")
            continue
        a, b = m.span("k")
        mutated = t[:a] + t[b:]
        found = ids(g.problems_canonical(mutated))
        expect(rid in found, f"{rid}: deleting its statement was NOT detected")

    # The file search job results route's resolver bound to another callable is not the wiring.
    m = re.search(r"file_search_job_routes::Deps\{.{0,2500}?\.metrics=&metrics_,(?P<k>\.forensics_visibility_fn="
                  r"forensics_visibility_fn),\.ports=", t, re.S)
    if m:
        a_, b_ = m.span("k")
        for what, repl in (("a null callable", ".forensics_visibility_fn=nullptr"),
                           ("another callable", ".forensics_visibility_fn=other_fn")):
            expect("file-search-job-results-fn" in ids(g.problems_canonical(t[:a_] + repl + t[b_:])),
                   f"file-search-job-results-fn: {what} was NOT detected")
    else:
        expect(False, "file-search-job-results-fn: pattern does not match the real source (stale pattern)")

    # An exact row must name a counted row, or its exactness is silently lost.
    expect(g.COUNTED_EXACT <= {r[0] for r in g.COUNTED},
           "COUNTED_EXACT names a row that is not in COUNTED")
    # Counted sites: delete the first occurrence.
    for rid, pat, want, _why in g.COUNTED:
        ms = list(re.finditer(pat, t, re.S))
        expect(len(ms) >= want, f"{rid}: real source has fewer than {want} sites")
        if ms:
            a, b = ms[0].span("k")
            mutated = t[:a] + "(void)0" + t[b:]
            expect(rid in ids(g.problems_canonical(mutated)),
                   f"{rid}: deleting one counted site was NOT detected")
            if rid in g.COUNTED_EXACT:
                # An EXACT anchor must also fire when a second copy appears (the minimum-count
                # check alone cannot see it).
                a_, b_ = ms[0].span("k")
                duplicated = t[:b_] + t[a_:b_] + t[b_:]
                expect(rid in ids(g.problems_canonical(duplicated)),
                       f"{rid}: a duplicated exact anchor was NOT detected")

    # Forbidden hatches.
    hatches = {
        "null-set-setter": "rest_api_v1_->set_forensics_plugin_set(nullptr);",
        "null-set-field": "wf_deps.forensics_plugins = nullptr;; .forensics_plugins = nullptr,",
        "null-fixed-poll": "auto tier = ResponseTierFilter::for_fixed_plugin_poll(nullptr);",
        "resolver-rbac-store-dep": "auto v = resolve_forensics_visible({.auth_routes = a, "
                                   ".rbac_store = rbac_store_.get()}, req);",
        "resolver-mgmt-store-dep": "auto v = resolve_forensics_visible({.auth_routes = a, "
                                   ".mgmt_store = mgmt_group_store_.get()}, req);",
    }
    for rid, spelling in hatches.items():
        mutated = g.canonical(raw + "\n" + spelling + "\n")
        expect(rid in ids(g.problems_canonical(mutated)), f"{rid}: hatch spelling was NOT detected")
    expect({r for r, _, _ in g.FORBIDDEN} == set(hatches), "every forbidden hatch has a selftest spelling")

    # Registration-order: move the setter text after its register_routes call.
    orders = [("rest-set", "rest_api_v1_->register_routes("),
              ("rest-fn", "rest_api_v1_->register_routes("),
              ("dashboard-set", "dashboard_routes_->register_routes("),
              ("dashboard-fn", "dashboard_routes_->register_routes("),
              ("dashboard-persist-audit", "dashboard_routes_->register_routes("),
              ("workflow-set", "workflow_routes_->register_routes("),
              ("workflow-fn", "workflow_routes_->register_routes(")]
    # Lifetime orderings: the key statement moved after its anchor (a declaration or a call).
    orders += list(g.ORDER_ANCHORS.items())
    for rid, reg in orders:
        pat = next(p for r, p, _ in g.REQUIRED if r == rid)
        m = re.search(pat, t, re.S)
        a, b = m.span("k")
        stmt = t[a:b]
        without = t[:a] + t[b:]
        # Put the statement after the LAST occurrence of the register call so none follows it.
        last = without.rfind(reg)
        expect(last >= 0, f"{rid}: register call not found in the real source")
        # Everything after the last register call must not contain another one, so the moved
        # statement has no register call after it.
        moved = without[:last] + without[last:] + stmt
        expect(rid in ids(g.problems_canonical(moved)),
               f"{rid}: a setter placed after the matching register_routes was NOT detected")

    # A comment that mentions a required token must not satisfy a requirement.
    needle = "agent_service_.set_forensics_plugin_set(forensics_plugins());"
    expect(needle in raw, "selftest anchor moved: update the selftest")
    commented = raw.replace(needle, "// " + needle, 1)
    expect("agent-service-set" in ids(g.problems(commented)),
           "a commented-out statement must not satisfy its requirement")

    # A string literal holding a comment opener must not hide a real statement after it.
    hidden = raw.replace(needle, 'static const char* kUrl = "http://x/*"; ' + needle, 1)
    expect("agent-service-set" not in ids(g.problems(hidden)),
           "a string literal containing a comment opener must not hide a real statement")

    # The raw failure-text reads in agent_service_impl.cpp: an EXACT count, so an addition is
    # caught as well as a deletion.
    with open(os.path.join(g.REPO_ROOT, g.AGENT_SERVICE_CPP), encoding="utf-8") as fh:
        asrc = fh.read()
    expect(g.agent_service_problems(asrc) == [], "the real agent_service_impl.cpp must pass the exact counts")
    for extra in ("std::string leak = resp.error().message();",
                  "notify(resp.error().message());",
                  "auto m =\n   resp.error()\n      .message();",
                  "const auto& e = other.error().message();",
                  "auto m = p->error().message();",
                  "auto m = (&resp)->error().message();"):
        expect("raw-failure-text-reads" in ids(g.agent_service_problems(asrc + "\n" + extra + "\n")),
               f"a new raw failure-text read was NOT detected: {extra!r}")
    # The same text reached through a held reference, a pointer, or a dump.
    for extra, want in (("const auto& e = resp.error();\n auto m = e.message();",
                         "raw-failure-text-error-accessor"),
                        ("const auto& e = resp.error();\n auto m = e.message();",
                         "raw-failure-text-any-message-read"),
                        ("const auto* e = &resp.error();\n auto m = e->message();",
                         "raw-failure-text-any-message-read"),
                        ("auto m = holder->message();", "raw-failure-text-any-message-read"),
                        ("auto m = resp.error().message();", "raw-failure-text-error-accessor"),
                        ("auto m = resp.ShortDebugString();", "raw-failure-text-dump"),
                        ("auto m = resp.DebugString();", "raw-failure-text-dump"),
                        ("auto m = resp.Utf8DebugString();", "raw-failure-text-dump"),
                        ("auto m = resp.SerializeAsString();", "raw-failure-text-dump"),
                        ("resp.SerializeToString(&out);", "raw-failure-text-dump"),
                        ("auto m = resp.error().ShortDebugString();", "raw-failure-text-dump"),
                        ("resp.mutable_error()->set_message(x);", "raw-failure-text-mutable-error"),
                        ("resp->mutable_error()->set_message(x);", "raw-failure-text-mutable-error"),
                        ("auto* e = resp.release_error();", "raw-failure-text-mutable-error"),
                        ("auto* e = resp->unsafe_arena_release_error();", "raw-failure-text-mutable-error"),
                        # The accessor row must see the pointer spelling too: only this row fires.
                        ("auto e = resp->error();", "raw-failure-text-error-accessor"),
                        # Whole-message dumps that never call .message(): one case per alternative,
                        # so dropping an alternative from the dump pattern turns this red.
                        ("resp.SerializeToArray(buf, n);", "raw-failure-text-dump"),
                        ("resp.SerializeToOstream(&os);", "raw-failure-text-dump"),
                        ("resp.SerializeToCodedStream(&cs);", "raw-failure-text-dump"),
                        ("resp.SerializePartialToString(&s);", "raw-failure-text-dump"),
                        ("resp.AppendToString(&s);", "raw-failure-text-dump"),
                        ("resp.AppendPartialToString(&s);", "raw-failure-text-dump"),
                        ("google::protobuf::util::MessageToJsonString(resp, &s);", "raw-failure-text-dump"),
                        ("google::protobuf::TextFormat::PrintToString(resp, &s);", "raw-failure-text-dump"),
                        ("const auto* r = resp.GetReflection();", "raw-failure-text-dump")):
        expect(want in ids(g.agent_service_problems(asrc + "\n" + extra + "\n")),
               f"{want} was NOT raised for: {extra!r}")
    # The accessor-only spelling must raise ONLY the accessor row (not another row that would
    # mask a loosened accessor pattern).
    expect(ids(g.agent_service_problems(asrc + "\nauto e = resp->error();\n")) ==
           {"raw-failure-text-error-accessor"},
           "resp->error() alone must be named by the accessor row and no other")
    expect(g.agent_service_problems(asrc + "\n// auto m = resp.DebugString(); e->message();\n") == [],
           "a comment mentioning a dump or a message read is not one")
    stored = "err_detail = resp.error().message();"
    expect(asrc.count(stored) == 2, "selftest anchor moved: the two stored-row reads")
    expect("raw-failure-text-stored-row" in ids(g.agent_service_problems(asrc.replace(stored, "err_detail = {};", 1))),
           "deleting a stored-row raw read was NOT detected")
    helper = "std::string text = resp.error().message();"
    expect(asrc.count(helper) == 1, "selftest anchor moved: the helper's read")
    expect("raw-failure-text-helper" in ids(g.agent_service_problems(asrc.replace(helper, "std::string text;", 1))),
           "deleting the helper's raw read was NOT detected")
    sinks = "s.error_detail = failure_text_for_sinks(prov.plugin, resp);"
    expect(asrc.count(sinks) == 1, "selftest anchor moved: the tracker status text reduction")
    expect("tracker-status-text-reduced" in ids(g.agent_service_problems(
               asrc.replace(sinks, "s.error_detail = resp.error().message();", 1))),
           "replacing the tracker status text reduction was NOT detected")
    expect("tracker-status-text-reduced" in ids(g.agent_service_problems(asrc.replace(sinks, "// " + sinks, 1))),
           "a commented-out tracker status text reduction must not count")
    # The reduced status text is not rewritten afterwards, and update_agent_status has one caller.
    for rewrite in ("s.error_detail = resp.error().message();", "s.error_detail += extra;",
                    "s.error_detail.clear();", "s.error_detail.append(extra);",
                    "s.error_detail=\n  other;"):
        expect("tracker-status-text-not-rewritten" in ids(g.agent_service_problems(asrc + "\n" + rewrite + "\n")),
               f"a rewrite of the reduced status text was NOT detected: {rewrite!r}")
    expect("tracker-status-text-not-rewritten" not in ids(g.agent_service_problems(
               asrc + "\n// s.error_detail = x;\n if (s.error_detail == y) {}\n sr.error_detail = z;\n")),
           "a comment, a comparison or another variable is not a rewrite of the status text")
    tree = g.read_src_tree()
    expect(g.tracker_caller_problems(tree) == [], "the real tree must have exactly one tracker caller")
    expect(g.TRACKER_CALLER_FILE in tree, "selftest anchor moved: the tracker caller file")
    for fname, extra in (("other_routes.cpp", "tracker->update_agent_status(id, s);"),
                         ("other_routes.cpp", "execution_tracker_.update_agent_status(id, s);"),
                         ("other_routes.cpp", "tracker_ptr_\n   ->update_agent_status(id, s);"),
                         ("other_routes.cpp", "auto f = &ExecutionTracker::update_agent_status;"),
                         (g.TRACKER_CALLER_FILE, "tracker->update_agent_status(id, s);")):
        crafted = dict(tree)
        crafted[fname] = crafted.get(fname, "") + "\n" + extra + "\n"
        expect("tracker-update-agent-status-callers" in ids(g.tracker_caller_problems(crafted)),
               f"a second tracker caller was NOT detected: {extra!r} in {fname}")
    crafted = dict(tree)
    crafted["other_routes.cpp"] = ("// tracker->update_agent_status(id, s);\n"
                                   "d_.policy_store->update_agent_status(p, a, st, r, gen);\n"
                                   "deployment_store_->update_agent_status(d, s);\n")
    expect(g.tracker_caller_problems(crafted) == [],
           "a comment, a PolicyStore call or a deployment-store call is not a tracker caller")
    crafted = dict(tree)
    crafted[g.TRACKER_CALLER_FILE] = crafted[g.TRACKER_CALLER_FILE].replace("tracker->update_agent_status(", "tracker->noop(", 1)
    expect("tracker-update-agent-status-callers" in ids(g.tracker_caller_problems(crafted)),
           "removing the only tracker caller was NOT detected")
    expect(g.agent_service_problems(asrc.replace(stored, "// " + stored, 1)) != [],
           "a commented-out stored-row read must not count")
    expect(g.agent_service_problems(asrc + "\n// resp.error().message() is only mentioned here\n") == [],
           "a comment mentioning the accessor is not a read")

    # The scoped-branch absence checks: the real tree is clean, and each forbidden token is named.
    expect(g.tier_token_problems(tree) == [], "the real tree must carry no scoped Forensics branch")
    for fname, rules in g.FORBIDDEN_TIER_TOKENS.items():
        expect(fname in tree, f"selftest anchor moved: {fname}")
    spellings = {
        "resolver-no-scoped-lookup": ("forensics_visibility.cpp",
                                      "auto v = rbac->visible_agents_for_permission(u, s, op, m);"),
        "resolver-no-mgmt-store-token": ("forensics_visibility.cpp", "if (!deps.mgmt_store) return x;"),
        "resolver-no-rbac-store-token": ("forensics_visibility.cpp", "if (!deps.rbac_store) return x;"),
        "resolver-deps-no-stores": ("forensics_visibility.hpp", "const RbacStore* rbac_store{nullptr};"),
        "stored-resolver-no-scoped-lookup": ("forensics_visibility_stored.hpp",
                                             "auto v = rbac->visible_agents_for_permission(u, s, op, m);"),
        "stored-resolver-no-mgmt-store-token": ("forensics_visibility_stored.hpp",
                                                "if (!mgmt_store) return x;"),
        "filter-no-exempt-agents": ("response_tier_filter.hpp", "std::vector<std::string> exempt_agents_;"),
        "store-no-exempt-agents": ("response_store.cpp", "const auto& e = tier.exempt_agents();"),
    }
    expect(set(spellings) == {rid for rules in g.FORBIDDEN_TIER_TOKENS.values() for rid, _, _ in rules},
           "every scoped-branch absence rule has a selftest spelling")
    for rid, (fname, extra) in spellings.items():
        crafted = dict(tree)
        crafted[fname] = crafted[fname] + "\n" + extra + "\n"
        expect(rid in ids(g.tier_token_problems(crafted)),
               f"{rid}: a scoped-branch spelling was NOT detected in {fname}")
    crafted = dict(tree)
    crafted["forensics_visibility.cpp"] += "\n// visible_agents_for_permission, mgmt_store, rbac_store\n"
    expect(g.tier_token_problems(crafted) == [], "a comment mentioning a scoped lookup is not one")
    crafted = dict(tree)
    del crafted["forensics_visibility.cpp"]
    expect("missing-forensics_visibility.cpp" in ids(g.tier_token_problems(crafted)),
           "a missing resolver source must be named, not pass vacuously")

    # #4990 (UP-7): the provenance pins. The real tree is clean, and each pin is seen to fire.
    psources = {n: open(os.path.join(g.REPO_ROOT, g.SRC_DIR, n), encoding="utf-8").read()
                for n in g.PROVENANCE_EXACT if n != "agent_service_impl.cpp"}
    expect(g.provenance_problems(asrc, psources) == [], "the real tree must satisfy the provenance pins")
    spell = {
        "prov-no-extract-plugin": ("agent_service_impl.cpp", "auto p = extract_plugin(resp.command_id());"),
        "prov-no-id-parse": ("agent_service_impl.cpp", "auto d = command_id.find('-');"),
        "prov-no-second-lookup": ("agent_service_impl.cpp", "auto e = resolve_execution_id(command_id);"),
        "prov-one-record-read": ("agent_service_impl.cpp", "auto r = tracker->lookup_command_record(id, &d);"),
        "prov-resolved-once-per-frame": ("agent_service_impl.cpp",
                                         "const ResponseProvenance again = resolve_response_provenance(resp.command_id());"),
        "prov-notify-sites": ("agent_service_impl.cpp", "notify_exec_tracker(id, a, resp, prov);"),
        "prov-plugin-aliases": ("agent_service_impl.cpp", "const std::string& plugin = prov.plugin;"),
        "prov-no-call-in-plugin-assign": ("agent_service_impl.cpp", "sr.plugin = parse(resp.command_id());"),
        "prov-sinks-reduce-by-resolved-plugin": ("agent_service_impl.cpp",
                                                 "auto m = failure_text_for_sinks(prov.plugin, resp);"),
        "prov-audit-by-resolved-plugin": ("agent_service_impl.cpp",
                                          "(void)audit_registry_frame(agent_id, resp, plugin);"),
        "prov-live-output-by-resolved-plugin": ("agent_service_impl.cpp",
                                                "publish_output_rows(resp.command_id(), agent_id, plugin, resp.output());"),
        "prov-chokepoint-records-once": ("server.cpp", "agent_service_.record_command_dispatch(c, p, a, e);"),
        "prov-finalize-one-caller": ("server.cpp",
                                    "auto f2 = yuzu::server::detail::finalize_classified_command(c, d);"),
        "prov-classified-command-mentions": ("server.cpp", "void zz(const detail::ClassifiedCommand& c);"),
        "prov-classified-command-no-construction": ("server.cpp", "detail::ClassifiedCommand zz{x};"),
        "prov-no-old-record-api": ("server.cpp", "agent_service_.record_execution_id(c, e);"),
        "prov-plugin-immutable": ("execution_tracker.cpp", 'const char* kSql = "SET plugin = EXCLUDED.plugin";'),
        "prov-owner-immutable": ("execution_tracker.cpp",
                                 'const char* kSql = "ON CONFLICT (command_id) DO UPDATE SET '
                                 'owner_key = EXCLUDED.owner_key";'),
        "prov-tracker-scrub-by-recorded-plugin": ("execution_tracker.cpp",
                                                  'const char* kSql = "split_part(command_id, 1)";'),
    }
    # A numbered plugin row whose literal value resembles a keepalive must still
    # perform the normal provenance lookup on both direct and relayed paths.
    guard = 'resolve_response_provenance(resp.command_id(), unnumbered_control_frame(resp) && '
    expect(asrc.count(guard) == 2, "direct and relayed lookups carry the same keepalive guard")
    unguarded = asrc.replace(guard, 'resolve_response_provenance(resp.command_id(), ', 1)
    expect("prov-resolved-once-per-frame" in ids(g.provenance_problems(unguarded, psources)),
           "removing a numbered-frame guard must fail the provenance lookup pin")

    for rid, (fname, extra) in spell.items():
        a2, s2 = asrc, dict(psources)
        if fname == "agent_service_impl.cpp":
            a2 = asrc + "\n" + extra + "\n"
        else:
            s2[fname] = s2[fname] + "\n" + extra + "\n"
        expect(rid in ids(g.provenance_problems(a2, s2)), f"{rid}: a violating spelling was NOT detected")
    # #9163: the owner-conflict guard is a REQUIRED text, not an absent one: removing the WHERE (or
    # the RETURNING that reports a refusal) must be seen.
    et = psources["execution_tracker.cpp"]
    guard = ('"WHERE execution_tracker.command_execution.owner_key = \'\' OR EXCLUDED.owner_key = \'\' "\n'
             '        "OR execution_tracker.command_execution.owner_key = EXCLUDED.owner_key "\n')
    expect(guard in et, "selftest anchor moved: the record_command_dispatch owner-conflict WHERE")
    for label, mutated in (("the WHERE guard removed", et.replace(guard, "", 1)),
                           ("the RETURNING removed", et.replace('"RETURNING 1",\n        std::vector<std::string>{command_id, plugin',
                                                                '"",\n        std::vector<std::string>{command_id, plugin', 1))):
        expect(mutated != et, f"selftest anchor moved for: {label}")
        expect("prov-owner-conflict-guard" in ids(g.provenance_problems(asrc, {**psources, "execution_tracker.cpp": mutated})),
               f"prov-owner-conflict-guard: {label} was NOT detected")
    # The tree-wide absence pins: the real tree is clean, and a use in ANY production file is seen.
    expect(g.provenance_tree_problems(tree) == [], "the real tree must satisfy the tree-wide provenance pins")
    expect("agent_service_impl.hpp" in tree, "selftest anchor moved: the seam's declaring header")
    expect(any(rid == "prov-test-seam-unused" for rid, *_ in g.PROVENANCE_TREE_ABSENT),
           "the seam pin must be a tree-wide row")
    tree_spell = {
        "prov-no-extract-plugin-tree": ("hardware_routes.cpp", "auto p = extract_plugin(command_id);"),
        "prov-latch-confined-to-loops": ("hardware_routes.cpp",
                                         'yuzu::server::DispatchRecordLatch l{"x"};'),
        "prov-test-seam-unused": ("hardware_routes.cpp", "svc.override_command_record_lookup(fn);"),
    }
    expect(set(tree_spell) == {rid for rid, *_ in g.PROVENANCE_TREE_ABSENT},
           "every tree-wide provenance pin has a selftest spelling")
    for rid, (fname, extra) in tree_spell.items():
        exempt = next(e for r, _p, e, _w in g.PROVENANCE_TREE_ABSENT if r == rid)
        for target in (fname, "server.cpp", "agent_service_impl.cpp"):
            if target in exempt:
                continue  # an exempt file is guarded by its own exact-count rows (mutated below)
            crafted = dict(tree)
            crafted[target] = crafted[target] + "\n" + extra + "\n"
            expect(rid in ids(g.provenance_tree_problems(crafted)),
                   f"{rid}: a use in {target} was NOT detected")
    crafted = dict(tree)
    crafted["agent_service_impl.hpp"] += "\nvoid override_command_record_lookup(CommandRecordLookupFn fn);\n"
    expect(g.provenance_tree_problems(crafted) == [], "the declaring header is the one exempt file")
    crafted = dict(tree)
    crafted["hardware_routes.cpp"] += "\n// extract_plugin(x) override_command_record_lookup(y)\n"
    expect(g.provenance_tree_problems(crafted) == [], "a comment mentioning a tree-banned spelling is not one")

    # Deleting a required statement is seen too: each exact-count row with a positive count.
    for fname, rows in g.PROVENANCE_EXACT.items():
        for rid, pat, want, _why in rows:
            if want == 0:
                continue
            text = asrc if fname == "agent_service_impl.cpp" else psources[fname]
            m = re.search(pat, g.canonical(text), re.S)
            expect(m is not None, f"{rid}: pattern does not match the real source (stale pattern)")
    for rid, pat, want, _why in g.PROVENANCE_EXACT["server.cpp"]:
        if rid == "prov-record-after-finalize":
            moved = g.canonical(psources["server.cpp"])
            expect(re.search(pat, moved, re.S) is not None, "the record-after-finalize pin must match")
            broken = psources["server.cpp"].replace(
                "agent_service_.record_command_dispatch(command_id, finalized->wire().plugin(),",
                "agent_service_.record_command_dispatch(command_id, plugin,", 1)
            sc = dict(psources)
            sc["server.cpp"] = broken
            expect("prov-record-after-finalize" in ids(g.provenance_problems(asrc, sc)),
                   "recording the caller's raw plugin string instead of the wire plugin was NOT detected")
            # The third argument must be the wire action: an empty string, a raw caller value or a
            # dropped argument position each fail the same pin.
            for repl, what in (
                ("std::string(),", "an empty action"),
                ("action,", "the caller's raw action string"),
                ("", "a dropped action argument"),
            ):
                broken = psources["server.cpp"].replace(
                    "finalized->wire().action(),", repl, 1)
                expect(broken != psources["server.cpp"], "the action mutation must change the source")
                sc = dict(psources)
                sc["server.cpp"] = broken
                expect("prov-record-after-finalize" in ids(g.provenance_problems(asrc, sc)),
                       f"recording {what} instead of the wire action was NOT detected")
    # #4990: the dispatch-record latch pins. Each is a mutation of the REAL source (a regex
    # substitution that must match, so a moved statement fails the selftest instead of passing
    # vacuously), and the pin named must go red on it.
    latch_mutations = [
        # (pin id, file, regex over the raw source, replacement, what it models)
        ("prov-latch-guardian-loop", "server.cpp",
         r"(\*push_payload,[^;]*?\{\}, )&record_latch\)", r"\1nullptr)",
         "the operator Guardian push loop dispatches without its latch"),
        ("prov-latch-passed-once", "server.cpp",
         r"build_classified_command\(caller, plugin, action, command_id\);",
         "build_classified_command(caller, plugin, action, command_id, {}, {}, 0, 0, {}, {}, "
         "caller.system ? &record_latch : nullptr);",
         "a dispatch route keyed on the wrong thing (the system flag) passes a latch"),
        ("prov-latch-passed-once", "server.cpp",
         r"(std::string\(dispatch_arm_label\(arm\)\), execution_id)\);", r"\1, &record_latch);",
         "dispatch_confined (every REST/MCP/dashboard/scheduler dispatch) passes a latch"),
        ("prov-latch-declarations", "server.cpp",
         r"(yuzu::server::DispatchRecordLatch record_latch\{\"operator Guardian push\"\};)",
         r'\1 yuzu::server::DispatchRecordLatch record_latch{"third"};',
         "a third loop declares a latch"),
        ("prov-latch-param-defaults-null", "server.cpp",
         r"DispatchRecordLatch\* record_latch = nullptr\)", "DispatchRecordLatch* record_latch)",
         "the builder's latch parameter loses its null default"),
        ("prov-record-after-finalize", "server.cpp",
         r"execution_id,\s*record_latch,\s*caller\.record_owner\);", "execution_id);",
         "the chokepoint stops handing the latch to the record write"),
        ("prov-record-after-finalize", "server.cpp",
         r"record_latch,\s*caller\.record_owner\);", "record_latch);",
         "the chokepoint stops handing the caller's record owner to the record write (#9163)"),
        ("prov-record-after-finalize", "server.cpp",
         r"record_latch,\s*caller\.record_owner\);", "record_latch, std::string{});",
         "the chokepoint records an empty owner whatever the caller carries (#9163)"),
        ("prov-latch-skip-after-trip", "agent_service_impl.cpp",
         r"if \(latch && latch->tripped\(\)\)", "if (false && latch && latch->tripped())",
         "a tripped latch no longer skips the later writes"),
        ("prov-latch-short-budget", "agent_service_impl.cpp",
         r"latch->lease_timeout\(\)", "std::chrono::milliseconds{2000}",
         "a latched write keeps the ordinary lease budget"),
        ("prov-latch-trips-on-failure", "agent_service_impl.cpp",
         r"if \(latch\)\s+latch->trip\(\);", "",
         "a failed write never trips the latch"),
        ("prov-latch-trips-on-failure", "agent_service_impl.cpp",
         r"if \(!owner_conflict\) \{", "if (true) {",
         "an owner-conflict refusal trips the latch and counts as a store degrade"),
    ]
    for rid, fname, rx, repl, models in latch_mutations:
        raw = asrc if fname == "agent_service_impl.cpp" else psources[fname]
        mutated, n = re.subn(rx, repl, raw, count=1)
        expect(n == 1, f"{rid}: the mutation for '{models}' no longer matches the real source")
        a2, s2 = asrc, dict(psources)
        if fname == "agent_service_impl.cpp":
            a2 = mutated
        else:
            s2[fname] = mutated
        expect(rid in ids(g.provenance_problems(a2, s2)), f"{rid}: '{models}' was NOT detected")

    # A comment mentioning a pinned token is not a use of it; a missing file is named.
    expect(g.provenance_problems(asrc + "\n// extract_plugin(x) resolve_execution_id(y)\n", psources) == [],
           "a comment mentioning a banned spelling is not one")
    crafted = dict(psources)
    del crafted["response_provenance.hpp"]
    expect("missing-response_provenance.hpp" in ids(g.provenance_problems(asrc, crafted)),
           "a missing provenance source must be named, not pass vacuously")

    if FAILURES:
        print(f"{len(FAILURES)} selftest failure(s)", file=sys.stderr)
        return 1
    print(f"OK: {len(g.REQUIRED)} deletions, {len(g.COUNTED)} counted, {len(g.FORBIDDEN)} hatches, "
          f"{len(orders)} order, 2 comment/literal and the exact raw-read mutations all caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
