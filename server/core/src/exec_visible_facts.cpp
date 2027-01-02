#include "exec_visible_facts.hpp"

#include "instruction_authority.hpp" // ExecVisibleReads, decide_exec_visible_reads_available
#include "management_group_store.hpp"
#include "rbac_store.hpp"
#include "authz_gates.hpp"          // count_minter_reach_refused
#include "refusal_log_throttle.hpp" // one log line a minute per repeated degrade
#include "service_minter_authority.hpp" // minter_account_state
#include "service_scope_policy.hpp"     // kServiceTagKey
#include "tag_store.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <spdlog/spdlog.h>

#include <optional>
#include <string>
#include <unordered_set>

namespace yuzu::server::authz {

namespace {

/// The state of the account that minted a service-scoped token, as the composer reads it:
/// true active, false deactivated or removed, nullopt unreadable.
std::optional<bool> minter_active_fact(const ExecVisibleSources& src, const std::string& minter) {
    switch (minter_account_state(src.auth_mgr, src.scim, minter)) {
    case MinterAccountState::Active:
        return true;
    case MinterAccountState::Inactive:
        return false;
    case MinterAccountState::Unavailable:
        break;
    }
    return std::nullopt;
}

/// `decide_exec_visible_reads_available` over what the reads of one gathering answered.
/// `global_grant` is nullopt when that read failed or there is no store to ask.
bool reads_answered(const ExecVisibleFacts& facts, bool store_open,
                    const std::optional<bool>& global_grant) {
    ExecVisibleReads r;
    r.enforcement_in_effect = !facts.legacy_open;
    r.store_open = store_open;
    r.engine = facts.principal_is_engine;
    r.elevated = facts.elevated;
    r.global_grant = [&] {
        return global_grant;
    };
    r.scoped_read_ok = [&] {
        return facts.scoped_visible.has_value();
    };
    r.service_scoped = facts.service_scoped;
    r.tag_read_ok = [&] {
        return facts.service_tagged.has_value();
    };
    r.minter_active = [&] {
        return facts.minter_active;
    };
    return decide_exec_visible_reads_available(r);
}

} // namespace

VisibleSet gather_exec_visible(const auth::Session& sess, const ExecVisibleSources& src,
                               bool* read_failed) {
    ExecVisibleFacts facts;
    facts.service_scoped = !sess.token_scope_service.empty();
    if (facts.service_scoped) {
        if (src.tags) {
            // B-2b: agents_with_tag distinguishes "genuinely no agents carry this tag"
            // (present, possibly empty) from "the tag DB is degraded"
            // (`unexpected(kDegraded)` on a missing connection or a failed query). ADR-0050
            // made the typed shape the ONLY accessor. compose_exec_visible treats both as
            // deny-all (never unfiltered on a service-scoped token), so the DISPATCH outcome
            // is unchanged; the distinction is what makes a degraded read observable instead
            // of silently indistinguishable from "no agents".
            if (auto svc = src.tags->agents_with_tag(std::string(kServiceTagKey),
                                                     sess.token_scope_service)) {
                facts.service_tagged = std::unordered_set<std::string>(svc->begin(), svc->end());
            } else {
                // Once per request while the tag store is down: one line a minute, the
                // counter below counts every one.
                static RefusalLogThrottle tag_degraded_log_throttle;
                if (tag_degraded_log_throttle.should_warn("tag_store_degraded"))
                    spdlog::error("derive_exec_visible: tag store degraded resolving service "
                                  "scope '{}' — failing closed (deny-all), not open",
                                  ::yuzu::log_key_token(sess.token_scope_service));
                if (src.metrics)
                    src.metrics
                        ->counter("yuzu_server_tag_store_degraded_total",
                                  {{"path", "derive_exec_visible"}})
                        .increment();
                // service_tagged stays nullopt -> compose_exec_visible's value_or({}) still
                // denies all, same as a present-empty read.
            }
        }
        // tag store absent -> service_tagged stays nullopt -> fail closed.
        facts.minter_active = minter_active_fact(src, sess.username);
        // The reach path refuses a deactivated or unreadable creating account by narrowing to
        // deny-all, with no response of its own, so it is counted here (once per computation).
        // Its own family: a request refused at a gate also computes its reach.
        if (!facts.minter_active) {
            count_minter_reach_refused(src.metrics, "read_degraded");
            static RefusalLogThrottle minter_unreadable_log_throttle;
            if (minter_unreadable_log_throttle.should_warn("minter_unreadable"))
                spdlog::warn("derive_exec_visible: the account that created a service-scoped "
                             "token could not be read, failing closed (deny-all)");
        } else if (!*facts.minter_active) {
            count_minter_reach_refused(src.metrics, "account_inactive");
        }
    }
    // Legacy-open is RBAC loaded-but-DISABLED. A null / load-failed store is NOT legacy-open
    // (rbac_enforcement_in_effect returns true -> enforce), so a broken store stays
    // fail-closed (BR-002).
    facts.legacy_open = !rbac_enforcement_in_effect(src.rbac);
    facts.elevated = auth::is_elevated(sess);
    facts.principal_is_engine = sess.is_engine();
    // The checked read: the plain one is its `value_or(false)`, and the report below must know
    // that it failed.
    std::optional<bool> global;
    if (src.rbac) {
        if (auto g = src.rbac->check_permission_checked(sess.username, "Execution", "Execute"))
            global = *g;
    }
    facts.global_grant = global.value_or(false);
    if (src.rbac) {
        if (auto v = src.rbac->visible_agents_for_permission(sess.username, "Execution", "Execute",
                                                             src.mgmt))
            facts.scoped_visible = std::unordered_set<std::string>(v->begin(), v->end());
        // else: store error -> scoped_visible stays nullopt -> fail closed.
    }
    if (read_failed)
        *read_failed = !reads_answered(facts, src.rbac && src.rbac->is_open(), global);
    return compose_exec_visible(facts);
}

bool exec_visible_reads_available(const auth::Session& sess, const ExecVisibleSources& src) {
    // Routed A2/A1 clause 4: never the cached enforcement label; the same reads
    // gather_exec_visible makes, through the one pure decision.
    ExecVisibleReads r;
    r.enforcement_in_effect = rbac_enforcement_in_effect(src.rbac);
    r.store_open = src.rbac && src.rbac->is_open();
    r.engine = sess.is_engine();
    r.elevated = auth::is_elevated(sess);
    r.global_grant = [&]() -> std::optional<bool> {
        auto g = src.rbac->check_permission_checked(sess.username, "Execution", "Execute");
        if (!g)
            return std::nullopt;
        return *g;
    };
    r.scoped_read_ok = [&] {
        return src.rbac
            ->visible_agents_for_permission(sess.username, "Execution", "Execute", src.mgmt)
            .has_value();
    };
    if (!sess.token_scope_service.empty()) {
        r.service_scoped = true;
        r.tag_read_ok = [&] {
            return src.tags &&
                   src.tags->agents_with_tag(std::string(kServiceTagKey), sess.token_scope_service)
                       .has_value();
        };
        r.minter_active = [&] {
            return minter_active_fact(src, sess.username);
        };
    }
    return decide_exec_visible_reads_available(r);
}

} // namespace yuzu::server::authz
