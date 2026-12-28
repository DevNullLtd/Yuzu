#include "guardian_baseline_ops.hpp"

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_model.hpp"
#include "guardian_push_builder.hpp" // push_row_is_deliverable / push_row_has_armable_spec
#include "sha256_hex.hpp"
#include "store_errors.hpp"
#include "utf8_sanitize.hpp" // sanitize_utf8_strict: the one strict-UTF-8 definition
#include "web_utils.hpp" // audit_token

#include <yuzu/log_token.hpp> // is_valid_rule_id, kRuleIdMaxLength

#include <spdlog/spdlog.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <iterator>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace yuzu::server::guardian {

namespace {

BaselineOpResult refuse(BaselineOpStatus status, std::string error) {
    BaselineOpResult r;
    r.status = status;
    r.error = std::move(error);
    return r;
}

bool baseline_store_ready(const BaselineOpsDeps& d) {
    return d.baselines && d.baselines->is_open();
}

BaselineOpResult store_unavailable() {
    return refuse(BaselineOpStatus::StoreUnavailable,
                  std::string(kBaselineStoreUnavailableMessage));
}

// A write refused by the store: the name collision, the stale version token and the transaction
// whose outcome is not confirmed are their own statuses, every other refusal is a store failure
// that changed nothing.
// The text is the store's, unmodified.
BaselineOpResult write_refused(std::string error) {
    auto status = BaselineOpStatus::StoreFailure;
    if (is_conflict_error(error))
        status = BaselineOpStatus::Conflict;
    else if (error.starts_with(kBaselineStalePrefix))
        status = BaselineOpStatus::PreconditionFailed;
    else if (error.starts_with(kBaselineOutcomeUnconfirmedPrefix))
        status = BaselineOpStatus::OutcomeUnconfirmed;
    return refuse(status, std::move(error));
}

// What a caller reads when a deploy or a delete may or may not have taken effect. A REST call
// carries no approval ticket, so it omits the sentence about one.
std::string outcome_not_confirmed_remediation(bool rest) {
    std::string text = "the outcome is not confirmed; read the Baseline before repeating.";
    if (!rest)
        text += " A ticketed call has spent its approval: request a new one before repeating.";
    return text;
}

// What the call read before its write, kept on an unconfirmed outcome so the closing row still
// names the Baseline and the member set it acted on (a delete removes both). Empty when the
// result carries nothing: the row then says only that the outcome is unconfirmed.
std::string unconfirmed_evidence(const BaselineOpResult& r) {
    std::string out;
    if (!r.name.empty())
        out += " name=" + audit_token(r.name);
    if (!r.members_sha256.empty())
        out += " members=" + std::to_string(r.member_count) + " members_sha256=" + r.members_sha256;
    return out;
}

// The distinct ids of a member list, sorted: what the store keeps (it collapses duplicates), so
// the count and the digest an operation reports describe the stored set, not the request.
std::vector<std::string> distinct_sorted(const std::vector<std::string>& ids) {
    std::vector<std::string> out = ids;
    std::ranges::sort(out);
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// Fill the member fields of a result after the members were stored.
void note_members_written(BaselineOpResult& r, const std::vector<std::string>& ids) {
    const auto distinct = distinct_sorted(ids);
    r.members_written = true;
    r.member_count = distinct.size();
    std::string joined;
    for (const auto& id : distinct) {
        if (!joined.empty())
            joined += '\n';
        joined += id;
    }
    if (auto digest = sha256_hex(joined))
        r.members_sha256 = std::move(*digest);
}

// Settle the member set an operation will write. Fills `out` and returns std::nullopt on
// success; on failure returns the refusal. `out` stays empty (no list) when the caller supplied
// none.
std::optional<BaselineOpResult> settle_members(const BaselineOpsDeps& d,
                                               const BaselineWriteInput& in,
                                               std::optional<std::vector<std::string>>& out) {
    if (d.resolve_members) {
        auto m = d.resolve_members();
        if (!m)
            return refuse(BaselineOpStatus::Invalid, std::move(m.error()));
        out = std::move(*m);
        return std::nullopt;
    }
    if (!in.member_rule_ids)
        return std::nullopt;
    out = *in.member_rule_ids;
    if (out->empty())
        return std::nullopt;
    if (!d.guards || !d.guards->is_open())
        return refuse(BaselineOpStatus::StoreUnavailable, "Guard store unavailable.");
    // An id-only lookup of the distinct ids asked for, not a read of every Guard's row.
    const auto distinct = distinct_sorted(*out);
    auto known = d.guards->rule_names_for(distinct);
    if (!known)
        return refuse(BaselineOpStatus::ReadDegraded, std::move(known.error()));
    std::vector<std::string> unknown; // in request order, each once
    for (const auto& id : *out)
        if (!known->contains(id) && std::ranges::find(unknown, id) == unknown.end())
            unknown.push_back(id);
    if (unknown.empty())
        return std::nullopt;
    // The refusal text names the first few; the full list stays in `unknown_rule_ids`.
    constexpr std::size_t kUnknownEchoMax = 10;
    std::string text = "Unknown rule id(s): ";
    for (std::size_t i = 0; i < unknown.size() && i < kUnknownEchoMax; ++i)
        text += (i ? ", " : "") + unknown[i];
    if (unknown.size() > kUnknownEchoMax)
        text += " and " + std::to_string(unknown.size() - kUnknownEchoMax) + " more";
    auto r = refuse(BaselineOpStatus::Invalid, std::move(text));
    r.unknown_rule_ids = std::move(unknown);
    return r;
}

// The hooks that precede the first write. Returns the actor, or the refusal.
std::expected<std::string, BaselineOpResult> before_first_write(const BaselineOpsDeps& d,
                                                                bool needs_actor) {
    std::string actor;
    if (needs_actor) {
        auto a = d.actor_fn ? d.actor_fn() : std::nullopt;
        if (!a)
            return std::unexpected(
                refuse(BaselineOpStatus::ActorUnavailable, "no acting principal"));
        actor = std::move(*a);
    }
    if (d.attempt_fn && !d.attempt_fn())
        return std::unexpected(
            refuse(BaselineOpStatus::AuditRefused, "attempt audit row not recorded"));
    return actor;
}

// Read a Baseline, telling a store fault from a missing row.
std::expected<Baseline, BaselineOpResult> read_baseline(const BaselineOpsDeps& d,
                                                        const std::string& baseline_id) {
    bool store_ok = true;
    auto b = d.baselines->get_baseline(baseline_id, &store_ok);
    if (b)
        return std::move(*b);
    if (!store_ok)
        return std::unexpected(refuse(BaselineOpStatus::ReadDegraded, "baseline read degraded"));
    return std::unexpected(refuse(BaselineOpStatus::NotFound, "no such baseline"));
}

// What a deploy or a delete of a deployed Baseline did to converge the fleet after its write.
struct FleetConvergence {
    int push_result{-1};
    bool generation_bump_failed{false};
};

// The generation bump and the fleet push both a deploy and the delete of a deployed Baseline
// run, after the write committed. The bump is a separate statement: when it does not land, a
// connected agent still receives the push but an agent that was offline is never told, so the
// failure is logged at error level and reported on the result. A throw from either step is a
// failed step, never an exception through a write that already committed. A missing Guard store
// is a failed bump too: nothing raised the generation. `push_result` is -1
// when no push is wired or the push threw.
FleetConvergence converge_fleet(const BaselineOpsDeps& d, const std::string& baseline_id) {
    FleetConvergence out;
    try {
        if (!d.guards || !d.guards->bump_policy_generation())
            out.generation_bump_failed = true;
    } catch (...) {
        out.generation_bump_failed = true;
    }
    if (out.generation_bump_failed)
        spdlog::error("Baseline {}: the policy generation was not raised after the write; agents "
                      "that were offline are not told until it is raised",
                      ::yuzu::log_key_token(baseline_id));
    try {
        if (d.push_fn)
            out.push_result = d.push_fn(/*scope=*/"", /*full_sync=*/true);
    } catch (...) {
        out.push_result = -1;
        spdlog::error("Baseline {}: the fleet push failed after the write",
                      ::yuzu::log_key_token(baseline_id));
    }
    // -1 is the same answer for a push that was never wired and one that did not run, so the log
    // line is the only place an operator tells them apart.
    if (!d.push_fn)
        spdlog::warn("Baseline {}: no fleet push is wired; connected agents are not told until the "
                     "next reconcile",
                     ::yuzu::log_key_token(baseline_id));
    else if (out.push_result == -1)
        spdlog::warn("Baseline {}: the fleet push did not run (it is not wired in the server or it "
                     "failed); connected agents are not told until the next reconcile",
                     ::yuzu::log_key_token(baseline_id));
    return out;
}

// Copy the figures of a probe into a result (a refusal or a success), so every outcome of a deploy
// reports the same counts.
void fill_from_probe(BaselineOpResult& r, const BaselineDeployProbe& p) {
    r.name = p.name;
    r.was_deployed = p.was_deployed;
    r.member_count = p.member_count;
    r.rules_total = p.rules_total;
    r.rules_read = p.rules_read;
    r.effective_rules = p.effective_rules;
    r.enforcing_members = p.enforcing_members;
    r.observing_members = p.observing_members;
    r.dropped_members = p.dropped_members;
    r.dropped_unaudited = p.dropped_unaudited;
    r.member_state_sha256 = p.member_state_sha256;
}

// SHA-256 over the Guard fields an agent enforces from, each length-prefixed so two different
// field splits never digest alike: the structured spec, the rendered source, the reserved
// prerequisites, the scope expression and the OS target. nullopt when the digest provider fails.
std::optional<std::string> rule_content_sha256(const GuaranteedStateRuleRow& row) {
    std::string joined;
    for (const std::string* field :
         {&row.spec_json, &row.yaml_source, &row.prerequisites, &row.scope_expr, &row.os_target}) {
        joined += std::to_string(field->size());
        joined += ':';
        joined += *field;
    }
    return sha256_hex(joined);
}

// The digest every closing row and ticket-free answer shows for a member id list: SHA-256 over the
// sorted distinct ids joined by a line feed. nullopt when the digest provider fails.
std::optional<std::string> member_ids_sha256(const std::vector<std::string>& ids) {
    std::string joined;
    for (const auto& id : distinct_sorted(ids)) {
        if (!joined.empty())
            joined += '\n';
        joined += id;
    }
    return sha256_hex(joined);
}

// One digest-line field with its byte length in front, so no two different field splits of a line
// digest alike whatever bytes an id or a mode holds.
std::string length_prefixed(std::string_view field) {
    return std::to_string(field.size()) + ":" + std::string(field);
}

// The ONE computation of what a deploy would enforce and whether it needs an approval: resolve each
// member id against the Guard rows, count the members an agent can arm (the push's own test),
// decide `observe_only`, and digest the state that decides it plus each member's content (its
// version and a digest of the fields an agent enforces from), so a Guard edited after an approval no
// longer matches it. `observe_only` holds when every member of the NEW set resolves to a Guard in `audit` mode (enabled or not: a disabled Guard in
// another mode can be enabled later) and, for a redeploy, every previous snapshot member the new
// set drops does too (a redeploy that stops enforcing anything fleet-wide is never waived). A
// member that names no Guard, and a previous snapshot that cannot be read, are never observe-only.
// A read that fails is a refusal, never an empty set.
std::expected<BaselineDeployProbe, BaselineOpResult>
build_deploy_probe(const BaselineOpsDeps& d, const Baseline& b,
                   const std::vector<std::string>& members_in) {
    BaselineDeployProbe p;
    p.name = b.name;
    p.was_deployed = b.lifecycle == kBaselineDeployed;
    p.updated_at = b.updated_at;
    const auto members = distinct_sorted(members_in);
    p.member_count = members.size();
    p.observe_only = true;

    // The members of the snapshot being replaced that the new set drops.
    std::vector<std::string> dropped;
    if (p.was_deployed) {
        if (baseline_snapshot_state(b.lifecycle, b.deployed_snapshot) == kBaselineSnapshotUnreadable) {
            p.previous_snapshot_unreadable = true;
            p.observe_only = false;
        } else {
            const auto previous = baseline_parse_deployed_snapshot(b.deployed_snapshot);
            std::set_difference(previous.begin(), previous.end(), members.begin(), members.end(),
                                std::back_inserter(dropped));
        }
    }
    p.dropped_members = dropped.size();

    std::vector<GuaranteedStateRuleRow> rows;
    if (!members.empty()) {
        // The Guard store is needed to resolve members; a deploy with none reads nothing here.
        if (!d.guards || !d.guards->is_open())
            return std::unexpected(refuse(BaselineOpStatus::StoreUnavailable,
                                          "Guard store unavailable."));
        auto listed = d.guards->list_rules();
        if (!listed)
            return std::unexpected(refuse(BaselineOpStatus::ReadDegraded,
                                          std::move(listed.error())));
        rows = std::move(*listed);
        p.rules_total = rows.size();
        p.rules_read = true;
    } else if (!dropped.empty() && d.guards && d.guards->is_open()) {
        // Only the dropped members need resolving. A failed read leaves them unresolved, which
        // is never observe-only: the call is ticketed, not refused.
        if (auto listed = d.guards->list_rules()) {
            rows = std::move(*listed);
            p.rules_total = rows.size();
            p.rules_read = true;
        } else {
            spdlog::warn("Baseline {}: the Guard rows could not be read to resolve the dropped "
                         "members: {}",
                         ::yuzu::log_key_token(b.baseline_id),
                         ::yuzu::log_key_token(listed.error()));
        }
    }
    std::unordered_map<std::string_view, const GuaranteedStateRuleRow*> by_id;
    by_id.reserve(rows.size());
    for (const auto& row : rows)
        by_id.emplace(row.rule_id, &row);
    std::string lines;
    bool content_digest_failed = false;
    const auto add_line = [&lines](const std::string& line) {
        if (!lines.empty())
            lines += '\n';
        lines += line;
    };
    for (const auto& id : members) {
        const auto it = by_id.find(id);
        if (it == by_id.end()) {
            // A member that names no Guard: its state is unknown, so it is never observe-only.
            add_line(length_prefixed(id) + "\t?\t?");
            ++p.enforcing_members;
            p.observe_only = false;
            continue;
        }
        const auto& row = *it->second;
        const auto content = rule_content_sha256(row);
        if (!content)
            content_digest_failed = true;
        add_line(length_prefixed(id) + (row.enabled ? "\t1\t" : "\t0\t") +
                 length_prefixed(row.enforcement_mode) + "\tv" + std::to_string(row.version) +
                 "\t" + content.value_or(std::string{}));
        if (row.enforcement_mode == "audit") {
            ++p.observing_members;
        } else {
            ++p.enforcing_members;
            p.observe_only = false;
        }
        if (baseline_member_is_armable(row))
            ++p.effective_rules;
    }
    // The dropped previous members and the unreadable-snapshot marker are part of the digest, so an
    // approval is bound to the state that decided the waiver as well as to the new set.
    for (const auto& id : dropped) {
        const auto it = by_id.find(id);
        if (it == by_id.end()) {
            add_line("dropped\t" + length_prefixed(id) + "\t?\t?");
            ++p.dropped_unaudited;
            p.observe_only = false;
            continue;
        }
        const auto& row = *it->second;
        add_line("dropped\t" + length_prefixed(id) + (row.enabled ? "\t1\t" : "\t0\t") +
                 length_prefixed(row.enforcement_mode));
        if (row.enforcement_mode != "audit") {
            ++p.dropped_unaudited;
            p.observe_only = false;
        }
    }
    if (p.previous_snapshot_unreadable)
        add_line("previous_snapshot_unreadable");
    // A member whose content could not be digested leaves the digest empty: no approval can be
    // bound and no waiver can be proven.
    if (!content_digest_failed)
        if (auto digest = sha256_hex(lines))
            p.member_state_sha256 = std::move(*digest);
    return p;
}

// The refusals of a deploy or a delete that come after the reads and before the hooks, in their
// fixed order. Shared by the two operations and `precheck_baseline_lifecycle`, so a gate and an
// operation cannot disagree. `probe` is non-null for a deploy.
std::optional<BaselineOpResult> lifecycle_refusal(BaselineLifecycleAction action, const Baseline& b,
                                                  const BaselineDeployProbe* probe,
                                                  const std::string& baseline_id,
                                                  const BaselineLifecycleInput& in) {
    const auto refused = [&](BaselineOpStatus status, std::string error) {
        auto r = refuse(status, std::move(error));
        r.baseline_id = baseline_id;
        r.name = b.name;
        r.was_deployed = b.lifecycle == kBaselineDeployed;
        if (probe)
            fill_from_probe(r, *probe);
        return r;
    };
    // A token that is already stale is refused before any audit row is spent on it; the same
    // compare runs again, atomically, inside the write.
    if (in.expected_updated_at && *in.expected_updated_at != b.updated_at)
        return refused(BaselineOpStatus::PreconditionFailed,
                       std::string(kBaselineStalePrefix) + " baseline_id '" + baseline_id +
                           "' changed since it was read");
    if (action == BaselineLifecycleAction::Deploy && probe) {
        if (in.expected_member_digest &&
            (probe->member_state_sha256.empty() ||
             *in.expected_member_digest != probe->member_state_sha256))
            return refused(BaselineOpStatus::MemberSetChanged,
                           "the Baseline's members, or a member Guard, changed after the approval was "
                           "granted");
        if (in.require_observe_only && !probe->observe_only)
            return refused(BaselineOpStatus::ApprovalNowRequired,
                           "this deploy would enforce, or stop enforcing, a Guard that is not in audit mode");
        if (probe->effective_rules == 0 && !in.acknowledge_empty_rule_set)
            return refused(BaselineOpStatus::EmptyRuleSetNotAcknowledged,
                           "no enabled member Guard an agent can arm");
    }
    if (action == BaselineLifecycleAction::Delete && b.lifecycle == kBaselineDeployed &&
        !in.acknowledge_empty_rule_set)
        return refused(BaselineOpStatus::EmptyRuleSetNotAcknowledged,
                       "the Baseline is deployed");
    return std::nullopt;
}

} // namespace

bool baseline_member_is_armable(const GuaranteedStateRuleRow& row) {
    return push_row_is_deliverable(row) && push_row_has_armable_spec(row);
}

BaselineOpResult create_baseline(const BaselineOpsDeps& d, const BaselineWriteInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    if (!in.name || in.name->empty())
        return refuse(BaselineOpStatus::Invalid, std::string(kBaselineNameRequiredMessage));
    // The name every surface stores is the trimmed one; a refused name is refused here whichever
    // surface sent it.
    auto name = normalise_baseline_name(*in.name);
    if (!name)
        return refuse(BaselineOpStatus::Invalid, std::move(name.error()));
    std::optional<std::vector<std::string>> members;
    if (auto bad = settle_members(d, in, members))
        return std::move(*bad);

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    Baseline b;
    b.name = std::move(*name);
    b.description = in.description.value_or("");
    b.created_by = *actor;
    b.updated_by = *actor;
    // One transaction: the row and its members are stored together or not at all.
    const bool has_members = members && !members->empty();
    std::int64_t created_updated_at = 0;
    auto created = d.baselines->create_baseline_atomic(
        b, has_members ? *members : std::vector<std::string>{}, &created_updated_at);
    if (!created)
        return write_refused(std::move(created.error()));

    BaselineOpResult r;
    r.baseline_id = *created;
    r.updated_at = created_updated_at;
    r.name = b.name;
    if (has_members)
        note_members_written(r, *members);
    return r;
}

BaselineOpResult update_baseline(const BaselineOpsDeps& d, const std::string& baseline_id,
                                 const BaselineWriteInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    // A twin that replaces the members must say which version it read; refused before any read.
    if (d.members_need_precondition && in.member_rule_ids && !in.expected_updated_at)
        return refuse(BaselineOpStatus::PreconditionRequired, "precondition required");
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::move(b.error());
    // As a create's: the stored name is the trimmed one.
    std::optional<std::string> name;
    if (in.name) {
        if (in.name->empty())
            return refuse(BaselineOpStatus::Invalid, std::string(kBaselineNameRequiredMessage));
        auto n = normalise_baseline_name(*in.name);
        if (!n)
            return refuse(BaselineOpStatus::Invalid, std::move(n.error()));
        name = std::move(*n);
    }
    // A token that is already stale is refused before any audit row is spent on it; the same
    // compare runs again, atomically, inside the one write below.
    if (in.expected_updated_at && *in.expected_updated_at != b->updated_at)
        return refuse(BaselineOpStatus::PreconditionFailed,
                      std::string(kBaselineStalePrefix) + " baseline_id '" + baseline_id +
                          "' changed since it was read");
    std::optional<std::vector<std::string>> members;
    if (auto bad = settle_members(d, in, members))
        return std::move(*bad);
    if (!name && !in.description && !members)
        return refuse(BaselineOpStatus::Invalid, "nothing to update");

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    // One transaction: an update writes only the columns the request sends (an absent name or
    // description leaves its column alone), the optional version compare is part of that write,
    // and the member replace is in the same transaction, so a refused or failed update leaves the
    // name, the description and the members as they were. The name the row held when the write
    // took it comes back from that same transaction.
    auto written = d.baselines->update_baseline_atomic(baseline_id, name, in.description, *actor,
                                                       members, in.expected_updated_at);
    if (!written)
        return write_refused(std::move(written.error()));
    BaselineOpResult r;
    r.baseline_id = baseline_id;
    r.prev_name = written->prev_name;
    r.updated_at = written->updated_at;
    r.name = name ? *name : written->prev_name;
    r.was_deployed = written->deployed;
    if (members)
        note_members_written(r, *members);
    return r;
}

std::expected<BaselineDeployProbe, BaselineOpResult>
probe_baseline_deploy(const BaselineOpsDeps& d, const std::string& baseline_id) {
    if (!baseline_store_ready(d))
        return std::unexpected(store_unavailable());
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::unexpected(std::move(b.error()));
    // The degrade-distinguishable member read: a failed read must abort rather than read as an
    // empty set (ADR-0055, baseline_store.hpp get_members_checked).
    auto members = d.baselines->get_members_checked(baseline_id);
    if (!members)
        return std::unexpected(refuse(BaselineOpStatus::MemberReadDegraded,
                                      std::move(members.error())));
    return build_deploy_probe(d, *b, *members);
}

std::expected<BaselineLifecyclePrecheck, BaselineOpResult>
precheck_baseline_lifecycle(const BaselineOpsDeps& d, BaselineLifecycleAction action,
                            const std::string& baseline_id, const BaselineLifecycleInput& in) {
    if (!baseline_store_ready(d))
        return std::unexpected(store_unavailable());
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::unexpected(std::move(b.error()));
    BaselineLifecyclePrecheck out;
    out.name = b->name;
    out.was_deployed = b->lifecycle == kBaselineDeployed;
    out.updated_at = b->updated_at;
    if (action == BaselineLifecycleAction::Delete) {
        // What a delete would remove: a twin binds an approval to it, so a Baseline that was
        // deployed or edited since the approval no longer matches.
        if (auto digest = sha256_hex(b->deployed_snapshot))
            out.deployed_snapshot_sha256 = std::move(*digest);
    }
    if (action == BaselineLifecycleAction::Deploy) {
        auto members = d.baselines->get_members_checked(baseline_id);
        if (!members)
            return std::unexpected(refuse(BaselineOpStatus::MemberReadDegraded,
                                          std::move(members.error())));
        auto probe = build_deploy_probe(d, *b, *members);
        if (!probe)
            return std::unexpected(std::move(probe.error()));
        out.probe = std::move(*probe);
    }
    if (auto bad = lifecycle_refusal(action, *b,
                                     action == BaselineLifecycleAction::Deploy ? &out.probe
                                                                                : nullptr,
                                     baseline_id, in))
        return std::unexpected(std::move(*bad));
    return out;
}

static BaselineOpResult run_deploy_baseline(const BaselineOpsDeps& d,
                                            const std::string& baseline_id,
                                            const BaselineLifecycleInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::move(b.error());

    // The degrade-distinguishable member read: this value is written into the durable enforced
    // snapshot below, so a failed read must abort the deploy rather than persist an empty set
    // (ADR-0055, baseline_store.hpp get_members_checked).
    auto members = d.baselines->get_members_checked(baseline_id);
    if (!members)
        return refuse(BaselineOpStatus::MemberReadDegraded, std::move(members.error()));

    // What the members resolve to, then every refusal that precedes the hooks (the version token,
    // the approval conditions and the empty-rule-set interlock).
    auto probe = build_deploy_probe(d, *b, *members);
    if (!probe)
        return std::move(probe.error());
    if (auto bad = lifecycle_refusal(BaselineLifecycleAction::Deploy, *b, &*probe, baseline_id, in))
        return std::move(*bad);

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    // The snapshot is the AUTHORITATIVE enforced set: BaselineStore::deployed_member_rule_ids()
    // (the push/reconcile gate) reads it, not the live member set. Format: a JSON array of
    // rule_id strings, parsed back in baseline_store.cpp.
    const std::string snapshot = nlohmann::json(*members).dump();
    std::int64_t written_at = 0;
    // The write compares the version token of the row this operation read (or the caller's own
    // token, which the refusal above has already matched to it), so a Baseline that changed after
    // the read is refused as stale, never deployed from the earlier reading.
    if (auto m = d.baselines->mark_deployed(baseline_id, snapshot, *actor,
                                            in.expected_updated_at.value_or(b->updated_at),
                                            &written_at);
        !m) {
        auto refused = write_refused(std::move(m.error()));
        // A reply that never arrived leaves the outcome unknown; the closing row keeps the
        // figures this call read before it wrote, the only record of the set it tried to deploy.
        if (refused.status == BaselineOpStatus::OutcomeUnconfirmed) {
            fill_from_probe(refused, *probe);
            if (auto digest = member_ids_sha256(*members))
                refused.members_sha256 = std::move(*digest);
        }
        return refused;
    }

    BaselineOpResult r;
    r.baseline_id = baseline_id;
    fill_from_probe(r, *probe);
    r.updated_at = written_at;
    // The member ids the snapshot stored, digested as a create's and an update's are.
    if (auto digest = member_ids_sha256(*members))
        r.members_sha256 = std::move(*digest);
    // A deploy changes the desired guard set without mutating a rule, so the policy generation
    // is bumped here; otherwise the heartbeat reconcile would never see the change.
    const auto fleet = converge_fleet(d, baseline_id);
    r.push_result = fleet.push_result;
    r.generation_bump_failed = fleet.generation_bump_failed;
    return r;
}

static BaselineOpResult run_delete_baseline(const BaselineOpsDeps& d,
                                            const std::string& baseline_id,
                                            const BaselineLifecycleInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::move(b.error());
    if (auto bad = lifecycle_refusal(BaselineLifecycleAction::Delete, *b, nullptr, baseline_id, in))
        return std::move(*bad);

    auto actor = before_first_write(d, /*needs_actor=*/false);
    if (!actor)
        return std::move(actor.error());

    // The membership snapshot that a delete withdraws: its count and digest are the evidence of
    // what the delete stopped delivering. A snapshot that cannot be read leaves both unset (the
    // closing row says so), and a draft has none.
    const auto note_withdrawn_snapshot = [&](BaselineOpResult& out) {
        out.name = b->name;
        out.was_deployed = b->lifecycle == kBaselineDeployed;
        if (out.was_deployed &&
            baseline_snapshot_state(b->lifecycle, b->deployed_snapshot) == kBaselineSnapshotOk) {
            const auto snapshot_members = baseline_parse_deployed_snapshot(b->deployed_snapshot);
            out.member_count = distinct_sorted(snapshot_members).size();
            if (auto digest = member_ids_sha256(snapshot_members))
                out.members_sha256 = std::move(*digest);
        }
    };

    // As a deploy's: the write compares the token of the row that was read.
    if (auto m = d.baselines->delete_baseline(baseline_id,
                                              in.expected_updated_at.value_or(b->updated_at));
        !m) {
        auto refused = write_refused(std::move(m.error()));
        // As a deploy's: a lost reply keeps the evidence read before the write.
        if (refused.status == BaselineOpStatus::OutcomeUnconfirmed)
            note_withdrawn_snapshot(refused);
        return refused;
    }

    BaselineOpResult r;
    r.baseline_id = baseline_id;
    note_withdrawn_snapshot(r);
    // A deployed Baseline's Guards are torn down where no other deployed Baseline still delivers
    // them, so the fleet is converged; a draft changes nothing the fleet enforces.
    if (r.was_deployed) {
        const auto fleet = converge_fleet(d, baseline_id);
        r.push_result = fleet.push_result;
        r.generation_bump_failed = fleet.generation_bump_failed;
    }
    return r;
}

namespace {

// Tell the counting hook, once, how a deploy or a delete attempt ended. Counting never changes the
// answer: whatever the hook throws is dropped.
void report_lifecycle_result(const BaselineOpsDeps& d, BaselineLifecycleAction action,
                             BaselineLifecycleResult result) noexcept {
    if (!d.lifecycle_result_fn)
        return;
    try {
        d.lifecycle_result_fn(action, result);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

// Run one lifecycle action and count it exactly once, whether it returns or throws.
template <class Run>
BaselineOpResult run_and_count(const BaselineOpsDeps& d, BaselineLifecycleAction action, Run&& run) {
    BaselineOpResult r;
    try {
        r = run();
    } catch (...) {
        report_lifecycle_result(d, action, BaselineLifecycleResult::Failed);
        throw;
    }
    report_lifecycle_result(d, action,
                            classify_baseline_lifecycle_result(r.status, r.generation_bump_failed));
    return r;
}

} // namespace

BaselineOpResult deploy_baseline(const BaselineOpsDeps& d, const std::string& baseline_id,
                                 const BaselineLifecycleInput& in) {
    return run_and_count(d, BaselineLifecycleAction::Deploy,
                         [&] { return run_deploy_baseline(d, baseline_id, in); });
}

BaselineOpResult delete_baseline(const BaselineOpsDeps& d, const std::string& baseline_id,
                                 const BaselineLifecycleInput& in) {
    return run_and_count(d, BaselineLifecycleAction::Delete,
                         [&] { return run_delete_baseline(d, baseline_id, in); });
}

std::expected<std::optional<BaselineView>, std::string>
read_baseline_view(const BaselineOpsDeps& d, const std::string& baseline_id) {
    using Err = std::unexpected<std::string>;
    if (!baseline_store_ready(d))
        return Err(std::string(kBaselineStoreUnavailableMessage));
    // The row and its members come from one read, so they describe the same moment.
    auto read = d.baselines->get_baseline_with_members(baseline_id);
    if (!read)
        return Err(std::move(read.error()));
    if (!*read)
        return std::optional<BaselineView>{};
    const auto& b = (*read)->baseline;
    BaselineView v;
    v.baseline_id = b.baseline_id;
    v.name = b.name;
    v.description = b.description;
    v.lifecycle = b.lifecycle;
    v.updated_at = b.updated_at;
    v.member_rule_ids = std::move((*read)->members);
    std::ranges::sort(v.member_rule_ids);
    v.member_rule_ids.erase(std::unique(v.member_rule_ids.begin(), v.member_rule_ids.end()),
                            v.member_rule_ids.end());
    v.redeploy_required =
        baseline_members_drifted(b.lifecycle, b.deployed_snapshot, v.member_rule_ids);
    v.members_changed_since_deploy =
        v.redeploy_required &&
        baseline_snapshot_state(b.lifecycle, b.deployed_snapshot) == kBaselineSnapshotOk;
    return std::optional<BaselineView>{std::move(v)};
}

void stamp_write_token(BaselineView& view, const BaselineOpResult& result) {
    if (result.updated_at)
        view.updated_at = *result.updated_at;
}

nlohmann::ordered_json baseline_view_json(const BaselineView& v) {
    nlohmann::ordered_json j = nlohmann::ordered_json::object();
    j["baseline_id"] = v.baseline_id;
    j["name"] = v.name;
    j["description"] = v.description;
    j["lifecycle"] = v.lifecycle;
    j["updated_at"] = v.updated_at;
    j["member_rule_ids"] = v.member_rule_ids;
    j["members_changed_since_deploy"] = v.members_changed_since_deploy;
    j["redeploy_required"] = v.redeploy_required;
    return j;
}

namespace {

// The member-id bound is the rule id's own: one shared validity rule (is_valid_rule_id) decides.
static_assert(kBaselineMemberIdMaxBytes == kRuleIdMaxLength);

} // namespace

std::expected<std::string, std::string> normalise_baseline_name(std::string_view raw) {
    using Err = std::unexpected<std::string>;
    // Only the ASCII space is trimmed: a tab or a line break is a control byte and is refused
    // below, and no other Unicode character is touched.
    const auto first = raw.find_first_not_of(' ');
    if (first == std::string_view::npos) {
        return Err(raw.empty()
                       ? "name must be 1 to " + std::to_string(kBaselineNameMaxBytes) + " bytes"
                       : std::string("name must not be blank"));
    }
    const auto name = raw.substr(first, raw.find_last_not_of(' ') - first + 1);
    // Bytes below 0x20 and DEL are control bytes. They are refused whatever surrounds them, so a
    // name can never carry a line break or a terminal control into an audit row, a log or a page.
    if (std::ranges::any_of(name, [](char c) {
            const auto u = static_cast<unsigned char>(c);
            return u < 0x20 || u == 0x7f;
        }))
        return Err("name must not contain control characters");
    if (name.size() > kBaselineNameMaxBytes)
        return Err("name must be 1 to " + std::to_string(kBaselineNameMaxBytes) + " bytes");
    if (sanitize_utf8_strict(name) != name)
        return Err("name must be valid UTF-8");
    return std::string(name);
}

std::expected<BaselineWriteInput, std::string> parse_baseline_write(const nlohmann::json& body,
                                                                    BaselineWriteMode mode) {
    using Err = std::unexpected<std::string>;
    if (!body.is_object())
        return Err("request body must be a JSON object");
    BaselineWriteInput out;
    for (const auto& [key, value] : body.items()) {
        if (key == "name") {
            if (!value.is_string())
                return Err("name must be a string");
            // The shared name rules (trim, bound, control bytes, blank, UTF-8): the same function
            // the operations run, so a name is judged identically on every surface.
            auto n = normalise_baseline_name(value.get_ref<const std::string&>());
            if (!n)
                return Err(std::move(n.error()));
            out.name = std::move(*n);
        } else if (key == "description") {
            if (!value.is_string())
                return Err("description must be a string");
            const auto& s = value.get_ref<const std::string&>();
            if (s.size() > kBaselineDescriptionMaxBytes)
                return Err("description must be at most " +
                           std::to_string(kBaselineDescriptionMaxBytes) + " bytes");
            // A NUL is refused rather than rewritten: the store replaces it with a longer
            // escape, which would let a stored description pass the byte bound it was checked
            // against.
            if (s.find('\0') != std::string::npos)
                return Err("description must not contain NUL bytes");
            out.description = s;
        } else if (key == "member_rule_ids") {
            if (!value.is_array())
                return Err("member_rule_ids must be an array of strings");
            if (value.size() > kBaselineMemberIdsMax)
                return Err("member_rule_ids must have at most " +
                           std::to_string(kBaselineMemberIdsMax) + " entries");
            std::vector<std::string> ids;
            ids.reserve(value.size());
            for (const auto& e : value) {
                if (!e.is_string())
                    return Err("member_rule_ids must be an array of strings");
                const auto& s = e.get_ref<const std::string&>();
                if (!is_valid_rule_id(s))
                    return Err("each member rule id must be 1 to " +
                               std::to_string(kBaselineMemberIdMaxBytes) +
                               " characters from A-Z, a-z, 0-9, '.', '_' and '-'");
                ids.push_back(s);
            }
            out.member_rule_ids = std::move(ids);
        } else {
            // Echo a bounded, printable form of the name: it is caller text.
            std::string shown = key.substr(0, 64);
            for (auto& c : shown)
                if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7f)
                    c = '?';
            return Err("unknown field: " + shown + (key.size() > 64 ? "..." : ""));
        }
    }
    if (mode == BaselineWriteMode::Create && !out.name)
        return Err("name is required");
    if (mode == BaselineWriteMode::Update && !out.name && !out.description && !out.member_rule_ids)
        return Err("at least one of name, description or member_rule_ids is required");
    return out;
}

bool baseline_id_is_wellformed(std::string_view id) noexcept {
    return id.size() == 12 && std::all_of(id.begin(), id.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

std::expected<std::int64_t, std::string> parse_baseline_if_match(std::string_view raw,
                                                                 std::string_view field) {
    using Err = std::unexpected<std::string>;
    const std::string f(field);
    const auto b = raw.find_first_not_of(" \t");
    if (b == std::string_view::npos)
        return Err(f + " must not be empty");
    auto v = raw.substr(b, raw.find_last_not_of(" \t") - b + 1);
    if (v == "*")
        return Err(f + ": * is not supported; send the updated_at a read of the Baseline returned");
    if (v.starts_with("W/"))
        return Err(f + ": a weak validator is not supported; send the updated_at a read of the "
                       "Baseline returned");
    if (v.find(',') != std::string_view::npos)
        return Err(f + ": send exactly one updated_at");
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
        v = v.substr(1, v.size() - 2);
    if (v.empty() || v.size() > 18 || v.find_first_not_of("0123456789") != std::string_view::npos)
        return Err(f + ": expected the updated_at a read of the Baseline returned "
                       "(1 to 18 digits)");
    std::int64_t n = 0;
    const auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (ec != std::errc{} || ptr != v.data() + v.size())
        return Err(f + ": expected the updated_at a read of the Baseline returned "
                       "(1 to 18 digits)");
    return n;
}

std::string baseline_request_summary(const BaselineWriteInput& in) {
    std::string out;
    const auto add = [&](const std::string& part) {
        if (!out.empty())
            out += ' ';
        out += part;
    };
    if (in.name)
        add("name=" + audit_token(*in.name));
    if (in.description)
        add("description_bytes=" + std::to_string(in.description->size()));
    if (in.member_rule_ids)
        add("members=" + std::to_string(in.member_rule_ids->size()));
    if (in.expected_updated_at)
        add("if_match=" + std::to_string(*in.expected_updated_at));
    return out;
}

std::string baseline_success_detail(BaselineWriteMode mode, const BaselineOpResult& result) {
    const bool create = mode == BaselineWriteMode::Create;
    // An update that sent no member list left the members alone and says so: a count of 0 would
    // read as "cleared".
    std::string out = "name=" + audit_token(result.name) + " members=" +
                      (!create && !result.members_written ? std::string("unchanged")
                                                          : std::to_string(result.member_count));
    if (!result.members_sha256.empty())
        out += " members_sha256=" + result.members_sha256;
    if (!create) {
        out += " prev_name=" + audit_token(result.prev_name);
        out += result.was_deployed ? " deployed=true" : " deployed=false";
    }
    return out;
}

std::optional<BaselineFailure> baseline_failure(BaselineSurface surface, BaselineWriteMode mode,
                                                const std::string& request_target,
                                                const BaselineOpResult& result) {
    const bool create = mode == BaselineWriteMode::Create;
    const bool rest = surface == BaselineSurface::Rest;
    BaselineFailure f;
    f.audit_target = request_target;
    switch (result.status) {
    case BaselineOpStatus::Ok:
    case BaselineOpStatus::AuditRefused:
        return std::nullopt;
    case BaselineOpStatus::Invalid:
        f.kind = BaselineFailureKind::InvalidInput;
        f.message = result.error;
        f.audit_result = "denied";
        if (result.unknown_rule_ids.empty()) {
            f.remediation = "correct the request and resend";
            f.audit_detail = "invalid request";
        } else {
            f.remediation = rest ? "create the Guards first (POST /api/v1/guaranteed-state/rules) "
                                   "or remove them from member_rule_ids"
                                 : "create the Guards first (create_guardian_rule) or remove them "
                                   "from member_rule_ids";
            f.audit_detail =
                "unknown rule ids count=" + std::to_string(result.unknown_rule_ids.size());
        }
        return f;
    case BaselineOpStatus::NotFound:
        f.kind = BaselineFailureKind::NotFound;
        f.message = "baseline not found";
        f.audit_result = "denied";
        f.audit_detail = "no such baseline";
        return f;
    case BaselineOpStatus::PreconditionFailed:
        f.kind = BaselineFailureKind::PreconditionFailed;
        f.message = "the Baseline changed since it was read; nothing was changed";
        f.remediation = rest ? "read the Baseline with GET "
                               "/api/v1/guaranteed-state/baselines/{baseline_id}, then repeat the "
                               "PUT with the updated_at it returns as If-Match"
                             : "read the Baseline with get_guardian_baseline, then repeat the call "
                               "with the updated_at it returns as if_match";
        f.audit_result = "denied";
        f.audit_detail = "precondition failed";
        return f;
    case BaselineOpStatus::PreconditionRequired:
        f.kind = BaselineFailureKind::PreconditionRequired;
        f.message = rest ? "If-Match is required when member_rule_ids is sent"
                         : "if_match is required when member_rule_ids is sent";
        f.remediation = rest ? "read the Baseline with GET "
                               "/api/v1/guaranteed-state/baselines/{baseline_id}, then repeat the "
                               "PUT with the updated_at it returns as If-Match (its updated_at is "
                               "the version token), or leave member_rule_ids out"
                             : "read the Baseline with get_guardian_baseline, then repeat the "
                               "call with the updated_at it returns as if_match (its updated_at "
                               "is the version token), or leave member_rule_ids out";
        f.audit_result = "denied";
        f.audit_detail = "precondition required";
        return f;
    case BaselineOpStatus::Conflict:
        f.kind = BaselineFailureKind::Conflict;
        f.message = std::string(strip_conflict_prefix(result.error));
        f.remediation = rest ? "choose a name no other Baseline uses; if you just created it, "
                               "read it with GET /api/v1/guaranteed-state/baselines"
                             : "choose a name no other Baseline uses; if you just created it, read "
                               "it with list_guardian_baselines";
        f.audit_result = "failure";
        f.audit_detail = "name conflict";
        return f;
    case BaselineOpStatus::OutcomeUnconfirmed:
        f.kind = BaselineFailureKind::OutcomeUnconfirmed;
        if (create) {
            // A create names no Baseline until the store mints it, so the way to find out is the
            // list: a repeat of a create that did succeed is refused as a name conflict.
            f.message = "the outcome is not confirmed; list the Baselines before repeating";
            f.remediation = rest ? "list the Baselines with GET /api/v1/guaranteed-state/baselines "
                                   "and look for the name (a list cut at its 500-row cap, "
                                   "pagination.truncated true, may not show it, and a repeated "
                                   "POST is then refused 409 if the name was stored), then repeat "
                                   "the POST only if it is not there"
                                 : "list the Baselines with list_guardian_baselines and look for "
                                   "the name (a list cut at its row cap, truncated true, may not "
                                   "show it, and a repeated call is then refused as a name "
                                   "conflict if the name was stored), then repeat the call only "
                                   "if it is not there";
        } else {
            f.message = "the outcome is not confirmed; read the Baseline before repeating";
            f.remediation = rest ? "read the Baseline with GET "
                                   "/api/v1/guaranteed-state/baselines/{baseline_id}, then repeat "
                                   "the PUT only if the change is not there"
                                 : "read the Baseline with get_guardian_baseline, then repeat the "
                                   "call only if the change is not there";
        }
        f.audit_result = "failure";
        f.audit_detail = "outcome unconfirmed";
        return f;
    case BaselineOpStatus::StoreFailure:
        if (!create && result.error.starts_with(kBaselineRowGonePrefix)) {
            // The Baseline was deleted between the read and the write: nothing was changed.
            f.kind = BaselineFailureKind::NotFound;
            f.message = "baseline not found";
            f.audit_result = "denied";
            f.audit_detail = "baseline removed during the request";
            return f;
        }
        [[fallthrough]];
    case BaselineOpStatus::StoreUnavailable:
    case BaselineOpStatus::ReadDegraded:
    case BaselineOpStatus::MemberReadDegraded:
        f.kind = BaselineFailureKind::StoreFault;
        f.message = "Guardian Baseline store unavailable; nothing was changed";
        f.remediation = "retry shortly";
        f.retryable = true;
        f.audit_result = "failure";
        f.audit_detail = "store unavailable";
        return f;
    case BaselineOpStatus::EmptyRuleSetNotAcknowledged:
    case BaselineOpStatus::MemberSetChanged:
    case BaselineOpStatus::ApprovalNowRequired:
        // Statuses of a deploy and a delete: neither a create nor an update returns them, and
        // `baseline_lifecycle_failure` describes them. Named so a new status is a compile error.
        f.kind = BaselineFailureKind::InvalidInput;
        f.message = result.error;
        f.remediation = "correct the request and resend";
        f.audit_result = "denied";
        f.audit_detail = "invalid request";
        return f;
    case BaselineOpStatus::ActorUnavailable:
        f.kind = BaselineFailureKind::ActorUnavailable;
        f.message = "acting principal unavailable; nothing was changed";
        f.audit_result = "failure";
        f.audit_detail = "acting principal unavailable";
        return f;
    }
    return std::nullopt;
}


std::string baseline_lifecycle_request_summary(const BaselineLifecycleInput& in) {
    std::string out;
    if (in.expected_updated_at)
        out += "if_match=" + std::to_string(*in.expected_updated_at);
    if (in.acknowledge_empty_rule_set) {
        if (!out.empty())
            out += ' ';
        out += "ack_empty_rule_set=true";
    }
    return out;
}

std::string baseline_rules_figure(const BaselineOpResult& result) {
    return result.rules_read ? std::to_string(result.rules_total) : std::string{"unread"};
}

BaselineLifecycleAudit baseline_deploy_audit(const BaselineOpResult& r, bool with_member_digest) {
    // -2 is "a store read degraded": the Baseline IS persisted and the row must not claim a
    // completed fan-out.
    const int pushed = r.push_result;
    const bool degraded = pushed == -2;
    const std::string deploy = pushed >= 0 ? ("agents=" + std::to_string(pushed))
                               : degraded  ? "a store read degraded - fan-out deferred to reconcile"
                                           : "push not wired/failed";
    BaselineLifecycleAudit a;
    a.result = degraded || r.generation_bump_failed ? "degraded" : "success";
    a.detail = audit_token(r.name) + " deployed fleet-wide (" + deploy +
               ", members=" + std::to_string(r.member_count) + ")";
    if (with_member_digest && !r.members_sha256.empty())
        a.detail += " members_sha256=" + r.members_sha256;
    // A redeploy names how many previous members it drops, so a reader of the row sees a deploy
    // that stopped delivering Guards.
    if (with_member_digest && r.was_deployed)
        a.detail += " dropped=" + std::to_string(r.dropped_members);
    if (r.generation_bump_failed)
        a.detail += " generation_bump=failed";
    return a;
}

BaselineLifecycleAudit baseline_delete_audit(const BaselineOpResult& r, bool with_member_digest) {
    const int pushed = r.push_result;
    const bool degraded = r.was_deployed && pushed == -2;
    const bool not_pushed = r.was_deployed && pushed == -1;
    BaselineLifecycleAudit a;
    a.result = degraded || r.generation_bump_failed ? "degraded" : "success";
    a.detail = audit_token(r.name) + (!r.was_deployed ? " (draft)"
                         : degraded      ? " (was deployed; a store read degraded - fan-out deferred to reconcile)"
                         : not_pushed    ? " (was deployed; push not wired or failed; fleet not re-converged)"
                                         : " (was deployed; reconciled agents=" +
                                               std::to_string(pushed) + ")");
    // The snapshot the delete withdrew: its member count and digest, or the fixed word when the
    // snapshot could not be read. A draft has no snapshot and adds nothing.
    if (with_member_digest && r.was_deployed) {
        if (r.members_sha256.empty())
            a.detail += " members_sha256=unavailable";
        else
            a.detail += " members=" + std::to_string(r.member_count) +
                        " members_sha256=" + r.members_sha256;
    }
    if (r.generation_bump_failed)
        a.detail += " generation_bump=failed";
    return a;
}

BaselineFanOut baseline_fan_out(BaselineLifecycleAction action, const BaselineOpResult& r) {
    if (action == BaselineLifecycleAction::Delete && !r.was_deployed)
        return {"not_applicable", std::nullopt};
    // A generation that was not raised leaves an agent that was offline untold, so the fan-out is
    // not reported as dispatched even when connected agents received the push.
    if (r.generation_bump_failed)
        return {"not_dispatched", std::nullopt};
    if (r.push_result >= 0)
        return {"dispatched", r.push_result};
    if (r.push_result == -2)
        return {"deferred", std::nullopt};
    return {"not_dispatched", std::nullopt};
}

std::optional<BaselineFailure> baseline_lifecycle_failure(BaselineSurface surface,
                                                          BaselineLifecycleAction action,
                                                          const std::string& request_target,
                                                          const BaselineOpResult& result) {
    const bool rest = surface == BaselineSurface::Rest;
    const bool deploy = action == BaselineLifecycleAction::Deploy;
    // How the caller re-reads the Baseline before repeating, in the surface's own words.
    const std::string read_it =
        rest ? "read the Baseline with GET /api/v1/guaranteed-state/baselines/{baseline_id}"
             : "read the Baseline with get_guardian_baseline";
    const std::string repeat =
        rest ? std::string("repeat the ") + (deploy ? "POST" : "DELETE")
             : std::string("repeat the call");
    BaselineFailure f;
    f.audit_target = request_target;
    switch (result.status) {
    case BaselineOpStatus::Ok:
    case BaselineOpStatus::AuditRefused:
        return std::nullopt;
    case BaselineOpStatus::Invalid:
        f.kind = BaselineFailureKind::InvalidInput;
        f.message = result.error;
        f.remediation = "correct the request and resend";
        f.audit_result = "denied";
        f.audit_detail = "invalid request";
        return f;
    case BaselineOpStatus::NotFound:
        f.kind = BaselineFailureKind::NotFound;
        f.message = "baseline not found";
        f.audit_result = "denied";
        f.audit_detail = "no such baseline";
        return f;
    case BaselineOpStatus::PreconditionFailed:
        f.kind = BaselineFailureKind::PreconditionFailed;
        f.message = "the Baseline changed since it was read; nothing was changed";
        f.remediation = read_it + " and check its members, then " + repeat +
                        (rest ? " with the updated_at it returns as If-Match"
                              : " with the updated_at it returns as if_match");
        f.audit_result = "denied";
        f.audit_detail = "precondition failed";
        return f;
    case BaselineOpStatus::PreconditionRequired:
        f.kind = BaselineFailureKind::PreconditionRequired;
        f.message = rest ? "If-Match is required" : "if_match is required";
        f.remediation = read_it + ", then " + repeat +
                        (rest ? " with the updated_at it returns as If-Match"
                              : " with the updated_at it returns as if_match");
        f.audit_result = "denied";
        f.audit_detail = "precondition required";
        return f;
    case BaselineOpStatus::Conflict:
        f.kind = BaselineFailureKind::Conflict;
        f.message = std::string(strip_conflict_prefix(result.error));
        f.remediation = read_it + ", then " + repeat + " only if the change is not there";
        f.audit_result = "failure";
        f.audit_detail = "conflict";
        return f;
    case BaselineOpStatus::OutcomeUnconfirmed:
        f.kind = BaselineFailureKind::OutcomeUnconfirmed;
        f.message = "the outcome is not confirmed; read the Baseline before repeating";
        f.remediation = outcome_not_confirmed_remediation(rest);
        f.audit_result = "failure";
        f.audit_detail = "outcome unconfirmed" + unconfirmed_evidence(result);
        return f;
    case BaselineOpStatus::EmptyRuleSetNotAcknowledged:
        f.kind = BaselineFailureKind::InvalidInput;
        f.audit_result = "denied";
        if (deploy) {
            f.message = "the Baseline has no enabled Guard an agent can arm (rules=" +
                        baseline_rules_figure(result) +
                        ", members=" + std::to_string(result.member_count) +
                        ", effective=" + std::to_string(result.effective_rules) +
                        "), so deploying it converges the agents it reaches to no Guards from it; "
                        "nothing was changed";
            f.remediation = rest ? "add or enable member Guards, or resend the POST with "
                                   "acknowledge_empty_rule_set: true if that is intended"
                                 : "add or enable member Guards, or call again with "
                                   "acknowledge_empty_rule_set true if that is intended";
            f.audit_detail = "empty rule set not acknowledged rules=" +
                             baseline_rules_figure(result) +
                             " members=" + std::to_string(result.member_count) +
                             " effective=" + std::to_string(result.effective_rules);
        } else {
            f.message = "the Baseline is deployed, so deleting it stops enforcing every Guard "
                        "that only this Baseline delivers once the fleet re-converges; nothing was "
                        "changed";
            f.remediation = rest ? "resend the DELETE with the query parameter "
                                   "acknowledge_empty_rule_set=true if that is intended"
                                 : "call again with acknowledge_empty_rule_set true if that is "
                                   "intended";
            f.audit_detail = "deployed baseline delete not acknowledged";
        }
        return f;
    case BaselineOpStatus::MemberSetChanged:
        f.kind = BaselineFailureKind::InvalidInput;
        f.message = "the Baseline's members, or a member Guard, changed after the approval was "
                    "granted; nothing was changed";
        f.remediation = "call again without approval_id to request an approval for the current "
                        "members and their definitions";
        f.audit_result = "denied";
        f.audit_detail = "member set changed since approval";
        return f;
    case BaselineOpStatus::ApprovalNowRequired:
        f.kind = BaselineFailureKind::InvalidInput;
        f.message = "this deploy would enforce, or stop enforcing, a Guard that is not in audit "
                    "mode (a member of the new set, or a previously deployed member it drops), "
                    "so it needs an approval; nothing was changed";
        f.remediation = "call again to request an approval for the current members";
        f.audit_result = "denied";
        f.audit_detail = "approval now required";
        return f;
    case BaselineOpStatus::StoreFailure:
        if (result.error.starts_with(kBaselineRowGonePrefix)) {
            // The Baseline was deleted between the read and the write: nothing was changed.
            f.kind = BaselineFailureKind::NotFound;
            f.message = "baseline not found";
            f.audit_result = "denied";
            f.audit_detail = "baseline removed during the request";
            return f;
        }
        // A refused write that is not a lost reply: the write was sent, so the caller reads the
        // Baseline first, and a ticketed call has already spent its approval.
        f.kind = BaselineFailureKind::StoreFault;
        f.message = "Guardian Baseline store unavailable";
        f.remediation = outcome_not_confirmed_remediation(rest);
        f.retryable = false;
        f.audit_result = "failure";
        f.audit_detail = "store unavailable";
        return f;
    case BaselineOpStatus::StoreUnavailable:
    case BaselineOpStatus::ReadDegraded:
    case BaselineOpStatus::MemberReadDegraded:
        // A read faulted before any write was sent: nothing was changed, so a retry is safe. An
        // MCP call that carried an approval may have spent it before the fault.
        f.kind = BaselineFailureKind::StoreFault;
        f.message = "Guardian Baseline store unavailable; nothing was changed";
        f.remediation = rest ? "retry shortly"
                             : "retry shortly; if the call carried an approval_id and the retry "
                               "is refused for it, request a new approval";
        f.retryable = true;
        f.audit_result = "failure";
        f.audit_detail = "store unavailable";
        return f;
    case BaselineOpStatus::ActorUnavailable:
        f.kind = BaselineFailureKind::ActorUnavailable;
        f.message = "acting principal unavailable; nothing was changed";
        f.audit_result = "failure";
        f.audit_detail = "acting principal unavailable";
        return f;
    }
    return std::nullopt;
}

} // namespace yuzu::server::guardian
