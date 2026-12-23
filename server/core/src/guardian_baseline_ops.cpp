#include "guardian_baseline_ops.hpp"

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_model.hpp"
#include "store_errors.hpp"
#include "web_utils.hpp" // audit_token

#include <nlohmann/json.hpp>

#include <algorithm>
#include <unordered_set>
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

// A write refused by the store: the name collision is its own status, every other refusal is a
// store failure. The text is the store's, unmodified.
BaselineOpResult write_refused(std::string error) {
    const auto status =
        is_conflict_error(error) ? BaselineOpStatus::Conflict : BaselineOpStatus::StoreFailure;
    return refuse(status, std::move(error));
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
    auto rules = d.guards->list_rules();
    if (!rules)
        return refuse(BaselineOpStatus::ReadDegraded, std::move(rules.error()));
    std::unordered_set<std::string> known;
    known.reserve(rules->size());
    for (const auto& r : *rules)
        known.insert(r.rule_id);
    std::vector<std::string> unknown;
    for (const auto& id : *out)
        if (!known.contains(id) && std::ranges::find(unknown, id) == unknown.end())
            unknown.push_back(id);
    if (unknown.empty())
        return std::nullopt;
    std::string text = "Unknown rule id(s): ";
    for (std::size_t i = 0; i < unknown.size(); ++i)
        text += (i ? ", " : "") + unknown[i];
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

// The generation bump and the fleet push both a deploy and the delete of a deployed Baseline
// run. Returns the push result (-1 when no push is wired).
int converge_fleet(const BaselineOpsDeps& d) {
    if (d.guards)
        d.guards->bump_policy_generation();
    return d.push_fn ? d.push_fn(/*scope=*/"", /*full_sync=*/true) : -1;
}

} // namespace

BaselineOpResult create_baseline(const BaselineOpsDeps& d, const BaselineWriteInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    if (!in.name || in.name->empty())
        return refuse(BaselineOpStatus::Invalid, std::string(kBaselineNameRequiredMessage));
    std::optional<std::vector<std::string>> members;
    if (auto bad = settle_members(d, in, members))
        return std::move(*bad);

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    Baseline b;
    b.name = *in.name;
    b.description = in.description.value_or("");
    b.created_by = *actor;
    b.updated_by = *actor;
    auto created = d.baselines->create_baseline(b);
    if (!created)
        return write_refused(std::move(created.error()));

    BaselineOpResult r;
    r.baseline_id = *created;
    r.name = b.name;
    if (members && !members->empty()) {
        if (auto m = d.baselines->set_members(r.baseline_id, *members); !m) {
            r.status = BaselineOpStatus::MembersFailedAfterWrite;
            r.error = std::move(m.error());
            return r;
        }
        r.members_written = true;
    }
    r.member_count = members ? members->size() : 0;
    return r;
}

BaselineOpResult update_baseline(const BaselineOpsDeps& d, const std::string& baseline_id,
                                 const BaselineWriteInput& in) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::move(b.error());
    if (in.name && in.name->empty())
        return refuse(BaselineOpStatus::Invalid, std::string(kBaselineNameRequiredMessage));
    std::optional<std::vector<std::string>> members;
    if (auto bad = settle_members(d, in, members))
        return std::move(*bad);
    if (!in.name && !in.description && !members)
        return refuse(BaselineOpStatus::Invalid, "nothing to update");

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    const std::string name = in.name ? *in.name : b->name;
    if (auto rn = d.baselines->rename_baseline(baseline_id, name, in.description, *actor); !rn)
        return write_refused(std::move(rn.error()));
    BaselineOpResult r;
    r.baseline_id = baseline_id;
    r.name = name;
    r.was_deployed = b->lifecycle == kBaselineDeployed;
    if (members) {
        if (auto m = d.baselines->set_members(baseline_id, *members); !m) {
            r.status = BaselineOpStatus::MembersFailedAfterWrite;
            r.error = std::move(m.error());
            return r;
        }
        r.members_written = true;
        r.member_count = members->size();
    }
    return r;
}

BaselineOpResult deploy_baseline(const BaselineOpsDeps& d, const std::string& baseline_id) {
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

    auto actor = before_first_write(d, /*needs_actor=*/true);
    if (!actor)
        return std::move(actor.error());

    // The snapshot is the AUTHORITATIVE enforced set: BaselineStore::deployed_member_rule_ids()
    // (the push/reconcile gate) reads it, not the live member set. Format: a JSON array of
    // rule_id strings, parsed back in baseline_store.cpp.
    const std::string snapshot = nlohmann::json(*members).dump();
    if (auto m = d.baselines->mark_deployed(baseline_id, snapshot, *actor); !m)
        return refuse(BaselineOpStatus::StoreFailure, std::move(m.error()));

    BaselineOpResult r;
    r.baseline_id = baseline_id;
    r.name = b->name;
    r.was_deployed = b->lifecycle == kBaselineDeployed;
    // A deploy changes the desired guard set without mutating a rule, so the policy generation
    // is bumped here; otherwise the heartbeat reconcile would never see the change.
    r.push_result = converge_fleet(d);
    r.member_count = d.baselines->member_count(baseline_id);
    return r;
}

BaselineOpResult delete_baseline(const BaselineOpsDeps& d, const std::string& baseline_id) {
    if (!baseline_store_ready(d))
        return store_unavailable();
    auto b = read_baseline(d, baseline_id);
    if (!b)
        return std::move(b.error());

    auto actor = before_first_write(d, /*needs_actor=*/false);
    if (!actor)
        return std::move(actor.error());

    if (auto m = d.baselines->delete_baseline(baseline_id); !m)
        return refuse(BaselineOpStatus::StoreFailure, std::move(m.error()));

    BaselineOpResult r;
    r.baseline_id = baseline_id;
    r.name = b->name;
    r.was_deployed = b->lifecycle == kBaselineDeployed;
    // A deployed Baseline's Guards are torn down where no other deployed Baseline still delivers
    // them, so the fleet is converged; a draft changes nothing the fleet enforces.
    if (r.was_deployed)
        r.push_result = converge_fleet(d);
    return r;
}

std::expected<std::optional<BaselineView>, std::string>
read_baseline_view(const BaselineOpsDeps& d, const std::string& baseline_id) {
    using Err = std::unexpected<std::string>;
    if (!baseline_store_ready(d))
        return Err(std::string(kBaselineStoreUnavailableMessage));
    bool store_ok = true;
    auto b = d.baselines->get_baseline(baseline_id, &store_ok);
    if (!b) {
        if (!store_ok)
            return Err("baseline read degraded");
        return std::optional<BaselineView>{};
    }
    auto members = d.baselines->get_members_checked(baseline_id);
    if (!members)
        return Err(std::move(members.error()));
    BaselineView v;
    v.baseline_id = b->baseline_id;
    v.name = b->name;
    v.description = b->description;
    v.lifecycle = b->lifecycle;
    v.member_rule_ids = std::move(*members);
    std::ranges::sort(v.member_rule_ids);
    v.member_rule_ids.erase(std::unique(v.member_rule_ids.begin(), v.member_rule_ids.end()),
                            v.member_rule_ids.end());
    v.redeploy_required =
        baseline_members_drifted(b->lifecycle, b->deployed_snapshot, v.member_rule_ids);
    v.members_changed_since_deploy =
        v.redeploy_required &&
        baseline_snapshot_state(b->lifecycle, b->deployed_snapshot) == kBaselineSnapshotOk;
    return std::optional<BaselineView>{std::move(v)};
}

nlohmann::ordered_json baseline_view_json(const BaselineView& v) {
    nlohmann::ordered_json j = nlohmann::ordered_json::object();
    j["baseline_id"] = v.baseline_id;
    j["name"] = v.name;
    j["description"] = v.description;
    j["lifecycle"] = v.lifecycle;
    j["member_rule_ids"] = v.member_rule_ids;
    j["members_changed_since_deploy"] = v.members_changed_since_deploy;
    j["redeploy_required"] = v.redeploy_required;
    return j;
}

namespace {

bool is_member_id_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
           c == '_' || c == '-';
}

} // namespace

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
            const auto& s = value.get_ref<const std::string&>();
            if (s.empty() || s.size() > kBaselineNameMaxBytes)
                return Err("name must be 1 to " + std::to_string(kBaselineNameMaxBytes) + " bytes");
            if (std::ranges::any_of(s, [](char c) { return static_cast<unsigned char>(c) < 0x20; }))
                return Err("name must not contain control characters");
            out.name = s;
        } else if (key == "description") {
            if (!value.is_string())
                return Err("description must be a string");
            const auto& s = value.get_ref<const std::string&>();
            if (s.size() > kBaselineDescriptionMaxBytes)
                return Err("description must be at most " +
                           std::to_string(kBaselineDescriptionMaxBytes) + " bytes");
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
                if (s.empty() || s.size() > kBaselineMemberIdMaxBytes ||
                    !std::ranges::all_of(s, is_member_id_char))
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

namespace {

// The text of a `rename_baseline` refusal when the row is gone between the operation's read and
// its write (baseline_store.cpp). It is the only StoreFailure of an update that proves the row is
// absent, so only that prefix is an absent-Baseline answer; any other store failure is a fault.
constexpr std::string_view kBaselineRowGonePrefix = "not found: baseline_id";

} // namespace

bool baseline_id_is_wellformed(std::string_view id) noexcept {
    return id.size() == 12 && std::all_of(id.begin(), id.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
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
    return out;
}

std::string baseline_success_detail(BaselineWriteMode mode, const BaselineOpResult& result) {
    return "name=" + audit_token(result.name) + " members=" + std::to_string(result.member_count) +
           (mode == BaselineWriteMode::Create ? ""
                                              : (result.was_deployed ? " deployed=true"
                                                                     : " deployed=false"));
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
            f.remediation = rest ? "create the Guards first (POST /api/v1/guaranteed-state/rules) or "
                                   "remove them from member_rule_ids"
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
    case BaselineOpStatus::Conflict:
        f.kind = BaselineFailureKind::Conflict;
        f.message = std::string(strip_conflict_prefix(result.error));
        f.remediation = "choose a name no other Baseline uses";
        f.audit_result = "failure";
        f.audit_detail = "name conflict";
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
        f.audit_result = "failure";
        f.audit_detail = "store unavailable";
        return f;
    case BaselineOpStatus::ActorUnavailable:
        f.kind = BaselineFailureKind::ActorUnavailable;
        f.message = "acting principal unavailable; nothing was changed";
        f.audit_result = "failure";
        f.audit_detail = "acting principal unavailable";
        return f;
    case BaselineOpStatus::MembersFailedAfterWrite:
        f.kind = BaselineFailureKind::MembersFailedAfterWrite;
        f.remediation = "retry shortly";
        f.audit_result = "failure";
        f.audit_target = result.baseline_id;
        if (create) {
            f.message = "Baseline " + result.baseline_id +
                        " was created but its members could not be saved; set them with " +
                        (rest ? "PUT /api/v1/guaranteed-state/baselines/" + result.baseline_id
                              : std::string("update_guardian_baseline"));
            f.audit_detail = "created without members";
        } else {
            f.message = std::string("the Baseline's name and description were updated but its "
                                    "members were not replaced; repeat the ") +
                        (rest ? "PUT" : "update_guardian_baseline call") + ", which is idempotent";
            f.audit_detail = "members not replaced";
        }
        return f;
    }
    return std::nullopt;
}

} // namespace yuzu::server::guardian
