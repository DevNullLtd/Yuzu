#include "guardian_baseline_ops.hpp"

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_model.hpp"
#include "sha256_hex.hpp"
#include "store_errors.hpp"
#include "utf8_sanitize.hpp" // sanitize_utf8_strict: the one strict-UTF-8 definition
#include "web_utils.hpp" // audit_token

#include <yuzu/log_token.hpp> // is_valid_rule_id, kRuleIdMaxLength

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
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
