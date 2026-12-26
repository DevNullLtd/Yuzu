#pragma once

/// @file account_person_types.hpp
/// The value types of the account-to-person mapping (four-eyes P3): the write outcome and error,
/// the list entry, the limits, and the JSON views both transports answer with. The REST routes
/// (account_person_routes.cpp) and the MCP tools (the three `*_account_person*` tools in
/// mcp_server.cpp) answer with these views. This header includes only human_root.hpp (pure
/// decision code) and nlohmann::json, so it pulls in no libpq or store header; the two functions
/// it declares (`is_valid_person_id`, `is_mappable_principal`) are defined in
/// account_person_store.cpp. Both transports also include the store's header
/// (account_person_store.hpp), which includes this one and fills these types.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "human_root.hpp"

namespace yuzu::server {

/// Longest person id, in bytes. Person ids are `[A-Za-z0-9._@+:-]`, 1 to this many bytes, and are
/// compared byte for byte: `Alice` and `alice` are two different persons (nothing folds case).
inline constexpr std::size_t kMaxPersonIdBytes = 128;

/// Whether `person_id` is a valid hand-set person id (see `kMaxPersonIdBytes`). A SCIM link's
/// person id (`scim:<scim_id>`) is valid by this rule, so a local account can be mapped to the
/// same person as a linked SSO identity.
[[nodiscard]] bool is_valid_person_id(std::string_view person_id) noexcept;

/// Whether `principal` may carry a hand-set person: exactly the A2 assignable principals
/// (rbac_assignable_principal.hpp: a strict local username, or an exact lower-case `oidc:` or
/// `saml:` id), so `engine:`, `ad:` and case variants are refused.
[[nodiscard]] bool is_mappable_principal(const std::string& principal);

enum class MappingWriteError : std::uint8_t {
    kInvalidPrincipal,
    kInvalidPerson,
    /// Every statement of the write succeeded but the pool did not report a commit: a COMMIT
    /// whose answer was lost, or one the pool declined to send because the transaction was no
    /// longer healthy. The outcome is UNKNOWN: a COMMIT whose answer was lost may have taken
    /// effect, and the store cannot tell that from a failure of the COMMIT itself (the declined
    /// case is certain, but is not told apart, so it reads as unknown too).
    kStoreUnavailable,
    /// A closed store, no connection, a BEGIN that failed, or a statement that failed or timed
    /// out BEFORE any COMMIT was sent: the transaction was rolled back and the outcome is
    /// CERTAIN, nothing was changed. (Same wire token as `kStoreUnavailable`.)
    kStoreUnavailableNoChange,
    kAuditFailed,      ///< the audit row could not be written: nothing changed
};

[[nodiscard]] constexpr std::string_view mapping_write_error_name(MappingWriteError e) noexcept {
    switch (e) {
    case MappingWriteError::kInvalidPrincipal:
        return "invalid_principal";
    case MappingWriteError::kInvalidPerson:
        return "invalid_person";
    case MappingWriteError::kStoreUnavailable:
    case MappingWriteError::kStoreUnavailableNoChange:
        return "store_unavailable";
    case MappingWriteError::kAuditFailed:
        return "audit_failed";
    }
    return "store_unavailable";
}

/// The detail of the `denied` or `failure` audit row of a refused write, the same on REST and MCP:
/// `refused: <token>`, and after `store_unavailable` an explicit `outcome_unknown=true` (the
/// change may have landed, see `MappingWriteError::kStoreUnavailable`) or `outcome_unknown=false`
/// (nothing was changed, see `kStoreUnavailableNoChange`), so a reader of the row never takes a
/// failure whose COMMIT was lost for "nothing changed", nor the reverse.
[[nodiscard]] inline std::string mapping_write_refusal_detail(MappingWriteError e) {
    std::string out = "refused: ";
    out += mapping_write_error_name(e);
    if (e == MappingWriteError::kStoreUnavailable)
        out += " outcome_unknown=true";
    else if (e == MappingWriteError::kStoreUnavailableNoChange)
        out += " outcome_unknown=false";
    return out;
}

struct MappingWriteOutcome {
    bool changed{false};
    std::string previous_person; ///< the hand-set person before the call ("" when none)
    std::string person;          ///< the hand-set person after the call ("" when none)
    /// The hand-set high-water after the call (unchanged when `changed` is false).
    std::int64_t manual_version{0};
    /// The principal's root after the call, read in the same transaction (a live link still wins
    /// over the hand-set row, so this can differ from `person`).
    HumanRoot root;
};

/// One row of the list read.
struct AccountPersonEntry {
    HumanRoot root;               ///< the effective root (a live link wins)
    std::string hand_set_person;  ///< the hand-set person, "" when none
    std::string hand_set_by;      ///< who last set or cleared it, "" when never
    /// A hand-set row exists AND a live SCIM link exists AND the two persons differ: the link is
    /// the displayed person, and the hand-set person still counts in the same-human comparison.
    [[nodiscard]] bool shadowed() const noexcept {
        return !hand_set_person.empty() && !root.link_person_id.empty() &&
               hand_set_person != root.link_person_id;
    }
};

struct AccountPersonList {
    std::vector<AccountPersonEntry> entries;
    bool truncated{false}; ///< more principals exist past `limit`
};

inline constexpr std::size_t kAccountPersonListDefaultLimit = 500;
inline constexpr std::size_t kAccountPersonListMaxLimit = 1000;

/// The JSON view of one root, the same on REST and MCP. `person_id` is null unless `kind` is
/// `person`; `changed_at_ms` is the database clock of `version` (0 when never versioned).
[[nodiscard]] inline nlohmann::json account_person_root_json(const HumanRoot& r) {
    nlohmann::json j;
    j["principal"] = r.principal;
    j["kind"] = std::string(human_root_kind_name(r.kind));
    j["source"] = std::string(person_source_name(r.source));
    j["person_id"] = r.kind == HumanRootKind::kPerson ? nlohmann::json(r.person_id)
                                                        : nlohmann::json(nullptr);
    j["version"] = r.version;
    j["changed_at_ms"] = r.changed_at_ms;
    return j;
}

/// The JSON view of the list read.
[[nodiscard]] inline nlohmann::json account_person_list_json(const AccountPersonList& list) {
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& e : list.entries) {
        auto j = account_person_root_json(e.root);
        j["hand_set_person"] =
            e.hand_set_person.empty() ? nlohmann::json(nullptr) : nlohmann::json(e.hand_set_person);
        j["hand_set_by"] =
            e.hand_set_by.empty() ? nlohmann::json(nullptr) : nlohmann::json(e.hand_set_by);
        j["shadowed"] = e.shadowed();
        rows.push_back(std::move(j));
    }
    return nlohmann::json{{"accounts", std::move(rows)},
                          {"count", list.entries.size()},
                          {"truncated", list.truncated}};
}

/// The JSON view of a set or clear. `changed` false means the call changed nothing (the same
/// person again, or a clear of a principal with no hand-set person): no version, no audit row.
[[nodiscard]] inline nlohmann::json account_person_write_json(const MappingWriteOutcome& o) {
    nlohmann::json j;
    j["changed"] = o.changed;
    j["previous_hand_set_person"] =
        o.previous_person.empty() ? nlohmann::json(nullptr) : nlohmann::json(o.previous_person);
    j["hand_set_person"] = o.person.empty() ? nlohmann::json(nullptr) : nlohmann::json(o.person);
    j["manual_version"] = o.manual_version;
    j["root"] = account_person_root_json(o.root);
    return j;
}

} // namespace yuzu::server
