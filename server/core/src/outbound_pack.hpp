#pragma once

/// @file outbound_pack.hpp
/// Outbound request packs, format v1 (PR 1.2). A pack is one JSON document that holds request
/// definitions (outbound_request_definition.hpp) and, for a class that needs one, an evidence
/// note. This file reads it: parse_strict (outbound_strict_json.hpp) parses the bytes, the parser
/// maps the tree onto the model and refuses every key it does not know, and validate_definitions
/// judges the definitions. A pack with any fault is refused whole; there is no partial load.
/// load_packs does this for every shipped pack. Pure: no I/O, no store, no transport, no secret
/// type, no logging. The format is described in docs/outbound-pack-format.md.
///
/// A pack may also declare, at its root, which response headers carry a budget (`throttle`); the
/// parser checks the declaration's shape and names, and read_budget applies it.
///
/// A fault says where it was found with a place built from key and member names of this code and
/// array indexes; it never holds a value or an unknown key from the pack. It carries the
/// definition's id only when that is a valid identifier.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "outbound_registry.hpp"
#include "outbound_request_definition.hpp"
#include "outbound_retry_after.hpp"
#include "outbound_sha256.hpp"
#include "outbound_strict_json.hpp"

namespace yuzu::server::outbound {

/// The one pack_format this server reads.
inline constexpr std::uint32_t kPackFormatVersion = 1;

/// Why a pack was refused. `kCount` is the number of codes, not a code.
enum class PackFaultCode : std::uint8_t {
    Json,                  ///< parse_strict refused the bytes (see PackFault::json)
    WrongType,             ///< a value has the wrong JSON type
    MissingKey,            ///< a required key is absent
    UnknownKey,            ///< a key that is not listed for its object
    UnknownName,           ///< an enumerator spelling the registry does not have
    PackFormatVersion,     ///< pack_format is not kPackFormatVersion
    RegistryVersionTooNew, ///< the pack needs a newer server
    RegistryVersionTooOld, ///< below kMinOutboundRegistryVersion: the pack must be revised
    BadName,               ///< pack name is not an identifier
    BadNumber,             ///< an integer outside the field's range
    BadPointer,            ///< parse_pack_pointer refused the text
    BadPart,               ///< a template part that is not a string or a one-key placeholder
    NoDefinitions,         ///< the definitions array is empty
    Definition,            ///< validate_definitions refused (see PackFault::definition)
    EvidenceMissing,       ///< a class that needs an evidence note has none
    EvidenceInvalid,       ///< a note field is empty, too long or has control bytes
    EvidenceUnused,        ///< a note for a class no definition claims
    Throttle,          ///< a throttle declaration the format does not allow (see Pack::throttle)
    DuplicatePackName, ///< load_packs only
    Internal,          ///< an exception; never treated as valid
    kCount,
};

/// Stable snake_case name of a fault code, for logs. "unknown" for kCount and beyond.
[[nodiscard]] constexpr std::string_view pack_fault_name(PackFaultCode code) noexcept {
    switch (code) {
    case PackFaultCode::Json:
        return "json";
    case PackFaultCode::WrongType:
        return "wrong_type";
    case PackFaultCode::MissingKey:
        return "missing_key";
    case PackFaultCode::UnknownKey:
        return "unknown_key";
    case PackFaultCode::UnknownName:
        return "unknown_name";
    case PackFaultCode::PackFormatVersion:
        return "pack_format_version";
    case PackFaultCode::RegistryVersionTooNew:
        return "registry_version_too_new";
    case PackFaultCode::RegistryVersionTooOld:
        return "registry_version_too_old";
    case PackFaultCode::BadName:
        return "bad_name";
    case PackFaultCode::BadNumber:
        return "bad_number";
    case PackFaultCode::BadPointer:
        return "bad_pointer";
    case PackFaultCode::BadPart:
        return "bad_part";
    case PackFaultCode::NoDefinitions:
        return "no_definitions";
    case PackFaultCode::Definition:
        return "definition";
    case PackFaultCode::EvidenceMissing:
        return "evidence_missing";
    case PackFaultCode::EvidenceInvalid:
        return "evidence_invalid";
    case PackFaultCode::EvidenceUnused:
        return "evidence_unused";
    case PackFaultCode::Throttle:
        return "throttle";
    case PackFaultCode::DuplicatePackName:
        return "duplicate_pack_name";
    case PackFaultCode::Internal:
        return "internal";
    case PackFaultCode::kCount:
        break;
    }
    return "unknown";
}

struct PackFault {
    PackFaultCode code;
    std::string where;         ///< a place ("definitions[2].rules[0].pointer"), never a pack value
    std::string definition_id; ///< only when it is a valid identifier
    std::optional<JsonFault> json = std::nullopt;
    std::optional<DefinitionFaultCode> definition = std::nullopt;
};

/// What a pack says its evidence is for a guarantee class. The parser checks presence and shape
/// only; whether it is true is a review matter.
struct EvidenceNote {
    EvidenceSource source;
    std::string reference;
    std::string note;
};

/// One parsed and validated pack. Only parse_pack can make one.
class Pack {
public:
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] std::uint32_t version() const noexcept { return version_; }
    /// The registry version the pack states: kMinOutboundRegistryVersion to
    /// kOutboundRegistryVersion.
    [[nodiscard]] std::uint32_t registry_version() const noexcept { return registry_version_; }
    /// The definitions, in pack order. The span borrows from this object.
    [[nodiscard]] std::span<const RequestDefinition> definitions() const noexcept {
        return definitions_;
    }
    /// The note for class ReceiverDedup: present when a definition claims that class. Classes None
    /// and ProbeReconcile need none.
    [[nodiscard]] const std::optional<EvidenceNote>& receiver_dedup_evidence() const noexcept {
        return receiver_dedup_evidence_;
    }
    /// The response headers the pack declares as carrying a budget, or none. The reader that acts
    /// on them is read_budget (outbound_retry_after.hpp).
    [[nodiscard]] const std::optional<BudgetHeaders>& throttle() const noexcept {
        return throttle_;
    }
    /// SHA-256 of the pack document's bytes exactly as parse_pack was given them. A request binds
    /// to it, so a pack edited without a version bump is not mistaken for the one a request was
    /// made against.
    [[nodiscard]] const Sha256Digest& digest() const noexcept { return digest_; }

private:
    Pack() = default;
    friend std::expected<Pack, PackFault> parse_pack(std::string_view bytes);

    std::string name_;
    std::uint32_t version_ = 0;
    std::uint32_t registry_version_ = 0;
    std::vector<RequestDefinition> definitions_;
    std::optional<EvidenceNote> receiver_dedup_evidence_;
    std::optional<BudgetHeaders> throttle_;
    Sha256Digest digest_{};
};

/// One pack document to a Pack, or the first fault. A std::exception raised while doing so (an
/// allocation failure among them) is returned as `Internal`.
[[nodiscard]] std::expected<Pack, PackFault> parse_pack(std::string_view bytes);

/// The loaded packs, kept for lookup by pack name and definition id. Built from Pack objects,
/// which only parse_pack makes, so every definition it returns was validated.
class DefinitionCatalogue {
public:
    explicit DefinitionCatalogue(std::vector<Pack> packs) noexcept : packs_(std::move(packs)) {}

    /// The definition `id` of the pack named `pack`, or nullptr. It borrows from this object.
    [[nodiscard]] const RequestDefinition* find(std::string_view pack,
                                                std::string_view id) const noexcept;
    /// The pack named `name`, or nullptr. It borrows from this object.
    [[nodiscard]] const Pack* find_pack(std::string_view name) const noexcept;

private:
    std::vector<Pack> packs_;
};

struct PackLoadFault {
    std::string file; ///< the content file name
    PackFault fault;
};

/// Every pack, or the first fault. `embedded` is (file name, bytes), name-sorted
/// (kBundledOutboundPacks in bundled_content.hpp). Packs are parsed in order; a pack whose name an
/// earlier one already has is refused (`DuplicatePackName`, naming the later file).
[[nodiscard]] std::expected<std::vector<Pack>, PackLoadFault>
load_packs(std::span<const std::pair<std::string, std::string>> embedded);

} // namespace yuzu::server::outbound
