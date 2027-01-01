#include "outbound_pack_admin.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include "outbound_pack.hpp"
#include "outbound_registry.hpp"
#include "sha256_hex.hpp"
#include "web_utils.hpp" // audit_token

namespace yuzu::server::outbound {
namespace {

using json = nlohmann::json;

// The refusal texts below state these numbers in words.
static_assert(kMaxImportBytes == 256U * 1024U);
static_assert(kMaxOriginBytes == 200);
static_assert(kMaxImportedPacks == 200);

json text_of(std::string_view v) {
    return std::string{v};
}

/// The class a definition declares, as the store writes it: empty for none.
std::string_view class_of(const RequestDefinition& def) {
    return def.guarantee ? name(guarantee_class(*def.guarantee)) : std::string_view{};
}

json summary_json(const StoredPackSummary& s, PackAudience audience) {
    json out{{"id", s.id},
             {"source", s.source},
             {"name", s.name},
             {"version", s.version},
             {"pack_format", s.pack_format},
             {"registry_version", s.registry_version},
             {"digest", s.digest},
             {"size_bytes", s.size_bytes},
             {"definition_count", s.definition_count},
             {"recorded_build", s.recorded_build},
             {"recorded_at", s.recorded_at}};
    out["source_note"] = s.source == "imported" ? "imported, not checked by Yuzu"
                                                : "shipped with this server's packs";
    if (audience == PackAudience::Rest) {
        out["source_ref"] = s.source_ref;
        out["recorded_by"] = s.recorded_by;
    }
    return out;
}

/// "/" before each segment: a constant as it is, a variable as {name}, the request's wire key as
/// {$wire_key}.
std::string path_of(const RequestDefinition& def) {
    std::string out;
    for (const auto& part : def.path_segments) {
        out += '/';
        if (const auto* constant = std::get_if<Constant>(&part))
            out += constant->text;
        else if (const auto* variable = std::get_if<VariableRef>(&part))
            out += "{" + variable->name + "}";
        else if (std::holds_alternative<WireKeyRef>(part))
            out += "{$wire_key}";
    }
    return out;
}

json definition_json(const RequestDefinition& def, PackAudience audience) {
    json variables = json::array();
    for (const auto& v : def.variables)
        variables.push_back(json{{"name", v.name},
                                 {"type", text_of(name(v.type))},
                                 {"data_class", text_of(name(v.data_class))}});
    json out{{"id", def.id},
             {"effect", text_of(name(def.effect))},
             {"guarantee_class", text_of(class_of(def))},
             {"method", text_of(name(def.method))},
             {"variables", std::move(variables)}};
    if (audience == PackAudience::Rest)
        out["path"] = path_of(def);
    return out;
}

/// Answers Damaged for stored version `id` and logs which part differs: a fixed word, never a
/// value of the stored row or the pack.
std::unexpected<PackReadError> damaged(std::int64_t id, std::string_view part) {
    spdlog::error("Outbound packs: pack {}: damaged, the {} differs from the stored record", id,
                  part);
    return std::unexpected(PackReadError::Damaged);
}

/// "code", then ":json" and ":definition" when the fault has them, as a stored version's `fault`
/// and an import's refusal show it.
std::string pack_fault_code(const std::expected<Pack, PackFault>& pack) {
    std::string code{pack_fault_name(pack.error().code)};
    if (pack.error().json)
        code += ":" + std::string{json_fault_name(*pack.error().json)};
    if (pack.error().definition)
        code += ":" + std::string{definition_fault_name(*pack.error().definition)};
    return code;
}

bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/// The caller's digest in lower case, or nothing when it is not 64 hex digits.
std::optional<std::string> digest_text(std::string_view text) {
    if (text.size() != 64 || !std::ranges::all_of(text, is_hex_digit))
        return std::nullopt;
    std::string out{text};
    std::ranges::transform(out, out.begin(), [](char c) {
        return static_cast<char>(c >= 'A' && c <= 'F' ? c - 'A' + 'a' : c);
    });
    return out;
}

bool is_origin_text(std::string_view text) {
    return !text.empty() && text.size() <= kMaxOriginBytes &&
           std::ranges::all_of(text, [](char c) { return c >= 0x20 && c <= 0x7E; });
}

std::string digest_hex_of(const Sha256Digest& digest) {
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    for (const auto byte : digest) {
        out += kHex[byte >> 4];
        out += kHex[byte & 0x0F];
    }
    return out;
}

/// The fields of an audit text shared by the attempt and the success.
std::string pack_fields(std::string_view name, std::int64_t version, std::string_view digest,
                        std::int64_t size, std::int64_t registry_version, std::int64_t definitions,
                        std::string_view origin) {
    return "name=" + audit_token(name) + " version=" + std::to_string(version) +
           " digest=" + audit_token(digest) + " size=" + std::to_string(size) +
           " registry_version=" + std::to_string(registry_version) +
           " definitions=" + std::to_string(definitions) + " origin=" + audit_token(origin);
}

std::unexpected<PackImportFault> refused(PackImportError code) {
    return std::unexpected(PackImportFault{code});
}

} // namespace

std::string_view pack_read_error_name(PackReadError error) noexcept {
    constexpr std::array<std::string_view, 3> kNames{"not_found", "damaged", "store_unavailable"};
    const auto at = static_cast<std::size_t>(error);
    return at < kNames.size() ? kNames[at] : "unknown";
}

PackReadRefusal pack_read_refusal_of(PackReadError error) noexcept {
    switch (error) {
    case PackReadError::NotFound:
        return {404, "no stored pack has this id", true, false};
    case PackReadError::Damaged:
        return {500, "the stored pack does not match its record", false, false};
    case PackReadError::StoreUnavailable:
        break;
    }
    return {503, "the pack store is not available", false, true};
}

json pack_list_view(const StoredPackList& list, PackAudience audience) {
    json packs = json::array();
    for (const auto& pack : list.packs)
        packs.push_back(summary_json(pack, audience));
    json out{{"packs", std::move(packs)},
             {"total", list.total},
             {"truncated", list.total > static_cast<std::int64_t>(list.packs.size())}};
    if (audience == PackAudience::Mcp)
        out["omitted_fields"] = json::array({"recorded_by", "source_ref"});
    return out;
}

std::expected<json, PackReadError> pack_view(const StoredPack& stored, PackAudience audience) {
    json out = summary_json(stored.summary, audience);
    json definitions = json::array();
    const auto pack = parse_pack(stored.content);
    const auto id = stored.summary.id;
    if (!pack && pack.error().code == PackFaultCode::Internal) {
        // A fault of this server while parsing, not a property of the bytes: a later read can
        // succeed.
        spdlog::error("Outbound packs: pack {}: the stored bytes could not be checked, a fault of "
                      "this server",
                      id);
        return std::unexpected(PackReadError::StoreUnavailable);
    }
    if (pack) {
        if (pack->name() != stored.summary.name)
            return damaged(id, "name");
        if (pack->version() != stored.summary.version)
            return damaged(id, "version");
        // The parser accepts one pack format, so a pack that parsed has kPackFormatVersion. A
        // parser that accepts more than one format must compare with the parsed pack's own.
        if (stored.summary.pack_format != static_cast<std::int64_t>(kPackFormatVersion))
            return damaged(id, "pack format");
        if (pack->registry_version() != stored.summary.registry_version)
            return damaged(id, "registry version");
        const auto parsed = pack->definitions();
        if (!std::ranges::equal(parsed, stored.definitions,
                                [](const RequestDefinition& def, const StoredDefinitionRow& row) {
                                    return def.id == row.id && name(def.effect) == row.effect &&
                                           class_of(def) == row.guarantee_class;
                                }))
            return damaged(id, "definition rows");
        for (const auto& def : parsed)
            definitions.push_back(definition_json(def, audience));
        out["fault"] = nullptr;
    } else {
        out["fault"] = {{"code", pack_fault_code(pack)}, {"where", pack.error().where}};
        for (const auto& row : stored.definitions) {
            json one{{"id", row.id},
                     {"effect", row.effect},
                     {"guarantee_class", row.guarantee_class},
                     {"method", nullptr},
                     {"variables", nullptr}};
            if (audience == PackAudience::Rest)
                one["path"] = nullptr;
            definitions.push_back(std::move(one));
        }
    }
    out["readable"] = pack.has_value();
    out["definitions"] = std::move(definitions);
    if (audience == PackAudience::Mcp)
        out["omitted_fields"] = json::array({"definitions.path", "recorded_by", "source_ref"});
    return out;
}

std::string_view pack_import_error_name(PackImportError error) noexcept {
    switch (error) {
    case PackImportError::TooLarge:
        return "too_large";
    case PackImportError::UnsupportedMediaType:
        return "unsupported_media_type";
    case PackImportError::BadDigestParameter:
        return "invalid_sha256";
    case PackImportError::BadOrigin:
        return "invalid_origin";
    case PackImportError::DigestMismatch:
        return "digest_mismatch";
    case PackImportError::InvalidPack:
        return "invalid_pack";
    case PackImportError::NameReserved:
        return "name_reserved";
    case PackImportError::VersionExists:
        return "version_exists";
    case PackImportError::PackLimit:
        return "pack_limit";
    case PackImportError::CheckFailed:
        return "check_failed";
    case PackImportError::Damaged:
        return pack_read_error_name(PackReadError::Damaged);
    case PackImportError::StoreUnavailable:
        return pack_read_error_name(PackReadError::StoreUnavailable);
    case PackImportError::OutcomeUnknown:
        return "outcome_unknown";
    }
    return "unknown";
}

PackImportRefusal pack_import_refusal_of(PackImportError error) noexcept {
    switch (error) {
    case PackImportError::TooLarge:
        return {413, "the pack file is over the size limit",
                "send a file of at most 256 KiB that holds at most 20,000 JSON values", true,
                false};
    case PackImportError::UnsupportedMediaType:
        return {415, "the body must be the pack file itself",
                "send the file bytes as application/octet-stream or application/json", true, false};
    case PackImportError::BadDigestParameter:
        return {400, "the sha256 parameter must be given once, as 64 hex digits",
                "add sha256=<the SHA-256 of the file, in hex> to the query", true, false};
    case PackImportError::BadOrigin:
        return {400,
                "the origin parameter must be given once, as 1 to 200 printable ASCII "
                "characters",
                "add origin=<where the file came from> to the query", true, false};
    case PackImportError::DigestMismatch:
        return {400, "the SHA-256 of the body is not the sha256 given",
                "send the file with the SHA-256 of its exact bytes", true, false};
    case PackImportError::InvalidPack:
        return {400, "the pack parser refused the file",
                "correct the file as the message says, then import it again", true, false};
    case PackImportError::NameReserved:
        return {400, "an imported pack's name must start with custom_",
                "rename the pack so that its name starts with custom_", true, false};
    case PackImportError::VersionExists:
        return {409, "a different file with this pack name and version is already stored",
                "raise the pack's version", true, false};
    case PackImportError::PackLimit:
        return {409, "the limit of 200 imported pack versions is reached",
                "nothing in this server removes an imported version or raises the limit", true,
                false};
    case PackImportError::CheckFailed:
        return {
            503,
            "the file could not be checked, a fault of this server; this request stored nothing",
            kSendSameFileAgain, false, true};
    case PackImportError::Damaged:
        return {500, "the stored pack does not match what was imported", {}, false, false};
    case PackImportError::StoreUnavailable:
        return {503, "the pack store is not available; this request stored nothing",
                kSendSameFileAgain, false, true};
    case PackImportError::OutcomeUnknown:
        break;
    }
    return {503, "the outcome is unknown: the file may or may not be stored",
            "send the same file again; it answers whether it was stored", false, true};
}

std::expected<CheckedPackImport, PackImportFault>
check_pack_import(std::string_view body, std::span<const std::string> sha256,
                  std::span<const std::string> origin) {
    if (body.size() > kMaxImportBytes)
        return refused(PackImportError::TooLarge);
    const auto stated = sha256.size() == 1 ? digest_text(sha256.front()) : std::nullopt;
    if (!stated)
        return refused(PackImportError::BadDigestParameter);
    if (origin.size() != 1 || !is_origin_text(origin.front()))
        return refused(PackImportError::BadOrigin);
    const auto actual = sha256_hex(body);
    if (!actual) {
        spdlog::error("Outbound packs: import: the SHA-256 of the body could not be worked out");
        return refused(PackImportError::CheckFailed);
    }
    if (*actual != *stated)
        return std::unexpected(
            PackImportFault{PackImportError::DigestMismatch, *stated, *actual, {}, {}, {}});
    auto pack = parse_pack(body);
    if (!pack) {
        if (pack.error().code == PackFaultCode::Internal) {
            spdlog::error("Outbound packs: import: the file could not be checked, a fault of this "
                          "server");
            return refused(PackImportError::CheckFailed);
        }
        return std::unexpected(PackImportFault{
            PackImportError::InvalidPack, {}, {}, {}, pack_fault_code(pack), pack.error().where});
    }
    if (!pack->name().starts_with(kImportedNamePrefix))
        return refused(PackImportError::NameReserved);
    return CheckedPackImport{std::move(*pack), body, origin.front()};
}

json pack_import_view(const PackImportResult& result) {
    json out = summary_json(result.summary, PackAudience::Rest);
    out["already_stored"] = result.already_stored;
    return out;
}

std::string pack_import_attempt_detail(const CheckedPackImport& checked) {
    return pack_fields(
        checked.pack.name(), checked.pack.version(), digest_hex_of(checked.pack.digest()),
        static_cast<std::int64_t>(checked.bytes.size()), checked.pack.registry_version(),
        static_cast<std::int64_t>(checked.pack.definitions().size()), checked.origin);
}

std::string pack_import_success_detail(const PackImportResult& result) {
    const auto& s = result.summary;
    return pack_fields(s.name, s.version, s.digest, s.size_bytes, s.registry_version,
                       s.definition_count, s.source_ref) +
           (result.already_stored ? " already_stored=true" : " already_stored=false");
}

std::string pack_import_refusal_detail(const PackImportFault& fault) {
    std::string out = "reason=" + std::string{pack_import_error_name(fault.code)};
    switch (fault.code) {
    case PackImportError::DigestMismatch:
        out += " stated=" + audit_token(fault.stated_digest) +
               " actual=" + audit_token(fault.actual_digest);
        break;
    case PackImportError::VersionExists:
        out += " stored_digest=" + audit_token(fault.stored_digest);
        break;
    case PackImportError::InvalidPack:
        out +=
            " pack_fault=" + audit_token(fault.pack_fault) + " where=" + audit_token(fault.where);
        break;
    case PackImportError::OutcomeUnknown:
        out += " outcome=unknown";
        break;
    case PackImportError::CheckFailed:
    case PackImportError::StoreUnavailable:
        out += " outcome=nothing_stored";
        break;
    default:
        break;
    }
    return out;
}

} // namespace yuzu::server::outbound
