#include "outbound_pack_admin.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

#include "outbound_pack.hpp"
#include "outbound_registry.hpp"

namespace yuzu::server::outbound {
namespace {

using json = nlohmann::json;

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
    if (audience == PackAudience::Rest) {
        out["source_ref"] = s.source_ref;
        out["recorded_by"] = s.recorded_by;
    }
    return out;
}

template <typename> inline constexpr bool kNoCaseForThisPart = false;

/// "/" before each segment: a constant as it is, a variable as {name}, the request's wire key as
/// {$wire_key}, a started job's reference as {$job_ref}. A path segment holds no key filter, so
/// that alternative adds nothing. A new kind of template part does not compile here until it is
/// given a case.
std::string path_of(const RequestDefinition& def) {
    std::string out;
    for (const auto& part : def.path_segments) {
        out += '/';
        std::visit(
            [&out]([[maybe_unused]] const auto& alternative) {
                using Part = std::decay_t<decltype(alternative)>;
                if constexpr (std::is_same_v<Part, Constant>)
                    out += alternative.text;
                else if constexpr (std::is_same_v<Part, VariableRef>)
                    out += "{" + alternative.name + "}";
                else if constexpr (std::is_same_v<Part, WireKeyRef>)
                    out += "{$wire_key}";
                else if constexpr (std::is_same_v<Part, JobRef>)
                    out += "{$job_ref}";
                else if constexpr (std::is_same_v<Part, KeyFilter>) {
                    // Not a path segment's kind: nothing to show.
                } else
                    static_assert(kNoCaseForThisPart<Part>, "path_of: a template part has no case");
            },
            part);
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
        std::string code{pack_fault_name(pack.error().code)};
        if (pack.error().json)
            code += ":" + std::string{json_fault_name(*pack.error().json)};
        if (pack.error().definition)
            code += ":" + std::string{definition_fault_name(*pack.error().definition)};
        out["fault"] = {{"code", code}, {"where", pack.error().where}};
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

} // namespace yuzu::server::outbound
