#include "outbound_request.hpp"

#include <limits>
#include <string>

namespace yuzu::server::outbound {

std::optional<Sha256Digest> digest_fields(const std::vector<std::string_view>& fields) {
    std::string buffer;
    for (const auto field : fields) {
        if (field.size() > std::numeric_limits<std::uint32_t>::max())
            return std::nullopt;
        const auto length = static_cast<std::uint32_t>(field.size());
        for (const int shift : {24, 16, 8, 0})
            buffer.push_back(static_cast<char>(static_cast<std::uint8_t>(length >> shift)));
        buffer.append(field);
    }
    return sha256_bytes(buffer);
}

std::optional<Sha256Digest> namespace_key(std::string_view submitter, std::int64_t connection_id,
                                          std::string_view definition_id) {
    const std::string connection = std::to_string(connection_id);
    return digest_fields({submitter, connection, definition_id});
}

std::optional<Sha256Digest>
payload_digest(std::string_view pack, std::uint32_t pack_version, const Sha256Digest& pack_digest,
               std::string_view definition_id, std::int64_t connection_id,
               std::uint32_t registry_version, std::string_view canonical_variables,
               std::optional<std::string_view> ordering_key) {
    const std::string version = std::to_string(pack_version);
    const std::string connection = std::to_string(connection_id);
    const std::string registry = std::to_string(registry_version);
    const std::string_view pack_digest_bytes{reinterpret_cast<const char*>(pack_digest.data()),
                                             pack_digest.size()};
    std::vector<std::string_view> fields{pack,       version,  pack_digest_bytes,  definition_id,
                                         connection, registry, canonical_variables};
    if (ordering_key) {
        fields.emplace_back("ordering_key");
        fields.emplace_back(*ordering_key);
    }
    return digest_fields(fields);
}

std::optional<std::string> derive_wire_key(std::string_view request_id, std::int32_t generation) {
    const std::string gen = std::to_string(generation);
    const auto digest = digest_fields({"yuzu-outbound-wire-key-v1", request_id, gen});
    if (!digest)
        return std::nullopt;
    return to_hex(*digest).substr(0, 32);
}

std::string to_hex(const Sha256Digest& digest) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (const auto b : digest) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0xF]);
    }
    return out;
}

} // namespace yuzu::server::outbound
