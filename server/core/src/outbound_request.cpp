#include "outbound_request.hpp"

namespace yuzu::server::outbound {

std::optional<Sha256Digest> digest_fields(const std::vector<std::string_view>&) {
    return std::nullopt;
}
std::optional<Sha256Digest> namespace_key(std::string_view, std::int64_t, std::string_view) {
    return std::nullopt;
}
std::optional<Sha256Digest> payload_digest(std::string_view, std::uint32_t, const Sha256Digest&,
                                           std::string_view, std::int64_t, std::uint32_t,
                                           std::string_view) {
    return std::nullopt;
}
std::string to_hex(const Sha256Digest&) {
    return {};
}

} // namespace yuzu::server::outbound
