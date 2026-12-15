/// @file outbound_pack.cpp
/// Declarations-only stub for the red build (PR 1.2). See outbound_pack.hpp.

#include "outbound_pack.hpp"

namespace yuzu::server::outbound {

std::expected<Pack, PackFault> parse_pack(std::string_view) {
    return std::unexpected(PackFault{PackFaultCode::Internal, "", ""});
}

std::expected<std::vector<Pack>, PackLoadFault>
load_packs(std::span<const std::pair<std::string, std::string>>) {
    return std::unexpected(PackLoadFault{"", PackFault{PackFaultCode::Internal, "", ""}});
}

} // namespace yuzu::server::outbound
