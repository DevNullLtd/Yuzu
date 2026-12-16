// Stub for the red run.
#include "outbound_connection.hpp"

namespace yuzu::server::outbound {

std::string Connection::host_port() const { return {}; }
DestinationPolicy Connection::destination_policy() const { return DestinationPolicy::public_only(); }
bool Connection::allows(std::string_view, std::string_view) const { return false; }
std::optional<ConnectionError> validate_connection(const ConnectionSpec&,
                                                   const DefinitionCatalogue&) {
    return std::nullopt;
}
std::optional<ConnectionError> validate_credential(AuthScheme,
                                                   const std::optional<CredentialInput>&) {
    return std::nullopt;
}

} // namespace yuzu::server::outbound
