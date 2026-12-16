#include "outbound_connection_admin.hpp"

// Declarations only for now: every function answers a value the tests reject.

namespace yuzu::server::outbound {

std::expected<ConnectionRequest, BodyFault> parse_connection_body(std::string_view, BodyMode) {
    return std::unexpected(BodyFault{""});
}
Refusal refusal_of(ConnectionError) noexcept {
    return {0, "", "", false, false};
}
HostVerdict judge_host(const ConnectionSpec&, net::LookupFn,
                       const std::shared_ptr<net::ResolverPool>&) {
    return HostVerdict::Unresolved;
}
nlohmann::json connection_view(const Connection&, const DefinitionCatalogue&) {
    return nlohmann::json::object();
}
nlohmann::json connection_projection(const Connection&) {
    return nlohmann::json::object();
}
std::string connection_audit_detail(std::string_view, const ConnectionSpec&, CredentialChange,
                                    const ConnectionSpec*) {
    return {};
}
std::string refusal_audit_detail(std::string_view, std::string_view, std::string_view) {
    return {};
}

} // namespace yuzu::server::outbound
