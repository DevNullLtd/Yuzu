#include "outbound_connection.hpp"

#include <algorithm>
#include <set>
#include <variant>

#include "outbound_encoders.hpp"
#include "outbound_pack.hpp"
#include "outbound_request_definition.hpp"

namespace yuzu::server::outbound {
namespace {

using Error = ConnectionError;

/// Labels of `a-z 0-9 - _`, none empty (so no leading, trailing or double dot).
bool is_dns_name(std::string_view host) noexcept {
    std::size_t label = 0;
    for (const char c : host) {
        if (c == '.') {
            if (label == 0)
                return false;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            ++label;
        } else {
            return false;
        }
    }
    return label != 0;
}

/// A literal is judged under the connection's address tier. A spelling the OS resolver reads as an
/// address but the classifier does not is refused too: nothing here can judge what it names. No
/// name is looked up.
std::optional<Error> check_host(const std::string& host) {
    if (host.empty() || host.size() > kMaxHostBytes ||
        std::ranges::any_of(host, [](char c) { return c >= 'A' && c <= 'Z'; }))
        return Error::BadHost;
    if (const auto judged =
            ::yuzu::server::detail::judge_address(DestinationPolicy::public_only(), host))
        return judged->allowed ? std::nullopt : std::optional{Error::DestinationRefused};
    if (host.find(':') != std::string::npos)
        return Error::BadHost; // not an IPv6 literal: a port, a zone id or brackets
    if (::yuzu::server::detail::resolver_reads_as_numeric_host(host))
        return Error::DestinationRefused;
    return is_dns_name(host) ? std::nullopt : std::optional{Error::BadHost};
}

/// Is `name` a header an allowed definition sends: one of its headers or its key carrier header?
bool definition_sends_header(const RequestDefinition& def, std::string_view name) noexcept {
    for (const auto& h : def.headers) {
        if (detail::ascii_iequals(h.name, name))
            return true;
    }
    if (def.guarantee) {
        if (const auto* dedup = std::get_if<ReceiverDedupDecl>(&*def.guarantee))
            return dedup->carrier == KeyCarrier::Header &&
                   detail::ascii_iequals(dedup->header, name);
    }
    return false;
}

/// The length of the header value the credential injector builds
/// (outbound_credential_injection.hpp) for a user and a secret of these sizes.
std::size_t header_value_bytes(AuthScheme scheme, std::size_t user, std::size_t secret) noexcept {
    switch (scheme) {
    case AuthScheme::Basic: // "Basic " and the base64 of user ':' secret
        return 6 + (user + 1 + secret + 2) / 3 * 4;
    case AuthScheme::BearerStatic: // "Bearer " and the secret
        return 7 + secret;
    case AuthScheme::None:
    case AuthScheme::ApiKeyHeader:
    case AuthScheme::kCount:
        break;
    }
    return secret;
}

} // namespace

std::string Connection::host_port() const {
    const bool v6 = spec.host.find(':') != std::string::npos;
    return (v6 ? "[" + spec.host + "]" : spec.host) + ":" + std::to_string(spec.port);
}

DestinationPolicy Connection::destination_policy() const {
    return DestinationPolicy::public_only();
}

bool Connection::allows(std::string_view pack, std::string_view id) const {
    return std::ranges::any_of(
        spec.allowed, [&](const DefinitionRef& ref) { return ref.pack == pack && ref.id == id; });
}

std::optional<ConnectionError> validate_connection(const ConnectionSpec& spec,
                                                   const DefinitionCatalogue& catalogue) {
    if (!is_identifier(spec.slug))
        return Error::BadSlug;
    if (auto fault = check_host(spec.host))
        return fault;
    if (spec.port == 0)
        return Error::BadPort;
    if (spec.path_prefix.size() > kMaxPathPrefixBytes ||
        !join_and_canonicalise(spec.path_prefix, {}))
        return Error::BadPathPrefix;
    const bool keyed = spec.auth == AuthScheme::ApiKeyHeader;
    if (spec.auth >= AuthScheme::kCount ||
        (keyed ? !connection_header_allowed(spec.api_key_header) : !spec.api_key_header.empty()))
        return Error::BadAuthHeader;
    if (!spec.quota_group.empty() && !is_identifier(spec.quota_group))
        return Error::BadQuotaGroup;
    if (spec.allowed.size() > kMaxAllowedDefinitions)
        return Error::TooManyDefinitions;
    std::set<DefinitionRef> seen;
    for (const auto& ref : spec.allowed) {
        if (!seen.insert(ref).second)
            return Error::DuplicateDefinition;
        const auto* def = catalogue.find(ref.pack, ref.id);
        if (def == nullptr)
            return Error::UnknownDefinition;
        if (keyed && definition_sends_header(*def, spec.api_key_header))
            return Error::AuthHeaderClash;
    }
    return std::nullopt;
}

std::optional<ConnectionError>
validate_credential(AuthScheme scheme, const std::optional<CredentialInput>& credential) {
    if (scheme == AuthScheme::None)
        return credential ? std::optional{Error::CredentialNotWanted} : std::nullopt;
    if (scheme >= AuthScheme::kCount)
        return Error::BadCredential;
    if (!credential)
        return Error::CredentialRequired;
    const auto user = credential->user;
    const auto secret = credential->secret;
    if (secret.empty() || secret.size() > kMaxCredentialSecretBytes ||
        user.size() > kMaxCredentialUserBytes ||
        header_value_bytes(scheme, user.size(), secret.size()) > kMaxHeaderValueBytes)
        return Error::BadCredential;
    if (scheme == AuthScheme::Basic) {
        if (std::ranges::find(user, static_cast<std::uint8_t>(':')) != user.end())
            return Error::BadCredential;
    } else if (!user.empty() || !visible_ascii_secret(secret)) {
        return Error::BadCredential;
    }
    return std::nullopt;
}

} // namespace yuzu::server::outbound
