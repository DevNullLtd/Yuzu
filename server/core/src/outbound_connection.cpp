#include "outbound_connection.hpp"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "outbound_encoders.hpp"
#include "outbound_pack.hpp"
#include "outbound_request_definition.hpp"

namespace yuzu::server::outbound {
namespace {

using Error = ConnectionError;

/// Longest label of a host name, in bytes (RFC 1035 2.3.4). A longer label names nothing a resolver
/// serves.
constexpr std::size_t kMaxDnsLabelBytes = 63;

/// Labels of `a-z 0-9 - _`, none empty (so no leading, trailing or double dot) and none longer
/// than kMaxDnsLabelBytes.
bool is_dns_name(std::string_view host) noexcept {
    std::size_t label = 0;
    for (const char c : host) {
        if (c == '.') {
            if (label == 0)
                return false;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            if (++label > kMaxDnsLabelBytes)
                return false;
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
///
/// An oauth2_client_credentials credential is not sent as a header on a request: the client id and
/// secret go to the token endpoint, and the header the engine sends is built from the access
/// token. This returns the secret's own size for it. The Basic header of the token request is held
/// to the same limit by validate_credential for a spec.
std::size_t header_value_bytes(AuthScheme scheme, std::size_t user, std::size_t secret) noexcept {
    switch (scheme) {
    case AuthScheme::Basic: // "Basic " and the base64 of user ':' secret
        return 6 + (user + 1 + secret + 2) / 3 * 4;
    case AuthScheme::BearerStatic: // "Bearer " and the secret
        return 7 + secret;
    case AuthScheme::None:
    case AuthScheme::ApiKeyHeader:
    case AuthScheme::OAuth2ClientCredentials:
    case AuthScheme::kCount:
        break;
    }
    return secret;
}

std::string lower_ascii(std::string_view text) {
    std::string out{text};
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

/// A token endpoint path: "/" first, 1 to kMaxTokenPathBytes bytes, canonical (no query, no
/// fragment, no dot segment, no encoded separator).
bool token_path_ok(std::string_view path) {
    return !path.empty() && path.front() == '/' && path.size() <= kMaxTokenPathBytes &&
           join_and_canonicalise(path, {}).has_value();
}

/// "" or scope tokens (RFC 6749 3.3: visible ASCII but not '"' or '\\') separated by single
/// spaces, at most kMaxOAuthScopeBytes.
bool scope_ok(std::string_view scope) {
    if (scope.size() > kMaxOAuthScopeBytes)
        return false;
    if (scope.empty())
        return true;
    bool token_open = false;
    for (const char c : scope) {
        if (c == ' ') {
            if (!token_open)
                return false; // leading or doubled space
            token_open = false;
        } else if (c >= 0x21 && c <= 0x7E && c != '"' && c != '\\') {
            token_open = true;
        } else {
            return false;
        }
    }
    return token_open; // no trailing space
}

/// Names a token request sets itself, or that belong to another grant. Matched whole, in any
/// letter case.
constexpr std::string_view kReservedFieldNames[] = {"grant_type",
                                                    "client_id",
                                                    "client_secret",
                                                    "scope",
                                                    "refresh_token",
                                                    "code",
                                                    "username",
                                                    "password",
                                                    "assertion",
                                                    "client_assertion",
                                                    "client_assertion_type",
                                                    "redirect_uri"};
/// A name that holds any of these (in any letter case) looks like it carries a credential.
constexpr std::string_view kCredentialWords[] = {"secret", "password", "token", "authorization",
                                                 "bearer", "api_key",  "apikey"};

bool field_name_ok(std::string_view name) {
    if (name.empty() || name.size() > kMaxOAuthFieldNameBytes)
        return false;
    for (const char c : name) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-'))
            return false;
    }
    const std::string folded = lower_ascii(name);
    const std::string_view folded_view{folded};
    if (std::ranges::find(kReservedFieldNames, folded_view) != std::end(kReservedFieldNames))
        return false;
    return std::ranges::none_of(kCredentialWords, [&](std::string_view word) {
        return folded_view.find(word) != std::string_view::npos;
    });
}

/// A value of 0 to kMaxOAuthFieldValueBytes bytes, each one space or visible ASCII.
bool field_value_ok(std::string_view value) {
    return value.size() <= kMaxOAuthFieldValueBytes &&
           std::ranges::all_of(value, [](char c) { return c >= 0x20 && c <= 0x7E; });
}

/// The fault of the token endpoint a connection of scheme oauth2_client_credentials names.
std::optional<Error> check_oauth(const OAuthSettings& oauth) {
    if (oauth == OAuthSettings{})
        return Error::BadOAuth;
    if (auto fault = check_host(oauth.token_host))
        return fault;
    if (oauth.token_port == 0)
        return Error::BadPort;
    if (!token_path_ok(oauth.token_path) ||
        (oauth.client_auth != OAuthClientAuth::Basic &&
         oauth.client_auth != OAuthClientAuth::Form) ||
        !scope_ok(oauth.scope) || oauth.extra.size() > kMaxOAuthExtraFields)
        return Error::BadOAuth;
    std::set<std::string> seen;
    for (const auto& field : oauth.extra) {
        if (!field_name_ok(field.name) || !field_value_ok(field.value) ||
            !seen.insert(lower_ascii(field.name)).second)
            return Error::BadOAuth;
    }
    return std::nullopt;
}

bool all_unreserved(std::span<const std::uint8_t> bytes) noexcept {
    return std::ranges::all_of(bytes, [](std::uint8_t b) { return is_unreserved(b); });
}

/// `text` followed by its length and a colon, the form oauth_fingerprint writes each field in.
/// It appends in place so the fingerprint is built in one string, with no temporary per field.
void append_field(std::string& out, std::string_view text) {
    out += std::to_string(text.size());
    out.push_back(':');
    out.append(text);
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

namespace {

/// The one set of rules behind validate_connection and validate_stored_connection. `stored` reads
/// the TLS settings with validate_stored_tls, which does not judge the policy of the client chain.
[[nodiscard]] std::optional<ConnectionError> check_connection(const ConnectionSpec& spec,
                                                              const DefinitionCatalogue& catalogue,
                                                              bool stored) {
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
    if (spec.auth == AuthScheme::OAuth2ClientCredentials) {
        if (auto fault = check_oauth(spec.oauth))
            return fault;
    } else if (spec.oauth != OAuthSettings{}) {
        return Error::BadOAuth;
    }
    if (!spec.quota_group.empty() && !is_identifier(spec.quota_group))
        return Error::BadQuotaGroup;
    if (spec.tls && (stored ? validate_stored_tls(*spec.tls) : validate_tls(*spec.tls)))
        return Error::BadTls;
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

} // namespace

std::optional<ConnectionError> validate_connection(const ConnectionSpec& spec,
                                                   const DefinitionCatalogue& catalogue) {
    return check_connection(spec, catalogue, false);
}

std::optional<ConnectionError> validate_stored_connection(const ConnectionSpec& spec,
                                                          const DefinitionCatalogue& catalogue) {
    return check_connection(spec, catalogue, true);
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
    } else if (scheme == AuthScheme::OAuth2ClientCredentials) {
        // The client id: one or more visible ASCII bytes and no ':' (RFC 6749 2.3.1); the client
        // secret: visible ASCII.
        if (!visible_ascii_secret(user) ||
            std::ranges::find(user, static_cast<std::uint8_t>(':')) != user.end() ||
            !visible_ascii_secret(secret))
            return Error::BadCredential;
    } else if (!user.empty() || !visible_ascii_secret(secret)) {
        return Error::BadCredential;
    }
    return std::nullopt;
}

std::optional<ConnectionError>
validate_credential(const ConnectionSpec& spec, const std::optional<CredentialInput>& credential) {
    if (const auto fault = validate_credential(spec.auth, credential))
        return fault;
    if (spec.auth != AuthScheme::OAuth2ClientCredentials || !credential)
        return std::nullopt;
    const auto user = credential->user;
    const auto secret = credential->secret;
    if (spec.oauth.client_auth == OAuthClientAuth::Basic &&
        (!all_unreserved(user) || !all_unreserved(secret) ||
         header_value_bytes(AuthScheme::Basic, user.size(), secret.size()) > kMaxHeaderValueBytes))
        return Error::BadCredential;
    if (secret.size() >= kOAuthSecretEchoMinBytes) {
        const std::string_view secret_text{reinterpret_cast<const char*>(secret.data()),
                                           secret.size()};
        // The scope and the token path are stored and returned in the clear, like an extra field
        // value. Only the secret is compared, never the client id.
        if (spec.oauth.scope.find(secret_text) != std::string::npos ||
            spec.oauth.token_path.find(secret_text) != std::string::npos)
            return Error::BadOAuth;
        for (const auto& field : spec.oauth.extra) {
            if (field.value.find(secret_text) != std::string::npos)
                return Error::BadOAuth;
        }
    }
    return std::nullopt;
}

std::optional<TlsSettings> token_endpoint_tls(const ConnectionSpec& spec) {
    if (!spec.tls)
        return std::nullopt;
    if (spec.oauth.token_host == spec.host && spec.oauth.token_port == spec.port)
        return spec.tls;
    if (spec.tls->min_version == TlsFloor::Tls12)
        return std::nullopt;
    TlsSettings floor_only;
    floor_only.min_version = spec.tls->min_version;
    return floor_only;
}

std::string oauth_extra_encode(const std::vector<OAuthField>& extra) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    const auto put = [&](std::string_view text) {
        for (const char ch : text) {
            const auto c = static_cast<unsigned char>(ch);
            if (is_unreserved(c)) {
                out.push_back(ch);
            } else {
                out.push_back('%');
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0F]);
            }
        }
    };
    for (const auto& field : extra) {
        if (!out.empty())
            out.push_back('&');
        put(field.name);
        out.push_back('=');
        put(field.value);
    }
    return out;
}

std::optional<std::vector<OAuthField>> oauth_extra_decode(std::string_view fragment) {
    std::vector<OAuthField> out;
    if (fragment.empty())
        return out;
    const auto decode = [](std::string_view text) -> std::optional<std::string> {
        std::string value;
        for (std::size_t i = 0; i < text.size(); ++i) {
            const auto c = static_cast<unsigned char>(text[i]);
            if (c == '%') {
                if (text.size() - i < 3)
                    return std::nullopt;
                const int hi = detail::hex_digit_value(text[i + 1]);
                const int lo = detail::hex_digit_value(text[i + 2]);
                if (hi < 0 || lo < 0)
                    return std::nullopt;
                value.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
            } else if (is_unreserved(c)) {
                value.push_back(static_cast<char>(c));
            } else {
                return std::nullopt;
            }
        }
        return value;
    };
    while (true) {
        const auto amp = fragment.find('&');
        const std::string_view pair = fragment.substr(0, amp);
        const auto eq = pair.find('=');
        if (eq == std::string_view::npos || eq == 0)
            return std::nullopt;
        auto name = decode(pair.substr(0, eq));
        auto value = decode(pair.substr(eq + 1));
        if (!name || !value)
            return std::nullopt;
        out.push_back({std::move(*name), std::move(*value)});
        if (amp == std::string_view::npos)
            break;
        fragment.remove_prefix(amp + 1);
    }
    return out;
}

std::string oauth_fingerprint(const Connection& connection) {
    const auto& spec = connection.spec;
    std::string out;
    append_field(out, std::to_string(connection.id));
    append_field(out, std::to_string(connection.revision));
    append_field(out, spec.host);
    append_field(out, std::to_string(spec.port));
    append_field(out, spec.path_prefix);
    append_field(out, spec.oauth.token_host);
    append_field(out, std::to_string(spec.oauth.token_port));
    append_field(out, spec.oauth.token_path);
    append_field(out, name(spec.auth));
    append_field(out, spec.tls ? "1" : "0");
    if (spec.tls) {
        append_field(out, spec.tls->ca_pem);
        append_field(out, std::to_string(spec.tls->spki_pins.size()));
        for (const auto& pin : spec.tls->spki_pins)
            append_field(out, pin);
        append_field(out, name(spec.tls->min_version));
        append_field(out, spec.tls->client_cert_pem);
        append_field(out, spec.tls->client_key);
    }
    return out;
}

} // namespace yuzu::server::outbound
