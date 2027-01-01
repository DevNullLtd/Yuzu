#include "outbound_connection_admin.hpp"

#include <algorithm>
#include <cstdint>
#include <expected>
#include <initializer_list>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yuzu/secure_zero.hpp>

#include "bounded_resolver.hpp"
#include "outbound_credential_trial.hpp" // TrialResult
#include "outbound_destination_guard.hpp"
#include "outbound_pack.hpp"
#include "outbound_strict_json.hpp"
#include "outbound_tls.hpp"
#include "outbound_url_policy.hpp"
#include "web_utils.hpp" // audit_token

namespace yuzu::server::outbound {
namespace {

using json = nlohmann::json;

/// Definitions named in one audit detail, added and removed each.
constexpr std::size_t kAuditNamedDefinitions = 8;
/// Longest slug a refusal row keeps; a stored slug is at most 64 bytes.
constexpr std::size_t kAuditSlugBytes = 64;

[[nodiscard]] std::unexpected<BodyFault> refuse(std::string_view message) {
    return std::unexpected(BodyFault{message});
}

/// Zeroes every string of the parsed credential object, and the parsed `tls.ca_pem`,
/// `tls.client_cert_pem` and `tls.client_key` text, when the read ends, whatever it answered.
struct WipeCredential {
    json& doc;
    explicit WipeCredential(json& d) : doc(d) {}
    WipeCredential(const WipeCredential&) = delete;
    WipeCredential& operator=(const WipeCredential&) = delete;
    ~WipeCredential() { wipe(); }
    void wipe() noexcept {
        if (!doc.is_object())
            return;
        if (const auto tls = doc.find("tls"); tls != doc.end() && tls->is_object()) {
            for (const char* member : {"ca_pem", "client_cert_pem", "client_key"}) {
                if (const auto it = tls->find(member); it != tls->end()) {
                    if (auto* text = it->get_ptr<std::string*>())
                        ::yuzu::secure_zero(*text);
                }
            }
        }
        const auto it = doc.find("credential");
        if (it == doc.end())
            return;
        if (auto* text = it->get_ptr<std::string*>())
            ::yuzu::secure_zero(*text);
        if (!it->is_object() && !it->is_array())
            return;
        for (auto& value : *it) {
            if (auto* text = value.get_ptr<std::string*>())
                ::yuzu::secure_zero(*text);
        }
    }
};

/// A wiping copy of `text`. The cast views the string's `char` storage as `uint8_t` (both may alias
/// any object) for the length of the call only: SecureBuffer copies the bytes before this returns,
/// so nothing keeps a pointer into `text`. The caller's string is not wiped here.
[[nodiscard]] SecureBuffer buffer_of(const std::string& text) {
    return SecureBuffer{std::span{reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}};
}

/// `key` as a string, or nullptr when it is absent or not a string.
[[nodiscard]] const std::string* string_at(const json& object, const char* key) {
    const auto it = object.find(key);
    return it == object.end() ? nullptr : it->get_ptr<const std::string*>();
}

[[nodiscard]] bool only_keys(const json& object, std::initializer_list<std::string_view> allowed) {
    for (const auto& item : object.items()) {
        if (std::ranges::find(allowed, std::string_view{item.key()}) == allowed.end())
            return false;
    }
    return true;
}

[[nodiscard]] std::optional<AuthScheme> scheme_named(std::string_view text) {
    for (std::size_t i = 0; i < static_cast<std::size_t>(AuthScheme::kCount); ++i) {
        if (name(static_cast<AuthScheme>(i)) == text)
            return static_cast<AuthScheme>(i);
    }
    return std::nullopt;
}

/// An integer in [1, max], or nullopt.
[[nodiscard]] std::optional<std::int64_t> positive_integer(const json& value, std::int64_t max) {
    if (!value.is_number_integer())
        return std::nullopt;
    if (value.is_number_unsigned()) {
        const auto v = value.get<std::uint64_t>();
        if (v < 1 || v > static_cast<std::uint64_t>(max))
            return std::nullopt;
        return static_cast<std::int64_t>(v);
    }
    const auto v = value.get<std::int64_t>();
    if (v < 1 || v > max)
        return std::nullopt;
    return v;
}

/// An integer in [0, int64 max], or nullopt.
[[nodiscard]] std::optional<std::int64_t> non_negative_integer(const json& value) {
    if (!value.is_number_integer())
        return std::nullopt;
    if (value.is_number_unsigned()) {
        const auto v = value.get<std::uint64_t>();
        if (v > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            return std::nullopt;
        return static_cast<std::int64_t>(v);
    }
    const auto v = value.get<std::int64_t>();
    if (v < 0)
        return std::nullopt;
    return v;
}

/// The `credential` object of a body as wiping buffers, or a fault. The caller's strings are not
/// wiped here (WipeCredential does that when the read ends).
[[nodiscard]] std::expected<BodyCredential, BodyFault> read_credential(const json& object) {
    constexpr std::string_view kShape =
        "credential must be an object with a string secret and an optional string user";
    if (!object.is_object() || !only_keys(object, {"user", "secret"}))
        return std::unexpected(BodyFault{kShape});
    const auto* secret = string_at(object, "secret");
    if (secret == nullptr || (object.contains("user") && string_at(object, "user") == nullptr))
        return std::unexpected(BodyFault{kShape});
    BodyCredential credential;
    credential.secret = buffer_of(*secret);
    if (const auto* user = string_at(object, "user"))
        credential.user = buffer_of(*user);
    return credential;
}

[[nodiscard]] std::string host_port(const std::string& host, std::uint16_t port) {
    const bool v6 = host.find(':') != std::string::npos;
    return (v6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

[[nodiscard]] std::string host_port_of(const ConnectionSpec& spec) {
    return host_port(spec.host, spec.port);
}

/// The `oauth` object of a body as settings (`connection_host` is the default token host), or a
/// fault message.
[[nodiscard]] std::expected<OAuthSettings, BodyFault>
read_oauth(const json& object, const std::string& connection_host) {
    constexpr std::string_view kShape =
        "oauth must be an object with token_path, client_auth and optional token_host, "
        "token_port, scope and extra_fields";
    if (!object.is_object() || !only_keys(object, {"token_host", "token_port", "token_path",
                                                   "client_auth", "scope", "extra_fields"}))
        return std::unexpected(BodyFault{kShape});
    OAuthSettings oauth;

    if (object.contains("token_host")) {
        const auto* host = string_at(object, "token_host");
        if (host == nullptr)
            return std::unexpected(BodyFault{"oauth.token_host must be a string"});
        oauth.token_host = *host;
    } else {
        oauth.token_host = connection_host;
    }

    oauth.token_port = 443;
    if (const auto it = object.find("token_port"); it != object.end()) {
        const auto port = positive_integer(*it, 65535);
        if (!port)
            return std::unexpected(
                BodyFault{"oauth.token_port must be an integer from 1 to 65535"});
        oauth.token_port = static_cast<std::uint16_t>(*port);
    }

    const auto* path = string_at(object, "token_path");
    if (path == nullptr)
        return std::unexpected(BodyFault{"oauth.token_path is required and must be a string"});
    oauth.token_path = *path;

    const auto* client_auth = string_at(object, "client_auth");
    const auto style =
        client_auth == nullptr ? std::nullopt : oauth_client_auth_from_name(*client_auth);
    if (!style)
        return std::unexpected(
            BodyFault{"oauth.client_auth is required and must be basic or form"});
    oauth.client_auth = *style;

    if (object.contains("scope")) {
        const auto* scope = string_at(object, "scope");
        if (scope == nullptr)
            return std::unexpected(BodyFault{"oauth.scope must be a string"});
        oauth.scope = *scope;
    }

    if (const auto it = object.find("extra_fields"); it != object.end()) {
        constexpr std::string_view kExtraShape =
            "oauth.extra_fields must be a list of {name, value} strings";
        if (!it->is_array())
            return std::unexpected(BodyFault{kExtraShape});
        // Bounded here so the list is never built past the limit validate_connection applies.
        if (it->size() > kMaxOAuthExtraFields)
            return std::unexpected(BodyFault{"oauth.extra_fields is limited to 8 entries"});
        for (const auto& entry : *it) {
            if (!entry.is_object() || !only_keys(entry, {"name", "value"}))
                return std::unexpected(BodyFault{kExtraShape});
            const auto* field = string_at(entry, "name");
            const auto* value = string_at(entry, "value");
            if (field == nullptr || value == nullptr)
                return std::unexpected(BodyFault{kExtraShape});
            oauth.extra.push_back({*field, *value});
        }
    }
    return oauth;
}

[[nodiscard]] json oauth_json(const OAuthSettings& oauth) {
    json extra = json::array();
    for (const auto& field : oauth.extra)
        extra.push_back(json{{"name", field.name}, {"value", field.value}});
    return json{
        {"token_host", oauth.token_host}, {"token_port", oauth.token_port},
        {"token_path", oauth.token_path}, {"client_auth", std::string{name(oauth.client_auth)}},
        {"scope", oauth.scope},           {"extra_fields", std::move(extra)}};
}

/// The audit words for the token endpoint: scheme, host and port, a fingerprint of the whole URL
/// and the client authentication. Never the scope or an extra field.
[[nodiscard]] std::string oauth_audit_detail(const OAuthSettings& oauth) {
    const std::string url =
        "https://" + host_port(oauth.token_host, oauth.token_port) + oauth.token_path;
    std::string out;
    if (const auto origin = url_has_control_bytes(url) ? std::string{} : url_scheme_host(url);
        !origin.empty())
        out = " token_url=" + origin;
    out += " token_url_fp=" + url_fingerprint(url);
    out += " client_auth=" + std::string{name(oauth.client_auth)};
    return out;
}

// The texts below name the limits of outbound_tls.hpp; these checks keep them true.
static_assert(kMaxCaBundleBytes == 24u * 1024 && kMaxCaCertificates == 12 && kMaxSpkiPins == 8 &&
                  kSpkiPinChars == 44,
              "the tls refusal texts state these limits");

static_assert(kMaxClientChainBytes == 12u * 1024 && kMaxClientChainCertificates == 4 &&
                  kMaxClientKeyNameChars == 64,
              "the client certificate refusal texts state these limits");

// The largest legal body, written compactly: the newline escapes of a PEM text add at most one byte
// per 27 (the shortest line), a definition entry is 159 bytes (two 64-character names), the
// credential and the OAuth values are counted at two bytes a character, and 2 KiB is left for keys
// and punctuation. The figure leaves out blank lines and narrow line wrapping inside the PEM texts,
// which the readers accept; for those the body cap is the limit. It must stay under the cap the
// pre-routing check applies.
constexpr std::size_t kLargestLegalBodyBytes =
    kMaxCaBundleBytes + kMaxCaBundleBytes / 27 + kMaxClientChainBytes + kMaxClientChainBytes / 27 +
    kMaxSpkiPins * (kSpkiPinChars + 3) + kMaxClientKeyNameChars + 4 +
    kMaxAllowedDefinitions * 159 + 2 * (kMaxCredentialUserBytes + kMaxCredentialSecretBytes) +
    2 * kMaxHostBytes + kMaxPathPrefixBytes + kMaxTokenPathBytes + kMaxOAuthScopeBytes +
    kMaxOAuthExtraFields * (kMaxOAuthFieldNameBytes + 2 * kMaxOAuthFieldValueBytes) + 384 + 2048;
static_assert(kLargestLegalBodyBytes <= kConnectionBodyMaxBytes,
              "the largest legal connection body, without blank lines or narrow line wrapping in "
              "the PEM texts, must fit the body cap; the cap is the limit for those");

/// The fixed text of a CA bundle that canonical_ca_bundle refused. It names the field and the rule,
/// never the value.
[[nodiscard]] std::string_view ca_fault_text(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::CaTooLarge:
        return "tls.ca_pem is limited to 24576 bytes";
    case TlsFault::CaTooMany:
        return "tls.ca_pem is limited to 12 certificates";
    case TlsFault::CaNotAuthority:
        return "tls.ca_pem holds a certificate that is not a certificate authority";
    case TlsFault::CaNotCertificates:
    case TlsFault::PinMalformed:
    case TlsFault::PinDuplicate:
    case TlsFault::PinsTooMany:
    case TlsFault::ClientChainTooLarge:
    case TlsFault::ClientChainNotCertificates:
    case TlsFault::ClientChainTooMany:
    case TlsFault::ClientCertificateUnusable:
    case TlsFault::ClientChainOrder:
    case TlsFault::ClientKeyName:
    case TlsFault::ClientPairIncomplete:
    case TlsFault::NotCanonical:
    case TlsFault::Empty:
    case TlsFault::kCount:
        break;
    }
    return "tls.ca_pem must hold only PEM certificates";
}

/// The fixed text of a pin list that canonical_pins refused.
[[nodiscard]] std::string_view pin_fault_text(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::PinDuplicate:
        return "tls.spki_pins names a pin twice";
    case TlsFault::PinsTooMany:
        return "tls.spki_pins is limited to 8 entries";
    case TlsFault::CaTooLarge:
    case TlsFault::CaNotCertificates:
    case TlsFault::CaTooMany:
    case TlsFault::CaNotAuthority:
    case TlsFault::PinMalformed:
    case TlsFault::ClientChainTooLarge:
    case TlsFault::ClientChainNotCertificates:
    case TlsFault::ClientChainTooMany:
    case TlsFault::ClientCertificateUnusable:
    case TlsFault::ClientChainOrder:
    case TlsFault::ClientKeyName:
    case TlsFault::ClientPairIncomplete:
    case TlsFault::NotCanonical:
    case TlsFault::Empty:
    case TlsFault::kCount:
        break;
    }
    return "tls.spki_pins entries must each be the Base64 text of a SHA-256 value (44 characters)";
}

/// The fixed text of a client certificate or key name that the text checks refused. It names the
/// field and the limit, never the value.
[[nodiscard]] std::string_view client_fault_text(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::ClientChainTooLarge:
        return "tls.client_cert_pem is limited to 12288 bytes";
    case TlsFault::ClientChainTooMany:
        return "tls.client_cert_pem is limited to 4 certificates";
    case TlsFault::ClientCertificateUnusable:
        return "tls.client_cert_pem: the first certificate must be allowed for client use and hold "
               "an RSA key of 2048 bits or more, an EC key on P-256, P-384 or P-521, or an Ed25519 "
               "key; no certificate that is not self-signed may be signed with SHA-1 or MD5";
    case TlsFault::ClientChainOrder:
        return "tls.client_cert_pem must hold the certificate first, then each certificate "
               "authority that issued the one before it";
    case TlsFault::ClientKeyName:
        return "tls.client_key must be a name of 1 to 64 characters from a-z, 0-9, - and _, "
               "starting with a letter or a digit";
    case TlsFault::ClientPairIncomplete:
        return "tls.client_cert_pem and tls.client_key must be sent together";
    case TlsFault::CaTooLarge:
    case TlsFault::CaNotCertificates:
    case TlsFault::CaTooMany:
    case TlsFault::CaNotAuthority:
    case TlsFault::PinMalformed:
    case TlsFault::PinDuplicate:
    case TlsFault::PinsTooMany:
    case TlsFault::NotCanonical:
    case TlsFault::Empty:
    case TlsFault::ClientChainNotCertificates:
    case TlsFault::kCount:
        break;
    }
    return "tls.client_cert_pem must hold only PEM certificates";
}

/// The `tls` member of a body: nullopt for null (no settings), else the settings with the bundle
/// and the pins in their canonical form. Whether at least one member differs from its default is
/// validate_tls's to say. A refusal never repeats a value.
[[nodiscard]] std::expected<std::optional<TlsSettings>, BodyFault> read_tls(const json& value) {
    if (value.is_null())
        return std::optional<TlsSettings>{};
    if (!value.is_object() ||
        !only_keys(value, {"ca_pem", "spki_pins", "min_version", "client_cert_pem", "client_key"}))
        return std::unexpected(
            BodyFault{"tls must be null or an object with optional ca_pem, spki_pins, min_version, "
                      "client_cert_pem and client_key"});
    TlsSettings settings;

    if (value.contains("ca_pem")) {
        const auto* pem = string_at(value, "ca_pem");
        if (pem == nullptr)
            return std::unexpected(BodyFault{"tls.ca_pem must be a string"});
        // An empty bundle is the default: the operating system's trust store.
        if (!pem->empty()) {
            auto canonical = canonical_ca_bundle(*pem);
            if (!canonical)
                return std::unexpected(BodyFault{ca_fault_text(canonical.error())});
            settings.ca_pem = std::move(*canonical);
        }
    }

    if (const auto it = value.find("spki_pins"); it != value.end()) {
        constexpr std::string_view kShape = "tls.spki_pins must be a list of strings";
        if (!it->is_array())
            return std::unexpected(BodyFault{kShape});
        // Bounded here so the list is never built past the limit canonical_pins applies.
        if (it->size() > kMaxSpkiPins)
            return std::unexpected(BodyFault{pin_fault_text(TlsFault::PinsTooMany)});
        std::vector<std::string> pins;
        for (const auto& entry : *it) {
            const auto* pin = entry.get_ptr<const std::string*>();
            if (pin == nullptr)
                return std::unexpected(BodyFault{kShape});
            pins.push_back(*pin);
        }
        auto canonical = canonical_pins(std::move(pins));
        if (!canonical)
            return std::unexpected(BodyFault{pin_fault_text(canonical.error())});
        settings.spki_pins = std::move(*canonical);
    }

    if (value.contains("min_version")) {
        const auto* text = string_at(value, "min_version");
        const auto floor = text == nullptr ? std::nullopt : tls_floor_from_name(*text);
        if (!floor)
            return std::unexpected(BodyFault{"tls.min_version must be 1.2 or 1.3"});
        settings.min_version = *floor;
    }

    if (value.contains("client_cert_pem")) {
        const auto* pem = string_at(value, "client_cert_pem");
        if (pem == nullptr)
            return std::unexpected(BodyFault{"tls.client_cert_pem must be a string"});
        if (!pem->empty()) {
            auto canonical = canonical_client_chain(*pem);
            if (!canonical)
                return std::unexpected(BodyFault{client_fault_text(canonical.error())});
            settings.client_cert_pem = std::move(*canonical);
        }
    }
    if (value.contains("client_key")) {
        const auto* key = string_at(value, "client_key");
        if (key == nullptr)
            return std::unexpected(BodyFault{"tls.client_key must be a string"});
        if (!key->empty() && !is_client_key_name(*key))
            return std::unexpected(BodyFault{client_fault_text(TlsFault::ClientKeyName)});
        settings.client_key = *key;
    }
    // Both or neither: a certificate with no key, or a key with no certificate, is no identity.
    if (settings.client_cert_pem.empty() != settings.client_key.empty())
        return std::unexpected(BodyFault{client_fault_text(TlsFault::ClientPairIncomplete)});
    return std::optional<TlsSettings>{std::move(settings)};
}

/// The client certificate of `tls`, or nullopt when it has none or it cannot be read.
[[nodiscard]] std::optional<ClientCertificateInfo> client_info(const TlsSettings& tls) {
    if (tls.client_cert_pem.empty())
        return std::nullopt;
    return describe_client_certificate(tls.client_cert_pem);
}

/// What a REST read shows of the settings: null for none, else the bundle (public data), one entry
/// per certificate of it, the pins and the floor.
[[nodiscard]] json tls_json(const std::optional<TlsSettings>& tls) {
    if (!tls)
        return json(nullptr);
    json certificates = json::array();
    for (const auto& info : describe_ca_bundle(tls->ca_pem))
        certificates.push_back(json{{"sha256", info.sha256}, {"not_after", info.not_after}});
    const auto client = client_info(*tls);
    return json{{"ca_pem", tls->ca_pem},
                {"ca_certificates", std::move(certificates)},
                {"spki_pins", tls->spki_pins},
                {"min_version", std::string{name(tls->min_version)}},
                {"client_cert_pem", tls->client_cert_pem},
                {"client_certificate",
                 client ? json{{"sha256", client->sha256},
                               {"not_before", client->not_before},
                               {"not_after", client->not_after}}
                        : json(nullptr)},
                {"client_key", tls->client_key}};
}

/// What the MCP projection shows: whether a custom bundle is set, how many pins, the floor, whether
/// a client certificate is set and when it ends. No certificate text, key name and no pin.
[[nodiscard]] json tls_projection(const std::optional<TlsSettings>& tls) {
    if (!tls)
        return json(nullptr);
    const auto client = client_info(*tls);
    return json{{"custom_ca", !tls->ca_pem.empty()},
                {"spki_pins", tls->spki_pins.size()},
                {"min_version", std::string{name(tls->min_version)}},
                {"client_certificate", tls->has_client_certificate()},
                {"client_certificate_not_after", client ? json(client->not_after) : json(nullptr)}};
}

/// `none`, or `ca:<n>,pins:<n>,min:<v>,trust:<16 hex>`: the certificate count, the pin count, the
/// floor and the start of the trust digest, which moves with every change of the bundle or the
/// pins. With a client certificate it ends `,client_cert:<16 hex>,client_key:<name>,
/// client_cert_not_after:<epoch>`: the start of the certificate's SHA-256, the key's name and the
/// expiry. No certificate text and no pin. `unknown` stands for a value that cannot be computed.
[[nodiscard]] std::string tls_audit_words(const std::optional<TlsSettings>& tls) {
    if (!tls)
        return "none";
    const auto certificates = describe_ca_bundle(tls->ca_pem).size();
    const auto digest = tls_trust_digest(*tls);
    std::string out = "ca:" + std::to_string(certificates) +
                      ",pins:" + std::to_string(tls->spki_pins.size()) +
                      ",min:" + std::string{name(tls->min_version)} +
                      ",trust:" + (digest ? digest->substr(0, 16) : std::string{"unknown"});
    if (tls->has_client_certificate()) {
        const auto client = client_info(*tls);
        out += ",client_cert:" + (client ? client->sha256.substr(0, 16) : std::string{"unknown"}) +
               ",client_key:" + audit_token(tls->client_key) + ",client_cert_not_after:" +
               (client ? std::to_string(client->not_after) : std::string{"unknown"});
    }
    return out;
}

[[nodiscard]] json definitions_json(const std::vector<DefinitionRef>& refs) {
    json out = json::array();
    for (const auto& ref : refs)
        out.push_back(json{{"pack", ref.pack}, {"definition_id", ref.id}});
    return out;
}

/// `pack:id` of the refs in `of` that `other` does not hold, the first few and how many more.
[[nodiscard]] std::string difference(const std::vector<DefinitionRef>& of,
                                     const std::vector<DefinitionRef>& other) {
    const std::set<DefinitionRef> held(other.begin(), other.end());
    std::string out;
    std::size_t found = 0;
    for (const auto& ref : of) {
        if (held.contains(ref))
            continue;
        if (++found > kAuditNamedDefinitions)
            continue;
        if (!out.empty())
            out += ',';
        out += audit_token(ref.pack) + ':' + audit_token(ref.id);
    }
    if (found == 0)
        return "none";
    if (found > kAuditNamedDefinitions)
        out += ",+" + std::to_string(found - kAuditNamedDefinitions) + "-more";
    return out;
}

} // namespace

std::expected<ConnectionRequest, BodyFault> parse_connection_body(std::string_view body,
                                                                  BodyMode mode) {
    auto parsed = parse_strict(body, kConnectionBodyMaxBytes);
    if (!parsed)
        return refuse("the body is not one JSON object with unique keys");
    json& doc = *parsed;
    const WipeCredential wipe{doc};
    if (!doc.is_object())
        return refuse("the body is not one JSON object with unique keys");

    const bool replace = mode == BodyMode::Replace;
    for (const auto& item : doc.items()) {
        const std::string_view key = item.key();
        if (key != "slug" && key != "host" && key != "port" && key != "path_prefix" &&
            key != "auth_scheme" && key != "api_key_header" && key != "allowed_definitions" &&
            key != "credential" && key != "quota_group" && key != "oauth" && key != "tls" &&
            !(replace && key == "revision"))
            return refuse("the body holds an unknown field");
    }

    ConnectionRequest out;
    ConnectionSpec& spec = out.spec;

    const auto* slug = string_at(doc, "slug");
    if (slug == nullptr)
        return refuse("slug is required and must be a string");
    spec.slug = *slug;
    const auto* host = string_at(doc, "host");
    if (host == nullptr)
        return refuse("host is required and must be a string");
    spec.host = *host;

    if (const auto it = doc.find("port"); it != doc.end()) {
        const auto port = positive_integer(*it, 65535);
        if (!port)
            return refuse("port must be an integer from 1 to 65535");
        spec.port = static_cast<std::uint16_t>(*port);
    } else if (replace) {
        return refuse("port is required");
    }

    if (doc.contains("path_prefix")) {
        const auto* prefix = string_at(doc, "path_prefix");
        if (prefix == nullptr)
            return refuse("path_prefix must be a string");
        spec.path_prefix = *prefix;
    } else if (replace) {
        return refuse("path_prefix is required");
    }

    const auto* scheme = string_at(doc, "auth_scheme");
    const auto auth = scheme == nullptr ? std::nullopt : scheme_named(*scheme);
    if (!auth)
        return refuse("auth_scheme must be none, basic, bearer_static, api_key_header or "
                      "oauth2_client_credentials");
    spec.auth = *auth;

    const auto oauth = doc.find("oauth");
    if (spec.auth == AuthScheme::OAuth2ClientCredentials) {
        if (oauth == doc.end())
            return refuse("oauth is required for auth_scheme oauth2_client_credentials");
        auto settings = read_oauth(*oauth, spec.host);
        if (!settings)
            return std::unexpected(settings.error());
        spec.oauth = std::move(*settings);
    } else if (oauth != doc.end()) {
        return refuse("oauth is only for auth_scheme oauth2_client_credentials");
    }

    if (const auto it = doc.find("tls"); it != doc.end()) {
        auto tls = read_tls(*it);
        if (!tls)
            return std::unexpected(tls.error());
        out.tls_stated = true;
        spec.tls = std::move(*tls);
    }

    if (doc.contains("api_key_header")) {
        const auto* header = string_at(doc, "api_key_header");
        if (header == nullptr)
            return refuse("api_key_header must be a string");
        spec.api_key_header = *header;
    }

    if (doc.contains("quota_group")) {
        const auto* group = string_at(doc, "quota_group");
        if (group == nullptr)
            return refuse("quota_group must be a string");
        spec.quota_group = *group;
    }

    if (const auto it = doc.find("allowed_definitions"); it != doc.end()) {
        constexpr std::string_view kShape =
            "allowed_definitions must be a list of {pack, definition_id} strings";
        if (!it->is_array())
            return refuse(kShape);
        // Bounded here so the list is never built past the limit validate_connection applies.
        if (it->size() > kMaxAllowedDefinitions)
            return refuse("allowed_definitions is limited to 256 entries");
        for (const auto& entry : *it) {
            if (!entry.is_object() || !only_keys(entry, {"pack", "definition_id"}))
                return refuse(kShape);
            const auto* pack = string_at(entry, "pack");
            const auto* id = string_at(entry, "definition_id");
            if (pack == nullptr || id == nullptr)
                return refuse(kShape);
            spec.allowed.push_back({*pack, *id});
        }
    } else if (replace) {
        return refuse("allowed_definitions is required");
    }

    if (replace) {
        const auto it = doc.find("revision");
        const auto revision = it == doc.end()
                                  ? std::nullopt
                                  : positive_integer(*it, std::numeric_limits<std::int64_t>::max());
        if (!revision)
            return refuse("revision is required and must be a positive integer");
        out.revision = *revision;
    }

    if (const auto it = doc.find("credential"); it != doc.end()) {
        auto credential = read_credential(*it);
        if (!credential)
            return std::unexpected(credential.error());
        out.credential.emplace(std::move(*credential));
    }
    return out;
}

std::expected<CredentialRequest, BodyFault> parse_credential_body(std::string_view body,
                                                                  CredentialOp op) {
    auto parsed = parse_strict(body, kConnectionBodyMaxBytes);
    if (!parsed)
        return refuse("the body is not one JSON object with unique keys");
    json& doc = *parsed;
    const WipeCredential wipe{doc};
    if (!doc.is_object())
        return refuse("the body is not one JSON object with unique keys");

    const bool stage = op == CredentialOp::Stage;
    const bool has_revision = op != CredentialOp::Discard;
    for (const auto& item : doc.items()) {
        const std::string_view key = item.key();
        if (key != "next_revision" && !(has_revision && key == "revision") &&
            !(stage && key == "credential"))
            return refuse("the body holds an unknown field");
    }

    CredentialRequest out;
    if (has_revision) {
        const auto it = doc.find("revision");
        const auto revision = it == doc.end()
                                  ? std::nullopt
                                  : positive_integer(*it, std::numeric_limits<std::int64_t>::max());
        if (!revision)
            return refuse("revision is required and must be a positive integer");
        out.revision = *revision;
    }
    {
        const auto it = doc.find("next_revision");
        const auto next = it == doc.end() ? std::nullopt : non_negative_integer(*it);
        if (!next)
            return refuse("next_revision is required and must be an integer from 0");
        out.next_revision = *next;
    }
    if (stage) {
        const auto it = doc.find("credential");
        if (it == doc.end())
            return refuse("credential is required");
        auto credential = read_credential(*it);
        if (!credential)
            return std::unexpected(credential.error());
        out.credential.emplace(std::move(*credential));
    }
    return out;
}

std::string_view client_identity_fault_text(ClientIdentityFault fault) noexcept {
    return fault == ClientIdentityFault::CertificateExpired
               ? "the client certificate is out of date: it has expired or is not yet valid"
               : "the client key cannot be used: it is missing, unsafe, protected by a "
                 "passphrase, not a supported key, not the key of the certificate, not usable by "
                 "the TLS library with this certificate, or not read in time";
}

Refusal refusal_of(ConnectionError error) noexcept {
    using E = ConnectionError;
    const auto caller = [](int status, std::string_view message,
                           std::string_view remediation = {}) {
        return Refusal{status, message, remediation, false, true};
    };
    const Refusal store_unavailable{
        503, "the outbound connection store is unavailable", {}, true, false};
    switch (error) {
    case E::BadSlug:
        return caller(400, "slug must be a lower-case identifier of at most 64 characters");
    case E::BadHost:
        return caller(400, "host must be a lower-case DNS name or an IP address literal");
    case E::DestinationRefused:
        return caller(400, "destination refused: the host must be a public address that is not "
                           "one of this server's own");
    case E::BadPort:
        return caller(400, "port must be from 1 to 65535");
    case E::BadPathPrefix:
        return caller(400, "path_prefix must be empty or a canonical path");
    case E::BadAuthHeader:
        return caller(400, "api_key_header is not allowed for this auth_scheme or name");
    case E::BadOAuth:
        return caller(400, "oauth settings are not valid for this auth_scheme");
    case E::BadCredential:
        return caller(400, "credential is not valid for this auth_scheme");
    case E::CredentialRequired:
        return caller(400, "credential is required");
    case E::CredentialNotWanted:
        return caller(400, "auth_scheme none takes no credential");
    case E::UnknownDefinition:
        return caller(400, "allowed_definitions names a definition this server does not ship");
    case E::DuplicateDefinition:
        return caller(400, "allowed_definitions names a definition twice");
    case E::TooManyDefinitions:
        return caller(400, "allowed_definitions is limited to 256 entries");
    case E::AuthHeaderClash:
        return caller(400, "api_key_header is also a header of an allowed definition");
    case E::BadQuotaGroup:
        return caller(400, "quota_group must be empty or a lower-case identifier of at most 64 "
                           "characters");
    case E::BadTls:
        return caller(400, "tls settings are not valid: set a CA bundle, a pin, a client "
                           "certificate or min_version 1.3, or send null");
    case E::TlsRequired:
        return caller(409, "the connection has TLS settings and the body does not state them",
                      "send tls with the settings to keep, or null to remove them");
    case E::BadClientKey:
        return caller(400, "the client certificate or key cannot be used on this server");
    case E::ClientKeyUnavailable:
        return {409, "the client key of this connection cannot be used",
                "put the key file the connection names on this server, readable by the server's "
                "account only and matching the certificate, or replace the pair, then test again",
                false, false};
    case E::ClientCertificateExpired:
        return {409,
                "the client certificate of this connection has expired or is not yet valid",
                "replace the connection with a current certificate, then test again", false, false};
    case E::SlugImmutable:
        return caller(400, "slug cannot be changed");
    case E::SlugTaken:
        return caller(409, "slug is already used by another connection");
    case E::TooManyConnections:
        return caller(409, "the connection limit is reached");
    case E::Changed:
        return caller(409, "the connection has changed since it was read",
                      "read the connection and resend with its current revision numbers");
    case E::NextMissing:
        return caller(409, "no staged credential",
                      "read the connection to see whether a credential is staged");
    case E::NextUnusable:
        // One answer for every cause, so a caller learns nothing about why. Not a caller fault:
        // the stored value is what failed, so the audit result is "failure". The key rotation
        // comes first in the advice: a discard drops a healthy staged credential.
        return {409, "the staged credential cannot be used; stage it again",
                "if the encryption key was rotated on another server, make sure this server's keys "
                "directory holds the new key file, restart this server, then try again; "
                "otherwise check the connection's host, token endpoint, CA bundle and key pins "
                "against a trusted source before sending the credential again, then stage it "
                "again or discard it",
                false, false};
    case E::CurrentUnusable:
        // The key rotation comes first in the advice: a replace drops a healthy staged credential.
        // Stage only: the current credential is missing, does not open or was sealed for another
        // destination. One answer for the three causes, and not a caller fault.
        return {409,
                "the current credential cannot be used for the destination this connection names; "
                "nothing was staged",
                "if the encryption key was rotated on another server, make sure this server's keys "
                "directory holds the new key file, restart this server and stage again; otherwise "
                "check the connection's host, token endpoint, CA bundle and key pins against a "
                "trusted source before sending the credential again, then replace the connection "
                "with its credential",
                false, false};
    case E::TestNotSupported:
        return caller(
            409, "the connection's auth_scheme has no token endpoint to test a credential against");
    case E::TestTooSoon:
        // The retry time is the denial's own, which the route sets; this answer carries none.
        return {429,
                "a credential test of this connection ran within the last minute or is running",
                "wait for the time given, then test again", false, true};
    case E::TestBusy:
        return {503,
                "the server is already running as many credential tests as it allows",
                {},
                true,
                false};
    case E::NotFound:
        return caller(404, "no such outbound connection");
    case E::StoreUnavailable:
    case E::CredentialUnavailable: // never returned by a REST write; the sender's codes
    case E::CredentialMismatch:
    case E::CredentialMissing:
        return store_unavailable;
    case E::DbError:
        return {503, "the outbound connection store failed",
                "read the connection to see its current state", true, false};
    case E::kCount:
        break;
    }
    return store_unavailable;
}

namespace {

[[nodiscard]] HostVerdict judge_origin(const std::string& authority, net::LookupFn lookup,
                                       const std::shared_ptr<net::ResolverPool>& pool,
                                       const AddressRules* rules) {
    const auto vetted =
        vet_delivery_destination("https://" + authority, DestinationPolicy::public_only(),
                                 kHostLookupTimeout, std::move(lookup), pool, rules);
    switch (vetted.verdict) {
    case DestinationVerdict::Allow:
        return HostVerdict::Allowed;
    case DestinationVerdict::Refused:
        return HostVerdict::Refused;
    case DestinationVerdict::ResolverBusy:
        return HostVerdict::Busy;
    case DestinationVerdict::OwnAddressesUnknown:
        return HostVerdict::OwnAddressesUnknown;
    case DestinationVerdict::Unresolved:
        break;
    }
    return HostVerdict::Unresolved;
}

} // namespace

HostVerdict judge_host(const ConnectionSpec& spec, net::LookupFn lookup,
                       const std::shared_ptr<net::ResolverPool>& pool, const AddressRules* rules) {
    return judge_origin(host_port_of(spec), std::move(lookup), pool, rules);
}

HostVerdict judge_token_host(const ConnectionSpec& spec, net::LookupFn lookup,
                             const std::shared_ptr<net::ResolverPool>& pool,
                             const AddressRules* rules) {
    return judge_origin(host_port(spec.oauth.token_host, spec.oauth.token_port), std::move(lookup),
                        pool, rules);
}

bool oauth_credential_must_be_resent(const ConnectionSpec& stored,
                                     const ConnectionSpec& replacement) noexcept {
    return stored.auth == AuthScheme::OAuth2ClientCredentials &&
           replacement.auth == AuthScheme::OAuth2ClientCredentials &&
           stored.oauth.client_auth != OAuthClientAuth::Basic &&
           replacement.oauth.client_auth == OAuthClientAuth::Basic;
}

nlohmann::json connection_view(const Connection& c, const DefinitionCatalogue& catalogue) {
    json allowed = json::array();
    for (const auto& ref : c.spec.allowed)
        allowed.push_back(json{{"pack", ref.pack},
                               {"definition_id", ref.id},
                               {"available", catalogue.find(ref.pack, ref.id) != nullptr}});
    json view{{"id", c.id},
              {"slug", c.spec.slug},
              {"host", c.spec.host},
              {"port", c.spec.port},
              {"path_prefix", c.spec.path_prefix},
              {"auth_scheme", std::string{name(c.spec.auth)}},
              {"api_key_header", c.spec.api_key_header},
              {"quota_group", c.spec.quota_group},
              {"has_credential", c.spec.auth != AuthScheme::None},
              {"paused", c.paused},
              {"revision", c.revision},
              {"has_next_credential", c.next_staged_at.has_value()},
              {"next_staged_at", c.next_staged_at ? json(*c.next_staged_at) : json(nullptr)},
              {"next_revision", c.next_revision},
              {"allowed_definitions", std::move(allowed)},
              {"created_at", c.created_at},
              {"updated_at", c.updated_at}};
    view["tls"] = tls_json(c.spec.tls);
    if (c.spec.auth == AuthScheme::OAuth2ClientCredentials)
        view["oauth"] = oauth_json(c.spec.oauth);
    return view;
}

nlohmann::json connection_projection(const Connection& c) {
    return json{{"id", c.id},
                {"slug", c.spec.slug},
                {"paused", c.paused},
                {"auth_scheme", std::string{name(c.spec.auth)}},
                {"origin", "https://" + host_port_of(c.spec)},
                {"quota_group", c.spec.quota_group},
                {"tls", tls_projection(c.spec.tls)},
                {"allowed_definitions", definitions_json(c.spec.allowed)}};
}

std::string connection_audit_detail(std::string_view cid, const ConnectionSpec& spec,
                                    CredentialChange credential, const ConnectionSpec* before) {
    const char* change = credential == CredentialChange::Set       ? "set"
                         : credential == CredentialChange::Kept    ? "kept"
                         : credential == CredentialChange::Removed ? "removed"
                                                                   : "none";
    std::string out = "cid=" + std::string{cid} + " slug=" + audit_token(spec.slug) + " " +
                      url_audit_detail("https://" + host_port_of(spec) + spec.path_prefix) +
                      " auth=" + std::string{name(spec.auth)};
    if (spec.auth == AuthScheme::OAuth2ClientCredentials)
        out += oauth_audit_detail(spec.oauth);
    out += " tls=" + tls_audit_words(spec.tls);
    if (before != nullptr && before->tls != spec.tls)
        out += " tls_before=" + tls_audit_words(before->tls);
    out += std::string{" credential="} + change +
           " definitions=" + std::to_string(spec.allowed.size()) +
           " quota_group=" + audit_token(spec.quota_group);
    if (before != nullptr)
        out += " added=" + difference(spec.allowed, before->allowed) +
               " removed=" + difference(before->allowed, spec.allowed);
    return out;
}

std::string credential_audit_detail(std::string_view cid, const ConnectionSpec& spec,
                                    std::optional<std::int64_t> revision,
                                    std::int64_t next_revision) {
    std::string out = "cid=" + std::string{cid} + " slug=" + audit_token(spec.slug) +
                      " auth=" + std::string{name(spec.auth)};
    if (revision)
        out += " revision=" + std::to_string(*revision);
    out += " next_revision=" + std::to_string(next_revision);
    return out;
}

std::string credential_success_detail(std::string_view attempted,
                                      const CredentialNumbers& numbers) {
    return std::string{attempted} + " new_revision=" + std::to_string(numbers.revision) +
           " new_next_revision=" + std::to_string(numbers.next_revision);
}

std::string credential_test_detail(std::string_view attempted, const TrialResult& outcome) {
    std::string out{attempted};
    out += " test_result=";
    out += outcome.result;
    out += " status_class=";
    out += outcome.status_class;
    return out;
}

nlohmann::json credential_test_view(std::int64_t id, const CredentialNumbers& tested,
                                    const TrialResult& outcome) {
    return json{{"id", id},
                {"revision", tested.revision},
                {"next_revision", tested.next_revision},
                {"result", std::string{outcome.result}},
                {"status_class", std::string{outcome.status_class}}};
}

std::string refusal_audit_detail(std::string_view cid, std::string_view reason,
                                 std::string_view slug) {
    std::string out = "cid=" + std::string{cid} + " reason=" + std::string{reason};
    if (!slug.empty())
        out += " slug=" + audit_token(slug.substr(0, kAuditSlugBytes));
    return out;
}

} // namespace yuzu::server::outbound
