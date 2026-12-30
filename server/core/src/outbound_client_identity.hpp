#pragma once

/// @file outbound_client_identity.hpp
/// Our client certificate and its private key, built for one send. The settings of a connection
/// (outbound_tls.hpp) hold the certificate chain and the NAME of a key file; this file reads that
/// file, checks it against the certificate and hands the transport an object that holds the pair.
///
/// Nothing is cached: every load opens the key file again, so a key that was replaced or removed is
/// seen by the next attempt. The identity is built for one attempt, used and freed. The key is read
/// into a wiping buffer and parsed into OpenSSL's own object; no other copy of its bytes is made,
/// and a passphrase is never asked for. A log line holds the key's name and a fixed cause word,
/// nothing else: not the path, not OpenSSL's error text, not the certificate.
///
/// No OpenSSL header is included here: the transport interface includes this file.

#include "outbound_tls.hpp"

#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

struct ssl_ctx_st; // OpenSSL's SSL_CTX

namespace yuzu::server {
class FileKeyProvider;
}

namespace yuzu::server::outbound {

/// Why an identity could not be built. `kCount` is the number of codes, not a code.
enum class ClientIdentityFault : std::uint8_t {
    /// The key file is missing, unsafe, too large or unreadable; protected by a passphrase; not a
    /// supported key; not the key of the certificate; or the identity could not be built at all.
    KeyUnavailable,
    /// `now` is outside the validity of our certificate. Judged first, before the file is opened.
    CertificateExpired,
    kCount,
};

/// Stable name of a fault, as an audit or a hold reason writes it; "unknown" outside the enum.
[[nodiscard]] constexpr std::string_view name(ClientIdentityFault f) noexcept {
    switch (f) {
    case ClientIdentityFault::KeyUnavailable:
        return "client_key_unavailable";
    case ClientIdentityFault::CertificateExpired:
        return "client_certificate_expired";
    case ClientIdentityFault::kCount:
        break;
    }
    return "unknown";
}

/// What an identity holds; defined with OpenSSL in outbound_client_identity.cpp.
struct ClientIdentityState;

/// Our certificate, its chain and its key. Opaque and immutable; it frees them when it ends.
class ClientIdentity {
public:
    ~ClientIdentity();
    ClientIdentity(const ClientIdentity&) = delete;
    ClientIdentity& operator=(const ClientIdentity&) = delete;
    ClientIdentity(ClientIdentity&&) = delete;
    ClientIdentity& operator=(ClientIdentity&&) = delete;

private:
    explicit ClientIdentity(std::unique_ptr<ClientIdentityState> state) noexcept;

    std::unique_ptr<ClientIdentityState> state_;

    friend class FileClientIdentitySource;
    friend bool apply_client_identity(ssl_ctx_st*, const ClientIdentity&) noexcept;
};

using ClientIdentityPtr = std::shared_ptr<const ClientIdentity>;

/// Where an identity comes from.
class ClientIdentitySource {
public:
    virtual ~ClientIdentitySource() = default;

    /// Reads the key file and builds the identity of `settings` for one attempt. Nothing is cached.
    /// `settings` must name a client certificate; anything less is KeyUnavailable.
    [[nodiscard]] virtual std::expected<ClientIdentityPtr, ClientIdentityFault>
    load(const TlsSettings& settings) const = 0;
};

/// The folder of client keys, inside the folder of the server's CA files. It is not the folder of
/// the CA root key or of the keys that encrypt stored secrets: a connection can name only a file
/// of this one.
inline constexpr std::string_view kClientKeyFolder = "outbound-client-keys";

/// Reads `<folder>/<name>.key` through FileKeyProvider::load_key_strict.
class FileClientIdentitySource final : public ClientIdentitySource {
public:
    /// Seconds since the epoch.
    using ClockFn = std::function<std::int64_t()>;

    /// `clock` empty: the system clock.
    explicit FileClientIdentitySource(std::filesystem::path folder, ClockFn clock = {});
    ~FileClientIdentitySource() override;
    FileClientIdentitySource(const FileClientIdentitySource&) = delete;
    FileClientIdentitySource& operator=(const FileClientIdentitySource&) = delete;

    [[nodiscard]] std::expected<ClientIdentityPtr, ClientIdentityFault>
    load(const TlsSettings& settings) const override;

private:
    std::unique_ptr<FileKeyProvider> keys_;
    ClockFn clock_;
};

/// Puts our certificate, its chain and its key on a client's context, and reads them back. False
/// when any step fails; the caller must then not send.
[[nodiscard]] bool apply_client_identity(ssl_ctx_st* ctx, const ClientIdentity& identity) noexcept;

/// May this request go out? The settings name a client certificate exactly when an identity is
/// there: a certificate with no identity would go out without it, and an identity with no
/// certificate named would present one the connection does not have.
[[nodiscard]] bool client_identity_present(const std::optional<TlsSettings>& tls,
                                           const ClientIdentityPtr& identity) noexcept;

} // namespace yuzu::server::outbound
