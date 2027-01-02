#pragma once

/// @file outbound_client_identity.hpp
/// Our client certificate and its private key, built for one send. The settings of a connection
/// (outbound_tls.hpp) hold the certificate chain and the NAME of a key file; this file reads that
/// file, checks it against the certificate and hands the transport an object that holds the pair.
///
/// Nothing is cached: every load opens the key file again, so a key that was replaced or removed is
/// seen by the next attempt. The identity is built for one attempt, used and freed. The key is read
/// into a wiping buffer and parsed into OpenSSL's own object. Yuzu makes no other copy of its
/// bytes; the copies OpenSSL makes while it works are freed without being wiped. A passphrase is
/// never asked for. A log line holds the key's name and a fixed cause word, nothing else: not the
/// path, not OpenSSL's error text, not the certificate.
///
/// A pair that loads can be put on a TLS client context: the load tries it on a scratch context and
/// refuses it when the library will not use it (for example an intermediate with a weak key).
///
/// The read of the key file is bounded (kKeyReadBound). A read that does not return in time is
/// refused as a timeout and its source takes no other read until that one returns.
///
/// No OpenSSL header is included here: the transport interface includes this file.

#include "outbound_tls.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

struct ssl_ctx_st; // OpenSSL's SSL_CTX

namespace yuzu::server {
class SecureBuffer;
enum class StrictKeyFault : std::uint8_t;
} // namespace yuzu::server

namespace yuzu::server::outbound {

/// Why an identity could not be built. `kCount` is the number of codes, not a code.
enum class ClientIdentityFault : std::uint8_t {
    /// The key file is missing, unsafe, too large, unreadable or not read in time; protected by a
    /// passphrase; not a supported key; not the key of the certificate; a pair the TLS library will
    /// not use; or the identity could not be built at all.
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
    /// An identity that holds nothing: apply_client_identity refuses it. A load never returns one;
    /// a unit test makes one to drive that refusal.
    ClientIdentity() noexcept;

    std::unique_ptr<ClientIdentityState> state_;

    friend class FileClientIdentitySource;
    friend struct ClientIdentityTestAccess;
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

/// The longest a read of one key file may take, and the longest a load waits for the read of
/// another load of the same source.
inline constexpr std::chrono::milliseconds kKeyReadBound{5000};

/// Reads `<folder>/<name>.key` through FileKeyProvider::load_key_strict, on a worker thread.
///
/// The caller waits at most `bound` for the slot and the read together. A read that is still
/// running when its caller gives up keeps the slot until it returns; while it does, every other
/// load of this source is refused at once, so a queue of requests for one key does not hold a
/// worker for the bound each. A read that returns late is dropped and its buffer wiped.
class FileClientIdentitySource final : public ClientIdentitySource {
public:
    /// Seconds since the epoch.
    using ClockFn = std::function<std::int64_t()>;
    /// Reads the key file of one name. Runs on the worker thread, which owns a copy of this
    /// function: it must not use anything that its own captures do not keep alive.
    using KeyReadFn =
        std::function<std::expected<SecureBuffer, StrictKeyFault>(std::string_view key_name)>;

    /// `clock` empty: the system clock. `reader` empty: the strict read of `folder`. Production
    /// passes neither `reader` nor `bound`; they are seams for the unit tests.
    explicit FileClientIdentitySource(std::filesystem::path folder, ClockFn clock = {},
                                      KeyReadFn reader = {},
                                      std::chrono::milliseconds bound = kKeyReadBound);
    ~FileClientIdentitySource() override;
    FileClientIdentitySource(const FileClientIdentitySource&) = delete;
    FileClientIdentitySource& operator=(const FileClientIdentitySource&) = delete;

    [[nodiscard]] std::expected<ClientIdentityPtr, ClientIdentityFault>
    load(const TlsSettings& settings) const override;

private:
    /// The slot of the one read that may run, shared with the worker; defined in the .cpp.
    struct ReadSlot;

    /// The bytes of the key file `name`, or the fixed cause word of the refusal.
    [[nodiscard]] std::expected<SecureBuffer, std::string_view>
    read_key(std::string_view name) const;

    std::shared_ptr<const KeyReadFn> reader_;
    std::shared_ptr<ReadSlot> slot_;
    std::chrono::milliseconds bound_;
    ClockFn clock_;
};

/// Puts our certificate, its chain and its key on a client's context, and reads them back. False
/// when any step fails; the caller must then not send.
[[nodiscard]] bool apply_client_identity(ssl_ctx_st* ctx, const ClientIdentity& identity) noexcept;

/// May this request go out? The settings name a client certificate exactly when an identity is
/// there: a request whose settings name a certificate but has no identity is not sent, and neither
/// is one with an identity and no certificate named. (Whether a vendor is shown the certificate
/// is its own choice: it must ask for one.)
[[nodiscard]] bool client_identity_present(const std::optional<TlsSettings>& tls,
                                           const ClientIdentityPtr& identity) noexcept;

} // namespace yuzu::server::outbound
