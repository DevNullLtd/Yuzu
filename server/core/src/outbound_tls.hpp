#pragma once

/// @file outbound_tls.hpp
/// The TLS settings of an outbound connection: which certificate authorities it trusts, which
/// server keys it accepts, the lowest protocol version it speaks and the client certificate it
/// presents, with the NAME of the file that holds its private key. They are public data, never a
/// secret: the key itself is never part of them. The rules here are pure: no I/O, no DNS, no clock.
///
/// A custom CA bundle replaces the operating system's trust store for that connection: it can
/// accept a server the system store refuses. A key pin is checked in addition to the certificate
/// chain and the host name, and the version floor only raises the lowest version, so those two
/// narrow what a send accepts. No setting allows a version below TLS 1.2.
///
/// No httplib or OpenSSL header is included here: the connection rules, the store and the
/// transport interface all include this file. outbound_tls.cpp uses OpenSSL; outbound_transport.cpp
/// applies the settings to a client.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct ssl_st; // OpenSSL's SSL

namespace yuzu::server::outbound {

/// Largest custom CA bundle, in bytes of PEM text.
inline constexpr std::size_t kMaxCaBundleBytes = 24u * 1024;
/// Most certificates in a custom CA bundle.
inline constexpr std::size_t kMaxCaCertificates = 12;
/// Most key pins of one connection.
inline constexpr std::size_t kMaxSpkiPins = 8;
/// Length of one key pin: the Base64 text of a SHA-256 value, with its one `=`.
inline constexpr std::size_t kSpkiPinChars = 44;
/// Largest client certificate chain, in bytes of PEM text.
inline constexpr std::size_t kMaxClientChainBytes = 12u * 1024;
/// Most certificates in a client chain: ours, then its intermediates.
inline constexpr std::size_t kMaxClientChainCertificates = 4;
/// Longest key name.
inline constexpr std::size_t kMaxClientKeyNameChars = 64;

/// The lowest TLS version a connection accepts.
enum class TlsFloor : std::uint8_t { Tls12, Tls13 };

/// Stable name of a floor: "1.2" or "1.3"; "unknown" outside the enum.
[[nodiscard]] constexpr std::string_view name(TlsFloor v) noexcept {
    switch (v) {
    case TlsFloor::Tls12:
        return "1.2";
    case TlsFloor::Tls13:
        return "1.3";
    }
    return "unknown";
}

/// The floor named `text`, or nullopt.
[[nodiscard]] constexpr std::optional<TlsFloor>
tls_floor_from_name(std::string_view text) noexcept {
    for (const auto v : {TlsFloor::Tls12, TlsFloor::Tls13}) {
        if (name(v) == text)
            return v;
    }
    return std::nullopt;
}

/// The TLS settings of one connection. At least one member differs from its default
/// (validate_tls): a connection without settings has no TlsSettings at all.
struct TlsSettings {
    /// "" (the operating system's trust store) or a canonical bundle (canonical_ca_bundle).
    std::string ca_pem;
    /// Canonical pins (canonical_pins): SHA-256 of the server certificate's SubjectPublicKeyInfo.
    /// Empty: any key. Otherwise the server's own certificate must match one of them.
    std::vector<std::string> spki_pins;
    TlsFloor min_version = TlsFloor::Tls12;
    /// "" or a canonical chain (canonical_client_chain): our certificate, then its intermediates.
    std::string client_cert_pem;
    /// "" or the name of a key file (is_client_key_name). Never a path and never a key. Set exactly
    /// when client_cert_pem is.
    std::string client_key;
    bool operator==(const TlsSettings&) const = default;

    /// Is the set of servers this connection accepts narrowed (a CA bundle or a pin)? These are the
    /// settings a sealed credential is bound to.
    [[nodiscard]] bool narrows_trust() const noexcept {
        return !ca_pem.empty() || !spki_pins.empty();
    }

    /// Does the connection present a client certificate (either member set)? The client members
    /// do not decide who receives a credential, so narrows_trust() and tls_trust_digest() leave
    /// them out.
    [[nodiscard]] bool has_client_certificate() const noexcept {
        return !client_cert_pem.empty() || !client_key.empty();
    }
};

/// Why settings were refused. `kCount` is the number of codes, not a code.
enum class TlsFault : std::uint8_t {
    CaTooLarge,        ///< over kMaxCaBundleBytes
    CaNotCertificates, ///< empty, not PEM, or text or a block that is not a certificate
    CaTooMany,         ///< over kMaxCaCertificates
    CaNotAuthority,    ///< a certificate that is not a certificate authority
    PinMalformed,      ///< not the canonical Base64 text of 32 bytes
    PinDuplicate,
    PinsTooMany,  ///< over kMaxSpkiPins
    NotCanonical, ///< a stored value that differs from its canonical form
    Empty,        ///< every member is at its default
    ClientChainTooLarge,        ///< over kMaxClientChainBytes
    ClientChainNotCertificates, ///< empty, not PEM, or text or a block that is not a certificate
    ClientChainTooMany,         ///< over kMaxClientChainCertificates
    ClientCertificateUnusable,  ///< ours is not for client use, its key is weak or unsupported, or a
                                ///< certificate that is not self-signed has a signature under 112 bits
    ClientChainOrder,           ///< a later one is not an authority, or did not sign the one before
    ClientKeyName,              ///< not a key name
    ClientPairIncomplete,       ///< the certificate or the key name is set without the other
    kCount,
};

/// The bundle re-encoded: the same certificates in the same order, one PEM block each, with nothing
/// between them. White space around the blocks is accepted; any other text, any other PEM block (a
/// private key, for one), an encrypted block and trailing bytes inside a block are refused. Both
/// the input and the canonical text are held to kMaxCaBundleBytes. A refusal never repeats the
/// input. Expiry is not judged: a send checks it.
[[nodiscard]] std::expected<std::string, TlsFault> canonical_ca_bundle(std::string_view pem);

/// The client chain re-encoded as canonical_ca_bundle does, held to kMaxClientChainBytes and
/// kMaxClientChainCertificates. The first certificate is ours: it must be allowed for client use
/// (no key usage or extended key usage that excludes it) and carry an RSA key of 2048 bits or more,
/// an EC key on P-256, P-384 or P-521, or an Ed25519 key. Each later certificate must be an
/// authority that signed the one before it. Every certificate that is not self-signed must carry a
/// signature of at least 112 security bits (SHA-1 and MD5 have fewer). Expiry is not judged: the
/// loader of the identity has the clock. A refusal never repeats the input.
[[nodiscard]] std::expected<std::string, TlsFault> canonical_client_chain(std::string_view pem);

/// Is `name` a key name: 1 to kMaxClientKeyNameChars characters of [a-z0-9_-], the first not `_`
/// or `-`?
[[nodiscard]] bool is_client_key_name(std::string_view name) noexcept;

/// The pins sorted, each checked to be the one Base64 spelling of 32 bytes. Refuses an empty text,
/// a duplicate and more than kMaxSpkiPins. An empty list is returned as it is.
[[nodiscard]] std::expected<std::vector<std::string>, TlsFault>
canonical_pins(std::vector<std::string> pins);

/// The first fault of `settings`, or nullopt. Values must already be canonical.
[[nodiscard]] std::optional<TlsFault> validate_tls(const TlsSettings& settings);

/// validate_tls for settings read back from storage: the same rules, except that the certificates
/// of the client chain are not judged for key type and size, client use, order or signature. Those
/// are the policy of a write. A stored chain that the write rules refuse is a chain in canonical
/// form, and the loader of the identity refuses it when the connection sends.
[[nodiscard]] std::optional<TlsFault> validate_stored_tls(const TlsSettings& settings);

/// Lower-case hex SHA-256 over the CA bundle and the pins of `settings`, each written with its
/// length, so two different sets never give the same input. The version floor is not part of it.
/// nullopt when the digest cannot be computed: a caller must refuse, never go on without it.
[[nodiscard]] std::optional<std::string> tls_trust_digest(const TlsSettings& settings);

/// What a read shows of one CA certificate.
struct CaCertificateInfo {
    std::string sha256;         ///< lower-case hex SHA-256 of the DER certificate
    std::int64_t not_after = 0; ///< seconds since the epoch
};

/// One entry per certificate of a canonical bundle, in order; empty when it cannot be read.
[[nodiscard]] std::vector<CaCertificateInfo> describe_ca_bundle(std::string_view pem);

/// What a read shows of our client certificate (the first of the chain).
struct ClientCertificateInfo {
    std::string sha256;          ///< lower-case hex SHA-256 of the DER certificate
    std::int64_t not_before = 0; ///< seconds since the epoch
    std::int64_t not_after = 0;  ///< seconds since the epoch
};

/// Our certificate of a canonical chain; nullopt when it cannot be read.
[[nodiscard]] std::optional<ClientCertificateInfo> describe_client_certificate(std::string_view pem);

/// Does the key of the peer's own certificate match one of `pins`? False when there is no
/// certificate or anything fails. Judges the key only: the caller must still have the chain and
/// the host name checked.
[[nodiscard]] bool peer_key_is_pinned(const ssl_st* session,
                                      const std::vector<std::string>& pins) noexcept;

} // namespace yuzu::server::outbound
