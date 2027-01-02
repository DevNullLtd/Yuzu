/// @file outbound_tls.cpp
/// The TLS settings of an outbound connection (outbound_tls.hpp): the strict reader of a custom CA
/// bundle and of a client certificate chain, the pin rules, the trust digest and the check of a
/// connected peer's key.
///
/// WHAT THE BUNDLE READER ACCEPTS. Only blocks that start with the exact `BEGIN CERTIFICATE` line,
/// separated by white space. Each block is read by itself, so text between blocks, a second marker
/// inside a block, a header line, another PEM label (a private key, for one) and trailing bytes
/// after the certificate's DER all end the read. A private key block is never decoded: the reader
/// stops at its label. What it returns is built from the DER it verified, one block per
/// certificate, so the same bundle always has the same text. The client chain is read the same
/// way, under its own limits and without the authority rule for its first certificate.
///
/// PASSWORDS. A block is read with `PEM_bytes_read_bio` and a callback that returns -1. OpenSSL
/// reads a return of 0 as an empty password and decrypts with it, so only a negative value is a
/// refusal: a block encrypted under an empty password is refused with the others, and nothing
/// can ask for a password.
///
/// ERRORS. OpenSSL's error queue is cleared on every way out of a public function here, so no
/// error of this module is left for a later caller to read, and no error text is kept or logged.
/// A refusal is a code, never the input.

#include "outbound_tls.hpp"

#include "outbound_sha256.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::outbound {
namespace {

/// Clears this thread's OpenSSL error queue when it goes out of scope.
class ErrorQueueGuard {
public:
    ErrorQueueGuard() noexcept = default;
    ~ErrorQueueGuard() { ERR_clear_error(); }
    ErrorQueueGuard(const ErrorQueueGuard&) = delete;
    ErrorQueueGuard& operator=(const ErrorQueueGuard&) = delete;
};

struct BioFree {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;

struct X509Free {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
using X509Ptr = std::unique_ptr<X509, X509Free>;

struct Asn1TimeFree {
    void operator()(ASN1_TIME* t) const noexcept { ASN1_TIME_free(t); }
};
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeFree>;

/// The buffers `PEM_bytes_read_bio` hands out. The data buffer is cleansed before it is freed.
class PemBytes {
public:
    PemBytes() noexcept = default;
    ~PemBytes() {
        OPENSSL_free(name);
        OPENSSL_clear_free(data, static_cast<std::size_t>(len));
    }
    PemBytes(const PemBytes&) = delete;
    PemBytes& operator=(const PemBytes&) = delete;

    unsigned char* data = nullptr;
    long len = 0;
    char* name = nullptr;
};

/// Cleanses a string's bytes when it goes out of scope.
class CleanseOnExit {
public:
    explicit CleanseOnExit(std::string& s) noexcept : s_(s) {}
    ~CleanseOnExit() { OPENSSL_cleanse(s_.data(), s_.size()); }
    CleanseOnExit(const CleanseOnExit&) = delete;
    CleanseOnExit& operator=(const CleanseOnExit&) = delete;

private:
    std::string& s_;
};

/// The password callback of every PEM read. A negative return refuses the read; 0 would be an
/// empty password.
int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {
    return -1;
}

inline constexpr std::string_view kBegin = "-----BEGIN CERTIFICATE-----";
inline constexpr std::string_view kEnd = "-----END CERTIFICATE-----";
inline constexpr std::string_view kBeginPrefix = "-----BEGIN";
inline constexpr std::int64_t kSecondsPerDay = 86400;

[[nodiscard]] constexpr bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

[[nodiscard]] std::string hex_lower(const Sha256Digest& digest) {
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (const auto b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

/// What one certificate of a bundle is, once read.
struct Entry {
    std::string pem;             ///< its canonical block
    std::string sha256;          ///< lower-case hex SHA-256 of its DER
    std::int64_t not_before = 0; ///< seconds since the epoch
    std::int64_t not_after = 0;  ///< seconds since the epoch
    X509Ptr cert;                ///< the certificate, read from the DER it was written from
};

/// Seconds since the epoch of a certificate time; false when it cannot be read.
[[nodiscard]] bool epoch_seconds(const ASN1_TIME* t, std::int64_t& out) {
    const Asn1TimePtr epoch{ASN1_TIME_set(nullptr, 0)};
    int days = 0;
    int seconds = 0;
    if (!epoch || !t || ASN1_TIME_diff(&days, &seconds, epoch.get(), t) != 1)
        return false;
    out = static_cast<std::int64_t>(days) * kSecondsPerDay + seconds;
    return true;
}

/// The limits and fault codes of one kind of bundle.
struct BundleRules {
    std::size_t max_bytes;
    std::size_t max_certificates;
    bool require_authority; ///< every certificate must be a certificate authority
    TlsFault too_large;
    TlsFault not_certificates;
    TlsFault too_many;
};
inline constexpr BundleRules kCaRules{
    kMaxCaBundleBytes,   kMaxCaCertificates,           true,
    TlsFault::CaTooLarge, TlsFault::CaNotCertificates, TlsFault::CaTooMany};
inline constexpr BundleRules kClientRules{
    kMaxClientChainBytes,
    kMaxClientChainCertificates,
    false,
    TlsFault::ClientChainTooLarge,
    TlsFault::ClientChainNotCertificates,
    TlsFault::ClientChainTooMany};

/// One block: the text from its BEGIN line to its END line.
[[nodiscard]] std::expected<Entry, TlsFault> read_block(std::string_view block,
                                                        bool require_authority) {
    // The reader wants a final line end after the END line; the copy carries it. The block is
    // sized for it first, so the text is never moved to a larger block that is freed unwiped.
    std::string text;
    text.reserve(block.size() + 1);
    text.append(block);
    text.push_back('\n');
    const CleanseOnExit cleanse(text);
    const BioPtr in{BIO_new_mem_buf(text.data(), static_cast<int>(text.size()))};
    if (!in)
        return std::unexpected(TlsFault::CaNotCertificates);

    PemBytes pem;
    if (PEM_bytes_read_bio(&pem.data, &pem.len, &pem.name, "CERTIFICATE", in.get(), refuse_password,
                           nullptr) != 1 ||
        pem.len <= 0 || BIO_pending(in.get()) != 0)
        return std::unexpected(TlsFault::CaNotCertificates);

    // The whole DER must be one certificate: nothing is left after it.
    const unsigned char* cursor = pem.data;
    X509Ptr cert{d2i_X509(nullptr, &cursor, pem.len)};
    if (!cert || cursor != pem.data + pem.len)
        return std::unexpected(TlsFault::CaNotCertificates);
    if (require_authority && X509_check_ca(cert.get()) == 0)
        return std::unexpected(TlsFault::CaNotAuthority);

    Entry entry;

    // The digest is of the DER the library itself writes for this certificate: it is the form
    // httplib's own store reports for it, so the two agree.
    const int der_size = i2d_X509(cert.get(), nullptr);
    if (der_size <= 0)
        return std::unexpected(TlsFault::CaNotCertificates);
    std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
    unsigned char* der_end = der.data();
    if (i2d_X509(cert.get(), &der_end) != der_size)
        return std::unexpected(TlsFault::CaNotCertificates);
    // `unsigned char` bytes viewed as `char`: the view ends with `der`.
    const auto digest =
        sha256_bytes(std::string_view(reinterpret_cast<const char*>(der.data()), der.size()));
    if (!digest)
        return std::unexpected(TlsFault::CaNotCertificates);
    entry.sha256 = hex_lower(*digest);

    if (!epoch_seconds(X509_get0_notAfter(cert.get()), entry.not_after) ||
        !epoch_seconds(X509_get0_notBefore(cert.get()), entry.not_before))
        return std::unexpected(TlsFault::CaNotCertificates);

    // Written again from the verified DER, so the text is canonical.
    const BioPtr out{BIO_new(BIO_s_mem())};
    if (!out || PEM_write_bio(out.get(), "CERTIFICATE", "", pem.data, pem.len) <= 0)
        return std::unexpected(TlsFault::CaNotCertificates);
    char* written = nullptr;
    const long written_size = BIO_get_mem_data(out.get(), &written);
    if (written_size <= 0 || written == nullptr)
        return std::unexpected(TlsFault::CaNotCertificates);
    entry.pem.assign(written, static_cast<std::size_t>(written_size));
    entry.cert = std::move(cert);
    return entry;
}

/// Every certificate of a bundle in order, or the first fault. The size is bounded before any
/// parsing.
[[nodiscard]] std::expected<std::vector<Entry>, TlsFault> read_bundle(std::string_view pem,
                                                                      const BundleRules& rules) {
    if (pem.size() > rules.max_bytes)
        return std::unexpected(rules.too_large);
    std::vector<Entry> entries;
    std::size_t pos = 0;
    for (;;) {
        while (pos < pem.size() && is_space(pem[pos]))
            ++pos;
        if (pos == pem.size())
            break;
        if (!pem.substr(pos).starts_with(kBegin))
            return std::unexpected(rules.not_certificates);
        const auto end = pem.find(kEnd, pos + kBegin.size());
        if (end == std::string_view::npos)
            return std::unexpected(rules.not_certificates);
        const auto stop = end + kEnd.size();
        const auto block = pem.substr(pos, stop - pos);
        if (block.find(kBeginPrefix, kBegin.size()) != std::string_view::npos)
            return std::unexpected(rules.not_certificates);
        auto entry = read_block(block, rules.require_authority);
        if (!entry)
            return std::unexpected(entry.error() == TlsFault::CaNotCertificates
                                       ? rules.not_certificates
                                       : entry.error());
        if (entries.size() == rules.max_certificates)
            return std::unexpected(rules.too_many);
        entries.push_back(std::move(*entry));
        pos = stop;
    }
    if (entries.empty())
        return std::unexpected(rules.not_certificates);
    return entries;
}

/// The canonical text of a bundle read under `rules`. The canonical text has 64-column lines, so
/// it can be longer than a bundle within the limit. `read` receives the certificates when asked.
[[nodiscard]] std::expected<std::string, TlsFault>
canonical_bundle(std::string_view pem, const BundleRules& rules, std::vector<Entry>* read = nullptr) {
    auto entries = read_bundle(pem, rules);
    if (!entries)
        return std::unexpected(entries.error());
    std::string out;
    for (const auto& e : *entries)
        out += e.pem;
    if (out.size() > rules.max_bytes)
        return std::unexpected(rules.too_large);
    if (read != nullptr)
        *read = std::move(*entries);
    return out;
}

/// An RSA key of 2048 bits or more, an EC key on P-256, P-384 or P-521, or an Ed25519 key.
[[nodiscard]] bool is_supported_key(const EVP_PKEY* key) {
    switch (EVP_PKEY_get_base_id(key)) {
    case EVP_PKEY_RSA:
        return EVP_PKEY_get_bits(key) >= 2048;
    case EVP_PKEY_ED25519:
        return true;
    case EVP_PKEY_EC: {
        std::array<char, 32> group{};
        std::size_t length = 0;
        if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group.data(),
                                           group.size(), &length) != 1)
            return false;
        const std::string_view curve(group.data(), length);
        return curve == "prime256v1" || curve == "secp384r1" || curve == "secp521r1";
    }
    default:
        return false;
    }
}

/// The first fault of a client chain read in order: our certificate must be allowed for client use
/// with a supported key, each later one must be an authority that signed the one before, and every
/// certificate that is not self-signed must carry a signature of at least 112 security bits (a
/// SHA-1 or MD5 signature has fewer; a failed read of the signature refuses).
[[nodiscard]] std::optional<TlsFault> judge_client_chain(const std::vector<Entry>& chain) {
    X509* leaf = chain.front().cert.get();
    const EVP_PKEY* key = X509_get0_pubkey(leaf);
    if (key == nullptr || !is_supported_key(key) ||
        X509_check_purpose(leaf, X509_PURPOSE_SSL_CLIENT, 0) != 1)
        return TlsFault::ClientCertificateUnusable;
    for (std::size_t i = 1; i < chain.size(); ++i) {
        X509* issuer = chain[i].cert.get();
        X509* subject = chain[i - 1].cert.get();
        EVP_PKEY* issuer_key = X509_get0_pubkey(issuer);
        if (X509_check_ca(issuer) == 0 || X509_check_issued(issuer, subject) != X509_V_OK ||
            issuer_key == nullptr || X509_verify(subject, issuer_key) != 1)
            return TlsFault::ClientChainOrder;
    }
    int bits = 0;
    for (const auto& [pem, sha256, not_before, not_after, x] : chain)
        if (X509_self_signed(x.get(), 1) != 1 &&
            (X509_get_signature_info(x.get(), nullptr, nullptr, &bits, nullptr) != 1 || bits < 112))
            return TlsFault::ClientCertificateUnusable;
    return std::nullopt;
}

// ── Pins ─────────────────────────────────────────────────────────────────────

inline constexpr std::string_view kBase64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
inline constexpr std::size_t kPinFullGroups = 10; ///< 30 of the 32 bytes, 4 characters each
static_assert(kSpkiPinChars == kPinFullGroups * 4 + 4);

/// The one spelling of a SHA-256 value: standard alphabet, one `=`.
[[nodiscard]] std::string encode_pin(const Sha256Digest& d) {
    std::string out;
    out.reserve(kSpkiPinChars);
    for (std::size_t g = 0; g < kPinFullGroups; ++g) {
        const std::uint32_t v = (static_cast<std::uint32_t>(d[g * 3]) << 16) |
                                (static_cast<std::uint32_t>(d[g * 3 + 1]) << 8) |
                                static_cast<std::uint32_t>(d[g * 3 + 2]);
        out.push_back(kBase64[(v >> 18) & 0x3f]);
        out.push_back(kBase64[(v >> 12) & 0x3f]);
        out.push_back(kBase64[(v >> 6) & 0x3f]);
        out.push_back(kBase64[v & 0x3f]);
    }
    const std::uint32_t v =
        (static_cast<std::uint32_t>(d[30]) << 16) | (static_cast<std::uint32_t>(d[31]) << 8);
    out.push_back(kBase64[(v >> 18) & 0x3f]);
    out.push_back(kBase64[(v >> 12) & 0x3f]);
    out.push_back(kBase64[(v >> 6) & 0x3f]);
    out.push_back('=');
    return out;
}

/// The 6-bit value of a Base64 character, or -1.
[[nodiscard]] int base64_value(char c) noexcept {
    const auto at = kBase64.find(c);
    return at == std::string_view::npos ? -1 : static_cast<int>(at);
}

/// True when `text` is exactly what `encode_pin` writes for some value: 43 alphabet characters
/// and one `=`, with the unused bits of the last character zero.
[[nodiscard]] bool is_canonical_pin(std::string_view text) noexcept {
    if (text.size() != kSpkiPinChars || text.back() != '=')
        return false;
    for (std::size_t i = 0; i + 1 < text.size(); ++i) {
        if (base64_value(text[i]) < 0)
            return false;
    }
    return (base64_value(text[kSpkiPinChars - 2]) & 0x03) == 0;
}

void append_field(std::string& out, std::string_view field) {
    out += std::to_string(field.size());
    out += ':';
    out.append(field);
}

/// The canonical text of a client chain. `judge_policy` also applies judge_client_chain: key type
/// and size, client purpose, chain order and signatures. Off, the chain is read by its form only.
[[nodiscard]] std::expected<std::string, TlsFault> client_chain_text(std::string_view pem,
                                                                     bool judge_policy) {
    const ErrorQueueGuard errors;
    std::vector<Entry> chain;
    auto text = canonical_bundle(pem, kClientRules, &chain);
    if (!text)
        return text;
    if (judge_policy) {
        if (const auto fault = judge_client_chain(chain))
            return std::unexpected(*fault);
    }
    return text;
}

} // namespace

std::expected<std::string, TlsFault> canonical_ca_bundle(std::string_view pem) {
    const ErrorQueueGuard errors;
    return canonical_bundle(pem, kCaRules);
}

std::expected<std::string, TlsFault> canonical_client_chain(std::string_view pem) {
    return client_chain_text(pem, true);
}

bool is_client_key_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > kMaxClientKeyNameChars || name.front() == '_' ||
        name.front() == '-')
        return false;
    return std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

std::expected<std::vector<std::string>, TlsFault> canonical_pins(std::vector<std::string> pins) {
    if (pins.size() > kMaxSpkiPins)
        return std::unexpected(TlsFault::PinsTooMany);
    for (const auto& pin : pins) {
        if (!is_canonical_pin(pin))
            return std::unexpected(TlsFault::PinMalformed);
    }
    std::ranges::sort(pins);
    if (std::ranges::adjacent_find(pins) != pins.end())
        return std::unexpected(TlsFault::PinDuplicate);
    return pins;
}

namespace {

/// The one set of rules behind validate_tls and validate_stored_tls. `judge_policy` is the policy of
/// the client chain's certificates, the only rule that differs.
[[nodiscard]] std::optional<TlsFault> check_tls(const TlsSettings& settings, bool judge_policy) {
    if (settings.min_version != TlsFloor::Tls12 && settings.min_version != TlsFloor::Tls13)
        return TlsFault::NotCanonical;
    if (!settings.narrows_trust() && !settings.has_client_certificate() &&
        settings.min_version == TlsFloor::Tls12)
        return TlsFault::Empty;
    if (!settings.ca_pem.empty()) {
        const auto bundle = canonical_ca_bundle(settings.ca_pem);
        if (!bundle)
            return bundle.error();
        if (*bundle != settings.ca_pem)
            return TlsFault::NotCanonical;
    }
    if (!settings.spki_pins.empty()) {
        const auto pins = canonical_pins(settings.spki_pins);
        if (!pins)
            return pins.error();
        if (*pins != settings.spki_pins)
            return TlsFault::NotCanonical;
    }
    if (settings.has_client_certificate()) {
        if (settings.client_cert_pem.empty() || settings.client_key.empty())
            return TlsFault::ClientPairIncomplete;
        const auto chain = client_chain_text(settings.client_cert_pem, judge_policy);
        if (!chain)
            return chain.error();
        if (*chain != settings.client_cert_pem)
            return TlsFault::NotCanonical;
        if (!is_client_key_name(settings.client_key))
            return TlsFault::ClientKeyName;
    }
    return std::nullopt;
}

} // namespace

std::optional<TlsFault> validate_tls(const TlsSettings& settings) {
    return check_tls(settings, true);
}

std::optional<TlsFault> validate_stored_tls(const TlsSettings& settings) {
    return check_tls(settings, false);
}

std::optional<std::string> tls_trust_digest(const TlsSettings& settings) {
    const ErrorQueueGuard errors;
    std::string input;
    append_field(input, settings.ca_pem);
    append_field(input, std::to_string(settings.spki_pins.size()));
    for (const auto& pin : settings.spki_pins)
        append_field(input, pin);
    const auto digest = sha256_bytes(input);
    if (!digest)
        return std::nullopt;
    return hex_lower(*digest);
}

std::vector<CaCertificateInfo> describe_ca_bundle(std::string_view pem) {
    const ErrorQueueGuard errors;
    const auto entries = read_bundle(pem, kCaRules);
    if (!entries)
        return {};
    std::vector<CaCertificateInfo> out;
    out.reserve(entries->size());
    for (const auto& e : *entries)
        out.push_back(CaCertificateInfo{e.sha256, e.not_after});
    return out;
}

std::optional<ClientCertificateInfo> describe_client_certificate(std::string_view pem) {
    const ErrorQueueGuard errors;
    const auto entries = read_bundle(pem, kClientRules);
    if (!entries)
        return std::nullopt;
    const auto& leaf = entries->front();
    return ClientCertificateInfo{leaf.sha256, leaf.not_before, leaf.not_after};
}

bool peer_key_is_pinned(const ssl_st* session, const std::vector<std::string>& pins) noexcept {
    if (session == nullptr || pins.empty())
        return false;
    try {
        const ErrorQueueGuard errors;
        const X509Ptr cert{SSL_get1_peer_certificate(session)};
        if (!cert)
            return false;
        const X509_PUBKEY* key = X509_get_X509_PUBKEY(cert.get());
        if (key == nullptr)
            return false;
        const int der_size = i2d_X509_PUBKEY(key, nullptr);
        if (der_size <= 0)
            return false;
        std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
        unsigned char* der_end = der.data();
        if (i2d_X509_PUBKEY(key, &der_end) != der_size)
            return false;
        // `unsigned char` bytes viewed as `char`: the view ends with `der`.
        const auto digest =
            sha256_bytes(std::string_view(reinterpret_cast<const char*>(der.data()), der.size()));
        if (!digest)
            return false;
        const std::string seen = encode_pin(*digest);
        return std::ranges::find(pins, seen) != pins.end();
    } catch (...) {
        return false;
    }
}

} // namespace yuzu::server::outbound
