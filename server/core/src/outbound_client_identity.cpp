/// @file outbound_client_identity.cpp
/// Builds the client identity of one send (outbound_client_identity.hpp).
///
/// ORDER. The pure checks of the settings come first, then the validity of our certificate against
/// the clock, and only then the key file is opened: an out-of-date certificate never touches the
/// disk. The file is read by FileKeyProvider::load_key_strict, which judges the descriptor it
/// opened. There is no fallback to FileKeyProvider::load_key.
///
/// THE KEY. Its bytes sit in a SecureBuffer, are read by OpenSSL straight from it and are wiped as
/// soon as the key is parsed. A key that asks for a passphrase is refused: the password callback
/// answers -1, because 0 would be read as an empty password. The parsed key must be the key of our
/// certificate.
///
/// ERRORS. OpenSSL's error queue is cleared on every way out, and no error text, path or key byte
/// reaches a log line or a return value: a refusal is a fault code, and the one log line holds the
/// key's name and a fixed cause word.

#include "outbound_client_identity.hpp"

#include "key_provider.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <spdlog/spdlog.h>

#include <chrono>
#include <string>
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
struct X509Free {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
struct PkeyFree {
    void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;

/// The password callback of every PEM read. A negative return refuses the read.
int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {
    return -1;
}

/// Our certificate, then its intermediates, from a canonical chain; empty when it cannot be read.
std::vector<X509Ptr> read_chain(std::string_view pem) {
    std::vector<X509Ptr> out;
    const BioPtr bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    if (!bio)
        return out;
    while (X509Ptr cert{PEM_read_bio_X509(bio.get(), nullptr, refuse_password, nullptr)})
        out.push_back(std::move(cert));
    return out;
}

[[nodiscard]] std::string_view cause_word(StrictKeyFault fault) noexcept {
    switch (fault) {
    case StrictKeyFault::Missing:
        return "missing";
    case StrictKeyFault::TooLarge:
        return "too_large";
    case StrictKeyFault::ReadFailed:
        return "unreadable";
    case StrictKeyFault::Unsupported:
        return "unsupported";
    case StrictKeyFault::BadName:
    case StrictKeyFault::Unsafe:
        break;
    }
    return "unsafe";
}

/// The one log line of a failed load, and the fault to return.
std::unexpected<ClientIdentityFault>
refuse(std::string_view key_name, std::string_view cause,
       ClientIdentityFault fault = ClientIdentityFault::KeyUnavailable) {
    spdlog::warn("outbound_client_identity: key {} unavailable: {}", key_name, cause);
    return std::unexpected(fault);
}

} // namespace

struct ClientIdentityState {
    X509Ptr leaf;
    std::vector<X509Ptr> intermediates;
    PkeyPtr key;
};

ClientIdentity::ClientIdentity(std::unique_ptr<ClientIdentityState> state) noexcept
    : state_(std::move(state)) {}
ClientIdentity::~ClientIdentity() = default;

FileClientIdentitySource::FileClientIdentitySource(std::filesystem::path folder, ClockFn clock)
    : keys_(std::make_unique<FileKeyProvider>(std::move(folder))), clock_(std::move(clock)) {}
FileClientIdentitySource::~FileClientIdentitySource() = default;

std::expected<ClientIdentityPtr, ClientIdentityFault>
FileClientIdentitySource::load(const TlsSettings& settings) const {
    const ErrorQueueGuard errors;
    // A name that is not one is not logged: it could be anything.
    const std::string_view key_name = is_client_key_name(settings.client_key)
                                      ? std::string_view(settings.client_key)
                                      : std::string_view("<invalid>");
    const auto canonical = canonical_client_chain(settings.client_cert_pem);
    const auto info = describe_client_certificate(settings.client_cert_pem);
    if (key_name == "<invalid>" || !canonical || *canonical != settings.client_cert_pem || !info)
        return refuse(key_name, "unsupported");

    const std::int64_t now =
        clock_ ? clock_()
               : std::chrono::duration_cast<std::chrono::seconds>(
                     std::chrono::system_clock::now().time_since_epoch())
                     .count();
    if (now < info->not_before || now > info->not_after)
        return refuse(key_name, "expired", ClientIdentityFault::CertificateExpired);

    auto bytes = keys_->load_key_strict(settings.client_key);
    if (!bytes)
        return refuse(key_name, cause_word(bytes.error()));

    auto state = std::make_unique<ClientIdentityState>();
    {
        const BioPtr in{BIO_new_mem_buf(bytes->data(), static_cast<int>(bytes->size()))};
        if (in)
            state->key.reset(PEM_read_bio_PrivateKey(in.get(), nullptr, refuse_password, nullptr));
    }
    bytes->wipe();
    if (!state->key)
        return refuse(key_name, "not_a_key");

    auto chain = read_chain(settings.client_cert_pem);
    if (chain.empty())
        return refuse(key_name, "unsupported");
    state->leaf = std::move(chain.front());
    for (std::size_t i = 1; i < chain.size(); ++i)
        state->intermediates.push_back(std::move(chain[i]));
    if (EVP_PKEY_eq(X509_get0_pubkey(state->leaf.get()), state->key.get()) != 1)
        return refuse(key_name, "mismatch");

    return ClientIdentityPtr{new ClientIdentity(std::move(state))};
}

bool apply_client_identity(ssl_ctx_st* ctx, const ClientIdentity& identity) noexcept {
    if (ctx == nullptr || !identity.state_)
        return false;
    try {
        const ErrorQueueGuard errors;
        const ClientIdentityState& st = *identity.state_;
        if (SSL_CTX_use_certificate(ctx, st.leaf.get()) != 1 ||
            SSL_CTX_clear_chain_certs(ctx) != 1)
            return false;
        for (const auto& cert : st.intermediates) {
            if (SSL_CTX_add1_chain_cert(ctx, cert.get()) != 1)
                return false;
        }
        if (SSL_CTX_use_PrivateKey(ctx, st.key.get()) != 1 || SSL_CTX_check_private_key(ctx) != 1)
            return false;

        // Read back what the context holds.
        STACK_OF(X509)* held = nullptr;
        // A context with no intermediates answers with no stack at all.
        if (SSL_CTX_get0_chain_certs(ctx, &held) != 1 ||
            (held != nullptr ? sk_X509_num(held) : 0) != static_cast<int>(st.intermediates.size()))
            return false;
        for (std::size_t i = 0; i < st.intermediates.size(); ++i) {
            if (X509_cmp(sk_X509_value(held, static_cast<int>(i)), st.intermediates[i].get()) != 0)
                return false;
        }
        const X509* leaf = SSL_CTX_get0_certificate(ctx);
        const EVP_PKEY* key = SSL_CTX_get0_privatekey(ctx);
        return leaf != nullptr && X509_cmp(leaf, st.leaf.get()) == 0 && key != nullptr &&
               EVP_PKEY_eq(key, st.key.get()) == 1;
    } catch (...) {
        return false;
    }
}

bool client_identity_present(const std::optional<TlsSettings>& tls,
                             const ClientIdentityPtr& identity) noexcept {
    return (tls.has_value() && tls->has_client_certificate()) == (identity != nullptr);
}

} // namespace yuzu::server::outbound
