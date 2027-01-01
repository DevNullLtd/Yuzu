/// @file outbound_client_identity.cpp
/// Builds the client identity of one send (outbound_client_identity.hpp).
///
/// ORDER. The pure checks of the settings come first, then the validity of our certificate against
/// the clock, and only then the key file is opened: an out-of-date certificate never touches the
/// disk. The file is read by FileKeyProvider::load_key_strict, which judges the descriptor it
/// opened. There is no fallback to FileKeyProvider::load_key. The last step puts the pair on a
/// scratch client context: a pair the TLS library will not use is refused here, as `unusable`.
///
/// THE KEY. Its bytes sit in a SecureBuffer, are read by OpenSSL straight from it and are wiped as
/// soon as the key is parsed. OpenSSL's own working copies are freed without being wiped. A key
/// that asks for a passphrase is refused: the password callback answers -1, because 0 would be
/// read as an empty password. The parsed key must be the key of our certificate.
///
/// THE READ IS BOUNDED. A stalled disk or share must not hold a sender worker, so the read runs on
/// a detached worker thread and the caller waits for it at most `bound_` (one deadline for the wait
/// for the slot and the wait for the read). The worker owns everything it touches: a shared pointer
/// to the reader, its own copy of the key's name, the shared state of the read and the slot; it
/// never touches the source, the caller's stack or the settings, and no exception leaves it.
/// Nothing joins it, so the source may be destroyed while a worker is blocked in the file system.
/// Only one read may run per source. A read whose caller gave up marks the slot stuck until the
/// worker returns; every other load is then refused at once, as `timeout`, without waiting. A late
/// result is dropped and wiped with the shared state. RESOURCE LEDGER: at most one detached thread
/// per source, alive until the read returns. This is the shape of bounded_resolver.hpp.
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
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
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
struct CtxFree {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using CtxPtr = std::unique_ptr<SSL_CTX, CtxFree>;

/// The result of one read of a key file, shared by the caller and the worker that makes it.
struct ReadState {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    std::optional<std::expected<SecureBuffer, StrictKeyFault>> result;
};

/// The reader of a source that is given none: the strict read of one folder. The reader owns the
/// provider, so a worker that holds the reader keeps the provider alive.
FileClientIdentitySource::KeyReadFn default_reader(std::filesystem::path folder) {
    auto keys = std::make_shared<const FileKeyProvider>(std::move(folder));
    return [keys = std::move(keys)](std::string_view name) { return keys->load_key_strict(name); };
}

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
ClientIdentity::ClientIdentity() noexcept = default;
ClientIdentity::~ClientIdentity() = default;

/// The slot of the one read that may run. `generation` names the read that holds it, so a caller
/// that gives up marks its own read stuck and never a later one.
struct FileClientIdentitySource::ReadSlot {
    std::mutex mu;
    std::condition_variable cv;
    bool busy = false;
    bool stuck = false;
    std::uint64_t generation = 0;

    /// Who holds the slot. The caller takes it and moves it into the worker; the slot is free when
    /// the holder is destroyed: the worker has returned, or it never started.
    class Hold {
    public:
        explicit Hold(std::shared_ptr<ReadSlot> slot) noexcept : slot_(std::move(slot)) {}
        Hold(Hold&& other) noexcept = default;
        ~Hold() {
            if (!slot_)
                return;
            try {
                const std::lock_guard lk(slot_->mu);
                slot_->busy = false;
                slot_->stuck = false;
                slot_->cv.notify_all();
            } catch (...) { // the slot then stays taken: every load is refused as a timeout
            }
        }

    private:
        std::shared_ptr<ReadSlot> slot_;
    };
};

FileClientIdentitySource::FileClientIdentitySource(std::filesystem::path folder, ClockFn clock,
                                                   KeyReadFn reader,
                                                   std::chrono::milliseconds bound)
    : reader_(std::make_shared<const KeyReadFn>(
          reader ? std::move(reader) : default_reader(std::move(folder)))),
      slot_(std::make_shared<ReadSlot>()), bound_(bound), clock_(std::move(clock)) {}
FileClientIdentitySource::~FileClientIdentitySource() = default;

std::expected<SecureBuffer, std::string_view>
FileClientIdentitySource::read_key(std::string_view name) const {
    const auto deadline = std::chrono::steady_clock::now() + bound_;
    std::shared_ptr<ReadState> state;
    std::uint64_t generation = 0;
    try {
        state = std::make_shared<ReadState>();
        std::optional<ReadSlot::Hold> hold; // outside the lock: freeing the slot takes it
        {
            std::unique_lock lk(slot_->mu);
            // A stuck slot ends the wait at once: the answer does not depend on the deadline. A
            // caller that waited here reads with only what is left of its bound, so a slow but
            // healthy share can be reported as timed out.
            const bool free_or_stuck = slot_->cv.wait_until(
                lk, deadline, [this] { return slot_->stuck || !slot_->busy; });
            if (!free_or_stuck || slot_->stuck)
                return std::unexpected<std::string_view>("timeout");
            slot_->busy = true;
            generation = ++slot_->generation;
            hold.emplace(slot_);
        }
        // The one thread of this file. It is detached because a read blocked in the file system
        // cannot be cancelled and nothing may wait for it: the caller gives up at the deadline and
        // the source may be gone by the time the read returns. It holds copies and shared owners
        // only, so nothing it touches can be destroyed under it. It owns the slot too, which
        // is free again once the worker is done.
        std::thread([reader = reader_, state, key = std::string(name), slot = std::move(*hold)] {
            try {
                std::expected<SecureBuffer, StrictKeyFault> got =
                    std::unexpected(StrictKeyFault::ReadFailed);
                try {
                    got = (*reader)(key);
                } catch (...) {
                    got = std::unexpected(StrictKeyFault::ReadFailed);
                }
                {
                    const std::lock_guard lk(state->mu);
                    state->result.emplace(std::move(got));
                    state->done = true;
                }
                state->cv.notify_all();
            } catch (...) { // the caller then waits for its deadline
            }
        }).detach();
    } catch (...) { // nothing was started, and the slot is free again
        return std::unexpected<std::string_view>("unreadable");
    }

    std::unique_lock lk(state->mu);
    if (state->cv.wait_until(lk, deadline, [&state] { return state->done; })) {
        auto got = std::move(*state->result);
        lk.unlock();
        if (!got)
            return std::unexpected<std::string_view>(cause_word(got.error()));
        return std::move(*got);
    }
    lk.unlock();
    {
        const std::lock_guard slot_lock(slot_->mu);
        if (slot_->busy && slot_->generation == generation)
            slot_->stuck = true;
    }
    slot_->cv.notify_all();
    return std::unexpected<std::string_view>("timeout");
}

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

    auto state = std::make_unique<ClientIdentityState>();
    {
        const auto bytes = read_key(settings.client_key); // wiped when this block ends
        if (!bytes)
            return refuse(key_name, bytes.error());
        const BioPtr in{BIO_new_mem_buf(bytes->data(), static_cast<int>(bytes->size()))};
        if (in)
            state->key.reset(PEM_read_bio_PrivateKey(in.get(), nullptr, refuse_password, nullptr));
    }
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

    // The pair must be one the TLS library will use. A scratch context answers at the write what a
    // send would otherwise find on every attempt.
    ClientIdentityPtr identity{new ClientIdentity(std::move(state))};
    const CtxPtr scratch{SSL_CTX_new(TLS_client_method())};
    if (!scratch || !apply_client_identity(scratch.get(), *identity))
        return refuse(key_name, "unusable");
    return identity;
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
