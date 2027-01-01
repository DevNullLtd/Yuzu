#pragma once

// Neutral fixtures shared by the outbound request tests (PR 1.5): one pack with a keyed mutation
// that takes a variable and a read that takes none, and a connection that allows both.

#include "../test_helpers.hpp"
#include "outbound_client_identity.hpp"
#include "outbound_connection.hpp"
#include "outbound_pack.hpp"
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_types.hpp"

#include <catch2/catch_tostring.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstdint>
#include <ctime>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Catch {
/// A digest prints as hex, so a failed comparison is readable text and not raw bytes.
template <> struct StringMaker<::yuzu::server::outbound::Sha256Digest> {
    static std::string convert(const ::yuzu::server::outbound::Sha256Digest& digest) {
        return ::yuzu::server::outbound::to_hex(digest);
    }
};
} // namespace Catch

namespace yuzu::test {

// A translation unit that also includes outbound_test_support.hpp (which defines the namespace
// yuzu::test::outbound itself) defines YUZU_TEST_NO_OUTBOUND_ALIAS first.
#ifndef YUZU_TEST_NO_OUTBOUND_ALIAS
namespace outbound = ::yuzu::server::outbound;

inline const char* request_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";
}

inline outbound::DefinitionCatalogue
request_catalogue(const std::string& json = request_pack_json()) {
    std::vector<outbound::Pack> packs;
    auto pack = outbound::parse_pack(json);
    if (!pack)
        throw std::runtime_error("fixture pack refused at " + pack.error().where);
    packs.push_back(std::move(*pack));
    return outbound::DefinitionCatalogue{std::move(packs)};
}

/// The refusal of `result`, or kCount when it holds a value: a check on it fails, where
/// `result.error()` of a value would abort the test run.
template <class T>
inline outbound::RequestError error_of(const std::expected<T, outbound::RequestError>& result) {
    return result ? outbound::RequestError::kCount : result.error();
}

/// Cancels the request with the state and attempt number it holds now: it reads the head, then
/// cancels with what it read, as the resolution service does. For a test that only wants "cancel
/// this now". A test of the store's own refusals (BadId, an unknown id, a closed store) calls the
/// three-argument cancel directly. Any head_of error is the answer.
template <class Store>
inline std::expected<outbound::TransitionOutcome, outbound::RequestError>
cancel_now(Store& store, std::string_view id) {
    const auto head = store.head_of(id, outbound::RequestReadScope::all());
    if (!head)
        return std::unexpected(head.error());
    return store.cancel(id, head->state, head->attempt_no);
}

/// A connection that allows both definitions.
inline outbound::Connection request_connection(std::int64_t id = 7) {
    outbound::Connection c;
    c.id = id;
    c.spec.slug = "records";
    c.spec.host = "records.example.com";
    c.spec.path_prefix = "/a/b";
    c.spec.allowed = {{"example_api", "create_record"}, {"example_api", "ping"}};
    return c;
}
#endif // YUZU_TEST_NO_OUTBOUND_ALIAS

// --- a client key and certificate made at run time ----------------------------------------------

/// The key files are read on POSIX only, so a case that needs one skips on Windows.
#if defined(_WIN32)
#define YUZU_NEEDS_CLIENT_KEY_FILES() SKIP("client key files are read on POSIX only")
#else
#define YUZU_NEEDS_CLIENT_KEY_FILES() static_cast<void>(0)
#endif

namespace ob = ::yuzu::server::outbound;

namespace client_fixture_detail {
struct OpenSslFree {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
    void operator()(X509* p) const noexcept { X509_free(p); }
    void operator()(BIO* p) const noexcept { BIO_free(p); }
    void operator()(X509_EXTENSION* p) const noexcept { X509_EXTENSION_free(p); }
};
template <class T> using Owned = std::unique_ptr<T, OpenSslFree>;

[[nodiscard]] inline std::string bio_text(BIO* bio) {
    char* data = nullptr;
    const long n = BIO_get_mem_data(bio, &data);
    if (n <= 0)
        throw std::runtime_error("empty fixture text");
    return std::string(data, static_cast<std::size_t>(n));
}
} // namespace client_fixture_detail

/// One EC P-256 key and a self-signed leaf that may be used as a client certificate, both made
/// here and never stored in the repository.
struct ClientMaterial {
    std::string key_pem;
    std::string cert_pem;
    std::int64_t not_after = 0; ///< seconds since the epoch, a little after the leaf's end
};

[[nodiscard]] inline ClientMaterial make_client_material() {
    using namespace client_fixture_detail;
    const Owned<EVP_PKEY> key{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
    const Owned<X509> x{X509_new()};
    if (!key || !x)
        throw std::runtime_error("fixture key not made");
    constexpr long kDay = 86400;
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -kDay);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 365 * kDay);
    X509_set_pubkey(x.get(), key.get());
    X509_NAME* name = X509_get_subject_name(x.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("yuzu-test-client"), -1, -1,
                               0);
    X509_set_issuer_name(x.get(), name);
    const auto add = [&x](int nid, const char* value) {
        const Owned<X509_EXTENSION> ext{X509V3_EXT_conf_nid(nullptr, nullptr, nid, value)};
        if (!ext || X509_add_ext(x.get(), ext.get(), -1) != 1)
            throw std::runtime_error("fixture extension not added");
    };
    add(NID_basic_constraints, "critical,CA:FALSE");
    add(NID_key_usage, "critical,digitalSignature");
    add(NID_ext_key_usage, "clientAuth");
    if (X509_sign(x.get(), key.get(), EVP_sha256()) <= 0)
        throw std::runtime_error("fixture certificate not signed");
    ClientMaterial out;
    const Owned<BIO> cert_bio{BIO_new(BIO_s_mem())};
    const Owned<BIO> key_bio{BIO_new(BIO_s_mem())};
    if (!cert_bio || !key_bio || PEM_write_bio_X509(cert_bio.get(), x.get()) != 1 ||
        PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr,
                                 nullptr) != 1)
        throw std::runtime_error("fixture text not written");
    out.cert_pem = bio_text(cert_bio.get());
    out.key_pem = bio_text(key_bio.get());
    out.not_after = static_cast<std::int64_t>(std::time(nullptr)) + 366 * kDay;
    return out;
}

/// A client certificate and its key file in a folder of its own, read through the real file
/// source. The clock of that source is the fixture's: `expire()` moves it past the leaf's end.
class ClientIdentityFixture {
public:
    explicit ClientIdentityFixture(std::string key_name = "vendor-a")
        : dir_("yuzu_test_client_keys_"), name_(std::move(key_name)),
          material_(make_client_material()),
          now_(static_cast<std::int64_t>(std::time(nullptr))),
          source_(dir_.path, [this] { return now_.load(); }) {
        namespace fs = std::filesystem;
        fs::create_directories(dir_.path);
        fs::permissions(dir_.path, fs::perms::owner_all, fs::perm_options::replace);
        write_key();
    }
    ClientIdentityFixture(const ClientIdentityFixture&) = delete;
    ClientIdentityFixture& operator=(const ClientIdentityFixture&) = delete;

    /// Settings that name this certificate and key, on the default floor.
    [[nodiscard]] ob::TlsSettings settings() const {
        const auto canonical = ob::canonical_client_chain(material_.cert_pem);
        if (!canonical)
            throw std::runtime_error("fixture certificate refused");
        ob::TlsSettings out;
        out.client_cert_pem = *canonical;
        out.client_key = name_;
        return out;
    }
    [[nodiscard]] const ob::FileClientIdentitySource& source() const { return source_; }
    [[nodiscard]] std::filesystem::path key_path() const { return dir_.path / (name_ + ".key"); }

    void write_key() const {
        namespace fs = std::filesystem;
        {
            std::ofstream out(key_path(), std::ios::binary | std::ios::trunc);
            out << material_.key_pem;
        }
        fs::permissions(key_path(), fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace);
    }
    void remove_key() const { std::filesystem::remove(key_path()); }
    /// The file is open to its group: the strict read refuses it.
    void loosen_key() const {
        namespace fs = std::filesystem;
        fs::permissions(key_path(), fs::perms::owner_read | fs::perms::owner_write |
                                        fs::perms::group_read,
                        fs::perm_options::replace);
    }
    /// The clock of the source is past the end of the certificate.
    void expire() { now_ = material_.not_after + 86400; }
    /// The clock of the source is the real time again.
    void unexpire() { now_ = static_cast<std::int64_t>(std::time(nullptr)); }

    /// Text that would show the key or where it lives: the first Base64 line of the key and the
    /// folder. No output may hold either.
    [[nodiscard]] std::vector<std::string> secrets() const {
        const auto from = material_.key_pem.find('\n') + 1;
        const auto to = material_.key_pem.find('\n', from);
        return {material_.key_pem.substr(from, to - from), dir_.path.string()};
    }
    [[nodiscard]] const std::string& key_name() const { return name_; }

private:
    TempDir dir_;
    std::string name_;
    ClientMaterial material_;
    std::atomic<std::int64_t> now_;
    ob::FileClientIdentitySource source_;
};

/// Stands in front of a source: counts every load, remembers the settings each was asked for, and
/// can answer a fault in place of the source.
class CountingIdentitySource final : public ob::ClientIdentitySource {
public:
    explicit CountingIdentitySource(const ob::ClientIdentitySource& inner) : inner_(inner) {}

    /// Runs inside every load, before it answers: how a case notes where in an attempt the key is
    /// read. Set before the first load.
    std::function<void()> on_load;

    [[nodiscard]] std::expected<ob::ClientIdentityPtr, ob::ClientIdentityFault>
    load(const ob::TlsSettings& settings) const override {
        {
            std::lock_guard lock(mu_);
            ++loads_;
            asked_.push_back(settings);
            if (on_load)
                on_load();
            if (fault_)
                return std::unexpected(*fault_);
        }
        return inner_.load(settings);
    }
    void fail_with(std::optional<ob::ClientIdentityFault> fault) {
        std::lock_guard lock(mu_);
        fault_ = fault;
    }
    [[nodiscard]] int loads() const {
        std::lock_guard lock(mu_);
        return loads_;
    }
    [[nodiscard]] std::vector<ob::TlsSettings> asked() const {
        std::lock_guard lock(mu_);
        return asked_;
    }

private:
    const ob::ClientIdentitySource& inner_;
    mutable std::mutex mu_;
    mutable int loads_ = 0;
    mutable std::vector<ob::TlsSettings> asked_;
    std::optional<ob::ClientIdentityFault> fault_;
};

} // namespace yuzu::test
