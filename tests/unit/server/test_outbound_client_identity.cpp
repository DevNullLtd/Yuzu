/**
 * test_outbound_client_identity.cpp: the client identity of an outbound send
 * (server/core/src/outbound_client_identity.hpp): the strict read of a key file, the check of the
 * key against the certificate, the clock, what is put on an SSL_CTX, and what a log line may hold.
 * No database and no socket: the files are made in a private temp folder and the certificates and
 * keys are made at run time, so no key is ever committed.
 */

#include "../../../server/core/src/outbound_client_identity.hpp"

// The interface header names OpenSSL's SSL_CTX only as a forward declaration.
#ifdef OPENSSL_VERSION_NUMBER
#error "outbound_client_identity.hpp must not include an OpenSSL header"
#endif

#include "../../../server/core/src/key_provider.hpp" // after the check above: it includes OpenSSL

#include "outbound_client_cert_support.hpp"

#include "../test_bounded_return.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ob = yuzu::server::outbound;
namespace oc = yuzu::test::outbound;
namespace fs = std::filesystem;

template <> struct Catch::StringMaker<ob::ClientIdentityFault> {
    static std::string convert(ob::ClientIdentityFault f) {
        return std::string(ob::name(f));
    }
};

namespace {

struct SslCtxFree {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxFree>;

SslCtxPtr new_ctx() {
    SslCtxPtr ctx{SSL_CTX_new(TLS_client_method())};
    REQUIRE(ctx);
    return ctx;
}

/// Captures spdlog output for one case and restores the default logger.
class LogCapture {
public:
    LogCapture() : saved_(spdlog::default_logger()) {
        auto logger = std::make_shared<spdlog::logger>(
            "client_identity_capture", std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_));
        logger->set_level(spdlog::level::trace);
        logger->set_pattern("%l|%v");
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return stream_.str(); }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::logger> saved_;
};

std::int64_t now_seconds() {
    return static_cast<std::int64_t>(::time(nullptr));
}

/// The settings that name `pki`'s chain (in canonical form) and a key file.
ob::TlsSettings settings_for(const oc::Pki& pki, std::string key = "vendor-a") {
    auto chain = ob::canonical_client_chain(pki.chain());
    REQUIRE(chain);
    ob::TlsSettings s;
    s.client_cert_pem = std::move(*chain);
    s.client_key = std::move(key);
    return s;
}

/// The canonical form of `pem` as a client chain; a refusal fails the case.
std::string canonical_of(const std::string& pem) {
    auto chain = ob::canonical_client_chain(pem);
    REQUIRE(chain);
    return std::move(*chain);
}

bool queue_is_empty() {
    return ERR_peek_error() == 0;
}

void seed_error() {
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, 1);
    REQUIRE_FALSE(queue_is_empty());
}

std::optional<ob::ClientIdentityFault> fault_of(
    const std::expected<ob::ClientIdentityPtr, ob::ClientIdentityFault>& r) {
    if (r)
        return std::nullopt;
    return r.error();
}

/// A password callback that answers 0: OpenSSL reads that as an empty password.
int answers_empty_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {
    return 0;
}

/// Is `pem` a key that opens with the empty password, and is it `expected`?
bool opens_with_empty_password(const std::string& pem, const EVP_PKEY* expected) {
    const oc::BioPtr in{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    REQUIRE(in);
    const oc::PkeyPtr key{PEM_read_bio_PrivateKey(in.get(), nullptr, answers_empty_password, nullptr)};
    ERR_clear_error();
    return key && EVP_PKEY_eq(key.get(), expected) == 1;
}

/// The base64 lines of a PEM block: the bytes a log line must never hold.
std::vector<std::string> body_lines(const std::string& pem) {
    std::vector<std::string> out;
    std::istringstream in(pem);
    for (std::string line; std::getline(in, line);) {
        if (!line.empty() && line.front() != '-')
            out.push_back(line);
    }
    return out;
}

} // namespace

TEST_CASE("outbound_client_identity: shape of the interface", "[outbound_client_identity]") {
    static_assert(!std::is_copy_constructible_v<ob::ClientIdentity>);
    static_assert(!std::is_copy_assignable_v<ob::ClientIdentity>);
    static_assert(!std::is_move_constructible_v<ob::ClientIdentity>);
    static_assert(!std::is_move_assignable_v<ob::ClientIdentity>);
    static_assert(std::is_abstract_v<ob::ClientIdentitySource>);
    static_assert(std::is_base_of_v<ob::ClientIdentitySource, ob::FileClientIdentitySource>);
    static_assert(!std::is_copy_constructible_v<ob::FileClientIdentitySource>);
    static_assert(std::is_nothrow_invocable_v<decltype(&ob::apply_client_identity), ssl_ctx_st*,
                                              const ob::ClientIdentity&>);
    static_assert(std::is_nothrow_invocable_v<decltype(&ob::client_identity_present),
                                              const std::optional<ob::TlsSettings>&,
                                              const ob::ClientIdentityPtr&>);
    static_assert(ob::name(ob::ClientIdentityFault::KeyUnavailable) == "client_key_unavailable");
    static_assert(ob::name(ob::ClientIdentityFault::CertificateExpired) ==
                  "client_certificate_expired");
    static_assert(ob::name(ob::ClientIdentityFault::kCount) == "unknown");
    static_assert(ob::kClientKeyFolder == "outbound-client-keys");
}

TEST_CASE("outbound_client_identity: client_identity_present", "[outbound_client_identity]") {
    const ob::ClientIdentityPtr none;
    // Only the pointer matters: a null deleter and a stand-in address, never dereferenced. The
    // storage is aligned for any object, so the pointer is a valid one for the type.
    alignas(std::max_align_t) static char stand_in[sizeof(void*) * 8];
    const ob::ClientIdentityPtr some{
        std::shared_ptr<const ob::ClientIdentity>{},
        reinterpret_cast<const ob::ClientIdentity*>(stand_in)};

    ob::TlsSettings plain;
    plain.min_version = ob::TlsFloor::Tls13;
    ob::TlsSettings with_cert;
    with_cert.client_cert_pem = "x";
    with_cert.client_key = "k";

    SECTION("no settings, no identity: the request may go") {
        CHECK(ob::client_identity_present(std::nullopt, none));
        CHECK(ob::client_identity_present(plain, none));
    }
    SECTION("a certificate named and an identity there: the request may go") {
        CHECK(ob::client_identity_present(with_cert, some));
    }
    SECTION("a certificate named and no identity: the request is refused") {
        CHECK_FALSE(ob::client_identity_present(with_cert, none));
    }
    SECTION("an identity there and no certificate named") {
        CHECK_FALSE(ob::client_identity_present(plain, some));
        CHECK_FALSE(ob::client_identity_present(std::nullopt, some));
    }
    SECTION("either member alone counts as naming a certificate") {
        ob::TlsSettings only_key;
        only_key.client_key = "k";
        CHECK_FALSE(ob::client_identity_present(only_key, none));
        ob::TlsSettings only_cert;
        only_cert.client_cert_pem = "x";
        CHECK_FALSE(ob::client_identity_present(only_cert, none));
    }
}

#ifdef _WIN32
TEST_CASE("outbound_client_identity: a key file cannot be read on Windows",
          "[outbound_client_identity]") {
    yuzu::test::TempDir dir{"yuzu_test_ocid_"};
    const auto pki = oc::make_pki();
    ob::FileClientIdentitySource source(dir.path);
    CHECK(fault_of(source.load(settings_for(pki))) == ob::ClientIdentityFault::KeyUnavailable);
}
#else

namespace {

/// A private folder of key files, the way an operator makes it, and a clock that stands still.
struct Rig {
    yuzu::test::TempDir root{"yuzu_test_ocid_"};
    fs::path folder;
    std::int64_t now = now_seconds();

    Rig() : folder(root.path / std::string(ob::kClientKeyFolder)) {
        fs::create_directories(folder);
        REQUIRE(::chmod(folder.c_str(), 0700) == 0);
    }

    [[nodiscard]] fs::path file(std::string_view name) const {
        return folder / (std::string(name) + ".key");
    }

    fs::path put(std::string_view name, std::string_view bytes, mode_t mode = 0600) const {
        const auto p = file(name);
        {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        REQUIRE(::chmod(p.c_str(), mode) == 0);
        return p;
    }

    [[nodiscard]] ob::FileClientIdentitySource source() const {
        return ob::FileClientIdentitySource(folder, [at = now] { return at; });
    }
};

/// What an SSL_CTX holds, read back with OpenSSL's own calls.
struct Held {
    X509* leaf = nullptr;
    int chain = 0;
    EVP_PKEY* key = nullptr;
};

Held held_by(SSL_CTX* ctx) {
    Held h;
    h.leaf = SSL_CTX_get0_certificate(ctx);
    STACK_OF(X509)* chain = nullptr;
    REQUIRE(SSL_CTX_get0_chain_certs(ctx, &chain) == 1);
    h.chain = chain != nullptr ? sk_X509_num(chain) : 0;
    h.key = SSL_CTX_get0_privatekey(ctx);
    return h;
}

} // namespace

TEST_CASE("outbound_client_identity: the certificate, its chain and its key go on a context",
          "[outbound_client_identity]") {
    for (const auto kind : {oc::KeyKind::Ec256, oc::KeyKind::Ec384, oc::KeyKind::Ec521,
                            oc::KeyKind::Rsa2048, oc::KeyKind::Ed25519}) {
        CAPTURE(static_cast<int>(kind));
        const Rig rig;
        const auto pki = oc::make_pki(kind);
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        const auto source = rig.source();
        seed_error();
        const auto id = source.load(settings_for(pki));
        REQUIRE(id);
        REQUIRE(*id);
        CHECK(queue_is_empty());

        const auto ctx = new_ctx();
        REQUIRE(ob::apply_client_identity(ctx.get(), **id));
        CHECK(queue_is_empty());
        const auto held = held_by(ctx.get());
        REQUIRE(held.leaf != nullptr);
        CHECK(X509_cmp(held.leaf, pki.leaf.cert.get()) == 0);
        CHECK(X509_cmp(held.leaf, pki.inter.cert.get()) != 0);
        REQUIRE(held.chain == 1); // the next check reads the first entry
        STACK_OF(X509)* chain = nullptr;
        REQUIRE(SSL_CTX_get0_chain_certs(ctx.get(), &chain) == 1);
        CHECK(X509_cmp(sk_X509_value(chain, 0), pki.inter.cert.get()) == 0);
        REQUIRE(held.key != nullptr);
        CHECK(EVP_PKEY_eq(held.key, pki.leaf_key.get()) == 1);
        CHECK(SSL_CTX_check_private_key(ctx.get()) == 1);
    }
}

TEST_CASE("outbound_client_identity: a single certificate and a chain of three",
          "[outbound_client_identity]") {
    const Rig rig;
    const auto source = rig.source();

    SECTION("a self-signed leaf alone: nothing is added to the chain") {
        const auto key = oc::make_key(oc::KeyKind::Ec256);
        const auto leaf = oc::make_cert(key.get(), oc::client_leaf_spec());
        rig.put("vendor-a", oc::key_pem(key.get()));
        ob::TlsSettings s;
        s.client_cert_pem = canonical_of(leaf.pem);
        s.client_key = "vendor-a";
        const auto id = source.load(s);
        REQUIRE(id);
        const auto ctx = new_ctx();
        REQUIRE(ob::apply_client_identity(ctx.get(), **id));
        const auto held = held_by(ctx.get());
        CHECK(held.chain == 0);
        CHECK(X509_cmp(held.leaf, leaf.cert.get()) == 0);
    }
    SECTION("leaf, intermediate and root") {
        const auto pki = oc::make_pki();
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        ob::TlsSettings s = settings_for(pki);
        s.client_cert_pem = canonical_of(pki.chain() + pki.root.pem);
        const auto id = source.load(s);
        REQUIRE(id);
        const auto ctx = new_ctx();
        REQUIRE(ob::apply_client_identity(ctx.get(), **id));
        CHECK(held_by(ctx.get()).chain == 2);
    }
}

TEST_CASE("outbound_client_identity: apply_client_identity says false when a step fails",
          "[outbound_client_identity]") {
    const Rig rig;
    const auto pki = oc::make_pki();
    rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
    const auto source = rig.source();
    const auto id = source.load(settings_for(pki));
    REQUIRE(id);

    SECTION("no context") {
        CHECK_FALSE(ob::apply_client_identity(nullptr, **id));
    }
    SECTION("a context whose security level refuses the key") {
        const auto ctx = new_ctx();
        SSL_CTX_set_security_level(ctx.get(), 5);
        seed_error();
        CHECK_FALSE(ob::apply_client_identity(ctx.get(), **id));
        CHECK(queue_is_empty());
    }
    SECTION("a second identity replaces the first, chain and all") {
        const auto ctx = new_ctx();
        REQUIRE(ob::apply_client_identity(ctx.get(), **id));
        CHECK(held_by(ctx.get()).chain == 1);
        const auto key = oc::make_key(oc::KeyKind::Ec256);
        const auto alone = oc::make_cert(key.get(), oc::client_leaf_spec());
        rig.put("vendor-b", oc::key_pem(key.get()));
        ob::TlsSettings s;
        s.client_cert_pem = canonical_of(alone.pem);
        s.client_key = "vendor-b";
        const auto second = source.load(s);
        REQUIRE(second);
        REQUIRE(ob::apply_client_identity(ctx.get(), **second));
        const auto held = held_by(ctx.get());
        CHECK(held.chain == 0);
        CHECK(X509_cmp(held.leaf, alone.cert.get()) == 0);
        CHECK(EVP_PKEY_eq(held.key, key.get()) == 1);
    }
}

TEST_CASE("outbound_client_identity: a key file that cannot be used holds the send",
          "[outbound_client_identity]") {
    using Fault = ob::ClientIdentityFault;
    const auto pki = oc::make_pki();
    const std::string good = oc::key_pem(pki.leaf_key.get());

    struct Case {
        const char* what;
        std::function<void(const Rig&)> arrange; ///< runs after the good key is written
    };
    const std::vector<Case> cases{
        {"file missing", [](const Rig& r) { fs::remove(r.file("vendor-a")); }},
        {"folder missing", [](const Rig& r) { fs::remove_all(r.folder); }},
        {"symbolic link",
         [&](const Rig& r) {
             const auto real = r.root.path / "real.key";
             fs::rename(r.file("vendor-a"), real);
             fs::create_symlink(real, r.file("vendor-a"));
         }},
        {"second hard link",
         [](const Rig& r) {
             REQUIRE(::link(r.file("vendor-a").c_str(), (r.folder / "extra.key").c_str()) == 0);
         }},
        {"readable by the group", [&](const Rig& r) { r.put("vendor-a", good, 0640); }},
        {"readable by others", [&](const Rig& r) { r.put("vendor-a", good, 0604); }},
        {"writable by the group", [&](const Rig& r) { r.put("vendor-a", good, 0620); }},
        {"folder writable by the group", [](const Rig& r) { ::chmod(r.folder.c_str(), 0770); }},
        {"folder writable by others", [](const Rig& r) { ::chmod(r.folder.c_str(), 0707); }},
        {"empty", [](const Rig& r) { r.put("vendor-a", ""); }},
        {"over 1 MiB", [](const Rig& r) { r.put("vendor-a", std::string(1024 * 1024 + 1, 'k')); }},
        {"a directory",
         [](const Rig& r) {
             fs::remove(r.file("vendor-a"));
             fs::create_directory(r.file("vendor-a"));
         }},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.what) {
            const Rig rig;
            rig.put("vendor-a", good);
            c.arrange(rig);
            const auto source = rig.source();
            CHECK(fault_of(source.load(settings_for(pki))) == Fault::KeyUnavailable);
            ::chmod(rig.folder.c_str(), 0700);
        }
    }

    SECTION("a named pipe, without waiting") {
        const Rig rig;
        REQUIRE(::mkfifo(rig.file("vendor-a").c_str(), 0600) == 0);
        const auto source = rig.source();
        // A read that blocked would never return: the watchdog ends the process, naming the call.
        std::optional<Fault> fault;
        yuzu::test::must_return_within(yuzu::test::kReturnBound, "the load of a named pipe",
                                       [&] { fault = fault_of(source.load(settings_for(pki))); });
        CHECK(fault == Fault::KeyUnavailable);
    }
    SECTION("a name that is not a key name never reaches the disk") {
        const Rig rig;
        rig.put("vendor-a", good);
        std::ofstream(rig.root.path / "outside.key") << good;
        const auto source = rig.source();
        for (const std::string bad : {"..", ".", "a/b", "../outside", "", "A", "-a", "a.b",
                                      "/etc/passwd"}) {
            CAPTURE(bad);
            auto s = settings_for(pki);
            s.client_key = bad;
            CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        }
    }
    SECTION("settings that do not name a certificate and a key") {
        const Rig rig;
        rig.put("vendor-a", good);
        const auto source = rig.source();
        auto no_cert = settings_for(pki);
        no_cert.client_cert_pem.clear();
        CHECK(fault_of(source.load(no_cert)) == Fault::KeyUnavailable);
        auto no_key = settings_for(pki);
        no_key.client_key.clear();
        CHECK(fault_of(source.load(no_key)) == Fault::KeyUnavailable);
        CHECK(fault_of(source.load(ob::TlsSettings{})) == Fault::KeyUnavailable);
    }
}

TEST_CASE("outbound_client_identity: a key that is not usable with the certificate",
          "[outbound_client_identity]") {
    using Fault = ob::ClientIdentityFault;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto source = rig.source();
    const auto s = settings_for(pki);

    SECTION("the good key, to be sure the rig works") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        CHECK(source.load(s));
    }
    SECTION("protected by a passphrase, as PKCS#8 and as the older block") {
        // The password callback answers -1 and nothing is read from a terminal.
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get(), "secret-phrase"));
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get(), "secret-phrase", true));
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    }
    SECTION("encrypted under an EMPTY password, as PKCS#8 and as the older block") {
        // OpenSSL decrypts these with a callback that answers 0, so only the refusing callback
        // (-1) keeps them out.
        const std::string pkcs8 = oc::key_pem(pki.leaf_key.get(), {}, false, true);
        CHECK(pkcs8.find("BEGIN ENCRYPTED PRIVATE KEY") != std::string::npos);
        CHECK(pkcs8.find("BEGIN PRIVATE KEY") == std::string::npos);
        CHECK(opens_with_empty_password(pkcs8, pki.leaf_key.get()));
        rig.put("vendor-a", pkcs8);
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);

        const std::string traditional = oc::key_pem(pki.leaf_key.get(), {}, true, true);
        CHECK(traditional.find("Proc-Type: 4,ENCRYPTED") != std::string::npos);
        CHECK(traditional.find("BEGIN PRIVATE KEY") == std::string::npos);
        CHECK(opens_with_empty_password(traditional, pki.leaf_key.get()));
        rig.put("vendor-a", traditional);
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    }
    SECTION("the key of another certificate") {
        const auto other = oc::make_key(oc::KeyKind::Ec256);
        rig.put("vendor-a", oc::key_pem(other.get()));
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    }
    SECTION("the key of the intermediate") {
        rig.put("vendor-a", oc::key_pem(pki.inter_key.get()));
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    }
    SECTION("a key of another type") {
        const auto rsa = oc::make_key(oc::KeyKind::Rsa2048);
        rig.put("vendor-a", oc::key_pem(rsa.get()));
        LogCapture capture;
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        // The comparison of the keys refuses it, not the TLS library after it.
        const std::string log = capture.text();
        CAPTURE(log);
        CHECK(log.find("vendor-a unavailable: mismatch") != std::string::npos);
    }
    SECTION("text that is not a key") {
        for (const std::string& text :
             {std::string("not a key"), pki.leaf.pem, oc::public_key_pem(pki.leaf_key.get()),
              std::string("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
              std::string(4096, '\n')}) {
            rig.put("vendor-a", text);
            CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        }
    }
    SECTION("a weak certificate, built round the validation") {
        const auto weak = oc::make_pki(oc::KeyKind::Rsa1024);
        rig.put("vendor-a", oc::key_pem(weak.leaf_key.get()));
        ob::TlsSettings raw;
        raw.client_cert_pem = weak.chain();
        raw.client_key = "vendor-a";
        CHECK(fault_of(source.load(raw)) == Fault::KeyUnavailable);
    }
    SECTION("a certificate not allowed for client use, built round the validation") {
        oc::CertSpec spec;
        spec.ext_key_usage = "serverAuth";
        const auto server_only = oc::make_pki(oc::KeyKind::Ec256, spec);
        rig.put("vendor-a", oc::key_pem(server_only.leaf_key.get()));
        ob::TlsSettings raw;
        raw.client_cert_pem = server_only.chain();
        raw.client_key = "vendor-a";
        CHECK(fault_of(source.load(raw)) == Fault::KeyUnavailable);
    }
    SECTION("a chain out of order, or not in canonical form") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        ob::TlsSettings raw = s;
        raw.client_cert_pem = pki.inter.pem + pki.leaf.pem;
        CHECK(fault_of(source.load(raw)) == Fault::KeyUnavailable);
        raw.client_cert_pem = s.client_cert_pem + "\n";
        CHECK(fault_of(source.load(raw)) == Fault::KeyUnavailable);
    }
}

TEST_CASE("outbound_client_identity: the clock decides, and before the file is opened",
          "[outbound_client_identity]") {
    using Fault = ob::ClientIdentityFault;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const auto info = ob::describe_client_certificate(s.client_cert_pem);
    REQUIRE(info);
    std::int64_t at = info->not_before;
    const ob::FileClientIdentitySource source(rig.folder, [&at] { return at; });

    SECTION("the whole validity, both ends included") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        for (const std::int64_t when :
             {info->not_before, info->not_before + 1, now_seconds(), info->not_after - 1,
              info->not_after}) {
            at = when;
            CAPTURE(when);
            CHECK(source.load(s));
        }
    }
    SECTION("a second outside it, either side") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        at = info->not_before - 1;
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
        at = info->not_after + 1;
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
        at = info->not_after + 10 * 365 * 86400LL;
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
        at = 0;
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
    }
    SECTION("an expired certificate is reported even when the key file is missing or unsafe") {
        at = info->not_after + 1;
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()), 0644);
        CHECK(fault_of(source.load(s)) == Fault::CertificateExpired);
        at = info->not_before;
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    }
}

TEST_CASE("outbound_client_identity: with no clock given the system clock is used",
          "[outbound_client_identity]") {
    const Rig rig;
    const ob::FileClientIdentitySource source(rig.folder);

    SECTION("a certificate valid today") {
        const auto pki = oc::make_pki();
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        CHECK(source.load(settings_for(pki)));
    }
    SECTION("a certificate that ended yesterday") {
        oc::CertSpec spec = oc::client_leaf_spec();
        spec.not_before = -3 * 86400L;
        spec.not_after = -86400L;
        const auto pki = oc::make_pki(oc::KeyKind::Ec256, spec);
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        CHECK(fault_of(source.load(settings_for(pki))) == ob::ClientIdentityFault::CertificateExpired);
    }
    SECTION("a certificate that starts tomorrow") {
        oc::CertSpec spec = oc::client_leaf_spec();
        spec.not_before = 86400L;
        spec.not_after = 3 * 86400L;
        const auto pki = oc::make_pki(oc::KeyKind::Ec256, spec);
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        CHECK(fault_of(source.load(settings_for(pki))) == ob::ClientIdentityFault::CertificateExpired);
    }
}

TEST_CASE("outbound_client_identity: nothing is cached between two loads",
          "[outbound_client_identity]") {
    using Fault = ob::ClientIdentityFault;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const auto source = rig.source();

    rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
    const auto first = source.load(s);
    REQUIRE(first);

    // Replaced by another key: the next load sees it, the first identity is as it was.
    const auto other = oc::make_key(oc::KeyKind::Ec256);
    fs::remove(rig.file("vendor-a"));
    rig.put("vendor-a", oc::key_pem(other.get()));
    CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
    {
        const auto ctx = new_ctx();
        CHECK(ob::apply_client_identity(ctx.get(), **first));
        CHECK(EVP_PKEY_eq(held_by(ctx.get()).key, pki.leaf_key.get()) == 1);
    }

    // Removed.
    fs::remove(rig.file("vendor-a"));
    CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);

    // Put back: it works again, and it is a new identity.
    rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
    const auto again = source.load(s);
    REQUIRE(again);
    CHECK(again->get() != first->get());

    // Made unsafe after a good load: the next load refuses.
    REQUIRE(::chmod(rig.file("vendor-a").c_str(), 0644) == 0);
    CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
}

TEST_CASE("outbound_client_identity: the error queue is clear after every way out",
          "[outbound_client_identity]") {
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const auto source = rig.source();

    SECTION("a good load") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get()));
        seed_error();
        CHECK(source.load(s));
        CHECK(queue_is_empty());
    }
    SECTION("a key that is not a key") {
        rig.put("vendor-a", "not a key");
        seed_error();
        CHECK_FALSE(source.load(s));
        CHECK(queue_is_empty());
    }
    SECTION("a passphrase") {
        rig.put("vendor-a", oc::key_pem(pki.leaf_key.get(), "pw"));
        seed_error();
        CHECK_FALSE(source.load(s));
        CHECK(queue_is_empty());
    }
    SECTION("a mismatch") {
        const auto other = oc::make_key(oc::KeyKind::Ec256);
        rig.put("vendor-a", oc::key_pem(other.get()));
        seed_error();
        CHECK_FALSE(source.load(s));
        CHECK(queue_is_empty());
    }
    SECTION("a missing file") {
        seed_error();
        CHECK_FALSE(source.load(s));
        CHECK(queue_is_empty());
    }
}

TEST_CASE("outbound_client_identity: a log line holds the key's name and a cause word, nothing else",
          "[outbound_client_identity][log]") {
    const Rig rig;
    const auto pki = oc::make_pki();
    const std::string good = oc::key_pem(pki.leaf_key.get());
    const auto other = oc::make_key(oc::KeyKind::Ec256);
    const std::string wrong = oc::key_pem(other.get());
    const std::string protected_key = oc::key_pem(pki.leaf_key.get(), "secret-phrase-77");
    constexpr std::string_view kMarker = "MARKER-KEY-TEXT-9f3a";

    std::int64_t at = now_seconds();
    const ob::FileClientIdentitySource source(rig.folder, [&at] { return at; });
    auto s = settings_for(pki, "vendor-a");
    const auto info = ob::describe_client_certificate(s.client_cert_pem);
    REQUIRE(info);

    LogCapture capture;
    std::vector<std::string> causes;

    // missing
    CHECK_FALSE(source.load(s));
    causes.push_back("missing");
    // unsafe
    rig.put("vendor-a", good, 0644);
    CHECK_FALSE(source.load(s));
    causes.push_back("unsafe");
    // too large
    rig.put("vendor-a", std::string(1024 * 1024 + 1, 'k'));
    CHECK_FALSE(source.load(s));
    causes.push_back("too_large");
    // unreadable (empty)
    rig.put("vendor-a", "");
    CHECK_FALSE(source.load(s));
    causes.push_back("unreadable");
    // not a key, and a passphrase
    rig.put("vendor-a", std::string(kMarker));
    CHECK_FALSE(source.load(s));
    causes.push_back("not_a_key");
    rig.put("vendor-a", protected_key);
    CHECK_FALSE(source.load(s));
    causes.push_back("not_a_key");
    // mismatch
    rig.put("vendor-a", wrong);
    CHECK_FALSE(source.load(s));
    causes.push_back("mismatch");
    // expired
    rig.put("vendor-a", good);
    at = info->not_after + 1;
    CHECK_FALSE(source.load(s));
    causes.push_back("expired");
    at = now_seconds();
    // not usable at all
    auto raw = s;
    raw.client_cert_pem = "garbage";
    CHECK_FALSE(source.load(raw));
    causes.push_back("unsupported");
    // a good load says nothing
    CHECK(source.load(s));

    const std::string log = capture.text();
    CAPTURE(log);

    // One warning per failed load, each with the name and its cause.
    std::vector<std::string> lines;
    {
        std::istringstream in(log);
        for (std::string line; std::getline(in, line);)
            lines.push_back(line);
    }
    REQUIRE(lines.size() == causes.size());
    for (std::size_t i = 0; i < lines.size(); ++i) {
        CAPTURE(i, lines[i]);
        CHECK(lines[i].starts_with("warning|"));
        CHECK(lines[i].find("vendor-a") != std::string::npos);
        CHECK(lines[i].find(causes[i]) != std::string::npos);
    }

    // No path, no key bytes, no certificate text, no library error text.
    CHECK(log.find(rig.root.path.string()) == std::string::npos);
    CHECK(log.find(rig.folder.string()) == std::string::npos);
    CHECK(log.find(std::string(ob::kClientKeyFolder)) == std::string::npos);
    CHECK(log.find(".key") == std::string::npos);
    CHECK(log.find("/") == std::string::npos);
    CHECK(log.find(kMarker) == std::string::npos);
    CHECK(log.find("BEGIN") == std::string::npos);
    CHECK(log.find("secret-phrase-77") == std::string::npos);
    CHECK(log.find("error:") == std::string::npos);
    const std::string certificate_text = s.client_cert_pem;
    for (const std::string* pem : {&good, &wrong, &protected_key, &certificate_text}) {
        for (const auto& line : body_lines(*pem))
            CHECK(log.find(line) == std::string::npos);
    }
}

TEST_CASE("outbound_client_identity: a name that is not a key name is not logged",
          "[outbound_client_identity][log]") {
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto source = rig.source();
    auto s = settings_for(pki);
    s.client_key = "../../etc/shadow";
    LogCapture capture;
    CHECK_FALSE(source.load(s));
    const std::string log = capture.text();
    CHECK(log.find("shadow") == std::string::npos);
    CHECK(log.find("..") == std::string::npos);
    CHECK_FALSE(log.empty());
}


// ── The bounded read of the key file ─────────────────────────────────────────

namespace {

using KeyRead = std::expected<yuzu::server::SecureBuffer, yuzu::server::StrictKeyFault>;
using Clock = std::chrono::steady_clock;

yuzu::server::SecureBuffer secure_bytes(const std::string& text) {
    return yuzu::server::SecureBuffer(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

/// A latch that readers wait on. It opens once and stays open.
class Latch {
public:
    void open() {
        {
            const std::lock_guard lk(mu_);
            open_ = true;
        }
        cv_.notify_all();
    }
    void wait() {
        std::unique_lock lk(mu_);
        cv_.wait(lk, [this] { return open_; });
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool open_ = false;
};

/// Opens `gate` after `delay`, unless the returned thread is stopped first (its destructor does
/// that; it then opens the gate at once). A backstop: if a load ever waits for the read itself, the
/// read is let go, so that the case ends in failed checks and not in a hang.
std::jthread open_after(std::shared_ptr<Latch> gate, std::chrono::milliseconds delay) {
    return std::jthread([gate = std::move(gate), delay](std::stop_token stop) {
        std::mutex mu;
        std::condition_variable_any cv;
        std::unique_lock lk(mu);
        cv.wait_for(lk, stop, delay, [] { return false; });
        gate->open();
    });
}

/// The lines of a log that carry `word`.
std::size_t lines_with(const std::string& log, std::string_view word) {
    std::size_t n = 0;
    std::istringstream in(log);
    for (std::string line; std::getline(in, line);) {
        if (line.find(word) != std::string::npos)
            ++n;
    }
    return n;
}

} // namespace

TEST_CASE("outbound_client_identity: a read that does not return is refused at its bound, and takes "
          "the slot until it does",
          "[outbound_client_identity][bounded_read]") {
    using Fault = ob::ClientIdentityFault;
    using namespace std::chrono_literals;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const std::string good = oc::key_pem(pki.leaf_key.get());
    // Long enough that a refusal which waited for it would be seen, also under a sanitizer.
    const auto bound = std::chrono::milliseconds(2000) * yuzu::test::kSpinScale;

    const auto gate = std::make_shared<Latch>();
    const auto entered = std::make_shared<std::atomic<int>>(0);
    // Declared after what it releases; it runs first, also when an assertion below fails.
    const yuzu::test::ScopeExit release_at_end{[gate] { gate->open(); }};
    // The backstop fires after twenty bounds. (Under a sanitizer the watchdog below is shorter than
    // that and ends the process instead.)
    const std::jthread backstop = open_after(gate, bound * 20);
    const ob::FileClientIdentitySource source(
        rig.folder, [at = rig.now] { return at; },
        [gate, entered, good](std::string_view) -> KeyRead {
            entered->fetch_add(1);
            gate->wait();
            return secure_bytes(good);
        },
        bound);

    LogCapture capture;
    yuzu::test::must_return_within(yuzu::test::kReturnBound, "loads of a source whose read is stuck", [&] {
        // The first load gives up at the bound, not before. It is not timed from above: a runner
        // that pauses would fail such a check, and the property is proved without it. The reader
        // is let go only after twenty bounds, and then it answers a good key: a load that waited
        // for the read would succeed, and this check would fail.
        const auto began = Clock::now();
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        CHECK(Clock::now() - began >= bound - 100ms);

        // While that read is stuck, another load is refused at once and starts no read.
        const auto second_began = Clock::now();
        CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
        // Timed, because nothing else tells a refusal at once from one that waited out the bound
        // (the read is stuck either way). The bound is long and the limit is half of it: only a
        // pause of a second or more can fail it.
        CHECK(Clock::now() - second_began < bound / 2);
        CHECK(entered->load() == 1);

        // The read returns, late and with a good key. Its result is dropped, the slot is given
        // back, and a load succeeds.
        gate->open();
        CHECK(yuzu::test::spin_until([&] { return source.load(s).has_value(); }, 10s));
        CHECK(source.load(s));
    });

    const std::string log = capture.text();
    CAPTURE(log);
    CHECK(lines_with(log, "vendor-a") >= 2);
    CHECK(lines_with(log, "timeout") >= 2);
    CHECK(log.find(rig.folder.string()) == std::string::npos);
    CHECK(log.find("BEGIN") == std::string::npos);
}

TEST_CASE("outbound_client_identity: a source destroyed while its read is blocked is safe",
          "[outbound_client_identity][bounded_read]") {
    using namespace std::chrono_literals;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const std::string good = oc::key_pem(pki.leaf_key.get());

    const auto gate = std::make_shared<Latch>();
    const yuzu::test::ScopeExit release_at_end{[gate] { gate->open(); }};
    const std::jthread backstop = open_after(gate, 60s);
    // Only the reader keeps this alive: it goes when the worker lets go of the reader.
    auto canary = std::make_shared<int>(0);
    const std::weak_ptr<int> alive = canary;
    auto source = std::make_unique<ob::FileClientIdentitySource>(
        rig.folder, [at = rig.now] { return at; },
        [gate, canary, good](std::string_view) -> KeyRead {
            gate->wait();
            return secure_bytes(good + std::to_string(*canary));
        },
        100ms);
    canary.reset();

    yuzu::test::must_return_within(yuzu::test::kReturnBound, "the load and the destruction of a source", [&] {
        CHECK(fault_of(source->load(s)) == ob::ClientIdentityFault::KeyUnavailable);
        source.reset(); // the worker is still blocked in the reader
    });
    CHECK_FALSE(alive.expired()); // the worker still owns the reader
    gate->open();
    // The worker returns after its source is gone, drops its result and lets go of the reader.
    CHECK(yuzu::test::spin_until([&] { return alive.expired(); }, 10s));
}

TEST_CASE("outbound_client_identity: loads that overlap and are healthy all succeed, one read at a time",
          "[outbound_client_identity][bounded_read]") {
    using namespace std::chrono_literals;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const std::string good = oc::key_pem(pki.leaf_key.get());

    constexpr std::size_t kLoads = 6;
    const auto running = std::make_shared<std::atomic<int>>(0);
    const auto peak = std::make_shared<std::atomic<int>>(0);
    const auto reads = std::make_shared<std::atomic<int>>(0);
    // How many loads have begun, and whether all of them had when the first read was still going.
    const auto begun = std::make_shared<std::atomic<std::size_t>>(0);
    const auto all_began_during_a_read = std::make_shared<std::atomic<bool>>(false);
    const ob::FileClientIdentitySource source(
        rig.folder, [at = rig.now] { return at; },
        [=](std::string_view) -> KeyRead {
            const int now_running = running->fetch_add(1) + 1;
            int seen = peak->load();
            while (now_running > seen && !peak->compare_exchange_weak(seen, now_running)) {
            }
            if (reads->load() == 0) {
                // The first read is held until every load has begun, so that they did overlap it.
                all_began_during_a_read->store(
                    yuzu::test::spin_until([&] { return begun->load() == kLoads; }));
                // Then it is held a little longer, so that a second read that is let in while it
                // runs has the time to arrive and is seen in `peak`. With one read at a time
                // nothing arrives and the wait runs out.
                (void)yuzu::test::spin_until([&] { return running->load() > 1; }, 500ms);
            }
            running->fetch_sub(1);
            reads->fetch_add(1);
            return secure_bytes(good);
        },
        10s * yuzu::test::kSpinScale);

    const auto start = std::make_shared<Latch>();
    const yuzu::test::ScopeExit release_at_end{[start] { start->open(); }};
    std::vector<char> succeeded(kLoads, 0);
    yuzu::test::must_return_within(yuzu::test::kReturnBound, "overlapping loads", [&] {
        std::vector<std::jthread> threads;
        for (std::size_t i = 0; i < kLoads; ++i) {
            threads.emplace_back([&, i] {
                start->wait();
                begun->fetch_add(1);
                succeeded[i] = source.load(s).has_value() ? 1 : 0;
            });
        }
        start->open();
    });
    for (const char ok : succeeded)
        CHECK(ok == 1);
    CHECK(reads->load() == static_cast<int>(kLoads));
    // Every load had begun while the first read ran: the calls did overlap. What is not shown is
    // that each of them was already waiting for the slot then; it may still have been in its
    // checks, which only a seam inside the load could tell.
    CHECK(all_began_during_a_read->load());
    CHECK(peak->load() == 1);
}

TEST_CASE("outbound_client_identity: a reader that throws or answers a fault is a refused load",
          "[outbound_client_identity][bounded_read][log]") {
    using Fault = ob::ClientIdentityFault;
    using yuzu::server::StrictKeyFault;
    const Rig rig;
    const auto pki = oc::make_pki();
    const auto s = settings_for(pki);
    const std::string good = oc::key_pem(pki.leaf_key.get());

    struct Case {
        const char* what;
        std::function<KeyRead()> answer;
        const char* cause;
    };
    const std::vector<Case> cases{
        {"throws", []() -> KeyRead { throw std::runtime_error("reader failed"); }, "unreadable"},
        {"BadName", [] { return KeyRead(std::unexpected(StrictKeyFault::BadName)); }, "unsafe"},
        {"Missing", [] { return KeyRead(std::unexpected(StrictKeyFault::Missing)); }, "missing"},
        {"Unsafe", [] { return KeyRead(std::unexpected(StrictKeyFault::Unsafe)); }, "unsafe"},
        {"TooLarge", [] { return KeyRead(std::unexpected(StrictKeyFault::TooLarge)); }, "too_large"},
        {"ReadFailed", [] { return KeyRead(std::unexpected(StrictKeyFault::ReadFailed)); },
         "unreadable"},
        {"Unsupported", [] { return KeyRead(std::unexpected(StrictKeyFault::Unsupported)); },
         "unsupported"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.what) {
            const ob::FileClientIdentitySource source(
                rig.folder, [at = rig.now] { return at; },
                [answer = c.answer](std::string_view) { return answer(); });
            LogCapture capture;
            CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
            // The slot is free at once: the next load is not held up by the one that failed.
            CHECK(fault_of(source.load(s)) == Fault::KeyUnavailable);
            const std::string log = capture.text();
            CAPTURE(log);
            CHECK(lines_with(log, c.cause) == 2);
            CHECK(lines_with(log, "vendor-a") == 2);
            CHECK(log.find("reader failed") == std::string::npos);
        }
    }
    SECTION("a reader that answers a key is as good as the file") {
        const ob::FileClientIdentitySource source(
            rig.folder, [at = rig.now] { return at; },
            [good](std::string_view name) -> KeyRead {
                // The worker passes the key's name, nothing else.
                if (name != "vendor-a")
                    return std::unexpected(StrictKeyFault::Missing);
                return secure_bytes(good);
            });
        CHECK(source.load(s));
    }
}

TEST_CASE("outbound_client_identity: a stored chain that the write rules refuse because of its "
          "signature is refused as unsupported",
          "[outbound_client_identity][log]") {
    using Fault = ob::ClientIdentityFault;
    const Rig rig;
    const auto source = rig.source();

    // An RSA-2048 leaf signed with SHA-1, as a stored row holds it: the text is in canonical form
    // and the write rules refuse it.
    oc::CertSpec weak_signature = oc::client_leaf_spec();
    weak_signature.sha1_signature = true;
    const auto weak = oc::make_pki(oc::KeyKind::Rsa2048, weak_signature);
    rig.put("vendor-a", oc::key_pem(weak.leaf_key.get()));
    ob::TlsSettings stored;
    stored.client_cert_pem = weak.chain();
    stored.client_key = "vendor-a";
    LogCapture capture;
    CHECK(fault_of(source.load(stored)) == Fault::KeyUnavailable);
    const std::string log = capture.text();
    CAPTURE(log);
    CHECK(lines_with(log, "unsupported") == 1);
    CHECK(log.find("BEGIN") == std::string::npos);

    // The same key and kind, signed with SHA-256: the control that the rest is as it should be.
    const auto strong = oc::make_pki(oc::KeyKind::Rsa2048);
    rig.put("vendor-a", oc::key_pem(strong.leaf_key.get()));
    CHECK(source.load(settings_for(strong)));
}

TEST_CASE("outbound_client_identity: a pair the TLS library will not use is refused as unusable",
          "[outbound_client_identity][log]") {
    using Fault = ob::ClientIdentityFault;
    const Rig rig;
    const auto source = rig.source();

    SECTION("a chain with a 1024-bit RSA intermediate") {
        const auto weak = oc::make_pki(oc::KeyKind::Ec256, oc::client_leaf_spec(), oc::KeyKind::Rsa1024);
        rig.put("vendor-a", oc::key_pem(weak.leaf_key.get()));
        LogCapture capture;
        CHECK(fault_of(source.load(settings_for(weak))) == Fault::KeyUnavailable);
        const std::string log = capture.text();
        CAPTURE(log);
        CHECK(lines_with(log, "unusable") == 1);

        const auto strong = oc::make_pki();
        rig.put("vendor-a", oc::key_pem(strong.leaf_key.get()));
        CHECK(source.load(settings_for(strong)));
    }
}

#endif
