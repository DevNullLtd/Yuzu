/**
 * test_outbound_tls.cpp: the TLS trust settings of an outbound connection
 * (server/core/src/outbound_tls.hpp): the strict reader of a custom CA bundle, the pin rules, the
 * trust digest and the check of a connected peer's key. Pure: no database, no socket. The
 * handshake the key check needs runs over an in-memory BIO pair.
 *
 * The two certificates below are fixed throwaway authorities. Their pins, DER digests and expiry
 * were taken with the openssl command line, not with the code under test, so the cases compare the
 * module against an independent reading. A pin is made with:
 *   openssl x509 -in ca.pem -pubkey -noout | openssl pkey -pubin -outform der |
 *     openssl dgst -sha256 -binary | openssl enc -base64
 */

#include "../../../server/core/src/outbound_tls.hpp"

// The interface header names OpenSSL's SSL only as a forward declaration.
#ifdef OPENSSL_VERSION_NUMBER
#error "outbound_tls.hpp must not include an OpenSSL header"
#endif

#include "fake_vendor/fake_vendor.hpp"
#include "outbound_client_cert_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace ob = yuzu::server::outbound;
namespace fv = yuzu::test::fake_vendor;
namespace oc = yuzu::test::outbound;

template <> struct Catch::StringMaker<ob::TlsFault> {
    static std::string convert(ob::TlsFault f) {
        static constexpr const char* kNames[] = {
            "CaTooLarge",   "CaNotCertificates", "CaTooMany",    "CaNotAuthority", "PinMalformed",
            "PinDuplicate", "PinsTooMany",       "NotCanonical", "Empty",
            "ClientChainTooLarge", "ClientChainNotCertificates", "ClientChainTooMany",
            "ClientCertificateUnusable", "ClientChainOrder", "ClientKeyName",
            "ClientPairIncomplete"};
        const auto i = static_cast<std::size_t>(f);
        return i < std::size(kNames) ? kNames[i] : "TlsFault(?)";
    }
};

namespace {

// ── Fixed throwaway authorities ──────────────────────────────────────────────

constexpr const char* kCaA = R"PEM(-----BEGIN CERTIFICATE-----
MIIBnTCCAUOgAwIBAgIUEBw0di+Da8XhGbdqpPqcPJYUZjAwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQWXV6dSBUZXN0IFJvb3QgQTAgFw0yNjEyMzAxNjMzMzBaGA8y
MTI2MTIwNjE2MzMzMFowGzEZMBcGA1UEAwwQWXV6dSBUZXN0IFJvb3QgQTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABAT1rTCAajkMU2W7bAF1qJ+eGYRNfRT5gLnh
n2hfk3VcqT7ZM9V8i8so9iP9YDT0jSlC+deoPva0XtwLXYriLkGjYzBhMB0GA1Ud
DgQWBBTKzFHJpblhQ1rc3bgp9FwbE6oebDAfBgNVHSMEGDAWgBTKzFHJpblhQ1rc
3bgp9FwbE6oebDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggq
hkjOPQQDAgNIADBFAiB3V0cZpj09oMSy6jVXScH7UwtNxhU8SrBKs3hfAFiyBwIh
APj09rUu5pr7nHf68lAtPaonhU231JTKlE2DoUBgtq1c
-----END CERTIFICATE-----
)PEM";
constexpr const char* kPinA = "/9d6zoYhFk1pkVp9Ei5EAvkdbiF6LdygAIE51JP/tdk=";
constexpr const char* kShaA = "d931152dd96ae2734cd85ab254cfbca815a266d2a85614f4918bf3844590a5e0";
constexpr std::int64_t kNotAfterA = 4952248410;

constexpr const char* kCaB = R"PEM(-----BEGIN CERTIFICATE-----
MIIBnTCCAUOgAwIBAgIUI/9PL8vtvV7WOiXrijwuetQ6Mr8wCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQWXV6dSBUZXN0IFJvb3QgQjAgFw0yNjEyMzAxNjMzMzRaGA8y
MTI2MTIwNjE2MzMzNFowGzEZMBcGA1UEAwwQWXV6dSBUZXN0IFJvb3QgQjBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABAEqj4A0/NlajEMLR3AcesFR8qevy5dkbx7g
+yaqkOmob746m6Y0znINmSVJfaIkbgZ6EsFwz4QvQFbCaJHgXZGjYzBhMB0GA1Ud
DgQWBBQTNyQRtEAxx2HBVcfEpsBBoYB9QjAfBgNVHSMEGDAWgBQTNyQRtEAxx2HB
VcfEpsBBoYB9QjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggq
hkjOPQQDAgNIADBFAiEA9w1k20djccEos/wNeIbkEU3Zfr061XcSK74qPct+nyIC
IGA0Icx7E+y2wl2ozs3GHcDuiZSMjV62q9x35QEEvm/P
-----END CERTIFICATE-----
)PEM";
constexpr const char* kPinB = "E5NM5p6I1IEb61dnVaII9CK4qZhxPErbcJZetxPhXJg=";
constexpr const char* kShaB = "fa41fbebcb2161c998fea873c56c1ed3ee5019a763974d262b6dc2af43f73501";
constexpr std::int64_t kNotAfterB = 4952248414;

constexpr std::string_view kBeginLine = "-----BEGIN CERTIFICATE-----";

// ── OpenSSL owners and independent readers (the module's own code is not used) ──

struct BioFree {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;
struct X509Free {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
using X509Ptr = std::unique_ptr<X509, X509Free>;
struct ExtFree {
    void operator()(X509_EXTENSION* e) const noexcept { X509_EXTENSION_free(e); }
};
using ExtPtr = std::unique_ptr<X509_EXTENSION, ExtFree>;
struct PkeyFree {
    void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
struct SslCtxFree {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxFree>;
struct SslFree {
    void operator()(SSL* s) const noexcept { SSL_free(s); }
};
using SslPtr = std::unique_ptr<SSL, SslFree>;

X509Ptr read_x509(const std::string& pem) {
    const BioPtr bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    REQUIRE(bio);
    X509Ptr x{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
    REQUIRE(x);
    return x;
}

std::vector<unsigned char> der_of(const std::string& pem) {
    const auto x = read_x509(pem);
    const int n = i2d_X509(x.get(), nullptr);
    REQUIRE(n > 0);
    std::vector<unsigned char> der(static_cast<std::size_t>(n));
    unsigned char* p = der.data();
    REQUIRE(i2d_X509(x.get(), &p) == n);
    return der;
}

std::string pem_of_der(const std::vector<unsigned char>& der) {
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_write_bio(out.get(), "CERTIFICATE", "", der.data(), static_cast<long>(der.size())) >
            0);
    char* p = nullptr;
    const long n = BIO_get_mem_data(out.get(), &p);
    REQUIRE(n > 0);
    return std::string(p, static_cast<std::size_t>(n));
}

std::string base64_of(const std::array<unsigned char, 32>& d) {
    std::array<unsigned char, 64> buf{};
    const int n = EVP_EncodeBlock(buf.data(), d.data(), static_cast<int>(d.size()));
    REQUIRE(n == 44);
    return std::string(reinterpret_cast<const char*>(buf.data()), static_cast<std::size_t>(n));
}

/// The pin of the key in `pem`, made the way the documented openssl command makes it.
std::string independent_pin(const std::string& pem) {
    const auto x = read_x509(pem);
    const int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x.get()), nullptr);
    REQUIRE(n > 0);
    std::vector<unsigned char> spki(static_cast<std::size_t>(n));
    unsigned char* p = spki.data();
    REQUIRE(i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x.get()), &p) == n);
    std::array<unsigned char, 32> digest{};
    unsigned int len = 0;
    REQUIRE(EVP_Digest(spki.data(), spki.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1);
    REQUIRE(len == 32);
    return base64_of(digest);
}

/// A well-formed pin that stands for no real key: 32 equal bytes.
std::string filler_pin(unsigned char value) {
    std::array<unsigned char, 32> d{};
    d.fill(value);
    return base64_of(d);
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    for (std::size_t at = 0; (at = s.find(from, at)) != std::string::npos; at += to.size())
        s.replace(at, from.size(), to);
    return s;
}

std::string repeat(const std::string& s, std::size_t n) {
    std::string out;
    for (std::size_t i = 0; i < n; ++i)
        out += s;
    return out;
}

/// A self-signed authority made here: one subject entry padded to `pad_bytes`, a validity chosen
/// as seconds from the time of the call, and the one RSA key of the process. RSA signatures have
/// a fixed length, so the size of the block depends only on the padding.
struct AuthoritySpec {
    std::size_t pad_bytes = 0;
    long not_before = -86400L;
    long not_after = 86400L * 365;
};

EVP_PKEY* shared_rsa_key() {
    static const PkeyPtr key{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048))};
    REQUIRE(key);
    return key.get();
}

std::string make_authority_pem(const AuthoritySpec& spec) {
    const X509Ptr x{X509_new()};
    REQUIRE(x);
    REQUIRE(X509_set_version(x.get(), 2) == 1);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(x.get()), spec.not_before) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(x.get()), spec.not_after) != nullptr);
    REQUIRE(X509_set_pubkey(x.get(), shared_rsa_key()) == 1);
    X509_NAME* name = X509_get_subject_name(x.get());
    REQUIRE(X509_NAME_add_entry_by_txt(
                name, "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>("Yuzu Test Made Authority"), -1, -1,
                0) == 1);
    if (spec.pad_bytes > 0) {
        const std::string pad(spec.pad_bytes, 'p');
        REQUIRE(X509_NAME_add_entry_by_NID(name, NID_description, V_ASN1_UTF8STRING,
                                           reinterpret_cast<const unsigned char*>(pad.data()),
                                           static_cast<int>(pad.size()), -1, 0) == 1);
    }
    REQUIRE(X509_set_issuer_name(x.get(), name) == 1);
    const ExtPtr ext{
        X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE")};
    REQUIRE(ext);
    REQUIRE(X509_add_ext(x.get(), ext.get(), -1) == 1);
    REQUIRE(X509_sign(x.get(), shared_rsa_key(), EVP_sha256()) > 0);
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_write_bio_X509(out.get(), x.get()) == 1);
    char* p = nullptr;
    const long n = BIO_get_mem_data(out.get(), &p);
    REQUIRE(n > 0);
    return std::string(p, static_cast<std::size_t>(n));
}

/// The same block with its Base64 text in lines of `width` characters.
std::string rewrap(const std::string& pem, std::size_t width) {
    const auto body_at = pem.find('\n') + 1;
    const auto end_at = pem.find("-----END");
    REQUIRE(end_at != std::string::npos);
    std::string body;
    for (auto i = body_at; i < end_at; ++i) {
        if (pem[i] != '\n')
            body.push_back(pem[i]);
    }
    std::string out = pem.substr(0, body_at);
    for (std::size_t i = 0; i < body.size(); i += width) {
        out.append(body, i, width);
        out.push_back('\n');
    }
    out += pem.substr(end_at);
    return out;
}

/// `pem`'s certificate written as a block encrypted under an EMPTY password (AES-128-CBC, with
/// the Proc-Type and DEK-Info header lines).
std::string encrypted_under_empty_password(const std::string& pem) {
    const auto x = read_x509(pem);
    const BioPtr out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_ASN1_write_bio(reinterpret_cast<i2d_of_void*>(i2d_X509), "CERTIFICATE", out.get(),
                               x.get(), EVP_aes_128_cbc(),
                               reinterpret_cast<const unsigned char*>(""), 0, nullptr,
                               nullptr) == 1);
    char* p = nullptr;
    const long n = BIO_get_mem_data(out.get(), &p);
    REQUIRE(n > 0);
    return std::string(p, static_cast<std::size_t>(n));
}

int password_callback_empty(char*, int, int, void*) {
    return 0;
}
int password_callback_refusing(char*, int, int, void*) {
    return -1;
}

/// The DER of the first certificate in `pem`, read with `callback` as the password source; empty
/// when OpenSSL refuses.
std::vector<unsigned char> der_read_with(const std::string& pem, pem_password_cb* callback) {
    const BioPtr bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    REQUIRE(bio);
    const X509Ptr x{PEM_read_bio_X509(bio.get(), nullptr, callback, nullptr)};
    ERR_clear_error();
    if (!x)
        return {};
    const int n = i2d_X509(x.get(), nullptr);
    REQUIRE(n > 0);
    std::vector<unsigned char> der(static_cast<std::size_t>(n));
    unsigned char* at = der.data();
    REQUIRE(i2d_X509(x.get(), &at) == n);
    return der;
}

std::string independent_sha256_hex(const std::vector<unsigned char>& der) {
    std::array<unsigned char, 32> digest{};
    unsigned int len = 0;
    REQUIRE(EVP_Digest(der.data(), der.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1);
    REQUIRE(len == 32);
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    for (const auto b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

std::int64_t independent_not_after(const std::string& pem) {
    const auto x = read_x509(pem);
    std::tm tm{};
    REQUIRE(ASN1_TIME_to_tm(X509_get0_notAfter(x.get()), &tm) == 1);
    return static_cast<std::int64_t>(::timegm(&tm));
}

std::optional<ob::TlsFault> fault_of(std::string_view pem) {
    auto r = ob::canonical_ca_bundle(pem);
    if (r)
        return std::nullopt;
    return r.error();
}

std::optional<ob::TlsFault> pin_fault_of(std::vector<std::string> pins) {
    auto r = ob::canonical_pins(std::move(pins));
    if (r)
        return std::nullopt;
    return r.error();
}

bool queue_is_empty() {
    return ERR_peek_error() == 0;
}

/// Puts an error on this thread's queue, so a call that leaves the queue empty cleared it.
void seed_error() {
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, 1);
    REQUIRE_FALSE(queue_is_empty());
}

ob::TlsSettings settings(std::string ca, std::vector<std::string> pins,
                         ob::TlsFloor floor = ob::TlsFloor::Tls12) {
    ob::TlsSettings s;
    s.ca_pem = std::move(ca);
    s.spki_pins = std::move(pins);
    s.min_version = floor;
    return s;
}

} // namespace

// ── Interface shape ──────────────────────────────────────────────────────────

TEST_CASE("outbound_tls: shape of the interface", "[outbound_tls]") {
    static_assert(std::is_nothrow_invocable_v<decltype(&ob::peer_key_is_pinned), const ssl_st*,
                                              const std::vector<std::string>&>);
    static_assert(ob::kSpkiPinChars == 44);
    static_assert(ob::tls_floor_from_name("1.2") == ob::TlsFloor::Tls12);
    static_assert(ob::tls_floor_from_name("1.3") == ob::TlsFloor::Tls13);
    static_assert(!ob::tls_floor_from_name("1.1").has_value());
    static_assert(!ob::tls_floor_from_name("").has_value());
    static_assert(ob::name(ob::TlsFloor::Tls12) == "1.2");
    static_assert(ob::name(ob::TlsFloor::Tls13) == "1.3");

    CHECK_FALSE(settings("", {}).narrows_trust());
    CHECK_FALSE(settings("", {}, ob::TlsFloor::Tls13).narrows_trust());
    CHECK(settings(kCaA, {}).narrows_trust());
    CHECK(settings("", {kPinA}).narrows_trust());
    CHECK(settings(kCaA, {}) == settings(kCaA, {}));
    CHECK_FALSE(settings(kCaA, {}) == settings(kCaB, {}));
    CHECK_FALSE(settings(kCaA, {}) == settings(kCaA, {}, ob::TlsFloor::Tls13));
}

// ── The CA bundle ────────────────────────────────────────────────────────────

TEST_CASE("outbound_tls: a bundle is returned as one canonical block per certificate",
          "[outbound_tls]") {
    const std::string a = kCaA;
    const std::string b = kCaB;

    SECTION("one certificate, already canonical, comes back as it is") {
        const auto r = ob::canonical_ca_bundle(a);
        REQUIRE(r);
        CHECK(*r == a);
        const auto again = ob::canonical_ca_bundle(*r);
        REQUIRE(again);
        CHECK(*again == *r);
    }
    SECTION("two certificates keep their order, one block each") {
        const auto ab = ob::canonical_ca_bundle(a + b);
        const auto ba = ob::canonical_ca_bundle(b + a);
        REQUIRE(ab);
        REQUIRE(ba);
        CHECK(*ab == a + b);
        CHECK(*ba == b + a);
        CHECK(*ab != *ba);
    }
    SECTION("white space around and between the blocks is dropped, line ends are normalised") {
        const auto r = ob::canonical_ca_bundle("\r\n  \t" + replace_all(a, "\n", "\r\n") +
                                               "\r\n\r\n\n   " + b + " \n\t");
        REQUIRE(r);
        CHECK(*r == a + b);
    }
    SECTION("the last line need not end with a line end") {
        const auto r = ob::canonical_ca_bundle(a.substr(0, a.size() - 1));
        REQUIRE(r);
        CHECK(*r == a);
    }
    SECTION("twelve certificates are accepted") {
        const auto r = ob::canonical_ca_bundle(repeat(a, ob::kMaxCaCertificates));
        REQUIRE(r);
        CHECK(*r == repeat(a, ob::kMaxCaCertificates));
    }
    SECTION("a bundle of the test authority's own certificate is a bundle") {
        const auto& pki = fv::shared_test_pki();
        const auto r = ob::canonical_ca_bundle(pki.ca_pem);
        REQUIRE(r);
        const auto again = ob::canonical_ca_bundle(*r);
        REQUIRE(again);
        CHECK(*again == *r);
    }
}

TEST_CASE("outbound_tls: a bundle that is not only certificates is refused", "[outbound_tls]") {
    const std::string a = kCaA;
    const std::string b = kCaB;
    const auto& pki = fv::shared_test_pki();
    const auto not_cert = ob::TlsFault::CaNotCertificates;

    SECTION("nothing, white space, or text that is not PEM") {
        CHECK(fault_of("") == not_cert);
        CHECK(fault_of("  \r\n\t ") == not_cert);
        CHECK(fault_of("hello") == not_cert);
        CHECK(fault_of(std::string(1, '\0')) == not_cert);
    }
    SECTION("text before, between or after the blocks") {
        CHECK(fault_of("note\n" + a) == not_cert);
        CHECK(fault_of(a + "note\n" + b) == not_cert);
        CHECK(fault_of(a + "note") == not_cert);
        CHECK(fault_of(a + std::string(1, '\0')) == not_cert);
        CHECK(fault_of(a + b + "-----BEGIN CERTIFICATE-----\n") == not_cert);
    }
    SECTION("a private key is refused, alone or after a certificate") {
        CHECK(fault_of(pki.leaf_key_pem) == not_cert);
        CHECK(fault_of(a + pki.leaf_key_pem) == not_cert);
        CHECK(fault_of(pki.leaf_key_pem + a) == not_cert);
    }
    SECTION("another label is not a certificate") {
        CHECK(fault_of(replace_all(a, "CERTIFICATE", "TRUSTED CERTIFICATE")) == not_cert);
        CHECK(fault_of(replace_all(a, "CERTIFICATE", "X509 CERTIFICATE")) == not_cert);
        CHECK(fault_of(replace_all(a, "CERTIFICATE", "CERTIFICATE REQUEST")) == not_cert);
        CHECK(fault_of(replace_all(a, "CERTIFICATE", "PUBLIC KEY")) == not_cert);
    }
    SECTION("a block with no end, a second begin inside a block, an end with no begin") {
        CHECK(fault_of(a.substr(0, a.find("-----END"))) == not_cert);
        CHECK(fault_of(std::string(kBeginLine) + "\n" + a) == not_cert);
        CHECK(fault_of(a.substr(a.find("-----END"))) == not_cert);
    }
    SECTION("a header line, encrypted or not") {
        const auto eol = a.find('\n') + 1;
        const std::string encrypted = a.substr(0, eol) +
                                      "Proc-Type: 4,ENCRYPTED\n"
                                      "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
                                      a.substr(eol);
        const std::string plain = a.substr(0, eol) + "Note: x\n\n" + a.substr(eol);
        CHECK(fault_of(encrypted) == not_cert);
        CHECK(fault_of(plain) == not_cert);
    }
    SECTION("text that is not Base64 inside a block") {
        std::string bad = a;
        bad[a.find('\n') + 5] = '!';
        CHECK(fault_of(bad) == not_cert);
    }
    SECTION("bytes after the certificate inside the block, or a cut certificate") {
        auto der = der_of(a);
        auto longer = der;
        longer.push_back(0x00);
        longer.push_back(0x01);
        CHECK(fault_of(pem_of_der(longer)) == not_cert);
        auto shorter = der;
        shorter.resize(shorter.size() - 3);
        CHECK(fault_of(pem_of_der(shorter)) == not_cert);
        CHECK(fault_of(pem_of_der(std::vector<unsigned char>{0x30, 0x03, 0x02, 0x01, 0x01})) ==
              not_cert);
        // The unchanged DER, written the same way, is read.
        CHECK(fault_of(pem_of_der(der)) == std::nullopt);
    }
    SECTION("a certificate that is not an authority") {
        CHECK(fault_of(pki.leaf_cert_pem) == ob::TlsFault::CaNotAuthority);
        CHECK(fault_of(a + pki.leaf_cert_pem) == ob::TlsFault::CaNotAuthority);
        CHECK(fault_of(pki.leaf_cert_pem + a) == ob::TlsFault::CaNotAuthority);
    }
    SECTION("too many certificates, and too many bytes") {
        CHECK(fault_of(repeat(a, ob::kMaxCaCertificates + 1)) == ob::TlsFault::CaTooMany);
        CHECK(fault_of(std::string(ob::kMaxCaBundleBytes + 1, 'x')) == ob::TlsFault::CaTooLarge);
        // The size is judged before the text: a valid bundle padded past the limit is too large,
        // and a limit-sized text is read (and refused for what it is).
        CHECK(fault_of(a + std::string(ob::kMaxCaBundleBytes, ' ')) == ob::TlsFault::CaTooLarge);
        CHECK(fault_of(std::string(ob::kMaxCaBundleBytes, 'x')) == not_cert);
        CHECK(fault_of(a + std::string(ob::kMaxCaBundleBytes - a.size(), ' ')) == std::nullopt);
    }
}

TEST_CASE("outbound_tls: the OpenSSL error queue is clear after every way out", "[outbound_tls]") {
    const std::string a = kCaA;
    const auto& pki = fv::shared_test_pki();
    std::string bad_base64 = a;
    bad_base64[a.find('\n') + 5] = '!';

    for (const auto& text :
         {a, bad_base64, pki.leaf_cert_pem, pki.leaf_key_pem, std::string("x"), std::string()}) {
        seed_error();
        (void)ob::canonical_ca_bundle(text);
        CHECK(queue_is_empty());
        seed_error();
        (void)ob::describe_ca_bundle(text);
        CHECK(queue_is_empty());
    }
    seed_error();
    (void)ob::tls_trust_digest(settings(a, {kPinA}));
    CHECK(queue_is_empty());
}

TEST_CASE("outbound_tls: a block encrypted under an empty password is refused", "[outbound_tls]") {
    // OpenSSL reads a password callback that returns 0 as an empty password and decrypts with it;
    // only a negative return refuses. The fixture is made here, really encrypted: the checks on
    // it show that a callback returning 0 opens it, so a refusal below is the reader's.
    const std::string a = kCaA;
    const std::string encrypted = encrypted_under_empty_password(a);
    REQUIRE(encrypted.find("Proc-Type: 4,ENCRYPTED") != std::string::npos);
    REQUIRE(encrypted.find("DEK-Info: AES-128-CBC,") != std::string::npos);
    REQUIRE(encrypted != a);
    // The certificate is not readable when the callback refuses, and is the certificate of `a`
    // when the callback says the password is empty.
    REQUIRE(der_read_with(encrypted, password_callback_refusing).empty());
    REQUIRE(der_read_with(encrypted, password_callback_empty) == der_of(a));

    CHECK(fault_of(encrypted) == ob::TlsFault::CaNotCertificates);
    CHECK(fault_of(a + encrypted) == ob::TlsFault::CaNotCertificates);
    CHECK(fault_of(encrypted + a) == ob::TlsFault::CaNotCertificates);
    CHECK(ob::describe_ca_bundle(encrypted).empty());
    CHECK(ob::validate_tls(settings(encrypted, {})) == ob::TlsFault::CaNotCertificates);
    seed_error();
    (void)ob::canonical_ca_bundle(encrypted);
    CHECK(queue_is_empty());
}

TEST_CASE("outbound_tls: the canonical text is held to the size limit as well", "[outbound_tls]") {
    // One authority whose subject is padded, so that its block is a chosen number of bytes: the
    // first padding that gives exactly the limit, and the first that gives more. The padding is
    // in the subject and in the issuer, which are the same name.
    constexpr std::size_t kProbePad = 8000;
    const auto probe = make_authority_pem(AuthoritySpec{.pad_bytes = kProbePad});
    REQUIRE(probe.size() < ob::kMaxCaBundleBytes);
    std::string at_limit;
    std::string over_limit;
    for (std::size_t pad = kProbePad + (ob::kMaxCaBundleBytes - probe.size()) * 36 / 100;
         pad < kProbePad + 2000 && over_limit.empty(); ++pad) {
        AuthoritySpec spec;
        spec.pad_bytes = pad;
        auto pem = make_authority_pem(spec);
        if (pem.size() == ob::kMaxCaBundleBytes)
            at_limit = std::move(pem);
        else if (pem.size() > ob::kMaxCaBundleBytes)
            over_limit = std::move(pem);
    }
    REQUIRE_FALSE(at_limit.empty());
    REQUIRE_FALSE(over_limit.empty());

    SECTION("a canonical text of exactly the limit is accepted, also written with longer lines") {
        const auto r = ob::canonical_ca_bundle(at_limit);
        REQUIRE(r);
        CHECK(*r == at_limit);
        CHECK(r->size() == ob::kMaxCaBundleBytes);
        const auto longer_lines = rewrap(at_limit, 76);
        REQUIRE(longer_lines.size() < ob::kMaxCaBundleBytes);
        CHECK(ob::canonical_ca_bundle(longer_lines) == at_limit);
        CHECK(ob::validate_tls(settings(at_limit, {})) == std::nullopt);
    }
    SECTION("an input within the limit whose canonical text is over it is too large") {
        const auto longer_lines = rewrap(over_limit, 76);
        REQUIRE(longer_lines.size() <= ob::kMaxCaBundleBytes);
        REQUIRE(over_limit.size() > ob::kMaxCaBundleBytes);
        CHECK(fault_of(longer_lines) == ob::TlsFault::CaTooLarge);
    }
    SECTION("an input over the limit is refused before it is read") {
        CHECK(fault_of(at_limit + " ") == ob::TlsFault::CaTooLarge);
    }
}

TEST_CASE("outbound_tls: an authority that has expired, or is not yet valid, is read",
          "[outbound_tls]") {
    // Expiry is not judged by the reader: a send judges it. The rule is stated in the header.
    struct Case {
        const char* name;
        long not_before;
        long not_after;
    };
    const Case cases[] = {{"expired a day ago", -86400L * 30, -86400L},
                          {"valid from tomorrow", 86400L, 86400L * 30}};
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    for (const auto& c : cases) {
        INFO(c.name);
        AuthoritySpec spec;
        spec.not_before = c.not_before;
        spec.not_after = c.not_after;
        const std::string pem = make_authority_pem(spec);
        const auto r = ob::canonical_ca_bundle(pem);
        REQUIRE(r);
        CHECK(*r == pem);
        CHECK(ob::validate_tls(settings(pem, {})) == std::nullopt);
        const auto d = ob::describe_ca_bundle(pem);
        REQUIRE(d.size() == 1);
        CHECK(d[0].not_after == independent_not_after(pem));
        CHECK(d[0].sha256 == independent_sha256_hex(der_of(pem)));
        if (c.not_after < 0)
            CHECK(d[0].not_after < now);
        else
            CHECK(d[0].not_after > now);
    }
}

// ── Pins ─────────────────────────────────────────────────────────────────────

TEST_CASE("outbound_tls: pins are sorted and each must be the one spelling of 32 bytes",
          "[outbound_tls]") {
    SECTION("no pins is returned as it is") {
        const auto r = ob::canonical_pins({});
        REQUIRE(r);
        CHECK(r->empty());
    }
    SECTION("pins come back sorted") {
        const auto r = ob::canonical_pins({kPinB, kPinA});
        REQUIRE(r);
        REQUIRE(r->size() == 2);
        CHECK((*r)[0] == kPinA); // '/' sorts before 'E'
        CHECK((*r)[1] == kPinB);
        const auto again = ob::canonical_pins(*r);
        REQUIRE(again);
        CHECK(*again == *r);
    }
    SECTION("eight pins are accepted") {
        std::vector<std::string> pins;
        for (unsigned char i = 1; i <= ob::kMaxSpkiPins; ++i)
            pins.push_back(filler_pin(i));
        const auto r = ob::canonical_pins(pins);
        REQUIRE(r);
        CHECK(r->size() == ob::kMaxSpkiPins);
    }
    SECTION("what is not the canonical spelling of 32 bytes") {
        const std::string pin = kPinA;
        const auto bad = ob::TlsFault::PinMalformed;
        CHECK(pin_fault_of({""}) == bad);
        CHECK(pin_fault_of({pin.substr(0, 43)}) == bad);
        CHECK(pin_fault_of({pin + "A"}) == bad);
        CHECK(pin_fault_of({pin + " "}) == bad);
        CHECK(pin_fault_of({" " + pin.substr(1)}) == bad);
        CHECK(pin_fault_of({pin.substr(0, 43) + "A"}) == bad); // no padding
        CHECK(pin_fault_of({pin.substr(0, 42) + "=="}) == bad);
        CHECK(pin_fault_of({replace_all(pin, "/", "_")}) == bad); // the URL-safe alphabet
        CHECK(pin_fault_of({"-9d6zoYhFk1pkVp9Ei5EAvkdbiF6LdygAIE51JP/tdk="}) == bad);
        // The last character before the padding carries two unused bits: they must be zero.
        auto loose = pin;
        loose[42] = 'l'; // 'k' is 36 (low bits 00), 'l' is 37 (low bits 01)
        CHECK(pin_fault_of({loose}) == bad);
        // Hex, and a 20-byte SHA-1 pin, are not pins.
        CHECK(pin_fault_of({std::string(64, 'a')}) == bad);
        CHECK(pin_fault_of({"AAAAAAAAAAAAAAAAAAAAAAAAAAAA"}) == bad);
    }
    SECTION("a duplicate, in any order") {
        CHECK(pin_fault_of({kPinA, kPinA}) == ob::TlsFault::PinDuplicate);
        CHECK(pin_fault_of({kPinA, kPinB, kPinA}) == ob::TlsFault::PinDuplicate);
    }
    SECTION("more than eight") {
        std::vector<std::string> pins;
        for (unsigned char i = 1; i <= ob::kMaxSpkiPins + 1; ++i)
            pins.push_back(filler_pin(i));
        CHECK(pin_fault_of(pins) == ob::TlsFault::PinsTooMany);
        // The count is judged first.
        pins.back() = "x";
        CHECK(pin_fault_of(pins) == ob::TlsFault::PinsTooMany);
    }
}

// ── The settings as a whole ──────────────────────────────────────────────────

TEST_CASE("outbound_tls: validate_tls", "[outbound_tls]") {
    const auto& pki = fv::shared_test_pki();
    using F = ob::TlsFault;

    SECTION("each member alone, and all of them") {
        CHECK(ob::validate_tls(settings("", {}, ob::TlsFloor::Tls13)) == std::nullopt);
        CHECK(ob::validate_tls(settings(kCaA, {})) == std::nullopt);
        CHECK(ob::validate_tls(settings("", {kPinA})) == std::nullopt);
        CHECK(ob::validate_tls(settings(std::string(kCaA) + kCaB, {kPinA, kPinB},
                                        ob::TlsFloor::Tls13)) == std::nullopt);
        CHECK(ob::validate_tls(settings(pki.ca_pem, {})) == std::nullopt);
    }
    SECTION("every member at its default is refused") {
        CHECK(ob::validate_tls(settings("", {})) == F::Empty);
    }
    SECTION("a floor that is not one of the two") {
        CHECK(ob::validate_tls(settings(kCaA, {}, static_cast<ob::TlsFloor>(7))) ==
              F::NotCanonical);
        CHECK(ob::validate_tls(settings("", {}, static_cast<ob::TlsFloor>(255))) ==
              F::NotCanonical);
    }
    SECTION("a bundle that is valid but not canonical") {
        CHECK(ob::validate_tls(settings(replace_all(kCaA, "\n", "\r\n"), {})) == F::NotCanonical);
        CHECK(ob::validate_tls(settings("\n" + std::string(kCaA), {})) == F::NotCanonical);
        CHECK(ob::validate_tls(settings(std::string(kCaA) + "\n", {})) == F::NotCanonical);
    }
    SECTION("a bundle that is refused says why") {
        CHECK(ob::validate_tls(settings("x", {})) == F::CaNotCertificates);
        CHECK(ob::validate_tls(settings(pki.leaf_cert_pem, {})) == F::CaNotAuthority);
        CHECK(ob::validate_tls(settings(repeat(kCaA, ob::kMaxCaCertificates + 1), {})) ==
              F::CaTooMany);
        CHECK(ob::validate_tls(settings(std::string(ob::kMaxCaBundleBytes + 1, 'x'), {})) ==
              F::CaTooLarge);
        CHECK(ob::validate_tls(settings(" ", {}, ob::TlsFloor::Tls13)) == F::CaNotCertificates);
    }
    SECTION("pins that are valid but not canonical, and pins that are refused") {
        CHECK(ob::validate_tls(settings("", {kPinB, kPinA})) == F::NotCanonical);
        CHECK(ob::validate_tls(settings("", {kPinA, kPinA})) == F::PinDuplicate);
        CHECK(ob::validate_tls(settings("", {"nope"})) == F::PinMalformed);
        CHECK(ob::validate_tls(settings(kCaA, {""})) == F::PinMalformed);
        std::vector<std::string> nine;
        for (unsigned char i = 1; i <= ob::kMaxSpkiPins + 1; ++i)
            nine.push_back(filler_pin(i));
        CHECK(ob::validate_tls(settings("", nine)) == F::PinsTooMany);
    }
    SECTION("the bundle is judged before the pins") {
        CHECK(ob::validate_tls(settings("x", {"y"})) == F::CaNotCertificates);
    }
}

// ── The trust digest ─────────────────────────────────────────────────────────

TEST_CASE("outbound_tls: the trust digest", "[outbound_tls]") {
    SECTION("fixed answers over the length-prefixed input") {
        // Input: <len>:<ca> <len>:<pin count> <len>:<pin> ...  (SHA-256 taken with sha256sum)
        CHECK(ob::tls_trust_digest(settings("", {})) ==
              "1dec49fcb20b2578e4fc86c84847e477604a9bac6149b707765e31c85defcde0");
        CHECK(ob::tls_trust_digest(settings("abcd", {"x"})) ==
              "b0ca2809d0c5668d989f71d974338b9c00560951901cbf7de7fb3aaa7dbc60f2");
    }
    SECTION("lower-case hex of 32 bytes, the same every time") {
        const auto d = ob::tls_trust_digest(settings(kCaA, {kPinA, kPinB}));
        REQUIRE(d);
        CHECK(d->size() == 64);
        CHECK(std::ranges::all_of(
            *d, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }));
        CHECK(ob::tls_trust_digest(settings(kCaA, {kPinA, kPinB})) == d);
    }
    SECTION("each of the bundle and the pins changes it; the floor does not") {
        const auto base = ob::tls_trust_digest(settings(kCaA, {kPinA}));
        REQUIRE(base);
        CHECK(ob::tls_trust_digest(settings(kCaB, {kPinA})) != base);
        CHECK(ob::tls_trust_digest(settings("", {kPinA})) != base);
        CHECK(ob::tls_trust_digest(settings(kCaA, {})) != base);
        CHECK(ob::tls_trust_digest(settings(kCaA, {kPinB})) != base);
        CHECK(ob::tls_trust_digest(settings(kCaA, {kPinA, kPinB})) != base);
        CHECK(ob::tls_trust_digest(settings(std::string(kCaA) + kCaB, {kPinA})) != base);
        CHECK(ob::tls_trust_digest(settings(kCaA, {kPinA}, ob::TlsFloor::Tls13)) == base);
    }
    SECTION("no two different sets share an input") {
        // Joined without lengths these would all read "abc".
        const auto one = ob::tls_trust_digest(settings("ab", {"c"}));
        const auto two = ob::tls_trust_digest(settings("a", {"bc"}));
        const auto three = ob::tls_trust_digest(settings("", {"abc"}));
        const auto four = ob::tls_trust_digest(settings("abc", {}));
        const auto five = ob::tls_trust_digest(settings("", {"a", "bc"}));
        const auto six = ob::tls_trust_digest(settings("", {"ab", "c"}));
        std::vector<std::optional<std::string>> all{one, two, three, four, five, six};
        for (std::size_t i = 0; i < all.size(); ++i) {
            REQUIRE(all[i]);
            for (std::size_t j = i + 1; j < all.size(); ++j)
                CHECK(all[i] != all[j]);
        }
    }
}

// ── What a read shows ────────────────────────────────────────────────────────

TEST_CASE("outbound_tls: describe_ca_bundle", "[outbound_tls]") {
    const std::string a = kCaA;
    const std::string b = kCaB;

    SECTION("one entry per certificate, in order, with the DER digest and the expiry") {
        const auto d = ob::describe_ca_bundle(a + b);
        REQUIRE(d.size() == 2);
        CHECK(d[0].sha256 == kShaA);
        CHECK(d[0].not_after == kNotAfterA);
        CHECK(d[1].sha256 == kShaB);
        CHECK(d[1].not_after == kNotAfterB);
        const auto swapped = ob::describe_ca_bundle(b + a);
        REQUIRE(swapped.size() == 2);
        CHECK(swapped[0].sha256 == kShaB);
        CHECK(swapped[1].sha256 == kShaA);
    }
    SECTION("the canonical text and the text it came from read the same") {
        const std::string loose = "\r\n" + replace_all(a + b, "\n", "\r\n");
        const auto canonical = ob::canonical_ca_bundle(loose);
        REQUIRE(canonical);
        const auto from_loose = ob::describe_ca_bundle(loose);
        const auto from_canonical = ob::describe_ca_bundle(*canonical);
        REQUIRE(from_loose.size() == 2);
        REQUIRE(from_canonical.size() == 2);
        for (std::size_t i = 0; i < 2; ++i) {
            CHECK(from_loose[i].sha256 == from_canonical[i].sha256);
            CHECK(from_loose[i].not_after == from_canonical[i].not_after);
        }
    }
    SECTION("a duplicate certificate is listed twice") {
        const auto d = ob::describe_ca_bundle(a + a);
        REQUIRE(d.size() == 2);
        CHECK(d[0].sha256 == d[1].sha256);
    }
    SECTION("a bundle that cannot be read has no entries") {
        CHECK(ob::describe_ca_bundle("").empty());
        CHECK(ob::describe_ca_bundle("x").empty());
        CHECK(ob::describe_ca_bundle(a + "x").empty());
        CHECK(ob::describe_ca_bundle(fv::shared_test_pki().leaf_cert_pem).empty());
        CHECK(ob::describe_ca_bundle(fv::shared_test_pki().leaf_key_pem).empty());
        CHECK(ob::describe_ca_bundle(repeat(a, ob::kMaxCaCertificates + 1)).empty());
    }
}

// ── The pin check against a connected peer ───────────────────────────────────

namespace {

/// A client connection that has finished its handshake, over an in-memory BIO pair, with a server
/// that shows `cert_pem` and then `chain_pem` (none when empty). The client checks nothing.
struct Connected {
    SslCtxPtr server_ctx;
    SslCtxPtr client_ctx;
    SslPtr server;
    SslPtr client;
};

Connected connect_pair(const std::string& cert_pem, const std::string& key_pem,
                       const std::string& chain_pem) {
    Connected c;
    c.server_ctx.reset(SSL_CTX_new(TLS_server_method()));
    c.client_ctx.reset(SSL_CTX_new(TLS_client_method()));
    REQUIRE(c.server_ctx);
    REQUIRE(c.client_ctx);

    const auto cert = read_x509(cert_pem);
    const BioPtr key_bio{BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()))};
    REQUIRE(key_bio);
    const PkeyPtr key{PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr)};
    REQUIRE(key);
    REQUIRE(SSL_CTX_use_certificate(c.server_ctx.get(), cert.get()) == 1);
    REQUIRE(SSL_CTX_use_PrivateKey(c.server_ctx.get(), key.get()) == 1);
    if (!chain_pem.empty()) {
        auto extra = read_x509(chain_pem);
        REQUIRE(SSL_CTX_add_extra_chain_cert(c.server_ctx.get(), extra.get()) == 1);
        (void)extra.release(); // the context owns it now
    }

    BIO* client_side = nullptr;
    BIO* server_side = nullptr;
    REQUIRE(BIO_new_bio_pair(&client_side, 0, &server_side, 0) == 1);
    c.client.reset(SSL_new(c.client_ctx.get()));
    c.server.reset(SSL_new(c.server_ctx.get()));
    REQUIRE(c.client);
    REQUIRE(c.server);
    SSL_set_bio(c.client.get(), client_side, client_side); // the SSL owns the BIO now
    SSL_set_bio(c.server.get(), server_side, server_side);
    SSL_set_connect_state(c.client.get());
    SSL_set_accept_state(c.server.get());

    bool client_done = false;
    bool server_done = false;
    for (int round = 0; round < 64 && !(client_done && server_done); ++round) {
        for (SSL* ssl : {c.client.get(), c.server.get()}) {
            const bool is_client = ssl == c.client.get();
            if (is_client ? client_done : server_done)
                continue;
            const int rc = SSL_do_handshake(ssl);
            if (rc == 1) {
                (is_client ? client_done : server_done) = true;
            } else {
                const int err = SSL_get_error(ssl, rc);
                REQUIRE((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE));
            }
        }
    }
    REQUIRE(client_done);
    REQUIRE(server_done);
    ERR_clear_error();
    return c;
}

} // namespace

TEST_CASE("outbound_tls: peer_key_is_pinned judges the key of the peer's own certificate",
          "[outbound_tls]") {
    const auto& pki = fv::shared_test_pki();
    const std::string leaf_pin = independent_pin(pki.leaf_cert_pem);
    const std::string ca_pin = independent_pin(pki.ca_pem);
    const std::string mismatch_pin = independent_pin(pki.mismatch_cert_pem);
    REQUIRE(leaf_pin != ca_pin);
    REQUIRE(leaf_pin != mismatch_pin);

    // The server also sends the authority that issued its certificate.
    auto conn = connect_pair(pki.leaf_cert_pem, pki.leaf_key_pem, pki.ca_pem);
    const ssl_st* ssl = conn.client.get();

    SECTION("a matching pin, alone or beside others, in any position") {
        CHECK(ob::peer_key_is_pinned(ssl, {leaf_pin}));
        CHECK(ob::peer_key_is_pinned(ssl, {filler_pin(1), leaf_pin}));
        CHECK(ob::peer_key_is_pinned(ssl, {leaf_pin, filler_pin(1)}));
        CHECK(ob::peer_key_is_pinned(ssl, {filler_pin(1), filler_pin(2), leaf_pin}));
    }
    SECTION("no match") {
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {filler_pin(1)}));
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {mismatch_pin}));
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {filler_pin(1), filler_pin(2)}));
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {kPinA, kPinB}));
    }
    SECTION("the issuing authority's pin does not match: only the peer's own certificate counts") {
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {ca_pin}));
        CHECK(ob::peer_key_is_pinned(ssl, {ca_pin, leaf_pin}));
    }
    SECTION("no pins, no session, and no handshake never match") {
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {}));
        CHECK_FALSE(ob::peer_key_is_pinned(nullptr, {leaf_pin}));
        SslPtr fresh{SSL_new(conn.client_ctx.get())};
        REQUIRE(fresh);
        const ssl_st* unconnected = fresh.get();
        CHECK_FALSE(ob::peer_key_is_pinned(unconnected, {leaf_pin}));
    }
    SECTION("a text that is not the canonical spelling of the key never matches") {
        std::string spaced = leaf_pin + " ";
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {spaced}));
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {leaf_pin.substr(0, 43)}));
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {""}));
        // The same 32 bytes with an unused bit set in the last character. The key is generated for
        // each run, so the change must not depend on which characters its pin holds.
        static constexpr std::string_view kAlphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string loose = leaf_pin;
        const auto last = kAlphabet.find(loose[42]);
        REQUIRE(last < kAlphabet.size() - 1);
        loose[42] = kAlphabet[last + 1];
        REQUIRE(loose != leaf_pin);
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {loose}));
    }
    SECTION("the error queue is clear after a match and after a miss") {
        seed_error();
        CHECK(ob::peer_key_is_pinned(ssl, {leaf_pin}));
        CHECK(queue_is_empty());
        seed_error();
        CHECK_FALSE(ob::peer_key_is_pinned(ssl, {filler_pin(1)}));
        CHECK(queue_is_empty());
    }
}

TEST_CASE("outbound_tls: a peer that sends only its own certificate, and the test helper",
          "[outbound_tls]") {
    // The helper that makes a pin in these cases agrees with the openssl command line on the two
    // fixed certificates.
    CHECK(independent_pin(kCaA) == kPinA);
    CHECK(independent_pin(kCaB) == kPinB);
    const auto& pki = fv::shared_test_pki();
    auto conn = connect_pair(pki.leaf_cert_pem, pki.leaf_key_pem, "");
    const ssl_st* ssl = conn.client.get();
    CHECK(ob::peer_key_is_pinned(ssl, {independent_pin(pki.leaf_cert_pem)}));
    CHECK_FALSE(ob::peer_key_is_pinned(ssl, {independent_pin(kCaA)}));
    CHECK_FALSE(ob::peer_key_is_pinned(ssl, {kPinA}));
}

// ── The client certificate ───────────────────────────────────────────────────

namespace {

std::optional<ob::TlsFault> chain_fault_of(std::string_view pem) {
    auto r = ob::canonical_client_chain(pem);
    if (r)
        return std::nullopt;
    return r.error();
}

ob::TlsSettings client_settings(std::string chain, std::string key) {
    ob::TlsSettings s;
    s.client_cert_pem = std::move(chain);
    s.client_key = std::move(key);
    return s;
}

/// Four certificates (ours, two intermediates, a root), each with `pad` bytes of subject text, made
/// from keys the caller owns so the loop that sizes the chain does not generate new ones.
struct FourKeys {
    oc::PkeyPtr root = oc::make_key(oc::KeyKind::Ec256);
    oc::PkeyPtr i1 = oc::make_key(oc::KeyKind::Ec256);
    oc::PkeyPtr i2 = oc::make_key(oc::KeyKind::Ec256);
    oc::PkeyPtr leaf = oc::make_key(oc::KeyKind::Ec256);
};

std::string four_chain(const FourKeys& k, std::size_t pad) {
    oc::CertSpec authority;
    authority.authority = true;
    authority.pad_bytes = pad;
    authority.cn = "Yuzu Test Root";
    auto root = oc::make_cert(k.root.get(), authority);
    authority.cn = "Yuzu Test I1";
    authority.serial = 2;
    auto i1 = oc::make_cert(k.i1.get(), authority, root.cert.get(), k.root.get());
    authority.cn = "Yuzu Test I2";
    authority.serial = 3;
    auto i2 = oc::make_cert(k.i2.get(), authority, i1.cert.get(), k.i1.get());
    auto leaf_spec = oc::client_leaf_spec();
    leaf_spec.pad_bytes = pad;
    leaf_spec.serial = 4;
    auto leaf = oc::make_cert(k.leaf.get(), leaf_spec, i2.cert.get(), k.i2.get());
    return leaf.pem + i2.pem + i1.pem + root.pem;
}

} // namespace

TEST_CASE("outbound_tls: the limits of a client chain", "[outbound_tls]") {
    static_assert(ob::kMaxClientChainBytes == 12u * 1024);
    static_assert(ob::kMaxClientChainCertificates == 4);
    static_assert(ob::kMaxClientKeyNameChars == 64);
}

TEST_CASE("outbound_tls: a self-signed CA:FALSE EC P-256 leaf with no extended key usage is accepted",
          "[outbound_tls]") {
    const auto key = oc::make_key(oc::KeyKind::Ec256);
    const auto leaf = oc::make_cert(key.get(), oc::CertSpec{});
    seed_error();
    const auto chain = ob::canonical_client_chain(leaf.pem);
    REQUIRE(chain);
    CHECK(*chain == leaf.pem);
    CHECK(queue_is_empty());
}

TEST_CASE("outbound_tls: a self-signed CA:FALSE EC P-256 leaf with clientAuth is accepted",
          "[outbound_tls]") {
    const auto key = oc::make_key(oc::KeyKind::Ec256);
    oc::CertSpec spec;
    spec.ext_key_usage = "clientAuth";
    const auto plain = oc::make_cert(key.get(), spec);
    const auto chain = ob::canonical_client_chain(plain.pem);
    REQUIRE(chain);
    CHECK(*chain == plain.pem);

    SECTION("with a signing key usage as well") {
        spec.key_usage = "critical,digitalSignature";
        CHECK(ob::canonical_client_chain(oc::make_cert(key.get(), spec).pem));
    }
    SECTION("with server authentication beside it") {
        spec.ext_key_usage = "clientAuth,serverAuth";
        CHECK(ob::canonical_client_chain(oc::make_cert(key.get(), spec).pem));
    }
}

TEST_CASE("outbound_tls: validate_tls accepts a client certificate and its key name alone",
          "[outbound_tls]") {
    const auto key = oc::make_key(oc::KeyKind::Ec256);
    oc::CertSpec spec;
    spec.ext_key_usage = "clientAuth";
    const auto leaf = oc::make_cert(key.get(), spec);
    // Every other member at its default: the settings are not Empty.
    CHECK(ob::validate_tls(client_settings(leaf.pem, "vendor-a")) == std::nullopt);
    CHECK(ob::validate_tls(client_settings(leaf.pem, "a")) == std::nullopt);
    auto with_all = client_settings(leaf.pem, "vendor-a");
    with_all.ca_pem = kCaA;
    with_all.spki_pins = {kPinA};
    with_all.min_version = ob::TlsFloor::Tls13;
    CHECK(ob::validate_tls(with_all) == std::nullopt);
    CHECK(ob::validate_tls(settings("", {})) == ob::TlsFault::Empty);
}

TEST_CASE("outbound_tls: validate_tls judges the client members", "[outbound_tls]") {
    using F = ob::TlsFault;
    const auto pki = oc::make_pki();
    const std::string chain = pki.chain();

    SECTION("both members or neither") {
        CHECK(ob::validate_tls(client_settings(chain, "")) == F::ClientPairIncomplete);
        CHECK(ob::validate_tls(client_settings("", "vendor-a")) == F::ClientPairIncomplete);
        CHECK(ob::validate_tls(client_settings("", "")) == F::Empty);
    }
    SECTION("the key name") {
        const std::vector<std::string> bad_names{
            "Vendor", "a/b", "..", ".", "a b", "-a", "_a", "a.b",
            std::string(ob::kMaxClientKeyNameChars + 1, 'a')};
        for (const auto& bad : bad_names)
            CHECK(ob::validate_tls(client_settings(chain, bad)) == F::ClientKeyName);
        CHECK(ob::validate_tls(client_settings(chain, std::string(ob::kMaxClientKeyNameChars, 'a'))) ==
              std::nullopt);
    }
    SECTION("the chain must be canonical") {
        CHECK(ob::validate_tls(client_settings(replace_all(chain, "\n", "\r\n"), "k")) ==
              F::NotCanonical);
        CHECK(ob::validate_tls(client_settings("\n" + chain, "k")) == F::NotCanonical);
    }
    SECTION("a refusal of the chain is passed on") {
        CHECK(ob::validate_tls(client_settings("x", "k")) == F::ClientChainNotCertificates);
        CHECK(ob::validate_tls(client_settings(pki.inter.pem + pki.leaf.pem, "k")) ==
              F::ClientChainOrder);
    }
    SECTION("the trust members are judged first") {
        auto s = client_settings(chain, "k");
        s.ca_pem = "x";
        CHECK(ob::validate_tls(s) == F::CaNotCertificates);
    }
}

TEST_CASE("outbound_tls: validate_stored_tls reads a client chain by its form", "[outbound_tls]") {
    using F = ob::TlsFault;
    const auto pki = oc::make_pki();
    const std::string chain = pki.chain();

    // A chain that breaks only the write policy.
    oc::CertSpec server_only;
    server_only.ext_key_usage = "serverAuth";
    const auto not_client = oc::make_pki(oc::KeyKind::Ec256, server_only);
    const auto weak = oc::make_pki(oc::KeyKind::Rsa1024);
    const std::string wrong_order = pki.inter.pem + pki.leaf.pem;

    SECTION("a good chain passes both") {
        CHECK(ob::validate_tls(client_settings(chain, "vendor-a")) == std::nullopt);
        CHECK(ob::validate_stored_tls(client_settings(chain, "vendor-a")) == std::nullopt);
    }
    SECTION("a chain that breaks only the policy: refused on a write, read as stored") {
        for (const std::string& broken : {not_client.chain(), weak.chain(), wrong_order}) {
            const auto s = client_settings(broken, "vendor-a");
            CHECK(ob::validate_tls(s).has_value());
            CHECK(ob::validate_stored_tls(s) == std::nullopt);
        }
        CHECK(ob::validate_tls(client_settings(not_client.chain(), "k")) ==
              F::ClientCertificateUnusable);
        CHECK(ob::validate_tls(client_settings(wrong_order, "k")) == F::ClientChainOrder);
    }
    SECTION("every other rule refuses in both") {
        const auto both = [](const ob::TlsSettings& s, F fault) {
            CHECK(ob::validate_tls(s) == fault);
            CHECK(ob::validate_stored_tls(s) == fault);
        };
        both(client_settings(replace_all(chain, "\n", "\r\n"), "k"), F::NotCanonical);
        both(client_settings("\n" + chain, "k"), F::NotCanonical);
        both(client_settings(chain, ""), F::ClientPairIncomplete);
        both(client_settings("", "vendor-a"), F::ClientPairIncomplete);
        both(client_settings(chain, "Vendor"), F::ClientKeyName);
        both(client_settings(chain, "_a"), F::ClientKeyName);
        both(client_settings("", ""), F::Empty);
        both(client_settings("x", "k"), F::ClientChainNotCertificates);
        both(client_settings(std::string(ob::kMaxClientChainBytes + 1, 'x'), "k"),
             F::ClientChainTooLarge);
        both(client_settings(repeat(pki.leaf.pem, ob::kMaxClientChainCertificates + 1), "k"),
             F::ClientChainTooMany);
        both(client_settings(oc::key_pem(pki.leaf_key.get()), "k"), F::ClientChainNotCertificates);

        auto bad_pins = client_settings(chain, "k");
        bad_pins.spki_pins = {"x"};
        both(bad_pins, F::PinMalformed);
        auto bad_bundle = client_settings(chain, "k");
        bad_bundle.ca_pem = "x";
        both(bad_bundle, F::CaNotCertificates);
    }
    SECTION("a stored chain that is not canonical is refused even when its policy is not judged") {
        CHECK(ob::validate_stored_tls(client_settings(not_client.chain() + "\n", "k")) ==
              F::NotCanonical);
    }
    SECTION("the policy of the chain is the only thing switched off") {
        // A good chain with a policy-breaking later certificate still reads as stored; the trust
        // members and the floor are judged as for a write.
        auto s = client_settings(not_client.chain(), "vendor-a");
        s.ca_pem = "x";
        CHECK(ob::validate_stored_tls(s) == F::CaNotCertificates);
        CHECK(ob::validate_stored_tls(settings("", {})) == F::Empty);
    }
}

TEST_CASE("outbound_tls: the client members take no part in the trust rules", "[outbound_tls]") {
    const auto pki = oc::make_pki();
    auto with_client = client_settings(pki.chain(), "vendor-a");
    CHECK_FALSE(with_client.narrows_trust());
    CHECK(with_client.has_client_certificate());
    CHECK_FALSE(settings("", {}).has_client_certificate());
    CHECK(client_settings("x", "").has_client_certificate());
    CHECK(client_settings("", "x").has_client_certificate());
    CHECK_FALSE(with_client == settings("", {}));
    CHECK_FALSE(with_client == client_settings(pki.chain(), "vendor-b"));
    CHECK(with_client == client_settings(pki.chain(), "vendor-a"));

    SECTION("the trust digest ignores them") {
        auto base = settings(kCaA, {kPinA});
        auto more = base;
        more.client_cert_pem = pki.chain();
        more.client_key = "vendor-a";
        REQUIRE(ob::tls_trust_digest(base));
        CHECK(ob::tls_trust_digest(more) == ob::tls_trust_digest(base));
    }
}

TEST_CASE("outbound_tls: what a client chain must be", "[outbound_tls]") {
    using F = ob::TlsFault;
    const auto pki = oc::make_pki();

    SECTION("ours, then its intermediates, back as the same canonical text") {
        const auto one = ob::canonical_client_chain(pki.leaf.pem);
        REQUIRE(one);
        CHECK(*one == pki.leaf.pem);
        const auto two = ob::canonical_client_chain(pki.chain());
        REQUIRE(two);
        CHECK(*two == pki.chain());
        const auto three = ob::canonical_client_chain(pki.chain() + pki.root.pem);
        REQUIRE(three);
        CHECK(*three == pki.chain() + pki.root.pem);
        CHECK(queue_is_empty());
    }
    SECTION("white space around the blocks is dropped") {
        const auto got = ob::canonical_client_chain("\n " + pki.leaf.pem + "\r\n\r\n" + pki.inter.pem + " \n");
        REQUIRE(got);
        CHECK(*got == pki.chain());
    }
    SECTION("four certificates are allowed and a fifth is not") {
        const FourKeys keys;
        const auto four = four_chain(keys, 0);
        REQUIRE(ob::canonical_client_chain(four));
        CHECK(chain_fault_of(four + oc::make_cert(keys.root.get(), oc::CertSpec{}).pem) ==
              F::ClientChainTooMany);
        CHECK(chain_fault_of(repeat(pki.leaf.pem, ob::kMaxClientChainCertificates + 1)) ==
              F::ClientChainTooMany);
    }
    SECTION("the text is bounded before it is read, and so is its canonical form") {
        CHECK(chain_fault_of(std::string(ob::kMaxClientChainBytes + 1, 'x')) == F::ClientChainTooLarge);
        const FourKeys keys;
        // The same four certificates on 64-column lines (the canonical form) and on 76-column lines,
        // at the first padding that puts the first over the limit and leaves the second under it.
        std::string canonical;
        std::string wide;
        for (std::size_t pad = 500; pad < 1500; ++pad) {
            canonical = four_chain(keys, pad);
            if (canonical.size() <= ob::kMaxClientChainBytes)
                continue;
            wide.clear();
            for (std::size_t at = 0; at < canonical.size();) {
                const auto end = canonical.find("-----END CERTIFICATE-----\n", at);
                REQUIRE(end != std::string::npos);
                wide += rewrap(canonical.substr(at, end + 26 - at), 76);
                at = end + 26;
            }
            if (wide.size() <= ob::kMaxClientChainBytes)
                break;
        }
        REQUIRE(canonical.size() > ob::kMaxClientChainBytes);
        REQUIRE_FALSE(wide.empty());
        REQUIRE(wide.size() <= ob::kMaxClientChainBytes);
        CHECK(chain_fault_of(canonical) == F::ClientChainTooLarge);
        CHECK(chain_fault_of(wide) == F::ClientChainTooLarge);
    }
    SECTION("only certificates") {
        for (const std::string& bad :
             {std::string(), std::string("x"), std::string(" \n"), "text\n" + pki.leaf.pem,
              pki.leaf.pem + "text\n", pki.leaf.pem + "-----BEGIN CERTIFICATE-----\n",
              replace_all(pki.leaf.pem, "BEGIN CERTIFICATE", "BEGIN X509 CERTIFICATE"),
              encrypted_under_empty_password(pki.leaf.pem)})
            CHECK(chain_fault_of(bad) == F::ClientChainNotCertificates);
    }
    SECTION("a private key pasted in is refused, before, after and inside") {
        const std::string key = oc::key_pem(pki.leaf_key.get());
        CHECK(chain_fault_of(pki.chain() + key) == F::ClientChainNotCertificates);
        CHECK(chain_fault_of(key + pki.chain()) == F::ClientChainNotCertificates);
        CHECK(chain_fault_of(key) == F::ClientChainNotCertificates);
        CHECK(chain_fault_of(oc::key_pem(pki.leaf_key.get(), "pw")) == F::ClientChainNotCertificates);
        const auto head = pki.leaf.pem.substr(0, pki.leaf.pem.find('\n') + 1);
        CHECK(chain_fault_of(head + key + "-----END CERTIFICATE-----\n") ==
              F::ClientChainNotCertificates);
    }
    SECTION("a later certificate must be an authority that signed the one before") {
        CHECK(chain_fault_of(pki.inter.pem + pki.leaf.pem) == F::ClientChainOrder);
        CHECK(chain_fault_of(pki.leaf.pem + pki.root.pem) == F::ClientChainOrder);
        CHECK(chain_fault_of(pki.leaf.pem + pki.leaf.pem) == F::ClientChainOrder);
        const auto other = oc::make_pki();
        CHECK(chain_fault_of(pki.leaf.pem + other.inter.pem) == F::ClientChainOrder);
        // Named as the issuer, but its key did not sign the certificate.
        const auto impostor_key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec impostor;
        impostor.cn = "Yuzu Test Intermediate";
        impostor.authority = true;
        CHECK(chain_fault_of(pki.leaf.pem + oc::make_cert(impostor_key.get(), impostor).pem) ==
              F::ClientChainOrder);
        // An issuer that is not an authority.
        const auto plain_key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec plain_issuer;
        plain_issuer.cn = "Yuzu Test Plain";
        const auto plain = oc::make_cert(plain_key.get(), plain_issuer);
        const auto leaf_key = oc::make_key(oc::KeyKind::Ec256);
        auto spec = oc::client_leaf_spec();
        const auto under_plain = oc::make_cert(leaf_key.get(), spec, plain.cert.get(), plain_key.get());
        CHECK(chain_fault_of(under_plain.pem + plain.pem) == F::ClientChainOrder);
    }
    SECTION("an expired or not yet valid certificate is not judged here") {
        const auto key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec old;
        old.not_before = -2 * 86400L;
        old.not_after = -86400L;
        CHECK(ob::canonical_client_chain(oc::make_cert(key.get(), old).pem));
        oc::CertSpec future;
        future.not_before = 86400L;
        future.not_after = 2 * 86400L;
        CHECK(ob::canonical_client_chain(oc::make_cert(key.get(), future).pem));
    }
    SECTION("the error queue is clear after every way out") {
        for (const std::string& text : {pki.chain(), std::string("x"), pki.inter.pem + pki.leaf.pem,
                                        std::string(ob::kMaxClientChainBytes + 1, 'x')}) {
            seed_error();
            (void)ob::canonical_client_chain(text);
            CHECK(queue_is_empty());
        }
    }
}

TEST_CASE("outbound_tls: our certificate must be allowed for client use and carry a sound key",
          "[outbound_tls]") {
    using F = ob::TlsFault;
    const auto key = oc::make_key(oc::KeyKind::Ec256);

    SECTION("extended key usage") {
        oc::CertSpec spec;
        spec.ext_key_usage = "serverAuth";
        CHECK(chain_fault_of(oc::make_cert(key.get(), spec).pem) == F::ClientCertificateUnusable);
        spec.ext_key_usage = "codeSigning,emailProtection";
        CHECK(chain_fault_of(oc::make_cert(key.get(), spec).pem) == F::ClientCertificateUnusable);
    }
    SECTION("key usage") {
        oc::CertSpec spec;
        spec.key_usage = "critical,keyCertSign,cRLSign";
        CHECK(chain_fault_of(oc::make_cert(key.get(), spec).pem) == F::ClientCertificateUnusable);
        spec.key_usage = "critical,keyEncipherment";
        CHECK(chain_fault_of(oc::make_cert(key.get(), spec).pem) == F::ClientCertificateUnusable);
        spec.key_usage = "critical,digitalSignature";
        CHECK(ob::canonical_client_chain(oc::make_cert(key.get(), spec).pem));
    }
    SECTION("RSA under 2048 bits is weak") {
        const auto weak = oc::make_key(oc::KeyKind::Rsa1024);
        CHECK(chain_fault_of(oc::make_cert(weak.get(), oc::CertSpec{}).pem) ==
              F::ClientCertificateUnusable);
        const auto sound = oc::make_key(oc::KeyKind::Rsa2048);
        CHECK(ob::canonical_client_chain(oc::make_cert(sound.get(), oc::CertSpec{}).pem));
    }
    SECTION("the supported curves and Ed25519") {
        for (const auto kind : {oc::KeyKind::Ec256, oc::KeyKind::Ec384, oc::KeyKind::Ec521,
                                oc::KeyKind::Ed25519}) {
            const auto k = oc::make_key(kind);
            CHECK(ob::canonical_client_chain(oc::make_cert(k.get(), oc::CertSpec{}).pem));
        }
        const auto p224 = oc::make_key(oc::KeyKind::Ec224);
        CHECK(chain_fault_of(oc::make_cert(p224.get(), oc::CertSpec{}).pem) ==
              F::ClientCertificateUnusable);
    }
    SECTION("the leaf is judged before the order of the rest") {
        const auto pki = oc::make_pki(oc::KeyKind::Rsa1024);
        CHECK(chain_fault_of(pki.chain()) == F::ClientCertificateUnusable);
        // Weak, and the second certificate is out of order as well: the leaf is judged first.
        CHECK(chain_fault_of(pki.leaf.pem + pki.root.pem) == F::ClientCertificateUnusable);
        CHECK(chain_fault_of(pki.leaf.pem + pki.leaf.pem) == F::ClientCertificateUnusable);
        // Not for client use, and out of order as well.
        oc::CertSpec server_only;
        server_only.ext_key_usage = "serverAuth";
        const auto not_client = oc::make_pki(oc::KeyKind::Ec256, server_only);
        CHECK(chain_fault_of(not_client.chain()) == F::ClientCertificateUnusable);
        CHECK(chain_fault_of(not_client.leaf.pem + not_client.root.pem) ==
              F::ClientCertificateUnusable);
        CHECK(chain_fault_of(not_client.inter.pem + not_client.leaf.pem) != F::ClientCertificateUnusable);
    }
}

TEST_CASE("outbound_tls: a certificate that is not self-signed needs a signature of 112 security "
          "bits or more",
          "[outbound_tls]") {
    using F = ob::TlsFault;
    oc::CertSpec sha1_leaf = oc::client_leaf_spec();
    sha1_leaf.sha1_signature = true;

    SECTION("our certificate signed with SHA-1 is refused, and the SHA-256 control is accepted") {
        const auto weak = oc::make_pki(oc::KeyKind::Ec256, sha1_leaf);
        CHECK(chain_fault_of(weak.chain()) == F::ClientCertificateUnusable);
        // Alone, its issuer is not in the text: it is not self-signed.
        CHECK(chain_fault_of(weak.leaf.pem) == F::ClientCertificateUnusable);
        const auto weak_rsa = oc::make_pki(oc::KeyKind::Rsa2048, sha1_leaf);
        CHECK(chain_fault_of(weak_rsa.chain()) == F::ClientCertificateUnusable);
        const auto strong = oc::make_pki();
        CHECK(ob::canonical_client_chain(strong.chain()));
        CHECK(ob::canonical_client_chain(oc::make_pki(oc::KeyKind::Rsa2048).chain()));
    }
    SECTION("an intermediate signed with SHA-1 is refused") {
        const auto root_key = oc::make_key(oc::KeyKind::Ec256);
        const auto inter_key = oc::make_key(oc::KeyKind::Ec256);
        const auto leaf_key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec root;
        root.cn = "Yuzu Test Root";
        root.authority = true;
        const auto root_cert = oc::make_cert(root_key.get(), root);
        oc::CertSpec inter;
        inter.cn = "Yuzu Test Intermediate";
        inter.authority = true;
        inter.serial = 2;
        auto leaf = oc::client_leaf_spec();
        leaf.serial = 3;
        const auto leaf_cert = [&](const oc::Issued& issuer) {
            return oc::make_cert(leaf_key.get(), leaf, issuer.cert.get(), inter_key.get());
        };

        inter.sha1_signature = true;
        const auto weak_inter =
            oc::make_cert(inter_key.get(), inter, root_cert.cert.get(), root_key.get());
        CHECK(chain_fault_of(leaf_cert(weak_inter).pem + weak_inter.pem) ==
              F::ClientCertificateUnusable);
        CHECK(chain_fault_of(leaf_cert(weak_inter).pem + weak_inter.pem + root_cert.pem) ==
              F::ClientCertificateUnusable);

        inter.sha1_signature = false;
        const auto strong_inter =
            oc::make_cert(inter_key.get(), inter, root_cert.cert.get(), root_key.get());
        CHECK(ob::canonical_client_chain(leaf_cert(strong_inter).pem + strong_inter.pem));
    }
    SECTION("a self-signed root at the end is not judged by its own signature") {
        const auto root_key = oc::make_key(oc::KeyKind::Ec256);
        const auto inter_key = oc::make_key(oc::KeyKind::Ec256);
        const auto leaf_key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec root;
        root.cn = "Yuzu Test Root";
        root.authority = true;
        root.sha1_signature = true;
        const auto root_cert = oc::make_cert(root_key.get(), root);
        oc::CertSpec inter;
        inter.cn = "Yuzu Test Intermediate";
        inter.authority = true;
        inter.serial = 2;
        const auto inter_cert =
            oc::make_cert(inter_key.get(), inter, root_cert.cert.get(), root_key.get());
        auto leaf = oc::client_leaf_spec();
        leaf.serial = 3;
        const auto leaf_cert =
            oc::make_cert(leaf_key.get(), leaf, inter_cert.cert.get(), inter_key.get());
        const std::string chain = leaf_cert.pem + inter_cert.pem + root_cert.pem;
        const auto got = ob::canonical_client_chain(chain);
        REQUIRE(got);
        CHECK(*got == chain);
        // The same root signed by another authority is not self-signed, and is refused.
        const auto other = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec other_root;
        other_root.cn = "Yuzu Test Other Root";
        other_root.authority = true;
        const auto other_cert = oc::make_cert(other.get(), other_root);
        const auto cross = oc::make_cert(root_key.get(), root, other_cert.cert.get(), other.get());
        CHECK(chain_fault_of(leaf_cert.pem + inter_cert.pem + cross.pem) ==
              F::ClientCertificateUnusable);
        // A certificate that names itself as its issuer but was signed by another key is not
        // self-signed either.
        const auto forged = oc::make_cert(leaf_key.get(), sha1_leaf, nullptr, other.get());
        CHECK(chain_fault_of(forged.pem) == F::ClientCertificateUnusable);
        // Truly self-signed with SHA-1 alone: not judged by its own signature.
        CHECK(ob::canonical_client_chain(oc::make_cert(leaf_key.get(), sha1_leaf).pem));
    }
    SECTION("every kind of signature the rules accept reports at least 112 bits") {
        for (const auto kind : {oc::KeyKind::Rsa2048, oc::KeyKind::Ec256, oc::KeyKind::Ec384,
                                oc::KeyKind::Ec521, oc::KeyKind::Ed25519}) {
            // The intermediate's key is the signer of the leaf: RSA, ECDSA and Ed25519 signatures.
            const auto pki = oc::make_pki(oc::KeyKind::Ec256, oc::client_leaf_spec(), kind);
            CHECK(ob::canonical_client_chain(pki.chain()));
        }
    }
    SECTION("a stored chain is read by its form, so one with a SHA-1 signature is accepted") {
        const auto weak = oc::make_pki(oc::KeyKind::Ec256, sha1_leaf);
        CHECK(ob::validate_tls(client_settings(weak.chain(), "k")) == F::ClientCertificateUnusable);
        CHECK(ob::validate_stored_tls(client_settings(weak.chain(), "k")) == std::nullopt);
    }
    SECTION("the error queue is clear") {
        const auto weak = oc::make_pki(oc::KeyKind::Ec256, sha1_leaf);
        seed_error();
        (void)ob::canonical_client_chain(weak.chain());
        CHECK(queue_is_empty());
    }
}

TEST_CASE("outbound_tls: a client key name", "[outbound_tls]") {
    for (const std::string_view good : {"a", "0", "vendor-a", "vendor_a", "a-", "a_", "9z", "k1-2_3"})
        CHECK(ob::is_client_key_name(good));
    CHECK(ob::is_client_key_name(std::string(ob::kMaxClientKeyNameChars, 'a')));
    for (const std::string_view bad :
         {"", "-", "_", "-a", "_a", "A", "aB", "a.b", ".", "..", "a/b", "/a", "a\\b", "a b", "a\n",
          "é", "../x", "a:b", "a*"})
        CHECK_FALSE(ob::is_client_key_name(bad));
    CHECK_FALSE(ob::is_client_key_name(std::string(ob::kMaxClientKeyNameChars + 1, 'a')));
    CHECK_FALSE(ob::is_client_key_name(std::string_view("a\0b", 3)));
    static_assert(std::is_nothrow_invocable_v<decltype(&ob::is_client_key_name), std::string_view>);
}

TEST_CASE("outbound_tls: describe_client_certificate", "[outbound_tls]") {
    const auto pki = oc::make_pki();

    SECTION("the first certificate: its digest and its validity") {
        const auto got = ob::describe_client_certificate(pki.chain());
        REQUIRE(got);
        CHECK(got->sha256 == oc::der_sha256_hex(pki.leaf.cert.get()));
        CHECK(got->sha256 != oc::der_sha256_hex(pki.inter.cert.get()));
        CHECK(got->not_before == oc::epoch_of(X509_get0_notBefore(pki.leaf.cert.get())));
        CHECK(got->not_after == oc::epoch_of(X509_get0_notAfter(pki.leaf.cert.get())));
        CHECK(got->not_before < got->not_after);
    }
    SECTION("an expired certificate is described") {
        const auto key = oc::make_key(oc::KeyKind::Ec256);
        oc::CertSpec old;
        old.not_before = -2 * 86400L;
        old.not_after = -86400L;
        const auto c = oc::make_cert(key.get(), old);
        const auto got = ob::describe_client_certificate(c.pem);
        REQUIRE(got);
        CHECK(got->not_after == oc::epoch_of(X509_get0_notAfter(c.cert.get())));
        CHECK(got->not_after < static_cast<std::int64_t>(::time(nullptr)));
    }
    SECTION("what cannot be read") {
        CHECK_FALSE(ob::describe_client_certificate(""));
        CHECK_FALSE(ob::describe_client_certificate("x"));
        CHECK_FALSE(ob::describe_client_certificate(oc::key_pem(pki.leaf_key.get())));
        CHECK_FALSE(ob::describe_client_certificate(pki.leaf.pem + "text"));
    }
    SECTION("the error queue is clear") {
        seed_error();
        (void)ob::describe_client_certificate(pki.chain());
        CHECK(queue_is_empty());
        seed_error();
        (void)ob::describe_client_certificate("x");
        CHECK(queue_is_empty());
    }
}
