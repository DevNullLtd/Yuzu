/**
 * test_certificates_protocols_action.cpp -- the certificates `protocols` action below the plugin: the resolver
 * that turns a binding's certificate reference into discover's identity, and the paged driver. Every boundary is
 * a fake: no file, no registry, no process, no clock, no sleep. Portable.
 *
 * Fixture provenance: the certificates are the committed discover corpus (cert_corpus_fixtures.hpp); a PEM, a
 * TRUSTED CERTIFICATE and a key block are built from them in the test. Nothing is a capture.
 *
 * WHERE THE EDGES ARE TESTED. The OS binding of the certificate-file reader (make_cert_file_reader in
 * protocols_reader.cpp, which no test links) chooses its bound in read_cert_object, which a case here reaches. The
 * wipe of a configuration text in with_file is the owner's destructor, observed in test_certificates_protocols_legs.cpp.
 * The plugin seam's action_failed trailer and status are test_certificates_discover.cpp's contained-run cases, which run
 * this action's driver beside the others. The closed vocabularies of the definition are tests/test_certificates_definition.py's.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - driver: a digest compared without the prefix, a resumed source read as complete when it ended before its
 *    cursor row, a cursor that repeats when the clock ran out before it moved, or a gap not counted fails the
 *    paging cases; a cursor read before the request is checked or after a boundary call fails the cursor cases.
 *  - certificate read: a bound other than kMaxObjectBytes, or a buffer the caller is never handed, fails the object-bound
 *    case here and the file-read wipe case in test_certificates_protocols_legs.cpp.
 *  - resolver: framing by anything but discover's parse_cert_file (a TRUSTED CERTIFICATE hashed whole), a use
 *    rule applied before the memo instead of after it, a missing guard on the scratch buffer, a path judged
 *    after the read, or a status mapped to the wrong token or gap fails the resolver cases.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_action.hpp"

#include "certificates_governor.hpp"

#include "cert_corpus_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <base64.hpp>

#include "certificates_discover.hpp"

#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::certificates_protocols;

using yuzu::test::certcorpus::raw_of;

namespace {

namespace corpus = yuzu::test::certcorpus;
namespace win = yuzu::agent::win;
namespace sc = yuzu::shared::cert;
using Bounded = yuzu::agent::BoundedStatus;

std::string pem(const std::string& label, const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END " + label + "-----\n";
}

std::string id_of(const std::string& der) {
    return sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
}

/// A DER certificate followed by its OpenSSL trust record: a TRUSTED CERTIFICATE block's body.
std::string trusted_body(const std::string& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    REQUIRE(x != nullptr);
    REQUIRE(X509_alias_set1(x, reinterpret_cast<const unsigned char*>("my alias"), -1) == 1);
    unsigned char* out = nullptr;
    const int n = i2d_X509_AUX(x, &out);
    REQUIRE(n > 0);
    std::string body(reinterpret_cast<char*>(out), static_cast<std::size_t>(n));
    OPENSSL_free(out);
    X509_free(x);
    return body;
}

const std::string kLeaf = raw_of(corpus::kRsaLeafHex);
const std::string kCa = raw_of(corpus::kRsaCaHex);
const std::string kEd = raw_of(corpus::kEd25519Hex);
// The SHA-256 of each certificate's whole DER, computed with `openssl dgst -sha256` over the raw bytes (not by
// any function of this code), so "the id discover reports" is pinned to a value neither action computes.
constexpr std::string_view kLeafId = "e360f747b21dedac7edda67c66106dfd4d4a049a4e1bc2361f8ca32080ce3214";
constexpr std::string_view kCaId = "ce4ad009300331e722d7957048032c7aa0e7a1c5ab39ef43571bb85a20c02351";
constexpr std::string_view kEdId = "fd6978ce605797e308ffa95df670ca8e5d53405f3bcc6219abf4057a24d76618";
constexpr std::string_view kKeyText = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ=="; // what a key block holds: never in a row

win::CertStoreFind found(const std::string& id) {
    win::CertStoreFind f;
    f.status = Bounded::Completed;
    f.found = true;
    f.id = id;
    return f;
}

/// The open succeeded and the find answered CRYPT_E_NOT_FOUND: the thumbprint is not in the store.
win::CertStoreFind not_in_store() {
    win::CertStoreFind f;
    f.status = Bounded::Completed;
    f.find_error = win::kCryptENotFound;
    return f;
}

/// A Completed answer that could not find out: the open failed with `open_error`, or the open succeeded and the
/// find returned nothing with `find_error` (0: no error at all).
win::CertStoreFind failed_find(std::uint32_t open_error, std::uint32_t find_error) {
    win::CertStoreFind f;
    f.status = Bounded::Completed;
    f.open_error = open_error;
    f.find_error = find_error;
    return f;
}

/// Fake boundaries for the resolver: what each call is given, what it answers, how many times it was made.
struct Fake {
    std::map<std::string, std::string> files;    ///< path -> bytes
    std::map<std::string, ReadStatus> status;    ///< path -> a refusal
    std::map<std::string, win::CertStoreFind> stores; ///< "<store>/<sha1 hex>" -> the answer
    std::vector<std::string> calls;
    bool out_of_time = false;
    bool throw_after_fill = false;
    std::optional<ReadStatus> fail_after_fill; ///< a refusal answered after the read had filled the block
    const void* buffer_seen = nullptr; ///< where the scratch block was when the read had filled it
    std::size_t buffer_cap = 0;
    std::string at_read; ///< what the scratch buffer held the moment the read had filled it

    [[nodiscard]] Boundaries boundaries() {
        Boundaries b;
        b.read_file = [](const std::string&) { return FileRead{ReadStatus::absent, {}, Bounded::Completed}; };
        b.list_dir = [](const std::string&, std::size_t) {
            ListResult r;
            r.status = ReadStatus::absent;
            return r;
        };
        b.read_cert_file = [this](const std::string& path, yuzu::shared::SecretBytes& out) {
            calls.push_back("read " + path);
            if (const auto s = status.find(path); s != status.end())
                return s->second;
            const auto it = files.find(path);
            if (it == files.end())
                return ReadStatus::absent;
            out = yuzu::shared::SecretBytes(std::string_view(it->second));
            buffer_seen = out.data();
            buffer_cap = out.capacity();
            at_read = std::string(out.view());
            if (throw_after_fill)
                throw std::runtime_error("a boundary threw");
            if (fail_after_fill)
                return *fail_after_fill;
            return ReadStatus::ok;
        };
        b.find_cert = [this](const std::string& store, const std::array<std::uint8_t, 20>& sha1) {
            std::string hex;
            static constexpr char kHex[] = "0123456789abcdef";
            for (const auto byte : sha1) {
                hex += kHex[byte >> 4];
                hex += kHex[byte & 0xF];
            }
            calls.push_back("find " + store + " " + hex);
            const auto it = stores.find(store + "/" + hex);
            if (it != stores.end())
                return it->second;
            return not_in_store(); // a thumbprint nothing scripted is simply not in the store
        };
        b.out_of_time = [this] { return out_of_time; };
        return b;
    }
};

const FileCtx kCtx{"linux.nginx", "nginx", Family::tls, "/etc/nginx/nginx.conf"};

Binding path_binding(std::string path, Use use = Use::presented) {
    return make_binding(kCtx, Role::server, 1, "http", "-", RefKind::path, std::move(path), use);
}
Binding sha1_binding_of(const std::string& hex, std::string store = {}) {
    auto b = make_binding(kCtx, Role::server, 1, "http", "-", RefKind::sha1, hex);
    b.store = std::move(store);
    return b;
}
const std::string kThumb = "0102030000000000000000000000000000000000";

} // namespace

TEST_CASE("protocols resolver: a path to one PEM certificate resolves to discover's identity of its DER",
          "[protocols][action]") {
    Fake f;
    f.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/site.pem");
    const auto r = resolve_binding(b, bd, memo);
    CHECK_FALSE(r.out_of_time);
    CHECK_FALSE(r.gap);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(b.cert_id == id_of(kLeaf)); // the SHA-256 of the DER: the `id` of discover's cert row for this certificate
    CHECK(b.cert_id == kLeafId);      // and that value as an independent tool computes it
    CHECK(b.cert_id.size() == 64);
    CHECK(f.calls == std::vector<std::string>{"read /etc/ssl/site.pem"});

    // a whole DER file resolves too
    Fake d;
    d.files["/etc/ssl/ca.der"] = kCa;
    auto bd2 = d.boundaries();
    auto c = path_binding("/etc/ssl/ca.der");
    (void)resolve_binding(c, bd2, memo);
    CHECK(c.resolve == Resolve::resolved);
    CHECK(c.cert_id == id_of(kCa));
    CHECK(c.cert_id == kCaId);

    // a file with no certificate block is not a certificate, and nothing of it is in the row
    Fake n;
    n.files["/etc/ssl/notes.txt"] = "this is some SECRETWORDS and not a certificate\n";
    auto bd3 = n.boundaries();
    auto t = path_binding("/etc/ssl/notes.txt");
    (void)resolve_binding(t, bd3, memo);
    CHECK(t.resolve == Resolve::not_a_certificate);
    CHECK(t.cert_id == "-");
    CHECK(format_row(t).find("SECRETWORDS") == std::string::npos);
}

TEST_CASE("protocols resolver: a thumbprint is exactly forty hex digits, in either case", "[protocols][action]") {
    const std::string tail(24, '0');
    const auto ok = detail::sha1_bytes("0A0b0C0d0E0f" + tail + "FF00");
    REQUIRE(ok.has_value());
    CHECK((*ok)[0] == 0x0A);
    CHECK((*ok)[5] == 0x0F);
    CHECK((*ok)[18] == 0xFF);
    CHECK((*ok)[19] == 0x00);
    const std::string zeros(40, '0');
    CHECK(detail::sha1_bytes(zeros).has_value());
    CHECK_FALSE(detail::sha1_bytes(zeros.substr(1)));          // 39 digits
    CHECK_FALSE(detail::sha1_bytes(zeros + "0"));              // 41 digits
    CHECK_FALSE(detail::sha1_bytes("g" + zeros.substr(1)));    // not a hex digit
    CHECK_FALSE(detail::sha1_bytes("+1" + zeros.substr(2)));   // a sign is no digit
    CHECK_FALSE(detail::sha1_bytes("-1" + zeros.substr(2)));
    CHECK_FALSE(detail::sha1_bytes("0x" + zeros.substr(2)));   // nor is a base prefix
    CHECK_FALSE(detail::sha1_bytes(" 1" + zeros.substr(2)));   // nor a blank
}

TEST_CASE("protocols resolver: a file holding a private key and a certificate resolves, and no row keeps the key",
          "[protocols][action]") {
    const std::string key_block = "-----BEGIN PRIVATE KEY-----\n" + std::string(kKeyText) + "\n-----END PRIVATE KEY-----\n";
    yuzu::test::WipeProbe probe;
    Fake f;
    f.files["/etc/ssl/both.pem"] = key_block + pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/both.pem");
    (void)resolve_binding(b, bd, memo);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(b.cert_id == id_of(kLeaf));
    const std::string row = format_row(b);
    CHECK(row.find(kKeyText) == std::string::npos);
    CHECK(row.find("PRIVATE") == std::string::npos);

    // The control: when the read had filled the block it held the key text, so the wipe record below is not a
    // record of an empty block.
    REQUIRE(f.buffer_seen != nullptr);
    CHECK(f.at_read.find(kKeyText) != std::string::npos);
    CHECK(yuzu::test::WipeProbe::wiped_once(f.buffer_seen, f.buffer_cap)); // and after return the whole block is zero
}

TEST_CASE("protocols resolver: a boundary that throws after filling the buffer leaves the block wiped",
          "[protocols][action]") {
    const std::string key_block = "-----BEGIN PRIVATE KEY-----\n" + std::string(kKeyText) + "\n-----END PRIVATE KEY-----\n";
    yuzu::test::WipeProbe probe;
    Fake t;
    t.files["/etc/ssl/both.pem"] = key_block + pem("CERTIFICATE", kLeaf);
    t.throw_after_fill = true;
    auto bd = t.boundaries();
    ResolveMemo memo(false, false);
    auto c = path_binding("/etc/ssl/both.pem");
    CHECK_THROWS_AS(resolve_binding(c, bd, memo), std::runtime_error);
    REQUIRE(t.buffer_seen != nullptr);
    CHECK(yuzu::test::WipeProbe::wiped_once(t.buffer_seen, t.buffer_cap));
}

TEST_CASE("protocols resolver: a read that fails after filling the buffer leaves the block wiped",
          "[protocols][action]") {
    const std::string key_block = "-----BEGIN PRIVATE KEY-----\n" + std::string(kKeyText) + "\n-----END PRIVATE KEY-----\n";
    yuzu::test::WipeProbe probe;
    Fake f;
    f.files["/etc/ssl/both.pem"] = key_block + pem("CERTIFICATE", kLeaf);
    f.fail_after_fill = ReadStatus::unreadable;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/both.pem");
    (void)resolve_binding(b, bd, memo);
    CHECK(b.resolve == Resolve::unreadable);
    CHECK(b.cert_id == "-");
    REQUIRE(f.buffer_seen != nullptr);
    CHECK(f.at_read.find(kKeyText) != std::string::npos); // the control: the failed read had filled the block
    CHECK(yuzu::test::WipeProbe::wiped_once(f.buffer_seen, f.buffer_cap));
}

TEST_CASE("protocols resolver: a parse that refuses the file leaves the scratch block and every object block wiped",
          "[protocols][action]") {
    // a file with no certificate block: the scratch block is the only block, and the parse refuses it
    {
        yuzu::test::WipeProbe probe;
        Fake n;
        n.files["/etc/ssl/notes.txt"] = std::string(kKeyText) + " and no certificate\n";
        auto bd = n.boundaries();
        ResolveMemo memo(false, false);
        auto b = path_binding("/etc/ssl/notes.txt");
        (void)resolve_binding(b, bd, memo);
        CHECK(b.resolve == Resolve::not_a_certificate);
        REQUIRE(n.buffer_seen != nullptr);
        CHECK(yuzu::test::WipeProbe::wiped_once(n.buffer_seen, n.buffer_cap));
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    // a key body framed by a certificate label: the parse hands the resolver an object whose DER it rejects, and
    // that object's block is wiped with the scratch block (the control is the record count: scratch, the decoded
    // text, and the object)
    {
        yuzu::test::WipeProbe probe;
        const std::string key_der =
            std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
        Fake k;
        k.files["/etc/ssl/key.pem"] = pem("CERTIFICATE", key_der);
        auto bd = k.boundaries();
        ResolveMemo memo(false, false);
        auto b = path_binding("/etc/ssl/key.pem");
        (void)resolve_binding(b, bd, memo);
        CHECK(b.resolve == Resolve::not_a_certificate);
        REQUIRE(k.buffer_seen != nullptr);
        CHECK(yuzu::test::WipeProbe::wiped(k.buffer_seen));
        CHECK(yuzu::test::WipeProbe::count() >= 3);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("protocols wipe: detail::wipe zeroes the whole capacity, so a cleared string and an erased front are wiped too",
          "[protocols][action]") {
    std::string secret;
    for (std::size_t i = 0; i < 200; ++i)
        secret += static_cast<char>('a' + i % 26);

    // A read that failed clears its string before the wipe sees it: the secret sits past size().
    std::string cleared = secret;
    const char* at = cleared.data();
    cleared.clear();
    CHECK(at[secret.size() - 1] == secret.back()); // the control: clear() left the bytes where they were
    detail::wipe(cleared);
    for (std::size_t i = 0; i < secret.size(); ++i)
        CHECK(at[i] == '\0');

    // A byte-order mark erased from the front shifts the text left and leaves its last three bytes past size().
    std::string bom = std::string("\xEF\xBB\xBF") + secret;
    const char* at2 = bom.data();
    const std::size_t n2 = bom.size();
    bom.erase(0, 3);
    CHECK(at2[n2 - 1] == secret.back()); // the control: the stale tail is still the secret
    detail::wipe(bom);
    for (std::size_t i = 0; i < n2; ++i)
        CHECK(at2[i] == '\0');
}

TEST_CASE("protocols resolver: one two-certificate file answers by use, in either directive order, with one read",
          "[protocols][action]") {
    const std::string bundle = pem("CERTIFICATE", kLeaf) + pem("CERTIFICATE", kCa);
    for (const bool presented_first : {true, false}) {
        Fake f;
        f.files["/etc/ssl/bundle.pem"] = bundle;
        auto bd = f.boundaries();
        ResolveMemo memo(false, false);
        auto presented = path_binding("/etc/ssl/bundle.pem", Use::presented);
        auto anchor = path_binding("/etc/ssl/bundle.pem", Use::trust_anchor);
        if (presented_first) {
            (void)resolve_binding(presented, bd, memo);
            (void)resolve_binding(anchor, bd, memo);
        } else {
            (void)resolve_binding(anchor, bd, memo);
            (void)resolve_binding(presented, bd, memo);
        }
        INFO(presented_first);
        CHECK(presented.resolve == Resolve::resolved);
        CHECK(presented.cert_id == id_of(kLeaf)); // the first block: a server needs its leaf first
        CHECK(anchor.resolve == Resolve::multiple_certificates);
        CHECK(anchor.cert_id == "-"); // a bundle is not one identity
        CHECK(f.calls.size() == 1);   // one read whatever the order
    }
    // control: a one-certificate file is resolved for both uses
    Fake one;
    one.files["/etc/ssl/one.pem"] = pem("CERTIFICATE", kCa);
    auto bd = one.boundaries();
    ResolveMemo memo(false, false);
    auto a = path_binding("/etc/ssl/one.pem", Use::trust_anchor);
    auto p = path_binding("/etc/ssl/one.pem", Use::presented);
    (void)resolve_binding(a, bd, memo);
    (void)resolve_binding(p, bd, memo);
    CHECK(a.resolve == Resolve::resolved);
    CHECK(p.resolve == Resolve::resolved);
    CHECK(a.cert_id == p.cert_id);
}

TEST_CASE("protocols resolver: a TRUSTED CERTIFICATE block resolves to the certificate alone, never its trust record",
          "[protocols][action]") {
    const std::string body = trusted_body(kCa);
    REQUIRE(body.size() > kCa.size()); // the trust record is there
    Fake f;
    f.files["/etc/ssl/trusted.pem"] = pem("TRUSTED CERTIFICATE", body);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/trusted.pem", Use::trust_anchor);
    (void)resolve_binding(b, bd, memo);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(b.cert_id == id_of(kCa));  // what discover calls its id
    CHECK(b.cert_id != id_of(body)); // the control: the whole decoded block hashes to another value
}

TEST_CASE("protocols resolver: a file with one good and one undecodable certificate block is not a certificate for either use",
          "[protocols][action]") {
    const std::string broken = "-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----\n";
    Fake f;
    f.files["/etc/ssl/half.pem"] = pem("CERTIFICATE", kLeaf) + broken;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    for (const auto use : {Use::presented, Use::trust_anchor}) {
        auto b = path_binding("/etc/ssl/half.pem", use);
        (void)resolve_binding(b, bd, memo);
        CHECK(b.resolve == Resolve::not_a_certificate);
        CHECK(b.cert_id == "-");
    }
    CHECK(f.calls.size() == 1);
}

TEST_CASE("protocols resolver: a block a label frames as a certificate but no reader reads as one is not a certificate",
          "[protocols][action]") {
    // PKCS#8-shaped DER (SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }): valid base64 and valid DER, so
    // it frames under any certificate label, yet neither reader reads it as a certificate (discover drops it)
    const std::string key_der = std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
    const std::string key_id = id_of(key_der);
    const std::string key_b64 = yuzu::shared::base64_encode(key_der);
    const auto resolve = [&](const std::string& file, Use use) {
        Fake f;
        f.files["/etc/ssl/x.pem"] = file;
        auto bd = f.boundaries();
        ResolveMemo memo(false, false);
        auto b = path_binding("/etc/ssl/x.pem", use);
        (void)resolve_binding(b, bd, memo);
        return b;
    };
    struct Case {
        const char* what;
        std::string file;
    };
    const std::vector<Case> cases{
        {"CERTIFICATE over a key body", pem("CERTIFICATE", key_der)},
        {"TRUSTED CERTIFICATE over a key body", pem("TRUSTED CERTIFICATE", key_der)},
        {"X509 CERTIFICATE over a key body", pem("X509 CERTIFICATE", key_der)},
        {"a foreign block before the real leaf", pem("CERTIFICATE", key_der) + pem("CERTIFICATE", kLeaf)},
        {"a foreign TRUSTED block before the real leaf", pem("TRUSTED CERTIFICATE", key_der) + pem("CERTIFICATE", kLeaf)},
        {"the real leaf before a foreign block", pem("CERTIFICATE", kLeaf) + pem("CERTIFICATE", key_der)},
    };
    for (const auto& c : cases) {
        for (const auto use : {Use::presented, Use::trust_anchor}) {
            INFO(c.what << (use == Use::presented ? " (presented)" : " (trust_anchor)"));
            const auto b = resolve(c.file, use);
            CHECK(b.resolve == Resolve::not_a_certificate); // never a wrong identity from skipping the foreign block
            CHECK(b.cert_id == "-");
            const std::string row = format_row(b);
            CHECK(row.find(key_id) == std::string::npos);  // the digest of the body is in no row
            CHECK(row.find(key_b64) == std::string::npos);
        }
    }
    // the controls: a real certificate under the same labels still resolves, so the cases above fail for the
    // right reason
    CHECK(resolve(pem("CERTIFICATE", kLeaf), Use::presented).cert_id == id_of(kLeaf));
    CHECK(resolve(pem("TRUSTED CERTIFICATE", trusted_body(kCa)), Use::trust_anchor).cert_id == id_of(kCa));
    CHECK(resolve(pem("X509 CERTIFICATE", kEd), Use::presented).cert_id == kEdId);
}

TEST_CASE("protocols resolver: a refused path makes no boundary call", "[protocols][action]") {
    struct Case {
        const char* path;
        bool windows;
    };
    for (const auto& c : {Case{"/etc/ssl/../shadow", false}, Case{"/etc/ssl/private/site.pem", false},
                          Case{"/etc/ssl/site.key", false}, Case{"C:\\certs\\site.pem:stream", true},
                          Case{"\\\\fileserver\\certs\\site.pem", true}, Case{"//fileserver/certs/site.pem", true},
                          Case{"\\\\?\\C:\\certs\\site.pem", true}, Case{"\\certs\\site.pem", true},
                          Case{"/certs/site.pem", true}, Case{"C:certs\\site.pem", true}}) {
        Fake f;
        f.files[c.path] = pem("CERTIFICATE", kLeaf);
        auto bd = f.boundaries();
        ResolveMemo memo(false, c.windows);
        auto b = path_binding(c.path);
        (void)resolve_binding(b, bd, memo);
        INFO(c.path);
        CHECK(b.resolve == Resolve::refused_path);
        CHECK(f.calls.empty());
    }
    // control: the plain path makes exactly one call
    Fake f;
    f.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/site.pem");
    (void)resolve_binding(b, bd, memo);
    CHECK(f.calls.size() == 1);

    // macOS: a path under /etc is read at its /private form
    Fake m;
    m.files["/private/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd2 = m.boundaries();
    ResolveMemo mac_memo(true, false);
    auto mb = path_binding("/etc/ssl/site.pem");
    (void)resolve_binding(mb, bd2, mac_memo);
    CHECK(mb.resolve == Resolve::resolved);
    CHECK(m.calls == std::vector<std::string>{"read /private/etc/ssl/site.pem"});
}

TEST_CASE("protocols resolver: every read status has one token, one coverage effect and one gap", "[protocols][action]") {
    struct Row {
        ReadStatus status;
        Resolve token;
        bool gap;
    };
    const Row rows[] = {
        {ReadStatus::absent, Resolve::not_found, false},
        {ReadStatus::link, Resolve::link_not_followed, false},
        {ReadStatus::refused_mount, Resolve::refused_path, false},
        {ReadStatus::invalid, Resolve::refused_path, false},
        {ReadStatus::over_bound, Resolve::over_object_bound, false},
        {ReadStatus::permission_denied, Resolve::unreadable, true},
        {ReadStatus::changed, Resolve::unreadable, true},
        {ReadStatus::unreadable, Resolve::unreadable, true},
        {ReadStatus::mount_table_unreadable, Resolve::unreadable, true},
        {ReadStatus::unanswered, Resolve::unreadable, true},
    };
    for (const auto& row : rows) {
        Fake f;
        f.status["/etc/ssl/site.pem"] = row.status;
        auto bd = f.boundaries();
        ResolveMemo memo(false, false);
        auto b = path_binding("/etc/ssl/site.pem");
        const auto r = resolve_binding(b, bd, memo);
        INFO(static_cast<int>(row.status));
        CHECK(b.resolve == row.token);
        CHECK(r.gap == row.gap);
        CHECK(b.cert_id == "-");
        CHECK_FALSE(r.out_of_time);
    }
    // the clock ending the read writes no row: no token, the binding is unchanged
    Fake f;
    f.status["/etc/ssl/site.pem"] = ReadStatus::out_of_time;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/site.pem");
    auto r = resolve_binding(b, bd, memo);
    CHECK(r.out_of_time);
    CHECK(b.resolve == Resolve::not_attempted);
    // ... and the same when the clock has run out before the call: no call is made, nothing is stored
    Fake late;
    late.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    late.out_of_time = true;
    auto bd2 = late.boundaries();
    auto lb = path_binding("/etc/ssl/site.pem");
    CHECK(resolve_binding(lb, bd2, memo).out_of_time);
    CHECK(late.calls.empty());
    late.out_of_time = false; // control: with time left the same binding resolves, so the cut answer was not kept
    CHECK_FALSE(resolve_binding(lb, bd2, memo).out_of_time);
    CHECK(lb.resolve == Resolve::resolved);

    // a file one byte past the object bound, read by read_cert_object (the call make_cert_file_reader makes), is over
    // the bound; the bound itself is allowed.
    const auto read_with = [](std::size_t bytes) {
        const std::string content(bytes, 'x');
        const ReaderFn reader = [&content](const std::string&, const std::vector<std::string>&, std::uint64_t offset,
                                           std::size_t max) {
            ReaderCall c;
            c.call = Bounded::Completed;
            c.chunk.status = yuzu::shared::fs_read::ReadStatus::ok;
            c.chunk.stamp.size = content.size();
            c.chunk.bytes = yuzu::shared::SecretBytes(std::string_view(content.substr((std::min)(static_cast<std::size_t>(offset), content.size()), max)));
            c.chunk.eof = c.chunk.bytes.size() < max;
            return c;
        };
        yuzu::shared::SecretBytes out;
        const auto status = read_cert_object("/etc/ssl/big.pem", std::vector<std::string>{},
                                             std::chrono::steady_clock::time_point::max(), reader,
                                             [] { return std::chrono::steady_clock::time_point{}; }, out);
        return status;
    };
    CHECK(read_with(kMaxObjectBytes) == ReadStatus::ok);
    CHECK(read_with(kMaxObjectBytes + 1) == ReadStatus::over_bound);
    static_assert(kMaxObjectBytes == 4 * 1024 * 1024, "ADR-3010 D11: at most 4 MiB of a certificate a binding names");
    CHECK(map_read_status(ReadStatus::over_bound).token == Resolve::over_object_bound);
}

TEST_CASE("protocols resolver: a sha1 reference is one find in the named store, MY when it names none", "[protocols][action]") {
    const std::string id(64, 'a');
    Fake f;
    f.stores["MY/" + kThumb] = found(id);
    f.stores["WebHosting/" + kThumb] = found(std::string(64, 'b'));
    auto bd = f.boundaries();
    ResolveMemo memo(false, true);

    auto my = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(my, bd, memo).gap);
    CHECK(my.resolve == Resolve::resolved);
    CHECK(my.cert_id == id);
    auto other = sha1_binding_of(kThumb, "WebHosting");
    (void)resolve_binding(other, bd, memo);
    CHECK(other.cert_id == std::string(64, 'b'));
    CHECK(f.calls == std::vector<std::string>{"find MY " + kThumb, "find WebHosting " + kThumb});

    // not in an existing store (the find said CRYPT_E_NOT_FOUND), and a store that is not there (the open said
    // ERROR_FILE_NOT_FOUND): both not_found, no gap
    Fake n;
    n.stores["Gone/" + kThumb] = failed_find(win::kStoreAbsentError, 0);
    auto bd2 = n.boundaries();
    ResolveMemo memo2(false, true);
    auto missing = sha1_binding_of(kThumb); // nothing scripted: the fake's find answers not_in_store()
    auto no_store = sha1_binding_of(kThumb, "Gone");
    CHECK_FALSE(resolve_binding(missing, bd2, memo2).gap);
    CHECK_FALSE(resolve_binding(no_store, bd2, memo2).gap);
    CHECK(missing.resolve == Resolve::not_found);
    CHECK(no_store.resolve == Resolve::not_found);

    // found over the object bound: a token, no id, no gap
    Fake big;
    win::CertStoreFind over = found("");
    over.over_object_bound = true;
    big.stores["MY/" + kThumb] = over;
    auto bd3 = big.boundaries();
    ResolveMemo memo3(false, true);
    auto o = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(o, bd3, memo3).gap);
    CHECK(o.resolve == Resolve::over_object_bound);

    // CH-1: a failed OPEN or a failed FIND could not find out: unreadable and a gap. The open and the find each
    // keep their own error, so a find that failed with 0 (no error at all) or with 2 is no "no such store" and no
    // "not in the store"; the control is the one answer that IS not_found (the find said CRYPT_E_NOT_FOUND).
    win::CertStoreFind busy, timed_out, abandoned, rejected, no_id = found("abc");
    busy.status = Bounded::Busy;
    timed_out.status = Bounded::TimedOut;
    abandoned.status = Bounded::Abandoned;
    rejected.status = Bounded::Rejected;
    const std::vector<win::CertStoreFind> could_not_find_out{
        failed_find(5, 0),                // the open was denied
        failed_find(win::kStoreNameRefusedError, 0),
        failed_find(120, 0),              // off Windows
        failed_find(0, 0),                // the open succeeded, the find returned nothing and no error
        failed_find(0, win::kStoreAbsentError), // a find that answered 2 is not "no such store"
        failed_find(0, 5),                // the find was denied
        busy, timed_out, abandoned, rejected,
        no_id, // found with an identity that is not 64 characters
    };
    for (const auto& answer : could_not_find_out) {
        Fake e;
        e.stores["MY/" + kThumb] = answer;
        auto bd4 = e.boundaries();
        ResolveMemo memo4(false, true);
        auto b = sha1_binding_of(kThumb);
        INFO(static_cast<int>(answer.status) << "/" << answer.open_error << "/" << answer.find_error);
        CHECK(resolve_binding(b, bd4, memo4).gap);
        CHECK(b.resolve == Resolve::unreadable);
    }
    Fake control;
    control.stores["MY/" + kThumb] = not_in_store();
    auto bd6 = control.boundaries();
    ResolveMemo memo6(false, true);
    auto absent_one = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(absent_one, bd6, memo6).gap);
    CHECK(absent_one.resolve == Resolve::not_found);

    // an unbound find (off Windows) is not_attempted, with no gap
    Fake u;
    auto bd5 = u.boundaries();
    bd5.find_cert = nullptr;
    ResolveMemo memo5(false, false);
    auto none = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(none, bd5, memo5).gap);
    CHECK(none.resolve == Resolve::not_attempted);
}

TEST_CASE("protocols resolver: a reference make_binding cut stays unsupported and calls nothing", "[protocols][action]") {
    Fake f;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto cut = make_binding(kCtx, Role::server, 1, "http", "-", RefKind::path, "pkcs11:token=x;pin-value=S3CRET");
    REQUIRE(cut.resolve == Resolve::unsupported_ref);
    const auto r = resolve_binding(cut, bd, memo);
    CHECK_FALSE(r.gap);
    CHECK(cut.resolve == Resolve::unsupported_ref);
    CHECK(f.calls.empty());
    // and a binding with no reference at all
    auto none = make_binding(kCtx, Role::server, 1, "http", "-", RefKind::none, "-");
    (void)resolve_binding(none, bd, memo);
    CHECK(none.resolve == Resolve::not_attempted);
    CHECK(f.calls.empty());
}

TEST_CASE("protocols resolver: a reference named twice in a slice is one boundary call, a failed read included; the memo is capped",
          "[protocols][action]") {
    // a failed read is remembered too
    Fake f;
    f.status["/etc/ssl/denied.pem"] = ReadStatus::permission_denied;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    auto first = path_binding("/etc/ssl/denied.pem");
    auto second = path_binding("/etc/ssl/denied.pem", Use::trust_anchor);
    CHECK(resolve_binding(first, bd, memo).gap);
    CHECK(resolve_binding(second, bd, memo).gap); // the gap is as true the second time
    CHECK(f.calls.size() == 1);

    // the 257th distinct reference still resolves, and is read again each time (nothing is kept past the cap)
    Fake many;
    auto bd2 = many.boundaries();
    ResolveMemo memo2(false, false);
    for (std::size_t i = 0; i < kMaxResolveMemo + 1; ++i) {
        const std::string path = "/etc/ssl/c" + std::to_string(i) + ".pem";
        many.files[path] = pem("CERTIFICATE", kLeaf);
        auto b = path_binding(path);
        (void)resolve_binding(b, bd2, memo2);
        CHECK(b.resolve == Resolve::resolved);
    }
    const auto before = many.calls.size();
    auto last = path_binding("/etc/ssl/c" + std::to_string(kMaxResolveMemo) + ".pem");
    (void)resolve_binding(last, bd2, memo2);
    auto earliest = path_binding("/etc/ssl/c0.pem");
    (void)resolve_binding(earliest, bd2, memo2);
    CHECK(many.calls.size() == before + 1); // the 257th was not kept (read again); the first still is
    CHECK(last.resolve == Resolve::resolved);
}

TEST_CASE("protocols resolver: every resolve token is named", "[protocols][action]") {
    for (const auto token : kResolveTokens)
        CHECK(!token.empty());
    CHECK(kResolveTokens.size() == 10);
}

// ---------------------------------------------------------------------------
// The driver, over scripted sources
// ---------------------------------------------------------------------------

namespace {

namespace st = yuzu::shared::sealed_token;
namespace cd = yuzu::certificates_discover;

Row setting_row(const std::string& key, const std::string& value = "v") {
    Setting x;
    x.family = Family::tls;
    x.implementation = "x";
    x.role = Role::both;
    x.origin = Origin::explicit_;
    x.source_id = "s";
    x.locator = "/p";
    x.scope = "g";
    x.key = key;
    x.value = value;
    return x;
}

/// What a scripted source does: the rows it emits (one at a time, stopping when the sink or the clock says so),
/// and how it ends. Shared with the test, so a case can change the source between two slices.
struct Script {
    std::vector<Row> rows;
    CoverageState state = CoverageState::complete;
    Reason why;
    std::size_t throw_at = static_cast<std::size_t>(-1); ///< throw when about to emit this row
    std::size_t reads = 0;                               ///< how often the source was collected
    std::string_view miss;       ///< the cause of a boundary call that does not answer, empty when every call does
    std::size_t miss_after = 0;  ///< the rows the source emits before that call
};

SourceSpec scripted(std::string id, Family family, std::string impl, std::shared_ptr<Script> script,
                    std::string_view kind = "file") {
    static std::vector<std::unique_ptr<std::string>> owned; // the spec's string_views point at these for the test's life
    owned.push_back(std::make_unique<std::string>(std::move(id)));
    const std::string_view id_view = *owned.back();
    owned.push_back(std::make_unique<std::string>(std::move(impl)));
    const std::string_view impl_view = *owned.back();
    SourceSpec spec;
    spec.id = id_view;
    spec.family = family;
    spec.implementation = impl_view;
    spec.source_kind = kind;
    spec.collect = [script](const Boundaries& bd, const RowSink& sink) {
        ++script->reads;
        SourceEnd e;
        for (std::size_t i = 0; i < script->rows.size(); ++i) {
            if (bd.out_of_time && bd.out_of_time()) {
                e.interrupted = true;
                return e;
            }
            if (i == script->miss_after && !script->miss.empty()) { // the call at this point does not answer
                e.unanswered = script->miss;
                e.tally.add(script->state, script->why); // what the source met before the call stands
                return e;
            }
            if (i == script->throw_at)
                throw std::runtime_error("a source threw");
            if (!sink(script->rows[i])) {
                e.interrupted = true;
                return e;
            }
            ++e.rows;
        }
        if (!script->miss.empty() && script->miss_after >= script->rows.size()) { // the call after the last row
            e.unanswered = script->miss;
            e.tally.add(script->state, script->why);
            return e;
        }
        e.tally.add(script->state, script->why);
        return e;
    };
    return spec;
}

std::shared_ptr<Script> rows_script(std::size_t n, const std::string& prefix = "k") {
    auto s = std::make_shared<Script>();
    for (std::size_t i = 0; i < n; ++i)
        s->rows.push_back(setting_row(prefix + std::to_string(i)));
    return s;
}

struct Answer {
    std::vector<std::string> lines;
    std::string cursor;  ///< the token of the `cursor|` row, empty for none
    std::string trailer; ///< the last row
    int exit_code = 0;
    bool slice_gap = false; ///< what the plugin's counter is told: this slice's own rows named a gap
    [[nodiscard]] std::vector<std::string> with(std::string_view prefix) const {
        std::vector<std::string> out;
        for (const auto& l : lines)
            if (l.starts_with(prefix))
                out.push_back(l);
        return out;
    }
    /// The first line with `prefix`; a missing one fails the case cleanly instead of reading past an empty list.
    [[nodiscard]] std::string first(std::string_view prefix) const {
        const auto found = with(prefix);
        REQUIRE_FALSE(found.empty());
        return found.front();
    }
};

/// A world: a plan, a key, a fake clock that expires after a number of asks, a device that may be busy, and
/// counters for what the driver asked of its boundaries.
struct World {
    std::vector<SourceSpec> plan;
    st::Key key{};
    bool busy = false;
    bool slot_held = false; ///< another call holds the family slot
    std::size_t out_of_time_after = static_cast<std::size_t>(-1); ///< asks of the clock per slice before it expires
    std::size_t boundary_builds = 0;
    std::size_t busy_reads = 0;
    std::size_t asks = 0;
    std::size_t slice_bytes = sc::kSliceBytes, tail_reserve = sc::kTailReserve;
    Fake cert; ///< the certificate boundaries (resolver)
    std::string family, implementation;
    bool throw_boundaries = false; ///< make_boundaries throws
    std::chrono::steady_clock::time_point clock_now{};     ///< what the driver's clock reads
    std::chrono::steady_clock::duration work = kProtocolsSliceWork;
    std::chrono::steady_clock::time_point deadline_seen{}; ///< the work deadline make_boundaries was given

    World() { key.fill(7); }

    /// A slice small enough to hold `rows` rows of a scripted source (and one coverage row).
    void small_slice(std::size_t rows) {
        const std::size_t line = format_row(setting_row("k00")).size() + 1;
        tail_reserve = 0;
        slice_bytes = sc::kCoverageRowBytes + rows * line;
    }

    Answer run(const std::string& cursor = {}) {
        const ProtoRequest req = parse_protocols_request([&](std::string_view name) -> std::string {
            if (name == "cursor")
                return cursor;
            if (name == "family")
                return family;
            if (name == "implementation")
                return implementation;
            return {};
        });
        ProtoEnv env;
        env.request = &req;
        env.plan = plan;
        env.key.value = key;
        env.busy_reason = [this] {
            return yuzu::certificates_governor::admit(!slot_held, [this] {
                ++busy_reads; // one load reading
                return busy;
            });
        };
        asks = 0;
        env.make_boundaries = [this](std::chrono::steady_clock::time_point deadline) {
            ++boundary_builds;
            deadline_seen = deadline;
            if (throw_boundaries)
                throw std::runtime_error("the boundaries could not be built");
            Boundaries b = cert.boundaries();
            b.out_of_time = [this] { return ++asks > out_of_time_after; };
            return b;
        };
        env.clock = [this] { return clock_now; };
        env.work = work;
        env.slice_bytes = slice_bytes;
        env.tail_reserve = tail_reserve;
        Answer a;
        const auto res = cd::run_slice(protocols_slice_env(env), [&](std::string_view row) {
            a.lines.emplace_back(row);
            if (row.starts_with("cursor|"))
                a.cursor = std::string(row.substr(7));
        });
        a.exit_code = res.exit_code;
        a.slice_gap = res.slice_gap;
        a.trailer = a.lines.empty() ? std::string{} : a.lines.back();
        return a;
    }

    /// Every slice by cursor to the answer that has none; the rows (not coverage, cursor, trailer) in order.
    std::vector<Answer> run_all(std::size_t max_slices = 200, std::string cursor = {}) {
        std::vector<Answer> slices;
        for (std::size_t i = 0; i < max_slices; ++i) {
            slices.push_back(run(cursor));
            cursor = slices.back().cursor;
            if (cursor.empty())
                break;
        }
        return slices;
    }
};

std::vector<std::string> data_rows(const std::vector<Answer>& slices) {
    std::vector<std::string> out;
    for (const auto& a : slices)
        for (const auto& l : a.lines)
            if (l.starts_with("proto|") || l.starts_with("binding|"))
                out.push_back(l);
    return out;
}

} // namespace

TEST_CASE("protocols request: a bad family or an unknown implementation is invalid with no boundary call",
          "[protocols][action]") {
    World w;
    auto one = rows_script(2);
    w.plan = {scripted("t.one", Family::tls, "alpha", one)};
    static const std::string too_long(65, 'x');
    for (const auto& [family, impl, token] :
         {std::tuple{"bogus", "", "bad_family"}, std::tuple{"", "nope", "unknown_implementation"},
          std::tuple{"", too_long.c_str(), "unknown_implementation"},
          std::tuple{"tls", "openssh", "unknown_implementation"}, // an SSH implementation under family tls names no source
          std::tuple{"ipsec", "openssl", "unknown_implementation"}}) {
        World v;
        v.plan = w.plan;
        v.family = family;
        v.implementation = impl;
        const auto a = v.run();
        INFO(token);
        CHECK(a.exit_code == 1);
        CHECK(a.lines.size() == 1);
        CHECK(a.trailer.starts_with(std::string("protocols|invalid|") + token + "|"));
        CHECK(v.boundary_builds == 0);
        CHECK(v.busy_reads == 0);
        CHECK(one->reads == 0); // the source was never collected
    }
    // control: a valid request builds the boundaries once and reads the source
    const auto ok = w.run();
    CHECK(ok.exit_code == 0);
    CHECK(w.boundary_builds == 1);
    CHECK(one->reads == 1);
}

TEST_CASE("protocols request: a family and implementation pair is valid exactly when some OS plan has that source",
          "[protocols][action]") {
    const auto error_of = [](std::string_view family, std::string_view impl) {
        return parse_protocols_request([&](std::string_view n) -> std::string {
                   return n == "family" ? std::string(family) : n == "implementation" ? std::string(impl) : std::string{};
               })
            .error;
    };
    std::set<std::pair<std::string, std::string>> pairs; // (family token, implementation) of every OS plan
    for (const auto plan : {plan_windows(), plan_linux(), plan_macos()})
        for (const auto& spec : plan)
            pairs.emplace(std::string(token(spec.family)), std::string(spec.implementation));
    REQUIRE(pairs.size() > 10);
    std::size_t refused = 0;
    for (const auto& [owner, impl] : pairs) {
        INFO(owner << " / " << impl);
        CHECK(error_of("", impl).empty()); // the implementation alone
        for (const char* family : {"tls", "ssh", "ipsec"}) {
            INFO(family);
            if (owner == family) {
                CHECK(error_of(family, impl).empty());
            } else if (!pairs.contains(std::pair<std::string, std::string>{family, impl})) { // a source of another family under the same implementation name keeps the pair valid
                CHECK(error_of(family, impl) == "unknown_implementation");
                ++refused;
            }
        }
    }
    CHECK(refused > 10);
    CHECK(error_of("all", "openssh").empty()); // `all` is every family
}

TEST_CASE("protocols request: an implementation over the bound is refused and is neither kept nor hashed", "[protocols][action]") {
    const std::string huge(4096, 'x');
    const auto request = [&](const std::string& impl) {
        return parse_protocols_request(
            [&](std::string_view n) -> std::string { return n == "implementation" ? impl : std::string{}; });
    };
    const ProtoRequest over = request(huge);
    CHECK(over.error == "unknown_implementation");
    CHECK(over.implementation.empty());
    CHECK(over.query_hash == request(std::string(kMaxImplementationBytes + 1, 'y')).query_hash); // the value is in no hash
    const ProtoRequest at = request(std::string(kMaxImplementationBytes, 'z')); // at the bound it is read, and unknown
    CHECK(at.error == "unknown_implementation");
    CHECK(at.implementation.size() == kMaxImplementationBytes);
}

TEST_CASE("protocols request: an implementation known on another OS answers ok with no_source_here and no coverage row",
          "[protocols][action]") {
    World w;
    w.plan = {plan_linux().begin(), plan_linux().end()};
    w.implementation = "schannel"; // a Windows implementation
    const auto a = w.run();
    CHECK(a.exit_code == 0);
    CHECK(a.lines.size() == 1);
    CHECK(a.trailer.starts_with("protocols|ok|no_source_here|"));
    CHECK(a.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(w.boundary_builds == 0);
    CHECK(w.busy_reads == 1); // the device-load check comes first, as for every action; no plan or boundary follows it
}

TEST_CASE("protocols request: a valid family and implementation pair with no source on this OS answers ok with no_source_here",
          "[protocols][action]") {
    World w;
    w.plan = {plan_linux().begin(), plan_linux().end()};
    w.family = "tls";
    w.implementation = "schannel:iis"; // a Windows source of family tls
    const auto a = w.run();
    CHECK(a.exit_code == 0);
    CHECK(a.trailer.starts_with("protocols|ok|no_source_here|"));
    CHECK(w.boundary_builds == 0);
}

TEST_CASE("protocols request: sources are selected by their family and implementation alone", "[protocols][action]") {
    const auto ids = [](const World& w) {
        const auto req = parse_protocols_request([&](std::string_view n) -> std::string {
            return n == "family" ? w.family : n == "implementation" ? w.implementation : std::string{};
        });
        std::vector<std::string> out;
        for (const auto* spec : select_sources(w.plan, req))
            out.emplace_back(spec->id);
        return out;
    };
    World w;
    w.plan = {plan_linux().begin(), plan_linux().end()};
    w.implementation = "openssh";
    CHECK(ids(w) == std::vector<std::string>{"linux.crypto_policies_ssh"});
    w.implementation.clear();
    w.family = "ssh";
    const auto ssh = ids(w);
    CHECK(std::find(ssh.begin(), ssh.end(), "linux.crypto_policies_ssh") != ssh.end());
    CHECK(std::find(ssh.begin(), ssh.end(), "linux.sshd") != ssh.end());
    w.family = "tls";
    const auto tls = ids(w);
    CHECK(std::find(tls.begin(), tls.end(), "linux.crypto_policies_ssh") == tls.end());
    CHECK(std::find(tls.begin(), tls.end(), "linux.crypto_policies") != tls.end());
    w.family = "all";
    CHECK(ids(w).size() == plan_linux().size());
    w.family.clear();
    CHECK(ids(w).size() == plan_linux().size());

    // the sources the request does not select make no boundary call
    World f;
    auto skipped = rows_script(1), wanted = rows_script(1);
    f.plan = {scripted("t.tls", Family::tls, "a", skipped), scripted("t.ssh", Family::ssh, "b", wanted)};
    f.family = "ssh";
    (void)f.run();
    CHECK(skipped->reads == 0);
    CHECK(wanted->reads == 1);
}

TEST_CASE("protocols cursor: a source removed between two slices ends with its plan_changed row and the report continues",
          "[protocols][action]") {
    World w;
    auto big = rows_script(40), next = rows_script(3, "n");
    w.plan = {scripted("t.big", Family::tls, "a", big), scripted("t.next", Family::tls, "b", next)};
    w.small_slice(5);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    const cd::CursorShape shape{.label = kProtocolsCursorLabel, .max_token = kMaxProtocolsCursorBytes};
    REQUIRE(cd::decode_cursor(first.cursor, w.key, shape)->key == "t.big");

    w.plan = {scripted("t.next", Family::tls, "b", next)}; // the source the report stood in is gone
    const auto big_reads = big->reads;
    const auto rest = w.run_all(200, first.cursor);
    CHECK(big->reads == big_reads); // it is not asked again
    std::size_t settings = 0, gone_rows = 0, gaps = 0;
    for (const auto& a : rest) {
        CHECK(a.exit_code == 0);
        settings += a.with("proto|").size();
        gone_rows += a.with("coverage|t.big|file|partial|plan_changed|rows=0").size(); // counted in the report's own unit
        gaps += a.slice_gap ? 1u : 0u;
    }
    CHECK(settings == 3); // the next source is reported whole
    CHECK(gone_rows == 1);
    CHECK(gaps == 1);
    CHECK(rest.back().trailer.starts_with("protocols|ok|"));
    CHECK(rest.back().trailer.ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(rest.back().cursor.empty());
    CHECK(w.run(first.cursor).lines == rest.front().lines); // a replay answers the same rows
}

TEST_CASE("protocols cursor: a forged, foreign or other-query cursor is bad_cursor before any boundary call",
          "[protocols][action]") {
    World w;
    w.plan = {scripted("t.big", Family::tls, "a", rows_script(40))};
    w.small_slice(5);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    REQUIRE(first.cursor.starts_with("cd1."));
    const std::size_t builds_before = w.boundary_builds;

    const auto refused = [&](const std::string& cursor, World& world) {
        const auto b = world.boundary_builds, d = world.busy_reads;
        const auto a = world.run(cursor);
        CHECK(a.exit_code == 1);
        CHECK(a.trailer.starts_with("protocols|invalid|bad_cursor|"));
        CHECK(world.boundary_builds == b); // no boundary call, not even the mount table's
        CHECK(world.busy_reads == d);
    };
    std::string tampered = first.cursor;
    tampered.back() = tampered.back() == '0' ? '1' : '0';
    refused(tampered, w);
    refused("cd1.AAAA.00000000000000000000000000000000", w);
    st::Key other{};
    other.fill(9); // a cursor from another process
    World foreign;
    foreign.plan = w.plan;
    foreign.key = other;
    foreign.small_slice(5);
    refused(first.cursor, foreign);

    // another query's cursor
    World ssh;
    ssh.plan = {scripted("t.big", Family::tls, "a", rows_script(40)), scripted("t.s", Family::ssh, "b", rows_script(1))};
    ssh.small_slice(5);
    ssh.family = "tls";
    const auto tls_first = ssh.run();
    REQUIRE_FALSE(tls_first.cursor.empty());
    ssh.family = "ssh";
    refused(tls_first.cursor, ssh);

    // a discover cursor is not a protocols cursor, and a protocols cursor is not a discover one
    cd::CursorState discover_state;
    const std::string cd1 = cd::encode_cursor(discover_state, w.key);
    REQUIRE(cd1.starts_with("cd1."));
    refused(cd1, w);
    CHECK_FALSE(cd::decode_cursor(first.cursor, w.key).has_value());
    CHECK(w.boundary_builds == builds_before);
}

TEST_CASE("protocols cursor: the same cursor replayed yields the same slice", "[protocols][action]") {
    World w;
    w.plan = {scripted("t.big", Family::tls, "a", rows_script(40))};
    w.small_slice(5);
    const auto first = w.run();
    const auto a = w.run(first.cursor);
    const auto b = w.run(first.cursor);
    CHECK(a.lines == b.lines);
    CHECK(a.cursor == b.cursor);
}

TEST_CASE("protocols paging: a plan that exceeds one slice is delivered once and in order across slices",
          "[protocols][action]") {
    World w;
    w.plan = {scripted("t.a", Family::tls, "a", rows_script(37, "a")), scripted("t.b", Family::tls, "b", rows_script(12, "b")),
              scripted("t.c", Family::tls, "c", rows_script(1, "c"))};
    const auto whole = data_rows(w.run_all());
    REQUIRE(whole.size() == 50);

    w.small_slice(8);
    const auto slices = w.run_all();
    CHECK(slices.size() > 3);
    CHECK(data_rows(slices) == whole); // every row exactly once and in order
    // every slice but the last ends with a cursor and a partial trailer; the last is complete
    for (std::size_t i = 0; i + 1 < slices.size(); ++i) {
        CHECK_FALSE(slices[i].cursor.empty());
        CHECK(slices[i].trailer.contains("|coverage=partial|"));
    }
    CHECK(slices.back().cursor.empty());
    CHECK(slices.back().trailer.starts_with("protocols|ok|-|"));
    CHECK(slices.back().trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    // a slice that only continues names no gap of its own, whatever its trailer says: it counts `ok`
    for (const auto& a : slices)
        CHECK_FALSE(a.slice_gap);
    // a source that continues says so, and the final slice says it is complete
    CHECK(slices.front().first("coverage|") == "coverage|t.a|file|continuing|-|rows=" +
                                                         std::to_string(slices.front().with("proto|").size()));
    std::size_t complete_rows = 0;
    for (const auto& a : slices)
        for (const auto& l : a.with("coverage|"))
            complete_rows += l.find("|complete|") != std::string::npos ? 1 : 0;
    CHECK(complete_rows == 3); // each source completes exactly once
}

TEST_CASE("protocols paging: the largest possible row fits a fresh slice", "[protocols][action]") {
    Setting big;
    big.family = Family::tls;
    big.implementation = "x"; // a constant of the source, not host text
    big.source_id = "s";
    big.locator = std::string(kMaxProtoMetaBytes, '|');
    big.scope = std::string(kMaxProtoMetaBytes, '|');
    big.key = std::string(kMaxProtoMetaBytes, '|');
    big.value = std::string(kMaxProtoValueBytes, '|');
    bound_row(big);
    const auto line = format_row(big);
    CHECK(line.size() <= kMaxProtoRowBytes);
    CHECK(line.size() + 1 + sc::kCoverageRowBytes + sc::kTailReserve <= sc::kSliceBytes);

    World w;
    auto script = std::make_shared<Script>();
    script->rows.push_back(Row{big});
    w.plan = {scripted("t.big", Family::tls, "a", script)};
    const auto a = w.run();
    CHECK(a.cursor.empty());
    CHECK(a.with("proto|").size() == 1);
}

TEST_CASE("protocols paging: a digest mismatch at the cursor row ends the source partial, source_changed, and the next is read",
          "[protocols][action]") {
    World w;
    auto first = rows_script(30, "a");
    auto second = rows_script(3, "b");
    w.plan = {scripted("t.a", Family::tls, "a", first), scripted("t.b", Family::tls, "b", second)};
    w.small_slice(8);
    auto a = w.run();
    REQUIRE_FALSE(a.cursor.empty());
    first->rows[2] = setting_row("replaced"); // a row BEFORE the cursor row changed between the slices
    const auto b = w.run(a.cursor);
    CHECK(b.first("coverage|").find("|t.a|file|partial|source_changed|") != std::string::npos);
    CHECK_FALSE(b.with("coverage|").empty());
    // the source after it is read (no restart, no loop): its rows are in the answer
    std::size_t b_rows = 0;
    std::string cursor = b.cursor;
    std::vector<Answer> rest{b};
    while (!cursor.empty()) {
        rest.push_back(w.run(cursor));
        cursor = rest.back().cursor;
    }
    for (const auto& s : rest)
        for (const auto& l : s.with("proto|"))
            for (const char* key : {"|b0|", "|b1|", "|b2|"}) // source b's keys; every row of this fixture has role both
                b_rows += l.find(key) != std::string::npos ? 1 : 0;
    CHECK(b_rows == 3);
    CHECK(rest.back().trailer.contains("|coverage=partial|")); // the changed source is a gap
}

TEST_CASE("protocols paging: a binding whose resolve answer differs between slices does not read as a changed source",
          "[protocols][action]") {
    World w;
    auto script = std::make_shared<Script>();
    for (int i = 0; i < 12; ++i) {
        auto b = path_binding("/etc/ssl/c" + std::to_string(i) + ".pem");
        script->rows.push_back(Row{b});
    }
    w.plan = {scripted("t.b", Family::tls, "a", script)};
    // the certificates exist in the first slice and are gone in the second
    for (int i = 0; i < 12; ++i)
        w.cert.files["/etc/ssl/c" + std::to_string(i) + ".pem"] = pem("CERTIFICATE", kLeaf);
    // a slice of five binding rows
    const std::size_t line = format_row(Row{path_binding("/etc/ssl/c0.pem")}).size() + 1 + 40;
    w.tail_reserve = 0;
    w.slice_bytes = sc::kCoverageRowBytes + 5 * line;
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    w.cert.files.clear(); // every binding now answers not_found
    const auto second = w.run(first.cursor);
    for (const auto& l : second.with("coverage|"))
        CHECK(l.find("source_changed") == std::string::npos);
    const auto resolved = first.with("binding|");
    REQUIRE_FALSE(resolved.empty());
    CHECK(resolved[0].find("|resolved|") != std::string::npos);
    const auto later = second.with("binding|");
    REQUIRE_FALSE(later.empty());
    CHECK(later[0].find("|not_found|") != std::string::npos); // the answer changed; the source did not
}

TEST_CASE("protocols resume: a source that now ends before the cursor row is partial, source_changed, never complete",
          "[protocols][action]") {
    World w;
    auto script = rows_script(100);
    w.plan = {scripted("t.a", Family::tls, "a", script), scripted("t.b", Family::tls, "b", rows_script(2, "b"))};
    w.small_slice(30);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    script->rows.resize(50); // 100 rows cut to 50 while the cursor sits at row ~30... then to below it
    script->rows.resize(10);
    const auto second = w.run(first.cursor);
    REQUIRE_FALSE(second.with("coverage|").empty());
    CHECK(second.first("coverage|").find("|t.a|file|partial|source_changed|") != std::string::npos);
    // the cursor is on the next source, the cumulative gap count is up, and the last trailer is partial
    std::string cursor = second.cursor;
    Answer last = second;
    while (!cursor.empty()) {
        last = w.run(cursor);
        cursor = last.cursor;
    }
    CHECK(last.trailer.contains("|coverage=partial|"));

    // control: the unchanged source resumes and the run ends complete
    World c;
    c.plan = {scripted("t.a", Family::tls, "a", rows_script(100)), scripted("t.b", Family::tls, "b", rows_script(2, "b"))};
    c.small_slice(30);
    const auto slices = c.run_all();
    CHECK(slices.back().trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("protocols resume: a source gone on resume, or ending exactly at the cursor row, is judged by its prefix",
          "[protocols][action]") {
    // gone: zero rows on resume
    World w;
    auto script = rows_script(40);
    w.plan = {scripted("t.a", Family::tls, "a", script)};
    w.small_slice(10);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    script->rows.clear();
    script->state = CoverageState::complete;
    script->why = reason::absent;
    const auto gone = w.run(first.cursor);
    CHECK(gone.first("coverage|").find("|partial|source_changed|") != std::string::npos);
    CHECK(gone.trailer.contains("|coverage=partial|"));

    // exactly at the cursor row, with the same prefix: validated, complete, no row repeated, no gap
    World e;
    auto six = rows_script(40);
    e.plan = {scripted("t.a", Family::tls, "a", six)};
    e.small_slice(10);
    const auto head = e.run();
    REQUIRE_FALSE(head.cursor.empty());
    const auto written = head.with("proto|").size();
    six->rows.resize(written); // the source now ends exactly where the cursor stands
    const auto same = e.run(head.cursor);
    CHECK(same.with("proto|").empty());
    CHECK(same.first("coverage|").find("|t.a|file|complete|") != std::string::npos);
    CHECK(same.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));

    // the same length with a different prefix: partial, source_changed
    auto changed = rows_script(written, "z");
    six->rows = changed->rows;
    const auto diff = e.run(head.cursor);
    CHECK(diff.first("coverage|").find("|partial|source_changed|") != std::string::npos);
    CHECK(diff.trailer.contains("|coverage=partial|"));
}

TEST_CASE("protocols resume: a source that fails before the cursor row keeps its own reason and is never complete",
          "[protocols][action]") {
    World w;
    auto script = rows_script(40);
    w.plan = {scripted("t.a", Family::tls, "a", script)};
    w.small_slice(10);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    script->rows.resize(3);
    script->state = CoverageState::inaccessible;
    script->why = reason::permission_denied;
    const auto second = w.run(first.cursor);
    CHECK(second.first("coverage|").find("|t.a|file|inaccessible|permission_denied|") != std::string::npos);
    CHECK(second.trailer.contains("|coverage=partial|")); // a gap
}

TEST_CASE("protocols paging: a clock that expires before the cursor row closes the source and names the next",
          "[protocols][action]") {
    World w;
    auto script = rows_script(40);
    auto after = rows_script(2, "b");
    w.plan = {scripted("t.a", Family::tls, "a", script), scripted("t.b", Family::tls, "b", after)};
    w.small_slice(10);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    w.out_of_time_after = 3; // the resumed source is cut again before it reaches its cursor row
    const auto second = w.run(first.cursor);
    CHECK(second.with("proto|").empty());
    CHECK(second.first("coverage|").find("|t.a|file|partial|source_work_budget|") != std::string::npos);
    REQUIRE_FALSE(second.cursor.empty()); // it names the next source, so it differs from the one it was given
    CHECK(second.cursor != first.cursor);
    w.out_of_time_after = static_cast<std::size_t>(-1);
    std::string cursor = second.cursor;
    Answer last = second;
    while (!cursor.empty()) {
        last = w.run(cursor);
        cursor = last.cursor;
    }
    CHECK(after->reads >= 1);
    CHECK(last.trailer.contains("|coverage=partial|"));
}

TEST_CASE("protocols paging: a source that throws is partial, source_failed, and later sources still answer",
          "[protocols][action]") {
    World w;
    auto boom = rows_script(3);
    boom->throw_at = 1;
    w.plan = {scripted("t.boom", Family::tls, "a", boom), scripted("t.next", Family::tls, "b", rows_script(2, "n"))};
    const auto a = w.run();
    CHECK(a.exit_code == 0);
    CHECK(a.first("coverage|").find("|t.boom|file|partial|source_failed|") != std::string::npos);
    CHECK(a.with("proto|").size() == 3); // one row of the failed source (written before it threw) and two of the next
    CHECK(a.trailer.contains("|coverage=partial|"));
}

TEST_CASE("protocols trailer: only a gap makes the answer partial", "[protocols][action]") {
    // an unsupported source alone: complete, with its coverage row
    World u;
    auto unsupported = std::make_shared<Script>();
    unsupported->state = CoverageState::unsupported;
    unsupported->why = reason::no_fixed_location;
    u.plan = {scripted("t.u", Family::tls, "a", unsupported, "unsupported")};
    const auto a = u.run();
    CHECK(a.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(a.with("coverage|").size() == 1);
    CHECK(a.first("coverage|").find("|t.u|unsupported|unsupported|no_fixed_location|") != std::string::npos);

    // unsupported with no_system_policy_file is not a gap; not_attempted with path_unresolved is
    struct Ended {
        CoverageState state;
        Reason why;
        bool trailer_ok;
    };
    for (const auto& [state, why, trailer_ok] : {Ended{CoverageState::unsupported, reason::no_system_policy_file, true},
                                                 Ended{CoverageState::not_attempted, reason::path_unresolved, false}}) {
        World n;
        auto script = std::make_shared<Script>();
        script->state = state;
        script->why = why;
        n.plan = {scripted("t.n", Family::tls, "a", script)};
        const auto r = n.run();
        INFO(why.view());
        CHECK(r.trailer.contains(trailer_ok ? "|coverage=complete|" : "|coverage=partial|"));
    }

    // an inaccessible source in slice 1 keeps the LAST slice partial
    World i;
    auto bad = rows_script(2);
    bad->state = CoverageState::inaccessible;
    bad->why = reason::unreadable;
    i.plan = {scripted("t.bad", Family::tls, "a", bad), scripted("t.big", Family::tls, "b", rows_script(30, "b"))};
    i.small_slice(8);
    const auto slices = i.run_all();
    REQUIRE(slices.size() > 1);
    CHECK(slices.back().trailer.contains("|coverage=partial|"));
    CHECK(slices.front().slice_gap);       // the slice that named the source's gap counts `gapped`
    CHECK_FALSE(slices.back().slice_gap);  // the last slice's own rows name none: it counts `ok`

    // the is_gap table, directly
    CHECK_FALSE(sc::is_gap(CoverageState::complete));
    CHECK_FALSE(sc::is_gap(CoverageState::unsupported));
    CHECK_FALSE(sc::is_gap(CoverageState::continuing));
    CHECK(sc::is_gap(CoverageState::partial));
    CHECK(sc::is_gap(CoverageState::inaccessible));
    CHECK(sc::is_gap(CoverageState::not_attempted));
}

TEST_CASE("protocols busy: one device-load reading, the given cursor echoed, and no source read", "[protocols][action]") {
    World w;
    auto script = rows_script(40);
    w.plan = {scripted("t.a", Family::tls, "a", script)};
    w.small_slice(5);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    const auto reads = script->reads;
    w.busy = true;
    const auto busy = w.run(first.cursor);
    CHECK(busy.cursor == first.cursor);
    CHECK(busy.trailer.starts_with("protocols|busy|device_busy|"));
    CHECK(busy.trailer.contains("|coverage=partial|"));
    CHECK(script->reads == reads);
    CHECK(w.busy_reads == 2); // one reading per slice that got that far
    w.boundary_builds = 0;
    w.busy = false;
    CHECK_FALSE(w.run(first.cursor).with("proto|").empty());
}

TEST_CASE("protocols driver: every coverage reason and resolve token written is in its closed table", "[protocols][action]") {
    const auto split = [](const std::string& line) {
        std::vector<std::string> parts;
        std::size_t at = 0;
        for (std::size_t bar; (bar = line.find('|', at)) != std::string::npos; at = bar + 1)
            parts.push_back(line.substr(at, bar - at));
        parts.push_back(line.substr(at));
        return parts;
    };
    World w;
    w.plan = {plan_linux().begin(), plan_linux().end()};
    std::size_t coverage = 0;
    for (const auto& a : w.run_all())
        for (const auto& l : a.with("coverage|")) {
            const auto f = split(l); // coverage|id|kind|state|reason|rows=n
            REQUIRE(f.size() == 6);
            CHECK((f[4] == "-" || sc::is_reason(f[4])));
            ++coverage;
        }
    CHECK(coverage == plan_linux().size()); // every source has its coverage row, absent or not

    // a binding row's resolve token, for the two states this fixture reaches
    World b;
    auto script = std::make_shared<Script>();
    script->rows = {Row{path_binding("/etc/ssl/none.pem")}, Row{path_binding("/etc/ssl/../x")}};
    b.plan = {scripted("t.b", Family::tls, "a", script)};
    const auto bindings = b.run().with("binding|");
    REQUIRE(bindings.size() == 2); // an empty list would pass the loop below for nothing
    for (const auto& l : bindings) {
        const auto f = split(l); // binding|family|impl|role|source|locator|scope|endpoint|ref_kind|ref|cert_id|resolve|use
        REQUIRE(f.size() == 13);
        CHECK(std::find(kResolveTokens.begin(), kResolveTokens.end(), f[11]) != kResolveTokens.end());
    }
    CHECK(split(bindings[0])[11] == "not_found");   // the two states this fixture reaches; the others have their own cases
    CHECK(split(bindings[1])[11] == "refused_path");
    for (const auto r : {reason::source_changed, reason::source_work_budget, reason::source_failed,
                         reason::no_source_here, reason::binding_unresolved, reason::source_row_cap,
                         reason::permission_denied, reason::changed})
        CHECK(sc::is_reason(r.view()));
}

// ---------------------------------------------------------------------------
// Bindings that cannot be read, through the slice driver
// ---------------------------------------------------------------------------

namespace {

/// A source of `n` path bindings /etc/ssl/<prefix><i>.pem, each readable in `w` as one PEM certificate.
std::shared_ptr<Script> bindings_script(World& w, std::size_t n, const std::string& prefix = "c") {
    auto s = std::make_shared<Script>();
    for (std::size_t i = 0; i < n; ++i) {
        const std::string path = "/etc/ssl/" + prefix + std::to_string(i) + ".pem";
        s->rows.push_back(Row{path_binding(path)});
        w.cert.files[path] = pem("CERTIFICATE", kLeaf);
    }
    return s;
}

/// A slice that holds `rows` resolved binding rows and the source's coverage row, and not one more.
void slice_of_bindings(World& w, std::size_t rows) {
    World probe;
    probe.plan = w.plan;
    probe.cert = w.cert;
    const auto lines = probe.run().with("binding|"); // every binding row of the plan, resolved, one slice
    REQUIRE_FALSE(lines.empty());
    w.tail_reserve = 0;
    w.slice_bytes = sc::kCoverageRowBytes + rows * (lines.front().size() + 1);
}

std::string last_coverage(const std::vector<Answer>& slices) {
    REQUIRE_FALSE(slices.empty());
    const auto rows = slices.back().with("coverage|");
    REQUIRE_FALSE(rows.empty());
    return rows.back();
}

} // namespace

TEST_CASE("protocols driver: a binding whose read could not find out ends its source partial, binding_unresolved, one gap",
          "[protocols][action]") {
    // the control first: every certificate readable ends the source complete and the answer complete
    World ok;
    ok.plan = {scripted("t.b", Family::tls, "a", bindings_script(ok, 3))};
    const auto clean = ok.run();
    CHECK(clean.first("coverage|").find("|t.b|file|complete|") != std::string::npos);
    CHECK(clean.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));

    // a permission_denied read (the file is there and the agent may not read it)
    World w;
    w.plan = {scripted("t.b", Family::tls, "a", bindings_script(w, 3))};
    w.cert.status["/etc/ssl/c1.pem"] = ReadStatus::permission_denied;
    const auto a = w.run();
    CHECK(a.first("coverage|").find("|t.b|file|partial|binding_unresolved|") != std::string::npos);
    CHECK(a.trailer.contains("|coverage=partial|"));
    const auto rows = a.with("binding|");
    REQUIRE(rows.size() == 3); // the unreadable binding is still a row, with its token
    CHECK(rows[1].find("|unreadable|") != std::string::npos);
    CHECK(rows[0].find("|resolved|") != std::string::npos);

    // a store find that answers Busy or TimedOut (the same: a find that could not say)
    for (const auto status : {Bounded::Busy, Bounded::TimedOut, Bounded::Abandoned}) {
        World s;
        auto script = std::make_shared<Script>();
        script->rows.push_back(Row{sha1_binding_of(kThumb)});
        s.plan = {scripted("t.s", Family::tls, "a", script)};
        win::CertStoreFind answer;
        answer.status = status;
        s.cert.stores["MY/" + kThumb] = answer;
        INFO(static_cast<int>(status));
        const auto r = s.run();
        CHECK(r.first("coverage|").find("|t.s|file|partial|binding_unresolved|") != std::string::npos);
        CHECK(r.trailer.contains("|coverage=partial|"));
    }
    // the control for the find: the thumbprint found ends the source complete
    World f;
    auto fs = std::make_shared<Script>();
    fs->rows.push_back(Row{sha1_binding_of(kThumb)});
    f.plan = {scripted("t.s", Family::tls, "a", fs)};
    f.cert.stores["MY/" + kThumb] = found(std::string(64, 'a'));
    CHECK(f.run().first("coverage|").find("|t.s|file|complete|") != std::string::npos);

    // a host fact or a fixed rule is a token on the row and no gap: not_found and a refused path stay complete
    World n;
    auto ns = std::make_shared<Script>();
    ns->rows = {Row{path_binding("/etc/ssl/gone.pem")}, Row{path_binding("/etc/ssl/../x")}};
    n.plan = {scripted("t.n", Family::tls, "a", ns)};
    CHECK(n.run().first("coverage|").find("|t.n|file|complete|") != std::string::npos);
}

TEST_CASE("protocols driver: a binding unreadable in one slice is that slice's gap, and the answer stays partial to its end",
          "[protocols][action]") {
    // the binding that cannot be read is written in slice 1; the source ends in a later slice
    World w;
    auto script = bindings_script(w, 6);
    w.plan = {scripted("t.b", Family::tls, "a", script)};
    w.cert.status["/etc/ssl/c1.pem"] = ReadStatus::permission_denied;
    slice_of_bindings(w, 3);
    const auto slices = w.run_all();
    REQUIRE(slices.size() >= 2);
    CHECK(slices.front().first("coverage|").find("|t.b|file|partial|binding_unresolved|") != std::string::npos);
    CHECK(slices.front().slice_gap);
    CHECK(last_coverage(slices).find("|t.b|file|complete|") != std::string::npos); // that slice read no unreadable binding
    CHECK_FALSE(slices.back().slice_gap);
    CHECK(slices.back().trailer.ends_with("|coverage=partial|gaps=1|not_attempted=0")); // counted once, through the cursor
    CHECK(data_rows(slices).size() == 6); // every binding exactly once

    // the control: the same plan with every certificate readable ends complete
    World c;
    c.plan = {scripted("t.b", Family::tls, "a", bindings_script(c, 6))};
    slice_of_bindings(c, 3);
    const auto clean = c.run_all();
    REQUIRE(clean.size() >= 2);
    CHECK(last_coverage(clean).find("|t.b|file|complete|") != std::string::npos);
    CHECK(clean.back().trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("protocols driver: a call that did not answer ends the slice at its source, and answering at the next slice leaves no gap",
          "[protocols][action][unanswered]") {
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        for (const std::size_t before : {std::size_t{0}, std::size_t{2}}) { // rows the source gave ahead of the call
            INFO(cause << " after " << before << " rows");
            World w;
            auto script = rows_script(3);
            script->miss = cause;
            script->miss_after = before;
            w.plan = {scripted("t.a", Family::tls, "a", script), scripted("t.b", Family::tls, "b", rows_script(2, "b"))};
            const Answer first = w.run();
            CHECK(first.with("proto|").size() == before);
            CHECK(first.first("coverage|").find("|t.a|file|continuing|-|") != std::string::npos);
            CHECK(first.with("coverage|").size() == 1); // the source after it is not read in this slice
            CHECK(first.trailer.ends_with("|coverage=partial|gaps=0|not_attempted=0"));
            CHECK_FALSE(first.slice_gap);
            REQUIRE_FALSE(first.cursor.empty());
            script->miss = {}; // the call answers now
            const Answer second = w.run(first.cursor);
            CHECK(second.with("proto|").size() == 5 - before); // the rest of the source and all of the next
            CHECK(second.first("coverage|").find("|t.a|file|complete|") != std::string::npos);
            CHECK(second.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
            CHECK_FALSE(second.slice_gap);
            CHECK(second.cursor.empty());
        }
    }
}

TEST_CASE("protocols driver: a call that does not answer at two slices is inaccessible with its cause, one gap, and the cursor moves on",
          "[protocols][action][unanswered]") {
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        INFO(cause);
        World w;
        auto script = rows_script(3);
        script->miss = cause;
        script->miss_after = 2;
        w.plan = {scripted("t.a", Family::tls, "a", script), scripted("t.b", Family::tls, "b", rows_script(2, "b"))};
        const Answer first = w.run();
        REQUIRE_FALSE(first.cursor.empty());
        const Answer second = w.run(first.cursor); // the same call, the same miss
        CHECK(second.with("proto|").size() == 2); // the next source is read; the missed source gives nothing new
        CHECK(second.first("coverage|").find(std::string("|t.a|file|inaccessible|") + std::string(cause) + "|") != std::string::npos);
        CHECK(second.with("coverage|").size() == 2);
        CHECK(second.trailer.ends_with("|coverage=partial|gaps=1|not_attempted=0"));
        CHECK(second.slice_gap);
        CHECK(second.cursor.empty());
        CHECK(script->reads == 2); // asked once more, never a third time
    }
}

TEST_CASE("protocols driver: a source whose tally says not attempted is counted once however many slices a call cuts it across",
          "[protocols][action][unanswered]") {
    const auto make = [](std::string_view miss) {
        auto script = rows_script(3);
        script->state = CoverageState::not_attempted;
        script->why = reason::path_unresolved;
        script->miss = miss;
        script->miss_after = 2;
        return script;
    };
    // the unpaged run of the same plan: one source, one not-attempted count
    World whole;
    whole.plan = {scripted("t.a", Family::tls, "a", make({}))};
    const Answer unpaged = whole.run();
    CHECK(unpaged.trailer.ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    // the same source, a call that did not answer after two rows: the slice counts it, the next one does not count it again
    World w;
    auto script = make("deadline_exceeded");
    w.plan = {scripted("t.a", Family::tls, "a", script)};
    const Answer first = w.run();
    CHECK(first.first("coverage|").find("|t.a|file|not_attempted|path_unresolved|") != std::string::npos);
    CHECK(first.trailer.ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    REQUIRE_FALSE(first.cursor.empty());
    script->miss = {}; // the call answers now
    const Answer second = w.run(first.cursor);
    CHECK(second.first("coverage|").find("|t.a|file|not_attempted|path_unresolved|") != std::string::npos);
    CHECK(second.trailer.ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    CHECK(second.cursor.empty());
}

TEST_CASE("protocols driver: a binding refused by the byte budget does not carry its gap, a row written does",
          "[protocols][action]") {
    World w;
    w.plan = {scripted("t.b", Family::tls, "a", bindings_script(w, 6))};
    w.cert.status["/etc/ssl/c3.pem"] = ReadStatus::permission_denied; // the row the first slice cannot hold
    slice_of_bindings(w, 3);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(first.with("binding|").size() == 3); // c3 was resolved, refused by the budget and not written
    w.cert.status.clear();                     // the permission is fixed before the next slice
    std::string cursor = first.cursor;
    Answer last = first;
    while (!cursor.empty()) {
        last = w.run(cursor);
        cursor = last.cursor;
    }
    // the refused row's gap died with it: it was resolved again and read, so the source ends complete
    CHECK(last.first("coverage|").find("|t.b|file|complete|") != std::string::npos);
    CHECK(last.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("protocols driver: a read cut by the clock writes no row and the cursor names it", "[protocols][action]") {
    World w;
    w.plan = {scripted("t.b", Family::tls, "a", bindings_script(w, 5)), scripted("t.c", Family::tls, "b", rows_script(1, "z"))};
    w.cert.status["/etc/ssl/c2.pem"] = ReadStatus::out_of_time; // the read ran out of the slice's time
    const auto first = w.run();
    CHECK(first.with("binding|").size() == 2); // c0 and c1; the cut row is not written
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(first.first("coverage|").find("|t.b|file|continuing|-|") != std::string::npos);
    CHECK(first.trailer.contains("|coverage=partial|"));
    w.cert.status.clear(); // the next slice has time
    const auto second = w.run(first.cursor);
    const auto rows = second.with("binding|");
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].find("/etc/ssl/c2.pem") != std::string::npos); // the cursor named the cut row
    CHECK(rows[0].find("|resolved|") != std::string::npos);
    CHECK(second.first("coverage|").find("|t.b|file|complete|") != std::string::npos); // nothing was lost, nothing unresolved
    CHECK(second.cursor.empty());
    CHECK(second.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

// ---------------------------------------------------------------------------
// The cursor codec
// ---------------------------------------------------------------------------

TEST_CASE("protocols cursor: a sealed state of another query or stage is bad_cursor, a changed plan is reported, one that fits is believed",
          "[protocols][action]") {
    World w;
    w.plan = {scripted("t.a", Family::tls, "a", rows_script(2))};
    const auto req = parse_protocols_request([](std::string_view) { return std::string{}; });
    std::vector<cd::Source> sources; // what the driver locates the cursor in: the selected sources
    for (const SourceSpec* spec : select_sources(w.plan, req))
        sources.push_back(protocol_source(*spec, std::make_shared<SliceState>(Boundaries{}, false, false)));
    cd::CursorState good;
    good.query = req.query_hash;
    cd::detail::stand_in(good, sources, 0);
    const cd::CursorShape shape{.label = kProtocolsCursorLabel};
    std::size_t boundary_builds = 0, busy_reads = 0; ///< of the last answer
    const auto answer = [&](const cd::CursorState& state) {
        World v;
        v.plan = w.plan;
        v.key = w.key;
        const auto a = v.run(cd::encode_cursor(state, w.key, shape));
        boundary_builds = v.boundary_builds;
        busy_reads = v.busy_reads;
        return a;
    };
    // the control: the one selected source under this plan is believed, so the boundaries ARE built for it
    CHECK(answer(good).exit_code == 0);
    CHECK(boundary_builds == 1);

    struct Case {
        const char* what;
        cd::CursorState state;
        bool before_any_build; ///< refused before the plan, so before any boundary
    };
    std::vector<Case> bad;
    cd::CursorState other_query = good;
    other_query.query[0] ^= 1;
    bad.push_back({"another query", other_query, true});
    cd::CursorState stage = good;
    stage.stage = 1;
    bad.push_back({"a stage past the only one", stage, true});
    for (const auto& c : bad) {
        INFO(c.what);
        const auto a = answer(c.state);
        CHECK(a.exit_code == 1);
        CHECK(a.trailer.starts_with("protocols|invalid|bad_cursor|"));
        CHECK(busy_reads == (c.before_any_build ? 0u : 1u)); // the device-load check is after the cursor's own checks
        if (c.before_any_build)
            CHECK(boundary_builds == 0);
    }

    // other sources before the cursor's, and a source the plan does not hold: the plan changed, which is reported, not refused
    cd::CursorState other_plan = good;
    other_plan.done_digest[0] ^= 1;
    const auto changed = answer(other_plan);
    CHECK(changed.exit_code == 0);
    CHECK(changed.with("coverage|plan|plan|partial|plan_changed|rows=0").size() == 1);
    cd::CursorState absent = good;
    absent.key = "t.z";
    const auto gone = answer(absent);
    CHECK(gone.exit_code == 0);
    CHECK(gone.with("coverage|t.z|").size() == 1);
}

// ---------------------------------------------------------------------------
// Driver exits the slice can reach over fakes
// ---------------------------------------------------------------------------

TEST_CASE("protocols driver: the clock ends a slice with rows written, and a fresh slice the clock ended at once closes its source",
          "[protocols][action]") {
    // the driver asks the clock once before the read and the scripted source and its sink twice per row: 5 asks let two
    // rows through, and the row the clock cut is not lost (finding R1)
    World w;
    auto script = rows_script(6);
    w.plan = {scripted("t.a", Family::tls, "a", script), scripted("t.b", Family::tls, "b", rows_script(1, "b"))};
    w.out_of_time_after = 5;
    const auto first = w.run();
    CHECK(first.with("proto|").size() == 2);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(first.first("coverage|").find("|t.a|file|continuing|-|rows=2") != std::string::npos);
    CHECK(first.trailer.starts_with("protocols|ok|-|seq=1|"));
    w.out_of_time_after = static_cast<std::size_t>(-1); // then the rest completes across slices
    std::string cursor = first.cursor;
    std::vector<Answer> all{first};
    while (!cursor.empty()) {
        all.push_back(w.run(cursor));
        cursor = all.back().cursor;
    }
    CHECK(data_rows(all).size() == 7);
    CHECK(all.back().trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));

    // a clock that is out when the slice's first read starts: nothing is written and the source is closed
    // source_work_budget (no cursor may repeat), with the next source named
    World f;
    f.plan = {scripted("t.a", Family::tls, "a", rows_script(3)), scripted("t.b", Family::tls, "b", rows_script(1, "b"))};
    f.out_of_time_after = 1; // the driver's own ask before the read passes; the source's first ask does not
    const auto fresh = f.run();
    CHECK(fresh.with("proto|").empty());
    CHECK(fresh.first("coverage|").find("|t.a|file|partial|source_work_budget|") != std::string::npos);
    REQUIRE_FALSE(fresh.cursor.empty());
    f.out_of_time_after = static_cast<std::size_t>(-1);
    const auto next = f.run(fresh.cursor);
    CHECK(next.with("proto|").size() == 1);
    CHECK(next.cursor.empty());
    CHECK(next.trailer.contains("|coverage=partial|")); // the closed source was a gap

    // the same for a first read that resumes a source: the slice moves past it, never to the cursor it was given
    World r;
    r.plan = {scripted("t.a", Family::tls, "a", rows_script(6)), scripted("t.b", Family::tls, "b", rows_script(1, "b"))};
    r.small_slice(3);
    const auto begun = r.run();
    REQUIRE_FALSE(begun.cursor.empty());
    r.out_of_time_after = 1;
    const auto resumed = r.run(begun.cursor);
    CHECK(resumed.with("proto|").empty());
    CHECK(resumed.first("coverage|").find("|t.a|file|partial|source_work_budget|") != std::string::npos);
    REQUIRE_FALSE(resumed.cursor.empty());
    CHECK(resumed.cursor != begun.cursor); // no cursor is answered twice
}

TEST_CASE("protocols busy: a held family slot answers action_in_progress with no load reading, and no boundary is built",
          "[protocols][action]") {
    World w;
    auto script = rows_script(40);
    w.plan = {scripted("t.a", Family::tls, "a", script)};
    w.small_slice(5);
    const auto first = w.run();
    REQUIRE_FALSE(first.cursor.empty());
    const auto reads = script->reads;
    w.slot_held = true;
    w.boundary_builds = 0;
    w.busy_reads = 0;
    const auto held = w.run(first.cursor);
    CHECK(held.cursor == first.cursor); // the cursor it was given
    CHECK(held.trailer.starts_with("protocols|busy|action_in_progress|"));
    CHECK(held.trailer.contains("|coverage=partial|"));
    CHECK(script->reads == reads);
    CHECK(w.busy_reads == 0);      // the slot answered first: no load was read
    CHECK(w.boundary_builds == 0); // and no boundary was built
    // a busy device with the slot free answers device_busy, also before any boundary is built
    w.slot_held = false;
    w.busy = true;
    const auto device = w.run(first.cursor);
    CHECK(device.trailer.starts_with("protocols|busy|device_busy|"));
    CHECK(w.busy_reads == 1);
    CHECK(w.boundary_builds == 0);
}

TEST_CASE("protocols driver: the work deadline is the clock plus the slice's work, and a busy answer without a cursor writes none",
          "[protocols][action]") {
    World w;
    w.plan = {scripted("t.a", Family::tls, "a", rows_script(1))};
    w.clock_now = std::chrono::steady_clock::time_point{} + std::chrono::seconds(1000);
    w.work = std::chrono::seconds(17);
    (void)w.run();
    CHECK(w.deadline_seen == w.clock_now + std::chrono::seconds(17));

    World b; // busy on a first call: no cursor was given, so none is echoed, and the sequence stays 0
    b.plan = {scripted("t.a", Family::tls, "a", rows_script(1))};
    b.busy = true;
    const auto busy = b.run();
    CHECK(busy.cursor.empty());
    CHECK(busy.with("cursor|").empty());
    CHECK(busy.trailer.starts_with("protocols|busy|device_busy|seq=0|q="));
    CHECK(busy.trailer.contains("|coverage=partial|"));
    CHECK(b.boundary_builds == 0);
}

TEST_CASE("protocols driver: no key and boundaries that cannot be built are internal errors, never a read or a row",
          "[protocols][action]") {
    World nokey;
    auto script = rows_script(2);
    nokey.plan = {scripted("t.a", Family::tls, "a", script)};
    nokey.key.fill(0); // a draw that failed
    const auto a = nokey.run();
    CHECK(a.trailer.starts_with("protocols|internal_error|key_unavailable|"));
    CHECK(a.exit_code == 0);
    CHECK(a.lines.size() == 1);
    CHECK(nokey.boundary_builds == 0);
    CHECK(script->reads == 0);

    World boom;
    auto read = rows_script(2);
    boom.plan = {scripted("t.a", Family::tls, "a", read)};
    boom.throw_boundaries = true;
    const auto b = boom.run();
    CHECK(b.trailer.starts_with("protocols|internal_error|plan_failed|"));
    CHECK(b.trailer.contains("|coverage=partial|"));
    CHECK(b.with("proto|").empty());
    CHECK(read->reads == 0);
}

// ---------------------------------------------------------------------------
// The sources of the driver: one read of a protocols source as text items
// ---------------------------------------------------------------------------

namespace {

std::shared_ptr<SliceState> slice_state(Fake& fake, std::function<bool()> out_of_time = {}) {
    Boundaries b = fake.boundaries();
    if (out_of_time)
        b.out_of_time = std::move(out_of_time);
    return std::make_shared<SliceState>(std::move(b), false, false);
}

/// The digest a position carries for the first `n` rows of a script: the leg's rows as emitted, a newline after each.
std::array<unsigned char, 16> digest_of_rows(const Script& s, std::size_t n) {
    ::yuzu::shared::Sha256 h;
    for (std::size_t i = 0; i < n; ++i) {
        const std::string text = format_row(s.rows[i]);
        h.update(text.data(), text.size());
        h.update("\n", 1);
    }
    return detail::digest_of(h);
}

std::string position_of(const Script& s, std::size_t row) {
    return encode_position(static_cast<std::uint32_t>(row), digest_of_rows(s, row));
}

std::vector<std::string> texts(const cd::Chunk& c) {
    std::vector<std::string> out;
    for (const auto& item : c.items)
        out.push_back(item.row);
    return out;
}

std::vector<std::string> rows_of(const Script& s, std::size_t from, std::size_t to) {
    std::vector<std::string> out;
    for (std::size_t i = from; i < to; ++i)
        out.push_back(format_row(s.rows[i]));
    return out;
}

} // namespace

TEST_CASE("protocols position: row 0 is empty, a position round-trips, and a malformed one is refused", "[protocols][source]") {
    std::array<unsigned char, 16> d{};
    d.fill(0xAB);
    CHECK(encode_position(0, d).empty());
    const std::string text = encode_position(7, d);
    CHECK(text.size() == 20);
    const auto back = decode_position(text);
    REQUIRE(back);
    CHECK(back->row == 7);
    CHECK(back->digest == d);
    REQUIRE(decode_position(""));
    CHECK(decode_position("")->row == 0);
    CHECK_FALSE(decode_position(text.substr(0, 19)));
    CHECK_FALSE(decode_position(text + "x"));
    CHECK_FALSE(decode_position(std::string(20, '\0'))); // row 0 has no digest to compare
}

TEST_CASE("protocols source: a read returns every row as a text item at the position a re-read starts from",
          "[protocols][source]") {
    auto script = rows_script(3);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto source = protocol_source(spec, slice_state(fake));
    CHECK(source.id == "t.one");
    CHECK(source.kind == "file");
    CHECK(source.unit == "rows");
    const auto c = source.read("", 100, 1u << 20);
    CHECK(c.ok);
    CHECK(c.finished);
    CHECK_FALSE(c.interrupted);
    CHECK(texts(c) == rows_of(*script, 0, 3));
    for (std::size_t i = 0; i < c.items.size(); ++i) {
        CHECK(c.items[i].position_before == position_of(*script, i));
        CHECK_FALSE(c.items[i].gap);
    }
    CHECK(c.tally.state() == CoverageState::complete);
    CHECK(script->reads == 1);
}

TEST_CASE("protocols source: a resumed read skips the prefix its digest names and a changed prefix is source_changed",
          "[protocols][source]") {
    auto script = rows_script(3);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    // each read is the first of its slice: a slice collects the source it reads once
    const auto read_in_new_slice = [&](const std::string& position) {
        return protocol_source(spec, slice_state(fake)).read(position, 100, 1u << 20);
    };
    const std::string from = position_of(*script, 2);
    auto c = read_in_new_slice(from);
    CHECK(texts(c) == rows_of(*script, 2, 3));
    CHECK(c.items.front().position_before == from);
    CHECK(c.finished);

    script->rows[0] = setting_row("changed"); // the prefix differs
    c = read_in_new_slice(from);
    CHECK(c.items.empty());
    CHECK(c.finished);
    CHECK(c.tally.state() == CoverageState::partial);
    CHECK(c.tally.reasons() == "source_changed");

    script->rows = {setting_row("k0")}; // the source ends before the row the position names
    c = read_in_new_slice(from);
    CHECK(c.items.empty());
    CHECK(c.tally.reasons() == "source_changed");

    script->state = CoverageState::inaccessible; // ... or for a reason of its own, which stays
    script->why = Reason{"permission_denied"};
    c = read_in_new_slice(from);
    CHECK(c.tally.state() == CoverageState::inaccessible);
    CHECK(c.tally.reasons() == "permission_denied");

    CHECK(read_in_new_slice("not a position").tally.reasons() == "source_changed");
}

TEST_CASE("protocols source: a slice collects its source once and its later reads are served from the collection",
          "[protocols][source]") {
    auto script = rows_script(5);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto source = protocol_source(spec, slice_state(fake));
    const std::size_t line = format_row(script->rows[0]).size() + 1;
    const auto first = source.read("", 100, 2 * line);
    REQUIRE(first.items.size() == 2);
    const auto collected = rows_of(*script, 2, 5);
    script->rows[4] = setting_row("changed after the collection"); // the rows are as old as the read that made them
    const auto rest = source.read(first.end_position, 100, 100 * line);
    CHECK(script->reads == 1);
    CHECK(texts(rest) == collected);
    CHECK(rest.finished);
}

TEST_CASE("protocols source: a read cut by its byte room ends at the row that did not fit and the next read starts there",
          "[protocols][source]") {
    auto script = rows_script(5);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto source = protocol_source(spec, slice_state(fake));
    const std::size_t line = format_row(script->rows[0]).size() + 1;
    const auto first = source.read("", 100, 2 * line);
    CHECK(texts(first) == rows_of(*script, 0, 2));
    CHECK_FALSE(first.finished);
    CHECK_FALSE(first.interrupted);
    CHECK(first.end_position == position_of(*script, 2));
    CHECK(first.tally.entries().empty()); // the read that finishes the source answers for the whole of it
    const auto rest = source.read(first.end_position, 100, 100 * line);
    CHECK(texts(rest) == rows_of(*script, 2, 5));
    CHECK(rest.finished);
    // a room smaller than one row still returns one, so a read always moves
    CHECK(source.read("", 100, 1).items.size() == 1);
}

TEST_CASE("protocols source: the rows a read collected are returned when the clock ran out, and the first read always moves",
          "[protocols][source]") {
    auto script = rows_script(5);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    {   // the clock runs out after one row (the source asks it before a row and the sink asks it again)
        std::size_t asks = 0;
        const auto source = protocol_source(spec, slice_state(fake, [&] { return ++asks > 3; }));
        const auto c = source.read("", 100, 1u << 20);
        CHECK(texts(c) == rows_of(*script, 0, 1)); // finding R1: the row it collected is not thrown away
        CHECK(c.interrupted);
        CHECK_FALSE(c.finished);
        CHECK(c.end_position == position_of(*script, 1));
    }
    {   // the slice's first read, cut before any row past the prefix: its source ends and the cursor moves on
        const auto source = protocol_source(spec, slice_state(fake, [] { return true; }));
        const auto c = source.read(position_of(*script, 2), 100, 1u << 20);
        CHECK(c.items.empty());
        CHECK(c.finished);
        CHECK_FALSE(c.interrupted);
        CHECK(c.tally.state() == CoverageState::partial);
        CHECK(c.tally.reasons() == "source_work_budget");
        // a later read of the slice, cut the same way, stays where it was and is read first by the next slice
        const auto again = source.read(position_of(*script, 2), 100, 1u << 20);
        CHECK(again.items.empty());
        CHECK(again.interrupted);
        CHECK_FALSE(again.finished);
        CHECK(again.end_position == position_of(*script, 2));
    }
    {   // a source that has a gap of its own keeps it instead of source_work_budget
        auto own = scripted("t.own", Family::tls, "beta", rows_script(2));
        own.collect = [](const Boundaries&, const RowSink&) {
            SourceEnd e;
            e.tally.add(CoverageState::inaccessible, Reason{"permission_denied"});
            e.interrupted = true;
            return e;
        };
        const auto source = protocol_source(own, slice_state(fake));
        const auto c = source.read("", 100, 1u << 20);
        CHECK(c.finished);
        CHECK(c.tally.state() == CoverageState::inaccessible);
        CHECK(c.tally.reasons() == "permission_denied");
    }
}

TEST_CASE("protocols source: a source that throws is source_failed with the rows it gave kept", "[protocols][source]") {
    auto script = rows_script(4);
    script->throw_at = 2;
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto source = protocol_source(spec, slice_state(fake));
    const auto c = source.read("", 100, 1u << 20);
    CHECK(texts(c) == rows_of(*script, 0, 2));
    CHECK(c.finished);
    CHECK(c.tally.state() == CoverageState::partial);
    CHECK(c.tally.reasons() == "source_failed");
}

TEST_CASE("protocols source: a binding it could not resolve carries its own gap and a resolved one does not",
          "[protocols][source]") {
    const std::string unreadable = "0102030000000000000000000000000000000000";
    const std::string present = "0102030000000000000000000000000000000001";
    Fake fake;
    fake.stores["MY/" + unreadable] = failed_find(5, 0); // the open was refused: the store could not be read
    fake.stores["MY/" + present] = found(std::string(kLeafId));
    auto spec = scripted("t.bind", Family::tls, "alpha", rows_script(0));
    spec.collect = [&](const Boundaries&, const RowSink& sink) {
        SourceEnd e;
        for (const auto& hex : {unreadable, present})
            if (sink(sha1_binding_of(hex)))
                ++e.rows;
        return e;
    };
    const auto source = protocol_source(spec, slice_state(fake));
    const auto c = source.read("", 100, 1u << 20);
    REQUIRE(c.items.size() == 2);
    REQUIRE(c.items[0].gap);
    CHECK(c.items[0].gap->state == CoverageState::partial);
    CHECK(c.items[0].gap->reason.view() == "binding_unresolved");
    CHECK(c.items[0].row.contains("unreadable"));
    CHECK_FALSE(c.items[1].gap);
    CHECK(c.items[1].row.contains(kLeafId));
    CHECK(c.tally.state() == CoverageState::complete); // the gap is the item's: counted only when its row is written
}

TEST_CASE("protocols source: the source's own tally is handed over with its counts", "[protocols][source]") {
    auto spec = scripted("t.count", Family::tls, "alpha", rows_script(0));
    spec.collect = [](const Boundaries&, const RowSink&) {
        SourceEnd e;
        e.tally.add(CoverageState::partial, Reason{"value_over_bound"});
        e.tally.add(CoverageState::partial, Reason{"value_over_bound"});
        e.tally.add(CoverageState::complete, Reason{"absent"});
        return e;
    };
    Fake fake;
    const auto c = protocol_source(spec, slice_state(fake)).read("", 100, 1u << 20);
    CHECK(c.tally.state() == CoverageState::partial);
    CHECK(c.tally.reasons() == "value_over_bound*2,absent");
}

// ---------------------------------------------------------------------------
// The collection: a source is collected once and its reads are served from it
// ---------------------------------------------------------------------------

TEST_CASE("protocols collection: a read is served from the collection only at the digest its cursor sealed, and row 0 collects anew",
          "[protocols][collection]") {
    auto script = rows_script(6);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto slice = slice_state(fake);
    const auto source = protocol_source(spec, slice);
    const std::size_t line = format_row(script->rows[0]).size() + 1;

    const auto first = source.read("", 100, 2 * line);
    REQUIRE(first.items.size() == 2);
    CHECK(script->reads == 1);
    const auto rest = source.read(first.end_position, 100, 100 * line); // the rows the first read left
    CHECK(script->reads == 1);
    CHECK(texts(rest) == rows_of(*script, 2, 6));

    auto forged = *decode_position(first.end_position);
    forged.digest[0] = static_cast<unsigned char>(forged.digest[0] ^ 0xFF); // a digest that is not the collection's own
    const auto refused = source.read(encode_position(forged.row, forged.digest), 100, 100 * line);
    CHECK(script->reads == 2); // collected again, and the rows before the cursor are not the ones it names
    CHECK(refused.items.empty());
    CHECK(refused.tally.reasons() == "source_changed");

    const auto again = source.read(first.end_position, 100, 100 * line); // the refused read left no collection to serve it
    CHECK(script->reads == 3);
    CHECK(texts(again) == rows_of(*script, 2, 6));

    CHECK(texts(source.read("", 100, 100 * line)) == rows_of(*script, 0, 6)); // row 0 is never served from a collection
    CHECK(script->reads == 4);
}

TEST_CASE("protocols collection: it holds a binding unresolved and a delivery resolves it once for the slice",
          "[protocols][collection]") {
    Fake fake;
    fake.stores["MY/" + kThumb] = found(std::string(kLeafId));
    std::size_t collections = 0;
    auto spec = scripted("t.bind", Family::tls, "alpha", rows_script(0));
    spec.collect = [&](const Boundaries&, const RowSink& sink) {
        ++collections;
        SourceEnd e;
        for (const Row& row : {Row{sha1_binding_of(kThumb)}, setting_row("middle"), Row{sha1_binding_of(kThumb)}})
            if (sink(row))
                ++e.rows;
        return e;
    };
    const auto slice = slice_state(fake);
    const auto source = protocol_source(spec, slice);

    std::string position;
    std::vector<std::string> delivered;
    for (int i = 0; i < 3; ++i) { // one row a read: the room is one byte
        const auto c = source.read(position, 100, 1);
        REQUIRE(c.items.size() == 1);
        delivered.push_back(c.items.front().row);
        position = c.end_position;
    }
    CHECK(collections == 1);
    REQUIRE(slice->own.entries.size() == 3);
    const auto& held = std::get<Binding>(slice->own.entries[0].row);
    CHECK(held.cert_id == "-"); // the collection keeps what the leg emitted
    CHECK(held.resolve == Resolve::not_attempted);
    CHECK(delivered[0].contains(kLeafId));
    CHECK(delivered[2].contains(kLeafId));
    const auto finds = std::ranges::count_if(fake.calls, [](const std::string& c) { return c.starts_with("find "); });
    CHECK(finds == 1); // the same reference twice in one slice is one boundary call
}

TEST_CASE("protocols collection: a source over the byte bound is collected in windows that each check the prefix, and delivered whole",
          "[protocols][collection]") {
    auto script = rows_script(7);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto slice = slice_state(fake);
    slice->collection_limit = 3 * collection_charge(script->rows[0]);
    const auto source = protocol_source(spec, slice);

    const auto first = source.read("", 100, 1u << 20);
    CHECK(texts(first) == rows_of(*script, 0, 3));
    CHECK_FALSE(first.finished);
    CHECK(first.end_position == position_of(*script, 3));
    CHECK(first.tally.entries().empty()); // the read that ends the source answers for the whole of it
    CHECK(slice->own.ended == ProtoCollection::Ended::bytes);
    const auto second = source.read(first.end_position, 100, 1u << 20);
    CHECK(script->reads == 2); // the window after the first is one run of the source
    CHECK(texts(second) == rows_of(*script, 3, 6));
    const auto third = source.read(second.end_position, 100, 1u << 20);
    CHECK(script->reads == 3);
    CHECK(texts(third) == rows_of(*script, 6, 7));
    CHECK(third.finished);
    CHECK(third.tally.state() == CoverageState::complete);

    script->rows[1] = setting_row("changed"); // a source that changed between two windows is found by the next one
    const auto stale = source.read(first.end_position, 100, 1u << 20); // outside the window the slice holds
    CHECK(script->reads == 4);
    CHECK(stale.items.empty());
    CHECK(stale.tally.reasons() == "source_changed");
}

TEST_CASE("protocols collection: a call that did not answer ended the collection, so its position is collected again",
          "[protocols][collection]") {
    auto script = rows_script(5);
    script->miss = "deadline_exceeded";
    script->miss_after = 2;
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto source = protocol_source(spec, slice_state(fake));

    const auto cut = source.read("", 100, 1u << 20);
    CHECK(texts(cut) == rows_of(*script, 0, 2));
    CHECK(cut.unanswered == "deadline_exceeded");
    CHECK_FALSE(cut.finished);
    CHECK(cut.end_position == position_of(*script, 2));

    script->miss = {}; // the call answers now
    const auto rest = source.read(cut.end_position, 100, 1u << 20);
    CHECK(script->reads == 2);
    CHECK(texts(rest) == rows_of(*script, 2, 5));
    CHECK(rest.unanswered.empty());
    CHECK(rest.finished);
}

TEST_CASE("protocols collection: a slice that holds none collects once for itself, and each slice of a paged run collects again",
          "[protocols][collection]") {
    World w;
    auto script = rows_script(9);
    w.plan = {scripted("t.one", Family::tls, "alpha", script)};
    w.small_slice(4);
    const auto slices = w.run_all();
    REQUIRE(slices.size() > 2);
    CHECK(script->reads == slices.size()); // no slot keeps the collection between two slices
    CHECK(data_rows(slices) == rows_of(*script, 0, 9));
    for (const auto& a : slices)
        CHECK(a.exit_code == 0);
}

TEST_CASE("protocols collection: a holder keeps the collection for the next slice, and a dropped one is collected again",
          "[protocols][collection]") {
    auto script = rows_script(6);
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    CollectionHolder held{std::chrono::minutes{5}};
    HeldCollection slot(held);
    const auto in_a_new_slice = [&] {
        const auto slice = slice_state(fake);
        slice->held = &slot;
        return protocol_source(spec, slice);
    };
    const std::size_t line = format_row(script->rows[0]).size() + 1;

    const auto first = in_a_new_slice().read("", 100, 2 * line);
    REQUIRE(first.items.size() == 2);
    CHECK(held.holds());
    const auto next = in_a_new_slice().read(first.end_position, 100, 2 * line); // another slice, the collection of the first
    CHECK(script->reads == 1);
    CHECK(texts(next) == rows_of(*script, 2, 4));

    held.drop(); // what the plugin's guard does when an answer carries no cursor
    CHECK_FALSE(held.holds());
    const auto after = in_a_new_slice().read(next.end_position, 100, 100 * line);
    CHECK(script->reads == 2); // collected again, the rows before the cursor digested
    CHECK(texts(after) == rows_of(*script, 4, 6));
    CHECK(after.finished);
}

TEST_CASE("protocols resolver: the slice clock is asked between the decoded objects of a file", "[protocols][action]") {
    Fake f;
    f.files["/etc/ssl/three.pem"] = pem("CERTIFICATE", kLeaf) + pem("CERTIFICATE", kLeaf) + pem("CERTIFICATE", kLeaf);
    int asks = 0, stop_at = 0;
    auto bd = f.boundaries();
    bd.out_of_time = [&] { return ++asks == stop_at; };
    {
        ResolveMemo memo(false, false);
        auto b = path_binding("/etc/ssl/three.pem");
        CHECK_FALSE(resolve_binding(b, bd, memo).out_of_time);
    }
    const int whole = asks;
    int framing = 0; // the asks of the parse alone
    {
        auto budget = yuzu::shared::cert::production_budget([&] { return ++framing == 0; });
        (void)yuzu::certificates_discover::parse_cert_file("three.pem", f.files["/etc/ssl/three.pem"], budget);
    }
    CHECK(whole == 1 + framing + 3); // on entry, the parse, then once per object

    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/three.pem");
    const auto resolve_before = b.resolve;
    asks = 0;
    stop_at = whole; // the ask before the third decode
    CHECK(resolve_binding(b, bd, memo).out_of_time);
    CHECK(b.resolve == resolve_before);
    CHECK(b.cert_id == "-");
    // nothing was kept: the next call with a live clock reads the file again and resolves it whole
    stop_at = 0;
    const auto reads = f.calls.size();
    CHECK_FALSE(resolve_binding(b, bd, memo).out_of_time);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(f.calls.size() == reads + 1);
}

TEST_CASE("protocols resolver: the slice clock is asked between decodes of a file over the object cap",
          "[protocols][action]") {
    Fake f;
    const std::string block = pem("CERTIFICATE", std::string("\x30\x00", 2));
    std::string many;
    for (std::size_t i = 0; i <= yuzu::shared::cert::kMaxCertsPerSource; ++i)
        many += block;
    f.files["/etc/ssl/many.pem"] = many;
    int framing = 0; // the asks of the parse alone, which ends at the cap
    {
        auto budget = yuzu::shared::cert::production_budget([&] { return ++framing == 0; });
        (void)yuzu::certificates_discover::parse_cert_file("many.pem", many, budget);
        REQUIRE(budget.stopped() == yuzu::shared::cert::BudgetStop::objects);
    }
    const int stop_at = 1 + framing + 2; // on entry, the parse, then the ask before the second decode
    int asks = 0;
    auto bd = f.boundaries();
    bd.out_of_time = [&] { return ++asks == stop_at; };
    ResolveMemo memo(false, false);
    auto b = path_binding("/etc/ssl/many.pem");
    const auto resolve_before = b.resolve;
    CHECK(resolve_binding(b, bd, memo).out_of_time);
    CHECK(asks == stop_at);
    CHECK(b.resolve == resolve_before);
    CHECK(b.cert_id == "-");
    // nothing was kept: the next call reads the file again
    CHECK_FALSE(resolve_binding(b, bd, memo).out_of_time);
    CHECK(f.calls.size() == 2);
}

TEST_CASE("protocols source: the digest of a mixed row set is pinned and a setting is delivered as the leg emitted it",
          "[protocols][source]") {
    auto script = std::make_shared<Script>();
    script->rows = {setting_row("k0"), Row{sha1_binding_of(kThumb)}, setting_row("k1")};
    const auto spec = scripted("t.one", Family::tls, "alpha", script);
    Fake fake;
    const auto c = protocol_source(spec, slice_state(fake)).read("", 100, 1u << 20);
    REQUIRE(c.items.size() == 3);
    CHECK(c.items[0].row == format_row(script->rows[0]));
    CHECK(c.items[1].row != format_row(script->rows[1])); // the binding was resolved, on a copy
    CHECK(c.items[2].row == format_row(script->rows[2]));
    // the digest is of the rows as the leg emitted them: a cursor sealed over it stays valid between builds
    std::string hex;
    for (const auto byte : digest_of_rows(*script, 3))
        hex += std::string{"0123456789abcdef"[byte >> 4], "0123456789abcdef"[byte & 0xF]};
    CHECK(hex == "6606adceb0b0140e78f50cbab4ae9a95");
}
