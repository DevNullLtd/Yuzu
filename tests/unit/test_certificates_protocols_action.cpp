/**
 * test_certificates_protocols_action.cpp -- the certificates `protocols` action below the plugin: the resolver
 * that turns a binding's certificate reference into discover's identity, and the paged driver. Every boundary is
 * a fake: no file, no registry, no process, no clock, no sleep. Portable.
 *
 * Fixture provenance: the certificates are the committed discover corpus (cert_corpus_fixtures.hpp); a PEM, a
 * TRUSTED CERTIFICATE and a key block are built from them in the test. Nothing is a capture.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - resolver: framing by anything but discover's parse_cert_file (a TRUSTED CERTIFICATE hashed whole), a use
 *    rule applied before the memo instead of after it, a missing guard on the scratch buffer, a path judged
 *    after the read, or a status mapped to the wrong token or gap fails the resolver cases.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_action.hpp"

#include "cert_corpus_fixtures.hpp"

#include <base64.hpp>

#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {

namespace corpus = yuzu::test::certcorpus;
namespace win = yuzu::agent::win;
namespace sc = yuzu::shared::cert;
using Bounded = yuzu::agent::BoundedStatus;

std::string raw_of(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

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
constexpr std::string_view kKeyText = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ=="; // what a key block holds: never in a row

/// Fake boundaries for the resolver: what each call is given, what it answers, how many times it was made.
struct Fake {
    std::map<std::string, std::string> files;    ///< path -> bytes
    std::map<std::string, ReadStatus> status;    ///< path -> a refusal
    std::map<std::string, win::CertStoreFind> stores; ///< "<store>/<sha1 hex>" -> the answer
    std::vector<std::string> calls;
    bool out_of_time = false;
    bool throw_after_fill = false;
    const char* buffer_seen = nullptr; ///< where the scratch buffer's bytes were when the read had filled it
    std::size_t buffer_len = 0;
    std::string at_read; ///< what the scratch buffer held the moment the read had filled it

    [[nodiscard]] Boundaries boundaries() {
        Boundaries b;
        b.read_cert_file = [this](const std::string& path, std::string& out) {
            calls.push_back("read " + path);
            if (const auto s = status.find(path); s != status.end())
                return s->second;
            const auto it = files.find(path);
            if (it == files.end())
                return ReadStatus::absent;
            out = it->second;
            buffer_seen = out.data();
            buffer_len = out.size();
            at_read = out;
            if (throw_after_fill)
                throw std::runtime_error("a boundary threw");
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
            win::CertStoreFind none;
            none.status = Bounded::Completed;
            return none;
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

win::CertStoreFind found(const std::string& id) {
    win::CertStoreFind f;
    f.status = Bounded::Completed;
    f.found = true;
    f.id = id;
    return f;
}

} // namespace

TEST_CASE("protocols resolver: a path to one PEM certificate resolves to discover's identity of its DER",
          "[protocols][action]") {
    Fake f;
    f.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    std::string scratch;
    auto b = path_binding("/etc/ssl/site.pem");
    const auto r = resolve_binding(b, bd, memo, scratch);
    CHECK_FALSE(r.out_of_time);
    CHECK_FALSE(r.gap);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(b.cert_id == id_of(kLeaf)); // the SHA-256 of the DER: the `id` of discover's cert row for this certificate
    CHECK(b.cert_id.size() == 64);
    CHECK(f.calls == std::vector<std::string>{"read /etc/ssl/site.pem"});

    // a whole DER file resolves too
    Fake d;
    d.files["/etc/ssl/ca.der"] = kCa;
    auto bd2 = d.boundaries();
    auto c = path_binding("/etc/ssl/ca.der");
    (void)resolve_binding(c, bd2, memo, scratch);
    CHECK(c.resolve == Resolve::resolved);
    CHECK(c.cert_id == id_of(kCa));

    // a file with no certificate block is not a certificate, and nothing of it is in the row
    Fake n;
    n.files["/etc/ssl/notes.txt"] = "this is some SECRETWORDS and not a certificate\n";
    auto bd3 = n.boundaries();
    auto t = path_binding("/etc/ssl/notes.txt");
    (void)resolve_binding(t, bd3, memo, scratch);
    CHECK(t.resolve == Resolve::not_a_certificate);
    CHECK(t.cert_id == "-");
    CHECK(format_row(t).find("SECRETWORDS") == std::string::npos);
}

TEST_CASE("protocols resolver: a file holding a private key and a certificate resolves, and no row nor buffer keeps the key",
          "[protocols][action]") {
    const std::string key_block = "-----BEGIN PRIVATE KEY-----\n" + std::string(kKeyText) + "\n-----END PRIVATE KEY-----\n";
    Fake f;
    f.files["/etc/ssl/both.pem"] = key_block + pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    std::string scratch;
    auto b = path_binding("/etc/ssl/both.pem");
    (void)resolve_binding(b, bd, memo, scratch);
    CHECK(b.resolve == Resolve::resolved);
    CHECK(b.cert_id == id_of(kLeaf));
    const std::string row = format_row(b);
    CHECK(row.find(kKeyText) == std::string::npos);
    CHECK(row.find("PRIVATE") == std::string::npos);

    // The buffer is zero after return. The control: when the read filled it, it did hold the key text, so the
    // zero check below is not a check of an empty buffer.
    REQUIRE(f.buffer_seen != nullptr);
    REQUIRE(f.buffer_len == f.files["/etc/ssl/both.pem"].size());
    CHECK(f.buffer_seen == scratch.data()); // the caller's own buffer, filled in place
    CHECK(f.at_read.find(kKeyText) != std::string::npos); // the control: when the read had filled it, it held the key
    for (std::size_t i = 0; i < f.buffer_len; ++i)
        CHECK(f.buffer_seen[i] == '\0'); // and after return every byte of it is zero

    // and after a boundary that throws once it has filled the buffer
    Fake t;
    t.files["/etc/ssl/both.pem"] = key_block + pem("CERTIFICATE", kLeaf);
    t.throw_after_fill = true;
    auto bd2 = t.boundaries();
    ResolveMemo memo2(false, false);
    std::string scratch2;
    auto c = path_binding("/etc/ssl/both.pem");
    CHECK_THROWS_AS(resolve_binding(c, bd2, memo2, scratch2), std::runtime_error);
    REQUIRE(t.buffer_seen != nullptr);
    for (std::size_t i = 0; i < t.buffer_len; ++i)
        CHECK(t.buffer_seen[i] == '\0');
}

TEST_CASE("protocols resolver: one two-certificate file answers by use, in either directive order, with one read",
          "[protocols][action]") {
    const std::string bundle = pem("CERTIFICATE", kLeaf) + pem("CERTIFICATE", kCa);
    for (const bool presented_first : {true, false}) {
        Fake f;
        f.files["/etc/ssl/bundle.pem"] = bundle;
        auto bd = f.boundaries();
        ResolveMemo memo(false, false);
        std::string scratch;
        auto presented = path_binding("/etc/ssl/bundle.pem", Use::presented);
        auto anchor = path_binding("/etc/ssl/bundle.pem", Use::trust_anchor);
        if (presented_first) {
            (void)resolve_binding(presented, bd, memo, scratch);
            (void)resolve_binding(anchor, bd, memo, scratch);
        } else {
            (void)resolve_binding(anchor, bd, memo, scratch);
            (void)resolve_binding(presented, bd, memo, scratch);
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
    std::string scratch;
    auto a = path_binding("/etc/ssl/one.pem", Use::trust_anchor);
    auto p = path_binding("/etc/ssl/one.pem", Use::presented);
    (void)resolve_binding(a, bd, memo, scratch);
    (void)resolve_binding(p, bd, memo, scratch);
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
    std::string scratch;
    auto b = path_binding("/etc/ssl/trusted.pem", Use::trust_anchor);
    (void)resolve_binding(b, bd, memo, scratch);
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
    std::string scratch;
    for (const auto use : {Use::presented, Use::trust_anchor}) {
        auto b = path_binding("/etc/ssl/half.pem", use);
        (void)resolve_binding(b, bd, memo, scratch);
        CHECK(b.resolve == Resolve::not_a_certificate);
        CHECK(b.cert_id == "-");
    }
    CHECK(f.calls.size() == 1);
}

TEST_CASE("protocols resolver: a refused path makes no boundary call", "[protocols][action]") {
    struct Case {
        const char* path;
        bool windows;
    };
    for (const auto& c : {Case{"/etc/ssl/../shadow", false}, Case{"/etc/ssl/private/site.pem", false},
                          Case{"/etc/ssl/site.key", false}, Case{"C:\\certs\\site.pem:stream", true}}) {
        Fake f;
        f.files[c.path] = pem("CERTIFICATE", kLeaf);
        auto bd = f.boundaries();
        ResolveMemo memo(false, c.windows);
        std::string scratch;
        auto b = path_binding(c.path);
        (void)resolve_binding(b, bd, memo, scratch);
        INFO(c.path);
        CHECK(b.resolve == Resolve::refused_path);
        CHECK(f.calls.empty());
    }
    // control: the plain path makes exactly one call
    Fake f;
    f.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    std::string scratch;
    auto b = path_binding("/etc/ssl/site.pem");
    (void)resolve_binding(b, bd, memo, scratch);
    CHECK(f.calls.size() == 1);

    // macOS: a path under /etc is read at its /private form
    Fake m;
    m.files["/private/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    auto bd2 = m.boundaries();
    ResolveMemo mac_memo(true, false);
    auto mb = path_binding("/etc/ssl/site.pem");
    (void)resolve_binding(mb, bd2, mac_memo, scratch);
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
        std::string scratch;
        auto b = path_binding("/etc/ssl/site.pem");
        const auto r = resolve_binding(b, bd, memo, scratch);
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
    std::string scratch;
    auto b = path_binding("/etc/ssl/site.pem");
    auto r = resolve_binding(b, bd, memo, scratch);
    CHECK(r.out_of_time);
    CHECK(b.resolve == Resolve::not_attempted);
    // ... and the same when the clock has run out before the call: no call is made, nothing is stored
    Fake late;
    late.files["/etc/ssl/site.pem"] = pem("CERTIFICATE", kLeaf);
    late.out_of_time = true;
    auto bd2 = late.boundaries();
    auto lb = path_binding("/etc/ssl/site.pem");
    CHECK(resolve_binding(lb, bd2, memo, scratch).out_of_time);
    CHECK(late.calls.empty());
    late.out_of_time = false; // control: with time left the same binding resolves, so the cut answer was not kept
    CHECK_FALSE(resolve_binding(lb, bd2, memo, scratch).out_of_time);
    CHECK(lb.resolve == Resolve::resolved);

    // a file one byte past the object bound, through the real file read the shells bind, is over the bound;
    // the bound itself is allowed
    const auto read_with = [](std::size_t bytes) {
        const std::string content(bytes, 'x');
        const ReaderFn reader = [&content](const std::string&, const std::vector<std::string>&, std::uint64_t offset,
                                           std::size_t max) {
            ReaderCall c;
            c.call = Bounded::Completed;
            c.chunk.status = yuzu::shared::fs_read::ReadStatus::ok;
            c.chunk.stamp.size = content.size();
            c.chunk.bytes = content.substr((std::min)(static_cast<std::size_t>(offset), content.size()), max);
            c.chunk.eof = c.chunk.bytes.size() < max;
            return c;
        };
        return read_config_file("/etc/ssl/big.pem", std::vector<std::string>{}, std::chrono::steady_clock::time_point::max(),
                                reader, [] { return std::chrono::steady_clock::time_point{}; }, kMaxObjectBytes);
    };
    CHECK(read_with(kMaxObjectBytes).status == ReadStatus::ok);
    CHECK(read_with(kMaxObjectBytes + 1).status == ReadStatus::over_bound);
    CHECK(map_read_status(ReadStatus::over_bound).token == Resolve::over_object_bound);
}

TEST_CASE("protocols resolver: a sha1 reference is one find in the named store, MY when it names none", "[protocols][action]") {
    const std::string id(64, 'a');
    Fake f;
    f.stores["MY/" + kThumb] = found(id);
    f.stores["WebHosting/" + kThumb] = found(std::string(64, 'b'));
    auto bd = f.boundaries();
    ResolveMemo memo(false, true);
    std::string scratch;

    auto my = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(my, bd, memo, scratch).gap);
    CHECK(my.resolve == Resolve::resolved);
    CHECK(my.cert_id == id);
    auto other = sha1_binding_of(kThumb, "WebHosting");
    (void)resolve_binding(other, bd, memo, scratch);
    CHECK(other.cert_id == std::string(64, 'b'));
    CHECK(f.calls == std::vector<std::string>{"find MY " + kThumb, "find WebHosting " + kThumb});

    // not found in an existing store, and a store that is not there (win_error 2): both not_found, no gap
    Fake n;
    win::CertStoreFind absent;
    absent.status = Bounded::Completed;
    absent.win_error = 2;
    n.stores["Gone/" + kThumb] = absent;
    auto bd2 = n.boundaries();
    ResolveMemo memo2(false, true);
    auto missing = sha1_binding_of(kThumb);
    auto no_store = sha1_binding_of(kThumb, "Gone");
    CHECK_FALSE(resolve_binding(missing, bd2, memo2, scratch).gap);
    CHECK_FALSE(resolve_binding(no_store, bd2, memo2, scratch).gap);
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
    CHECK_FALSE(resolve_binding(o, bd3, memo3, scratch).gap);
    CHECK(o.resolve == Resolve::over_object_bound);

    // an access error and a call that did not answer could not find out: unreadable and a gap
    win::CertStoreFind denied;
    denied.status = Bounded::Completed;
    denied.win_error = 5;
    win::CertStoreFind busy, timed_out, abandoned;
    busy.status = Bounded::Busy;
    timed_out.status = Bounded::TimedOut;
    abandoned.status = Bounded::Abandoned;
    for (const auto& answer : {denied, busy, timed_out, abandoned}) {
        Fake e;
        e.stores["MY/" + kThumb] = answer;
        auto bd4 = e.boundaries();
        ResolveMemo memo4(false, true);
        auto b = sha1_binding_of(kThumb);
        INFO(static_cast<int>(answer.status) << "/" << answer.win_error);
        CHECK(resolve_binding(b, bd4, memo4, scratch).gap);
        CHECK(b.resolve == Resolve::unreadable);
    }

    // an unbound find (off Windows) is not_attempted, with no gap
    Fake u;
    auto bd5 = u.boundaries();
    bd5.find_cert = nullptr;
    ResolveMemo memo5(false, false);
    auto none = sha1_binding_of(kThumb);
    CHECK_FALSE(resolve_binding(none, bd5, memo5, scratch).gap);
    CHECK(none.resolve == Resolve::not_attempted);
}

TEST_CASE("protocols resolver: a reference make_binding cut stays unsupported and calls nothing", "[protocols][action]") {
    Fake f;
    auto bd = f.boundaries();
    ResolveMemo memo(false, false);
    std::string scratch;
    auto cut = make_binding(kCtx, Role::server, 1, "http", "-", RefKind::path, "pkcs11:token=x;pin-value=S3CRET");
    REQUIRE(cut.resolve == Resolve::unsupported_ref);
    const auto r = resolve_binding(cut, bd, memo, scratch);
    CHECK_FALSE(r.gap);
    CHECK(cut.resolve == Resolve::unsupported_ref);
    CHECK(f.calls.empty());
    // and a binding with no reference at all
    auto none = make_binding(kCtx, Role::server, 1, "http", "-", RefKind::none, "-");
    (void)resolve_binding(none, bd, memo, scratch);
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
    std::string scratch;
    auto first = path_binding("/etc/ssl/denied.pem");
    auto second = path_binding("/etc/ssl/denied.pem", Use::trust_anchor);
    CHECK(resolve_binding(first, bd, memo, scratch).gap);
    CHECK(resolve_binding(second, bd, memo, scratch).gap); // the gap is as true the second time
    CHECK(f.calls.size() == 1);

    // the 257th distinct reference still resolves, and is read again each time (nothing is kept past the cap)
    Fake many;
    auto bd2 = many.boundaries();
    ResolveMemo memo2(false, false);
    for (std::size_t i = 0; i < kMaxResolveMemo + 1; ++i) {
        const std::string path = "/etc/ssl/c" + std::to_string(i) + ".pem";
        many.files[path] = pem("CERTIFICATE", kLeaf);
        auto b = path_binding(path);
        (void)resolve_binding(b, bd2, memo2, scratch);
        CHECK(b.resolve == Resolve::resolved);
    }
    const auto before = many.calls.size();
    auto last = path_binding("/etc/ssl/c" + std::to_string(kMaxResolveMemo) + ".pem");
    (void)resolve_binding(last, bd2, memo2, scratch);
    auto earliest = path_binding("/etc/ssl/c0.pem");
    (void)resolve_binding(earliest, bd2, memo2, scratch);
    CHECK(many.calls.size() == before + 1); // the 257th was not kept (read again); the first still is
    CHECK(last.resolve == Resolve::resolved);
}

TEST_CASE("protocols resolver: an unresolved binding makes its source partial, binding_unresolved, once", "[protocols][action]") {
    SourceEnd complete;
    note_binding_unresolved(complete);
    CHECK(complete.state == CoverageState::partial);
    CHECK(complete.reason == reason::binding_unresolved);
    SourceEnd own; // the first reason stays
    own.state = CoverageState::inaccessible;
    own.reason = reason::permission_denied;
    note_binding_unresolved(own);
    CHECK(own.state == CoverageState::inaccessible);
    CHECK(own.reason == reason::permission_denied);
    for (const auto token : kResolveTokens)
        CHECK(!token.empty());
    CHECK(kResolveTokens.size() == 10);
}
