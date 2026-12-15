/**
 * test_cert_x509_decode.cpp -- decode_x509 of agents/shared/cert_x509.hpp over the certificate corpus
 * (tests/unit/cert_corpus_fixtures.hpp, which records how each vector was generated). Every expected value
 * below was read off the fixture with the OpenSSL command line or an independent hash and pinned; the SHA-1,
 * MD5, SPKI SHA-256 and name hashes of rsa_leaf were each checked against `openssl x509` / `openssl dgst`.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - contract items: dropping any capture-contract field, reading it from the wrong TLV, or mislabelling its
 *    type fails the per-item assertions of rsa_leaf, the key families and the unique IDs.
 *  - failure semantics: a certificate libcrypto rejects (empty serial) must be `failed` with a note and keep
 *    its extension records and fields; one it accepts must be `ok`; taking the walk's word over libcrypto's
 *    (or the reverse) fails the pair.
 *  - times: an unparseable time reading as a date, or age and expiry appearing without as_of, fails the
 *    time cases; day arithmetic that rounds toward zero fails the expiry value.
 *  - spans: a value over the inline bound carried without a span, or a computed value carrying one, fails
 *    the span case.
 *  - sweep: every fixture truncated at every length and with every single byte flipped decodes to ok or
 *    failed without a crash or a throw (the Linux leg runs this under its sanitizers).
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_x509.hpp>

#include "cert_corpus_fixtures.hpp"

#include <openssl/ec.h>
#include <openssl/objects.h>

#include <algorithm>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace cert = yuzu::shared::cert;
namespace x509 = yuzu::certificates_x509;
namespace corpus = yuzu::test::certcorpus;

namespace {

using Bytes = std::vector<unsigned char>;
using Values = std::vector<std::string>;

constexpr std::int64_t kAsOf = 1767225600; // 2026-01-01T00:00:00Z

Bytes from_hex(const std::string& h) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

cert::ObjectRecord decode(const std::string& hex, std::optional<std::int64_t> as_of = std::nullopt) {
    const Bytes b = from_hex(hex);
    return x509::decode_x509({b.data(), b.size()}, as_of);
}

Values values(const cert::ObjectRecord& r, std::string_view key) {
    Values out;
    for (const auto& f : r.fields)
        if (f.key == key)
            out.push_back(f.value);
    return out;
}

std::string only(const cert::ObjectRecord& r, std::string_view key) {
    const auto v = values(r, key);
    REQUIRE(v.size() == 1);
    return v.front();
}

const cert::Field& field(const cert::ObjectRecord& r, std::string_view key) {
    const auto it = std::ranges::find(r.fields, key, &cert::Field::key);
    REQUIRE(it != r.fields.end());
    return *it;
}

bool has_note(const cert::ObjectRecord& r, std::string_view n) {
    return std::ranges::find(r.notes, n) != r.notes.end();
}

} // namespace

TEST_CASE("cert_x509 decode: a leaf gives every capture-contract item, field by field", "[cert_x509_decode]") {
    const Bytes der = from_hex(corpus::kRsaLeafHex);
    const auto r = x509::decode_x509({der.data(), der.size()}, kAsOf);
    CHECK(r.decode == cert::DecodeStatus::ok);
    CHECK(r.kind == cert::Kind::x509);
    CHECK(r.notes.empty());
    CHECK(r.id == "e360f747b21dedac7edda67c66106dfd4d4a049a4e1bc2361f8ca32080ce3214");

    // the common columns
    CHECK(r.subject == "1.2.840.113549.1.9.1=#160f6f7073406578616d706c652e636f6d,CN=leaf.example.com,OU=Platform,"
                       "O=Example Ltd,L=London,ST=Greater London,C=GB");
    CHECK(r.issuer == "CN=Example RSA CA,O=Example Ltd,C=GB");
    CHECK(r.not_before == "2025-01-01T00:00:00Z");
    CHECK(r.not_after == "2035-01-01T00:00:00Z");
    CHECK(r.key_alg == "rsaEncryption");
    CHECK(r.key_bits == std::optional<std::size_t>{2048});
    CHECK(r.sig_alg == "sha256WithRSAEncryption");

    // core: version, serial raw and canonical, both signature algorithm identifiers with parameters, the signature
    CHECK(only(r, "x509.version") == "3");
    CHECK(only(r, "x509.serial") == "A1B2C3D4E5F6");
    CHECK(only(r, "x509.serial.raw") == "00a1b2c3d4e5f6");
    CHECK(only(r, "x509.tbs_sig_alg") == "1.2.840.113549.1.1.11");
    CHECK(only(r, "x509.tbs_sig_alg.params") == "0500");
    CHECK(only(r, "x509.sig_alg") == "1.2.840.113549.1.1.11");
    CHECK(only(r, "x509.sig_alg.params") == "0500");
    CHECK(only(r, "x509.sig_alg.name") == "sha256WithRSAEncryption");
    const auto& sig = field(r, "x509.signature");
    CHECK(sig.type == cert::FieldType::bytes);
    CHECK(sig.value == cert::der::hex({der.data() + der.size() - 256, 256}));
    REQUIRE(sig.span.has_value());
    CHECK(sig.span->off + sig.span->len == der.size());

    // validity with its original encoding
    CHECK(only(r, "x509.not_before") == "2025-01-01T00:00:00Z");
    CHECK(field(r, "x509.not_before").type == cert::FieldType::time);
    CHECK(only(r, "x509.not_before.encoding") == "utctime");
    CHECK(only(r, "x509.not_before.raw") == "250101000000Z");
    CHECK(only(r, "x509.not_after.raw") == "350101000000Z");

    // names: the rendered DN and the ordered attribute records with their string type
    CHECK(only(r, "x509.issuer_name") == r.issuer);
    CHECK(only(r, "x509.subject_name") == r.subject);
    REQUIRE(r.names.size() == 10);
    CHECK(r.names[7].which == "subject");
    CHECK(r.names[7].rdn == 4);
    CHECK(r.names[7].value == "Platform");
    CHECK(r.names[7].string_type == "utf8");
    CHECK(r.names[9].oid == "1.2.840.113549.1.9.1");
    CHECK(r.names[9].string_type == "ia5");
    CHECK(only(r, "x509.subject_hash") == "6c3a3517"); // openssl x509 -subject_hash
    CHECK(only(r, "x509.issuer_hash") == "1479562f");  // openssl x509 -issuer_hash

    // key: algorithm, parameters, RSA modulus and exponent, size, SPKI digest
    CHECK(only(r, "x509.key.alg") == "rsaEncryption");
    CHECK(only(r, "x509.key.alg_oid") == "1.2.840.113549.1.1.1");
    CHECK(only(r, "x509.key.params") == "0500");
    CHECK(only(r, "x509.key.rsa.modulus").size() == 257 * 2);
    CHECK(only(r, "x509.key.rsa.modulus").starts_with("008835f2fb5c99a7"));
    CHECK(only(r, "x509.key.rsa.exponent") == "65537");
    CHECK(only(r, "x509.key.bits") == "2048");
    CHECK(only(r, "x509.spki_sha256") == "ea9eba64834a68e8307fd69f29557d51dc0d50468b391743b68528535ed72ab9");

    // fingerprints: SHA-256, SHA-1, MD5 of the object, SHA-256 of tbsCertificate
    CHECK(only(r, "x509.sha256") == r.id);
    CHECK(only(r, "x509.sha1") == "c739fbd24e0cbcbe0c25c29c4876233b74d33371");
    CHECK(only(r, "x509.md5") == "ac83a959508c1eb004c8ff227cd1770d");
    CHECK(only(r, "x509.tbs_sha256") == "a1b5a3480404d3d09c1b20345328628928f7a34c6acdbea7724a2fc5379e5671");

    // derived values, stamped with the caller's as_of
    CHECK(only(r, "x509.validity_days") == "3652");
    CHECK(only(r, "x509.self_signed") == "false");
    CHECK(only(r, "x509.age_days") == "365");
    CHECK(only(r, "x509.expires_in_days") == "3287");

    // the extensions, every one as a record
    REQUIRE(r.exts.size() == 14);
    CHECK(r.exts[0].oid == "2.5.29.19");
    CHECK(r.exts[0].critical);
    CHECK(r.exts[0].order == 0);
    CHECK(r.exts[13].oid == "2.16.840.1.113730.1.1");
    CHECK(r.exts[13].order == 13);
    for (const auto& e : r.exts)
        CHECK(e.decode == cert::DecodeStatus::ok);
    CHECK(r.sans.size() == 10);
    CHECK(r.sans[9].which == "issuer");
}

TEST_CASE("cert_x509 decode: the key families keep their algorithm, parameters and size", "[cert_x509_decode]") {
    {
        const auto r = decode(corpus::kEcCaHex);
        CHECK(r.decode == cert::DecodeStatus::ok);
        CHECK(only(r, "x509.key.alg") == "ecPublicKey");
        CHECK(only(r, "x509.key.ec.curve_oid") == "1.2.840.10045.3.1.7");
        CHECK(only(r, "x509.key.ec.curve") == "prime256v1");
        CHECK(only(r, "x509.key.ec.explicit") == "false");
        CHECK(only(r, "x509.key.ec.point").starts_with("04"));
        CHECK(only(r, "x509.key.ec.point").size() == 65 * 2);
        CHECK(only(r, "x509.key.bits") == "256");
        CHECK(only(r, "x509.self_signed") == "true");
        CHECK(r.sig_alg == "ecdsa-with-SHA256");
    }
    {
        const auto r = decode(corpus::kEd25519Hex);
        CHECK(r.decode == cert::DecodeStatus::ok);
        CHECK(r.key_alg == "Ed25519");
        CHECK(only(r, "x509.key.bits") == "256");
        CHECK(only(r, "x509.key.public").size() == 64);
    }
    {
        // a post-quantum key: no size rule, but the OID and the raw bits are kept
        const auto r = decode(corpus::kMlDsa44Hex);
        CHECK(r.decode == cert::DecodeStatus::ok);
        CHECK(only(r, "x509.key.alg_oid") == "2.16.840.1.101.3.4.3.17");
        CHECK(only(r, "x509.key.public").size() == 1312 * 2);
        CHECK(values(r, "x509.key.bits").empty());
        CHECK_FALSE(r.key_bits.has_value());
    }
    {
        const auto r = decode(corpus::kRsaPssHex);
        CHECK(r.decode == cert::DecodeStatus::ok);
        CHECK(only(r, "x509.sig_alg") == "1.2.840.113549.1.1.10");
        CHECK(only(r, "x509.sig_alg.pss.hash") == "2.16.840.1.101.3.4.2.2");
        CHECK(only(r, "x509.sig_alg.pss.salt_length") == "48");
        CHECK(only(r, "x509.sig_alg.params").starts_with("3034a00f"));  // the raw parameters stay too
    }
    CHECK(cert::der::oid_name("1.2.3.4") == "1.2.3.4"); // an OID with no name is its dotted text
}

TEST_CASE("cert_x509 decode: unique IDs, extensions and every GeneralName type are kept", "[cert_x509_decode]") {
    const auto u = decode(corpus::kUniqueIdsHex);
    CHECK(u.decode == cert::DecodeStatus::ok);
    CHECK(only(u, "x509.issuer_uid") == "010203");
    CHECK(only(u, "x509.subject_uid") == "f0f0");

    const auto r = decode(corpus::kRsaLeafHex);
    CHECK(values(r, "x509.san") ==
          Values{"leaf.example.com", "*.example.com", "192.0.2.7", "2001:db8::1", "ops@example.com",
                 "https://example.com/id", "1.2.3.4", "1.3.6.1.4.1.311.20.2.3=user@example.com",
                 "O=Dir Org,CN=Dir Name"});
    Values types;
    for (const auto& s : r.sans)
        if (s.which == "subject")
            types.push_back(s.type);
    CHECK(types == Values{"dns", "dns", "ip", "ip", "email", "uri", "rid", "other", "dir"});

    const auto x = decode(corpus::kExoticExtsHex);
    CHECK(x.decode == cert::DecodeStatus::ok);
    CHECK(x.exts.size() == 13);
    CHECK(only(x, "x509.ext.ms_template.name") == "WebServer");
    CHECK(values(x, "x509.ext.sct.log_id").size() == 2);
    CHECK(only(x, "x509.ext.ct_poison") == "true");

    // an unknown extension keeps its OID and raw value span; a failed typed decode keeps its record
    const auto odd = decode(corpus::kOddExtensionsHex);
    CHECK(odd.decode == cert::DecodeStatus::ok); // libcrypto accepts the container
    REQUIRE(odd.exts.size() == 2);
    CHECK(odd.exts[0].decode == cert::DecodeStatus::failed);
    CHECK(odd.exts[1].decode == cert::DecodeStatus::raw);
    CHECK(odd.exts[1].oid == "1.2.3.4.5.6.7");
    CHECK(odd.exts[1].value.len == 7);
}

TEST_CASE("cert_x509 decode: v1, negative and empty serials, BER, trailing bytes and duplicates keep their notes",
          "[cert_x509_decode]") {
    const auto v1 = decode(corpus::kV1Hex);
    CHECK(v1.decode == cert::DecodeStatus::ok);
    CHECK(has_note(v1, "v1"));
    CHECK(only(v1, "x509.version") == "1");
    CHECK(v1.exts.empty());

    const auto neg = decode(corpus::kNegativeSerialHex);
    CHECK(has_note(neg, "negative_serial"));
    CHECK(only(neg, "x509.serial.raw") == "fe");

    // libcrypto refuses a zero-length serial: failed, with the note, the DER-reader records and the fields
    const auto empty = decode(corpus::kEmptySerialHex);
    CHECK(empty.decode == cert::DecodeStatus::failed);
    CHECK(has_note(empty, "empty_serial"));
    CHECK(has_note(empty, "libcrypto_rejected"));
    CHECK(only(empty, "x509.serial") == "0");
    REQUIRE(empty.exts.size() == 4);
    CHECK(empty.exts[0].oid == "2.5.29.35");
    CHECK(empty.exts[1].oid == "2.5.29.19");
    CHECK(empty.exts[3].oid == "2.5.29.14");
    CHECK_FALSE(empty.subject.empty());
    CHECK_FALSE(values(empty, "x509.sha256").empty());

    const auto ber = decode(corpus::kBerLengthHex);
    CHECK(ber.decode == cert::DecodeStatus::ok);
    CHECK(has_note(ber, "ber"));

    const auto trailing = decode(corpus::kTrailingBytesHex);
    CHECK(has_note(trailing, "trailing_bytes"));
    CHECK(trailing.decode == cert::DecodeStatus::ok); // libcrypto reads the first object

    const auto dup = decode(corpus::kDuplicateExtHex);
    CHECK(has_note(dup, "duplicate_extension"));
    CHECK(dup.exts.size() == 5);
}

TEST_CASE("cert_x509 decode: a malformed certificate is kept as a failed decode with what was read, a key body is not one",
          "[cert_x509_decode]") {
    // an extension the walk cannot read, and one that overruns its parent: the identity, the common columns, the
    // fields before the break, and notes that say where it stopped
    const struct {
        const std::string* hex;
        const char* stopped;
        bool malformed;
    } broken[] = {
        {&corpus::kBrokenExtensionHex, "walk_stopped:extension_oid", false},
        {&corpus::kOverrunExtensionHex, "walk_stopped:extension", true},
    };
    for (const auto& b : broken) {
        INFO(b.stopped);
        const auto r = decode(*b.hex);
        CHECK(r.decode == cert::DecodeStatus::failed);
        CHECK(r.walked_as_certificate);
        CHECK(has_note(r, "walk_incomplete"));
        CHECK(has_note(r, b.stopped));
        CHECK(has_note(r, "malformed_structure") == b.malformed);
        CHECK(r.subject == "CN=Example RSA CA,O=Example Ltd,C=GB");
        CHECK(r.not_after == "2035-01-01T00:00:00Z");
        CHECK_FALSE(values(r, "x509.serial").empty());
        CHECK_FALSE(values(r, "x509.sha256").empty());
    }

    // indefinite-length BER: the definite-length reader cannot frame it, libcrypto reads it; it stays a
    // certificate, as a failed decode that says so
    const auto indefinite = decode(corpus::kIndefiniteLengthHex);
    CHECK(indefinite.decode == cert::DecodeStatus::failed);
    CHECK(indefinite.walked_as_certificate);
    CHECK(has_note(indefinite, "walk_incomplete"));
    CHECK(has_note(indefinite, "walk_stopped:not_a_sequence"));
    CHECK_FALSE(has_note(indefinite, "libcrypto_rejected"));

    // a PKCS#8-shaped body: neither reader reads it as a certificate
    const Bytes key = {0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
                       0x70, 0x04, 0x08, 0x04, 0x06, 'K',  'E',  'Y',  'K',  'E',  'Y'};
    const auto k = x509::decode_x509({key.data(), key.size()}, std::nullopt);
    CHECK(k.decode == cert::DecodeStatus::failed);
    CHECK_FALSE(k.walked_as_certificate);
}

TEST_CASE("cert_x509 decode: an unparseable expiry is unknown, never valid", "[cert_x509_decode]") {
    const auto r = decode(corpus::kBadExpiryHex, kAsOf);
    CHECK(r.not_after == "unknown");
    CHECK(r.not_before == "2025-01-01T00:00:00Z");
    CHECK(only(r, "x509.not_after") == "unknown");
    CHECK(field(r, "x509.not_after").type == cert::FieldType::text);
    CHECK(only(r, "x509.not_after.raw") == "251301000000Z");
    CHECK(only(r, "x509.validity_days") == "unknown");
    CHECK(only(r, "x509.expires_in_days") == "unknown");
    CHECK(only(r, "x509.age_days") == "365"); // the start still parses
}

TEST_CASE("cert_x509 decode: age and time to expiry appear only with as_of and are reproducible",
          "[cert_x509_decode]") {
    const auto none = decode(corpus::kRsaLeafHex);
    CHECK(values(none, "x509.age_days").empty());
    CHECK(values(none, "x509.expires_in_days").empty());
    CHECK(only(none, "x509.validity_days") == "3652"); // always present

    const auto a = decode(corpus::kRsaLeafHex, kAsOf);
    const auto b = decode(corpus::kRsaLeafHex, kAsOf);
    CHECK(only(a, "x509.age_days") == only(b, "x509.age_days"));
    CHECK(only(a, "x509.expires_in_days") == only(b, "x509.expires_in_days"));

    // before the start the age is negative, after the end the time to expiry is negative, both rounded down
    const auto early = decode(corpus::kRsaLeafHex, 1735689600 - 1);        // one second before not_before
    CHECK(only(early, "x509.age_days") == "-1");
    const auto late = decode(corpus::kRsaLeafHex, 2051222400 + 1);          // one second after not_after
    CHECK(only(late, "x509.expires_in_days") == "-1");
    const auto edge = decode(corpus::kRsaLeafHex, 2051222400 - 1);          // one second before not_after
    CHECK(only(edge, "x509.expires_in_days") == "0");
}

TEST_CASE("cert_x509 decode: a value over 4096 bytes is carried by its span and a computed value has none",
          "[cert_x509_decode]") {
    const Bytes der = from_hex(corpus::kLongSanHex);
    const auto r = x509::decode_x509({der.data(), der.size()}, kAsOf);
    CHECK(r.decode == cert::DecodeStatus::ok);
    std::size_t big = 0;
    for (const auto& f : r.fields) {
        if (f.value.size() > 4096) {
            ++big;
            INFO("field " << f.key);
            REQUIRE(f.span.has_value());
            CHECK(std::string(der.begin() + static_cast<std::ptrdiff_t>(f.span->off),
                              der.begin() + static_cast<std::ptrdiff_t>(f.span->off + f.span->len)) == f.value);
        }
    }
    CHECK(big == 1);
    const auto& san = field(r, "x509.san");
    CHECK(san.value.size() == 4219);
    // a computed value has no span: fingerprints, the key size, derived times
    for (const char* key : {"x509.sha256", "x509.sha1", "x509.tbs_sha256", "x509.spki_sha256", "x509.key.bits",
                            "x509.validity_days", "x509.age_days", "x509.expires_in_days", "x509.self_signed",
                            "x509.subject_hash", "x509.sig_alg.name", "x509.key.alg"}) {
        INFO(key);
        CHECK_FALSE(field(r, key).span.has_value());
    }
    // a value read from the object has one
    for (const char* key : {"x509.serial", "x509.sig_alg", "x509.signature", "x509.subject_name", "x509.key.public"}) {
        INFO(key);
        CHECK(field(r, key).span.has_value());
    }
}

TEST_CASE("cert_x509 decode: every fixture truncated at every length and with every byte flipped decodes to ok or failed",
          "[cert_x509_decode]") {
    const std::string* vectors[] = {&corpus::kRsaLeafHex,     &corpus::kRsaCaHex,        &corpus::kEcCaHex,
                                    &corpus::kEd25519Hex,     &corpus::kRsaPssHex,       &corpus::kDsa1024Hex,
                                    &corpus::kEcExplicitHex,  &corpus::kV1Hex,           &corpus::kExoticExtsHex,
                                    &corpus::kManySansHex,    &corpus::kNegativeSerialHex, &corpus::kEmptySerialHex,
                                    &corpus::kBadExpiryHex,   &corpus::kBerLengthHex,    &corpus::kDuplicateExtHex,
                                    &corpus::kTrailingBytesHex, &corpus::kOddExtensionsHex, &corpus::kUniqueIdsHex};
    std::size_t decoded = 0;
    const auto check = [&decoded](std::span<const unsigned char> bytes) {
        const auto r = x509::decode_x509(bytes, kAsOf);
        CHECK((r.decode == cert::DecodeStatus::ok || r.decode == cert::DecodeStatus::failed));
        CHECK(r.id.size() == 64);
        for (const auto& f : r.fields)
            if (f.span)
                CHECK(f.span->off + f.span->len <= bytes.size());
        ++decoded;
    };
    for (const std::string* hex : vectors) {
        const Bytes full = from_hex(*hex);
        for (std::size_t n = 0; n <= full.size(); ++n)
            check({full.data(), n});
        for (std::size_t i = 0; i < full.size(); ++i) {
            Bytes flipped = full;
            flipped[i] ^= 0xFF;
            check({flipped.data(), flipped.size()});
        }
    }
    CHECK(decoded > 20000);
}

TEST_CASE("cert_x509 decode: every named-curve size of cert_der.hpp equals libcrypto's group order size",
          "[cert_x509_decode]") {
    // the table is hand-kept (cert_der.hpp kCurves); a wrong number would pass every other test and make
    // key_bits_below miss a weak curve, so each row is checked against the library that knows the group
    std::size_t checked = 0;
    for (const auto& e : cert::der::kCurves) {
        const int nid = OBJ_txt2nid(std::string(e.oid).c_str());
        if (nid == NID_undef)
            continue; // a build of libcrypto that lacks this curve: nothing to check it against
        EC_GROUP* group = EC_GROUP_new_by_curve_name(nid);
        if (group == nullptr)
            continue;
        INFO(e.oid << " " << e.name);
        CHECK(static_cast<std::size_t>(EC_GROUP_order_bits(group)) == e.order_bits);
        EC_GROUP_free(group);
        ++checked;
    }
    CHECK(checked >= 9); // not vacuous: the nine curves every build of libcrypto has were found
}

#ifndef _WIN32

namespace {

/// Standard input replaced by a pipe that holds one byte nobody has read. A PEM read that prompts for a passphrase
/// takes that byte (or waits for more); a read that refuses leaves it.
class UnreadStdin {
public:
    UnreadStdin() {
        if (::pipe(fds_) != 0)
            return;
        saved_ = ::dup(STDIN_FILENO);
        if (saved_ < 0 || ::dup2(fds_[0], STDIN_FILENO) < 0)
            return;
        const char sentinel = 'x';
        armed_ = ::write(fds_[1], &sentinel, 1) == 1;
    }
    ~UnreadStdin() {
        if (saved_ >= 0) {
            ::dup2(saved_, STDIN_FILENO);
            ::close(saved_);
        }
        ::close(fds_[0]);
        ::close(fds_[1]);
    }
    UnreadStdin(const UnreadStdin&) = delete;
    UnreadStdin& operator=(const UnreadStdin&) = delete;
    /// The pipe was set up and its byte is still there.
    [[nodiscard]] bool untouched() const {
        int waiting = 0;
        return armed_ && ::ioctl(fds_[0], FIONREAD, &waiting) == 0 && waiting == 1;
    }

private:
    int fds_[2] = {-1, -1};
    int saved_ = -1;
    bool armed_ = false;
};

} // namespace

TEST_CASE("cert_x509 decode: a PEM block with an encryption header fails to read and never asks for a passphrase",
          "[cert_x509_decode]") {
    // OpenSSL asks the terminal or standard input for a passphrase when a block carries these headers and the read
    // names no callback; the read here refuses, so the block is no certificate and standard input is left alone
    const std::string encrypted =
        "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END CERTIFICATE-----\n";
    const UnreadStdin stdin_probe;
    REQUIRE(stdin_probe.untouched()); // the control: the pipe is in place with its byte unread
    CHECK(x509::parse_pem_certs(encrypted).empty());
    CHECK(stdin_probe.untouched());
}
#endif
