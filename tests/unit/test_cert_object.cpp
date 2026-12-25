/**
 * test_cert_object.cpp -- PEM framing, object identity and occurrence identity of
 * agents/shared/cert_object.hpp. Pure: the bytes come from the corpus or are built here.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - framing: decoding the body of a block with another label, or returning it, fails the mixed key and
 *    certificate case (the key block's body is not base64 and must not matter); skipping a block, reporting
 *    a wrong offset, or not resuming at the next BEGIN line fails the order and corrupt-block cases.
 *  - identity: hashing anything but the exact bytes fails the published vector.
 *  - occurrence identity: leaving alias, ordinal or a property out of the NON-inputs, or a place field out of
 *    the inputs, fails the stability and difference cases; writing the fields without a length prefix fails
 *    the moved-byte vectors.
 *  - kinds: a kind added to the enum without its name (or in another place than its name), or a name that does
 *    not read back to its kind, fails the kind case.
 *  - relatives: scan_pem_relatives framing a label that relative_pem_kind does not name, missing one it does, or
 *    decoding a body of another label, fails the relatives case; scan_pem framing anything but its three certificate
 *    labels fails the same case's control (and the mixed key and certificate case).
 *  - the base64 text of a PEM body and its decoded body: holding either in a plain string fails the wipe case (a
 *    block of the wiping type is logged at its death, all zero; a string leaves no record).
 *  - the decoded PEM bodies of a scan a throw ends: the throw case reads the address and the capacity of each block
 *    the scan kept, so a decoded body held in a plain string (it leaves no record) or in a buffer that is not
 *    zeroed when the scan goes fails it. A copy of a body held outside the scan's blocks in a plain string leaves no
 *    record either, and that case does not see it.
 *  - windows of an oversize body: windows that overlap or leave a gap, count a line break or a padding character as
 *    an octet, or accept text that hash_pem_body refuses, fail the window cases; a body held whole instead of one window
 *    of text at a time fails the wipe-record count of the 5 MiB case.
 *  - the read budget: charging a block ahead of its framing, charging a malformed block, or taking no step for a
 *    marker whose label the scan skips fails the budget cases; holding a body over the object limit whole, not in
 *    a window, fails the oversize case's count of wiped blocks.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_object.hpp>

#include "cert_budget_shims.hpp"
#include "cert_corpus_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <array>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace corpus = yuzu::test::certcorpus;

namespace {

using Bytes = std::vector<unsigned char>;

std::string raw_of(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

std::string pem(const std::string& label, const std::string& der, const char* eol = "\n") {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----" + eol;
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + eol;
    out += "-----END " + label + "-----" + eol;
    return out;
}

std::span<const unsigned char> bytes_of(const std::string& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

} // namespace

TEST_CASE("cert_object: every certificate block of a bundle is returned in order with its byte offset",
          "[cert_object]") {
    const std::string a = raw_of(corpus::kRsaCaHex), b = raw_of(corpus::kEcCaHex), c = raw_of(corpus::kEd25519Hex);
    const std::string preamble = "# a bundle\nsome text before\n";
    const std::string p1 = pem("CERTIFICATE", a), p2 = pem("TRUSTED CERTIFICATE", b + "aux"),
                      p3 = pem("X509 CERTIFICATE", c);
    const std::string text = preamble + p1 + "\n" + p2 + p3;
    const auto scan = cert::scan_pem(text);
    REQUIRE(scan.blocks.size() == 3);
    CHECK(scan.other_blocks == 0);
    CHECK(scan.blocks[0].label == "CERTIFICATE");
    CHECK(scan.blocks[0].offset == preamble.size());
    CHECK(scan.blocks[0].length == p1.size() - 1); // up to the end of the END marker, not its newline
    CHECK(scan.blocks[0].der == std::optional<std::string>{a});
    CHECK(scan.blocks[1].label == "TRUSTED CERTIFICATE");
    CHECK(scan.blocks[1].offset == preamble.size() + p1.size() + 1);
    CHECK(scan.blocks[1].der == std::optional<std::string>{b + "aux"}); // the whole body: certificate and trust data
    CHECK(scan.blocks[2].label == "X509 CERTIFICATE");
    CHECK(scan.blocks[2].der == std::optional<std::string>{c});
    for (const auto& blk : scan.blocks)
        CHECK(text.substr(blk.offset, 11) == "-----BEGIN ");
}

TEST_CASE("cert_object: a mixed key and certificate PEM counts the key block and never decodes its body",
          "[cert_object]") {
    const std::string cert_der = raw_of(corpus::kEd25519Hex);
    const std::string text = "-----BEGIN PRIVATE KEY-----\n!!! not base64 at all !!!\n-----END PRIVATE KEY-----\n" +
                             pem("CERTIFICATE", cert_der) +
                             "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----\n"
                             "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
                             "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n";
    const auto scan = cert::scan_pem(text);
    CHECK(scan.other_blocks == 4);
    REQUIRE(scan.blocks.size() == 1);
    CHECK(scan.blocks[0].der == std::optional<std::string>{cert_der});

    // a file whose only blocks are keys yields no block at all
    const auto keys_only = cert::scan_pem(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----\n");
    CHECK(keys_only.blocks.empty());
    CHECK(keys_only.other_blocks == 1);

    // a label that is a prefix of a certificate label is another label
    const auto near = cert::scan_pem("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n");
    CHECK(near.blocks.empty());
    CHECK(near.other_blocks == 1);
}

TEST_CASE("cert_object: a corrupt block is reported without a body and the scan recovers at the next block",
          "[cert_object]") {
    const std::string good = raw_of(corpus::kEcCaHex);
    SECTION("a body that is not base64") {
        const std::string text = "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n" + pem("CERTIFICATE", good);
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 2);
        CHECK_FALSE(scan.blocks[0].der.has_value());
        CHECK(scan.blocks[1].der == std::optional<std::string>{good});
    }
    SECTION("a block with no END line before the next BEGIN") {
        const std::string text = "-----BEGIN CERTIFICATE-----\nAAAA\n" + pem("CERTIFICATE", good);
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 2);
        CHECK_FALSE(scan.blocks[0].der.has_value());
        CHECK(scan.blocks[0].offset == 0);
        CHECK(scan.blocks[0].length == std::string("-----BEGIN CERTIFICATE-----\nAAAA\n").size());
        CHECK(scan.blocks[1].der == std::optional<std::string>{good});
    }
    SECTION("an END line of another label does not close the block") {
        const std::string text = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END X509 CERTIFICATE-----\n" + pem("CERTIFICATE", good);
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 2);
        CHECK_FALSE(scan.blocks[0].der.has_value());
        CHECK(scan.blocks[1].der == std::optional<std::string>{good});
    }
    SECTION("a BEGIN line with no closing dashes, and a truncated last block") {
        const std::string text = "-----BEGIN CERTIFICATE\nAAAA\n" + pem("CERTIFICATE", good) + "-----BEGIN CERTIFICATE-----\nAAAA";
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 2);
        CHECK(scan.blocks[0].der == std::optional<std::string>{good});
        CHECK_FALSE(scan.blocks[1].der.has_value());
        CHECK(scan.other_blocks == 1); // the line with no closing dashes is not a certificate label
    }
    SECTION("an empty body is not a certificate") {
        const auto scan = cert::scan_pem("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n");
        REQUIRE(scan.blocks.size() == 1);
        CHECK_FALSE(scan.blocks[0].der.has_value());
    }
    SECTION("no block at all") {
        const auto scan = cert::scan_pem("just text\nand more text\n");
        CHECK(scan.blocks.empty());
        CHECK(scan.other_blocks == 0);
        CHECK(cert::scan_pem("").blocks.empty());
    }
}

TEST_CASE("cert_object: CRLF line ends, a missing final newline and a 5,000-block input are framed",
          "[cert_object]") {
    const std::string der = raw_of(corpus::kEd25519Hex);
    {
        std::string text = pem("CERTIFICATE", der, "\r\n");
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 1);
        CHECK(scan.blocks[0].der == std::optional<std::string>{der});
    }
    {
        std::string text = pem("CERTIFICATE", der);
        text.pop_back(); // no newline after the END line
        const auto scan = cert::scan_pem(text);
        REQUIRE(scan.blocks.size() == 1);
        CHECK(scan.blocks[0].der == std::optional<std::string>{der});
        CHECK(scan.blocks[0].length == text.size());
    }
    {
        std::string text;
        const std::string one = pem("CERTIFICATE", der);
        for (int i = 0; i < 5000; ++i)
            text += one;
        cert::Budget room(cert::BudgetLimits{.objects = 5000}, {}, std::nullopt, {}); // above the one cap: only the framing is under test
        const auto scan = cert::scan_pem(text, room);
        REQUIRE(scan.blocks.size() == 5000);
        CHECK(scan.blocks[4999].offset == one.size() * 4999);
        CHECK(scan.blocks[4999].der == std::optional<std::string>{der});
    }
    {
        // 5,000 unterminated BEGIN lines are 5,000 malformed blocks, found without a quadratic scan
        std::string text;
        for (int i = 0; i < 5000; ++i)
            text += "-----BEGIN CERTIFICATE-----\nAAAA\n";
        cert::Budget room(cert::BudgetLimits{.objects = 5000}, {}, std::nullopt, {});
        const auto scan = cert::scan_pem(text, room);
        CHECK(scan.blocks.size() == 5000);
    }
}

TEST_CASE("cert_object: object_id is the SHA-256 of the exact bytes", "[cert_object]") {
    const std::string abc = "abc";
    CHECK(cert::object_id(bytes_of(abc)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(cert::object_id({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string der = raw_of(corpus::kRsaLeafHex);
    CHECK(cert::object_id(bytes_of(der)) == "e360f747b21dedac7edda67c66106dfd4d4a049a4e1bc2361f8ca32080ce3214");
}

TEST_CASE("cert_object: the JWK kind is named and read back by name", "[cert_object]") {
    CHECK(cert::kKindNames.size() == 12);
    CHECK(cert::kind_name(cert::Kind::x509) == "x509");
    CHECK(cert::kind_name(cert::Kind::openpgp) == "openpgp");
    CHECK(cert::kind_name(cert::Kind::jwk) == "jwk");
    CHECK(static_cast<int>(cert::Kind::jwk) == 11); // the last kind: its name is the form it travels in
    CHECK(cert::kind_from_name("jwk") == cert::Kind::jwk);
    CHECK_FALSE(cert::kind_from_name("JWK").has_value());
    // a JWK object is named like every other: the SHA-256 of its exact (canonical) bytes
    const std::string canonical = "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"sA\"}";
    CHECK(cert::object_id(bytes_of(canonical)) == "0a002b31593bbd826ef24dc610132427882c4a13bda46101ee00d7975f2d3842");
}

TEST_CASE("cert_object: der_object_length frames one definite-length SEQUENCE", "[cert_object]") {
    const std::string der = raw_of(corpus::kRsaCaHex);
    CHECK(cert::der_object_length(bytes_of(der)) == std::optional<std::size_t>{der.size()});
    CHECK(cert::der_object_length(bytes_of(der + "trailing")) == std::optional<std::size_t>{der.size()});
    CHECK_FALSE(cert::der_object_length({}).has_value());
    CHECK_FALSE(cert::der_object_length(bytes_of(std::string("\x04\x01x", 3))).has_value()); // not a SEQUENCE
    CHECK_FALSE(cert::der_object_length(bytes_of(std::string("\x30\x80\x00\x00", 4))).has_value()); // indefinite
    CHECK_FALSE(cert::der_object_length(bytes_of(der.substr(0, der.size() - 1))).has_value());      // truncated
}

TEST_CASE("cert_object: occ_id is stable under what is mutable and differs for what names the place",
          "[cert_object]") {
    const std::string id(64, 'a');
    cert::Occurrence base;
    base.source_kind = "machine";
    base.source_id = "win:LocalMachine\\Root";
    base.store_id = "LocalMachine\\Root";
    base.store_or_path = "LocalMachine\\Root";
    base.user = "";
    base.container = "";
    base.discriminator = "0";
    const std::string reference = cert::occ_id(id, base);
    CHECK(reference.size() == 32);
    CHECK(reference.find_first_not_of("0123456789abcdef") == std::string::npos);

    // the same place whatever the alias, the ordinal, the offset, the source kind or the properties
    cert::Occurrence same = base;
    same.alias = "friendly";
    same.ordinal = 41;
    same.offset = 99;
    same.source_kind = "enterprise";
    same.props.push_back({"win.archived", cert::FieldType::boolean, "true", 4, false});
    CHECK(cert::occ_id(id, same) == reference);

    const auto differs = [&](auto mutate) {
        cert::Occurrence o = base;
        mutate(o);
        return cert::occ_id(id, o) != reference;
    };
    CHECK(differs([](cert::Occurrence& o) { o.source_id = "win:CurrentUser\\Root"; }));
    CHECK(differs([](cert::Occurrence& o) { o.store_id = "CurrentUser\\Root"; }));
    CHECK(differs([](cert::Occurrence& o) { o.store_or_path = "/etc/ssl/certs"; }));
    CHECK(differs([](cert::Occurrence& o) { o.user = "S-1-5-21-1"; }));
    CHECK(differs([](cert::Occurrence& o) { o.container = "svc"; }));
    CHECK(differs([](cert::Occurrence& o) { o.discriminator = "1"; })); // a duplicate in the same store
    CHECK(cert::occ_id(std::string(64, 'b'), base) != reference);       // another certificate
    // another file offset is another discriminator
    cert::Occurrence file = base;
    file.discriminator = "0";
    cert::Occurrence file2 = base;
    file2.discriminator = "4096";
    CHECK(cert::occ_id(id, file) != cert::occ_id(id, file2));
}

TEST_CASE("cert_object: occ_id length-prefixes every field, so a byte moved between fields changes it",
          "[cert_object]") {
    const std::string id(64, 'c');
    cert::Occurrence a, b;
    a.source_id = "ab";
    a.store_id = "c";
    b.source_id = "a";
    b.store_id = "bc";
    CHECK(cert::occ_id(id, a) != cert::occ_id(id, b));

    cert::Occurrence u1, u2;
    u1.user = "x";
    u1.container = "";
    u2.user = "";
    u2.container = "x";
    CHECK(cert::occ_id(id, u1) != cert::occ_id(id, u2));

    cert::Occurrence p1, p2;
    p1.store_or_path = "a/b";
    p1.discriminator = "";
    p2.store_or_path = "a/";
    p2.discriminator = "b";
    CHECK(cert::occ_id(id, p1) != cert::occ_id(id, p2));

    // a pinned vector: the digest of 8-byte-length-prefixed fields, first 16 bytes
    cert::Occurrence pinned;
    pinned.source_id = "s";
    pinned.store_id = "t";
    pinned.store_or_path = "p";
    pinned.user = "u";
    pinned.container = "c";
    pinned.discriminator = "0";
    std::string expected_input;
    const auto put = [&](const std::string& f) {
        expected_input.append(7, '\0');
        expected_input += static_cast<char>(f.size());
        expected_input += f;
    };
    put(id);
    put("s");
    put("t");
    put("p");
    put("u");
    put("c");
    put("0");
    CHECK(cert::occ_id(id, pinned) == yuzu::shared::sha256_hex(expected_input).substr(0, 32));
}

TEST_CASE("cert_object: the twelve kinds are named in enum order and read back by name", "[cert_object]") {
    constexpr std::array<std::pair<cert::Kind, std::string_view>, 12> kKinds = {{
        {cert::Kind::x509, "x509"},
        {cert::Kind::ssh_cert, "ssh_cert"},
        {cert::Kind::ssh_key, "ssh_key"},
        {cert::Kind::openpgp, "openpgp"},
        {cert::Kind::crl, "crl"},
        {cert::Kind::ctl, "ctl"},
        {cert::Kind::csr, "csr"},
        {cert::Kind::attr_cert, "attr_cert"},
        {cert::Kind::ocsp_response, "ocsp_response"},
        {cert::Kind::timestamp_token, "timestamp_token"},
        {cert::Kind::cvc, "cvc"},
        {cert::Kind::jwk, "jwk"},
    }};
    REQUIRE(cert::kKindNames.size() == kKinds.size());
    for (std::size_t i = 0; i < kKinds.size(); ++i) {
        INFO(kKinds[i].second);
        CHECK(static_cast<std::size_t>(kKinds[i].first) == i); // the name table is indexed by the enum
        CHECK(cert::kind_name(kKinds[i].first) == kKinds[i].second);
        CHECK(cert::kind_from_name(kKinds[i].second) == kKinds[i].first);
    }
    CHECK_FALSE(cert::kind_from_name("ocsp").has_value());
    CHECK_FALSE(cert::kind_from_name("CRL").has_value());
    CHECK_FALSE(cert::kind_from_name("").has_value());
}

TEST_CASE("cert_object: scan_pem_relatives frames the CRL, request and attribute certificate blocks and counts every other label",
          "[cert_object]") {
    const std::string cert_der = raw_of(corpus::kEd25519Hex);
    const std::string preamble = "# a mixed file\n";
    const std::string p_cert = pem("CERTIFICATE", cert_der), p_crl = pem("X509 CRL", "crl body"),
                      p_csr = pem("CERTIFICATE REQUEST", "csr body"), p_new = pem("NEW CERTIFICATE REQUEST", "new body"),
                      p_ac = pem("ATTRIBUTE CERTIFICATE", "ac body");
    const std::string key = "-----BEGIN PRIVATE KEY-----\n!!! not base64 at all !!!\n-----END PRIVATE KEY-----\n";
    const std::string text = preamble + p_cert + p_crl + key + p_csr + p_new + p_ac;

    const auto rel = cert::scan_pem_relatives(text);
    CHECK(rel.other_blocks == 2); // the certificate and the key: counted, never decoded
    REQUIRE(rel.blocks.size() == 4);
    const std::array<std::pair<std::string_view, std::string_view>, 4> expected = {{{"X509 CRL", "crl body"},
                                                                                    {"CERTIFICATE REQUEST", "csr body"},
                                                                                    {"NEW CERTIFICATE REQUEST", "new body"},
                                                                                    {"ATTRIBUTE CERTIFICATE", "ac body"}}};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        INFO(expected[i].first);
        CHECK(rel.blocks[i].label == expected[i].first);
        CHECK(rel.blocks[i].der == std::optional<std::string>{std::string(expected[i].second)});
        CHECK(text.substr(rel.blocks[i].offset, 11) == "-----BEGIN ");
        CHECK(cert::relative_pem_kind(rel.blocks[i].label).has_value());
    }
    CHECK(rel.blocks[0].offset == preamble.size() + p_cert.size());
    CHECK(cert::relative_pem_kind("X509 CRL") == cert::Kind::crl);
    CHECK(cert::relative_pem_kind("CERTIFICATE REQUEST") == cert::Kind::csr);
    CHECK(cert::relative_pem_kind("NEW CERTIFICATE REQUEST") == cert::Kind::csr);
    CHECK(cert::relative_pem_kind("ATTRIBUTE CERTIFICATE") == cert::Kind::attr_cert);
    for (const char* label : {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "PKCS7", "PRIVATE KEY", "x509 crl", "CRL", ""})
        CHECK_FALSE(cert::relative_pem_kind(label).has_value());

    // the control: the same text through scan_pem frames the certificate block alone and counts the five others
    const auto certs = cert::scan_pem(text);
    REQUIRE(certs.blocks.size() == 1);
    CHECK(certs.other_blocks == 5);
    CHECK(certs.blocks[0].der == std::optional<std::string>{cert_der});

    // a block of a relative's label whose body is not base64 is framed, without a body
    const auto bad = cert::scan_pem_relatives("-----BEGIN X509 CRL-----\n@@@@\n-----END X509 CRL-----\n");
    REQUIRE(bad.blocks.size() == 1);
    CHECK_FALSE(bad.blocks[0].der.has_value());
}

TEST_CASE("cert_object: a PEM body's base64 text and its decoded body are each wiped when they go", "[cert_object][wipe]") {
    const std::string body(48, 'Q');
    const std::string text = pem("X509 CRL", body);
    const yuzu::test::WipeProbe probe;
    const void* decoded = nullptr;
    std::size_t decoded_cap = 0;
    {
        const cert::PemScan scan = cert::scan_pem_relatives(text);
        REQUIRE(scan.blocks.size() == 1);
        REQUIRE(scan.blocks[0].der.has_value());
        CHECK(*scan.blocks[0].der == std::string_view(body)); // the control: it held the body
        // the base64 text of the body is gone already: its block was wiped before the scan returned
        CHECK(yuzu::test::WipeProbe::count() == 1);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
        decoded = scan.blocks[0].der->data();
        decoded_cap = scan.blocks[0].der->capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(decoded, decoded_cap));
    CHECK(yuzu::test::WipeProbe::count() == 2);
}

TEST_CASE("cert_object: a throw that ends a PEM scan leaves every body it decoded in a block that is wiped at its original size",
          "[cert_object][wipe]") {
    const std::array<std::string, 3> bodies = {std::string(40, 'P'), std::string(90, 'Q'), std::string(200, 'R')};
    const std::string text = pem("X509 CRL", bodies[0]) + pem("CERTIFICATE REQUEST", bodies[1]) + pem("ATTRIBUTE CERTIFICATE", bodies[2]);
    // the third argument of the scan throws on its Nth label: the blocks before it are decoded and sit in the scan
    const auto scan_throwing_at = [&](int throw_at, cert::PemScan& scan) {
        int calls = 0;
        auto budget = cert::production_budget({});
        try {
            cert::detail::scan_pem_labelled_into(
                scan, text,
                [&](std::string_view) {
                    if (++calls == throw_at)
                        throw std::bad_alloc();
                    return true;
                },
                budget);
        } catch (const std::bad_alloc&) {
            return true;
        }
        return false;
    };
    for (int throw_at = 1; throw_at <= 3; ++throw_at) {
        const yuzu::test::WipeProbe probe;
        std::vector<std::pair<const void*, std::size_t>> held;
        {
            cert::PemScan scan;
            REQUIRE(scan_throwing_at(throw_at, scan));
            REQUIRE(scan.blocks.size() == static_cast<std::size_t>(throw_at - 1));
            for (std::size_t i = 0; i < scan.blocks.size(); ++i) {
                REQUIRE(scan.blocks[i].der.has_value());
                CHECK(scan.blocks[i].der->size() == bodies[i].size());
                held.emplace_back(scan.blocks[i].der->data(), scan.blocks[i].der->capacity());
            }
        }
        for (const auto& [block, cap] : held)
            CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    // the control: a scan that returns hands its bodies to the caller, untouched
    cert::PemScan kept;
    REQUIRE_FALSE(scan_throwing_at(4, kept));
    REQUIRE(kept.blocks.size() == bodies.size());
    for (std::size_t i = 0; i < bodies.size(); ++i)
        CHECK(*kept.blocks[i].der == std::string_view(bodies[i]));
}

TEST_CASE("cert_object: a PEM body the decoder refuses leaves its base64 text and the partial decode wiped",
          "[cert_object][wipe]") {
    const yuzu::test::WipeProbe probe;
    // good characters, then ones the decoder refuses: bytes were decoded before it gave up
    const auto scan = cert::scan_pem_relatives("-----BEGIN X509 CRL-----\nQUJDREVG@@@@\n-----END X509 CRL-----\n");
    REQUIRE(scan.blocks.size() == 1);
    CHECK_FALSE(scan.blocks[0].der.has_value());
    CHECK(yuzu::test::WipeProbe::count() >= 2); // the control: the text block and the decode's block were both held
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

// ---- the read budget ----

namespace {

/// `n` certificate blocks of a three-octet body.
std::string small_blocks(const std::string& label, std::size_t n) {
    std::string out;
    for (std::size_t i = 0; i < n; ++i)
        out += pem(label, "abc");
    return out;
}

cert::Budget limited(cert::BudgetLimits limits, cert::Budget::StopFn stop = {}) {
    return cert::Budget(limits, {}, std::nullopt, std::move(stop));
}

} // namespace

TEST_CASE("cert_object: the PEM framing admits each accepted block to the budget and keeps the blocks framed before a refusal",
          "[cert_object][budget]") {
    // the cap is the budget's one cap on objects: cap blocks are framed whole, one more is refused
    auto exact = cert::production_budget({});
    const auto at_cap = cert::scan_pem(small_blocks("CERTIFICATE", cert::kMaxCertsPerSource), exact);
    CHECK(at_cap.blocks.size() == cert::kMaxCertsPerSource);
    CHECK_FALSE(at_cap.cut);
    CHECK(exact.ok());
    auto over = cert::production_budget({});
    const auto past = cert::scan_pem(small_blocks("CERTIFICATE", cert::kMaxCertsPerSource + 1), over);
    CHECK(past.blocks.size() == cert::kMaxCertsPerSource);
    CHECK(past.cut);
    CHECK(over.stopped() == cert::BudgetStop::objects);
    CHECK(cert::budget_reason(over.stopped()) == "resource_exhausted");
    // a block with no END line is held (as a block with no body), so it counts against the cap too
    auto malformed = limited({.objects = 2});
    const auto bare = cert::scan_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----BEGIN CERTIFICATE-----\nAAAA\n"
                                     "-----BEGIN CERTIFICATE-----\nAAAA\n",
                                     malformed);
    CHECK(bare.blocks.size() == 2);
    CHECK(bare.cut);
    // the relatives scan spends the same budget
    auto relatives = limited({.objects = 2});
    const auto crls = cert::scan_pem_relatives(small_blocks("X509 CRL", 3), relatives);
    CHECK(crls.blocks.size() == 2);
    CHECK(crls.cut);
    CHECK(relatives.stopped() == cert::BudgetStop::objects);
}

TEST_CASE("cert_object: every BEGIN marker is a step, whatever its label, so a run of blocks the scan skips is bounded",
          "[cert_object][budget]") {
    auto steps = limited({.steps = 3});
    const auto scan = cert::scan_pem(small_blocks("PRIVATE KEY", 6), steps);
    CHECK(scan.blocks.empty());
    CHECK(scan.other_blocks == 3); // three markers stepped, the fourth refused
    CHECK(scan.cut);
    CHECK(steps.stopped() == cert::BudgetStop::steps);
    CHECK(steps.steps() == 3);
    // the control: a budget with room for every marker counts them all and is not cut
    auto roomy = limited({.steps = 6});
    const auto whole = cert::scan_pem(small_blocks("PRIVATE KEY", 6), roomy);
    CHECK(whole.other_blocks == 6);
    CHECK_FALSE(whole.cut);
}

TEST_CASE("cert_object: the action's stop ends the PEM framing and a refused body is never held",
          "[cert_object][budget][wipe]") {
    const std::string text = small_blocks("CERTIFICATE", 4);
    int asked = 0;
    auto stopped = limited({}, [&] { return ++asked > 2; });
    const auto scan = cert::scan_pem(text, stopped);
    CHECK(scan.blocks.size() == 2); // the first two markers were stepped before the stop turned true
    CHECK(scan.cut);
    CHECK(stopped.stopped() == cert::BudgetStop::stop);
    CHECK(cert::budget_reason(stopped.stopped()) == "deadline_exceeded");
    // a body whose octets the budget refuses is asked about before any buffer is made for it
    const yuzu::test::WipeProbe probe;
    auto tight = limited({.bytes = 10});
    const auto refused = cert::scan_pem(pem("CERTIFICATE", std::string(48, 'Q')), tight);
    CHECK(refused.blocks.empty());
    CHECK(refused.cut);
    CHECK(tight.stopped() == cert::BudgetStop::bytes);
    CHECK(yuzu::test::WipeProbe::count() == 0); // neither the base64 text nor a decode was held
}

TEST_CASE("cert_object: a body over the object limit is hashed in a window and never held, and one at the limit is decoded",
          "[cert_object][budget][wipe]") {
    std::string body(20'000, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>(i % 251);
    const std::string expected = cert::object_id(bytes_of(body));
    const std::string text = pem("CERTIFICATE", body, "\r\n"); // white space is not part of the body
    {
        // the limit sits under the body: it is named by its id and length, and no block of its size was allocated
        const yuzu::test::WipeProbe probe;
        auto budget = limited({.object = 8'000});
        const auto scan = cert::scan_pem(text, budget);
        REQUIRE(scan.blocks.size() == 1);
        CHECK_FALSE(scan.blocks[0].der.has_value());
        REQUIRE(scan.blocks[0].oversize.has_value());
        CHECK(scan.blocks[0].oversize->id == expected); // the id the whole body would have
        CHECK(scan.blocks[0].oversize->octets == body.size());
        CHECK(scan.blocks[0].length == text.size() - 2); // to the end of the END line, not past its line break
        // one window of base64 text and one decode per window (26,668 characters, 4,096 to a window): never the body whole
        CHECK(yuzu::test::WipeProbe::count() == 1 + 7);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    // exactly at the limit: decoded and held; one octet over: only its identity
    for (const std::size_t extra : {std::size_t{0}, std::size_t{1}, std::size_t{2}}) { // 0, 1 and 2 padding characters
        const std::string raw = body.substr(0, 19'999 - extra);
        auto at = limited({.object = raw.size()});
        const auto held = cert::scan_pem(pem("CERTIFICATE", raw), at);
        REQUIRE(held.blocks.size() == 1);
        REQUIRE(held.blocks[0].der.has_value());
        CHECK(*held.blocks[0].der == std::string_view(raw));
        CHECK_FALSE(held.blocks[0].oversize.has_value());
        auto under = limited({.object = raw.size() - 1});
        const auto named = cert::scan_pem(pem("CERTIFICATE", raw), under);
        REQUIRE(named.blocks.size() == 1);
        CHECK_FALSE(named.blocks[0].der.has_value());
        REQUIRE(named.blocks[0].oversize.has_value());
        CHECK(named.blocks[0].oversize->id == cert::object_id(bytes_of(raw)));
        CHECK(named.blocks[0].oversize->octets == raw.size());
    }
}

TEST_CASE("cert_object: an oversize body whose base64 text fills whole windows and ends in padding keeps its identity",
          "[cert_object][budget]") {
    // 4,096 characters to a window: a body of 3,071 or 3,070 octets is one full window ending in = or ==, and 6,143 or
    // 6,142 octets are two
    for (const std::size_t octets : {std::size_t{3'071}, std::size_t{3'070}, std::size_t{6'143}, std::size_t{6'142}}) {
        INFO(octets);
        std::string body(octets, '\0');
        for (std::size_t i = 0; i < body.size(); ++i)
            body[i] = static_cast<char>(i % 251);
        const std::string text = pem("CERTIFICATE", body);
        auto budget = limited({.object = 2'000});
        const auto scan = cert::scan_pem(text, budget);
        REQUIRE(scan.blocks.size() == 1);
        CHECK_FALSE(scan.blocks[0].der.has_value());
        REQUIRE(scan.blocks[0].oversize.has_value());
        CHECK(scan.blocks[0].oversize->id == cert::object_id(bytes_of(body)));
        CHECK(scan.blocks[0].oversize->octets == body.size());
        CHECK_FALSE(scan.cut);
    }
}

TEST_CASE("cert_object: an oversize body that is not strict base64 is a malformed block, not an identity",
          "[cert_object][budget]") {
    std::string b64 = yuzu::shared::base64_encode(std::string(20'000, 'x'));
    const auto framed = [&](const std::string& body_text) {
        auto budget = limited({.object = 8'000});
        return cert::scan_pem("-----BEGIN CERTIFICATE-----\n" + body_text + "\n-----END CERTIFICATE-----\n", budget);
    };
    const auto good = framed(b64); // the control: the same text, well formed, has an identity
    REQUIRE(good.blocks.size() == 1);
    CHECK(good.blocks[0].oversize.has_value());
    std::string bad_char = b64;
    bad_char[15'000] = '@'; // in the last window
    CHECK_FALSE(framed(bad_char).blocks.at(0).oversize.has_value());
    std::string early_padding = b64;
    early_padding[4'095] = '='; // the last character of the first window: padding only ends a body
    const auto early = framed(early_padding);
    REQUIRE(early.blocks.size() == 1);
    CHECK_FALSE(early.blocks[0].oversize.has_value());
    CHECK_FALSE(early.blocks[0].der.has_value());
    std::string ragged = b64;
    ragged.pop_back(); // not a whole number of groups
    CHECK_FALSE(framed(ragged).blocks.at(0).oversize.has_value());
}

// ---- a window of an oversize body ----

namespace {

struct Oversize {
    std::string text;
    cert::PemOversize id;
};

/// `text` is scanned under an object limit of `limit` and its one block is oversize.
Oversize oversize_of(std::string text, std::size_t limit) {
    auto budget = limited({.object = limit});
    const auto scan = cert::scan_pem(text, budget);
    REQUIRE(scan.blocks.size() == 1);
    REQUIRE(scan.blocks[0].oversize.has_value());
    return {std::move(text), *scan.blocks[0].oversize};
}

std::string window_text(const Oversize& o, std::uint64_t offset, std::size_t max) {
    const auto w = cert::decode_pem_window(o.text, o.id.body_from, o.id.body_to, offset, max);
    REQUIRE(w.has_value());
    return std::string(reinterpret_cast<const char*>(w->data()), w->size());
}

} // namespace

TEST_CASE("cert_object: the windows of a 5 MiB PEM body are the body, byte for byte, and hash to its id",
          "[cert_object][pieces]") {
    std::string body(5u << 20, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>((i * 7 + (i >> 11)) & 0xFF);
    const auto scan_text = pem("CERTIFICATE", body, "\r\n");
    const auto scan = cert::scan_pem(scan_text);
    REQUIRE(scan.blocks.size() == 1);
    REQUIRE(scan.blocks[0].oversize.has_value());
    const auto& ov = *scan.blocks[0].oversize;
    CHECK(ov.id == cert::object_id(bytes_of(body)));
    CHECK(ov.octets == body.size());
    CHECK(scan_text.substr(0, ov.body_from) == "-----BEGIN CERTIFICATE-----"); // the body's text runs from the BEGIN dashes
    CHECK(scan_text.substr(ov.body_to).starts_with("-----END CERTIFICATE-----"));

    std::string joined;
    for (std::uint64_t off = 0; off < ov.octets; off += cert::kPieceBytes) {
        const auto w = cert::decode_pem_window(scan_text, ov.body_from, ov.body_to, off, cert::kPieceBytes);
        REQUIRE(w.has_value());
        CHECK(w->size() == (std::min<std::uint64_t>)(cert::kPieceBytes, ov.octets - off));
        joined.append(reinterpret_cast<const char*>(w->data()), w->size());
    }
    CHECK((joined == body));
    CHECK(cert::object_id(bytes_of(joined)) == ov.id);
}

TEST_CASE("cert_object: a window of a PEM body is the same whatever its line width, line ending and alignment",
          "[cert_object][pieces]") {
    std::string body(20'000, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>(i % 251);
    const auto lf = oversize_of(pem("CERTIFICATE", body), 8'000);
    const auto crlf = oversize_of(pem("CERTIFICATE", body, "\r\n"), 8'000);
    // one line, and a block whose line breaks fall inside every decode window
    std::string one_line = "-----BEGIN CERTIFICATE-----\n" + yuzu::shared::base64_encode(body) + "\n-----END CERTIFICATE-----\n";
    const auto flat = oversize_of(std::move(one_line), 8'000);
    // offsets that do not fall on a group of three octets or a 4,096-character window (3,072 octets), and lengths across them
    for (const std::uint64_t off : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{3071}, std::uint64_t{3072},
                                    std::uint64_t{3073}, std::uint64_t{6144}, std::uint64_t{19'999}}) {
        for (const std::size_t max : {std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{3073}, std::size_t{9000}}) {
            INFO(off << " " << max);
            const std::string expected = body.substr(off, max);
            CHECK(window_text(lf, off, max) == expected);
            CHECK(window_text(crlf, off, max) == expected);
            CHECK(window_text(flat, off, max) == expected);
        }
    }
    // the end of the body: a window past its last octet is cut there, one that starts there is empty, one past it is refused
    CHECK(window_text(lf, 19'990, 100) == body.substr(19'990));
    CHECK(window_text(lf, 20'000, 100).empty());
    CHECK_FALSE(cert::decode_pem_window(lf.text, lf.id.body_from, lf.id.body_to, 20'001, 100).has_value());
    CHECK(window_text(lf, 100, 0).empty());
}

TEST_CASE("cert_object: a window of a PEM body refuses what hash_pem_body refuses", "[cert_object][pieces]") {
    const std::string b64 = yuzu::shared::base64_encode(std::string(20'000, 'x'));
    const auto decode = [&](const std::string& body_text) {
        return cert::decode_pem_window(body_text, 0, body_text.size(), 0, 100);
    };
    REQUIRE(decode(b64).has_value()); // the control: the same text, well formed
    std::string bad_char = b64;
    bad_char[15'000] = '@'; // past the window asked for: the whole body is still checked
    CHECK_FALSE(decode(bad_char).has_value());
    std::string early_padding = b64;
    early_padding[4'095] = '=';
    CHECK_FALSE(decode(early_padding).has_value());
    std::string ragged = b64;
    ragged.pop_back();
    CHECK_FALSE(decode(ragged).has_value());
}
