/**
 * test_cert_der.cpp -- the pure DER reader and certificate walk of agents/shared/cert_der.hpp. No
 * libcrypto: every expected value below was read off the fixture with the tool that generated it and
 * pinned (tests/unit/cert_corpus_fixtures.hpp records each vector's generating commands).
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - reader: accepting an indefinite length, a length past the limit, a tag over three octets or a header
 *    cut short fails the refusal table; nesting past 32 being accepted fails the depth case.
 *  - tbs span: taking any other range than the whole tbsCertificate TLV changes the pinned SHA-256.
 *  - value spans: a span that is off by the header length, or taken from the wrong TLV, fails the
 *    bytes-equal checks (extension values, name attribute values, GeneralNames, every field).
 *  - extension records: skipping a failed typed decode, or stopping at the first, fails the odd-extensions
 *    case; a decode that throws away the record of a failed one fails the same case.
 *  - recovery: a walk that reads past its framed object into the next one fails the corrupt-then-good case.
 *  - decoders: each of the value decoders (OID, time, string, IP, DN escaping) fails its own table when its
 *    rule changes; a leap second, month 13, a non-minimal OID and a lone surrogate must each stay refused.
 *  - sweep: every prefix of a certificate, and every single byte of it flipped, walks without a crash, an
 *    exception or a span outside the object (sanitized on the Linux leg).
 *  - opening check (an object over 4 MiB): a head that is accepted although it is cut before the validity
 *    period or thisUpdate, or a length that is not the head's whole object, or an object that is a key, a
 *    request or the other relative, fails the opening cases; the check agreeing with `certificate_shaped`
 *    fails if it drifts from the walk.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_der.hpp>
#include <cert_revocation.hpp>
#include <sha256.hpp>

#include "cert_corpus_fixtures.hpp"
#include "cert_request_fixtures.hpp"
#include "cert_revocation_fixtures.hpp"

#include <algorithm>
#include <initializer_list>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace der = yuzu::shared::cert::der;
namespace corpus = yuzu::test::certcorpus;

namespace {

using namespace std::string_literals;
using Bytes = std::vector<unsigned char>;

Bytes from_hex(const std::string& h) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

std::span<const unsigned char> sp(const Bytes& b) {
    return {b.data(), b.size()};
}

std::vector<std::string> values(const cert::CertWalk& w, std::string_view key) {
    std::vector<std::string> out;
    for (const auto& f : w.fields)
        if (f.key == key)
            out.push_back(f.value);
    return out;
}

std::string only(const cert::CertWalk& w, std::string_view key) {
    const auto v = values(w, key);
    REQUIRE(v.size() == 1);
    return v.front();
}

std::string sha256_of(std::span<const unsigned char> b) {
    yuzu::shared::Sha256 h;
    h.update(b.data(), b.size());
    return h.hex_digest();
}

std::string bytes_at(const Bytes& b, cert::Span s) {
    return std::string(b.begin() + static_cast<std::ptrdiff_t>(s.off),
                       b.begin() + static_cast<std::ptrdiff_t>(s.off + s.len));
}

using Values = std::vector<std::string>;

// ---- synthetic DER builders (cert_corpus_fixtures.hpp) ----

using corpus::cat;
using corpus::cn_attr;
using corpus::oid_of;
using corpus::plain_ext;
using corpus::san_ext;
using corpus::synthetic_cert;
using corpus::tlv;

std::size_t records_of(const cert::CertWalk& w) {
    return w.fields.size() + w.names.size() + w.sans.size() + w.exts.size();
}

Bytes repeated(const Bytes& one, std::size_t n) {
    Bytes out;
    out.reserve(one.size() * n);
    for (std::size_t i = 0; i < n; ++i)
        out.insert(out.end(), one.begin(), one.end());
    return out;
}

} // namespace

TEST_CASE("cert_der: a truncated, overlong, indefinite or too-deep TLV is refused without reading out of bounds",
          "[cert_der]") {
    const auto refused = [](std::initializer_list<unsigned char> raw) {
        const Bytes b(raw);
        return !der::read(sp(b), 0, b.size()).has_value();
    };
    CHECK(refused({}));                                  // nothing
    CHECK(refused({0x30}));                              // no length
    CHECK(refused({0x30, 0x82, 0x01}));                  // length octets cut short
    CHECK(refused({0x30, 0x05, 0x01}));                  // length past the buffer
    CHECK(refused({0x30, 0x80, 0x00, 0x00}));            // indefinite length
    CHECK(refused({0x30, 0x85, 0, 0, 0, 0, 1, 0}));      // a length wider than four octets
    CHECK(refused({0x1f, 0x81, 0x81, 0x81, 0x01, 0x00})); // a tag number of four octets
    CHECK(refused({0x1f}));                              // a high tag cut short

    const Bytes zero{0x30, 0x00};
    const auto t = der::read(sp(zero), 0, zero.size());
    REQUIRE(t.has_value());
    CHECK(t->content_len == 0);

    // the enclosing limit, not the buffer, bounds a child
    const Bytes two{0x04, 0x03, 'a', 'b', 'c'};
    CHECK_FALSE(der::read(sp(two), 0, 4).has_value());
    CHECK(der::read(sp(two), 0, 5).has_value());

    // a non-minimal length is read and recorded
    const Bytes ber{0x04, 0x81, 0x01, 'x'};
    const auto b = der::read(sp(ber), 0, ber.size());
    REQUIRE(b.has_value());
    CHECK_FALSE(b->minimal);
    CHECK(b->content_len == 1);

    // nesting: 32 levels are read, 33 are refused
    const auto nested = [](int levels) {
        Bytes inner{0x05, 0x00};
        for (int i = 0; i < levels; ++i) {
            Bytes outer{0x30, static_cast<unsigned char>(inner.size())};
            outer.insert(outer.end(), inner.begin(), inner.end());
            if (inner.size() > 127)
                return Bytes{}; // keep the lengths one octet
            inner = outer;
        }
        return inner;
    };
    const Bytes n32 = nested(32), n33 = nested(33);
    REQUIRE_FALSE(n32.empty());
    REQUIRE_FALSE(n33.empty());
    CHECK(der::check_structure(sp(n32), 0, n32.size()).ok);
    CHECK_FALSE(der::check_structure(sp(n33), 0, n33.size()).ok);

    // a zero-length object frames but is not a certificate
    CHECK(der::frame_object(sp(zero)) == std::optional<std::size_t>{2});
    const auto w = cert::walk_certificate(sp(zero));
    CHECK(w.framed);
    CHECK_FALSE(w.complete);
    CHECK(w.error == "tbs");
    CHECK_FALSE(der::frame_object({}).has_value());
    CHECK_FALSE(cert::walk_certificate({}).framed);
}

TEST_CASE("cert_der: the tbsCertificate span of a fixture hashes to the known value", "[cert_der]") {
    struct Row {
        const std::string* hex;
        const char* tbs_sha256;
    };
    // computed independently with python hashlib over the first child of the outer SEQUENCE
    const Row rows[] = {
        {&corpus::kRsaLeafHex, "a1b5a3480404d3d09c1b20345328628928f7a34c6acdbea7724a2fc5379e5671"},
        {&corpus::kEcCaHex, "d3860a0cf652fb2a07674f5065c4746af24be747906e6c5768a5eedb32327374"},
        {&corpus::kExoticExtsHex, "ad3c0e8901fc3f303fce4c2214efad72a7c92cb373df660ac6ff3fd6128c71ec"},
    };
    for (const auto& r : rows) {
        const Bytes b = from_hex(*r.hex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(sha256_of(sp(b).subspan(w.tbs.off, w.tbs.len)) == r.tbs_sha256);
        CHECK(only(w, "x509.tbs_sha256") == r.tbs_sha256);
        CHECK(b[w.tbs.off] == 0x30);
        CHECK(w.tbs.off + w.tbs.len < b.size());
        CHECK(sha256_of(sp(b).subspan(w.spki.off, w.spki.len)) == only(w, "x509.spki_sha256"));
    }
}

TEST_CASE("cert_der: the span of every value lies inside the object and equals the known bytes", "[cert_der]") {
    const Bytes b = from_hex(corpus::kRsaLeafHex);
    const auto w = cert::walk_certificate(sp(b));
    REQUIRE(w.complete);
    REQUIRE(w.object_len == b.size());

    // every span the walk reports is inside the object
    for (const auto& f : w.fields)
        if (f.span) {
            INFO("field " << f.key);
            CHECK(f.span->off + f.span->len <= b.size());
        }
    for (const auto& e : w.exts)
        CHECK(e.value.off + e.value.len <= b.size());

    // fields whose value is the bytes' own spelling
    CHECK(bytes_at(b, *std::ranges::find(w.fields, "x509.serial.raw", &cert::Field::key)->span) == "\x00\xa1\xb2\xc3\xd4\xe5\xf6"s);
    for (const auto& f : w.fields) {
        if (!f.span)
            continue;
        if (f.key == "x509.ian" || f.key == "x509.ext.netscape.comment" ||
            f.key.starts_with("x509.ext.aia.") || f.key.starts_with("x509.ext.sia.") ||
            f.key.starts_with("x509.ext.cdp.name") || f.key == "x509.ext.policy.cps") {
            // a text value read from IA5 bytes is those bytes, except where it is another encoding
            if (f.value.find('=') == std::string::npos && f.value.find(',') == std::string::npos &&
                f.value.find(':') == std::string::npos) {
                INFO("field " << f.key << " = " << f.value);
                CHECK(bytes_at(b, *f.span) == f.value);
            }
        }
        if (f.type == cert::FieldType::bytes && f.key != "x509.key.params" && f.key != "x509.sig_alg.params" &&
            f.key != "x509.tbs_sig_alg.params") {
            INFO("field " << f.key);
            CHECK(f.value == der::hex(sp(b).subspan(f.span->off, f.span->len)));
        }
    }
    // extension values: the content of each extnValue OCTET STRING, a DER object of its own
    REQUIRE(w.exts.size() == 14);
    for (const auto& e : w.exts) {
        INFO("extension " << e.oid);
        const auto inner = der::read(sp(b), e.value.off, e.value.off + e.value.len);
        REQUIRE(inner.has_value());
        CHECK(inner->end() == e.value.off + e.value.len);
    }
    // name attribute values: UTF-8 or printable bytes are the text
    for (const auto& n : w.names) {
        if (n.string_type == "utf8" || n.string_type == "printable" || n.string_type == "ia5") {
            INFO("attribute " << n.oid << " " << n.value);
            CHECK(bytes_at(b, n.span) == n.value);
        }
    }
    // general names: the span of a dNSName, e-mail, URI and RID is its content
    for (const auto& s : w.sans) {
        if (s.type == "dns" || s.type == "email" || s.type == "uri") {
            INFO("san " << s.value);
            CHECK(bytes_at(b, s.span) == s.value);
        }
        if (s.type == "ip" && s.value == "192.0.2.7")
            CHECK(bytes_at(b, s.span) == "\xc0\x00\x02\x07"s);
    }
    // the DN fields carry the span of the whole Name content
    const auto subject = std::ranges::find(w.fields, "x509.subject_name", &cert::Field::key);
    REQUIRE(subject != w.fields.end());
    const auto name = der::read(sp(b), subject->span->off, subject->span->off + subject->span->len);
    REQUIRE(name.has_value());
    CHECK(name->content_len > 0);
}

TEST_CASE("cert_der: a typical leaf is decoded field by field", "[cert_der]") {
    const Bytes b = from_hex(corpus::kRsaLeafHex);
    const auto w = cert::walk_certificate(sp(b));
    REQUIRE(w.complete);
    CHECK(w.notes.empty());
    CHECK(w.subject == "1.2.840.113549.1.9.1=#160f6f7073406578616d706c652e636f6d,CN=leaf.example.com,OU=Platform,"
                       "O=Example Ltd,L=London,ST=Greater London,C=GB");
    CHECK(w.issuer == "CN=Example RSA CA,O=Example Ltd,C=GB");
    CHECK(w.not_before == "2025-01-01T00:00:00Z");
    CHECK(w.not_after == "2035-01-01T00:00:00Z");
    CHECK(w.not_before_epoch == std::optional<std::int64_t>{1735689600});
    CHECK(w.key_bits == std::optional<std::size_t>{2048});
    CHECK_FALSE(w.self_issued);
    CHECK(only(w, "x509.version") == "3");
    CHECK(only(w, "x509.serial") == "A1B2C3D4E5F6");
    CHECK(only(w, "x509.serial.raw") == "00a1b2c3d4e5f6");
    CHECK(only(w, "x509.sig_alg") == "1.2.840.113549.1.1.11");
    CHECK(only(w, "x509.tbs_sig_alg") == "1.2.840.113549.1.1.11");
    CHECK(only(w, "x509.sig_alg.params") == "0500");
    CHECK(only(w, "x509.not_before.encoding") == "utctime");
    CHECK(only(w, "x509.not_before.raw") == "250101000000Z");
    CHECK(only(w, "x509.key.rsa.exponent") == "65537");
    CHECK(only(w, "x509.key.bits") == "2048");
    CHECK(only(w, "x509.ext.basic_constraints.ca") == "false");
    CHECK(values(w, "x509.ext.key_usage") == Values{"digital_signature", "key_encipherment"});
    CHECK(values(w, "x509.ext.eku") ==
          Values{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3"});
    CHECK(values(w, "x509.san") ==
          Values{"leaf.example.com", "*.example.com", "192.0.2.7", "2001:db8::1", "ops@example.com",
                 "https://example.com/id", "1.2.3.4", "1.3.6.1.4.1.311.20.2.3=user@example.com",
                 "O=Dir Org,CN=Dir Name"});
    CHECK(values(w, "x509.ian") == Values{"https://ca.example.com"});
    CHECK(values(w, "x509.ext.cdp.name") ==
          Values{"http://crl.example.com/ca.crl", "ldap://dir.example.com/cn=ca"});
    CHECK(values(w, "x509.ext.freshest_crl.name") == Values{"http://crl.example.com/delta.crl"});
    CHECK(values(w, "x509.ext.aia.ocsp") == Values{"http://ocsp.example.com"});
    CHECK(values(w, "x509.ext.aia.ca_issuers") == Values{"http://ca.example.com/ca.cer"});
    CHECK(values(w, "x509.ext.sia.ca_repository") == Values{"http://repo.example.com/"});
    CHECK(values(w, "x509.ext.sia.time_stamping") == Values{"http://tsa.example.com"});
    CHECK(values(w, "x509.ext.policy") == Values{"1.2.3.4.5", "1.2.3.4.7"});
    CHECK(values(w, "x509.ext.policy.cps") == Values{"http://example.com/cps"});
    CHECK(values(w, "x509.ext.policy.notice_text") == Values{"Test notice"});
    CHECK(values(w, "x509.ext.policy.notice_org") == Values{"Example Ltd"});
    CHECK(values(w, "x509.ext.netscape.comment") == Values{"issued for tests"});
    CHECK(values(w, "x509.ext.netscape.cert_type") == Values{"ssl_client", "ssl_server", "smime"});
    CHECK(values(w, "x509.ext.aki.issuer") == Values{"CN=Example RSA CA,O=Example Ltd,C=GB"});
    REQUIRE(w.exts.size() == 14);
    CHECK(w.exts[0].oid == "2.5.29.19");
    CHECK(w.exts[0].critical);
    CHECK(w.exts[1].oid == "2.5.29.15");
    CHECK_FALSE(w.exts[2].critical);
    for (const auto& e : w.exts)
        CHECK(e.decode == cert::DecodeStatus::ok);
    for (std::size_t i = 0; i < w.exts.size(); ++i)
        CHECK(w.exts[i].order == i);
    // names: 7 subject attributes, 3 issuer attributes, in order, each in its own RDN
    REQUIRE(w.names.size() == 10);
    CHECK(w.names[0].which == "issuer");
    CHECK(w.names[0].value == "GB");
    CHECK(w.names[0].string_type == "printable");
    CHECK(w.names[9].which == "subject");
    CHECK(w.names[9].oid == "1.2.840.113549.1.9.1");
    CHECK(w.names[9].string_type == "ia5");
    CHECK(w.names[9].rdn == 6);
}

TEST_CASE("cert_der: an Ed25519, an RSA-PSS and a post-quantum key keep their algorithm facts", "[cert_der]") {
    {
        const Bytes b = from_hex(corpus::kEd25519Hex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(only(w, "x509.key.alg_oid") == "1.3.101.112");
        CHECK(only(w, "x509.key.bits") == "256");
        CHECK(only(w, "x509.key.public").size() == 64);
        CHECK(values(w, "x509.key.params").empty());
    }
    {
        const Bytes b = from_hex(corpus::kRsaPssHex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        for (const char* prefix : {"x509.sig_alg", "x509.tbs_sig_alg", "x509.key"}) {
            const std::string p(prefix);
            INFO(p);
            CHECK(only(w, p + ".pss.hash") == "2.16.840.1.101.3.4.2.2"); // SHA-384
            CHECK(only(w, p + ".pss.mgf") == "1.2.840.113549.1.1.8");
            CHECK(only(w, p + ".pss.mgf_hash") == "2.16.840.1.101.3.4.2.2");
            CHECK(only(w, p + ".pss.salt_length") == "48");
            CHECK(only(w, p + ".pss.trailer") == "1"); // the default: no span
        }
        CHECK(only(w, "x509.key.bits") == "2048");
        const auto trailer = std::ranges::find(w.fields, "x509.sig_alg.pss.trailer", &cert::Field::key);
        CHECK_FALSE(trailer->span.has_value());
        const auto salt = std::ranges::find(w.fields, "x509.sig_alg.pss.salt_length", &cert::Field::key);
        REQUIRE(salt->span.has_value());
        CHECK(b[salt->span->off] == 48);
    }
    {
        const Bytes b = from_hex(corpus::kMlDsa44Hex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(only(w, "x509.key.alg_oid") == "2.16.840.1.101.3.4.3.17");
        CHECK(values(w, "x509.key.bits").empty()); // an algorithm this reader has no size rule for
        CHECK(only(w, "x509.key.public").size() == 1312 * 2);
        CHECK(only(w, "x509.signature").size() == 2420 * 2);
        CHECK(w.key_alg_oid == w.sig_alg_oid);
    }
}

TEST_CASE("cert_der: EC, explicit-parameter EC and DSA keys give their size by the group order or p", "[cert_der]") {
    {
        const auto b = from_hex(corpus::kEcCaHex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(only(w, "x509.key.ec.curve_oid") == "1.2.840.10045.3.1.7");
        CHECK(only(w, "x509.key.ec.explicit") == "false");
        CHECK(only(w, "x509.key.bits") == "256");
        CHECK(w.self_issued);
    }
    {
        const auto b = from_hex(corpus::kExoticExtsHex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(only(w, "x509.key.ec.curve_oid") == "1.3.132.0.34");
        CHECK(only(w, "x509.key.bits") == "384");
    }
    {
        const auto b = from_hex(corpus::kEcExplicitHex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(only(w, "x509.key.ec.explicit") == "true");
        CHECK(values(w, "x509.key.ec.curve_oid").empty());
        CHECK(only(w, "x509.key.bits") == "384"); // explicit parameters: the bit length of the order INTEGER
        CHECK(only(w, "x509.key.params").size() > 100);
    }
    {
        const auto b = from_hex(corpus::kDsa1024Hex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(only(w, "x509.key.bits") == "1024");
    }
}

TEST_CASE("cert_der: the constraint-type and exotic extensions decode to their typed fields", "[cert_der]") {
    {
        const auto b = from_hex(corpus::kEcCaHex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(only(w, "x509.ext.basic_constraints.ca") == "true");
        CHECK(only(w, "x509.ext.basic_constraints.path_len") == "3");
        CHECK(values(w, "x509.ext.key_usage") == Values{"key_cert_sign", "crl_sign"});
        CHECK(values(w, "x509.ext.name_constraints.permitted") ==
              Values{".example.com", "192.0.2.0/255.255.255.0", ".example.com"});
        CHECK(values(w, "x509.ext.name_constraints.excluded") ==
              Values{"bad.example.com", "2001:db8::/ffff:ffff::"});
        CHECK(only(w, "x509.ext.policy_constraints.require_explicit") == "2");
        CHECK(only(w, "x509.ext.policy_constraints.inhibit_mapping") == "1");
        CHECK(only(w, "x509.ext.inhibit_any_policy") == "3");
        CHECK(only(w, "x509.ext.policy_mapping.issuer_domain") == "1.2.3.4.5");
        CHECK(only(w, "x509.ext.policy_mapping.subject_domain") == "1.2.3.4.6");
        CHECK(only(w, "x509.ext.policy") == "2.5.29.32.0");
    }
    {
        const auto b = from_hex(corpus::kExoticExtsHex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        for (const auto& e : w.exts) {
            INFO(e.oid);
            CHECK(e.decode == cert::DecodeStatus::ok);
        }
        CHECK(values(w, "x509.ext.qc.statement") ==
              Values{"0.4.0.1862.1.1", "0.4.0.1862.1.6", "0.4.0.1862.1.5", "0.4.0.1862.1.3"});
        CHECK(values(w, "x509.ext.qc.type") == Values{"0.4.0.1862.1.6.2"});
        CHECK(values(w, "x509.ext.qc.pds_url") == Values{"https://example.com/pds.pdf"});
        CHECK(values(w, "x509.ext.qc.pds_language") == Values{"en"});
        CHECK(values(w, "x509.ext.qc.retention_years") == Values{"10"});
        CHECK(only(w, "x509.ext.ms_template.name") == "WebServer");
        CHECK(only(w, "x509.ext.ms_template.oid") == "1.3.6.1.4.1.311.21.8.1.2");
        CHECK(only(w, "x509.ext.ms_template.major_version") == "100");
        CHECK(only(w, "x509.ext.ms_template.minor_version") == "3");
        CHECK(values(w, "x509.ext.ms_app_policy") == Values{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"});
        CHECK(only(w, "x509.ext.ms_ca_version.cert_index") == "5");
        CHECK(only(w, "x509.ext.ms_ca_version.key_index") == "2");
        CHECK(only(w, "x509.ext.ms_sid") == "S-1-5-21-1111-2222-3333-1001");
        CHECK(only(w, "x509.ext.ct_poison") == "true");
        CHECK(values(w, "x509.ext.sct.version") == Values{"0", "0"});
        CHECK(values(w, "x509.ext.sct.log_id") == Values{std::string(64, 'a'), std::string(64, 'b')});
        CHECK(values(w, "x509.ext.sct.timestamp") == Values{"2023-11-14T22:13:20Z", "2023-11-14T22:13:21Z"});
        CHECK(values(w, "x509.ext.sct.signature_algorithm") == Values{"sha256/ecdsa", "sha256/ecdsa"});
        CHECK(values(w, "x509.ext.subject_dir_attr") ==
              Values{"1.3.6.1.5.5.7.9.1=#180f31393830303130313132303030305a", "1.3.6.1.5.5.7.9.3=GB"});
        CHECK(values(w, "x509.ext.tls_feature") == Values{"5", "17"});
        CHECK(only(w, "x509.ext.pkup.not_before") == "2025-01-01T00:00:00Z");
        CHECK(only(w, "x509.ext.pkup.not_after") == "2030-01-01T00:00:00Z");
        // the SCT's own bytes are the span of its log id
        const auto log = std::ranges::find(w.fields, "x509.ext.sct.log_id", &cert::Field::key);
        REQUIRE(log->span.has_value());
        CHECK(bytes_at(b, *log->span) == std::string(32, '\xaa'));
        // the critical flag and the order are kept
        CHECK(w.exts[6].oid == "1.3.6.1.4.1.11129.2.4.3");
        CHECK(w.exts[6].critical);
    }
}

TEST_CASE("cert_der: extension records of a certificate with a bad or unknown extension are kept in order",
          "[cert_der]") {
    const Bytes b = from_hex(corpus::kOddExtensionsHex);
    const auto w = cert::walk_certificate(sp(b));
    REQUIRE(w.complete);
    REQUIRE(w.exts.size() == 2);
    CHECK(w.exts[0].oid == "2.5.29.19");
    CHECK(w.exts[0].decode == cert::DecodeStatus::failed); // its value is not a SEQUENCE
    CHECK(w.exts[0].critical);
    CHECK(w.exts[1].oid == "1.2.3.4.5.6.7");
    CHECK(w.exts[1].decode == cert::DecodeStatus::raw); // no decoder: OID, order and value span kept
    CHECK(bytes_at(b, w.exts[1].value) == "\x0c\x05hello"s);
    CHECK(values(w, "x509.ext.basic_constraints.ca").empty());
}

TEST_CASE("cert_der: a certificate that is not well formed keeps what was read and says where it stopped",
          "[cert_der]") {
    // a negative serial, an empty serial, trailing bytes, a duplicate extension and BER lengths are kept
    // with a note, and the fields before and after them are still read
    const struct {
        const std::string* hex;
        const char* note;
    } kept[] = {
        {&corpus::kNegativeSerialHex, "negative_serial"}, {&corpus::kEmptySerialHex, "empty_serial"},
        {&corpus::kTrailingBytesHex, "trailing_bytes"},   {&corpus::kDuplicateExtHex, "duplicate_extension"},
        {&corpus::kBerLengthHex, "ber"},                  {&corpus::kV1Hex, "v1"},
    };
    for (const auto& k : kept) {
        const Bytes b = from_hex(*k.hex);
        const auto w = cert::walk_certificate(sp(b));
        INFO(k.note);
        CHECK(w.complete);
        CHECK(std::ranges::find(w.notes, k.note) != w.notes.end());
        CHECK_FALSE(values(w, "x509.not_after").empty());
        CHECK_FALSE(values(w, "x509.signature").empty());
    }
    {
        const Bytes b = from_hex(corpus::kTrailingBytesHex);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(w.object_len == b.size() - 3);
    }
    {
        // a certificate whose time does not parse: unknown, never a date
        const Bytes b = from_hex(corpus::kBadExpiryHex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(w.not_after == "unknown");
        CHECK_FALSE(w.not_after_epoch.has_value());
        CHECK(only(w, "x509.not_after") == "unknown");
        CHECK(only(w, "x509.not_after.raw") == "251301000000Z");
        const auto f = std::ranges::find(w.fields, "x509.not_after", &cert::Field::key);
        CHECK(f->type == cert::FieldType::text);
        CHECK(std::ranges::find(w.fields, "x509.not_before", &cert::Field::key)->type == cert::FieldType::time);
    }
    {
        // a long value is carried by its span, which holds the whole value
        const Bytes b = from_hex(corpus::kLongSanHex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        const auto san = std::ranges::find(w.fields, "x509.san", &cert::Field::key);
        REQUIRE(san != w.fields.end());
        CHECK(san->value.size() > 4096);
        REQUIRE(san->span.has_value());
        CHECK(bytes_at(b, *san->span) == san->value);
    }
    {
        const Bytes b = from_hex(corpus::kManySansHex);
        CHECK(b.size() < 4096);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(w.sans.size() == 100);
        CHECK(w.sans[99].value == "h099.example.com");
        CHECK(w.sans[99].index == 99);
    }
}

TEST_CASE("cert_der: a certificate that breaks after its validity is certificate-shaped, a key, request or CRL is not",
          "[cert_der]") {
    // shaped: the opening is read through the validity period, however the walk then ends
    const struct {
        const char* what;
        Bytes bytes;
        std::string error; // where the walk stopped, empty when it did not
    } shaped[] = {
        {"a whole certificate", from_hex(corpus::kRsaLeafHex), ""},
        {"an extension whose OID is not an OID", from_hex(corpus::kBrokenExtensionHex), "extension_oid"},
        {"an extension that overruns its parent", from_hex(corpus::kOverrunExtensionHex), "extension"},
        {"an extension that is not a SEQUENCE", synthetic_cert(tlv(0x04, Bytes{0})), "extension"},
    };
    for (const auto& c : shaped) {
        INFO(c.what);
        const auto w = cert::walk_certificate(sp(c.bytes));
        CHECK(w.framed);
        CHECK(w.through_validity);
        CHECK(w.certificate_shaped());
        CHECK(w.error == c.error);
        CHECK(w.complete == c.error.empty());
    }
    {
        const auto w = cert::walk_certificate(sp(from_hex(corpus::kOverrunExtensionHex)));
        CHECK(std::ranges::find(w.notes, "malformed_structure") != w.notes.end());
        CHECK_FALSE(values(w, "x509.not_after").empty()); // what was read before the break is kept
    }

    // not shaped: every key encoding stops before the validity period, whatever label framed it
    const Bytes algid = tlv(0x30, oid_of({0x2B, 0x65, 0x70}));
    const Bytes int0 = tlv(0x02, Bytes{0});
    const Bytes name = tlv(0x30, tlv(0x31, cn_attr()));
    const Bytes time = tlv(0x17, Bytes{'2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'});
    const Bytes sig = tlv(0x03, Bytes(65, 0x22));
    const Bytes spki = tlv(0x30, cat({algid, tlv(0x03, Bytes(33, 0x11))}));
    const Bytes pbes2 = oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D});
    const struct {
        const char* what;
        Bytes bytes;
        std::string error;
    } other[] = {
        {"PKCS#8", tlv(0x30, cat({int0, algid, tlv(0x04, tlv(0x04, Bytes(32, 0x33)))})), "tbs"},
        {"PKCS#1", tlv(0x30, cat({int0, tlv(0x02, Bytes(129, 0x7F)), tlv(0x02, Bytes{1, 0, 1})})), "tbs"},
        {"SEC1", tlv(0x30, cat({tlv(0x02, Bytes{1}), tlv(0x04, Bytes(32, 0x44)), tlv(0xA0, oid_of({0x2B, 0x65, 0x70}))})), "tbs"},
        {"PKCS#12", tlv(0x30, cat({tlv(0x02, Bytes{3}), tlv(0x30, cat({pbes2, tlv(0xA0, Bytes{})})), tlv(0x30, Bytes{})})), "tbs"},
        {"encrypted PKCS#8", tlv(0x30, cat({tlv(0x30, cat({pbes2, tlv(0x30, Bytes{})})), tlv(0x04, Bytes(48, 0x55))})), "serial"},
        {"a certification request", tlv(0x30, cat({tlv(0x30, cat({int0, name, spki, tlv(0xA0, Bytes{})})), algid, sig})),
         "tbs_signature_algorithm"},
        {"a version 2 CRL", tlv(0x30, cat({tlv(0x30, cat({tlv(0x02, Bytes{1}), algid, name, time, time})), algid, sig})), "validity"},
        {"a version 1 CRL", tlv(0x30, cat({tlv(0x30, cat({algid, name, time, time})), algid, sig})), "serial"},
    };
    for (const auto& c : other) {
        INFO(c.what);
        const auto w = cert::walk_certificate(sp(c.bytes));
        CHECK(w.framed);
        CHECK_FALSE(w.through_validity);
        CHECK_FALSE(w.certificate_shaped());
        CHECK(w.error == c.error);
    }
}

TEST_CASE("cert_der: a corrupt object followed by a good one: the walk recovers at the next object", "[cert_der]") {
    Bytes corrupt = from_hex(corpus::kRsaCaHex);
    // the serial's tag (0x02) becomes an OCTET STRING: the framing is intact, the structure is not
    const auto serial = der::read(sp(corrupt), 4, corrupt.size());
    REQUIRE(serial.has_value());
    const Bytes good = from_hex(corpus::kEcCaHex);
    // find the serial TLV: first INTEGER inside the tbs
    std::size_t at = 0;
    for (std::size_t i = 4; i + 2 < corrupt.size(); ++i)
        if (corrupt[i] == 0x02 && corrupt[i + 1] == 0x14) { // the 20-octet serial
            at = i;
            break;
        }
    REQUIRE(at != 0);
    corrupt[at] = 0x04;
    Bytes bundle = corrupt;
    bundle.insert(bundle.end(), good.begin(), good.end());

    std::size_t off = 0;
    std::vector<cert::CertWalk> walks;
    while (off < bundle.size()) {
        const auto rest = sp(bundle).subspan(off);
        const auto len = der::frame_object(rest);
        REQUIRE(len.has_value());
        walks.push_back(cert::walk_certificate(rest.first(*len)));
        off += *len;
    }
    REQUIRE(walks.size() == 2);
    CHECK_FALSE(walks[0].complete);
    CHECK(walks[0].error == "serial");
    CHECK(walks[1].complete);
    CHECK(only(walks[1], "x509.serial") == "7");
}

TEST_CASE("cert_der: every prefix of a certificate and every flipped byte walks without leaving the object",
          "[cert_der]") {
    const Bytes full = from_hex(corpus::kExoticExtsHex);
    const auto check = [](std::span<const unsigned char> bytes) {
        const auto w = cert::walk_certificate(bytes);
        for (const auto& f : w.fields)
            if (f.span)
                CHECK(f.span->off + f.span->len <= bytes.size());
        for (const auto& e : w.exts)
            CHECK(e.value.off + e.value.len <= bytes.size());
        for (const auto& n : w.names)
            CHECK(n.span.off + n.span.len <= bytes.size());
        for (const auto& s : w.sans)
            CHECK(s.span.off + s.span.len <= bytes.size());
        CHECK(w.tbs.off + w.tbs.len <= bytes.size());
    };
    for (std::size_t n = 0; n <= full.size(); ++n)
        check(sp(full).first(n));
    for (std::size_t i = 0; i < full.size(); ++i) {
        Bytes flipped = full;
        flipped[i] ^= 0xFF;
        check(sp(flipped));
    }
}

TEST_CASE("cert_der: OID, integer and time values decode to their canonical text", "[cert_der]") {
    CHECK(der::oid_to_string(sp(from_hex("550403"))) == std::optional<std::string>{"2.5.4.3"});
    CHECK(der::oid_to_string(sp(from_hex("2a864886f70d01010b"))) ==
          std::optional<std::string>{"1.2.840.113549.1.1.11"});
    // an arc wider than 64 bits (the UUID arc), and a first arc of 2
    CHECK(der::oid_to_string(sp(from_hex("6983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776"))) ==
          std::optional<std::string>{"2.25.329800735698586629295641978511506172918"});
    CHECK_FALSE(der::oid_to_string({}).has_value());
    CHECK_FALSE(der::oid_to_string(sp(from_hex("2a86"))).has_value());       // truncated
    CHECK_FALSE(der::oid_to_string(sp(from_hex("2a808001"))).has_value());   // a leading 0x80 octet
    CHECK_FALSE(der::oid_to_string(sp(from_hex(std::string(60, '8') + "01"))).has_value()); // too long an arc

    CHECK(der::canonical_hex(sp(from_hex("00a1b2"))) == "A1B2");
    CHECK(der::canonical_hex(sp(from_hex("05"))) == "5");
    CHECK(der::canonical_hex(sp(from_hex("0000"))) == "0");
    CHECK(der::canonical_hex({}) == "0");
    CHECK(der::bit_length(der::magnitude(sp(from_hex("00ff")))) == 8);
    CHECK(der::bit_length(der::magnitude(sp(from_hex("0100")))) == 9);
    CHECK(der::small_int(sp(from_hex("ff"))) == std::optional<std::int64_t>{-1});
    CHECK(der::small_int(sp(from_hex("010001"))) == std::optional<std::int64_t>{65537});
    CHECK_FALSE(der::small_int(sp(from_hex("010203040506070809"))).has_value());

    const auto time = [](std::uint32_t tag, const char* text) {
        const std::string s(text);
        const Bytes b(s.begin(), s.end());
        return der::parse_time(tag, sp(b));
    };
    CHECK(time(der::kUtcTime, "250101000000Z")->rfc3339 == "2025-01-01T00:00:00Z");
    CHECK(time(der::kUtcTime, "490101000000Z")->rfc3339 == "2049-01-01T00:00:00Z");
    CHECK(time(der::kUtcTime, "500101000000Z")->rfc3339 == "1950-01-01T00:00:00Z");
    CHECK(time(der::kGenTime, "20500229000000Z") == std::nullopt);              // 2050 is not a leap year
    CHECK(time(der::kGenTime, "20240229235959Z")->rfc3339 == "2024-02-29T23:59:59Z");
    CHECK(time(der::kGenTime, "99991231235959Z")->epoch == 253402300799);
    CHECK(time(der::kUtcTime, "251301000000Z") == std::nullopt);               // month 13
    CHECK(time(der::kUtcTime, "250101000060Z") == std::nullopt);               // a leap second
    CHECK(time(der::kUtcTime, "2501010000Z") == std::nullopt);                 // no seconds
    CHECK(time(der::kUtcTime, "250101000000+0100") == std::nullopt);           // not UTC
    CHECK(time(der::kUtcTime, "25010100000aZ") == std::nullopt);               // not a digit
    CHECK(time(der::kGenTime, "20250101000000.5Z") == std::nullopt);           // a fraction is not DER
    CHECK(der::rfc3339_from_epoch(0) == "1970-01-01T00:00:00Z");
    CHECK(der::rfc3339_from_epoch(-1) == "1969-12-31T23:59:59Z");
}

TEST_CASE("cert_der: strings are converted by their type and refused when invalid for it", "[cert_der]") {
    const auto conv = [](std::uint32_t tag, const std::string& hex) { return der::to_utf8(tag, sp(from_hex(hex))); };
    CHECK(conv(der::kUtf8, "c3a9") == std::optional<std::string>{"\xc3\xa9"});
    CHECK_FALSE(conv(der::kUtf8, "c0af").has_value());        // overlong
    CHECK_FALSE(conv(der::kUtf8, "eda080").has_value());      // a surrogate
    CHECK_FALSE(conv(der::kUtf8, "f4908080").has_value());    // above U+10FFFF
    CHECK_FALSE(conv(der::kUtf8, "c3").has_value());          // truncated
    CHECK(conv(der::kPrintable, "4742") == std::optional<std::string>{"GB"});
    CHECK_FALSE(conv(der::kPrintable, "c3a9").has_value());   // not ASCII
    CHECK(conv(der::kT61, "636166e9") == std::optional<std::string>{"caf\xc3\xa9"}); // Latin-1
    CHECK(conv(der::kBmp, "005a00eb20ac") == std::optional<std::string>{"Z\xc3\xab\xe2\x82\xac"});
    CHECK(conv(der::kBmp, "d83dde00") == std::optional<std::string>{"\xf0\x9f\x98\x80"}); // a surrogate pair
    CHECK_FALSE(conv(der::kBmp, "d83d").has_value());         // a lone high surrogate
    CHECK_FALSE(conv(der::kBmp, "de00").has_value());         // a lone low surrogate
    CHECK_FALSE(conv(der::kBmp, "005a00").has_value());       // odd length
    CHECK(conv(der::kUniversalString, "0001f600") == std::optional<std::string>{"\xf0\x9f\x98\x80"});
    CHECK_FALSE(conv(der::kUniversalString, "00110000").has_value());
    CHECK_FALSE(conv(der::kInteger, "01").has_value());
}

TEST_CASE("cert_der: addresses are written in the shortest RFC 5952 form", "[cert_der]") {
    const auto ip = [](const std::string& hex) { return der::ip_text(sp(from_hex(hex))); };
    CHECK(ip("c0000207") == "192.0.2.7");
    CHECK(ip("20010db8000000000000000000000001") == "2001:db8::1");
    CHECK(ip("00000000000000000000000000000000") == "::");
    CHECK(ip("00000000000000000000000000000001") == "::1");
    CHECK(ip("20010db8000000010000000100000001") == "2001:db8:0:1:0:1:0:1"); // single zero groups stay written
    CHECK(ip("fe800000000000000000000000000000") == "fe80::");
    CHECK(ip("20010db8000100000000000000000001") == "2001:db8:1::1");
    CHECK(ip("c0000200ffffff00") == "192.0.2.0/255.255.255.0");
    CHECK(ip("20010db8000000000000000000000000ffffffff000000000000000000000000") == "2001:db8::/ffff:ffff::");
    CHECK(ip("0102030405") == "#0102030405");
}

TEST_CASE("cert_der: names render as RFC 4514, multi-valued RDNs joined by plus, values escaped", "[cert_der]") {
    const auto render = [](const std::string& hex) {
        const Bytes b = from_hex(hex);
        const auto t = der::read(sp(b), 0, b.size());
        REQUIRE(t.has_value());
        std::string dn;
        std::vector<cert::NameAttr> attrs;
        REQUIRE(der::walk_name(sp(b), *t, "subject", &attrs, dn));
        return std::pair{dn, attrs};
    };
    {
        const auto [dn, attrs] = render("3028310b30090603550406130247423119300a06035504030c03612b62300b060355040b0c04782c2079");
        CHECK(dn == "CN=a\\+b+OU=x\\, y,C=GB"); // the last RDN first
        REQUIRE(attrs.size() == 3);
        CHECK(attrs[1].rdn == 1);
        CHECK(attrs[1].attr == 0);
        CHECK(attrs[2].rdn == 1);
        CHECK(attrs[2].attr == 1);
        CHECK(attrs[1].value == "a+b"); // the attribute value is the text, the DN is the escaped form
    }
    {
        const auto [dn, attrs] = render(
            "30623111300f06035504031e08005a006f00eb20ac3111300f060355040a1c08000000610001f600310d300b0603550408140463"
            "6166e9311b301906035504070c1220206c65616420616e6420747261696c2020310e300c06035504090c052368617368");
        CHECK(dn == "STREET=\\#hash,L=\\  lead and trail \\ ,ST=caf\xc3\xa9,O=a\xf0\x9f\x98\x80,CN=Zo\xc3\xab\xe2\x82\xac");
    }
    CHECK(der::rfc4514_escape(std::string_view("a\0b", 3)) == "a\\00b");
    CHECK(der::rfc4514_escape("<x>;\"") == "\\<x\\>\\;\\\"");
    CHECK(der::rfc4514_escape("") == "");
    // an empty name is an empty string; a malformed one does not render
    const Bytes empty{0x30, 0x00};
    std::string dn = "stale";
    CHECK(der::walk_name(sp(empty), *der::read(sp(empty), 0, 2), "issuer", nullptr, dn));
    CHECK(dn.empty());
    const Bytes not_a_set{0x30, 0x02, 0x04, 0x00}; // an RDN that is not a SET
    CHECK_FALSE(der::walk_name(sp(not_a_set), *der::read(sp(not_a_set), 0, 4), "issuer", nullptr, dn));
}

TEST_CASE("cert_der: many extensions are walked in linear time and a repeated one is noted once", "[cert_der]") {
    {
        const auto b = synthetic_cert(plain_ext());
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete); // the builder itself is a certificate the walk accepts
        CHECK(w.exts.size() == 1);
        CHECK(std::ranges::find(w.notes, "duplicate_extension") == w.notes.end());
    }
    {
        // 30,000 extensions with one OID: every one is kept in order and the repeat is noted once. The
        // repeat check is a set insert; a scan of the earlier records is quadratic (on a 65,536-extension
        // object, two billion string compares) and would not finish in this suite's budget.
        const auto b = synthetic_cert(repeated(plain_ext(), 30000));
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        CHECK(w.exts.size() == 30000);
        CHECK(std::ranges::count(w.notes, "duplicate_extension") == 1);
        CHECK(w.exts.back().order == 29999);
    }
}

TEST_CASE("cert_der: one budget caps the records of a walk, and the walk keeps what it read", "[cert_der]") {
    const auto expect_capped = [](const Bytes& b, std::string_view what) {
        INFO(what);
        const auto w = cert::walk_certificate(sp(b));
        CHECK(w.framed);
        CHECK_FALSE(w.complete);
        CHECK(w.error == "record_cap");
        CHECK(std::ranges::count(w.notes, "walk_stopped:record_cap") == 1);
        CHECK(records_of(w) <= der::kMaxWalkRecords);
        CHECK(records_of(w) > der::kMaxWalkRecords - 8); // it ran to the cap, not to the first doubt
        CHECK(w.object_len == b.size());                 // the object is framed whole: its bytes go out whole
        CHECK(w.certificate_shaped());                   // a capped certificate is delivered, never dropped
        return w;
    };
    // extension records: 70,000 one-byte extensions (700 KB)
    const auto by_ext = expect_capped(synthetic_cert(repeated(plain_ext(), 70000)), "extension records");
    CHECK(by_ext.exts.size() > 60000);
    // alternative names: a two-byte GeneralName costs a san record and a field record
    const auto by_san = expect_capped(synthetic_cert(san_ext(100000)), "alternative names");
    CHECK(by_san.sans.size() > 30000);
    CHECK(by_san.sans.size() < 40000);
    // name attributes: one multi-valued RDN of 70,000 attributes
    const auto by_name = expect_capped(synthetic_cert({}, repeated(cn_attr(), 70000)), "name attributes");
    CHECK(by_name.names.size() > 60000);
    // below the cap nothing changes: 1,000 SANs are all kept, in order
    const auto b = synthetic_cert(san_ext(1000));
    const auto w = cert::walk_certificate(sp(b));
    REQUIRE(w.complete);
    CHECK(w.sans.size() == 1000);
    CHECK(w.notes.empty());
}

TEST_CASE("cert_der: named curves of SEC 2, X9.62 and RFC 5639 have a name and a size", "[cert_der]") {
    CHECK(der::curve_order_bits("1.3.132.0.8") == 161);  // secp160r1: the order is one bit over the field
    CHECK(der::oid_name("1.3.132.0.8") == "secp160r1");
    CHECK(der::curve_order_bits("1.3.132.0.16") == 281); // sect283k1
    CHECK(der::curve_order_bits("1.3.36.3.3.2.8.1.1.1") == 160); // brainpoolP160r1
    CHECK(der::curve_order_bits("1.2.840.10045.3.1.7") == 256);
    CHECK(der::oid_name("1.2.840.10045.3.1.7") == "prime256v1");
    CHECK(der::curve_order_bits("1.2.3.4") == 0); // a curve nobody named: no size, and `x509.key.bits` absent
    for (const auto& e : der::kCurves) {
        INFO(e.oid);
        CHECK(der::oid_name(e.oid) == e.name);
        CHECK(der::curve_order_bits(e.oid) == e.order_bits);
    }
    // an OID appears once, so a name never has two sizes
    for (std::size_t i = 0; i < std::size(der::kCurves); ++i)
        for (std::size_t j = i + 1; j < std::size(der::kCurves); ++j)
            CHECK(der::kCurves[i].oid != der::kCurves[j].oid);
}

// ---- the opening check of an object over 4 MiB (x509_head_admits, crl_head_admits) ----

namespace {

namespace rv = yuzu::test::revocation_fixtures;

constexpr std::size_t kGrown = std::size_t{5} << 20;  // an object over the 4 MiB bound
constexpr std::size_t kOpening = std::size_t{1} << 20; // the part of it a check is handed

std::span<const unsigned char> opening_of(const Bytes& b) {
    return sp(b).first((std::min)(kOpening, b.size()));
}

Bytes octets(std::size_t n) {
    return Bytes(n, 0x5a);
}

const Bytes kEd25519Alg = tlv(0x30, oid_of({0x2B, 0x65, 0x70}));
const Bytes kName = tlv(0x30, tlv(0x31, cn_attr()));
const Bytes kUtcTime = tlv(0x17, Bytes{'2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'});
const Bytes kSignature = tlv(0x03, cat({Bytes{0x00}, Bytes(8, 0x22)}));

/// A certificate grown past 4 MiB by one unknown extension.
Bytes grown_certificate() {
    return synthetic_cert(tlv(0x30, cat({oid_of({0x55, 0x1D, 0x63}), tlv(0x04, octets(kGrown))})));
}

/// A CertificateList (RFC 5280) grown by one revokedCertificates list; `version` and `this_update` as given.
Bytes crl_of(const Bytes& version, const Bytes& this_update) {
    const Bytes revoked = tlv(0x30, octets(kGrown));
    return tlv(0x30, cat({tlv(0x30, cat({version, kEd25519Alg, kName, this_update, revoked})), kEd25519Alg, kSignature}));
}

Bytes sequence_of(std::initializer_list<Bytes> parts) {
    return tlv(0x30, cat(parts));
}

/// A certificate whose issuer is one RDN of `issuer_attrs` and whose other parts are the smallest ones that read as one.
Bytes certificate_with_issuer(const Bytes& issuer_attrs) {
    const Bytes spki = sequence_of({kEd25519Alg, tlv(0x03, cat({Bytes{0x00}, Bytes(32, 0x11)}))});
    const Bytes tbs = tlv(0x30, cat({tlv(0xA0, tlv(0x02, Bytes{2})), tlv(0x02, Bytes{1}), kEd25519Alg, tlv(0x30, tlv(0x31, issuer_attrs)),
                                     tlv(0x30, cat({kUtcTime, kUtcTime})), kName, spki}));
    return sequence_of({tbs, kEd25519Alg, kSignature});
}

struct OverBoundShape {
    const char* name;
    Bytes der;
};

/// Objects over 4 MiB that a source could offer as a certificate or a list: the key encodings, a request, a list, a foreign
/// SEQUENCE. Each is grown by one octet string past the bound, so its opening is a small part of it.
std::vector<OverBoundShape> over_bound_shapes() {
    const Bytes ed25519 = oid_of({0x2B, 0x65, 0x70});
    const Bytes rsa_oid = oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01});
    const Bytes pbes2 = oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D});
    const Bytes pkcs7 = oid_of({0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01});
    const Bytes spki = sequence_of({kEd25519Alg, tlv(0x03, Bytes(33, 0x11))});
    return {
        {"PKCS#8", sequence_of({tlv(0x02, Bytes{0}), tlv(0x30, ed25519), tlv(0x04, octets(kGrown))})},
        {"encrypted PKCS#8", sequence_of({sequence_of({pbes2, tlv(0x30, Bytes{})}), tlv(0x04, octets(kGrown))})},
        {"PKCS#1", sequence_of({tlv(0x02, Bytes{0}), tlv(0x02, Bytes{1, 0, 1}), tlv(0x02, octets(kGrown))})},
        {"SEC1", sequence_of({tlv(0x02, Bytes{1}), tlv(0x04, Bytes(32, 7)), tlv(0xA1, tlv(0x03, octets(kGrown)))})},
        {"PKCS#12", sequence_of({tlv(0x02, Bytes{3}), sequence_of({pkcs7, tlv(0xA0, tlv(0x04, octets(kGrown)))})})},
        {"request", sequence_of({sequence_of({tlv(0x02, Bytes{0}), kName, spki, tlv(0xA0, tlv(0x30, octets(kGrown)))}),
                                 kEd25519Alg, kSignature})},
        {"revocation list", crl_of(tlv(0x02, Bytes{1}), kUtcTime)},
        {"foreign SEQUENCE", sequence_of({tlv(0x04, octets(kGrown))})},
        {"RSA algorithm only", sequence_of({tlv(0x30, rsa_oid), tlv(0x04, octets(kGrown))})},
    };
}

} // namespace

TEST_CASE("cert_der: the opening check of a certificate is the walk's own certificate_shaped", "[cert_der][head]") {
    const std::string* const hexes[] = {
        &corpus::kRsaLeafHex,    &corpus::kRsaCaHex,          &corpus::kEcCaHex,         &corpus::kEd25519Hex,
        &corpus::kRsaPssHex,     &corpus::kMlDsa44Hex,        &corpus::kDsa1024Hex,      &corpus::kEcExplicitHex,
        &corpus::kV1Hex,         &corpus::kExoticExtsHex,     &corpus::kManySansHex,     &corpus::kLongSanHex,
        &corpus::kNegativeSerialHex, &corpus::kEmptySerialHex, &corpus::kBadExpiryHex,   &corpus::kBerLengthHex,
        &corpus::kDuplicateExtHex, &corpus::kUniqueIdsHex,    &corpus::kCdpPolicyVariantsHex,
        &corpus::kBrokenExtensionHex, &corpus::kOverrunExtensionHex, &corpus::kOddExtensionsHex,
        &corpus::kTrailingBytesHex, &corpus::kIndefiniteLengthHex};
    std::size_t admitted = 0;
    for (const auto* hex : hexes) {
        const Bytes b = from_hex(*hex);
        const auto w = cert::walk_certificate(sp(b));
        if (w.object_len != b.size()) { // a byte after the outer SEQUENCE: the length the caller names is the object's
            CHECK_FALSE(cert::x509_head_admits(sp(b), b.size()));
            CHECK(cert::x509_head_admits(sp(b).first(w.object_len), w.object_len) == w.certificate_shaped());
            continue;
        }
        INFO(b.size());
        CHECK(cert::x509_head_admits(sp(b), b.size()) == w.certificate_shaped());
        admitted += cert::x509_head_admits(sp(b), b.size()) ? 1 : 0;
    }
    CHECK(admitted >= 20); // the corpus is certificates: a check that refused them all would agree with a broken walk
}

TEST_CASE("cert_der: a certificate is admitted from its opening only once the validity period is in the head", "[cert_der][head]") {
    for (const auto* hex : {&corpus::kRsaLeafHex, &corpus::kEd25519Hex, &corpus::kV1Hex}) {
        const Bytes b = from_hex(*hex);
        const auto w = cert::walk_certificate(sp(b));
        REQUIRE(w.complete);
        const auto na = std::ranges::find(w.fields, "x509.not_after", &cert::Field::key);
        REQUIRE(na != w.fields.end());
        const std::size_t through_validity = na->span->off + na->span->len;
        for (std::size_t n = 0; n <= b.size(); ++n) {
            INFO(n);
            // a head cut at n bytes, in a buffer of exactly n bytes: a read past the head would be seen by a sanitizer
            const Bytes head(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n));
            CHECK(cert::x509_head_admits(sp(head), b.size()) == (n >= through_validity));
        }
    }
    CHECK_FALSE(cert::x509_head_admits({}, 0));
    CHECK_FALSE(cert::x509_head_admits({}, 1000));
}

TEST_CASE("cert_der: a certificate grown past 4 MiB is admitted from its opening, and only at its own length", "[cert_der][head][pieces]") {
    const Bytes b = grown_certificate();
    REQUIRE(b.size() > kGrown);
    CHECK(cert::x509_head_admits(opening_of(b), b.size()));
    CHECK_FALSE(cert::x509_head_admits(opening_of(b), b.size() - 1)); // the outer length is not the object's
    CHECK_FALSE(cert::x509_head_admits(opening_of(b), b.size() + 1));
    CHECK_FALSE(cert::crl_head_admits(opening_of(b), b.size()));
}

TEST_CASE("cert_der: a key, a request and a list over 4 MiB are not admitted as a certificate", "[cert_der][head][pieces]") {
    for (const auto& s : over_bound_shapes()) {
        INFO(s.name);
        REQUIRE(s.der.size() > kGrown);
        CHECK_FALSE(cert::x509_head_admits(opening_of(s.der), s.der.size()));
    }
}

TEST_CASE("cert_der: a head whose issuer name spends the record budget is refused, the validity period is never reached",
          "[cert_der][head]") {
    // control: an issuer of one attribute reads through the validity period
    const Bytes plain = certificate_with_issuer(cn_attr());
    CHECK(cert::walk_certificate(sp(plain)).through_validity);
    CHECK(cert::x509_head_admits(sp(plain), plain.size()));
    // an issuer of more attributes than the budget holds: the walk stops inside the name
    const Bytes spent = certificate_with_issuer(repeated(cn_attr(), der::kMaxWalkRecords + 8));
    const auto w = cert::walk_certificate(sp(spent));
    CHECK(w.error == "record_cap");
    CHECK_FALSE(w.through_validity);
    CHECK(w.certificate_shaped()); // a capped certificate within the bound is delivered
    CHECK_FALSE(cert::x509_head_admits(sp(spent), spent.size())); // a head that never reaches its validity period is not admitted
}

TEST_CASE("cert_der: a head with an indefinite length, a short head and a cut element are refused", "[cert_der][head][pieces]") {
    const Bytes b = grown_certificate();
    // 0x30 0x80 ...: an indefinite outer length
    Bytes indefinite = b;
    indefinite[1] = 0x80;
    CHECK_FALSE(cert::x509_head_admits(opening_of(indefinite), indefinite.size()));
    // a head of 0, 1 and 2 bytes
    for (std::size_t n = 0; n < 3; ++n)
        CHECK_FALSE(cert::x509_head_admits(sp(b).first(n), b.size()));
    // a head that stops inside the issuer name
    const Bytes small = synthetic_cert({});
    const auto w = cert::walk_certificate(sp(small));
    REQUIRE(w.complete);
    const auto issuer = std::ranges::find(w.fields, "x509.issuer_name", &cert::Field::key);
    REQUIRE(issuer != w.fields.end());
    CHECK_FALSE(cert::x509_head_admits(sp(small).first(issuer->span->off + issuer->span->len - 1), small.size()));
    // a head longer than the object it claims to open
    CHECK_FALSE(cert::x509_head_admits(sp(small), small.size() - 1));
}

TEST_CASE("cert_der: the opening check of a revocation list agrees with decode_crl", "[cert_der][head][pieces]") {
    for (const auto* hex : {&rv::kCrlHex, &rv::kCrlAkiIssuerHex, &rv::kCrlDeltaHex}) {
        const Bytes b = from_hex(*hex);
        REQUIRE(cert::decode_crl(sp(b)).walked_as_object);
        CHECK(cert::crl_head_admits(sp(b), b.size()));
        CHECK_FALSE(cert::x509_head_admits(sp(b), b.size())); // a list is not a certificate
    }
    // what is not a list: a certificate, a request, the other relatives, a foreign SEQUENCE
    for (const auto* hex : {&rv::kCaCertHex, &rv::kOcspHex, &corpus::kRsaLeafHex, &corpus::kEd25519Hex,
                            &yuzu::test::certrequest::kRealCsrHex}) {
        const Bytes b = from_hex(*hex);
        CHECK_FALSE(cert::crl_head_admits(sp(b), b.size()));
    }
    // over 4 MiB, from the opening alone: the list is admitted and every key encoding, the request and the foreign SEQUENCE are not
    for (const auto& s : over_bound_shapes()) {
        INFO(s.name);
        REQUIRE(s.der.size() > kGrown);
        CHECK(cert::crl_head_admits(opening_of(s.der), s.der.size()) == (std::string_view(s.name) == "revocation list"));
    }
    // a list needs its time: cut before thisUpdate it is refused, cut after it is admitted
    const Bytes crl = from_hex(rv::kCrlHex);
    std::size_t admitted_from = 0;
    for (std::size_t n = 0; n <= crl.size(); ++n)
        if (cert::crl_head_admits(sp(crl).first(n), crl.size())) {
            admitted_from = n;
            break;
        }
    REQUIRE(admitted_from > 0);
    CHECK(admitted_from < crl.size() / 2); // the opening is a small part of the list
    for (std::size_t n = admitted_from; n <= crl.size(); ++n)
        CHECK(cert::crl_head_admits(sp(crl).first(n), crl.size()));
    // the version is 1 or absent, never another value
    CHECK(cert::crl_head_admits(opening_of(crl_of(tlv(0x02, Bytes{1}), kUtcTime)), crl_of(tlv(0x02, Bytes{1}), kUtcTime).size()));
    const Bytes v1 = crl_of(Bytes{}, kUtcTime);
    CHECK(cert::crl_head_admits(opening_of(v1), v1.size()));
    const Bytes v_zero = crl_of(tlv(0x02, Bytes{0}), kUtcTime);
    CHECK_FALSE(cert::crl_head_admits(opening_of(v_zero), v_zero.size()));
    const Bytes v_three = crl_of(tlv(0x02, Bytes{3}), kUtcTime);
    CHECK_FALSE(cert::crl_head_admits(opening_of(v_three), v_three.size()));
    // thisUpdate is a time with a real date
    const Bytes bad_time = crl_of(tlv(0x02, Bytes{1}), tlv(0x17, Bytes{'2', '6', '1', '3', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'}));
    CHECK_FALSE(cert::crl_head_admits(opening_of(bad_time), bad_time.size()));
    const Bytes not_a_time = crl_of(tlv(0x02, Bytes{1}), tlv(0x04, Bytes{1}));
    CHECK_FALSE(cert::crl_head_admits(opening_of(not_a_time), not_a_time.size()));
    // an indefinite length, a head of 0, 1 and 2 bytes, a length that is not the object's
    Bytes indefinite = v1;
    indefinite[1] = 0x80;
    CHECK_FALSE(cert::crl_head_admits(opening_of(indefinite), indefinite.size()));
    for (std::size_t n = 0; n < 3; ++n)
        CHECK_FALSE(cert::crl_head_admits(sp(v1).first(n), v1.size()));
    CHECK_FALSE(cert::crl_head_admits(opening_of(v1), v1.size() + 1));
    CHECK_FALSE(cert::crl_head_admits(opening_of(v1), v1.size() - 1));
}
