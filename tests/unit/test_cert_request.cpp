/**
 * test_cert_request.cpp -- decode_csr and decode_attr_cert of agents/shared/cert_request.hpp. Pure. The real
 * request and the builders are in tests/unit/cert_request_fixtures.hpp (the card certificate decoder, and the
 * check that each decoder refuses the other kinds' valid objects, are in test_cert_cvc.cpp).
 *
 * MUTATION NOTES (each rule's line was removed in turn and the named case went red):
 *  - the object is one SEQUENCE and nothing after it (`frame`: the tag test and `t->end() != b.size()`): "a request
 *    and an attribute certificate are refused when ...: trailing byte, wrong outer tag, indefinite length, every prefix".
 *  - the depth cap (`check_structure` in `frame`): "nesting past 32".
 *  - the object bound (`kMaxObjectBytes` in `frame`) and the value bound (`values_bounded`): "bounds".
 *  - the signed object's three parts and the signature algorithm and bits reading (`signed_parts`): "framing".
 *  - request: version 0 only; the subject a Name; a SubjectPublicKeyInfo that reads (`spki_reads`); the attributes
 *    a [0] constructed value; each attribute SEQUENCE { OID, SET }; each extension SEQUENCE { OID, [BOOLEAN of one
 *    octet], OCTET STRING }; a subjectAltName that reads: "csr: each rule".
 *  - request: the count of attributes and of alternative names taken from the record budget before a record is
 *    kept: "bounds".
 *  - request: only the extensionRequest is entered, so a challengePassword value reaches no member: "csr challenge
 *    password never reaches a row".
 *  - attribute certificate: version 2 only, a serial that is an INTEGER, the inner signature algorithm reading,
 *    the issuer the v2Form's first GeneralNames (a v1Form is refused), the holder's forms in order and once each
 *    and well formed, the validity two real GeneralizedTimes, the attributes each SEQUENCE { OID, SET }, a tail of
 *    at most a unique id and extensions: "ac: each rule".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_request.hpp>

#include "cert_request_fixtures.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace fx = yuzu::test::certrequest;
using fx::Bytes;
using fx::cat;
using fx::tlv;
using Values = std::vector<std::string>;

namespace {

cert::ObjectRecord csr_of(const Bytes& b) {
    return cert::decode_csr({b.data(), b.size()});
}

cert::ObjectRecord ac_of(const Bytes& b) {
    return cert::decode_attr_cert({b.data(), b.size()});
}

bool accepted(const cert::ObjectRecord& r) {
    return r.decode == cert::DecodeStatus::ok && r.walked_as_certificate;
}

/// Refused: a failed decode that is not a certificate and carries nothing of the object but its id.
bool refused(const cert::ObjectRecord& r) {
    return r.decode == cert::DecodeStatus::failed && !r.walked_as_certificate && r.id.size() == 64 && r.subject.empty() &&
           r.issuer.empty() && r.not_before.empty() && r.not_after.empty() && r.key_alg.empty() && r.sig_alg.empty() &&
           !r.key_bits && r.notes.empty() && r.fields.empty() && r.exts.empty() && r.names.empty() && r.sans.empty();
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

/// Every member of a record, as text, for a search.
std::string everything(const cert::ObjectRecord& r) {
    std::ostringstream os;
    os << r.id << '|' << r.subject << '|' << r.issuer << '|' << r.not_before << '|' << r.not_after << '|' << r.key_alg
       << '|' << r.sig_alg << '|' << (r.key_bits ? *r.key_bits : 0);
    for (const auto& n : r.notes)
        os << '|' << n;
    for (const auto& f : r.fields)
        os << '|' << f.key << '|' << f.value;
    for (const auto& e : r.exts)
        os << '|' << e.oid;
    for (const auto& n : r.names)
        os << '|' << n.which << '|' << n.oid << '|' << n.string_type << '|' << n.value;
    for (const auto& s : r.sans)
        os << '|' << s.which << '|' << s.type << '|' << s.value;
    return os.str();
}

/// Every proper prefix, each in an allocation of exactly its size, so a read past its end is a sanitizer finding.
template <class Decode>
void every_prefix_is_refused(const Bytes& whole, Decode decode) {
    for (std::size_t n = 0; n < whole.size(); ++n) {
        const Bytes prefix(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(n));
        INFO("prefix of " << n << " bytes");
        CHECK(refused(decode(prefix)));
    }
}

/// `b` with one byte replaced.
Bytes with_byte(Bytes b, std::size_t at, unsigned char v) {
    b.at(at) = v;
    return b;
}

fx::CsrParts csr_with_attributes(const Bytes& attribute_list) {
    fx::CsrParts p;
    p.attributes = tlv(0xA0, attribute_list);
    return p;
}

} // namespace

TEST_CASE("csr: a real request decodes field by field", "[cert_request]") {
    const Bytes der = fx::from_hex(fx::kRealCsrHex);
    const auto r = csr_of(der);
    CHECK(accepted(r));
    CHECK(r.id == "4137458a92136f9728459981a26e21d02389014776046a08fa39a0100847db8f");
    CHECK(r.subject == "CN=csr.example.com,O=Example Ltd,C=GB");
    CHECK(r.issuer.empty());
    CHECK(r.not_before.empty());
    CHECK(r.not_after.empty());
    CHECK(r.key_alg == "ecPublicKey");
    CHECK(r.key_bits == std::optional<std::size_t>{256});
    CHECK(r.sig_alg == "ecdsa-with-SHA256");
    CHECK(r.notes.empty());
    CHECK(r.exts.empty());

    // exactly the two keys the decoder defines, with the number of attributes (the challengePassword and the
    // extensionRequest) and the PKCS#10 version
    REQUIRE(r.fields.size() == 2);
    CHECK(only(r, "csr.version") == "1");
    CHECK(only(r, "csr.attributes") == "2");
    CHECK(r.fields[0].type == cert::FieldType::integer);
    CHECK(r.fields[0].span == std::optional<cert::Span>{cert::Span{10, 1}});

    REQUIRE(r.names.size() == 3);
    CHECK(r.names[0].oid == "2.5.4.6");
    CHECK(r.names[0].value == "GB");
    CHECK(r.names[1].oid == "2.5.4.10");
    CHECK(r.names[1].value == "Example Ltd");
    CHECK(r.names[2].oid == "2.5.4.3");
    CHECK(r.names[2].value == "csr.example.com");

    REQUIRE(r.sans.size() == 4);
    const std::vector<std::pair<std::string, std::string>> expected = {
        {"dns", "csr.example.com"}, {"dns", "www.example.com"}, {"ip", "192.0.2.7"}, {"email", "ops@example.com"}};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        CHECK(r.sans[i].which == "subject");
        CHECK(r.sans[i].index == i);
        CHECK(r.sans[i].type == expected[i].first);
        CHECK(r.sans[i].value == expected[i].second);
    }
}

TEST_CASE("csr challenge password never reaches a row", "[cert_request]") {
    const Bytes der = fx::from_hex(fx::kRealCsrHex);
    // the sentinel is in the request, as the value of the first attribute
    const auto at = std::search(der.begin(), der.end(), fx::kChallengeSentinel.begin(), fx::kChallengeSentinel.end());
    REQUIRE(at != der.end());

    const auto r = csr_of(der);
    REQUIRE(accepted(r));
    const std::string text = everything(r);
    CHECK(text.find(fx::kChallengeSentinel) == std::string::npos);
    CHECK(text.find("SENTINEL") == std::string::npos);
    // nor in a hex spelling, nor as the challengePassword attribute's OID
    const auto hex = cert::der::hex({reinterpret_cast<const unsigned char*>(fx::kChallengeSentinel.data()),
                                     fx::kChallengeSentinel.size()});
    CHECK(text.find(hex) == std::string::npos);
    CHECK(text.find("1.2.840.113549.1.9.7") == std::string::npos);

    // a request that holds only the challengePassword is a request with one attribute and no name
    fx::CsrParts p = csr_with_attributes(fx::attribute(fx::oid_challenge_password(), tlv(0x0C, fx::bytes_of(fx::kChallengeSentinel))));
    const auto only_password = csr_of(fx::csr(p));
    REQUIRE(accepted(only_password));
    CHECK(everything(only_password).find("SENTINEL") == std::string::npos);
    CHECK(only(only_password, "csr.attributes") == "1");
    CHECK(only_password.sans.empty());
}

TEST_CASE("csr: the builder's request decodes, and a request with no attributes does too", "[cert_request]") {
    const auto r = csr_of(fx::csr());
    CHECK(accepted(r));
    CHECK(r.subject == "CN=req.example.com");
    CHECK(only(r, "csr.attributes") == "2");
    REQUIRE(r.sans.size() == 1);
    CHECK(r.sans[0].value == "req.example.com");

    fx::CsrParts none;
    none.attributes = tlv(0xA0, Bytes{});
    const auto empty = csr_of(fx::csr(none));
    CHECK(accepted(empty));
    CHECK(only(empty, "csr.attributes") == "0");
    CHECK(empty.sans.empty());

    // an empty subject is a request (the names are in the alternative name)
    fx::CsrParts anonymous;
    anonymous.subject = tlv(0x30, Bytes{});
    const auto no_subject = csr_of(fx::csr(anonymous));
    CHECK(accepted(no_subject));
    CHECK(no_subject.subject.empty());
}

TEST_CASE("csr: each rule", "[cert_request]") {
    const auto refuses = [](const fx::CsrParts& p) { return refused(csr_of(fx::csr(p))); };

    SECTION("version 0 only") {
        fx::CsrParts p;
        p.version = tlv(0x02, Bytes{1});
        CHECK(refuses(p));
        p.version = tlv(0x04, Bytes{0}); // not an INTEGER
        CHECK(refuses(p));
    }
    SECTION("the subject is a Name") {
        fx::CsrParts p;
        p.subject = tlv(0x30, tlv(0x02, Bytes{1})); // an RDN is a SET
        CHECK(refuses(p));
        p.subject = tlv(0x04, Bytes{});
        CHECK(refuses(p));
    }
    SECTION("the key info reads") {
        fx::CsrParts p;
        p.spki = tlv(0x30, tlv(0x30, fx::oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}))); // no bit string
        CHECK(refuses(p));
        p.spki = tlv(0x30, cat({tlv(0x30, Bytes{}), fx::bit_string(4)})); // an algorithm with no OID
        CHECK(refuses(p));
        p.spki = tlv(0x30, cat({tlv(0x30, fx::oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01})), fx::bit_string(4), tlv(0x05, Bytes{})}));
        CHECK(refuses(p)); // a third element
        const Bytes alg = tlv(0x30, fx::oid_of({0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}));
        p.spki = tlv(0x31, cat({alg, fx::bit_string(4)})); // a SET
        CHECK(refuses(p));
        p.spki = tlv(0x10, cat({alg, fx::bit_string(4)})); // a primitive SEQUENCE
        CHECK(refuses(p));
        p.spki = tlv(0x30, Bytes{}); // no parts
        CHECK(refuses(p));
        p.spki = tlv(0x30, cat({alg, tlv(0x03, Bytes{0x08, 0x01})})); // a bit string of eight unused bits
        CHECK(refuses(p));
    }
    SECTION("a part missing from the request info") {
        const std::vector<Bytes fx::CsrParts::*> order = {&fx::CsrParts::version, &fx::CsrParts::subject, &fx::CsrParts::spki,
                                                          &fx::CsrParts::attributes};
        for (std::size_t keep = 0; keep < order.size(); ++keep) {
            fx::CsrParts p;
            for (std::size_t i = keep; i < order.size(); ++i)
                (p.*order[i]).clear();
            INFO("parts kept: " << keep);
            CHECK(refuses(p));
        }
    }
    SECTION("the request info and the signed parts are constructed SEQUENCEs") {
        const Bytes valid = fx::csr();
        const std::size_t info_at = valid[1] >= 0x80 ? 2 + (valid[1] & 0x7Fu) : 2; // the first octet inside the outer header
        CHECK(refused(csr_of(with_byte(valid, info_at, 0x10)))); // the request info, primitive
        CHECK(refused(csr_of(with_byte(valid, info_at, 0x31)))); // a SET
    }
    SECTION("the attributes are [0], constructed, and present") {
        fx::CsrParts p;
        p.attributes = tlv(0x31, Bytes{}); // a universal SET
        CHECK(refuses(p));
        p.attributes = Bytes{0x80, 0x00}; // [0] primitive
        CHECK(refuses(p));
        p.attributes.clear(); // absent
        CHECK(refuses(p));
        p.attributes = cat({tlv(0xA0, Bytes{}), tlv(0xA0, Bytes{})}); // a fifth element of the request info
        CHECK(refuses(p));
    }
    SECTION("each attribute is SEQUENCE { OID, SET }") {
        CHECK(refuses(csr_with_attributes(tlv(0x30, cat({fx::oid_unstructured_name(), tlv(0x0C, Bytes{'u'})})))));    // value not a SET
        CHECK(refuses(csr_with_attributes(tlv(0x30, cat({tlv(0x0C, Bytes{'u'}), tlv(0x31, Bytes{})})))));              // type not an OID
        CHECK(refuses(csr_with_attributes(tlv(0x30, fx::oid_unstructured_name()))));                                  // no values
        CHECK(refuses(csr_with_attributes(tlv(0x04, Bytes{1}))));                                                      // not a SEQUENCE
        CHECK(refuses(csr_with_attributes(tlv(0x30, cat({fx::oid_unstructured_name(), tlv(0x31, Bytes{}), tlv(0x05, Bytes{})}))))); // a third part
        CHECK(refuses(csr_with_attributes(tlv(0x31, cat({fx::oid_unstructured_name(), tlv(0x31, Bytes{})}))))); // a SET
        CHECK(refuses(csr_with_attributes(tlv(0x10, cat({fx::oid_unstructured_name(), tlv(0x31, Bytes{})}))))); // a primitive SEQUENCE
        CHECK(refuses(csr_with_attributes(tlv(0x30, cat({fx::oid_unstructured_name(), tlv(0x11, Bytes{})}))))); // a primitive SET of values
        CHECK(!refuses(csr_with_attributes(tlv(0x30, cat({fx::oid_unstructured_name(), tlv(0x31, Bytes{})}))))); // the valid form
    }
    SECTION("each extension is SEQUENCE { OID, [BOOLEAN of one octet], OCTET STRING }") {
        const Bytes names = fx::dns_name("a.example.com");
        const Bytes oid = fx::oid_san();
        const Bytes value = tlv(0x04, tlv(0x30, names));
        const auto with_extension = [&](const Bytes& extension) { return csr_with_attributes(fx::extension_request(extension)); };
        CHECK(!refuses(with_extension(tlv(0x30, cat({oid, tlv(0x01, Bytes{0xFF}), value}))))); // critical, valid
        CHECK(refuses(with_extension(tlv(0x30, cat({oid, tlv(0x01, Bytes{0xFF, 0xFF}), value})))));
        CHECK(refuses(with_extension(tlv(0x30, cat({oid, tlv(0x04, tlv(0x30, names)), tlv(0x05, Bytes{})})))));
        CHECK(refuses(with_extension(tlv(0x30, cat({tlv(0x0C, Bytes{'x'}), value}))))); // OID not an OID
        CHECK(refuses(with_extension(tlv(0x30, cat({oid, tlv(0x0C, Bytes{'x'})}))))); // value not an OCTET STRING
        CHECK(refuses(with_extension(tlv(0x30, cat({oid, value, tlv(0x05, Bytes{})}))))); // a part after the value
        CHECK(refuses(with_extension(tlv(0x04, Bytes{1})))); // not a SEQUENCE
        CHECK(refuses(with_extension(tlv(0x31, cat({oid, value}))))); // a SET
        CHECK(refuses(with_extension(tlv(0x10, cat({oid, value}))))); // a primitive SEQUENCE
        CHECK(refuses(with_extension(tlv(0x30, Bytes{})))); // no parts
        CHECK(refuses(with_extension(tlv(0x30, oid)))); // no value
        CHECK(refuses(with_extension(tlv(0x30, cat({oid, tlv(0x24, tlv(0x30, names))}))))); // a constructed OCTET STRING
        CHECK(refuses(csr_with_attributes(fx::attribute(fx::oid_extension_request(), tlv(0x31, Bytes{}))))); // Extensions that are a SET
        CHECK(refuses(csr_with_attributes(fx::attribute(fx::oid_extension_request(), tlv(0x10, Bytes{}))))); // and a primitive SEQUENCE
        CHECK(refuses(csr_with_attributes(fx::attribute(fx::oid_extension_request(), tlv(0x04, Bytes{})))));  // not Extensions
    }
    SECTION("a subjectAltName reads") {
        const auto with_names = [&](const Bytes& san_value) {
            return csr_with_attributes(fx::extension_request(tlv(0x30, cat({fx::oid_san(), tlv(0x04, san_value)}))));
        };
        CHECK(!refuses(with_names(tlv(0x30, fx::dns_name("a.example.com")))));
        CHECK(refuses(with_names(tlv(0x04, fx::dns_name("a.example.com")))));         // not a SEQUENCE
        CHECK(refuses(with_names(tlv(0x30, tlv(0x04, Bytes{1})))));                   // a name that is not context-tagged
        CHECK(refuses(with_names(tlv(0x30, tlv(0xA4, tlv(0x30, tlv(0x04, Bytes{}))))))); // a directoryName that is no Name
        CHECK(refuses(with_names(cat({tlv(0x30, fx::dns_name("a.example.com")), tlv(0x05, Bytes{})})))); // a part after the names
    }
    SECTION("the signature algorithm and the signature read") {
        fx::CsrParts p;
        p.sig_alg = tlv(0x04, Bytes{1});
        CHECK(refuses(p));
        p.sig_alg = tlv(0x30, Bytes{}); // no OID
        CHECK(refuses(p));
        p = {};
        p.signature = tlv(0x04, Bytes{1, 2}); // not a BIT STRING
        CHECK(refuses(p));
        p.signature = tlv(0x03, Bytes{0x08, 0x01}); // eight unused bits
        CHECK(refuses(p));
        p = {};
        p.signature.clear();
        CHECK(refuses(p));
        p = {};
        p.tail = tlv(0x05, Bytes{}); // a fourth part of the request
        CHECK(refuses(p));
    }
}

TEST_CASE("csr and ac are refused when the object is not exactly one SEQUENCE", "[cert_request]") {
    struct Kind {
        const char* name;
        Bytes valid;
        cert::ObjectRecord (*decode)(const Bytes&);
    };
    const std::vector<Kind> kinds = {{"csr", fx::csr(), csr_of}, {"ac", fx::attr_cert(), ac_of}};
    for (const auto& k : kinds) {
        INFO(k.name);
        REQUIRE(accepted(k.decode(k.valid)));

        Bytes trailing = k.valid;
        trailing.push_back(0x00);
        CHECK(refused(k.decode(trailing)));

        CHECK(refused(k.decode(with_byte(k.valid, 0, 0x31)))); // SET, not SEQUENCE
        CHECK(refused(k.decode(with_byte(k.valid, 0, 0x10)))); // SEQUENCE, not constructed
        CHECK(refused(k.decode({})));

        // the outer length in the indefinite form, closed by an end-of-contents
        Bytes indefinite{0x30, 0x80};
        const std::size_t header = k.valid[1] >= 0x80 ? 2 + (k.valid[1] & 0x7Fu) : 2;
        indefinite.insert(indefinite.end(), k.valid.begin() + static_cast<std::ptrdiff_t>(header), k.valid.end());
        indefinite.insert(indefinite.end(), {0x00, 0x00});
        CHECK(refused(k.decode(indefinite)));

        every_prefix_is_refused(k.valid, k.decode);
    }
    every_prefix_is_refused(fx::from_hex(fx::kRealCsrHex), csr_of);
}

TEST_CASE("csr and ac: nesting past 32", "[cert_request]") {
    // the nesting sits in an attribute's value, which neither decoder reads: only the structure pass sees it
    const auto csr_with_depth = [](std::size_t depth) {
        return fx::csr(csr_with_attributes(fx::attribute(fx::oid_unstructured_name(), fx::nested(depth))));
    };
    CHECK(accepted(csr_of(csr_with_depth(10))));
    CHECK(refused(csr_of(csr_with_depth(40))));

    const auto ac_with_depth = [](std::size_t depth) {
        fx::AcParts p;
        p.attributes = tlv(0x30, fx::attribute(fx::oid_unstructured_name(), fx::nested(depth)));
        return fx::attr_cert(p);
    };
    CHECK(accepted(ac_of(ac_with_depth(10))));
    CHECK(refused(ac_of(ac_with_depth(40))));
}

TEST_CASE("csr and ac: bounds", "[cert_request]") {
    const Bytes one_attribute = fx::attribute(fx::oid_unstructured_name(), tlv(0x0C, Bytes{'u'}));
    const auto repeated = [](const Bytes& one, std::size_t n) {
        Bytes out;
        out.reserve(one.size() * n);
        for (std::size_t i = 0; i < n; ++i)
            out.insert(out.end(), one.begin(), one.end());
        return out;
    };

    SECTION("names and attributes are counted against the record budget before they are kept") {
        const Bytes a = {0x82, 0x01, 'a'};
        const auto csr_with_names = [&](std::size_t n) {
            return csr_of(fx::csr(csr_with_attributes(fx::extension_request(fx::san_extension(repeated(a, n))))));
        };
        const auto many = csr_with_names(100);
        REQUIRE(accepted(many));
        CHECK(many.sans.size() == 100);
        CHECK(refused(csr_with_names(70000)));

        const auto csr_with_attrs = [&](std::size_t n) { return csr_of(fx::csr(csr_with_attributes(repeated(one_attribute, n)))); };
        CHECK(only(csr_with_attrs(100), "csr.attributes") == "100");
        CHECK(refused(csr_with_attrs(70000)));

        const auto ac_with_attrs = [&](std::size_t n) {
            fx::AcParts p;
            p.attributes = tlv(0x30, repeated(one_attribute, n));
            return ac_of(fx::attr_cert(p));
        };
        CHECK(only(ac_with_attrs(100), "ac.attributes") == "100");
        CHECK(refused(ac_with_attrs(70000)));
        // the count is a record too: with the serial and the holder it is the last the budget has room for
        const std::size_t room = cert::der::kMaxWalkRecords - 3;
        CHECK(only(ac_with_attrs(room), "ac.attributes") == std::to_string(room));
        CHECK(refused(ac_with_attrs(room + 1)));
    }
    SECTION("an object over the bound is refused though every part of it reads") {
        const auto csr_with_value = [&](std::size_t n) {
            return csr_of(fx::csr(csr_with_attributes(fx::attribute(fx::oid_unstructured_name(), tlv(0x04, Bytes(n, 'v'))))));
        };
        CHECK(accepted(csr_with_value(1024)));
        const auto big = csr_with_value(cert::kMaxObjectBytes);
        CHECK(refused(big));
    }
    SECTION("a text value over a property's bound is refused, one at the bound is not") {
        const auto csr_with_cn = [&](std::size_t n) {
            fx::CsrParts p;
            p.subject = fx::dir_name(std::string(n, 'a'));
            return csr_of(fx::csr(p));
        };
        const auto at_bound = csr_with_cn(cert::kMaxPropBytes - 3); // "CN=" and the value
        CHECK(accepted(at_bound));
        CHECK(at_bound.subject.size() == cert::kMaxPropBytes);
        CHECK(refused(csr_with_cn(cert::kMaxPropBytes - 2)));

        const auto csr_with_dns = [&](std::size_t n) {
            return csr_of(fx::csr(csr_with_attributes(fx::extension_request(fx::san_extension(fx::dns_name(std::string(n, 'a')))))));
        };
        CHECK(accepted(csr_with_dns(cert::kMaxPropBytes)));
        CHECK(refused(csr_with_dns(cert::kMaxPropBytes + 1)));

        const auto ac_with_issuer = [&](std::size_t n) {
            fx::AcParts p;
            p.issuer = tlv(0xA0, tlv(0x30, tlv(0xA4, fx::dir_name(std::string(n, 'a')))));
            return ac_of(fx::attr_cert(p));
        };
        CHECK(accepted(ac_with_issuer(cert::kMaxPropBytes - 3)));
        CHECK(refused(ac_with_issuer(cert::kMaxPropBytes - 2)));

        // the holder is a field, bounded like the rest
        const auto ac_with_holder = [&](std::size_t n) {
            fx::AcParts p;
            p.holder = tlv(0x30, tlv(0xA1, fx::dns_name(std::string(n, 'a'))));
            return ac_of(fx::attr_cert(p));
        };
        CHECK(accepted(ac_with_holder(cert::kMaxPropBytes)));
        CHECK(refused(ac_with_holder(cert::kMaxPropBytes + 1)));
    }
}

TEST_CASE("ac: a version 2 attribute certificate decodes field by field", "[cert_request]") {
    const auto r = ac_of(fx::attr_cert());
    CHECK(accepted(r));
    CHECK(r.issuer == "CN=Example AA");
    CHECK(r.not_before == "2025-01-01T00:00:00Z");
    CHECK(r.not_after == "2035-01-01T00:00:00Z");
    CHECK(r.sig_alg == "ecdsa-with-SHA256");
    CHECK(r.subject.empty());
    CHECK(r.key_alg.empty());
    CHECK(!r.key_bits);
    CHECK(r.names.empty());
    CHECK(r.sans.empty());
    CHECK(r.notes.empty());
    REQUIRE(r.fields.size() == 3);
    CHECK(only(r, "ac.serial") == "A1B2");
    CHECK(only(r, "ac.holder") == "CN=Example Holder CA;serial=1A0B");
    CHECK(only(r, "ac.attributes") == "2");
    CHECK(r.fields[0].span.has_value()); // the serial carries its span; the holder and the count are computed
    CHECK(!r.fields[1].span.has_value());
    CHECK(!r.fields[2].span.has_value());
}

TEST_CASE("ac: the holder is its baseCertificateID, its entityName, or both in that order", "[cert_request]") {
    const Bytes base = tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("Example Holder CA"))), tlv(0x02, Bytes{0x1A, 0x0B})}));
    const Bytes entity = tlv(0xA1, cat({fx::dns_name("holder.example.com"), fx::dns_name("second.example.com")}));
    const Bytes digest = tlv(0xA2, Bytes{0x0A, 0x01, 0x00});

    fx::AcParts p;
    p.holder = tlv(0x30, entity);
    CHECK(values(ac_of(fx::attr_cert(p)), "ac.holder") == Values{"holder.example.com"}); // the first name only

    p.holder = tlv(0x30, cat({base, entity, digest}));
    CHECK(values(ac_of(fx::attr_cert(p)), "ac.holder") == Values{"CN=Example Holder CA;serial=1A0B", "holder.example.com"});

    p.holder = tlv(0x30, digest); // a digest alone names no holder, and is not refused
    const auto digest_only = ac_of(fx::attr_cert(p));
    CHECK(accepted(digest_only));
    CHECK(values(digest_only, "ac.holder").empty());

    // an issuerUID after the serial of the baseCertificateID
    p.holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x02, Bytes{0x05}), fx::bit_string(2)})));
    CHECK(values(ac_of(fx::attr_cert(p)), "ac.holder") == Values{"CN=H;serial=5"});
}

TEST_CASE("ac: each rule", "[cert_request]") {
    const auto refuses = [](const fx::AcParts& p) { return refused(ac_of(fx::attr_cert(p))); };
    const Bytes good_issuer_serial = tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x02, Bytes{0x05})}));

    SECTION("version 2 only") {
        fx::AcParts p;
        p.version = tlv(0x02, Bytes{0}); // v1
        CHECK(refuses(p));
        p.version = tlv(0x02, Bytes{2});
        CHECK(refuses(p));
        p.version = tlv(0x04, Bytes{1});
        CHECK(refuses(p));
    }
    SECTION("the serial is an INTEGER and the inner signature algorithm reads") {
        fx::AcParts p;
        p.serial = tlv(0x04, Bytes{1});
        CHECK(refuses(p));
        p = {};
        p.signature = tlv(0x04, Bytes{1});
        CHECK(refuses(p));
        p.signature = tlv(0x30, Bytes{}); // no OID
        CHECK(refuses(p));
    }
    SECTION("the issuer is a v2Form with a first GeneralNames that reads") {
        fx::AcParts p;
        p.issuer = tlv(0x30, tlv(0xA4, fx::dir_name("Example AA"))); // a v1Form: GeneralNames, not [0]
        CHECK(refuses(p));
        p.issuer = tlv(0xA0, Bytes{}); // a v2Form with no issuerName
        CHECK(refuses(p));
        p.issuer = tlv(0xA0, tlv(0x30, Bytes{})); // an issuerName with no name
        CHECK(refuses(p));
        p.issuer = tlv(0xA0, tlv(0x30, tlv(0x04, Bytes{1}))); // a name that is not context-tagged
        CHECK(refuses(p));
        p.issuer = tlv(0xA0, tlv(0x04, Bytes{1})); // a first part that is not a SEQUENCE
        CHECK(refuses(p));
        p.issuer = tlv(0x80, tlv(0x30, tlv(0xA4, fx::dir_name("Example AA")))); // [0] primitive
        CHECK(refuses(p));
    }
    SECTION("the holder: a SEQUENCE of forms [0], [1], [2] in order and once each, each well formed") {
        fx::AcParts p;
        p.holder = tlv(0x04, Bytes{});
        CHECK(refuses(p));
        p.holder = tlv(0x30, cat({tlv(0xA1, fx::dns_name("a")), good_issuer_serial})); // out of order
        CHECK(refuses(p));
        p.holder = tlv(0x30, cat({good_issuer_serial, good_issuer_serial})); // a form twice
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA3, Bytes{})); // a form this holder does not have
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0x80, Bytes{1})); // [0] primitive
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0x04, Bytes{1})); // not context-tagged
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, tlv(0x02, Bytes{5}))); // an IssuerSerial with no issuer
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, tlv(0x30, tlv(0xA4, fx::dir_name("H"))))); // and no serial
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x04, Bytes{5})}))); // a serial that is no INTEGER
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, Bytes{}), tlv(0x02, Bytes{5})}))); // an issuer of no names
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x02, Bytes{5}), tlv(0x05, Bytes{})}))); // a part after
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA0, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x02, Bytes{5}), tlv(0x03, Bytes{0x08, 0x01})})));
        CHECK(refuses(p)); // an issuerUID of eight unused bits
        p.holder = tlv(0x30, tlv(0xA1, Bytes{})); // an entityName of no name
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0xA1, tlv(0x04, Bytes{1}))); // a name that is not context-tagged
        CHECK(refuses(p));
    }
    SECTION("the holder's forms are context-class and constructed") {
        fx::AcParts p;
        p.holder = tlv(0x30, tlv(0x21, fx::dns_name("a"))); // universal class, tag 1
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0x81, fx::dns_name("a"))); // [1] primitive over valid content
        CHECK(refuses(p));
        p.holder = tlv(0x30, tlv(0x80, cat({tlv(0x30, tlv(0xA4, fx::dir_name("H"))), tlv(0x02, Bytes{5})}))); // [0] primitive
        CHECK(refuses(p));
        p.holder = tlv(0x10, tlv(0xA1, fx::dns_name("a"))); // the holder a primitive SEQUENCE
        CHECK(refuses(p));
    }
    SECTION("a part missing from the attribute certificate info") {
        const std::vector<Bytes fx::AcParts::*> order = {&fx::AcParts::version,  &fx::AcParts::holder,   &fx::AcParts::issuer,
                                                         &fx::AcParts::signature, &fx::AcParts::serial,  &fx::AcParts::validity,
                                                         &fx::AcParts::attributes};
        for (std::size_t keep = 0; keep < order.size(); ++keep) {
            fx::AcParts p;
            for (std::size_t i = keep; i < order.size(); ++i)
                (p.*order[i]).clear();
            INFO("parts kept: " << keep);
            CHECK(refuses(p));
        }
    }
    SECTION("the info is a constructed SEQUENCE") {
        const Bytes valid = fx::attr_cert();
        const std::size_t info_at = valid[1] >= 0x80 ? 2 + (valid[1] & 0x7Fu) : 2;
        CHECK(refused(ac_of(with_byte(valid, info_at, 0x10))));
        CHECK(refused(ac_of(with_byte(valid, info_at, 0x31))));
    }
    SECTION("the validity is two GeneralizedTimes that are real") {
        fx::AcParts p;
        const auto time = [](const char* text) { return tlv(0x18, fx::bytes_of(text)); };
        p.validity = tlv(0x30, cat({time("20250101000000Z"), tlv(0x17, fx::bytes_of("350101000000Z"))})); // a UTCTime
        CHECK(refuses(p));
        p.validity = tlv(0x30, cat({time("20250230000000Z"), time("20350101000000Z")})); // 30 February
        CHECK(refuses(p));
        p.validity = tlv(0x30, cat({time("20250101000000Z"), time("20350101000000")})); // no Z
        CHECK(refuses(p));
        p.validity = tlv(0x30, time("20250101000000Z")); // one time
        CHECK(refuses(p));
        p.validity = tlv(0x30, cat({time("20250101000000Z"), time("20350101000000Z"), time("20360101000000Z")}));
        CHECK(refuses(p));
        p.validity = tlv(0x04, Bytes{});
        CHECK(refuses(p));
        p.validity = tlv(0x30, Bytes{}); // no time
        CHECK(refuses(p));
        p.validity = tlv(0x10, cat({time("20250101000000Z"), time("20350101000000Z")})); // a primitive SEQUENCE
        CHECK(refuses(p));
        p.validity = tlv(0x31, cat({time("20250101000000Z"), time("20350101000000Z")})); // a SET
        CHECK(refuses(p));
        p.validity = tlv(0x30, cat({tlv(0x04, Bytes{}), time("20350101000000Z")})); // an OCTET STRING, not a time
        CHECK(refuses(p));
    }
    SECTION("the attributes are a SEQUENCE of SEQUENCE { OID, SET }") {
        fx::AcParts p;
        p.attributes = tlv(0x31, Bytes{});
        CHECK(refuses(p));
        p.attributes = tlv(0x30, tlv(0x30, cat({fx::oid_unstructured_name(), tlv(0x0C, Bytes{'u'})}))); // value not a SET
        CHECK(refuses(p));
        p.attributes = tlv(0x30, tlv(0x04, Bytes{1}));
        CHECK(refuses(p));
        p.attributes = tlv(0x10, Bytes{}); // a primitive SEQUENCE
        CHECK(refuses(p));
        p.attributes = tlv(0x30, tlv(0x31, cat({fx::oid_unstructured_name(), tlv(0x31, Bytes{})}))); // an attribute that is a SET
        p.attributes = tlv(0x30, Bytes{}); // no attribute is a valid list
        CHECK(accepted(ac_of(fx::attr_cert(p))));
    }
    SECTION("after the attributes: an issuerUniqueID and extensions, and nothing else") {
        fx::AcParts p;
        p.optional_tail = cat({fx::bit_string(3), tlv(0x30, Bytes{})});
        CHECK(accepted(ac_of(fx::attr_cert(p))));
        p.optional_tail = fx::bit_string(3);
        CHECK(accepted(ac_of(fx::attr_cert(p))));
        p.optional_tail = tlv(0x30, Bytes{});
        CHECK(accepted(ac_of(fx::attr_cert(p))));
        p.optional_tail = tlv(0x03, Bytes{0x08, 0x01}); // eight unused bits
        CHECK(refuses(p));
        p.optional_tail = tlv(0x02, Bytes{1});
        CHECK(refuses(p));
        p.optional_tail = cat({tlv(0x30, Bytes{}), fx::bit_string(3)}); // out of order
        CHECK(refuses(p));
        p.optional_tail = cat({tlv(0x30, Bytes{}), tlv(0x30, Bytes{})});
        CHECK(refuses(p));
    }
    SECTION("the object is the signed body, its algorithm and its signature") {
        fx::AcParts p;
        p.sig_alg = tlv(0x04, Bytes{1});
        CHECK(refuses(p));
        p = {};
        p.sig_value = tlv(0x04, Bytes{1, 2});
        CHECK(refuses(p));
        p = {};
        p.tail = tlv(0x05, Bytes{});
        CHECK(refuses(p));
        p = {};
        p.sig_value.clear();
        CHECK(refuses(p));
    }
    SECTION("a part missing from the body") {
        fx::AcParts p;
        p.attributes.clear();
        CHECK(refuses(p));
    }
}

TEST_CASE("csr and ac: a single flipped byte is a decode or a refusal, never a crash", "[cert_request]") {
    const Bytes real = fx::from_hex(fx::kRealCsrHex);
    const Bytes ac = fx::attr_cert();
    for (const Bytes* source : {&real, &ac}) {
        for (std::size_t i = 0; i < source->size(); ++i) {
            const Bytes b = with_byte(*source, i, static_cast<unsigned char>((*source)[i] ^ 0xFF));
            for (const auto& r : {csr_of(b), ac_of(b)}) {
                CHECK((r.decode == cert::DecodeStatus::ok) == r.walked_as_certificate);
                CHECK((r.decode == cert::DecodeStatus::ok) != refused(r));
            }
        }
    }
}
