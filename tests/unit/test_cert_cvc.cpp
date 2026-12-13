/**
 * test_cert_cvc.cpp -- decode_cvc of agents/shared/cert_cvc.hpp (the BSI TR-03110 card verifiable certificate),
 * and the check that each of the three request-family decoders (decode_csr, decode_attr_cert, decode_cvc) refuses
 * the other two kinds' valid objects. Pure. The certificate is built byte by byte below, each part a field of
 * `CvcParts` whose default is a valid object, so a case breaks exactly one part. The request and attribute
 * certificate vectors are in tests/unit/cert_request_fixtures.hpp.
 *
 * MUTATION NOTES (each rule's line was removed in turn and the named case went red):
 *  - the object is exactly one 0x7F21 constructed TLV (tag, constructed, `outer->end() != b.size()`):
 *    "framing" (a wrong tag, a primitive, one byte appended, an indefinite length, a length past the end, every prefix).
 *  - the depth cap (`check_structure`): "nesting past 32". The object bound (`kMaxObjectBytes`): "bounds".
 *  - the layout (`part`: each tag and whether it is constructed; the order; nothing else): "layout".
 *  - the profile of one octet; the signature present and not empty: "layout".
 *  - a reference printable ASCII, not empty, at most `kMaxPropBytes`: "references".
 *  - the key and the authorisation template each beginning with an OID that reads: "key and authorisation".
 *  - a date of six digits each 0 to 9 that names a real day (`date`): "dates".
 *  - the optional extensions: constructed, once, last: "extensions".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_cvc.hpp>
#include <cert_request.hpp>

#include "cert_request_fixtures.hpp"

#include <algorithm>
#include <cstddef>
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace fx = yuzu::test::certrequest;
using fx::Bytes;
using fx::cat;
using fx::tlv;

namespace {

/// A TLV whose tag is the given octets (a high tag number has two).
Bytes tagged(std::initializer_list<unsigned char> tag, const Bytes& content) {
    Bytes out = tlv(*tag.begin(), content);
    out.insert(out.begin() + 1, tag.begin() + 1, tag.end());
    return out;
}

Bytes oid_ta_ecdsa_sha256() { // 0.4.0.127.0.7.2.2.2.2.3
    return fx::oid_of({0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03});
}

Bytes oid_role_is() { // 0.4.0.127.0.7.3.1.2.2
    return fx::oid_of({0x04, 0x00, 0x7F, 0x00, 0x07, 0x03, 0x01, 0x02, 0x02});
}

struct CvcParts {
    Bytes profile = tagged({0x5F, 0x29}, Bytes{0x00});
    Bytes authority = tlv(0x42, fx::bytes_of("DETESTCVCA00001"));
    Bytes key = tagged({0x7F, 0x49}, cat({oid_ta_ecdsa_sha256(), tlv(0x86, Bytes(65, 0x04))}));
    Bytes holder = tagged({0x5F, 0x20}, fx::bytes_of("DETESTTERM00001"));
    Bytes authorisation = tagged({0x7F, 0x4C}, cat({oid_role_is(), tlv(0x53, Bytes{0x00, 0x00, 0x00, 0x00, 0x03})}));
    Bytes effective = tagged({0x5F, 0x25}, Bytes{2, 5, 0, 1, 0, 1}); // 2025-01-01
    Bytes expiry = tagged({0x5F, 0x24}, Bytes{3, 5, 0, 1, 0, 1});    // 2035-01-01
    Bytes extensions;                                                  // optional 0x65
    Bytes body_tail;                                                   // after the optional extensions
    Bytes signature = tagged({0x5F, 0x37}, Bytes(64, 0x5A));
    Bytes tail; // after the signature
    unsigned char body_tag = 0x4E;  // the second octet of the body's tag
    unsigned char outer_tag = 0x21; // the second octet of the certificate's tag
};

Bytes cvc(const CvcParts& p = {}) {
    const Bytes body = tagged({0x7F, p.body_tag}, cat({p.profile, p.authority, p.key, p.holder, p.authorisation, p.effective,
                                                 p.expiry, p.extensions, p.body_tail}));
    return tagged({0x7F, p.outer_tag}, cat({body, p.signature, p.tail}));
}

cert::ObjectRecord cvc_of(const Bytes& b) {
    return cert::decode_cvc({b.data(), b.size()});
}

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

bool refuses(const CvcParts& p) {
    return refused(cvc_of(cvc(p)));
}

std::string only(const cert::ObjectRecord& r, std::string_view key) {
    std::vector<std::string> v;
    for (const auto& f : r.fields)
        if (f.key == key)
            v.push_back(f.value);
    REQUIRE(v.size() == 1);
    return v.front();
}

} // namespace

TEST_CASE("cvc: a card verifiable certificate decodes field by field", "[cert_cvc]") {
    const Bytes der = cvc();
    const auto r = cvc_of(der);
    CHECK(accepted(r));
    CHECK(r.id == cert::object_id({der.data(), der.size()}));
    CHECK(r.issuer == "DETESTCVCA00001");
    CHECK(r.subject == "DETESTTERM00001");
    CHECK(r.key_alg == "0.4.0.127.0.7.2.2.2.2.3");
    CHECK(!r.key_bits);
    CHECK(r.sig_alg.empty());
    CHECK(r.not_before == "2025-01-01T00:00:00Z");
    CHECK(r.not_after == "2035-01-01T23:59:59Z"); // the expiry date is the last day of validity
    CHECK(r.notes.empty());
    CHECK(r.exts.empty());
    CHECK(r.names.empty());
    CHECK(r.sans.empty());
    REQUIRE(r.fields.size() == 2);
    CHECK(only(r, "cvc.profile") == "0");
    CHECK(r.fields[0].type == cert::FieldType::integer);
    CHECK(only(r, "cvc.role") == "0.4.0.127.0.7.3.1.2.2");
    CHECK(r.fields[1].type == cert::FieldType::oid);

    // a profile octet other than 0 is reported as it is, and the optional extensions may follow the dates
    CvcParts p;
    p.profile = tagged({0x5F, 0x29}, Bytes{0x07});
    p.extensions = tagged({0x65}, tlv(0x30, Bytes{}));
    const auto with_extensions = cvc_of(cvc(p));
    CHECK(accepted(with_extensions));
    CHECK(only(with_extensions, "cvc.profile") == "7");

    // a leap day is a day
    CvcParts leap;
    leap.expiry = tagged({0x5F, 0x24}, Bytes{2, 4, 0, 2, 2, 9});
    CHECK(cvc_of(cvc(leap)).not_after == "2024-02-29T23:59:59Z");
}

TEST_CASE("cvc: framing", "[cert_cvc]") {
    const Bytes valid = cvc();
    REQUIRE(accepted(cvc_of(valid)));

    Bytes trailing = valid;
    trailing.push_back(0x00);
    CHECK(refused(cvc_of(trailing)));

    CvcParts other;
    other.outer_tag = 0x22; // 0x7F22
    CHECK(refuses(other));
    Bytes primitive = valid; // 0x5F21: the same tag number, primitive
    primitive.at(0) = 0x5F;
    CHECK(refused(cvc_of(primitive)));
    Bytes wrong_class = valid; // context class
    wrong_class.at(0) = 0xBF;
    CHECK(refused(cvc_of(wrong_class)));
    CHECK(refused(cvc_of({})));

    // the length in the indefinite form, closed by an end-of-contents
    Bytes indefinite{0x7F, 0x21, 0x80};
    const std::size_t header = 3 + (valid[2] & 0x7Fu); // the length is in the long form: 0x81 or 0x82
    REQUIRE(valid[2] >= 0x81);
    indefinite.insert(indefinite.end(), valid.begin() + static_cast<std::ptrdiff_t>(header), valid.end());
    indefinite.insert(indefinite.end(), {0x00, 0x00});
    CHECK(refused(cvc_of(indefinite)));

    // a length past the end of the bytes
    Bytes overrun{0x7F, 0x21, 0x84, 0xFF, 0xFF, 0xFF, 0xFF};
    overrun.insert(overrun.end(), valid.begin() + static_cast<std::ptrdiff_t>(header), valid.end());
    CHECK(refused(cvc_of(overrun)));

    for (std::size_t n = 0; n < valid.size(); ++n) { // each prefix in an allocation of its own size
        const Bytes prefix(valid.begin(), valid.begin() + static_cast<std::ptrdiff_t>(n));
        INFO("prefix of " << n << " bytes");
        CHECK(refused(cvc_of(prefix)));
    }
}

TEST_CASE("cvc: nesting past 32 and the object bound", "[cert_cvc]") {
    const auto with_extensions = [](const Bytes& content) {
        CvcParts p;
        p.extensions = tagged({0x65}, content);
        return cvc_of(cvc(p));
    };
    CHECK(accepted(with_extensions(fx::nested(10))));
    CHECK(refused(with_extensions(fx::nested(40))));

    CHECK(accepted(with_extensions(tlv(0x04, Bytes(1024, 'v')))));
    CHECK(refused(with_extensions(tlv(0x04, Bytes(cert::kMaxObjectBytes, 'v')))));
}

TEST_CASE("cvc: layout", "[cert_cvc]") {
    SECTION("each part is required") {
        CvcParts p;
        p.profile.clear();
        CHECK(refuses(p));
        p = {};
        p.authority.clear();
        CHECK(refuses(p));
        p = {};
        p.key.clear();
        CHECK(refuses(p));
        p = {};
        p.holder.clear();
        CHECK(refuses(p));
        p = {};
        p.authorisation.clear();
        CHECK(refuses(p));
        p = {};
        p.effective.clear();
        CHECK(refuses(p));
        p = {};
        p.expiry.clear();
        CHECK(refuses(p));
        p = {};
        p.signature.clear();
        CHECK(refuses(p));
    }
    SECTION("the body is required, even when the signature stands alone") {
        const Bytes signature = tagged({0x5F, 0x37}, Bytes(64, 0x5A));
        CHECK(refused(cvc_of(tagged({0x7F, 0x21}, signature))));
        CHECK(refused(cvc_of(tagged({0x7F, 0x21}, Bytes{}))));
    }
    SECTION("in this order, and nothing else") {
        CvcParts p;
        std::swap(p.profile, p.authority);
        CHECK(refuses(p));
        p = {};
        std::swap(p.effective, p.expiry);
        CHECK(refuses(p)); // the tags 0x5F25 and 0x5F24 swapped places
        p = {};
        p.body_tail = tagged({0x5F, 0x99}, Bytes{1});
        CHECK(refuses(p));
        p = {};
        p.tail = tagged({0x5F, 0x99}, Bytes{1});
        CHECK(refuses(p));
        p = {};
        p.signature = cat({p.signature, p.signature}); // a second signature
        CHECK(refuses(p));
    }
    SECTION("the body and the signature carry their tags") {
        CvcParts p;
        p.body_tag = 0x4F;
        CHECK(refuses(p));
        p = {};
        p.signature = tagged({0x5F, 0x38}, Bytes(64, 0x5A));
        CHECK(refuses(p));
    }
    SECTION("a primitive where a template is, and a template where a primitive is") {
        CvcParts p;
        p.key = tagged({0x5F, 0x49}, cat({oid_ta_ecdsa_sha256(), tlv(0x86, Bytes(65, 0x04))})); // primitive
        CHECK(refuses(p));
        p = {};
        p.authorisation = tagged({0x5F, 0x4C}, cat({oid_role_is(), tlv(0x53, Bytes{0})}));
        CHECK(refuses(p));
        p = {};
        p.profile = tagged({0x7F, 0x29}, tlv(0x02, Bytes{0})); // constructed
        CHECK(refuses(p));
        p = {};
        p.authority = tlv(0x62, tlv(0x04, fx::bytes_of("DETESTCVCA00001")));
        CHECK(refuses(p));
        p = {};
        p.signature = tagged({0x7F, 0x37}, tlv(0x04, Bytes(64, 0x5A)));
        CHECK(refuses(p));
    }
    SECTION("the profile is one octet and the signature is not empty") {
        CvcParts p;
        p.profile = tagged({0x5F, 0x29}, Bytes{0x00, 0x00});
        CHECK(refuses(p));
        p.profile = tagged({0x5F, 0x29}, Bytes{});
        CHECK(refuses(p));
        p = {};
        p.signature = tagged({0x5F, 0x37}, Bytes{});
        CHECK(refuses(p));
    }
}

TEST_CASE("cvc: references", "[cert_cvc]") {
    const auto with_authority = [](const Bytes& value) {
        CvcParts p;
        p.authority = tlv(0x42, value);
        return cvc_of(cvc(p));
    };
    const auto with_holder = [](const Bytes& value) {
        CvcParts p;
        p.holder = tagged({0x5F, 0x20}, value);
        return cvc_of(cvc(p));
    };
    const auto printable = fx::bytes_of("DE TEST~00001"); // 0x20 and 0x7E are printable

    CHECK(with_authority(printable).issuer == "DE TEST~00001");
    CHECK(with_holder(printable).subject == "DE TEST~00001");
    for (const unsigned char bad : {0x00, 0x0A, 0x1F, 0x7F, 0x80, 0xFF}) {
        Bytes value = fx::bytes_of("DETESTCVCA00001");
        value[5] = bad;
        INFO("byte " << static_cast<int>(bad));
        CHECK(refused(with_authority(value)));
        CHECK(refused(with_holder(value)));
    }
    CHECK(refused(with_authority({})));
    CHECK(refused(with_holder({})));

    CHECK(accepted(with_authority(Bytes(cert::kMaxPropBytes, 'A'))));
    CHECK(refused(with_authority(Bytes(cert::kMaxPropBytes + 1, 'A'))));
    CHECK(accepted(with_holder(Bytes(cert::kMaxPropBytes, 'A'))));
    CHECK(refused(with_holder(Bytes(cert::kMaxPropBytes + 1, 'A'))));
}

TEST_CASE("cvc: key and authorisation", "[cert_cvc]") {
    SECTION("each begins with an OID that reads") {
        CvcParts p;
        p.key = tagged({0x7F, 0x49}, tlv(0x86, Bytes(65, 0x04))); // no OID first
        CHECK(refuses(p));
        p.key = tagged({0x7F, 0x49}, Bytes{});
        CHECK(refuses(p));
        p.key = tagged({0x7F, 0x49}, tlv(0x06, Bytes{0x80})); // an OID that does not end
        CHECK(refuses(p));
        p.key = tagged({0x7F, 0x49}, tlv(0x06, Bytes{})); // an empty OID
        CHECK(refuses(p));
        p = {};
        p.authorisation = tagged({0x7F, 0x4C}, tlv(0x53, Bytes{0}));
        CHECK(refuses(p));
        p.authorisation = tagged({0x7F, 0x4C}, Bytes{});
        CHECK(refuses(p));
        p.authorisation = tagged({0x7F, 0x4C}, tlv(0x06, Bytes{0x80}));
        CHECK(refuses(p));
    }
    SECTION("a key of another algorithm is reported by its OID") {
        CvcParts p;
        p.key = tagged({0x7F, 0x49}, cat({fx::oid_of({0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x02}), tlv(0x81, Bytes(4, 1))}));
        CHECK(cvc_of(cvc(p)).key_alg == "0.4.0.127.0.7.2.2.2.1.2");
    }
}

TEST_CASE("cvc: dates", "[cert_cvc]") {
    const auto with_dates = [](const Bytes& effective, const Bytes& expiry) {
        CvcParts p;
        p.effective = tagged({0x5F, 0x25}, effective);
        p.expiry = tagged({0x5F, 0x24}, expiry);
        return cvc_of(cvc(p));
    };
    const Bytes good{3, 5, 0, 1, 0, 1};
    REQUIRE(accepted(with_dates({2, 5, 0, 1, 0, 1}, good)));

    CHECK(refused(with_dates({2, 5, 0, 1, 0, 0x0A}, good))); // an invalid BCD digit: a nibble, not a digit
    CHECK(refused(with_dates({2, 5, 0, 1, 0xA, 1}, good)));
    CHECK(refused(with_dates({0x32, 0x35, 0x30, 0x31, 0x30, 0x31}, good))); // ASCII digits, not BCD
    CHECK(refused(with_dates({0x25, 0x01, 0x01}, good)));                    // packed BCD
    CHECK(refused(with_dates({2, 5, 0, 1, 0}, good)));                       // five digits
    CHECK(refused(with_dates({2, 5, 0, 1, 0, 1, 0}, good)));                 // seven digits
    CHECK(refused(with_dates({}, good)));
    CHECK(refused(with_dates({2, 5, 1, 3, 0, 1}, good))); // month 13
    CHECK(refused(with_dates({2, 5, 0, 0, 0, 1}, good))); // month 0
    CHECK(refused(with_dates({2, 5, 0, 1, 3, 2}, good))); // day 32
    CHECK(refused(with_dates({2, 5, 0, 1, 0, 0}, good))); // day 0
    CHECK(refused(with_dates({2, 5, 0, 2, 3, 0}, good))); // 30 February
    CHECK(refused(with_dates({2, 5, 0, 2, 2, 9}, good))); // 29 February 2025
    CHECK(refused(with_dates({2, 5, 0, 1, 0, 1}, {3, 5, 0, 1, 0, 0x0B})));
    CHECK(refused(with_dates({2, 5, 0, 1, 0, 1}, {3, 5, 0, 4, 3, 1}))); // 31 April

    // a date that is a template, not a primitive
    CvcParts p;
    p.effective = tagged({0x7F, 0x25}, tlv(0x04, Bytes{2, 5, 0, 1, 0, 1}));
    CHECK(refuses(p));
}

TEST_CASE("cvc: the optional extensions", "[cert_cvc]") {
    CvcParts p;
    p.extensions = tagged({0x65}, tlv(0x30, Bytes{}));
    CHECK(accepted(cvc_of(cvc(p))));
    p.extensions = tagged({0x45}, Bytes{1, 2, 3}); // the same tag number, primitive
    CHECK(refuses(p));
    p.extensions = cat({tagged({0x65}, Bytes{}), tagged({0x65}, Bytes{})}); // twice
    CHECK(refuses(p));
    p.extensions = tagged({0x65}, Bytes{0x30}); // content that does not read
    CHECK(refuses(p));
}

TEST_CASE("each request-family decoder refuses the other two kinds' valid objects", "[cert_cvc]") {
    struct Object {
        const char* name;
        Bytes bytes;
        cert::ObjectRecord (*decode)(const Bytes&);
    };
    const std::vector<Object> objects = {{"real csr", fx::from_hex(fx::kRealCsrHex), csr_of},
                                         {"csr", fx::csr(), csr_of},
                                         {"ac", fx::attr_cert(), ac_of},
                                         {"cvc", cvc(), cvc_of}};
    for (const auto& decoder : objects) {
        for (const auto& object : objects) {
            INFO(decoder.name << " decoder, " << object.name << " object");
            const auto r = decoder.decode(object.bytes);
            // each decoder takes its own kind (the two requests are one kind) and refuses the rest
            const bool same_kind = std::string_view(decoder.name).ends_with("csr") ? std::string_view(object.name).ends_with("csr")
                                                                                   : std::string_view(decoder.name) == object.name;
            CHECK(accepted(r) == same_kind);
            CHECK(refused(r) == !same_kind);
        }
    }
}

TEST_CASE("cvc: a single flipped byte is a decode or a refusal, never a crash", "[cert_cvc]") {
    const Bytes valid = cvc();
    for (std::size_t i = 0; i < valid.size(); ++i) {
        Bytes b = valid;
        b[i] = static_cast<unsigned char>(b[i] ^ 0xFF);
        const auto r = cvc_of(b);
        CHECK((r.decode == cert::DecodeStatus::ok) == r.walked_as_certificate);
        CHECK((r.decode == cert::DecodeStatus::ok) != refused(r));
    }
}
