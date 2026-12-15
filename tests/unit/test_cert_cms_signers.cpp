/**
 * test_cert_cms_signers.cpp -- agents/shared/cert_cms.hpp: the CMS SignedData walk (`read_signed_data`) and the
 * roles of the certificates it carries (`signer_roles`). Pure. Every input is built in the test
 * (tests/unit/cert_cms_signers_fixtures.hpp): invented names and serial numbers, no captured file, no signature
 * that verifies.
 *
 * MUTATION NOTES (each guard was reasoned against its named case; the case goes red when the guard is removed):
 *  - the issuer comparison in `names_cert`: "a certificate is the signer only when its issuer and serial both
 *    match" (a certificate of another issuer with the same serial becomes a signer).
 *  - the serial comparison in `names_cert`: the same case (a certificate of the same issuer with another serial).
 *  - the key identifier comparison in `names_cert`: "a signer named by subject key identifier is matched".
 *  - the extension loop of `subject_key_id_of` (the `continue` past an extension that is not 2.5.29.14): the same
 *    case, where the key identifier comes after a critical extension.
 *  - leading zero octets ignored in the serial comparison: "a serial is compared by value".
 *  - the depth cap `kMaxNestedDepth` in `collect_roles`: "signer_roles stops at depth 3 and says so".
 *  - the total cap `kMaxCertsPerSource` in `Walk::add`, and the stop noted when the list fills: "signer_roles reports at
 *    most kMaxCertsPerSource and says so" (the exact bound).
 *  - the standard timestamp attribute in `is_token_oid`: "timestamp certificates carried only inside the token are
 *    returned" (its second attribute) and "a nested value is checked as a SignedData".
 *  - the de-duplication and the precedence of `Walk::add`: "a certificate is reported once, with the highest role
 *    it earns".
 *  - the stop notes of `scan_unsigned_attrs` and `read_level`: "signer_roles keeps what it read and says what it
 *    could not", "a countersignature is a SignerInfo" (a note here fails it) and the signer info bound.
 *  - the timestamp flag carried into a nested level: "a signature nested inside a timestamp token".
 *  - the count bounds and the structure checks of `read_signed_data`: "read_signed_data refuses the hostile set".
 *  - `unsigned_attrs_ok` (called from `read_level`): "unsigned attributes out of shape or out of bounds", "a
 *    nested value is checked as a SignedData" and "past depth 3 only the framing of a nested value is checked".
 *  - the exact [0] primitive test of a subject key identifier in `read_signer_info`: "a signer identifier that
 *    is not a primitive [0]".
 *  - the mandatory signerInfos SET in `read_level`: "no signerInfos element" (and the empty SET that reads).
 *  - the indefinite-length branch of `read_ber`: the sections "an indefinite length reads as its definite twin" and
 *    "every proper prefix of the indefinite length twin", and its two refusals, "an indefinite length with no
 *    end-of-contents" and "an indefinite length on a primitive value".
 *  - the depth cap of `read_ber` and `structure_ok`: "an indefinite length nested past 32".
 *  - the per-entry `shape_ok` and the `!c` break of the certificate set loop in `read_level`: "signer_roles keeps the
 *    certificates around a set entry that does not read" (lenient) and "parts out of shape" (strict).
 *  - `shape_ok` on a countersignature, and the two-member envelope of an Attribute, in `scan_unsigned_attrs`:
 *    "signer_roles does not take a countersignature whose own parts do not read" and "signer_roles keeps what it
 *    read and says what it could not".
 *  - the `c->indefinite` term for a certificate entry in `read_level`: "parts out of shape" (strict) and "signer_roles
 *    skips a certificate set entry that is not a definite-length SEQUENCE and says so" (lenient).
 *  - the eContent branches of `read_level`: "read_signed_data reads the three forms of eContent" and, for the
 *    refusals, "parts out of shape".
 *  - `content_info_length` returning the end of the whole element (`ci->next`): "content_info_length is where the
 *    ContentInfo ends, whatever follows it" (the definite and the indefinite form, with a tail).
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_cms.hpp>

#include "cert_budget_shims.hpp"
#include "cert_cms_signers_fixtures.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared::cert::cms;
using namespace cmsfx;

namespace {

using Span = std::span<const unsigned char>;

static_assert(yuzu::shared::cert::kMaxCertsPerSource == 4096);

Span sp(const Der& d) { return {d.data(), d.size()}; }

// `part` lies inside `whole`'s bytes: every span the reader returns points into the input.
bool inside(Span part, const Der& whole) {
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

bool equals(Span a, const Der& b) { return std::equal(a.begin(), a.end(), b.begin(), b.end()); }

bool same_bytes(Span a, Span b) { return std::equal(a.begin(), a.end(), b.begin(), b.end()); }

// Two reads hold the same type, content, certificates and signer identities, byte for byte.
bool same_read(const SignedData& a, const SignedData& b) {
    if (a.econtent_type != b.econtent_type || !same_bytes(a.econtent, b.econtent) ||
        a.certificates.size() != b.certificates.size() || a.signer_infos.size() != b.signer_infos.size())
        return false;
    for (std::size_t i = 0; i < a.certificates.size(); ++i)
        if (!same_bytes(a.certificates[i], b.certificates[i]))
            return false;
    for (std::size_t i = 0; i < a.signer_infos.size(); ++i) {
        const SignerInfo& x = a.signer_infos[i];
        const SignerInfo& y = b.signer_infos[i];
        if (!same_bytes(x.issuer, y.issuer) || !same_bytes(x.serial, y.serial) ||
            !same_bytes(x.subject_key_id, y.subject_key_id) || !same_bytes(x.unsigned_attrs, y.unsigned_attrs))
            return false;
    }
    return true;
}

const CertSpec kLeaf{"Test Root CA", "Test Signer", {0x01, 0x23}};
const CertSpec kInter{"Test Root CA", "Test Intermediate", {0x05}};
const CertSpec kTsa{"Test Time CA", "Test Timestamp Signer", {0x07}};
const CertSpec kTsaRoot{"Test Time CA", "Test Timestamp Root", {0x08}};

// A SignedData carrying a timestamp: the time-stamp token (an RFC 3161 SignedData) the signer's unsigned attributes hold.
SdSpec timestamp_spec() {
    SdSpec t;
    t.econtent_type = "1.2.840.113549.1.9.16.1.4"; // id-ct-TSTInfo
    t.econtent = bytes("tst-info-bytes");
    t.certs = {certificate(kTsa), certificate(kTsaRoot)};
    t.signers = {signer_info_for(kTsa)};
    return t;
}

Der timestamp_token() { return signed_data(timestamp_spec()); }

// The signature with its token under attribute `attr`; `ber` writes the ContentInfo, [0] and SignedData of both with
// indefinite lengths.
Der signed_with_timestamp(bool ber = false, std::string_view attr = kOidRfc3161Token) {
    SdSpec s;
    s.econtent_type = "1.3.6.1.4.1.311.2.1.4"; // SPC indirect data
    s.econtent = bytes("indirect-data-content");
    s.certs = {certificate(kLeaf), certificate(kInter)};
    const Der token = ber ? signed_data_ber(timestamp_spec()) : timestamp_token();
    s.signers = {signer_info_for(kLeaf, attribute(attr, token))};
    return ber ? signed_data_ber(s) : signed_data(s);
}

struct Want {
    Der der;
    Role role;
};

// The certificates and roles `got` holds, in order, and the stop it reports (none unless said).
void require_roles(const Roles& got, const Der& input, const std::vector<Want>& want, Stop stop = Stop::none) {
    CHECK(got.stop == stop);
    REQUIRE(got.certs.size() == want.size());
    for (std::size_t i = 0; i < want.size(); ++i) {
        INFO("certificate " << i);
        CHECK(got.certs[i].role == want[i].role);
        CHECK(equals(got.certs[i].der, want[i].der));
        CHECK(inside(got.certs[i].der, input));
    }
}

// `n` distinct SEQUENCEs that are no certificate: each holds its own INTEGER, from `first`.
std::vector<Der> tiny_certs(std::size_t n, std::size_t first = 0) {
    std::vector<Der> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(seq(integer(first + i)));
    return out;
}

} // namespace

// ---- read_signed_data ------------------------------------------------------------------------------------

TEST_CASE("cert_cms: read_signed_data returns the type, content, certificates and signer infos",
          "[cert_cms]") {
    SdSpec spec;
    spec.econtent_type = "1.3.6.1.4.1.311.2.1.4";
    spec.econtent = bytes("indirect-data-content");
    spec.certs = {certificate(kLeaf), certificate(kInter)};
    spec.signers = {signer_info_for(kLeaf)};
    const Der der = signed_data(spec);

    const auto sd = read_signed_data(sp(der));
    REQUIRE(sd.has_value());
    CHECK(sd->econtent_type == "1.3.6.1.4.1.311.2.1.4");
    CHECK(equals(sd->econtent, bytes("indirect-data-content")));
    CHECK(inside(sd->econtent, der));
    REQUIRE(sd->certificates.size() == 2);
    CHECK(equals(sd->certificates[0], certificate(kLeaf)));
    CHECK(equals(sd->certificates[1], certificate(kInter)));
    CHECK(inside(sd->certificates[0], der));
    CHECK(inside(sd->certificates[1], der));
    REQUIRE(sd->signer_infos.size() == 1);
    CHECK(equals(sd->signer_infos[0].issuer, name(kLeaf.issuer)));
    CHECK(equals(sd->signer_infos[0].serial, kLeaf.serial));
    CHECK(inside(sd->signer_infos[0].issuer, der));
    CHECK(sd->signer_infos[0].subject_key_id.empty());
    CHECK(sd->signer_infos[0].unsigned_attrs.empty());
}

TEST_CASE("cert_cms: content_info_length is where the ContentInfo ends, whatever follows it", "[cert_cms]") {
    SdSpec spec;
    spec.econtent = bytes("content");
    spec.certs = {certificate(kLeaf)};
    spec.signers = {signer_info_for(kLeaf)};
    for (const bool indefinite : {false, true}) {
        INFO("indefinite length: " << indefinite);
        Der der = indefinite ? signed_data_ber(spec) : signed_data(spec);
        const std::size_t whole = der.size();
        CHECK(content_info_length(sp(der)) == whole);
        der.insert(der.end(), 7, 0x00); // an entry's alignment padding
        CHECK(content_info_length(sp(der)) == whole);
        CHECK_FALSE(read_signed_data(sp(der)).has_value()); // the reader itself stays strict about the tail
        der.push_back(0x01);
        CHECK(content_info_length(sp(der)) == whole);
    }
    const Der not_a_sequence = {0x04, 0x01, 0x00};
    CHECK_FALSE(content_info_length(sp(not_a_sequence)).has_value());
    const Der truncated = {0x30, 0x10, 0x02, 0x01};
    CHECK_FALSE(content_info_length(sp(truncated)).has_value());
    CHECK_FALSE(content_info_length(Span{}).has_value());
}

TEST_CASE("cert_cms: read_signed_data reads the three forms of eContent", "[cert_cms]") {
    SECTION("an OCTET STRING gives its contents") {
        SdSpec spec;
        spec.econtent = bytes("octet-string-contents");
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        CHECK(sd->econtent_type == "1.2.840.113549.1.7.1");
        CHECK(equals(sd->econtent, bytes("octet-string-contents")));
    }
    SECTION("a SEQUENCE gives the raw content of [0], header included") {
        SdSpec spec;
        spec.econtent_type = "1.3.6.1.4.1.311.10.1";
        const Der list = seq(cat(integer(7), octets(bytes("trust-list-body"))));
        spec.econtent_raw = list;
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        CHECK(sd->econtent_type == "1.3.6.1.4.1.311.10.1");
        CHECK(equals(sd->econtent, list));
        CHECK(inside(sd->econtent, der));
    }
    SECTION("a SEQUENCE in the indefinite length form gives its whole encoding, end-of-contents included") {
        SdSpec spec;
        spec.econtent_type = "1.3.6.1.4.1.311.10.1";
        const Der list = indefinite(0x30, cat(integer(7), octets(bytes("trust-list-body"))));
        spec.econtent_raw = list;
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        CHECK(equals(sd->econtent, list));
        CHECK(inside(sd->econtent, der));
    }
    SECTION("no eContent gives an empty span") {
        const Der der = signed_data(SdSpec{});
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        CHECK(sd->econtent.empty());
        CHECK(sd->econtent_type == "1.2.840.113549.1.7.1");
    }
}

TEST_CASE("cert_cms: read_signed_data takes the certificates and the signer identities it can use",
          "[cert_cms]") {
    SECTION("attribute certificate choices and CRLs are skipped") {
        SdSpec spec;
        spec.certs = {certificate(kLeaf)};
        spec.other_cert_choices = {ctx(2, integer(1))}; // v2AttrCert
        spec.crls = Der{};
        spec.signers = {signer_info_for(kLeaf)};
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        REQUIRE(sd->certificates.size() == 1);
        CHECK(equals(sd->certificates[0], certificate(kLeaf)));
    }
    SECTION("a signer named by subject key identifier has the identifier, and no issuer or serial") {
        SdSpec spec;
        spec.signers = {signer_info(ctx_primitive(0, bytes("key-identifier")))};
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        REQUIRE(sd->signer_infos.size() == 1);
        CHECK(sd->signer_infos[0].issuer.empty());
        CHECK(sd->signer_infos[0].serial.empty());
        CHECK(equals(sd->signer_infos[0].subject_key_id, bytes("key-identifier")));
        CHECK(inside(sd->signer_infos[0].subject_key_id, der));
    }
    SECTION("unsigned attributes come back as the attribute elements") {
        const Der attrs = cat(attribute("1.2.3.4", integer(5)), attribute("1.2.3.5", integer(6)));
        SdSpec spec;
        spec.signers = {signer_info_for(kLeaf, attrs)};
        const Der der = signed_data(spec);
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        REQUIRE(sd->signer_infos.size() == 1);
        CHECK(equals(sd->signer_infos[0].unsigned_attrs, attrs));
        CHECK(inside(sd->signer_infos[0].unsigned_attrs, der));
    }
    SECTION("an empty signerInfos SET reads as having no signer infos") {
        SdSpec spec;
        spec.certs = {certificate(kLeaf)};
        const Der der = signed_data(spec); // a certificates-only SignedData: the SET is there and empty
        const auto sd = read_signed_data(sp(der));
        REQUIRE(sd.has_value());
        CHECK(sd->certificates.size() == 1);
        CHECK(sd->signer_infos.empty());
    }
}

TEST_CASE("cert_cms: read_signed_data refuses the hostile set", "[cert_cms]") {
    SdSpec spec;
    spec.econtent = bytes("content");
    spec.certs = {certificate(kLeaf), certificate(kInter)};
    spec.signers = {signer_info_for(kLeaf)};
    const Der der = signed_data(spec);
    REQUIRE(read_signed_data(sp(der)).has_value());

    SECTION("every proper prefix") {
        std::size_t accepted = 0;
        for (std::size_t n = 0; n < der.size(); ++n)
            if (read_signed_data(sp(der).first(n)))
                ++accepted;
        CHECK(accepted == 0);
    }
    SECTION("a byte, or a whole element, after the ContentInfo") {
        Der byte_after = der;
        byte_after.push_back(0x00);
        CHECK_FALSE(read_signed_data(sp(byte_after)).has_value());
        const Der element_after = cat(der, null_der());
        CHECK_FALSE(read_signed_data(sp(element_after)).has_value());
    }
    SECTION("an indefinite length reads as its definite twin, on the ContentInfo, the SignedData or both") {
        const auto control = read_signed_data(sp(der));
        REQUIRE(control.has_value());
        const Der outer = indefinite(0x30, cat(oid(kOidSignedData), ctx(0, seq(signed_data_body(spec)))));
        const Der inner = content_info(indefinite(0x30, signed_data_body(spec)));
        for (const Der& twin : {outer, inner, signed_data_ber(spec)}) {
            const auto sd = read_signed_data(sp(twin));
            REQUIRE(sd.has_value());
            CHECK(same_read(*sd, *control));
            CHECK(inside(sd->econtent, twin));
            for (const auto c : sd->certificates)
                CHECK(inside(c, twin));
        }
    }
    SECTION("an indefinite length with no end-of-contents, or a wrong one") {
        const Der twin = signed_data_ber(spec);
        REQUIRE(read_signed_data(sp(twin)).has_value());
        Der none = twin;
        none.resize(none.size() - 2);
        CHECK_FALSE(read_signed_data(sp(none)).has_value());
        Der wrong = twin;
        wrong.back() = 0x01;
        CHECK_FALSE(read_signed_data(sp(wrong)).has_value());
        // The SignedData alone is left open, inside a ContentInfo whose own lengths are consistent.
        const Der open_signed_data = content_info(cat(Der{0x30, 0x80}, signed_data_body(spec)));
        CHECK_FALSE(read_signed_data(sp(open_signed_data)).has_value());
    }
    SECTION("an indefinite length on a primitive value") {
        SdSpec prim = spec;
        prim.econtent.reset();
        prim.econtent_raw = cat(Der{0x04, 0x80}, bytes("abc"), Der{0x00, 0x00});
        CHECK_FALSE(read_signed_data(sp(signed_data(prim))).has_value());
    }
    SECTION("an indefinite length nested past 32") {
        SdSpec shallow = spec;
        shallow.econtent.reset();
        shallow.econtent_raw = nested_indefinite(8);
        const Der ok = signed_data(shallow);
        const auto sd = read_signed_data(sp(ok));
        REQUIRE(sd.has_value());
        CHECK(equals(sd->econtent, nested_indefinite(8)));
        SdSpec deep = spec;
        deep.econtent.reset();
        deep.econtent_raw = nested_indefinite(40);
        CHECK_FALSE(read_signed_data(sp(signed_data(deep))).has_value());
    }
    SECTION("every proper prefix of the indefinite length twin") {
        const Der twin = signed_data_ber(spec);
        std::size_t accepted = 0;
        for (std::size_t n = 0; n < twin.size(); ++n)
            if (read_signed_data(sp(twin).first(n)))
                ++accepted;
        CHECK(accepted == 0);
    }
    SECTION("a byte after an indefinite length ContentInfo") {
        Der after = signed_data_ber(spec);
        after.push_back(0x00);
        CHECK_FALSE(read_signed_data(sp(after)).has_value());
        const Der element_after = cat(signed_data_ber(spec), null_der());
        CHECK_FALSE(read_signed_data(sp(element_after)).has_value());
    }
    SECTION("an outer element that is not a SEQUENCE") {
        Der wrong_tag = der;
        wrong_tag[0] = 0x31;
        CHECK_FALSE(read_signed_data(sp(wrong_tag)).has_value());
        CHECK_FALSE(read_signed_data(Span{}).has_value());
    }
    SECTION("a ContentInfo that is not signedData, or has no content") {
        const Der other_type = seq(cat(oid(kOidData), ctx(0, seq(signed_data_body(spec)))));
        CHECK_FALSE(read_signed_data(sp(other_type)).has_value());
        const Der no_content = seq(oid(kOidSignedData));
        CHECK_FALSE(read_signed_data(sp(no_content)).has_value());
        const Der two_in_content = seq(cat(oid(kOidSignedData), ctx(0, cat(seq(signed_data_body(spec)), null_der()))));
        CHECK_FALSE(read_signed_data(sp(two_in_content)).has_value());
    }
    SECTION("nesting past 32, in the content and in a certificate") {
        SdSpec deep = spec;
        deep.econtent.reset();
        deep.econtent_raw = nested_sequences(40);
        CHECK_FALSE(read_signed_data(sp(signed_data(deep))).has_value());
        SdSpec shallow = spec;
        shallow.econtent.reset();
        shallow.econtent_raw = nested_sequences(8);
        const Der ok = signed_data(shallow);
        const auto sd = read_signed_data(sp(ok));
        REQUIRE(sd.has_value());
        CHECK(equals(sd->econtent, nested_sequences(8)));
        SdSpec deep_cert = spec;
        deep_cert.certs = {nested_sequences(40)};
        CHECK_FALSE(read_signed_data(sp(signed_data(deep_cert))).has_value());
    }
    SECTION("more certificates or signer infos than the bounds") {
        SdSpec many = spec;
        many.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource);
        const auto at_bound = read_signed_data(sp(signed_data(many)));
        REQUIRE(at_bound.has_value());
        CHECK(at_bound->certificates.size() == yuzu::shared::cert::kMaxCertsPerSource);
        many.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource + 1);
        CHECK_FALSE(read_signed_data(sp(signed_data(many))).has_value());

        SdSpec signers = spec;
        signers.signers = std::vector<Der>(64, signer_info_for(kLeaf));
        const auto sixty_four = read_signed_data(sp(signed_data(signers)));
        REQUIRE(sixty_four.has_value());
        CHECK(sixty_four->signer_infos.size() == 64);
        signers.signers = std::vector<Der>(65, signer_info_for(kLeaf));
        CHECK_FALSE(read_signed_data(sp(signed_data(signers))).has_value());
    }
    SECTION("no signerInfos element") {
        SdSpec none = spec;
        none.no_signer_infos = true;
        CHECK_FALSE(read_signed_data(sp(signed_data(none))).has_value());
    }
    SECTION("a signer identifier that is not a primitive [0]") {
        const Der kid = bytes("key-identifier");
        const auto with_sid = [&](const Der& sid) {
            SdSpec s = spec;
            s.signers = {signer_info(sid)};
            return signed_data(s);
        };
        CHECK(read_signed_data(sp(with_sid(ctx_primitive(0, kid)))).has_value()); // the control
        CHECK_FALSE(read_signed_data(sp(with_sid(ctx_primitive(7, kid)))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_sid(ctx_primitive(1, kid)))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_sid(ctx(0, octets(kid))))).has_value()); // constructed [0]
        CHECK_FALSE(read_signed_data(sp(with_sid(octets(kid)))).has_value());
    }
    SECTION("unsigned attributes out of shape or out of bounds") {
        const auto with_attrs = [&](const Der& attrs) {
            SdSpec s = spec;
            s.signers = {signer_info_for(kLeaf, attrs)};
            return signed_data(s);
        };
        // The controls: attributes of an unknown type read, down to a nest of 8.
        CHECK(read_signed_data(sp(with_attrs(attribute("1.2.3.4", integer(5))))).has_value());
        CHECK(read_signed_data(sp(with_attrs(attribute("1.2.3.4", nested_sequences(8))))).has_value());
        // An attribute in the indefinite length form reads like its definite twin; an empty indefinite SEQUENCE is
        // no Attribute, and one with no end-of-contents does not read.
        CHECK(read_signed_data(sp(with_attrs(indefinite(0x30, cat(oid("1.2.3.4"), set_of(integer(5))))))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attrs(indefinite(0x30, Der{})))).has_value());
        Der open_attr = indefinite(0x30, cat(oid("1.2.3.4"), set_of(integer(5))));
        open_attr.resize(open_attr.size() - 2);
        CHECK_FALSE(read_signed_data(sp(with_attrs(open_attr))).has_value());
        // A truncation: the attribute claims a byte its [1] does not hold.
        Der cut = attribute("1.2.3.4", integer(5));
        cut.pop_back();
        CHECK_FALSE(read_signed_data(sp(with_attrs(cut))).has_value());
        // A nest past 32, in the value of an unknown attribute and as a bare element.
        CHECK_FALSE(read_signed_data(sp(with_attrs(attribute("1.2.3.4", nested_sequences(40))))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attrs(nested_sequences(40)))).has_value());
        // Elements that are not an Attribute: a stray INTEGER, no value SET, a type that is not an OID, a
        // third member, values that are not a SET.
        CHECK_FALSE(read_signed_data(sp(with_attrs(integer(7)))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attrs(seq(oid("1.2.3.4"))))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attrs(seq(cat(integer(1), set_of(integer(2))))))).has_value());
        CHECK_FALSE(
            read_signed_data(sp(with_attrs(seq(cat(oid("1.2.3.4"), set_of(integer(2)), null_der()))))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attrs(seq(cat(oid("1.2.3.4"), seq(integer(2))))))).has_value());
        // A bad attribute after a good one.
        CHECK_FALSE(
            read_signed_data(sp(with_attrs(cat(attribute("1.2.3.4", integer(5)), integer(7))))).has_value());
    }
    SECTION("a nested value is checked as a SignedData") {
        const auto with_attr = [&](std::string_view type, const Der& value) {
            SdSpec s = spec;
            s.signers = {signer_info_for(kLeaf, attribute(type, value))};
            return signed_data(s);
        };
        for (const auto type : {kOidRfc3161Token, kOidTimestampToken, kOidNestedSignature}) {
            INFO(type);
            CHECK(read_signed_data(sp(with_attr(type, signed_data(spec)))).has_value()); // the control
            CHECK(read_signed_data(sp(with_attr(type, signed_data_ber(spec)))).has_value()); // its indefinite twin
            CHECK_FALSE(read_signed_data(sp(with_attr(type, integer(5)))).has_value());
            CHECK_FALSE(read_signed_data(sp(with_attr(type, nested_sequences(40)))).has_value());
            CHECK_FALSE(read_signed_data(sp(with_attr(type, indefinite(0x30, Der{})))).has_value());
            Der cut = signed_data(spec);
            cut.pop_back();
            CHECK_FALSE(read_signed_data(sp(with_attr(type, cut))).has_value());
            // The SignedData inside is itself hostile: a nest past 32 in its content, a missing signerInfos.
            SdSpec deep = spec;
            deep.econtent.reset();
            deep.econtent_raw = nested_sequences(40);
            CHECK_FALSE(read_signed_data(sp(with_attr(type, signed_data(deep)))).has_value());
            SdSpec none = spec;
            none.no_signer_infos = true;
            CHECK_FALSE(read_signed_data(sp(with_attr(type, signed_data(none)))).has_value());
        }
        // A countersignature is a SignerInfo.
        CHECK(read_signed_data(sp(with_attr(kOidCounterSignature, signer_info_for(kInter)))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attr(kOidCounterSignature, integer(5)))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attr(kOidCounterSignature, seq(integer(1))))).has_value());
        CHECK_FALSE(read_signed_data(sp(with_attr(kOidCounterSignature, indefinite(0x30, Der{})))).has_value());
        // Its own unsigned attributes are plain DER to the cap.
        CHECK_FALSE(read_signed_data(
                        sp(with_attr(kOidCounterSignature,
                                     signer_info_for(kInter, attribute("1.2.3.4", nested_sequences(40))))))
                        .has_value());
    }
    SECTION("parts out of shape") {
        SdSpec bad_signer = spec;
        bad_signer.signers = {seq(cat(integer(1), issuer_and_serial(kLeaf.issuer, kLeaf.serial)))}; // no algorithms, no signature
        CHECK_FALSE(read_signed_data(sp(signed_data(bad_signer))).has_value());
        SdSpec bad_cert = spec;
        bad_cert.other_cert_choices = {integer(5)}; // neither a Certificate nor a tagged choice
        CHECK_FALSE(read_signed_data(sp(signed_data(bad_cert))).has_value());
        SdSpec bad_form = spec;
        bad_form.other_cert_choices = {indefinite(0x30, Der{})}; // a Certificate must be a definite length SEQUENCE
        CHECK_FALSE(read_signed_data(sp(signed_data(bad_form))).has_value());
        SdSpec two_contents = spec;
        two_contents.econtent.reset();
        two_contents.econtent_raw = cat(integer(1), integer(2)); // eContent [0] holds one element
        CHECK_FALSE(read_signed_data(sp(signed_data(two_contents))).has_value());
        SdSpec segmented = spec;
        segmented.econtent.reset();
        segmented.econtent_raw = tlv(0x24, cat(octets(bytes("ab")), octets(bytes("cd")))); // a constructed OCTET STRING
        CHECK_FALSE(read_signed_data(sp(signed_data(segmented))).has_value());
        segmented.econtent_raw = indefinite(0x24, cat(octets(bytes("ab")), octets(bytes("cd"))));
        CHECK_FALSE(read_signed_data(sp(signed_data(segmented))).has_value());
        SdSpec neither = spec;
        neither.econtent.reset();
        neither.econtent_raw = integer(5); // neither an OCTET STRING nor a SEQUENCE
        CHECK_FALSE(read_signed_data(sp(signed_data(neither))).has_value());
    }
}

// ---- signer_roles ---------------------------------------------------------------------------------------------

TEST_CASE("cert_cms: timestamp certificates carried only inside the token are returned", "[cert_cms]") {
    // The outer set holds the signer and its issuer; the token holds the timestamp signer and its issuer, and no
    // certificate of the token is in the outer set. Each attribute and each length form reads the same four.
    for (const std::string_view attr : {kOidRfc3161Token, kOidTimestampToken}) {
        for (const bool ber : {false, true}) {
            INFO(attr << (ber ? ", indefinite lengths" : ", definite lengths"));
            const Der der = signed_with_timestamp(ber, attr);
            REQUIRE(read_signed_data(sp(der)).has_value());
            const auto roles = signer_roles(sp(der));
            require_roles(roles, der,
                          {{certificate(kLeaf), Role::signer},
                           {certificate(kInter), Role::chain},
                           {certificate(kTsa), Role::timestamp_signer},
                           {certificate(kTsaRoot), Role::timestamp_chain}});
            // The two timestamp certificates lie inside the token, which lies inside the attribute value.
            const Der token = ber ? signed_data_ber(timestamp_spec()) : timestamp_token();
            const auto at = std::search(der.begin(), der.end(), token.begin(), token.end());
            REQUIRE(at != der.end());
            const unsigned char* first = &*at;
            for (const std::size_t i : {2, 3}) {
                REQUIRE(roles.certs.size() == 4);
                CHECK(roles.certs[i].der.data() >= first);
                CHECK(roles.certs[i].der.data() + roles.certs[i].der.size() <= first + token.size());
            }
        }
    }
}

TEST_CASE("cert_cms: a certificate is reported once, with the highest role it earns", "[cert_cms]") {
    // The outer set holds the signer, its issuer twice, and the timestamp signer (a chain certificate there). The
    // token's set holds the timestamp signer (the token's signer), the issuer again, the timestamp root and the
    // outer signer again.
    SdSpec token;
    token.certs = {certificate(kTsa), certificate(kInter), certificate(kTsaRoot), certificate(kLeaf)};
    token.signers = {signer_info_for(kTsa)};
    SdSpec outer;
    outer.certs = {certificate(kLeaf), certificate(kInter), certificate(kTsa), certificate(kInter)};
    outer.signers = {signer_info_for(kLeaf, attribute(kOidRfc3161Token, signed_data(token)))};
    const Der der = signed_data(outer);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(kLeaf), Role::signer},           // signer, then timestamp_chain: signer wins
                   {certificate(kInter), Role::timestamp_chain}, // chain, then timestamp_chain: listed where first met
                   {certificate(kTsa), Role::timestamp_signer},  // chain, then the token's signer
                   {certificate(kTsaRoot), Role::timestamp_chain}});
}

TEST_CASE("cert_cms: a certificate is the signer only when its issuer and serial both match a SignerInfo",
          "[cert_cms]") {
    const CertSpec named{"Issuer One", "Subject A", {0x01}};
    const CertSpec other_serial{"Issuer One", "Subject B", {0x02}};
    const CertSpec other_issuer{"Issuer Two", "Subject C", {0x01}};
    SdSpec spec;
    spec.certs = {certificate(other_serial), certificate(named), certificate(other_issuer)};
    spec.signers = {signer_info_for(named)};
    const Der der = signed_data(spec);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(other_serial), Role::chain},
                   {certificate(named), Role::signer},
                   {certificate(other_issuer), Role::chain}});
}

TEST_CASE("cert_cms: a serial is compared by value, leading zero octets ignored", "[cert_cms]") {
    const CertSpec cert{"Issuer One", "Subject A", {0x05}};
    SdSpec spec;
    spec.certs = {certificate(cert)};
    spec.signers = {signer_info(issuer_and_serial(cert.issuer, Der{0x00, 0x00, 0x05}))};
    const Der der = signed_data(spec);
    require_roles(signer_roles(sp(der)), der, {{certificate(cert), Role::signer}});
}

TEST_CASE("cert_cms: a signer named by subject key identifier is matched", "[cert_cms]") {
    // The matching certificate carries a critical extension before its key identifier; another certificate carries
    // a different identifier of the same length, and a third carries none.
    const CertSpec keyed{"Key CA", "Keyed Signer", {0x41}, bytes("key-id-A"), true};
    const CertSpec other_key{"Key CA", "Other Key", {0x42}, bytes("key-id-B")};
    const CertSpec no_key{"Key CA", "Unkeyed", {0x43}};
    SdSpec spec;
    spec.certs = {certificate(other_key), certificate(keyed), certificate(no_key)};
    spec.signers = {signer_info(ctx_primitive(0, bytes("key-id-A")))};
    const Der der = signed_data(spec);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(other_key), Role::chain},
                   {certificate(keyed), Role::signer},
                   {certificate(no_key), Role::chain}});
}

TEST_CASE("cert_cms: a signer named by a key identifier no certificate carries, or by nothing carried, matches none",
          "[cert_cms]") {
    const CertSpec keyed{"Key CA", "Keyed Signer", {0x41}, bytes("key-id-A")};
    SdSpec spec;
    spec.certs = {certificate(kLeaf), certificate(keyed)};
    // A key identifier that is a prefix of the certificate's, one the certificate does not hold, and a certificate
    // without the extension: none is named.
    for (const char* kid : {"key-id", "key-id-A-longer", "key-identifier"}) {
        spec.signers = {signer_info(ctx_primitive(0, bytes(kid)))};
        const Der by_key = signed_data(spec);
        require_roles(signer_roles(sp(by_key)), by_key,
                      {{certificate(kLeaf), Role::chain}, {certificate(keyed), Role::chain}});
    }
    spec.signers = {signer_info_for(kInter)};
    const Der by_other = signed_data(spec);
    require_roles(signer_roles(sp(by_other)), by_other,
                  {{certificate(kLeaf), Role::chain}, {certificate(keyed), Role::chain}});
}

TEST_CASE("cert_cms: a countersignature is a SignerInfo", "[cert_cms]") {
    // Its identifier is looked up among the certificates of the SignedData that holds the attribute: the match is a
    // timestamp signer, the rest stay chain, and the walk saw everything (it fails when the value is read as a
    // SignedData).
    SdSpec spec;
    spec.certs = {certificate(kLeaf), certificate(kTsa), certificate(kInter)};
    spec.signers = {signer_info_for(kLeaf, attribute(kOidCounterSignature, signer_info_for(kTsa)))};
    const Der der = signed_data(spec);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(kLeaf), Role::signer},
                   {certificate(kTsa), Role::timestamp_signer},
                   {certificate(kInter), Role::chain}});
}

TEST_CASE("cert_cms: a nested signature is walked, and a timestamp inside it is a timestamp",
          "[cert_cms]") {
    const CertSpec second{"Test Root CA", "Test Second Signer", {0x21}};
    const CertSpec second_chain{"Test Root CA", "Test Second Intermediate", {0x22}};
    SdSpec nested;
    nested.certs = {certificate(second), certificate(second_chain)};
    nested.signers = {signer_info_for(second, attribute(kOidRfc3161Token, timestamp_token()))};
    SdSpec outer;
    outer.certs = {certificate(kLeaf)};
    outer.signers = {signer_info_for(kLeaf, attribute(kOidNestedSignature, signed_data(nested)))};
    const Der der = signed_data(outer);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(kLeaf), Role::signer},
                   {certificate(second), Role::signer},
                   {certificate(second_chain), Role::chain},
                   {certificate(kTsa), Role::timestamp_signer},
                   {certificate(kTsaRoot), Role::timestamp_chain}});
}

TEST_CASE("cert_cms: a signature nested inside a timestamp token stays a timestamp", "[cert_cms]") {
    const CertSpec inner{"Test Time CA", "Test Inner Signer", {0x31}};
    SdSpec nested;
    nested.certs = {certificate(inner)};
    nested.signers = {signer_info_for(inner)};
    SdSpec token;
    token.certs = {certificate(kTsa)};
    token.signers = {signer_info_for(kTsa, attribute(kOidNestedSignature, signed_data(nested)))};
    SdSpec outer;
    outer.certs = {certificate(kLeaf)};
    outer.signers = {signer_info_for(kLeaf, attribute(kOidRfc3161Token, signed_data(token)))};
    const Der der = signed_data(outer);
    require_roles(signer_roles(sp(der)), der,
                  {{certificate(kLeaf), Role::signer},
                   {certificate(kTsa), Role::timestamp_signer},
                   {certificate(inner), Role::timestamp_signer}});
}

namespace {

// Level `level` of a chain of nested signatures, each with one certificate its signer names, down to `last`.
Der nested_chain(std::size_t level, std::size_t last, CertSpec* spec_out = nullptr) {
    const CertSpec cert{"Chain CA", "Level " + std::to_string(level), {static_cast<unsigned char>(level + 1)}};
    if (spec_out)
        *spec_out = cert;
    SdSpec s;
    s.certs = {certificate(cert)};
    s.signers = {signer_info_for(cert, level < last ? attribute(kOidNestedSignature, nested_chain(level + 1, last))
                                                    : Der{})};
    return signed_data(s);
}

} // namespace

TEST_CASE("cert_cms: signer_roles stops at depth 3 and says so", "[cert_cms]") {
    // Levels 0 to 3 are walked; levels 4 to 6 are not: the four certificates come back with Stop::depth.
    const Der der = nested_chain(0, 6);
    std::vector<Want> want;
    for (std::size_t level = 0; level <= 3; ++level) {
        const CertSpec cert{"Chain CA", "Level " + std::to_string(level), {static_cast<unsigned char>(level + 1)}};
        want.push_back({certificate(cert), Role::signer});
    }
    require_roles(signer_roles(sp(der)), der, want, Stop::depth);

    // The control: a chain that ends at depth 3 reports the same four, and the walk saw everything.
    const Der shallow = nested_chain(0, 3);
    require_roles(signer_roles(sp(shallow)), shallow, want);
}

TEST_CASE("cert_cms: signer_roles reports at most kMaxCertsPerSource and says so", "[cert_cms][budget]") {
    SdSpec nested;
    nested.certs = tiny_certs(200, 4000);
    SdSpec outer;
    outer.certs = tiny_certs(4000);
    outer.signers = {signer_info_for(kLeaf, attribute(kOidNestedSignature, signed_data(nested)))};
    const Der der = signed_data(outer);
    const auto roles = signer_roles(sp(der));
    CHECK(roles.certs.size() == yuzu::shared::cert::kMaxCertsPerSource); // 4000 of the outer level and the first 96 of the nested one
    CHECK(roles.stop == Stop::budget);
    for (const auto& r : roles.certs) {
        CHECK(r.role == Role::chain);
        CHECK(inside(r.der, der));
    }

    // A level that fills the bound on its own leaves nothing for the next.
    SdSpec full;
    full.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource);
    full.signers = outer.signers;
    const Der full_der = signed_data(full);
    const auto full_roles = signer_roles(sp(full_der));
    CHECK(full_roles.certs.size() == yuzu::shared::cert::kMaxCertsPerSource);
    CHECK(full_roles.stop == Stop::budget);

    // One SignedData with more certificates than the bound keeps the first kMaxCertsPerSource.
    SdSpec over;
    over.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource + 1);
    const Der over_der = signed_data(over);
    const auto over_roles = signer_roles(sp(over_der));
    CHECK(over_roles.certs.size() == yuzu::shared::cert::kMaxCertsPerSource);
    CHECK(over_roles.stop == Stop::budget);
    {
        auto budget = yuzu::shared::cert::production_budget({}, {});
        (void)signer_roles(sp(over_der), budget);
        CHECK(budget.stopped() == yuzu::shared::cert::BudgetStop::objects); // the cap, not the steps or the octets
    }

    // Exactly the bound: the budget admitted every certificate and refused none, so the walk is complete.
    SdSpec exact;
    exact.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource);
    const Der exact_der = signed_data(exact);
    const auto exact_roles = signer_roles(sp(exact_der));
    CHECK(exact_roles.certs.size() == yuzu::shared::cert::kMaxCertsPerSource);
    CHECK(exact_roles.stop == Stop::none);

    // The control: one fewer is a complete walk.
    SdSpec below;
    below.certs = tiny_certs(yuzu::shared::cert::kMaxCertsPerSource - 1);
    const Der below_der = signed_data(below);
    const auto below_roles = signer_roles(sp(below_der));
    CHECK(below_roles.certs.size() == yuzu::shared::cert::kMaxCertsPerSource - 1);
    CHECK(below_roles.stop == Stop::none);
}

namespace {

namespace bud = yuzu::shared::cert;

// Level `level` of a chain of nested signatures whose three wrappers use the indefinite length form, down to `last`.
Der ber_chain(std::size_t level, std::size_t last) {
    const CertSpec cert{"Chain CA", "Level " + std::to_string(level), {static_cast<unsigned char>(level + 1)}};
    SdSpec s;
    s.certs = {certificate(cert)};
    s.signers = {signer_info_for(cert, level < last ? attribute(kOidNestedSignature, ber_chain(level + 1, last)) : Der{})};
    return signed_data_ber(s);
}

} // namespace

TEST_CASE("cert_cms: a deep chain of indefinite-length signatures stops on the step cap and keeps what it read (#10138)",
          "[cert_cms][budget]") {
    const Der der = ber_chain(0, 3);
    std::uint64_t whole_walk = 0;
    {
        auto budget = bud::production_budget({}, {});
        const auto roles = signer_roles(sp(der), budget);
        CHECK(roles.stop == Stop::none);
        CHECK(roles.certs.size() == 4);
        whole_walk = budget.steps();
        CHECK(whole_walk > 40); // every element of every level is one step, the nested levels' framing read again
    }
    const auto walk_with = [&](std::uint64_t steps) {
        bud::BudgetLimits limits;
        limits.steps = steps;
        bud::Budget budget(limits, {}, std::nullopt, {});
        auto roles = signer_roles(sp(der), budget);
        return std::pair{std::move(roles), budget.stopped()};
    };
    // the exact limit is a complete walk, one step less is refused
    CHECK(walk_with(whole_walk).first.stop == Stop::none);
    const auto [last, last_why] = walk_with(whole_walk - 1);
    CHECK(last.stop == Stop::budget);
    CHECK(last_why == bud::BudgetStop::steps);
    // half the steps: the walk is cut inside the nesting and keeps the certificates of the levels it finished
    const auto [cut, why] = walk_with(whole_walk / 2);
    CHECK(cut.stop == Stop::budget);
    CHECK(why == bud::BudgetStop::steps);
    CHECK(cut.certs.size() < 4);
    for (const auto& r : cut.certs)
        CHECK(inside(r.der, der));
    // a tiny cap reads nothing and still ends without a throw
    const auto [none, none_why] = walk_with(3);
    CHECK(none.stop == Stop::budget);
    CHECK(none_why == bud::BudgetStop::steps);
    CHECK(none.certs.empty());
}

TEST_CASE("cert_cms: the action's stop raised in the middle of a walk ends it with Stop::budget and keeps the N objects read",
          "[cert_cms][budget]") {
    SdSpec spec;
    spec.certs = tiny_certs(10);
    const Der der = signed_data(spec);
    bud::Budget budget = bud::production_budget({}, [&budget] { return budget.objects() >= 3; });
    const auto roles = signer_roles(sp(der), budget);
    CHECK(roles.stop == Stop::budget);
    CHECK(budget.stopped() == bud::BudgetStop::stop);
    CHECK(roles.certs.size() == 3); // the three admitted before the stop are delivered, the walk goes no further
    for (const auto& r : roles.certs)
        CHECK(inside(r.der, der));
    // the strict reader reads nothing from the same stop
    bud::Budget strict_budget = bud::production_budget({}, [&strict_budget] { return strict_budget.objects() >= 3; });
    CHECK_FALSE(read_signed_data(sp(der), strict_budget).has_value());
    CHECK(strict_budget.stopped() == bud::BudgetStop::stop);
}

TEST_CASE("cert_cms: read_signed_data names the budget's cap when it refuses a certificate", "[cert_cms][budget]") {
    SdSpec spec;
    spec.certs = tiny_certs(3);
    const Der der = signed_data(spec);
    bud::BudgetLimits limits;
    limits.objects = 3;
    {
        bud::Budget budget(limits, {}, std::nullopt, {});
        const auto sd = read_signed_data(sp(der), budget);
        REQUIRE(sd.has_value()); // exactly the cap
        CHECK(sd->certificates.size() == 3);
        CHECK(budget.ok());
    }
    limits.objects = 2;
    bud::Budget budget(limits, {}, std::nullopt, {});
    CHECK_FALSE(read_signed_data(sp(der), budget).has_value());
    CHECK(budget.stopped() == bud::BudgetStop::objects);
}

TEST_CASE("cert_cms: signer_roles reports more than 64 signer infos as a count stop", "[cert_cms]") {
    SdSpec spec;
    spec.certs = {certificate(kLeaf), certificate(kInter)};
    spec.signers = std::vector<Der>(64, signer_info_for(kLeaf));
    const Der at_bound = signed_data(spec);
    require_roles(signer_roles(sp(at_bound)), at_bound,
                  {{certificate(kLeaf), Role::signer}, {certificate(kInter), Role::chain}});

    spec.signers = std::vector<Der>(65, signer_info_for(kLeaf));
    const Der over = signed_data(spec);
    CHECK_FALSE(read_signed_data(sp(over)).has_value());
    require_roles(signer_roles(sp(over)), over,
                  {{certificate(kLeaf), Role::signer}, {certificate(kInter), Role::chain}}, Stop::count);

    // A level with more than 64 countersignatures (or nested values) keeps the first 64 and says so too.
    const Der counter = attribute(kOidCounterSignature, signer_info_for(kInter));
    Der counters;
    for (std::size_t i = 0; i < 65; ++i)
        counters = cat(counters, counter);
    spec.signers = {signer_info_for(kLeaf, counters)};
    const Der many_counters = signed_data(spec);
    require_roles(signer_roles(sp(many_counters)), many_counters,
                  {{certificate(kLeaf), Role::signer}, {certificate(kInter), Role::timestamp_signer}}, Stop::count);
}

TEST_CASE("cert_cms: signer_roles keeps what it read and says what it could not", "[cert_cms]") {
    // The outer value does not read as a ContentInfo to a SignedData: nothing is found.
    const auto none = signer_roles(Span{});
    CHECK(none.certs.empty());
    CHECK(none.stop == Stop::malformed);
    const Der junk = {0x01, 0x02, 0x03};
    const auto from_junk = signer_roles(sp(junk));
    CHECK(from_junk.certs.empty());
    CHECK(from_junk.stop == Stop::malformed);

    // An attribute of a type the walk does not follow is read as DER and skipped: the signer's own certificate
    // is reported and the walk saw everything.
    SdSpec spec;
    spec.certs = {certificate(kLeaf)};
    spec.signers = {signer_info_for(kLeaf, attribute("1.2.3.4", integer(6)))};
    const Der der = signed_data(spec);
    require_roles(signer_roles(sp(der)), der, {{certificate(kLeaf), Role::signer}});

    // A value of a followed type that does not read, a stray element among the attributes, and an Attribute with a
    // third member (the token under it is not walked): the certificates of the outer set are returned with
    // Stop::malformed, and read_signed_data refuses the same input.
    for (const Der& attrs : {attribute(kOidRfc3161Token, integer(5)), attribute(kOidNestedSignature, integer(5)),
                             attribute(kOidCounterSignature, integer(5)),
                             cat(attribute("1.2.3.4", integer(6)), integer(7)),
                             seq(cat(oid(kOidRfc3161Token), set_of(timestamp_token()), null_der())),
                             seq(cat(oid("1.2.3.4"), set_of(integer(6)), null_der()))}) {
        spec.signers = {signer_info_for(kLeaf, attrs)};
        const Der refused = signed_data(spec);
        CHECK_FALSE(read_signed_data(sp(refused)).has_value());
        require_roles(signer_roles(sp(refused)), refused, {{certificate(kLeaf), Role::signer}}, Stop::malformed);
    }

    // A nested value whose own certificate set holds an entry that is no certificate: the nested certificates
    // that read are kept.
    SdSpec bad_set;
    bad_set.certs = {certificate(kTsa)};
    bad_set.other_cert_choices = {integer(5)};
    bad_set.signers = {signer_info_for(kTsa)};
    SdSpec holder;
    holder.certs = {certificate(kLeaf)};
    holder.signers = {signer_info_for(kLeaf, attribute(kOidRfc3161Token, signed_data(bad_set)))};
    const Der nested_bad = signed_data(holder);
    require_roles(signer_roles(sp(nested_bad)), nested_bad,
                  {{certificate(kLeaf), Role::signer}, {certificate(kTsa), Role::timestamp_signer}}, Stop::malformed);

    // A signer info that does not read is skipped; the certificates are returned as chain.
    SdSpec bad_signer;
    bad_signer.certs = {certificate(kLeaf), certificate(kInter)};
    bad_signer.signers = {seq(cat(integer(1), issuer_and_serial(kLeaf.issuer, kLeaf.serial)))};
    const Der bad_signer_der = signed_data(bad_signer);
    CHECK_FALSE(read_signed_data(sp(bad_signer_der)).has_value());
    require_roles(signer_roles(sp(bad_signer_der)), bad_signer_der,
                  {{certificate(kLeaf), Role::chain}, {certificate(kInter), Role::chain}}, Stop::malformed);
}

TEST_CASE("cert_cms: signer_roles skips a certificate set entry that is not a definite-length SEQUENCE and says so",
          "[cert_cms]") {
    // An INTEGER, an attribute certificate choice and an indefinite-length SEQUENCE: none is a certificate.
    for (const Der& entry : {integer(5), ctx(2, integer(1)), indefinite(0x30, Der{})}) {
        SdSpec spec;
        spec.certs = {certificate(kLeaf)};
        spec.other_cert_choices = {entry};
        spec.signers = {signer_info_for(kLeaf)};
        const Der der = signed_data(spec);
        require_roles(signer_roles(sp(der)), der, {{certificate(kLeaf), Role::signer}}, Stop::malformed);
    }
}

TEST_CASE("cert_cms: signer_roles keeps the certificates around a set entry that does not read", "[cert_cms]") {
    // A tagged choice and a SEQUENCE whose own INTEGER claims two octets and holds one: each is bounded by the set,
    // so the entries on both sides of it are read; read_signed_data refuses the same input.
    for (const Der& entry : {ctx(2, Der{0x02, 0x02, 0x01}), seq(Der{0x02, 0x02, 0x01})}) {
        SdSpec spec;
        spec.certs = {certificate(kLeaf), entry, certificate(kInter)};
        spec.signers = {signer_info_for(kLeaf)};
        const Der der = signed_data(spec);
        CHECK_FALSE(read_signed_data(sp(der)).has_value());
        require_roles(signer_roles(sp(der)), der,
                      {{certificate(kLeaf), Role::signer}, {certificate(kInter), Role::chain}}, Stop::malformed);
    }

    // An entry that claims more octets than the set holds ends the set there: the certificate before it is kept
    // and the signer infos after the set are still read.
    SdSpec cut;
    cut.certs = {certificate(kLeaf), Der{0x30, 0x05, 0x01}};
    cut.signers = {signer_info_for(kLeaf)};
    const Der cut_der = signed_data(cut);
    CHECK_FALSE(read_signed_data(sp(cut_der)).has_value());
    require_roles(signer_roles(sp(cut_der)), cut_der, {{certificate(kLeaf), Role::signer}}, Stop::malformed);
}

TEST_CASE("cert_cms: signer_roles does not take a countersignature whose own parts do not read", "[cert_cms]") {
    // The countersignature's unsigned attributes claim five octets and hold one: the outer certificates are
    // returned, the timestamp certificate is no timestamp signer, and the walk says it is incomplete.
    SdSpec spec;
    spec.certs = {certificate(kLeaf), certificate(kTsa)};
    spec.signers = {signer_info_for(
        kLeaf, attribute(kOidCounterSignature, signer_info_for(kTsa, Der{0x30, 0x05, 0x01})))};
    const Der der = signed_data(spec);
    CHECK_FALSE(read_signed_data(sp(der)).has_value());
    require_roles(signer_roles(sp(der)), der, {{certificate(kLeaf), Role::signer}, {certificate(kTsa), Role::chain}},
                  Stop::malformed);
}

namespace {

// A chain of nested signatures from `level` down to `last`, one certificate each; the signer of level `last`
// also holds a nested-signature attribute whose value is `tail`.
Der chain_with_tail(std::size_t level, std::size_t last, const Der& tail) {
    const CertSpec cert{"Chain CA", "Level " + std::to_string(level), {static_cast<unsigned char>(level + 1)}};
    SdSpec s;
    s.certs = {certificate(cert)};
    s.signers = {signer_info_for(
        cert, attribute(kOidNestedSignature, level < last ? chain_with_tail(level + 1, last, tail) : tail))};
    return signed_data(s);
}

} // namespace

TEST_CASE("cert_cms: past depth 3 only the framing of a nested value is checked", "[cert_cms]") {
    const Der not_signed_data = integer(5);
    // The signer of level 3 holds a level 4 that nothing reads: it must be framed, and no more.
    const Der framed = chain_with_tail(0, 3, not_signed_data);
    REQUIRE(read_signed_data(sp(framed)).has_value());
    const auto framed_roles = signer_roles(sp(framed));
    CHECK(framed_roles.certs.size() == 4);
    CHECK(framed_roles.stop == Stop::depth);
    const Der indefinite_tail = chain_with_tail(0, 3, indefinite(0x30, Der{})); // framed in the other length form
    REQUIRE(read_signed_data(sp(indefinite_tail)).has_value());
    CHECK(signer_roles(sp(indefinite_tail)).certs.size() == 4);
    const Der unframed = chain_with_tail(0, 3, Der{0x30, 0x05, 0x01}); // claims five octets, holds one
    CHECK_FALSE(read_signed_data(sp(unframed)).has_value());
    const auto unframed_roles = signer_roles(sp(unframed)); // the four certificates are there; the value is not
    CHECK(unframed_roles.certs.size() == 4);
    CHECK(unframed_roles.stop == Stop::malformed);

    // The same value one level up is a level 3, which is read: it must be a SignedData.
    CHECK_FALSE(read_signed_data(sp(chain_with_tail(0, 2, not_signed_data))).has_value());
    const Der level3 = chain_with_tail(0, 2, signed_data(SdSpec{}));
    REQUIRE(read_signed_data(sp(level3)).has_value());
    const auto level3_roles = signer_roles(sp(level3));
    CHECK(level3_roles.certs.size() == 3);
    CHECK(level3_roles.stop == Stop::none);
}

// ---- sweeps ---------------------------------------------------------------------------------------------------

TEST_CASE("cert_cms: every proper prefix of a signed fixture reads as nothing", "[cert_cms]") {
    const Der der = signed_with_timestamp();
    REQUIRE(read_signed_data(sp(der)).has_value());
    std::size_t read = 0, roled = 0;
    for (std::size_t n = 0; n < der.size(); ++n) {
        if (read_signed_data(sp(der).first(n)))
            ++read;
        const auto roles = signer_roles(sp(der).first(n));
        if (!roles.certs.empty() || roles.stop != Stop::malformed)
            ++roled;
    }
    CHECK(read == 0);
    CHECK(roled == 0);
}

TEST_CASE("cert_cms: single-byte mutations never read outside the input or past the bounds", "[cert_cms][cert_bounds]") {
    const Der der = signed_with_timestamp();
    std::size_t outside = 0, over_cap = 0;
    for (std::size_t i = 0; i < der.size(); ++i) {
        for (const unsigned char v : {0x00, 0x7F, 0x80, 0xFF, 0x30, 0x31, 0xA0, 0xA1}) {
            if (der[i] == v)
                continue;
            Der m = der;
            m[i] = v;
            if (const auto sd = read_signed_data(sp(m))) {
                if (!inside(sd->econtent, m))
                    ++outside;
                for (const auto c : sd->certificates)
                    if (!inside(c, m))
                        ++outside;
                for (const auto& si : sd->signer_infos)
                    if (!inside(si.issuer, m) || !inside(si.serial, m) || !inside(si.unsigned_attrs, m))
                        ++outside;
            }
            const auto roles = signer_roles(sp(m));
            if (roles.certs.size() > yuzu::shared::cert::kMaxCertsPerSource)
                ++over_cap;
            for (const auto& r : roles.certs)
                if (!inside(r.der, m))
                    ++outside;
        }
    }
    CHECK(outside == 0);
    CHECK(over_cap == 0);
}
