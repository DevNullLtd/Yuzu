/**
 * test_cert_revocation.cpp -- the revocation list and OCSP response decoders (agents/shared/cert_revocation.hpp).
 * Pure. The vectors are written by OpenSSL and the hostile objects by the DER encoder of
 * tests/unit/cert_revocation_fixtures.hpp.
 *
 * ACCEPTANCE RULES, each with the case that goes red when its line is removed:
 *  - the bytes fill the span (no trailing byte): "trailing bytes".
 *  - one SEQUENCE, minimal lengths, every TLV reads, depth at most 32 (`rev_frame`): "hostile input" (prefixes,
 *    indefinite length, a length past the bytes, nesting past 32), "minimal lengths".
 *  - the signature algorithm reads and the signature is a BIT STRING (`read_algid`, `bit_string_bits`): "signature".
 *  - the inner and the outer CRL signature algorithms are the same bytes (`same_bytes`): "signature".
 *  - the version bound, and extensions only on a version-2 list (`v2`): "version".
 *  - a time reads as a real date (`rev_time`) and an entry's date has the shape of one (`time_shaped`): "times".
 *  - an Extensions SEQUENCE is not empty and each member is an extension envelope (`extensions_ok`): "extensions",
 *    "entry extensions", "single and response extensions".
 *  - the authority key identifier is read to its end, in DER of its own (`rev_whole`, `read_aki`): "authority key
 *    identifier".
 *  - a revocation reason is one defined CRLReason (`reason_ok`): "revocation reason".
 *  - a carried certificate is one the certificate walk reads whole (`carried_certificate`): "carried certificates".
 *  - an OCSP response carries responseBytes exactly when it is successful, of the basic type only: "status".
 *  - the BasicOCSPResponse fills its OCTET STRING: "trailing bytes".
 *  - the size cap on an object: "an object over the object cap is not read"; on one value (an issuer, a key
 *    identifier, a responder: `kMaxPropBytes`, the key forms `kMaxKeyIdBytes`): "a key identifier is optional", "a CRL
 *    issuer at the bound" and "an OCSP responder at the bound": a value over it refuses the object, never a cut value.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_revocation.hpp>

#include "cert_revocation_fixtures.hpp"

#include <cstddef>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace fx = yuzu::test::revocation_fixtures;
using fx::Bytes;

namespace {

std::span<const unsigned char> as_span(const Bytes& b) {
    return {b.data(), b.size()};
}

cert::ObjectRecord crl_of(const Bytes& b) {
    return cert::decode_crl(as_span(b));
}

cert::ObjectRecord ocsp_of(const Bytes& b) {
    return cert::decode_ocsp_response(as_span(b));
}

/// The value of the field of this key, "<absent>" when the record has none.
std::string field_of(const cert::ObjectRecord& r, const std::string& key) {
    for (const auto& f : r.fields)
        if (f.key == key)
            return f.value;
    return "<absent>";
}

bool has_field(const cert::ObjectRecord& r, const std::string& key) {
    return field_of(r, key) != "<absent>";
}

/// Every text the record carries, joined.
std::string all_text(const cert::ObjectRecord& r) {
    std::string out = r.id + r.subject + r.issuer + r.not_before + r.not_after + r.key_alg + r.sig_alg;
    for (const auto& n : r.notes)
        out += n;
    for (const auto& f : r.fields)
        out += f.key + f.value;
    return out;
}

/// Every proper prefix of `good` is refused by `decode`.
template <typename Decode>
void require_prefixes_refused(const Bytes& good, Decode decode) {
    for (std::size_t n = 0; n < good.size(); ++n) {
        const Bytes prefix(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n));
        CHECK_FALSE(decode(prefix).walked_as_certificate);
    }
}

/// A CRL of the default parts whose extensions are the ones given.
cert::ObjectRecord crl_with(std::initializer_list<Bytes> exts) {
    fx::CrlParts p;
    p.extensions = fx::extensions_wrap(exts);
    return crl_of(fx::crl(p));
}

/// A CRL of the default parts whose revoked list is this one entry.
cert::ObjectRecord crl_with_entry(const Bytes& entry) {
    fx::CrlParts p;
    p.revoked = fx::seq({entry});
    return crl_of(fx::crl(p));
}

cert::ObjectRecord ocsp_with(const fx::OcspParts& p) {
    return ocsp_of(fx::ocsp_response(fx::basic_ocsp(p)));
}

/// An OCSP response of the default parts whose single responses are this one.
cert::ObjectRecord ocsp_with_single(const Bytes& single) {
    fx::OcspParts p;
    p.responses = fx::seq({single});
    return ocsp_with(p);
}

const std::string kKeyId = "0102030405060708090a0b0c0d0e0f1011121314";
const std::string kCaKeyId = "8b0e71159b222452fedc4ec230ea341146faa7e4";
const std::string kCaName = "CN=Example Revocation CA,O=Example Ltd,C=GB";

} // namespace

TEST_CASE("cert_revocation: a CRL decodes with every listed field", "[cert_revocation]") {
    const Bytes der = fx::crl(fx::CrlParts{});
    const auto rec = crl_of(der);
    REQUIRE(rec.walked_as_certificate);
    CHECK(rec.decode == cert::DecodeStatus::ok);
    CHECK(rec.id == cert::object_id(as_span(der)));
    CHECK(rec.issuer == "CN=Test CRL CA");
    CHECK(rec.not_before == "2026-01-01T00:00:00Z");
    CHECK(rec.not_after == "2026-02-01T12:00:00Z");
    CHECK(rec.sig_alg == "sha256WithRSAEncryption");
    CHECK(field_of(rec, "crl.number") == "102");
    CHECK(field_of(rec, "crl.entries") == "3");
    CHECK(field_of(rec, "crl.aki") == kKeyId);
    CHECK_FALSE(has_field(rec, "crl.delta"));
    CHECK(rec.fields.size() == 3);
    CHECK(rec.notes.empty());
}

TEST_CASE("cert_revocation: CRLs written by OpenSSL decode with every listed field", "[cert_revocation]") {
    const Bytes der = fx::from_hex(fx::kCrlHex);
    const auto rec = crl_of(der);
    REQUIRE(rec.walked_as_certificate);
    CHECK(rec.decode == cert::DecodeStatus::ok);
    CHECK(rec.id == cert::object_id(as_span(der)));
    CHECK(rec.issuer == kCaName);
    CHECK(rec.not_before == "2026-01-01T00:00:00Z");
    CHECK(rec.not_after == "2026-02-01T12:00:00Z");
    CHECK(rec.sig_alg == "ecdsa-with-SHA256");
    CHECK(field_of(rec, "crl.number") == "102");
    CHECK(field_of(rec, "crl.entries") == "2");
    CHECK(field_of(rec, "crl.aki") == kCaKeyId);
    CHECK_FALSE(has_field(rec, "crl.delta"));
    CHECK(rec.fields.size() == 3);
    CHECK(rec.notes.empty());

    // an authority key identifier that also carries an issuer and a serial
    const auto with_issuer = crl_of(fx::from_hex(fx::kCrlAkiIssuerHex));
    REQUIRE(with_issuer.walked_as_certificate);
    CHECK(field_of(with_issuer, "crl.number") == "103");
    CHECK(field_of(with_issuer, "crl.entries") == "2");
    CHECK(field_of(with_issuer, "crl.aki") == kCaKeyId);
    CHECK(with_issuer.fields.size() == 3);

    // a delta list
    const auto delta = crl_of(fx::from_hex(fx::kCrlDeltaHex));
    REQUIRE(delta.walked_as_certificate);
    CHECK(field_of(delta, "crl.number") == "107");
    CHECK(field_of(delta, "crl.delta") == "true");
    CHECK(field_of(delta, "crl.entries") == "2");
    CHECK(field_of(delta, "crl.aki") == kCaKeyId);
    CHECK(delta.fields.size() == 4);
}

TEST_CASE("cert_revocation: a delta CRL names its indicator; a CRL with no extensions, no nextUpdate and no entries decodes",
          "[cert_revocation]") {
    fx::CrlParts delta;
    delta.extensions = fx::extensions_wrap({fx::crl_number_ext({0x07}), fx::delta_ext(), fx::aki_ext(fx::key_id())});
    const auto d = crl_of(fx::crl(delta));
    REQUIRE(d.walked_as_certificate);
    CHECK(field_of(d, "crl.delta") == "true");
    CHECK(field_of(d, "crl.number") == "7");

    fx::CrlParts bare;
    bare.version = {};
    bare.next_update = {};
    bare.revoked = {};
    bare.extensions = {};
    const auto b = crl_of(fx::crl(bare));
    REQUIRE(b.walked_as_certificate);
    CHECK(b.not_after.empty());
    CHECK(field_of(b, "crl.entries") == "0");
    CHECK_FALSE(has_field(b, "crl.number"));
    CHECK_FALSE(has_field(b, "crl.aki"));
    CHECK(b.fields.size() == 1);
}

TEST_CASE("cert_revocation: a key identifier is optional; one at the bound is delivered and one over it refuses the list",
          "[cert_revocation]") {
    fx::CrlParts none;
    none.extensions = fx::extensions_wrap({fx::extension(fx::oid_aki(), fx::seq({}))});
    const auto n = crl_of(fx::crl(none));
    REQUIRE(n.walked_as_certificate);
    CHECK_FALSE(has_field(n, "crl.aki"));

    // a key identifier is at most kMaxPropBytes / 2 octets: its hex is then exactly kMaxPropBytes
    constexpr std::size_t kMaxKeyId = cert::kMaxPropBytes / 2;
    fx::CrlParts at;
    at.extensions = fx::extensions_wrap({fx::aki_ext(Bytes(kMaxKeyId, 0x5c))});
    const auto a = crl_of(fx::crl(at));
    REQUIRE(a.walked_as_certificate);
    CHECK(field_of(a, "crl.aki").size() == cert::kMaxPropBytes);
    CHECK(a.notes.empty());

    // one octet more, and the earlier 40000: no value is emitted cut and no field of the list is delivered
    for (const std::size_t n : {kMaxKeyId + 1, std::size_t{40000}}) {
        INFO("key identifier octets " << n);
        fx::CrlParts big;
        big.extensions = fx::extensions_wrap({fx::aki_ext(Bytes(n, 0x5c))});
        const auto b = crl_of(fx::crl(big));
        CHECK_FALSE(b.walked_as_certificate);
        CHECK(b.fields.empty());
        CHECK(b.notes.empty());
    }
}

TEST_CASE("cert_revocation: a CRL issuer at the bound is delivered and one over it refuses the list", "[cert_revocation]") {
    // the issuer reads as `CN=<value>`: three octets of prefix
    constexpr std::size_t kRoom = cert::kMaxPropBytes - 3;
    fx::CrlParts at;
    at.issuer = fx::name(std::string(kRoom, 'A'));
    const auto a = crl_of(fx::crl(at));
    REQUIRE(a.walked_as_certificate);
    CHECK(a.issuer.size() == cert::kMaxPropBytes);
    CHECK(a.notes.empty());

    fx::CrlParts over;
    over.issuer = fx::name(std::string(kRoom + 1, 'A'));
    const auto o = crl_of(fx::crl(over));
    CHECK_FALSE(o.walked_as_certificate);
    CHECK(o.issuer.empty());
    CHECK(o.fields.empty());
    CHECK(o.notes.empty());
}

TEST_CASE("cert_revocation: the authority key identifier is read to its end", "[cert_revocation]") {
    const Bytes kid = fx::implicit_tag(0, fx::key_id());

    // the shapes RFC 5280 allows
    const auto full = crl_with({fx::aki_parts_ext(kid, fx::aki_issuer(), fx::aki_serial())});
    REQUIRE(full.walked_as_certificate);
    CHECK(field_of(full, "crl.aki") == kKeyId);
    const auto no_kid = crl_with({fx::aki_parts_ext({}, fx::aki_issuer(), fx::aki_serial())});
    REQUIRE(no_kid.walked_as_certificate);
    CHECK_FALSE(has_field(no_kid, "crl.aki"));
    CHECK(crl_with({fx::aki_parts_ext(kid, {}, {})}).walked_as_certificate);

    // a valid key identifier followed by a truncated tag inside the extension: 30 04 80 01 01 ff
    CHECK_FALSE(crl_with({fx::extension(fx::oid_aki(), Bytes{0x30, 0x04, 0x80, 0x01, 0x01, 0xff})}).walked_as_certificate);
    // a valid one followed by a field the type does not have, and by a second key identifier
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, {}, fx::implicit_tag(3, Bytes{0x01}))}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, kid, {})}).walked_as_certificate);
    // the fields out of order
    CHECK_FALSE(crl_with({fx::aki_parts_ext(fx::aki_serial(), fx::aki_issuer(), kid)}).walked_as_certificate);
    // the issuer and the serial come together
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, fx::aki_issuer(), {})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, {}, fx::aki_serial())}).walked_as_certificate);
    // an empty issuer, an issuer that holds no GeneralName, a constructed key identifier, an empty serial
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, fx::tlv(0xa1, {}), fx::aki_serial())}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, fx::tlv(0xa1, fx::integer({1})), fx::aki_serial())}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(fx::tlv(0xa0, fx::octets(fx::key_id())), {}, {})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, fx::aki_issuer(), fx::implicit_tag(2, {}))}).walked_as_certificate);
    // a length in the long form where the short one fits, inside the extension
    CHECK_FALSE(crl_with({fx::extension(fx::oid_aki(), Bytes{0x30, 0x81, 0x05, 0x80, 0x03, 0x01, 0x02, 0x03})}).walked_as_certificate);
    // a SEQUENCE and then more bytes inside the OCTET STRING
    CHECK_FALSE(crl_with({fx::extension(fx::oid_aki(), fx::cat({fx::seq({kid}), fx::null_value()}))}).walked_as_certificate);

    // DER of its own is held to the depth cap: ten levels read, forty do not
    CHECK(crl_with({fx::aki_parts_ext(kid, fx::aki_issuer_deep(10), fx::aki_serial())}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_parts_ext(kid, fx::aki_issuer_deep(40), fx::aki_serial())}).walked_as_certificate);
}

TEST_CASE("cert_revocation: the distribution point and freshest-CRL URLs appear in no field of the record", "[cert_revocation]") {
    fx::CrlParts p;
    p.extensions = fx::extensions_wrap({fx::crl_number_ext({0x01, 0x02}), fx::dp_url_ext("http://crl.example.test/ca.crl"),
                                        fx::freshest_url_ext("http://delta.example.test/d.crl"), fx::aki_ext(fx::key_id())});
    const Bytes der = fx::crl(p);
    const auto rec = crl_of(der);
    REQUIRE(rec.walked_as_certificate);
    // the URLs are in the bytes, so the check is not vacuous
    const std::string raw(der.begin(), der.end());
    REQUIRE(raw.find("crl.example.test") != std::string::npos);
    REQUIRE(raw.find("delta.example.test") != std::string::npos);
    const std::string text = all_text(rec);
    CHECK(text.find("example.test") == std::string::npos);
    CHECK(text.find("http") == std::string::npos);
    CHECK(rec.fields.size() == 3);
}

TEST_CASE("cert_revocation: a CRL with 100000 entries is counted and nothing is kept per entry", "[cert_revocation]") {
    fx::CrlParts p;
    p.revoked = fx::revoked_list(100000);
    const Bytes der = fx::crl(p);
    REQUIRE(der.size() < cert::kMaxObjectBytes);
    const auto rec = crl_of(der);
    REQUIRE(rec.walked_as_certificate);
    CHECK(field_of(rec, "crl.entries") == "100000");
    // the record's size does not depend on the entries: three fields of at most a few dozen characters
    CHECK(rec.fields.size() == 3);
    std::size_t bytes = 0;
    for (const auto& f : rec.fields)
        bytes += f.key.size() + f.value.size();
    CHECK(bytes < 128);
    CHECK(rec.names.empty());
    CHECK(rec.sans.empty());
    CHECK(rec.exts.empty());
    CHECK(rec.notes.empty());
}

TEST_CASE("cert_revocation: a CRL hostile set: prefixes, an indefinite length, a lying length, nesting, a wrong tag",
          "[cert_revocation]") {
    const Bytes good = fx::crl(fx::CrlParts{});
    REQUIRE(crl_of(good).walked_as_certificate);
    require_prefixes_refused(good, crl_of);
    // the same of the vectors OpenSSL wrote, one with an issuer and a serial in its authority key identifier
    require_prefixes_refused(fx::from_hex(fx::kCrlHex), crl_of);
    require_prefixes_refused(fx::from_hex(fx::kCrlAkiIssuerHex), crl_of);

    // an indefinite length on the outer SEQUENCE
    Bytes indefinite{0x30, 0x80};
    const Bytes body = fx::content_of(good);
    indefinite.insert(indefinite.end(), body.begin(), body.end());
    indefinite.push_back(0x00);
    indefinite.push_back(0x00);
    CHECK_FALSE(crl_of(indefinite).walked_as_certificate);

    // a revoked list whose header claims more content than the bytes hold, and one that claims more entries than
    // there are bytes left for
    fx::CrlParts lying;
    lying.revoked = fx::tlv_claiming(0x30, 0x00ffffff, fx::revoked_content(3));
    CHECK_FALSE(crl_of(fx::crl(lying)).walked_as_certificate);
    fx::CrlParts huge_count;
    huge_count.revoked = fx::tlv_claiming(0x30, 0x7fffffff, {});
    CHECK_FALSE(crl_of(fx::crl(huge_count)).walked_as_certificate);

    // nesting, where the type allows any value (the parameters of the algorithm): ten levels read, forty do not
    const auto nested = [](int levels) {
        fx::CrlParts p;
        p.tbs_alg = fx::seq({fx::oid_sha256_rsa(), fx::nest(levels)});
        p.outer_alg = p.tbs_alg;
        return fx::crl(p);
    };
    CHECK(crl_of(nested(10)).walked_as_certificate);
    CHECK_FALSE(crl_of(nested(40)).walked_as_certificate);

    // a wrong outer tag
    Bytes set_tag = good;
    set_tag[0] = 0x31;
    CHECK_FALSE(crl_of(set_tag).walked_as_certificate);
    Bytes octet_tag = good;
    octet_tag[0] = 0x04;
    CHECK_FALSE(crl_of(octet_tag).walked_as_certificate);
    CHECK_FALSE(crl_of({}).walked_as_certificate);
}

TEST_CASE("cert_revocation: a CRL refuses a trailing byte, another list after it and a non-minimal length", "[cert_revocation]") {
    const Bytes good = fx::crl(fx::CrlParts{});
    Bytes one = good;
    one.push_back(0x00);
    CHECK_FALSE(crl_of(one).walked_as_certificate);
    Bytes two = good;
    two.insert(two.end(), good.begin(), good.end());
    CHECK_FALSE(crl_of(two).walked_as_certificate);
    Bytes vector_one = fx::from_hex(fx::kCrlHex);
    vector_one.push_back(0x00);
    CHECK_FALSE(crl_of(vector_one).walked_as_certificate);

    // the version INTEGER with its length in the long form
    fx::CrlParts p;
    p.version = Bytes{0x02, 0x81, 0x01, 0x01};
    CHECK_FALSE(crl_of(fx::crl(p)).walked_as_certificate);
}

TEST_CASE("cert_revocation: a CRL needs a signature algorithm and a signature BIT STRING, and the two algorithms agree",
          "[cert_revocation]") {
    fx::CrlParts no_sig;
    no_sig.sig = {};
    CHECK_FALSE(crl_of(fx::crl(no_sig)).walked_as_certificate);

    fx::CrlParts octet_sig;
    octet_sig.sig = fx::octets(Bytes(32, 0xa5));
    CHECK_FALSE(crl_of(fx::crl(octet_sig)).walked_as_certificate);

    fx::CrlParts no_alg;
    no_alg.outer_alg = fx::oid_sha256_rsa();
    CHECK_FALSE(crl_of(fx::crl(no_alg)).walked_as_certificate);

    fx::CrlParts two_params;
    two_params.outer_alg = fx::seq({fx::oid_sha256_rsa(), fx::null_value(), fx::null_value()});
    CHECK_FALSE(crl_of(fx::crl(two_params)).walked_as_certificate);

    fx::CrlParts no_tbs_alg;
    no_tbs_alg.tbs_alg = fx::null_value();
    CHECK_FALSE(crl_of(fx::crl(no_tbs_alg)).walked_as_certificate);

    // two algorithms that each read, and differ: by OID, and by their parameters
    fx::CrlParts other_alg;
    other_alg.outer_alg = fx::sig_alg_384();
    CHECK_FALSE(crl_of(fx::crl(other_alg)).walked_as_certificate);
    fx::CrlParts other_params;
    other_params.outer_alg = fx::seq({fx::oid_sha256_rsa()});
    CHECK_FALSE(crl_of(fx::crl(other_params)).walked_as_certificate);
}

TEST_CASE("cert_revocation: a CRL version is absent or v2, and extensions need v2", "[cert_revocation]") {
    fx::CrlParts v1;
    v1.version = fx::integer({0});
    CHECK_FALSE(crl_of(fx::crl(v1)).walked_as_certificate);
    fx::CrlParts v3;
    v3.version = fx::integer({2});
    CHECK_FALSE(crl_of(fx::crl(v3)).walked_as_certificate);
    fx::CrlParts big;
    big.version = fx::integer({0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01});
    CHECK_FALSE(crl_of(fx::crl(big)).walked_as_certificate);

    // no version and the list extensions only: refused; no version and an entry extension only: refused
    fx::CrlParts list_ext;
    list_ext.version = {};
    list_ext.revoked = fx::seq({fx::revoked_entry(fx::integer({0x01}))});
    CHECK_FALSE(crl_of(fx::crl(list_ext)).walked_as_certificate);
    fx::CrlParts entry_ext;
    entry_ext.version = {};
    entry_ext.extensions = {};
    CHECK_FALSE(crl_of(fx::crl(entry_ext)).walked_as_certificate);

    // no version and no extension anywhere reads; so does v2 with none
    fx::CrlParts plain_v1;
    plain_v1.version = {};
    plain_v1.extensions = {};
    plain_v1.revoked = fx::seq({fx::revoked_entry(fx::integer({0x01}))});
    CHECK(crl_of(fx::crl(plain_v1)).walked_as_certificate);
    fx::CrlParts plain_v2;
    plain_v2.extensions = {};
    CHECK(crl_of(fx::crl(plain_v2)).walked_as_certificate);
}

TEST_CASE("cert_revocation: a CRL time reads as a real date and an entry date has the shape of one", "[cert_revocation]") {
    fx::CrlParts month13;
    month13.this_update = fx::utc("261301000000Z");
    CHECK_FALSE(crl_of(fx::crl(month13)).walked_as_certificate);

    fx::CrlParts no_this;
    no_this.this_update = {};
    no_this.next_update = {};
    CHECK_FALSE(crl_of(fx::crl(no_this)).walked_as_certificate);

    fx::CrlParts text_time;
    text_time.next_update = fx::utf8("260201120000Z");
    CHECK_FALSE(crl_of(fx::crl(text_time)).walked_as_certificate);

    CHECK(crl_with_entry(fx::seq({fx::integer({0x01}), fx::utc("260101000000Z")})).walked_as_certificate);
    CHECK(crl_with_entry(fx::seq({fx::integer({0x01}), fx::gen("20260101000000Z")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::integer({0x01}), fx::utc("26010100000AZ")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::integer({0x01}), fx::utc("2601010000Z")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::integer({0x01}), fx::utf8("260101000000Z")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::utc("260101000000Z")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::integer({}), fx::utc("260101000000Z")})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::seq({fx::integer({0x01}), fx::utc("260101000000Z"), fx::null_value()})).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::integer({0x01})).walked_as_certificate);
}

TEST_CASE("cert_revocation: a malformed or repeated extension of those read refuses the CRL", "[cert_revocation]") {
    CHECK(crl_with({fx::crl_number_ext({0x01})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::crl_number_ext({0x01}), fx::crl_number_ext({0x02})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::crl_number_ext({0x80})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::extension(fx::oid_crl_number(), fx::null_value())}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::aki_ext(fx::key_id()), fx::aki_ext(fx::key_id())}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::delta_ext(), fx::delta_ext()}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::extension(fx::oid_aki(), fx::null_value())}).walked_as_certificate);
    // the INTEGER of a cRLNumber with its length in the long form, and one with a byte after it
    CHECK_FALSE(crl_with({fx::extension(fx::oid_crl_number(), Bytes{0x02, 0x81, 0x01, 0x01})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::extension(fx::oid_crl_number(), fx::cat({fx::integer({0x01}), fx::null_value()}))}).walked_as_certificate);

    // twenty octets are the most a cRLNumber has
    Bytes twenty(20, 0x11);
    Bytes twenty_one(21, 0x11);
    const auto number = [&](const Bytes& v) {
        return crl_with({fx::extension(fx::oid_crl_number(), fx::tlv(0x02, v))});
    };
    CHECK(number(twenty).walked_as_certificate);
    CHECK_FALSE(number(twenty_one).walked_as_certificate);

    // an extension of a kind this decoder does not read is not read and does not refuse
    CHECK(crl_with({fx::extension(fx::oid({0x2a, 0x03}), fx::null_value())}).walked_as_certificate);
    // an extension that is not SEQUENCE { OID, [BOOLEAN], OCTET STRING } refuses
    CHECK_FALSE(crl_with({fx::seq({fx::oid_crl_number()})}).walked_as_certificate);
    CHECK_FALSE(crl_with({fx::integer({0x01})}).walked_as_certificate);
    // the list of extensions is not empty
    fx::CrlParts empty_list;
    empty_list.extensions = fx::explicit_tag(0, fx::seq({}));
    CHECK_FALSE(crl_of(fx::crl(empty_list)).walked_as_certificate);
}

TEST_CASE("cert_revocation: the extensions of a revoked entry are extensions", "[cert_revocation]") {
    const Bytes serial = fx::integer({0x01});
    CHECK(crl_with_entry(fx::revoked_entry(serial, fx::seq({fx::reason_ext()}))).walked_as_certificate);
    CHECK(crl_with_entry(fx::revoked_entry(serial, fx::seq({fx::reason_ext(), fx::extension(fx::oid({0x55, 0x1d, 0x18}), fx::gen("20251231000000Z"))})))
              .walked_as_certificate);
    // empty, a member that is not an extension, an extension with no value, and no SEQUENCE at all
    CHECK_FALSE(crl_with_entry(fx::revoked_entry(serial, fx::seq({}))).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::revoked_entry(serial, fx::seq({fx::integer({0x01})}))).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::revoked_entry(serial, fx::seq({fx::seq({fx::oid_reason_code()})}))).walked_as_certificate);
    CHECK_FALSE(crl_with_entry(fx::revoked_entry(serial, fx::null_value())).walked_as_certificate);
    // a good extension and then a bad one
    CHECK_FALSE(crl_with_entry(fx::revoked_entry(serial, fx::seq({fx::reason_ext(), fx::null_value()}))).walked_as_certificate);
}

TEST_CASE("cert_revocation: an object over the object cap is not read", "[cert_revocation]") {
    fx::CrlParts p;
    p.revoked = fx::revoked_list(200000);
    const Bytes der = fx::crl(p);
    REQUIRE(der.size() > cert::kMaxObjectBytes);
    CHECK_FALSE(crl_of(der).walked_as_certificate);
    CHECK_FALSE(ocsp_of(der).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP response decodes with every listed field", "[cert_revocation]") {
    const Bytes der = fx::ocsp_response(fx::basic_ocsp(fx::OcspParts{}));
    const auto rec = ocsp_of(der);
    REQUIRE(rec.walked_as_certificate);
    CHECK(rec.decode == cert::DecodeStatus::ok);
    CHECK(rec.id == cert::object_id(as_span(der)));
    CHECK(rec.not_before == "2026-01-01T00:00:00Z");
    CHECK(rec.not_after == "2026-01-07T00:00:00Z"); // the earliest of the two nextUpdate values
    CHECK(rec.sig_alg == "sha256WithRSAEncryption");
    CHECK(field_of(rec, "ocsp.status") == "successful");
    CHECK(field_of(rec, "ocsp.responder") == "CN=Test OCSP Responder");
    CHECK(field_of(rec, "ocsp.responses") == "3");
    CHECK(field_of(rec, "ocsp.good") == "1");
    CHECK(field_of(rec, "ocsp.revoked") == "1");
    CHECK(field_of(rec, "ocsp.unknown") == "1");
    CHECK(field_of(rec, "ocsp.certs") == "1");
    CHECK(rec.fields.size() == 7);
    CHECK(rec.notes.empty());
}

TEST_CASE("cert_revocation: an OCSP response written by OpenSSL decodes with every listed field", "[cert_revocation]") {
    const Bytes der = fx::from_hex(fx::kOcspHex);
    // the response carries the certificate the tests also use as a carried one
    REQUIRE(fx::kOcspHex.find(fx::kCaCertHex) != std::string::npos);
    const auto rec = ocsp_of(der);
    REQUIRE(rec.walked_as_certificate);
    CHECK(rec.decode == cert::DecodeStatus::ok);
    CHECK(rec.id == cert::object_id(as_span(der)));
    CHECK(rec.not_before == "2026-12-09T13:29:52Z");
    CHECK(rec.not_after == "2026-12-16T13:29:52Z");
    CHECK(rec.sig_alg == "ecdsa-with-SHA256");
    CHECK(field_of(rec, "ocsp.status") == "successful");
    CHECK(field_of(rec, "ocsp.responder") == kCaName);
    CHECK(field_of(rec, "ocsp.responses") == "3");
    CHECK(field_of(rec, "ocsp.good") == "1");
    CHECK(field_of(rec, "ocsp.revoked") == "1");
    CHECK(field_of(rec, "ocsp.unknown") == "1");
    CHECK(field_of(rec, "ocsp.certs") == "1");
    CHECK(rec.fields.size() == 7);
    CHECK(rec.notes.empty());
}

TEST_CASE("cert_revocation: an OCSP responder at the bound is delivered and one over it refuses the response, by name and by key",
          "[cert_revocation]") {
    constexpr std::size_t kRoom = cert::kMaxPropBytes - 3; // `CN=<value>`
    constexpr std::size_t kMaxKeyId = cert::kMaxPropBytes / 2;
    const auto with_responder = [](const Bytes& responder) {
        fx::OcspParts p;
        p.responder = responder;
        return ocsp_with(p);
    };
    const auto by_name = [](std::size_t n) { return fx::explicit_tag(1, fx::name(std::string(n, 'A'))); };
    const auto by_key = [](std::size_t n) { return fx::explicit_tag(2, fx::octets(Bytes(n, 0xaa))); };

    const auto name_at = with_responder(by_name(kRoom));
    REQUIRE(name_at.walked_as_certificate);
    CHECK(field_of(name_at, "ocsp.responder").size() == cert::kMaxPropBytes);
    const auto key_at = with_responder(by_key(kMaxKeyId));
    REQUIRE(key_at.walked_as_certificate);
    CHECK(field_of(key_at, "ocsp.responder").size() == cert::kMaxPropBytes);

    for (const auto& over : {with_responder(by_name(kRoom + 1)), with_responder(by_key(kMaxKeyId + 1))}) {
        CHECK_FALSE(over.walked_as_certificate);
        CHECK(over.fields.empty()); // no field of a refused response is delivered, and no note stands for one
        CHECK(over.notes.empty());
    }
}

TEST_CASE("cert_revocation: an OCSP responder by key, no certificates, no nextUpdate and a v1 version decode", "[cert_revocation]") {
    fx::OcspParts p;
    p.responder = fx::explicit_tag(2, fx::octets(Bytes(20, 0xaa)));
    p.certs = {};
    p.version = fx::explicit_tag(0, fx::integer({0}));
    p.responses = fx::seq({fx::single(fx::status_good(), ""), fx::single(fx::status_good(), "")});
    const auto rec = ocsp_with(p);
    REQUIRE(rec.walked_as_certificate);
    CHECK(field_of(rec, "ocsp.responder") == std::string(40, 'a'));
    CHECK(field_of(rec, "ocsp.certs") == "0");
    CHECK(field_of(rec, "ocsp.good") == "2");
    CHECK(field_of(rec, "ocsp.responses") == "2");
    CHECK(rec.not_after.empty());

    // two carried certificates are two
    fx::OcspParts two;
    two.certs = fx::explicit_tag(0, fx::seq({fx::from_hex(fx::kCaCertHex), fx::from_hex(fx::kCaCertHex)}));
    CHECK(field_of(ocsp_with(two), "ocsp.certs") == "2");
}

TEST_CASE("cert_revocation: a non-successful OCSP response is accepted with its status only", "[cert_revocation]") {
    const struct {
        unsigned char value;
        const char* name;
    } kStatuses[] = {{1, "malformed_request"}, {2, "internal_error"}, {3, "try_later"}, {5, "sig_required"}, {6, "unauthorized"}};
    for (const auto& s : kStatuses) {
        const auto rec = ocsp_of(fx::ocsp_status_only(s.value));
        REQUIRE(rec.walked_as_certificate);
        CHECK(field_of(rec, "ocsp.status") == s.name);
        CHECK(rec.fields.size() == 1);
    }
}

TEST_CASE("cert_revocation: OCSP status rules: responseBytes exactly when successful, a value in the RFC's set", "[cert_revocation]") {
    // successful with no responseBytes
    CHECK_FALSE(ocsp_of(fx::ocsp_status_only(0)).walked_as_certificate);
    // the unused value and one past the last
    CHECK_FALSE(ocsp_of(fx::ocsp_status_only(4)).walked_as_certificate);
    CHECK_FALSE(ocsp_of(fx::ocsp_status_only(7)).walked_as_certificate);
    // a status that is not an ENUMERATED, and one of two octets
    CHECK_FALSE(ocsp_of(fx::seq({fx::integer({0})})).walked_as_certificate);
    CHECK_FALSE(ocsp_of(fx::seq({fx::tlv(0x0a, Bytes{0x00, 0x00})})).walked_as_certificate);
    // a non-successful status that carries responseBytes
    const Bytes basic = fx::basic_ocsp(fx::OcspParts{});
    const Bytes with_bytes = fx::seq({fx::enumerated(3), fx::explicit_tag(0, fx::seq({fx::oid_ocsp_basic(), fx::octets(basic)}))});
    CHECK_FALSE(ocsp_of(with_bytes).walked_as_certificate);
    // a response type other than the basic one
    const Bytes other_type = fx::ocsp_response(basic, fx::oid({0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02}));
    CHECK_FALSE(ocsp_of(other_type).walked_as_certificate);
    // a third element
    const Bytes extra = fx::seq({fx::enumerated(0), fx::explicit_tag(0, fx::seq({fx::oid_ocsp_basic(), fx::octets(basic)})),
                                 fx::null_value()});
    CHECK_FALSE(ocsp_of(extra).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP hostile set: prefixes, an indefinite length, a lying length, nesting, a wrong tag",
          "[cert_revocation]") {
    const Bytes good = fx::ocsp_response(fx::basic_ocsp(fx::OcspParts{}));
    REQUIRE(ocsp_of(good).walked_as_certificate);
    require_prefixes_refused(good, ocsp_of);
    require_prefixes_refused(fx::from_hex(fx::kOcspHex), ocsp_of);

    Bytes indefinite{0x30, 0x80};
    const Bytes body = fx::content_of(good);
    indefinite.insert(indefinite.end(), body.begin(), body.end());
    indefinite.push_back(0x00);
    indefinite.push_back(0x00);
    CHECK_FALSE(ocsp_of(indefinite).walked_as_certificate);

    // a responses list whose header claims more content than the bytes hold, and one that claims a huge size
    fx::OcspParts lying;
    lying.responses = fx::tlv_claiming(0x30, 0x00ffffff, fx::cat({fx::single(fx::status_good(), "")}));
    CHECK_FALSE(ocsp_with(lying).walked_as_certificate);
    fx::OcspParts huge_count;
    huge_count.responses = fx::tlv_claiming(0x30, 0x7fffffff, {});
    CHECK_FALSE(ocsp_with(huge_count).walked_as_certificate);

    // nesting inside the BasicOCSPResponse, where the type allows any value (the parameters of the algorithm):
    // ten levels read, forty do not
    const auto nested = [](int levels) {
        fx::OcspParts p;
        p.alg = fx::seq({fx::oid_sha256_rsa(), fx::nest(levels)});
        return ocsp_with(p);
    };
    CHECK(nested(10).walked_as_certificate);
    CHECK_FALSE(nested(40).walked_as_certificate);

    Bytes set_tag = good;
    set_tag[0] = 0x31;
    CHECK_FALSE(ocsp_of(set_tag).walked_as_certificate);
    Bytes octet_tag = good;
    octet_tag[0] = 0x04;
    CHECK_FALSE(ocsp_of(octet_tag).walked_as_certificate);
    CHECK_FALSE(ocsp_of({}).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP response refuses a trailing byte, outside and inside its OCTET STRING", "[cert_revocation]") {
    const Bytes basic = fx::basic_ocsp(fx::OcspParts{});
    Bytes outside = fx::ocsp_response(basic);
    outside.push_back(0x00);
    CHECK_FALSE(ocsp_of(outside).walked_as_certificate);
    Bytes vector_outside = fx::from_hex(fx::kOcspHex);
    vector_outside.push_back(0x00);
    CHECK_FALSE(ocsp_of(vector_outside).walked_as_certificate);

    Bytes inside = basic;
    inside.push_back(0x00);
    CHECK_FALSE(ocsp_of(fx::ocsp_response(inside)).walked_as_certificate);

    // a basic response inside the OCTET STRING whose length is written in three octets
    const Bytes content = fx::content_of(basic);
    Bytes long_form{0x30, 0x83, 0x00, static_cast<unsigned char>(content.size() >> 8), static_cast<unsigned char>(content.size() & 0xffu)};
    long_form.insert(long_form.end(), content.begin(), content.end());
    CHECK_FALSE(ocsp_of(fx::ocsp_response(long_form)).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP response needs a signature algorithm and a signature BIT STRING", "[cert_revocation]") {
    fx::OcspParts no_sig;
    no_sig.sig = {};
    CHECK_FALSE(ocsp_with(no_sig).walked_as_certificate);

    fx::OcspParts octet_sig;
    octet_sig.sig = fx::octets(Bytes(32, 0x5a));
    CHECK_FALSE(ocsp_with(octet_sig).walked_as_certificate);

    fx::OcspParts no_alg;
    no_alg.alg = fx::null_value();
    CHECK_FALSE(ocsp_with(no_alg).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP version is absent or v1", "[cert_revocation]") {
    fx::OcspParts v2;
    v2.version = fx::explicit_tag(0, fx::integer({1}));
    CHECK_FALSE(ocsp_with(v2).walked_as_certificate);
}

TEST_CASE("cert_revocation: OCSP times, responder and single responses are checked", "[cert_revocation]") {
    fx::OcspParts utc_produced;
    utc_produced.produced = fx::utc("260101000000Z");
    CHECK_FALSE(ocsp_with(utc_produced).walked_as_certificate);

    fx::OcspParts bad_date;
    bad_date.produced = fx::gen("20260230000000Z");
    CHECK_FALSE(ocsp_with(bad_date).walked_as_certificate);

    fx::OcspParts no_responder;
    no_responder.responder = {};
    CHECK_FALSE(ocsp_with(no_responder).walked_as_certificate);

    fx::OcspParts key_not_octets;
    key_not_octets.responder = fx::explicit_tag(2, fx::null_value());
    CHECK_FALSE(ocsp_with(key_not_octets).walked_as_certificate);

    CHECK_FALSE(ocsp_with_single(fx::single(fx::implicit_tag(3, {}), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::implicit_tag(0, Bytes{0x00}), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_good(), "20260001000000Z")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::integer({1})).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::seq({fx::seq({fx::integer({1})}), fx::status_good(), fx::gen("20251231000000Z")})).walked_as_certificate);

    // the earliest nextUpdate wins whatever the order
    fx::OcspParts order;
    order.responses = fx::seq({fx::single(fx::status_good(), "20260110000000Z"), fx::single(fx::status_good(), "20260103000000Z"),
                               fx::single(fx::status_good(), "20260105000000Z")});
    CHECK(ocsp_with(order).not_after == "2026-01-03T00:00:00Z");
}

TEST_CASE("cert_revocation: a revocation reason is one RFC 5280 defines", "[cert_revocation]") {
    // no reason, and every value the RFC defines
    CHECK(ocsp_with_single(fx::single(fx::status_revoked({}), "")).walked_as_certificate);
    for (const unsigned char v : {0, 1, 2, 3, 4, 5, 6, 8, 9, 10}) {
        INFO("reason " << static_cast<int>(v));
        CHECK(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::enumerated(v))), "")).walked_as_certificate);
    }
    // the unused value and one past the last
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::enumerated(7))), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::enumerated(11))), "")).walked_as_certificate);
    // the wrapper around something that is not a one-octet ENUMERATED
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::null_value())), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::integer({1}))), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, fx::tlv(0x0a, Bytes{0x00, 0x01}))), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::explicit_tag(0, {})), "")).walked_as_certificate);
    // a primitive [0], and a part after the reason
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::implicit_tag(0, Bytes{0x01})), "")).walked_as_certificate);
    CHECK_FALSE(ocsp_with_single(fx::single(fx::status_revoked(fx::cat({fx::explicit_tag(0, fx::enumerated(1)), fx::null_value()})), ""))
                    .walked_as_certificate);
}

TEST_CASE("cert_revocation: OCSP single and response extensions are extensions", "[cert_revocation]") {
    const Bytes good_single = fx::single(fx::status_good(), "", fx::explicit_tag(1, fx::seq({fx::nonce_ext()})));
    const auto one = ocsp_with_single(good_single);
    REQUIRE(one.walked_as_certificate);
    CHECK(field_of(one, "ocsp.responses") == "1");

    fx::OcspParts good_response;
    good_response.response_exts = fx::explicit_tag(1, fx::seq({fx::nonce_ext()}));
    CHECK(ocsp_with(good_response).walked_as_certificate);

    // the wrapper around something that is not a non-empty SEQUENCE of extensions
    const Bytes bad_wrappers[] = {
        fx::explicit_tag(1, fx::null_value()),
        fx::explicit_tag(1, fx::seq({})),
        fx::explicit_tag(1, fx::seq({fx::integer({1})})),
        fx::explicit_tag(1, fx::seq({fx::seq({fx::oid_ocsp_nonce()})})),
        fx::explicit_tag(1, fx::seq({fx::nonce_ext(), fx::null_value()})),
        fx::explicit_tag(1, fx::nest(3)),
        fx::explicit_tag(1, {}),
    };
    for (const Bytes& wrapper : bad_wrappers) {
        fx::OcspParts p;
        p.response_exts = wrapper;
        CHECK_FALSE(ocsp_with(p).walked_as_certificate);
        CHECK_FALSE(ocsp_with_single(fx::single(fx::status_good(), "", wrapper)).walked_as_certificate);
    }
}

TEST_CASE("cert_revocation: a carried certificate is a certificate the walk reads whole", "[cert_revocation]") {
    const Bytes ca = fx::from_hex(fx::kCaCertHex);
    const auto with_certs = [](const Bytes& list) {
        fx::OcspParts p;
        p.certs = fx::explicit_tag(0, list);
        return ocsp_with(p);
    };
    REQUIRE(with_certs(fx::seq({ca})).walked_as_certificate);

    // placeholders that are a SEQUENCE and nothing more
    CHECK_FALSE(with_certs(fx::seq({fx::seq({fx::integer({1})})})).walked_as_certificate);
    CHECK_FALSE(with_certs(fx::seq({fx::seq({})})).walked_as_certificate);
    // the right three parts with an empty TBSCertificate, and with a bad signature algorithm
    CHECK_FALSE(with_certs(fx::seq({fx::seq({fx::seq({}), fx::sig_alg(), fx::signature()})})).walked_as_certificate);
    // a good certificate and then a placeholder, a non-SEQUENCE, and a list that is not a SEQUENCE
    CHECK_FALSE(with_certs(fx::seq({ca, fx::seq({fx::integer({2})})})).walked_as_certificate);
    CHECK_FALSE(with_certs(fx::seq({ca, fx::integer({2})})).walked_as_certificate);
    CHECK_FALSE(with_certs(ca).walked_as_certificate);
    // a certificate cut short inside its own SEQUENCE
    Bytes cut = ca;
    cut.resize(cut.size() - 4);
    CHECK_FALSE(with_certs(fx::seq({cut})).walked_as_certificate);
    // a part after the list, and a certificate list that is not wrapped in [0]
    fx::OcspParts after;
    after.certs = fx::cat({fx::explicit_tag(0, fx::seq({ca})), fx::null_value()});
    CHECK_FALSE(ocsp_with(after).walked_as_certificate);
    fx::OcspParts unwrapped;
    unwrapped.certs = fx::seq({ca});
    CHECK_FALSE(ocsp_with(unwrapped).walked_as_certificate);
}

TEST_CASE("cert_revocation: an OCSP response with many single responses is counted", "[cert_revocation]") {
    Bytes list;
    for (int i = 0; i < 1000; ++i) {
        const Bytes one = fx::single(i % 2 == 0 ? fx::status_good() : fx::status_unknown(), "");
        list.insert(list.end(), one.begin(), one.end());
    }
    fx::OcspParts p;
    p.responses = fx::tlv(0x30, list);
    const auto rec = ocsp_with(p);
    REQUIRE(rec.walked_as_certificate);
    CHECK(field_of(rec, "ocsp.responses") == "1000");
    CHECK(field_of(rec, "ocsp.good") == "500");
    CHECK(field_of(rec, "ocsp.unknown") == "500");
    CHECK(field_of(rec, "ocsp.revoked") == "0");
    CHECK(rec.fields.size() == 7);
}

TEST_CASE("cert_revocation: a CRL is refused by the OCSP decoder and an OCSP response by the CRL decoder", "[cert_revocation]") {
    const Bytes the_crl = fx::crl(fx::CrlParts{});
    const Bytes the_ocsp = fx::ocsp_response(fx::basic_ocsp(fx::OcspParts{}));
    const Bytes the_status = fx::ocsp_status_only(3);
    REQUIRE(crl_of(the_crl).walked_as_certificate);
    REQUIRE(ocsp_of(the_ocsp).walked_as_certificate);
    CHECK_FALSE(ocsp_of(the_crl).walked_as_certificate);
    CHECK_FALSE(crl_of(the_ocsp).walked_as_certificate);
    CHECK_FALSE(crl_of(the_status).walked_as_certificate);
    // the vectors OpenSSL wrote, crossed
    const Bytes vector_crl = fx::from_hex(fx::kCrlHex);
    const Bytes vector_ocsp = fx::from_hex(fx::kOcspHex);
    CHECK_FALSE(ocsp_of(vector_crl).walked_as_certificate);
    CHECK_FALSE(crl_of(vector_ocsp).walked_as_certificate);
    // a refused record still has the identity of its bytes
    CHECK(ocsp_of(the_crl).id == cert::object_id(as_span(the_crl)));
}
