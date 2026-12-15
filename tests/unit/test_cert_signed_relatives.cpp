/**
 * test_cert_signed_relatives.cpp -- the SignedData content walk of agents/shared/cert_cms.hpp: the content type and
 * the exact content bytes of each sort of content, and the refusal of every hostile token. Pure. Fixtures are the
 * openssl-written SignedData and the byte builders of tests/unit/cert_signed_relatives_fixtures.hpp.
 *
 * Each case names, in the comment above it, the line of cert_cms.hpp whose removal turns it red. The walk checks an
 * input twice over (the member-by-member read, and a structure pass over the parts it holds), so a sweep of faults can
 * be refused by two or three guards at once. A sweep says so, and the cases that isolate each guard are named
 * beside it.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_cms.hpp>
#include <cert_signed_relatives.hpp>

#include "cert_budget_shims.hpp"
#include "cert_signed_relatives_fixtures.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cms = yuzu::shared::cert::cms;
namespace fx = yuzu::test::signed_relatives;

namespace {

using Bytes = fx::Bytes;

std::span<const unsigned char> span_of(const Bytes& b) {
    return {b.data(), b.size()};
}

Bytes from_hex(const std::string& hex) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

std::span<const unsigned char> content_inside(std::span<const unsigned char> whole, std::span<const unsigned char> part) {
    REQUIRE(part.data() >= whole.data());
    REQUIRE(part.data() + part.size() <= whole.data() + whole.size());
    return part;
}

/// A SEQUENCE nested `depth` deep around an empty SEQUENCE.
Bytes nested(std::size_t depth) {
    Bytes inner = fx::sequence(Bytes{});
    for (std::size_t i = 0; i < depth; ++i)
        inner = fx::sequence(inner);
    return inner;
}

/// The tokens the prefix sweep cuts: a trust list, a timestamp token and an openssl SignedData over data.
std::vector<Bytes> sweep_tokens() {
    return {fx::ctl_token(3), fx::tst_token(), from_hex(fx::kOpensslCmsDataHex)};
}

/// Three tokens that differ only in where an indefinite length sits: none (the control), the SignedData, the
/// ContentInfo.
struct Indefinite {
    Bytes control;
    Bytes inner;
    Bytes outer;
};

Indefinite indefinite_tokens() {
    const Bytes end{0x00, 0x00};
    const Bytes encap = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.1"), fx::tlv(0xA0, fx::octets(Bytes{1, 2, 3}))}));
    const Bytes members = fx::cat({fx::integer({3}), fx::tlv(0x31, Bytes{}), encap, fx::tlv(0x31, Bytes{})});
    const Bytes sd_definite = fx::sequence(members);
    const Bytes sd_indefinite = fx::cat({Bytes{0x30, 0x80}, members, end});
    const Bytes sd_oid = fx::oid("1.2.840.113549.1.7.2");
    return {fx::sequence(fx::cat({sd_oid, fx::tlv(0xA0, sd_definite)})),
            fx::sequence(fx::cat({sd_oid, fx::tlv(0xA0, sd_indefinite)})),
            fx::cat({Bytes{0x30, 0x80}, sd_oid, fx::tlv(0xA0, sd_definite), end})};
}

/// A trust-list token whose trustedSubjects SEQUENCE claims 127 bytes where the SEQUENCE around it holds fewer.
Bytes overrunning_entries() {
    Bytes der = fx::ctl_token(3);
    const Bytes entries = fx::sequence(fx::cat({fx::ctl_entry(), fx::ctl_entry(), fx::ctl_entry()}));
    const auto at = std::search(der.begin(), der.end(), entries.begin(), entries.end());
    REQUIRE(at != der.end());
    REQUIRE(*(at + 1) == 0x48); // 3 entries of 24 bytes: a short-form length
    *(at + 1) = 0x7F;
    return der;
}

/// A timestamp token whose outer length is four octets claiming 4 GiB.
Bytes huge_length() {
    Bytes huge = fx::tst_token();
    huge[1] = 0x84;
    huge.insert(huge.begin() + 2, {0xFF, 0xFF, 0xFF, 0xFF});
    return huge;
}

} // namespace

// Pins, per section: the OCTET STRING branch of the eContent read (`out.econtent = d::content_of(der, *inner)`) in
// the data, the TSTInfo and the OCTET STRING trust-list sections; the SEQUENCE branch (`out.econtent = whole(der,
// *inner)`) in the trust-list section; the `if` on `e.next_if(d::kContext, 0)` in the detached section;
// `s.next_if(d::kContext, 0)` in the openssl section, whose certificate sits in a `[0]`. The last section is refused
// by the content-type compare and again by the shape of its content (an OCTET STRING where a SEQUENCE belongs); the
// next case isolates the compare.
TEST_CASE("read_signed_data: the type and the exact content bytes of each sort", "[cert][cms]") {
    SECTION("an openssl SignedData over data") {
        const Bytes der = from_hex(fx::kOpensslCmsDataHex);
        const auto sd = cms::read_signed_data(span_of(der));
        REQUIRE(sd);
        CHECK(sd->econtent_type == "1.2.840.113549.1.7.1");
        const auto content = content_inside(span_of(der), sd->econtent);
        CHECK(std::string(content.begin(), content.end()) == "hello");
    }
    SECTION("a TSTInfo: the OCTET STRING's contents") {
        const Bytes der = fx::tst_token();
        const auto sd = cms::read_signed_data(span_of(der));
        REQUIRE(sd);
        CHECK(sd->econtent_type == fx::kOidTstInfo);
        const Bytes body = fx::tst_body();
        const auto content = content_inside(span_of(der), sd->econtent);
        CHECK(Bytes(content.begin(), content.end()) == body);
    }
    SECTION("a trust list: the SEQUENCE's whole encoding") {
        const Bytes der = fx::ctl_token();
        const auto sd = cms::read_signed_data(span_of(der));
        REQUIRE(sd);
        CHECK(sd->econtent_type == fx::kOidCtl);
        const Bytes body = fx::ctl_body(3);
        const auto content = content_inside(span_of(der), sd->econtent);
        CHECK(Bytes(content.begin(), content.end()) == body);
    }
    SECTION("a trust list in an OCTET STRING: the same bytes as the SEQUENCE form") {
        // both forms hand over bytes that start at the content's own outer tag
        const Bytes der = fx::signed_data(fx::kOidCtl, fx::octets(fx::ctl_body(3)));
        const auto sd = cms::read_signed_data(span_of(der));
        REQUIRE(sd);
        CHECK(sd->econtent_type == fx::kOidCtl);
        const Bytes body = fx::ctl_body(3);
        const auto content = content_inside(span_of(der), sd->econtent);
        CHECK(Bytes(content.begin(), content.end()) == body);
    }
    SECTION("a detached signature has a type and no content") {
        const Bytes der = fx::signed_data("1.2.840.113549.1.7.1", Bytes{});
        const auto sd = cms::read_signed_data(span_of(der));
        REQUIRE(sd);
        CHECK(sd->econtent_type == "1.2.840.113549.1.7.1");
        CHECK(sd->econtent.empty());
    }
    SECTION("a ContentInfo that is not a SignedData") {
        const Bytes der = fx::data_content_info();
        CHECK_FALSE(cms::read_signed_data(span_of(der)));
    }
}

// Pins `*content_oid != kOidSignedData`. The two tokens differ only in the ContentInfo's own type, so that
// compare is the one line that refuses the second.
TEST_CASE("read_signed_data: a SignedData under another content type is refused", "[cert][cms]") {
    const Bytes content = fx::tlv(0x04, fx::tst_body());
    const Bytes control = fx::signed_data(fx::kOidTstInfo, content);
    const Bytes data_type = fx::signed_data(fx::kOidTstInfo, content, "1.2.840.113549.1.7.1");
    CHECK(cms::read_signed_data(span_of(control)));
    CHECK_FALSE(cms::read_signed_data(span_of(data_type)));
}

// A sweep. Every proper prefix is refused by three overlapping guards: the bound tests of read_ber and der::read,
// the structure pass, and `!ci` / `ci->next != der.size()`. No single deletion turns it red, so it
// names none; the cases below isolate the guards one at a time.
TEST_CASE("hostile: every proper prefix is refused by the walk", "[cert][cms][hostile]") {
    for (const Bytes& full : sweep_tokens()) {
        for (std::size_t n = 0; n < full.size(); ++n) {
            const Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
            REQUIRE_FALSE(cms::read_signed_data(span_of(cut)));
        }
    }
}

TEST_CASE("hostile: framing faults of the walk", "[cert][cms][hostile]") {
    // A lone 0x00 and a whole trailing TLV (05 00, a NULL) both sit after the ContentInfo, which nothing else looks
    // at: `ci->next != der.size()` refuses them, and both sections turn red when it is deleted.
    SECTION("a lone trailing byte") {
        Bytes ctl = fx::ctl_token();
        ctl.push_back(0x00);
        Bytes tst = fx::tst_token();
        tst.push_back(0x00);
        CHECK_FALSE(cms::read_signed_data(span_of(ctl)));
        CHECK_FALSE(cms::read_signed_data(span_of(tst)));
    }
    SECTION("a whole trailing TLV") {
        const Bytes ctl = fx::ctl_token();
        const Bytes tst = fx::tst_token();
        CHECK(cms::read_signed_data(span_of(ctl)));
        CHECK(cms::read_signed_data(span_of(tst)));
        CHECK_FALSE(cms::read_signed_data(span_of(fx::cat({ctl, Bytes{0x05, 0x00}}))));
        CHECK_FALSE(cms::read_signed_data(span_of(fx::cat({tst, Bytes{0x05, 0x00}}))));
    }
    // Pins `!is_seq(*ci)`: 0x31 and 0xA0 (constructed, not a SEQUENCE)
    // turn red when the SEQUENCE test is deleted, 0x10 (a primitive SEQUENCE) when the `constructed` test is; 0x04
    // and 0x02 fail both tests. The control is the same token with its own tag.
    SECTION("wrong outer tag") {
        CHECK(cms::read_signed_data(span_of(fx::ctl_token())));
        for (const unsigned char tag : {0x31, 0x04, 0xA0, 0x02, 0x10}) {
            Bytes ctl = fx::ctl_token();
            ctl[0] = tag;
            CHECK_FALSE(cms::read_signed_data(span_of(ctl)));
        }
    }
    // The same members under an indefinite length, at the SignedData and at the ContentInfo: a returned result
    // carries the control's content type and content bytes, inside the input; no result asserts nothing.
    SECTION("an indefinite length at the outer SEQUENCE and at the SignedData") {
        const Indefinite t = indefinite_tokens();
        const auto control = cms::read_signed_data(span_of(t.control));
        REQUIRE(control);
        REQUIRE(control->econtent.size() == 3);
        for (const Bytes* twin : {&t.inner, &t.outer}) {
            if (const auto r = cms::read_signed_data(span_of(*twin))) {
                CHECK(r->econtent_type == control->econtent_type);
                CHECK(Bytes(r->econtent.begin(), r->econtent.end()) == Bytes(control->econtent.begin(), control->econtent.end()));
                content_inside(span_of(*twin), r->econtent);
            }
        }
    }
    // An indefinite length that is never closed: the ContentInfo's end-of-contents octets are cut off.
    SECTION("an indefinite length with no end-of-contents") {
        Bytes open = indefinite_tokens().outer;
        open.resize(open.size() - 2);
        CHECK_FALSE(cms::read_signed_data(span_of(open)));
    }
    // Pins the `!t.is_universal(d::kOid)` term of `oid_text`. The first token is the control; the second is the same bytes with the
    // content type's tag changed to OCTET STRING, so its nine content octets still spell signedData and only the tag
    // test refuses it. The third has a type that is no OID at all and an empty `[0]`: several guards refuse it.
    SECTION("a content type that is not an OID") {
        Bytes tagged = fx::ctl_token();
        const Bytes type = fx::oid("1.2.840.113549.1.7.2");
        const auto at = std::search(tagged.begin(), tagged.end(), type.begin(), type.end());
        REQUIRE(at != tagged.end());
        CHECK(cms::read_signed_data(span_of(tagged)));
        *at = 0x04;
        CHECK_FALSE(cms::read_signed_data(span_of(tagged)));

        const Bytes der = fx::sequence(fx::cat({fx::octets(Bytes{0x2A}), fx::tlv(0xA0, Bytes{})}));
        CHECK_FALSE(cms::read_signed_data(span_of(der)));
    }
    // Each is one valid SignedData with one member wrong. The first pins the `!infos` test (signerInfos missing),
    // the second `digest_algs->is_universal(d::kSet)`; nothing else in either token is wrong.
    SECTION("a SignedData member out of its place or missing") {
        const Bytes encap = fx::sequence(fx::oid("1.2.840.113549.1.7.1"));
        const Bytes no_signers = fx::sequence(fx::cat({fx::integer({3}), fx::tlv(0x31, Bytes{}), encap}));
        const Bytes a = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.2"), fx::tlv(0xA0, no_signers)}));
        CHECK_FALSE(cms::read_signed_data(span_of(a)));
        const Bytes wrong_set = fx::sequence(fx::cat({fx::integer({3}), fx::sequence(Bytes{}), encap, fx::tlv(0x31, Bytes{})}));
        const Bytes b = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.2"), fx::tlv(0xA0, wrong_set)}));
        CHECK_FALSE(cms::read_signed_data(span_of(b)));
    }
    // Pins, in order: the final `else return std::nullopt` of the eContent branches (an INTEGER),
    // `!inner_reader.empty()` (two OCTET STRINGs), and the `!inner->constructed` term of the OCTET STRING branch (a
    // constructed one).
    SECTION("an eContent that is neither an OCTET STRING nor a SEQUENCE") {
        const Bytes der = fx::signed_data("1.2.840.113549.1.7.1", fx::integer({1}));
        CHECK_FALSE(cms::read_signed_data(span_of(der)));
        const Bytes two = fx::signed_data("1.2.840.113549.1.7.1", fx::cat({fx::octets(Bytes{1}), fx::octets(Bytes{2})}));
        CHECK_FALSE(cms::read_signed_data(span_of(two)));
        const Bytes constructed = fx::signed_data("1.2.840.113549.1.7.1", fx::tlv(0x24, fx::octets(Bytes{1})));
        CHECK_FALSE(cms::read_signed_data(span_of(constructed)));
    }
}

// Pins `shape_ok(der, *encap)` in read_level: the member reads never enter the
// SEQUENCE-form eContent, so only the structure pass sees its depth. The control is the same shape, shallow.
TEST_CASE("hostile: nesting past the depth cap", "[cert][cms][hostile]") {
    const Bytes shallow = fx::signed_data(fx::kOidCtl, nested(10));
    CHECK(cms::read_signed_data(span_of(shallow)));
    for (const std::size_t depth : {40u, 200u, 5000u}) {
        const Bytes deep = fx::signed_data(fx::kOidCtl, nested(depth));
        CHECK_FALSE(cms::read_signed_data(span_of(deep)));
    }
}

// The first assertion pins `shape_ok(der, *encap)` again: the raised length sits inside the
// SEQUENCE-form eContent, which the member reads never enter, so only the structure pass refuses it. The second is a
// sweep (der::read's bound test, `ci->next != der.size()` and the structure pass overlap).
TEST_CASE("hostile: an oversized count or length", "[cert][cms][hostile]") {
    const Bytes overrun = overrunning_entries();
    CHECK_FALSE(cms::read_signed_data(span_of(overrun)));

    const Bytes huge = huge_length();
    CHECK_FALSE(cms::read_signed_data(span_of(huge)));
}
// ==== decoders: cert_signed_relatives.hpp ====
/**
 * The two decoders built on the walk: the Microsoft certificate trust list and the RFC 3161 timestamp token
 * (agents/shared/cert_signed_relatives.hpp). Pure.
 *
 * Each case names, in the comment above it, the line whose removal turns it red. A decoder reaches its SignedData
 * only through read_signed_data, so an assertion that a decoder refuses what the walk refuses (a prefix, a framing
 * fault, a nesting, an oversized length) is the decoder's half of the sweep named in the walk's part of this file.
 * It is named as such and does not claim a decoder line.
 */

namespace cert = yuzu::shared::cert;

namespace {

/// The value of the one field of that key, nullopt when there is none (or more than one).
std::optional<std::string> field(const cert::ObjectRecord& r, std::string_view key) {
    std::optional<std::string> found;
    for (const auto& f : r.fields) {
        if (f.key != key)
            continue;
        if (found)
            return std::nullopt;
        found = f.value;
    }
    return found;
}

bool accepted(const cert::ObjectRecord& r) {
    return r.decode == cert::DecodeStatus::ok;
}

/// True when the decode is refused: failed, no certificate walked, no field.
bool refused(const cert::ObjectRecord& r) {
    return r.decode == cert::DecodeStatus::failed && !r.walked_as_certificate && r.fields.empty();
}

} // namespace

// Pins the emit line of each field named, `rec.not_before` and `rec.not_after`, `rec.id = object_id(der)` in
// decode_ctl, and `base + seq->content_off` (the span check: the span is an offset into the whole token).
TEST_CASE("decode_ctl: a trust list decodes with every field", "[cert][cms][ctl]") {
    const Bytes der = fx::ctl_token(3);
    const auto rec = cert::decode_ctl(span_of(der));
    REQUIRE(accepted(rec));
    CHECK(rec.walked_as_certificate);
    CHECK(rec.kind == cert::Kind::x509); // the caller sets the kind
    CHECK(rec.id == cert::object_id(span_of(der)));
    CHECK(field(rec, "ctl.usage") == "1.3.6.1.5.5.7.3.3,1.3.6.1.5.5.7.3.8");
    CHECK(field(rec, "ctl.sequence") == "1234ABCD");
    CHECK(field(rec, "ctl.entries") == "3");
    CHECK(rec.not_before == "2026-01-01T00:00:00Z");
    CHECK(rec.not_after == "2027-01-01T00:00:00Z");
    CHECK(rec.fields.size() == 3);

    // the sequence number's span is its content inside the whole token
    for (const auto& f : rec.fields)
        if (f.key == "ctl.sequence") {
            REQUIRE(f.span);
            CHECK(Bytes(der.begin() + static_cast<std::ptrdiff_t>(f.span->off),
                        der.begin() + static_cast<std::ptrdiff_t>(f.span->off + f.span->len)) ==
                  Bytes({0x12, 0x34, 0xAB, 0xCD}));
        }
}

// Pins the optionality of three members: a decoder that required the version, the sequence number or nextUpdate
// (the `if (const auto seq = ...)` guard and the `if (next && ...)` time test in sr_ctl) refuses this token.
TEST_CASE("decode_ctl: the optional members may be absent", "[cert][cms][ctl]") {
    const Bytes der = fx::ctl_token(2, false);
    const auto rec = cert::decode_ctl(span_of(der));
    REQUIRE(accepted(rec));
    CHECK(field(rec, "ctl.usage"));
    CHECK_FALSE(field(rec, "ctl.sequence"));
    CHECK(field(rec, "ctl.entries") == "2");
    CHECK(rec.not_before == "2026-01-01T00:00:00Z");
    CHECK(rec.not_after.empty());
}

// Pins the emit line of each field named, `rec.not_before` (genTime) and `rec.id = object_id(der)` in
// decode_timestamp_token.
TEST_CASE("decode_timestamp_token: a timestamp token decodes with every field", "[cert][cms][tst]") {
    const Bytes der = fx::tst_token();
    const auto rec = cert::decode_timestamp_token(span_of(der));
    REQUIRE(accepted(rec));
    CHECK(rec.walked_as_certificate);
    CHECK(rec.kind == cert::Kind::x509);
    CHECK(rec.id == cert::object_id(span_of(der)));
    CHECK(field(rec, "tst.policy") == "1.2.3.4.1");
    CHECK(field(rec, "tst.serial") == "1234AB");
    CHECK(field(rec, "tst.hash_alg") == "sha256");
    CHECK(field(rec, "tst.tsa") == "CN=Test TSA");
    CHECK(rec.not_before == "2026-03-15T12:00:00Z");
    CHECK(rec.not_after.empty());
    CHECK(rec.fields.size() == 4);
}

// Pins, per section: `if (tsa)` around the tsa field (no tsa name); `s.erase(14, s.size() - 15)` in sr_time
// (fractional seconds dropped); the digit loop above it, `if (s[i] < '0' || s[i] > '9')` (a fraction with a
// non-digit); `sr_d::canonical_hex` in `sr_integer_hex` (a leading zero octet is not part of the serial's text).
TEST_CASE("decode_timestamp_token: the optional tsa and a fractional genTime", "[cert][cms][tst]") {
    SECTION("no tsa name") {
        const Bytes der = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000Z", false)));
        const auto rec = cert::decode_timestamp_token(span_of(der));
        REQUIRE(accepted(rec));
        CHECK_FALSE(field(rec, "tst.tsa"));
        CHECK(rec.fields.size() == 3);
    }
    SECTION("fractional seconds are dropped") {
        const Bytes der = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000.375Z")));
        const auto rec = cert::decode_timestamp_token(span_of(der));
        REQUIRE(accepted(rec));
        CHECK(rec.not_before == "2026-03-15T12:00:00Z");
    }
    SECTION("a fraction with a non-digit is refused") {
        const Bytes der = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000.3x5Z")));
        CHECK(refused(cert::decode_timestamp_token(span_of(der))));
    }
    SECTION("a leading zero byte of the serial is not part of its text") {
        const Bytes der = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000Z", true, Bytes{0x00, 0xF0})));
        const auto rec = cert::decode_timestamp_token(span_of(der));
        REQUIRE(accepted(rec));
        CHECK(field(rec, "tst.serial") == "F0");
    }
}

// The decoders spend the budget of the caller and build none of their own (cert_signed_relatives.hpp): a budget the
// caller has already stopped reads nothing, whatever the token, and the refusal is recorded on that budget.
TEST_CASE("decode_ctl and decode_timestamp_token: a budget the caller stopped reads nothing and keeps its own reason",
          "[cert][cms][budget]") {
    const auto stopped_budget = [] { return cert::Budget(cert::BudgetLimits{}, {}, std::nullopt, [] { return true; }); };
    cert::Budget ctl = stopped_budget();
    CHECK(refused(cert::decode_ctl(span_of(fx::ctl_token()), ctl)));
    CHECK(ctl.stopped() == cert::BudgetStop::stop);
    cert::Budget tst = stopped_budget();
    CHECK(refused(cert::decode_timestamp_token(span_of(fx::tst_token()), tst)));
    CHECK(tst.stopped() == cert::BudgetStop::stop);
    // a budget with no nested read left is the steps cap, not the stop: the decoder reads what the caller allows
    cert::BudgetLimits none;
    none.steps = 0;
    cert::Budget exhausted(none, {}, std::nullopt, {});
    CHECK(refused(cert::decode_ctl(span_of(fx::ctl_token()), exhausted)));
    CHECK(exhausted.stopped() == cert::BudgetStop::steps);
    // the control: the production budget reads the same token
    cert::Budget production = cert::production_budget({}, {});
    CHECK(accepted(cert::decode_ctl(span_of(fx::ctl_token()), production)));
    CHECK(production.ok());
}

// The content type is judged before the certificate set: a token of another type is refused with none of its
// certificates admitted, so a probe of a certificate bundle charges the caller's object cap nothing.
TEST_CASE("decode_ctl and decode_timestamp_token: a SignedData of another content type admits none of its certificates",
          "[cert][cms][budget]") {
    const Bytes carried = fx::cat({fx::sequence(fx::integer({1})), fx::sequence(fx::integer({2}))});
    const Bytes encap = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.1"), fx::tlv(0xA0, fx::octets(Bytes{1}))}));
    const Bytes sd = fx::sequence(
        fx::cat({fx::integer({3}), fx::tlv(0x31, Bytes{}), encap, fx::tlv(0xA0, carried), fx::tlv(0x31, Bytes{})}));
    const Bytes der = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.2"), fx::tlv(0xA0, sd)}));
    // the control: a reader that names no type takes it and admits the two certificates
    cert::Budget any = cert::production_budget({}, {});
    REQUIRE(cms::read_signed_data(span_of(der), any));
    CHECK(any.objects() == 2);
    cert::Budget ctl = cert::production_budget({}, {});
    CHECK(refused(cert::decode_ctl(span_of(der), ctl)));
    CHECK(ctl.objects() == 0);
    CHECK(ctl.ok());
    cert::Budget tst = cert::production_budget({}, {});
    CHECK(refused(cert::decode_timestamp_token(span_of(der), tst)));
    CHECK(tst.objects() == 0);
    CHECK(tst.ok());
}

// Pins the wanted content type sr_content gives the SignedData reader, the one compare both decoders share. Each token
// that pins it holds the other kind's WELL-FORMED content, so a decoder without the compare would accept it:
// `ctl_as_tst` for decode_ctl, `tst_as_ctl` for decode_timestamp_token. The other refusals below are also made by
// the shape of the content (a trust list read as a TSTInfo fails its policy test, a TSTInfo read as a trust list its
// usage test), so they do not pin the compare.
TEST_CASE("type confusion: each decoder accepts only its own content type", "[cert][cms]") {
    // well-formed content of one kind under the other kind's type, in the other's framing
    const Bytes ctl_as_tst = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::ctl_body(3)));
    const Bytes tst_as_ctl = fx::signed_data(fx::kOidCtl, fx::tst_body());
    const Bytes ctl_bare_as_tst = fx::signed_data(fx::kOidTstInfo, fx::ctl_body(3));
    const Bytes tst_octets_as_ctl = fx::signed_data(fx::kOidCtl, fx::tlv(0x04, fx::tst_body()));

    // the control: the same content under its own type decodes
    CHECK(accepted(cert::decode_ctl(span_of(fx::ctl_token()))));
    CHECK(accepted(cert::decode_timestamp_token(span_of(fx::tst_token()))));

    CHECK(refused(cert::decode_ctl(span_of(fx::tst_token()))));
    CHECK(refused(cert::decode_timestamp_token(span_of(fx::ctl_token()))));
    CHECK(refused(cert::decode_ctl(span_of(ctl_as_tst))));
    CHECK(refused(cert::decode_ctl(span_of(tst_octets_as_ctl))));
    CHECK(refused(cert::decode_timestamp_token(span_of(tst_as_ctl))));
    CHECK(refused(cert::decode_timestamp_token(span_of(ctl_bare_as_tst))));

    // a data SignedData and a non-SignedData ContentInfo are neither
    const Bytes data = from_hex(fx::kOpensslCmsDataHex);
    CHECK(refused(cert::decode_ctl(span_of(data))));
    CHECK(refused(cert::decode_timestamp_token(span_of(data))));
    const Bytes other = fx::data_content_info();
    CHECK(refused(cert::decode_ctl(span_of(other))));
    CHECK(refused(cert::decode_timestamp_token(span_of(other))));
}

// The decoders' half of the prefix sweep: both decoders refuse every proper prefix of each token. It claims no
// decoder line.
TEST_CASE("hostile: every proper prefix is refused by each decoder", "[cert][cms][hostile]") {
    for (const Bytes& full : sweep_tokens()) {
        for (std::size_t n = 0; n < full.size(); ++n) {
            const Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
            REQUIRE(refused(cert::decode_ctl(span_of(cut))));
            REQUIRE(refused(cert::decode_timestamp_token(span_of(cut))));
        }
    }
}

// The decoders' half of the framing faults. The whole trailing TLV pins the walk's `ci->next != der.size()` for
// both decoders: with that guard deleted each decoder accepts its own token followed by `05 00` (the control is the
// token alone). The other sections are the decoders' half of the walk's sweeps and claim no decoder line.
TEST_CASE("hostile: framing faults, as the decoders see them", "[cert][cms][hostile]") {
    SECTION("a lone trailing byte") {
        Bytes ctl = fx::ctl_token();
        ctl.push_back(0x00);
        Bytes tst = fx::tst_token();
        tst.push_back(0x00);
        CHECK(refused(cert::decode_ctl(span_of(ctl))));
        CHECK(refused(cert::decode_timestamp_token(span_of(tst))));
    }
    SECTION("a whole trailing TLV") {
        const Bytes ctl = fx::ctl_token();
        const Bytes tst = fx::tst_token();
        CHECK(accepted(cert::decode_ctl(span_of(ctl))));
        CHECK(accepted(cert::decode_timestamp_token(span_of(tst))));
        CHECK(refused(cert::decode_ctl(span_of(fx::cat({ctl, Bytes{0x05, 0x00}})))));
        CHECK(refused(cert::decode_timestamp_token(span_of(fx::cat({tst, Bytes{0x05, 0x00}})))));
    }
    SECTION("wrong outer tag") {
        for (const unsigned char tag : {0x31, 0x04, 0xA0, 0x02, 0x10}) {
            Bytes ctl = fx::ctl_token();
            ctl[0] = tag;
            CHECK(refused(cert::decode_ctl(span_of(ctl))));
        }
    }
}

// Pins the indefinite branch of `read_ber` for both decoders (without it neither token reads), `ci->next !=
// der.size()` (a byte after the end-of-contents), `!inner->constructed` (a segmented eContent) and the definite-length
// reads of sr_content (an indefinite length inside the content).
TEST_CASE("decoders: the CMS framing of a token takes an indefinite length", "[cert][cms][ctl][tst]") {
    const Bytes ctl_content = fx::ctl_body(3);
    const Bytes tst_content = fx::tlv(0x04, fx::tst_body());
    const Bytes ctl = fx::signed_data_indefinite(fx::kOidCtl, ctl_content);
    const Bytes tst = fx::signed_data_indefinite(fx::kOidTstInfo, tst_content);

    const auto ctl_rec = cert::decode_ctl(span_of(ctl));
    REQUIRE(accepted(ctl_rec));
    CHECK(field(ctl_rec, "ctl.entries") == "3");
    const auto tst_rec = cert::decode_timestamp_token(span_of(tst));
    REQUIRE(accepted(tst_rec));
    CHECK(field(tst_rec, "tst.policy") == "1.2.3.4.1");

    for (const Bytes& tail : {Bytes{0x00}, Bytes{0x05, 0x00}}) {
        CHECK(refused(cert::decode_ctl(span_of(fx::cat({ctl, tail})))));
        CHECK(refused(cert::decode_timestamp_token(span_of(fx::cat({tst, tail})))));
    }

    // a segmented eContent: the same content as one segment of a constructed OCTET STRING
    const Bytes segmented = fx::cat({Bytes{0x24, 0x80}, tst_content, Bytes{0x00, 0x00}});
    CHECK(refused(cert::decode_timestamp_token(span_of(fx::signed_data_indefinite(fx::kOidTstInfo, segmented)))));

    // pins the guard itself: a constructed OCTET STRING whose one member is the TSTInfo SEQUENCE would decode without it
    const Bytes wrapped = fx::cat({Bytes{0x24, 0x80}, fx::tst_body(), Bytes{0x00, 0x00}});
    CHECK(refused(cert::decode_timestamp_token(span_of(fx::signed_data_indefinite(fx::kOidTstInfo, wrapped)))));

    // the content itself under an indefinite length: the same members between 30 80 and 00 00
    const auto reframed = [](const Bytes& seq) {
        const auto t = yuzu::shared::cert::der::read(span_of(seq), 0, seq.size());
        REQUIRE(t);
        const Bytes members(seq.begin() + static_cast<std::ptrdiff_t>(t->content_off), seq.end());
        return fx::cat({Bytes{0x30, 0x80}, members, Bytes{0x00, 0x00}});
    };
    CHECK(refused(cert::decode_ctl(span_of(fx::signed_data_indefinite(fx::kOidCtl, reframed(ctl_content))))));
    const Bytes tst_open = fx::tlv(0x04, reframed(fx::tst_body()));
    CHECK(refused(cert::decode_timestamp_token(span_of(fx::signed_data_indefinite(fx::kOidTstInfo, tst_open)))));
}

// The decoders' half of the nesting sweep. These tokens are no trust list and no timestamp, so the shape tests of a
// decoder refuse them as well as the walk's structure pass; the case claims no decoder line. The decoders' own
// structure pass is pinned by "hostile: the content's own structure, inside an OCTET STRING".
TEST_CASE("hostile: nesting past the depth cap, as the decoders see it", "[cert][cms][hostile]") {
    for (const std::size_t depth : {40u, 200u, 5000u}) {
        const Bytes deep = fx::signed_data(fx::kOidCtl, nested(depth));
        CHECK(refused(cert::decode_ctl(span_of(deep))));
        CHECK(refused(cert::decode_timestamp_token(span_of(deep))));
    }
}

// The decoders' half of the oversized-length sweep: the raised trustedSubjects length is refused by the walk's
// structure pass, by sr_content's own, and by the member reads of sr_ctl (`!r.empty()`), so it claims no single line.
TEST_CASE("hostile: an oversized count or length, as the decoders see it", "[cert][cms][hostile]") {
    const Bytes overrun = overrunning_entries();
    CHECK(refused(cert::decode_ctl(span_of(overrun))));

    const Bytes huge = huge_length();
    CHECK(refused(cert::decode_timestamp_token(span_of(huge))));
}

// Each assertion is one fault in an otherwise valid body, and the control above it is accepted. The decoder test
// each one pins, in order. Trust list: `o->is_universal(d::kOid)` in the usage loop; `!this_time` (no time member);
// the calendar test of `parse_time` (30 February); `detail::read_algid` (an algorithm with no OID); `!e->is_universal(
// d::kSequence)` (an entry that is no SEQUENCE); `!r.empty()` after the last member; the walk's `!inner_reader.empty()` (two
// roots); `!usage` (an empty body). Timestamp: `small_int(...) != 1` (version 2); `!policy->is_universal(d::kOid)`;
// `!hashed` (an imprint with no hash); `gen->tag != d::kGenTime` (a UTCTime); `!r.empty()` after the last member (an
// unknown one); `content.empty()` in `sr_integer_hex` (an empty serial); `!name` (a tsa with no name).
TEST_CASE("hostile: structure faults inside the content", "[cert][cms][hostile]") {
    const auto ctl = [](const Bytes& body) { return fx::signed_data(fx::kOidCtl, body); };
    const auto tst = [](const Bytes& body) { return fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, body)); };
    using fx::cat;
    using fx::integer;
    using fx::oid;
    using fx::sequence;
    const Bytes usage = sequence(oid("1.3.6.1.5.5.7.3.3"));
    const Bytes algo = fx::algorithm("1.3.14.3.2.26");
    const Bytes when = fx::utc_time("260101000000Z");

    SECTION("a trust list that is well-formed apart from the fault under test") {
        CHECK(accepted(cert::decode_ctl(span_of(ctl(sequence(cat({usage, when, algo})))))));
    }
    SECTION("trust list faults") {
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({sequence(integer({1})), when, algo})))))));  // usage holds no OID
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({usage, fx::octets(Bytes{1}), algo})))))));  // no time
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({usage, fx::utc_time("260230000000Z"), algo}))))))); // 30 February
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({usage, when, sequence(Bytes{})})))))));     // algorithm without OID
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({usage, when, algo, sequence(integer({1}))}))))))); // entry not a SEQUENCE
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(cat({usage, when, algo, sequence(Bytes{}), integer({1})})))))));  // trailing member
        CHECK(refused(cert::decode_ctl(span_of(ctl(cat({sequence(cat({usage, when, algo})), integer({1})}))))));       // two roots
        CHECK(refused(cert::decode_ctl(span_of(ctl(sequence(Bytes{}))))));
    }
    SECTION("timestamp faults") {
        const Bytes imprint = sequence(cat({fx::algorithm("2.16.840.1.101.3.4.2.1"), fx::octets(Bytes(32, 1))}));
        const Bytes gen = fx::gen_time("20260315120000Z");
        const auto body = [&](const Bytes& version, const Bytes& policy, const Bytes& imp, const Bytes& serial,
                              const Bytes& time, const Bytes& tail) {
            return tst(sequence(cat({version, policy, imp, serial, time, tail})));
        };
        const Bytes v1 = integer({1}), pol = oid("1.2.3"), ser = integer({5});
        CHECK(accepted(cert::decode_timestamp_token(span_of(body(v1, pol, imprint, ser, gen, Bytes{})))));
        CHECK(refused(cert::decode_timestamp_token(span_of(body(integer({2}), pol, imprint, ser, gen, Bytes{})))));  // version 2
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, integer({1}), imprint, ser, gen, Bytes{})))));  // policy not an OID
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, pol, sequence(fx::algorithm("1.3.14.3.2.26")), ser, gen, Bytes{})))));  // no hash
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, pol, imprint, ser, fx::utc_time("260315120000Z"), Bytes{})))));  // UTCTime
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, pol, imprint, ser, gen, fx::octets(Bytes{1}))))));  // unknown member
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, pol, imprint, integer({}), gen, Bytes{})))));  // empty serial
        CHECK(refused(cert::decode_timestamp_token(span_of(body(v1, pol, imprint, ser, gen, fx::tlv(0xA0, Bytes{})))))); // tsa with no name
    }
}

// Pins `!sr_d::check_structure(sd->econtent, 0, sd->econtent.size()).ok` in sr_content for the first two sections,
// and `root->end() != sd->econtent.size()` for the third. The walk does not look inside an OCTET STRING, so in this
// form the decoder's own pass is the only line that sees a fault in a member the decoder skips (extensions, accuracy).
// Each fault has a control that differs only in the fault.
TEST_CASE("hostile: the content's own structure, inside an OCTET STRING", "[cert][cms][hostile]") {
    const auto tst = [](const Bytes& body) { return fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, body)); };
    const Bytes tsa_serial{0x12, 0x34, 0xAB};
    const std::string_view gen = "20260315120000Z";

    SECTION("extensions nested past the cap") {
        const Bytes shallow = tst(fx::tst_body(gen, true, tsa_serial, "Test TSA", fx::sequence(fx::integer({1})),
                                               fx::tlv(0xA1, nested(10))));
        CHECK(accepted(cert::decode_timestamp_token(span_of(shallow))));
        const Bytes deep = tst(fx::tst_body(gen, true, tsa_serial, "Test TSA", fx::sequence(fx::integer({1})),
                                            fx::tlv(0xA1, nested(40))));
        CHECK(refused(cert::decode_timestamp_token(span_of(deep))));
    }
    SECTION("an accuracy SEQUENCE holding a TLV that claims more bytes than the SEQUENCE has") {
        // the SEQUENCE's own length (3) is right; its INTEGER claims five content octets and has one
        const Bytes overrun = tst(fx::tst_body(gen, true, tsa_serial, "Test TSA", fx::sequence(Bytes{0x02, 0x05, 0x01})));
        CHECK(refused(cert::decode_timestamp_token(span_of(overrun))));
        const Bytes control = tst(fx::tst_body(gen, true, tsa_serial, "Test TSA", fx::sequence(Bytes{0x02, 0x01, 0x01})));
        CHECK(accepted(cert::decode_timestamp_token(span_of(control))));
    }
    SECTION("a whole TLV after the TSTInfo inside the OCTET STRING") {
        const Bytes control = tst(fx::tst_body());
        CHECK(accepted(cert::decode_timestamp_token(span_of(control))));
        const Bytes after = tst(fx::cat({fx::tst_body(), fx::tlv(0x05, Bytes{})}));
        CHECK(refused(cert::decode_timestamp_token(span_of(after))));
    }
}

// Pins the OCTET STRING branch of the walk (`out.econtent = d::content_of(der, *inner)`) as the decoder sees it:
// the bytes handed over start at the trust list's own outer tag, so sr_content reads a SEQUENCE and the spans are
// offsets into the whole token. The SEQUENCE form is the control.
TEST_CASE("decode_ctl: a trust list in an OCTET STRING decodes as the SEQUENCE form does", "[cert][cms][ctl]") {
    const Bytes in_sequence = fx::ctl_token(3);
    const Bytes in_octets = fx::signed_data(fx::kOidCtl, fx::octets(fx::ctl_body(3)));
    const auto a = cert::decode_ctl(span_of(in_sequence));
    const auto b = cert::decode_ctl(span_of(in_octets));
    REQUIRE(accepted(a));
    REQUIRE(accepted(b));
    for (const char* key : {"ctl.usage", "ctl.sequence", "ctl.entries"})
        CHECK(field(a, key) == field(b, key));
    CHECK(field(b, "ctl.sequence") == "1234ABCD");
    CHECK(b.not_before == a.not_before);
    CHECK(b.not_after == a.not_after);
    CHECK(b.fields.size() == a.fields.size());
    for (const auto& f : b.fields)
        if (f.key == "ctl.sequence") {
            REQUIRE(f.span);
            CHECK(Bytes(in_octets.begin() + static_cast<std::ptrdiff_t>(f.span->off),
                        in_octets.begin() + static_cast<std::ptrdiff_t>(f.span->off + f.span->len)) ==
                  Bytes({0x12, 0x34, 0xAB, 0xCD}));
        }
}

// Pins the entry loop of sr_ctl: `++entries` counts and nothing is pushed per entry, so the record stays three
// fields however many entries the list has.
TEST_CASE("a trust list of 50,000 entries reports its count and stores none", "[cert][cms][ctl]") {
    const Bytes der = fx::ctl_token(50000);
    const auto rec = cert::decode_ctl(span_of(der));
    REQUIRE(accepted(rec));
    CHECK(field(rec, "ctl.entries") == "50000");
    CHECK(rec.fields.size() == 3); // usage, sequence, entries: nothing per entry
    CHECK(rec.names.empty());
    CHECK(rec.sans.empty());
    CHECK(rec.exts.empty());
}

// Pins, per section: `joined.size() + text->size() + 1 > kMaxPropBytes` in the usage loop (over the bound, and the
// section just inside it); `content.size() > kMaxPropBytes / 2` in `sr_integer_hex`, which runs before the hex text is
// built (a serial at and over the bound); `name->content_len > kMaxPropBytes / 4` in sr_timestamp, which runs before
// the name's text is built (a TSA name too long, and one that fits); `der.size() > kMaxObjectBytes` in sr_content (a
// token over the object bound).
TEST_CASE("bounds: a value over kMaxPropBytes or a token over kMaxObjectBytes is refused, never cut", "[cert][cms][bounds]") {
    SECTION("subject usage whose joined text would pass the bound") {
        Bytes oids;
        const Bytes one = fx::oid("2.5.29.37.0"); // 11 characters, 12 with its comma
        for (std::size_t i = 0; i < cert::kMaxPropBytes / 12 + 10; ++i)
            oids.insert(oids.end(), one.begin(), one.end());
        const Bytes body = fx::sequence(fx::cat({fx::sequence(oids), fx::utc_time("260101000000Z"),
                                                 fx::algorithm("1.3.14.3.2.26")}));
        CHECK(refused(cert::decode_ctl(span_of(fx::signed_data(fx::kOidCtl, body)))));
    }
    SECTION("subject usage just inside the bound") {
        Bytes oids;
        const Bytes one = fx::oid("2.5.29.37.0");
        for (std::size_t i = 0; i < 1000; ++i)
            oids.insert(oids.end(), one.begin(), one.end());
        const Bytes body = fx::sequence(fx::cat({fx::sequence(oids), fx::utc_time("260101000000Z"),
                                                 fx::algorithm("1.3.14.3.2.26")}));
        const auto rec = cert::decode_ctl(span_of(fx::signed_data(fx::kOidCtl, body)));
        REQUIRE(accepted(rec));
        CHECK(field(rec, "ctl.usage")->size() == 1000 * 12 - 1);
    }
    SECTION("a serial number at and over the bound") {
        const auto token = [](const Bytes& serial) {
            return fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000Z", false, serial)));
        };
        const auto at = cert::decode_timestamp_token(span_of(token(Bytes(cert::kMaxPropBytes / 2, 0x7F))));
        REQUIRE(accepted(at));
        CHECK(field(at, "tst.serial")->size() == cert::kMaxPropBytes);
        CHECK(refused(cert::decode_timestamp_token(span_of(token(Bytes(cert::kMaxPropBytes / 2 + 1, 0x7F))))));
    }
    SECTION("a TSA name too long to render inside the bound") {
        const std::string wide(cert::kMaxPropBytes / 4 + 1, 'a');
        const Bytes der = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000Z", true, Bytes{1}, wide)));
        CHECK(refused(cert::decode_timestamp_token(span_of(der))));
        const std::string fits(1000, 'a');
        const Bytes ok = fx::signed_data(fx::kOidTstInfo, fx::tlv(0x04, fx::tst_body("20260315120000Z", true, Bytes{1}, fits)));
        const auto rec = cert::decode_timestamp_token(span_of(ok));
        REQUIRE(accepted(rec));
        CHECK(field(rec, "tst.tsa") == "CN=" + fits);
    }
    SECTION("a token over kMaxObjectBytes") {
        const Bytes der = fx::ctl_token(cert::kMaxObjectBytes / 24 + 100);
        REQUIRE(der.size() > cert::kMaxObjectBytes);
        CHECK(refused(cert::decode_ctl(span_of(der))));
    }
}
