/**
 * test_cert_signed_relatives.cpp -- the SignedData content walk of agents/shared/cert_cms.hpp: the content type and
 * the exact content bytes of each sort of content, and the refusal of every hostile token. Pure. Fixtures are the
 * openssl-written SignedData and the byte builders of tests/unit/cert_signed_relatives_fixtures.hpp.
 *
 * Each case names, in the comment above it, the line of cert_cms.hpp whose removal turns it red. The walk checks an
 * input twice over (a structure pass over the whole token, then the member-by-member read), so a sweep of faults can
 * be refused by two or three guards at once. A sweep says so, and the cases that isolate each guard are named
 * beside it.
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_cms.hpp>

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
    const Bytes encap = fx::sequence(fx::oid("1.2.840.113549.1.7.1"));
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

// Pins, per section: the OCTET STRING branch of C6 (`out.econtent = d::content_of(der, *content)`) in the data, the
// TSTInfo and the OCTET STRING trust-list sections; the SEQUENCE branch (`out.econtent = der.subspan(...)`) in the
// trust-list section; `if (er.empty()) return out;` in the detached section; `(void)r.next_if(d::kContext, 0)` in
// the openssl section, whose certificate sits in a `[0]`. The last section is refused by the content-type compare
// and again by the shape of its content (an OCTET STRING where a SEQUENCE belongs); the next case isolates the compare.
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
        // C6: both forms hand over bytes that start at the content's own outer tag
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

// Pins `*type_text != "1.2.840.113549.1.7.2"`. The two tokens differ only in the ContentInfo's own type, so that
// compare is the one line that refuses the second.
TEST_CASE("read_signed_data: a SignedData under another content type is refused", "[cert][cms]") {
    const Bytes content = fx::tlv(0x04, fx::tst_body());
    const Bytes control = fx::signed_data(fx::kOidTstInfo, content);
    const Bytes data_type = fx::signed_data(fx::kOidTstInfo, content, "1.2.840.113549.1.7.1");
    CHECK(cms::read_signed_data(span_of(control)));
    CHECK_FALSE(cms::read_signed_data(span_of(data_type)));
}

// A sweep (C1 and C2 together). Every proper prefix is refused by three overlapping guards: the bound test of
// der::read, the structure pass, and `!info` / `info->end() != der.size()`. No single deletion turns it red, so it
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
    // A lone 0x00 is a header with no length octet: it does not read, so the structure pass refuses it before
    // `info->end() != der.size()` is reached, and deleting that guard leaves this section green. The whole trailing
    // TLV (05 00, a NULL) reads and passes the structure pass: it is the input that turns red when
    // `info->end() != der.size()` is deleted.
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
    // Pins `!info->is_universal(d::kSequence) || !info->constructed`: 0x31 and 0xA0 (constructed, not a SEQUENCE)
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
    // A sweep: der::read refuses an indefinite length, so the structure pass and `!info` (outer) or `!sd` (inner)
    // refuse it together. The control is the same members under definite lengths.
    SECTION("an indefinite length at the outer SEQUENCE and at the SignedData") {
        const Indefinite t = indefinite_tokens();
        CHECK(cms::read_signed_data(span_of(t.control)));
        CHECK_FALSE(cms::read_signed_data(span_of(t.inner)));
        CHECK_FALSE(cms::read_signed_data(span_of(t.outer)));
    }
    // Pins `!type->is_universal(d::kOid)`. The first token is the control; the second is the same bytes with the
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
    // Each is one valid SignedData with one member wrong. The first pins the `signers` test (signerInfos missing),
    // the second `digests->is_universal(d::kSet)`; nothing else in either token is wrong.
    SECTION("a SignedData member out of its place or missing") {
        const Bytes encap = fx::sequence(fx::oid("1.2.840.113549.1.7.1"));
        const Bytes no_signers = fx::sequence(fx::cat({fx::integer({3}), fx::tlv(0x31, Bytes{}), encap}));
        const Bytes a = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.2"), fx::tlv(0xA0, no_signers)}));
        CHECK_FALSE(cms::read_signed_data(span_of(a)));
        const Bytes wrong_set = fx::sequence(fx::cat({fx::integer({3}), fx::sequence(Bytes{}), encap, fx::tlv(0x31, Bytes{})}));
        const Bytes b = fx::sequence(fx::cat({fx::oid("1.2.840.113549.1.7.2"), fx::tlv(0xA0, wrong_set)}));
        CHECK_FALSE(cms::read_signed_data(span_of(b)));
    }
    // Pins, in order: the final `else return std::nullopt` of the eContent branches (an INTEGER), `!cr.empty()`
    // (two OCTET STRINGs), and the `!content->constructed` term of the OCTET STRING branch (a constructed one).
    SECTION("an eContent that is neither an OCTET STRING nor a SEQUENCE") {
        const Bytes der = fx::signed_data("1.2.840.113549.1.7.1", fx::integer({1}));
        CHECK_FALSE(cms::read_signed_data(span_of(der)));
        const Bytes two = fx::signed_data("1.2.840.113549.1.7.1", fx::cat({fx::octets(Bytes{1}), fx::octets(Bytes{2})}));
        CHECK_FALSE(cms::read_signed_data(span_of(two)));
        const Bytes constructed = fx::signed_data("1.2.840.113549.1.7.1", fx::tlv(0x24, fx::octets(Bytes{1})));
        CHECK_FALSE(cms::read_signed_data(span_of(constructed)));
    }
}

// Pins `check_structure(der, 0, der.size()).ok` at the top of read_signed_data: the member reads never enter the
// SEQUENCE-form eContent, so only the structure pass sees its depth. The control is the same shape, shallow.
TEST_CASE("hostile: nesting past the depth cap", "[cert][cms][hostile]") {
    const Bytes shallow = fx::signed_data(fx::kOidCtl, nested(10));
    CHECK(cms::read_signed_data(span_of(shallow)));
    for (const std::size_t depth : {40u, 200u, 5000u}) {
        const Bytes deep = fx::signed_data(fx::kOidCtl, nested(depth));
        CHECK_FALSE(cms::read_signed_data(span_of(deep)));
    }
}

// The first assertion pins `check_structure(der, 0, der.size()).ok` again: the raised length sits inside the
// SEQUENCE-form eContent, which the member reads never enter, so only the structure pass refuses it. The second is a
// sweep (der::read's bound test, `info->end() != der.size()` and the structure pass overlap).
TEST_CASE("hostile: an oversized count or length", "[cert][cms][hostile]") {
    const Bytes overrun = overrunning_entries();
    CHECK_FALSE(cms::read_signed_data(span_of(overrun)));

    const Bytes huge = huge_length();
    CHECK_FALSE(cms::read_signed_data(span_of(huge)));
}
